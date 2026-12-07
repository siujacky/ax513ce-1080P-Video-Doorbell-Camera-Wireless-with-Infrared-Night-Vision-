#!/usr/bin/env python3
"""
Offline verification for ax513-aid using the REAL 570 KiB AX513CE INT8 YOLO model
(/system/net_model_yolo_model_480x320_pd_v2.bin) + synthetic Q4.3 INT8 output tensors.
"""
import json
import os
import shlex
import socket
import struct
import subprocess
import sys
import tempfile

def resolve_model_path() -> str:
    env_p = os.environ.get("AX513_AI_MODEL", "")
    if env_p and os.path.isfile(env_p):
        return env_p
    for cand in [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "extracted", "system", "net_model_yolo_model_480x320_pd_v2.bin")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "extracted", "system", "net_model_yolo_model_480x320_pd_v2.bin")),
    ]:
        if os.path.isfile(cand):
            return cand
    return ""


MODEL_PATH = resolve_model_path()


def make_empty_tensors() -> bytearray:
    # Head 0: 32*20*18 = 11520 B; Head 1: 16*10*18 = 2880 B -> filled with -128 (sigmoid ~= 0)
    return bytearray([0x80] * (11520 + 2880))


def set_cell(buf: bytearray, head: int, anchor: int, gx: int, gy: int,
             tx_q: int, ty_q: int, tw_q: int, th_q: int, obj_q: int, cls_q: int) -> None:
    if head == 0:
        base_off, aw, gh = 0, 32, 20
    else:
        base_off, aw, gh = 11520, 16, 10
    plane = aw * gh
    anc_off = base_off + anchor * 6 * plane
    idx = gy * aw + gx
    vals = [tx_q, ty_q, tw_q, th_q, obj_q, cls_q]
    for ch, v in enumerate(vals):
        buf[anc_off + ch * plane + idx] = v & 0xFF


def main():
    if len(sys.argv) < 3:
        print("usage: test_aid.py <cmd> <label>")
        sys.exit(2)
    cmd = shlex.split(sys.argv[1])
    label = sys.argv[2]

    with tempfile.TemporaryDirectory(prefix="ax513_aid_") as td:
        ev_sock = os.path.join(td, "events.sock")
        st_json = os.path.join(td, "ai_status.json")
        conf = os.path.join(td, "doorbell.conf")
        tensor_path = os.path.join(td, "tensors.bin")

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(ev_sock)
        srv.settimeout(0.2)

        with open(conf, "w") as f:
            f.write("ai_enabled=1\nai_threshold=55\nai_fps=2\nai_cooldown_s=10\n")

        # 1. Empty scene -> 0 detections, 0 events, real model metadata parsed accurately!
        with open(tensor_path, "wb") as f:
            f.write(make_empty_tensors())
        r = subprocess.run(
            cmd + ["--model", MODEL_PATH, "--conf", conf, "--events-sock", ev_sock,
                   "--status", st_json, "--mock-tensor", tensor_path, "--oneshot"],
            capture_output=True, text=True, timeout=15
        )
        assert r.returncode == 0, f"{label}: empty run failed rc={r.returncode} err={r.stderr}"
        st = json.load(open(st_json))
        assert st["input"] == "480x320" and st["layers"] == 54, f"{label}: bad model meta {st}"
        assert st["inferences"] == 1 and st["detections"] == 0 and st["events_emitted"] == 0

        # 2. Person in Head 0 (30x20, cell (15,10), anchor 2=(22,59), q=0 -> sig=0.5 -> cx=0.517, cy=0.525, bw=0.046, bh=0.184)
        #    PLUS overlapping lower-score duplicate in Head 0 anchor 1 -> NMS must merge to 1!
        t = make_empty_tensors()
        # Q4.3 scale=0.125: obj_q=24 (+3.0 -> sig=0.9526), cls_q=24 (+3.0 -> sig=0.9526) -> score ~= 0.907
        set_cell(t, head=0, anchor=2, gx=15, gy=10, tx_q=0, ty_q=0, tw_q=0, th_q=0, obj_q=24, cls_q=24)
        # Overlapping lower-confidence box at same location (obj_q=16 -> score ~= 0.776) -> must be suppressed by NMS!
        set_cell(t, head=0, anchor=2, gx=15, gy=9, tx_q=0, ty_q=8, tw_q=0, th_q=0, obj_q=16, cls_q=16)
        # Sub-threshold noise (obj_q=0 -> sig=0.5 -> score=0.25 < 0.55) -> must be ignored!
        set_cell(t, head=1, anchor=0, gx=2, gy=2, tx_q=0, ty_q=0, tw_q=0, th_q=0, obj_q=0, cls_q=0)
        with open(tensor_path, "wb") as f:
            f.write(t)

        r2 = subprocess.run(
            cmd + ["--model", MODEL_PATH, "--conf", conf, "--events-sock", ev_sock,
                   "--status", st_json, "--mock-tensor", tensor_path, "--oneshot"],
            capture_output=True, text=True, timeout=15
        )
        assert r2.returncode == 0, f"{label}: person run failed rc={r2.returncode} err={r2.stderr}"
        st2 = json.load(open(st_json))
        assert st2["detections"] == 1, f"{label}: expected NMS merged 1 detection, got {st2}"
        assert st2["events_emitted"] == 1
        assert 0.88 <= st2["last_score"] <= 0.93, f"{label}: unexpected score {st2['last_score']}"
        bx = st2["last_box"]
        assert 0.45 < bx[0] < bx[2] < 0.60 and 0.40 < bx[1] < bx[3] < 0.66, f"{label}: bad bbox {bx}"
        assert st2["ai_boxes"] is True and st2["active_count"] == 1 and st2["osd_draws"] >= 1, f"{label}: missing OSD/boxes: {st2}"
        assert len(st2["boxes"]) == 1 and st2["boxes"][0]["label"] == "person", f"{label}: bad boxes array: {st2}"
        ev = srv.recv(64)
        assert ev == b"person_detected", f"{label}: expected person_detected event, got {ev!r}"

        # 2b. ai_boxes=0 -> still detects person, but does not draw OSD boxes
        with open(conf, "w") as f:
            f.write("ai_enabled=1\nai_boxes=0\nai_threshold=55\nai_fps=2\nai_cooldown_s=10\n")
        r2b = subprocess.run(
            cmd + ["--model", MODEL_PATH, "--conf", conf, "--events-sock", ev_sock,
                   "--status", st_json, "--mock-tensor", tensor_path, "--oneshot"],
            capture_output=True, text=True, timeout=15
        )
        assert r2b.returncode == 0
        st2b = json.load(open(st_json))
        assert st2b["detections"] == 1 and st2b["ai_boxes"] is False and st2b["osd_draws"] == 0, f"{label}: ai_boxes=0 failed: {st2b}"
        assert srv.recv(64) == b"person_detected"

        # 3. ai_enabled=0 -> 0 inferences, 0 events
        with open(conf, "w") as f:
            f.write("ai_enabled=0\nai_threshold=55\nai_fps=2\nai_cooldown_s=10\n")
        r3 = subprocess.run(
            cmd + ["--model", MODEL_PATH, "--conf", conf, "--events-sock", ev_sock,
                   "--status", st_json, "--mock-tensor", tensor_path, "--oneshot"],
            capture_output=True, text=True, timeout=15
        )
        assert r3.returncode == 0
        st3 = json.load(open(st_json))
        assert st3["enabled"] is False and st3["inferences"] == 0 and st3["events_emitted"] == 0

        srv.close()
        print(f"PASS [{label}]: ax513-aid (570KB YOLOv5 pd_v2, Q4.3+NMS=1, boxes[]+OSD 2-bpp rasterizer, score={st2['last_score']:.3f}, ai_boxes=0, ai_enabled=0) OK")


if __name__ == "__main__":
    main()
