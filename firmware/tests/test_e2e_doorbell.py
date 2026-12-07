#!/usr/bin/env python3
"""
Full-stack integrated AX513CE Doorbell E2E pipeline test:
  ax513-capture --mock -> /run/vf/ring/{main.h264,sub.h264,snap.jpg}
                       -> vf-rtspd (live H.264 RTSP)
                       -> onvifd (AX513CE Doorbell UI + /api/doorbell + ONVIF PullPoint)
                       -> ax513-notifyd (events.sock -> capture chime/snap + ONVIF log + HTTPS TLS 1.2 webhook w/ JPEG + HMAC-SHA256)
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 12.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def make_test_cert(td: str):
    ca_key = os.path.join(td, "ca.key")
    ca_crt = os.path.join(td, "ca.crt")
    srv_key = os.path.join(td, "srv.key")
    srv_csr = os.path.join(td, "srv.csr")
    srv_crt = os.path.join(td, "srv.crt")
    ext = os.path.join(td, "ext.cnf")
    with open(ext, "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key], check=True)
    subprocess.run(["openssl", "req", "-x509", "-new", "-key", ca_key, "-sha256", "-days", "2",
                    "-subj", "/CN=AX513TestCA", "-out", ca_crt], check=True)
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key], check=True)
    subprocess.run(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=127.0.0.1", "-out", srv_csr], check=True)
    subprocess.run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_crt, "-CAkey", ca_key,
                    "-CAcreateserial", "-out", srv_crt, "-days", "2", "-sha256", "-extfile", ext],
                   check=True, stderr=subprocess.DEVNULL)
    return ca_crt, srv_crt, srv_key


def wrap(bin_dir: str, name: str, use_qemu: bool):
    p = os.path.join(bin_dir, name)
    return (["qemu-arm-static", p] if use_qemu else [p])


def main():
    if len(sys.argv) < 3:
        print("usage: test_e2e_doorbell.py <bin_dir> <label>")
        sys.exit(2)
    bin_dir, label = sys.argv[1], sys.argv[2]
    use_qemu = ("ARM" in label)

    with tempfile.TemporaryDirectory(prefix="ax513_e2e_") as td:
        ca_crt, srv_crt, srv_key = make_test_cert(td)
        received = []
        ev_got = threading.Event()

        class HookHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                received.append((self.path, dict(self.headers), body))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"received":true}')
                ev_got.set()

            def log_message(self, *args):
                pass

        hook_port = free_port()
        httpd = http.server.HTTPServer(("127.0.0.1", hook_port), HookHandler)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(srv_crt, srv_key)
        httpd.socket = sctx.wrap_socket(httpd.socket, server_side=True)
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()

        snap_path = os.path.join(td, "snap.jpg")
        ctl_sock = os.path.join(td, "capture.sock")
        ev_sock = os.path.join(td, "events.sock")
        onvif_log = os.path.join(td, "onvif_events.log")
        db_conf = os.path.join(td, "doorbell.conf")
        notif_st = os.path.join(td, "notify_status.json")
        ai_st = os.path.join(td, "ai_status.json")
        cam_conf = os.path.join(td, "camera.conf")
        with open(cam_conf, "w") as f:
            f.write("name=front-door\n")

        secret = "e2e_hmac_secret_789"
        token = "e2e_bearer_token_456"
        with open(db_conf, "w") as f:
            f.write(
                f"device_name=front-door\n"
                f"webhook_url=https://127.0.0.1:{hook_port}/api/webhook/doorbell\n"
                f"webhook_token={token}\n"
                f"webhook_secret={secret}\n"
                f"webhook_format=json\n"
                f"ca_file={ca_crt}\n"
                f"attach_jpeg=1\n"
                f"rf433_enabled=1\n"
                f"rf433_sn=0x445566\n"
                f"speaker_chime=1\n"
                f"ring_cooldown_s=1\n"
                f"ai_enabled=1\n"
                f"ai_threshold=55\n"
                f"ai_fps=2\n"
                f"ai_cooldown_s=1\n"
            )

        http_port = free_port()
        rtsp_port = free_port()
        vf_rundir = os.path.join(td, "vf")
        base_env = os.environ.copy()
        base_env["VF_RUNDIR"] = vf_rundir
        procs = []
        try:
            # 1. Start ax513-capture --mock (generates live H.264 ring + real JFIF snap.jpg)
            cap_p = subprocess.Popen(
                wrap(bin_dir, "ax513-capture", use_qemu) + ["--mock", "--snap", snap_path, "--ctl", ctl_sock],
                env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(cap_p)
            for _ in range(80):
                if os.path.exists(snap_path) and os.path.getsize(snap_path) > 100 and os.path.exists(os.path.join(vf_rundir, "ring", "main.h264")):
                    break
                time.sleep(0.05)
            assert os.path.exists(snap_path), f"{label}: capture did not produce snap.jpg"

            # 2. Start vf-rtspd reading VF_RUNDIR/ring
            rtsp_p = subprocess.Popen(
                wrap(bin_dir, "vf-rtspd", use_qemu) + ["-p", str(rtsp_port), "-c", cam_conf],
                env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(rtsp_p)
            wait_tcp(rtsp_port)

            # 3. Start ax513-notifyd (--mock-hw --allow-loopback for localhost test rig)
            not_p = subprocess.Popen(
                wrap(bin_dir, "ax513-notifyd", use_qemu) + [
                    "--conf", db_conf, "--events-sock", ev_sock, "--capture-sock", ctl_sock,
                    "--snap", snap_path, "--onvif-log", onvif_log, "--status", notif_st,
                    "--mock-hw", "--allow-loopback"
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(not_p)
            for _ in range(60):
                if os.path.exists(ev_sock):
                    break
                time.sleep(0.05)
            assert (os.stat(ctl_sock).st_mode & 0o777) == 0o600, "capture.sock not 0600"
            assert (os.stat(ev_sock).st_mode & 0o777) == 0o600, "events.sock not 0600"

            # 4. Start onvifd wired to same doorbell.conf, events.sock, capture.sock
            env = os.environ.copy()
            env.update({
                "ONVIF_IFACE": "lo",
                "AX513_DOORBELL_CONF": db_conf,
                "AX513_EVENTS_SOCK": ev_sock,
                "AX513_CAPTURE_SOCK": ctl_sock,
                "AX513_NOTIFY_STATUS": notif_st,
                "AX513_AI_STATUS": ai_st,
                "AX513_SNAP_RING": os.path.join(vf_rundir, "ring", "snap.jpg"),
            })
            onv_p = subprocess.Popen(
                wrap(bin_dir, "onvifd", use_qemu) + [str(http_port)],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(onv_p)
            wait_tcp(http_port)

            # 5. Trigger doorbell ring through onvifd Web UI REST API -> ax513-notifyd -> HTTPS webhook w/ live JPEG!
            req = urllib.request.Request(
                f"http://127.0.0.1:{http_port}/api/doorbell",
                data=b"action=ring", method="POST",
                headers={"X-CCTV-Request": "1"}
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200

            assert ev_got.wait(timeout=8.0), f"{label}: webhook did not receive ring push!"
            path, hdrs, body = received[0]
            assert path == "/api/webhook/doorbell"
            assert hdrs.get("Authorization") == f"Bearer {token}"
            want_sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            assert hdrs.get("X-Doorbell-Signature") == want_sig, f"{label}: bad HMAC signature"
            j = json.loads(body)
            assert j["event"] == "doorbell_ring" and j["snapshot_bytes"] > 100
            jpg = base64.b64decode(j["snapshot_b64"])
            assert jpg[:2] == b"\xff\xd8" and jpg[-2:] == b"\xff\xd9", f"{label}: snapshot not valid JPEG"

            # Verify ONVIF event log emitted DoorbellRing
            with open(onvif_log, "r") as f:
                olog = f.read()
            assert "EVENT - DoorbellRing" in olog, f"{label}: ONVIF log missing DoorbellRing: {olog!r}"

            # Verify GET /api/snapshot.jpg on onvifd serves live JFIF JPEG from ax513-capture's VFR1 ring!
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/snapshot.jpg", timeout=5) as sresp:
                assert sresp.status == 200
                vfr_jpg = sresp.read()
                assert len(vfr_jpg) > 100 and vfr_jpg[:2] == b"\xff\xd8" and vfr_jpg[-2:] == b"\xff\xd9", \
                    f"{label}: /api/snapshot.jpg VFR1 ring returned invalid JPEG ({len(vfr_jpg)} B)"

            # Verify live RTSP DESCRIBE returns 200 OK + H264 SDP
            with socket.create_connection(("127.0.0.1", rtsp_port), timeout=5) as s:
                s.sendall(f"DESCRIBE rtsp://127.0.0.1:{rtsp_port}/live/HD RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n".encode())
                r = s.recv(4096)
                assert b"200 OK" in r and b"H264/90000" in r, f"{label}: bad RTSP DESCRIBE: {r!r}"

            # 6. Full-stack 0.5 TOPS AI Person Detection E2E:
            #    ax513-aid (real 570KB YOLOv5 model + person tensor) -> events.sock -> ax513-notifyd
            #    -> verified TLS 1.2 HTTPS webhook (event=person_detected + live JPEG + HMAC) + ONVIF HumanDetection + onvifd /api/doorbell!
            ev_got.clear()
            tensor_path = os.path.join(td, "person_tensor.bin")
            tbuf = bytearray([0x80] * (11520 + 2880))
            plane0 = 32 * 20
            anc2 = 2 * 6 * plane0
            idx0 = 10 * 32 + 15
            for ch, val in enumerate([0, 0, 0, 0, 24, 24]):
                tbuf[anc2 + ch * plane0 + idx0] = val & 0xFF
            with open(tensor_path, "wb") as f:
                f.write(tbuf)

            model_path = os.environ.get("AX513_AI_MODEL", "")
            if not model_path or not os.path.isfile(model_path):
                for cand in [
                    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "extracted", "system", "net_model_yolo_model_480x320_pd_v2.bin")),
                    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "extracted", "system", "net_model_yolo_model_480x320_pd_v2.bin")),
                ]:
                    if os.path.isfile(cand):
                        model_path = cand
                        break
            ai_r = subprocess.run(
                wrap(bin_dir, "ax513-aid", use_qemu) + [
                    "--model", model_path,
                    "--conf", db_conf, "--events-sock", ev_sock, "--status", ai_st,
                    "--mock-tensor", tensor_path, "--oneshot"
                ],
                capture_output=True, text=True, timeout=15
            )
            assert ai_r.returncode == 0, f"{label}: ax513-aid E2E failed: rc={ai_r.returncode} err={ai_r.stderr}"
            assert ev_got.wait(timeout=8.0), f"{label}: webhook did not receive AI person_detected push!"
            path2, hdrs2, body2 = received[-1]
            assert path2 == "/api/webhook/doorbell"
            assert hdrs2.get("Authorization") == f"Bearer {token}"
            want_sig2 = "sha256=" + hmac.new(secret.encode(), body2, hashlib.sha256).hexdigest()
            assert hdrs2.get("X-Doorbell-Signature") == want_sig2, f"{label}: bad AI HMAC signature"
            j2 = json.loads(body2)
            assert j2["event"] == "person_detected" and j2["snapshot_bytes"] > 100, f"{label}: bad AI webhook payload {j2}"
            jpg2 = base64.b64decode(j2["snapshot_b64"])
            assert jpg2[:2] == b"\xff\xd8" and jpg2[-2:] == b"\xff\xd9", f"{label}: AI snapshot not valid JPEG"

            with open(onvif_log, "r") as f:
                olog2 = f.read()
            assert olog2.count("EVENT - HumanDetection") >= 2, f"{label}: ONVIF log missing AI HumanDetection: {olog2!r}"

            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/doorbell", timeout=5) as dresp:
                dj = json.loads(dresp.read())
                assert dj["ai"]["detections"] == 1 and dj["ai"]["events_emitted"] == 1 and dj["ai"]["last_score"] >= 0.88, \
                    f"{label}: /api/doorbell missing live ax513-aid telemetry: {dj}"

            print(f"PASS [{label}]: Full Doorbell Ring + 0.5 TOPS AI Person Detection E2E (onvifd + ax513-aid + ax513-notifyd + TLS 1.2 + HMAC + live capture JPEG + ONVIF + vf-rtspd HD) OK")
        finally:
            httpd.shutdown()
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()


if __name__ == "__main__":
    main()
