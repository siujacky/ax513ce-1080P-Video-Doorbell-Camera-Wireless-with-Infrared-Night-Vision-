#!/usr/bin/env python3
"""Offline verification for ax513-capture + enhanced vf-rtspd E2E RTSP video+audio + ONVIF backchannel."""
import json, os, socket, struct, subprocess, sys, tempfile, time

CAP_BIN  = sys.argv[1]
RTSP_BIN = sys.argv[2]
LABEL    = sys.argv[3]

def run_cmd(bin_str, args):
    return bin_str.split() + args

def ctl_call(sock_path, msg):
    cpath = sock_path + ".cli"
    try: os.unlink(cpath)
    except OSError: pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    s.bind(cpath)
    s.sendto(msg.encode(), sock_path)
    resp = s.recv(1024).decode()
    s.close()
    os.unlink(cpath)
    return resp

def rtsp_req(sock, text):
    sock.sendall(text.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    hdr_end = buf.index(b"\r\n\r\n") + 4
    hdrs = buf[:hdr_end].decode(errors="replace")
    clen = 0
    for ln in hdrs.splitlines():
        if ln.lower().startswith("content-length:"):
            clen = int(ln.split(":", 1)[1].strip())
    body = buf[hdr_end:]
    while len(body) < clen:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return hdrs, body[:clen].decode(errors="replace"), body[clen:]

def extract_sess(hdrs):
    for ln in hdrs.splitlines():
        if ln.lower().startswith("session:"):
            return ln.split(":", 1)[1].strip().split(";")[0]
    return ""

def read_interleaved_channels(sock, initial_buf, want_chs, timeout_s=2.0):
    buf = bytearray(initial_buf)
    seen = {}
    deadline = time.monotonic() + timeout_s
    sock.settimeout(0.3)
    while time.monotonic() < deadline and not want_chs.issubset(seen.keys()):
        while len(buf) >= 4:
            if buf[0] != 0x24:  # '$'
                idx = buf.find(b"$")
                if idx < 0:
                    buf.clear()
                    break
                del buf[:idx]
                if len(buf) < 4:
                    break
            ch = buf[1]
            plen = (buf[2] << 8) | buf[3]
            if len(buf) < 4 + plen:
                break
            pkt = bytes(buf[4:4 + plen])
            del buf[:4 + plen]
            seen[ch] = seen.get(ch, 0) + len(pkt)
        if want_chs.issubset(seen.keys()):
            break
        try:
            more = sock.recv(8192)
            if not more:
                break
            buf.extend(more)
        except socket.timeout:
            pass
    return seen

def main():
    with tempfile.TemporaryDirectory() as td:
        rundir = os.path.join(td, "vf")
        snap   = os.path.join(td, "snap.jpg")
        ctl    = os.path.join(td, "capture.sock")
        conf   = os.path.join(td, "doorbell.conf")
        stpath = os.path.join(td, "capture_status.json")
        with open(conf, "w") as f:
            f.write("night_vision_mode=manual\nir_cut=1\nir_led=0\n")
        env    = os.environ.copy()
        env["VF_RUNDIR"] = rundir

        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.bind(("127.0.0.1", 0))
        rtsp_port = ts.getsockname()[1]
        ts.close()

        cap = subprocess.Popen(
            run_cmd(CAP_BIN, [
                "--mock", "--snap", snap, "--ctl", ctl,
                "--conf", conf, "--status", stpath, "--oneshot-ms", "12000"
            ]),
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        for _ in range(50):
            if os.path.exists(ctl) and os.path.exists(os.path.join(rundir, "ring", "mic.pcmu")):
                break
            time.sleep(0.05)
        assert os.path.exists(ctl), "capture.sock not created"

        jpg = open(snap, "rb").read()
        assert jpg[:2] == b"\xff\xd8" and jpg[-2:] == b"\xff\xd9", f"bad jpeg len={len(jpg)}"

        # Split Night Vision controls + stock GPIO14(Day)/GPIO21(Night) polarity
        assert ctl_call(ctl, "ircut 0").startswith("OK")
        s_nv = json.loads(ctl_call(ctl, "status"))
        assert s_nv["ir_cut"] == 0 and s_nv["ir_led"] == 0 and s_nv["isp_bw"] == 1 and s_nv["last_ircut_pin"] == 21, f"bad ircut 0: {s_nv}"

        assert ctl_call(ctl, "irled 1").startswith("OK")
        s_nv = json.loads(ctl_call(ctl, "status"))
        assert s_nv["ir_cut"] == 0 and s_nv["ir_led"] == 1 and s_nv["night_mode"] == 1, f"bad irled 1: {s_nv}"

        assert ctl_call(ctl, "ircut 1").startswith("OK")
        s_nv = json.loads(ctl_call(ctl, "status"))
        assert s_nv["ir_cut"] == 1 and s_nv["ir_led"] == 1 and s_nv["isp_bw"] == 0 and s_nv["last_ircut_pin"] == 14, f"bad split ircut 1 + irled 1: {s_nv}"

        assert ctl_call(ctl, "irled 0").startswith("OK")
        s_nv = json.loads(ctl_call(ctl, "status"))
        assert s_nv["ir_cut"] == 1 and s_nv["ir_led"] == 0 and s_nv["night_mode"] == 0, f"bad irled 0: {s_nv}"

        # Auto Day/Night with anti-IR-reflection hysteresis
        assert ctl_call(ctl, "nvmode auto").startswith("OK")
        assert ctl_call(ctl, "luma 20").startswith("OK")
        for _ in range(30):
            s_nv = json.loads(ctl_call(ctl, "status"))
            if s_nv["ir_cut"] == 0 and s_nv["ir_led"] == 1:
                break
            time.sleep(0.05)
        assert s_nv["night_vision_mode"] == "auto" and s_nv["ir_cut"] == 0 and s_nv["ir_led"] == 1 and s_nv["isp_bw"] == 1, f"auto Day->Night failed: {s_nv}"

        assert ctl_call(ctl, "luma 160").startswith("OK")
        for _ in range(35):
            s_nv = json.loads(ctl_call(ctl, "status"))
            if s_nv["ir_cut"] == 1 and s_nv["ir_led"] == 0:
                break
            time.sleep(0.05)
        assert s_nv["ir_cut"] == 1 and s_nv["ir_led"] == 0 and s_nv["isp_bw"] == 0, f"auto Night->Day failed: {s_nv}"

        assert os.path.exists(stpath), "capture_status.json not written"
        st_disk = json.load(open(stpath))
        assert st_disk["night_vision_mode"] == "auto" and st_disk["ir_cut"] == 1 and st_disk["ir_led"] == 0, f"bad capture_status.json: {st_disk}"
        assert st_disk["watchdog_armed"] == 1 and st_disk["watchdog_timeout_s"] == 60 and st_disk["watchdog_feeds"] >= 1, f"bad watchdog in capture_status.json: {st_disk}"
        assert st_disk["mic_gain"] == 80, f"bad default mic_gain: {st_disk}"
        assert ctl_call(ctl, "micgain 72").startswith("OK")
        s_mg = json.loads(ctl_call(ctl, "status"))
        assert s_mg["mic_gain"] == 72, f"micgain ctl did not update: {s_mg}"

        assert ctl_call(ctl, "night 1").startswith("OK")
        t_ch0 = time.monotonic()
        assert ctl_call(ctl, "chime").startswith("OK")
        assert (time.monotonic() - t_ch0) < 0.25, "chime ctl blocked instead of running non-blocking!"
        assert ctl_call(ctl, "idr").startswith("OK")
        assert ctl_call(ctl, "night 0").startswith("OK")

        # Send both an 8 kHz VFTK frame (160B) AND a 16 kHz wideband VFTK frame (flags=0x05, 320B)
        talk_sock = os.path.join(rundir, "audio", "talk.sock")
        assert os.path.exists(talk_sock), "talk.sock not created"
        tk = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        hdr8 = struct.pack("<IBBBBIHH", 0x4b544656, 1, 3, 1, 1, 42, 1, 160)
        hdr16 = struct.pack("<IBBBBIHH", 0x4b544656, 1, 3, 5, 2, 43, 1, 320)
        tk.sendto(hdr8 + b"\xff" * 160, talk_sock)
        tk.sendto(hdr16 + b"\xff" * 320, talk_sock)
        tk.close()
        time.sleep(0.25)

        st = json.loads(ctl_call(ctl, "status"))
        assert st["main_frames"] >= 2 and st["view_frames"] >= 2 and st["mic_frames"] >= 5
        assert st["talk_pkts"] >= 2 and st["chimes"] >= 1 and st["gpio_writes"] >= 8, f"bad status: {st}"

        cam_conf = os.path.join(td, "camera.conf")
        with open(cam_conf, "w") as f:
            f.write("name=AX513-Doorbell\n")

        rtsp = subprocess.Popen(
            run_cmd(RTSP_BIN, ["-p", str(rtsp_port), "-c", cam_conf]),
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            # 1. Aggregated HD Video (track0) + Live PCMU Audio (track1)
            sdp = ""
            seen_av = {}
            for _ in range(30):
                try:
                    c = socket.create_connection(("127.0.0.1", rtsp_port), timeout=2.0)
                    h, body, extra = rtsp_req(
                        c,
                        f"DESCRIBE rtsp://127.0.0.1:{rtsp_port}/live/HD RTSP/1.0\r\n"
                        "CSeq: 1\r\nAccept: application/sdp\r\n\r\n"
                    )
                    if "200 OK" in h and "H264/90000" in body:
                        sdp = body
                        assert "m=audio 0 RTP/AVP 0" in sdp and "PCMU/8000" in sdp and "a=control:track1" in sdp, f"missing audio track in SDP: {sdp!r}"
                        h2, _, _ = rtsp_req(
                            c,
                            f"SETUP rtsp://127.0.0.1:{rtsp_port}/live/HD/track0 RTSP/1.0\r\n"
                            "CSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                        )
                        sess = extract_sess(h2)
                        assert sess, f"no session in track0 SETUP: {h2!r}"
                        h3, _, _ = rtsp_req(
                            c,
                            f"SETUP rtsp://127.0.0.1:{rtsp_port}/live/HD/track1 RTSP/1.0\r\n"
                            f"CSeq: 3\r\nSession: {sess}\r\nTransport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n\r\n"
                        )
                        assert "200 OK" in h3, f"track1 SETUP failed: {h3!r}"
                        h4, _, rem = rtsp_req(
                            c,
                            f"PLAY rtsp://127.0.0.1:{rtsp_port}/live/HD RTSP/1.0\r\n"
                            f"CSeq: 4\r\nSession: {sess}\r\nRange: npt=0.000-\r\n\r\n"
                        )
                        assert "200 OK" in h4, f"PLAY failed: {h4!r}"
                        seen_av = read_interleaved_channels(c, rem, {0, 2}, timeout_s=2.0)
                        c.close()
                        break
                    c.close()
                except OSError:
                    pass
                time.sleep(0.1)
            assert "H264/90000" in sdp and "sprop-parameter-sets=" in sdp, f"RTSP DESCRIBE failed: {sdp!r}"
            assert seen_av.get(0, 0) > 0 and seen_av.get(2, 0) >= 172, f"missing A/V RTP packets: {seen_av}"

            # 2. Audio-only session (how cctv-mediad /ws/audio connects to track1)
            c2 = socket.create_connection(("127.0.0.1", rtsp_port), timeout=2.0)
            h_s, _, _ = rtsp_req(
                c2,
                f"SETUP rtsp://127.0.0.1:{rtsp_port}/live/profile.0/track1 RTSP/1.0\r\n"
                "CSeq: 1\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
            )
            sess2 = extract_sess(h_s)
            assert "200 OK" in h_s and sess2, f"audio-only SETUP failed: {h_s!r}"
            h_p, _, rem2 = rtsp_req(
                c2,
                f"PLAY rtsp://127.0.0.1:{rtsp_port}/live/profile.0 RTSP/1.0\r\n"
                f"CSeq: 2\r\nSession: {sess2}\r\nRange: npt=0.000-\r\n\r\n"
            )
            assert "200 OK" in h_p, f"audio-only PLAY failed: {h_p!r}"
            seen_aonly = read_interleaved_channels(c2, rem2, {0}, timeout_s=1.5)
            c2.close()
            assert seen_aonly.get(0, 0) >= 172, f"audio-only track1 failed: {seen_aonly}"

            # 3. ONVIF 2-way backchannel (how cctv-mediad /ws/talk sends audio to speaker)
            before_talk = json.loads(ctl_call(ctl, "status"))["talk_pkts"]
            c3 = socket.create_connection(("127.0.0.1", rtsp_port), timeout=2.0)
            h_d, b_d, _ = rtsp_req(
                c3,
                f"DESCRIBE rtsp://127.0.0.1:{rtsp_port}/live/profile.0 RTSP/1.0\r\n"
                "CSeq: 1\r\nAccept: application/sdp\r\nRequire: www.onvif.org/ver20/backchannel\r\n\r\n"
            )
            assert "200 OK" in h_d and "a=sendonly" in b_d and "a=control:track2" in b_d, f"backchannel DESCRIBE failed: {h_d!r} {b_d!r}"
            h_bs, _, _ = rtsp_req(
                c3,
                f"SETUP rtsp://127.0.0.1:{rtsp_port}/live/profile.0/track2 RTSP/1.0\r\n"
                "CSeq: 2\r\nRequire: www.onvif.org/ver20/backchannel\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
            )
            sess3 = extract_sess(h_bs)
            assert "200 OK" in h_bs and sess3, f"backchannel SETUP failed: {h_bs!r}"
            h_bp, _, _ = rtsp_req(
                c3,
                f"PLAY rtsp://127.0.0.1:{rtsp_port}/live/profile.0 RTSP/1.0\r\n"
                f"CSeq: 3\r\nSession: {sess3}\r\nRequire: www.onvif.org/ver20/backchannel\r\nRange: npt=0.000-\r\n\r\n"
            )
            assert "200 OK" in h_bp, f"backchannel PLAY failed: {h_bp!r}"
            rtp_pkt = struct.pack("!BBHII", 0x80, 0x00, 1, 160, 0x12345678) + (b"\x55" * 160)
            c3.sendall(struct.pack("!BBH", 0x24, 0, len(rtp_pkt)) + rtp_pkt)
            time.sleep(0.15)
            c3.close()
            after_talk = json.loads(ctl_call(ctl, "status"))["talk_pkts"]
            assert after_talk > before_talk, f"backchannel RTP did not reach talk.sock ({before_talk} -> {after_talk})"

            print(f"  [PASS] {LABEL} ax513-capture + vf-rtspd E2E: H264({seen_av[0]}B)+PCMU({seen_av[2]}B), audio-only({seen_aonly[0]}B), ONVIF backchannel({before_talk}->{after_talk}) OK")
        finally:
            rtsp.terminate()
            rtsp.wait(timeout=5)
            cap.terminate()
            cap.wait(timeout=5)

if __name__ == "__main__":
    main()
