#!/usr/bin/env python3
"""Offline test for ax513-qrsetup: generates a real Wi-Fi QR PGM image and verifies decoding."""
import os
import shlex
import subprocess
import sys
import tempfile
import threading


def generate_qr_matrix(payload: str):
    """Generate a binary QR module matrix via Node + CamNetQR zero-dep encoder."""
    import json
    qr_js_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "third_party", "cctv-sd", "webapp", "qr_setup", "luci_camnet_qr.js"))
    js = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const fn = new Function(src + '\nreturn CamNetQR;');
const qr = fn();
const payload = process.argv[1];
const svg = qr.qrSvg(payload);
const m = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
const sz = parseInt(m[1], 10);
const mat = Array.from({length: sz}, () => new Array(sz).fill(0));
const re = /M(\d+),(\d+)h1v1h-1z/g;
let hit;
while ((hit = re.exec(svg)) !== null) {
  mat[parseInt(hit[2], 10)][parseInt(hit[1], 10)] = 1;
}
process.stdout.write(JSON.stringify(mat));
"""
    r = subprocess.run(["node", "-e", js, payload, qr_js_path], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def generate_qr_pgm(payload: str, out_path: str, scale: int = 8, invert: bool = False,
                    phone_scene: bool = False) -> None:
    """Generate a P5 grayscale PGM QR code (clean, inverted dark-mode, or backlit 640x360 phone scene)."""
    mat = generate_qr_matrix(payload)
    n = len(mat)
    if phone_scene:
        # 640x360 dark-room canvas with bright glowing phone bezel + uneven gradient (real camera stress test)
        w, h = 640, 360
        buf = bytearray(w * h)
        for y in range(h):
            for x in range(w):
                buf[y * w + x] = 28 + ((x * 20) // w)
        pw, ph = 200, 320
        px0, py0 = 180, 20
        for y in range(py0, py0 + ph):
            for x in range(px0, px0 + pw):
                grad = 225 - ((x - px0) * 30) // pw
                buf[y * w + x] = grad
        qpx = n * scale
        ox = px0 + (pw - qpx) // 2
        oy = py0 + (ph - qpx) // 2
        for r in range(n):
            for c in range(n):
                if mat[r][c]:
                    for dy in range(scale):
                        for dx in range(scale):
                            buf[(oy + r * scale + dy) * w + (ox + c * scale + dx)] = 65
    else:
        quiet = 4
        w = (n + 2 * quiet) * scale
        h = w
        bg = 20 if invert else 245
        fg = 235 if invert else 15
        buf = bytearray([bg] * (w * h))
        for r in range(n):
            for c in range(n):
                if mat[r][c]:
                    y0 = (r + quiet) * scale
                    x0 = (c + quiet) * scale
                    for dy in range(scale):
                        row_off = (y0 + dy) * w + x0
                        buf[row_off:row_off + scale] = bytes([fg] * scale)
    with open(out_path, "wb") as f:
        f.write(f"P5\n{w} {h}\n255\n".encode("ascii"))
        f.write(buf)


def main():
    if len(sys.argv) < 3:
        print("usage: test_qrsetup.py <cmd> <label>")
        sys.exit(2)
    cmd = shlex.split(sys.argv[1])
    label = sys.argv[2]

    with tempfile.TemporaryDirectory(prefix="ax513_qr_") as td:
        pgm = os.path.join(td, "wifi.pgm")
        conf = os.path.join(td, "wifi.conf")
        payload = "WIFI:T:WPA;S:DoorbellHome;P:CleanLocalPass123;;"
        generate_qr_pgm(payload, pgm)

        # 1. Valid QR decode
        r = subprocess.run(
            cmd + ["--pgm", pgm, "--wifi-conf", conf, "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r.returncode == 0, f"{label}: qr decode failed rc={r.returncode} stderr={r.stderr}"
        assert "decoded ssid=DoorbellHome" in r.stdout, f"{label}: unexpected stdout={r.stdout!r}"
        with open(conf, "r") as f:
            txt = f.read()
        assert "ssid=DoorbellHome\n" in txt, f"{label}: bad wifi.conf: {txt!r}"
        assert "password=CleanLocalPass123\n" in txt, f"{label}: bad password in wifi.conf: {txt!r}"
        mode = os.stat(conf).st_mode & 0o777
        assert mode == 0o600, f"{label}: expected mode 0600, got {oct(mode)}"

        # 2. Blank PGM -> returns non-zero without overwriting wifi.conf
        blank = os.path.join(td, "blank.pgm")
        with open(blank, "wb") as f:
            f.write(b"P5\n160 160\n255\n" + bytes([200] * (160 * 160)))
        r2 = subprocess.run(
            cmd + ["--pgm", blank, "--wifi-conf", conf + ".blank", "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r2.returncode != 0, f"{label}: blank image unexpectedly succeeded"
        assert not os.path.exists(conf + ".blank"), f"{label}: blank image created conf"

        # 3. Non-Wi-Fi QR (arbitrary URL) -> rejected safely in Wi-Fi setup mode
        url_pgm = os.path.join(td, "url.pgm")
        generate_qr_pgm("https://example.invalid/not-wifi", url_pgm)
        r3 = subprocess.run(
            cmd + ["--pgm", url_pgm, "--wifi-conf", conf + ".url", "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r3.returncode != 0, f"{label}: non-wifi QR unexpectedly accepted"
        assert not os.path.exists(conf + ".url"), f"{label}: non-wifi QR created conf"

        # 3b. --read-any mode -> decodes arbitrary URL QR, emits qr_code event, writes qr_status.json, NEVER touches wifi.conf!
        import json, socket, struct
        ev_sock = os.path.join(td, "qr_events.sock")
        ev_srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        ev_srv.bind(ev_sock)
        ev_srv.settimeout(2.0)
        qr_rd_st = os.path.join(td, "qr_reader_status.json")
        r3b = subprocess.run(
            cmd + ["--read-any", "--pgm", url_pgm, "--wifi-conf", conf + ".any",
                   "--status", qr_rd_st, "--events-sock", ev_sock, "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r3b.returncode == 0, f"{label}: --read-any failed rc={r3b.returncode} err={r3b.stderr}"
        assert "decoded qr=https://example.invalid/not-wifi" in r3b.stdout, f"{label}: bad --read-any stdout={r3b.stdout!r}"
        assert not os.path.exists(conf + ".any"), f"{label}: --read-any unexpectedly touched wifi.conf"
        qst = json.load(open(qr_rd_st))
        assert qst["mode"] == "reader" and qst["decoded"] == 1 and qst["last_text"] == "https://example.invalid/not-wifi", \
            f"{label}: bad --read-any status: {qst}"
        got_ev = ev_srv.recv(64)
        ev_srv.close()
        assert got_ev == b"qr_code", f"{label}: expected qr_code event, got {got_ev!r}"

        # 3c. Real-world phone screen scene (640x360 dark bezel + backlit screen + uneven gradient + small 3px modules)
        phone_pgm = os.path.join(td, "phone_scene.pgm")
        generate_qr_pgm("WIFI:S:PhoneTestNet;T:WPA;P:MyPass12345;;", phone_pgm, scale=3, phone_scene=True)
        r3c = subprocess.run(
            cmd + ["--read-any", "--pgm", phone_pgm, "--status", qr_rd_st, "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r3c.returncode == 0, f"{label}: backlit phone scene QR failed rc={r3c.returncode} err={r3c.stderr}"
        assert "decoded qr=WIFI:S:PhoneTestNet;T:WPA;P:MyPass12345;;" in r3c.stdout, f"{label}: bad phone scene out={r3c.stdout!r}"

        # 3d. Dark-mode inverted (white-on-black) QR code
        inv_pgm = os.path.join(td, "inverted.pgm")
        generate_qr_pgm("AX513-DARKMODE-QR-99", inv_pgm, scale=6, invert=True)
        r3d = subprocess.run(
            cmd + ["--read-any", "--pgm", inv_pgm, "--status", qr_rd_st, "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r3d.returncode == 0, f"{label}: dark-mode inverted QR failed rc={r3d.returncode} err={r3d.stderr}"
        assert "decoded qr=AX513-DARKMODE-QR-99" in r3d.stdout, f"{label}: bad inverted out={r3d.stdout!r}"

        # 3e. Small/distant QR (2px/module in 640x360 phone scene -> exercises 2x bilinear upscale pass)
        tiny_pgm = os.path.join(td, "tiny_phone.pgm")
        generate_qr_pgm("https://ax513.local/qr", tiny_pgm, scale=2, phone_scene=True)
        r3e = subprocess.run(
            cmd + ["--read-any", "--pgm", tiny_pgm, "--status", qr_rd_st, "--no-voice"],
            capture_output=True, text=True, timeout=30
        )
        assert r3e.returncode == 0, f"{label}: tiny 2px/module phone QR failed rc={r3e.returncode} err={r3e.stderr}"
        assert "decoded qr=https://ax513.local/qr" in r3e.stdout, f"{label}: bad tiny out={r3e.stdout!r}"

        # 4. --play & --boot-announce stream real VFTK PCMU frames to mock talk.sock & exit cleanly when configured
        vf_dir = os.path.join(td, "vf")
        os.makedirs(os.path.join(vf_dir, "audio"), exist_ok=True)
        talk_sock = os.path.join(vf_dir, "audio", "talk.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        srv.bind(talk_sock)
        srv.settimeout(3.0)
        vdir = os.path.join(td, "voice")
        os.makedirs(vdir, exist_ok=True)
        with open(os.path.join(vdir, "power_up.ulaw"), "wb") as f:
            f.write(b"\x55" * 320)  # 2 x 20ms frames
        qr_st = os.path.join(td, "qr_status.json")
        env = os.environ.copy()
        env["VF_RUNDIR"] = vf_dir
        r4 = subprocess.run(
            cmd + ["--boot-announce", "--wifi-conf", conf, "--voice-dir", vdir, "--status", qr_st],
            capture_output=True, text=True, env=env, timeout=15
        )
        assert r4.returncode == 0, f"{label}: --boot-announce failed rc={r4.returncode} err={r4.stderr}"
        pkts = []
        srv.setblocking(False)
        while True:
            try:
                pkts.append(srv.recv(1024))
            except BlockingIOError:
                break
        srv.close()
        # Expect 2 audio frames + 8 silence drain frames + 1 VF_TALK_F_END = 11 datagrams
        assert len(pkts) == 11, f"{label}: expected 11 VFTK datagrams, got {len(pkts)}"
        magic, ver, codec, flags, src, talker, seq, plen = struct.unpack_from("<IBBBBIHH", pkts[0], 0)
        assert magic == 0x4b544656 and codec == 3 and (flags & 1) and plen == 160
        _, _, _, end_flags, _, _, _, end_len = struct.unpack_from("<IBBBBIHH", pkts[-1], 0)
        assert (end_flags & 2) and end_len == 0

        # 5. Also verify AX16 16 kHz wideband streaming (flags & 0x04, plen == 320)
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        os.unlink(talk_sock)
        srv2.bind(talk_sock)
        ax16_file = os.path.join(vdir, "test16.ulaw")
        with open(ax16_file, "wb") as f:
            f.write(b"AX16" + b"\x55" * 640)  # 2 x 20ms @ 16 kHz
        r5 = subprocess.run(cmd + ["--play", ax16_file], capture_output=True, text=True, env=env, timeout=15)
        assert r5.returncode == 0, f"{label}: --play AX16 failed rc={r5.returncode}"
        pkts2 = []
        srv2.setblocking(False)
        while True:
            try:
                pkts2.append(srv2.recv(1024))
            except BlockingIOError:
                break
        srv2.close()
        assert len(pkts2) == 11, f"{label}: expected 11 AX16 datagrams, got {len(pkts2)}"
        m2, _, c2, f2, _, _, _, p2 = struct.unpack_from("<IBBBBIHH", pkts2[0], 0)
        assert m2 == 0x4b544656 and c2 == 3 and (f2 & 5) == 5 and p2 == 320, f"{label}: bad AX16 hdr: {f2} {p2}"
        qst = json.load(open(qr_st))
        assert qst["scanning"] == 0, f"{label}: bad qr_status after boot-announce: {qst}"

        # 6. Verify --speak-ip 192.168.1.120 streams ONE continuous AX16 VFTK sequence (twice) & rejects bad IPs
        for name, b in [("ip_prefix.ulaw", 0xB0), ("ip_repeat.ulaw", 0xB1), ("dot.ulaw", 0xCE)]:
            with open(os.path.join(vdir, name), "wb") as f:
                f.write(b"AX16" + bytes([b]) * 320)
        for d in range(10):
            with open(os.path.join(vdir, f"d{d}.ulaw"), "wb") as f:
                f.write(b"AX16" + bytes([0x10 + d]) * 320)
        srv3 = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        os.unlink(talk_sock)
        srv3.bind(talk_sock)
        srv3.settimeout(0.05)
        pkts3 = []
        stop3 = threading.Event()
        def _drain3():
            while not stop3.is_set():
                try:
                    pkts3.append(srv3.recv(1024))
                except socket.timeout:
                    pass
                except OSError:
                    break
            srv3.setblocking(False)
            while True:
                try:
                    pkts3.append(srv3.recv(1024))
                except (BlockingIOError, OSError):
                    break
        th3 = threading.Thread(target=_drain3, daemon=True)
        th3.start()
        env3 = env.copy()
        env3["AX513_VOICE_NO_PACE"] = "1"
        env3["AX513_VOICE_LOCK"] = os.path.join(td, "voice3.lock")
        r6 = subprocess.run(cmd + ["--speak-ip", "192.168.1.120", "--voice-dir", vdir],
                            capture_output=True, text=True, env=env3, timeout=15)
        stop3.set()
        th3.join(timeout=2.0)
        srv3.close()
        assert r6.returncode == 0, f"{label}: --speak-ip failed rc={r6.returncode} err={r6.stderr}"
        starts3 = [i for i, p in enumerate(pkts3) if (struct.unpack_from("<IBBBBIHH", p, 0)[3] & 1)]
        ends3   = [i for i, p in enumerate(pkts3) if (struct.unpack_from("<IBBBBIHH", p, 0)[3] & 2)]
        assert starts3 == [0] and ends3 == [len(pkts3) - 1], f"{label}: bad --speak-ip framing"
        marks3 = [p[16] for p in pkts3 if len(p) > 16 and p[16] != 0xFF]
        dig = [0x11, 0x19, 0x12, 0xCE, 0x11, 0x16, 0x18, 0xCE, 0x11, 0xCE, 0x11, 0x12, 0x10]
        assert marks3 == [0xB0] + dig + [0xB1] + dig, f"{label}: wrong --speak-ip sequence: {marks3}"
        for bad_ip in ("0.0.0.0", "999.1.2.3", "../etc", "192.168.1"):
            rb = subprocess.run(cmd + ["--speak-ip", bad_ip, "--voice-dir", vdir],
                                capture_output=True, text=True, env=env3, timeout=10)
            assert rb.returncode != 0, f"{label}: --speak-ip accepted invalid IP {bad_ip!r}"

        print(f"PASS [{label}]: ax513-qrsetup (WPA2 QR -> 0600 wifi.conf, blank/URL rejected, 8k+16k VFTK voice + continuous --speak-ip OK)")


if __name__ == "__main__":
    main()
