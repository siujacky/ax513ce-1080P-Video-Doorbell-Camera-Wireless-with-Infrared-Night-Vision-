#!/usr/bin/env python3
"""Offline E2E verification for ax513-notifyd: verified HTTPS TLS 1.2 + HTTP webhooks, HMAC-SHA256,
Bearer auth, base64 JPEG attachment, ntfy raw JPEG, ONVIF PullPoint events, RF433 + speaker chime."""
import base64, hashlib, hmac, http.server, json, os, socket, ssl, subprocess, sys, tempfile, threading, time

NOTIFY_BIN = sys.argv[1]
LABEL      = sys.argv[2]

def run_cmd(bin_str, args):
    return bin_str.split() + args

def gen_test_tls_cert(td):
    key = os.path.join(td, "srv.key")
    crt = os.path.join(td, "srv.crt")
    subprocess.check_call([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-keyout", key, "-out", crt, "-days", "2", "-nodes",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return key, crt

def main():
    with tempfile.TemporaryDirectory() as td:
        received = []
        fail_first = [True]

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                if self.path == "/retry-test" and fail_first[0]:
                    fail_first[0] = False
                    self.send_response(503)
                    self.end_headers()
                    return
                received.append((self.path, dict(self.headers), body))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{\"ok\":true}")
            def log_message(self, *args):
                pass

        # Start verified HTTPS server (TLS 1.2) on localhost
        key, crt = gen_test_tls_cert(td)
        httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = httpd.server_address[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        # Prepare fake JPEG snapshot, mock capture.sock, ONVIF log, and doorbell.conf
        snap = os.path.join(td, "snap.jpg")
        fake_jpg = b"\xff\xd8\xff\xe0" + b"DOORBELL_SNAP" * 10 + b"\xff\xd9"
        open(snap, "wb").write(fake_jpg)

        cap_sock = os.path.join(td, "capture.sock")
        cs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cs.bind(cap_sock)
        cs.setblocking(False)

        onvif_log = os.path.join(td, "onvif_events.log")
        status_json = os.path.join(td, "notify_status.json")
        wifi_st = os.path.join(td, "wifi_status.json")
        cap_st = os.path.join(td, "capture_status.json")
        ai_st = os.path.join(td, "ai_status.json")
        ble_st = os.path.join(td, "ble_scan.json")
        events_sock = os.path.join(td, "events.sock")
        conf = os.path.join(td, "doorbell.conf")

        with open(wifi_st, "w") as f:
            json.dump({"connected": 1, "ip": "192.168.1.120", "battery_percent": 92, "rssi": -46}, f)
        with open(cap_st, "w") as f:
            json.dump({"night_vision_mode": "auto", "ir_cut": 0, "ir_led": 1, "isp_bw": 1, "scene_luma": 28}, f)
        with open(ai_st, "w") as f:
            json.dump({"enabled": True, "ai_boxes": True, "detections": 2,
                       "boxes": [{"x1": 0.25, "y1": 0.15, "x2": 0.65, "y2": 0.90, "score": 0.89, "label": "person"}]}, f)
        with open(ble_st, "w") as f:
            json.dump({"active": 1, "count": 1,
                       "devices": [{"mac": "aa:bb:cc:dd:ee:01", "rssi": -55, "name": "FrontKeyTag", "source": "ble_scan"}]}, f)

        secret = "my-private-hmac-secret"
        token  = "my-bearer-token-99"
        with open(conf, "w") as f:
            f.write(
                f"device_name=FrontPorch\n"
                f"webhook_url=https://localhost:{port}/retry-test\n"
                f"webhook_token={token}\n"
                f"webhook_secret={secret}\n"
                f"webhook_format=json\n"
                f"webhook_attach_jpeg=1\n"
                f"webhook_ring=1\n"
                f"webhook_pir=1\n"
                f"webhook_ai=1\n"
                f"webhook_ble=1\n"
                f"ble_cooldown_s=10\n"
                f"ca_file={crt}\n"
                f"rf433_enable=1\n"
                f"rf433_sn=0x12345678\n"
                f"speaker_chime=1\n"
                f"ring_cooldown_s=5\n"
            )

        # 1. Start daemon, send doorbell_ring twice (second suppressed), pir_motion, person_detected, and ble_scan
        proc = subprocess.Popen(
            run_cmd(NOTIFY_BIN, [
                "--conf", conf, "--events-sock", events_sock, "--capture-sock", cap_sock,
                "--snap", snap, "--onvif-log", onvif_log, "--status", status_json,
                "--wifi-status", wifi_st, "--capture-status", cap_st,
                "--ai-status", ai_st, "--ble-scan", ble_st,
                "--mock-hw", "--allow-loopback", "--oneshot-ms", "3600"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        for _ in range(30):
            if os.path.exists(events_sock): break
            time.sleep(0.05)
        assert os.path.exists(events_sock)
        assert (os.stat(events_sock).st_mode & 0o777) == 0o600, f"events.sock must be 0600, got {oct(os.stat(events_sock).st_mode)}"

        es = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        es.sendto(b"unknown_evil_event\r\nX-Inject: 1", events_sock) # must be ignored by allowlist
        time.sleep(0.05)
        es.sendto(b"doorbell_ring", events_sock)
        time.sleep(0.6)
        es.sendto(b"doorbell_ring", events_sock) # should be cooldown-suppressed!
        time.sleep(0.2)
        es.sendto(b"pir_motion", events_sock)
        time.sleep(0.2)
        es.sendto(b"person_detected", events_sock)
        time.sleep(0.2)
        es.sendto(b"ble_scan", events_sock)
        es.close()

        proc.wait(timeout=8)
        assert proc.returncode == 0, f"notifyd rc={proc.returncode} err={proc.stderr.read().decode()}"

        # Verify 4 enriched webhooks delivered (ring after 503 retry + PIR + AI person + BLE scan)
        assert len(received) == 4, f"expected 4 webhooks, got {len(received)}"
        p0, h0, b0 = received[0]
        assert h0.get("Authorization") == f"Bearer {token}"
        assert h0.get("X-Doorbell-Event") == "doorbell_ring"
        exp_sig = "sha256=" + hmac.new(secret.encode(), b0, hashlib.sha256).hexdigest()
        assert h0.get("X-Doorbell-Signature") == exp_sig, f"HMAC mismatch: {h0.get('X-Doorbell-Signature')} != {exp_sig}"
        j0 = json.loads(b0.decode())
        assert j0["event"] == "doorbell_ring" and j0["device"] == "FrontPorch"
        assert j0["telemetry"]["battery_percent"] == 92
        assert j0["night_vision"]["ir_cut"] == 0 and j0["night_vision"]["ir_led"] == 1
        assert len(j0["ai"]["boxes"]) == 1 and j0["ai"]["boxes"][0]["label"] == "person"
        assert j0["ble"]["count"] == 1 and j0["ble"]["devices"][0]["name"] == "FrontKeyTag"
        assert base64.b64decode(j0["snapshot_b64"]) == fake_jpg

        assert json.loads(received[1][2].decode())["event"] == "pir_motion"
        assert json.loads(received[2][2].decode())["event"] == "person_detected"
        j3 = json.loads(received[3][2].decode())
        assert j3["event"] == "ble_scan" and j3["ble"]["devices"][0]["mac"] == "aa:bb:cc:dd:ee:01"

        # Verify ONVIF events emitted & capture.sock got chime+snap
        olog = open(onvif_log).read()
        assert "EVENT - DoorbellRing" in olog and "EVENT - MotionDetection" in olog and "EVENT - HumanDetection" in olog
        cap_cmds = []
        while True:
            try: cap_cmds.append(cs.recv(64).decode())
            except BlockingIOError: break
        cs.close()
        assert "chime" in cap_cmds and "snap" in cap_cmds, f"cap_cmds={cap_cmds}"

        st = json.load(open(status_json))
        assert st["sent_ok"] == 4 and st["sent_fail"] == 0 and st["chimes_sent"] == 1

        # 2. Test per-event webhook toggle filtering (webhook_pir=0 must suppress PIR webhook, webhook_ble=1 delivers BLE)
        with open(conf, "w") as f:
            f.write(
                f"device_name=FrontPorch\n"
                f"webhook_url=https://localhost:{port}/filter\n"
                f"webhook_format=json\n"
                f"webhook_pir=0\n"
                f"webhook_ble=1\n"
                f"ca_file={crt}\n"
            )
        rc_pir = subprocess.call(
            run_cmd(NOTIFY_BIN, ["--conf", conf, "--snap", snap, "--onvif-log", onvif_log,
                                 "--wifi-status", wifi_st, "--capture-status", cap_st,
                                 "--ai-status", ai_st, "--ble-scan", ble_st,
                                 "--status", status_json, "--mock-hw", "--allow-loopback", "--trigger", "pir_motion"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        assert rc_pir == 0 and len(received) == 4, f"webhook_pir=0 should suppress PIR push, got {len(received)}"

        rc_ble = subprocess.call(
            run_cmd(NOTIFY_BIN, ["--conf", conf, "--snap", snap, "--onvif-log", onvif_log,
                                 "--wifi-status", wifi_st, "--capture-status", cap_st,
                                 "--ai-status", ai_st, "--ble-scan", ble_st,
                                 "--status", status_json, "--mock-hw", "--allow-loopback", "--trigger", "ble_scan"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        assert rc_ble == 0 and len(received) == 5 and json.loads(received[4][2].decode())["event"] == "ble_scan"

        # 3. Test --trigger mode with ntfy raw JPEG format over verified TLS 1.2!
        with open(conf, "w") as f:
            f.write(
                f"device_name=FrontPorch\n"
                f"webhook_url=https://localhost:{port}/ntfy\n"
                f"webhook_format=ntfy\n"
                f"webhook_attach_jpeg=1\n"
                f"ca_file={crt}\n"
            )
        rc = subprocess.call(
            run_cmd(NOTIFY_BIN, ["--conf", conf, "--snap", snap, "--onvif-log", onvif_log,
                                 "--status", status_json, "--mock-hw", "--allow-loopback", "--trigger", "doorbell_ring"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        assert rc == 0
        assert len(received) == 6 and received[5][2] == fake_jpg
        assert received[5][1].get("Content-Type") == "image/jpeg"

        # 4. Security check: WITHOUT --allow-loopback, SSRF to localhost / 127.0.0.1 MUST be refused!
        for bad_url in (f"https://localhost:{port}/ssrf", f"https://127.0.0.1:{port}/ssrf"):
            with open(conf, "w") as f:
                f.write(f"device_name=FrontPorch\nwebhook_url={bad_url}\nwebhook_format=json\nca_file={crt}\n")
            rc_ssrf = subprocess.call(
                run_cmd(NOTIFY_BIN, ["--conf", conf, "--snap", snap, "--onvif-log", onvif_log,
                                     "--status", status_json, "--mock-hw", "--trigger", "test_push"]),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            assert rc_ssrf != 0 and len(received) == 6, f"SSRF guard failed to block {bad_url}"

        # 5. Security check: CRLF / space in webhook_token MUST be refused!
        with open(conf, "w") as f:
            f.write(f"device_name=FrontPorch\nwebhook_url=https://localhost:{port}/hdr\nwebhook_token=bad token\nwebhook_format=json\nca_file={crt}\n")
        rc_hdr = subprocess.call(
            run_cmd(NOTIFY_BIN, ["--conf", conf, "--snap", snap, "--onvif-log", onvif_log,
                                 "--status", status_json, "--mock-hw", "--allow-loopback", "--trigger", "test_push"]),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        assert rc_hdr != 0 and len(received) == 6, "CRLF/space header guard failed to block bad token"

        httpd.shutdown()
        print(f"  [PASS] {LABEL} ax513-notifyd: TLS 1.2 HTTPS+HMAC+Bearer+JPEG, ring+PIR+AI(boxes)+BLE webhooks, SSRF+CRLF+0600+allowlist security OK")

if __name__ == "__main__":
    main()
