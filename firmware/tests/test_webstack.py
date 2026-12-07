#!/usr/bin/env python3
"""Integrated E2E test for AX513CE Local-Only Doorbell Web/ONVIF/TLS/Media stack (zero fuss-server-plugin)."""
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def http_req(url: str, method: str = "GET", data: bytes = None, headers: dict = None, ctx=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
        return resp.status, dict(resp.headers), resp.read()


def wrap_cmd(bin_dir: str, name: str, use_qemu: bool) -> list[str]:
    p = os.path.join(bin_dir, name)
    return (["qemu-arm-static", p] if use_qemu else [p])


def main():
    if len(sys.argv) < 3:
        print("usage: test_webstack.py <bin_dir> <label>")
        sys.exit(2)
    bin_dir = sys.argv[1]
    label = sys.argv[2]
    use_qemu = ("ARM" in label)

    with tempfile.TemporaryDirectory(prefix="ax513_web_") as td:
        db_conf = os.path.join(td, "doorbell.conf")
        wifi_conf = os.path.join(td, "wifi.conf")
        wifi_st = os.path.join(td, "wifi_status.json")
        notif_st = os.path.join(td, "notify_status.json")
        ai_st = os.path.join(td, "ai_status.json")
        qr_st = os.path.join(td, "qr_status.json")
        cap_st = os.path.join(td, "capture_status.json")
        ble_st = os.path.join(td, "ble_scan.json")
        ev_sock_path = os.path.join(td, "events.sock")
        cap_sock_path = os.path.join(td, "capture.sock")
        wifid_sock_path = os.path.join(td, "wifid.sock")
        wifid_pid_path = os.path.join(td, "wifid.pid")
        sig_flag_path = os.path.join(td, "got_sigusr1")
        qr_flag_path = os.path.join(td, "got_qr_trigger")
        qr_stub_bin = os.path.join(td, "fake_qrsetup.sh")
        with open(qr_stub_bin, "w") as f:
            f.write(f"#!/bin/sh\necho \"$*\" > {qr_flag_path}\n")
        os.chmod(qr_stub_bin, 0o755)
        tls_dir = os.path.join(td, "tls")
        cam_conf = os.path.join(td, "camera.conf")
        os.makedirs(tls_dir, exist_ok=True)

        with open(cam_conf, "w") as f:
            f.write("name=front-doorbell\n")
        with open(wifi_st, "w") as f:
            json.dump({"connected": True, "ip": "192.168.1.77", "battery_pct": 88, "charging": True, "rssi": -49}, f)
        with open(notif_st, "w") as f:
            json.dump({"last_event": "doorbell_ring", "last_http_status": 200, "sent_ok": 3}, f)
        with open(ai_st, "w") as f:
            json.dump({"ok": True, "enabled": True, "ai_boxes": True, "hw_ready": True,
                       "osd_hw_ready": True, "mode": "xsnn-npu-0.5tops",
                       "detections": 4, "last_score": 0.912,
                       "boxes": [{"x1": 0.2, "y1": 0.1, "x2": 0.6, "y2": 0.85, "score": 0.912, "label": "person"}]}, f)
        with open(qr_st, "w") as f:
            json.dump({"scanning": 1, "frames": 12, "width": 480, "height": 320, "decoded": 0, "last_ssid": ""}, f)
        with open(cap_st, "w") as f:
            json.dump({"night_vision_mode": "auto", "ir_cut": 1, "ir_led": 0, "isp_bw": 0, "scene_luma": 140,
                       "watchdog_armed": 1, "watchdog_timeout_s": 60, "watchdog_feeds": 42, "mic_gain": 85}, f)
        with open(ble_st, "w") as f:
            json.dump({"active": 1, "count": 1,
                       "devices": [{"mac": "aa:bb:cc:11:22:33", "rssi": -52, "name": "PorchTag", "source": "ble_scan"}]}, f)

        # Bind mock events.sock, capture.sock, and wifid.sock to capture onvifd POST /api/doorbell triggers
        ev_srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        ev_srv.bind(ev_sock_path)
        ev_srv.settimeout(2.0)
        cap_srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cap_srv.bind(cap_sock_path)
        cap_srv.settimeout(2.0)
        wifid_srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        wifid_srv.bind(wifid_sock_path)
        wifid_srv.settimeout(2.0)

        http_port = free_port()
        https_port = free_port()
        media_port = free_port()

        # 1. Verify cctv-fusslink binary is NOT built in local-only edition
        assert not os.path.exists(os.path.join(bin_dir, "cctv-fusslink")), \
            f"{label}: cctv-fusslink must not exist in local-only firmware!"

        # 2. Launch onvifd (AX513CE Local-Only Doorbell Edition)
        # Even simpler: run directly on loopback with env overrides (no root required!)
        env = os.environ.copy()
        env.update({
            "ONVIF_IFACE": "lo",
            "AX513_DOORBELL_CONF": db_conf,
            "AX513_WIFI_CONF": wifi_conf,
            "AX513_WIFI_STATUS": wifi_st,
            "AX513_NOTIFY_STATUS": notif_st,
            "AX513_AI_STATUS": ai_st,
            "AX513_QR_STATUS": qr_st,
            "AX513_CAPTURE_STATUS": cap_st,
            "AX513_BLE_SCAN": ble_st,
            "AX513_QRSETUP_BIN": qr_stub_bin,
            "AX513_EVENTS_SOCK": ev_sock_path,
            "AX513_CAPTURE_SOCK": cap_sock_path,
            "AX513_WIFID_SOCK": wifid_sock_path,
            "AX513_WIFID_PID": wifid_pid_path,
        })
        # Also start cctv-mediad on media_port (pointing to cam_conf)
        secret_path = os.path.join(td, "media.secret")
        with open(secret_path, "wb") as f:
            f.write(os.urandom(32))
        os.chmod(secret_path, 0o600)
        env["AX513_MEDIA_SECRET"] = secret_path

        procs = []
        try:
            onvif_p = subprocess.Popen(
                wrap_cmd(bin_dir, "onvifd", use_qemu) + [str(http_port)],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(onvif_p)
            wait_tcp(http_port, timeout=12.0)

            mediad_p = subprocess.Popen(
                wrap_cmd(bin_dir, "cctv-mediad", use_qemu) + [
                    "-b", "127.0.0.1", "-p", str(media_port),
                    "-c", cam_conf, "-s", secret_path
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(mediad_p)
            wait_tcp(media_port, timeout=12.0)

            # Check cctv-mediad /health
            st_c, _, body = http_req(f"http://127.0.0.1:{media_port}/health")
            assert st_c == 200 and b'"ok":true' in body, f"{label}: mediad health failed: {body}"

            # Check onvifd GET / (Web UI with Doorbell, 0.5 TOPS AI & Push panel + strict security headers)
            st_c, hdrs, html = http_req(f"http://127.0.0.1:{http_port}/")
            assert st_c == 200
            hl = {k.lower(): v for k, v in hdrs.items()}
            assert hl.get("x-frame-options") == "DENY", f"{label}: missing X-Frame-Options: {hl}"
            assert hl.get("x-content-type-options") == "nosniff", f"{label}: missing nosniff: {hl}"
            assert hl.get("referrer-policy") == "no-referrer", f"{label}: missing Referrer-Policy: {hl}"
            assert hl.get("cross-origin-resource-policy") == "same-origin", f"{label}: missing CORP: {hl}"
            assert "sha256-" in hl.get("content-security-policy", ""), f"{label}: missing SHA-256 CSP: {hl}"
            assert b"AX513CE Doorbell" in html and b"Doorbell &amp; Push" in html and b"/api/doorbell" in html, \
                f"{label}: Web UI missing Doorbell controls"
            assert b"0.5 TOPS AI Person Detection" in html and b"db_aithr" in html and b"db_aifps" in html, \
                f"{label}: Web UI missing 0.5 TOPS AI Person Detection controls"
            assert b"db_ble" in html and b"BLE Setup Mode" in html, \
                f"{label}: Web UI missing BLE Setup Mode control"
            assert b"db_qr" in html and b"QR Scan Mode" in html, \
                f"{label}: Web UI missing QR Scan Mode control"
            assert b"db_ap" in html and b"Wi-Fi AP Mode" in html, \
                f"{label}: Web UI missing Wi-Fi AP Mode control"
            assert b'id="ai_ov"' in html and b"nvq_auto" in html and b"db_ircut" in html and b"db_irled" in html, \
                f"{label}: Web UI missing AI box canvas or split Night Vision controls"
            assert b"db_wh_ring" in html and b"db_wh_pir" in html and b"db_wh_ai" in html and b"db_wh_ble" in html, \
                f"{label}: Web UI missing per-event webhook toggles"
            assert b"db_aibox" in html and b"db_ble_list" in html, \
                f"{label}: Web UI missing AI box switch or BLE scan list"
            assert b"db_led_mode" in html and b"db_led_off" in html and b"db_led_blue" in html and b"db_led_red" in html and b"db_led_purple" in html and b"db_led_breathe" in html and b"db_mic_gain" in html, \
                f"{label}: Web UI missing Front Red/Purple/Blue/Breathe LED or Mic Gain controls"
            assert b"dbg_events_sec" in html and b"dbg_qr_start" in html and b"dbg_ev_list" in html, \
                f"{label}: Web UI missing Debug Event List / QR Code Reader card"
            for banned in (b"p_fusscam", b"fuss-cam.us", b"cctv-fusslink", b"/api/fusscam", b"Fuss-Cam Cloud"):
                assert banned not in html, f"{label}: banned fuss-server-plugin token {banned!r} found in Web UI!"

            # Check GET /api/doorbell/events returns qr + history cleanly
            st_c, _, ev_b = http_req(f"http://127.0.0.1:{http_port}/api/doorbell/events")
            ev_j = json.loads(ev_b)
            assert st_c == 200 and ev_j["ok"] is True and "qr" in ev_j and "history" in ev_j, \
                f"{label}: bad GET /api/doorbell/events: {ev_j}"

            # Check GET /api/debug reports armed Watchdog from capture_status.json and XR806 RSSI
            st_c, _, dbg_b = http_req(f"http://127.0.0.1:{http_port}/api/debug")
            dbg = json.loads(dbg_b)
            assert st_c == 200 and dbg["watchdog"].startswith("armed, 60 s timeout, fed every 2 s (ax513-capture, 42 feeds)"), \
                f"{label}: bad /api/debug watchdog: {dbg}"
            assert dbg["wifi_rssi_dbm"] == -49, f"{label}: bad /api/debug XR806 RSSI: {dbg}"

            # Check GET /api/media/token returns a valid 'talk' token even with no password set, and cctv-mediad accepts /ws/talk!
            st_c, _, tok_b = http_req(f"http://127.0.0.1:{http_port}/api/media/token")
            tok_j = json.loads(tok_b)
            talk_tok = tok_j["tokens"]["talk"]
            assert st_c == 200 and talk_tok.startswith("t."), f"{label}: missing passwordless talk token: {tok_j}"
            ws_s = socket.create_connection(("127.0.0.1", media_port), timeout=5.0)
            ws_req = (
                f"GET /ws/talk HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{media_port}\r\n"
                f"Origin: http://127.0.0.1\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Protocol: cctv1, {talk_tok}\r\n\r\n"
            ).encode()
            ws_s.sendall(ws_req)
            ws_resp = ws_s.recv(2048)
            ws_s.close()
            assert b"101 Switching Protocols" in ws_resp, f"{label}: cctv-mediad refused passwordless /ws/talk: {ws_resp!r}"

            # Verify inline JS parses cleanly with node --check (if node installed)
            import shutil
            if shutil.which("node"):
                htxt = html.decode("utf-8", errors="replace")
                js_s = htxt.index("<script>") + 8
                js_e = htxt.rindex("</script>")
                js_tmp = os.path.join(td, "ui_check.js")
                with open(js_tmp, "w", encoding="utf-8") as jf:
                    jf.write(htxt[js_s:js_e])
                nr = subprocess.run(["node", "--check", js_tmp], capture_output=True, text=True)
                assert nr.returncode == 0, f"{label}: Web UI JS syntax error:\n{nr.stderr}"

            # Check GET /api/adopt/info reports AX513CE-Doorbell + accurate capabilities (no Swann PTZ/OTA/RawISP)
            st_c, _, adopt_b = http_req(f"http://127.0.0.1:{http_port}/api/adopt/info")
            adopt = json.loads(adopt_b)
            assert adopt["model"] == "AX513CE-Doorbell", f"{label}: bad model {adopt}"
            assert adopt["platform"] == "ax513ce-doorbell", f"{label}: bad platform {adopt}"
            assert adopt["firmware"] == "ax513-open v1.2", f"{label}: bad fw {adopt}"
            assert adopt["capabilities"]["ptz"] is False and adopt["capabilities"]["ota"] is False and adopt["capabilities"]["rawisp"] is False
            assert adopt["capabilities"]["doorbell"] is True and adopt["capabilities"]["npu_ai"] is True

            # Check GET /api/doorbell returns merged telemetry (Wi-Fi + notify + 0.5 TOPS AI)
            st_c, _, db_b = http_req(f"http://127.0.0.1:{http_port}/api/doorbell")
            db = json.loads(db_b)
            assert db["ok"] is True and db["wifi"]["battery_pct"] == 88 and db["notify"]["last_http_status"] == 200, \
                f"{label}: bad GET /api/doorbell: {db}"
            assert db["ai_enabled"] is True and db["ai_threshold"] == 45 and db["ai_fps"] == 2, \
                f"{label}: bad AI defaults in GET /api/doorbell: {db}"
            assert db["ai"]["mode"] == "xsnn-npu-0.5tops" and db["ai"]["detections"] == 4, \
                f"{label}: missing AI telemetry in GET /api/doorbell: {db}"
            assert db["qr"]["scanning"] == 1 and db["qr"]["frames"] == 12, \
                f"{label}: missing QR telemetry in GET /api/doorbell: {db}"
            assert db["night_vision_mode"] == "auto" and db["ir_cut"] == 1 and db["ir_led"] == 0, \
                f"{label}: bad night vision defaults in GET /api/doorbell: {db}"
            assert db["ai_boxes"] is True and len(db["ai"]["boxes"]) == 1, \
                f"{label}: missing AI boxes in GET /api/doorbell: {db}"
            assert db["capture"]["scene_luma"] == 140 and db["ble"]["count"] == 1, \
                f"{label}: missing capture/BLE telemetry in GET /api/doorbell: {db}"
            assert db["webhook_ring"] is True and db["webhook_pir"] is True and db["webhook_ai"] is True and db["webhook_ble"] is True

            # Check split Night Vision & webhook test actions dispatch exact IPC commands
            for act, sock_obj, exp in [
                ("ircut_off", cap_srv, b"ircut 0"),
                ("irled_on",  cap_srv, b"irled 1"),
                ("nv_auto",   cap_srv, b"nvmode auto"),
                ("test_pir",    ev_srv,    b"test_pir"),
                ("test_qr",     ev_srv,    b"test_qr"),
                ("events_clear",ev_srv,    b"events_clear"),
                ("test_ble",    wifid_srv, b"ble_test"),
                ("ble_clear", wifid_srv, b"ble_clear"),
                ("led_off",     wifid_srv, b"led off 1 0"),
                ("led_blue",    wifid_srv, b"led blue_solid 1 0"),
                ("led_red",     wifid_srv, b"led red_solid 1 0"),
                ("led_purple",  wifid_srv, b"led purple_solid 1 0"),
                ("led_breathe", wifid_srv, b"led breathe_3color 1 0"),
                ("led_alt",     wifid_srv, b"led red_blue_alt 1 0"),
                ("led_auto",    wifid_srv, b"led auto 1 0"),
            ]:
                st_c, _, ab = http_req(
                    f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                    data=f"action={act}".encode(), headers={"X-CCTV-Request": "1"}
                )
                assert st_c == 200 and json.loads(ab)["ok"] is True, f"{label}: action={act} failed: {ab}"
                got = sock_obj.recv(64)
                assert got == exp, f"{label}: action={act} expected {exp!r}, got {got!r}"

            # Check ai_boxes_off / ai_boxes_on persist
            st_c, _, ab = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=ai_boxes_off", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and json.loads(ab)["ai_boxes"] is False
            _, _, db_bx = http_req(f"http://127.0.0.1:{http_port}/api/doorbell")
            assert json.loads(db_bx)["ai_boxes"] is False
            http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=ai_boxes_on", headers={"X-CCTV-Request": "1"}
            )

            # Check POST /api/doorbell saves webhook + AI settings securely
            form = urllib.parse.urlencode({
                "webhook_url": "https://ha.local:8123/api/webhook/front_door",
                "webhook_token": "tok_secret_123",
                "webhook_secret": "hmac_key_456",
                "webhook_format": "json",
                "attach_jpeg": "1",
                "rf433_enabled": "1",
                "rf433_sn": "0xabcdef",
                "speaker_chime": "1",
                "always_on": "1",
                "ai_enabled": "1",
                "ai_threshold": "65",
                "ai_fps": "3",
                "ai_cooldown_s": "12",
                "front_led_mode": "custom",
                "front_led_red": "2",
                "front_led_blue": "1",
                "mic_gain": "75",
            }).encode()
            st_c, _, save_b = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST", data=form,
                headers={"X-CCTV-Request": "1", "Content-Type": "application/x-www-form-urlencoded"}
            )
            assert st_c == 200 and json.loads(save_b)["ok"] is True
            assert wifid_srv.recv(64) == b"led custom 2 1"
            assert cap_srv.recv(64) == b"micgain 75"
            # Verify persisted & secret masked in GET
            _, _, db2_b = http_req(f"http://127.0.0.1:{http_port}/api/doorbell")
            db2 = json.loads(db2_b)
            assert db2["webhook_url"] == "https://ha.local:8123/api/webhook/front_door"
            assert db2["webhook_token_set"] is True and db2["webhook_secret_set"] is True
            assert b"tok_secret_123" not in db2_b and b"hmac_key_456" not in db2_b
            assert db2["rf433_sn"] == "0xabcdef"
            assert db2["ai_enabled"] is True and db2["ai_threshold"] == 65 and db2["ai_fps"] == 3 and db2["ai_cooldown_s"] == 12, \
                f"{label}: AI settings did not persist: {db2}"
            assert db2["front_led_mode"] == "custom" and db2["front_led_red"] == 2 and db2["front_led_blue"] == 1 and db2["mic_gain"] == 75, \
                f"{label}: Front LED / Mic Gain settings did not persist: {db2}"

            # Check POST /api/wifi writes XR806 wifi.conf (mode 0600) & GET /api/config reflects wifi_ssid
            st_c, _, wsave_b = http_req(
                f"http://127.0.0.1:{http_port}/api/wifi", method="POST",
                data=urllib.parse.urlencode({"ssid": "DoorbellLAN", "password": "MySecretWiFiPass"}).encode(),
                headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and json.loads(wsave_b)["ok"] is True
            with open(wifi_conf, "r") as f:
                wtxt = f.read()
            assert "ssid=DoorbellLAN\n" in wtxt and "password=MySecretWiFiPass\n" in wtxt
            assert (os.stat(wifi_conf).st_mode & 0o777) == 0o600
            _, _, cfg_b = http_req(f"http://127.0.0.1:{http_port}/api/config")
            assert json.loads(cfg_b)["wifi_ssid"] == "DoorbellLAN", f"{label}: config missing XR806 wifi_ssid"

            # Check POST /api/config saves Video watermark / label and GET /api/config reads it back (no Swann userconfig.json)
            st_c, _, lsave_b = http_req(
                f"http://127.0.0.1:{http_port}/api/config", method="POST",
                data=urllib.parse.urlencode({"label": "Front Porch #1"}).encode(),
                headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and json.loads(lsave_b)["ok"] is True, f"{label}: label save failed: {lsave_b}"
            _, _, cfg_b2 = http_req(f"http://127.0.0.1:{http_port}/api/config")
            assert json.loads(cfg_b2)["label"] == "Front Porch #1", f"{label}: label did not persist in GET /api/config: {cfg_b2}"

            # Check Camera Status light (#led) is wired directly to XR806 Front LED
            st_c, _, _ = http_req(
                f"http://127.0.0.1:{http_port}/api/config", method="POST",
                data=b"led=0", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and wifid_srv.recv(64).startswith(b"led off ")
            _, _, cfg_l0 = http_req(f"http://127.0.0.1:{http_port}/api/config")
            assert json.loads(cfg_l0)["led"] == 0
            st_c, _, _ = http_req(
                f"http://127.0.0.1:{http_port}/api/config", method="POST",
                data=b"led=1", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and wifid_srv.recv(64).startswith(b"led auto ")
            _, _, cfg_l1 = http_req(f"http://127.0.0.1:{http_port}/api/config")
            assert json.loads(cfg_l1)["led"] == 1

            # Security checks: CSRF 403, SSRF 400, CRLF/config injection 400, disabled Swann endpoints 403, honest wifi/scan & export
            def expect_http_err(path, method="POST", data=b"", headers=None, want=403):
                try:
                    http_req(f"http://127.0.0.1:{http_port}{path}", method=method, data=data, headers=headers)
                    raise AssertionError(f"{label}: {method} {path} unexpectedly succeeded (expected HTTP {want})")
                except urllib.error.HTTPError as e:
                    assert e.code == want, f"{label}: {method} {path} returned HTTP {e.code}, expected {want}"

            expect_http_err("/api/doorbell", "POST", b"action=ring", {}, want=403)
            for bad_url in ("http://127.0.0.1:80/api/reboot", "http://localhost/x", "http://169.254.169.254/latest", "http://user@192.168.1.5/x"):
                expect_http_err("/api/doorbell", "POST", urllib.parse.urlencode({"webhook_url": bad_url}).encode(), {"X-CCTV-Request": "1"}, want=400)
            for bad_field in ({"webhook_token": "tok\r\nX-Evil: 1"}, {"webhook_secret": "sec\nca_file=/etc/passwd"}):
                expect_http_err("/api/doorbell", "POST", urllib.parse.urlencode(bad_field).encode(), {"X-CCTV-Request": "1"}, want=400)
            for swann_ep, mth, body_b in [
                ("/api/ota/upload", "POST", b"hsqs" + b"\x00" * 128),
                ("/api/ota/switch", "POST", b""),
                ("/api/ota/commit", "POST", b""),
                ("/api/rawisp", "GET", None),
                ("/api/rawisp", "POST", b"action=start"),
                ("/api/ssh", "POST", b"enabled=1"),
                ("/api/ptz", "POST", b"move=left"),
                ("/api/ptz/presets", "POST", b"action=set&token=1"),
                ("/api/ptz/calibrate", "POST", b"action=start"),
            ]:
                expect_http_err(swann_ep, mth, body_b, {"X-CCTV-Request": "1"} if mth == "POST" else {}, want=403)
            # Local-only edition: /api/fusscam must NOT exist (HTTP 404)
            expect_http_err("/api/fusscam", "GET", None, {}, want=404)
            expect_http_err("/api/fusscam", "POST", b"action=save&enabled=1", {"X-CCTV-Request": "1"}, want=404)
            expect_http_err("/api/config", "POST", b"net_mode=static&ip=192.168.1.50&mask=255.255.255.0&gw=192.168.1.1", {"X-CCTV-Request": "1"}, want=400)

            st_c, _, scan_b = http_req(f"http://127.0.0.1:{http_port}/api/wifi/scan")
            scan_j = json.loads(scan_b)
            assert st_c == 200 and scan_j["scanning"] is False and scan_j["aps"] == [] and "XR806" in scan_j.get("note", "")

            st_c, _, exp_b = http_req(f"http://127.0.0.1:{http_port}/api/export")
            assert st_c == 200 and b"[doorbell.conf]" in exp_b
            assert b"tok_secret_123" not in exp_b and b"hmac_key_456" not in exp_b, f"{label}: /api/export leaked webhook secrets!"

            # Check POST /api/doorbell action=ring & action=chime dispatch IPC datagrams
            st_c, _, _ = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=ring", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200
            ev_msg = ev_srv.recv(64)
            assert ev_msg == b"doorbell_ring", f"{label}: expected doorbell_ring, got {ev_msg!r}"

            st_c, _, _ = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=chime", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200
            cap_msg = cap_srv.recv(64)
            assert cap_msg == b"chime", f"{label}: expected chime, got {cap_msg!r}"

            # Check POST /api/doorbell action=ble_pair sends SIGUSR1 to ax513-wifid PID
            dummy_wifid = subprocess.Popen([
                sys.executable, "-c",
                "import os, signal, time; "
                f"open({wifid_pid_path!r}, 'w').write(str(os.getpid()) + '\\n'); "
                f"signal.signal(signal.SIGUSR1, lambda s, f: (open({sig_flag_path!r}, 'w').write('1'), os._exit(0))); "
                "time.sleep(10)"
            ])
            procs.append(dummy_wifid)
            for _ in range(40):
                if os.path.exists(wifid_pid_path) and os.path.getsize(wifid_pid_path) > 0:
                    break
                time.sleep(0.05)
            st_c, _, ble_b = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=ble_pair", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and json.loads(ble_b)["ok"] is True, f"{label}: ble_pair failed: {ble_b}"
            for _ in range(40):
                if os.path.exists(sig_flag_path):
                    break
                time.sleep(0.05)
            assert os.path.exists(sig_flag_path), f"{label}: action=ble_pair did not deliver SIGUSR1 to wifid PID"

            # Check POST /api/doorbell action=qr_pair launches ax513-qrsetup --force --timeout 180
            st_c, _, qr_b = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=qr_pair", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200 and json.loads(qr_b)["ok"] is True, f"{label}: qr_pair failed: {qr_b}"
            for _ in range(40):
                if os.path.exists(qr_flag_path) and os.path.getsize(qr_flag_path) > 0:
                    break
                time.sleep(0.05)
            assert os.path.exists(qr_flag_path), f"{label}: action=qr_pair did not invoke qrsetup"
            qargs = open(qr_flag_path).read()
            assert "--force" in qargs and "--timeout 180" in qargs, f"{label}: bad qr_pair args: {qargs!r}"
            # Immediate second qr_pair must be rate-limited (HTTP 429) to prevent fork storms
            expect_http_err("/api/doorbell", "POST", b"action=qr_pair", {"X-CCTV-Request": "1"}, want=429)

            # Check POST /api/doorbell action=softap: honestly refuses when stock XR806 (softap_supported=false)
            st_c, _, ap_b = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=softap", headers={"X-CCTV-Request": "1"}
            )
            ap_j = json.loads(ap_b)
            assert st_c == 200 and ap_j["ok"] is False and ap_j["softap_supported"] is False, \
                f"{label}: expected honest stock XR806 SoftAP refusal: {ap_j}"

            # Now simulate Phase-2 XR806 (softap_supported=true) -> action=softap must deliver SIGUSR2 to wifid PID!
            with open(wifi_st, "w") as f:
                json.dump({"connected": False, "softap_supported": True, "softap_active": 0, "battery_percent": 90}, f)
            sig2_flag_path = os.path.join(td, "got_sigusr2")
            dummy_wifid2 = subprocess.Popen([
                sys.executable, "-c",
                "import os, signal, time; "
                f"open({wifid_pid_path!r}, 'w').write(str(os.getpid()) + '\\n'); "
                f"signal.signal(signal.SIGUSR2, lambda s, f: (open({sig2_flag_path!r}, 'w').write('1'), os._exit(0))); "
                "time.sleep(10)"
            ])
            procs.append(dummy_wifid2)
            time.sleep(0.25)
            st_c, _, ap2_b = http_req(
                f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                data=b"action=softap", headers={"X-CCTV-Request": "1"}
            )
            ap2_j = json.loads(ap2_b)
            assert st_c == 200 and ap2_j["ok"] is True and ap2_j["softap_supported"] is True, f"{label}: phase2 softap failed: {ap2_j}"
            for _ in range(40):
                if os.path.exists(sig2_flag_path): break
                time.sleep(0.05)
            assert os.path.exists(sig2_flag_path), f"{label}: action=softap did not deliver SIGUSR2 to wifid"

            # Check ONVIF GetEventProperties + CreatePullPointSubscription + DoorbellButton DigitalInput event via POST /api/event
            sub_soap = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                b'xmlns:tev="http://www.onvif.org/ver10/events/wsdl">'
                b'<s:Body><tev:CreatePullPointSubscription/></s:Body></s:Envelope>'
            )
            st_c, _, sub_xml = http_req(
                f"http://127.0.0.1:{http_port}/onvif/events_service", method="POST", data=sub_soap,
                headers={"Content-Type": "application/soap+xml"}
            )
            assert st_c == 200 and b"sub_" in sub_xml, f"{label}: ONVIF subscribe failed: {sub_xml}"
            # Trigger doorbell digital input via POST /api/event
            st_c, _, ev_res = http_req(
                f"http://127.0.0.1:{http_port}/api/event", method="POST",
                data=b"type=doorbell&state=1", headers={"X-CCTV-Request": "1"}
            )
            assert st_c == 200, f"{label}: POST /api/event doorbell failed: {ev_res}"
            # PullMessages on sub_1
            sub_path = sub_xml.decode().split("/onvif/events_service/")[1].split("<")[0]
            pull_soap = (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                b'xmlns:tev="http://www.onvif.org/ver10/events/wsdl">'
                b'<s:Body><tev:PullMessages><tev:Timeout>PT1S</tev:Timeout>'
                b'<tev:MessageLimit>10</tev:MessageLimit></tev:PullMessages></s:Body></s:Envelope>'
            )
            st_c, _, pull_xml = http_req(
                f"http://127.0.0.1:{http_port}/onvif/events_service/{sub_path}", method="POST",
                data=pull_soap, headers={"Content-Type": "application/soap+xml"}
            )
            assert st_c == 200
            assert b"tns1:Device/Trigger/DigitalInput" in pull_xml, f"{label}: missing DigitalInput topic: {pull_xml}"
            assert b'Value="DoorbellButton"' in pull_xml, f"{label}: missing DoorbellButton InputToken: {pull_xml}"

            # 3. Launch cctv-tlsd in front of onvifd (generates ECDSA P-256 CA + SAN leaf & proxies HTTPS!)
            peer_key = os.path.join(td, "peer.key")
            with open(peer_key, "wb") as f:
                f.write(os.urandom(32))
            ca_path = os.path.join(tls_dir, "ca.crt")
            tlsd_p = subprocess.Popen(
                wrap_cmd(bin_dir, "cctv-tlsd", use_qemu) + [
                    "--listen", f"127.0.0.1:{https_port}",
                    "--http-backend", f"127.0.0.1:{http_port}",
                    "--ws-backend", f"127.0.0.1:{media_port}",
                    "--cert-dir", tls_dir,
                    "--pub-ca", ca_path,
                    "--peer-key", peer_key,
                    "--ip", "127.0.0.1",
                    "--name", "front-doorbell"
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            procs.append(tlsd_p)
            wait_tcp(https_port, timeout=20.0)

            for _ in range(60):
                if os.path.exists(ca_path) and os.path.getsize(ca_path) > 100:
                    break
                time.sleep(0.05)
            assert os.path.exists(ca_path), f"{label}: cctv-tlsd did not generate ca.crt"
            tls_ctx = ssl.create_default_context(cafile=ca_path)
            st_c, ca_hdrs, ca_body = http_req(f"https://127.0.0.1:{https_port}/ca.crt", ctx=tls_ctx)
            ca_hl = {k.lower(): v for k, v in ca_hdrs.items()}
            assert st_c == 200 and b"BEGIN CERTIFICATE" in ca_body and ca_hl.get("referrer-policy") == "no-referrer"
            st_c, _, https_db = http_req(f"https://127.0.0.1:{https_port}/api/doorbell", ctx=tls_ctx)
            assert st_c == 200 and json.loads(https_db)["model"] == "AX513CE-Doorbell", \
                f"{label}: HTTPS proxy /api/doorbell failed"
            assert json.loads(https_db).get("speak_ip_on_connect") is True, \
                f"{label}: expected speak_ip_on_connect=True by default"

            # Verify Web UI HTML exposes Speak IP toggle + Speak IP Now + Reset All & Setup Mode + System Erase All Settings
            st_h, _, ui_html = http_req(f"http://127.0.0.1:{http_port}/")
            assert st_h == 200 and b'id="wifi_speak_ip"' in ui_html and b'id="wifi_speak_now"' in ui_html and b'id="wifi_reset_setup"' in ui_html and b'id="sys_erase_all"' in ui_html, \
                f"{label}: missing Wi-Fi Spoken IP / System Erase All Settings controls in Web UI HTML"

            # Verify POST /api/doorbell action=speak_ip_off / speak_ip_now / factory_setup_reset
            st_off, _, b_off = http_req(f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                                        data=b"action=speak_ip_off",
                                        headers={"X-CCTV-Request": "1"})
            assert st_off == 200 and json.loads(b_off).get("speak_ip_on_connect") is False, f"{label}: speak_ip_off failed: {b_off}"
            st_now, _, b_now = http_req(f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                                        data=b"action=speak_ip_now",
                                        headers={"X-CCTV-Request": "1"})
            assert st_now == 200 and json.loads(b_now).get("ok") is True, f"{label}: speak_ip_now failed: {b_now}"
            st_rst, _, b_rst = http_req(f"http://127.0.0.1:{http_port}/api/doorbell", method="POST",
                                        data=b"action=factory_setup_reset",
                                        headers={"X-CCTV-Request": "1"})
            assert st_rst == 200 and json.loads(b_rst).get("ok") is True, f"{label}: factory_setup_reset failed: {b_rst}"
            w_cmds = []
            wifid_srv.setblocking(False)
            while True:
                try:
                    w_cmds.append(wifid_srv.recv(256).decode())
                except (BlockingIOError, TimeoutError):
                    break
            assert "speak_ip_cfg 0" in w_cmds and "speak_ip" in w_cmds and "factory_setup_reset" in w_cmds, \
                f"{label}: missing wifid.sock ctl cmds: {w_cmds}"

            print(f"PASS [{label}]: onvifd + cctv-mediad + cctv-tlsd (ECDSA P-256 CA) + ONVIF DoorbellButton + /api/doorbell + Spoken IP/Setup + ZERO fuss-server-plugin OK")
        finally:
            ev_srv.close()
            cap_srv.close()
            wifid_srv.close()
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()


if __name__ == "__main__":
    main()
