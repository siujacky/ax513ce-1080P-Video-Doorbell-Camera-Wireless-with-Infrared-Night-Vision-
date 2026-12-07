#!/usr/bin/env python3
"""Offline E2E tests for ax513-wifid (mock /dev/eonet) and ax513-usbd (mock /dev/usb_s_gadget & MTD)."""
import hashlib, json, os, pty, select, shutil, socket, struct, subprocess, sys, tempfile, time, zlib

WIFID_BIN = sys.argv[1]
USBD_BIN  = sys.argv[2]
LABEL     = sys.argv[3]

def run_cmd(bin_str, args):
    return bin_str.split() + args

def test_wifid():
    with tempfile.TemporaryDirectory() as td:
        master, slave = pty.openpty()
        # Put pty into raw mode so binary packets aren't mangled by termios CR/LF translation
        import termios, tty
        tty.setraw(master)
        tty.setraw(slave)
        slave_path = os.ttyname(slave)

        wifi_conf = os.path.join(td, "wifi.conf")
        with open(wifi_conf, "w") as f:
            f.write("ssid=MyHomeWiFi\npassword=SuperSecret123\n")
        db_conf = os.path.join(td, "doorbell.conf")
        with open(db_conf, "w") as f:
            f.write("pir_enabled=1\npir_sensitivity=2\nble_scan_enable=1\n")
        status_json = os.path.join(td, "status.json")
        ble_scan_json = os.path.join(td, "ble_scan.json")
        ctl_sock = os.path.join(td, "wifid.sock")
        resolv = os.path.join(td, "resolv.conf")
        events_log = os.path.join(td, "events.log")
        events_sock = os.path.join(td, "events.sock")

        es = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        es.bind(events_sock)
        es.setblocking(False)

        proc = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", slave_path, "--wifi-conf", wifi_conf, "--doorbell-conf", db_conf,
                "--status", status_json, "--ble-scan", ble_scan_json, "--ctl", ctl_sock,
                "--resolv", resolv, "--events-sock", events_sock, "--events-log", events_log,
                "--dry-net", "--oneshot-ms", "3000"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        # Read startup packets sent by ax513-wifid (HOST_READY 0x19, PIR_LEVEL 0x05, CAPS 0x46, WIFI_CONNECT 0x04, LED_CTRL 0x13, TELEMETRY 0x07)
        rx = b""
        deadline = time.time() + 1.5
        while time.time() < deadline and len(rx) < 8 + 9 + 8 + (8 + 96) + 9 + 10 + 8:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                rx += os.read(master, 4096)

        # Parse TX frames from ax513-wifid
        tx_msgs = []
        off = 0
        while off + 8 <= len(rx):
            mtype, mlen = struct.unpack_from("<II", rx, off)
            if off + 8 + mlen > len(rx):
                break
            tx_msgs.append((mtype, rx[off+8:off+8+mlen]))
            off += 8 + mlen

        mtypes = [m[0] for m in tx_msgs]
        assert 0x19 in mtypes, f"missing HOST_READY (0x19): {mtypes}"
        assert 0x05 in mtypes, f"missing PIR_LEVEL (0x05): {mtypes}"
        pir_p = [p for t, p in tx_msgs if t == 0x05][0]
        assert pir_p == bytes([2]), f"bad boot PIR_LEVEL payload: {pir_p.hex()}"
        assert 0x13 in mtypes, f"missing LED_CTRL (0x13): {mtypes}"
        led_p = [p for t, p in tx_msgs if t == 0x13][0]
        assert led_p == bytes([2, 1]), f"bad boot auto LED_CTRL payload (expected active-low offline slow-red [2,1]): {led_p.hex()}"
        assert 0x04 in mtypes, f"missing WIFI_CONNECT (0x04): {mtypes}"
        assert 0x07 in mtypes, f"missing TELEMETRY poll (0x07): {mtypes}"
        wc = [p for t, p in tx_msgs if t == 0x04][0]
        assert len(wc) == 96
        assert wc[:32].rstrip(b"\x00") == b"MyHomeWiFi"
        assert wc[32:96].rstrip(b"\x00") == b"SuperSecret123"

        # Inject XR806 NET_DATA (0x14), TELEMETRY (0x07), KEEPALIVE_REQ (0x1C), RING (0x15), PIR (0x20), BLE_SCAN_RESULT (0x41)
        netinfo = struct.pack(
            "<B4B4B4B4B4B4B4B6BB",
            1,                       # wlan_mode
            192, 168, 10, 55,        # ip
            255, 255, 255, 0,        # netmask
            192, 168, 10, 1,         # gateway
            192, 168, 10, 1,         # dns0
            1, 1, 1, 1,              # dns1
            0, 0, 0, 0,              # dns2
            0, 0, 0, 0,              # dns3
            0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33, # mac
            1                        # connect_state=1
        )
        assert len(netinfo) == 36
        os.write(master, struct.pack("<II", 0x14, len(netinfo)) + netinfo)
        time.sleep(0.08)

        telem = bytes([1, 87, 256 - 48]) + bytes(30) + bytes([1]) # charging=1, 87%, rssi=-48, whiteLight=1
        os.write(master, struct.pack("<II", 0x07, len(telem)) + telem)
        time.sleep(0.08)

        os.write(master, struct.pack("<II", 0x1C, 0)) # keepalive ping -> expect 0x1D ACK
        time.sleep(0.08)

        os.write(master, struct.pack("<II", 0x15, 0)) # doorbell RING / wake (ciapp @0x27e30)
        time.sleep(0.08)
        os.write(master, struct.pack("<II", 0x20, 0)) # PIR motion
        time.sleep(0.08)

        # Inject Phase-2 BLE_SCAN_RESULT (0x41, 64 bytes matching ax513_eonet_ble_scan_result_t)
        ble_res = struct.pack(
            "<6sBbBbHH16s32s2s",
            bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            0, -54, 1, -59, 100, 7,
            bytes.fromhex("e2c56db5dffb48d2b060d0f5a71096e0"),
            b"FrontKeyTag".ljust(32, b"\x00"),
            b"\x00\x00"
        )
        assert len(ble_res) == 64
        os.write(master, struct.pack("<II", 0x41, len(ble_res)) + ble_res)
        time.sleep(0.1)

        # Send wifid.sock control commands: ble_test, pir 1 3, and front LED modes
        cs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cs.sendto(b"ble_test", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"pir 1 3", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"led off", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"led red_solid", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"led purple_solid", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"led blue_blink_fast", ctl_sock)
        time.sleep(0.05)
        cs.sendto(b"led breathe_3color", ctl_sock)
        time.sleep(0.25)
        cs.sendto(b"led custom 2 1", ctl_sock)
        cs.close()
        time.sleep(0.2)

        # Verify keepalive ACK (0x1D), active-low auto-connected blue_solid ([1,0]), PIR_LEVEL (0x05 [3]), and LED_CTRL (0x13) transitions
        ack_rx = b""
        t_end = time.time() + 0.6
        while time.time() < t_end:
            r, _, _ = select.select([master], [], [], 0.05)
            if r:
                ack_rx += os.read(master, 4096)
        assert struct.pack("<II", 0x1D, 0) in ack_rx, f"missing KEEPALIVE_ACK 0x1D in {ack_rx.hex()}"
        assert struct.pack("<IIB", 0x05, 1, 3) in ack_rx, f"missing updated PIR_LEVEL (0x05 -> 3) in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 1, 0) in ack_rx, f"missing active-low auto-connected LED_CTRL solid blue [1,0] in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 1, 1) in ack_rx, f"missing active-low LED_CTRL off [1,1] in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 0, 1) in ack_rx, f"missing active-low LED_CTRL red_solid [0,1] in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 0, 0) in ack_rx, f"missing active-low LED_CTRL purple_solid [0,0] in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 1, 3) in ack_rx, f"missing active-low LED_CTRL blue_blink_fast [1,3] in {ack_rx.hex()}"
        assert struct.pack("<IIBB", 0x13, 2, 2, 1) in ack_rx, f"missing LED_CTRL custom [2,1] in {ack_rx.hex()}"

        proc.wait(timeout=5)
        os.close(master); os.close(slave)
        assert proc.returncode == 0, f"wifid rc={proc.returncode} stderr={proc.stderr.read().decode()}"

        # Verify status JSON, ble_scan.json, resolv.conf, and event bus delivery
        st = json.load(open(status_json))
        assert st["connected"] == 1 and st["ip"] == "192.168.10.55"
        assert st["mac"] == "aa:bb:cc:11:22:33"
        assert st["battery_charging"] == 1 and st["battery_percent"] == 87 and st["rssi"] == -48
        assert st["white_light"] == 1
        assert st["pir_enabled"] == 1 and st["pir_sensitivity"] == 3 and st["ble_device_count"] == 2, f"bad wifid st: {st}"
        assert st["front_led_mode"] == "custom" and st["front_led_red"] == 2 and st["front_led_blue"] == 1 and st["led_pwm_supported"] is False, f"bad LED st: {st}"

        bs = json.load(open(ble_scan_json))
        assert bs["count"] == 2, f"bad ble_scan.json: {bs}"
        addrs = {d["addr"]: d for d in bs["devices"]}
        assert "11:22:33:44:55:66" in addrs and addrs["11:22:33:44:55:66"]["name"] == "FrontKeyTag"
        assert addrs["11:22:33:44:55:66"]["major"] == 100 and addrs["11:22:33:44:55:66"]["minor"] == 7
        assert "AA:BB:CC:DD:EE:01" in addrs and addrs["AA:BB:CC:DD:EE:01"]["source"] == "test"

        rc_txt = open(resolv).read()
        assert "nameserver 192.168.10.1" in rc_txt and "nameserver 1.1.1.1" in rc_txt

        got_ev = []
        while True:
            try:
                got_ev.append(es.recv(256).decode())
            except BlockingIOError:
                break
        es.close()
        assert "doorbell_ring" in got_ev and "pir_motion" in got_ev and "ble_scan" in got_ev, f"events={got_ev}"
        print(f"  [PASS] {LABEL} ax513-wifid: XR806 PIR_LEVEL(0x05), LED_CTRL(0x13), connect, netinfo, telemetry, keepalive, BLE scan(0x41)+ble_test, ring+PIR+ble events")

def test_wifid_ble_setup():
    import signal, tty
    with tempfile.TemporaryDirectory() as td:
        master, slave = pty.openpty()
        tty.setraw(master); tty.setraw(slave)
        slave_path = os.ttyname(slave)

        wifi_conf   = os.path.join(td, "wifi.conf")  # intentionally missing -> triggers auto BLE setup!
        status_json = os.path.join(td, "status.json")
        ble_scan_json = os.path.join(td, "ble_scan.json")
        resolv      = os.path.join(td, "resolv.conf")
        events_log  = os.path.join(td, "events.log")
        events_sock = os.path.join(td, "events.sock")

        proc = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", slave_path, "--wifi-conf", wifi_conf, "--status", status_json,
                "--ble-scan", ble_scan_json,
                "--resolv", resolv, "--events-sock", events_sock, "--events-log", events_log,
                "--dry-net", "--oneshot-ms", "2800"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        def drain_msgs(wait_s):
            rx = b""
            end = time.time() + wait_s
            while time.time() < end:
                r, _, _ = select.select([master], [], [], 0.05)
                if r:
                    rx += os.read(master, 4096)
            msgs, off = [], 0
            while off + 8 <= len(rx):
                mt, ml = struct.unpack_from("<II", rx, off)
                if off + 8 + ml > len(rx): break
                msgs.append((mt, rx[off+8:off+8+ml]))
                off += 8 + ml
            return msgs

        # 1. Startup with no wifi.conf -> must send BLE_MODE(0x03, 0x01)
        m1 = drain_msgs(0.5)
        assert any(t == 0x03 and p == b"\x01" for t, p in m1), f"missing auto BLE_MODE ON: {m1}"

        # 1b. Inject XR806 link notice ("ble_connec"), diagnostic PING, and stock 0x81 0x01 UDID on 0x1A
        os.write(master, struct.pack("<II", 0x1A, 10) + b"ble_connec")
        time.sleep(0.05)
        os.write(master, struct.pack("<II", 0x1A, 4) + b"PING")
        mp = drain_msgs(0.3)
        assert any(t == 0x1E and b"PONG" in p for t, p in mp), f"BLE PING did not reply PONG: {mp}"
        os.write(master, struct.pack("<II", 0x1A, 2) + b"\x81\x01")
        mu = drain_msgs(0.3)
        assert any(t == 0x1E and b"AX513CE-Doorbell" in p for t, p in mu), f"BLE 0x81 0x01 did not reply info: {mu}"

        # 2. Inject BLE GATT RX (0x1A) split into 20-byte MTU chunks with quotes, escaped backslash, AND trailing space!
        ble_payload = b'WIFI:T:WPA;S:Lab"Net\\\\1 ;P:SecretPass 9;;'
        for off in range(0, len(ble_payload), 20):
            chunk = ble_payload[off:off+20]
            os.write(master, struct.pack("<II", 0x1A, len(chunk)) + chunk)
            time.sleep(0.06)
        m2 = drain_msgs(0.5)
        wc_list = [p for t, p in m2 if t == 0x04]
        assert wc_list, f"BLE setup did not send WIFI_CONNECT (0x04): {m2}"
        assert wc_list[0][:32].rstrip(b"\x00") == b'Lab"Net\\1 '
        assert wc_list[0][32:96].rstrip(b"\x00") == b"SecretPass 9"
        assert any(t == 0x1E for t, _ in m2), f"BLE setup did not send BLE_TX (0x1E) status: {m2}"
        assert (os.stat(wifi_conf).st_mode & 0o777) == 0o600
        wtxt = open(wifi_conf).read()
        assert 'ssid=Lab"Net\\1 \n' in wtxt and "password=SecretPass 9\n" in wtxt, f"bad wifi.conf: {wtxt!r}"

        # 3. Inject XR806 NET_DATA (0x14) connected -> must disable BLE (0x03, 0x00) & write valid escaped JSON
        netinfo = struct.pack(
            "<B4B4B4B4B4B4B4B6BB",
            1, 192, 168, 50, 88, 255, 255, 255, 0, 192, 168, 50, 1,
            192, 168, 50, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xf0, 0xb3, 0xd0, 0x2f, 0xa9, 0x14, 1
        )
        os.write(master, struct.pack("<II", 0x14, len(netinfo)) + netinfo)
        m3 = drain_msgs(0.4)
        assert any(t == 0x03 and p == b"\x00" for t, p in m3), f"missing BLE_MODE OFF after connect: {m3}"
        st = json.load(open(status_json))
        assert st["connected"] == 1 and st["ble_pairing"] == 0
        assert st["ssid"] == 'Lab"Net\\1 ', f"JSON escape/trailing space broken: {st}"
        assert st["mac"] == "f0:b3:d0:2f:a9:14"
        assert st["ble_name"] == "EKDBTR-f0b3d02fa914", f"bad ble_name: {st}"
        assert st["softap_supported"] is False
        assert st["tx_packets"] >= 5, f"tx_packets not counted: {st}"
        bs = json.load(open(ble_scan_json))
        assert bs["count"] >= 1 and any(d["source"] == "gatt_client" for d in bs["devices"]), f"missing gatt_client in ble_scan: {bs}"

        # 4. Send SIGUSR1 to re-enable BLE pairing -> must send BLE_MODE(0x03, 0x01)
        proc.send_signal(signal.SIGUSR1)
        m4 = drain_msgs(0.4)
        assert any(t == 0x03 and p == b"\x01" for t, p in m4), f"SIGUSR1 did not toggle BLE ON: {m4}"

        proc.wait(timeout=5)
        os.close(master); os.close(slave)
        assert proc.returncode == 0, f"wifid BLE rc={proc.returncode} err={proc.stderr.read().decode()}"
        print(f"  [PASS] {LABEL} ax513-wifid BLE setup: auto-BLE, PING/0x81-01, 20B-MTU chunked WIFI:+escaping, 0x1E TX, connect->BLE off, SIGUSR1")

def test_wifid_phase2_softap():
    import signal, tty
    with tempfile.TemporaryDirectory() as td:
        master, slave = pty.openpty()
        tty.setraw(master); tty.setraw(slave)
        slave_path = os.ttyname(slave)

        wifi_conf   = os.path.join(td, "wifi.conf")  # unconfigured
        status_json = os.path.join(td, "status.json")
        resolv      = os.path.join(td, "resolv.conf")
        events_log  = os.path.join(td, "events.log")
        events_sock = os.path.join(td, "events.sock")

        proc = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", slave_path, "--wifi-conf", wifi_conf, "--status", status_json,
                "--resolv", resolv, "--events-sock", events_sock, "--events-log", events_log,
                "--dry-net", "--oneshot-ms", "2200"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        def drain_msgs(wait_s):
            rx = b""
            end = time.time() + wait_s
            while time.time() < end:
                r, _, _ = select.select([master], [], [], 0.05)
                if r: rx += os.read(master, 4096)
            msgs, off = [], 0
            while off + 8 <= len(rx):
                mt, ml = struct.unpack_from("<II", rx, off)
                if off + 8 + ml > len(rx): break
                msgs.append((mt, rx[off+8:off+8+ml]))
                off += 8 + ml
            return msgs

        # 1. Startup must send CAPABILITIES query (0x46)
        m1 = drain_msgs(0.4)
        assert any(t == 0x46 for t, _ in m1), f"missing CAPABILITIES (0x46) probe: {m1}"

        # 2. Inject NET_DATA (MAC only, disconnected) + Phase-2 CAPABILITIES reply (XR806_CAP_SOFTAP)
        netinfo = struct.pack(
            "<B4B4B4B4B4B4B4B6BB",
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0xf0, 0xb3, 0xd0, 0x2f, 0xa9, 0x14, 0
        )
        os.write(master, struct.pack("<II", 0x14, len(netinfo)) + netinfo)
        time.sleep(0.05)
        caps = struct.pack("<IHHII", 0x36303858, 2, 0, 0x1F, 0x00020000)
        os.write(master, struct.pack("<II", 0x46, len(caps)) + caps)

        # Unconfigured ax513-wifid must auto-send SOFTAP_CFG (0x44) with AX513-Setup-A914!
        m2 = drain_msgs(0.4)
        ap_cfgs = [p for t, p in m2 if t == 0x44]
        assert ap_cfgs and len(ap_cfgs[0]) == 112, f"missing auto SOFTAP_CFG (0x44): {m2}"
        assert ap_cfgs[0][0] == 1 and ap_cfgs[0][4:8] == bytes([192, 168, 4, 1])
        assert ap_cfgs[0][20:52].rstrip(b"\x00") == b"AX513-Setup-A914"

        # 3. Inject SOFTAP_STATUS (0x45) active -> JSON must report softap_supported=True, softap_active=1, ip=192.168.4.1
        ap_st = struct.pack("<BBBB4B4B32s", 1, 6, 1, 0, 192, 168, 4, 1, 255, 255, 255, 0, b"AX513-Setup-A914")
        os.write(master, struct.pack("<II", 0x45, len(ap_st)) + ap_st)
        time.sleep(0.2)
        st = json.load(open(status_json))
        assert st["softap_supported"] is True and st["softap_active"] == 1 and st["led_pwm_supported"] is True
        assert st["softap_ssid"] == "AX513-Setup-A914" and st["ip"] == "192.168.4.1" and st["softap_clients"] == 1

        # 4. SIGUSR2 toggles SoftAP OFF (0x44 enable=0)
        proc.send_signal(signal.SIGUSR2)
        m3 = drain_msgs(0.4)
        ap_offs = [p for t, p in m3 if t == 0x44 and p[0] == 0]
        assert ap_offs, f"SIGUSR2 did not toggle SoftAP OFF: {m3}"

        proc.wait(timeout=5)
        os.close(master); os.close(slave)
        assert proc.returncode == 0
        print(f"  [PASS] {LABEL} ax513-wifid Phase-2 SoftAP: 0x46 caps -> auto 0x44 AX513-Setup-A914 -> 0x45 192.168.4.1 -> SIGUSR2 off")

def usb_send(fd, cmd, seq, payload=b""):
    crc = zlib.crc32(payload) & 0xffffffff if payload else 0
    hdr = struct.pack("<IBBHII", 0x31555841, cmd, 0, seq, len(payload), crc)
    os.write(fd, hdr + payload)

def usb_recv(fd, timeout=3.0):
    buf = b""
    deadline = time.time() + timeout
    while len(buf) < 16 and time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r: buf += os.read(fd, 16 - len(buf))
    assert len(buf) == 16, f"short usb hdr: {len(buf)}"
    magic, cmd, flags, seq, plen, crc = struct.unpack("<IBBHII", buf)
    assert magic == 0x31555841
    pay = b""
    while len(pay) < plen and time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r: pay += os.read(fd, plen - len(pay))
    assert len(pay) == plen
    if plen:
        assert (zlib.crc32(pay) & 0xffffffff) == crc
    return cmd, seq, pay

def test_usbd():
    with tempfile.TemporaryDirectory() as td:
        master, slave = pty.openpty()
        import tty
        tty.setraw(master); tty.setraw(slave)
        slave_path = os.ttyname(slave)

        mtd_dir = os.path.join(td, "mtd")
        os.makedirs(mtd_dir)
        # Create mock mtd0, mtd2, mtd4 files
        for idx in (0, 2, 4):
            with open(os.path.join(mtd_dir, f"mtd{idx}"), "wb") as f:
                f.write(b"\xff" * 65536)
        stage = os.path.join(td, "stage.sqsh")
        push_dst = os.path.join(td, "pushed.txt")

        proc = subprocess.Popen(
            run_cmd(USBD_BIN, [
                "--dev", slave_path, "--mtd-dir", mtd_dir, "--stage", stage,
                "--mock-mtd", "--oneshot"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        time.sleep(0.15)

        # 1. PING
        usb_send(master, 0x01, 1)
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x80 and seq == 1 and b"PONG ax513-open v1.2" in pay, f"bad PING: {pay!r}"

        # 2. INFO
        usb_send(master, 0x02, 2)
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x80 and json.loads(pay)["soc"] == "AX513CE" and json.loads(pay)["firmware"] == "ax513-open v1.2"

        # 3. EXEC
        usb_send(master, 0x03, 3, b"echo hello_ax513_usb")
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x80 and b"hello_ax513_usb" in pay

        # 4. PUSH + PULL roundtrip (12,345 B to exercise >4000B USB gadget URB chunking!)
        sample = (b"clean-doorbell-config=1\n" * 515)[:12345]
        usb_send(master, 0x05, 4, f"{len(sample)} {push_dst}".encode())
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x06, 5, sample)
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x07, 6)
        assert usb_recv(master)[0] == 0x80
        assert open(push_dst, "rb").read() == sample

        usb_send(master, 0x04, 7, push_dst.encode())
        pulled = b""
        chunks = 0
        while True:
            cmd, seq, pay = usb_recv(master)
            if cmd == 0x82:
                assert len(pay) <= 4000, f"PULL chunk exceeded 4000B URB limit: {len(pay)}"
                pulled += pay
                chunks += 1
            else:
                assert cmd == 0x80
                break
        assert pulled == sample and chunks >= 4, f"bad chunked pull: len={len(pulled)} chunks={chunks}"

        # 5. SAFETY: Refuse flashing mtd0 (bootloader!)
        fake_sq = b"hsqs" + os.urandom(8192)
        fake_sha = hashlib.sha256(fake_sq).hexdigest()
        usb_send(master, 0x10, 8, f"0 {len(fake_sq)} {fake_sha}".encode())
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x81 and b"refused" in pay, f"expected refusal for mtd0: {cmd} {pay}"

        # 6. SAFETY: Refuse bad SquashFS magic on mtd4
        bad_img = b"NOPE" + os.urandom(8192)
        bad_sha = hashlib.sha256(bad_img).hexdigest()
        usb_send(master, 0x10, 9, f"4 {len(bad_img)} {bad_sha}".encode())
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x11, 10, bad_img)
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x12, 11)
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x81 and b"SquashFS" in pay

        # 7. VALID FLASH to mtd4 with SHA-256 read-back verify
        usb_send(master, 0x10, 12, f"4 {len(fake_sq)} {fake_sha}".encode())
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x11, 13, fake_sq[:4096])
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x11, 14, fake_sq[4096:])
        assert usb_recv(master)[0] == 0x80
        usb_send(master, 0x12, 15)
        cmd, seq, pay = usb_recv(master)
        assert cmd == 0x80 and b"sha256 verified" in pay, f"flash commit failed: {cmd} {pay}"
        assert open(os.path.join(mtd_dir, "mtd4"), "rb").read(len(fake_sq)) == fake_sq
        assert open(os.path.join(mtd_dir, "mtd0"), "rb").read(16) == b"\xff" * 16

        os.close(master); os.close(slave)
        proc.wait(timeout=5)

        # 8. SAFETY: Without --mock-mtd, real-hardware mtd4 must be refused (vendor DTB 0xA30000 overlap bug)
        m2, s2 = pty.openpty()
        tty.setraw(m2); tty.setraw(s2)
        p2 = subprocess.Popen(
            run_cmd(USBD_BIN, ["--dev", os.ttyname(s2), "--mtd-dir", mtd_dir, "--stage", stage, "--oneshot"]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        time.sleep(0.15)
        usb_send(m2, 0x10, 1, f"4 {len(fake_sq)} {fake_sha}".encode())
        cmd, seq, pay = usb_recv(m2)
        assert cmd == 0x81 and b"0xA30000" in pay, f"expected mtd4 DTB-overlap refusal: {cmd} {pay}"
        os.close(m2); os.close(s2)
        p2.wait(timeout=5)
        print(f"  [PASS] {LABEL} ax513-usbd: v1.1 PING/INFO/EXEC/PUSH/4000B-PULL, mtd0+mtd4-overlap+bad-magic refused, mock-mtd4 SHA-256 verified")

def test_wifid_setup_button_reset_and_spoken_ip():
    """Verify: (1) 60s offline warning (no auto setup when wifi.conf exists), (2) speak IP twice on connect
    until disabled via Web Admin, (3) 10s doorbell button hold clears all settings & enters Setup Mode + QR."""
    import tty
    with tempfile.TemporaryDirectory() as td:
        master, slave = pty.openpty()
        tty.setraw(master); tty.setraw(slave)
        slave_path = os.ttyname(slave)

        persist_dir = os.path.join(td, "persist")
        tls_dir = os.path.join(persist_dir, "tls")
        os.makedirs(tls_dir, exist_ok=True)
        wifi_conf = os.path.join(persist_dir, "wifi.conf")
        db_conf = os.path.join(persist_dir, "doorbell.conf")
        cam_conf = os.path.join(persist_dir, "camera.conf")
        secret_file = os.path.join(persist_dir, "old_custom_secret.conf")
        with open(wifi_conf, "w") as f:
            f.write("ssid=OldRouter\npassword=OldPassword123\n")
        with open(db_conf, "w") as f:
            f.write("webhook_url=https://old.example/hook\nspeak_ip_on_connect=1\n")
        with open(cam_conf, "w") as f:
            f.write("name=old-custom-name\nadmin_pass=SecretHash\n")
        with open(secret_file, "w") as f:
            f.write("stale=1\n")
        with open(os.path.join(tls_dir, "old.crt"), "w") as f:
            f.write("OLD_CERT\n")

        vf_dir = os.path.join(td, "vf")
        os.makedirs(os.path.join(vf_dir, "audio"), exist_ok=True)
        talk_sock = os.path.join(vf_dir, "audio", "talk.sock")
        tsrv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        tsrv.bind(talk_sock)
        tsrv.setblocking(False)

        vdir = os.path.join(td, "voice")
        os.makedirs(vdir, exist_ok=True)
        # Create minimal distinct 1-frame AX16 clips so we can verify exact spoken sequence!
        def mk_clip(name, fill_byte, frames=1):
            with open(os.path.join(vdir, name), "wb") as f:
                f.write(b"AX16" + bytes([fill_byte]) * (320 * frames))
        mk_clip("no_wifi_setup.ulaw", 0xA1, 1)
        mk_clip("setup_mode.ulaw",    0xA2, 1)
        mk_clip("ip_prefix.ulaw",     0xB0, 1)
        mk_clip("ip_repeat.ulaw",     0xB1, 1)
        mk_clip("ip_addr.ulaw",       0xB2, 1)
        mk_clip("dot.ulaw",           0xCE, 1)
        for d in range(10):
            mk_clip(f"d{d}.ulaw", 0x10 + d, 1)

        # Mock qrsetup binary that logs its argv to a file when spawned in --setup-mode
        qr_log = os.path.join(td, "qr_spawn.log")
        mock_qr = os.path.join(td, "mock_qrsetup.sh")
        with open(mock_qr, "w") as f:
            f.write(f"#!/bin/sh\necho \"$@\" >> \"{qr_log}\"\n")
        os.chmod(mock_qr, 0o755)

        status_json = os.path.join(td, "status.json")
        ble_scan_json = os.path.join(td, "ble_scan.json")
        ctl_sock = os.path.join(td, "wifid.sock")
        resolv = os.path.join(td, "resolv.conf")
        events_log = os.path.join(td, "events.log")
        events_sock = os.path.join(td, "events.sock")

        env = os.environ.copy()
        env["VF_RUNDIR"] = vf_dir
        env["AX513_VOICE_NO_PACE"] = "1"
        env["AX513_VOICE_LOCK"] = os.path.join(td, "voice.lock")
        env["AX513_QRSETUP_PID"] = os.path.join(td, "qrsetup.pid")
        env["AX513_QR_STATUS"] = os.path.join(td, "qr_status.json")

        def drain_talk(wait_s=0.35):
            pkts = []
            end = time.time() + wait_s
            while time.time() < end:
                r, _, _ = select.select([tsrv], [], [], 0.03)
                if r:
                    pkts.append(tsrv.recv(1024))
            return pkts

        def drain_eonet(wait_s=0.25):
            rx = b""
            end = time.time() + wait_s
            while time.time() < end:
                r, _, _ = select.select([master], [], [], 0.03)
                if r:
                    rx += os.read(master, 4096)
            msgs, off = [], 0
            while off + 8 <= len(rx):
                mt, ml = struct.unpack_from("<II", rx, off)
                if off + 8 + ml > len(rx): break
                msgs.append((mt, rx[off+8:off+8+ml]))
                off += 8 + ml
            return msgs

        proc = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", slave_path, "--wifi-conf", wifi_conf, "--doorbell-conf", db_conf,
                "--persist-dir", persist_dir, "--status", status_json, "--ble-scan", ble_scan_json,
                "--ctl", ctl_sock, "--resolv", resolv, "--events-sock", events_sock, "--events-log", events_log,
                "--voice-dir", vdir, "--qrsetup-bin", mock_qr,
                "--offline-warn-s", "1", "--button-hold-ms", "350",
                "--dry-net", "--oneshot-ms", "4500"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
        )
        try:
            # 1. Wait >1s offline with saved wifi.conf -> must NOT auto-enter setup mode, MUST play no_wifi_setup.ulaw (0xA1)!
            time.sleep(1.3)
            p_warn = drain_talk(0.35)
            assert p_warn, f"{LABEL}: expected no_wifi_setup.ulaw after offline_warn_s"
            assert any(p[16] == 0xA1 for p in p_warn if len(p) > 16), f"{LABEL}: expected 0xA1 no_wifi_setup payload"
            st1 = json.load(open(status_json))
            assert st1["setup_mode"] == 0, f"{LABEL}: saved wifi.conf offline must NOT auto-enter setup mode: {st1}"
            assert not os.path.exists(qr_log), f"{LABEL}: qrsetup must NOT launch when wifi.conf exists and no 10s hold"

            # 2. Connect with IP 192.168.1.120 -> must speak IP TWICE in ONE continuous VFTK stream (F_START once, F_END once)!
            ni_on = struct.pack(
                "<B4B4B4B4B4B4B4B6BB",
                1, 192, 168, 1, 120, 255, 255, 255, 0, 192, 168, 1, 1,
                192, 168, 1, 1, 0,0,0,0, 0,0,0,0, 0,0,0,0,
                0xf0, 0xb3, 0xd0, 0x2f, 0xa9, 0x14, 1
            )
            os.write(master, struct.pack("<II", 0x14, len(ni_on)) + ni_on)
            p_ip = drain_talk(0.6)
            assert len(p_ip) > 30, f"{LABEL}: expected full spoken IP VFTK stream, got {len(p_ip)} pkts"
            starts = [i for i, p in enumerate(p_ip) if (struct.unpack_from("<IBBBBIHH", p, 0)[3] & 1)]
            ends   = [i for i, p in enumerate(p_ip) if (struct.unpack_from("<IBBBBIHH", p, 0)[3] & 2)]
            assert starts == [0] and ends == [len(p_ip) - 1], f"{LABEL}: spoken IP must be ONE click-free stream (starts={starts} ends={ends})"
            # Verify exact non-silence clip bytes: [ip_prefix, 1,9,2,.,1,6,8,.,1,.,1,2,0, ip_repeat, 1,9,2,.,1,6,8,.,1,.,1,2,0]
            marks = [p[16] for p in p_ip if len(p) > 16 and p[16] != 0xFF]
            dig_seq = [0x11, 0x19, 0x12, 0xCE, 0x11, 0x16, 0x18, 0xCE, 0x11, 0xCE, 0x11, 0x12, 0x10]
            assert marks == [0xB0] + dig_seq + [0xB1] + dig_seq, f"{LABEL}: wrong spoken IP clip order: {[hex(x) for x in marks]}"

            # 3. Disable spoken IP via wifid.sock -> disconnect + reconnect must stay SILENT!
            cs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            cs.sendto(b"speak_ip_cfg 0", ctl_sock)
            time.sleep(0.1)
            ni_off = struct.pack("<B4B4B4B4B4B4B4B6BB", 1, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0xf0,0xb3,0xd0,0x2f,0xa9,0x14, 0)
            os.write(master, struct.pack("<II", 0x14, len(ni_off)) + ni_off)
            time.sleep(0.1)
            os.write(master, struct.pack("<II", 0x14, len(ni_on)) + ni_on)
            p_silent = drain_talk(0.35)
            assert len(p_silent) == 0, f"{LABEL}: expected silent reconnect when speak_ip_on_connect=0, got {len(p_silent)} pkts"

            # 3b. On-demand "speak_ip" still speaks IP twice (with ip_addr 0xB2 prefix)
            cs.sendto(b"speak_ip", ctl_sock)
            p_od = drain_talk(0.5)
            marks_od = [p[16] for p in p_od if len(p) > 16 and p[16] != 0xFF]
            assert marks_od == [0xB2] + dig_seq + [0xB1] + dig_seq, f"{LABEL}: bad on-demand speak_ip: {[hex(x) for x in marks_od]}"
            cs.close()

            # 4. Simulate 10-second doorbell button hold (5 continuous 0x15 ring frames spanning >= 350ms)
            _ = drain_eonet(0.05)
            for _ in range(6):
                os.write(master, struct.pack("<IIB", 0x15, 1, 3))
                time.sleep(0.08)
            m_rst = drain_eonet(0.45)
            p_rst = drain_talk(0.45)
            assert not any(t in (0x06, 0x22) for t, _ in m_rst), f"{LABEL}: setup reset MUST NOT send 0x06(POWER_OFF) or 0x22(REBOOT_SOC): {m_rst}"
            assert any(t == 0x03 and p == b"\x01" for t, p in m_rst), f"{LABEL}: button hold reset missing BLE_MODE ON: {m_rst}"
            assert any(p[16] == 0xA2 for p in p_rst if len(p) > 16), f"{LABEL}: button hold reset missing setup_mode.ulaw (0xA2)"

            # Verify ALL old settings were cleared & defaults restored with speak_ip_on_connect=1!
            assert not os.path.exists(wifi_conf), f"{LABEL}: wifi.conf was not cleared on 10s hold"
            assert not os.path.exists(secret_file), f"{LABEL}: old_custom_secret.conf was not cleared"
            assert not os.path.exists(os.path.join(tls_dir, "old.crt")), f"{LABEL}: old TLS cert was not cleared"
            assert "old.example" not in open(db_conf).read() and "speak_ip_on_connect=1" in open(db_conf).read()
            assert "old-custom-name" not in open(cam_conf).read() and "name=ax513-doorbell" in open(cam_conf).read()
            assert os.path.exists(qr_log) and "--setup-mode" in open(qr_log).read(), f"{LABEL}: qrsetup --setup-mode not launched"
            st2 = json.load(open(status_json))
            assert st2["setup_mode"] == 1 and st2["setup_reason"] == "button_hold_10s" and st2["speak_ip_on_connect"] == 1, f"bad post-reset st: {st2}"
        finally:
            tsrv.close()
            os.close(master); os.close(slave)
            proc.wait(timeout=6)
        assert proc.returncode == 0, f"{LABEL}: wifid rc={proc.returncode} err={proc.stderr.read().decode()}"
        print(f"  [PASS] {LABEL} ax513-wifid: 60s no-Wi-Fi warn, click-free twice-spoken IPv4, Web-Admin disable + on-demand speak, 10s button hold full clear + Setup Mode QR OK")

def test_wifid_startup_button_setup():
    """Verify doorbell button pressed during startup (via 0x03 byte 110=3 OR 0x15 in startup window) enters Setup Mode & clears old settings, while post-startup press rings normally."""
    import tty
    def _run_case(mode):
        with tempfile.TemporaryDirectory() as td:
            master, slave = pty.openpty()
            tty.setraw(master); tty.setraw(slave)
            slave_path = os.ttyname(slave)

            persist_dir = os.path.join(td, "persist")
            os.makedirs(persist_dir, exist_ok=True)
            wifi_conf   = os.path.join(persist_dir, "wifi.conf")
            db_conf     = os.path.join(persist_dir, "doorbell.conf")
            cam_conf    = os.path.join(persist_dir, "camera.conf")
            status_json = os.path.join(td, "status.json")
            ble_scan_json = os.path.join(td, "ble_scan.json")
            ctl_sock    = os.path.join(td, "wifid.sock")
            resolv      = os.path.join(td, "resolv.conf")
            events_log  = os.path.join(td, "events.log")
            events_sock = os.path.join(td, "events.sock")
            vdir        = os.path.join(td, "voice")
            vf_dir      = os.path.join(td, "vf")
            os.makedirs(vdir, exist_ok=True)
            os.makedirs(os.path.join(vf_dir, "audio"), exist_ok=True)
            open(os.path.join(vdir, "setup_mode.ulaw"), "wb").write(b"AX16" + bytes([0xA2]) * 320)

            open(wifi_conf, "w").write("ssid=OldNet\npassword=OldPass123\n")
            open(db_conf, "w").write("webhook_url=https://old.example/hook\nspeak_ip_on_connect=0\n")
            open(cam_conf, "w").write("name=custom-old\n")

            qr_log = os.path.join(td, "qr_called.txt")
            fake_qr = os.path.join(td, "fake_qr.sh")
            open(fake_qr, "w").write(f"#!/bin/sh\necho \"$@\" >> {qr_log}\n")
            os.chmod(fake_qr, 0o755)

            es = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            es.bind(events_sock)
            es.setblocking(False)
            tsrv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            tsrv.bind(os.path.join(vf_dir, "audio", "talk.sock"))
            tsrv.setblocking(False)

            env = os.environ.copy()
            env["VF_RUNDIR"] = vf_dir
            env["AX513_VOICE_LOCK"] = os.path.join(td, "voice.lock")
            env["AX513_VOICE_NO_PACE"] = "1"

            win_s = "1" if mode == "after_window" else "10"
            oneshot = "2400" if mode == "after_window" else "1500"
            proc = subprocess.Popen(
                run_cmd(WIFID_BIN, [
                    "--dev", slave_path, "--wifi-conf", wifi_conf, "--doorbell-conf", db_conf,
                    "--persist-dir", persist_dir, "--status", status_json, "--ble-scan", ble_scan_json,
                    "--ctl", ctl_sock, "--resolv", resolv, "--events-sock", events_sock,
                    "--events-log", events_log, "--voice-dir", vdir, "--qrsetup-bin", fake_qr,
                    "--startup-btn-window-s", win_s, "--offline-warn-s", "0",
                    "--dry-net", "--oneshot-ms", oneshot
                ]),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
            )
            def drain_eonet(wait_s):
                rx = b""
                end = time.time() + wait_s
                while time.time() < end:
                    r, _, _ = select.select([master], [], [], 0.03)
                    if r: rx += os.read(master, 4096)
                msgs, off = [], 0
                while off + 8 <= len(rx):
                    mt, ml = struct.unpack_from("<II", rx, off)
                    if off + 8 + ml > len(rx): break
                    msgs.append((mt, rx[off+8:off+8+ml]))
                    off += 8 + ml
                return msgs
            try:
                m0 = drain_eonet(0.35)
                assert any(t == 0x03 and p == b"\x00" for t, p in m0), f"{LABEL}({mode}): missing startup 0x03[0] wakeup query: {m0}"
                if mode == "wake03":
                    # Inject 137-byte XR806 0x03 packet with wakeup_type=3 (RING) at exact ciapp offset 110 (0x6E)
                    wdata = bytearray(137)
                    wdata[0:6] = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
                    wdata[110] = 3
                    os.write(master, struct.pack("<II", 0x03, len(wdata)) + bytes(wdata))
                    time.sleep(0.25)
                    # Stale in-flight NET_DATA connected=1 right after reset must NOT exit Setup Mode!
                    ni_stale = struct.pack("<B4B4B4B4B4B4B4B6BB", 1, 192,168,1,99, 255,255,255,0, 192,168,1,1,
                                           192,168,1,1, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0x02,0x11,0x22,0x33,0x44,0x55, 1)
                    os.write(master, struct.pack("<II", 0x14, len(ni_stale)) + ni_stale)
                    m1 = drain_eonet(0.4)
                    assert not any(t in (0x06, 0x22) for t, _ in m1), f"{LABEL}: wake03 MUST NOT send 0x06/0x22 power-cut/reboot: {m1}"
                    assert any(t == 0x03 and p == b"\x01" for t, p in m1), f"{LABEL}: wake03 missing BLE ON: {m1}"
                    st = json.load(open(status_json))
                    assert st["setup_mode"] == 1 and st["setup_reason"] == "startup_button" and st["connected"] == 0, f"{LABEL}: stale NET_DATA broke setup mode: {st}"
                    assert not os.path.exists(wifi_conf) and os.path.exists(qr_log) and "--setup-mode" in open(qr_log).read()
                elif mode == "press15":
                    # Real XR806 silicon sends 0-byte 0x15 on front doorbell button short press!
                    # Pressing during startup window enters Setup Mode immediately without ringing, and rejects stale connected=1 even later!
                    os.write(master, struct.pack("<II", 0x15, 0))
                    time.sleep(0.2)
                    ni_stale = struct.pack("<B4B4B4B4B4B4B4B6BB", 1, 192,168,1,99, 255,255,255,0, 192,168,1,1,
                                           192,168,1,1, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0x02,0x11,0x22,0x33,0x44,0x55, 1)
                    os.write(master, struct.pack("<II", 0x14, len(ni_stale)) + ni_stale)
                    m1 = drain_eonet(0.45)
                    assert not any(t in (0x06, 0x22) for t, _ in m1), f"{LABEL}: press15 MUST NOT send 0x06/0x22 power-cut/reboot: {m1}"
                    assert any(t == 0x03 and p == b"\x01" for t, p in m1), f"{LABEL}: press15 missing setup mode BLE ON: {m1}"
                    st = json.load(open(status_json))
                    assert st["setup_mode"] == 1 and st["setup_reason"] == "startup_button" and st["connected"] == 0, f"{LABEL}: press15 bad status: {st}"
                    assert not os.path.exists(wifi_conf) and os.path.exists(qr_log)
                    evs = []
                    while True:
                        try: evs.append(es.recv(256).decode())
                        except BlockingIOError: break
                    assert "setup_reset" in evs and "doorbell_ring" not in evs, f"{LABEL}: unexpected events on startup button press: {evs}"
                else:
                    # Normal POWERON (byte 110 = 0), wait past 1s startup window, then press 0-byte 0x15 -> normal doorbell_ring!
                    wdata = bytearray(137); wdata[110] = 0
                    os.write(master, struct.pack("<II", 0x03, len(wdata)) + bytes(wdata))
                    time.sleep(1.25)
                    os.write(master, struct.pack("<II", 0x15, 0))
                    time.sleep(0.25)
                    st = json.load(open(status_json))
                    assert st["setup_mode"] == 0 and os.path.exists(wifi_conf), f"{LABEL}: post-startup ring falsely entered setup mode: {st}"
                    evs = []
                    while True:
                        try: evs.append(es.recv(256).decode())
                        except BlockingIOError: break
                    assert "doorbell_ring" in evs and "setup_reset" not in evs, f"{LABEL}: post-startup press did not ring: {evs}"
            finally:
                tsrv.close(); es.close()
                os.close(master); os.close(slave)
                proc.wait(timeout=6)
            assert proc.returncode == 0, f"{LABEL}({mode}): wifid rc={proc.returncode} err={proc.stderr.read().decode()}"

    _run_case("wake03")
    _run_case("press15")
    _run_case("after_window")
    print(f"  [PASS] {LABEL} ax513-wifid startup button -> Setup Mode (0x03[110]=3 + 0x15 boot window + stale NET_DATA guard + normal post-boot ring OK)")

def test_wifid_latched_wake5_no_loop():
    """Regression test for live XR806 bug: wakeup_type=5 stays latched in XR806 RAM across 0x03[0],
    0x04 Wi-Fi connect, and Linux reboots. Must NOT loop Setup Mode after QR/USB provisioning or reboot."""
    import tty, signal
    with tempfile.TemporaryDirectory() as td:
        persist_dir = os.path.join(td, "persist")
        os.makedirs(persist_dir, exist_ok=True)
        wifi_conf     = os.path.join(persist_dir, "wifi.conf")
        db_conf       = os.path.join(persist_dir, "doorbell.conf")
        wake_acked    = os.path.join(persist_dir, "wake_acked")
        status_json   = os.path.join(td, "status.json")
        ble_scan_json = os.path.join(td, "ble_scan.json")
        ctl_sock      = os.path.join(td, "wifid.sock")
        resolv        = os.path.join(td, "resolv.conf")
        events_log    = os.path.join(td, "events.log")
        events_sock   = os.path.join(td, "events.sock")
        qr_log        = os.path.join(td, "qr_called.txt")
        fake_qr       = os.path.join(td, "fake_qr.sh")
        open(fake_qr, "w").write(f"#!/bin/sh\necho \"$@\" >> {qr_log}\n")
        os.chmod(fake_qr, 0o755)
        open(wifi_conf, "w").write("ssid=OldNet\npassword=OldPass123\n")
        open(db_conf, "w").write("speak_ip_on_connect=0\n")

        w5 = bytearray(137); w5[0:6] = bytes([0x02,0x11,0x22,0x33,0x44,0x55]); w5[110] = 5
        w0 = bytearray(137); w0[0:6] = bytes([0x02,0x11,0x22,0x33,0x44,0x55]); w0[110] = 0
        ni_on = struct.pack("<B4B4B4B4B4B4B4B6BB", 1, 192,168,1,122, 255,255,255,0, 192,168,1,254,
                            192,168,1,254, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0x02,0x11,0x22,0x33,0x44,0x55, 1)

        def drain(mfd, wait_s=0.25):
            rx = b""
            end = time.time() + wait_s
            while time.time() < end:
                r, _, _ = select.select([mfd], [], [], 0.03)
                if r: rx += os.read(mfd, 4096)
            msgs, off = [], 0
            while off + 8 <= len(rx):
                mt, ml = struct.unpack_from("<II", rx, off)
                if off + 8 + ml > len(rx): break
                msgs.append((mt, rx[off+8:off+8+ml]))
                off += 8 + ml
            return msgs

        # --- Boot 1: Genuine fresh wakeup_type=5 -> enters Setup Mode, then QR provisions Wi-Fi,
        #             exit_setup_mode() sends 0x03[0], XR806 replies with STALE wakeup_type=5 -> MUST NOT LOOP! ---
        master, slave = pty.openpty()
        tty.setraw(master); tty.setraw(slave)
        p1 = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", os.ttyname(slave), "--wifi-conf", wifi_conf, "--doorbell-conf", db_conf,
                "--persist-dir", persist_dir, "--status", status_json, "--ble-scan", ble_scan_json,
                "--ctl", ctl_sock, "--resolv", resolv, "--events-sock", events_sock,
                "--events-log", events_log, "--qrsetup-bin", fake_qr, "--no-voice",
                "--offline-warn-s", "0", "--dry-net", "--oneshot-ms", "2200"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            _ = drain(master, 0.25)
            os.write(master, struct.pack("<II", 0x03, len(w5)) + bytes(w5))
            time.sleep(0.25)
            st1 = json.load(open(status_json))
            assert st1["setup_mode"] == 1 and not os.path.exists(wifi_conf), f"{LABEL}: expected initial wake=5 reset: {st1}"
            assert os.path.exists(wake_acked) and open(wake_acked).read().strip() == "5", f"{LABEL}: wake_acked missing after wake=5"

            # Simulate QR setup writing new wifi.conf + SIGHUP + XR806 connecting
            open(wifi_conf, "w").write("ssid=FreshNet\npassword=FreshPass99\n")
            p1.send_signal(signal.SIGHUP)
            time.sleep(0.15)
            _ = drain(master, 0.15)
            os.write(master, struct.pack("<II", 0x14, len(ni_on)) + ni_on)
            m_exit = drain(master, 0.25)
            assert any(t == 0x03 and p == b"\x00" for t, p in m_exit), f"{LABEL}: expected 0x03[0] on exit_setup_mode: {m_exit}"

            # XR806 replies to 0x03[0] with the SAME latched wakeup_type=5!
            os.write(master, struct.pack("<II", 0x03, len(w5)) + bytes(w5))
            time.sleep(0.25)
            st2 = json.load(open(status_json))
            assert st2["setup_mode"] == 0 and st2["connected"] == 1 and os.path.exists(wifi_conf), \
                f"{LABEL}: latched wake=5 looped setup mode after connect! st={st2}"
        finally:
            os.close(master); os.close(slave)
            p1.wait(timeout=5)
        assert p1.returncode == 0, f"{LABEL}: p1 rc={p1.returncode} err={p1.stderr.read().decode()}"

        # --- Boot 2: Simulated Linux reboot while XR806 stayed powered with STALE wakeup_type=5 ---
        master2, slave2 = pty.openpty()
        tty.setraw(master2); tty.setraw(slave2)
        p2 = subprocess.Popen(
            run_cmd(WIFID_BIN, [
                "--dev", os.ttyname(slave2), "--wifi-conf", wifi_conf, "--doorbell-conf", db_conf,
                "--persist-dir", persist_dir, "--status", status_json, "--ble-scan", ble_scan_json,
                "--ctl", ctl_sock, "--resolv", resolv, "--events-sock", events_sock,
                "--events-log", events_log, "--qrsetup-bin", fake_qr, "--no-voice",
                "--offline-warn-s", "0", "--dry-net", "--oneshot-ms", "1500"
            ]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            _ = drain(master2, 0.25)
            os.write(master2, struct.pack("<II", 0x03, len(w5)) + bytes(w5))
            time.sleep(0.25)
            st3 = json.load(open(status_json))
            assert st3["setup_mode"] == 0 and os.path.exists(wifi_conf), \
                f"{LABEL}: stale wake=5 wiped wifi.conf across Linux reboot! st={st3}"
            # Once XR806 later reports normal wake=0, wake_acked clears cleanly
            os.write(master2, struct.pack("<II", 0x03, len(w0)) + bytes(w0))
            time.sleep(0.2)
            assert not os.path.exists(wake_acked), f"{LABEL}: wake_acked was not cleared on wake=0"
        finally:
            os.close(master2); os.close(slave2)
            p2.wait(timeout=5)
        assert p2.returncode == 0, f"{LABEL}: p2 rc={p2.returncode} err={p2.stderr.read().decode()}"
        print(f"  [PASS] {LABEL} ax513-wifid latched XR806 wake=5: zero setup-mode loop after QR connect + survives Linux reboot OK")

if __name__ == "__main__":
    test_wifid()
    test_wifid_ble_setup()
    test_wifid_phase2_softap()
    test_wifid_setup_button_reset_and_spoken_ip()
    test_wifid_startup_button_setup()
    test_wifid_latched_wake5_no_loop()
    test_usbd()
