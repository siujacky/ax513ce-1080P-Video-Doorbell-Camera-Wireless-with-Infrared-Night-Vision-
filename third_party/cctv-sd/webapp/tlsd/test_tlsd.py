#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end tests for cctv-tlsd (native ASan/UBSan + ARMv7 QEMU):
  1. Generates persistent ECDSA P-256 Root CA + SAN leaf cert verified by openssl verify + SAN check
  2. Re-runs with same IP -> keeps exact same leaf cert; changes IP -> keeps same CA, re-signs leaf!
  3. Serves GET /ca.crt directly over TLS + mirrors to --pub-ca
  4. Strict verified HTTPS proxy -> mock HTTP backend (:80)
  5. Strict verified WSS (/ws/video) proxy -> separate mock WS backend (:8081) on the SAME port!
"""
import hashlib, hmac, http.server, os, signal, socket, ssl, subprocess, sys, tempfile, threading, time

BIN = sys.argv[1]
LABEL = sys.argv[2] if len(sys.argv) > 2 else "bin"
CMD = BIN.split()

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

class MockHttp(http.server.BaseHTTPRequestHandler):
    last_headers = None
    def do_GET(self):
        MockHttp.last_headers = list(self.headers.items())
        body = f"HTTP_OK:{self.path}:{self.headers.get('Host','')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        MockHttp.last_headers = list(self.headers.items())
        cl = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(cl)
        body = f"POST_OK:{len(data)}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass

def run_mock_ws(srv_sock, stop_ev):
    srv_sock.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            c, _ = srv_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            req = c.recv(4096)
            assert b"GET /ws/video" in req, req
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(b"WS_ECHO:" + data)
        finally:
            c.close()

with tempfile.TemporaryDirectory() as td:
    cdir = os.path.join(td, "tls")
    pub_ca = os.path.join(td, "pub-ca.crt")

    # 1. Generate PKI (--gen-only)
    r = subprocess.run(CMD + ["--cert-dir", cdir, "--pub-ca", pub_ca, "--name", "cctv-7d21",
                              "--ip", "192.168.1.114", "--gen-only"], capture_output=True, text=True, check=True)
    ca_crt = os.path.join(cdir, "ca.crt")
    srv_crt = os.path.join(cdir, "server.crt")
    assert os.path.exists(ca_crt) and os.path.exists(srv_crt) and os.path.exists(pub_ca)
    assert (os.stat(os.path.join(cdir, "ca.key")).st_mode & 0o777) == 0o600
    assert (os.stat(os.path.join(cdir, "server.key")).st_mode & 0o777) == 0o600
    assert open(ca_crt, "rb").read() == open(pub_ca, "rb").read()

    # OpenSSL strict verification + SAN check + C-3 NameConstraints enforcement check
    subprocess.run(["openssl", "verify", "-CAfile", ca_crt, srv_crt], check=True, capture_output=True)
    ca_txt = subprocess.check_output(["openssl", "x509", "-in", ca_crt, "-noout", "-text"], text=True)
    for want in ("X509v3 Name Constraints", "DNS:.local", "DNS:localhost", "IP:10.0.0.0/255.0.0.0", "IP:172.16.0.0/255.240.0.0", "IP:192.168.0.0/255.255.0.0", "IP:127.0.0.0/255.0.0.0"):
        assert want in ca_txt, f"missing {want} in CA cert:\n{ca_txt}"
    # Negative test: signing a public domain (google.com) with this CA MUST be rejected by OpenSSL NameConstraints!
    evil_key, evil_csr, evil_crt, evil_ext = [os.path.join(td, x) for x in ("e.key", "e.csr", "e.crt", "e.ext")]
    open(evil_ext, "w").write("subjectAltName=DNS:google.com\n")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", evil_key], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-key", evil_key, "-subj", "/CN=google.com", "-out", evil_csr], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-in", evil_csr, "-CA", ca_crt, "-CAkey", os.path.join(cdir, "ca.key"),
                    "-CAcreateserial", "-out", evil_crt, "-days", "1", "-extfile", evil_ext], check=True, stderr=subprocess.DEVNULL)
    bad = subprocess.run(["openssl", "verify", "-CAfile", ca_crt, evil_crt], capture_output=True, text=True)
    assert bad.returncode != 0, f"CA NameConstraints failed to reject google.com!\n{bad.stdout}\n{bad.stderr}"
    txt = subprocess.check_output(["openssl", "x509", "-in", srv_crt, "-noout", "-text"], text=True)
    for want in ("DNS:cctv-7d21.local", "DNS:localhost", "IP Address:192.168.1.114", "IP Address:192.168.4.1", "IP Address:127.0.0.1", "TLS Web Server Authentication"):
        assert want in txt, f"missing {want} in:\n{txt}"
    ca_before = open(ca_crt, "rb").read()
    srv_before = open(srv_crt, "rb").read()

    # 2. Re-run with same IP: leaf unchanged; change IP: CA unchanged, leaf refreshed with new IP!
    subprocess.run(CMD + ["--cert-dir", cdir, "--name", "cctv-7d21", "--ip", "192.168.1.114", "--gen-only"], check=True, capture_output=True)
    assert open(srv_crt, "rb").read() == srv_before, "leaf unexpectedly regenerated"
    subprocess.run(CMD + ["--cert-dir", cdir, "--name", "cctv-7d21", "--ip", "10.0.0.55", "--gen-only"], check=True, capture_output=True)
    assert open(ca_crt, "rb").read() == ca_before, "Root CA must stay persistent across IP change!"
    assert open(srv_crt, "rb").read() != srv_before, "leaf should regenerate on IP change"
    txt2 = subprocess.check_output(["openssl", "x509", "-in", srv_crt, "-noout", "-text"], text=True)
    assert "IP Address:10.0.0.55" in txt2
    subprocess.run(["openssl", "verify", "-CAfile", ca_crt, srv_crt], check=True, capture_output=True)
    print(f"  PASS [{LABEL}] ECDSA P-256 CA + SAN leaf cert verified by OpenSSL (including IP-change re-sign)")

    # 3. Live TLS multiplexer test (HTTPS -> HTTP backend, WSS /ws/* -> WS backend, GET /ca.crt)
    p_tls, p_http, p_ws = free_port(), free_port(), free_port()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", p_http), MockHttp)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True); t_http.start()
    ws_sock = socket.socket(); ws_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ws_sock.bind(("127.0.0.1", p_ws)); ws_sock.listen(4)
    ws_stop = threading.Event()
    t_ws = threading.Thread(target=run_mock_ws, args=(ws_sock, ws_stop), daemon=True); t_ws.start()

    peer_key_path = os.path.join(td, "peer.key")
    peer_key_bytes = os.urandom(32)
    fd_pk = os.open(peer_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd_pk, peer_key_bytes)
    os.close(fd_pk)

    proc = subprocess.Popen(CMD + [
        "--cert-dir", cdir, "--pub-ca", pub_ca,
        "--peer-key", peer_key_path,
        "--listen", f"127.0.0.1:{p_tls}",
        "--http-backend", f"127.0.0.1:{p_http}",
        "--ws-backend", f"127.0.0.1:{p_ws}",
        "--name", "cctv-7d21", "--ip", "10.0.0.55",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    try:
        # Wait for port ready
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", p_tls), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)

        # Strict TLS verification against our generated Root CA (checking SAN IP:127.0.0.1 and DNS:localhost!)
        ctx = ssl.create_default_context(cafile=ca_crt)
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        # 3a. HTTPS GET /api/status (strict IP SAN check) + X-CCTV-Peer HMAC attestation & anti-spoof strip
        with socket.create_connection(("127.0.0.1", p_tls), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as ss:
                ss.sendall(
                    b"GET /api/status HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"X-CCTV-Peer: 10.0.0.10 999999999 deadbeef\r\n"
                    b"X-CCTV-Internal: 999999999 deadbeef\r\n"
                    b"Connection: close\r\n\r\n"
                )
                resp = b""
                while True:
                    ch = ss.recv(4096)
                    if not ch: break
                    resp += ch
        assert b"200 OK" in resp and b"HTTP_OK:/api/status:127.0.0.1" in resp, resp
        hdrs = MockHttp.last_headers or []
        peer_vals = [v for k, v in hdrs if k.lower() == "x-cctv-peer"]
        int_vals = [v for k, v in hdrs if k.lower() == "x-cctv-internal"]
        assert len(int_vals) == 0, f"Spoofed X-CCTV-Internal was NOT stripped: {int_vals}"
        assert len(peer_vals) == 1, f"Expected exactly 1 X-CCTV-Peer header, got: {peer_vals}"
        parts = peer_vals[0].split()
        assert len(parts) == 3 and parts[0] == "127.0.0.1", f"Bad X-CCTV-Peer: {peer_vals[0]}"
        want_mac = hmac.new(peer_key_bytes, f"peer:{parts[0]}:{parts[1]}".encode(), hashlib.sha256).hexdigest()
        assert hmac.compare_digest(parts[2], want_mac), f"X-CCTV-Peer HMAC mismatch: {parts[2]} vs {want_mac}"
        print(f"  PASS [{LABEL}] Strict HTTPS GET /api/status + verified X-CCTV-Peer HMAC & spoofed header strip")

        # 3a2. Large HTTPS POST (64 KiB across multiple TLS records -> verifies H-6 never stalls!)
        payload = b"X" * 65536
        with socket.create_connection(("127.0.0.1", p_tls), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as ss:
                ss.sendall(f"POST /api/ota/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
                resp = b""
                while True:
                    ch = ss.recv(4096)
                    if not ch: break
                    resp += ch
        assert b"200 OK" in resp and b"POST_OK:65536" in resp, resp
        print(f"  PASS [{LABEL}] Large 64 KiB HTTPS POST completed cleanly without TLS buffer stall")

        # 3b. HTTPS GET /ca.crt (strict DNS SAN check: localhost)
        with socket.create_connection(("127.0.0.1", p_tls), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as ss:
                ss.sendall(b"GET /ca.crt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                resp = b""
                while True:
                    ch = ss.recv(4096)
                    if not ch: break
                    resp += ch
        assert b"application/x-x509-ca-cert" in resp and ca_before in resp and b"X-Content-Type-Options: nosniff" in resp, resp[:260]
        print(f"  PASS [{LABEL}] Strict HTTPS GET /ca.crt returns exact Root CA PEM")

        # 3c. WSS /ws/video on SAME port -> WS backend + SIGHUP live cert reload without dropping active WSS!
        with socket.create_connection(("127.0.0.1", p_tls), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="cctv-7d21.local") as ss:
                serial_before = ss.getpeercert()["serialNumber"]
                ss.sendall(b"GET /ws/video?stream=sd HTTP/1.1\r\nHost: cctv-7d21.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                hdr = ss.recv(4096)
                assert b"101 Switching Protocols" in hdr, hdr
                ss.sendall(b"HELLO_WSS_FRAME")
                echo = ss.recv(4096)
                assert echo == b"WS_ECHO:HELLO_WSS_FRAME", echo

                # Regenerate leaf cert with a new IP SAN and send SIGHUP while WSS is open
                subprocess.run(CMD + ["--cert-dir", cdir, "--name", "cctv-7d21", "--ip", "10.0.0.99", "--gen-only"], check=True, capture_output=True)
                proc.send_signal(signal.SIGHUP)
                time.sleep(0.35)

                # Existing WSS session MUST still work seamlessly
                ss.sendall(b"AFTER_SIGHUP")
                echo2 = ss.recv(4096)
                assert echo2 == b"WS_ECHO:AFTER_SIGHUP", f"Active WSS dropped on SIGHUP: {echo2}"

                # New TLS connection MUST present the newly reloaded leaf cert (new serial & new IP SAN)
                with socket.create_connection(("127.0.0.1", p_tls), timeout=3) as raw2:
                    with ctx.wrap_socket(raw2, server_hostname="127.0.0.1") as ss2:
                        cert2 = ss2.getpeercert()
                        assert cert2["serialNumber"] != serial_before, "SIGHUP did not reload server certificate!"
                        sans = cert2.get("subjectAltName", ())
                        assert ("IP Address", "10.0.0.99") in sans, f"New SAN missing after SIGHUP: {sans}"
                        ss2.sendall(b"GET /api/reloaded HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                        r2 = b""
                        while True:
                            ch = ss2.recv(4096)
                            if not ch:
                                break
                            r2 += ch
                        assert b"HTTP_OK:/api/reloaded" in r2, r2
        print(f"  PASS [{LABEL}] Strict WSS /ws/video + SIGHUP live cert reload (existing WSS preserved, new cert served)")
    finally:
        proc.terminate()
        try:
            _, err = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        ws_stop.set(); ws_sock.close(); httpd.shutdown()
        assert proc.returncode in (0, -15), f"cctv-tlsd exit {proc.returncode}:\n{err}"

print(f"== ALL TLSD TESTS PASSED ({LABEL}) ==")
