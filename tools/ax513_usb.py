#!/usr/bin/env python3
"""
Host USB 2.0 Bulk Shell & Verified A/B Flasher for AX513CE Doorbell (ax513-usbd).

Talks to the doorbell's Faraday FOTG210 gadget (/dev/usb_s_gadget, VID 0x18D1 PID 0x0001)
over USB bulk endpoints using the exact 16-byte framed CRC32-protected AXU1 protocol
defined in firmware/common/ax513_hw.h:
  - ping                      : verify live USB link
  - info                      : query firmware version, SoC, active slot
  - shell "<cmd>"             : run command on doorbell root shell over USB
  - pull <remote> <local>     : copy file from doorbell over USB
  - push <local> <remote>     : copy file to doorbell over USB
  - flash <sqsh> [--slot 2|4] : SHA-256 verified flash to inactive rootfs MTD slot
  - reboot                    : clean reboot
  - --self-test <usbd_cmd>    : offline end-to-end protocol loopback test (no USB device needed)
"""

import argparse
import hashlib
import json
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import zlib

AXU_MAGIC = 0x31555841  # "AXU1" LE
CMD_PING         = 0x01
CMD_INFO         = 0x02
CMD_EXEC         = 0x03
CMD_PULL         = 0x04
CMD_PUSH_START   = 0x05
CMD_PUSH_DATA    = 0x06
CMD_PUSH_FINISH  = 0x07
CMD_FLASH_START  = 0x10
CMD_FLASH_DATA   = 0x11
CMD_FLASH_COMMIT = 0x12
CMD_REBOOT       = 0x20
RESP_OK          = 0x80
RESP_ERR         = 0x81
RESP_DATA        = 0x82

VID_GOOGLE_AX513 = 0x18D1
PID_AX513_STREAM = 0x0001


def pack_frame(cmd: int, seq: int, payload: bytes = b"") -> bytes:
    crc = (zlib.crc32(payload) & 0xFFFFFFFF) if payload else 0
    return struct.pack("<IBBHII", AXU_MAGIC, cmd, 0, seq & 0xFFFF, len(payload), crc) + payload


def read_exact(read_fn, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = read_fn(n - len(buf))
        if not chunk:
            raise EOFError("USB/stream closed prematurely")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(read_fn):
    hdr = read_exact(read_fn, 16)
    magic, cmd, _flags, seq, plen, crc = struct.unpack("<IBBHII", hdr)
    if magic != AXU_MAGIC:
        raise RuntimeError(f"Bad AXU1 reply magic: 0x{magic:08X}")
    payload = read_exact(read_fn, plen) if plen else b""
    if plen:
        want_crc = zlib.crc32(payload) & 0xFFFFFFFF
        if crc != want_crc:
            raise RuntimeError(f"CRC32 mismatch (got 0x{crc:08X}, want 0x{want_crc:08X})")
    return cmd, seq, payload


class AX513USBClient:
    def __init__(self, read_fn, write_fn):
        self._read = read_fn
        self._write = write_fn
        self._seq = 1

    def call(self, cmd: int, payload: bytes = b""):
        seq = self._seq & 0xFFFF
        self._seq += 1
        frame = pack_frame(cmd, seq, payload)
        # usb_stream.ko (/dev/usb_s_gadget) is URB/packet-framed on read(): send 16B header
        # and payload as separate bulk transfers to match ax513-usbd's read(hdr) + read(payload).
        self._write(frame[:16])
        if payload:
            self._write(frame[16:])
        rcmd, rseq, body = recv_frame(self._read)
        if rseq != seq:
            raise RuntimeError(f"Sequence mismatch: sent {seq}, got {rseq}")
        return rcmd, body

    def ping(self) -> str:
        rcmd, b = self.call(CMD_PING)
        if rcmd != RESP_OK:
            raise RuntimeError(f"PING failed (0x{rcmd:02X}): {b.decode(errors='replace')}")
        return b.decode(errors="replace")

    def info(self) -> str:
        rcmd, b = self.call(CMD_INFO)
        if rcmd != RESP_OK:
            raise RuntimeError(f"INFO failed (0x{rcmd:02X}): {b.decode(errors='replace')}")
        return b.decode(errors="replace")

    def shell(self, command: str) -> str:
        rcmd, b = self.call(CMD_EXEC, command.encode("utf-8"))
        if rcmd != RESP_OK:
            raise RuntimeError(f"EXEC failed (0x{rcmd:02X}): {b.decode(errors='replace')}")
        return b.decode(errors="replace")

    def push_bytes(self, data: bytes, remote_path: str) -> None:
        rcmd, b = self.call(CMD_PUSH_START, f"{len(data)} {remote_path}".encode("utf-8"))
        if rcmd != RESP_OK:
            raise RuntimeError(f"PUSH_START failed: {b.decode(errors='replace')}")
        for off in range(0, len(data), 4000):
            rcmd, b = self.call(CMD_PUSH_DATA, data[off:off + 4000])
            if rcmd != RESP_OK:
                raise RuntimeError(f"PUSH_DATA failed: {b.decode(errors='replace')}")
        rcmd, b = self.call(CMD_PUSH_FINISH)
        if rcmd != RESP_OK:
            raise RuntimeError(f"PUSH_FINISH failed: {b.decode(errors='replace')}")

    def push(self, local_path: str, remote_path: str) -> None:
        with open(local_path, "rb") as f:
            data = f.read()
        self.push_bytes(data, remote_path)

    def set_wifi(self, ssid: str, password: str, remote_path: str = "/mnt/persist/cctv/wifi.conf",
                 reload_wifid: bool = True, wait_s: int = 15) -> str:
        sb = ssid.encode("utf-8")
        pb = password.encode("utf-8")
        if not sb or len(sb) > 32:
            raise ValueError("SSID must be 1..32 UTF-8 bytes")
        if any(c in ssid for c in ("\r", "\n", "\x00")) or any(c in password for c in ("\r", "\n", "\x00")):
            raise ValueError("SSID and password must not contain CR, LF, or NUL")
        if pb and not (8 <= len(pb) <= 63):
            raise ValueError("WPA password must be 8..63 UTF-8 bytes (or empty for open network)")
        payload = f"ssid={ssid}\npassword={password}\n".encode("utf-8")
        self.push_bytes(payload, remote_path)
        if not reload_wifid:
            return f"Wrote {remote_path} ({len(payload)} bytes)"
        self.shell(
            "chmod 600 /mnt/persist/cctv/wifi.conf 2>/dev/null || true; "
            "/usr/sbin/ax513-persist-save 2>/dev/null || true; "
            "[ -f /run/ax513/wifid.pid ] && kill -HUP $(cat /run/ax513/wifid.pid) 2>/dev/null || true"
        )
        if wait_s <= 0:
            return f"Saved Wi-Fi credentials for SSID '{ssid}' and signaled ax513-wifid"
        deadline = time.time() + wait_s
        while time.time() < deadline:
            try:
                raw = self.shell("cat /run/ax513/wifi_status.json 2>/dev/null || true")
                st = json.loads(raw)
                if st.get("connected") == 1 and st.get("ip") and st.get("ip") != "0.0.0.0":
                    return f"Connected to '{st.get('ssid', ssid)}' -> IP {st['ip']} (https://{st['ip']}/)"
            except Exception:
                pass
            time.sleep(1.0)
        return f"Saved Wi-Fi credentials for SSID '{ssid}' (waiting for AP connection; camera will speak IP once connected)"

    def pull(self, remote_path: str, local_path: str) -> bytes:
        seq = self._seq & 0xFFFF
        self._seq += 1
        frame = pack_frame(CMD_PULL, seq, remote_path.encode("utf-8"))
        self._write(frame[:16])
        if len(frame) > 16:
            self._write(frame[16:])
        out = bytearray()
        while True:
            rcmd, _rseq, b = recv_frame(self._read)
            if rcmd == RESP_DATA:
                out.extend(b)
            elif rcmd == RESP_OK:
                break
            else:
                raise RuntimeError(f"PULL failed (0x{rcmd:02X}): {b.decode(errors='replace')}")
        with open(local_path, "wb") as f:
            f.write(out)
        return bytes(out)

    def flash(self, image_path: str, slot: int) -> str:
        if slot not in (2, 4):
            raise ValueError("Safety refusal: USB flashing only permits rootfs slots mtd2 or mtd4")
        with open(image_path, "rb") as f:
            data = f.read()
        if data[:4] != b"hsqs":
            raise ValueError("Refusing to flash non-SquashFS file (missing 'hsqs' magic)")
        sha = hashlib.sha256(data).hexdigest()
        req = f"{slot} {len(data)} {sha}".encode("ascii")
        rcmd, b = self.call(CMD_FLASH_START, req)
        if rcmd != RESP_OK:
            raise RuntimeError(f"FLASH_START failed: {b.decode(errors='replace')}")
        for off in range(0, len(data), 4000):
            rcmd, b = self.call(CMD_FLASH_DATA, data[off:off + 4000])
            if rcmd != RESP_OK:
                raise RuntimeError(f"FLASH_DATA failed at {off}: {b.decode(errors='replace')}")
        rcmd, b = self.call(CMD_FLASH_COMMIT)
        if rcmd != RESP_OK:
            raise RuntimeError(f"FLASH_COMMIT failed: {b.decode(errors='replace')}")
        return b.decode(errors="replace")


def open_usb_transport(dll_path=None):
    import usb.backend.libusb1 as libusb1
    import usb.core
    import usb.util

    candidates = [dll_path, r"C:\RC\dfu-win64\libusb-1.0.dll", r"C:\Windows\System32\libusb-1.0.dll"]
    dll = next((p for p in candidates if p and os.path.exists(p)), None)
    backend = libusb1.get_backend(find_library=(lambda _: dll) if dll else None)
    dev = usb.core.find(idVendor=VID_GOOGLE_AX513, idProduct=PID_AX513_STREAM, backend=backend)
    if dev is None:
        raise RuntimeError(
            "AX513CE USB gadget (18D1:0001) not found. "
            "Ensure clean ax513-open-doorbell firmware is booted and USB cable is connected."
        )
    dev.set_configuration()
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    ep_out = usb.util.find_descriptor(
        intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT
    )
    ep_in = usb.util.find_descriptor(
        intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN
    )
    if not ep_out or not ep_in:
        raise RuntimeError("Could not find USB bulk IN/OUT endpoints on 18D1:0001")

    rx_buf = bytearray()

    def write_fn(data: bytes):
        ep_out.write(data, timeout=5000)
        # usb_stream.ko uses 8192B OUT URBs: terminate exact 512B-multiple transfers with a ZLP
        if data and (len(data) % 512) == 0:
            ep_out.write(b"", timeout=5000)

    def read_fn(n: int) -> bytes:
        while len(rx_buf) < n:
            chunk = bytes(ep_in.read(max(4096, n), timeout=60000))
            if not chunk:
                break
            rx_buf.extend(chunk)
        out = bytes(rx_buf[:n])
        del rx_buf[:n]
        return out

    return AX513USBClient(read_fn, write_fn)


def run_self_test(usbd_cmd: str) -> int:
    """Loopback protocol self-test against ax513-usbd over a raw PTY pair (no physical USB needed)."""
    import pty
    import tty

    with tempfile.TemporaryDirectory(prefix="ax513_usb_selftest_") as td:
        master, slave = pty.openpty()
        tty.setraw(master)
        tty.setraw(slave)
        slave_path = os.ttyname(slave)

        mtd_dir = os.path.join(td, "mtd")
        os.makedirs(mtd_dir, exist_ok=True)
        for idx in (0, 2, 4):
            with open(os.path.join(mtd_dir, f"mtd{idx}"), "wb") as f:
                f.write(b"\xff" * 65536)

        stage = os.path.join(td, "stage.sqsh")
        fake_sqsh = os.path.join(td, "test.sqsh")
        with open(fake_sqsh, "wb") as f:
            f.write(b"hsqs" + os.urandom(8192))

        proc = subprocess.Popen(
            shlex.split(usbd_cmd) + [
                "--dev", slave_path, "--mtd-dir", mtd_dir, "--stage", stage, "--mock-mtd", "--oneshot"
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            time.sleep(0.2)
            cli = AX513USBClient(lambda n: os.read(master, n), lambda d: os.write(master, d))
            assert "PONG" in cli.ping()
            info = json.loads(cli.info())
            assert info["soc"] == "AX513CE"
            assert "AX513_OK" in cli.shell("echo AX513_OK")

            src = os.path.join(td, "hello.txt")
            dst = os.path.join(td, "remote.txt")
            pulled = os.path.join(td, "pulled.txt")
            with open(src, "wb") as f:
                f.write(b"clean-doorbell-usb-test\n")
            cli.push(src, dst)
            assert cli.pull(dst, pulled) == b"clean-doorbell-usb-test\n"

            # Test USB wifi credential push + validation (no shell injection!)
            wconf = os.path.join(td, "wifi.conf")
            wres = cli.set_wifi("My;Home'Net", "Pass$123456", remote_path=wconf, reload_wifid=False)
            assert "Wrote" in wres
            assert open(wconf, "rb").read() == b"ssid=My;Home'Net\npassword=Pass$123456\n"
            try:
                cli.set_wifi("Bad", "short", remote_path=wconf, reload_wifid=False)
                raise AssertionError("short WPA password must be rejected")
            except ValueError:
                pass

            res = cli.flash(fake_sqsh, slot=4)
            assert "sha256 verified" in res, f"unexpected flash resp: {res}"
            print(f"PASS: ax513_usb.py --self-test ({usbd_cmd}) -> PING/INFO/EXEC/PUSH/PULL/WIFI/FLASH(mtd4 SHA-256) OK")
            return 0
        finally:
            os.close(master)
            os.close(slave)
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    ap = argparse.ArgumentParser(description="AX513CE Doorbell USB 2.0 Bulk Shell & Verified A/B Flasher")
    ap.add_argument("--libusb", default=None, help="Optional path to libusb-1.0.dll")
    ap.add_argument("--self-test", metavar="USBD_CMD", help="Run offline loopback test against ax513-usbd")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("ping")
    sub.add_parser("info")
    p_sh = sub.add_parser("shell")
    p_sh.add_argument("command")
    p_push = sub.add_parser("push")
    p_push.add_argument("local")
    p_push.add_argument("remote")
    p_pull = sub.add_parser("pull")
    p_pull.add_argument("remote")
    p_pull.add_argument("local")
    p_fl = sub.add_parser("flash")
    p_fl.add_argument("image")
    p_fl.add_argument("--slot", type=int, choices=[2, 4], default=4)
    p_wf = sub.add_parser("wifi", help="Configure Wi-Fi SSID & password over USB-C")
    p_wf.add_argument("--ssid", required=True, help="2.4 GHz Wi-Fi SSID (1..32 bytes)")
    p_wf.add_argument("--password", default="", help="WPA2 password (8..63 bytes, or empty for open)")
    p_wf.add_argument("--wait", type=int, default=15, help="Seconds to wait for DHCP IP (0 = no wait)")
    sub.add_parser("reboot")

    args = ap.parse_args()
    if args.self_test:
        return run_self_test(args.self_test)
    if not args.cmd:
        ap.print_help()
        return 2

    cli = open_usb_transport(args.libusb)
    if args.cmd == "ping":
        print(cli.ping())
    elif args.cmd == "info":
        print(cli.info())
    elif args.cmd == "shell":
        print(cli.shell(args.command), end="")
    elif args.cmd == "push":
        cli.push(args.local, args.remote)
        print(f"Pushed {args.local} -> {args.remote}")
    elif args.cmd == "pull":
        b = cli.pull(args.remote, args.local)
        print(f"Pulled {args.remote} -> {args.local} ({len(b)} bytes)")
    elif args.cmd == "flash":
        print(cli.flash(args.image, args.slot))
    elif args.cmd == "wifi":
        print(cli.set_wifi(args.ssid, args.password, wait_s=args.wait))
    elif args.cmd == "reboot":
        rcmd, b = cli.call(CMD_REBOOT)
        print(b.decode(errors="replace") if rcmd == RESP_OK else f"REBOOT failed (0x{rcmd:02X})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
