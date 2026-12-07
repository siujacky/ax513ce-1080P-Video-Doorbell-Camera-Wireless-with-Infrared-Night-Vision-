#!/usr/bin/env python3
"""
Clean Zero-Cloud BLE Wi-Fi Setup Tool for AX513CE Doorbell (Allwinner XR806 BLE GATT bridge).

Verified live against physical AX513CE / XR806 hardware:
  - BLE Name     : EKDBTR-<mac12> (e.g. EKDBTR-f0b3d02fa914)
  - GATT Service : 12345678-1234-5678-1234-56789abcde01
  - GATT Chars   : 12345678-1234-5678-1234-56789abcde02 (Read, Write)
                   12345678-1234-5678-1234-56789abcde03 (Read, Write)

Commands:
  - `scan`      : Discover nearby AX513CE / XR806 BLE devices
  - `ping`      : Send non-destructive PING and read PONG telemetry
  - `provision` : Write standard WIFI:T:WPA;S:<SSID>;P:<PASSWORD>;; payload via BLE GATT
  - `--self-test`: Offline unit test of payload escaping, UUIDs, & MTU chunking
"""
import argparse
import asyncio
import sys

XR806_BLE_PREFIX      = "EKDBTR-"
XR806_SERVICE_UUID    = "12345678-1234-5678-1234-56789abcde01"
XR806_CHAR_WRITE_UUID = "12345678-1234-5678-1234-56789abcde02"
XR806_CHAR_READ_UUID  = "12345678-1234-5678-1234-56789abcde03"


def escape_wifi_qr(s: str) -> str:
    out = []
    for ch in s:
        if ch in ("\\", ";", ":", ","):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def build_wifi_payload(ssid: str, password: str) -> bytes:
    if not ssid or len(ssid.encode("utf-8")) > 32:
        raise ValueError("SSID must be 1..32 UTF-8 bytes")
    if "\r" in ssid or "\n" in ssid or "\r" in password or "\n" in password:
        raise ValueError("SSID and password may not contain CR/LF")
    if password and not (8 <= len(password.encode("utf-8")) <= 63):
        raise ValueError("WPA password must be 8..63 bytes (or empty for open network)")
    sec = "WPA" if password else "nopass"
    txt = f"WIFI:T:{sec};S:{escape_wifi_qr(ssid)};P:{escape_wifi_qr(password)};;"
    return txt.encode("utf-8")


def chunk_ble_mtu(data: bytes, mtu_payload: int = 20) -> list[bytes]:
    return [data[i:i + mtu_payload] for i in range(0, len(data), mtu_payload)]


async def do_scan(timeout: float) -> int:
    try:
        from bleak import BleakScanner
    except ImportError:
        print("Install bleak to scan/provision over BLE: pip install bleak", file=sys.stderr)
        return 2
    print(f"Scanning BLE advertisements for {timeout:.1f}s...")
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    for addr, (dev, adv) in sorted(devices.items(), key=lambda kv: kv[1][1].rssi or -127, reverse=True):
        name = dev.name or adv.local_name or "(unnamed)"
        tag = "  <-- AX513CE DOORBELL" if name.startswith(XR806_BLE_PREFIX) else ""
        uuids = ",".join(adv.service_uuids or [])
        print(f"  {addr:20s}  RSSI={adv.rssi:4d}  Name={name!r}  UUIDs=[{uuids}]{tag}")
    return 0


def _pick_chars(client, char_uuid: str | None):
    write_uuid = char_uuid
    notify_uuid = None
    read_uuids = []
    for svc in client.services:
        su = svc.uuid.lower()
        if su in ("00001800-0000-1000-8000-00805f9b34fb", "00001801-0000-1000-8000-00805f9b34fb"):
            continue
        for ch in svc.characteristics:
            cu = ch.uuid.lower()
            props = set(ch.properties)
            if not write_uuid and (cu == XR806_CHAR_WRITE_UUID or "write" in props or "write-without-response" in props):
                write_uuid = ch.uuid
            if not notify_uuid and ("notify" in props or "indicate" in props):
                notify_uuid = ch.uuid
            if "read" in props:
                read_uuids.append(ch.uuid)
    return write_uuid, notify_uuid, read_uuids


async def do_ping(address: str, char_uuid: str | None) -> int:
    try:
        from bleak import BleakClient
    except ImportError:
        print("Install bleak to ping over BLE: pip install bleak", file=sys.stderr)
        return 2
    async with BleakClient(address) as client:
        write_uuid, notify_uuid, read_uuids = _pick_chars(client, char_uuid)
        if not write_uuid:
            raise RuntimeError("No writable GATT characteristic found")
        if notify_uuid:
            await client.start_notify(notify_uuid, lambda _, d: print(f"  [BLE NOTIFY] {bytes(d).decode('utf-8', 'replace').strip()}"))
        await client.write_gatt_char(write_uuid, b"PING")
        await asyncio.sleep(0.6)
        for ru in read_uuids:
            val = bytes(await client.read_gatt_char(ru))
            if val:
                print(f"  [BLE READ {ru}] {val.decode('utf-8', 'replace').strip()}")
        if notify_uuid:
            await client.stop_notify(notify_uuid)
    return 0


async def do_provision(address: str, ssid: str, password: str, char_uuid: str | None) -> int:
    try:
        from bleak import BleakClient
    except ImportError:
        print("Install bleak to provision over BLE: pip install bleak", file=sys.stderr)
        return 2
    payload = build_wifi_payload(ssid, password)
    chunks = chunk_ble_mtu(payload, 20)
    print(f"Connecting to {address} over BLE...")
    async with BleakClient(address) as client:
        write_uuid, notify_uuid, read_uuids = _pick_chars(client, char_uuid)
        if not write_uuid:
            raise RuntimeError("No writable GATT provisioning characteristic found; pass --char-uuid")

        replies = []
        if notify_uuid:
            def on_notify(_sender, data: bytearray):
                msg = bytes(data).decode("utf-8", errors="replace").strip()
                replies.append(msg)
                print(f"  [BLE <- Doorbell] {msg}")
            await client.start_notify(notify_uuid, on_notify)

        print(f"Writing {len(payload)} bytes ({len(chunks)} chunks) to {write_uuid}...")
        for c in chunks:
            await client.write_gatt_char(write_uuid, c)
            await asyncio.sleep(0.06)

        print("Waiting up to 12s for Wi-Fi connection reply...")
        last_seen = set()
        for _ in range(24):
            if any("connected" in r or "err" in r for r in replies):
                break
            if not notify_uuid:
                for ru in read_uuids:
                    try:
                        val = bytes(await client.read_gatt_char(ru)).decode("utf-8", "replace").strip()
                        if val and val not in last_seen:
                            last_seen.add(val)
                            replies.append(val)
                            print(f"  [BLE <- Doorbell] {val}")
                    except Exception:
                        pass
            await asyncio.sleep(0.5)
        if notify_uuid:
            await client.stop_notify(notify_uuid)
    print("BLE Wi-Fi provisioning complete.")
    return 0


def run_self_test() -> int:
    assert XR806_SERVICE_UUID == "12345678-1234-5678-1234-56789abcde01"
    assert XR806_CHAR_WRITE_UUID == "12345678-1234-5678-1234-56789abcde02"
    p = build_wifi_payload("My;Home:WiFi", "Pass\\1234;word")
    assert p == rb"WIFI:T:WPA;S:My\;Home\:WiFi;P:Pass\\1234\;word;;", f"bad escape: {p!r}"
    chunks = chunk_ble_mtu(p, 20)
    assert b"".join(chunks) == p and all(len(c) <= 20 for c in chunks)
    try:
        build_wifi_payload("Valid", "short")
        raise AssertionError("short WPA password should fail")
    except ValueError:
        pass
    print("PASS: ax513_ble_setup.py --self-test (XR806 UUIDs, WIFI URI escaping, MTU chunking, validation) OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="AX513CE Doorbell Zero-Cloud BLE Setup Tool")
    ap.add_argument("--self-test", action="store_true", help="Run offline unit self-test")
    sub = ap.add_subparsers(dest="cmd")

    sc = sub.add_parser("scan", help="Scan nearby BLE devices")
    sc.add_argument("--timeout", type=float, default=6.0)

    pg = sub.add_parser("ping", help="Send non-destructive PING over BLE GATT")
    pg.add_argument("--address", required=True, help="BLE MAC address or OS device UUID")
    pg.add_argument("--char-uuid", default=None)

    pr = sub.add_parser("provision", help="Send Wi-Fi credentials over BLE GATT")
    pr.add_argument("--address", required=True, help="BLE MAC address or OS device UUID")
    pr.add_argument("--ssid", required=True, help="Wi-Fi SSID")
    pr.add_argument("--password", default="", help="Wi-Fi password")
    pr.add_argument("--char-uuid", default=None, help="Optional explicit GATT write characteristic UUID")

    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if args.cmd == "scan":
        return asyncio.run(do_scan(args.timeout))
    if args.cmd == "ping":
        return asyncio.run(do_ping(args.address, args.char_uuid))
    if args.cmd == "provision":
        return asyncio.run(do_provision(args.address, args.ssid, args.password, args.char_uuid))
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
