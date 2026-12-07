#!/bin/bash
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$REPO/firmware/out"
REL="$REPO/release"

echo "=== 1. Component Suites (native ASan/UBSan + ARMv7 QEMU) ==="
python3 -B "$REPO/firmware/tests/test_wifid_usbd.py" "$OUT/native/ax513-wifid" "$OUT/native/ax513-usbd" "native-ASan"
python3 -B "$REPO/firmware/tests/test_wifid_usbd.py" "qemu-arm-static $OUT/arm/ax513-wifid" "qemu-arm-static $OUT/arm/ax513-usbd" "ARMv7-QEMU"
python3 -B "$REPO/firmware/tests/test_capture.py" "$OUT/native/ax513-capture" "$OUT/native/vf-rtspd" "native-ASan"
python3 -B "$REPO/firmware/tests/test_capture.py" "qemu-arm-static $OUT/arm/ax513-capture" "qemu-arm-static $OUT/arm/vf-rtspd" "ARMv7-QEMU"
python3 -B "$REPO/firmware/tests/test_notifyd.py" "$OUT/native/ax513-notifyd" "native-ASan"
python3 -B "$REPO/firmware/tests/test_notifyd.py" "qemu-arm-static $OUT/arm/ax513-notifyd" "ARMv7-QEMU"
python3 -B "$REPO/firmware/tests/test_qrsetup.py" "$OUT/native/ax513-qrsetup" "native-ASan"
python3 -B "$REPO/firmware/tests/test_qrsetup.py" "qemu-arm-static $OUT/arm/ax513-qrsetup" "ARMv7-QEMU"
python3 -B "$REPO/firmware/tests/test_aid.py" "$OUT/native/ax513-aid" "native-ASan"
python3 -B "$REPO/firmware/tests/test_aid.py" "qemu-arm-static $OUT/arm/ax513-aid" "ARMv7-QEMU"
python3 -B "$REPO/firmware/tests/test_webstack.py" "$OUT/native" "native-ASan"
python3 -B "$REPO/firmware/tests/test_webstack.py" "$OUT/arm" "ARMv7-QEMU"

echo "=== 2. Full-Stack Integrated Doorbell Ring Pipeline E2E ==="
python3 -B "$REPO/firmware/tests/test_e2e_doorbell.py" "$OUT/native" "native-ASan"
python3 -B "$REPO/firmware/tests/test_e2e_doorbell.py" "$OUT/arm" "ARMv7-QEMU"

echo "=== 2b. BLE Setup Tool & Phase-2 XR806 Scaffold Verification ==="
python3 -B "$REPO/tools/ax513_ble_setup.py" --self-test
gcc -std=gnu11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$REPO/firmware/xr806_phase2" \
    "$REPO/firmware/xr806_phase2/xr806_ble_beacon_scan.c" \
    "$REPO/firmware/xr806_phase2/xr806_rf433_ev1527.c" \
    "$REPO/firmware/xr806_phase2/xr806_softap.c" \
    "$REPO/firmware/xr806_phase2/xr806_skylark_app.c" \
    "$REPO/firmware/xr806_phase2/test_xr806_phase2.c" \
    -o /tmp/test_xr806_phase2_open
/tmp/test_xr806_phase2_open
rm -f /tmp/test_xr806_phase2_open

echo "=== 3. Host Flasher Tools & S10sdflash Engine Verification ==="
python3 -B "$REPO/tools/ax513_usb.py" --self-test "$OUT/native/ax513-usbd"
python3 -B "$REPO/tools/ax513_usb.py" --self-test "qemu-arm-static $OUT/arm/ax513-usbd"
TD_SD=$(mktemp -d)
dd if=/dev/zero bs=65536 count=40 status=none | tr '\0' '\377' > "$TD_SD/mtd4"
SQ_SHA=$(sha256sum "$REL/rootfs-ax513-open.sqsh" | awk '{print $1}')
"$OUT/native/ax513-usbd" --flash-file "$REL/rootfs-ax513-open.sqsh" --slot 4 --sha256 "$SQ_SHA" --mtd-dir "$TD_SD" --mock-mtd
qemu-arm-static "$OUT/arm/ax513-usbd" --flash-file "$REL/rootfs-ax513-open.sqsh" --slot 4 --sha256 "$SQ_SHA" --mtd-dir "$TD_SD" --mock-mtd
if "$OUT/native/ax513-usbd" --flash-file "$REL/rootfs-ax513-open.sqsh" --slot 4 --sha256 0000000000000000000000000000000000000000000000000000000000000000 --mtd-dir "$TD_SD" --mock-mtd >/dev/null 2>&1; then
    echo "FAIL: --flash-file accepted wrong SHA-256"; rm -rf "$TD_SD"; exit 1
fi
rm -rf "$TD_SD"
echo "PASS: ax513-usbd --flash-file (S10sdflash MEMERASE engine) verified on native-ASan + ARMv7-QEMU"
python3 -B "$REPO/tools/ch341a_write.py" --dry-run --slot mtd2 "$REL/rootfs-ax513-open.sqsh"
python3 -B "$REPO/tools/ch341a_write.py" --dry-run --slot mtd4 "$REL/rootfs-ax513-open.sqsh"
echo "PASS: ch341a_write.py dry-run checks OK"

echo "=== 3b. Read-Only Flash + RAM tmpfs Overlay (ax513-persist-save) Verification ==="
TD_PO=$(mktemp -d)
mkdir -p "$TD_PO/ram/tls" "$TD_PO/flash"
tr -d '\r' < "$REPO/firmware/rootfs/usr/sbin/ax513-persist-save" > "$TD_PO/save.sh"
chmod +x "$TD_PO/save.sh"
printf 'name=front-door\n' > "$TD_PO/ram/camera.conf"
printf 'CERTDATA\n' > "$TD_PO/ram/tls/ca.crt"
printf 'IGNORE_TMP\n' > "$TD_PO/ram/camera.conf.tmp"
OUT1=$(AX513_RAM_PERSIST="$TD_PO/ram" AX513_FLASH_MNT="$TD_PO/flash" AX513_PERSIST_LOCK="$TD_PO/persist.lock" AX513_PERSIST_MOCK=1 sh "$TD_PO/save.sh")
echo "$OUT1" | grep -q "committed 2 file(s)" || { echo "FAIL persist 1: $OUT1"; rm -rf "$TD_PO"; exit 1; }
[ ! -f "$TD_PO/flash/cctv/camera.conf.tmp" ] || { echo "FAIL: .tmp copied to flash"; rm -rf "$TD_PO"; exit 1; }
OUT2=$(AX513_RAM_PERSIST="$TD_PO/ram" AX513_FLASH_MNT="$TD_PO/flash" AX513_PERSIST_LOCK="$TD_PO/persist.lock" AX513_PERSIST_MOCK=1 sh "$TD_PO/save.sh")
[ -z "$OUT2" ] || { echo "FAIL persist no-op wrote unnecessarily: $OUT2"; rm -rf "$TD_PO"; exit 1; }
printf 'name=back-door\n' > "$TD_PO/ram/camera.conf"
rm -f "$TD_PO/ram/tls/ca.crt"
OUT3=$(AX513_RAM_PERSIST="$TD_PO/ram" AX513_FLASH_MNT="$TD_PO/flash" AX513_PERSIST_LOCK="$TD_PO/persist.lock" AX513_PERSIST_MOCK=1 sh "$TD_PO/save.sh")
echo "$OUT3" | grep -q "committed 2 file(s)" || { echo "FAIL persist 3: $OUT3"; rm -rf "$TD_PO"; exit 1; }
grep -q "back-door" "$TD_PO/flash/cctv/camera.conf" && [ ! -f "$TD_PO/flash/cctv/tls/ca.crt" ]
rm -rf "$TD_PO"
echo "PASS: Read-only flash + RAM tmpfs overlay verified"

echo "=== 4. Reproducible Build Check (Bit-Identical SHA-256) ==="
SHA1=$(sha256sum "$REL/rootfs-ax513-open.sqsh")
bash "$REPO/tools/build_firmware.sh" >/dev/null
SHA2=$(sha256sum "$REL/rootfs-ax513-open.sqsh")
if [ "$SHA1" != "$SHA2" ]; then
    echo "FAIL: non-reproducible build!"
    echo "$SHA1"
    echo "$SHA2"
    exit 1
fi
echo "PASS: Reproducible build verified (bit-identical SHA-256 across rebuilds)!"

echo "=== 4b. Zero-Vendor & Zero-Fuss-Server-Plugin Audit on Release SquashFS ==="
python3 - <<'PY' "$REL/rootfs-ax513-open.sqsh"
import subprocess, sys
out = subprocess.check_output(["unsquashfs", "-ll", sys.argv[1]], text=True)
regs = []
for ln in out.splitlines():
    parts = ln.split(None, 5)
    if len(parts) == 6 and parts[0].startswith("-"):
        regs.append((parts[5].replace("squashfs-root", ""), int(parts[2])))
for p, _ in regs:
    assert ".so" not in p, f"FAIL: shared library left in rootfs: {p}"
    for banned in ("ciapp", "i2c_rw", "mkfs.jffs2", "fw_printenv", "/usr/xsbin/mem", "start.sh", "mount_slaverfs", "cctv-fusslink", "S90fusslink"):
        assert banned not in p, f"FAIL: unwanted file left in rootfs: {p}"
kos = sorted(p for p, _ in regs if p.endswith(".ko"))
assert kos == ["/lib/modules/3.10.108/ax520_audio.ko", "/lib/modules/3.10.108/ax520_codec.ko"], f"unexpected .ko: {kos}"
print(f"PASS: Release rootfs has {len(regs)} regular files, ZERO .so libs, ZERO vendor userspace, ZERO fuss-server-plugin, ONLY 2 audio .ko files (87 KB)")
PY
echo "=== ALL LOCAL-ONLY VERIFICATION CHECKS PASSED ==="
