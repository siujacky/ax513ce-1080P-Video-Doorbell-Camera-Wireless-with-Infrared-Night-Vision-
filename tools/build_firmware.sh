#!/bin/bash
# SPDX-License-Identifier: MIT
# Reproducible from-scratch build of ax513-open-doorbell v1.2 — 100% local-only AX513CE Doorbell firmware
# (ZERO vendor cloud, ZERO fuss-server-plugin / cctv-fusslink, ZERO copied vendor userspace binaries).
#
# Every userspace binary is self-compiled static ARMv7 Cortex-A7 HF musl (10 clean C daemons + upstream
# GPLv2 BusyBox 1.36.1). Only the 2 required hardware audio kernel modules (ax520_audio.ko, ax520_codec.ko =
# 87 KB) are extracted from your own backed-up stock ROM dump (STOCK_ROM=...) or pre-extracted KO_DIR=...
#
# Outputs:
#   release/rootfs-ax513-open.sqsh     (LZO 64 KiB blocks, <= 3,648 KiB)
#   release/SHA256SUMS.txt
# Optional (only when BUILD_FULL_16MB=1 and STOCK_ROM is provided; .gitignored):
#   build/ax513_open_16mb_full.bin     (Combined 16 MiB SPI NOR image for CH341A recovery)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THIRD="$REPO/third_party/cctv-sd"
ARM_DIR="$REPO/firmware/out/arm"
OVERLAY="$REPO/firmware/rootfs"
REL="$REPO/release"
mkdir -p "$REL"

# Locate stock ROM dump or pre-extracted audio kernel modules (NEVER commit STOCK_ROM to git!)
if [ -z "${STOCK_ROM:-}" ]; then
    for cand in "$REPO/xm25qh128c_rom.bin" "$REPO/../xm25qh128c_rom.bin"; do
        if [ -f "$cand" ]; then STOCK_ROM="$cand"; break; fi
    done
fi

[ -f "$ARM_DIR/busybox" ] || { echo "FAIL: missing compiled GPLv2 $ARM_DIR/busybox (run tools/build_busybox.sh)"; exit 1; }

W=$(mktemp -d "$HOME/.cache/ax513-open-fwbuild.XXXXXX")
trap 'rm -rf "$W"' EXIT

if [ -n "${KO_DIR:-}" ] && [ -f "$KO_DIR/ax520_audio.ko" ] && [ -f "$KO_DIR/ax520_codec.ko" ]; then
    echo "== 1. Using pre-extracted hardware audio kernel modules from $KO_DIR =="
    mkdir -p "$W/stock/lib/modules/3.10.108"
    cp "$KO_DIR/ax520_audio.ko" "$W/stock/lib/modules/3.10.108/ax520_audio.ko"
    cp "$KO_DIR/ax520_codec.ko" "$W/stock/lib/modules/3.10.108/ax520_codec.ko"
elif [ -n "${STOCK_ROM:-}" ] && [ -f "$STOCK_ROM" ]; then
    GOT_SHA=$(sha256sum "$STOCK_ROM" | awk '{print $1}')
    echo "== 1. Extracting 2 audio .ko modules from stock ROM ($GOT_SHA) =="
    dd if="$STOCK_ROM" bs=65536 skip=60 count=57 status=none of="$W/stock_mtd2.sqsh"
    unsquashfs -q -no-xattrs -d "$W/stock" "$W/stock_mtd2.sqsh" \
        lib/modules/3.10.108/ax520_audio.ko \
        lib/modules/3.10.108/ax520_codec.ko >/dev/null
else
    echo "FAIL: set STOCK_ROM=/path/to/xm25qh128c_rom.bin or KO_DIR=/path/to/audio_ko_dir"
    exit 1
fi

echo "== 2. Building 100% from-scratch FHS rootfs (zero copied vendor userspace binaries or uClibc) =="
mkdir -p \
    "$W/root/bin" \
    "$W/root/sbin" \
    "$W/root/usr/bin" \
    "$W/root/usr/sbin" \
    "$W/root/usr/share/ax513/voice" \
    "$W/root/usr/share/cctv" \
    "$W/root/etc/init.d" \
    "$W/root/etc/hotplug" \
    "$W/root/lib/modules/3.10.108" \
    "$W/root/lib/firmware/vedfw" \
    "$W/root/dev" \
    "$W/root/proc" \
    "$W/root/sys" \
    "$W/root/tmp" \
    "$W/root/run" \
    "$W/root/var" \
    "$W/root/root" \
    "$W/root/home" \
    "$W/root/mnt/flash" \
    "$W/root/mnt/persist" \
    "$W/root/mnt/sdcard" \
    "$W/root/system"

# Copy ONLY the 2 required AX520 hardware audio kernel modules (87 KB)
install -m 0644 "$W/stock/lib/modules/3.10.108/ax520_audio.ko" "$W/root/lib/modules/3.10.108/ax520_audio.ko"
install -m 0644 "$W/stock/lib/modules/3.10.108/ax520_codec.ko" "$W/root/lib/modules/3.10.108/ax520_codec.ko"

# Install fresh self-compiled static GPLv2 BusyBox 1.36.1 + generate POSIX applet symlinks
install -m 0755 "$ARM_DIR/busybox" "$W/root/bin/busybox"
ln -sf bin/busybox "$W/root/linuxrc"
while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    [ "$rel" = "bin/busybox" ] && continue
    case "$rel" in
        bin/*)      ln -sf busybox "$W/root/$rel" ;;
        sbin/*)     ln -sf ../bin/busybox "$W/root/$rel" ;;
        usr/bin/*)  ln -sf ../../bin/busybox "$W/root/$rel" ;;
        usr/sbin/*) ln -sf ../../bin/busybox "$W/root/$rel" ;;
    esac
done < <(qemu-arm-static "$ARM_DIR/busybox" --list-full)

# Symlink /etc/resolv.conf -> /tmp/resolv.conf so ax513-wifid updates DNS on read-only SquashFS
ln -sf /tmp/resolv.conf "$W/root/etc/resolv.conf"

echo "== 3. Installing 10 clean local-only static ARMv7 daemons, voice prompts, OpenAPI docs, and clean /etc =="
BINS=(
    ax513-wifid
    ax513-usbd
    ax513-capture
    ax513-notifyd
    ax513-qrsetup
    ax513-aid
    vf-rtspd
    onvifd
    cctv-mediad
    cctv-tlsd
)
for b in "${BINS[@]}"; do
    [ -f "$ARM_DIR/$b" ] || { echo "FAIL: missing $ARM_DIR/$b"; exit 1; }
    install -m 0755 "$ARM_DIR/$b" "$W/root/usr/sbin/$b"
done

# Install all mastered 16 kHz wideband G.711 mu-law voice prompts & spoken IP digit clips (deterministic order)
while IFS= read -r vpath; do
    [ -f "$vpath" ] || continue
    install -m 0644 "$vpath" "$W/root/usr/share/ax513/voice/$(basename "$vpath")"
done < <(LC_ALL=C find "$REPO/firmware/voice" -maxdepth 1 -type f -name '*.ulaw' | LC_ALL=C sort)

# Install offline Swagger UI & local-only OpenAPI schema
[ -f "$THIRD/webapp/on_camera/docs_v010.html" ] && install -m 0644 "$THIRD/webapp/on_camera/docs_v010.html" "$W/root/usr/share/cctv/docs.html"
[ -f "$THIRD/webapp/on_camera/openapi.json" ]  && install -m 0644 "$THIRD/webapp/on_camera/openapi.json"  "$W/root/usr/share/cctv/openapi.json"

# Install LF-stripped clean /etc files & init scripts
for f in inittab fstab profile passwd group hosts mdev.conf sysctl.conf; do
    tr -d '\r' < "$OVERLAY/etc/$f" > "$W/root/etc/$f"
    chmod 0644 "$W/root/etc/$f"
done
for f in "$OVERLAY/etc/hotplug/"*; do
    [ -f "$f" ] || continue
    bn=$(basename "$f")
    tr -d '\r' < "$f" > "$W/root/etc/hotplug/$bn"
    chmod 0755 "$W/root/etc/hotplug/$bn"
done
for f in "$OVERLAY/etc/init.d/"*; do
    bn=$(basename "$f")
    tr -d '\r' < "$f" > "$W/root/etc/init.d/$bn"
    chmod 0755 "$W/root/etc/init.d/$bn"
done
for f in "$OVERLAY/usr/sbin/"*; do
    [ -f "$f" ] || continue
    bn=$(basename "$f")
    tr -d '\r' < "$f" > "$W/root/usr/sbin/$bn"
    chmod 0755 "$W/root/usr/sbin/$bn"
done

# Record build version manifest
cat > "$W/root/etc/ax513-release" <<'EOF'
NAME="ax513-open-doorbell"
VERSION="1.2.0"
MODEL="AX513CE-Doorbell"
USERLAND="100% open-source static ARMv7 musl (10 local-only daemons + GPLv2 BusyBox 1.36.1, zero uClibc)"
CLOUD="none (100% local LAN RTSP/ONVIF/HTTPS + BLE/QR/USB setup + 0.5 TOPS NPU + local webhooks, zero fuss-server-plugin)"
EOF

echo "== 4. Auditing every ARMv7 binary (ELF ABI, zero shared libs, Linux 3.10.108 syscall hygiene) =="
ALL_ELF=("${BINS[@]/#/usr/sbin/}" "bin/busybox")
for rel in "${ALL_ELF[@]}"; do
    p="$W/root/$rel"
    file "$p" | grep -q "ELF 32-bit LSB executable, ARM, EABI5.*statically linked" || { echo "FAIL: bad ELF $rel"; exit 1; }
    if strings "$p" | grep -Eq '^(eventfd2?|timerfd_create|getrandom)$'; then
        echo "FAIL: unsupported Linux > 3.10 syscall found in $rel"
        exit 1
    fi
done
SO_FOUND=$(find "$W/root" -name "*.so*" -o -name "i2c_rw" -o -name "mkfs.jffs2" -o -name "fw_printenv" -o -name "ciapp" -o -name "cctv-fusslink" -o -name "S90fusslink" || true)
if [ -n "$SO_FOUND" ]; then
    echo "FAIL: unwanted shared lib, vendor binary, or fusslink file in rootfs: $SO_FOUND"
    exit 1
fi
KO_LIST=$(find "$W/root" -name "*.ko" | sort)
KO_CNT=$(echo "$KO_LIST" | wc -l)
[ "$KO_CNT" -eq 2 ] || { echo "FAIL: expected exactly 2 audio .ko files, got $KO_CNT: $KO_LIST"; exit 1; }
echo "   All ${#ALL_ELF[@]} static ARMv7 HF binaries passed ELF + syscall audit; ZERO .so libs; ONLY 2 audio .ko files"

echo "== 5. Checking BusyBox 1.36.1 ash syntax & applet availability =="
for shf in "$W/root/etc/profile" "$W/root/etc/hotplug/"* "$W/root/etc/init.d/"* "$W/root/usr/sbin/ax513-persist-save"; do
    qemu-arm-static "$W/root/bin/busybox" sh -n "$shf"
done
python3 - <<'PY' "$W/root"
import subprocess, sys
root = sys.argv[1]
have = set(subprocess.check_output(["qemu-arm-static", f"{root}/bin/busybox", "--list"], text=True).splitlines())
used = ["awk", "basename", "cat", "chmod", "chown", "cp", "devmem", "echo", "flash_eraseall",
        "grep", "hostname", "ifconfig", "insmod", "kill", "killall", "mdev", "mkdir", "mknod",
        "mount", "mv", "ps", "reboot", "rm", "sed", "sh", "sha256sum", "sha3sum", "sleep", "sync", "touch", "umount"]
miss = [u for u in used if u not in have]
assert not miss, f"Missing BusyBox applets used by init scripts: {miss}"
PY
echo "   All $(ls "$W/root/etc/init.d/"* | wc -l) init scripts + hotplug + /etc/profile + ax513-persist-save passed GPLv2 BusyBox 1.36.1 audit"

echo "== 6. Auditing ZERO stock cloud & ZERO fuss-server-plugin artifacts in staged rootfs =="
BAD=$(grep -rIilE 'gdxp\.com|aiwit|libesi2|EKDB_ni&Hb|eead%Hb27Zf|iot-as-mqtt\.cn-shanghai|aliyuncs\.com|ciapp|fuss-cam\.us|cctv-fusslink|/api/fusscam|p_fusscam' "$W/root" || true)
if [ -n "$BAD" ]; then
    echo "FAIL: stock cloud or fuss-server-plugin reference found in: $BAD"
    exit 1
fi
echo "   Zero stock cloud & zero fuss-server-plugin strings present in staged rootfs!"

echo "== 7. Packing reproducible LZO SquashFS (64 KiB blocks, <= 3,648 KiB) =="
SQSH_OUT="$REL/rootfs-ax513-open.sqsh"
mksquashfs "$W/root" "$W/rootfs.sqsh" \
    -comp lzo -b 65536 -all-root -no-xattrs -mkfs-time 0 -all-time 0 -noappend -quiet -no-progress >/dev/null
SZ=$(stat -c %s "$W/rootfs.sqsh")
MAX_SZ=3735552
echo "   rootfs-ax513-open.sqsh size: $SZ bytes ($((SZ / 1024)) KiB) / $((MAX_SZ / 1024)) KiB limit ($(( (MAX_SZ - SZ) / 1024 )) KiB free)"
if [ "$SZ" -gt "$MAX_SZ" ]; then
    echo "FAIL: SquashFS exceeds 3,648 KiB mtd2 partition!"
    exit 1
fi
cp "$W/rootfs.sqsh" "$SQSH_OUT"
unsquashfs -s "$SQSH_OUT" | grep -E 'SQUASHFS|Compression|Block size|Filesystem size'

if [ "${BUILD_FULL_16MB:-0}" = "1" ] && [ -n "${STOCK_ROM:-}" ] && [ -f "$STOCK_ROM" ]; then
    echo "== 8. Building optional local 16 MiB SPI NOR recovery image (into .gitignored build/) =="
    mkdir -p "$REPO/build"
    FULL_OUT="$REPO/build/ax513_open_16mb_full.bin"
    python3 - <<'PY' "$STOCK_ROM" "$SQSH_OUT" "$FULL_OUT"
import sys
stock_path, sqsh_path, full_path = sys.argv[1:4]
rom = bytearray(open(stock_path, "rb").read())
sqsh = open(sqsh_path, "rb").read()
assert len(rom) == 16 * 1024 * 1024
PART_SZ = 0x390000
assert len(sqsh) <= PART_SZ and sqsh[:4] == b"hsqs"
padded = sqsh + b"\xff" * (PART_SZ - len(sqsh))
orig = bytes(rom)
rom[0x3C0000:0x3C0000 + PART_SZ] = padded
rom[0xAE0000:0xAE0000 + PART_SZ] = padded
for name, start, end in [("mtd0",0,0x30000),("mtd1",0x30000,0x3C0000),("mtd3",0x750000,0xAE0000),
                         ("mtd5",0xE70000,0xED0000),("mtd6",0xED0000,0xFD0000),("mtd7-9",0xFD0000,0x1000000)]:
    assert rom[start:end] == orig[start:end], f"FAIL: {name} modified!"
open(full_path, "wb").write(rom)
print(f"   Wrote {full_path} ({len(rom)} bytes); untouched partitions verified bit-identical!")
PY
fi

(cd "$REL" && sha256sum rootfs-ax513-open.sqsh > SHA256SUMS.txt && cat SHA256SUMS.txt)
echo "== LOCAL-ONLY FIRMWARE BUILD COMPLETE =="
