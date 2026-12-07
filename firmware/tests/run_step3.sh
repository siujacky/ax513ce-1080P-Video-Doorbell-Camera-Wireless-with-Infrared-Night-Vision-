#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)

WARN=(-std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -I"$ROOT/common")
ARMF=(-target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--build-id=none)

echo "== Building ax513-wifid (native ASan/UBSan + ARMv7 static) =="
gcc "${WARN[@]}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  "$ROOT/wifid/ax513_wifid.c" -o "$OUT/native/ax513-wifid"
"$ZIG" cc "${ARMF[@]}" "${WARN[@]}" "$ROOT/wifid/ax513_wifid.c" -o "$OUT/arm/ax513-wifid"

echo "== Building ax513-usbd (native ASan/UBSan + ARMv7 static) =="
gcc "${WARN[@]}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  "$ROOT/usbd/ax513_usbd.c" -o "$OUT/native/ax513-usbd"
"$ZIG" cc "${ARMF[@]}" "${WARN[@]}" "$ROOT/usbd/ax513_usbd.c" -o "$OUT/arm/ax513-usbd"

file "$OUT/arm/ax513-wifid" "$OUT/arm/ax513-usbd"
ls -la "$OUT/arm/ax513-wifid" "$OUT/arm/ax513-usbd"

echo "== Running tests (native ASan/UBSan) =="
python3 -B "$ROOT/tests/test_wifid_usbd.py" "$OUT/native/ax513-wifid" "$OUT/native/ax513-usbd" "native-ASan"

echo "== Running tests (ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_wifid_usbd.py" "qemu-arm-static $OUT/arm/ax513-wifid" "qemu-arm-static $OUT/arm/ax513-usbd" "ARMv7-QEMU"

echo "== STEP 3 ALL PASS =="
