#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)

echo "== Building ax513-aid (native ASan/UBSan + ARMv7 static HF) =="
gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Wall -Wextra -Werror -I"$ROOT/common" \
    "$ROOT/aid/ax513_aid.c" -lm -o "$OUT/native/ax513-aid"

"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s \
    -Wl,--gc-sections -Wl,--build-id=none -Wall -Wextra -Werror -I"$ROOT/common" \
    "$ROOT/aid/ax513_aid.c" -lm -o "$OUT/arm/ax513-aid"

file "$OUT/arm/ax513-aid"
ls -la "$OUT/arm/ax513-aid"

echo "== Testing ax513-aid (native ASan/UBSan) =="
python3 -B "$ROOT/tests/test_aid.py" "$OUT/native/ax513-aid" "native-ASan"

echo "== Testing ax513-aid (ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_aid.py" "qemu-arm-static $OUT/arm/ax513-aid" "ARMv7-QEMU"

echo "== AX513-AID BUILD & TESTS ALL PASS =="
