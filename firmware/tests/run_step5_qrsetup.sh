#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
FUSS="$REPO/third_party/cctv-sd"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)

QUIRC_SRCS=(
  "$FUSS/webapp/qr_setup/quirc/quirc.c"
  "$FUSS/webapp/qr_setup/quirc/decode.c"
  "$FUSS/webapp/qr_setup/quirc/identify.c"
  "$FUSS/webapp/qr_setup/quirc/version_db.c"
)
SRCS=(
  "$ROOT/qrsetup/ax513_qrsetup.c"
  "$FUSS/webapp/qr_setup/wifi_qr.c"
  "$FUSS/sdimage/onvif/cctv_crypto.c"
)
INCS=(
  -I"$ROOT/common"
  -I"$FUSS/sdimage/vf/include"
  -I"$FUSS/webapp/qr_setup"
  -I"$FUSS/webapp/qr_setup/quirc"
  -I"$FUSS/sdimage/onvif"
)

W=$(mktemp -d "$HOME/.cache/ax513-qrsetup.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/nat" "$W/arm"

echo "== Building ax513-qrsetup (native ASan/UBSan + ARMv7 static) =="
for f in "${QUIRC_SRCS[@]}"; do
  b=$(basename "$f" .c)
  gcc -std=gnu11 -O1 -g -w -fsanitize=address "${INCS[@]}" -c "$f" -o "$W/nat/$b.o"
  "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -w -ffunction-sections -fdata-sections "${INCS[@]}" -c "$f" -o "$W/arm/$b.o"
done
for f in "${SRCS[@]}"; do
  b=$(basename "$f" .c)
  gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror "${INCS[@]}" -c "$f" -o "$W/nat/$b.o"
  "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections -Wall -Wextra -Werror "${INCS[@]}" -c "$f" -o "$W/arm/$b.o"
done

gcc -fsanitize=address,undefined -fno-sanitize-recover=all "$W/nat/"*.o -lm -o "$OUT/native/ax513-qrsetup"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -Wl,--gc-sections -Wl,--build-id=none "$W/arm/"*.o -lm -o "$OUT/arm/ax513-qrsetup"

file "$OUT/arm/ax513-qrsetup"
ls -la "$OUT/arm/ax513-qrsetup"

echo "== Testing ax513-qrsetup (native ASan/UBSan) =="
python3 -B "$ROOT/tests/test_qrsetup.py" "$OUT/native/ax513-qrsetup" "native-ASan"

echo "== Testing ax513-qrsetup (ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_qrsetup.py" "qemu-arm-static $OUT/arm/ax513-qrsetup" "ARMv7-QEMU"

echo "== STEP 5 QRSETUP ALL PASS =="
