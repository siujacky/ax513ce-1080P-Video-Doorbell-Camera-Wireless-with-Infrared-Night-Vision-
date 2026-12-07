#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
FUSS="$REPO/third_party/cctv-sd"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)

WARN=(-std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter)
ARMF=(-target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--build-id=none)

echo "== Building ax513-capture (native ASan/UBSan + ARMv7 static) =="
gcc "${WARN[@]}" -O1 -g -pthread -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"$ROOT/common" -I"$FUSS/sdimage/vf/include" \
  "$ROOT/capture/ax513_capture.c" -lm -pthread -o "$OUT/native/ax513-capture"

"$ZIG" cc "${ARMF[@]}" "${WARN[@]}" \
  -I"$ROOT/common" -I"$FUSS/sdimage/vf/include" \
  "$ROOT/capture/ax513_capture.c" -lm -pthread -o "$OUT/arm/ax513-capture"

echo "== Building vf-rtspd with PCMU audio + ONVIF backchannel (native ASan/UBSan + ARMv7 static) =="
RTSP_SRC=(
  "$ROOT/rtspd/vf_rtspd.c"
  "$FUSS/sdimage/vf/rtspd/src/rtp_h264.c"
  "$FUSS/sdimage/onvif/cctv_auth.c"
  "$FUSS/sdimage/onvif/cctv_crypto.c"
)
gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-parameter -O1 -g \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  -I"$FUSS/sdimage/vf/include" -I"$FUSS/sdimage/vf/rtspd/src" -I"$FUSS/sdimage/onvif" \
  "${RTSP_SRC[@]}" -o "$OUT/native/vf-rtspd"

"$ZIG" cc "${ARMF[@]}" -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wno-unused-parameter \
  -I"$FUSS/sdimage/vf/include" -I"$FUSS/sdimage/vf/rtspd/src" -I"$FUSS/sdimage/onvif" \
  "${RTSP_SRC[@]}" -o "$OUT/arm/vf-rtspd"

file "$OUT/arm/ax513-capture" "$OUT/arm/vf-rtspd"
ls -la "$OUT/arm/ax513-capture" "$OUT/arm/vf-rtspd"

echo "== Running E2E capture + RTSP test (native ASan/UBSan) =="
python3 -B "$ROOT/tests/test_capture.py" "$OUT/native/ax513-capture" "$OUT/native/vf-rtspd" "native-ASan"

echo "== Running E2E capture + RTSP test (ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_capture.py" "qemu-arm-static $OUT/arm/ax513-capture" "qemu-arm-static $OUT/arm/vf-rtspd" "ARMv7-QEMU"

echo "== STEP 4 ALL PASS =="
