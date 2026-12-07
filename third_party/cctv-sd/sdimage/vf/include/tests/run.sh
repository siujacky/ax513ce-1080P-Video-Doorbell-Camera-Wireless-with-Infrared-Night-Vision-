#!/bin/bash
# vf/include/tests/run.sh - build and run the tests of the shared vf headers.
#   native x86-64 (gcc, ASan + UBSan) and ARM32 (zig cc arm-linux-musleabihf, static, under
#   qemu-arm-static, like the camera's Cortex-A7). Runs niced: other jobs share this PC.
# Usage (WSL):  bash /mnt/c/cctv-1/sdimage/vf/include/tests/run.sh [torture-seconds]
# Build output: ${OUT:-$HOME/vf-architect/build}
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INC=$(cd "$HERE/.." && pwd)
OUT=${OUT:-$HOME/vf-architect/build}
SECS=${1:-4}
mkdir -p "$OUT"
NICE="nice -n 10"
ZIGPY="$HOME/cctv-zig/bin/python"
WARN="-std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Wshadow -Wstrict-prototypes"
fail=0
step() { printf '\n== %s\n' "$*"; }

zcc() { $NICE "$ZIGPY" -m ziglang cc -target arm-linux-musleabihf -mcpu=cortex_a7 "$@"; }
have_zig=1
[ -x "$ZIGPY" ] && "$ZIGPY" -m ziglang version >/dev/null 2>&1 || have_zig=0

step "each header compiles on its own (native + ARM)"
for h in vf_common.h vf_ring.h vf_frames.h vf_audio.h vf_events.h vf_ctl.h vf_isp_api.h hw/xm_mmz.h; do
  printf '#include "%s"\n#include "%s"\nint main(void){return 0;}\n' "$INC/$h" "$INC/$h" > "$OUT/self.c"
  $NICE gcc $WARN -c "$OUT/self.c" -o "$OUT/self.o" || { echo "FAIL native: $h"; fail=1; }
  if [ $have_zig = 1 ]; then
    zcc $WARN -c "$OUT/self.c" -o "$OUT/self_arm.o" || { echo "FAIL arm: $h"; fail=1; }
  fi
  echo "ok $h"
done

step "native build (ASan + UBSan)"
SAN="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
for t in test_ring test_misc test_torture test_layout; do
  $NICE gcc $WARN $SAN "$HERE/$t.c" -o "$OUT/$t" || { echo "FAIL build $t"; fail=1; }
done

step "native run"
$NICE "$OUT/test_ring" || fail=1
$NICE "$OUT/test_misc" || fail=1
$NICE "$OUT/test_torture" "$SECS" 3 || fail=1
"$OUT/test_layout" > "$OUT/layout_native.txt"

if [ $have_zig = 1 ] && command -v qemu-arm-static >/dev/null; then
  step "ARM32 build (zig cc, static musl, -O2) + run under qemu-arm-static"
  for t in test_ring test_misc test_torture test_layout; do
    zcc $WARN -O2 -static "$HERE/$t.c" -o "$OUT/${t}_arm" || { echo "FAIL arm build $t"; fail=1; }
  done
  $NICE qemu-arm-static "$OUT/test_ring_arm" || fail=1
  $NICE qemu-arm-static "$OUT/test_misc_arm" || fail=1
  $NICE qemu-arm-static "$OUT/test_torture_arm" "$SECS" 2 || fail=1
  qemu-arm-static "$OUT/test_layout_arm" > "$OUT/layout_arm.txt"
  step "shared layouts: ARM32 == x86-64"
  if diff -u "$OUT/layout_native.txt" "$OUT/layout_arm.txt"; then
    echo "identical ($(wc -l < "$OUT/layout_arm.txt") lines)"
  else
    echo "FAIL: layouts differ"; fail=1
  fi
else
  echo "SKIP ARM: zig ($ZIGPY) or qemu-arm-static missing"; fail=1
fi

step "hwfacts tool"
if python3 -I "$INC/tools/test_hwfacts.py"; then :; else fail=1; fi
python3 -I "$INC/tools/hwfacts.py" lint "$INC" || fail=1

echo
[ $fail = 0 ] && echo "ALL OK" || echo "SOME TESTS FAILED"
exit $fail
