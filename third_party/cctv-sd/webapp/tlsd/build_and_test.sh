#!/bin/bash
# SPDX-License-Identifier: MIT
# Builds and tests cctv-tlsd (native ASan/UBSan + ARMv7 static Cortex-A7) using pinned mbedTLS 3.6.3.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
OUT="$HERE/out"
Z="$HOME/cctv-zig/bin/python"
mkdir -p "$OUT" "$HOME/.cache"
W=$(mktemp -d "$HOME/.cache/cctv-tlsd.XXXXXX")
trap 'rm -rf "$W"' EXIT

MBED=$(bash "$HERE/fetch_mbedtls.sh" | tail -n 1)
echo "== 1. Collecting minimal mbedTLS 3.6.3 source list from $MBED"

# Minimal library files required by cctv_mbedtls_config.h
MBED_SRCS=(
  aes.c asn1parse.c asn1write.c base64.c bignum.c bignum_core.c cipher.c cipher_wrap.c
  constant_time.c ctr_drbg.c ecdh.c ecdsa.c ecp.c ecp_curves.c entropy.c entropy_poll.c
  gcm.c md.c oid.c pem.c pk.c pk_ecc.c pk_wrap.c pkparse.c pkwrite.c platform.c platform_util.c
  sha1.c sha256.c sha512.c ssl_ciphersuites.c ssl_msg.c ssl_srv.c ssl_tls.c
  x509.c x509_create.c x509_crt.c x509write.c x509write_crt.c
)
# Only include files that exist in mbedTLS 3.6.3 (filter cleanly)
LIB_FILES=()
for f in "${MBED_SRCS[@]}"; do
  [ -f "$MBED/library/$f" ] && LIB_FILES+=("$MBED/library/$f")
done
# Also add mbedtls_config-required helpers if present
for f in bignum_mod.c bignum_mod_raw.c ecp_curves_new.c ssl_tls12_server.c; do
  [ -f "$MBED/library/$f" ] && LIB_FILES+=("$MBED/library/$f")
done

CFLAGS_COMMON=(-I"$HERE" -I"$MBED/include" -I"$MBED/library" "-DMBEDTLS_CONFIG_FILE=\"cctv_mbedtls_config.h\"")

echo "== 2. Building native ASan/UBSan cctv-tlsd (${#LIB_FILES[@]} mbedTLS files)"
mkdir -p "$W/nat" "$W/arm"
for f in "${LIB_FILES[@]}"; do
  b=$(basename "$f" .c)
  gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    "${CFLAGS_COMMON[@]}" -c "$f" -o "$W/nat/$b.o"
done
gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Wall -Wextra -Werror "${CFLAGS_COMMON[@]}" -c "$HERE/cctv_tlsd.c" -o "$W/nat/cctv_tlsd.o"
gcc -fsanitize=address,undefined -fno-sanitize-recover=all "$W/nat/"*.o -o "$OUT/cctv-tlsd-native"

echo "== 3. Building static ARMv7 Cortex-A7 cctv-tlsd"
for f in "${LIB_FILES[@]}"; do
  b=$(basename "$f" .c)
  "$Z" -m ziglang cc -target arm-linux-musleabihf -mcpu=cortex_a7 -Os -ffunction-sections -fdata-sections \
    "${CFLAGS_COMMON[@]}" -c "$f" -o "$W/arm/$b.o"
done
"$Z" -m ziglang cc -target arm-linux-musleabihf -mcpu=cortex_a7 -Os -ffunction-sections -fdata-sections \
  -Wall -Wextra -Werror "${CFLAGS_COMMON[@]}" -c "$HERE/cctv_tlsd.c" -o "$W/arm/cctv_tlsd.o"
"$Z" -m ziglang cc -target arm-linux-musleabihf -mcpu=cortex_a7 -Os -static -s -Wl,--gc-sections \
  "$W/arm/"*.o -o "$OUT/cctv-tlsd"

file "$OUT/cctv-tlsd" | grep -q "ARM.*statically linked"
! strings "$OUT/cctv-tlsd" | grep -Eq '^(eventfd2?|timerfd_create)$' || { echo "FAIL: eventfd/timerfd in cctv-tlsd"; exit 1; }
SZ=$(stat -c %s "$OUT/cctv-tlsd")
echo "   cctv-tlsd: $SZ bytes"

# Check XZ compressed contribution
mksquashfs "$OUT/cctv-tlsd" "$W/t.sq" -comp xz -b 64K -noappend -quiet -no-progress > /dev/null
echo "   cctv-tlsd XZ compressed: $(stat -c %s "$W/t.sq") bytes"

echo "== 4. BusyBox ash syntax check on S99tlsd"
CACHE_REPO="${CACHE_REPO:-/mnt/c/cctv-1}"
BB_SQ="$REPO/sdimage/release/v0.8/rootfs.sq"
[ -f "$BB_SQ" ] || BB_SQ="$CACHE_REPO/sdimage/release/v0.8/rootfs.sq"
unsquashfs -q -no-xattrs -d "$W/bb" "$BB_SQ" bin/busybox > /dev/null
tr -d '\r' < "$HERE/S99tlsd" > "$W/S99tlsd"
qemu-arm-static "$W/bb/bin/busybox" sh -n "$W/S99tlsd"

echo "== 5. Running end-to-end TLS/WSS/CA tests (native ASan/UBSan + ARMv7 QEMU)"
python3 -B "$HERE/test_tlsd.py" "$OUT/cctv-tlsd-native" "native-ASan"
python3 -B "$HERE/test_tlsd.py" "qemu-arm-static $OUT/cctv-tlsd" "ARMv7-QEMU"

(cd "$OUT" && sha256sum cctv-tlsd | tee SHA256SUMS)
echo "== ALL CCTV-TLSD BUILDS AND TESTS PASSED =="
