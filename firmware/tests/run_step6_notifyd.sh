#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
FUSS="$REPO/third_party/cctv-sd"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)
MBED=$(bash "$FUSS/webapp/tlsd/fetch_mbedtls.sh" | tail -n 1)

W="$HOME/.cache/ax513-mbed-client-objs"
mkdir -p "$W/nat" "$W/arm"
MBED_W="$W"
APP_W=$(mktemp -d "$HOME/.cache/ax513-notifyd.XXXXXX")
trap 'rm -rf "$APP_W"' EXIT
mkdir -p "$APP_W/nat" "$APP_W/arm"

MBED_SRCS=(
  aes.c asn1parse.c asn1write.c base64.c bignum.c bignum_core.c bignum_mod.c bignum_mod_raw.c
  cipher.c cipher_wrap.c constant_time.c ctr_drbg.c ecdh.c ecdsa.c ecp.c ecp_curves.c
  ecp_curves_new.c entropy.c entropy_poll.c gcm.c md.c oid.c pem.c pk.c pk_ecc.c
  pk_wrap.c pkparse.c platform.c platform_util.c rsa.c rsa_alt_helpers.c
  sha1.c sha256.c sha512.c ssl_ciphersuites.c ssl_client.c ssl_msg.c ssl_tls.c
  ssl_tls12_client.c x509.c x509_crt.c
)
LIB_FILES=()
for f in "${MBED_SRCS[@]}"; do
  [ -f "$MBED/library/$f" ] && LIB_FILES+=("$MBED/library/$f")
done

CFLAGS=(
  -I"$ROOT/common" -I"$ROOT/notifyd" -I"$FUSS/sdimage/onvif"
  -I"$MBED/include" -I"$MBED/library"
  "-DMBEDTLS_CONFIG_FILE=\"notifyd_mbedtls_config.h\""
)

echo "== Building ax513-notifyd (native ASan/UBSan + ARMv7 static, ${#LIB_FILES[@]} mbedTLS files) =="
for f in "${LIB_FILES[@]}"; do
  b=$(basename "$f" .c)
  [ -f "$MBED_W/nat/$b.o" ] || gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all "${CFLAGS[@]}" -c "$f" -o "$MBED_W/nat/$b.o"
  [ -f "$MBED_W/arm/$b.o" ] || "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections "${CFLAGS[@]}" -c "$f" -o "$MBED_W/arm/$b.o"
done

gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
  "${CFLAGS[@]}" -c "$FUSS/sdimage/onvif/cctv_crypto.c" -o "$APP_W/nat/cctv_crypto.o"
gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
  "${CFLAGS[@]}" -c "$ROOT/notifyd/ax513_notifyd.c" -o "$APP_W/nat/ax513_notifyd.o"
gcc -fsanitize=address,undefined -fno-sanitize-recover=all "$MBED_W/nat/"*.o "$APP_W/nat/"*.o -o "$OUT/native/ax513-notifyd"

"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections \
  -Wall -Wextra -Werror "${CFLAGS[@]}" -c "$FUSS/sdimage/onvif/cctv_crypto.c" -o "$APP_W/arm/cctv_crypto.o"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections \
  -Wall -Wextra -Werror "${CFLAGS[@]}" -c "$ROOT/notifyd/ax513_notifyd.c" -o "$APP_W/arm/ax513_notifyd.o"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -Wl,--gc-sections -Wl,--build-id=none \
  "$MBED_W/arm/"*.o "$APP_W/arm/"*.o -o "$OUT/arm/ax513-notifyd"

file "$OUT/arm/ax513-notifyd"
ls -la "$OUT/arm/ax513-notifyd"

echo "== Testing ax513-notifyd (native ASan/UBSan) =="
python3 -B "$ROOT/tests/test_notifyd.py" "$OUT/native/ax513-notifyd" "native-ASan"

echo "== Testing ax513-notifyd (ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_notifyd.py" "qemu-arm-static $OUT/arm/ax513-notifyd" "ARMv7-QEMU"

echo "== STEP 6 NOTIFYD ALL PASS =="
