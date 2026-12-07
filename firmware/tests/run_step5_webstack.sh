#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
FUSS="$REPO/third_party/cctv-sd"
OUT="$ROOT/out"
mkdir -p "$OUT/native" "$OUT/arm"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)
MBED=$(bash "$FUSS/webapp/tlsd/fetch_mbedtls.sh" | tail -n 1)

W=$(mktemp -d "$HOME/.cache/ax513-webstack.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/onvif_tree/sdimage" "$W/mediad" "$W/fusslink" "$W/tlsd"

echo "== 1. Building cctv-mediad (AX513CE low-RAM 1.5 MiB pool + passwordless LAN PTT) =="
python3 - <<'PY' "$FUSS/webapp/on_camera/cctv_mediad.c" "$W/mediad/cctv_mediad.c"
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    s = f.read()
old_pool = "#define AU_POOL_MAX         (4u << 20)"
new_pool = "#define AU_POOL_MAX         (1536u << 10)"
assert s.count(old_pool) == 1, "AU_POOL_MAX anchor mismatch"
s = s.replace(old_pool, new_pool, 1)
# AX513CE: allow Push-to-Talk on LAN without forcing a web password (still requires same-origin + single-use HMAC 't' token + single-talker lock)
old_talk = (
    '    if (want == CK_WS_TALK && !g_pass[0]) {\n'
    '        http_refuse(c, 403, "set a camera password before using two-way talk");\n'
    '        return;\n'
    '    }\n'
)
new_talk = (
    '    /* AX513CE: Push-to-Talk permitted on LAN with same-origin + single-use HMAC \'t\' token even without password */\n'
)
assert s.count(old_talk) == 1, "CK_WS_TALK password gate anchor mismatch"
s = s.replace(old_talk, new_talk, 1)
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
PY
gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
  -I"$FUSS/sdimage/onvif" "$W/mediad/cctv_mediad.c" "$FUSS/sdimage/onvif/cctv_crypto.c" -lm \
  -o "$OUT/native/cctv-mediad"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -Wl,--gc-sections -Wl,--build-id=none \
  -Wall -Wextra -Werror -I"$FUSS/sdimage/onvif" "$W/mediad/cctv_mediad.c" "$FUSS/sdimage/onvif/cctv_crypto.c" -lm \
  -o "$OUT/arm/cctv-mediad"
echo "   cctv-mediad ARMv7: $(stat -c %s "$OUT/arm/cctv-mediad") B"

echo "== 2. Building cctv-tlsd (HTTPS/WSS reverse proxy + ECDSA P-256 CA) =="
python3 - <<'PY' "$FUSS/webapp/tlsd/cctv_tlsd.c" "$W/tlsd/cctv_tlsd.c"
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    s = f.read()
old_ca = (
    '            "X-Frame-Options: DENY\\r\\n"\n'
    '            "Cross-Origin-Resource-Policy: same-origin\\r\\n"\n'
)
new_ca = (
    '            "X-Frame-Options: DENY\\r\\n"\n'
    '            "Referrer-Policy: no-referrer\\r\\n"\n'
    '            "Cross-Origin-Resource-Policy: same-origin\\r\\n"\n'
)
assert s.count(old_ca) == 1, "cctv_tlsd /ca.crt headers anchor mismatch"
s = s.replace(old_ca, new_ca, 1)
with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
PY
TLS_CACHE="$HOME/.cache/ax513-mbed-tlsd-objs"
mkdir -p "$TLS_CACHE/nat" "$TLS_CACHE/arm"
TLSD_MBED_SRCS=(
  aes.c asn1parse.c asn1write.c base64.c bignum.c bignum_core.c bignum_mod.c bignum_mod_raw.c
  cipher.c cipher_wrap.c constant_time.c ctr_drbg.c ecdh.c ecdsa.c ecp.c ecp_curves.c
  ecp_curves_new.c entropy.c entropy_poll.c gcm.c md.c oid.c pem.c pk.c pk_ecc.c
  pk_wrap.c pkparse.c pkwrite.c platform.c platform_util.c sha1.c sha256.c sha512.c
  ssl_ciphersuites.c ssl_msg.c ssl_srv.c ssl_tls.c ssl_tls12_server.c
  x509.c x509_create.c x509_crt.c x509write.c x509write_crt.c
)
TLSD_CFLAGS=(-I"$FUSS/webapp/tlsd" -I"$MBED/include" -I"$MBED/library" "-DMBEDTLS_CONFIG_FILE=\"cctv_mbedtls_config.h\"")
for f in "${TLSD_MBED_SRCS[@]}"; do
  [ -f "$MBED/library/$f" ] || continue
  b=$(basename "$f" .c)
  [ -f "$TLS_CACHE/nat/$b.o" ] || gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all "${TLSD_CFLAGS[@]}" -c "$MBED/library/$f" -o "$TLS_CACHE/nat/$b.o"
  [ -f "$TLS_CACHE/arm/$b.o" ] || "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections "${TLSD_CFLAGS[@]}" -c "$MBED/library/$f" -o "$TLS_CACHE/arm/$b.o"
done
gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
  "${TLSD_CFLAGS[@]}" -c "$W/tlsd/cctv_tlsd.c" -o "$W/tlsd/cctv_tlsd_nat.o"
gcc -fsanitize=address,undefined -fno-sanitize-recover=all "$TLS_CACHE/nat/"*.o "$W/tlsd/cctv_tlsd_nat.o" -o "$OUT/native/cctv-tlsd"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -ffunction-sections -fdata-sections -Wall -Wextra -Werror \
  "${TLSD_CFLAGS[@]}" -c "$W/tlsd/cctv_tlsd.c" -o "$W/tlsd/cctv_tlsd_arm.o"
"$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -Wl,--gc-sections -Wl,--build-id=none \
  "$TLS_CACHE/arm/"*.o "$W/tlsd/cctv_tlsd_arm.o" -o "$OUT/arm/cctv-tlsd"
echo "   cctv-tlsd ARMv7: $(stat -c %s "$OUT/arm/cctv-tlsd") B"

echo "== 3. Building onvifd (AX513CE Local-Only Doorbell Edition, ZERO fuss-server-plugin) =="
cp -r "$FUSS/sdimage/onvif" "$W/onvif_tree/sdimage/onvif"
rm -rf "$W/onvif_tree/sdimage/onvif/build"
(cd "$W/onvif_tree" && patch -p1 --fuzz=0 < "$FUSS/webapp/on_camera/onvifd-nonvendor-api.diff" >/dev/null)
if [ -f "$FUSS/sdimage/vf/onvifd/onvifd-vf-health.diff" ]; then
  (cd "$W/onvif_tree" && patch -p1 --fuzz=0 < "$FUSS/sdimage/vf/onvifd/onvifd-vf-health.diff" >/dev/null)
fi
cp "$FUSS/webapp/on_camera/index_v09.html" "$W/onvif_tree/sdimage/onvif/web/index.html"
cp "$FUSS/webapp/on_camera/setup_v09.html" "$W/onvif_tree/sdimage/onvif/web/setup.html"
python3 -B "$ROOT/onvif/patch_ax513_onvifd.py" \
  "$W/onvif_tree/sdimage/onvif/onvifd.c" \
  "$W/onvif_tree/sdimage/onvif/web/index.html"

# Verify embedded JS syntax with Node before embedding
node -e '
const fs = require("fs");
const h = fs.readFileSync(process.argv[1], "utf8");
const m = [...h.matchAll(/<script>([\s\S]*?)<\/script>/g)];
const js = m[m.length - 1][1];
new Function(js);
console.log("   index.html JS syntax check OK (" + js.length + " bytes)");
' "$W/onvif_tree/sdimage/onvif/web/index.html"

ONVIF_SRCS="onvifd.c cctv_crypto.c cctv_auth.c dhcpd_min.c dnscap_min.c mdns_min.c wpactl_min.c gpio_min.c"
(
  cd "$W/onvif_tree/sdimage/onvif"
  python3 -I web/embed.py >/dev/null
  gcc -std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
    -Wno-format-truncation $ONVIF_SRCS -lm -o "$OUT/native/onvifd"
  "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os -static -s -Wl,--gc-sections -Wl,--build-id=none \
    -Wall -Wextra -Werror $ONVIF_SRCS -lm -o "$OUT/arm/onvifd"
)
echo "   onvifd ARMv7: $(stat -c %s "$OUT/arm/onvifd") B"

echo "== 4. Running integrated local-only web/ONVIF/TLS tests (native ASan/UBSan + ARMv7 QEMU) =="
python3 -B "$ROOT/tests/test_webstack.py" "$OUT/native" "native-ASan"
python3 -B "$ROOT/tests/test_webstack.py" "$OUT/arm" "ARMv7-QEMU"

echo "== STEP 5 WEBSTACK ALL PASS =="
