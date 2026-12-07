#!/bin/bash
# SPDX-License-Identifier: MIT
# Fetches and SHA-256 verifies pinned Apache-2.0 mbedTLS 3.6.3 LTS into ~/.cache/cctv-mbedtls.
set -euo pipefail
VER=3.6.3
MBEDTLS_SHA256="${MBEDTLS_SHA256:-64cd73842cdc05e101172f7b437c65e7312e476206e1dbfd644433d11bc56327}"
URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${VER}/mbedtls-${VER}.tar.bz2"
CACHE="$HOME/.cache/cctv-mbedtls"
TB="$CACHE/mbedtls-${VER}.tar.bz2"
SRC="$CACHE/mbedtls-${VER}"
mkdir -p "$CACHE"
if [ ! -f "$TB" ]; then
  echo "Downloading mbedTLS ${VER}..."
  curl -fsSL "$URL" -o "$TB"
fi
SHA=$(sha256sum "$TB" | awk '{print $1}')
echo "mbedtls-${VER}.tar.bz2 sha256=${SHA}"
if [ -n "${MBEDTLS_SHA256:-}" ] && [ "$SHA" != "$MBEDTLS_SHA256" ]; then
  echo "ERROR: sha256 mismatch (got $SHA, want $MBEDTLS_SHA256)" >&2
  exit 1
fi
if [ ! -d "$SRC/library" ]; then
  tar -xjf "$TB" -C "$CACHE"
fi
echo "$SRC"
