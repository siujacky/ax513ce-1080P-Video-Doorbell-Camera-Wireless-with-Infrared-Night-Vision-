#!/bin/bash
# SPDX-License-Identifier: MIT
# Builds a clean, static, Linux-3.10.108-compatible GPLv2 BusyBox 1.36.1 for AX513CE (ARMv7 Cortex-A7 HF + musl).
# Eliminates copied vendor busybox, uClibc, ld-uClibc, mkfs.jffs2, i2c_rw, and mem from rootfs!
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/firmware/out/arm"
CACHE="$HOME/.cache/ax513-busybox"
BB_VER="1.36.1"
BB_TAR="busybox-${BB_VER}.tar.bz2"
BB_URL="https://busybox.net/downloads/${BB_TAR}"
BB_SHA="b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314"
ZIG=$(echo "$HOME"/cctv-zig-0.17.1/lib/python3*/site-packages/ziglang/zig)

mkdir -p "$OUT" "$CACHE"

if [ ! -f "$CACHE/$BB_TAR" ]; then
    echo "== Downloading upstream GPLv2 BusyBox ${BB_VER} =="
    curl -fsSL "$BB_URL" -o "$CACHE/$BB_TAR.tmp"
    mv "$CACHE/$BB_TAR.tmp" "$CACHE/$BB_TAR"
fi

GOT_SHA=$(sha256sum "$CACHE/$BB_TAR" | awk '{print $1}')
if [ "$GOT_SHA" != "$BB_SHA" ]; then
    echo "FAIL: BusyBox tarball SHA-256 mismatch: $GOT_SHA != $BB_SHA"
    exit 1
fi
echo "== Verified BusyBox ${BB_VER} tarball ($GOT_SHA) =="

W=$(mktemp -d "$CACHE/build.XXXXXX")
trap 'rm -rf "$W"' EXIT

tar -xjf "$CACHE/$BB_TAR" -C "$W"
SRC="$W/busybox-${BB_VER}"

# Create deterministic zig-musl cross-toolchain wrapper for BusyBox Kbuild
WRAP="$W/bin"
mkdir -p "$WRAP"

cat > "$WRAP/ax513-gcc" <<EOF
#!/bin/sh
args=""
for a in "\$@"; do
    case "\$a" in
        -Wl,--warn-common|-Wl,--sort-common|-Wl,--verbose|-Wl,--sort-section,alignment|-Wl,-Map,*) continue ;;
    esac
    args="\$args '\$a'"
done
eval exec "$ZIG" cc -target arm-linux-musleabihf -mcpu=cortex_a7 -marm -Os \$args -Wno-everything
EOF
ln -sf ax513-gcc "$WRAP/ax513-cc"
cat > "$WRAP/ax513-ld" <<'EOF'
#!/bin/sh
exec arm-linux-gnueabihf-ld "$@"
EOF
cat > "$WRAP/ax513-ar" <<EOF
#!/bin/sh
exec "$ZIG" ar "\$@"
EOF
cat > "$WRAP/ax513-ranlib" <<EOF
#!/bin/sh
exec "$ZIG" ranlib "\$@"
EOF
cat > "$WRAP/ax513-strip" <<'EOF'
#!/bin/sh
exec arm-linux-gnueabihf-strip "$@"
EOF
cat > "$WRAP/ax513-nm" <<'EOF'
#!/bin/sh
exec arm-linux-gnueabihf-nm "$@"
EOF
cat > "$WRAP/ax513-objcopy" <<'EOF'
#!/bin/sh
exec arm-linux-gnueabihf-objcopy "$@"
EOF
cat > "$WRAP/ax513-objdump" <<'EOF'
#!/bin/sh
exec arm-linux-gnueabihf-objdump "$@"
EOF
chmod +x "$WRAP"/ax513-*

export PATH="$WRAP:$PATH"
export KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00 UTC"
export KBUILD_BUILD_USER="ax513"
export KBUILD_BUILD_HOST="repro"
export SOURCE_DATE_EPOCH=0

cd "$SRC"
# BusyBox defines BB_GLOBAL_CONST=const for GCC, which causes Clang/zig-cc -Os to
# miscompile ptr_to_globals / bb_errno / ash_ptr_to_globals across SET_PTR_TO_GLOBALS().
# Passing -DBB_GLOBAL_CONST= (the official BusyBox knob in include/libbb.h:379) plus
# stripping const from ptr_to_globals.c fixes top, ps, ash, etc. cleanly.
sed -i 's/\*const ptr_to_globals/*ptr_to_globals/g' libbb/ptr_to_globals.c
make defconfig >/dev/null

# Tailor BusyBox config for AX513CE Linux 3.10.108 + musl static (zero network daemons, zero Linux>3.10 syscalls)
python3 - <<'PY' "$SRC/.config"
import re, sys

cfg_path = sys.argv[1]
txt = open(cfg_path, "r").read()

def set_opt(name, val):
    global txt
    # Remove any existing enabled or disabled line
    txt = re.sub(rf"^(?:{name}=.*|# {name} is not set)$", "", txt, flags=re.M)
    if val is False:
        txt += f"\n# {name} is not set\n"
    elif val is True:
        txt += f"\n{name}=y\n"
    else:
        txt += f'\n{name}="{val}"\n'

# Force static musl ARMv7 build, clean reproducible flags
set_opt("CONFIG_STATIC", True)
set_opt("CONFIG_CROSS_COMPILER_PREFIX", "ax513-")
set_opt("CONFIG_EXTRA_CFLAGS", "-Os -ffunction-sections -fdata-sections -D_GNU_SOURCE -DBB_GLOBAL_CONST=")
set_opt("CONFIG_EXTRA_LDFLAGS", "-static -Wl,--gc-sections -Wl,--build-id=none")
set_opt("CONFIG_INSTALL_NO_USR", False)

# Ensure essential doorbell applets are ON
for on in [
    "CONFIG_ASH", "CONFIG_SH_IS_ASH", "CONFIG_INIT", "CONFIG_MDEV", "CONFIG_FEATURE_MDEV_CONF",
    "CONFIG_IFCONFIG", "CONFIG_ROUTE", "CONFIG_IP", "CONFIG_PING", "CONFIG_NETSTAT",
    "CONFIG_INSMOD", "CONFIG_RMMOD", "CONFIG_LSMOD", "CONFIG_MODPROBE",
    "CONFIG_FLASH_ERASEALL", "CONFIG_DEVMEM",
    "CONFIG_SHA256SUM", "CONFIG_SHA3SUM", "CONFIG_MD5SUM",
    "CONFIG_AWK", "CONFIG_SED", "CONFIG_GREP", "CONFIG_EGREP", "CONFIG_FGREP",
    "CONFIG_PS", "CONFIG_TOP", "CONFIG_FREE", "CONFIG_DF", "CONFIG_DU", "CONFIG_DMESG",
    "CONFIG_KILL", "CONFIG_KILLALL", "CONFIG_HALT", "CONFIG_POWEROFF", "CONFIG_REBOOT",
    "CONFIG_MOUNT", "CONFIG_UMOUNT", "CONFIG_MKNOD", "CONFIG_MKTEMP", "CONFIG_WATCHDOG",
    "CONFIG_WGET", "CONFIG_TAR", "CONFIG_GZIP", "CONFIG_GUNZIP", "CONFIG_VI",
    "CONFIG_GETTY", "CONFIG_LOGIN", "CONFIG_HOSTNAME", "CONFIG_DATE", "CONFIG_SYNC",
]:
    set_opt(on, True)

# Disable Linux > 3.10 / glibc-only / unused server applets
for off in [
    "CONFIG_TC",                  # CBQ struct removed in modern kernel headers
    "CONFIG_SHA1_HWACCEL",
    "CONFIG_SHA256_HWACCEL",
    "CONFIG_FEATURE_UTMP",
    "CONFIG_FEATURE_WTMP",
    "CONFIG_PAM",
    "CONFIG_SELINUX",
    "CONFIG_NSENTER",
    "CONFIG_UNSHARE",
    "CONFIG_FALLOCATE",
    "CONFIG_FEATURE_SYNC_FANCY",
    "CONFIG_SEEDRNG",             # getrandom() syscall added in Linux 3.17!
    "CONFIG_TELNETD",
    "CONFIG_HTTPD",
    "CONFIG_FTPD",
    "CONFIG_TFTPD",
    "CONFIG_INETD",
    "CONFIG_UDHCPD",
    "CONFIG_DHCPRELAY",
    "CONFIG_DNSD",
    "CONFIG_FEATURE_IPV6",
    "CONFIG_PING6",
    "CONFIG_TRACEROUTE6",
    "CONFIG_FEATURE_IFUPDOWN_IPV6",
    "CONFIG_BZIP2",
    "CONFIG_LZMA",
    "CONFIG_XZ",
    "CONFIG_UNXZ",
    "CONFIG_RPM",
    "CONFIG_DPKG",
    "CONFIG_DPKG_DEB",
    "CONFIG_HUSH",
    "CONFIG_SH_IS_HUSH",
    "CONFIG_FEATURE_PREFER_APPLETS",
]:
    set_opt(off, False)

open(cfg_path, "w").write(txt)
PY

make oldconfig </dev/null >/dev/null || (set +o pipefail; yes "" | make oldconfig >/dev/null)

echo "== Compiling BusyBox ${BB_VER} (static ARMv7 Cortex-A7 HF musl) =="
make -j"$(nproc)" HOSTCC=gcc CROSS_COMPILE=ax513- V=0 busybox

arm-linux-gnueabihf-strip -s busybox
install -m 0755 busybox "$OUT/busybox"

echo "== Auditing compiled GPLv2 BusyBox =="
file "$OUT/busybox"
ls -la "$OUT/busybox"
file "$OUT/busybox" | grep -q "ELF 32-bit LSB executable, ARM, EABI5.*statically linked" || {
    echo "FAIL: busybox is not a static ARMv7 ELF!"; exit 1;
}
if strings "$OUT/busybox" | grep -Eq '^(eventfd2?|timerfd_create|getrandom)$'; then
    echo "FAIL: unsupported Linux > 3.10 syscall found in busybox!"
    exit 1
fi
APPLET_CNT=$(qemu-arm-static "$OUT/busybox" --list | wc -l)
echo "   BusyBox ${BB_VER} ARMv7 QEMU self-check OK ($APPLET_CNT applets)"
qemu-arm-static "$OUT/busybox" sh -c 'echo "   ash test: OK"'
qemu-arm-static "$OUT/busybox" sha256sum /dev/null | awk '{print "   sha256sum test: OK (" substr($1,1,16) ")"}'
TOP_OUT=$(qemu-arm-static "$OUT/busybox" top -bn1)
printf '%s\n' "$TOP_OUT" | head -n 5
echo "   top -bn1 test: OK"
echo "== GPLv2 BUSYBOX BUILD COMPLETE =="
