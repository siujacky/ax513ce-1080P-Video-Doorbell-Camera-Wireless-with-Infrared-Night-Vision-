#!/bin/sh
# Clean microSD automount helper for mdev
case "$1" in
    add)
        mkdir -p "/mnt/$MDEV"
        mount -t vfat -o ro,nosuid,nodev,noexec,errors=continue "/dev/$MDEV" "/mnt/$MDEV" 2>/dev/null || true
        ;;
    remove)
        umount "/mnt/$MDEV" 2>/dev/null || true
        ;;
esac
