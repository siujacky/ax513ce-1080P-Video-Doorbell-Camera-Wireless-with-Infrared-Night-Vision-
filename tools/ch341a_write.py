#!/usr/bin/env python3
"""
Safe CH341A SPI NOR Flash Writer for AX513CE Doorbell (XM25QH128C / 16 MiB).

Matches ch341a_read.py's WinUSB/libusb-1.0 transport, with strict safety guardrails:
  - Mandatory JEDEC ID verification (expects 20 40 18 XM25QH128C or known 16 MiB chip)
  - Defaults to writing ONLY mtd2 (0x3C0000, 3,648 KiB) or mtd4 (0xAE0000, 3,648 KiB)
  - Refuses writing bootloader/kernel/calibration unless explicit --allow-full --i-have-backup
  - Validates SquashFS magic ("hsqs") before erasing mtd2/mtd4
  - 64 KiB Block Erase (0xD8) + 256-byte Page Program (0x02) + WIP polling (0x05)
  - Mandatory full read-back SHA-256 verification after programming
  - Supports --dry-run (no USB device needed; validates image alignment, magic, and plan)
"""

import argparse
import hashlib
import os
import sys
import time

# Reuse CH341ASPI transport constants and helpers from C:\cctv_ax513\ch341a_read.py when not dry-run
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SLOTS = {
    "mtd2": (0x3C0000, 0x390000, True),   # RootFS A (3,648 KiB, SquashFS required)
    "mtd4": (0xAE0000, 0x390000, True),   # RootFS B (3,648 KiB, SquashFS required)
    "full": (0x000000, 0x1000000, False), # Full 16 MiB chip (requires --allow-full --i-have-backup)
}

BLOCK_SIZE = 65536
PAGE_SIZE = 256


def wait_wip_clear(spi, timeout_s: float = 5.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        sr = spi.spi_xfer(bytes([0x05, 0x00]))[1]
        if (sr & 0x01) == 0:
            return
        time.sleep(0.002)
    raise RuntimeError("SPI flash WIP timeout (chip stayed busy)")


def write_enable(spi) -> None:
    spi.spi_xfer(bytes([0x06]))
    sr = spi.spi_xfer(bytes([0x05, 0x00]))[1]
    if (sr & 0x02) == 0:
        raise RuntimeError(f"SPI WREN failed (SR1=0x{sr:02X}); check WP# pin / clip seating")


def erase_block_64k(spi, addr: int) -> None:
    write_enable(spi)
    spi.spi_xfer(bytes([0xD8, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]))
    wait_wip_clear(spi, timeout_s=3.0)


def program_page_256(spi, addr: int, page: bytes) -> None:
    assert len(page) <= PAGE_SIZE
    if page == b"\xff" * len(page):
        return  # Skip erased all-0xFF pages for speed
    write_enable(spi)
    cmd = bytes([0x02, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]) + page
    spi.spi_xfer(cmd)
    wait_wip_clear(spi, timeout_s=0.5)


def read_region(spi, start_addr: int, length: int) -> bytes:
    """Read back programmed region in 4 KiB synchronous chunks for SHA-256 verification."""
    out = bytearray()
    chunk = 4096
    off = 0
    while off < length:
        n = min(chunk, length - off)
        addr = start_addr + off
        resp = spi.spi_xfer(bytes([0x03, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF]) + bytes(n))
        out.extend(resp[4:])
        off += n
    return bytes(out)


def validate_plan(slot: str, image_path: str, allow_full: bool, i_have_backup: bool):
    if slot not in SLOTS:
        raise ValueError(f"Unknown slot {slot!r}; choose mtd2, mtd4, or full")
    base_addr, max_len, need_sqsh = SLOTS[slot]
    if slot == "full" and not (allow_full and i_have_backup):
        raise ValueError(
            "Refusing full-chip write without BOTH --allow-full and --i-have-backup "
            "(protects bootloader mtd0 & factory calibration mtd7-9)."
        )
    if not os.path.isfile(image_path):
        raise FileNotFoundError(f"Image not found: {image_path}")
    with open(image_path, "rb") as f:
        data = f.read()
    if len(data) == 0 or len(data) > max_len:
        raise ValueError(f"Image size {len(data)} B invalid for {slot} (max {max_len} B)")
    if need_sqsh and data[:4] != b"hsqs":
        raise ValueError(f"Image {image_path} does not start with SquashFS magic 'hsqs'")
    if slot == "full" and len(data) != max_len:
        raise ValueError(f"Full image must be exactly {max_len} bytes, got {len(data)}")

    # Pad up to 64 KiB erase block boundary with 0xFF
    aligned_len = ((len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
    padded = data + b"\xff" * (aligned_len - len(data))
    sha_raw = hashlib.sha256(data).hexdigest()
    sha_pad = hashlib.sha256(padded).hexdigest()
    return base_addr, data, padded, sha_raw, sha_pad


def main():
    ap = argparse.ArgumentParser(description="Safe CH341A SPI NOR Flash Writer for AX513CE Doorbell")
    ap.add_argument("image", help="Path to rootfs-ax513-fuss.sqsh (or 16 MiB full image)")
    ap.add_argument("--slot", choices=["mtd2", "mtd4", "full"], default="mtd2",
                    help="Target flash slot (default: mtd2 @ 0x3C0000)")
    ap.add_argument("--allow-full", action="store_true", help="Required with --slot full")
    ap.add_argument("--i-have-backup", action="store_true",
                    help="Confirm you verified your xm25qh128c_rom.bin backup")
    ap.add_argument("--libusb", default=None, help="Optional path to libusb-1.0.dll")
    ap.add_argument("--dry-run", action="store_true",
                    help="Validate image, offsets, and SHA-256 without touching USB hardware")
    args = ap.parse_args()

    base_addr, raw, padded, sha_raw, sha_pad = validate_plan(
        args.slot, args.image, args.allow_full, args.i_have_backup
    )
    n_blocks = len(padded) // BLOCK_SIZE
    print(f"Slot      : {args.slot} (0x{base_addr:06X} .. 0x{base_addr + len(padded) - 1:06X})")
    print(f"Image     : {args.image} ({len(raw)} bytes, {n_blocks} x 64 KiB blocks)")
    print(f"SHA-256   : {sha_raw}")

    if args.dry_run:
        print("DRY-RUN OK: image, alignment, safety checks passed (no hardware touched).")
        return 0

    sys.path.insert(0, REPO_ROOT)
    import ch341a_read

    with ch341a_read.CH341ASPI(dll_path=args.libusb) as spi:
        jedec = spi.spi_xfer(bytes([0x9F, 0x00, 0x00, 0x00]))[1:4]
        key = tuple(jedec)
        if key not in ch341a_read.KNOWN_CHIPS:
            raise RuntimeError(f"Unrecognized JEDEC ID {jedec.hex(' ')}; refusing to erase!")
        mfg, model, chip_sz = ch341a_read.KNOWN_CHIPS[key]
        if chip_sz < base_addr + len(padded):
            raise RuntimeError(f"Chip {mfg} {model} ({chip_sz} B) smaller than target range!")
        print(f"Detected  : {mfg} {model} ({chip_sz // (1024 * 1024)} MiB, JEDEC {jedec.hex(' ')})")

        # Clear any block protect bits (BP0..BP3) in SR1 if set
        sr1 = spi.spi_xfer(bytes([0x05, 0x00]))[1]
        if sr1 & 0x3C:
            print(f"Clearing SPI block protect bits (SR1=0x{sr1:02X})...")
            write_enable(spi)
            spi.spi_xfer(bytes([0x01, 0x00]))
            wait_wip_clear(spi)

        t0 = time.time()
        for blk in range(n_blocks):
            baddr = base_addr + blk * BLOCK_SIZE
            bdata = padded[blk * BLOCK_SIZE:(blk + 1) * BLOCK_SIZE]
            erase_block_64k(spi, baddr)
            for pg in range(0, BLOCK_SIZE, PAGE_SIZE):
                program_page_256(spi, baddr + pg, bdata[pg:pg + PAGE_SIZE])
            pct = (blk + 1) * 100.0 / n_blocks
            print(f"\rProgramming block {blk + 1}/{n_blocks} (0x{baddr:06X}) [{pct:5.1f}%]", end="", flush=True)
        print(f"\nProgrammed in {time.time() - t0:.1f}s. Reading back for SHA-256 verification...")

        rb = read_region(spi, base_addr, len(raw))
        rb_sha = hashlib.sha256(rb).hexdigest()
        if rb_sha != sha_raw:
            raise RuntimeError(f"READ-BACK VERIFICATION FAILED! got={rb_sha} expected={sha_raw}")
        print(f"VERIFIED OK! Read-back SHA-256 matches exactly: {rb_sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
