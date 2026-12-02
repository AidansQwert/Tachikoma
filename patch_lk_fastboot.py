#!/usr/bin/env python3
"""Transsion MediaTek LK fastboot patcher."""

import argparse
import hashlib
import struct
import sys
from pathlib import Path

MTK_MAGIC = 0x58881688
HDR_SZ = 0x200
NOP = bytes.fromhex("1f2003d5")
FENRIR_OID = bytes.fromhex("060760867693160201032100")
SEC_VFY_STOCK = bytes.fromhex("000100b4fd7bbfa9")
SEC_VFY_FENRIR = bytes.fromhex("00008052c0035fd6")

# Supported devices. Contributors can add entries for other Transsion models here.
# Set pattern/replacement to None to use the AArch64 boot_mode_check auto-scanner.
DEVICES = {
    "kj7": {
        "name": "Tecno Spark 20 Pro+ (KJ7)",
        "pattern": "68 0c 80 52 e0 ff ff 17 20 00 80 52 45 3c 00 94 60 00 00 36 48 8f 01 94 20 07 00 36",
        "replacement": "68 0c 80 52 e0 ff ff 17 20 00 80 52 45 3c 00 94 60 00 00 36 fb ff ff 17 1f 20 03 d5",
    },
    "x6873": {
        "name": "Infinix GT 30 Pro (X6873)",
        "pattern": "73 0c 80 52 e2 ff ff 17 20 00 80 52 56 58 00 94 60 00 00 36 a4 8f 01 94 40 01 00 36",
        "replacement": "73 0c 80 52 e2 ff ff 17 20 00 80 52 56 58 00 94 60 00 00 36 fb ff ff 17 1f 20 03 d5",
    },
}


def align16(n: int) -> int:
    return (n + 15) & ~15


def encode_b(pc: int, target: int) -> bytes:
    imm26 = (target - pc) // 4
    return struct.pack("<I", 0x14000000 | (imm26 & 0x03FFFFFF))


def parse_lk_container(raw: bytes) -> tuple[int, int, int, tuple[int, int] | None, tuple[int, int] | None]:
    """Return (lk_off, lk_dsize, lk_padded_end, cert2_range, bl2_ext_range)."""
    if len(raw) < HDR_SZ or struct.unpack_from("<I", raw, 0)[0] != MTK_MAGIC:
        return 0, len(raw), len(raw), None, None

    pos, subs = 0, {}
    while pos + HDR_SZ <= len(raw):
        magic, dsize = struct.unpack_from("<II", raw, pos)
        if magic != MTK_MAGIC:
            break
        name = raw[pos + 8 : pos + 40].split(b"\x00", 1)[0].decode(errors="replace")
        if name not in subs:
            subs[name] = (pos + HDR_SZ, dsize, pos + HDR_SZ + align16(dsize))
        pos += HDR_SZ + align16(dsize)

    if "lk" not in subs:
        return 0, len(raw), len(raw), None, None

    lk_off, lk_dsize, lk_pad_end = subs["lk"]
    c2_range = (subs["cert2"][0], subs["cert2"][0] + subs["cert2"][1]) if "cert2" in subs else None
    bl2_range = (subs["bl2_ext"][0], subs["bl2_ext"][0] + subs["bl2_ext"][1]) if "bl2_ext" in subs else None
    return lk_off, lk_dsize, lk_pad_end, c2_range, bl2_range


def find_auto_patch(lk: bytes) -> tuple[int, bytes] | None:
    """Scan AArch64 lk for: mov wX,#0x63; b; mov w0,#1; bl; tbz/cbz w0; bl; tbz/cbz w0."""
    for off in range(0, len(lk) - 28, 4):
        w0, w1, w2, w3, w4, w5, w6 = struct.unpack_from("<7I", lk, off)
        if (
            (w0 & 0xFFFFFFE0) == 0x52800C60
            and (w1 & 0xFC000000) == 0x14000000
            and w2 == 0x52800020
            and (w3 & 0xFC000000) == 0x94000000
            and ((w4 & 0xFFF8001F) == 0x36000000 or (w4 & 0xFF00001F) == 0x34000000)
            and (w5 & 0xFC000000) == 0x94000000
            and ((w6 & 0xFFF8001F) == 0x36000000 or (w6 & 0xFF00001F) == 0x34000000)
        ):
            patch_off = off + 20
            return patch_off, encode_b(patch_off, off) + NOP
    return None


def verify_and_locate_fenrir(
    raw: bytes,
    lk: bytes,
    lk_off: int,
    lk_dsize: int,
    lk_pad_end: int,
    c2_range: tuple[int, int] | None,
    bl2_range: tuple[int, int] | None,
) -> tuple[int, int]:
    """Ensure Fenrir patches + Fenrir cert2 exist; return (cert2_hash_offset, hash_end_offset)."""
    if SEC_VFY_STOCK in lk or SEC_VFY_FENRIR not in lk:
        raise ValueError(
            "Fenrir patch not found in 'lk'. Patch lk with https://github.com/RapliVx/fenrir.git first. Aborting."
        )

    if bl2_range is not None:
        bl2 = raw[bl2_range[0] : bl2_range[1]]
        if SEC_VFY_STOCK in bl2 or SEC_VFY_FENRIR not in bl2:
            raise ValueError("Fenrir sec_get_vfy_policy patch not found in 'bl2_ext'. Aborting.")

    if c2_range is None:
        raise ValueError("Missing 'cert2' partition (raw binary without Fenrir cert2). Aborting.")

    c2_start, c2_end = c2_range
    c2 = raw[c2_start:c2_end]
    # Fenrir OVERRIDE starts with [0] (0xa0), WRAP starts with BIT STRING (0x03); stock X.509 starts with 0x30.
    if c2[:1] not in (b"\xa0", b"\x03"):
        raise ValueError("Stock RSA cert2 detected (no Fenrir cert bypass). Aborting.")

    for end in (lk_pad_end, lk_off + lk_dsize):
        old_hash = hashlib.sha256(raw[lk_off:end]).digest()
        pos = c2.find(FENRIR_OID + old_hash)
        if pos != -1:
            return c2_start + pos + len(FENRIR_OID), end

    raise ValueError("Fenrir cert2 SHA256 digest block not found. Aborting.")


def main() -> int:
    parser = argparse.ArgumentParser(
        usage="%(prog)s [device] <image> [-o output]",
        description="Patch Fenrir-injected Transsion lk (.img/.bin) so Power + Vol Down enters Fastboot Mode.",
    )
    parser.add_argument("targets", nargs="*", help="[device] <image> (device defaults to kj7 when omitted)")
    parser.add_argument("-o", "--output", type=Path, help="Output file path")
    args = parser.parse_args()

    if not args.targets:
        parser.print_help()
        print("\nSupported devices:")
        for k, v in DEVICES.items():
            print(f"  {k:6s} - {v['name']}")
        return 1

    if len(args.targets) == 1:
        device_key = "kj7"
        image_path = Path(args.targets[0])
        if args.targets[0].lower() in DEVICES and not image_path.is_file():
            print("Error: Missing <image> path.", file=sys.stderr)
            return 1
    elif len(args.targets) == 2:
        device_key = args.targets[0].lower()
        if device_key not in DEVICES:
            print(f"Error: Unsupported device '{args.targets[0]}'. Supported: {', '.join(DEVICES)}", file=sys.stderr)
            return 1
        image_path = Path(args.targets[1])
    else:
        parser.error("Expected [device] <image>")

    if not image_path.is_file():
        print(f"Error: File not found: {image_path}", file=sys.stderr)
        return 1

    dev = DEVICES[device_key]
    out_path = args.output or image_path.with_name(f"{image_path.stem}-fastboot{image_path.suffix or '.img'}")
    raw = image_path.read_bytes()
    lk_off, lk_dsize, lk_pad_end, c2_range, bl2_range = parse_lk_container(raw)
    lk = raw[lk_off : lk_off + lk_dsize]

    try:
        hash_off, hash_end = verify_and_locate_fenrir(raw, lk, lk_off, lk_dsize, lk_pad_end, c2_range, bl2_range)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    buf = bytearray(raw)
    patched = False
    if dev["pattern"]:
        pat = bytes.fromhex(dev["pattern"])
        rep = bytes.fromhex(dev["replacement"])
        idx = lk.find(pat)
        if idx != -1:
            file_off = lk_off + idx
            buf[file_off : file_off + len(rep)] = rep
            print(f"[{device_key.upper()}] Patched exact pattern @ file 0x{file_off + 20:06x}")
            patched = True

    if not patched:
        res = find_auto_patch(lk)
        if res is None:
            print("Error: Fastboot/Vol-Down pattern not found in image. Aborting.", file=sys.stderr)
            return 1
        patch_lk_off, rep = res
        file_off = lk_off + patch_lk_off
        buf[file_off : file_off + len(rep)] = rep
        print(f"[{device_key.upper()}] Patched auto-scan @ file 0x{file_off:06x} ({rep.hex()})")

    new_hash = hashlib.sha256(buf[lk_off:hash_end]).digest()
    buf[hash_off : hash_off + 32] = new_hash
    print(f"Updated Fenrir cert2 SHA256 @ 0x{hash_off:06x}")

    out_path.write_bytes(buf)
    print(f"Saved: {out_path} ({len(buf)} bytes, sha256={hashlib.sha256(buf).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
