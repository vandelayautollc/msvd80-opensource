#!/usr/bin/env python3
"""Assemble a 2 MB flat TC1796 PFLASH image for BMW MSV80 / MSV80.1 from WinKFP .0pa + .0da files.

Layout of MSV80 2 MB internal PFLASH (0x80000000 - 0x801FFFFF):
  0x00000 - 0x0BFFF (48 KB)  : SBOOT (Startup Bootloader - absent from SP-Daten; stubbed/copied headers)
  0x0C000 - 0x1FFFF (80 KB)  : CBOOT (Customer Bootloader - staged at 0x80040000-0x80053DEF inside .0pa!)
  0x20000 - 0x3FFFF (128 KB) : ASW low segment (from .0pa)
  0x40000 - 0x7FFFF (256 KB) : Calibration / Data segment (from .0da)
  0x80000 - 0x1FFFFF (1.5 MB): ASW main segment (from .0pa; entry table at 0x80080200)
"""

import argparse
import os
import struct
import sys

FLASH_BASE = 0x80000000
FLASH_SIZE = 0x200000  # 2 MB


def parse_ihex(path: str) -> dict[int, int]:
    """Parse an Intel-HEX (.0pa / .0da) file into an {address: byte} map."""
    ext = 0
    mem: dict[int, int] = {}
    with open(path, "r", encoding="ascii", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line.startswith(":"):
                continue
            n = int(line[1:3], 16)
            addr = int(line[3:7], 16)
            rt = int(line[7:9], 16)
            if rt == 4:
                ext = int(line[9:13], 16) << 16
            elif rt in (0, 0x10):
                # BMW .0pa/.0da files use non-standard record type 0x10 for
                # the final 16-byte data record of each 64 KB segment
                # (e.g. ":10FFF010..."), which is ordinary data at ext+addr.
                base = ext + addr
                raw = bytes.fromhex(line[9 : 9 + 2 * n])
                for i, b in enumerate(raw):
                    mem[base + i] = b
            elif rt == 1:
                break
    return mem


def encode_tricore_jump_stub(target_addr: int) -> bytes:
    """Emit a tiny TriCore reset stub that sets up D13->0xF0000478 (matching OEM) and jumps to target_addr.

    Uses:
      movh.a a2, hi16
      lea    a2, [a2]lo16   (with signed lo16 adjustment)
      ji     a2
    """
    lo = target_addr & 0xFFFF
    hi = (target_addr >> 16) & 0xFFFF
    if lo >= 0x8000:
        hi = (hi + 1) & 0xFFFF
    # MOVH.A a2, hi16 -> opcode 0x91, c=2 (bits 31:28), const16 (bits 27:12)
    insn_movha = (2 << 28) | (hi << 12) | (0 << 8) | 0x91
    # LEA a2, [a2]off16 (BOL format, opcode 0xD9):
    #   bits[7:0]=0xD9, a=2 bits[11:8], b=2 bits[15:12]
    #   off16 split as: off16[5:0] -> bits[21:16], off16[9:6] -> bits[31:28], off16[15:10] -> bits[27:22]
    off_5_0 = lo & 0x3F
    off_9_6 = (lo >> 6) & 0xF
    off_15_10 = (lo >> 10) & 0x3F
    insn_lea = (
        (off_9_6 << 28)
        | (off_15_10 << 22)
        | (off_5_0 << 16)
        | (2 << 12)
        | (2 << 8)
        | 0xD9
    )
    # JI a2 -> 16-bit SR format: 0x02DC (little-endian: dc 02)
    return struct.pack("<IIH", insn_movha, insn_lea, 0x02DC)


DEFAULT_SBOOT = os.path.join(
    os.environ.get(
        "MSVD80_SBOOT_DIR",
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "workspace", "sboot"),
    ),
    "msv80_sboot_48k.bin",
)


def assemble(
    opa_path: str,
    oda_path: str,
    out_path: str,
    sboot_donor: str | None = None,
    boot_target: str = "auto",
    sboot_bin: str | None = None,
) -> None:
    buf = bytearray(FLASH_SIZE)  # default 0x00 (matches MSV80 unused/erased flash convention in OBD reads)

    has_real_sboot = False
    sboot_path = sboot_bin if sboot_bin is not None else (DEFAULT_SBOOT if os.path.exists(DEFAULT_SBOOT) else None)
    if sboot_path and os.path.exists(sboot_path):
        sb = open(sboot_path, "rb").read()
        if len(sb) == 0xC000:
            buf[0x00000:0x0C000] = sb
            has_real_sboot = True
        elif len(sb) == FLASH_SIZE:
            buf[0x00000:0x0C000] = sb[0x00000:0x0C000]
            has_real_sboot = any(b != 0 for b in sb[0x00800:0x0C000])
        else:
            raise ValueError(f"Unsupported SBOOT binary size {len(sb):#x} (expected 0xC000 or 0x200000)")
    elif sboot_donor and os.path.exists(sboot_donor):
        # Fallback: copy SBOOT metadata headers (0x00000-0x007FF) from a user-supplied 2 MB donor dump
        donor = open(sboot_donor, "rb").read()
        buf[0x00000:0x00800] = donor[0x00000:0x00800]

    # 1. Load .0pa
    opa_mem = parse_ihex(opa_path)
    staged_cboot = bytearray(0x14000)  # 80 KB (0x80040000 - 0x80053FFF)
    staged_count = 0
    for addr, b in opa_mem.items():
        off = addr - FLASH_BASE
        if 0x40000 <= off < 0x54000:
            # .0pa stages CBOOT at 0x80040000-0x80053DEF -> relocate to 0x8000C000-0x8001FDEF
            staged_cboot[off - 0x40000] = b
            staged_count += 1
        elif 0 <= off < FLASH_SIZE:
            buf[off] = b

    if staged_count > 0:
        buf[0x0C000 : 0x0C000 + len(staged_cboot)] = staged_cboot

    # Write CBOOT meta magic at 0x8001FE00 and ASW/CAL verified markers so real SBOOT/CBOOT boot cleanly
    if all(x == 0 for x in buf[0x1FE00:0x1FE04]):
        struct.pack_into("<I", buf, 0x1FE00, 0x90244842)
    if all(x == 0 for x in buf[0x1FFD00:0x1FFD04]):
        struct.pack_into("<I", buf, 0x1FFD00, 0x42902448)
    if all(x == 0 for x in buf[0x1FFE00:0x1FFE04]):
        struct.pack_into("<I", buf, 0x1FFE00, 0x90482442)

    # Extract Progstand/ROM ID from ASW header (0x80080624) and write CBOOT ID block at 0x01FC00 if blank
    sw_id = bytes(buf[0x80624:0x80648])
    if sw_id.startswith(b"0049") and all(x == 0 for x in buf[0x1FC00:0x1FC24]):
        buf[0x1FC00:0x1FC24] = sw_id[:36]

    # 2. Load .0da (calibration) onto 0x80040000 - 0x8007FFFF
    oda_mem = parse_ihex(oda_path)
    for addr, b in oda_mem.items():
        off = addr - FLASH_BASE
        if 0 <= off < FLASH_SIZE:
            buf[off] = b
    if all(x == 0 for x in buf[0x7FD00:0x7FD04]):
        struct.pack_into("<I", buf, 0x7FD00, 0x48249042)
    if all(x == 0 for x in buf[0x7FE00:0x7FE04]):
        struct.pack_into("<I", buf, 0x7FE00, 0x42244890)

    # Determine CBOOT and ASW entry points
    cboot_entry = struct.unpack_from("<I", buf, 0x0C000)[0]
    asw_entry = struct.unpack_from("<I", buf, 0x80200)[0]

    effective_boot = ("sboot" if has_real_sboot else "asw") if boot_target == "auto" else boot_target
    if effective_boot == "sboot":
        if not has_real_sboot:
            raise ValueError("boot_target='sboot' requested but no real 48 KB SBOOT image was provided")
        reset_desc = f"real SBOOT (0x80000000 from {sboot_path})"
    else:
        if effective_boot == "asw":
            target = asw_entry
        elif effective_boot == "cboot":
            target = cboot_entry
        else:
            target = int(effective_boot, 0)
        stub = encode_tricore_jump_stub(target)
        buf[0x00000 : len(stub)] = stub
        for i in range(len(stub), 0x20):
            buf[i] = 0x00
        reset_desc = f"0x80000000 -> 0x{target:08X} ({effective_boot})"

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(buf)

    print(f"Assembled 2 MB MSV80 image -> {out_path}")
    print(f"  .0pa          : {opa_path} ({len(opa_mem):,} bytes; {staged_count:,} staged CBOOT bytes -> 0x8000C000)")
    print(f"  .0da          : {oda_path} ({len(oda_mem):,} bytes -> 0x80040000)")
    print(f"  SBOOT         : {'real 48 KB (' + str(sboot_path) + ')' if has_real_sboot else 'header/stub only'}")
    print(f"  CBOOT entry   : 0x{cboot_entry:08X} (from 0x8000C000)")
    print(f"  ASW entry     : 0x{asw_entry:08X} (from 0x80080200)")
    print(f"  Reset vector  : {reset_desc}")
    print(f"  CAL ID        : {bytes(buf[0x40000:0x40040]).decode('ascii', 'ignore')}")
    print(f"  ASW ID        : {bytes(buf[0x80604:0x80648]).decode('ascii', 'ignore')}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Assemble a 2 MB MSV80 TC1796 flash image from .0pa + .0da")
    ap.add_argument("--opa", required=True, help="Path to .0pa program Intel-HEX file")
    ap.add_argument("--oda", required=True, help="Path to .0da calibration Intel-HEX file")
    ap.add_argument("--out", required=True, help="Output 2 MB .bin path")
    ap.add_argument("--sboot", default=None, help="Path to real 48 KB SBOOT .bin (default: workspace/sboot/msv80_sboot_48k.bin if present)")
    ap.add_argument("--no-sboot", action="store_true", help="Do not embed local SBOOT even if present")
    ap.add_argument("--sboot-donor", default=None, help="Optional fallback 2 MB DME dump for SBOOT header metadata (0x00000-0x007FF)")
    ap.add_argument("--boot-target", default="auto", help="Reset vector mode: 'auto' ('sboot' if real SBOOT present else 'asw'), 'sboot', 'asw', 'cboot', or hex address")
    args = ap.parse_args()
    assemble(
        args.opa,
        args.oda,
        args.out,
        args.sboot_donor,
        args.boot_target,
        sboot_bin="" if args.no_sboot else args.sboot,
    )


if __name__ == "__main__":
    main()
