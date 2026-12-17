#!/usr/bin/env python3
"""Universal BMW MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81 Checksum Verifier & Fixer.

Supports ALL FIVE E-series Siemens/Continental DME families:

1. **TC1796 Little-Endian DMEs (`MSV80`, `MSV80.1`, `MSD80`, `MSD81`):**
   - **CBOOT CRC-32/MPEG-2** (`poly 0x04C11DB7`, MSB-first, no reflection, no xorout):
       * Installed CBOOT header: `0x8000C300` (on 2 MB images)
       * Staged CBOOT header:    `0x80040340` (inside `.0pa` staged CBOOT)
       * ASW header:             `0x80080300` (on 2 MB images)
       * CAL_0 header (CVN):     `0xA0040300` (on 256 KB cal `.bin`, `.0da`, or 2 MB images)
   - **ASW Runtime Level-2 Torque-Monitoring 64-bit Additive Checksum**:
       * Range `[start, end)` read from `0xA0040418..0xA004041F`
       * `acc = (0x0123456789ABCDEF + sum(u32_le[start : end])) & 0xFFFFFFFFFFFFFFFF`
       * Stored `(hi32, lo32)` at a software-specific calibration offset (verified across all
         36 SP-Daten SWID layouts across MSV80, MSV80.1, MSD80, and MSD81!).
       * Checked CONTINUOUSLY at runtime in ASW; mismatch triggers a Level-2 safety reset.
       * **Update order is mandatory:** Level-2 checksum MUST be written BEFORE `CAL_0`
         CRC-32/MPEG-2 because the Level-2 stored words live inside the `CAL_0` CRC range.

2. **MPC563 PowerPC Big-Endian DME (`MSV70`):**
   - **CBOOT / ASW / CAL CRC-32/MPEG-2** (same polynomial `0x04C11DB7`, big-endian header):
       * CAL header (`0x008400A0`, 128 KB `.bin` or `.0da`)
       * Installed CBOOT header (`0x00020040`, on 2 MB external flash dumps)
       * Staged CBOOT header (`0x00060010`, on `.0pa` or 2 MB external flash dumps)
       * ASW header (`0x00080100`, spanning external + internal flash on `.0pa`)

Usage:
  python3 xdf/dme_crc.py verify <file.bin | file.0da | file.0pa>
  python3 xdf/dme_crc.py fix    <cal_or_2mb.bin> [--out fixed.bin]
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
from pathlib import Path
from typing import Any

# Precomputed MSB-first CRC-32/MPEG-2 table (poly 0x04C11DB7, non-reflected, xorout=0)
CRC32_MPEG2_TAB = []
for _i in range(256):
    _c = _i << 24
    for _ in range(8):
        _c = ((_c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if (_c & 0x80000000) else (_c << 1) & 0xFFFFFFFF
    CRC32_MPEG2_TAB.append(_c)

L2_SEED = 0x0123456789ABCDEF

# Verified ASW Runtime Level-2 64-bit checksum store offsets (offset within 256 KB CAL block)
# across ALL 36 unique SWID families in BMW SP-Daten for MSV80, MSV80.1, MSD80, and MSD81.
TC1796_L2_STORE_BY_SWID: dict[str, int] = {
    # MSV80 (N51 / N52KP)
    "0049QK0MD00S": 0x2096,
    "0049QK0MG70S": 0x20CC,
    "0049QK0MH52S": 0x2528,
    "0049QK0MH53S": 0x2528,
    "0049QK0MH60S": 0x2578,
    "0049QK0MI20S": 0x2616,
    "0049QK0MJ00S": 0x26BA,
    "0049QK0MK80S": 0x2D8A,
    "0049QK0ML00S": 0x2F02,
    # MSV80.1 (N51 / N52KP)
    "0049RK0MD20S": 0x20BA,
    "0049RK0MD22S": 0x20BA,
    "0049RK0ME00S": 0x20FA,
    "0049RK0MG50S": 0x20C8,
    "0049RK0MG70S": 0x20CC,
    "0049RK0MH53S": 0x2528,
    "0049RK0MI10S": 0x2612,
    "0049RK0MI20S": 0x2616,
    "0049RK0MJ10S": 0x26BA,
    "0049RK0MJ20S": 0x26BA,
    "0049RK0MK00S": 0x2726,
    "0049RK0MK50S": 0x273E,
    "0049RK0MK80S": 0x2D8A,
    "0049RK0ML00S": 0x2F02,
    # MSD80 (N54 / N53)
    "0044DC0I480S": 0x2B74,
    "0044DC0I850S": 0x2E96,
    "0044DC0I860S": 0x2E96,
    "0044DC0I8A0S": 0x2F0E,
    "0044DC0I960S": 0x2F16,
    # MSD81 (N54 / N53)
    "0044CC0IF60S": 0x2ED6,
    "0044CC0IGD0S": 0x2F0E,
    "0044CC0IHD0S": 0x2478,
    "0044CC0IHF0S": 0x2478,
    "0044CC0IJE0S": 0x8926,
    "0044CC0IKC0S": 0x8BE6,
    "0044CC0ILA0S": 0x79C6,
    "0044CC0IMC0S": 0x7D36,
}


def crc32_mpeg2(data: bytes | bytearray | memoryview, crc: int = 0) -> int:
    """Exact match to MSV70 / MSV80 / MSD80 / MSD81 CBOOT CRC-32/MPEG-2."""
    tab = CRC32_MPEG2_TAB
    crc &= 0xFFFFFFFF
    for b in data:
        crc = ((crc << 8) ^ tab[((crc >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return crc


def parse_ihex(path: str | Path) -> dict[int, int]:
    """Parse BMW Intel-HEX (.0pa / .0da) supporting record types 0x00, 0x02, 0x04, and 0x10."""
    mem: dict[int, int] = {}
    ext_lin = 0
    ext_seg = 0
    with Path(path).open("r", encoding="ascii", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line.startswith(":"):
                continue
            raw = bytes.fromhex(line[1:])
            ln = raw[0]
            addr = (raw[1] << 8) | raw[2]
            rt = raw[3]
            data = raw[4 : 4 + ln]
            if rt in (0x00, 0x10):
                base = ext_lin + ext_seg + addr
                for i, b in enumerate(data):
                    mem[base + i] = b
            elif rt == 0x02:
                ext_seg = ((data[0] << 8) | data[1]) << 4
            elif rt == 0x04:
                ext_lin = ((data[0] << 8) | data[1]) << 16
            elif rt == 0x01:
                break
    return mem


# ---------------------------------------------------------------------------
# TC1796 (MSV80 / MSV80.1 / MSD80 / MSD81) CRC & Level-2 Helpers
# ---------------------------------------------------------------------------
def calc_crc_block(
    img: bytes | bytearray,
    hdr_va: int,
    base_va: int = 0x80000000,
) -> dict[str, Any]:
    """Calculate TC1796 little-endian CRC-32/MPEG-2 descriptor header (e.g. 0x8000C300, 0x80080300, 0xA0040300)."""
    hdr_off = (hdr_va & 0x001FFFFF) - (base_va & 0x001FFFFF)
    init, stored, n_ranges = struct.unpack_from("<III", img, hdr_off)
    if n_ranges == 0 or n_ranges > 64:
        raise ValueError(f"Invalid TC1796 CRC header at {hdr_va:#010x}: n_ranges={n_ranges}")
    crc = init
    ranges = []
    for i in range(n_ranges):
        s, e = struct.unpack_from("<II", img, hdr_off + 12 + 8 * i)
        so = (s & 0x001FFFFF) - (base_va & 0x001FFFFF)
        eo = (e & 0x001FFFFF) - (base_va & 0x001FFFFF)
        if not (0 <= so <= eo < len(img)):
            raise ValueError(f"CRC range {s:#010x}..{e:#010x} out of bounds for buffer len {len(img):#x}")
        ranges.append((s, e))
        crc = crc32_mpeg2(img[so : eo + 1], crc)
    return {
        "init": init,
        "stored": stored,
        "calc": crc,
        "ok": crc == stored,
        "ranges": ranges,
        "hdr_off": hdr_off,
    }


def detect_tc1796_cal_swid(cal_buf: bytes | bytearray) -> str:
    """Read the 12-char SWID prefix at CAL + 0x10 (e.g. '0049QK0ML00S', '0044CC0IJE0S')."""
    return bytes(cal_buf[0x10:0x1C]).decode("ascii", errors="replace").strip("\x00")


def detect_l2_store_offset(cal_buf: bytes | bytearray, store_off: int | None = None) -> int | None:
    """Resolve the Level-2 64-bit checksum store offset for a 256 KB TC1796 CAL buffer."""
    if store_off is not None:
        return store_off
    swid = detect_tc1796_cal_swid(cal_buf)
    if swid in TC1796_L2_STORE_BY_SWID:
        return TC1796_L2_STORE_BY_SWID[swid]
    # Fallback: auto-locate exact match on an unmodified calibration buffer
    start_va, end_va = struct.unpack_from("<II", cal_buf, 0x418)
    s = start_va & 0x0003FFFF
    e = end_va & 0x0003FFFF
    if 0x700 <= s < e <= len(cal_buf) and (e - s) % 4 == 0:
        acc = L2_SEED
        for off in range(s, e, 4):
            acc = (acc + struct.unpack_from("<I", cal_buf, off)[0]) & 0xFFFFFFFFFFFFFFFF
        pat = struct.pack("<II", (acc >> 32) & 0xFFFFFFFF, acc & 0xFFFFFFFF)
        idx = bytes(cal_buf).find(pat)
        if idx >= 0:
            return idx
    return None


def calc_l2_mon_cal(cal_buf: bytes | bytearray, store_off: int | None = None) -> dict[str, Any]:
    """Calculate ASW runtime Level-2 torque-monitoring 64-bit additive checksum for a 256 KB TC1796 CAL."""
    swid = detect_tc1796_cal_swid(cal_buf)
    resolved_off = detect_l2_store_offset(cal_buf, store_off=store_off)
    if resolved_off is None:
        raise ValueError(
            f"Unknown Level-2 checksum store offset for SWID {swid!r}; pass --l2-offset explicitly."
        )
    start_va, end_va = struct.unpack_from("<II", cal_buf, 0x418)
    s = start_va & 0x0003FFFF
    e = end_va & 0x0003FFFF
    acc = L2_SEED
    for off in range(s, e, 4):
        acc = (acc + struct.unpack_from("<I", cal_buf, off)[0]) & 0xFFFFFFFFFFFFFFFF
    calc_hi = (acc >> 32) & 0xFFFFFFFF
    calc_lo = acc & 0xFFFFFFFF
    st_hi, st_lo = struct.unpack_from("<II", cal_buf, resolved_off)
    return {
        "swid": swid,
        "range": (start_va, end_va),
        "store_off": resolved_off,
        "stored": (st_hi, st_lo),
        "calc": (calc_hi, calc_lo),
        "ok": (st_hi == calc_hi and st_lo == calc_lo),
        "bypass_byte": cal_buf[resolved_off + 8] if resolved_off + 8 < len(cal_buf) else None,
    }


def fix_cal_crcs(cal_buf: bytearray, l2_store_off: int | None = None) -> dict[str, Any]:
    """Update BOTH TC1796 calibration checksums in-place on a 256 KB calibration bytearray:
      1. ASW Level-2 64-bit monitoring checksum FIRST (it sits inside the CAL_0 CRC range!)
      2. CBOOT main CAL_0 CRC-32/MPEG-2 / CARB Mode 9 CVN at 0x40304 SECOND!
    """
    l2_before = calc_l2_mon_cal(cal_buf, store_off=l2_store_off)
    store_off = l2_before["store_off"]
    struct.pack_into("<II", cal_buf, store_off, l2_before["calc"][0], l2_before["calc"][1])
    l2_after = calc_l2_mon_cal(cal_buf, store_off=store_off)
    assert l2_after["ok"], "Level-2 checksum fix verification failed"

    c0_before = calc_crc_block(cal_buf, 0xA0040300, base_va=0x80040000)
    struct.pack_into("<I", cal_buf, 0x304, c0_before["calc"])
    c0_after = calc_crc_block(cal_buf, 0xA0040300, base_va=0x80040000)
    assert c0_after["ok"], "CAL_0 CRC-32 fix verification failed"
    return {
        "swid": l2_after["swid"],
        "l2_store_off": store_off,
        "l2_before": l2_before["stored"],
        "l2_after": l2_after["calc"],
        "cal0_before": c0_before["stored"],
        "cal0_after": c0_after["calc"],
    }


# ---------------------------------------------------------------------------
# MPC563 PowerPC (MSV70) Big-Endian CRC Helpers
# ---------------------------------------------------------------------------
def calc_msv70_crc_block(
    seg_map: dict[int, bytes | bytearray],
    hdr_va: int,
) -> dict[str, Any]:
    """Calculate MSV70 big-endian CRC-32/MPEG-2 descriptor header."""
    def _slice(va: int, length: int) -> bytes:
        for base, buf in seg_map.items():
            if base <= va and va + length <= base + len(buf):
                off = va - base
                return bytes(buf[off : off + length])
        raise KeyError(f"MSV70 range {va:#010x}..{va+length-1:#010x} not present in loaded segments")

    init, stored, n_ranges = struct.unpack(">III", _slice(hdr_va, 12))
    if n_ranges == 0 or n_ranges > 64:
        raise ValueError(f"Invalid MSV70 CRC header at {hdr_va:#010x}: n_ranges={n_ranges}")
    crc = init
    ranges = []
    for i in range(n_ranges):
        s, e = struct.unpack(">II", _slice(hdr_va + 12 + 8 * i, 8))
        ranges.append((s, e))
        crc = crc32_mpeg2(_slice(s, e - s + 1), crc)
    return {"init": init, "stored": stored, "calc": crc, "ok": crc == stored, "ranges": ranges}


def is_msv70_cal_bytes(buf: bytes | bytearray) -> bool:
    return len(buf) in (0x1FF80, 0x20000) and bytes(buf[:5]) == b"CA9PP"


def fix_msv70_cal_crc(cal_buf: bytearray) -> dict[str, Any]:
    """Update MSV70 calibration CRC-32/MPEG-2 in-place at 0x008400A4 (128 KB CAL buffer)."""
    before = calc_msv70_crc_block({0x00840000: cal_buf}, 0x008400A0)
    struct.pack_into(">I", cal_buf, 0xA4, before["calc"])
    after = calc_msv70_crc_block({0x00840000: cal_buf}, 0x008400A0)
    assert after["ok"], "MSV70 CAL CRC-32 fix verification failed"
    swid = bytes(cal_buf[:16]).decode("ascii", errors="replace").strip("\x00")
    return {
        "swid": swid,
        "cal_before": before["stored"],
        "cal_after": after["calc"],
    }


# ---------------------------------------------------------------------------
# Auto-detecting CLI (verify / fix) across MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81
# ---------------------------------------------------------------------------
def _verify_file(path: Path, l2_offset: int | None = None) -> bool:
    ext = path.suffix.lower()
    if ext == ".0da":
        mem = parse_ihex(path)
        if 0x00840000 in mem:
            cal = bytes(mem.get(0x00840000 + i, 0xFF) for i in range(0x20000))
            res = calc_msv70_crc_block({0x00840000: cal}, 0x008400A0)
            swid = cal[:16].decode("ascii", errors="replace").strip("\x00")
            print(f"[MSV70 .0da] SWID={swid}")
            print(f"  CAL_0 (0x008400A0): stored={res['stored']:#010x} calc={res['calc']:#010x} -> {'OK' if res['ok'] else 'MISMATCH'}")
            return res["ok"]
        if 0x80040000 in mem or 0xA0040000 in mem:
            base = 0x80040000 if 0x80040000 in mem else 0xA0040000
            cal = bytes(mem.get(base + i, 0x00) for i in range(0x40000))
            return _verify_tc1796_cal(cal, label="TC1796 .0da", l2_offset=l2_offset)
        raise ValueError(f"Unrecognized .0da address range in {path}")

    if ext == ".0pa":
        mem = parse_ihex(path)
        if 0x00060000 in mem and 0x00400000 in mem:
            staged = bytes(mem.get(0x00060000 + i, 0xFF) for i in range(0x1FF80))
            asw_ext = bytes(mem.get(0x00080000 + i, 0xFF) for i in range(0x100000))
            asw_int = bytes(mem.get(0x00400000 + i, 0xFF) for i in range(0x80000))
            r_inst = calc_msv70_crc_block({0x00020000: staged}, 0x00020040)
            r_stg = calc_msv70_crc_block({0x00060000: staged}, 0x00060010)
            r_asw = calc_msv70_crc_block({0x00080000: asw_ext, 0x00400000: asw_int}, 0x00080100)
            print(f"[MSV70 .0pa] {path.name}")
            for lbl, r in (("CBOOT_INST", r_inst), ("CBOOT_STG", r_stg), ("ASW", r_asw)):
                print(f"  {lbl:10s}: stored={r['stored']:#010x} calc={r['calc']:#010x} -> {'OK' if r['ok'] else 'MISMATCH'}")
            return r_inst["ok"] and r_stg["ok"] and r_asw["ok"]
        if 0x80040000 in mem and 0x80080000 in mem:
            buf = bytearray(0x200000)
            for addr, b in mem.items():
                off = addr - 0x80000000
                if 0 <= off < 0x200000:
                    buf[off] = b
            # Also mirror staged CBOOT to installed CBOOT slot for checking both
            buf[0x0C000:0x1FE00] = buf[0x40000:0x53E00]
            r_inst = calc_crc_block(buf, 0x8000C300)
            r_stg = calc_crc_block(buf, 0x80040340)
            r_asw = calc_crc_block(buf, 0x80080300)
            print(f"[TC1796 .0pa] {path.name}")
            for lbl, r in (("CBOOT_INST", r_inst), ("CBOOT_STG", r_stg), ("ASW", r_asw)):
                print(f"  {lbl:10s}: stored={r['stored']:#010x} calc={r['calc']:#010x} -> {'OK' if r['ok'] else 'MISMATCH'}")
            return r_inst["ok"] and r_stg["ok"] and r_asw["ok"]
        raise ValueError(f"Unrecognized .0pa address range in {path}")

    raw = path.read_bytes()
    if is_msv70_cal_bytes(raw):
        res = calc_msv70_crc_block({0x00840000: raw}, 0x008400A0)
        swid = raw[:16].decode("ascii", errors="replace").strip("\x00")
        print(f"[MSV70 128 KB CAL] SWID={swid}")
        print(f"  CAL_0 (0x008400A0): stored={res['stored']:#010x} calc={res['calc']:#010x} -> {'OK' if res['ok'] else 'MISMATCH'}")
        return res["ok"]

    if len(raw) == 0x40000:
        return _verify_tc1796_cal(raw, label="TC1796 256 KB CAL", l2_offset=l2_offset)

    if len(raw) == 0x200000:
        # Distinguish TC1796 2 MB PFLASH vs MSV70 2 MB external flash
        cboot_nr = struct.unpack_from("<I", raw, 0x0C308)[0]
        asw_nr = struct.unpack_from("<I", raw, 0x80308)[0]
        if (1 <= cboot_nr <= 32) and (1 <= asw_nr <= 64):
            ok = True
            print(f"[TC1796 2 MB PFLASH] {path.name}")
            for lbl, va in (("CBOOT", 0x8000C300), ("ASW", 0x80080300)):
                r = calc_crc_block(raw, va)
                print(f"  {lbl:10s} ({va:#010x}): stored={r['stored']:#010x} calc={r['calc']:#010x} -> {'OK' if r['ok'] else 'MISMATCH'}")
                ok = ok and r["ok"]
            cal_ok = _verify_tc1796_cal(raw[0x40000:0x80000], label="  CAL", l2_offset=l2_offset)
            return ok and cal_ok
        # MSV70 2 MB external flash dump
        r_inst = calc_msv70_crc_block({0x00000000: raw}, 0x00020040)
        print(f"[MSV70 2 MB ExtFlash] {path.name}")
        print(f"  CBOOT_INST (0x00020040): stored={r_inst['stored']:#010x} calc={r_inst['calc']:#010x} -> {'OK' if r_inst['ok'] else 'MISMATCH'}")
        return r_inst["ok"]

    raise ValueError(f"Unsupported binary size {len(raw):#x} for {path}")


def _verify_tc1796_cal(cal: bytes | bytearray, label: str, l2_offset: int | None = None) -> bool:
    swid = detect_tc1796_cal_swid(cal)
    c0 = calc_crc_block(cal, 0xA0040300, base_va=0x80040000)
    print(f"[{label}] SWID={swid}")
    print(f"  CAL_0 (0xA0040300): stored={c0['stored']:#010x} calc={c0['calc']:#010x} -> {'OK' if c0['ok'] else 'MISMATCH'}")
    l2 = calc_l2_mon_cal(cal, store_off=l2_offset)
    st = f"{l2['stored'][0]:08x}_{l2['stored'][1]:08x}"
    ca = f"{l2['calc'][0]:08x}_{l2['calc'][1]:08x}"
    print(
        f"  L2_MON ({l2['range'][0]:#010x}..{l2['range'][1]:#010x} @ +{l2['store_off']:#06x}): "
        f"stored={st} calc={ca} -> {'OK' if l2['ok'] else 'MISMATCH'}"
    )
    return bool(c0["ok"] and l2["ok"])


def _fix_file(path: Path, out_path: Path | None = None, l2_offset: int | None = None) -> None:
    buf = bytearray(path.read_bytes())
    dst = out_path or path
    if is_msv70_cal_bytes(buf):
        res = fix_msv70_cal_crc(buf)
        dst.write_bytes(buf)
        print(f"Fixed MSV70 CAL ({res['swid']}): {res['cal_before']:#010x} -> {res['cal_after']:#010x} ({dst})")
        return

    if len(buf) == 0x40000:
        res = fix_cal_crcs(buf, l2_store_off=l2_offset)
        dst.write_bytes(buf)
        print(
            f"Fixed TC1796 256 KB CAL ({res['swid']}): "
            f"L2@{res['l2_store_off']:#x} {res['l2_before'][0]:08x}_{res['l2_before'][1]:08x} -> "
            f"{res['l2_after'][0]:08x}_{res['l2_after'][1]:08x}, "
            f"CAL_0 {res['cal0_before']:#010x} -> {res['cal0_after']:#010x} ({dst})"
        )
        return

    if len(buf) == 0x200000:
        # Fix CAL (L2 + CAL_0) AND ASW CRC-32/MPEG-2 on a 2 MB TC1796 flash image
        cal = bytearray(buf[0x40000:0x80000])
        res = fix_cal_crcs(cal, l2_store_off=l2_offset)
        buf[0x40000:0x80000] = cal

        asw_before = calc_crc_block(buf, 0x80080300)
        struct.pack_into("<I", buf, 0x80304, asw_before["calc"])
        asw_after = calc_crc_block(buf, 0x80080300)
        assert asw_after["ok"]

        dst.write_bytes(buf)
        print(
            f"Fixed TC1796 2 MB PFLASH ({res['swid']}): "
            f"L2@{res['l2_store_off']:#x} OK, "
            f"CAL_0 {res['cal0_before']:#010x} -> {res['cal0_after']:#010x}, "
            f"ASW {asw_before['stored']:#010x} -> {asw_after['calc']:#010x} ({dst})"
        )
        return

    raise ValueError(f"Unsupported binary size {len(buf):#x} for `fix` (expected 128 KB MSV70 CAL, 256 KB TC1796 CAL, or 2 MB TC1796 PFLASH)")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Universal BMW MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81 Checksum Verifier & Fixer"
    )
    ap.add_argument("cmd", choices=["verify", "fix"], help="Operation to run")
    ap.add_argument("path", type=Path, help="Target .bin, .0da, or .0pa file")
    ap.add_argument("--out", type=Path, default=None, help="Output file for `fix` (default: overwrite in-place)")
    ap.add_argument(
        "--l2-offset",
        type=lambda s: int(s, 0),
        default=None,
        help="Optional explicit Level-2 checksum store offset within 256 KB CAL (auto-detected for all 36 SP-Daten SWIDs)",
    )
    args = ap.parse_args()

    if args.cmd == "verify":
        ok = _verify_file(args.path, l2_offset=args.l2_offset)
        return 0 if ok else 1
    _fix_file(args.path, out_path=args.out, l2_offset=args.l2_offset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
