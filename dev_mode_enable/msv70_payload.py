#!/usr/bin/env python3
"""Build MSV70 (MPC563 PowerPC) development-mode enable payloads via RSA table redirection.

Target: MSV70 final production program 7577968A.0pa (SWFL 9PP92L10, CBOOT 6577395253).
Older MSV70 DMEs can be upgraded directly to 7577968A.0pa during Stage 1 (paired with a
matching CA9PP92L* calibration in Stage 2).

How the MSV70 RSA-table redirect works (same principle as MSV80/MSD80/MSD81):
  Stock RSA-1024 table at 0x00080500 hashes 5 ranges (signature at 0x00080240, e = 7):
    [0] 0x00060000..0x0007FF7F  (0x1FF80 B) — staged CBOOT (copied to 0x00020000 by SBOOT)
    [1] 0x00080100..0x0008023F  (0x00140 B) — ASW CRC-32 header
    [2] 0x00080380..0x000FFFFF  (0x7FC80 B) — ASW ext part 1 (contains RSA table 0x00080500!)
    [3] 0x00100000..0x0017FFFF  (0x80000 B) — ASW ext part 2
    [4] 0x00400000..0x0047FFFF  (0x80000 B) — MPC563 internal flash ASW

  In Stage 1 we write:
    - 0x00840000..0x0085FF7F (CAL block, 0x1FF80 B): untouched copy of original staged CBOOT.
    - 0x00060000..0x0007FF7F (Staged CBOOT, 0x1FF80 B): modified staged CBOOT with:
        * 0x000300D4 (+0x100D4): 89 8c 43 39 (lbz r12,0x4339(r12)) -> 39 80 00 ff (li r12,0xff)
        * 0x0003057C (+0x1057C): 89 8c 43 39 (lbz r12,0x4339(r12)) -> 39 80 00 ff (li r12,0xff)
        * 0x0007A000..0x0007A2FF (+0x1A000, 0x300 B inside 25 KB blank area): untouched copy of
          orig[0x00080100..0x0008023F] || orig[0x00080380..0x0008053F]
        * Recalculated Installed CBOOT CRC-32 (0x00060044) & Staged CBOOT CRC-32 (0x00060014)
    - 0x00080080..0x0017FFFF (ASW ext): redirected count=4 RSA table at 0x00080500:
        [0] 0x00840000  len=0x0001FF80  (untouched orig staged CBOOT)
        [1] 0x0007A000  len=0x00000300  (untouched orig 0x80100..0x8023F || 0x80380..0x8053F)
        [2] 0x00080540  len=0x000FFAC0  (untouched ASW ext 0x00080540..0x0017FFFF)
        [3] 0x00400000  len=0x00080000  (untouched internal flash 0x00400000..0x0047FFFF)
      plus recalculated ASW CRC-32 at 0x00080104.
    - 0x00400000..0x0047FFFF (ASW int): untouched stock internal flash.

  Stock CBOOT's 31 09 02 verifies ASW CRC-32, hashes the redirected 4-range stream (byte-for-byte
  identical to the original 5-range stream, valid under the original RSA-1024 signature), verifies
  staged CBOOT CRC-32, writes 0x00080040 & 0x0007FFC0, and triggers reset so factory SBOOT copies
  our patched dev-mode CBOOT into 0x00020000..0x0003FF7F permanently.
  Stage 2 (--cal) then flashes any matching calibration (signed or unsigned) into 0x00840000..0x0085FF7F.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from build_payload import crc32_mpeg2
from workspace_paths import daten_path

ROOT = Path(__file__).resolve().parent.parent

MSV70_CBOOT_INSTALLED_BASE = 0x00020000
MSV70_CBOOT_STAGED_BASE = 0x00060000
MSV70_CBOOT_LEN = 0x1FF80  # 0x00060000..0x0007FF7F (leaves 0x0007FFC0..FFFF CBOOT-owned meta)

MSV70_ASW_EXT_BASE = 0x00080000
MSV70_ASW_EXT_LEN = 0x100000  # 0x00080000..0x0017FFFF
MSV70_ASW_EXT_DL_OFF = 0x80   # Transfer 0x00080080..0x0017FFFF (leaves 0x00080000..7F meta virgin)

MSV70_ASW_INT_BASE = 0x00400000
MSV70_ASW_INT_LEN = 0x80000   # 0x00400000..0x0047FFFF

MSV70_CAL_BASE = 0x00840000
MSV70_CAL_LEN = 0x1FF80       # Full CAL region up to marker 0x0085FF80
MSV70_CAL_DL_LEN = 0x1FF00    # Downloadable CAL span 0x00840000..0x0085FEFF (0x0085FF00..3F holds CBOOT's 31 02 84 SWID backup!)

MSV70_RSA_TABLE_ADDR = 0x00080500
MSV70_RSA_SIG_ADDR = 0x00080240
MSV70_ASW_CRC_ADDR = 0x00080100
MSV70_SPARE_HDR_OFF = 0x1A000  # 0x0007A000 inside staged CBOOT's 25 KB blank region (0x00079830..0x0007FBBF)

MSV70_PROFILES: dict[str, dict[str, Any]] = {
    "9PP92L10": {
        "name": "9PP92L10",
        "arch": "ppc",
        "auth_family": "MSV70",
        "program_id": "7577968A",
        "description": "MSV70 program 7577968A / 9PP92L10 (final E90/E60/E85 N52 MSV70)",
        "opa_default": str(daten_path("MSV70", "program_0pa", "7577968A.0pa")),
        "cal_default": str(daten_path("MSV70", "cal_0da", "S7623414.0da")),
        "cal_id_prefix": "CA9PP92L",
        "cboot_swid": "6577395253",
        "cboot_entry": 0x00020658,
        "patches": (
            # 31 09 02 (SW):  0x000300D4: lbz r12, 0x4339(r12) -> li r12, 0xff
            (0x300D4 - 0x20000, bytes.fromhex("898c4339"), bytes.fromhex("398000ff")),
            # 31 09 04 (CAL): 0x0003057C: lbz r12, 0x4339(r12) -> li r12, 0xff
            (0x3057C - 0x20000, bytes.fromhex("898c4339"), bytes.fromhex("398000ff")),
        ),
        "rsa_verify_pc": 0x000330D0,
        "rsa_mod_cboot_off": 0x2DF8,
        "rsa_exp_cboot_off": 0x2DF4 + 0x8C,
        "l3_verify_pc": 0x00032DE0,
        "l3_mod_cboot_off": 0x2C48,
    },
}

DEFAULT_MSV70_PROFILE = "9PP92L10"


def parse_msv70_ihex(path: str | Path) -> dict[int, int]:
    """Parse BMW MSV70 Intel HEX (.0pa / .0da) supporting combined type 02/04/10 records."""
    mem: dict[int, int] = {}
    ext_lin = 0
    ext_seg = 0
    with Path(path).open("r", errors="replace") as f:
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
    return mem


def is_msv70_opa(opa_path: str | Path) -> bool:
    """Return True if opa_path is an MSV70 PowerPC .0pa (contains 0x00060000 / 0x00400000)."""
    p = Path(opa_path)
    with p.open("r", errors="replace") as f:
        for _ in range(40):
            line = f.readline()
            if not line:
                break
            if "ZL_System:" in line and "MSV70" in line:
                return True
            if "ZL_Projekt:" in line and "MSV70" in line:
                return True
    mem = parse_msv70_ihex(p)
    return (0x00060000 in mem) and (0x00400000 in mem) and (0x80040000 not in mem)


def compute_be_crc_header(
    buf_map: dict[int, bytes | bytearray],
    hdr_addr: int,
) -> tuple[int, int, list[tuple[int, int]]]:
    """Compute BMW MSV70 big-endian CRC-32/MPEG-2 header at hdr_addr.

    buf_map maps segment_base -> bytes/bytearray covering each referenced range.
    Header layout: u32be seed, u32be stored_crc, u32be n_ranges, then n_ranges * (u32be start, u32be end).
    """
    def _slice(va: int, length: int) -> bytes:
        for base, buf in buf_map.items():
            if base <= va and va + length <= base + len(buf):
                off = va - base
                return bytes(buf[off : off + length])
        raise KeyError(f"Address range {va:#010x}..{va+length-1:#010x} not in buf_map")

    seed, stored, n_ranges = struct.unpack(">III", _slice(hdr_addr, 12))
    ranges = [
        struct.unpack(">II", _slice(hdr_addr + 12 + i * 8, 8))
        for i in range(n_ranges)
    ]
    crc = seed
    for s, e in ranges:
        crc = crc32_mpeg2(_slice(s, e - s + 1), seed=crc)
    return stored, crc, ranges


def load_msv70_cal_block(cal_path: str | Path) -> bytes:
    """Load a 128 KB MSV70 calibration block (0x00840000..0x0085FFFF) from .0da or raw .bin."""
    p = Path(cal_path)
    if p.suffix.lower() == ".0da":
        mem = parse_msv70_ihex(p)
        if MSV70_CAL_BASE not in mem:
            raise ValueError(f"{p} does not contain MSV70 calibration at 0x00840000")
        return bytes(mem.get(MSV70_CAL_BASE + i, 0xFF) for i in range(0x20000))
    data = p.read_bytes()
    if len(data) == 0x20000:
        return data
    if len(data) == MSV70_CAL_LEN:
        return data + b"\xFF" * (0x20000 - len(data))
    raise ValueError(f"Unsupported MSV70 calibration file {p} ({len(data):#x} bytes); expected .0da or 128 KB .bin")


def verify_msv70_cal_block(cal_block: bytes, profile_name: str = DEFAULT_MSV70_PROFILE) -> str:
    """Verify MSV70 calibration SWID prefix and CAL CRC-32 at 0x008400A0."""
    prof = MSV70_PROFILES[profile_name]
    if len(cal_block) < MSV70_CAL_LEN:
        raise ValueError(f"MSV70 calibration block too short: {len(cal_block):#x}")
    cal_hdr = cal_block[:16].decode("ascii", errors="replace")
    prefix = prof["cal_id_prefix"]
    if not cal_hdr.startswith(prefix):
        raise ValueError(
            f"MSV70 calibration SWID {cal_hdr!r} does not match {profile_name} "
            f"(expected prefix {prefix!r})"
        )
    stored, calc, _ = compute_be_crc_header({MSV70_CAL_BASE: cal_block}, MSV70_CAL_BASE + 0xA0)
    if stored != calc:
        raise ValueError(f"MSV70 calibration CRC-32 mismatch: stored={stored:#010x} calc={calc:#010x}")
    return cal_hdr.rstrip("\x00")


def _verify_rsa1024_python(cboot: bytes, prof: dict[str, Any], sig_bytes: bytes, md5_digest: bytes) -> bool:
    """Verify raw RSA-1024 (LSW-first 32-bit words, e=7) against reversed MD5 digest."""
    mod_words = struct.unpack_from(">32I", cboot, prof["rsa_mod_cboot_off"])
    sig_words = struct.unpack_from(">32I", sig_bytes, 0)
    exp = struct.unpack_from(">I", cboot, prof["rsa_exp_cboot_off"])[0]
    n = int.from_bytes(b"".join(struct.pack(">I", w) for w in mod_words[::-1]), "big")
    s = int.from_bytes(b"".join(struct.pack(">I", w) for w in sig_words[::-1]), "big")
    m = pow(s, exp, n).to_bytes(128, "big")
    return m.endswith(md5_digest[::-1])


def build_msv70_dev_mode_payload(
    opa_path: str | Path | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build verified Stage-1 MSV70 dev-mode payload segments with redirected count=4 RSA table."""
    prof = MSV70_PROFILES[DEFAULT_MSV70_PROFILE]
    opa = Path(opa_path) if opa_path else Path(prof["opa_default"])
    mem = parse_msv70_ihex(opa)

    if MSV70_CBOOT_STAGED_BASE not in mem or MSV70_ASW_EXT_BASE + 0x100 not in mem or MSV70_ASW_INT_BASE not in mem:
        raise ValueError(f"{opa} is missing required MSV70 program segments (0x60000 / 0x80100 / 0x400000)")

    orig_staged = bytes(mem.get(MSV70_CBOOT_STAGED_BASE + i, 0xFF) for i in range(MSV70_CBOOT_LEN))
    orig_asw_ext = bytes(mem.get(MSV70_ASW_EXT_BASE + i, 0xFF) for i in range(MSV70_ASW_EXT_LEN))
    orig_asw_int = bytes(mem.get(MSV70_ASW_INT_BASE + i, 0xFF) for i in range(MSV70_ASW_INT_LEN))

    # Sanity check stock CBOOT entry & CRCs
    entry = struct.unpack_from(">I", orig_staged, 0x600)[0]
    if entry != prof["cboot_entry"]:
        raise ValueError(f"Unsupported MSV70 CBOOT entry {entry:#010x}; expected {prof['cboot_entry']:#010x} ({prof['name']})")

    orig_inst_s, orig_inst_c, _ = compute_be_crc_header({MSV70_CBOOT_INSTALLED_BASE: orig_staged}, MSV70_CBOOT_INSTALLED_BASE + 0x40)
    orig_stg_s, orig_stg_c, _ = compute_be_crc_header({MSV70_CBOOT_STAGED_BASE: orig_staged}, MSV70_CBOOT_STAGED_BASE + 0x10)
    orig_asw_s, orig_asw_c, _ = compute_be_crc_header(
        {MSV70_ASW_EXT_BASE: orig_asw_ext, MSV70_ASW_INT_BASE: orig_asw_int},
        MSV70_ASW_CRC_ADDR,
    )
    assert orig_inst_s == orig_inst_c, f"Stock installed CBOOT CRC mismatch: {orig_inst_s:#x} vs {orig_inst_c:#x}"
    assert orig_stg_s == orig_stg_c, f"Stock staged CBOOT CRC mismatch: {orig_stg_s:#x} vs {orig_stg_c:#x}"
    assert orig_asw_s == orig_asw_c, f"Stock ASW CRC mismatch: {orig_asw_s:#x} vs {orig_asw_c:#x}"

    # Verify stock RSA-1024 table & stream
    orig_tbl = orig_asw_ext[0x500:0x540]
    orig_cnt = struct.unpack_from(">I", orig_tbl, 0)[0]
    assert orig_cnt == 5, f"Expected count=5 RSA table at 0x00080500, got {orig_cnt}"
    orig_starts = [struct.unpack_from(">I", orig_tbl, 4 + i * 8)[0] for i in range(orig_cnt)]
    orig_lens = [struct.unpack_from(">I", orig_tbl, 0x2C + i * 4)[0] for i in range(orig_cnt)]
    assert orig_starts == [0x00060000, 0x00080100, 0x00080380, 0x00100000, 0x00400000]
    assert orig_lens == [0x1FF80, 0x140, 0x7FC80, 0x80000, 0x80000]

    orig_stream = (
        orig_staged
        + orig_asw_ext[0x100:0x240]
        + orig_asw_ext[0x380:0x100000]
        + orig_asw_int
    )
    orig_md5 = hashlib.md5(orig_stream).digest()
    orig_sig = orig_asw_ext[0x244:0x2C4]
    assert _verify_rsa1024_python(orig_staged, prof, orig_sig, orig_md5), "Stock RSA-1024 self-check failed!"

    # 1. Build modified staged CBOOT (0x00060000..0x0007FF7F):
    #    - Apply the 2 OTP-check patches (31 09 02 & 31 09 04)
    #    - Store 768-byte untouched copy of orig[0x80100..0x8023F] || orig[0x80380..0x8053F] at +0x1A000
    #    - Recalculate installed CBOOT CRC (+0x44) FIRST, then staged CBOOT CRC (+0x14)
    mod_staged = bytearray(orig_staged)
    patch_log: list[dict[str, str]] = []
    for off, old, new in prof["patches"]:
        actual = bytes(mod_staged[off : off + len(old)])
        if actual != old:
            raise AssertionError(
                f"Expected stock bytes {old.hex()} at CBOOT+{off:#x}, got {actual.hex()}"
            )
        mod_staged[off : off + len(new)] = new
        patch_log.append(
            {
                "cboot_off": hex(off),
                "runtime_addr": hex(MSV70_CBOOT_INSTALLED_BASE + off),
                "staged_addr": hex(MSV70_CBOOT_STAGED_BASE + off),
                "old": old.hex(),
                "new": new.hex(),
            }
        )

    spare_hdr_copy = orig_asw_ext[0x100:0x240] + orig_asw_ext[0x380:0x540]
    assert len(spare_hdr_copy) == 0x300
    if any(b != 0xFF for b in mod_staged[MSV70_SPARE_HDR_OFF : MSV70_SPARE_HDR_OFF + len(spare_hdr_copy)]):
        raise AssertionError(f"CBOOT spare slot +{MSV70_SPARE_HDR_OFF:#x}..+0x300 is not blank 0xFF!")
    mod_staged[MSV70_SPARE_HDR_OFF : MSV70_SPARE_HDR_OFF + len(spare_hdr_copy)] = spare_hdr_copy

    # Recalculate installed CBOOT CRC (+0x44) first, then staged CBOOT CRC (+0x14)
    _, new_inst_crc, _ = compute_be_crc_header({MSV70_CBOOT_INSTALLED_BASE: mod_staged}, MSV70_CBOOT_INSTALLED_BASE + 0x40)
    struct.pack_into(">I", mod_staged, 0x44, new_inst_crc)
    chk_s, chk_c, _ = compute_be_crc_header({MSV70_CBOOT_INSTALLED_BASE: mod_staged}, MSV70_CBOOT_INSTALLED_BASE + 0x40)
    assert chk_s == chk_c

    _, new_stg_crc, _ = compute_be_crc_header({MSV70_CBOOT_STAGED_BASE: mod_staged}, MSV70_CBOOT_STAGED_BASE + 0x10)
    struct.pack_into(">I", mod_staged, 0x14, new_stg_crc)
    chk_s, chk_c, _ = compute_be_crc_header({MSV70_CBOOT_STAGED_BASE: mod_staged}, MSV70_CBOOT_STAGED_BASE + 0x10)
    assert chk_s == chk_c

    # 2. Build modified ASW ext (0x00080000..0x0017FFFF):
    #    - Write redirected count=5 RSA table at 0x00080500:
    #      [0] 0x00840000..0x0085FEFF (0x1FF00 B) — orig staged CBOOT, stopping BEFORE CBOOT's 0x85FF00 SWID backup page!
    #      [1] 0x0007FF00..0x0007FF7F (0x00080 B) — trailing 128 B of 0xFF (verified blank in orig & mod staged CBOOT)
    #      [2] 0x0007A000..0x0007A2FF (0x00300 B) — untouched orig 0x80100..0x8023F || 0x80380..0x8053F
    #      [3] 0x00080540..0x0017FFFF (0xFFAC0 B) — untouched ASW ext
    #      [4] 0x00400000..0x0047FFFF (0x80000 B) — untouched internal flash ASW
    #    - Recalculate ASW CRC-32 at 0x00080104
    assert orig_staged[MSV70_CAL_DL_LEN:MSV70_CBOOT_LEN] == b"\xFF" * (MSV70_CBOOT_LEN - MSV70_CAL_DL_LEN)
    assert bytes(mod_staged[MSV70_CAL_DL_LEN:MSV70_CBOOT_LEN]) == b"\xFF" * (MSV70_CBOOT_LEN - MSV70_CAL_DL_LEN)
    new_tbl = bytearray(b"\x00" * 0x40)
    new_ranges = [
        (MSV70_CAL_BASE, MSV70_CAL_BASE + MSV70_CAL_DL_LEN - 1, MSV70_CAL_DL_LEN),
        (
            MSV70_CBOOT_STAGED_BASE + MSV70_CAL_DL_LEN,
            MSV70_CBOOT_STAGED_BASE + MSV70_CBOOT_LEN - 1,
            MSV70_CBOOT_LEN - MSV70_CAL_DL_LEN,
        ),
        (MSV70_CBOOT_STAGED_BASE + MSV70_SPARE_HDR_OFF, MSV70_CBOOT_STAGED_BASE + MSV70_SPARE_HDR_OFF + 0x2FF, 0x300),
        (0x00080540, 0x0017FFFF, 0xFFAC0),
        (MSV70_ASW_INT_BASE, MSV70_ASW_INT_BASE + MSV70_ASW_INT_LEN - 1, MSV70_ASW_INT_LEN),
    ]
    struct.pack_into(">I", new_tbl, 0, len(new_ranges))  # count = 5
    for i, (s, e, ln) in enumerate(new_ranges):
        struct.pack_into(">II", new_tbl, 4 + i * 8, s, e)
        struct.pack_into(">I", new_tbl, 0x2C + i * 4, ln)

    mod_asw_ext = bytearray(orig_asw_ext)
    mod_asw_ext[0x500:0x540] = new_tbl

    _, new_asw_crc, _ = compute_be_crc_header(
        {MSV70_ASW_EXT_BASE: mod_asw_ext, MSV70_ASW_INT_BASE: orig_asw_int},
        MSV70_ASW_CRC_ADDR,
    )
    struct.pack_into(">I", mod_asw_ext, 0x104, new_asw_crc)
    chk_s, chk_c, _ = compute_be_crc_header(
        {MSV70_ASW_EXT_BASE: mod_asw_ext, MSV70_ASW_INT_BASE: orig_asw_int},
        MSV70_ASW_CRC_ADDR,
    )
    assert chk_s == chk_c

    # 3. Stage-1 calibration block holds untouched original staged CBOOT at 0x00840000..0x0085FEFF (0x1FF00 B)
    stage1_cal = bytes(orig_staged[:MSV70_CAL_DL_LEN])

    # 4. Assert redirected stream == original stream byte-for-byte + RSA-1024 passes!
    segs = {
        MSV70_CAL_BASE: stage1_cal,
        MSV70_CBOOT_STAGED_BASE: bytes(mod_staged),
        MSV70_ASW_EXT_BASE: bytes(mod_asw_ext),
        MSV70_ASW_INT_BASE: orig_asw_int,
    }
    new_stream = bytearray()
    for s, _, ln in new_ranges:
        for base, buf in segs.items():
            if base <= s and s + ln <= base + len(buf):
                new_stream.extend(buf[s - base : s - base + ln])
                break
        else:
            raise AssertionError(f"Redirected range {s:#x}+{ln:#x} not found!")
    assert bytes(new_stream) == orig_stream, "Redirected RSA stream does NOT match original!"
    new_md5 = hashlib.md5(new_stream).digest()
    assert new_md5 == orig_md5
    assert _verify_rsa1024_python(orig_staged, prof, bytes(mod_asw_ext[0x244:0x2C4]), new_md5)

    meta = {
        "profile": prof["name"],
        "program_id": prof["program_id"],
        "opa": str(opa),
        "orig_inst_cboot_crc": f"0x{orig_inst_s:08X}",
        "mod_inst_cboot_crc": f"0x{new_inst_crc:08X}",
        "orig_staged_cboot_crc": f"0x{orig_stg_s:08X}",
        "mod_staged_cboot_crc": f"0x{new_stg_crc:08X}",
        "orig_asw_crc": f"0x{orig_asw_s:08X}",
        "mod_asw_crc": f"0x{new_asw_crc:08X}",
        "rsa_stream_len": len(new_stream),
        "rsa_stream_md5": new_md5.hex(),
        "patches": patch_log,
    }

    if out_dir is not None:
        od = Path(out_dir)
        od.mkdir(parents=True, exist_ok=True)
        (od / "msv70_mod_staged_cboot.bin").write_bytes(mod_staged)
        (od / "msv70_orig_staged_cboot.bin").write_bytes(orig_staged)
        (od / "msv70_mod_asw_ext.bin").write_bytes(mod_asw_ext)
        (od / "msv70_asw_int.bin").write_bytes(orig_asw_int)
        (od / "msv70_manifest.json").write_text(json.dumps(meta, indent=2) + "\n")

    return {
        "profile": prof,
        "orig_staged": orig_staged,
        "mod_staged": bytes(mod_staged),
        "stage1_cal": stage1_cal,
        "mod_asw_ext": bytes(mod_asw_ext),
        "asw_int": orig_asw_int,
        "meta": meta,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--opa", default=MSV70_PROFILES[DEFAULT_MSV70_PROFILE]["opa_default"])
    ap.add_argument("--out-dir", default=None)
    args = ap.parse_args()
    res = build_msv70_dev_mode_payload(opa_path=args.opa, out_dir=args.out_dir)
    print(json.dumps(res["meta"], indent=2))


if __name__ == "__main__":
    main()
