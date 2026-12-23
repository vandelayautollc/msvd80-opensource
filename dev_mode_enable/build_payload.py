#!/usr/bin/env python3
"""Build the MSV80 (Siemens/Continental) right-to-repair development-mode flash image.

Supported MSV80 E-series TC1796 programs (auto-detected from the .0pa / flash image):
  * 7639564A / 9QKML00S (default — 2010 US E9x 328i N52KP)
  * 7602220A / 9QKMI20S (E60 / E70 / E83 / E89 Era-1 MSV80)

What it builds
--------------
1. A modified staged CBOOT image (0x13E00 bytes) containing the permanent
   OTP-check compatibility override in both CBOOT verification paths:
     9QKML00S (7639564A):
       runtime 0x80014A12 (staged +0x8A12) : ld.bu d15,[a15] -> mov d15,#0  (software verify)
       runtime 0x80014CB6 (staged +0x8CB6) : ld.bu d15,[a15] -> mov d15,#0  (calibration verify)
     9QKMI20S (7602220A):
       runtime 0x80012C8A (staged +0x6C8A) : ld.bu d15,[a15] -> mov d15,#0  (software verify)
       runtime 0x80012F2E (staged +0x6F2E) : ld.bu d15,[a15] -> mov d15,#0  (calibration verify)
   Both CBOOT CRC-32/MPEG-2 headers inside modified staged CBOOT are recalculated
   in order (+0x304 installed-CBOOT CRC first, then +0x344 staged-CBOOT CRC).

2. A new 4-entry RSA table at 0x801FFC00 whose hashed byte stream is byte-for-byte
   identical to the original 5-entry stream, so the original RSA-1024 signature
   remains valid:
       R1 0x80020000 len 0x20000   original ASW low block
       R2 0x80053E00 len 0x13E00   untouched copy of original staged CBOOT
       R3 0x80080000 len 0x17FC00  original ASW main blocks up to 0x801FFBFF
       R4 0x80067C00 len 0x40      untouched copy of original RSA table (0x801FFC00..3F)

3. Spare copies placed in calibration block 9 (0x80040000..0x8007FFFF):
       0x80040000..0x80053DFF : modified staged CBOOT (with updated CRCs)
       0x80053E00..0x80067BFF : original staged CBOOT copy
       0x80067C00..0x80067C3F : original RSA table copy

4. Full-block payloads for UDS RequestDownload/TransferData:
       payload_block5.bin      (0x80020000..0x8003FFFF, 0x20000 bytes)
       payload_block9.bin      (0x80040000..0x8007FFFF, 0x40000 bytes)
       payload_blocks6_8.bin   (0x80080000..0x801FFFFF, 0x180000 bytes)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
from pathlib import Path

from workspace_paths import daten_path, find_sboot

ROOT = Path(__file__).resolve().parent.parent

FLASH_BASE = 0x80000000
FLASH_SIZE = 0x200000

CBOOT_INSTALLED_BASE = 0x8000C000
CBOOT_STAGED_BASE = 0x80040000
CBOOT_LEN = 0x13E00  # 81,408 bytes (RSA range 2)

SPARE_CBOOT_COPY = 0x80053E00
SPARE_TABLE_COPY = 0x80067C00
RSA_TABLE = 0x801FFC00
RSA_SIG_HEADER = 0x801FFC40
VERIFIED_MAGIC_ADDR = 0x801FFD00
VERIFIED_MAGIC = 0x42902448
CAL_VERIFIED_MAGIC_ADDR = 0x8007FD00
CAL_VERIFIED_MAGIC = 0x48249042
CBOOT_META_MAGIC = 0x90244842

# Machine-code-verified CBOOT profiles for supported MSV80 / MSV80.1 / MSD80 / MSD81 programs.
PROFILES: dict[str, dict] = {
    "9QKML00S": {
        "name": "9QKML00S",
        "auth_family": "MSV80",
        "program_id": "7639564A",
        "cboot_swid": "6577995274",
        "swid_marker": "9QK",
        "description": "MSV80 program 7639564A / 9QKML00S (2010 US E9x 328i N52KP)",
        "opa_default": str(daten_path("MSV80", "program_0pa", "7639564A.0pa")),
        "cal_default": str(daten_path("MSV80", "cal_0da", "S8614163.0da")),
        "cboot_entry": 0x800121A8,
        "patches": (
            (0x14A12 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x14CB6 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80015F40,
        "rsa_verify_ret_pc": 0x80014B4C,
        "erase_status_pc": 0x8000FCAA,
        "sboot_reset_pc": 0x8001A2DA,
        "boot_asw_jump_pc": 0x800192A8,
        "cboot_loop_pc": 0x80019482,
    },
    "9RKML00S": {
        "name": "9RKML00S",
        "auth_family": "MSV80",
        "program_id": "7639647A",
        "cboot_swid": "6577995271",
        "swid_marker": "9RK",
        "description": "MSV80.1 program 7639647A / 9RKML00S (E89 Era-2 MSV80.1)",
        "opa_default": str(daten_path("MSV801", "program_0pa", "7639647A.0pa")),
        "cal_default": str(daten_path("MSV801", "cal_0da", "S8614019.0da")),
        "cboot_entry": 0x800121A8,
        "patches": (
            (0x14A12 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x14CB6 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80015F40,
        "rsa_verify_ret_pc": 0x80014B4C,
        "erase_status_pc": 0x8000FCAA,
        "sboot_reset_pc": 0x8001A2DA,
        "boot_asw_jump_pc": 0x800192A8,
        "cboot_loop_pc": 0x80019482,
    },
    "9QKMI20S": {
        "name": "9QKMI20S",
        "auth_family": "MSV80",
        "program_id": "7602220A",
        "cboot_swid": "6577995268",
        "swid_marker": "9QK",
        "description": "MSV80 program 7602220A / 9QKMI20S (E60 / E70 / E83 / E89 Era-1 MSV80)",
        "opa_default": str(daten_path("MSV80", "program_0pa", "7602220A.0pa")),
        "cal_default": str(daten_path("MSV80", "cal_0da", "S8608329.0da")),
        "cboot_entry": 0x80017C4A,
        "patches": (
            (0x12C8A - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x12F2E - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80011992,
        "rsa_verify_ret_pc": 0x80012DC4,
        "erase_status_pc": 0x8000FECE,
        "sboot_reset_pc": 0x800195C8,
        "boot_asw_jump_pc": 0x80019D4E,
        "cboot_loop_pc": 0x80019B3A,
    },
    "9RKMI20S": {
        "name": "9RKMI20S",
        "auth_family": "MSV80",
        "program_id": "7602216A",
        "cboot_swid": "6577995265",
        "swid_marker": "9RK",
        "description": "MSV80.1 program 7602216A / 9RKMI20S (E60 / E70 / E83 / E89 Era-1 MSV80.1)",
        "opa_default": str(daten_path("MSV801", "program_0pa", "7602216A.0pa")),
        "cal_default": str(daten_path("MSV801", "cal_0da", "S7602629.0da")),
        "cboot_entry": 0x80017C4A,
        "patches": (
            (0x12C8A - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x12F2E - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80011992,
        "rsa_verify_ret_pc": 0x80012DC4,
        "erase_status_pc": 0x8000FECE,
        "sboot_reset_pc": 0x800195C8,
        "boot_asw_jump_pc": 0x80019D4E,
        "cboot_loop_pc": 0x80019B3A,
    },
    "4DCI8A0S": {
        "name": "4DCI8A0S",
        "auth_family": "MSD80",
        "program_id": "7611397A",
        "description": "MSD80 program 7611397A / 4DCI8A0S (I8A0S — final E-series N54 MSD80)",
        "opa_default": str(daten_path("MSD80", "program_0pa", "7611397A.0pa")),
        "cal_default": str(daten_path("MSD80", "cal_0da", "S7626159.0da")),
        "cboot_entry": 0x80017B50,
        "patches": (
            (0x12C8A - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x12F2E - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80011994,
        "rsa_verify_ret_pc": 0x80012DC4,
        "erase_status_pc": 0x8000FED0,
        "sboot_reset_pc": 0x800194CC,
        "boot_asw_jump_pc": 0x80019C4C,
        "cboot_loop_pc": 0x80019A38,
    },
    "4CCIJE0S": {
        "name": "4CCIJE0S",
        "auth_family": "MSD80",
        "program_id": "7616431A",
        "description": "MSD81 program 7616431A / 4CCIJE0S (IJE0S — standard E-series N54 MSD81)",
        "opa_default": str(daten_path("MSD81", "program_0pa", "7616431A.0pa")),
        "cal_default": str(daten_path("MSD81", "cal_0da", "S7617681.0da")),
        "cboot_entry": 0x80010DCA,
        "patches": (
            (0x135E0 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x1396C - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80014CAC,
        "rsa_verify_ret_pc": 0x80013802,
        "erase_status_pc": 0x8000E8F0,
        "sboot_reset_pc": 0x80018F64,
        "boot_asw_jump_pc": 0x80017F34,
        "cboot_loop_pc": 0x8001810E,
    },
    "4CCIMC0S": {
        "name": "4CCIMC0S",
        "auth_family": "MSD80",
        "program_id": "8610957A",
        "description": "MSD81 program 8610957A / 4CCIMC0S (IMC0S — final 2012 E-series N54 MSD81)",
        "opa_default": str(daten_path("MSD81", "program_0pa", "8610957A.0pa")),
        "cal_default": str(daten_path("MSD81", "cal_0da", "S8612593.0da")),
        "cboot_entry": 0x80010DEE,
        "patches": (
            (0x13604 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 02: ld.bu d15,[a15] -> mov d15,#0
            (0x13990 - 0x0C000, b"\x14\xff", b"\xda\x00"),  # 31 09 04: ld.bu d15,[a15] -> mov d15,#0
        ),
        "rsa_verify_pc": 0x80014CD0,
        "rsa_verify_ret_pc": 0x80013826,
        "erase_status_pc": 0x8000E8F0,
        "sboot_reset_pc": 0x80018F88,
        "boot_asw_jump_pc": 0x80017F58,
        "cboot_loop_pc": 0x80018132,
    },
}

DEFAULT_PROFILE = "9QKML00S"

# Precomputed CRC-32/MPEG-2 lookup table (poly 0x04C11DB7, MSB-first, no reflection/xorout).
_CRC32_MPEG2_TABLE = []
for _i in range(256):
    _c = _i << 24
    for _ in range(8):
        _c = (((_c << 1) ^ 0x04C11DB7) if (_c & 0x80000000) else (_c << 1)) & 0xFFFFFFFF
    _CRC32_MPEG2_TABLE.append(_c)


def crc32_mpeg2(buf: bytes | bytearray, seed: int = 0) -> int:
    """Compute MSV80 CBOOT CRC-32/MPEG-2 (poly 0x04C11DB7, MSB-first, no xorout)."""
    crc = seed & 0xFFFFFFFF
    tbl = _CRC32_MPEG2_TABLE
    for b in buf:
        crc = ((crc << 8) ^ tbl[((crc >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return crc


def detect_profile_from_cboot(cboot: bytes | bytearray) -> dict:
    """Identify the TC1796 CBOOT revision from its entry vector and SWID header."""
    entry = struct.unpack_from("<I", cboot, 0)[0]
    matches = [prof for prof in PROFILES.values() if prof["cboot_entry"] == entry]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        swid_hdr = bytes(cboot[0x400:0x438])
        cboot_swid = swid_hdr[:16].split(b"\x00")[0].decode("ascii", errors="ignore").rstrip("-")
        for prof in matches:
            if prof.get("cboot_swid") and prof["cboot_swid"] == cboot_swid:
                return prof
        for prof in matches:
            marker = prof.get("swid_marker")
            if marker and marker.encode("ascii") in swid_hdr:
                return prof
        return matches[0]
    raise ValueError(f"Unsupported TC1796 CBOOT entry vector {entry:#010x}")


def detect_profile_from_flash(flash: bytes | bytearray) -> dict:
    """Identify the MSV80 CBOOT revision from a 2 MB PFLASH image (0x8000C000)."""
    return detect_profile_from_cboot(flash[0x0C000 : 0x0C000 + CBOOT_LEN])


def compute_crc_header(
    image: bytes | bytearray,
    header_off: int,
    base_addr: int = FLASH_BASE,
    addr_bias: int = 0,
) -> tuple[int, int]:
    """Return (stored_crc, computed_crc) for a CBOOT CRC-32/MPEG-2 header table."""
    seed, stored, count = struct.unpack_from("<III", image, header_off)
    crc = seed
    for i in range(count):
        start, end = struct.unpack_from("<II", image, header_off + 0x0C + 8 * i)
        so = (start & 0x1FFFFF) - (base_addr & 0x1FFFFF) + addr_bias
        eo = (end & 0x1FFFFF) - (base_addr & 0x1FFFFF) + addr_bias
        if so < 0 or eo >= len(image) or eo < so:
            raise ValueError(
                f"CRC range [{i}] {start:#x}..{end:#x} out of bounds for buffer len {len(image):#x}"
            )
        crc = crc32_mpeg2(image[so : eo + 1], crc)
    return stored, crc


def update_staged_cboot_crcs(mod_staged: bytearray) -> dict:
    """Recalculate both CRC-32/MPEG-2 headers inside a modified staged CBOOT.

    1. Installed-CBOOT CRC at staged +0x300 (becomes 0x8000C300 after SBOOT copy).
    2. Staged-CBOOT CRC at staged +0x340 (0x80040340, checked by CBOOT 31 09 02
       before triggering SBOOT copy; its first range 0x80040000..0x8004033F
       covers the updated 0x80040304 word, so order matters).
    """
    old_inst, new_inst = compute_crc_header(mod_staged, 0x300, base_addr=CBOOT_INSTALLED_BASE)
    struct.pack_into("<I", mod_staged, 0x304, new_inst)

    old_staged, new_staged = compute_crc_header(mod_staged, 0x340, base_addr=CBOOT_STAGED_BASE)
    struct.pack_into("<I", mod_staged, 0x344, new_staged)

    s1, c1 = compute_crc_header(mod_staged, 0x300, base_addr=CBOOT_INSTALLED_BASE)
    s2, c2 = compute_crc_header(mod_staged, 0x340, base_addr=CBOOT_STAGED_BASE)
    if s1 != c1 or s2 != c2:
        raise AssertionError("Staged CBOOT CRC self-check failed after update")
    return {
        "installed_cboot_crc_addr": hex(CBOOT_STAGED_BASE + 0x304),
        "installed_cboot_crc_old": hex(old_inst),
        "installed_cboot_crc_new": hex(new_inst),
        "staged_cboot_crc_addr": hex(CBOOT_STAGED_BASE + 0x344),
        "staged_cboot_crc_old": hex(old_staged),
        "staged_cboot_crc_new": hex(new_staged),
    }


def parse_ihex(path: str | os.PathLike[str]) -> dict[int, int]:
    """Parse BMW WinKFP .0pa/.0da Intel-HEX, including BMW record type 0x10."""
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
                raw = bytes.fromhex(line[9 : 9 + 2 * n])
                base = ext + addr
                for i, b in enumerate(raw):
                    mem[base + i] = b
            elif rt == 1:
                break
    return mem


def contiguous_bytes(mem: dict[int, int], base: int, length: int) -> bytes:
    missing = [base + i for i in range(length) if base + i not in mem]
    if missing:
        raise ValueError(
            f"Intel-HEX missing {len(missing)} bytes at {base:#x}..{base+length-1:#x} "
            f"(first missing {missing[0]:#x})"
        )
    return bytes(mem[base + i] for i in range(length))


def load_cal_block(path: str | os.PathLike[str]) -> bytes:
    """Load a 256 KB calibration block (0x80040000..0x8007FFFF) from .0da, 256 KB .bin, or 2 MB .bin."""
    p = Path(path)
    if p.suffix.lower() == ".0da":
        mem = parse_ihex(p)
        block = bytearray(0x40000)
        for addr, b in mem.items():
            off = (addr & 0x1FFFFF) - 0x40000
            if 0 <= off < 0x40000:
                block[off] = b
        return bytes(block)
    raw = p.read_bytes()
    if len(raw) == 0x40000:
        block = bytearray(raw)
    elif len(raw) == FLASH_SIZE:
        block = bytearray(raw[0x40000:0x80000])
    else:
        raise ValueError(f"Unsupported calibration image size {len(raw):#x} for {p}")
    # Keep CBOOT-owned verification & metadata pages (0x8007FD00..0x8007FFFF) erased (0x00).
    block[0x3FD00:0x40000] = b"\x00" * 0x300
    return bytes(block)


def assemble_stock_flash(
    opa_path: str | os.PathLike[str],
    cal_path: str | os.PathLike[str] | None = None,
    sboot_donor: str | os.PathLike[str] | None = None,
) -> bytes:
    """Assemble a clean 2 MB stock TC1796 flash image from .0pa (+ optional .0da/cal + SBOOT header donor)."""
    buf = bytearray(FLASH_SIZE)
    opa = parse_ihex(opa_path)
    orig_staged = contiguous_bytes(opa, CBOOT_STAGED_BASE, CBOOT_LEN)

    sboot_swid: bytes | None = None
    opa_fam = "MSV80"
    if orig_staged[0x410:0x414] == b"NB0e":
        cand_swid = orig_staged[0x410:0x41C] + orig_staged[0x400:0x410]
        if len(cand_swid) == 28:
            sboot_swid = cand_swid
            opa_fam = cand_swid[6:9].decode("ascii", errors="ignore") or "MSV80"

    loaded_real_sboot = False
    real_sboot = find_sboot(opa_fam)
    if sboot_donor is None and real_sboot is not None and real_sboot.exists():
        sb = real_sboot.read_bytes()
        if len(sb) == 0xC000:
            buf[0x00000:0x0C000] = sb
            loaded_real_sboot = True
    elif sboot_donor is not None:
        donor = Path(sboot_donor)
        if donor.exists():
            d_bytes = donor.read_bytes()
            # Copy SBOOT metadata/SWID header (0x00000..0x007FF, contains NB0e/9QK00 SWID @ 0x400).
            buf[0x00000:0x00800] = d_bytes[0x00000:0x00800]

    # When no matching-family 48 KB SBOOT dump is loaded, populate SBOOT's 28-byte family/HW SWID
    # at 0x80000400 ("NB0e\0\0<FAM>00-<HWID>------") so CBOOT's hardware-compatibility gate passes.
    if not loaded_real_sboot and sboot_swid is not None:
        buf[0x00400:0x0041C] = sboot_swid
    # Install original CBOOT at 0x8000C000 + valid CBOOT meta magic at 0x8001FE00.
    buf[0x0C000 : 0x0C000 + CBOOT_LEN] = orig_staged
    struct.pack_into("<I", buf, 0x1FE00, CBOOT_META_MAGIC)

    # Program regions (blocks 5, 6-8) + RSA table & signature.
    buf[0x20000:0x40000] = contiguous_bytes(opa, 0x80020000, 0x20000)
    buf[0x80000:0x1FFCC4] = contiguous_bytes(opa, 0x80080000, 0x17FCC4)
    # Stock verified program markers for a running ECU.
    struct.pack_into("<I", buf, 0x1FFD00, VERIFIED_MAGIC)
    struct.pack_into("<I", buf, 0x1FFE00, 0x90482442)

    if cal_path is not None:
        cal = load_cal_block(cal_path)
        buf[0x40000:0x80000] = cal
        struct.pack_into("<I", buf, 0x7FD00, CAL_VERIFIED_MAGIC)
        struct.pack_into("<I", buf, 0x7FE00, 0x42244890)
    return bytes(buf)


def build_new_table() -> bytes:
    """Build the count=4 redirect table (0x40 bytes; signature header follows)."""
    t = bytearray(0x40)
    struct.pack_into("<I", t, 0x00, 4)
    # Start/end pairs are stored at 0x04 + 8*i; verifier hashes starts and lengths only.
    # Entry 2 sets end = 0x801FFC3F (RSA_TABLE + 0x3F) so later MSD81 CBOOTs (7616431A+),
    # which verify that some table entry spans 0x801FFC00..0x801FFC3F without checking len,
    # accept the redirect while hashing only len[2] = 0x17FC00 (0x80080000..0x801FFBFF).
    pair = (
        (0x80020000, 0x8003FFFF),  # original ASW low / block 5
        (SPARE_CBOOT_COPY, SPARE_CBOOT_COPY + CBOOT_LEN - 1),
        (0x80080000, RSA_TABLE + 0x3F),
        (SPARE_TABLE_COPY, SPARE_TABLE_COPY + 0x3F),
    )
    for i, (start, end) in enumerate(pair):
        struct.pack_into("<II", t, 0x04 + 8 * i, start, end)
    # Lengths array is at fixed offset 0x2C, even for count < 5.
    struct.pack_into("<IIII", t, 0x2C, 0x20000, 0x13E00, 0x17FC00, 0x40)
    return bytes(t)


def original_stream_from_opa(opa: dict[int, int], original_table: bytes) -> bytes:
    count = struct.unpack_from("<I", original_table, 0)[0]
    out = bytearray()
    for i in range(count):
        start = struct.unpack_from("<I", original_table, 0x04 + 8 * i)[0]
        length = struct.unpack_from("<I", original_table, 0x2C + 4 * i)[0]
        out += contiguous_bytes(opa, start, length)
    return bytes(out)


def stream_from_flash(image: bytes | bytearray, table_addr: int = RSA_TABLE) -> bytes:
    off = table_addr - FLASH_BASE
    count = struct.unpack_from("<I", image, off)[0]
    out = bytearray()
    for i in range(count):
        start = struct.unpack_from("<I", image, off + 0x04 + 8 * i)[0]
        length = struct.unpack_from("<I", image, off + 0x2C + 4 * i)[0]
        so = start - FLASH_BASE
        out += image[so : so + length]
    return bytes(out)


def build_dev_mode_payload(
    raw_path: str | None = None,
    opa_path: str = PROFILES[DEFAULT_PROFILE]["opa_default"],
    sboot_donor: str | None = None,
) -> dict:
    opa = parse_ihex(opa_path)
    orig_staged = contiguous_bytes(opa, CBOOT_STAGED_BASE, CBOOT_LEN)
    orig_table = contiguous_bytes(opa, RSA_TABLE, 0x40)
    if struct.unpack_from("<I", orig_table, 0)[0] != 5:
        raise ValueError("unexpected original RSA table (expected 5 entries)")

    profile = detect_profile_from_cboot(orig_staged)

    if raw_path is not None:
        raw = bytearray(Path(raw_path).read_bytes())
        if len(raw) != FLASH_SIZE:
            raise ValueError(f"raw image must be {FLASH_SIZE:#x} bytes, got {len(raw):#x}")
        raw_prof = detect_profile_from_flash(raw)
        if raw_prof["name"] != profile["name"]:
            raise ValueError(
                f"raw image CBOOT ({raw_prof['name']}) does not match .0pa ({profile['name']}); "
                "omit --raw to assemble a clean base image directly from the .0pa"
            )
    else:
        raw = bytearray(assemble_stock_flash(opa_path, cal_path=None, sboot_donor=sboot_donor))

    target = bytearray(raw)

    # Blocks 5, 6, 7, 8 signed payload from the .0pa.
    target[0x20000:0x40000] = contiguous_bytes(opa, 0x80020000, 0x20000)
    target[0x80000:0x1FFC00] = contiguous_bytes(opa, 0x80080000, 0x17FC00)
    # Signature header + signature from the original program file.
    target[0x1FFC40:0x1FFCC4] = contiguous_bytes(opa, RSA_SIG_HEADER, 0x84)

    # Modified staged CBOOT.
    mod_staged = bytearray(orig_staged)
    patch_log = []
    for off, old, new in profile["patches"]:
        if bytes(mod_staged[off : off + len(old)]) != old:
            raise ValueError(
                f"CBOOT patch site offset {off:#x} has {mod_staged[off:off+2].hex()}, expected {old.hex()}"
            )
        mod_staged[off : off + len(new)] = new
        patch_log.append(
            {
                "runtime_addr": hex(CBOOT_INSTALLED_BASE + off),
                "staged_addr": hex(CBOOT_STAGED_BASE + off),
                "staged_offset": hex(off),
                "old": old.hex(),
                "new": new.hex(),
            }
        )

    # Recalculate both CRC-32/MPEG-2 headers inside modified staged CBOOT:
    # 0x80040304 (installed CBOOT @ 0x8000C300) first, then 0x80040344 (staged CBOOT @ 0x80040340).
    crc_log = update_staged_cboot_crcs(mod_staged)

    # Calibration block 9 dev-mode staging area.
    target[0x40000:0x80000] = b"\x00" * 0x40000
    target[0x40000:0x53E00] = mod_staged
    target[0x53E00 : 0x53E00 + CBOOT_LEN] = orig_staged
    target[0x67C00:0x67C40] = orig_table
    target[0x7FD00:0x7FD04] = b"\x00\x00\x00\x00"

    # New redirecting RSA table + clear verified marker.
    new_table = build_new_table()
    target[0x1FFC00:0x1FFC40] = new_table
    target[0x1FFD00:0x1FFD04] = b"\x00\x00\x00\x00"

    # CBOOT protects the 64-byte flash metadata windows at 0x8007FE00..3F and
    # 0x801FFE00..3F (reads are masked to 0xFF and UDS page programming skips
    # them).  They are outside all RSA/hashed ranges; after erase they read 0.
    target[0x7FE00:0x7FE40] = b"\x00" * 0x40
    target[0x1FFE00:0x1FFE40] = b"\x00" * 0x40

    # Verify all Stage-1 CBOOT CRC-32/MPEG-2 headers (ASW + staged CBOOT + installed-copy CBOOT).
    asw_s, asw_c = compute_crc_header(target, 0x80300)
    if asw_s != asw_c:
        raise AssertionError(f"ASW CRC mismatch: stored={asw_s:#x} calc={asw_c:#x}")
    stg_s, stg_c = compute_crc_header(target, 0x40340)
    if stg_s != stg_c:
        raise AssertionError(f"Staged CBOOT CRC mismatch: stored={stg_s:#x} calc={stg_c:#x}")
    inst_s, inst_c = compute_crc_header(target, 0x40300, addr_bias=0x34000)
    if inst_s != inst_c:
        raise AssertionError(f"Installed-copy CBOOT CRC mismatch: stored={inst_s:#x} calc={inst_c:#x}")

    # Cryptographic invariant: new signed stream == original signed stream.
    orig_stream = original_stream_from_opa(opa, orig_table)
    new_stream = stream_from_flash(target)
    if new_stream != orig_stream:
        raise AssertionError("new RSA range stream does not exactly match original stream")
    md5_orig = hashlib.md5(orig_stream).hexdigest()
    md5_new = hashlib.md5(new_stream).hexdigest()
    if md5_new != md5_orig:
        raise AssertionError("MD5 mismatch")

    return {
        "profile": profile,
        "raw": bytes(raw),
        "target": bytes(target),
        "orig_staged": orig_staged,
        "mod_staged": bytes(mod_staged),
        "orig_table": orig_table,
        "new_table": new_table,
        "patch_log": patch_log,
        "crc_log": crc_log,
        "stream_len": len(new_stream),
        "stream_md5": md5_new,
        "orig_stream_md5": md5_orig,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--opa",
        default=PROFILES[DEFAULT_PROFILE]["opa_default"],
        help="program .0pa (default: 7639564A.0pa / 9QKML00S for 2010 US 328i)",
    )
    ap.add_argument(
        "--raw",
        default=None,
        help="Optional 2 MB donor/current read matching the .0pa (assembled from .0pa if omitted)",
    )
    ap.add_argument("--outdir", default=str(Path(__file__).resolve().parent / "build"))
    args = ap.parse_args()

    res = build_dev_mode_payload(raw_path=args.raw, opa_path=args.opa)
    prof = res["profile"]
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    target = res["target"]
    (out / "target_flash.bin").write_bytes(target)
    (out / "modified_staged_cboot.bin").write_bytes(res["mod_staged"])
    (out / "orig_staged_cboot.bin").write_bytes(res["orig_staged"])
    (out / "orig_rsa_table.bin").write_bytes(res["orig_table"])
    (out / "new_rsa_table.bin").write_bytes(res["new_table"])
    (out / "payload_block5.bin").write_bytes(target[0x20000:0x40000])
    (out / "payload_block9.bin").write_bytes(target[0x40000:0x80000])
    (out / "payload_blocks6_8.bin").write_bytes(target[0x80000:0x200000])
    meta = {
        "target": prof["description"],
        "program_name": prof["name"],
        "program_id": prof["program_id"],
        "cboot_entry": hex(prof["cboot_entry"]),
        "patches": res["patch_log"],
        "cboot_crcs": res["crc_log"],
        "new_rsa_table": {
            "count": 4,
            "table_addr": hex(RSA_TABLE),
            "ranges": [
                [hex(0x80020000), hex(0x20000), "original block 5 (ASW low)"],
                [hex(SPARE_CBOOT_COPY), hex(CBOOT_LEN), "copy of original staged CBOOT"],
                [hex(0x80080000), hex(0x17FC00), "original ASW main up to 0x801FFBFF"],
                [hex(SPARE_TABLE_COPY), hex(0x40), "copy of original RSA table 0x40 bytes"],
            ],
        },
        "stream_len": hex(res["stream_len"]),
        "stream_md5": res["stream_md5"],
        "stream_md5_matches_original": res["stream_md5"] == res["orig_stream_md5"],
        "block_transfers": [
            [hex(0x80020000), hex(0x20000), "payload_block5.bin"],
            [hex(0x80040000), hex(0x40000), "payload_block9.bin"],
            [hex(0x80080000), hex(0x180000), "payload_blocks6_8.bin"],
        ],
    }
    (out / "manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"Built dev-mode payloads for {prof['description']} in {out}")
    print(f"  RSA stream len : {res['stream_len']:#x}")
    print(f"  RSA MD5        : {res['stream_md5']} (matches original: {res['stream_md5']==res['orig_stream_md5']})")
    for p in res["patch_log"]:
        print(f"  CBOOT patch    : {p['runtime_addr']} {p['old']} -> {p['new']} (staged offset {p['staged_offset']})")
    c = res["crc_log"]
    print(f"  Installed CRC  : {c['installed_cboot_crc_addr']} {c['installed_cboot_crc_old']} -> {c['installed_cboot_crc_new']}")
    print(f"  Staged CRC     : {c['staged_cboot_crc_addr']} {c['staged_cboot_crc_old']} -> {c['staged_cboot_crc_new']}")


if __name__ == "__main__":
    main()
