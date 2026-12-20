#!/usr/bin/env python3
"""Read-only CBOOT inspection over unauthenticated KWP2000 SID 0x23 (ReadMemoryByAddress).

On stock MSV80, MSD80, and MSD81 DMEs, CBOOT's SID 0x23 handler allows reading
0x8000C000..0x8001FDFF (all of installed CBOOT) and 0x80000D00 (SBOOT OTP byte)
in Default Session (0x81) with zero authentication, whether the DME is currently
running ASW or CBOOT.

Comparing the installed CBOOT CRC-32 at 0x8000C304 against the stock BMW corpus
table and our dev-mode patched table immediately classifies the connected DME as:
  - "stock"                  : matches a known factory BMW CBOOT CRC-32
  - "dev_mode_ours"          : matches one of our dev-mode patched CBOOT CRC-32s
  - "unknown_or_third_party" : unrecognized CRC-32 (third-party patched CBOOT or
                               unseen factory CBOOT version)
"""
from __future__ import annotations

import struct
from typing import Any

from build_payload import PROFILES
from msv70_payload import MSV70_PROFILES

FLASH_BASE = 0x80000000

# All 18 unique stock installed CBOOT CRC-32s from the MSV70 / MSV80 / MSD80 / MSD81 .0pa corpus:
#   - MSV80 / MSD80 / MSD81 (TriCore): u32 LE at 0x8000C304 (14 unique)
#   - MSV70 (MPC563 PowerPC):          u32 BE at 0x00020044 (4 unique)
STOCK_CBOOT_CRCS: dict[int, dict[str, Any]] = {
    # MSV70 (N52, MPC563 PowerPC)
    0x6D0AF89E: {"family": "MSV70", "arch": "ppc", "entry": 0x00020658, "cboot_swid": "4V0C00M0", "opas": "4486915A"},
    0x15146358: {"family": "MSV70", "arch": "ppc", "entry": 0x00020658, "cboot_swid": "4V0D40M0", "opas": "4490559A"},
    0xF8894A77: {"family": "MSV70", "arch": "ppc", "entry": 0x00020658, "cboot_swid": "6577395252", "opas": "7546990A"},
    0x3FC80C5F: {"family": "MSV70", "arch": "ppc", "entry": 0x00020658, "cboot_swid": "6577395253", "opas": "7550766A..7577968A (12 OPAs)", "profile": "9PP92L10"},
    # MSD80 (N54)
    0x305A9C1A: {"family": "MSD80", "entry": 0x80017BFC, "cboot_swid": "6577975257", "opas": "7568842A"},
    0x3FB5E011: {"family": "MSD80", "entry": 0x80017B10, "cboot_swid": "6577975261", "opas": "7578441A, 7583332A, 7611396A"},
    0x413A2B1F: {"family": "MSD80", "entry": 0x80017B50, "cboot_swid": "6577975263", "opas": "7611397A", "profile": "4DCI8A0S"},
    # MSD81 (N54)
    0xF6FE68D2: {"family": "MSD81", "entry": 0x800164EA, "cboot_swid": "6577475255", "opas": "7583324A"},
    0x1FD972CF: {"family": "MSD81", "entry": 0x80016566, "cboot_swid": "6577475259", "opas": "7592080A"},
    0xC6349F0A: {"family": "MSD81", "entry": 0x80010DCA, "cboot_swid": "6577475261", "opas": "7602118A, 7612455A"},
    0x83D7888C: {"family": "MSD81", "entry": 0x80010DCA, "cboot_swid": "6577475271", "opas": "7616431A", "profile": "4CCIJE0S"},
    0x9D518829: {"family": "MSD81", "entry": 0x80010DEE, "cboot_swid": "6577475275", "opas": "7632766A, 7639995A, 8610957A", "profile": "4CCIMC0S"},
    # MSV80 (N51 / N52KP)
    0x854FB9B7: {"family": "MSV80", "entry": 0x80017CFC, "cboot_swid": "6577995252", "opas": "7546143A"},
    0x9BB6925B: {"family": "MSV80", "entry": 0x80017C10, "cboot_swid": "6577995262", "opas": "7587164A"},
    0xEF9898BA: {"family": "MSV80", "entry": 0x80017C10, "cboot_swid": "6577995264", "opas": "7594483A"},
    0xB835E0D1: {"family": "MSV80", "entry": 0x80017C50, "cboot_swid": "6577995266", "opas": "7594941A"},
    0x38438C76: {"family": "MSV80", "entry": 0x80017C4A, "cboot_swid": "6577995268", "opas": "7602220A, 7605429A", "profile": "9QKMI20S"},
    0x4FFC8D31: {"family": "MSV80", "entry": 0x800121A8, "cboot_swid": "6577995274", "opas": "7629052A, 7639564A", "profile": "9QKML00S"},
    # MSV80.1 (N51 / N52KP)
    0xC0BA7597: {"family": "MSV80.1", "entry": 0x80017CFC, "cboot_swid": "6577995255", "opas": "7567609A, 7574546A"},
    0xF7DAD4DF: {"family": "MSV80.1", "entry": 0x80017CFC, "cboot_swid": "6577995257", "opas": "7569989A"},
    0xC96AB63A: {"family": "MSV80.1", "entry": 0x80017C10, "cboot_swid": "6577995261", "opas": "7581126A, 7587166A"},
    0x97F0AF4B: {"family": "MSV80.1", "entry": 0x80017C10, "cboot_swid": "6577995263", "opas": "7594485A"},
    0xD7DAF06B: {"family": "MSV80.1", "entry": 0x80017C4A, "cboot_swid": "6577995265", "opas": "7597425A, 7602216A", "profile": "9RKMI20S"},
    0x4C219EC3: {"family": "MSV80.1", "entry": 0x80017B50, "cboot_swid": "6577995267", "opas": "7609658A, 7614362A"},
    0xD70793B6: {"family": "MSV80.1", "entry": 0x80017B74, "cboot_swid": "6577995269", "opas": "7611282A, 7624052A"},
    0x14DA0992: {"family": "MSV80.1", "entry": 0x800121A8, "cboot_swid": "6577995271", "opas": "7629046A, 7639647A", "profile": "9RKML00S"},
}

# All 8 of our dev-mode patched installed CBOOT CRC-32s.
DEV_MODE_CBOOT_CRCS: dict[int, dict[str, Any]] = {
    0xDB9BF17C: {"profile": "9PP92L10", "family": "MSV70", "arch": "ppc", "entry": 0x00020658, "cboot_swid": "6577395253", "stock_crc": 0x3FC80C5F},
    0x3A7DE98B: {"profile": "9QKML00S", "family": "MSV80", "entry": 0x800121A8, "cboot_swid": "6577995274", "stock_crc": 0x4FFC8D31},
    0x615B6D28: {"profile": "9RKML00S", "family": "MSV80.1", "entry": 0x800121A8, "cboot_swid": "6577995271", "stock_crc": 0x14DA0992},
    0xD3488DB4: {"profile": "9QKMI20S", "family": "MSV80", "entry": 0x80017C4A, "cboot_swid": "6577995268", "stock_crc": 0x38438C76},
    0x3CD1F1A9: {"profile": "9RKMI20S", "family": "MSV80.1", "entry": 0x80017C4A, "cboot_swid": "6577995265", "stock_crc": 0xD7DAF06B},
    0x62FE0FE8: {"profile": "4DCI8A0S", "family": "MSD80", "entry": 0x80017B50, "cboot_swid": "6577975263", "stock_crc": 0x413A2B1F},
    0x476EE73B: {"profile": "4CCIJE0S", "family": "MSD81", "entry": 0x80010DCA, "cboot_swid": "6577475271", "stock_crc": 0x83D7888C},
    0xE2A18A89: {"profile": "4CCIMC0S", "family": "MSD81", "entry": 0x80010DEE, "cboot_swid": "6577475275", "stock_crc": 0x9D518829},
}


def read_pflash(client, addr: int, length: int) -> bytes:
    """Read `length` bytes (1..254) from PFLASH at `addr` (0x80000000..0x801FFFFF) via SID 0x23."""
    if not (FLASH_BASE <= addr < FLASH_BASE + 0x200000):
        raise ValueError(f"Address {addr:#010x} outside PFLASH 0x80000000..0x801FFFFF")
    if not (1 <= length <= 254):
        raise ValueError(f"Length {length} out of SID 0x23 range (1..254)")
    rel = addr - FLASH_BASE
    req = bytes([0x23, (rel >> 16) & 0xFF, (rel >> 8) & 0xFF, rel & 0xFF, 0x02, length])
    resp = client.request(req, timeout=5.0)
    if not resp or resp[0] != 0x63 or len(resp) != 1 + length:
        raise RuntimeError(
            f"SID 0x23 read at {addr:#010x} ({length} B) failed: "
            f"{resp.hex(' ') if resp else None}"
        )
    return bytes(resp[1:])


def _match_profile(entry: int, cboot_swid: str) -> dict[str, Any] | None:
    """Match a build_payload.PROFILES entry by entry vector (disambiguating by SWID if needed)."""
    candidates = [p for p in PROFILES.values() if p["cboot_entry"] == entry]
    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        for crc_tbl in (STOCK_CBOOT_CRCS, DEV_MODE_CBOOT_CRCS):
            for meta in crc_tbl.values():
                if meta["entry"] == entry and meta["cboot_swid"] == cboot_swid and "profile" in meta:
                    return PROFILES.get(meta["profile"])
    return None


def read_msv70_mem(client, addr: int, length: int) -> bytes:
    """Read `length` bytes (1..254) from MSV70 address space (0x000000..0xFFFFFF) via 5-byte SID 0x23."""
    if not (0 <= addr <= 0xFFFFFF):
        raise ValueError(f"MSV70 address {addr:#010x} outside 24-bit SID 0x23 range")
    if not (1 <= length <= 254):
        raise ValueError(f"Length {length} out of SID 0x23 range (1..254)")
    req = bytes([0x23, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF, length])
    resp = client.request(req, timeout=5.0)
    if not resp or resp[0] != 0x63 or len(resp) != 1 + length:
        raise RuntimeError(
            f"MSV70 SID 0x23 read at {addr:#010x} ({length} B) failed: "
            f"{resp.hex(' ') if resp else None}"
        )
    return bytes(resp[1:])


def _inspect_msv70_cboot(client) -> dict[str, Any]:
    """Read MSV70 (MPC563 PowerPC) CBOOT header, installed CRC-32, OTP byte, and patch sites."""
    entry = struct.unpack(">I", read_msv70_mem(client, 0x00020600, 4))[0]
    crc32 = struct.unpack(">I", read_msv70_mem(client, 0x00020044, 4))[0]
    swid_raw = read_msv70_mem(client, 0x00020200, 16)
    cboot_swid = swid_raw.split(b"\x00")[0].decode("ascii", errors="replace").rstrip("-")
    otp_byte = read_msv70_mem(client, 0x00004339, 1)[0]

    stock_meta = STOCK_CBOOT_CRCS.get(crc32)
    dev_meta = DEV_MODE_CBOOT_CRCS.get(crc32)
    prof = MSV70_PROFILES.get("9PP92L10") if entry == 0x00020658 else None

    patch_sites: list[dict[str, Any]] = []
    if prof is not None:
        patch_labels = ("SW 31 09 02 OTP check", "CAL 31 09 04 OTP check")
        for idx, (cboot_off, old_bytes, new_bytes) in enumerate(prof["patches"]):
            va = 0x00020000 + cboot_off
            actual = read_msv70_mem(client, va, len(old_bytes))
            state = "stock" if actual == old_bytes else ("dev_mode_ours" if actual == new_bytes else "other")
            desc = patch_labels[idx] if idx < len(patch_labels) else f"patch #{idx}"
            patch_sites.append(
                {
                    "va": va,
                    "actual": actual.hex(),
                    "stock": old_bytes.hex(),
                    "dev": new_bytes.hex(),
                    "state": state,
                    "desc": desc,
                }
            )

    if dev_meta is not None:
        status = "dev_mode_ours"
        match = dev_meta
        label = f"DEV-MODE (ours: {dev_meta['family']} {dev_meta['profile']})"
    elif stock_meta is not None:
        status = "stock"
        match = stock_meta
        extra = f" / {stock_meta['profile']}" if "profile" in stock_meta else ""
        label = f"STOCK ({stock_meta['family']}{extra}, OPAs: {stock_meta['opas']})"
    else:
        status = "unknown_or_third_party"
        match = None
        if patch_sites and all(s["state"] == "dev_mode_ours" for s in patch_sites):
            label = "MODIFIED (unknown CRC, OTP-check bytes match our dev-mode patch)"
        else:
            label = "UNKNOWN / MODIFIED (CRC not in stock or our dev-mode tables)"

    # On MSV70 NOR flash, erased/dev OTP = 0xFF and production OTP != 0xFF (typically 0x00).
    otp_is_prod = otp_byte != 0xFF
    otp_desc = f"production (0x{otp_byte:02X})" if otp_is_prod else "blank/dev (0xFF)"
    summary = (
        f"Connected CBOOT: {label} | CRC=0x{crc32:08X} | "
        f"entry=0x{entry:08X} | SWID={cboot_swid} | OTP={otp_desc}"
    )
    return {
        "arch": "ppc",
        "status": status,
        "label": label,
        "crc32": crc32,
        "crc_addr": 0x00020044,
        "entry": entry,
        "entry_addr": 0x00020600,
        "cboot_swid": cboot_swid,
        "swid_addr": 0x00020200,
        "otp_byte": otp_byte,
        "otp_addr": 0x00004339,
        "otp_is_prod": otp_is_prod,
        "match": match,
        "patch_sites": patch_sites,
        "summary": summary,
    }


def inspect_cboot(client) -> dict[str, Any]:
    """Read CBOOT header, installed CRC-32, OTP byte, and patch sites via SID 0x23.

    Auto-detects TriCore (MSV80/MSD80/MSD81) vs MPC563 PowerPC (MSV70).
    """
    try:
        entry = struct.unpack("<I", read_pflash(client, 0x8000C000, 4))[0]
    except Exception:
        entry = 0
    if not (0x8000C000 <= entry < 0x8001FE00):
        return _inspect_msv70_cboot(client)

    crc_hdr = read_pflash(client, 0x8000C300, 8)
    crc32 = struct.unpack_from("<I", crc_hdr, 4)[0]
    read_locked = False
    try:
        swid_raw = read_pflash(client, 0x8000C400, 16)
        cboot_swid = swid_raw.split(b"\x00")[0].decode("ascii", errors="replace").rstrip("-")
    except RuntimeError:
        read_locked = True
        cboot_swid = "<blocked by ASW read-lock>"
    try:
        otp_byte: int | None = read_pflash(client, 0x80000D00, 1)[0]
    except RuntimeError:
        read_locked = True
        otp_byte = None

    stock_meta = STOCK_CBOOT_CRCS.get(crc32)
    dev_meta = DEV_MODE_CBOOT_CRCS.get(crc32)

    prof = None
    if dev_meta and dev_meta["profile"] in PROFILES:
        prof = PROFILES[dev_meta["profile"]]
    elif stock_meta and stock_meta.get("profile") in PROFILES:
        prof = PROFILES[stock_meta["profile"]]
    else:
        prof = _match_profile(entry, cboot_swid)

    patch_sites: list[dict[str, Any]] = []
    if prof is not None:
        patch_labels = ("SW 31 09 02 OTP check", "CAL 31 09 04 OTP check")
        for idx, (cboot_off, old_bytes, new_bytes) in enumerate(prof["patches"]):
            va = 0x8000C000 + cboot_off
            try:
                actual = read_pflash(client, va, len(old_bytes))
                actual_hex = actual.hex()
                state = "stock" if actual == old_bytes else ("dev_mode_ours" if actual == new_bytes else "other")
            except RuntimeError:
                read_locked = True
                actual_hex = "<blocked>"
                state = "read_locked"
            desc = patch_labels[idx] if idx < len(patch_labels) else f"patch #{idx}"
            patch_sites.append(
                {
                    "va": va,
                    "actual": actual_hex,
                    "stock": old_bytes.hex(),
                    "dev": new_bytes.hex(),
                    "state": state,
                    "desc": desc,
                }
            )

    if dev_meta is not None:
        status = "dev_mode_ours"
        match = dev_meta
        label = f"DEV-MODE (ours: {dev_meta['family']} {dev_meta['profile']})"
    elif stock_meta is not None:
        status = "stock"
        match = stock_meta
        extra = f" / {stock_meta['profile']}" if "profile" in stock_meta else ""
        label = f"STOCK ({stock_meta['family']}{extra}, OPAs: {stock_meta['opas']})"
    else:
        status = "unknown_or_third_party"
        match = None
        if patch_sites and all(s["state"] == "dev_mode_ours" for s in patch_sites):
            label = "MODIFIED (unknown CRC, OTP-check bytes match our dev-mode patch)"
        else:
            label = "UNKNOWN / MODIFIED (CRC not in stock or our dev-mode tables)"

    if read_locked:
        label += " [ASW SID 0x23 read-locked]"

    if otp_byte is None:
        otp_desc = "blocked by ASW read-lock"
    else:
        otp_desc = "production (0xFF)" if otp_byte != 0 else "blank/dev (0x00)"
    summary = (
        f"Connected CBOOT: {label} | CRC=0x{crc32:08X} | "
        f"entry=0x{entry:08X} | SWID={cboot_swid} | OTP={otp_desc}"
    )
    return {
        "arch": "tricore",
        "status": status,
        "label": label,
        "crc32": crc32,
        "crc_addr": 0x8000C304,
        "entry": entry,
        "entry_addr": 0x8000C000,
        "cboot_swid": cboot_swid,
        "swid_addr": 0x8000C400,
        "otp_byte": otp_byte,
        "otp_addr": 0x80000D00,
        "otp_is_prod": (otp_byte != 0) if otp_byte is not None else None,
        "read_locked": read_locked,
        "match": match,
        "patch_sites": patch_sites,
        "summary": summary,
    }


def format_cboot_report(info: dict[str, Any]) -> str:
    """Format a multi-line human-readable report from inspect_cboot()."""
    otp = info["otp_byte"]
    if otp is None:
        otp_str = "<blocked by ASW read-lock>"
    else:
        otp_is_prod = info.get("otp_is_prod", otp != 0)
        otp_str = f"0x{otp:02X} ({'production OTP' if otp_is_prod else 'blank/dev OTP'})"
    lines = [
        "=== CBOOT Inspection (unauthenticated SID 0x23) ===",
        f"  Status        : {info['label']}",
        f"  Installed CRC : 0x{info['crc32']:08X}  (at 0x{info.get('crc_addr', 0x8000C304):08X})",
        f"  Entry vector  : 0x{info['entry']:08X}  (at 0x{info.get('entry_addr', 0x8000C000):08X})",
        f"  CBOOT SWID    : {info['cboot_swid']}  (at 0x{info.get('swid_addr', 0x8000C400):08X})",
        f"  SBOOT OTP     : {otp_str}  (at 0x{info.get('otp_addr', 0x80000D00):08X})",
    ]
    if info["patch_sites"]:
        lines.append("  OTP check sites:")
        for s in info["patch_sites"]:
            lines.append(
                f"    0x{s['va']:08X}: {s['actual']} "
                f"(stock={s['stock']}, ours={s['dev']}) -> {s['state']}  [{s['desc']}]"
            )
    return "\n".join(lines)
