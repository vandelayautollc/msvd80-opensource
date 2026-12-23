#!/usr/bin/env python3
"""BMW MSV80 / MSV80.1 / MSD80 / MSD81 Live-Tuning, Hardware DMU Overlay, Peek/Poke & RAM-Stub CLI.

Talks to the custom KWP2000 SID 0xBA (v1.2 hardened) service installed in patched
MSV80, MSV80.1, MSD80, or MSD81 ASW over either a BMW FTDI K+DCAN USB cable
(--port /dev/ttyUSB0) or a Linux SocketCAN interface (--can-channel can0).

Subcommands:
  ping                                        Verify SID 0xBA handler is alive & report version
  peek <addr> <len>                           Read arbitrary bytes (Flash, RAM, PSPR, SFR-safe)
  dump <addr> <len> <outfile>                 Dump memory region (e.g. 48 KB SBOOT) to binary file
  poke <addr> <hexbytes>                      Atomic write to RAM (OVRAM/DSPR/SBRAM) or free PSPR
  peek32 <addr>                               Aligned 32-bit read (SFR-safe)
  poke32 <addr> <val>                         Aligned 32-bit write + readback (SFR-safe)
  ovc-map <slot> <flash_addr> [--size 512]    Enable TC1796 DMU hardware overlay slot
  ovc-unmap <slot>                            Disable overlay slot (revert to Flash)
  ovc-status                                  Read DMU_ID, target profile, L2 range & OVC slots
  live-edit <flash_addr> <hexbytes> [--slot]  Map 512B cal page(s) if needed & poke cells live
  call <code_addr> [arg0] [arg1]              Call TriCore function in free PSPR or PFLASH
  self-test                                   Run non-destructive live hardware verification on DME
  flash-asw                                   Flash live-tune patched ASW + restore cal on bench DME
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dev_mode_enable"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_live_tune_asw as blt
import build_payload as bp
from cboot_inspect import inspect_cboot
from flash_dev_mode import SocketCanUds, flash_stage1, flash_stage2_cal
from kdcan_uds import KdcanUds
from tricore_asm import TriCoreAsm

DMU_ID_ADDR = 0xF8010108
DMU_RABR0_ADDR = 0xF8010120
SBRAM_CRC_REQ_ADDR = 0xC03FC164
SBRAM_CRC_DONE_ADDR = 0xC03FC168
SBRAM_CRC_PASS_ADDR = 0xC03FC16C
CAL_CKS2_HDR_ADDR = 0xA0040414
CAL_CKS2_MAGIC = 0x436B7332
UNIVERSAL_SCRATCH_ADDR = 0xC000EE00  # Free on all MSV80, MSV80.1, MSD80 & MSD81 profiles; disjoint from OVRAM
DEFAULT_PSPR_STUB_ADDR = 0xD4008000


def size_to_omask(size: int) -> int:
    """Convert TC1796 DMU internal overlay block size (2..512, power of 2) to DMU_OMASK value."""
    if size not in (2, 4, 8, 16, 32, 64, 128, 256, 512):
        raise ValueError(f"TC1796 DMU internal overlay size must be power of 2 in 2..512, got {size}")
    return (0x0FFFFFFE & ~(size - 1)) & 0x0FFFFFFE


def omask_to_size(omask: int) -> int:
    eff = (omask | 0x0FFFFE00) & 0x0FFFFFFE
    for n in range(9, 0, -1):
        if not (eff & (1 << (n - 1))):
            return 1 << n
    return 2


def open_uds_transport(port: str = "/dev/ttyUSB0", chunk_size: int = 240, can_channel: str | None = None):
    if can_channel:
        return SocketCanUds(can_channel)
    return KdcanUds(port=port, chunk_size=chunk_size)


class Msv80LiveClient:
    """High-level client for MSV80 / MSV80.1 / MSD80 / MSD81 KWP2000 SID 0xBA live-tune & peek/poke service."""

    def __init__(
        self,
        port: str = "/dev/ttyUSB0",
        chunk_size: int | None = None,
        can_channel: str | None = None,
    ) -> None:
        # Real HX/FTDI K+DCAN cables buffer at most ~182 B (30 ISO-TP CFs) on ECU->Host RX
        # before overflowing their internal bridge buffer, whereas SocketCAN handles full 240 B.
        if chunk_size is None:
            eff_chunk = 240 if can_channel else 128
        else:
            eff_chunk = min(chunk_size, 240 if can_channel else 180)
        self.io_chunk_size = max(1, eff_chunk)
        self.uds = open_uds_transport(port=port, chunk_size=240, can_channel=can_channel)
        self._target_info: dict[str, Any] | None = None

    def close(self) -> None:
        self.uds.close()

    def __enter__(self) -> "Msv80LiveClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _ba(self, sub: int, payload: bytes = b"", timeout: float = 2.0) -> bytes:
        req = bytes([0xBA, sub]) + payload
        # Allow transient USB-serial retry ONLY on side-effect-free read/ping commands (0x00, 0x01, 0x03)
        tries = 3 if sub in (0x00, 0x01, 0x03) else 1
        rsp = None
        for attempt in range(tries):
            rsp = self.uds.request(req, timeout=timeout)
            if rsp is not None:
                break
            if attempt + 1 < tries:
                time.sleep(0.025)
        if rsp is None:
            raise TimeoutError(f"No response to BA {sub:02X}")
        if len(rsp) >= 3 and rsp[0] == 0x7F:
            raise RuntimeError(f"KWP2000 NRC 0x{rsp[2]:02X} for BA {sub:02X} (raw={rsp.hex(' ')})")
        if len(rsp) < 2 or rsp[0] != 0xFA or rsp[1] != sub:
            raise RuntimeError(f"Unexpected response for BA {sub:02X}: {rsp.hex(' ')}")
        return rsp[2:]

    def ping(self) -> tuple[str, int, int]:
        d = self._ba(0x00)
        if len(d) != 6:
            raise RuntimeError(f"Unexpected PING payload: {d.hex(' ')}")
        return d[:4].decode("ascii", "replace"), d[4], d[5]

    def detect_target_info(self, refresh: bool = False) -> dict[str, Any]:
        """Auto-detect connected DME profile, OVC slot limit, and Level-2 Cks2 range."""
        if self._target_info is not None and not refresh:
            return self._target_info

        _, ver_maj, ver_min = self.ping()
        cal_hdr_raw = self._ba(0x01, struct.pack(">IB", 0xA0040000, 16))
        cal_hdr = cal_hdr_raw.decode("ascii", "replace").rstrip("\x00")

        matched_prof = None
        for pname, prof in blt.ASW_PROFILES.items():
            if cal_hdr.startswith(prof["cal_id_prefix"]):
                matched_prof = (pname, prof)
                break

        cks2_raw = self._ba(0x01, struct.pack(">IB", CAL_CKS2_HDR_ADDR, 12))
        magic, l2_s, l2_e = struct.unpack("<III", cks2_raw)
        if magic == CAL_CKS2_MAGIC:
            l2_start = 0xA0000000 | (l2_s & 0x001FFFFF)
            l2_end = 0xA0000000 | (l2_e & 0x001FFFFF)
        else:
            l2_start, l2_end = 0, 0

        if matched_prof is not None:
            pname, prof = matched_prof
            max_slots = prof.get("ovram_max_slots", 16)
            ovram_base = prof["ovram_base"]
        else:
            pname = "UNKNOWN"
            max_slots = 8
            ovram_base = 0xC000F000

        self._target_info = {
            "profile": pname,
            "cal_swid": cal_hdr,
            "version": (ver_maj, ver_min),
            "max_slots": max_slots,
            "ovram_base": ovram_base,
            "scratch_base": UNIVERSAL_SCRATCH_ADDR,
            "l2_start": l2_start,
            "l2_end": l2_end,
        }
        return self._target_info

    def wait_post_boot_crc(self, timeout: float = 12.0) -> tuple[int, int]:
        """Return CBOOT CRC state; v1.2+ ASW handles cyclic CAL_0 CRC dynamically on-chip with zero wait."""
        info = self.detect_target_info()
        if info.get("version", (1, 0)) >= (1, 2):
            crc_done = self.peek32(SBRAM_CRC_DONE_ADDR)
            crc_pass = self.peek32(SBRAM_CRC_PASS_ADDR)
            return crc_done, crc_pass
        deadline = time.monotonic() + timeout
        while True:
            crc_req = self.peek32(SBRAM_CRC_REQ_ADDR)
            crc_done = self.peek32(SBRAM_CRC_DONE_ADDR)
            if (crc_req & 0x08) == 0 or (crc_done & 0x08) != 0:
                crc_pass = self.peek32(SBRAM_CRC_PASS_ADDR)
                return crc_done, crc_pass
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"CBOOT background CAL_0 CRC-32 sweep still in progress "
                    f"(crc_req={crc_req:#x}, crc_done={crc_done:#x}); retry in a moment"
                )
            time.sleep(0.05)

    def _check_ovc_window_safe(self, flash_addr: int, length: int) -> None:
        seg = (flash_addr >> 28) & 0xF
        off = flash_addr & 0x0FFFFFFF
        if seg not in (0x8, 0xA) or not (0x00020000 <= off and off + length <= 0x00200000):
            raise ValueError(
                f"OVC target {flash_addr:#010x}..+{length:#x} must lie inside ASW/CAL PFLASH "
                f"(0x80020000..0x801FFFFF or 0xA0020000..0xA01FFFFF; SBOOT/CBOOT protected)"
            )
        info = self.detect_target_info()
        if info["l2_start"] and info["l2_end"]:
            win_s = 0xA0000000 | off
            win_e = win_s + length
            if win_s < info["l2_end"] and win_e > info["l2_start"]:
                raise ValueError(
                    f"Refusing to overlay {win_s:#010x}..{win_e - 1:#010x}: overlaps {info['profile']} "
                    f"ASW Runtime Level-2 torque-monitoring Cks2 range "
                    f"[{info['l2_start']:#010x}..{info['l2_end']:#010x}), which triggers an immediate safety reset!"
                )

    def _peek_via_peek32(self, addr: int, length: int) -> bytes:
        """Read 32-bit-only regions (SFRs / PSPR) safely using aligned PEEK32 bus transactions."""
        start_aligned = addr & ~3
        end_aligned = (addr + length + 3) & ~3
        buf = bytearray()
        for a in range(start_aligned, end_aligned, 4):
            w = self.peek32(a)
            buf.extend(struct.pack("<I", w))
        rel = addr - start_aligned
        return bytes(buf[rel : rel + length])

    def peek(self, addr: int, length: int) -> bytes:
        if length <= 0:
            return b""
        addr &= 0xFFFFFFFF
        end_incl = addr + length - 1
        # Route SFRs (0xF0000000..0xFFFFFFFF) and PSPR (0xD4000000..0xD400FFFF) via 32-bit PEEK32
        # so 8-bit ld.bu never hits a 32-bit-only FPI peripheral module!
        if addr >= 0xF0000000 or end_incl >= 0xF0000000 or (0xD4000000 <= addr <= 0xD400FFFF):
            return self._peek_via_peek32(addr, length)
        out = bytearray()
        off = 0
        step = getattr(self, "io_chunk_size", 128)
        while off < length:
            n = min(step, length - off)
            d = self._ba(0x01, struct.pack(">IB", (addr + off) & 0xFFFFFFFF, n))
            if len(d) != n:
                raise RuntimeError(f"Short PEEK at {addr+off:#x}: expected {n}, got {len(d)}")
            out.extend(d)
            off += n
        return bytes(out)

    def poke(self, addr: int, data: bytes) -> int:
        if not data:
            return 0
        addr &= 0xFFFFFFFF
        end_incl = addr + len(data) - 1
        # TC1796 PSPR (0xD4002000..0xD400BFFF free code space) requires 32-bit st.w writes;
        # 0xD4000000..0xD4001FFF holds live BIV/BTV vector tables and OEM ISRs.
        if 0xD4000000 <= addr <= 0xD400FFFF or 0xD4000000 <= end_incl <= 0xD400FFFF:
            if addr < 0xD4002000 or end_incl > 0xD400BFFF:
                raise ValueError(
                    f"PSPR write {addr:#010x}..{end_incl:#010x} outside free PSPR 0xD4002000..0xD400BFFF "
                    f"(0xD4000000..0xD4001FFF holds live BIV/BTV/ISR vectors)"
                )
            return self.poke_pspr(addr, data)
        if (0x80000000 <= addr < 0x80200000) or (0xA0000000 <= addr < 0xA0200000):
            raise ValueError(
                f"Cannot byte-poke PFLASH address {addr:#010x} directly; use 'live-edit {addr:#010x} ...' "
                f"to redirect via TC1796 DMU hardware overlay RAM"
            )
        if addr >= 0xF0000000 or end_incl >= 0xF0000000:
            raise ValueError(
                f"Cannot byte-poke peripheral SFR {addr:#010x}; use 'poke32' for aligned 32-bit SFR writes"
            )
        if not (end_incl < 0xC03FC300 or addr >= 0xC03FC600) and (
            0xC03FC000 <= addr <= 0xC03FFFFF or 0xC03FC000 <= end_incl <= 0xC03FFFFF
        ):
            raise ValueError(
                "Refusing to poke active KWP2000 SBRAM context/buffer (0xC03FC300..0xC03FC5FF)"
            )
        off = 0
        step = getattr(self, "io_chunk_size", 128)
        while off < len(data):
            chunk = data[off : off + step]
            d = self._ba(0x02, struct.pack(">I", (addr + off) & 0xFFFFFFFF) + chunk)
            if len(d) != 1 or d[0] != len(chunk):
                raise RuntimeError(f"Unexpected POKE ack at {addr+off:#x}: {d.hex(' ')}")
            off += len(chunk)
        return len(data)

    def poke_pspr(self, addr: int, data: bytes) -> int:
        """Write executable code/data to free TC1796 PSPR (0xD4002000..0xD400BFFF) using 32-bit st.w."""
        addr &= 0xFFFFFFFF
        if addr & 3:
            raise ValueError(f"PSPR write address must be 4-byte aligned: {addr:#x}")
        padded = data + b"\x00" * ((4 - (len(data) & 3)) & 3)
        if addr < 0xD4002000 or (addr + len(padded) - 1) > 0xD400BFFF:
            raise ValueError(
                f"PSPR write {addr:#010x}..+{len(padded):#x} outside free PSPR 0xD4002000..0xD400BFFF"
            )
        for off in range(0, len(padded), 4):
            w = struct.unpack_from("<I", padded, off)[0]
            rb = self.poke32(addr + off, w)
            if rb != w:
                raise RuntimeError(f"PSPR write verify failed at {addr+off:#x}: wrote {w:#x}, read {rb:#x}")
        return len(padded)

    def peek32(self, addr: int) -> int:
        if addr & 3:
            raise ValueError(f"PEEK32 address must be 4-byte aligned: {addr:#x}")
        d = self._ba(0x03, struct.pack(">I", addr & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def poke32(self, addr: int, val: int) -> int:
        if addr & 3:
            raise ValueError(f"POKE32 address must be 4-byte aligned: {addr:#x}")
        d = self._ba(0x04, struct.pack(">II", addr & 0xFFFFFFFF, val & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def ovc_map(self, slot: int, flash_addr: int, size: int = 512) -> int:
        omask = size_to_omask(size)
        if flash_addr & (size - 1):
            raise ValueError(f"flash_addr {flash_addr:#x} must be aligned to size {size}")
        info = self.detect_target_info()
        if not (0 <= slot < info["max_slots"]):
            raise ValueError(
                f"Slot {slot} out of range for {info['profile']} (0..{info['max_slots'] - 1})"
            )
        self._check_ovc_window_safe(flash_addr, size)
        if 0x00040000 <= (flash_addr & 0x001FFFFF) < 0x00080000:
            self.wait_post_boot_crc()
        d = self._ba(0x05, struct.pack(">BII", slot, flash_addr & 0xFFFFFFFF, omask))
        r_slot, ram_addr = struct.unpack(">BI", d)
        assert r_slot == slot
        return ram_addr

    def ovc_unmap(self, slot: int) -> None:
        info = self.detect_target_info()
        if not (0 <= slot < info["max_slots"]):
            raise ValueError(
                f"Slot {slot} out of range for {info['profile']} (0..{info['max_slots'] - 1})"
            )
        d = self._ba(0x05, struct.pack(">BII", slot, 0, 0))
        r_slot, ram_addr = struct.unpack(">BI", d)
        assert r_slot == slot and ram_addr == 0

    def ovc_status(self) -> tuple[int, list[dict]]:
        dmu_id = self.peek32(DMU_ID_ADDR)
        slots = []
        for slot in range(16):
            base = DMU_RABR0_ADDR + slot * 12
            rabr = self.peek32(base + 0)
            otar = self.peek32(base + 4)
            omask = self.peek32(base + 8)
            enabled = bool(rabr & 0x80000000)
            size = omask_to_size(omask)
            slots.append(
                {
                    "slot": slot,
                    "enabled": enabled,
                    "rabr": rabr,
                    "otar": otar,
                    "omask": omask,
                    "size": size,
                    "flash_addr": (0xA0000000 | (otar & 0x0FFFFFFE)) if enabled else 0,
                    "ram_addr": (0xC0000000 | (rabr & 0xFFFE)) if enabled else 0,
                }
            )
        return dmu_id, slots

    def call(self, code_addr: int, arg0: int = 0, arg1: int = 0) -> int:
        if (code_addr & 1) or code_addr == 0:
            raise ValueError(f"CALL code_addr must be non-null and 2-byte aligned: {code_addr:#x}")
        d = self._ba(0x06, struct.pack(">III", code_addr & 0xFFFFFFFF, arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def live_edit_cal(self, flash_addr: int, new_bytes: bytes, slot: int | None = None) -> dict:
        """Map 512-byte cal page(s) via DMU OVC if not already mapped, atomically poke new_bytes, and verify."""
        if not new_bytes:
            raise ValueError("new_bytes must not be empty")
        flash_addr = (flash_addr & 0x001FFFFF) | 0xA0000000
        self._check_ovc_window_safe(flash_addr, len(new_bytes))

        first_page = flash_addr & ~0x1FF
        last_page = (flash_addr + len(new_bytes) - 1) & ~0x1FF
        if first_page != last_page and slot is not None:
            raise ValueError(
                f"Edit {flash_addr:#x}..{flash_addr + len(new_bytes) - 1:#x} spans multiple 512-byte OVC pages; "
                f"omit --slot to auto-allocate per page or split into per-page edits."
            )

        info = self.detect_target_info()
        max_slots = info["max_slots"]
        _, all_slots = self.ovc_status()
        usable_slots = all_slots[:max_slots]

        pages_used = []
        pos = 0
        while pos < len(new_bytes):
            cur_va = flash_addr + pos
            page_start = cur_va & ~0x1FF
            chunk_len = min(len(new_bytes) - pos, (page_start + 512) - cur_va)
            chunk = new_bytes[pos : pos + chunk_len]
            self._check_ovc_window_safe(page_start, 512)

            chosen = None
            for s in all_slots:
                if not s["enabled"]:
                    continue
                s_lo = s["flash_addr"]
                s_hi = s_lo + s["size"]
                if s_lo <= cur_va and (cur_va + chunk_len) <= s_hi:
                    chosen = s
                    ram_base = s["ram_addr"] + (cur_va - s_lo)
                    break
                if s_lo < (page_start + 512) and s_hi > page_start:
                    raise RuntimeError(
                        f"Active sub-512B OVC slot {s['slot']} ({s_lo:#010x}..{s_hi - 1:#010x}, {s['size']} B) "
                        f"partially overlaps 512B page {page_start:#010x}; unmap slot {s['slot']} first to avoid "
                        f"overlapping DMU overlay comparators."
                    )

            if chosen is None:
                if slot is not None:
                    if not (0 <= slot < max_slots):
                        raise ValueError(f"Slot {slot} out of range for {info['profile']} (0..{max_slots - 1})")
                    target_slot = slot
                else:
                    free = [s["slot"] for s in usable_slots if not s["enabled"]]
                    if not free:
                        raise RuntimeError(
                            f"All {max_slots} TC1796 DMU OVC slots for {info['profile']} are in use; unmap one first."
                        )
                    target_slot = free[0]
                page_ram = self.ovc_map(target_slot, page_start, size=512)
                ram_base = page_ram + (cur_va - page_start)
                usable_slots[target_slot]["enabled"] = True
                usable_slots[target_slot]["flash_addr"] = page_start
                usable_slots[target_slot]["ram_addr"] = page_ram
                usable_slots[target_slot]["size"] = 512
            else:
                target_slot = chosen["slot"]

            self.poke(ram_base, chunk)
            pages_used.append({"slot": target_slot, "page_va": hex(page_start), "ram_addr": hex(ram_base)})
            pos += chunk_len

        rb = self.peek(flash_addr, len(new_bytes))
        return {
            "profile": info["profile"],
            "slot": pages_used[0]["slot"] if len(pages_used) == 1 else [p["slot"] for p in pages_used],
            "flash_addr": hex(flash_addr),
            "ram_addr": pages_used[0]["ram_addr"] if len(pages_used) == 1 else [p["ram_addr"] for p in pages_used],
            "written": new_bytes.hex(),
            "readback": rb.hex(),
            "verified": rb == new_bytes,
        }


def run_live_self_test(cli: Msv80LiveClient) -> None:
    """Non-destructive end-to-end hardware test on a live MSV80, MSV80.1, MSD80, or MSD81 DME."""
    print("=== TC1796 DME Live Hardware Self-Test (SID 0xBA + DMU OVC + PSPR CALL) ===")
    magic, maj, minv = cli.ping()
    print(f"  [1/6] PING       : {magic} v{maj}.{minv}")
    assert magic == "MSV8"

    dmu_id = cli.peek32(DMU_ID_ADDR)
    print(f"  [2/6] DMU_ID     : 0x{dmu_id:08X} (TC1796 DMU module ID = 0x002DC0xx)")
    assert (dmu_id >> 8) == 0x002DC0, f"Unexpected DMU_ID: 0x{dmu_id:08X}"

    info = cli.detect_target_info(refresh=True)
    crc_done, crc_pass = cli.wait_post_boot_crc()
    print(
        f"  [3/6] TARGET CAL : {info['cal_swid']!r} (profile={info['profile']}, "
        f"slots=0..{info['max_slots'] - 1} @ {info['ovram_base']:#010x}, "
        f"L2=[{info['l2_start']:#010x}..{info['l2_end']:#010x}), "
        f"crc_done={crc_done:#x}, crc_pass={crc_pass:#x})"
    )
    assert info["profile"] != "UNKNOWN", f"Unrecognized MSV80/MSV80.1/MSD80/MSD81 CAL header: {info['cal_swid']!r}"

    # Non-destructive POKE + PEEK in universal free DMU SRAM 0xC000EE00 (disjoint from all OVRAM slots!)
    scratch = info["scratch_base"]
    saved_scratch = cli.peek(scratch, 8)
    pat = bytes.fromhex("DE AD BE EF 5A A5 12 34")
    try:
        cli.poke(scratch, pat)
        rb = cli.peek(scratch, len(pat))
        assert rb == pat, f"SRAM poke/peek mismatch: {rb.hex()}"
    finally:
        cli.poke(scratch, saved_scratch)
    print(f"  [4/6] POKE/PEEK  : {scratch:#010x} atomic round-trip OK ({rb.hex()}, original restored)")

    # Pick a currently-free DMU OVC slot (never clobbers an active live-tune slot!)
    _, slots = cli.ovc_status()
    free_slots = [s["slot"] for s in slots[: info["max_slots"]] if not s["enabled"]]
    if not free_slots:
        raise RuntimeError(f"All {info['max_slots']} OVC slots are currently active; unmap one before self-test.")
    test_slot = free_slots[0]

    # Test REAL TC1796 hardware DMU Overlay inside checksummed CAL_0 space (0xA0048040, disjoint from all Cks2 L2 ranges!)
    test_page = 0xA0048000
    test_cell = 0xA0048040
    orig = cli.peek(test_cell, 4)
    ram_base = cli.ovc_map(test_slot, test_page, size=512)
    try:
        test_val = bytes([b ^ 0xA5 for b in orig])
        cli.poke(ram_base + (test_cell - test_page), test_val)
        overlaid = cli.peek(test_cell, 4)
    finally:
        cli.ovc_unmap(test_slot)
    reverted = cli.peek(test_cell, 4)
    print(
        f"  [5/6] TC1796 OVC : slot {test_slot} orig={orig.hex()} -> overlaid@{test_cell:#x}={overlaid.hex()} "
        f"-> unmapped={reverted.hex()}"
    )
    assert overlaid == test_val, f"Hardware DMU OVC redirection failed! Got {overlaid.hex()}"
    assert reverted == orig, f"Hardware DMU OVC unmap failed! Got {reverted.hex()}"

    # Test PSPR RAM stub CALL: d2 = d4 + d5; ret (written via 32-bit st.w for TC1796 PSPR!)
    asm = TriCoreAsm(DEFAULT_PSPR_STUB_ADDR)
    asm.add(2, 4, 5)
    asm.ret()
    asm.nop()
    code, _ = asm.assemble(verify_capstone=True)
    saved_pspr = cli.peek(DEFAULT_PSPR_STUB_ADDR, len(code))
    try:
        cli.poke_pspr(DEFAULT_PSPR_STUB_ADDR, code)
        res = cli.call(DEFAULT_PSPR_STUB_ADDR, 0x12340000, 0x00005678)
    finally:
        cli.poke_pspr(DEFAULT_PSPR_STUB_ADDR, saved_pspr)
    print(f"  [6/6] PSPR CALL  : fn(0x12340000, 0x00005678) = 0x{res:08X} (PSPR restored)")
    assert res == 0x12345678, f"PSPR CALL returned {res:#x}"

    print("\nALL 6 LIVE HARDWARE TESTS PASSED ON REAL TC1796 SILICON!")


def cmd_dump(cli: Msv80LiveClient, addr: int, length: int, out_path: Path) -> None:
    t0 = time.monotonic()
    out = bytearray()
    step = 0x1000
    while len(out) < length:
        n = min(step, length - len(out))
        out.extend(cli.peek(addr + len(out), n))
        elapsed = max(1e-3, time.monotonic() - t0)
        print(
            f"  dumped 0x{len(out):06X}/0x{length:06X} ({100.0 * len(out) / length:5.1f}%) "
            f"[{len(out) / elapsed / 1024.0:.1f} KB/s]",
            flush=True,
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)
    print(f"Saved {len(out)} bytes ({addr:#010x}..{addr + len(out) - 1:#010x}) -> {out_path}")


def cmd_flash_asw(
    port: str,
    profile: str,
    chunk_size: int,
    cal_path: Path | None = None,
    can_channel: str | None = None,
) -> None:
    """Build and flash the live-tune patched ASW + restore calibration onto a dev-mode bench DME."""
    t0 = time.monotonic()
    print(f"Building live-tune ASW v1.2 artifacts for {profile}...")
    m = blt.build_live_tune_artifacts(profile_name=profile, cal_path=cal_path)
    stage1_img = Path(m["stage1_2mb"]).read_bytes()
    cal_block = bp.load_cal_block(m["cal"])
    cal_swid = blt.validate_cal_compatibility(cal_block, profile)
    auth_family = bp.PROFILES[profile]["auth_family"]
    print(f"Verified calibration {cal_swid!r} and auth_family={auth_family!r} for {profile}")

    uds = open_uds_transport(port=port, chunk_size=chunk_size, can_channel=can_channel)
    try:
        try:
            cb_info = inspect_cboot(uds)
            print(cb_info["summary"], flush=True)
            if cb_info["status"] == "stock":
                raise RuntimeError(
                    "Connected DME currently has STOCK RSA-enforced CBOOT installed. "
                    "Run 'python3 dev_mode_enable/flash_dev_mode.py --live-tune ...' first "
                    "so Stage 1a installs dev-mode CBOOT before Stage 1b flashes live-tune ASW."
                )
        except RuntimeError:
            raise
        except Exception as exc:
            print(f"Note: pre-flash CBOOT inspect skipped ({exc})", flush=True)

        print(f"\n=== STAGE 1b: Flashing live-tune ASW + patched staged CBOOT ({profile}) ===")
        r1 = flash_stage1(
            uds,
            stage1_img,
            session=0x85,
            auth_family=auth_family,
            stage_label="Stage1b",
            settle_asw_handoff=True,
        )
        if r1 is None:
            print("Waiting for SBOOT 0x201 CBOOT copy + reboot...")
            time.sleep(5.0)
            if not uds.wait_alive(timeout=30.0):
                raise RuntimeError("DME did not respond after SBOOT 0x201 handoff!")
            stage2_skip = False
        else:
            print(
                "Staged CBOOT matches installed dev-mode CBOOT (stayed in Programming Session 0x85); "
                "proceeding directly to Stage 2..."
            )
            stage2_skip = True

        print("\n=== STAGE 2: Restoring calibration block 9 & resetting into ASW ===")
        flash_stage2_cal(
            uds,
            cal_block,
            skip_session=stage2_skip,
            session=0x85,
            reset=True,
            auth_family=auth_family,
        )
        print("Waiting for ASW boot after 11 01 reset...")
        time.sleep(3.5)
        if not uds.wait_alive(timeout=20.0):
            raise RuntimeError("DME did not respond after 11 01 reset!")
    finally:
        uds.close()

    print(f"\nFlash complete in {time.monotonic() - t0:.1f}s! Running live hardware self-test...")
    with Msv80LiveClient(port=port, can_channel=can_channel) as cli:
        run_live_self_test(cli)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="/dev/ttyUSB0", help="FTDI K+DCAN serial device (default: /dev/ttyUSB0)")
    ap.add_argument("--can-channel", default=None, help="Linux SocketCAN interface (e.g. can0; overrides --port)")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=None,
        help="Chunk size override (default: 240 for flash-asw/SocketCAN, 128 for K+DCAN SID 0xBA)",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping")

    p_peek = sub.add_parser("peek")
    p_peek.add_argument("addr", type=lambda s: int(s, 0))
    p_peek.add_argument("length", type=lambda s: int(s, 0))

    p_dump = sub.add_parser("dump")
    p_dump.add_argument("addr", type=lambda s: int(s, 0))
    p_dump.add_argument("length", type=lambda s: int(s, 0))
    p_dump.add_argument("out", type=Path)

    p_poke = sub.add_parser("poke")
    p_poke.add_argument("addr", type=lambda s: int(s, 0))
    p_poke.add_argument("hexbytes")

    p_p32 = sub.add_parser("peek32")
    p_p32.add_argument("addr", type=lambda s: int(s, 0))

    p_w32 = sub.add_parser("poke32")
    p_w32.add_argument("addr", type=lambda s: int(s, 0))
    p_w32.add_argument("val", type=lambda s: int(s, 0))

    p_map = sub.add_parser("ovc-map")
    p_map.add_argument("slot", type=int)
    p_map.add_argument("flash_addr", type=lambda s: int(s, 0))
    p_map.add_argument("--size", type=int, default=512)

    p_unmap = sub.add_parser("ovc-unmap")
    p_unmap.add_argument("slot", type=int)

    sub.add_parser("ovc-status")

    p_edit = sub.add_parser("live-edit")
    p_edit.add_argument("flash_addr", type=lambda s: int(s, 0))
    p_edit.add_argument("hexbytes")
    p_edit.add_argument("--slot", type=int, default=None)

    p_call = sub.add_parser("call")
    p_call.add_argument("code_addr", type=lambda s: int(s, 0))
    p_call.add_argument("arg0", nargs="?", default=0, type=lambda s: int(s, 0))
    p_call.add_argument("arg1", nargs="?", default=0, type=lambda s: int(s, 0))

    sub.add_parser("self-test")

    p_fl = sub.add_parser("flash-asw")
    p_fl.add_argument("--profile", default="9QKML00S", choices=tuple(blt.ASW_PROFILES.keys()))
    p_fl.add_argument("--cal", type=Path, default=None, help="Optional calibration .0da or 256 KB .bin override")

    args = ap.parse_args()

    if args.cmd == "flash-asw":
        cmd_flash_asw(
            args.port,
            args.profile,
            args.chunk_size or 240,
            cal_path=args.cal,
            can_channel=args.can_channel,
        )
        return

    with Msv80LiveClient(port=args.port, chunk_size=args.chunk_size, can_channel=args.can_channel) as cli:
        if args.cmd == "ping":
            magic, maj, minv = cli.ping()
            print(f"{magic} v{maj}.{minv}")
        elif args.cmd == "peek":
            data = cli.peek(args.addr, args.length)
            for off in range(0, len(data), 16):
                chunk = data[off : off + 16]
                ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                print(f"0x{args.addr + off:08X}: {chunk.hex(' '):47s}  |{ascii_s}|")
        elif args.cmd == "dump":
            cmd_dump(cli, args.addr, args.length, args.out)
        elif args.cmd == "poke":
            raw = bytes.fromhex(args.hexbytes.replace(" ", ""))
            n = cli.poke(args.addr, raw)
            print(f"Wrote {n} bytes to 0x{args.addr:08X}")
        elif args.cmd == "peek32":
            v = cli.peek32(args.addr)
            print(f"0x{args.addr:08X} = 0x{v:08X}")
        elif args.cmd == "poke32":
            rb = cli.poke32(args.addr, args.val)
            print(f"0x{args.addr:08X} <- 0x{args.val:08X} (readback 0x{rb:08X})")
        elif args.cmd == "ovc-map":
            ram = cli.ovc_map(args.slot, args.flash_addr, size=args.size)
            print(f"Slot {args.slot}: 0x{args.flash_addr:08X} ({args.size} B) -> 0x{ram:08X}")
        elif args.cmd == "ovc-unmap":
            cli.ovc_unmap(args.slot)
            print(f"Slot {args.slot}: disabled")
        elif args.cmd == "ovc-status":
            info = cli.detect_target_info()
            dmu_id, slots = cli.ovc_status()
            print(
                f"DMU_ID = 0x{dmu_id:08X} | Profile = {info['profile']} ({info['cal_swid']}) | "
                f"Usable slots = 0..{info['max_slots'] - 1} @ {info['ovram_base']:#010x} | "
                f"L2 Cks2 = [{info['l2_start']:#010x}..{info['l2_end']:#010x})"
            )
            for s in slots:
                tag = "" if s["slot"] < info["max_slots"] else " [reserved: OEM DMU SRAM]"
                if s["enabled"]:
                    print(
                        f"  slot {s['slot']:2d}: ENABLED  Flash 0x{s['flash_addr']:08X}..0x{s['flash_addr']+s['size']-1:08X} "
                        f"({s['size']:3d} B) -> RAM 0x{s['ram_addr']:08X}{tag}"
                    )
                else:
                    print(f"  slot {s['slot']:2d}: disabled{tag}")
        elif args.cmd == "live-edit":
            raw = bytes.fromhex(args.hexbytes.replace(" ", ""))
            res = cli.live_edit_cal(args.flash_addr, raw, slot=args.slot)
            print(json.dumps(res, indent=2))
        elif args.cmd == "call":
            ret = cli.call(args.code_addr, args.arg0, args.arg1)
            print(f"call(0x{args.code_addr:08X}, 0x{args.arg0:08X}, 0x{args.arg1:08X}) -> 0x{ret:08X}")
        elif args.cmd == "self-test":
            run_live_self_test(cli)


if __name__ == "__main__":
    main()
