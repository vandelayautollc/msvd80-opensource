#!/usr/bin/env python3
"""Dump SBOOT from your own target BMW DME (MSV70 / MSV80 / MSD80 / MSD81) for Unicorn emulation.

Why dump SBOOT?
  Factory SBOOT (Startup Bootloader) is NOT distributed in BMW SP-Daten. While
  `emu/tc1796_emu.py` can emulate CBOOT (`--boot cboot`) and ASW (`--boot asw`)
  without SBOOT, dumping your own DME's 48 KB SBOOT enables full hardware-reset
  cold-boot emulation (`0x80000000`: SBOOT -> CBOOT -> ASW).

Supported dump modes:
  1. `--mode auto` (recommended):
       - Tries `SID 0xBA` (`BA 00 PING`) first. If our live-tune ASW is installed,
         dumps the COMPLETE 48 KB TC1796 SBOOT (`0x80000000..0x8000BFFF`) via `BA 01 PEEK`.
       - Otherwise falls back to unauthenticated `SID 0x23` (`ReadMemoryByAddress`):
           * MSV70 (MPC563): dumps full 128 KB SBOOT (`0x000000..0x01FFFF`).
           * MSV80 / MSD80 / MSD81 (TC1796): dumps every `SID 0x23`-readable block
             and gracefully skips/zero-fills firmware-blocked OTP/ISN windows
             (`0x80000844..0x80001923` on stock CBOOT).
             Note: stock MSD81 ASW read-locks `SID 0x23` across most of PFLASH —
             on MSD81, install dev-mode + `--live-tune` first, then re-run this script
             so it dumps all 48 KB via `SID 0xBA`.

NOTE: SBOOT is completely OPTIONAL for Unicorn emulation! `validate_emulator.py`,
`validate_live_tune.py`, and `tc1796_emu.py --boot cboot / --boot asw` all work
without an SBOOT dump.

SECURITY / PRIVACY WARNING:
  Your SBOOT dump contains your DME's VIN, serial number, OTP bytes, and
  immobilizer (EWS/CAS) ISN/keys. Save it inside gitignored `workspace/sboot/`
  and NEVER commit, upload, or share it publicly!

Usage:
  python3 tools/dump_sboot.py --kdcan /dev/ttyUSB0
  python3 tools/dump_sboot.py --can-channel can0 --mode ba
"""
from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dev_mode_enable"))

from cboot_inspect import inspect_cboot, read_msv70_mem, read_pflash  # noqa: E402
from flash_dev_mode import SocketCanUds  # noqa: E402
from kdcan_uds import KdcanUds  # noqa: E402
from workspace_paths import sboot_dir  # noqa: E402

TC1796_SBOOT_BASE = 0x80000000
TC1796_SBOOT_SIZE = 0xC000  # 48 KB
MSV70_SBOOT_SIZE = 0x20000  # 128 KB


def _ba_ping(client) -> bool:
    try:
        resp = client.request(b"\xBA\x00", timeout=1.5)
        return bool(resp and len(resp) == 8 and resp[:2] == b"\xFA\x00")
    except Exception:
        return False


def dump_tc1796_via_ba(client) -> bytes:
    """Read complete 48 KB SBOOT (0x80000000..0x8000BFFF) via SID 0xBA PEEK_BYTES."""
    out = bytearray(TC1796_SBOOT_SIZE)
    chunk = 128
    t0 = time.monotonic()
    for off in range(0, TC1796_SBOOT_SIZE, chunk):
        n = min(chunk, TC1796_SBOOT_SIZE - off)
        addr = TC1796_SBOOT_BASE + off
        req = b"\xBA\x01" + struct.pack(">IB", addr, n)
        resp = client.request(req, timeout=3.0)
        if not resp or resp[:2] != b"\xFA\x01" or len(resp) != 2 + n:
            raise RuntimeError(
                f"BA 01 PEEK failed at {addr:#010x}: {resp.hex(' ') if resp else None}"
            )
        out[off : off + n] = resp[2:]
        if off % 0x2000 == 0 or off + n == TC1796_SBOOT_SIZE:
            pct = 100.0 * (off + n) / TC1796_SBOOT_SIZE
            print(f"  [SID 0xBA] {off + n:5d}/{TC1796_SBOOT_SIZE} B ({pct:5.1f}%)  {time.monotonic() - t0:.1f}s", flush=True)
    return bytes(out)


def _try_read_pflash(client, addr: int, length: int) -> tuple[bytes | None, int | None]:
    """Read PFLASH via SID 0x23, returning (bytes, None) or (None, nrc) on KWP negative response."""
    rel = addr - TC1796_SBOOT_BASE
    req = bytes([0x23, (rel >> 16) & 0xFF, (rel >> 8) & 0xFF, rel & 0xFF, 0x02, length])
    resp = client.request(req, timeout=5.0)
    if resp and resp[0] == 0x63 and len(resp) == 1 + length:
        return bytes(resp[1:]), None
    if resp and resp[0] == 0x7F and len(resp) >= 3 and resp[1] == 0x23:
        return None, resp[2]
    raise RuntimeError(
        f"Unexpected SID 0x23 response at {addr:#010x} ({length} B): "
        f"{resp.hex(' ') if resp else None}"
    )


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    merged = [ranges[0]]
    for s, e in ranges[1:]:
        ps, pe = merged[-1]
        if s == pe:
            merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def dump_tc1796_via_sid23(client) -> tuple[bytes, int, list[tuple[int, int]]]:
    """Read all SID 0x23-accessible SBOOT blocks, skipping firmware-blocked windows cleanly.

    Returns (sboot_48k, readable_bytes, blocked_ranges).
    """
    # Fast probe: stock MSD81 ASW read-locks SID 0x23 across almost all of PFLASH.
    probe, nrc = _try_read_pflash(client, 0x80002000, 16)
    if probe is None:
        raise RuntimeError(
            f"Stock ASW read-locked SID 0x23 at 0x80002000 (NRC 0x{nrc:02X}).\n"
            "This is normal on stock MSD81 running ASW. You do NOT need SBOOT to emulate\n"
            "(`validate_emulator.py` and `tc1796_emu.py --boot cboot/--boot asw` work without it).\n"
            "After installing dev-mode + `--live-tune` (SID 0xBA), re-run `tools/dump_sboot.py`\n"
            "to dump all 48 KB via SID 0xBA."
        )

    out = bytearray(TC1796_SBOOT_SIZE)
    blocked: list[tuple[int, int]] = []
    readable = 0
    t0 = time.monotonic()

    def _read_span(addr: int, length: int, min_step: int) -> None:
        nonlocal readable
        data, err_nrc = _try_read_pflash(client, addr, length)
        if data is not None:
            off = addr - TC1796_SBOOT_BASE
            out[off : off + length] = data
            readable += length
            return
        if err_nrc not in (0x31, 0x33, 0x52, 0x22):
            raise RuntimeError(f"SID 0x23 error at {addr:#010x} ({length} B): NRC 0x{err_nrc:02X}")
        if length <= min_step:
            blocked.append((addr, addr + length))
            return
        # Subdivide down toward min_step to isolate the exact protected OTP/ISN boundary
        step = 16 if length > 16 else min_step
        cur = addr
        end = addr + length
        while cur < end:
            sub_n = min(step, end - cur)
            _read_span(cur, sub_n, min_step)
            cur += sub_n

    chunk = 128
    for off in range(0, TC1796_SBOOT_SIZE, chunk):
        addr = TC1796_SBOOT_BASE + off
        n = min(chunk, TC1796_SBOOT_SIZE - off)
        # Use 4-byte granularity near known OTP/ISN boundaries (0x80000800..0x80001B00)
        min_step = 4 if (0x0800 <= off < 0x1B00) else 16
        _read_span(addr, n, min_step)
        if off % 0x2000 == 0 or off + n == TC1796_SBOOT_SIZE:
            pct = 100.0 * (off + n) / TC1796_SBOOT_SIZE
            print(
                f"  [SID 0x23] {off + n:5d}/{TC1796_SBOOT_SIZE} B ({pct:5.1f}%) "
                f"readable={readable} B  {time.monotonic() - t0:.1f}s",
                flush=True,
            )

    return bytes(out), readable, _merge_ranges(blocked)


def dump_msv70_via_sid23(client) -> bytes:
    """Read complete 128 KB MSV70 SBOOT (0x000000..0x01FFFF) via 5-byte SID 0x23."""
    out = bytearray(MSV70_SBOOT_SIZE)
    chunk = 240
    t0 = time.monotonic()
    for off in range(0, MSV70_SBOOT_SIZE, chunk):
        n = min(chunk, MSV70_SBOOT_SIZE - off)
        out[off : off + n] = read_msv70_mem(client, off, n)
        if off % 0x4000 == 0 or off + n == MSV70_SBOOT_SIZE:
            pct = 100.0 * (off + n) / MSV70_SBOOT_SIZE
            print(f"  [MSV70 SID 0x23] {off + n:6d}/{MSV70_SBOOT_SIZE} B ({pct:5.1f}%)  {time.monotonic() - t0:.1f}s", flush=True)
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Dump SBOOT from your own target BMW DME for Unicorn emulation.")
    conn = ap.add_mutually_exclusive_group(required=True)
    conn.add_argument("--can-channel", help="Linux SocketCAN interface (e.g. can0)")
    conn.add_argument("--kdcan", help="FTDI K+DCAN serial device (e.g. /dev/ttyUSB0)")
    ap.add_argument(
        "--mode",
        choices=["auto", "ba", "sid23"],
        default="auto",
        help="Dump method: auto (prefer SID 0xBA full dump, else SID 0x23), ba, or sid23",
    )
    ap.add_argument("--out", type=Path, default=None, help="Output file path (default: workspace/sboot/<family>_sboot_*.bin)")
    args = ap.parse_args()

    client = SocketCanUds(args.can_channel) if args.can_channel else KdcanUds(port=args.kdcan)
    try:
        print("[1/3] Inspecting target DME (read-only)...")
        info = inspect_cboot(client)
        fam = ((info.get("match") or {}).get("family") or info.get("family") or "msv80").lower()
        arch = info.get("arch", "tricore")
        print(f"  Detected: family={fam.upper()} arch={arch} cboot_status={info.get('status')}")

        out_dir = sboot_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        blocked_ranges: list[tuple[int, int]] = []

        if arch == "ppc" or fam == "msv70":
            print("[2/3] Dumping 128 KB MSV70 SBOOT (0x000000..0x01FFFF) via SID 0x23...")
            data = dump_msv70_via_sid23(client)
            out_path = args.out or (out_dir / "msv70_sboot_128k.bin")
            partial = False
        else:
            has_ba = _ba_ping(client) if args.mode in ("auto", "ba") else False
            if args.mode == "ba" and not has_ba:
                raise RuntimeError("SID 0xBA did not respond to BA 00 PING. Install --live-tune ASW first or use --mode sid23.")
            if has_ba:
                print("[2/3] SID 0xBA active — dumping COMPLETE 48 KB SBOOT (0x80000000..0x8000BFFF)...")
                data = dump_tc1796_via_ba(client)
                out_path = args.out or (out_dir / f"{fam}_sboot_48k.bin")
                partial = False
            else:
                print("[2/3] SID 0xBA not active — dumping SID 0x23-accessible SBOOT regions (partial)...")
                data, readable, blocked_ranges = dump_tc1796_via_sid23(client)
                out_path = args.out or (out_dir / f"{fam}_sboot_48k_partial_sid23.bin")
                partial = bool(blocked_ranges)

        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)
        print(f"[3/3] Wrote {len(data)} bytes -> {out_path}")
        if partial:
            blk_str = ", ".join(f"{s:#010x}..{e - 1:#010x}" for s, e in blocked_ranges)
            print(
                f"\n[NOTE] Firmware blocked SID 0x23 inside {blk_str} (zero-filled in this partial dump).\n"
                "       You do NOT need SBOOT to emulate (`validate_emulator.py` and `tc1796_emu.py --boot cboot/--boot asw`\n"
                "       work without SBOOT). After installing dev-mode + `--live-tune` (SID 0xBA), re-run this script\n"
                "       to capture the complete 48 KB SBOOT (including OTP/ISN) for `--boot sboot` emulation."
            )
        print(
            "\n[PRIVACY WARNING] Your SBOOT dump contains your DME's VIN, serial number, OTP bytes,\n"
            "                  and EWS/CAS immobilizer ISN/keys. NEVER commit or share this file!"
        )
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
