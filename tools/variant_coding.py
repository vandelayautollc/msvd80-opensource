#!/usr/bin/env python3
"""Read, back up, diff, and restore BMW E-series DME variant coding (`0x3xxx` DIDs).

Supports **MSV70, MSV80, MSV80.1, MSD80, and MSD81** over K+DCAN (`--kdcan`),
SocketCAN (`--can-channel`), or offline Unicorn TC1796 ASW emulation (`--emu-2mb`).

Protocol (verified against EDIABAS PRG jobs and TC1796 ASW disassembly):
  - Runs in Default Session (`0x81`, no Level 3 security access required).
  - Requires ASW running, KL15 ignition ON, engine OFF.
  - Read:  KWP2000 `SID 0x22` (`ReadDataByCommonIdentifier`)  -> `62 <hi> <lo> <data...>`
  - Write: KWP2000 `SID 0x2E` (`WriteDataByCommonIdentifier`) -> `6E <hi> <lo>`
           (writes to `0x3FFF` may return `7F 2E 78` ResponsePending during NVM commit,
            which KdcanUds/SocketCanUds wait past automatically).

Variant Coding Groups:
  - `0x30xx` (10-hour working-hours locked group: MIL, KAT, VMAX, LEISTUNGSSTUFE, PROTOKOLL):
      Always readable. On production DMEs with > 10.0 operating hours (working-hours
      counter > 0x57E40 * 0.1 s), stock ASW rejects `SID 0x2E` writes to `0x30xx`
      with NRC `0x22` (conditionsNotCorrect). By default, `write` skips `0x30xx` DIDs
      unless `--include-locked` is passed.
  - `0x32xx` (always writable vehicle-equipment group: OEL, IGR, XENON, SPA, BZE,
      COD_3240, ASMOT):
      No 10-hour working-hours lock. Freely writable via `SID 0x2E`.
  - `0x3FFF` (`CODIERSTATUS`, 2 bytes — MUST be written LAST):
      Commits variant coding to NVM and clears DTC `2FA3` ("Codierung fehlt" /
      coding missing) that can appear after a full program flash.

Note: MSV70 implements a subset of these `0x3xxx` DIDs; unsupported DIDs return
NRC `0x31` (requestOutOfRange) and are skipped cleanly during `read`.

Usage:
  # Backup current coding to workspace/coding/<auto>.json (recommended before flashing)
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 read

  # Compare a saved backup against the live DME (or compare two JSON backups offline)
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 diff workspace/coding/backup.json
  python3 tools/variant_coding.py diff backup_a.json backup_b.json

  # Preview restore without writing anything
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 write workspace/coding/backup.json --dry-run

  # Restore writable coding DIDs (0x32xx) and commit 0x3FFF (clears 2FA3)
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 write workspace/coding/backup.json

  # Change a single coding DID and commit 0x3FFF
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 write --set 0x3210=01

  # Re-commit 0x3FFF only to clear DTC 2FA3 after a program flash
  python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 clear-2fa3
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import io
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dev_mode_enable"))

from cboot_inspect import inspect_cboot  # noqa: E402
from flash_dev_mode import SocketCanUds  # noqa: E402
from kdcan_uds import KdcanUds  # noqa: E402
from workspace_paths import coding_dir  # noqa: E402


@dataclass(frozen=True)
class CodingDid:
    did: int
    name: str
    length: int
    locked_10h: bool
    description: str
    is_commit: bool = False

    @property
    def did_hex(self) -> str:
        return f"0x{self.did:04X}"


# Disassembly-verified across MSV80 (9QKML00S), MSD80 (I8A0S), MSD81 (IJE0S, IMC0S),
# and EDIABAS MSV70/MSV80/MSD80 PRGs. Ordering matters: 0x3FFF MUST be last.
CODING_DIDS: tuple[CodingDid, ...] = (
    CodingDid(0x3000, "MIL", 1, True, "Malfunction Indicator Lamp / OBD variant (values 0..2)"),
    CodingDid(0x3001, "KAT", 1, True, "Catalyst / emissions variant"),
    CodingDid(0x3010, "VMAX", 1, True, "Top speed limiter index (0..3 -> c_vs_max_0..3)"),
    CodingDid(0x3020, "LEISTUNGSSTUFE", 1, True, "Engine power class"),
    CodingDid(0x3030, "PROTOKOLL", 1, True, "Diagnostic protocol / market variant"),
    CodingDid(0x3200, "OEL", 2, False, "Oil level / oil service interval coding"),
    CodingDid(0x3210, "IGR", 1, False, "EfficientDynamics / brake energy regeneration (IGR)"),
    CodingDid(0x3211, "XENON", 1, False, "Xenon / alternator electrical load coding"),
    CodingDid(0x3220, "SPA", 2, False, "Shift-point indicator (SPA)"),
    CodingDid(0x3230, "BZE", 8, False, "Vehicle equipment / runtime coding block"),
    CodingDid(0x3240, "COD_3240", 1, False, "Auxiliary coding byte"),
    CodingDid(0x3260, "ASMOT", 1, False, "Auto Start/Stop (MSA) coding"),
    CodingDid(0x3FFF, "CODIERSTATUS", 2, False, "Coding commit / status marker (clears 2FA3)", is_commit=True),
)

DID_BY_ID: dict[int, CodingDid] = {d.did: d for d in CODING_DIDS}
DID_BY_NAME: dict[str, CodingDid] = {d.name.upper(): d for d in CODING_DIDS}

NRC_NAMES: dict[int, str] = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect (engine running, wrong state, or 10h lock)",
    0x31: "requestOutOfRange (DID unsupported on this DME/SW)",
    0x33: "securityAccessDenied",
    0x72: "generalProgrammingFailure",
    0x78: "responsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession (DME may be in CBOOT, not ASW)",
}


def nrc_str(nrc: int) -> str:
    return f"0x{nrc:02X} ({NRC_NAMES.get(nrc, 'unknown')})"


def parse_did_token(token: str) -> int:
    t = token.strip().upper()
    if t in DID_BY_NAME:
        return DID_BY_NAME[t].did
    if t.startswith("0X"):
        val = int(t, 16)
    else:
        val = int(t, 16)
    if not (0x0000 <= val <= 0xFFFF):
        raise ValueError(f"DID out of 16-bit range: {token!r}")
    return val


def parse_set_spec(spec: str) -> tuple[int, bytes]:
    if "=" not in spec:
        raise ValueError(f"Invalid --set format {spec!r}; expected DID=HEX (e.g. 0x3210=01 or IGR=01)")
    lhs, rhs = spec.split("=", 1)
    did = parse_did_token(lhs)
    cleaned = rhs.strip().replace(" ", "").replace("_", "")
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise ValueError(f"Invalid hex payload {rhs!r} for DID 0x{did:04X}")
    return did, bytes.fromhex(cleaned)


class EmuAswUds:
    """Offline Unicorn TC1796 ASW KWP2000 client for testing `SID 0x22`/`0x2E`."""

    def __init__(self, image_path: Path, boot_insns: int = 3_000_000):
        sys.path.insert(0, str(REPO_ROOT / "emu"))
        sys.path.insert(0, str(REPO_ROOT / "live_tune"))
        from build_live_tune_asw import ASW_PROFILES  # noqa: E402
        from build_payload import detect_profile_from_flash  # noqa: E402
        import tc1796_emu  # noqa: E402
        from unicorn import tricore_const as tc  # noqa: E402

        self._tc = tc
        self.emu = tc1796_emu.MSV80Emulator(str(image_path), boot_mode="asw", max_insns=boot_insns)
        prof_meta = detect_profile_from_flash(self.emu.flash)
        self.profile_name = prof_meta["name"]
        if self.profile_name not in ASW_PROFILES:
            raise RuntimeError(f"Unsupported TC1796 profile for ASW emulation: {self.profile_name}")
        self.asw_prof = ASW_PROFILES[self.profile_name]
        # Boot ASW past copytable and OSEK initialization (suppress emulator stdout banner)
        with contextlib.redirect_stdout(io.StringIO()):
            self.emu.run()

    def close(self) -> None:
        return None

    def request(self, req: bytes, timeout: float = 5.0) -> bytes | None:
        del timeout
        req = bytes(req)
        if not req:
            return None
        mu = self.emu.mu
        tc = self._tc
        ctx = int(self.asw_prof["kwp_ctx_base"])
        rx_buf = ctx + 0x300
        tx_buf = ctx + 0x500

        mu.mem_write(rx_buf, req[1:] + b"\x00" * 16)
        mu.mem_write(tx_buf, b"\x00" * 256)
        mu.mem_write(ctx + 0x00, struct.pack("<H", 0x0000))
        mu.mem_write(ctx + 0x20, struct.pack("<H", 0x00FF))
        mu.mem_write(ctx + 0x22, struct.pack("<H", len(req)))
        mu.mem_write(ctx + 0x2C, struct.pack("<I", rx_buf))
        mu.mem_write(ctx + 0x30, struct.pack("<I", tx_buf))
        mu.mem_write(ctx + 0x137, bytes([0]))     # Default Session (0x81)
        mu.mem_write(ctx + 0x138, bytes([0x01]))  # Unauthenticated Level 0 bitmask (bit 0 = no security access)
        mu.mem_write(ctx + 0x13C, bytes([0x11]))
        mu.mem_write(ctx + 0x13D, bytes([req[0]]))

        tramp = 0xD400B000
        sentinel = tramp + 4
        mu.mem_write(tramp, b"\x2d\x0f\x00\x00\x00\x00\x00\x00")
        mu.reg_write(tc.UC_TRICORE_REG_A4, int(self.asw_prof["cboot_kwp_desc_va"]))
        mu.reg_write(tc.UC_TRICORE_REG_A5, int(self.asw_prof["kwp_desc_runtime_va"]))
        mu.reg_write(tc.UC_TRICORE_REG_A15, int(self.asw_prof["cboot_kwp_dispatch_va"]))
        mu.reg_write(tc.UC_TRICORE_REG_PC, tramp)

        mu.emu_start(tramp, sentinel, count=200_000)
        pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
        if pc != sentinel:
            raise RuntimeError(f"Emulated KWP dispatcher did not return cleanly (stopped at {pc:#010x})")

        nrc = mu.mem_read(ctx + 0x13C, 1)[0]
        if nrc != 0:
            return bytes([0x7F, req[0], nrc])
        tx_len = struct.unpack("<H", mu.mem_read(ctx + 0x22, 2))[0]
        tx_data = bytes(mu.mem_read(tx_buf, max(0, tx_len - 1)))
        return bytes([(req[0] + 0x40) & 0xFF]) + tx_data


def read_did(client, did: int, timeout: float = 3.0) -> tuple[bytes | None, int | None]:
    """Read a 16-bit coding DID via KWP2000 SID 0x22.

    Returns (payload_bytes, None) on success, or (None, nrc_or_None) on failure.
    """
    req = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
    resp = client.request(req, timeout=timeout)
    if not resp:
        return None, None
    if resp[0] == 0x62 and len(resp) >= 3 and resp[1] == req[1] and resp[2] == req[2]:
        return bytes(resp[3:]), None
    if resp[0] == 0x7F and len(resp) >= 3 and resp[1] == 0x22:
        return None, resp[2]
    raise RuntimeError(f"Unexpected SID 0x22 response for 0x{did:04X}: {resp.hex(' ')}")


def write_did(client, did: int, payload: bytes, timeout: float = 15.0) -> tuple[bool, int | None]:
    """Write a 16-bit coding DID via KWP2000 SID 0x2E.

    Returns (True, None) on positive `6E <hi> <lo>`, or (False, nrc_or_None) on negative/timeout.
    """
    req = bytes([0x2E, (did >> 8) & 0xFF, did & 0xFF]) + bytes(payload)
    resp = client.request(req, timeout=timeout)
    if not resp:
        return False, None
    if resp[0] == 0x6E and len(resp) >= 3 and resp[1] == req[1] and resp[2] == req[2]:
        return True, None
    if resp[0] == 0x7F and len(resp) >= 3 and resp[1] == 0x2E:
        return False, resp[2]
    raise RuntimeError(f"Unexpected SID 0x2E response for 0x{did:04X}: {resp.hex(' ')}")


def _probe_ecu_meta(client) -> dict[str, Any]:
    """Collect best-effort ECU identification & CBOOT metadata (read-only)."""
    meta: dict[str, Any] = {}
    try:
        info = inspect_cboot(client)
        meta["family"] = info.get("family") or "UNKNOWN"
        meta["arch"] = info.get("arch") or "unknown"
        meta["cboot_status"] = info.get("status")
        meta["cboot_label"] = info.get("label")
        meta["cboot_swid"] = info.get("cboot_swid")
        if info.get("cboot_crc32") is not None:
            meta["cboot_crc32"] = f"0x{info['cboot_crc32']:08X}"
    except Exception as exc:
        meta["cboot_inspect_note"] = str(exc)
        if hasattr(client, "profile_name"):
            pname = str(client.profile_name)
            if pname.startswith("9QK"):
                meta["family"] = "MSV80"
            elif pname.startswith("9RK"):
                meta["family"] = "MSV801"
            elif pname.startswith("4DC"):
                meta["family"] = "MSD80"
            elif pname.startswith("4CC"):
                meta["family"] = "MSD81"
            else:
                meta["family"] = pname
            meta["profile"] = pname

    # Best-effort KWP2000 ReadEcuIdentification (SID 0x1A)
    id_fields: dict[str, str] = {}
    for opt, key in ((0x80, "ident_80"), (0x86, "uif_86"), (0x89, "hw_sw_89"), (0x9A, "swid_9a")):
        try:
            resp = client.request(bytes([0x1A, opt]), timeout=1.5)
            if resp and resp[0] == 0x5A and len(resp) > 2:
                id_fields[key] = resp[2:].hex()
        except Exception:
            pass
    if id_fields:
        meta["ecu_ident_hex"] = id_fields
    return meta


def read_all_coding(client, dids: list[int] | None = None) -> tuple[dict[int, bytes], dict[int, int | None]]:
    """Read all requested coding DIDs from the connected DME."""
    target_dids = dids if dids is not None else [d.did for d in CODING_DIDS]
    values: dict[int, bytes] = {}
    errors: dict[int, int | None] = {}
    for did in target_dids:
        data, nrc = read_did(client, did)
        if data is not None:
            values[did] = data
        else:
            errors[did] = nrc
    return values, errors


def _format_coding_table(values: dict[int, bytes], errors: dict[int, int | None]) -> str:
    lines = [
        f"{'DID':<8} {'Name':<15} {'Len':>3}  {'Value (Hex)':<26} {'10h Lock':<9} Description",
        "-" * 105,
    ]
    ordered = [d.did for d in CODING_DIDS if d.did in values or d.did in errors]
    extras = sorted(k for k in (set(values) | set(errors)) if k not in DID_BY_ID)
    for did in ordered + extras:
        spec = DID_BY_ID.get(did)
        name = spec.name if spec else "CUSTOM"
        lock_col = "YES" if (spec and spec.locked_10h) else ("COMMIT" if (spec and spec.is_commit) else "no")
        desc = spec.description if spec else "Custom DID"
        if did in values:
            val = values[did]
            val_hex = val.hex(" ").upper() if val else "<empty>"
            len_note = f"{len(val):>3}"
            if spec and len(val) != spec.length:
                desc = f"[expected {spec.length} B!] {desc}"
            lines.append(f"0x{did:04X}   {name:<15} {len_note}  {val_hex:<26} {lock_col:<9} {desc}")
        else:
            nrc = errors.get(did)
            if nrc == 0x31:
                status = "UNSUPPORTED (0x31)"
            elif nrc is not None:
                status = f"UNAVAILABLE (0x{nrc:02X})"
            else:
                status = "NO RESPONSE"
            lines.append(f"0x{did:04X}   {name:<15} {'-':>3}  {status:<26} {lock_col:<9} {desc}")
    return "\n".join(lines)


def build_backup_payload(
    meta: dict[str, Any],
    values: dict[int, bytes],
    errors: dict[int, int | None],
) -> dict[str, Any]:
    dids_out: dict[str, Any] = {}
    for did, data in values.items():
        spec = DID_BY_ID.get(did)
        dids_out[f"0x{did:04X}"] = {
            "name": spec.name if spec else "CUSTOM",
            "hex": data.hex().upper(),
            "length": len(data),
            "locked_10h": bool(spec.locked_10h) if spec else False,
            "is_commit": bool(spec.is_commit) if spec else (did == 0x3FFF),
        }
    unsupported_out: dict[str, str] = {}
    for did, nrc in errors.items():
        unsupported_out[f"0x{did:04X}"] = nrc_str(nrc) if nrc is not None else "no_response"
    return {
        "schema_version": 1,
        "tool": "msvd80-opensource/tools/variant_coding.py",
        "captured_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "ecu": meta,
        "dids": dids_out,
        "unsupported_dids": unsupported_out,
    }


def load_backup_file(path: Path) -> tuple[dict[str, Any], dict[int, bytes]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "dids" not in raw or not isinstance(raw["dids"], dict):
        raise ValueError(f"Invalid coding backup JSON: {path}")
    values: dict[int, bytes] = {}
    for did_key, entry in raw["dids"].items():
        did = parse_did_token(did_key)
        hex_str = entry["hex"] if isinstance(entry, dict) else str(entry)
        values[did] = bytes.fromhex(hex_str.replace(" ", ""))
    return raw, values


def _open_client(args: argparse.Namespace):
    if args.can_channel:
        return SocketCanUds(args.can_channel)
    if args.kdcan:
        return KdcanUds(port=args.kdcan)
    if args.emu_2mb:
        return EmuAswUds(args.emu_2mb)
    raise RuntimeError("No transport specified (pass --kdcan, --can-channel, or --emu-2mb).")


def cmd_read(args: argparse.Namespace) -> int:
    dids = [parse_did_token(t) for t in args.dids.split(",") if t.strip()] if args.dids else None
    client = _open_client(args)
    try:
        meta = _probe_ecu_meta(client)
        values, errors = read_all_coding(client, dids=dids)
    finally:
        client.close()

    if not values:
        print(
            "ERROR: No variant coding DIDs returned a positive response.\n"
            "Ensure KL15 ignition is ON, engine is OFF, and the DME is booted into ASW "
            "(not sitting in CBOOT programming session).",
            file=sys.stderr,
        )
        if errors:
            print(_format_coding_table(values, errors), file=sys.stderr)
        return 1

    payload = build_backup_payload(meta, values, errors)

    out_path: Path | None = None
    if not args.no_save:
        fam = str(meta.get("family") or "dme").lower()
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
        out_path = args.out or (coding_dir() / f"{fam}_coding_{stamp}.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        fam_label = meta.get("family", "UNKNOWN")
        cboot_label = meta.get("cboot_label", "n/a")
        print(f"DME Variant Coding Snapshot  (family={fam_label}, cboot={cboot_label})")
        print()
        print(_format_coding_table(values, errors))
        print()
        print(f"Read {len(values)} coding DID(s) successfully ({len(errors)} unsupported/skipped).")
        if out_path is not None:
            print(f"Saved backup to: {out_path}")
            print("Note: workspace/coding/ is gitignored — keep backups private (contains ECU ident metadata).")
    return 0


def _print_diff(
    label_a: str,
    vals_a: dict[int, bytes],
    label_b: str,
    vals_b: dict[int, bytes],
) -> int:
    all_dids = [d.did for d in CODING_DIDS if d.did in vals_a or d.did in vals_b]
    all_dids += sorted(k for k in (set(vals_a) | set(vals_b)) if k not in DID_BY_ID)
    diffs = 0
    print(f"Comparing {label_a}  vs  {label_b}")
    print(f"{'DID':<8} {'Name':<15} {'10h':<4} {label_a:<26} {label_b:<26} Status")
    print("-" * 98)
    for did in all_dids:
        spec = DID_BY_ID.get(did)
        name = spec.name if spec else "CUSTOM"
        lock = "YES" if (spec and spec.locked_10h) else "no"
        va = vals_a.get(did)
        vb = vals_b.get(did)
        sa = va.hex(" ").upper() if va is not None else "<missing>"
        sb = vb.hex(" ").upper() if vb is not None else "<missing>"
        same = va == vb
        if not same:
            diffs += 1
        status = "MATCH" if same else "DIFF"
        print(f"0x{did:04X}   {name:<15} {lock:<4} {sa:<26} {sb:<26} {status}")
    print()
    print(f"Summary: {diffs} difference(s) across {len(all_dids)} coding DID(s).")
    return diffs


def cmd_diff(args: argparse.Namespace) -> int:
    _, vals_a = load_backup_file(args.file_a)
    if args.file_b is not None:
        _, vals_b = load_backup_file(args.file_b)
        diffs = _print_diff(args.file_a.name, vals_a, args.file_b.name, vals_b)
        return 0 if diffs == 0 else 2

    if not (args.kdcan or args.can_channel or args.emu_2mb):
        print("ERROR: Pass either a second JSON file OR a DME transport (--kdcan / --can-channel / --emu-2mb).", file=sys.stderr)
        return 1

    client = _open_client(args)
    try:
        vals_live, _ = read_all_coding(client)
    finally:
        client.close()
    diffs = _print_diff(args.file_a.name, vals_a, "LIVE_DME", vals_live)
    return 0 if diffs == 0 else 2


def _ordered_write_plan(target: dict[int, bytes]) -> list[tuple[int, bytes]]:
    """Order DIDs for writing: 0x30xx -> 0x32xx / custom -> 0x3FFF LAST."""
    known_non_commit = [d.did for d in CODING_DIDS if not d.is_commit and d.did in target]
    custom = sorted(k for k in target if k not in DID_BY_ID and k != 0x3FFF)
    plan: list[tuple[int, bytes]] = [(d, target[d]) for d in known_non_commit + custom]
    if 0x3FFF in target:
        plan.append((0x3FFF, target[0x3FFF]))
    return plan


def cmd_write(args: argparse.Namespace) -> int:
    target: dict[int, bytes] = {}
    if args.backup is not None:
        _, loaded = load_backup_file(args.backup)
        target.update(loaded)
    for spec_str in args.set_did:
        did, val = parse_set_spec(spec_str)
        target[did] = val

    if not target:
        print("ERROR: Specify a backup JSON file and/or at least one --set DID=HEX.", file=sys.stderr)
        return 1

    # Validate lengths against known DID table
    for did, val in target.items():
        spec = DID_BY_ID.get(did)
        if spec is None and not args.allow_unknown_did:
            print(
                f"ERROR: DID 0x{did:04X} is not in the verified 0x3xxx catalog. "
                "Pass --allow-unknown-did to override.",
                file=sys.stderr,
            )
            return 1
        if spec is not None and len(val) != spec.length:
            print(
                f"ERROR: DID 0x{did:04X} ({spec.name}) expects {spec.length} byte(s), "
                f"got {len(val)} ({val.hex(' ').upper()}).",
                file=sys.stderr,
            )
            return 1

    client = _open_client(args)
    try:
        # Read current state for diff & commit fallback
        probe_dids = sorted(set(target.keys()) | {0x3FFF})
        current, cur_errs = read_all_coding(client, dids=probe_dids)
        if not current:
            print(
                "ERROR: Could not read any coding DIDs from DME before writing.\n"
                "Ensure KL15 ignition is ON, engine is OFF, and ASW is running.",
                file=sys.stderr,
            )
            return 1

        # Ensure 0x3FFF commit is included at the end unless --no-commit
        if not args.no_commit and 0x3FFF not in target:
            if 0x3FFF in current:
                target[0x3FFF] = current[0x3FFF]
            else:
                print(
                    "WARNING: 0x3FFF (CODIERSTATUS) was not in backup and could not be read from DME; "
                    "skipping automatic 0x3FFF commit.",
                    file=sys.stderr,
                )
        elif args.no_commit and 0x3FFF in target and args.backup is not None:
            target.pop(0x3FFF, None)

        plan = _ordered_write_plan(target)

        print("Planned Variant Coding Write Operations:")
        print(f"{'DID':<8} {'Name':<15} {'Current':<24} {'Target':<24} Action")
        print("-" * 102)
        actions: list[tuple[int, bytes, str]] = []
        for did, val in plan:
            spec = DID_BY_ID.get(did)
            name = spec.name if spec else "CUSTOM"
            cur = current.get(did)
            cur_s = cur.hex(" ").upper() if cur is not None else f"<unreadable:{cur_errs.get(did)}>"
            tgt_s = val.hex(" ").upper()
            is_locked = bool(spec and spec.locked_10h)
            is_commit = bool((spec and spec.is_commit) or did == 0x3FFF)

            if is_locked and not args.include_locked:
                if cur == val:
                    act = "SKIP (10h-locked, already matches)"
                else:
                    act = "SKIP (10h-locked DIFFERS — pass --include-locked to attempt)"
            elif not is_commit and not args.force_unchanged and cur == val:
                act = "SKIP (unchanged)"
            elif is_commit:
                act = "COMMIT LAST (clears 2FA3)"
            else:
                act = "WRITE"
            print(f"0x{did:04X}   {name:<15} {cur_s:<24} {tgt_s:<24} {act}")
            actions.append((did, val, act))

        if args.dry_run:
            print("\n[--dry-run] No bytes were written to the DME.")
            return 0

        print()
        written_dids: list[tuple[int, bytes]] = []
        warnings: list[str] = []
        failures: list[str] = []

        for did, val, act in actions:
            if act.startswith("SKIP"):
                continue
            spec = DID_BY_ID.get(did)
            name = spec.name if spec else "CUSTOM"
            is_locked = bool(spec and spec.locked_10h)
            is_commit = bool((spec and spec.is_commit) or did == 0x3FFF)
            timeout = 20.0 if is_commit else 15.0

            ok, nrc = write_did(client, did, val, timeout=timeout)
            if ok:
                print(f"  [OK]   2E {did:04X} ({name:<14}) <- {val.hex(' ').upper()}")
                written_dids.append((did, val))
            elif is_locked and nrc in (0x22, 0x33):
                msg = (
                    f"0x{did:04X} ({name}) rejected with {nrc_str(nrc)} — expected on DMEs with "
                    "> 10 operating hours (0x30xx working-hours lock); continuing."
                )
                print(f"  [WARN] {msg}")
                warnings.append(msg)
            else:
                msg = f"2E {did:04X} ({name}) FAILED: {nrc_str(nrc) if nrc is not None else 'timeout/no response'}"
                print(f"  [FAIL] {msg}", file=sys.stderr)
                failures.append(msg)

        # Read-back verification
        if written_dids and not args.no_verify:
            print("\nVerifying written DIDs via SID 0x22...")
            for did, expected in written_dids:
                spec = DID_BY_ID.get(did)
                name = spec.name if spec else "CUSTOM"
                got, nrc = read_did(client, did)
                if got == expected:
                    print(f"  [VERIFIED] 0x{did:04X} ({name:<14}) == {got.hex(' ').upper()}")
                else:
                    msg = (
                        f"Readback mismatch for 0x{did:04X} ({name}): "
                        f"expected {expected.hex(' ').upper()}, "
                        f"got {got.hex(' ').upper() if got is not None else nrc_str(nrc) if nrc is not None else 'None'}"
                    )
                    print(f"  [FAIL] {msg}", file=sys.stderr)
                    failures.append(msg)

        print()
        print(
            f"Done: {len(written_dids)} written, {len(warnings)} warning(s), {len(failures)} failure(s)."
        )
        return 0 if not failures else 1
    finally:
        client.close()


def cmd_clear_2fa3(args: argparse.Namespace) -> int:
    client = _open_client(args)
    try:
        if args.value:
            cleaned = args.value.strip().replace(" ", "").replace("0x", "").replace("0X", "")
            val = bytes.fromhex(cleaned)
            if len(val) != 2:
                print(f"ERROR: 0x3FFF requires exactly 2 bytes (got {len(val)}).", file=sys.stderr)
                return 1
        else:
            val, nrc = read_did(client, 0x3FFF)
            if val is None:
                print(
                    f"ERROR: Failed to read current 0x3FFF (CODIERSTATUS): "
                    f"{nrc_str(nrc) if nrc is not None else 'no response'}",
                    file=sys.stderr,
                )
                return 1
        print(f"0x3FFF (CODIERSTATUS) value to commit: {val.hex(' ').upper()}")
        if args.dry_run:
            print("[--dry-run] No bytes were written to the DME.")
            return 0
        ok, nrc = write_did(client, 0x3FFF, val, timeout=20.0)
        if not ok:
            print(
                f"ERROR: 2E 3F FF commit failed: {nrc_str(nrc) if nrc is not None else 'timeout/no response'}",
                file=sys.stderr,
            )
            return 1
        print("[OK] Committed 0x3FFF (CODIERSTATUS) to NVM — DTC 2FA3 (Codierung fehlt) cleared.")
        return 0
    finally:
        client.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Read, back up, diff, and restore BMW MSV70 / MSV80 / MSD80 / MSD81 variant coding (0x3xxx DIDs)."
    )
    conn = ap.add_mutually_exclusive_group(required=False)
    conn.add_argument("--kdcan", help="FTDI K+DCAN serial device (e.g. /dev/ttyUSB0)")
    conn.add_argument("--can-channel", help="Linux SocketCAN interface (e.g. can0)")
    conn.add_argument(
        "--emu-2mb",
        type=Path,
        help="Offline Unicorn TC1796 ASW emulation against a 2 MB flash image (testing/validation)",
    )

    sub = ap.add_subparsers(dest="cmd", required=True)

    p_read = sub.add_parser("read", help="Read all supported 0x3xxx coding DIDs and save a JSON backup")
    p_read.add_argument("--out", type=Path, default=None, help="Output JSON path (default: workspace/coding/<auto>.json)")
    p_read.add_argument("--no-save", action="store_true", help="Print only; do not write a backup file")
    p_read.add_argument("--json", action="store_true", help="Emit JSON snapshot to stdout")
    p_read.add_argument("--dids", default=None, help="Comma-separated subset of DIDs or names (e.g. 0x3210,IGR,0x3FFF)")

    p_write = sub.add_parser("write", help="Restore coding from a JSON backup and/or --set individual DIDs")
    p_write.add_argument("backup", nargs="?", type=Path, default=None, help="Path to JSON backup created by `read`")
    p_write.add_argument(
        "--set",
        dest="set_did",
        action="append",
        default=[],
        metavar="DID=HEX",
        help="Override or write a single DID (e.g. --set 0x3210=01 or --set IGR=01); repeatable",
    )
    p_write.add_argument("--dry-run", action="store_true", help="Show planned writes without sending SID 0x2E")
    p_write.add_argument(
        "--include-locked",
        action="store_true",
        help="Also attempt to write 0x30xx DIDs (only succeeds on DMEs with < 10 operating hours)",
    )
    p_write.add_argument(
        "--force-unchanged",
        action="store_true",
        help="Write DIDs even when the DME's current value already matches the target",
    )
    p_write.add_argument("--no-commit", action="store_true", help="Do not write 0x3FFF (CODIERSTATUS) at the end")
    p_write.add_argument("--no-verify", action="store_true", help="Skip post-write SID 0x22 readback verification")
    p_write.add_argument("--allow-unknown-did", action="store_true", help="Allow writing DIDs outside the verified 0x3xxx catalog")

    p_diff = sub.add_parser("diff", help="Compare two coding backup JSON files, or one backup against the live DME")
    p_diff.add_argument("file_a", type=Path, help="First coding backup JSON")
    p_diff.add_argument("file_b", nargs="?", type=Path, default=None, help="Second coding backup JSON (omit to diff against live DME)")

    p_clr = sub.add_parser("clear-2fa3", help="Re-commit 0x3FFF (CODIERSTATUS) to clear DTC 2FA3 (Codierung fehlt)")
    p_clr.add_argument("--value", default=None, help="Optional explicit 2-byte hex value for 0x3FFF (default: read & re-write current)")
    p_clr.add_argument("--dry-run", action="store_true", help="Read current 0x3FFF only; do not write")

    return ap


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()

    if args.cmd in ("read", "write", "clear-2fa3") and not (args.kdcan or args.can_channel or args.emu_2mb):
        ap.error(f"`{args.cmd}` requires one of --kdcan, --can-channel, or --emu-2mb")

    if args.cmd == "read":
        return cmd_read(args)
    if args.cmd == "write":
        return cmd_write(args)
    if args.cmd == "diff":
        return cmd_diff(args)
    if args.cmd == "clear-2fa3":
        return cmd_clear_2fa3(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
