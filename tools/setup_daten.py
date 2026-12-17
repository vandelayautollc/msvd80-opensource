#!/usr/bin/env python3
"""Import BMW E-series SP-Daten files and extract Level 3 RSA-512 keys locally.

This open-source repository intentionally contains ZERO manufacturer binaries or
cryptographic keys. Point this script at your own legally obtained copy of BMW
SP-Daten (ISTA-P / WinKFP, e.g., E60 / E70 / E83 / E85 / E89) to populate the
gitignored `workspace/` directory:

  workspace/daten/<FAMILY>/program_0pa/     (.0pa program images)
  workspace/daten/<FAMILY>/cal_0da/         (.0da calibration images)
  workspace/daten/<FAMILY>/daten_meta/<CH>/ (.DAT / .HIS / .HWH / .ATS)
  workspace/keys.json                       (Level 3 RSA-512 keys from SGIDC.as2)

Note on SP-Daten vs. PSdZData:
  MSV70, MSV80, MSV80.1, MSD80, and MSD81 are ALL E-series DMEs. Their factory
  files come from BMW SP-Daten (.0pa / .0da / .DAT / .HIS / SGIDC.as2), NOT from
  F-series PSdZData (btld/swfl/swfk + KIS DB, which only covers F-series DMEs).

Usage:
  python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten [--symlink]
  python3 tools/setup_daten.py --sgidc /path/to/GDATEN/SGIDC.as2
  python3 tools/setup_daten.py --set-key MSV80 <N_HEX> <D_HEX>
  python3 tools/setup_daten.py --verify
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dev_mode_enable"))

from workspace_paths import daten_dir, keys_file  # noqa: E402

FAMILIES = ("MSV70", "MSV80", "MSV801", "MSD80", "MSD81")
CHASSIS_TAGS = ("E60", "E65", "E70", "E83", "E85", "E89")
KEY_ID_TO_FAMILIES: dict[str, tuple[str, ...]] = {
    "AA0188": ("MSV70",),
    "AB0238": ("MSV80", "MSV801"),
    "AB0240": ("MSD80", "MSD81"),
}
L3_E = 7

# Known CBOOT embedded public modulus offsets (within staged CBOOT) for cross-checking N
CBOOT_MOD_CHECKS: dict[str, list[tuple[str, int, str]]] = {
    "MSV70": [("7577968A.0pa", 0x2C48, "be_words_lsw")],
    "MSV80": [("7639564A.0pa", 0x0CC2C, "le_words_lsw"), ("7602220A.0pa", 0x0CCFC, "le_words_lsw")],
    "MSD80": [("7611397A.0pa", 0x0CC00, "le_words_lsw")],
    "MSD81": [("8610957A.0pa", 0x0B8E0, "le_words_lsw")],
}


def _verify_rsa_pair(n: int, d: int, e: int = L3_E) -> bool:
    if n.bit_length() < 500 or n.bit_length() > 520 or d <= 1 or d >= n:
        return False
    probe = 0x0123456789ABCDEF1122334455667788
    return pow(pow(probe, d, n), e, n) == probe


def _swap_words_64(b: bytes) -> bytes:
    words = [b[i : i + 4] for i in range(0, 64, 4)]
    return b"".join(reversed(words))


def _candidates_from_64b(raw: bytes) -> list[int]:
    return [
        int.from_bytes(raw, "big"),
        int.from_bytes(raw, "little"),
        int.from_bytes(_swap_words_64(raw), "big"),
        int.from_bytes(raw[::-1], "big"),
    ]


def _try_extract_keypair_from_text(blob: str) -> tuple[int, int] | None:
    """Try extracting a mathematically valid 512-bit (N, D) pair for e=7 from an SGIDC record."""
    # Strategy 1: Separate 128-hex-char tokens (64 bytes each)
    hex128 = re.findall(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{128})(?![0-9A-Fa-f])", blob)
    if len(hex128) >= 2:
        raws = [bytes.fromhex(h) for h in hex128]
        for i in range(len(raws)):
            for j in range(len(raws)):
                if i == j:
                    continue
                for n in _candidates_from_64b(raws[i]):
                    for d in _candidates_from_64b(raws[j]):
                        if _verify_rsa_pair(n, d):
                            return (n, d)

    # Strategy 2: Longer contiguous hex strings (>= 256 hex chars -> N || D with optional header/sep)
    long_hex = re.findall(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{256,})(?![0-9A-Fa-f])", blob)
    for h in long_hex:
        if len(h) % 2 == 1:
            continue
        raw = bytes.fromhex(h)
        # Try adjacent 64-byte windows (0..64 & 64..128) and small header offsets (0..16)
        for off in range(0, min(len(raw) - 128 + 1, 32)):
            a = raw[off : off + 64]
            for gap in (0, 1, 2, 4, 8):
                if off + 64 + gap + 64 > len(raw):
                    continue
                b = raw[off + 64 + gap : off + 128 + gap]
                for x, y in ((a, b), (b, a)):
                    for n in _candidates_from_64b(x):
                        for d in _candidates_from_64b(y):
                            if _verify_rsa_pair(n, d):
                                return (n, d)

    # Strategy 3: 64-hex-char prime pairs (p, q) -> compute N = p*q and D = inv(7, phi)
    hex64 = re.findall(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])", blob)
    if len(hex64) >= 2:
        ints = [int(h, 16) for h in hex64]
        for i in range(len(ints)):
            for j in range(i + 1, len(ints)):
                p, q = ints[i], ints[j]
                if p.bit_length() < 250 or q.bit_length() < 250:
                    continue
                n = p * q
                phi = (p - 1) * (q - 1)
                try:
                    d = pow(L3_E, -1, phi)
                except ValueError:
                    continue
                if _verify_rsa_pair(n, d):
                    return (n, d)
    return None


def parse_sgidc_as2(path: Path) -> dict[str, dict[str, Any]]:
    """Extract AA0188 (MSV70), AB0238 (MSV80/801), and AB0240 (MSD80/81) from SGIDC.as2."""
    text = path.read_text(encoding="latin-1", errors="ignore")
    lines = text.splitlines()
    found: dict[str, dict[str, Any]] = {}

    for idx, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        upper = s.upper()
        for key_id, fams in KEY_ID_TO_FAMILIES.items():
            if key_id not in upper:
                continue
            # Inspect the matching line plus up to 4 following continuation lines
            window = "\n".join(lines[idx : min(len(lines), idx + 5)])
            pair = _try_extract_keypair_from_text(window)
            if pair is not None:
                n, d = pair
                for fam in fams:
                    found[fam] = {
                        "key_id": key_id,
                        "e": L3_E,
                        "n": f"{n:0128x}",
                        "d": f"{d:0128x}",
                        "source": path.name,
                    }
    return found


def detect_family_from_ihex(path: Path) -> str | None:
    """Detect BMW DME family from a .0pa or .0da header comment or address layout."""
    try:
        head = path.read_text(encoding="latin-1", errors="ignore")[:4096].upper()
    except OSError:
        return None
    for fam in ("MSV801", "MSV80", "MSD81", "MSD80", "MSV70"):
        if re.search(rf"\b{fam}\b", head):
            return fam
    # Fallback: check parent folder names
    for part in reversed(path.parts):
        u = part.upper()
        if u in FAMILIES:
            return u
    return None


def detect_chassis_from_path(path: Path) -> str:
    for part in path.parts:
        u = part.upper()
        if u in CHASSIS_TAGS:
            return u
    return "GENERIC"


def _copy_or_link(src: Path, dst: Path, *, symlink: bool) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        return
    if symlink:
        dst.symlink_to(src.resolve())
    else:
        shutil.copy2(src, dst)


def import_sp_daten(sp_root: Path, *, symlink: bool = False) -> dict[str, Any]:
    """Scan a user-supplied SP-Daten directory and populate workspace/daten/ + workspace/keys.json."""
    if not sp_root.exists():
        raise FileNotFoundError(f"SP-Daten path does not exist: {sp_root}")

    # Helpful guard: detect if user accidentally pointed at F-series PSdZData instead of E-series SP-Daten
    if (sp_root / "swe").is_dir() or (sp_root / "kiswb").is_dir() or any(sp_root.glob("**/btld_*")):
        print(
            "[WARNING] This directory looks like F-series PSdZData (swe/btld/kiswb).\n"
            "          MSV70, MSV80, MSV80.1, MSD80, and MSD81 are E-series DMEs whose files\n"
            "          (.0pa, .0da, .DAT, .HIS, .HWH, SGIDC.as2) come from BMW SP-Daten (ISTA-P / WinKFP),\n"
            "          NOT PSdZData. Continuing scan in case SP-Daten subfolders are also present...\n",
            file=sys.stderr,
        )

    out_root = daten_dir()
    out_root.mkdir(parents=True, exist_ok=True)
    counts: dict[str, dict[str, int]] = {f: {"0pa": 0, "0da": 0, "meta": 0} for f in FAMILIES}
    sgidc_candidates: list[Path] = []

    for p in sp_root.rglob("*"):
        if not p.is_file():
            continue
        name_u = p.name.upper()
        ext = p.suffix.lower()

        if name_u == "SGIDC.AS2":
            sgidc_candidates.append(p)
            continue

        if ext in (".0pa", ".0da"):
            fam = detect_family_from_ihex(p)
            if fam is None:
                continue
            sub = "program_0pa" if ext == ".0pa" else "cal_0da"
            _copy_or_link(p, out_root / fam / sub / p.name, symlink=symlink)
            counts[fam][ext.lstrip(".")] += 1
            continue

        if ext in (".dat", ".his", ".hwh", ".ats"):
            stem_u = p.stem.upper()
            if stem_u in FAMILIES:
                chassis = detect_chassis_from_path(p)
                _copy_or_link(p, out_root / stem_u / "daten_meta" / chassis / p.name, symlink=symlink)
                counts[stem_u]["meta"] += 1

    keys_merged: dict[str, dict[str, Any]] = {}
    kp = keys_file()
    if kp.exists():
        try:
            keys_merged = json.loads(kp.read_text(encoding="utf-8"))
        except Exception:
            keys_merged = {}

    for sg in sgidc_candidates:
        extracted = parse_sgidc_as2(sg)
        if extracted:
            keys_merged.update(extracted)
            print(f"[keys] Extracted {sorted(extracted.keys())} from {sg}")

    if keys_merged:
        kp.parent.mkdir(parents=True, exist_ok=True)
        kp.write_text(json.dumps(keys_merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {"counts": counts, "sgidc_files": [str(x) for x in sgidc_candidates], "keys": sorted(keys_merged.keys())}


def verify_workspace() -> int:
    """Verify imported SP-Daten files and Level 3 keys in workspace/."""
    dd = daten_dir()
    kp = keys_file()
    print(f"Daten directory : {dd} ({'exists' if dd.exists() else 'MISSING'})")
    for fam in FAMILIES:
        n_opa = len(list((dd / fam / "program_0pa").glob("*.0pa"))) if (dd / fam / "program_0pa").exists() else 0
        n_oda = len(list((dd / fam / "cal_0da").glob("*.0da"))) if (dd / fam / "cal_0da").exists() else 0
        n_meta = len(list((dd / fam / "daten_meta").rglob("*.*"))) if (dd / fam / "daten_meta").exists() else 0
        print(f"  {fam:6s}: {n_opa:3d} .0pa | {n_oda:4d} .0da | {n_meta:3d} meta (.DAT/.HIS/.HWH)")

    print(f"Keys file       : {kp} ({'exists' if kp.exists() else 'MISSING'})")
    if not kp.exists():
        print("  -> Missing! Run: python3 tools/setup_daten.py --sgidc /path/to/SGIDC.as2")
        return 1

    data = json.loads(kp.read_text(encoding="utf-8"))
    ok = True
    for fam in FAMILIES:
        entry = data.get(fam)
        if not entry:
            print(f"  {fam:6s}: MISSING key")
            ok = False
            continue
        n = int(entry["n"], 16)
        d = int(entry["d"], 16)
        e = int(entry.get("e", L3_E))
        valid = _verify_rsa_pair(n, d, e)
        print(f"  {fam:6s}: key_id={entry.get('key_id', '?')} bits={n.bit_length()} RSA_check={'OK' if valid else 'FAIL'}")
        ok = ok and valid
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Import BMW SP-Daten files and extract Level 3 keys locally.")
    ap.add_argument("--sp-daten", type=Path, help="Path to your SP-Daten directory (e.g. /path/to/SP-Daten)")
    ap.add_argument("--sgidc", type=Path, help="Direct path to SGIDC.as2 to extract Level 3 RSA-512 keys")
    ap.add_argument("--symlink", action="store_true", help="Symlink .0pa/.0da files instead of copying")
    ap.add_argument(
        "--set-key",
        nargs=3,
        metavar=("FAMILY", "N_HEX", "D_HEX"),
        help="Manually store & verify a Level 3 RSA-512 keypair (FAMILY in MSV70/MSV80/MSD80)",
    )
    ap.add_argument("--verify", action="store_true", help="Verify workspace/daten and workspace/keys.json")
    args = ap.parse_args()

    if args.set_key:
        fam, n_hex, d_hex = args.set_key
        fam = fam.upper()
        n = int(n_hex.removeprefix("0x"), 16)
        d = int(d_hex.removeprefix("0x"), 16)
        if not _verify_rsa_pair(n, d):
            print(f"ERROR: Provided (N, D) for {fam} failed RSA e={L3_E} consistency check!", file=sys.stderr)
            return 1
        kp = keys_file()
        kp.parent.mkdir(parents=True, exist_ok=True)
        store = json.loads(kp.read_text(encoding="utf-8")) if kp.exists() else {}
        aliases = {"MSV80": ("MSV80", "MSV801"), "MSD80": ("MSD80", "MSD81"), "MSD81": ("MSD80", "MSD81")}.get(fam, (fam,))
        kid = {"MSV70": "AA0188", "MSV80": "AB0238", "MSV801": "AB0238", "MSD80": "AB0240", "MSD81": "AB0240"}.get(fam, "MANUAL")
        for a in aliases:
            store[a] = {"key_id": kid, "e": L3_E, "n": f"{n:0128x}", "d": f"{d:0128x}", "source": "manual"}
        kp.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Saved & verified Level 3 key for {aliases} into {kp}")
        return 0

    if args.sgidc:
        extracted = parse_sgidc_as2(args.sgidc)
        if not extracted:
            print(
                f"WARNING: No AA0188/AB0238/AB0240 RSA-512 keypairs auto-matched in {args.sgidc}.\n"
                "Check the file format or import manually via --set-key FAMILY N_HEX D_HEX.",
                file=sys.stderr,
            )
            return 1
        kp = keys_file()
        kp.parent.mkdir(parents=True, exist_ok=True)
        store = json.loads(kp.read_text(encoding="utf-8")) if kp.exists() else {}
        store.update(extracted)
        kp.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Extracted & verified keys for {sorted(extracted.keys())} -> {kp}")
        return 0

    if args.sp_daten:
        res = import_sp_daten(args.sp_daten, symlink=args.symlink)
        print(json.dumps(res, indent=2))
        return verify_workspace()

    if args.verify:
        return verify_workspace()

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
