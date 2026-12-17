#!/usr/bin/env python3
"""BMW E-Series SP-Daten Software Compatibility & ZB Supersession Resolver.

Parses `<FAMILY>.DAT`, `<FAMILY>.HIS`, and `<FAMILY>.HWH` from the user's
imported SP-Daten (`workspace/daten/` or `MSVD80_DATEN_DIR`) so humans and AI
agents can reliably determine:
  - Which `.0pa` (program) and `.0da` (calibration) pair belong to a target ZB
  - The full BMW factory supersession chain (`ZB-ALT -> ZB-NEU`) to the terminal ZB
  - Whether a target DME software level has a supported dev-mode enable profile,
    `--live-tune` (`SID 0xBA`) profile, and TunerPro XDF definition
  - Pre-flight `.0pa` + `.0da`/`.bin` SWID & checksum compatibility before flashing

Usage:
  python3 tools/compat_lookup.py zb 8608330 [--family MSV80] [--json]
  python3 tools/compat_lookup.py opa 7639564A [--family MSV80] [--json]
  python3 tools/compat_lookup.py check --opa <file.0pa> --cal <file.0da|.bin>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dev_mode_enable"))
sys.path.insert(0, str(REPO_ROOT / "xdf"))

from workspace_paths import daten_dir  # noqa: E402

FAMILIES = ("MSV70", "MSV80", "MSV801", "MSD80", "MSD81")

# Supported dev-mode / live-tune / XDF matrix keyed by .0pa stem (e.g. "7639564A")
SUPPORTED_OPAS: dict[str, dict[str, Any]] = {
    "7577968A": {"family": "MSV70", "swid": "9PP92L10", "cal_prefix": "CA9PP92L", "dev_mode": True, "live_tune": False, "xdf": None},
    "7639564A": {"family": "MSV80", "swid": "9QKML00S", "cal_prefix": "CA9QKML0", "dev_mode": True, "live_tune": True, "xdf": "xdf/MSV80_9QKML00S_2MB_Full.xdf"},
    "7639647A": {"family": "MSV801", "swid": "9RKML00S", "cal_prefix": "CA9RKML0", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKML00S_2MB_Full.xdf"},
    "7629052A": {"family": "MSV80", "swid": "9QKMK80S", "cal_prefix": "CA9QKMK8", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMK80S_2MB_Full.xdf"},
    "7629046A": {"family": "MSV801", "swid": "9RKMK80S", "cal_prefix": "CA9RKMK8", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMK80S_2MB_Full.xdf"},
    "7605429A": {"family": "MSV80", "swid": "9QKMJ00S", "cal_prefix": "CA9QKMJ0", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMJ00S_2MB_Full.xdf"},
    "7602220A": {"family": "MSV80", "swid": "9QKMI20S", "cal_prefix": "CA9QKMI2", "dev_mode": True, "live_tune": True, "xdf": "xdf/MSV80_9QKMI20S_2MB_Full.xdf"},
    "7602216A": {"family": "MSV801", "swid": "9RKMI20S", "cal_prefix": "CA9RKMI2", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMI20S_2MB_Full.xdf"},
    "7594483A": {"family": "MSV80", "swid": "9QKMH53S", "cal_prefix": "CA9QKMH5", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMH53S_2MB_Full.xdf"},
    "7594485A": {"family": "MSV801", "swid": "9RKMH53S", "cal_prefix": "CA9RKMH5", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMH53S_2MB_Full.xdf"},
    "7587164A": {"family": "MSV80", "swid": "9QKMG70S", "cal_prefix": "CA9QKMG7", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMG70S_2MB_Full.xdf"},
    "7587166A": {"family": "MSV801", "swid": "9QK1G70S", "cal_prefix": "CA9QK1G7", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMG70S_2MB_Full.xdf"},
    "7546143A": {"family": "MSV80", "swid": "9QKMD00S", "cal_prefix": "CA9QK60Q", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSV80_9QKMD00S_2MB_Full.xdf"},
    "7611397A": {"family": "MSD80", "swid": "4DCI8A0S", "cal_prefix": "CA4DCI8A", "dev_mode": True, "live_tune": True, "xdf": "xdf/MSD80_I8A0S_2MB_Full.xdf"},
    "7611396A": {"family": "MSD80", "swid": "4DCI960S", "cal_prefix": "CA4DCI96", "dev_mode": False, "live_tune": False, "xdf": "xdf/MSD80_I960S_2MB_Full.xdf"},
    "7616431A": {"family": "MSD81", "swid": "4CCIJE0S", "cal_prefix": "CA4CCIJE", "dev_mode": True, "live_tune": True, "xdf": "xdf/MSD81_IJE0S_2MB_Full.xdf"},
    "8610957A": {"family": "MSD81", "swid": "4CCIMC0S", "cal_prefix": "CA4CCIMC", "dev_mode": True, "live_tune": True, "xdf": None},
}


def norm_zb(zb: str) -> str:
    return zb.strip().lstrip("0") or "0"


def parse_dat(path: Path) -> list[dict[str, str]]:
    """Parse a WinKFP <FAMILY>.DAT table (ZB-NR, TYP-NR, HW-NR, IX, SW-NR, ...)."""
    rows: list[dict[str, str]] = []
    for raw in path.read_text(encoding="latin-1", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("$"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 5:
            continue
        zb, typ, hw, ix, sw = parts[0], parts[1], parts[2], parts[3], parts[4]
        opa_name = f"{hw}{ix}.0pa"
        sw_stem = sw[:-2] if sw.upper().endswith("DA") else sw
        oda_name = f"S{sw_stem}.0da"
        rows.append(
            {
                "zb": zb,
                "zb_norm": norm_zb(zb),
                "typ_nr": typ,
                "hw_nr": hw,
                "ix": ix,
                "opa": opa_name,
                "sw_nr": sw,
                "oda": oda_name,
            }
        )
    return rows


def parse_his(path: Path) -> dict[str, str]:
    """Parse a WinKFP <FAMILY>.HIS supersession file (ZB-ALT -> ZB-NEU)."""
    nxt: dict[str, str] = {}
    for raw in path.read_text(encoding="latin-1", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith(";") or line.startswith("$"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 2 and parts[0] and parts[1]:
            nxt[norm_zb(parts[0])] = norm_zb(parts[1])
    return nxt


def walk_his(zb_norm: str, his: dict[str, str], max_hops: int = 100) -> list[str]:
    chain = [zb_norm]
    cur = zb_norm
    seen = {cur}
    for _ in range(max_hops):
        nxt = his.get(cur)
        if not nxt or nxt in seen:
            break
        chain.append(nxt)
        seen.add(nxt)
        cur = nxt
    return chain


def lookup_zb(zb_query: str, family_filter: str | None = None) -> list[dict[str, Any]]:
    dd = daten_dir()
    target = norm_zb(zb_query)
    fams = [family_filter.upper()] if family_filter else list(FAMILIES)
    results: list[dict[str, Any]] = []

    for fam in fams:
        meta_root = dd / fam / "daten_meta"
        if not meta_root.exists():
            continue
        for ch_dir in sorted(p for p in meta_root.iterdir() if p.is_dir()):
            dat_file = ch_dir / f"{fam}.DAT"
            his_file = ch_dir / f"{fam}.HIS"
            if not dat_file.exists():
                continue
            rows = parse_dat(dat_file)
            by_zb = {r["zb_norm"]: r for r in rows}
            his = parse_his(his_file) if his_file.exists() else {}
            if target not in by_zb and target not in his:
                continue
            chain = walk_his(target, his)
            terminal = chain[-1]
            row = by_zb.get(terminal) or by_zb.get(target)
            if not row:
                continue
            opa_stem = Path(row["opa"]).stem.upper()
            support = SUPPORTED_OPAS.get(opa_stem, {})
            opa_local = dd / fam / "program_0pa" / row["opa"]
            oda_local = dd / fam / "cal_0da" / row["oda"]
            results.append(
                {
                    "family": fam,
                    "chassis": ch_dir.name,
                    "queried_zb": zb_query,
                    "supersession_chain": chain,
                    "terminal_zb": row["zb"],
                    "typ_nr": row["typ_nr"],
                    "opa": row["opa"],
                    "opa_present": opa_local.exists(),
                    "opa_path": str(opa_local),
                    "oda": row["oda"],
                    "oda_present": oda_local.exists(),
                    "oda_path": str(oda_local),
                    "swid": support.get("swid"),
                    "cal_prefix": support.get("cal_prefix"),
                    "dev_mode_supported": bool(support.get("dev_mode", False)),
                    "live_tune_supported": bool(support.get("live_tune", False)),
                    "xdf": support.get("xdf"),
                }
            )
    return results


def lookup_opa(opa_query: str, family_filter: str | None = None) -> list[dict[str, Any]]:
    dd = daten_dir()
    stem = opa_query.upper().removesuffix(".0PA")
    fams = [family_filter.upper()] if family_filter else list(FAMILIES)
    matches: list[dict[str, Any]] = []
    for fam in fams:
        meta_root = dd / fam / "daten_meta"
        if not meta_root.exists():
            continue
        for ch_dir in sorted(p for p in meta_root.iterdir() if p.is_dir()):
            dat_file = ch_dir / f"{fam}.DAT"
            if not dat_file.exists():
                continue
            for r in parse_dat(dat_file):
                if Path(r["opa"]).stem.upper() == stem:
                    matches.append(
                        {
                            "family": fam,
                            "chassis": ch_dir.name,
                            "zb": r["zb"],
                            "typ_nr": r["typ_nr"],
                            "opa": r["opa"],
                            "oda": r["oda"],
                            "oda_present": (dd / fam / "cal_0da" / r["oda"]).exists(),
                        }
                    )
    return matches


def check_pair(opa_path: Path, cal_path: Path) -> int:
    """Verify .0pa program and .0da/.bin calibration belong to the same SWID family and have valid CRCs."""
    import build_payload as bp
    import msv70_payload as m70
    import msv80_crc

    if m70.is_msv70_opa(opa_path):
        cal = m70.load_msv70_cal_block(cal_path)
        swid = m70.verify_msv70_cal_block(cal)
        print(f"[COMPAT OK] MSV70 {opa_path.name} + {cal_path.name} (CAL SWID={swid}, CAL CRC=OK)")
        return 0

    opa_mem = bp.parse_ihex(opa_path)
    asw_hdr = bytes(opa_mem.get(0x80080000 + i, 0) for i in range(0x1000))
    cal = bp.load_cal_block(cal_path)
    cal_swid_12 = cal[0x10:0x1C].decode("ascii", errors="replace").strip("\x00")
    cal_swid_full = cal[0x10:0x20].decode("ascii", errors="replace").strip("\x00")
    cal_prefix = cal[:12].decode("ascii", errors="replace").strip("\x00")
    # Extract 12-char program SWID (e.g. '0049QK0ML00S', '0044CC0IJE0S') at 0x80080624
    import re
    m = re.search(rb"004(?:9QK|9RK|4DC|4CC)[0-9A-Z][A-Z0-9]{5}", asw_hdr)
    prog_swid_12 = m.group(0).decode("ascii") if m else "UNKNOWN"

    c0 = msv80_crc.calc_crc_block(cal, 0xA0040300, base_va=0x80040000)
    l2 = msv80_crc.calc_l2_mon_cal(cal)

    print(f"Program (.0pa) : {opa_path.name} -> SWID={prog_swid_12}")
    print(f"Cal (.0da/.bin): {cal_path.name} -> SWID={cal_swid_full} (hdr={cal_prefix!r})")
    print(f"CAL_0 CRC-32   : {'OK' if c0['ok'] else 'MISMATCH'} ({c0['stored']:#010x})")
    print(f"CAL L2 64-bit  : {'OK' if l2['ok'] else 'MISMATCH'} (store=+{l2['store_off']:#x})")

    swid_ok = (prog_swid_12 != "UNKNOWN") and (cal_swid_12 == prog_swid_12)
    if not swid_ok:
        print(
            f"[COMPAT FAIL] Calibration SWID {cal_swid_12!r} does NOT match program {prog_swid_12!r}. "
            "CBOOT will refuse to boot ASW!",
            file=sys.stderr,
        )
        return 1
    if not (c0["ok"] and l2["ok"]):
        print("[COMPAT WARN] SWID matches, but calibration checksums need `xdf/dme_crc.py fix` before flashing!", file=sys.stderr)
        return 2
    print("[COMPAT OK] Program and calibration SWIDs match and all checksums are valid.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="BMW SP-Daten ZB/Software Compatibility & Supersession Resolver")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_zb = sub.add_parser("zb", help="Resolve a BMW ZB number through .HIS -> terminal .0pa + .0da")
    p_zb.add_argument("zb", help="7-digit BMW ZB number (e.g. 8608330 or 08608330)")
    p_zb.add_argument("--family", choices=FAMILIES, default=None)
    p_zb.add_argument("--json", action="store_true")

    p_opa = sub.add_parser("opa", help="List all ZBs and .0da calibrations paired with a .0pa program")
    p_opa.add_argument("opa", help="Program ID / filename (e.g. 7639564A or 7639564A.0pa)")
    p_opa.add_argument("--family", choices=FAMILIES, default=None)
    p_opa.add_argument("--json", action="store_true")

    p_chk = sub.add_parser("check", help="Pre-flight check .0pa + .0da/.bin SWID compatibility & CRCs")
    p_chk.add_argument("--opa", type=Path, required=True)
    p_chk.add_argument("--cal", type=Path, required=True)

    args = ap.parse_args()

    if args.cmd == "zb":
        res = lookup_zb(args.zb, args.family)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res else 1
        if not res:
            print(
                f"No SP-Daten entry found for ZB {args.zb} in {daten_dir()}.\n"
                "Make sure you imported SP-Daten metadata (.DAT/.HIS) via tools/setup_daten.py.",
                file=sys.stderr,
            )
            return 1
        for r in res:
            print(f"[{r['family']} / {r['chassis']}] ZB {args.zb} -> terminal ZB {r['terminal_zb']} ({len(r['supersession_chain'])-1} supersession hops)")
            print(f"  Program (.0pa) : {r['opa']} (present={r['opa_present']})  SWID={r['swid']}")
            print(f"  Cal (.0da)     : {r['oda']} (present={r['oda_present']})  prefix={r['cal_prefix']}")
            print(f"  Support        : dev_mode={r['dev_mode_supported']}  live_tune={r['live_tune_supported']}  xdf={r['xdf']}")
        return 0

    if args.cmd == "opa":
        res = lookup_opa(args.opa, args.family)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res else 1
        print(f"Found {len(res)} ZB entries for {args.opa}:")
        for r in res:
            print(f"  {r['family']:6s} {r['chassis']:4s}  ZB={r['zb']}  TYP={r['typ_nr']}  cal={r['oda']} (present={r['oda_present']})")
        return 0 if res else 1

    if args.cmd == "check":
        return check_pair(args.opa, args.cal)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
