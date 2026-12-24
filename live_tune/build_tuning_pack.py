#!/usr/bin/env python3
"""Automated Tuning Control Pack Generator for BMW MSV80 (TC1796).

Compiles existing MSV80 reverse-engineering artifacts (validated TunerPro XDF,
2 MB flash binary, struct.json, matched.json, ram_syms.json, kwp_evidence.json,
code_evidence.json, emu_evidence.json, bench_evidence.json, dormant_wakeup.json)
plus a fresh intra-function TriCore 1.3 dataflow pass into a compact,
AI-agent-ready Tuning Control Pack:

  live_tune/tuning_pack/<profile>/
    manifest.json        - Profile metadata, L2 forbidden ranges, OVC limits, stats
    signals.json         - Unified RAM <-> UDS DID <-> Physics signal dictionary
    tuning_tables.json   - Tier-1 core tuning tables with axis RAMs, outputs, gates, OVC & L2
    all_tables.json      - All named tables from the validated XDF (same schema)
    tuning_scalars.json  - Key tuning scalars/switches with decoded stock values & OVC/L2
    control_loops.md     - Profile-grounded arbitration diagrams & physical-mod playbooks

Usage:
  python3 live_tune/build_tuning_pack.py --profile 9QKML00S
"""
from __future__ import annotations

import argparse
import ast
import datetime as dt
import glob
import json
import math
import operator
import re
import struct
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_TRICORE, CS_MODE_TRICORE_131, Cs

ROOT = Path(__file__).resolve().parent.parent
XDF_DIR = ROOT / "xdf"
LIVE_DIR = ROOT / "live_tune"
DEFAULT_OUT_ROOT = LIVE_DIR / "tuning_pack"

FLASH_BASE = 0x80000000
UNCACHED_DELTA = 0x20000000
A0_BASE = 0xD0008000
A1_BASE = 0xA0048000
CAL_START = 0x80040700
CAL_END = 0x80068000

# Verified runtime Level-2 checksum ranges (DO NOT OVC-MAP OR POKE!)
# Source: live_tune/README.md & xdf/bench_cal_probe.py
PROFILE_L2_RANGES: dict[str, dict[str, Any]] = {
    "9QKML00S": {
        "program_id": "7639564A",
        "cal_default": "S8614163.0da",
        "cal_l2": [(0x80042F20, 0x80043944)],
        "cal_l2_crc_va": 0x80042F02,
        "asw_l2": [
            (0x800808E8, 0x800808EC),
            (0x800902C8, 0x8009C4F4),
            (0x8008D4D0, 0x8008D4D4),
        ],
        "mon_code_ranges": [(0x80095000, 0x8009B000), (0x800F4000, 0x800F5000)],
        "ovram_base": 0xC000C000,
        "ovc_slots": 16,
        "ovc_slot_size": 512,
    },
    "9QKMI20S": {
        "program_id": "7602220A",
        "cal_default": "S8608329.0da",
        "cal_l2": [(0x80042BE4, 0x80043608)],
        "cal_l2_crc_va": 0x80042616,
        "asw_l2": [
            (0x800808E8, 0x800808EC),
            (0x8008FBEC, 0x8009CB78),
            (0x8008A87C, 0x8008A880),
        ],
        "mon_code_ranges": [(0x80095000, 0x8009B000), (0x800F4000, 0x800F5000)],
        "ovram_base": 0xC000C000,
        "ovc_slots": 16,
        "ovc_slot_size": 512,
    },
}

# Verified core engine & operating-mode RAM signals for 9QKML00S
# Sources: xdf/emu_cal_probe.py, xdf/bench_cal_probe.py, xdf/bench_wake_dormant.py
CORE_VERIFIED_RAM_9QKML00S: list[dict[str, Any]] = [
    {"ram_va": 0xD000C1BC, "sym": "Nkw", "desc": "BMW BMSNF Engine Speed (RPM) - primary X/row axis for KF_*/KL_*", "unit": "rpm", "size": 2, "signed": True, "scale": 1.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD000651E, "sym": "N", "desc": "Siemens Engine Speed (RPM)", "unit": "rpm", "size": 2, "signed": False, "scale": 1.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD0006ACA, "sym": "n_32", "desc": "Siemens Engine Speed (32 rpm/LSB) - primary axis for ip_*/id_*", "unit": "rpm", "size": 1, "signed": False, "scale": 32.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD0006A4F, "sym": "N_32_MON", "desc": "Siemens Monitoring Engine Speed (32 rpm/LSB)", "unit": "rpm", "size": 1, "signed": False, "scale": 32.0, "offset": 0.0, "role": "torque_throttle"},
    {"ram_va": 0xD000C170, "sym": "Mdk", "desc": "BMW Indicated Engine Torque (0.1 Nm/LSB)", "unit": "Nm", "size": 2, "signed": True, "scale": 0.1, "offset": 0.0, "role": "torque_throttle"},
    {"ram_va": 0xD0007836, "sym": "MAF_MON", "desc": "Siemens Monitoring Relative Air Charge (mg/stk)", "unit": "mg/stk", "size": 1, "signed": False, "scale": 5.447059, "offset": 0.0, "role": "airflow_load"},
    {"ram_va": 0xD0007608, "sym": "maf", "desc": "Siemens Relative Air Charge / Load", "unit": "mg/stk", "size": 1, "signed": False, "scale": 5.447059, "offset": 0.0, "role": "airflow_load"},
    {"ram_va": 0xC0000824, "sym": "TOEL", "desc": "BMW Engine Oil Temperature (0.1 C/LSB)", "unit": "°C", "size": 2, "signed": True, "scale": 0.1, "offset": 0.0, "role": "thermal_oil"},
    {"ram_va": 0xD000C1D2, "sym": "P_OEL_IST", "desc": "BMW Engine Oil Pressure Actual (hPa)", "unit": "hPa", "size": 2, "signed": False, "scale": 1.0, "offset": 0.0, "role": "thermal_oil"},
    {"ram_va": 0xD0007461, "sym": "PV_AV", "desc": "Accelerator Pedal Value (0.390625 %/LSB)", "unit": "%", "size": 1, "signed": False, "scale": 0.390625, "offset": 0.0, "role": "torque_throttle"},
    {"ram_va": 0xD000760E, "sym": "GEAR", "desc": "Current Engaged Gear (0=N, 1..6)", "unit": "gear", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD00084A6, "sym": "ANG_EXC_VVL", "desc": "Valvetronic Eccentric Shaft Angle", "unit": "°", "size": 2, "signed": False, "scale": 0.021973, "offset": 0.0, "role": "vanos_vvt_disa"},
    {"ram_va": 0xD0007651, "sym": "LV_ENG_RUN", "desc": "Master Engine-Running Flag (0=off, 1=running)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0006A6C, "sym": "STATE_ENG", "desc": "Engine Operating State (3=RUN)", "unit": "enum", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0006ACB, "sym": "OPM_IS", "desc": "Operating / Idle-Speed Mode Selector", "unit": "enum", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD00071B7, "sym": "lv_at", "desc": "Transmission Variant Flag (0=MT, 1=AT)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0007652, "sym": "LV_IS", "desc": "Idle-Speed Controller Active Flag (0=off-idle, 1=idle)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0007684, "sym": "LV_SAV", "desc": "Ignition/Engine Fault Gate Flags (0=no fault)", "unit": "flags", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0007477, "sym": "LV_SAP", "desc": "Secondary Air Pump Active Flag", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD000C23E, "sym": "VVT_ACT", "desc": "Valvetronic Normal Mode Active (1=VVT, 0=Throttled GD)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xC0004028, "sym": "VVT_EMERG", "desc": "Valvetronic Emergency/Limp Mode Active (0=normal, 1=limp)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD000C2A5, "sym": "VVT_FLT", "desc": "Valvetronic Fault Flag (0=OK)", "unit": "0/1", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xC0000790, "sym": "DISA_VVT_ENA", "desc": "DISA / VVT Air-Model Enable Flags (bit 0)", "unit": "flags", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD000C472, "sym": "F_ZW_RON_BLEND", "desc": "Base Ignition Timing Safe/RON Blend Factor (0=Safe/S, 255=Main 98)", "unit": "0..255", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xC0004866, "sym": "VVT_ENA_BIT", "desc": "VVT Enable Status Bit", "unit": "flags", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD00071BC, "sym": "TAM", "desc": "Ambient Air Temperature (0.75*X - 48 C)", "unit": "°C", "size": 1, "signed": False, "scale": 0.75, "offset": -48.0, "role": "core_sensor"},
    {"ram_va": 0xD000047D, "sym": "ACIN", "desc": "A/C Compressor State", "unit": "enum", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "mode_flag"},
    {"ram_va": 0xD0007196, "sym": "VS_CAN", "desc": "Vehicle Speed from CAN (km/h)", "unit": "km/h", "size": 1, "signed": False, "scale": 1.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD00080C6, "sym": "VS_CAN_16", "desc": "Vehicle Speed from CAN 16-bit (km/h, X/128)", "unit": "km/h", "size": 2, "signed": False, "scale": 1.0 / 128.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD0008824, "sym": "VS_16", "desc": "Vehicle Speed 16-bit (km/h, X/128)", "unit": "km/h", "size": 2, "signed": False, "scale": 1.0 / 128.0, "offset": 0.0, "role": "core_sensor"},
    {"ram_va": 0xD000882A, "sym": "VS_16_CAN", "desc": "Vehicle Speed CAN 16-bit Copy (km/h, X/128)", "unit": "km/h", "size": 2, "signed": False, "scale": 1.0 / 128.0, "offset": 0.0, "role": "core_sensor"},
]

# Tier-1 core tuning categories (names matching xdf/build_msv80_xdf.py CATEGORIES)
TIER1_CATEGORIES = {
    "Ignition Timing (Main & WOT)",
    "Ignition Corrections & Dwell",
    "Knock Control",
    "Fuel & Lambda Targets",
    "Fuel Injection & Enrichment",
    "VANOS (Intake & Exhaust)",
    "Valvetronic (VVT / VVL)",
    "DISA (3-Stage Intake Manifold)",
    "Torque Request & Load Model",
    "Torque Limiters & Monitoring",
    "Throttle & Accelerator Pedal",
    "Rev Limiters",
    "Speed Limiters (Vmax) & Cruise",
    "Idle Speed & Warmup",
    "Cooling, Thermostat & Water Pump",
    "Oil Pump & Oil Temperature",
    "Air Mass, MAF & Pressure",
    "Cold Start & Catalyst Heating",
}

# Safe live-tuning step heuristics by category
CATEGORY_SAFETY: dict[str, tuple[str, str]] = {
    "Ignition Timing (Main & WOT)": ("high", "±1.5 deg per iteration (watch KNKS/NL/LV_KNK)"),
    "Ignition Corrections & Dwell": ("medium", "±1.5 deg or ±0.2 ms dwell"),
    "Knock Control": ("high", "±5% threshold/retard only on steady test cell"),
    "Fuel & Lambda Targets": ("high", "±0.03 lambda (~±0.4 AFR); never lean >1.00 under WOT"),
    "Fuel Injection & Enrichment": ("medium", "±4% per iteration; verify STFT response"),
    "VANOS (Intake & Exhaust)": ("medium", "±4 deg CRK per iteration; watch air mass & knock"),
    "Valvetronic (VVT / VVL)": ("medium", "±0.3 mm lift or ±3% flow model"),
    "DISA (3-Stage Intake Manifold)": ("low", "±150 rpm switchpoint or 330i factory preset"),
    "Torque Request & Load Model": ("medium", "±5% torque/load; keep torque model aligned with KF_ZWOPT"),
    "Torque Limiters & Monitoring": ("high", "Check EGAS L2 monitoring (_mon/_mon2); ±5% max"),
    "Throttle & Accelerator Pedal": ("medium", "±5% pedal/throttle mapping"),
    "Rev Limiters": ("high", "±200 rpm; do not exceed valvetrain safe RPM (7200-7400 stock N52)"),
    "Speed Limiters (Vmax) & Cruise": ("low", "Up to tire speed rating (km/h)"),
    "Idle Speed & Warmup": ("low", "±50 rpm idle target or ±5% reserve"),
    "Cooling, Thermostat & Water Pump": ("low", "±3 C target temp or ±5% pump duty"),
    "Oil Pump & Oil Temperature": ("medium", "±5% oil pressure/temp; never reduce oil pressure below spec"),
    "Air Mass, MAF & Pressure": ("medium", "±4% VE/MAF scaling until STFT+LTFT within ±2%"),
    "Cold Start & Catalyst Heating": ("low", "±5% cold enrichment / cat-heat retard"),
}


# ---------------------------------------------------------------------------
# Safe Arithmetic Expression Evaluator (for XDF MATH equations)
# ---------------------------------------------------------------------------
_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}
_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}


def eval_xdf_eq(eq: str, x: float) -> float:
    """Safely evaluate a TunerPro XDF MATH equation over variable X."""
    eq_s = (eq or "X").strip()
    if eq_s == "X":
        return float(x)
    tree = ast.parse(eq_s, mode="eval")

    def _ev(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.Name) and node.id == "X":
            return float(x)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](_ev(node.operand))
        if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
            lv = _ev(node.left)
            rv = _ev(node.right)
            if isinstance(node.op, ast.Div) and rv == 0.0:
                return float("nan")
            return _BIN_OPS[type(node.op)](lv, rv)
        raise ValueError(f"Unsupported AST in eq {eq_s!r}")

    return _ev(tree)


def decode_elem(buf: bytes, offset: int, bits: int, signed: bool, is_float: bool = False) -> float:
    if is_float and bits == 32:
        return struct.unpack_from("<f", buf, offset)[0]
    fmt = {
        (8, False): "<B",
        (8, True): "<b",
        (16, False): "<H",
        (16, True): "<h",
        (32, False): "<I",
        (32, True): "<i",
    }[(bits, signed)]
    return float(struct.unpack_from(fmt, buf, offset)[0])


def read_physical_array(
    rom: bytes, flash_va: int, count: int, bits: int, signed: bool, eq: str, dec: int, is_float: bool = False
) -> list[float]:
    off = flash_va - FLASH_BASE
    step = bits // 8
    if off < 0 or off + count * step > len(rom):
        return []
    out = []
    for i in range(count):
        raw = decode_elem(rom, off + i * step, bits, signed, is_float)
        val = eval_xdf_eq(eq, raw)
        if math.isfinite(val):
            out.append(round(val, max(0, min(6, dec))))
        else:
            out.append(0.0)
    return out


# ---------------------------------------------------------------------------
# Helpers: Address / OVC / L2 Safety
# ---------------------------------------------------------------------------
def is_ram(a: Any) -> bool:
    return isinstance(a, int) and ((0xC0000000 <= a < 0xC0010000) or (0xD0000000 <= a < 0xD0010000))


def norm_cal(a: Any) -> int | None:
    if not isinstance(a, int):
        return None
    if 0xA0040000 <= a < 0xA0080000:
        a -= UNCACHED_DELTA
    return a if CAL_START <= a < CAL_END else None


def ovc_pages_512b(flash_va: int, nbytes: int) -> list[str]:
    """Return 512B-aligned uncached (0xA0xxxxxx) TC1796 DMU overlay pages covering [flash_va, flash_va+nbytes)."""
    if nbytes <= 0:
        nbytes = 1
    u_start = (flash_va + UNCACHED_DELTA) if flash_va < 0xA0000000 else flash_va
    p0 = u_start & ~0x1FF
    p1 = (u_start + nbytes - 1) & ~0x1FF
    return [f"0x{p:08X}" for p in range(p0, p1 + 1, 0x200)]


def overlaps_ranges(start: int, nbytes: int, ranges: list[tuple[int, int]]) -> bool:
    end = start + max(1, nbytes)
    for rs, re_ in ranges:
        if start < re_ and end > rs:
            return True
    return False


# ---------------------------------------------------------------------------
# 1. Parse Validated TunerPro XDF
# ---------------------------------------------------------------------------
def extract_symbol_from_title(title: str) -> str:
    """Extract canonical symbol name from 'Human Title [SYMBOL]' or raw 'SYMBOL'."""
    m = re.search(r"\[([A-Za-z0-9_]+)\]\s*$", title.strip())
    if m:
        return m.group(1)
    return title.strip()


def parse_validated_xdf(xdf_path: Path) -> tuple[dict[int, str], list[dict[str, Any]], list[dict[str, Any]]]:
    tree = ET.parse(xdf_path)
    root = tree.getroot()

    # Categories: XDFCATEGORY index is 0-based hex, CATEGORYMEM category is 1-based decimal
    cat_map: dict[int, str] = {}
    for cat in root.findall(".//XDFHEADER/CATEGORY"):
        idx = int(cat.attrib["index"], 16)
        cat_map[idx + 1] = cat.attrib.get("name", "")

    tables: list[dict[str, Any]] = []
    for tbl in root.findall("XDFTABLE"):
        title = (tbl.findtext("title") or "").strip()
        desc = (tbl.findtext("description") or "").strip()
        cm = tbl.find("CATEGORYMEM")
        cat_id = int(cm.attrib["category"]) if cm is not None else 0
        cat_name = cat_map.get(cat_id, "")

        # Skip pure shared axes & unnamed WIP tables here (WIP tables lack a verified symbol name)
        if cat_name == "Shared Axes / Breakpoints":
            continue
        is_wip = cat_name.startswith("Unmatched / WIP") or title.startswith("WIP_")
        sym = extract_symbol_from_title(title)

        ax_by_id = {}
        for ax in tbl.findall("XDFAXIS"):
            aid = ax.attrib.get("id", "")
            ed = ax.find("EMBEDDEDDATA")
            math_el = ax.find("MATH")
            eq = math_el.attrib.get("equation", "X") if math_el is not None else "X"
            units = (ax.findtext("units") or "").strip()
            if aid in ("x", "y"):  # axis headings read "Engine speed (rpm)": keep only the unit here
                m_unit = re.search(r"\(([^()]*)\)$", units)
                units = m_unit.group(1) if m_unit else units
            dec = int(ax.findtext("decimalpl") or "1")
            ic_txt = ax.findtext("indexcount")
            info: dict[str, Any] = {"eq": eq, "units": units, "dec": dec}
            if ed is not None and "mmedaddress" in ed.attrib:
                flags = int(ed.attrib.get("mmedtypeflags", "0"), 16)
                addr = FLASH_BASE + int(ed.attrib["mmedaddress"], 16)
                bits = int(ed.attrib.get("mmedelementsizebits", "8"))
                info.update({
                    "addr": addr,
                    "bits": bits,
                    "signed": bool(flags & 0x01),
                    "is_float": bool(flags & 0x10000),
                    "rows": int(ed.attrib.get("mmedrowcount", "1")),
                    "cols": int(ed.attrib.get("mmedcolcount", "1")),
                })
            if ic_txt and ic_txt.isdigit():
                info["count"] = int(ic_txt)
            ax_by_id[aid] = info

        z = ax_by_id.get("z")
        if not z or "addr" not in z:
            continue
        rows = z.get("rows", 1)
        cols = z.get("cols", 1)
        z_bits = z["bits"]
        z_nbytes = rows * cols * (z_bits // 8)

        # TunerPro convention matching build_msv80_xdf.py:
        #   Y axis = rows (0..rows-1), X axis = cols (0..cols-1)
        #   Memory layout = row-major: z_va + (row * cols + col) * (z_bits // 8)
        row_ax = ax_by_id.get("y") if rows > 1 else None
        col_ax = ax_by_id.get("x")

        tables.append({
            "symbol": sym,
            "title": title,
            "desc": desc,
            "category": cat_name,
            "is_wip": is_wip,
            "z_va": z["addr"],
            "rows": rows,
            "cols": cols,
            "z_bits": z_bits,
            "z_signed": z["signed"],
            "z_float": z["is_float"],
            "z_nbytes": z_nbytes,
            "z_eq": z["eq"],
            "z_units": z["units"],
            "z_dec": z["dec"],
            "row_axis": row_ax if (row_ax and "addr" in row_ax) else None,
            "col_axis": col_ax if (col_ax and "addr" in col_ax) else None,
        })

    scalars: list[dict[str, Any]] = []
    for c in root.findall("XDFCONSTANT"):
        title = (c.findtext("title") or "").strip()
        desc = (c.findtext("description") or "").strip()
        cm = c.find("CATEGORYMEM")
        cat_id = int(cm.attrib["category"]) if cm is not None else 0
        cat_name = cat_map.get(cat_id, "")
        ed = c.find("EMBEDDEDDATA")
        if ed is None or "mmedaddress" not in ed.attrib:
            continue
        flags = int(ed.attrib.get("mmedtypeflags", "0"), 16)
        addr = FLASH_BASE + int(ed.attrib["mmedaddress"], 16)
        bits = int(ed.attrib.get("mmedelementsizebits", "8"))
        math_el = c.find("MATH")
        eq = math_el.attrib.get("equation", "X") if math_el is not None else "X"
        units = (c.findtext("units") or "").strip()
        dec = int(c.findtext("decimalpl") or "1")
        sym = extract_symbol_from_title(title)
        scalars.append({
            "symbol": sym,
            "title": title,
            "desc": desc,
            "category": cat_name,
            "flash_va": addr,
            "bits": bits,
            "signed": bool(flags & 0x01),
            "is_float": bool(flags & 0x10000),
            "nbytes": bits // 8,
            "eq": eq,
            "units": units,
            "dec": dec,
        })

    return cat_map, tables, scalars


# ---------------------------------------------------------------------------
# 2. Profile-Agnostic Intra-Function TriCore Dataflow Extractor
# ---------------------------------------------------------------------------
MEM_RE = re.compile(r"\[([a-z0-9]+)\](?:#(-?0x[0-9a-fA-F]+|-?\d+))?")


def parse_imm(s: str) -> int:
    return int(s.strip().lstrip("#"), 0)


def disasm_resync(md: Cs, data: bytes, base_va: int) -> list[Any]:
    out = []
    pos = 0
    n = len(data)
    while pos < n:
        got = False
        for ins in md.disasm(data[pos:], base_va + pos):
            out.append(ins)
            pos = (ins.address + ins.size) - base_va
            got = True
        if not got:
            pos += 2
    return out


def resolve_mem_op(op: str, areg: dict[str, Any]) -> tuple[str | None, Any]:
    op = op.strip()
    m = MEM_RE.search(op)
    if m:
        base = m.group(1)
        off = int(m.group(2), 0) if m.group(2) else 0
        if base in ("sp", "a10"):
            return ("sp", off)
        bval = areg.get(base)
        if isinstance(bval, int):
            return ("addr", (bval + off) & 0xFFFFFFFF)
        if isinstance(bval, tuple) and bval[0] == "sp_ref":
            return ("sp", bval[1] + off)
        return (None, None)
    if op.startswith("#"):
        return ("addr", parse_imm(op) & 0xFFFFFFFF)
    return (None, None)


def run_tricore_dataflow(
    rom: bytes, struct_data: dict[str, Any]
) -> tuple[dict[int, dict[str, Any]], dict[int, set[int]]]:
    """Extract row_axis_ram, col_axis_ram, output_ram, math_ops, gating_ram, gating_cal,
    and co-called table groups directly from TriCore machine code for any MSV80 profile.
    """
    t0 = time.time()
    caller_to_tables: dict[int, list[tuple[int, str, int]]] = defaultdict(list)
    axis_caller_set: set[int] = set()

    for kind in ("bmw_kf", "bmw_kl", "siemens_2d", "siemens_1d"):
        for addr_hex, info in struct_data.get(kind, {}).items():
            hdr_va = int(addr_hex, 16)
            if kind == "bmw_kf":
                z_va = info.get("z_addr", hdr_va)
            elif kind == "bmw_kl":
                z_va = info.get("y_addr", hdr_va)
            else:
                z_va = hdr_va
            for c in info.get("callers", []):
                caller_to_tables[c].append((z_va, kind, hdr_va))

    for _ax_hex, info in struct_data.get("siemens_axes", {}).items():
        for c in info.get("callers", []):
            axis_caller_set.add(c)

    caller_set = set(caller_to_tables.keys())
    md = Cs(CS_ARCH_TRICORE, CS_MODE_TRICORE_131)

    insns_all: list[Any] = []
    for s, e in ((0x80020000, 0x80040000), (0x80080000, 0x801F8000)):
        if e - FLASH_BASE <= len(rom):
            insns_all.extend(disasm_resync(md, rom[s - FLASH_BASE : e - FLASH_BASE], s))

    # Split executable stream into functions at ret / rfe / rfm / ji a11
    funcs: list[list[Any]] = []
    cur: list[Any] = []
    for ins in insns_all:
        cur.append(ins)
        if ins.mnemonic in ("ret", "rfe", "rfm") or (ins.mnemonic == "ji" and ins.op_str.strip() == "a11"):
            funcs.append(cur)
            cur = []
    if cur:
        funcs.append(cur)

    # First pass: dynamically identify standalone Siemens axis-searcher helper addresses
    # (callers in axis_caller_set that are NOT combined table callers)
    axis_search_helpers: set[int] = set()
    standalone_only_axis_callers = axis_caller_set - caller_set
    for fn in funcs:
        for ins in fn:
            if ins.address in standalone_only_axis_callers and ins.mnemonic == "call" and ins.op_str.startswith("#"):
                axis_search_helpers.add(parse_imm(ins.op_str) & 0xFFFFFFFF)

    table_df: dict[int, dict[str, Any]] = {}
    func_tables: dict[int, set[int]] = defaultdict(set)

    for fn in funcs:
        hits = [ins.address for ins in fn if ins.address in caller_set]
        if not hits:
            continue

        areg: dict[str, Any] = {"a0": A0_BASE, "a1": A1_BASE}
        dsrc: dict[str, Any] = {}
        sp_ptr: dict[int, int] = {}
        sp_val: dict[int, tuple[int, ...]] = {}

        func_start = fn[0].address
        func_gating_ram: set[int] = set()
        func_gating_cal: set[int] = set()
        func_ram_writes: set[int] = set()
        local_call_recs: list[tuple[int, dict[str, Any]]] = []

        for idx, ins in enumerate(fn):
            mn = ins.mnemonic
            ops = [o.strip() for o in ins.op_str.split(",")] if ins.op_str else []

            if mn == "movh.a" and len(ops) == 2:
                areg[ops[0]] = (parse_imm(ops[1]) << 16) & 0xFFFFFFFF
            elif mn == "lea" and len(ops) == 2:
                k, v = resolve_mem_op(ops[1], areg)
                if k == "addr":
                    areg[ops[0]] = v
                elif k == "sp":
                    areg[ops[0]] = ("sp_ref", v)
                else:
                    areg.pop(ops[0], None)
            elif mn == "mov.aa" and len(ops) == 2:
                if ops[1] in areg:
                    areg[ops[0]] = areg[ops[1]]
                else:
                    areg.pop(ops[0], None)
            elif mn == "add.a" and len(ops) == 3 and isinstance(areg.get(ops[1]), int):
                if ops[2].startswith("#"):
                    areg[ops[0]] = (areg[ops[1]] + parse_imm(ops[2])) & 0xFFFFFFFF
                else:
                    areg.pop(ops[0], None)
            elif mn == "ld.a" and len(ops) == 2:
                k, v = resolve_mem_op(ops[1], areg)
                if k == "sp" and v in sp_ptr:
                    areg[ops[0]] = sp_ptr[v]
                else:
                    areg.pop(ops[0], None)
            elif mn == "st.a" and len(ops) == 2:
                k, v = resolve_mem_op(ops[0], areg)
                if k == "sp" and isinstance(areg.get(ops[1]), int):
                    sp_ptr[v] = areg[ops[1]]
            elif mn in ("ld.b", "ld.bu", "ld.h", "ld.hu", "ld.w", "ld.q") and len(ops) == 2:
                k, v = resolve_mem_op(ops[1], areg)
                if k == "addr":
                    if is_ram(v):
                        dsrc[ops[0]] = (v,)
                    elif norm_cal(v) is not None:
                        dsrc[ops[0]] = ("cal", norm_cal(v))
                    else:
                        dsrc.pop(ops[0], None)
                elif k == "sp" and v in sp_val:
                    dsrc[ops[0]] = sp_val[v]
                else:
                    dsrc.pop(ops[0], None)
            elif mn in ("st.b", "st.h", "st.w", "st.q") and len(ops) == 2:
                k, v = resolve_mem_op(ops[0], areg)
                if k == "addr" and is_ram(v):
                    func_ram_writes.add(v)
                elif k == "sp" and ops[1] in dsrc:
                    s = dsrc[ops[1]]
                    if isinstance(s, tuple) and s and isinstance(s[0], int):
                        sp_val[v] = s
            elif mn in (
                "mov", "extr", "extr.u", "sha", "sh", "and", "or", "xor", "not",
                "sat.b", "sat.bu", "sat.h", "sat.hu", "abs", "rsub", "cadd", "caddn",
            ) and len(ops) >= 2:
                src_r = (
                    ops[1] if ops[1] in dsrc
                    else (ops[0] if ops[0] in dsrc and len(ops) == 2 and ops[1].startswith("#") else None)
                )
                if src_r and src_r in dsrc:
                    dsrc[ops[0]] = dsrc[src_r]
                elif mn == "mov" and ops[1].startswith("#"):
                    dsrc.pop(ops[0], None)
            elif mn in ("add", "sub", "mul", "min", "min.u", "max", "max.u", "div", "div.u") and len(ops) >= 2:
                srcs = [
                    dsrc[r] for r in ops[1:]
                    if r in dsrc and isinstance(dsrc[r], tuple) and dsrc[r] and isinstance(dsrc[r][0], int)
                ]
                if not srcs and ops[0] in dsrc and isinstance(dsrc[ops[0]], tuple) and dsrc[ops[0]] and isinstance(dsrc[ops[0]][0], int):
                    srcs = [dsrc[ops[0]]]
                if srcs:
                    dsrc[ops[0]] = srcs[0]
            elif mn.startswith(("j", "br")) and mn not in ("j", "ja", "ji", "jl", "jla", "jli"):
                for o in ops[:-1]:
                    s = dsrc.get(o)
                    if isinstance(s, tuple) and s:
                        if s[0] == "cal" and isinstance(s[1], int):
                            func_gating_cal.add(s[1])
                        elif isinstance(s[0], int):
                            func_gating_ram.add(s[0])
            elif mn == "call" and ops and ops[0].startswith("#"):
                target = parse_imm(ops[0]) & 0xFFFFFFFF
                # Record Siemens standalone axis search: a4=ax_ptr, a5=sp_ref, d4=input
                if target in axis_search_helpers or ins.address in standalone_only_axis_callers:
                    slot = areg.get("a5")
                    xsrc = dsrc.get("d4")
                    if isinstance(slot, tuple) and slot[0] == "sp_ref" and isinstance(xsrc, tuple) and xsrc and isinstance(xsrc[0], int):
                        sp_val[slot[1]] = xsrc

                if ins.address in caller_set:
                    # Unified canonical axis mapping (verified against build_msv80_xdf.py):
                    #   2D maps (bmw_kf AND siemens_2d): row_axis = d4 / a5_slot, col_axis = d5 / a6_slot
                    #   1D curves (bmw_kl AND siemens_1d): col_axis = d4 / a5_slot
                    for z_va, kind, hdr_va in caller_to_tables[ins.address]:
                        row_ram: int | None = None
                        col_ram: int | None = None
                        s4 = dsrc.get("d4")
                        s5 = dsrc.get("d5")
                        v4 = s4[0] if isinstance(s4, tuple) and s4 and isinstance(s4[0], int) else None
                        v5 = s5[0] if isinstance(s5, tuple) and s5 and isinstance(s5[0], int) else None

                        if kind == "bmw_kf":
                            row_ram, col_ram = v4, v5
                        elif kind == "bmw_kl":
                            col_ram = v4
                        elif kind == "siemens_2d":
                            a5 = areg.get("a5")
                            a6 = areg.get("a6")
                            if isinstance(a5, tuple) and a5[0] == "sp_ref":
                                row_ram = sp_val[a5[1]][0] if a5[1] in sp_val else None
                                col_ram = sp_val[a6[1]][0] if (isinstance(a6, tuple) and a6[0] == "sp_ref" and a6[1] in sp_val) else None
                            else:
                                row_ram, col_ram = v4, v5
                        elif kind == "siemens_1d":
                            a5 = areg.get("a5")
                            if isinstance(a5, tuple) and a5[0] == "sp_ref":
                                col_ram = sp_val[a5[1]][0] if a5[1] in sp_val else None
                            else:
                                col_ram = v4

                        # Forward scan up to 20 instructions for direct output RAM & post-call math role
                        out_ram: int | None = None
                        math_ops: list[str] = []
                        tainted = {"d2"}
                        loc_areg = dict(areg)
                        for fwd in fn[idx + 1 : idx + 21]:
                            fmn = fwd.mnemonic
                            fops = [o.strip() for o in fwd.op_str.split(",")] if fwd.op_str else []
                            if fmn in ("ret", "rfe", "rfm", "call"):
                                break
                            if fmn == "movh.a" and len(fops) == 2:
                                loc_areg[fops[0]] = (parse_imm(fops[1]) << 16) & 0xFFFFFFFF
                            elif fmn == "lea" and len(fops) == 2:
                                k2, v2 = resolve_mem_op(fops[1], loc_areg)
                                if k2 == "addr":
                                    loc_areg[fops[0]] = v2
                            elif fmn in ("st.b", "st.h", "st.w", "st.q") and len(fops) == 2 and fops[1] in tainted:
                                k2, v2 = resolve_mem_op(fops[0], loc_areg)
                                if k2 == "addr" and is_ram(v2):
                                    out_ram = v2
                                    break
                            elif fmn in ("mov", "extr", "extr.u", "sat.b", "sat.bu", "sat.h", "sat.hu", "sha", "sh") and len(fops) >= 2:
                                if fops[1] in tainted or (len(fops) == 2 and fops[1].startswith("#") and fops[0] in tainted):
                                    tainted.add(fops[0])
                            elif any(o in tainted for o in fops[1:]) or (
                                fops and fops[0] in tainted and fmn in ("add", "sub", "mul", "min", "min.u", "max", "max.u")
                            ):
                                if fmn in ("min", "min.u"):
                                    math_ops.append("upper_clamp_min")
                                elif fmn in ("max", "max.u"):
                                    math_ops.append("lower_clamp_max")
                                elif fmn in ("mul", "madd", "msub"):
                                    math_ops.append("multiply_or_blend")
                                elif fmn in ("add", "sub"):
                                    math_ops.append("additive_combine")
                                elif fmn.startswith(("jlt", "jge", "jeq", "jne", "lt", "ge", "eq")):
                                    math_ops.append("threshold_compare")
                                if fops and fops[0].startswith("d"):
                                    tainted.add(fops[0])

                        func_tables[func_start].add(z_va)
                        local_call_recs.append((z_va, {
                            "kind": kind,
                            "hdr_va": hdr_va,
                            "caller_va": ins.address,
                            "func_start": func_start,
                            "row_ram": row_ram,
                            "col_ram": col_ram,
                            "out_ram": out_ram,
                            "math_ops": list(dict.fromkeys(math_ops))[:4],
                        }))

                # Clear caller-saved registers across call
                for r in ("d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "a2", "a3", "a4", "a5", "a6", "a7"):
                    dsrc.pop(r, None)
                    areg.pop(r, None)

        # Merge per-function records into global table_df
        for z_va, rec in local_call_recs:
            cur_rec = table_df.get(z_va)
            if cur_rec is None:
                table_df[z_va] = {
                    "kind": rec["kind"],
                    "hdr_va": rec["hdr_va"],
                    "callers": [rec["caller_va"]],
                    "func_starts": [rec["func_start"]],
                    "row_ram": rec["row_ram"],
                    "col_ram": rec["col_ram"],
                    "out_rams": [rec["out_ram"]] if rec["out_ram"] else [],
                    "math_ops": list(rec["math_ops"]),
                    "gating_ram": set(func_gating_ram),
                    "gating_cal": set(func_gating_cal),
                }
            else:
                if rec["caller_va"] not in cur_rec["callers"]:
                    cur_rec["callers"].append(rec["caller_va"])
                if rec["func_start"] not in cur_rec["func_starts"]:
                    cur_rec["func_starts"].append(rec["func_start"])
                if not cur_rec["row_ram"] and rec["row_ram"]:
                    cur_rec["row_ram"] = rec["row_ram"]
                if not cur_rec["col_ram"] and rec["col_ram"]:
                    cur_rec["col_ram"] = rec["col_ram"]
                if rec["out_ram"] and rec["out_ram"] not in cur_rec["out_rams"]:
                    cur_rec["out_rams"].append(rec["out_ram"])
                for op in rec["math_ops"]:
                    if op not in cur_rec["math_ops"]:
                        cur_rec["math_ops"].append(op)
                cur_rec["gating_ram"].update(func_gating_ram)
                cur_rec["gating_cal"].update(func_gating_cal)

    print(
        f"[dataflow] Analyzed {len(table_df)} tables across {len(func_tables)} functions "
        f"in {time.time() - t0:.2f}s (axis_search_helpers={len(axis_search_helpers)})"
    )
    return table_df, func_tables


# ---------------------------------------------------------------------------
# 3. Signal Classification & Inference
# ---------------------------------------------------------------------------
def classify_signal_role(sym: str, desc: str, unit: str, source: str) -> str:
    if source == "MSV80_DTC_TABLE":
        return "dtc_flag" if sym.endswith("_FLG") else "dtc_status"
    blob = f"{sym} {desc} {unit}".lower()
    if any(k in blob for k in ("lamb", "lam_", "mff_ad", "fac_lam", "ti_1_", "vls_", "lshpwm")):
        return "fuel_trim"
    if any(k in blob for k in ("iga", "knk", "nl[", "zw", "klopf", "zuend", "zünd")):
        return "ignition_knock"
    if any(k in blob for k in ("cam_", "vvl", "vvt", "hub", "disa", "vim", "vanos", "vse", "vsa", "nocken")):
        return "vanos_vvt_disa"
    if any(k in blob for k in ("maf", "load", "rfv", "rf_", "luftmasse", "last")):
        return "airflow_load"
    if any(k in blob for k in ("tps", "pv_av", "tq", "md_", "mdk", "moment", "drossel", "pedal")):
        return "torque_throttle"
    if any(k in blob for k in ("tco", "tia", "toel", "oel", "cwp", "cool", "temp", "kuehl", "wasserpumpe")):
        return "thermal_oil"
    if sym.startswith(("LV_", "lv_", "B_", "STATE_", "OPM_", "F_")) or unit in ("0/1", "flags", "enum"):
        return "mode_flag"
    if any(k in blob for k in ("rpm", "drehzahl", "vs", "geschw", "gear", "gang", "ub", "bat", "tam", "amp")):
        return "core_sensor"
    return "other"


def infer_math_role(sym: str, desc: str, units: str, math_ops: list[str]) -> str:
    nl = sym.lower()
    dl = (desc or "").lower()
    if any(k in nl for k in ("_max", "_min", "lim", "grenz", "lamx")) or "upper_clamp_min" in math_ops or "lower_clamp_max" in math_ops:
        if "upper_clamp_min" in math_ops and "lower_clamp_max" not in math_ops:
            return "upper_limit_clamp"
        if "lower_clamp_max" in math_ops and "upper_clamp_min" not in math_ops:
            return "lower_limit_clamp"
        return "limit_or_clamp"
    if nl.startswith(("kf_dzw", "kl_dzw", "ip_delta_", "id_delta_", "ip_iga_add", "ip_lamb_add")) or "delta" in dl or "offset" in dl or "korr" in nl:
        return "additive_correction"
    if nl.startswith(("kf_f", "kl_f", "ip_fac_", "id_fac_")) or "faktor" in dl or "factor" in dl or "multiply_or_blend" in math_ops:
        if "additive_combine" in math_ops and "multiply_or_blend" in math_ops:
            return "blended_base_or_interp"
        return "multiplicative_factor"
    if "zwopt" in nl or "_ref" in nl:
        return "torque_model_reference"
    if any(k in nl for k in ("_sp", "soll", "vhub", "cam_sp", "lamb_sp")):
        return "target_setpoint"
    if any(k in nl for k in ("_bas", "zw_vt", "zw_gd", "zw_nl", "flaean", "tqfr", "ewpfcool", "disa")):
        return "base_map_or_model"
    if "threshold_compare" in math_ops:
        return "threshold_or_switch"
    if "additive_combine" in math_ops:
        return "additive_term"
    return "lookup_table"


# ---------------------------------------------------------------------------
# 4. Profile File Discovery & Main Compiler
# ---------------------------------------------------------------------------
def discover_profile_files(profile: str) -> dict[str, Path | None]:
    xdf_path = XDF_DIR / f"MSV80_{profile}_2MB_Full.xdf"
    struct_path = XDF_DIR / f"msv80_{profile}_struct.json"
    matched_path = XDF_DIR / f"msv80_{profile}_matched.json"
    if not matched_path.exists():
        ported = XDF_DIR / f"msv80_{profile}_ported.json"
        if ported.exists():
            matched_path = ported

    bin_candidates = sorted(
        p for p in glob.glob(str(XDF_DIR / f"msv80_{profile}_*.bin"))
        if "3stage" not in Path(p).name and Path(p).stat().st_size == 2 * 1024 * 1024
    )
    bin_path = Path(bin_candidates[0]) if bin_candidates else None

    def opt(name: str) -> Path | None:
        p = XDF_DIR / name
        return p if p.exists() else None

    return {
        "xdf": xdf_path if xdf_path.exists() else None,
        "bin": bin_path,
        "struct": struct_path if struct_path.exists() else None,
        "matched": matched_path if matched_path.exists() else None,
        "ram_syms": opt(f"msv80_{profile}_ram_syms.json"),
        "kwp_ev": opt(f"msv80_{profile}_kwp_evidence.json"),
        "code_ev": opt(f"msv80_{profile}_code_evidence.json"),
        "emu_ev": opt(f"msv80_{profile}_emu_evidence.json"),
        "bench_ev": opt(f"msv80_{profile}_bench_evidence.json"),
        "wake_ev": opt(f"msv80_{profile}_dormant_wakeup.json"),
    }


def load_json_opt(p: Path | None) -> dict[str, Any]:
    if p is None or not p.exists():
        return {}
    with open(p) as f:
        return json.load(f)


def build_control_loops_md(
    profile: str,
    prof_cfg: dict[str, Any],
    signals: dict[str, dict[str, Any]],
    tables_by_sym: dict[str, dict[str, Any]],
    scalars_by_sym: dict[str, dict[str, Any]],
) -> str:
    """Auto-generate profile-grounded MSV80 control architecture & hardware-mod playbooks."""
    sym_to_sig = {v["sym"]: v for v in signals.values() if v.get("sym")}

    def sig_ref(name: str) -> str:
        s = sym_to_sig.get(name)
        if not s:
            return f"`{name}`"
        did = f", DID `{s['did']}`" if s.get("did") else ""
        return f"`{name}` (`{s['ram_va']}`{did}, {s.get('unit') or 'raw'})"

    def tbl_ref(name: str) -> str:
        t = tables_by_sym.get(name)
        if not t:
            return f"`{name}`"
        l2 = " **[L2 FORBIDDEN]**" if t["l2_protected"] else ""
        return f"`{name}` (`{t['z_va']}`, {t['rows']}×{t['cols']}, {t['z_units'] or 'raw'}){l2}"

    def scl_ref(name: str) -> str:
        s = scalars_by_sym.get(name)
        if not s:
            return f"`{name}`"
        return f"`{name}` (`{s['flash_va']}`, stock={s['stock_value']} {s['units']})"

    cal_l2_str = ", ".join(f"`0x{a:08X}..0x{b:08X}`" for a, b in prof_cfg.get("cal_l2", [])) or "(unknown — verify before OVC)"

    return f"""# BMW MSV80 (`{profile}`) Live-Tuning Control Architecture & Mod Playbook

> **Reverse-Engineering & Safety Disclaimer:** All calibration addresses, RAM signals, scaling equations, and control-loop notes in this Tuning Control Pack were reverse-engineered from TriCore disassembly, Unicorn emulation, KWP2000 DID cross-checks, and bench hardware testing. They are **not** official BMW/Siemens/Continental documentation. Confidence tiers are recorded per entry in `tuning_tables.json`, `all_tables.json`, `tuning_scalars.json`, and `signals.json`. Always verify behavior in the emulator (`emu/tc1796_emu.py`) and with live logging on user-owned hardware before relying on any edit.
>
> Use `python3 live_tune/tuning_query.py` to query tables, decode exact cell addresses, pack 512 B OVC slots, and pre-flight validate every edit.

---

## 1. Hard Live-Tuning Guardrails (`SID 0xBA` + TC1796 DMU OVC)

1. **NEVER OVC-map or poke Level-2 runtime checksum calibration ranges:**
   - Forbidden CAL L2 window(s): {cal_l2_str} (mirrors `0xA004xxxx`).
   - Also avoid live-editing EGAS Level-2 monitoring maps (`*_mon`, `*_mon2` — `mon_level2: true`) unless intentionally matching torque-monitoring limits, or the DME will trip EGAS torque plausibility limp mode.
2. **TC1796 DMU OVC Hardware Budget:**
   - Maximum **16 slots × 512 B** (`0xC000C000..0xC000DFFF`), aligned to `0x200` boundaries (`0xA0xxxxxx`).
   - Always run `tuning_query.py plan-ovc <tables...>` first to pack adjacent tables into shared 512 B pages and confirm L2 safety.
   - Unmapping a slot (`msv80_live.py ovc-unmap <slot>`) instantly reverts Flash reads to stock.
3. **Closed-Loop & Abort Interlocks (Monitor via `BA 01 PEEK_BYTES` at 10–25 Hz):**
   - **Knock:** {sig_ref("LV_KNK")}, {sig_ref("NL[0]")}..{sig_ref("NL[5]")}, {sig_ref("KNKS[0]")}..{sig_ref("KNKS[5]")} — abort & roll back immediately if knock activity spikes above baseline.
   - **Air-Fuel Ratio:** {sig_ref("LAMB_LS_UP[1]")}, {sig_ref("LAMB_LS_UP[2]")} vs {sig_ref("LAMB_BAS[0]")}, {sig_ref("LAMB_BAS[1]")} — abort if WOT lambda goes > +0.05 leaner than target.
   - **Fuel Trims:** {sig_ref("MFF_AD_ADD_MMV_REL[1]")}, {sig_ref("MFF_AD_FAC_MMV_REL[1]")}, {sig_ref("FAC_LAM_LIM[1]")}, {sig_ref("FAC_LAM_LIM[2]")} — large trims mean the **air/fuel model** is off, not the lambda target.
   - **Thermal / Oil:** {sig_ref("TCO")}, {sig_ref("TIA")}, {sig_ref("TOEL")}, {sig_ref("P_OEL_IST")}.
   - **DTC Watch:** Any `dtc_status` / `dtc_flag` byte in `signals.json` flipping nonzero during a pull.

---

## 2. Operating-Mode & Authority Checklist (*Check Before Assuming a Map Is Active!*)

MSV80 arbitrates between multiple operating modes. Always peek these flags alongside every log sample:

| Mode / Gate | Signal | Interpretation |
|---|---|---|
| Engine Running | {sig_ref("LV_ENG_RUN")}, {sig_ref("STATE_ENG")} | `LV_ENG_RUN == 1`, `STATE_ENG == 3` = normal running |
| Idle vs Off-Idle | {sig_ref("LV_IS")}, {sig_ref("OPM_IS")} | `LV_IS == 1` uses idle torque/spark reserve; `0` = part/full load |
| Valvetronic vs Throttled | {sig_ref("VVT_ACT")}, {sig_ref("VVT_EMERG")}, {sig_ref("VVT_FLT")} | `VVT_ACT == 1` & `VVT_EMERG == 0` → `KF_ZW_VT98`/`KF_ZWOPT_VT`; throttled/limp → `KF_ZW_GD`/`KF_ZW_NL` |
| Ignition RON/Safe Blend | {sig_ref("F_ZW_RON_BLEND")} | `0..255` linear blend between `*_S` (Safe/Layer) and main `98` base timing maps |
| Transmission Variant | {sig_ref("lv_at")}, {sig_ref("GEAR")} | `0 = MT` (`id_n_max_mt`), `1 = AT` (`id_n_max_at`) |
| DISA / VVT Air Model | {sig_ref("DISA_VVT_ENA")}, {sig_ref("VIM_AV")}, {sig_ref("VIMPWM_1")}, {sig_ref("VIMPWM_2")} | Confirms physical 3-stage flap actuation and active neural-net stage |
| Knock Active | {sig_ref("LV_KNK")} | `1` = knock control actively pulling ignition below base map |

---

## 3. Core Subsystem Arbitration Chains

### A. Torque Request → Load / Air Charge → Breathing Actuators
```
Pedal ({sig_ref("PV_AV")})
  → Driver Torque Request → min(Torque Limiters, {tbl_ref("KL_LAMX")}, {tbl_ref("KL_LAMX_FV")}, Rev/Vmax Limiters)
  → Target Relative Air Charge (Rf)
  → Breathing Actuators:
      • Valvetronic Lift: {tbl_ref("KF_VHUBMS")}, {tbl_ref("KF_FLAEAN")} → {sig_ref("ANG_EXC_VVL")}
      • VANOS Intake/Exhaust: {tbl_ref("KF_ESVNS")}, {tbl_ref("KF_ASVNS")}, {tbl_ref("ip_cam_op_in_vvl")}
        → {sig_ref("CAM_SP_IVVT_IN")} / {sig_ref("PSN_CAM_IN_1")}, {sig_ref("CAM_SP_IVVT_EX")} / {sig_ref("PSN_CAM_EX_1")}
      • DISA 3-Stage Manifold: {tbl_ref("KF_DISA")}, {scl_ref("K_NKW_DISA1")}, {scl_ref("K_NKW_DISA2")},
        {scl_ref("S_EISYEV_DISAISTON")}, {tbl_ref("RFVISTNN_WEIGHTS")}, {tbl_ref("PIRGNN_WEIGHTS")}
        → {sig_ref("VIMPWM_1")}, {sig_ref("VIMPWM_2")}, {sig_ref("VIM_AV")}
  → Modeled Air Mass ({sig_ref("MAF_KGH_MES")}, {sig_ref("LOAD_CLC")}, {sig_ref("maf")})
```
*Key insight:* On N52, MSV80 uses **neural networks (`RFVISTNN_WEIGHTS`, `PIRGNN_WEIGHTS`)** plus MAF plausibility to model cylinder filling across DISA stages. Always align the breathing/air-charge model before tuning fuel or spark targets.

### B. Fueling & Closed-Loop Lambda
```
Modeled Air Mass ({sig_ref("MAF_KGH_MES")}) / Target Lambda ({sig_ref("LAMB_BAS[0]")}, {tbl_ref("ip_lamb_sp_the_puc")})
  → Base Fuel Mass → Cylinder Injection Time ({sig_ref("ti_1_0")}..{sig_ref("ti_1_5")})
  × Closed-Loop Wideband Correction ({sig_ref("LAMB_LS_UP[1]")}, {sig_ref("LAMB_LS_UP[2]")})
  → STFT / Integrator ({sig_ref("FAC_LAM_LIM[1]")}, {sig_ref("FAC_LAM_LIM[2]")})
  → LTFT Additive/Multiplicative ({sig_ref("MFF_AD_ADD_MMV_REL[1]")}, {sig_ref("MFF_AD_FAC_MMV_REL[1]")})
```
*Key insight:* Wideband O2 closed-loop runs continuously on N52. If actual AFR matches target AFR while STFT is `+10%`, **your fueling is NOT "fine"**—the DME's air/injector model is 10% off and open-loop transients/torque estimates are skewed.

### C. Ignition Timing & Optimal Torque Reference
```
Base Spark:
  • VVT Mode (VVT_ACT=1): blend({tbl_ref("KF_ZW_VT98")}, {tbl_ref("KF_ZW_VT98S")}, {sig_ref("F_ZW_RON_BLEND")})
  • Throttled (VVT_ACT=0): blend({tbl_ref("KF_ZW_GD")}, {tbl_ref("KF_ZW_GDS")}, {sig_ref("F_ZW_RON_BLEND")})
  • WOT Full Load: {tbl_ref("KF_ZW_VT_VL98")}, {tbl_ref("KF_ZW_GD_VL")}
  + Corrections: {tbl_ref("KF_DZW_VNS_VT")}, {tbl_ref("KF_DZW_WL_VT")}, {tbl_ref("KF_DZW_TD98")}, {tbl_ref("KF_DZW_KR_VT")}
  - Knock Retard & Torque Interventions (clamped against {tbl_ref("ip_iga_min_n_maf_opm_1")})
  → Actual Cylinder Spark ({sig_ref("IGA_IGC[0]")})

Torque-Efficiency Reference (DO NOT confuse with base spark!):
  • {tbl_ref("KF_ZWOPT_VT")} / {tbl_ref("KF_ZWOPT_VTS")} (VVT)
  • {tbl_ref("KF_ZWOPT_GD")} / {tbl_ref("KF_ZWOPT_GDS")} (Throttled)
  Used to compute torque efficiency `eta(ZW_IST - ZW_OPT)`. Raising `KF_ZW_VT98` above `KF_ZWOPT_VT` clips efficiency at 1.0 or distorts reported torque!
```

### D. Limiters, Cooling & Oil
- **Rev Limiters:** {tbl_ref("id_n_max_mt")}, {tbl_ref("id_n_max_at")}, {tbl_ref("id_n_max_h_mt")}, {tbl_ref("id_n_max_h_at")}, {tbl_ref("id_n_max_h_at_man")}, {tbl_ref("id_n_max_h_amt")}, {tbl_ref("ip_n_max_1__tco")}, {tbl_ref("ip_n_max_2__tco")}.
- **Speed Limiters (Vmax):** {scl_ref("c_vs_max_0_dft")}, {scl_ref("c_vs_max_1")}, {scl_ref("c_vs_max_2")}, {scl_ref("c_vs_max_3")}, {scl_ref("c_vs_max_hys")}.
- **Power Class / CAS Check:** {scl_ref("c_state_pow_clas_veh")} (mismatch triggers DTC `2FA4` unless {scl_ref("lc_veh_pow_var_err_dis")}=1).
- **Thermal & Oil:** {tbl_ref("KF_EWPFCOOL")}, {tbl_ref("KF_GBTR")}, {tbl_ref("KF_OZTEMPMDL")}, {tbl_ref("KF_POELREG_ERR")}.

---

## 4. Physical-Modification Order-of-Operations Playbooks

Always tune **model before targets** in this exact order:

### Mod 1: 3-Stage Intake Manifold (DISA Swap on 328i N52)
1. **Enable Hardware & Air-Charge Model:** Set {scl_ref("S_EISYEV_DISAISTON")}=1, {scl_ref("S_DISAD_APP")}=0, {scl_ref("K_NKW_DISA1")}=3270, {scl_ref("K_NKW_DISA2")}=4470, load 330i {tbl_ref("RFVISTNN_WEIGHTS")}, {tbl_ref("PIRGNN_WEIGHTS")}, {tbl_ref("KF_DISA")}, and {tbl_ref("ip_vim_1_sp")} / {tbl_ref("ip_vim_2_sp")}.
2. **Lift Full-Load Power Cap:** Update {tbl_ref("KL_LAMX")}, {tbl_ref("KL_LAMX_2")}, {tbl_ref("KL_LAMX_FV")}, {tbl_ref("KL_LAMX_FV_2")} to 330i filling curves.
3. **Verify Flap Switching & Trims:** Log {sig_ref("Nkw")}, {sig_ref("VIMPWM_1")}, {sig_ref("VIMPWM_2")}, {sig_ref("MAF_KGH_MES")}, {sig_ref("FAC_LAM_LIM[1]")}, {sig_ref("FAC_LAM_LIM[2]")} across a 2000–6500 RPM pull; confirm smooth airflow transitions at 3270 and 4470 RPM with trims within ±3%.
4. **Reconcile Spark & Torque Reference:** Update {tbl_ref("KF_ZW_VT98")}, {tbl_ref("KF_ZW_VT_VL98")}, and {tbl_ref("KF_ZWOPT_VT")} only after trims are clean and knock is zero.

### Mod 2: Headers / Catless Exhaust / High-Flow Intake
1. **Baseline Log:** Log RPM, Load, MAF, STFT/LTFT (Banks 1 & 2), Lambda target/actual, VANOS In/Ex, Ignition, Knock across part-throttle and WOT.
2. **Fix Air/Fuel Model First:** If STFT+LTFT drifts > ±4% in repeatable `(RPM, Load)` cells, correct airflow/VE tables (or MAF curve if intake housing diameter changed) before touching targets.
3. **Optimize VANOS & Breathing:** Sweep VANOS overlap/targets in ±3–4° CRK steps watching {sig_ref("MAF_KGH_MES")} / {sig_ref("LOAD_CLC")} at fixed RPM/WOT.
4. **Dial WOT Lambda & Ignition:** Target safe WOT lambda (~0.85–0.88 on NA N52) via {tbl_ref("ip_lamb_sp_the_puc")} / lambda tables, then advance {tbl_ref("KF_ZW_VT98")} / {tbl_ref("KF_ZW_VT_VL98")} in **+1.0° steps** (keeping {tbl_ref("KF_ZWOPT_VT")} ≥ base spark) stopping immediately at first knock activity ({sig_ref("LV_KNK")}, {sig_ref("KNKS[0]")}..{sig_ref("KNKS[5]")}).

### Mod 3: Aftermarket Cams / Valvetrain
1. **Idle Stability First:** Stabilize idle airflow, VVT min lift, and idle target RPM ({sig_ref("N_SP_IS")}) watching {sig_ref("LV_IS")} and idle STFT.
2. **Re-Model Air Charge:** High-overlap cams alter scavenging and residual gas—re-dial air-charge / VE and VANOS targets across 1500–7000 RPM until STFT is within ±3%.
3. **Ignition & Rev Limit:** Dial spark carefully in the new torque peak RPM band; raise {tbl_ref("id_n_max_mt")} / {tbl_ref("id_n_max_at")} only within verified mechanical spring/lifter limits.

---

## 5. Standard Live-Tuning Loop for an AI Agent

1. **Query:** `tuning_query.py diagnose <mod_or_symptom>` → get prioritized tables, exact RAM logging list, and mode flags.
2. **Plan OVC:** `tuning_query.py plan-ovc <table1> <table2>` → verify `l2_protected == false` and fit within ≤16 × 512 B slots.
3. **Log Baseline:** Stream `row_axis.ram_va`, `col_axis.ram_va`, mode flags, and downstream observables via `SID 0xBA` `PEEK_BYTES`.
4. **Locate Active Cells:** `tuning_query.py locate-cell <table_name> --row-val <r> --col-val <c>` → exact bracket `[r0..r1, c0..c1]` and `0xA0xxxxxx` byte addresses.
5. **Pre-Flight Check:** `tuning_query.py validate-edit <table_name> --row <r> --col <c> --new-val <v>` → verifies L2 safety & step bound, emits exact `msv80_live.py live-edit` bytes.
6. **Perturb & Verify:** Apply small step via OVC, re-log the exact same cell, confirm expected `downstream_ram` delta and zero knock/DTCs, then iterate or bake into a flashed `.0da` calibration.
"""


def build_pack(profile: str, out_dir: Path) -> dict[str, Any]:
    t_start = time.time()
    files = discover_profile_files(profile)
    for req in ("xdf", "bin", "struct"):
        if files[req] is None:
            raise FileNotFoundError(f"Missing required {req} file for profile {profile} in {XDF_DIR}")

    print(f"[pack] Building Tuning Control Pack for {profile}")
    for k, v in files.items():
        if v is not None:
            print(f"  input {k:10s}: {v.name}")

    prof_cfg = PROFILE_L2_RANGES.get(profile, {
        "program_id": "UNKNOWN",
        "cal_default": "UNKNOWN",
        "cal_l2": [],
        "asw_l2": [],
        "mon_code_ranges": [(0x80095000, 0x8009B000), (0x800F4000, 0x800F5000)],
        "ovram_base": 0xC000C000,
        "ovc_slots": 16,
        "ovc_slot_size": 512,
    })

    rom = files["bin"].read_bytes()
    struct_data = load_json_opt(files["struct"])
    matched_data = load_json_opt(files["matched"])
    ram_syms_raw = load_json_opt(files["ram_syms"])
    kwp_ev = load_json_opt(files["kwp_ev"])
    code_ev = load_json_opt(files["code_ev"])
    emu_ev = load_json_opt(files["emu_ev"])
    bench_ev = load_json_opt(files["bench_ev"])
    wake_ev = load_json_opt(files["wake_ev"])

    # Optional fallback classifier for ported XDFs that leave categories in "System, Sensors & Miscellaneous"
    fallback_classify = None
    fallback_cats = None
    try:
        sys.path.insert(0, str(XDF_DIR))
        import build_msv80_xdf as _bxdf
        fallback_classify = _bxdf.classify_category
        fallback_cats = _bxdf.CATEGORIES
    except Exception:
        pass

    # 1. Parse validated XDF
    _cat_map, xdf_tables, xdf_scalars = parse_validated_xdf(files["xdf"])
    if fallback_classify and fallback_cats:
        for item in xdf_tables:
            if not item["is_wip"] and item["category"] in ("", "System, Sensors & Miscellaneous"):
                cid = fallback_classify(item["symbol"], item["desc"])
                if 1 <= cid <= len(fallback_cats):
                    item["category"] = fallback_cats[cid - 1]
        for item in xdf_scalars:
            if item["category"] in ("", "System, Sensors & Miscellaneous"):
                cid = fallback_classify(item["symbol"], item["desc"])
                if 1 <= cid <= len(fallback_cats):
                    item["category"] = fallback_cats[cid - 1]
    print(f"[xdf] Parsed {len(xdf_tables)} tables ({sum(1 for t in xdf_tables if not t['is_wip'])} named), {len(xdf_scalars)} scalars")

    # 2. Run TriCore dataflow extraction on the profile's 2MB binary
    table_df, func_tables = run_tricore_dataflow(rom, struct_data)

    # Index matched.json metadata (variant_diffs, match_source, match_method)
    matched_by_zva: dict[int, dict[str, Any]] = {}
    matched_by_sym: dict[str, dict[str, Any]] = {}
    for mt in matched_data.get("tables", []):
        zva = mt.get("z_addr") or mt.get("addr")
        if isinstance(zva, str):
            zva = int(zva, 16)
        if zva:
            matched_by_zva[zva] = mt
        if mt.get("name"):
            matched_by_sym[mt["name"]] = mt
    for et in matched_data.get("extra_tables", []):
        eva = et.get("addr")
        if isinstance(eva, str):
            eva = int(eva, 16)
        if eva and eva not in matched_by_zva:
            matched_by_zva[eva] = et
        if et.get("name") and et["name"] not in matched_by_sym:
            matched_by_sym[et["name"]] = et

    matched_scalar_by_va: dict[int, dict[str, Any]] = {}
    for ms in matched_data.get("scalars", []):
        sva = ms.get("addr")
        if isinstance(sva, str):
            sva = int(sva, 16)
        if sva:
            matched_scalar_by_va[sva] = ms

    # Index scalar flash_va -> symbol name for resolving gating_cal switches!
    cal_va_to_scalar: dict[int, str] = {s["flash_va"]: s["symbol"] for s in xdf_scalars}

    # 3. Build Unified Signal Dictionary (RAM <-> DID <-> Physics)
    signals_by_va: dict[int, dict[str, Any]] = {}
    kwp_by_ram: dict[int, dict[str, Any]] = {}
    for chk in kwp_ev.get("did_checks", []):
        if chk.get("ok") and chk.get("ram_addr"):
            kwp_by_ram[int(chk["ram_addr"], 16)] = chk

    # 3a. Verified KWP2000 + msv80.prg RAM signals
    for k, v in ram_syms_raw.items():
        va = int(k, 16)
        sym = v.get("sym") or v.get("stat") or ""
        desc = v.get("desc") or ""
        unit = v.get("unit") or ""
        if not sym:
            continue
        chk = kwp_by_ram.get(va, {})
        did_int = v.get("did")
        scale = chk.get("scale", v.get("scale"))
        offset = chk.get("offset", v.get("offset"))
        if scale == "" or scale is None:
            scale = 1.0
        if offset == "" or offset is None:
            offset = 0.0
        signals_by_va[va] = {
            "ram_va": f"0x{va:08X}",
            "sym": sym,
            "stat": v.get("stat") or "",
            "did": f"0x{did_int:04X}" if isinstance(did_int, int) and did_int else (chk.get("did") or None),
            "desc": desc,
            "unit": unit,
            "size": int(v.get("size") or 1),
            "signed": bool(v.get("signed", False)),
            "endian": chk.get("endian", "LE" if int(v.get("size") or 1) > 1 else "1B"),
            "scale": float(scale),
            "offset": float(offset),
            "kwp_verified": bool(chk.get("ok", False)),
            "source": "msv80.prg+kwp" if chk.get("ok") else "msv80.prg",
            "role": classify_signal_role(sym, desc, unit, "msv80.prg"),
            "feeds_tables": [],
            "gates_tables": [],
            "driven_by_tables": [],
        }

    # 3b. Verified core engine & operating-mode signals (9QKML00S)
    if profile == "9QKML00S":
        for cs in CORE_VERIFIED_RAM_9QKML00S:
            va = cs["ram_va"]
            if va not in signals_by_va:
                signals_by_va[va] = {
                    "ram_va": f"0x{va:08X}",
                    "sym": cs["sym"],
                    "stat": "",
                    "did": None,
                    "desc": cs["desc"],
                    "unit": cs["unit"],
                    "size": cs["size"],
                    "signed": cs["signed"],
                    "endian": "LE" if cs["size"] > 1 else "1B",
                    "scale": cs["scale"],
                    "offset": cs["offset"],
                    "kwp_verified": False,
                    "source": "verified_emu_bench",
                    "role": cs["role"],
                    "feeds_tables": [],
                    "gates_tables": [],
                    "driven_by_tables": [],
                }
            else:
                # Preserve KWP entry, enrich role if it was generic "other"
                if signals_by_va[va]["role"] == "other":
                    signals_by_va[va]["role"] = cs["role"]

    # 3c. Transferred 80B37I0E.a2l RAM symbols
    for k, v in code_ev.get("transferred_ram_syms", {}).items():
        va = int(k, 16)
        if va not in signals_by_va and v.get("sym"):
            sym = v["sym"]
            desc = v.get("desc") or ""
            unit = v.get("unit") or ""
            signals_by_va[va] = {
                "ram_va": f"0x{va:08X}",
                "sym": sym,
                "stat": "",
                "did": None,
                "desc": desc,
                "unit": unit,
                "size": int(v.get("size") or 1),
                "signed": False,
                "endian": "LE" if int(v.get("size") or 1) > 1 else "1B",
                "scale": 1.0,
                "offset": 0.0,
                "kwp_verified": False,
                "source": "80B37I0E_PAF_ALIGN",
                "role": classify_signal_role(sym, desc, unit, "80B37I0E_PAF_ALIGN"),
                "feeds_tables": [],
                "gates_tables": [],
                "driven_by_tables": [],
            }

    # 3d. BMW DTC RAM status & flag bytes
    for k, v in code_ev.get("dtc_ram_syms", {}).items():
        va = int(k, 16)
        if va not in signals_by_va and v.get("sym"):
            sym = v["sym"]
            desc = v.get("desc") or ""
            signals_by_va[va] = {
                "ram_va": f"0x{va:08X}",
                "sym": sym,
                "stat": "",
                "did": None,
                "desc": desc,
                "unit": v.get("unit") or "flags",
                "size": int(v.get("size") or 1),
                "signed": False,
                "endian": "LE" if int(v.get("size") or 1) > 1 else "1B",
                "scale": 1.0,
                "offset": 0.0,
                "kwp_verified": False,
                "source": "MSV80_DTC_TABLE",
                "role": classify_signal_role(sym, desc, "flags", "MSV80_DTC_TABLE"),
                "feeds_tables": [],
                "gates_tables": [],
                "driven_by_tables": [],
            }

    # 4. Auto-infer unnamed internal axis RAM addresses from the named tables they feed!
    axis_ram_votes: dict[int, list[tuple[str, int, bool, str, str]]] = defaultdict(list)
    for t in xdf_tables:
        if t["is_wip"]:
            continue
        df = table_df.get(t["z_va"])
        if not df:
            continue
        if df.get("row_ram") and t["row_axis"]:
            ra = t["row_axis"]
            axis_ram_votes[df["row_ram"]].append((t["symbol"], ra["bits"], ra["signed"], ra["eq"], ra["units"]))
        if df.get("col_ram") and t["col_axis"]:
            ca = t["col_axis"]
            axis_ram_votes[df["col_ram"]].append((t["symbol"], ca["bits"], ca["signed"], ca["eq"], ca["units"]))

    inferred_axis_count = 0
    for ram_va, votes in axis_ram_votes.items():
        if ram_va in signals_by_va:
            continue
        # Consensus (bits, signed, eq, units) across tables fed by this RAM address
        spec_cnt = Counter((b, s, eq, u) for _, b, s, eq, u in votes)
        (bits, signed, eq, unit), _ = spec_cnt.most_common(1)[0]
        sample_tbls = [nm for nm, *_ in votes[:5]]
        u_norm = (unit or "").replace("%", "pct").replace("°C", "degC").replace("°", "deg").replace("/", "_")
        u_tag = re.sub(r"[^A-Za-z0-9_]+", "", u_norm)[:10] or "raw"
        sym = f"AXIS_{u_tag}_{ram_va & 0xFFFF:04X}"
        # Extract linear scale/offset if eq is simple linear
        try:
            y0 = eval_xdf_eq(eq, 0.0)
            y1 = eval_xdf_eq(eq, 1.0)
            y2 = eval_xdf_eq(eq, 2.0)
            if math.isfinite(y0) and math.isfinite(y1) and abs((y2 - y1) - (y1 - y0)) < 1e-4:
                scale, offset = round(y1 - y0, 8), round(y0, 6)
            else:
                scale, offset = 1.0, 0.0
        except Exception:
            scale, offset = 1.0, 0.0
        signals_by_va[ram_va] = {
            "ram_va": f"0x{ram_va:08X}",
            "sym": sym,
            "stat": "",
            "did": None,
            "desc": f"Inferred internal axis RAM ({unit or 'raw'}, eq='{eq}') feeding {len(votes)} table(s): {', '.join(sample_tbls)}",
            "unit": unit,
            "size": bits // 8,
            "signed": signed,
            "endian": "LE" if bits > 8 else "1B",
            "scale": scale,
            "offset": offset,
            "eq": eq,
            "kwp_verified": False,
            "source": "INFERRED_TRICORE_AXIS",
            "role": "axis_internal",
            "feeds_tables": [],
            "gates_tables": [],
            "driven_by_tables": [],
        }
        inferred_axis_count += 1

    # Helper to format RAM reference
    def fmt_ram_ref(va: int | None) -> dict[str, Any] | None:
        if va is None:
            return None
        s = signals_by_va.get(va)
        if s:
            return {
                "ram_va": s["ram_va"],
                "sym": s["sym"],
                "did": s.get("did"),
                "unit": s.get("unit", ""),
                "size": s["size"],
                "signed": s["signed"],
                "scale": s["scale"],
                "offset": s["offset"],
                "source": s["source"],
            }
        return {"ram_va": f"0x{va:08X}", "sym": None, "did": None, "unit": "", "source": "unnamed_ram"}

    # Build z_va -> symbol lookup for co_called_tables
    zva_to_sym: dict[int, str] = {t["z_va"]: t["symbol"] for t in xdf_tables if not t["is_wip"]}

    # Index causal evidence from Unicorn emulator, real silicon bench, dormant wakeup, and DTC table
    emu_causal = emu_ev.get("causal_results", {})
    emu_ptcan = emu_ev.get("ptcan_effects", {})
    bench_results = bench_ev.get("results", {})
    wake_results = wake_ev.get("results", {}) if isinstance(wake_ev.get("results"), dict) else {}
    table_dtcs = code_ev.get("table_dtcs", {})

    # 5. Assemble Full & Tier-1 Table Records
    all_tables: list[dict[str, Any]] = []
    tuning_tables: list[dict[str, Any]] = []
    tables_by_sym: dict[str, dict[str, Any]] = {}

    cal_l2_ranges = prof_cfg.get("cal_l2", [])
    mon_ranges = prof_cfg.get("mon_code_ranges", [])

    for t in xdf_tables:
        if t["is_wip"]:
            continue
        sym = t["symbol"]
        z_va = t["z_va"]
        df = table_df.get(z_va, {})
        hdr_va = df.get("hdr_va", z_va)
        hdr_key = f"0x{hdr_va:08X}"
        z_key = f"0x{z_va:08X}"

        mt = matched_by_zva.get(z_va) or matched_by_sym.get(sym) or {}
        variant_diffs = list(mt.get("variant_diffs") or [])

        # Decode physical stock axis breakpoints and Z statistics directly from the 2MB binary
        row_ax_out = None
        if t["row_axis"]:
            ra = t["row_axis"]
            rvals = read_physical_array(rom, ra["addr"], t["rows"], ra["bits"], ra["signed"], ra["eq"], ra["dec"], ra["is_float"])
            rram = df.get("row_ram")
            row_ax_out = {
                "flash_va": f"0x{ra['addr']:08X}",
                "count": t["rows"],
                "bits": ra["bits"],
                "signed": ra["signed"],
                "eq": ra["eq"],
                "units": ra["units"],
                "dec": ra["dec"],
                "values": rvals,
                "ram": fmt_ram_ref(rram),
            }
            if rram in signals_by_va and sym not in signals_by_va[rram]["feeds_tables"]:
                signals_by_va[rram]["feeds_tables"].append(sym)

        col_ax_out = None
        if t["col_axis"]:
            ca = t["col_axis"]
            cvals = read_physical_array(rom, ca["addr"], t["cols"], ca["bits"], ca["signed"], ca["eq"], ca["dec"], ca["is_float"])
            cram = df.get("col_ram")
            col_ax_out = {
                "flash_va": f"0x{ca['addr']:08X}",
                "count": t["cols"],
                "bits": ca["bits"],
                "signed": ca["signed"],
                "eq": ca["eq"],
                "units": ca["units"],
                "dec": ca["dec"],
                "values": cvals,
                "ram": fmt_ram_ref(cram),
            }
            if cram in signals_by_va and sym not in signals_by_va[cram]["feeds_tables"]:
                signals_by_va[cram]["feeds_tables"].append(sym)

        zvals = read_physical_array(rom, z_va, t["rows"] * t["cols"], t["z_bits"], t["z_signed"], t["z_eq"], t["z_dec"], t["z_float"])
        z_stats = {}
        if zvals:
            z_stats = {
                "min": round(min(zvals), max(0, min(6, t["z_dec"]))),
                "max": round(max(zvals), max(0, min(6, t["z_dec"]))),
                "mean": round(sum(zvals) / len(zvals), max(0, min(6, t["z_dec"]))),
            }

        # Static output RAMs
        static_out_rams = [fmt_ram_ref(a) for a in df.get("out_rams", [])]
        for a in df.get("out_rams", []):
            if a in signals_by_va and sym not in signals_by_va[a]["driven_by_tables"]:
                signals_by_va[a]["driven_by_tables"].append(sym)

        # Gating RAM flags & calibration switches (only named/known signals to keep pack crisp)
        gating_ram_list = []
        for ga in sorted(df.get("gating_ram", set())):
            s = signals_by_va.get(ga)
            if s and s["role"] not in ("dtc_status", "dtc_flag"):
                gating_ram_list.append({"ram_va": s["ram_va"], "sym": s["sym"], "role": s["role"]})
                if sym not in s["gates_tables"]:
                    s["gates_tables"].append(sym)
        gating_cal_list = []
        for gca in sorted(df.get("gating_cal", set())):
            sc_nm = cal_va_to_scalar.get(gca)
            if sc_nm:
                gating_cal_list.append({"flash_va": f"0x{gca:08X}", "sym": sc_nm})

        # Coupled / co-called tables in the same calling function(s)
        co_called = sorted({
            zva_to_sym[other_z]
            for fs in df.get("func_starts", [])
            for other_z in func_tables.get(fs, set())
            if other_z != z_va and other_z in zva_to_sym
        })

        # Causal proof deltas from Unicorn emulator & real TC1796 bench silicon
        emu_deltas = []
        cr = emu_causal.get(hdr_key) or emu_causal.get(z_key)
        if isinstance(cr, dict):
            for d in cr.get("ram_deltas", [])[:8]:
                ra_str = d.get("addr") or d.get("ram_addr")
                ra_int = int(ra_str, 16) if isinstance(ra_str, str) else ra_str
                nm = d.get("name") or (signals_by_va[ra_int]["sym"] if isinstance(ra_int, int) and ra_int in signals_by_va else None)
                emu_deltas.append({"ram_va": f"0x{ra_int:08X}" if isinstance(ra_int, int) else str(ra_str), "sym": nm})
                if isinstance(ra_int, int) and ra_int in signals_by_va and sym not in signals_by_va[ra_int]["driven_by_tables"]:
                    signals_by_va[ra_int]["driven_by_tables"].append(sym)

        bench_deltas = []
        br = bench_results.get(hdr_key) or bench_results.get(z_key)
        if isinstance(br, dict):
            for mode_k in ("mode_a_live_osek", "mode_b_synthetic", "mode_b_engine_run"):
                mb = br.get(mode_k)
                if isinstance(mb, dict):
                    for d in mb.get("deltas", [])[:8]:
                        ra_str = d.get("addr")
                        ra_int = int(ra_str, 16) if isinstance(ra_str, str) else ra_str
                        nm = d.get("name") or (signals_by_va[ra_int]["sym"] if isinstance(ra_int, int) and ra_int in signals_by_va else None)
                        item = {"ram_va": f"0x{ra_int:08X}" if isinstance(ra_int, int) else str(ra_str), "sym": nm, "mode": mode_k}
                        if item not in bench_deltas:
                            bench_deltas.append(item)
                        if isinstance(ra_int, int) and ra_int in signals_by_va and sym not in signals_by_va[ra_int]["driven_by_tables"]:
                            signals_by_va[ra_int]["driven_by_tables"].append(sym)

        # DTCs associated with this table
        dtcs_raw = table_dtcs.get(hdr_key) or table_dtcs.get(z_key) or []
        dtcs = []
        if isinstance(dtcs_raw, list):
            for x in dtcs_raw[:6]:
                if isinstance(x, dict):
                    dtcs.append({"code": x.get("dtc") or x.get("code"), "desc": x.get("desc", ""), "rel": x.get("relation", "")})
                else:
                    dtcs.append({"code": str(x)})
        elif isinstance(dtcs_raw, dict):
            for rel_k in ("setters", "readers"):
                for x in dtcs_raw.get(rel_k, [])[:4]:
                    if isinstance(x, dict):
                        dtcs.append({"code": x.get("dtc") or x.get("code"), "desc": x.get("desc", ""), "rel": rel_k})

        # L2 runtime checksum & EGAS Level-2 monitoring checks
        l2_protected = overlaps_ranges(z_va, t["z_nbytes"], cal_l2_ranges) or overlaps_ranges(hdr_va, 4, cal_l2_ranges)
        callers = df.get("callers", [])
        mon_level2 = (
            sym.endswith(("_mon", "_mon2"))
            or (bool(callers) and all(overlaps_ranges(c, 4, mon_ranges) for c in callers))
        )

        # OVC 512B pages needed to live-edit Z data
        pages = ovc_pages_512b(z_va, t["z_nbytes"])
        risk, step_hint = CATEGORY_SAFETY.get(t["category"], ("medium", "±3% small step; verify downstream RAM"))
        if l2_protected:
            risk = "forbidden_l2"
            step_hint = "FORBIDDEN for live OVC/poke: overlaps runtime Level-2 checksum window!"
        elif mon_level2:
            risk = "high_egas_mon"
            step_hint = "EGAS Level-2 monitoring map: only adjust alongside main torque path to avoid torque-plausibility limp."

        math_ops = df.get("math_ops", [])
        math_role = infer_math_role(sym, t["desc"], t["z_units"], math_ops)

        is_tier1 = (
            t["category"] in TIER1_CATEGORIES
            or bool(variant_diffs)
            or bool(bench_deltas)
            or sym in wake_results
        )

        rec: dict[str, Any] = {
            "symbol": sym,
            "title": t["title"],
            "category": t["category"],
            "tuning_tier": "tier1_core" if is_tier1 else "tier2_extended",
            "kind": df.get("kind", "extra_table"),
            "header_va": f"0x{hdr_va:08X}",
            "z_va": f"0x{z_va:08X}",
            "z_uncached_va": f"0x{z_va + UNCACHED_DELTA:08X}",
            "rows": t["rows"],
            "cols": t["cols"],
            "memory_order": "row_major",
            "z_bits": t["z_bits"],
            "z_signed": t["z_signed"],
            "z_float": t["z_float"],
            "z_nbytes": t["z_nbytes"],
            "z_eq": t["z_eq"],
            "z_units": t["z_units"],
            "z_dec": t["z_dec"],
            "z_stock_stats": z_stats,
            "row_axis": row_ax_out,
            "col_axis": col_ax_out,
            "math_role": math_role,
            "math_ops": math_ops,
            "static_output_ram": static_out_rams,
            "emu_causal_ram": emu_deltas,
            "bench_causal_ram": bench_deltas,
            "ptcan_effects": emu_ptcan.get(hdr_key) or emu_ptcan.get(z_key) or [],
            "gating_ram": gating_ram_list[:12],
            "gating_cal": gating_cal_list[:12],
            "coupled_tables": co_called[:16],
            "dtcs": dtcs,
            "callers": [f"0x{c:08X}" for c in callers[:8]],
            "func_starts": [f"0x{fs:08X}" for fs in df.get("func_starts", [])[:4]],
            "variant_diffs": variant_diffs,
            "ovc_pages_512b": pages,
            "ovc_slots_needed": len(pages),
            "l2_protected": l2_protected,
            "mon_level2": mon_level2,
            "edit_risk": risk,
            "safe_live_step": step_hint,
        }
        all_tables.append(rec)
        tables_by_sym[sym] = rec
        if is_tier1:
            tuning_tables.append(rec)

    # 6. Assemble Key Tuning Scalars (Tier-1 categories + variant_diffs + curated DISA/Vmax/PowerClass)
    tuning_scalars: list[dict[str, Any]] = []
    scalars_by_sym: dict[str, dict[str, Any]] = {}
    for s in xdf_scalars:
        ms = matched_scalar_by_va.get(s["flash_va"], {})
        vdiffs = list(ms.get("variant_diffs") or [])
        is_key = (s["category"] in TIER1_CATEGORIES) or bool(vdiffs)
        val_arr = read_physical_array(rom, s["flash_va"], 1, s["bits"], s["signed"], s["eq"], s["dec"], s["is_float"])
        stock_val = val_arr[0] if val_arr else None
        l2_prot = overlaps_ranges(s["flash_va"], s["nbytes"], cal_l2_ranges)
        rec_s = {
            "symbol": s["symbol"],
            "title": s["title"],
            "category": s["category"],
            "flash_va": f"0x{s['flash_va']:08X}",
            "uncached_va": f"0x{s['flash_va'] + UNCACHED_DELTA:08X}",
            "bits": s["bits"],
            "signed": s["signed"],
            "is_float": s["is_float"],
            "nbytes": s["nbytes"],
            "eq": s["eq"],
            "units": s["units"],
            "dec": s["dec"],
            "stock_value": stock_val,
            "variant_diffs": vdiffs,
            "ovc_pages_512b": ovc_pages_512b(s["flash_va"], s["nbytes"]),
            "l2_protected": l2_prot,
            "edit_risk": "forbidden_l2" if l2_prot else "low",
        }
        scalars_by_sym[s["symbol"]] = rec_s
        if is_key:
            tuning_scalars.append(rec_s)

    # 7. Write Outputs
    out_dir.mkdir(parents=True, exist_ok=True)

    # Sort signals deterministically by RAM VA
    signals_out = {
        f"0x{va:08X}": signals_by_va[va]
        for va in sorted(signals_by_va)
    }

    role_counts = Counter(s["role"] for s in signals_out.values())
    tier1_with_axis_ram = sum(
        1 for t in tuning_tables
        if (t["row_axis"] and t["row_axis"]["ram"]) or (t["col_axis"] and t["col_axis"]["ram"])
    )
    all_with_axis_ram = sum(
        1 for t in all_tables
        if (t["row_axis"] and t["row_axis"]["ram"]) or (t["col_axis"] and t["col_axis"]["ram"])
    )
    all_with_out_ram = sum(
        1 for t in all_tables
        if t["static_output_ram"] or t["emu_causal_ram"] or t["bench_causal_ram"]
    )
    l2_tables_count = sum(1 for t in all_tables if t["l2_protected"])
    l2_scalars_count = sum(1 for s in tuning_scalars if s["l2_protected"])

    manifest = {
        "schema_version": "1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": profile,
        "program_id": prof_cfg["program_id"],
        "cal_default": prof_cfg["cal_default"],
        "inputs": {k: (str(v.relative_to(ROOT)) if v else None) for k, v in files.items()},
        "hardware_constraints": {
            "cpu": "Infineon TriCore TC1796",
            "live_service_sid": "0xBA",
            "ovram_base": f"0x{prof_cfg['ovram_base']:08X}",
            "ovc_slots": prof_cfg["ovc_slots"],
            "ovc_slot_size_bytes": prof_cfg["ovc_slot_size"],
            "cal_l2_forbidden_ranges": [
                {"start": f"0x{a:08X}", "end": f"0x{b:08X}", "uncached_start": f"0x{a+UNCACHED_DELTA:08X}", "uncached_end": f"0x{b+UNCACHED_DELTA:08X}"}
                for a, b in cal_l2_ranges
            ],
            "mon_code_ranges": [{"start": f"0x{a:08X}", "end": f"0x{b:08X}"} for a, b in mon_ranges],
        },
        "stats": {
            "total_signals": len(signals_out),
            "signals_by_role": dict(role_counts),
            "inferred_axis_signals": inferred_axis_count,
            "kwp_verified_signals": sum(1 for s in signals_out.values() if s["kwp_verified"]),
            "total_named_tables": len(all_tables),
            "tier1_tuning_tables": len(tuning_tables),
            "tier1_tables_with_axis_ram": tier1_with_axis_ram,
            "all_tables_with_axis_ram": all_with_axis_ram,
            "all_tables_with_output_ram": all_with_out_ram,
            "l2_protected_tables": l2_tables_count,
            "tuning_scalars": len(tuning_scalars),
            "l2_protected_scalars": l2_scalars_count,
            "elapsed_sec": round(time.time() - t_start, 2),
        },
    }

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    (out_dir / "signals.json").write_text(json.dumps(signals_out, indent=2))
    (out_dir / "tuning_tables.json").write_text(json.dumps(tuning_tables, indent=2))
    (out_dir / "all_tables.json").write_text(json.dumps(all_tables, indent=2))
    (out_dir / "tuning_scalars.json").write_text(json.dumps(tuning_scalars, indent=2))

    md_text = build_control_loops_md(profile, prof_cfg, signals_out, tables_by_sym, scalars_by_sym)
    (out_dir / "control_loops.md").write_text(md_text)

    print(f"[done] Wrote Tuning Control Pack to {out_dir} in {manifest['stats']['elapsed_sec']}s:")
    for fn in ("manifest.json", "signals.json", "tuning_tables.json", "all_tables.json", "tuning_scalars.json", "control_loops.md"):
        sz = (out_dir / fn).stat().st_size
        print(f"  {fn:22s} {sz/1024:7.1f} KB")
    print(
        f"  Signals: {len(signals_out)} ({manifest['stats']['kwp_verified_signals']} KWP-verified, "
        f"{inferred_axis_count} inferred-axis, {role_counts.get('dtc_status',0)+role_counts.get('dtc_flag',0)} DTC)"
    )
    print(
        f"  Tables : {len(all_tables)} named ({len(tuning_tables)} Tier-1; "
        f"{all_with_axis_ram}/{len(all_tables)} with axis RAM, "
        f"{all_with_out_ram}/{len(all_tables)} with output/causal RAM, "
        f"{l2_tables_count} L2-protected)"
    )
    print(f"  Scalars: {len(tuning_scalars)} Tier-1/variant-diff ({l2_scalars_count} L2-protected)")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Build MSV80 AI Tuning Control Pack")
    ap.add_argument("--profile", default="9QKML00S", help="MSV80 firmware profile (default: 9QKML00S)")
    ap.add_argument("--out-dir", type=Path, default=None, help="Output directory (default: live_tune/tuning_pack/<profile>)")
    args = ap.parse_args()
    out_dir = args.out_dir or (DEFAULT_OUT_ROOT / args.profile)
    build_pack(args.profile, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
