#!/usr/bin/env python3
"""
Surgical US 328i -> 330i 3-Stage Intake Manifold (DISA) Patcher for BMW MSV80 (9QKML00S).

Ports ONLY the verified 3-stage intake manifold hardware/diagnostics, 3-stage air-charge
neural network (RFVISTNN / PIRGNN), and 330i power calibration maps from factory BMW
330i 3-stage (S8614123.0da / ZB 8614124) onto any 9QKML00S US 328i base calibration
(e.g. S8614163.0da / S8614161.0da / S8614165.0da, or a car's 256 KB / 2 MB read).

Explicitly PRESERVES from your US 328i base:
  - Power Class (0x4267A c_state_pow_clas_veh = 1) so CAS does NOT throw 2FA4 / limp mode
  - US LEV2 DMTL / EVAP / O2 / catalyst-heating / OBD readiness & DTC masks (0x53098..0x54xxx)
  - EfficientDynamics / IBS / Alternator characteristic maps (0x5DBAC..0x5E9F6, 0x5FBF4..0x5FD40)
  - Transmission (AT vs MT) and chassis/xDrive maps

Usage:
  python3 xdf/patch_328i_to_330i_3stage.py \
      --base workspace/daten/MSV80/cal_0da/S8614163.0da \
      --donor workspace/daten/MSV80/cal_0da/S8614123.0da \
      --out-cal workspace/build/msv80_328i_3stage_cal256k.bin \
      --out-full workspace/build/msv80_328i_3stage_full2mb.bin
"""

import argparse
import os
import struct
import sys

from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "dev_mode_enable"))
from workspace_paths import daten_path

DEFAULT_OPA = str(daten_path("MSV80", "program_0pa", "7639564A.0pa"))
DEFAULT_BASE = str(daten_path("MSV80", "cal_0da", "S8614163.0da"))
DEFAULT_DONOR = str(daten_path("MSV80", "cal_0da", "S8614123.0da"))

# Each entry: (2MB_flash_offset, length_bytes, symbol_name, notes)
# Note: For BMW inline-header tables (KF_*/KL_*), the range starts at the table header
# so inline X/Y axis breakpoints are ALWAYS copied atomically with Z data!

BUCKET_1_DISA_AND_AIR_MODEL = [
    # Siemens DISA actuator diagnostics & fallback truth tables
    (0x423C4, 1, "c_abc_inc_vim_1_el",     "DISA1 electrical diag debounce (0 -> 20)"),
    (0x423C5, 1, "c_abc_inc_vim_2_el",     "DISA2 electrical diag debounce (0 -> 20)"),
    (0x423C7, 1, "c_abc_inc_vimpwm_1_fb",  "DISA1 PWM feedback diag debounce (0 -> 5)"),
    (0x423C8, 1, "c_abc_inc_vimpwm_2_fb",  "DISA2 PWM feedback diag debounce (0 -> 5)"),
    (0x414B8, 8, "ip_vim_1_sp",            "Siemens DISA1 fallback truth table (4x2 u8)"),
    (0x414C0, 8, "ip_vim_2_sp",            "Siemens DISA2 fallback truth table (4x2 u8)"),
    (0x5C96B, 1, "S_DISAD_APP",            "DISA plausibility diag override (1 -> 0)"),
    # BMW 3-stage intake air-charge & residual-gas neural networks (RFVISTNN + PIRGNN)
    (0x5B2B0, 960, "RFVISTNN_WEIGHTS",     "3-stage air-charge NN weights (6x40 float32)"),
    (0x5B694, 960, "PIRGNN_WEIGHTS",       "3-stage residual-gas NN weights (6x40 float32)"),
    (0x5BB96, 2, "K_NKW_DISA1",            "NN Stage 1->2 RPM threshold (4500 -> 3270 RPM)"),
    (0x5BB98, 2, "K_NKW_DISA2",            "NN Stage 2->3 RPM threshold (32767 -> 4470 RPM)"),
    (0x5BBA4, 8, "K_RFVISTWOUT_BIAS_1_2",  "RFVISTNN Stage 1 & 2 output biases (2x float32)"),
    (0x5BBB0, 8, "K_PIRGWOUT_BIAS_1_2",    "PIRGNN Stage 1 & 2 output biases (2x float32)"),
    (0x5BBC3, 1, "S_EISYEV_DISAISTON",     "Enable live 3-stage Disa_ist in air-charge NN (0 -> 1)"),
    (0x5BBC6, 1, "K_RFVISTNN_ANZ",         "RFVISTNN active neuron count (20 -> 18)"),
    (0x5BBCC, 34, "KL_MODAB_OFF",          "Air-mass model switchover curve (inline header+axis+Z)"),
    (0x595A4, 98, "KF_ZKRFSOLF",           "Target air-charge filter time constant (inline header+axes+Z)"),
]

BUCKET_2_330I_POWER = [
    # Full-load air-charge / torque ceiling & monitoring
    (0x60B90, 74, "KL_LAMX_1",             "Full-load max relative air charge 1 (91% -> 103.8%, inline)"),
    (0x60BDC, 74, "KL_LAMX_2",             "Full-load max relative air charge 2 (inline)"),
    (0x60C28, 74, "KL_LAMX_FV_1",          "Full-load max relative air charge FV 1 (inline)"),
    (0x60C74, 74, "KL_LAMX_FV_2",          "Full-load max relative air charge FV 2 (inline)"),
    (0x60694, 578, "KF_MDIOP_1",           "Optimal indicated engine torque map 1 (inline)"),
    (0x608D8, 578, "KF_MDIOP_2",           "Optimal indicated engine torque map 2 (inline)"),
    (0x438E4, 48, "ip_tqi_ref_mon",        "Monitoring reference indicated torque (6x8 u16)"),
    (0x61610, 62, "KF_LORESP",             "Load-response map (inline)"),
    # Valvetronic (VVT) intake valve lift
    (0x66E0C, 66, "KL_HUBEVL",             "WOT intake valve lift (removes 4200-5500 RPM dip -> 9.70mm, inline)"),
    (0x66E50, 882, "KF_HUBE",              "Part-load intake valve lift map (inline)"),
    (0x671C4, 308, "KF_HUBELL",            "Idle intake valve lift map (inline)"),
    (0x673C4, 26, "KL_FHUB_ST",            "Startup valve lift factor curve (inline)"),
    (0x67ABC, 62, "KF_FHUB_NST",           "Post-start valve lift blending map (inline)"),
    # VANOS intake & exhaust cam phasing (tuned for 3-stage manifold Helmholtz resonance)
    (0x64970, 50, "KL_WASVL",              "WOT exhaust cam spread (inline)"),
    (0x649A4, 50, "KL_WASVLT",             "WOT exhaust cam spread - throttled (inline)"),
    (0x64B58, 50, "KL_WESVL",              "WOT intake cam spread (inline)"),
    (0x64B8C, 50, "KL_WESVLT",             "WOT intake cam spread - throttled (inline)"),
    (0x64C70, 250, "KF_KESOPT",            "Optimal intake cam spread - cold part-throttle (inline)"),
    (0x64D6C, 250, "KF_WESOPT",            "Optimal intake cam spread - warm part-throttle (inline)"),
    (0x65028, 250, "KF_WASOPT",            "Optimal exhaust cam spread - warm part-throttle (inline)"),
    (0x65164, 250, "KF_WESOPU",            "Optimal intake cam spread - warm unthrottled VVT (inline)"),
    (0x65260, 250, "KF_WASOPU",            "Optimal exhaust cam spread - warm unthrottled VVT (inline)"),
    (0x6535C, 250, "KF_KESOPU",            "Optimal intake cam spread - cold unthrottled VVT (inline)"),
    (0x65458, 250, "KF_KASOPU",            "Optimal exhaust cam spread - cold unthrottled VVT (inline)"),
    # Ignition timing (Valvetronic 98 RON / 93 AKI)
    (0x5966C, 394, "KF_ZW_VT98",           "Base VVT ignition timing 98 RON / 93 AKI (inline)"),
    (0x59E8C, 130, "KF_ZW_VT_VL98",        "WOT VVT ignition timing 98 RON / 93 AKI (inline)"),
    # WOT & base Lambda targets (+ exclusive RPM axis for ip_lamb_fl__n!)
    (0x47374, 13, "ax_ip_lamb_fl__n",      "Exclusive 12-pt RPM axis for ip_lamb_fl__n"),
    (0x4D578, 24, "ip_lamb_fl__n",         "Full-load WOT Lambda enrichment curve (12x1 u16)"),
    (0x4CF70, 128, "ip_lamb_bas_1",        "Bank 1 base Lambda target (unthrottled)"),
    (0x4CFF0, 128, "ip_lamb_bas_2",        "Bank 2 base Lambda target (unthrottled)"),
]

BUCKET_3_SUPPORTING = [
    # Ignition timing corrections (warmup, VANOS delta, knock)
    (0x5A090, 78, "KF_DZW_WL_VT",          "Ignition timing delta - warmup VVT (inline)"),
    (0x5A0E0, 78, "KF_DZW_VNS_VT",         "Ignition timing delta - VANOS correction VVT (inline)"),
    (0x5A220, 98, "KF_FZW_WL_VT",          "Ignition timing factor - post-start warmup VVT (inline)"),
    (0x59FF8, 98, "KF_FZW_KR_GD",          "Ignition timing temp correction - knock throttled (inline)"),
    (0x5A180, 78, "KF_DZW_KR_GD",          "Ignition timing delta - knock throttled (inline)"),
    # Wall-film & warmup fueling transients
    (0x49EA4, 48, "ip_crlc_pos_maf_sp_wf_opm_1",  "Positive MAF wall-film correlation"),
    (0x4ECE4, 128, "ip_ti_cor_maf_sp_wf_opm_2",   "MAF wall-film injection correction"),
    (0x4EDE4, 48, "ip_ti_crlc_neg_fast_wf_opm_1", "Fast negative wall-film correlation"),
    (0x4F308, 64, "ip_ti_tco_neg_fast_wf_opm_1",  "Fast negative wall-film factor vs TCO"),
    (0x4F638, 64, "ip_ti_wup_opm_1",              "Warmup injection correction"),
    # Cooling (EWP heat-balance / power management)
    (0x58AE8, 78, "KF_EWPFCOOL",           "Electric water pump heat balance map (inline)"),
    (0x58E80, 98, "KF_KUEHLPIMX",          "Cooling power reduction vs coolant temp (inline)"),
    (0x58FAA, 2,  "K_EWP_MDKMN",           "Torque threshold for fast EWP ramp (1500 -> 1800)"),
]

PROTECTED_OFFSETS = {
    0x4267A: "c_state_pow_clas_veh (Power Class — must match CAS)",
    0x428FD: "lc_veh_pow_var_err_dis (CAS Power Class check disable)",
}


def parse_ihex_cal(path):
    """Parse BMW WinKFP .0da Intel-HEX (including rt == 0x10 block-terminator records) into 256 KB cal buffer."""
    buf = bytearray(b"\xFF" * 0x40000)
    hi = 0
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith(":"):
                continue
            n = int(line[1:3], 16)
            addr = int(line[3:7], 16)
            rt = int(line[7:9], 16)
            if rt == 4:
                hi = int(line[9:13], 16) << 16
            elif rt in (0, 0x10) and n > 0:
                full = hi + addr
                if 0x80040000 <= full < 0x80080000:
                    off = full - 0x80040000
                    data = bytes.fromhex(line[9 : 9 + 2 * n])
                    end = min(off + n, len(buf))
                    buf[off:end] = data[: end - off]
    return buf


def parse_ihex_2mb(opa_path, cal_buf):
    """Assemble full 2 MB TC1796 flash image from .0pa (including rt == 0x10) + 256 KB cal buffer."""
    flash = bytearray(b"\xFF" * 0x200000)
    hi = 0
    with open(opa_path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith(":"):
                continue
            n = int(line[1:3], 16)
            addr = int(line[3:7], 16)
            rt = int(line[7:9], 16)
            if rt == 4:
                hi = int(line[9:13], 16) << 16
            elif rt in (0, 0x10) and n > 0:
                full = hi + addr
                if 0x80000000 <= full < 0x80200000:
                    off = full - 0x80000000
                    data = bytes.fromhex(line[9 : 9 + 2 * n])
                    end = min(off + n, len(flash))
                    flash[off:end] = data[: end - off]
    # Relocate staged CBOOT from 0x040000..0x053DFF -> 0x00C000..0x01FDFF
    flash[0x00C000:0x01FE00] = flash[0x040000:0x053E00]
    # Overlay 256 KB calibration
    flash[0x040000:0x080000] = cal_buf
    return flash


def load_cal_input(path):
    """Load calibration buffer (256 KB) and optional full 2 MB image from .0da, 256 KB .bin, or 2 MB .bin."""
    if path.lower().endswith(".0da"):
        return parse_ihex_cal(path), None
    raw = bytearray(open(path, "rb").read())
    if len(raw) == 0x40000:
        return raw, None
    if len(raw) == 0x200000:
        return bytearray(raw[0x040000:0x080000]), raw
    raise ValueError(f"Unsupported input size {len(raw)} bytes (expected .0da, 256 KB .bin, or 2 MB .bin)")


def apply_patch(base_cal, donor_cal, include_supporting=False, disable_powclass=False, update_crc=False):
    out = bytearray(base_cal)
    patches = [("Bucket 1 (DISA + 3-Stage Air Model)", BUCKET_1_DISA_AND_AIR_MODEL),
               ("Bucket 2 (330i Power / Load / VVT / VANOS / Timing / Fuel)", BUCKET_2_330I_POWER)]
    if include_supporting:
        patches.append(("Bucket 3 (Supporting Ignition / Wall-Film / Cooling)", BUCKET_3_SUPPORTING))

    # Safety check: make sure no patch overlaps another or touches protected offsets
    touched = set()
    total_changed = 0
    report = []
    for grp_name, items in patches:
        grp_changed = 0
        grp_rows = []
        for off2m, length, name, notes in items:
            assert 0x40700 <= off2m and off2m + length <= 0x68000, f"OOB patch {name}"
            for b in range(off2m, off2m + length):
                assert b not in PROTECTED_OFFSETS, f"Patch {name} illegally touches {PROTECTED_OFFSETS[b]}"
                assert b not in touched, f"Overlapping patch at 0x{b:05X} ({name})"
                touched.add(b)
            co = off2m - 0x40000
            src = donor_cal[co : co + length]
            before = base_cal[co : co + length]
            ndiff = sum(1 for a, b in zip(before, src) if a != b)
            out[co : co + length] = src
            grp_changed += ndiff
            total_changed += ndiff
            grp_rows.append((off2m, length, ndiff, name, notes))
        report.append((grp_name, grp_changed, grp_rows))

    if disable_powclass:
        out[0x428FD - 0x40000] = 1
        total_changed += 1

    # Verify Power Class was preserved
    assert out[0x4267A - 0x40000] == base_cal[0x4267A - 0x40000], "Power Class unexpectedly modified!"

    # Optionally update CAL CRC32/CVN if crc module is available
    crc_info = None
    if update_crc:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import msv80_crc
            crc_info = msv80_crc.fix_cal_crcs(out)
        except ImportError:
            crc_info = "msv80_crc.py not yet installed (run checksum tool separately)"

    return out, total_changed, report, crc_info


def main():
    ap = argparse.ArgumentParser(description="Surgical US 328i -> 330i 3-stage intake patcher for MSV80 (9QKML00S)")
    ap.add_argument("--base", default=DEFAULT_BASE, help="Base US 328i .0da, 256 KB cal .bin, or 2 MB full .bin")
    ap.add_argument("--donor", default=DEFAULT_DONOR, help="Donor 330i 3-stage .0da (default: S8614123.0da)")
    ap.add_argument("--opa", default=DEFAULT_OPA, help="Program .0pa for assembling 2 MB output (default: 7639564A.0pa)")
    ap.add_argument("--include-supporting", action="store_true", help="Also port Bucket 3 (supporting ign/wall-film/cooling)")
    ap.add_argument("--disable-powerclass-check", action="store_true", help="Also set lc_veh_pow_var_err_dis (0x428FD) = 1")
    ap.add_argument("--fix-crc", action="store_true", help="Recalculate MSV80 CAL CRC32/CVN header blocks")
    ap.add_argument("--out-cal", help="Output path for patched 256 KB calibration .bin")
    ap.add_argument("--out-full", help="Output path for patched 2 MB full flash .bin")
    args = ap.parse_args()

    base_cal, base_full = load_cal_input(args.base)
    donor_cal, _ = load_cal_input(args.donor)

    # Sanity-check SWID family match (both must be CA9QKML0)
    b_hdr = base_cal[0:16].decode("ascii", errors="replace")
    d_hdr = donor_cal[0:16].decode("ascii", errors="replace")
    print(f"Base  : {args.base} ({b_hdr}, PowClass={base_cal[0x267A]})")
    print(f"Donor : {args.donor} ({d_hdr}, PowClass={donor_cal[0x267A]})")
    if "9QKML0" not in b_hdr or "9QKML0" not in d_hdr:
        print("WARNING: Base or donor header does not look like 9QKML00S — verify addresses before flashing!")

    patched_cal, total_changed, report, crc_info = apply_patch(
        base_cal, donor_cal,
        include_supporting=args.include_supporting,
        disable_powclass=args.disable_powerclass_check,
        update_crc=args.fix_crc,
    )

    for grp_name, grp_changed, rows in report:
        print(f"\n=== {grp_name} ({len(rows)} items, {grp_changed} bytes changed) ===")
        for off2m, length, ndiff, name, notes in rows:
            print(f"  0x{off2m:05X}..0x{off2m+length:05X} ({length:4d}B, {ndiff:4d}B chg)  {name:28s}  {notes}")

    print(f"\nSummary:")
    print(f"  Total bytes modified : {total_changed} / 162,048 active CAL bytes")
    print(f"  Power Class (0x4267A): {patched_cal[0x267A]} (PRESERVED from base US 328i)")
    print(f"  PowClass Dis(0x428FD): {patched_cal[0x28FD]}")
    print(f"  KL_LAMX_1 peak       : {max(struct.unpack_from('<18H', patched_cal, 0x20B90+40))*0.01:.2f}%")
    print(f"  KL_HUBEVL @ 4450 RPM : {struct.unpack_from('<H', patched_cal, 0x26E2E+2*10)[0]*0.001:.2f} mm")
    print(f"  K_NKW_DISA1 / DISA2  : {struct.unpack_from('<HH', patched_cal, 0x1BB96)}")
    print(f"  S_EISYEV_DISAISTON   : {patched_cal[0x1BBC3]}")
    if crc_info is not None:
        print(f"  CRC32 / CVN update   : {crc_info}")

    if args.out_cal:
        with open(args.out_cal, "wb") as f:
            f.write(patched_cal)
        print(f"Wrote 256 KB cal : {args.out_cal}")
    if args.out_full:
        if base_full is not None:
            full = bytearray(base_full)
            full[0x040000:0x080000] = patched_cal
        else:
            full = parse_ihex_2mb(args.opa, patched_cal)
        with open(args.out_full, "wb") as f:
            f.write(full)
        print(f"Wrote 2 MB full  : {args.out_full}")


if __name__ == "__main__":
    main()
