#!/usr/bin/env python3
"""Ghidra TC1796 (MSV80 / MSD80 / MSD81) & MPC563 (MSV70) Setup & Memory-Map Helper.

Dual-mode script:
  1. Run with standard Python 3 to check your Ghidra installation and print the
     exact `analyzeHeadless` import command for a 2 MB TC1796 flash image:
       python3 tools/ghidra_import_tc1796.py --bin workspace/build/msv80_2mb.bin

  2. Run INSIDE Ghidra (via Script Manager or `analyzeHeadless -postScript`) on
     an imported 2 MB TC1796 PFLASH image (`0x80000000..0x801FFFFF`) to:
       - Create the TC1796 uncached PFLASH mirror (`0xA0000000..0xA01FFFFF`)
       - Create DFLASH (`0x8FE00000`), DMU SRAM (`0xC0000000`), Stand-By RAM
         (`0xC03FC000`), DSPR (`0xD0000000`), PSPR (`0xD4000000`), Peripheral
         SFRs (`0xF0000000`), and DMU Overlay (`0xF8010100`) memory blocks
       - Set TriCore global base registers `a0 = 0xD0008000` (small-data RAM)
         and `a1 = 0xA0048000` (calibration base) across ASW (`0x80080000..0x801FFFFF`)
         so Ghidra automatically resolves `[a0]+off16` and `[a1]+off16` xrefs!
       - Optionally import symbol labels from a `live_tune/tuning_pack/<profile>/`
         directory (`signals.json` + `all_tables.json`).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Mode 2: Inside Ghidra (Jython / PyGhidra)
# ---------------------------------------------------------------------------
def _run_inside_ghidra() -> None:
    from ghidra.program.model.address import AddressSet  # type: ignore
    from ghidra.program.model.symbol import SourceType  # type: ignore
    from java.math import BigInteger  # type: ignore

    prog = currentProgram  # type: ignore # noqa: F821
    mem = prog.getMemory()
    addr_space = prog.getAddressFactory().getDefaultAddressSpace()

    def _addr(va: int):
        return addr_space.getAddress(va)

    def _ensure_uninit(name: str, va: int, size: int, r: bool = True, w: bool = True, x: bool = False):
        if mem.getBlock(name) is not None:
            return
        blk = mem.createUninitializedBlock(name, _addr(va), size, False)
        blk.setRead(r)
        blk.setWrite(w)
        blk.setExecute(x)
        print("[ghidra] Created block %-12s @ 0x%08X (0x%X B)" % (name, va, size))

    # 1. Uncached PFLASH mirror (0xA0000000 -> byte-mapped view of 0x80000000)
    if mem.getBlock("PFLASH_UNCACHED") is None:
        blk = mem.createByteMappedBlock("PFLASH_UNCACHED", _addr(0xA0000000), _addr(0x80000000), 0x200000, False)
        blk.setRead(True)
        blk.setWrite(False)
        blk.setExecute(True)
        print("[ghidra] Created byte-mapped PFLASH_UNCACHED @ 0xA0000000 -> 0x80000000")

    # 2. TC1796 RAM / Flash / SFR regions
    _ensure_uninit("DFLASH",   0x8FE00000, 0x00020000, r=True, w=False, x=False)
    _ensure_uninit("DMU_SRAM", 0xC0000000, 0x00010000, r=True, w=True,  x=False)
    _ensure_uninit("SBRAM",    0xC03FC000, 0x00004000, r=True, w=True,  x=False)
    _ensure_uninit("DSPR",     0xD0000000, 0x0000E000, r=True, w=True,  x=False)
    _ensure_uninit("PSPR",     0xD4000000, 0x0000C000, r=True, w=True,  x=True)
    _ensure_uninit("SFR_PER",  0xF0000000, 0x00400000, r=True, w=True,  x=False)
    _ensure_uninit("DMU_OVC",  0xF8010000, 0x00001000, r=True, w=True,  x=False)

    # 3. Set TriCore A0 (0xD0008000) & A1 (0xA0048000) context across ASW
    ctx = prog.getProgramContext()
    a0_reg = ctx.getRegister("a0")
    a1_reg = ctx.getRegister("a1")
    asw_start, asw_end = _addr(0x80080000), _addr(0x801FFFFF)
    if a0_reg is not None:
        ctx.setValue(a0_reg, asw_start, asw_end, BigInteger.valueOf(0xD0008000))
        print("[ghidra] Set a0 = 0xD0008000 across ASW (0x80080000..0x801FFFFF)")
    if a1_reg is not None:
        ctx.setValue(a1_reg, asw_start, asw_end, BigInteger.valueOf(0xA0048000))
        print("[ghidra] Set a1 = 0xA0048000 across ASW (0x80080000..0x801FFFFF)")

    # 4. Optional Tuning Control Pack label import (pass path as script argument)
    script_args = getScriptArgs()  # type: ignore # noqa: F821
    if script_args and len(script_args) >= 1:
        pack_dir = Path(str(script_args[0]))
        st = prog.getSymbolTable()
        added = 0
        for fname, key_va, key_name in (
            ("signals.json", None, "sym"),
            ("all_tables.json", "z_uncached_va", "symbol"),
        ):
            fp = pack_dir / fname
            if not fp.exists():
                continue
            data = json.loads(fp.read_text(encoding="utf-8"))
            items = data.items() if isinstance(data, dict) else [(None, x) for x in data]
            for k, item in items:
                va_str = k if key_va is None else item.get(key_va)
                sym = item.get(key_name)
                if not va_str or not sym:
                    continue
                try:
                    va = int(str(va_str), 0)
                    st.createLabel(_addr(va), str(sym), SourceType.USER_DEFINED)
                    added += 1
                except Exception:
                    pass
        print("[ghidra] Imported %d labels from %s" % (added, pack_dir))


# ---------------------------------------------------------------------------
# Mode 1: Standard Python 3 CLI Helper
# ---------------------------------------------------------------------------
def _run_cli() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="Ghidra TC1796 / MPC563 setup & headless import helper.")
    ap.add_argument("--bin", type=Path, default=None, help="2 MB TC1796 binary to generate an analyzeHeadless command for")
    ap.add_argument("--project-dir", type=Path, default=Path("workspace/ghidra"), help="Ghidra project directory")
    ap.add_argument("--project-name", default="msvd80_re", help="Ghidra project name")
    ap.add_argument("--tuning-pack", type=Path, default=None, help="Optional tuning pack dir (e.g. live_tune/tuning_pack/9QKML00S)")
    args = ap.parse_args()

    ghidra_home = os.environ.get("GHIDRA_INSTALL_DIR")
    headless = None
    if ghidra_home:
        cand = Path(ghidra_home) / "support" / "analyzeHeadless"
        if cand.exists():
            headless = str(cand)
    if headless is None:
        headless = shutil.which("analyzeHeadless") or "/opt/ghidra/support/analyzeHeadless"

    print("Ghidra TC1796 Setup Reference:")
    print(f"  analyzeHeadless : {headless} ({'FOUND' if Path(headless).exists() else 'set GHIDRA_INSTALL_DIR or install Ghidra 11+'})")
    print("  TC1796 Processor: tricore:LE:32:tc179x   (Base Address: 0x80000000)")
    print("  MSV70 Processor : PowerPC:BE:32:default  (ExtFlash: 0x00000000, IntFlash: 0x00400000, CAL: 0x00840000)")
    print("  TC1796 Context  : a0 = 0xD0008000 (small-data RAM), a1 = 0xA0048000 (calibration base)")

    if args.bin:
        pack_arg = f' "{args.tuning_pack}"' if args.tuning_pack else ""
        cmd = (
            f'"{headless}" "{args.project_dir}" "{args.project_name}" '
            f'-import "{args.bin}" '
            f'-processor tricore:LE:32:tc179x '
            f'-loader BinaryLoader -loader-baseAddr 0x80000000 '
            f'-scriptPath "{Path(__file__).resolve().parent}" '
            f'-postScript ghidra_import_tc1796.py{pack_arg}'
        )
        print("\nHeadless import command:")
        print(f"  {cmd}")
    return 0


if __name__ == "__main__":
    if "currentProgram" in globals():
        _run_inside_ghidra()
    else:
        raise SystemExit(_run_cli())
