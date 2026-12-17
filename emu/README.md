# TC1796 Emulator (`emu/`)

Unicorn + Capstone Infineon TriCore **SAK-TC1796** emulator for BMW **MSV80, MSV80.1, MSD80, and MSD81** DMEs, supporting:
- **Full cold boot from hardware reset (`0x80000000`: SBOOT → CBOOT → ASW)** when you supply your own target DME's 48 KB SBOOT dump (`workspace/sboot/` via `tools/dump_sboot.py`).
- **Standalone CBOOT (`--boot cboot`) and ASW (`--boot asw`) boot** even without SBOOT.
- **Built-in Unicorn 2.1.4 TriCore `LD.H` bug workaround** (`_install_short_ldh_workaround`): patches 16-bit `LD.H D15, [A[b]]#(2*n)` unscaled nibble displacement across SBOOT+CBOOT so real CBOOT RSA-1024/MD5 runs identically to hardware.
- **Stateful peripheral models:** PFLASH erase/page-program command interface, `WDT/ENDINIT`, `PLL`, `STM` 56-bit timer + `SRPN=3` OSEK 1 ms IRQ, `ADC0/ADC1`, `MultiCAN` (128 Message Objects + ISO-TP KWP2000 `0x6F1` → `0x612`), and `DMU` Hardware Overlay (`OVC`).

## Quick Usage

```bash
# 1. Assemble a 2 MB flash image from your local SP-Daten (.0pa + .0da)
python3 emu/assemble_flash.py \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --oda workspace/daten/MSV80/cal_0da/S8614163.0da \
  --out workspace/build/msv80_9QKML00S_2mb.bin

# 2. Boot into the OSEK OS main loop (use --boot sboot if workspace/sboot/msv80_sboot_48k.bin exists)
python3 emu/tc1796_emu.py workspace/build/msv80_9QKML00S_2mb.bin --boot asw --max-insns 5000000 --dump-can-mos

# 3. Boot CBOOT and talk live KWP2000 over emulated MultiCAN (0x6F1 -> 0x612)
python3 emu/tc1796_emu.py workspace/build/msv80_9QKML00S_2mb.bin --boot cboot --max-insns 500000 \
  --kwp "10 81" --kwp "1A 80" --kwp "1A 86" --kwp "1A 9A" --kwp "3E 00"
```

*(For MSV70 MPC563 PowerPC emulation, see `dev_mode_enable/validate_msv70_emulator.py`.)*
