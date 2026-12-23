# TC1796 / MSV80 / MSD80 / MSD81 Reverse Engineering & ASW Modification Guide

Objective, hardware- and disassembly-verified facts for engineers and AI agents reverse engineering or modifying BMW Siemens/Continental **MSV80, MSV80.1, MSD80, and MSD81** (Infineon TriCore **SAK-TC1796**) firmware (with MSV70 MPC563 notes at the end).

> **Disclaimer:** All memory maps, addresses, checksum ranges, and register notes below are reverse-engineered from specific SP-Daten software revisions and are provided **"AS IS"** with **no guarantee of accuracy or completeness** across all firmware builds. Always verify addresses against your own target binary in Ghidra/disassembly and test in Unicorn before flashing hardware.

---

## 1. TC1796 Memory Map (MSV80 / MSV80.1 / MSD80 / MSD81)

| Region | Address Range | Size | Notes |
|---|---|---:|---|
| **PFLASH (Cached)** | `0x80000000`–`0x801FFFFF` | 2 MB | Executable code & flash headers |
| ↳ SBOOT | `0x80000000`–`0x8000BFFF` | 48 KB | Factory startup bootloader (not in SP-Daten; contains VIN/serial/OTP/ISN at `0x700..0x1923`) |
| ↳ Installed CBOOT | `0x8000C000`–`0x8001FFFF` | 80 KB | Customer bootloader (`0x8001FE00` meta magic) |
| ↳ ASW Low (Block 5) | `0x80020000`–`0x8003FFFF` | 128 KB | Program low segment |
| ↳ Calibration (Block 9) | `0x80040000`–`0x8007FFFF` | 256 KB | `.0da` calibration (during Stage 1 flash, temporarily holds staged CBOOT `0x80040000..0x80053DFF`) |
| ↳ ASW Main (Blocks 6–8) | `0x80080000`–`0x801FFFFF` | 1.5 MB | Main application software, KWP2000 tables, RSA table (`0x801FFC00`) |
| **PFLASH (Uncached Mirror)** | `0xA0000000`–`0xA01FFFFF` | 2 MB | Data reads to calibration (`0xA0040000..0xA007FFFF`) use this mirror |
| **DFLASH** | `0x8FE00000` / `0xAFE00000` | 128 KB | Data flash / adaptation storage |
| **DMU SRAM** | `0xC0000000`–`0xC000FFFF` | 64 KB | On-chip SRAM; also backing store for TC1796 DMU Hardware Overlay (`OVC`) |
| **Stand-By RAM (SBRAM)** | `0xC03FC000`–`0xC03FFFFF` | 16 KB | SBOOT/CBOOT/ASW handoff (`0xC03FC100`, `0xC03FCB80`, `0xC03FCC78`) & KWP2000 context (`0xC03FC300`) |
| **DSPR** | `0xD0000000`–`0xD000DFFF` | 56 KB | Data Scratchpad RAM (primary ASW RAM, OSEK stack, core engine variables) |
| **PSPR** | `0xD4000000`–`0xD400BFFF` | 48 KB | Executable Program Scratchpad RAM (interrupt/trap vectors `BTV`, flash kernel, live RAM stubs) |
| **PCP PRAM / CMEM** | `0xF0050000`–`0xF006FFFF` | 128 KB | Peripheral Control Processor memory |
| **Peripheral SFRs** | `0xF0000000`–`0xF03FFFFF` | 4 MB | `SCU/WDT/PLL`, `STM`, `GPIO`, `ADC`, `MultiCAN` |
| **DMU Overlay Registers** | `0xF8010100`–`0xF80101FF` | 256 B | `DMU_ID` (`0xF8010108`), 16 slots `DMU_RABRx/OTARx/OMASKx` (`0xF8010120 + x*0x0C`) |

### Critical TC1796 Hardware Quirks
1. **PSPR (`0xD400xxxx`) requires 32-bit `st.w` writes:** The TC1796 PMI silently ignores byte stores (`st.b`) to PSPR! Always write executable RAM stubs with aligned 32-bit words (`POKE32` / `st.w`) followed by `dsync` + `isync`.
2. **Supervisor Mode (`PSW.IO = 2`):** MSV80/MSD80/MSD81 ASW runs continuously in Supervisor Mode. `DMU_RABRx`/`OTARx`/`OMASKx` registers are writable directly with 32-bit stores — **no ENDINIT unlock** is required.
3. **Global Base Registers:** Across ASW (`0x80080000..0x801FFFFF`), **`A0 = 0xD0008000`** (small-data RAM anchor) and **`A1 = 0xA0048000`** (calibration anchor). Setting both in Ghidra (`tools/ghidra_import_tc1796.py`) resolves thousands of `[a0]+off16` and `[a1]+off16` xrefs automatically.
4. **BMW `.0pa`/`.0da` Intel-HEX Record Type `0x10`:** BMW's Intel-HEX exporter emits non-standard record type `0x10` for the final 16 bytes of every 64 KB segment (`:10FFF010...`). Standard parsers silently drop these bytes (corrupting the RSA table and calibration tails). Always treat `rt == 0x10` identically to `rt == 0x00` data records.

---

## 2. Integrity & Protection Layers

### Layer 1 — CBOOT CRC-32/MPEG-2 (Checked on Flash & Boot)
- Polynomial: `0x04C11DB7`, MSB-first, no reflection, no final XOR.
- Descriptor header layout (little-endian on TC1796):
  - `+0x00`: `u32 init_seed` (`0x00000000` for CBOOT/ASW, `0xFFFFFFFF` for `CAL_0`)
  - `+0x04`: `u32 stored_crc` (also reported as OBD Mode 9 CVN for `CAL_0`)
  - `+0x08`: `u32 n_ranges`
  - `+0x0C + 8*i`: `(u32 start_va, u32 end_va)` inclusive ranges
- Header locations:
  - Installed CBOOT: `0x8000C300` (inside staged CBOOT at `+0x300`)
  - Staged CBOOT: `0x80040340` (inside staged CBOOT at `+0x340` — **update `+0x304` BEFORE `+0x344`** because `+0x304` sits inside the staged CRC range!)
  - ASW: `0x80080300`
  - Calibration (`CAL_0`): `0xA0040300`

### Layer 2 — ASW Runtime Level-2 64-Bit Additive Checksum (Checked Continuously at Runtime!)
- **Calibration L2:** Range `[start_va, end_va)` is stored as two `u32` pointers at `CAL + 0x418` (`0xA0040418..0xA004041F`).
  - Formula: `acc = (0x0123456789ABCDEF + sum(u32_le[start : end])) & 0xFFFFFFFFFFFFFFFF`
  - Stored as `(hi32, lo32)` at a SWID-specific offset inside calibration (`xdf/msv80_crc.py` contains verified offsets for all 36 SP-Daten SWIDs).
  - **Update order is mandatory:** Fix L2 **first**, then `CAL_0` CRC-32/MPEG-2 **second** (because the L2 stored words sit inside the `CAL_0` CRC range).
  - **Never live-edit (OVC-map or poke) bytes inside the L2 range** without also updating the stored 64-bit sum, or ASW triggers an immediate Level-2 safety reset!
- **ASW Code L2:** ASW also runs runtime checksums over specific monitoring code blocks (e.g., on `9QKML00S`: `0x800808E8..8C`, `0x800902C8..0x8009C4F4`, `0x8008D4D0..D4`; on `9QKMI20S`: `0x800808E8..8C`, `0x8008FBEC..0x8009CB78`, `0x8008A87C..80`). Place all custom ASW patches in blank PFLASH *outside* those ranges!

### Layer 3 — CBOOT RSA-1024 & Metadata Windows
- RSA table at `0x801FFC00`: `u32 count` (`5` stock, `4` in our Stage-1 redirect), `start/end` pairs at `+0x04`, fixed lengths at `+0x2C`, 128-byte signature at `0x801FFC44` (`e = 3`).
- **CBOOT-protected metadata windows:** `0x8007FD00..0x8007FFFF` (cal verification magic `0x48249042` at `0x8007FD00`, meta at `0x8007FE00`) and `0x801FFD00..0x801FFFFF` (SW verification magic `0x42902448` at `0x801FFD00`, meta at `0x801FFE00`). During UDS `34/36/37`, stop transfers at `0x3FD00` (block 9) and `0x17FD00` (blocks 6–8) so these windows remain virgin erased (`0x00`) for CBOOT to write during `31 09`.

---

## 3. Dual Calibration Architecture (MSV80 / MSD80 / MSD81)

Inside the 256 KB calibration block (`0x80040000`–`0x8007FFFF`):
1. **Siemens Base Layer (`c_*`, `lc_*`, `id_*`, `ip_*`, `ax_*`, `fmy_*`):** Separate shared breakpoint axes (`[count, ax...]`) and raw Z-data, row-major (`a5` = row/Y axis, `a6` = col/X axis).
   - *ABI Split on MSV80:* `9QKML00S` uses reentrant stack-slot Siemens helpers (`a5 = &stack_slot`); all earlier MSV80 builds (`9QKMD00S..9QKMK80S`) and MSD80/MSD81 use global-RAM-slot `[a0]+off` helpers.
2. **BMW BMSNF Application Layer (`K_*`, `KL_*`, `KF_*`, `S_*`, `CW_*`):** Self-describing inline-header 2D maps (`[nx, ny, Y[nx], X[ny], Z[nx*ny]]`) and 1D curves (`[n, pad, X[n], Y[n]]`), row-major (`nx` = rows/Y, `ny` = cols/X).
   - *Era 1 vs. Era 2 Reorder:* Between MSV80 Era 1 (`D00S..J00S`) and Era 2 (`K80S`, `L00S`), BMW reordered BMSNF linker sections by tens of KB — never port addresses by fixed offset across eras!

---

## 4. Safe ASW Patching Pattern (How `SID 0xBA` Works)

See [live_tune/build_live_tune_asw.py](../live_tune/build_live_tune_asw.py) and [live_tune/tricore_asm.py](../live_tune/tricore_asm.py) for the complete working template:
1. **Find blank ASW PFLASH cave** (filled with `0x00` / `0xFF`, outside ASW Level-2 ranges — e.g. `0x801D5000+` on `9QKML00S`, `0x801FF000+` on `4DCI8A0S`, `0x801FC000+` on `4CCIJE0S`, `0x801F9000+` on `4CCIMC0S`).
2. **Check KWP2000 table ROM vs. Copytable:**
   - **MSV80 (`9QKMI20S`, `9QKML00S`):** KWP2000 descriptor & table are read directly from PFLASH ROM.
   - **MSD80 (`4DCI8A0S`) & MSD81 (`4CCIJE0S`, `4CCIMC0S`):** Startup copytable copies the KWP2000 descriptor and service table from PFLASH ROM into DMU SRAM (`0xC000xxxx`) at boot — patch the ROM copytable source entry so the relocated table pointer is installed automatically on every boot.
3. **Free RAM pools (verified via linker copytable & BSS bounds):**
   - MSV80 / MSV80.1 (`9QKMI20S`/`9RKMI20S`/`9QKML00S`/`9RKML00S`): DMU SRAM `0xC000C000..0xC000DFFF` (16 × 512 B OVC) + `0xC000E000..0xC000FFFF` (8 KB scratch) + PSPR `0xD4002000..0xD400BFFF` (40 KB executable; `0xD4000000..0xD4001FFF` holds live `BIV`/`BTV`/ISRs).
   - MSD80 / MSD81 (`4DCI8A0S`/`4CCIJE0S`/`4CCIMC0S`): DMU SRAM `0xC000EE00..0xC000EFFF` (512 B scratch) + `0xC000F000..0xC000FFFF` (8 × 512 B OVC) + PSPR `0xD4002000..0xD400BFFF` (40 KB executable).
4. **Continuous Cyclic `CAL_0` Background CRC-32 (`*(u32*)0x8000C10C`):** ASW re-runs CBOOT's background CRC-32 over `0x0F` (`SBOOT | CBOOT | ASW | CAL_0`, hashing `0xA0040300..0xA007E2FF`) every ~10 s. Any ASW patch that enables runtime `DMU_OTAR` calibration overlays on production SBOOTs (`*(u8*)0x80001DB0 != 0`) must exempt `CAL_0` (`0x08`) while `DMU_RABRx.OVEN == 1` (and re-queue `CAL_0` via `cmd 5/6` on unmap), as `build_live_tune_asw.py` v1.2 does.
5. **Always preserve patched staged CBOOT in Block 9** whenever flashing a modified ASW (Stage 1), recalculate ASW CRC-32 (`0x80080304`), and validate in Unicorn (`live_tune/validate_live_tune.py` / `emu/tc1796_emu.py`) before touching hardware.

---

## 5. MSV70 (MPC563 PowerPC Big-Endian) Quick Reference

- **Memory Map:** External NOR Flash (`0x00000000`–`0x001FFFFF`, 2 MB: SBOOT `0x000000..0x01FFFF`, installed CBOOT `0x020000..0x03FFFF`, staged CBOOT `0x060000..0x07FFFF`, ASW ext `0x080000..0x17FFFF`), Internal Flash ASW (`0x00400000`–`0x0047FFFF`, 512 KB), SRAM (`0x007F0000`–`0x007FFFFF`, 64 KB), Calibration Flash (`0x00840000`–`0x0085FFFF`, 128 KB).
- **CRC-32/MPEG-2 (Big-Endian headers):** Installed CBOOT `0x00020040`, Staged CBOOT `0x00060010`, ASW `0x00080100`, Calibration `0x008400A0` (all supported by `xdf/dme_crc.py`).
- **OTP Polarity:** NOR flash convention — `0x00` = production OTP (`0x00004339` / `0x00004502`), `0xFF` = blank/dev OTP (opposite of TC1796 where `0xFF` = production OTP).
- **Dev-Mode Patch (`9PP92L10`):** `0x000300D4` (`31 09 02`) and `0x0003057C` (`31 09 04`): `89 8c 43 39` (`lbz r12, 0x4339(r12)`) → `39 80 00 ff` (`li r12, 0xff`).
