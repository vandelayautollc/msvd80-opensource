# TunerPro XDFs, Multi-DME Checksum Tool & 3-Stage Manifold Patcher (`xdf/`)

> **Reverse-Engineering & Confidence Disclaimer:** All `.xdf` files in this folder are reverse-engineered reference definitions — **not** official BMW, Siemens, or Continental documentation. Read [docs/XDF_DISCLAIMER.md](../docs/XDF_DISCLAIMER.md) before modifying any calibration.

## Contents

1. **20 Validated TunerPro 1.70 `.xdf` Files (`2MB_Full` + `256KB_CalOnly` pairs):**
   - **MSV80 & MSV80.1 (14 files — 100% of terminal SP-Daten layouts):** `9QKML00S`, `9QKMK80S`, `9QKMJ00S`, `9QKMI20S`, `9QKMH53S`, `9QKMG70S`, `9QKMD00S`.
     - **Plain-English Titles & Functional Descriptions:** Every named table and scalar is titled `Plain-English Name [symbol]` (e.g., `Raised Rev Limit, Automatic [id_n_max_h_at]`), organized across 30 subsystem categories, with a plain-English functional description and provenance tags (`Text basis:` when decoded from symbol structure/code context; `Symbol doubtful:` when code-traced inputs disagree with an earlier symbol match).
     - **Code-Traced Axis Signals & Physical Scalings:** Map X/Y axes carry code-traced `"Signal (unit)"` headings (e.g., `"Engine speed (rpm)"`, `"Relative air charge (%)"`) and solved physical conversion formulas verified against factory calibration values and TriCore call-site dataflow.
   - **MSD80 & MSD81 (6 pure-stock files):** `MSD81_IJE0S` (N54), `MSD80_I8A0S` (N54), `MSD80_I960S` (N53).
2. **Universal Multi-DME Checksum Verifier & Fixer (`dme_crc.py` / `msv80_crc.py`):**
   - Verified across **all 5 E-series DME families** (`MSV70`, `MSV80`, `MSV80.1`, `MSD80`, `MSD81`) and **all 36 TC1796 SP-Daten SWID layouts**.
   - Fixes TC1796 ASW runtime **64-bit Level-2 monitoring checksum FIRST**, then **`CAL_0` CRC-32/MPEG-2 SECOND** (plus ASW CRC-32 on 2 MB images), and MSV70 big-endian CRC-32/MPEG-2 on 128 KB `.bin`/`.0da`/`.0pa`.
   ```bash
   python3 xdf/dme_crc.py verify <file.bin | file.0da | file.0pa>
   python3 xdf/dme_crc.py fix    <cal_or_2mb.bin> [--out fixed.bin]
   ```
3. **Surgical US 328i → 330i 3-Stage Intake Manifold Patcher (`patch_328i_to_330i_3stage.py`):**
   - Ports verified 3-stage DISA hardware/diagnostics, `RFVISTNN`/`PIRGNN` neural-network weights, and 330i filling/power maps from your own factory 330i `.0da` (`S8614123.0da`) onto your US 328i `9QKML00S` base calibration while preserving US Power Class (`2FA4`-free), LEV2 emissions/DMTL, and IBS/alternator maps.
   ```bash
   python3 xdf/patch_328i_to_330i_3stage.py \
     --base workspace/daten/MSV80/cal_0da/S8614163.0da \
     --donor workspace/daten/MSV80/cal_0da/S8614123.0da \
     --fix-crc \
     --out-cal workspace/build/msv80_328i_3stage_cal256k.bin \
     --out-full workspace/build/msv80_328i_3stage_full2mb.bin
   ```
