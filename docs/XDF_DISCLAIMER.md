# Reverse-Engineered XDF & Tuning Control Pack Disclaimer

## Important Notice on Accuracy & Confidence

> **Disclaimer:** All XDF definitions, RAM signal dictionaries, and Tuning Control Packs are provided **"AS IS"** with **no warranty and no guarantee of accuracy, completeness, or engine safety**. They are reverse-engineered research artifacts — **not** official BMW, Siemens, or Continental documentation. Use strictly at your own risk.

All TunerPro `.xdf` files in [`xdf/`](../xdf/) and all Tuning Control Packs in [`live_tune/tuning_pack/`](../live_tune/tuning_pack/) (`signals.json`, `tuning_tables.json`, `all_tables.json`, `tuning_scalars.json`, `control_loops.md`) are **reverse-engineered reference materials** produced via TriCore disassembly, cross-version code alignment, Unicorn emulation, OEM KWP2000 DID cross-checks, and hardware-in-the-loop bench testing.

### Confidence Tiers & What They Mean
Every entry carries verification metadata (in XDF descriptions and Tuning Control Pack JSON fields):
- **Hardware / Silicon Verified (`bench` / `kwp_verified`):** Directly confirmed on live TC1796 hardware via `SID 0xBA` (`OVC_MAP` causal perturbation or live `2C F0`/`21 F0` KWP2000 DID readback). Highest confidence.
- **Emulator / Dual-Code Verified (`emu` / `code`):** Confirmed via live Unicorn execution, TriCore call-site/register-tracking alignment, and/or multi-source cross-architecture alignment. High confidence.
- **Ported / Code-Mined (`ported` / `mined`):** Automatically ported across firmware versions via ABI-normalized TriCore alignment or structural code mining. High statistical precision, but **not individually dyno-tested** — always inspect stock raw/physical values in TunerPro against a known factory `.0da` before editing!
- **WIP / Unmatched Structural Tables:** Code-verified memory bounds, dimensions, and data types from interpolation call sites, where the exact OEM symbol name was not conclusively recovered. Treat strictly as research references.
- **Provenance & Cross-Check Tags (`Text basis:` / `Symbol doubtful:`):** On MSV80/MSV80.1 XDFs, every item carries a plain-English functional title (`Title [symbol]`), description, and code-traced `"Signal (unit)"` axis labels. Descriptions explicitly flag `Text basis:` when a functional summary is decoded from symbol structure or surrounding TriCore code rather than direct documentation, and `Symbol doubtful:` when code-traced input signals disagree with an assigned symbol so you double-check before editing.

### Mandatory Verification Before Tuning a Running Engine
1. Load a **known stock factory calibration** from your own SP-Daten into TunerPro alongside the XDF and verify that stock axis breakpoints and cell values are physically sensible (RPM, temperature, degrees, lambda, hPa) before making any change.
2. Never edit tables in the **Level-2 monitoring checksum window** (`*_mon`, `*_mon2`, or the per-SWID L2 range) unless you understand EGAS torque-monitoring plausibility and recalculate both L2 and `CAL_0` checksums via `xdf/dme_crc.py fix`.
3. Validate any modified calibration in the Unicorn emulator (`emu/tc1796_emu.py`) and log live safety channels (knock, wideband lambda, STFT/LTFT, oil pressure/temp, coolant temp) when testing on an engine.

---

## Included XDF Coverage (20 Validated Files)

### MSV80 & MSV80.1 (7 Terminal Layouts × 2 Formats = 14 XDFs)
Every shared MSV80 (`9QKM*`) and MSV80.1 (`9RKM*`/`9QK1*`) build has identical ASW code and calibration layout, so each pair is drop-in compatible with both MSV80 and MSV80.1:
- `MSV80_9QKML00S_{2MB_Full,256KB_CalOnly}.xdf` *(Gold Master — 6,071 items: 1,733 named maps, 143 WIP maps, 681 shared axes, 3,514 scalars)*
- `MSV80_9QKMK80S_{2MB_Full,256KB_CalOnly}.xdf` *(5,474 items)*
- `MSV80_9QKMJ00S_{2MB_Full,256KB_CalOnly}.xdf` *(5,327 items)*
- `MSV80_9QKMI20S_{2MB_Full,256KB_CalOnly}.xdf` *(5,291 items)*
- `MSV80_9QKMH53S_{2MB_Full,256KB_CalOnly}.xdf` *(5,304 items)*
- `MSV80_9QKMG70S_{2MB_Full,256KB_CalOnly}.xdf` *(5,268 items)*
- `MSV80_9QKMD00S_{2MB_Full,256KB_CalOnly}.xdf` *(4,645 items)*

### MSD80 & MSD81 (3 Pure-Stock Layouts × 2 Formats = 6 XDFs)
- `MSD81_IJE0S_{2MB_Full,256KB_CalOnly}.xdf` *(N54 — 4,297 items, pure stock)*
- `MSD80_I8A0S_{2MB_Full,256KB_CalOnly}.xdf` *(N54 — 4,502 items, pure stock)*
- `MSD80_I960S_{2MB_Full,256KB_CalOnly}.xdf` *(N53 — 4,532 items, pure stock incl. NOx/DeNOx)*

---

## Upstream Community Attributions

We gratefully acknowledge the public open-source BMW tuning community projects referenced during cross-checking (none of their files are redistributed in this repository):
- `jonathan-gtd/MSV70-9PPL921S` (public MSV70 N52 XDF reference)
- `MotorMouth93/BMW-XDFs` (public MSD80 reference repository)
- `dmacpro91/BMW-XDFs` (public N54 I8A0S / IJE0S community XDF reference — cross-checked against TriCore disassembly to separate pure-stock items from MHD+ custom-code tables and fix swapped axes/bank labels)
- SpoolStreet community technical discussion of the RSA-table redirection technique
