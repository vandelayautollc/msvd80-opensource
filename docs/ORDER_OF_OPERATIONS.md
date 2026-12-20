# Mandatory Order of Operations

Follow this exact order every time you unlock, modify, or tune a BMW **MSV70, MSV80, MSV80.1, MSD80, or MSD81** DME. Skipping steps (such as trying to flash modified ASW/calibration on stock CBOOT, or skipping emulator validation) can soft-brick or hard-brick your DME.

```mermaid
flowchart TD
    A["1. Setup Env & Import SP-Daten<br/>(setup_env.sh + setup_daten.py)"] --> B["2. Read-Only DME Inspection<br/>(flash_dev_mode.py --inspect)"]
    B --> C["3. Resolve Compatible .0pa + .0da<br/>(compat_lookup.py zb / check)"]
    C --> D["4. Validate Dev-Mode in Emulator<br/>(validate_emulator.py)"]
    D --> E{"DME Already<br/>Dev-Mode?"}
    E -- "No (Stock CBOOT)" --> F["5. Enable Dev-Mode CBOOT on Hardware<br/>(Stage 1a -> SBOOT copy -> Stage 2 cal)"]
    E -- "Yes (dev_mode_ours)" --> G["6. Validate ASW / Live-Tune / Cal Mod in Emulator<br/>(dme_crc.py + tc1796_emu.py / validate_live_tune.py)"]
    F --> G
    G --> H["7. Flash Modified ASW / Cal to Hardware<br/>(keeping patched staged CBOOT in block 9!)"]
    H --> I["8. Optional: Dump Full 48 KB SBOOT via SID 0xBA<br/>(tools/dump_sboot.py -> workspace/sboot/)"]
```

---

## Why Dev-Mode CBOOT Must Come First

On every stock production DME (production OTP bytes set), factory CBOOT enforces **RSA-1024 signature verification** on **both** flash activation routines:
- **`31 09 02`** (Program / ASW activation)
- **`31 09 04`** (Calibration activation)

Because nobody outside BMW/Continental holds the RSA-1024 private signing key:
1. You **cannot** flash a modified ASW (including `SID 0xBA` live-tuning) or a modified calibration directly onto a stock CBOOT — CBOOT will reject `31 09 02` / `31 09 04` and stay stuck in programming mode.
2. **Dev-mode enable (Stage 1a)** exploits the RSA-table redirection technique so stock CBOOT verifies the **original** unmodified RSA-1024 stream (byte-for-byte identical MD5) while staging our patched CBOOT (which overrides the OTP check in `31 09 02` and `31 09 04`, keeping CRC-32 checks active) at `0x80040000` (or `0x00060000` on MSV70). Factory SBOOT then copies the patched CBOOT permanently into `0x8000C000` (`0x00020000` on MSV70).
3. **Once dev-mode CBOOT is installed**, CBOOT validates recalculated CRC-32/MPEG-2 headers and skips RSA-1024 — allowing you to flash custom ASW patches (`SID 0xBA` or your own code) and custom calibrations freely!

---

## Step-by-Step Procedure

### Step 1 — Environment & SP-Daten Setup
```bash
./scripts/setup_env.sh
source .venv/bin/activate
python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten --symlink
python3 tools/setup_daten.py --verify
```

### Step 2 — Read-Only DME Inspection & Variant Coding Backup
Verify physical communication, DME family, OTP status, and whether dev-mode CBOOT is already installed:
```bash
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect
```

**Recommended — Back up variant coding before flashing:** Although variant coding lives in DFLASH/NVM (separate from PFLASH) and normally survives PFLASH flashes untouched, a full program flash or cross-revision upgrade can occasionally trigger DTC `2FA3` (*Codierung fehlt*), and donor DME swaps require transferring equipment coding. Capture a snapshot into gitignored `workspace/coding/` (requires ASW running, KL15 ON, engine OFF; no Level 3 auth needed):
```bash
python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 read
```
After flashing, you can diff (`variant_coding.py --kdcan /dev/ttyUSB0 diff <backup.json>`), restore writable `0x32xx` DIDs + commit `0x3FFF` (`variant_coding.py --kdcan /dev/ttyUSB0 write <backup.json>`), or re-commit `0x3FFF` only to clear `2FA3` (`variant_coding.py --kdcan /dev/ttyUSB0 clear-2fa3`). Note that `0x30xx` DIDs (`MIL`, `KAT`, `VMAX`, `LEISTUNGSSTUFE`, `PROTOKOLL`) are factory-locked after 10 operating hours; `write` skips them by default unless `--include-locked` is passed.

### Step 3 — Identify Compatible `.0pa` and `.0da`
Resolve your DME's current ZB number through BMW's `.HIS`/`.DAT` tables:
```bash
python3 tools/compat_lookup.py zb <YOUR_ZB>
python3 tools/compat_lookup.py check --opa <target.0pa> --cal <target.0da>
```
**Rule:** If upgrading to a newer `.0pa` (e.g., `9QKMI20S` → `9QKML00S`), you **must** also supply a matching calibration `.0da` for the target `.0pa` (`CA9QKML0*`). See [docs/COMPATIBILITY.md](COMPATIBILITY.md).

### Step 4 — Validate Dev-Mode Enable in Unicorn Emulator
Before touching hardware, prove the exact `.0pa` + `.0da` build passes CBOOT's real unhooked CRC-32, redirected RSA-1024, SBOOT copy, Stage 2 unsigned cal activation, and cold reboot into ASW:
```bash
# TC1796 (MSV80 / MSD80 / MSD81):
python3 dev_mode_enable/validate_emulator.py --opa workspace/daten/MSV80/program_0pa/7639564A.0pa

# MSV70 (MPC563 PowerPC):
python3 dev_mode_enable/validate_msv70_emulator.py
```

### Step 5 — Flash Dev-Mode CBOOT (+ Optional `--live-tune`) to Hardware
Expect a dev-mode enable flash to take approximately **15–20 minutes** (longer if also installing `--live-tune` in two passes). Connect a **13.5–14.5 V** stabilized power supply (bench PSU or automotive battery charger — **mandatory for in-car flashing** so battery voltage cannot sag mid-flash). For in-car OBD-II flashing, set **KL15 ignition ON, engine OFF** and always pass `--in-car`:

```bash
# Option A: Dev-mode CBOOT + matching calibration (Stage 1 -> Stage 2)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 [--in-car] \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset

# Option B: Dev-mode CBOOT + SID 0xBA Live-Tune ASW + calibration (Stage 1a -> Stage 1b -> Stage 2)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 [--in-car] --live-tune \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset
```

Verify post-flash with `--inspect` (should report `dev_mode_ours`) and, if `--live-tune` was installed, `python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ping`.

### Step 6 — Dump SBOOT for Full Cold-Boot Emulation (Optional)
You do **not** need SBOOT for CBOOT/ASW emulation (`--boot cboot` / `--boot asw`). Once `--live-tune` (`SID 0xBA`) is installed on MSV80/MSD80/MSD81 (or immediately via `SID 0x23` on MSV70), you can optionally dump your target DME's full SBOOT so Unicorn can also emulate hardware reset from `0x80000000`:
```bash
python3 tools/dump_sboot.py --kdcan /dev/ttyUSB0
```
Your local `workspace/sboot/<family>_sboot_48k.bin` is then picked up automatically by `emu/assemble_flash.py` and `emu/tc1796_emu.py --boot sboot`.

### Step 7 — Emulate & Flash Calibration or Custom ASW Changes
- **Calibration edits only (fast Stage 2 flash, ~15–30 s):**
  1. Edit your 256 KB (TC1796) or 128 KB (MSV70) calibration in TunerPro or Python.
  2. Recalculate **both** Level-2 64-bit monitoring checksum and `CAL_0` CRC-32/MPEG-2:
     ```bash
     python3 xdf/dme_crc.py fix workspace/build/my_cal.bin
     python3 xdf/dme_crc.py verify workspace/build/my_cal.bin
     ```
  3. Assemble a 2 MB image and test-boot it in Unicorn (`emu/tc1796_emu.py ... --boot asw --max-insns 5000000`, or `--boot sboot` if you dumped SBOOT in Step 6).
  4. Flash Stage 2 (`--cal workspace/build/my_cal.bin --reset`).
- **ASW code modifications:**
  1. Keep our patched staged CBOOT in block 9 (`0x80040000..0x80053DFF`) so SBOOT does not overwrite dev-mode CBOOT!
  2. Recalculate ASW CRC-32 (`0x80080304`), verify your edits stay outside ASW Level-2 runtime checksum ranges (see [docs/ASW_RE_GUIDE.md](ASW_RE_GUIDE.md)).
  3. Validate end-to-end in Unicorn (`live_tune/validate_live_tune.py` or `emu/tc1796_emu.py`) before flashing.
- **Optional — Export to BMW WinKFP (`.0pa` / `.0da`):** If you prefer flashing via WinKFP (e.g., on Windows), convert validated binaries with `tools/export_winkfp.py` (`cal`, `dev-mode`, `live-tune`, `program`, and `verify`). Note that MSV70 Stage 1a dev-mode enable still requires `dev_mode_enable/flash_dev_mode.py`, while MSV70 custom `.0da` calibrations export cleanly to WinKFP.
