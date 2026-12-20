# AI Agent Instructions (`msvd80-opensource`)

This file teaches an AI agent how to safely navigate, verify, reverse engineer, emulate, and flash **BMW MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81** DMEs using this repository.

---

## 1. Non-Negotiable Safety Rules

1. **NEVER flash a DME without first validating in the emulator.** Every dev-mode payload, ASW patch (`SID 0xBA` or custom), and calibration edit MUST pass Unicorn emulation (`dev_mode_enable/validate_emulator.py`, `dev_mode_enable/validate_msv70_emulator.py`, `live_tune/validate_live_tune.py`, or `emu/tc1796_emu.py`) with zero traps before touching hardware.
2. **NEVER commit or leak user workspace files.** `workspace/` contains manufacturer SP-Daten (`.0pa`/`.0da`), Level 3 keys (`workspace/keys.json`), and user SBOOT dumps (`workspace/sboot/`, which contain VINs, ECU serials, OTP bytes, and immobilizer ISNs). Run `python3 scripts/check_clean_repo.py` before any commit.
3. **NEVER mix incompatible `.0pa` and `.0da` SWID families.** Always verify compatibility with `tools/compat_lookup.py check --opa <prog> --cal <cal>` before flashing. CBOOT refuses to boot ASW if the calibration SWID prefix does not match the installed program SWID (e.g., `9QKML00S` requires `CA9QKML0*`).
4. **Dev-mode CBOOT is a mandatory prerequisite before modifying ASW or Calibration.** Stock CBOOT enforces RSA-1024 on **both** `31 09 02` (ASW) and `31 09 04` (calibration). You cannot flash modified ASW (including `SID 0xBA`) or modified calibrations until dev-mode CBOOT is permanently installed in `0x8000C000..0x8001FDFF` (or `0x00020000..0x0003FF7F` on MSV70).
5. **NEVER live-edit (OVC-map or poke) Level-2 runtime checksum ranges.** MSV80/MSD80/MSD81 ASW continuously verifies a 64-bit additive checksum over a calibration monitoring block; live-modifying bytes inside that range without updating the stored 64-bit sum trips an immediate Level-2 safety reset. Always check `live_tune/tuning_query.py plan-ovc` and `validate-edit` first.
6. **Checksum update order is mandatory on TC1796 calibrations.** Update the ASW 64-bit Level-2 monitoring checksum **FIRST**, and `CAL_0` CRC-32/MPEG-2 (`0xA0040304`) **SECOND** — the Level-2 stored words live *inside* the `CAL_0` CRC range. Always use `python3 xdf/dme_crc.py fix <file>`.
7. **In-car flashing rules:** Always pass `--in-car` when flashing over OBD-II in a vehicle (runs BMW `0xEF 28 02` bus silencing, `0xEF 3E 02` keep-alives, ASW→CBOOT warm-handoff handling, and guaranteed `0xEF 29 02` restore). Require KL15 ignition ON, engine OFF, and a 13.5–14.5 V battery charger/supply. Note that only **bench flashing** has been tested on physical hardware so far.
8. **Treat all XDFs, Tuning Control Packs, and RE docs as unverified until cross-checked:** All reverse-engineered reference material in this repo is provided as-is with **no guarantee of accuracy**. Before editing any table, scalar, or ASW instruction on a user's binary, verify stock decoded values, addresses, and call sites against the user's actual binary and test in Unicorn.

---

## 2. How to Identify Compatible Software (SP-Daten `.DAT` / `.HIS` / `.HWH`)

> **Important:** E-series **MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81** use **BMW SP-Daten** (`.0pa`, `.0da`, `<FAMILY>.DAT`, `<FAMILY>.HIS`, `<FAMILY>.HWH`, `SGIDC.as2`), **NOT** F-series PSdZData (`btld`/`swfl`/`swfk` + KIS DB).

Step-by-step compatibility workflow:
1. Ensure user SP-Daten is imported:
   ```bash
   python3 tools/setup_daten.py --verify
   ```
2. Read the target DME (read-only, zero writes, works on stock locked DMEs):
   ```bash
   python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect
   # or --can-channel can0
   ```
   This reports: DME family (`MSV70` / `MSV80` / `MSD80` / `MSD81`), installed CBOOT CRC-32 classification (`stock` vs. `dev_mode_ours` vs. `unknown_or_third_party`), SBOOT OTP state, and current ZB / SWID info.
3. Resolve the DME's current ZB through BMW's factory supersession history (`.HIS` → terminal ZB → `.DAT` → `.0pa` + `.0da`):
   ```bash
   python3 tools/compat_lookup.py zb <ZB_NUMBER> --json
   ```
   - `.HIS` maps `ZB-ALT -> ZB-NEU` forward to the terminal factory ZB.
   - `.DAT` maps `ZB-NR -> HW-NR + IX (.0pa), SW-NR (.0da), TYP-NR`.
   - Confirm `dev_mode_supported` / `live_tune_supported` / `xdf` in the output.
   - If the DME is on an older compatible revision in the same hardware family (e.g., MSV80 Era-1 `9QKMI20S` → `9QKML00S`, or older MSV70 → `9PP92L10`), upgrade BOTH `.0pa` AND a matching `.0da` (same chassis/engine/transmission/emissions market from `tools/compat_lookup.py opa <OPA_ID>`).
4. Always run pre-flight check on the chosen pair:
   ```bash
   python3 tools/compat_lookup.py check --opa <path.0pa> --cal <path.0da_or_bin>
   ```

---

## 3. Mandatory Order of Operations

Follow this exact sequence for any new target DME:

1. **Environment & SP-Daten Setup:**
   - `./scripts/setup_env.sh` → verifies Unicorn 2.1.4 TriCore + PPC32 + Capstone + 16-bit `LD.H` bug workaround.
   - `python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten --symlink` → imports `.0pa`/`.0da`/`.DAT`/`.HIS`/`.HWH` and extracts Level 3 RSA-512 keys (`AA0188`/`AB0238`/`AB0240`) from `SGIDC.as2` into `workspace/keys.json`.
2. **Read-Only DME Inspection & Variant Coding Backup (Recommended):**
   - `python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect`
   - Record current CBOOT state (`stock` vs `dev_mode_ours`), family, and ZB.
   - Back up the DME's `0x3xxx` variant coding (DFLASH/NVM, not PFLASH) into gitignored `workspace/coding/` before flashing — useful if a full program flash sets DTC `2FA3` (*Codierung fehlt*) or when transferring coding onto a donor DME:
     ```bash
     python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 read
     ```
     - Uses Default Session KWP2000 `SID 0x22` / `SID 0x2E` (no Level 3 auth; requires ASW running, KL15 ON, engine OFF).
     - `0x30xx` DIDs (`MIL`, `KAT`, `VMAX`, `LEISTUNGSSTUFE`, `PROTOKOLL`) are locked after **10 operating hours** on production DMEs; `0x32xx` DIDs (`OEL`, `IGR`, `XENON`, `SPA`, `BZE`, `COD_3240`, `ASMOT`) and `0x3FFF` (`CODIERSTATUS`, written **last** to commit NVM and clear `2FA3`) remain freely writable.
     - Restore after flashing with `python3 tools/variant_coding.py --kdcan /dev/ttyUSB0 write <backup.json>` (or `clear-2fa3` to only re-commit `0x3FFF`).
3. **Emulate Dev-Mode Enable (Before Touching Hardware):**
   - TC1796: `python3 dev_mode_enable/validate_emulator.py --opa <target.0pa>`
   - MSV70: `python3 dev_mode_enable/validate_msv70_emulator.py`
   - Confirm: redirected `count=4` RSA stream MD5 matches stock, negative 1-bit flip fails RSA, real `31 09 02` passes, SBOOT copy installs patched CBOOT, Stage 2 unsigned cal passes `31 09 04` with `0` RSA calls, and cold boot enters ASW with zero traps.
4. **Enable Dev-Mode CBOOT on Hardware:**
   - Stock DME → dev-mode CBOOT + stock/matching calibration:
     ```bash
     python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 [--in-car] \
       --opa <target.0pa> --cal <matching_cal> --reset
     ```
   - Or enable dev-mode CBOOT + `SID 0xBA` live-tune ASW in one automated two-pass run (`Stage 1a` stock-signed ASW + patched staged CBOOT → SBOOT installs dev-mode CBOOT → `Stage 1b` `SID 0xBA` ASW + patched staged CBOOT → `Stage 2` cal):
     ```bash
     python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 [--in-car] \
       --live-tune --opa <target.0pa> --cal <matching_cal> --reset
     ```
   - On an already-unlocked DME, `flash_dev_mode.py` auto-detects `dev_mode_ours` via `--inspect` and skips Stage 1a (or pass `--already-dev-mode`).
5. **Dump Target DME SBOOT (Optional, Enables Full Cold-Boot Emulation):**
   - Once `SID 0xBA` is active (or immediately on MSV70 via `SID 0x23`), run:
     ```bash
     python3 tools/dump_sboot.py --kdcan /dev/ttyUSB0
     ```
   - Saves into gitignored `workspace/sboot/<family>_sboot_48k.bin`. Now `emu/tc1796_emu.py --boot sboot` executes the real hardware reset path `0x80000000` (SBOOT → CBOOT → ASW).
6. **Develop, Emulate, and Verify Any ASW or Calibration Modification:**
   - For calibration changes: fix checksums with `python3 xdf/dme_crc.py fix <cal.bin>` and verify with `python3 xdf/dme_crc.py verify <cal.bin>`.
   - For ASW changes: assemble 2 MB flash via `emu/assemble_flash.py`, verify CRCs, validate in `emu/tc1796_emu.py` (boot into OSEK loop + test KWP2000/CAN frames) or `live_tune/validate_live_tune.py`, and only then flash.
   - **Optional WinKFP export:** To flash any validated calibration (`.0da`, all 5 DMEs), dev-mode Stage 1a (`.0pa`, TC1796), live-tune Stage 1b (`.0pa`, TC1796), or custom ASW (`.0pa`, TC1796) using BMW WinKFP instead of `flash_dev_mode.py`, export with `python3 tools/export_winkfp.py` (`cal` / `dev-mode` / `live-tune` / `program` / `verify`) — it writes valid BMW `$REFERENZ`, CRC-16/ARC `$CHECKSUMME`, and `rt=0x10` block framing.
   - For live tuning (`SID 0xBA`): query `live_tune/tuning_query.py` (`search`, `table`, `locate-cell`, `plan-ovc`, `validate-edit`) before every `live_tune/msv80_live.py` command.

---

## 4. Objective Reverse-Engineering & ASW Modification Cheat Sheet

See **[docs/ASW_RE_GUIDE.md](docs/ASW_RE_GUIDE.md)** for full technical details. Key facts every agent MUST know before disassembling or patching TC1796 ASW:

- **Memory Map (TC1796):**
  - `0x80000000..0x801FFFFF` (2 MB): PFLASH cached (`0x80000000..0x8000BFFF` SBOOT, `0x8000C000..0x8001FFFF` installed CBOOT, `0x80020000..0x8003FFFF` ASW low, `0x80040000..0x8007FFFF` 256 KB calibration / staged CBOOT during Stage 1, `0x80080000..0x801FFFFF` ASW main).
  - `0xA0000000..0xA01FFFFF`: Uncached PFLASH mirror (calibration data reads go through `0xA0040000..0xA007FFFF`).
  - `0xC0000000..0xC000FFFF`: DMU SRAM (64 KB — free overlay pool `0xC000C000..0xC000DFFF` on MSV80, `0xC000F000..0xC000FFFF` on MSD80/MSD81).
  - `0xC03FC000..0xC03FFFFF`: Stand-By RAM (SBRAM — holds SBOOT/CBOOT/ASW handoff & KWP2000 context `0xC03FC300`).
  - `0xD0000000..0xD000DFFF`: DSPR (56 KB data scratchpad RAM).
  - `0xD4000000..0xD400BFFF`: PSPR (48 KB executable scratchpad RAM — **MUST be written via 32-bit `st.w`**, TC1796 PMI ignores byte `st.b` writes!).
  - `0xF8010100..0xF80101FF`: TC1796 DMU Hardware Overlay registers (`DMU_RABRx`, `DMU_OTARx`, `DMU_OMASKx`), writable directly in Supervisor Mode (`PSW.IO = 2`, no ENDINIT needed).
- **Global Base Registers (Set in Ghidra!):** `A0 = 0xD0008000` (small-data RAM), `A1 = 0xA0048000` (calibration base). Run `tools/ghidra_import_tc1796.py` inside Ghidra to configure all memory blocks + `A0`/`A1` automatically.
- **CBOOT-Protected Flash Windows:** NEVER transfer data into `0x8007FD00..0x8007FFFF` or `0x801FFD00..0x801FFFFF` during UDS `34/36/37` — leave them virgin erased (`0x00`) for CBOOT's activation markers (`0x8007FD00`, `0x8007FE00`, `0x801FFD00`, `0x801FFE00`).
- **BMW `.0pa`/`.0da` Intel-HEX Quirk:** BMW emits non-standard record type `0x10` at 64 KB segment boundaries (`0x*FFF0`); treat `rt == 0x10` identically to `rt == 0x00` data records.
- **Unicorn 2.1.4 TriCore Bug:** 16-bit `LD.H D15, [A[b]]#(2*n)` (`0x8C <b:4><n:4>`) fails to multiply `n` by 2 in Unicorn 2.1.4. `emu/tc1796_emu.py` patches this automatically via per-instruction Capstone hooks across SBOOT+CBOOT — always use `tc1796_emu.py` (not raw `uc.Uc`) when running CBOOT/RSA code.
- **KWP2000 Table Copytable Difference:** On **MSV80**, the KWP2000 descriptor & table are read directly from PFLASH ROM; on **MSD80 / MSD81**, startup copytable copies them from PFLASH ROM into DMU SRAM (`0xC000xxxx`) at boot, so ASW patches modify the ROM init image (see `live_tune/build_live_tune_asw.py`).
- **Preserving Dev-Mode CBOOT on Subsequent ASW Flashes:** Because Stage 1 `31 02 08 00 00` erases block 9 and `31 09 02` copies staged CBOOT from `0x80040000` into `0x8000C000`, **always place our patched staged CBOOT in block 9** whenever flashing ASW, or you will overwrite dev-mode CBOOT with stock CBOOT!
