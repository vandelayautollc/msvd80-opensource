# Development-Mode Enable & Flashing (`dev_mode_enable/`)

Emulator-validated right-to-repair development-mode enable (RSA-table redirect + permanent CBOOT OTP-check override) and UDS flashing CLI for **MSV70, MSV80, MSD80, and MSD81**.

> **Disclaimer & Brick Risk:** Provided **"AS IS"** with no warranty or guarantee of accuracy or safety. Flashing modifies bootloader (`CBOOT`) and program flash regions and can **permanently brick your DME** if interrupted or misconfigured. A dev-mode enable flash takes approximately **15–20 minutes** — if flashing in-car, a **stabilized battery charger / power supply (13.5–14.5 V) is mandatory**. Currently only **bench flashing** has been tested on physical MSV70, MSV80, and MSD81 DMEs (`--in-car` is untested on a live vehicle). Validate in Unicorn first and use strictly at your own risk.

See [docs/ORDER_OF_OPERATIONS.md](../docs/ORDER_OF_OPERATIONS.md) and [docs/COMPATIBILITY.md](../docs/COMPATIBILITY.md) before flashing hardware.

## Prerequisites
1. Import your SP-Daten and extract Level 3 RSA-512 keys (`SGIDC.as2` → `workspace/keys.json`):
   ```bash
   python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten --symlink
   python3 tools/setup_daten.py --verify
   ```
2. Validate in Unicorn first:
   ```bash
   # TC1796 (MSV80 / MSD80 / MSD81)
   python3 dev_mode_enable/validate_emulator.py --opa workspace/daten/MSV80/program_0pa/7639564A.0pa

   # MSV70 (MPC563 PowerPC)
   python3 dev_mode_enable/validate_msv70_emulator.py
   ```

## Hardware Usage

```bash
# Read-only CBOOT & OTP inspection (works on stock locked DMEs, zero writes)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect

# Bench flash dev-mode CBOOT + matching calibration (or swap --kdcan for --can-channel can0)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset

# In-car OBD-II flash (KL15 ON, engine OFF, 13.5-14.5 V battery charger connected!)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --in-car \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset

# Install dev-mode CBOOT + SID 0xBA live-tune ASW + calibration in one run
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --live-tune \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset
```
