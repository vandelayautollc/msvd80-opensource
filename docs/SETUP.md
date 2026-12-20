# Environment Setup Guide (`msvd80-opensource`)

This guide walks through setting up Python, the Unicorn TriCore/PowerPC emulator (including verification of the Unicorn 2.1.4 TriCore `LD.H` bug workaround), your local BMW SP-Daten files, and optional Ghidra reverse-engineering tooling.

---

## 1. System Prerequisites

- **OS:** Linux recommended (native SocketCAN + `/dev/ttyUSB0` FTDI K+DCAN support). macOS and Windows/WSL2 also work for emulation, payload building, CRC fixing, and XDF work.
- **Python:** 3.10 or newer (`python3 --version`).
- **No external CAN libraries required:** Both `SocketCanUds` (Linux AF_CAN raw sockets) and `KdcanUds` (POSIX `termios` FTDI serial) use Python's standard library.

---

## 2. Install Python Dependencies & Verify Emulator

Run the automated setup script:

```bash
./scripts/setup_env.sh
source .venv/bin/activate
```

What this installs and verifies:
1. **`unicorn==2.1.4`** — CPU emulator supporting both **Infineon TriCore** (`MSV80`/`MSV80.1`/`MSD80`/`MSD81`) and **PowerPC32 BE** (`MSV70`).
2. **`capstone>=5.0.3`** — TriCore 1.3.1 disassembler used by the emulator, `LD.H` workaround scanner, and `live_tune/tricore_asm.py` assembler verifier.
3. **Unicorn 2.1.4 TriCore `LD.H` Bug Verification:**
   - Upstream Unicorn 2.1.4 has a TriCore translation bug where the 16-bit short instruction `LD.H D15, [A[b]]#(2*n)` (encoding `8c <base_nibble><n>`) uses the unscaled nibble `n` as a byte offset instead of `2 * n`.
   - CBOOT's RSA-1024 / MD5 big-integer math relies heavily on this instruction.
   - `emu/tc1796_emu.py` automatically scans SBOOT + CBOOT with Capstone and installs exact per-instruction code hooks (`_install_short_ldh_workaround`) that emulate `LD.H D15, [A[b]]#(2*n)` with hardware-accurate `2 * n` scaling and sign extension.
   - `./scripts/setup_env.sh` runs a live probe confirming Unicorn + Capstone + PPC32 + the `LD.H` bug check all work cleanly.

---

## 3. Provide Your Own BMW SP-Daten & Extract Required Files

> **SP-Daten vs. PSdZData Clarification:**
> - **MSV70, MSV80, MSV80.1, MSD80, and MSD81** are **E-series** DMEs. Their factory files come from **BMW SP-Daten (ISTA-P / WinKFP)** (`E60`, `E65`, `E70`, `E83`, `E85`, `E89`):
>   - Program images: `*.0pa` (contains staged CBOOT + ASW)
>   - Calibration images: `*.0da`
>   - Compatibility & supersession tables: `<FAMILY>.DAT`, `<FAMILY>.HIS`, `<FAMILY>.HWH`, `<FAMILY>.ATS`
>   - Level 3 programming authentication keys: `SGIDC.as2` (in `GDATEN/` or `NFS/DATA/GDATEN/`, key IDs `AA0188` = MSV70, `AB0238` = MSV80/MSV80.1, `AB0240` = MSD80/MSD81)
> - **PSdZData** (`btld_*`, `swfl_*`, `swfk_*`, KIS DB `kiswb`) is **F-series only** (e.g., MSV90, MEVD17.2.x) and does **not** contain MSV70/MSV80/MSD80/MSD81 firmware or `SGIDC.as2`.

Run the importer against your local SP-Daten folder (use `--symlink` to avoid duplicating files):

```bash
python3 tools/setup_daten.py --sp-daten /path/to/your/SP-Daten --symlink
```

If your `SGIDC.as2` is in a separate folder (e.g., `EC-APPS/NFS/DATA/GDATEN/SGIDC.as2`), pass it directly:

```bash
python3 tools/setup_daten.py --sgidc /path/to/GDATEN/SGIDC.as2
```

Verify that your `.0pa`, `.0da`, metadata tables, and Level 3 RSA-512 keys are all in place and pass mathematical self-checks:

```bash
python3 tools/setup_daten.py --verify
```

All imported files live inside gitignored `workspace/`:
```text
workspace/
├── daten/
│   ├── MSV70/{program_0pa,cal_0da,daten_meta}/
│   ├── MSV80/{program_0pa,cal_0da,daten_meta}/
│   ├── MSV801/{program_0pa,cal_0da,daten_meta}/
│   ├── MSD80/{program_0pa,cal_0da,daten_meta}/
│   └── MSD81/{program_0pa,cal_0da,daten_meta}/
├── keys.json       # Extracted Level 3 RSA-512 keypairs (gitignored)
├── sboot/          # User-dumped target DME SBOOT images (gitignored, NEVER share!)
└── build/          # Local build/emulation outputs (gitignored)
```

*Advanced:* You can override the default `workspace/` locations via environment variables `MSVD80_DATEN_DIR`, `MSVD80_KEYS_FILE`, `MSVD80_SBOOT_DIR`, and `MSVD80_BUILD_DIR`.

---

## 4. Target DME SBOOT Dump (Optional — Only After `--live-tune` on TC1796)

Factory SBOOT is not distributed in SP-Daten, and **you do NOT need SBOOT to emulate or validate flashes**:
- `dev_mode_enable/validate_emulator.py`, `dev_mode_enable/validate_msv70_emulator.py`, `live_tune/validate_live_tune.py`, and `emu/tc1796_emu.py` (`--boot cboot` / `--boot asw`) all run **out of the box without any SBOOT dump**.
- Dumping your own DME's SBOOT is **optional** — it only adds full hardware-reset cold-boot emulation (`0x80000000`: SBOOT → CBOOT → ASW) via `--boot sboot`:

```bash
python3 tools/dump_sboot.py --kdcan /dev/ttyUSB0
# or: python3 tools/dump_sboot.py --can-channel can0
```

- **MSV70:** Unauthenticated `SID 0x23` dumps the full 128 KB SBOOT (`0x000000..0x01FFFF`) immediately on a stock DME.
- **MSV80 / MSD80 / MSD81:** On a stock DME, `SID 0x23` blocks the OTP/ISN window (`0x80000844..0x80001923`), and stock MSD81 ASW read-locks `SID 0x23` across most of PFLASH. Skip this step during initial setup; once dev-mode + `--live-tune` (`SID 0xBA`) is installed (see [ORDER_OF_OPERATIONS.md](ORDER_OF_OPERATIONS.md)), re-running `tools/dump_sboot.py` automatically uses `BA 01 PEEK` to dump all 48 KB (`0x80000000..0x8000BFFF`) into `workspace/sboot/`.
- **Never commit or share your SBOOT dump** — it contains your DME's VIN, serial number, OTP bytes, and EWS/CAS immobilizer ISN.

---

## 5. Hardware Interface Setup

- **K+DCAN USB Cable:** Follow [docs/KDCAN_SETUP.md](docs/KDCAN_SETUP.md) (critical: set FTDI latency timer to **1 ms**!).
- **Bench Wiring Harness:** Follow [bench_harness/README.md](../bench_harness/README.md) (6-wire harness verified on MSV70, MSV80, and MSD81).
- **Linux SocketCAN (CANable / PCAN-USB / Kvaser):**
  ```bash
  sudo ip link set can0 up type can bitrate 500000
  ```

---

## 6. Optional: Ghidra Setup (For ASW Reverse Engineering & Custom Patches)

If you plan to reverse engineer ASW routines, locate new tables/RAM variables, or write custom TriCore patches:

1. Install **Ghidra 11.x+** (requires OpenJDK 17 or 21) from [ghidra-sre.org](https://ghidra-sre.org/) (Ghidra includes built-in Infineon **TriCore TC179x** and **PowerPC32 BE** Sleigh processors out of the box).
2. Assemble a flat 2 MB flash image from your local SP-Daten:
   ```bash
   python3 emu/assemble_flash.py \
     --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
     --oda workspace/daten/MSV80/cal_0da/S8614163.0da \
     --out workspace/build/msv80_9QKML00S_2mb.bin
   ```
3. Generate the exact headless import command (or run `tools/ghidra_import_tc1796.py` from Ghidra's Script Manager):
   ```bash
   python3 tools/ghidra_import_tc1796.py \
     --bin workspace/build/msv80_9QKML00S_2mb.bin \
     --tuning-pack live_tune/tuning_pack/9QKML00S
   ```
   `tools/ghidra_import_tc1796.py` automatically:
   - Maps `PFLASH_UNCACHED` (`0xA0000000` byte-mapped to `0x80000000`), `DFLASH`, `DMU_SRAM`, `SBRAM`, `DSPR`, `PSPR`, `SFR_PER`, and `DMU_OVC`.
   - Sets TriCore context registers **`a0 = 0xD0008000`** (small-data RAM) and **`a1 = 0xA0048000`** (calibration base) across ASW (`0x80080000..0x801FFFFF`) so `[a0]+off16` and `[a1]+off16` references resolve cleanly.
   - Optionally imports RAM signal & calibration table labels from `live_tune/tuning_pack/<profile>/`.
