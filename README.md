# msvd80-opensource

**An open-source AI-agent workspace for full software and calibration development on BMW MSV70, MSV80, MSV80.1, MSD80, and MSD81 DMEs.**

This repository gives an AI coding agent (or a human reverse engineer) the instructions, scripts, CPU emulators, and reverse-engineered reference maps needed to inspect, unlock, modify, validate, and flash BMW E-series Siemens/Continental engine control units covering the **N51, N52, N53, and N54** engines:

- **Emulate before you flash:** Unicorn TriCore (`TC1796`) and PowerPC (`MPC563`) emulators to test bootloader, application software (ASW), and calibration changes offline before touching hardware.
- **Unlock & flash over K+DCAN or SocketCAN:** End-to-end development-mode enable (RSA-table redirect + permanent CBOOT patch) and multi-DME checksum tools (`CRC-32/MPEG-2` + runtime 64-bit Level-2 monitoring checksums).
- **Live tune & extend ASW:** A custom `SID 0xBA` peek/poke and TC1796 hardware overlay (`DMU OVC`) live-tuning service, paired with 20 validated TunerPro XDFs, compact AI-ready Tuning Control Packs, and objective TC1796/MPC563 reverse-engineering docs.
- **Bring your own SP-Daten:** Zero manufacturer binaries or cryptographic keys are included — automated setup scripts extract everything locally from your own copy of BMW SP-Daten.

---

## A Note for Humans (Read This First)

> **Warning:** This repository contains tools and instructions that enable an AI agent to rewrite and execute software on your car's engine computer. Doing this on a vehicle that someone will drive is **extremely risky and not advised**. [Vehicle software undergoes serious testing by seasoned engineers](https://en.wikipedia.org/wiki/2009%E2%80%932011_Toyota_vehicle_recalls). Don't make changes unless you are comfortable dealing with the worst possible outcome.
>
> **DME Brick Risk:** Flashing an ECU is inherently risky, and this workflow modifies bootloader (CBOOT) and application software regions that can **permanently brick the DME** if something goes wrong (e.g., power loss, cable disconnect, or a bad patch). **Do not use this on a car that you rely on.**
>
> **Flash Time & Power Reminder:** A dev-mode enable flash (full program + calibration) takes approximately **15–20 minutes**. If you attempt this in-car, a **stabilized battery charger / power supply (13.5–14.5 V) MUST be connected** for the entire flash — a voltage drop mid-flash can brick the DME.

The instructions in this repo give you full control over BMW **MSV70**, **MSV80**, and **MSD80/81** engine control units (DMEs). They provide a starting point for whatever you want to build next — *"clone this DME"*, *"make an app that flashes tunes"*, *"flash a 3-stage intake manifold calibration"*, *"work with me to re-tune after I went single turbo"*, *"reprogram this DME to be a development board that flushes my toilet"* — you can do it all.

This repo enumerates all of the levers that can be pulled, **but it does NOT teach an AI how to properly calibrate an engine.** If you're using an AI to live-tune your car, model choice matters!

The `-opensource` application software doesn't include any extra features like launch control or map switching (but is a good starting point for adding your own) — the only addition included is a peek/poke (`SID 0xBA`) feature to aid in live tuning and software development.

**Current testing status:** At this moment, **only bench flashing** has been tested on physical **MSV70**, **MSV80**, and **MSD81** DMEs (see the [bench harness instructions](bench_harness/README.md) for how to wire one up). In-car flashing (`--in-car`) *should* work, but I don't have a way to test it on a vehicle at the moment.

### How to Use

1. **Clone & open the repo:** Clone this repo onto your PC and open it in an AI coding environment (Claude Code, Antigravity, etc.).
2. **Download BMW SP-Daten:** Obtain your own copy of **BMW SP-Daten** for your E-series chassis (`E60`, `E65`, `E70`, `E83`, `E85`, or `E89`).
3. **Connect your interface:** Plug a **K+DCAN** cable (or USB-CAN / SocketCAN adapter) into your PC.
4. **Start an AI session:** Open a new session with your preferred AI agent inside this project.
5. **Set up prerequisites:** Instruct the agent to set up the prerequisites (K+DCAN cable, emulation software, and importing your SP-Daten files).
6. **Connect & go:** Connect to the DME (bench harness or car), instruct the agent to check the status of the DME, and ask it how to do whatever you want next.

---

## Overview

Open-source right-to-repair reverse-engineering, emulation, development-mode enable, live-tuning (`SID 0xBA`), checksum, and TunerPro XDF suite for BMW E-series Siemens/Continental DMEs:

- **MSV80 & MSV80.1** (Infineon TriCore **TC1796** — N51 SULEV / N52K across E60, E70, E83, E89/E9x/E8x)
- **MSD80 & MSD81** (Infineon TriCore **TC1796** — N54 / N53 across E60, E70, E89/E9x/E8x)
- **MSV70** (Motorola/Freescale **MPC563** PowerPC — early N52 across E60, E65, E85, E89/E9x)

> **No Manufacturer Binaries or Keys Included:** This repository intentionally contains **zero** BMW firmware binaries (`.0pa`/`.0da`), zero SBOOT dumps, zero ISTA assets, and zero BMW cryptographic keys. You supply your own copy of **BMW SP-Daten** (`E60`/`E70`/`E83`/`E85`/`E89`), and our scripts extract the required files and Level 3 keys locally into gitignored `workspace/`.
>
> **Important Note — SP-Daten vs. PSdZData:** MSV70, MSV80, MSV80.1, MSD80, and MSD81 are all **E-series** DMEs. Their factory files (`.0pa`, `.0da`, `<FAMILY>.DAT`/`.HIS`/`.HWH`, `SGIDC.as2`) come from **BMW SP-Daten (ISTA-P / WinKFP)** — **not** F-series PSdZData (`btld`/`swfl`/`swfk` + KIS DB, which only covers F-series DMEs such as MSV90/MEVD17).

---

## Capabilities

| Capability | Module | Supported DMEs |
|---|---|---|
| **Full TC1796 & MPC563 Emulation** (test changes before touching hardware!) | [`emu/`](emu/) | MSV80, MSV80.1, MSD80, MSD81 (Unicorn TriCore + 16-bit `LD.H` bug workaround, PFLASH flash kernel, MultiCAN, OSEK 1 ms IRQ, DMU OVC); MSV70 (Unicorn PPC32 BE) |
| **Development-Mode Enable** (RSA-table redirect + permanent CBOOT patch) | [`dev_mode_enable/`](dev_mode_enable/) | MSV70 (`9PP92L10`), MSV80 (`9QKML00S`, `9QKMI20S`), MSV80.1 (`9RKML00S`, `9RKMI20S`), MSD80 (`4DCI8A0S`), MSD81 (`4CCIJE0S`, `4CCIMC0S`); bench (SocketCAN / K+DCAN) & in-car (`--in-car`) |
| **Live Tuning, Peek/Poke & RAM Stubs (`SID 0xBA`)** | [`live_tune/`](live_tune/) | MSV80 (`9QKML00S`, `9QKMI20S`), MSV80.1 (`9RKML00S`, `9RKMI20S`), MSD80 (`4DCI8A0S`), MSD81 (`4CCIJE0S`, `4CCIMC0S`) — hardware TC1796 DMU OVC live map editing, `PEEK`/`POKE`, executable PSPR stubs, AI-agent Tuning Control Packs |
| **TunerPro XDFs, Multi-DME Checksums & 3-Stage Patcher** | [`xdf/`](xdf/) | 20 validated `.xdf` files (7 MSV80/MSV80.1 layouts + MSD80 `I8A0S`/`I960S` + MSD81 `IJE0S`); universal CRC-32/MPEG-2 + Level-2 64-bit checksum fixer for **all 5 DME families**; US 328i → 330i 3-stage manifold surgical patcher |
| **SP-Daten Importer, ZB Resolver, Variant Coding, WinKFP Exporter, SBOOT Dumper & Ghidra Setup** | [`tools/`](tools/) | Local extraction of `.0pa`/`.0da`/`.DAT`/`.HIS`/`SGIDC.as2` L3 keys, ZB supersession lookup, `0x3xxx` variant-coding backup/restore (`variant_coding.py`), WinKFP `.0pa`/`.0da` exporter & verifier (`export_winkfp.py`), target DME SBOOT dumper, Ghidra TC1796 memory-map + `A0`/`A1` context loader |
| **Universal 6-Wire Bench Harness & K+DCAN Setup** | [`bench_harness/`](bench_harness/) | Single 6-wire bench harness verified across MSV70, MSV80, and MSD81 (diagrams + hardware photo) + FTDI K+DCAN latency timer setup |

---

## Quick Start

1. **Set up Python, Unicorn (with `LD.H` bug-fix verification), and Capstone:**
   ```bash
   ./scripts/setup_env.sh
   source .venv/bin/activate
   ```
2. **Import your own BMW SP-Daten & extract Level 3 keys into `workspace/`:**
   ```bash
   python3 tools/setup_daten.py --sp-daten /path/to/your/SP-Daten --symlink
   python3 tools/setup_daten.py --verify
   ```
3. **Configure your K+DCAN cable (FTDI latency = 1 ms) or SocketCAN adapter:**
   - See [docs/KDCAN_SETUP.md](docs/KDCAN_SETUP.md) and [bench_harness/README.md](bench_harness/README.md).
4. **Follow the Mandatory Order of Operations:**
   - Read [docs/ORDER_OF_OPERATIONS.md](docs/ORDER_OF_OPERATIONS.md) before connecting to or flashing any DME!
   - Using an AI coding agent? Point it at [AGENTS.md](AGENTS.md) first.

---

## Documentation Index

- **[AGENTS.md](AGENTS.md)** — Complete playbook for AI agents working on this repo (order of operations, safety rules, compatibility checks, ASW RE tips)
- **[docs/SETUP.md](docs/SETUP.md)** — Full environment setup: SP-Daten, Unicorn emulator + `LD.H` bug fix, and optional Ghidra TriCore setup
- **[docs/KDCAN_SETUP.md](docs/KDCAN_SETUP.md)** — FTDI K+DCAN cable configuration (1 ms latency timer on Linux/Windows/WSL, udev rules, D-CAN mode)
- **[bench_harness/README.md](bench_harness/README.md)** — Universal 6-wire bench harness guide, corrected pinout diagrams, and hardware photo
- **[docs/ORDER_OF_OPERATIONS.md](docs/ORDER_OF_OPERATIONS.md)** — Mandatory workflow (inspect → compatibility → emulate → dev-mode enable → ASW/cal mods → SBOOT dump)
- **[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)** — Supported DME families, SWID pairing rules, and `.DAT`/`.HIS`/`.HWH` resolution guide
- **[docs/ASW_RE_GUIDE.md](docs/ASW_RE_GUIDE.md)** — Objective TC1796 / MSV80 / MSD80 / MSD81 architecture & ASW modification reference
- **[docs/LIVE_TUNING.md](docs/LIVE_TUNING.md)** — `SID 0xBA` protocol, TC1796 DMU OVC live editing, Level-2 forbidden ranges, and safety interlocks
- **[docs/XDF_DISCLAIMER.md](docs/XDF_DISCLAIMER.md)** — Reverse-engineering disclaimer, verification confidence tiers, and upstream attributions

---

## Disclaimers & Intended Use

- **Provided "As-Is" — No Warranty or Guarantee of Accuracy:** All code, scripts, emulators, wiring diagrams, XDF definitions, Tuning Control Packs, and documentation in this repository are provided **"AS IS"**, without warranty of any kind, express or implied, and with **no guarantee of accuracy, completeness, safety, or fitness for any particular purpose**. You assume 100% of the risk for any use of this project. The authors and contributors accept zero liability for bricked ECUs, engine or vehicle damage, property damage, personal injury, or regulatory non-compliance.
- **Independent Project / No Affiliation:** This project is an independent reverse-engineering effort and is **not** affiliated with, endorsed by, or supported by BMW AG, Siemens, Continental, or Infineon. All trademarks belong to their respective owners.
- **Right-to-Repair / User-Owned Hardware Only:** Intended strictly for lawful right-to-repair research, diagnostics, emulation, and servicing on vehicles and ECUs you own or are explicitly authorized to service. Comply with all applicable local emissions, safety, and road-use regulations.
- **Reverse-Engineered Reference Material:** All XDF definitions, RAM signal dictionaries, Tuning Control Packs, and disassembly notes are reverse-engineered from firmware analysis, emulation, and bench testing — **not** official factory documentation. Confidence levels vary by item; see [docs/XDF_DISCLAIMER.md](docs/XDF_DISCLAIMER.md).
- **Hardware & Brick Risk:** Flashing a DME carries inherent risk of permanently bricking the ECU if power drops, wiring fails, or incompatible/bad software is written. **Always validate changes in the Unicorn emulator first**, verify `.0pa` + `.0da` SWID compatibility with `tools/compat_lookup.py`, plan for **~15–20 minutes** on a dev-mode enable flash, and keep a stabilized **13.5–14.5 V** power supply / battery charger connected for the entire flash.

## License

Released under the [MIT License](LICENSE).
