# Live Tuning, Peek/Poke & RAM-Stub Subsystem (`live_tune/`)

Adds a hardened custom KWP2000 diagnostic service (**`SID 0xBA` → `0xFA` v1.2**) to **MSV80 (`9QKML00S`, `9QKMI20S`), MSV80.1 (`9RKML00S`, `9RKMI20S`), MSD80 (`4DCI8A0S`), and MSD81 (`4CCIJE0S`, `4CCIMC0S`)** ASW for zero-flash-wear TC1796 DMU Hardware Overlay (`OVC`) live map editing, arbitrary `PEEK`/`POKE`, memory `dump`, and executable PSPR RAM stubs (verified on Unicorn and live TC1796 bench silicon).

Full protocol, Level-2 forbidden ranges, and safety guardrails: **[docs/LIVE_TUNING.md](../docs/LIVE_TUNING.md)**.

> **Reverse-Engineering Disclaimer:** `tuning_pack/{9QKML00S,9QKMI20S}/` contains reverse-engineered reference tables, RAM signals, and control-loop notes with per-item confidence metadata. See [docs/XDF_DISCLAIMER.md](../docs/XDF_DISCLAIMER.md).

## Quick Usage

```bash
# 1. Validate live-tune build + flashing + runtime SID 0xBA in Unicorn
python3 live_tune/validate_live_tune.py --profile 9QKML00S

# 2. Query Tuning Control Pack, plan 512 B OVC slots & pre-flight validate edits
python3 live_tune/tuning_query.py search "KF_ZW_VT98"
python3 live_tune/tuning_query.py plan-ovc KF_ZW_VT98 KF_ZWOPT_VT

# 3. Talk to a live-tune-enabled DME over K+DCAN (--port) or SocketCAN (--can-channel)
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ping
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 self-test
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ovc-status
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 dump 0x80000000 0xC000 workspace/sboot/dme_sboot_48k.bin
```
