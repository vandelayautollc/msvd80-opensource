# Live Tuning, Peek/Poke & RAM-Stub Guide (`SID 0xBA`)

`live_tune/` provides a minimal, dev-mode-preserving ASW modification for **MSV80 (`9QKML00S`, `9QKMI20S`), MSV80.1 (`9RKML00S`, `9RKMI20S`), MSD80 (`4DCI8A0S`), and MSD81 (`4CCIJE0S`, `4CCIMC0S`)** that adds a custom KWP2000 diagnostic service (`SID 0xBA` → positive response `0xFA`) without altering any OEM diagnostic or OBD-II service.

> **Disclaimer:** Provided **"AS IS"** with no warranty and **no guarantee of accuracy or engine safety**. Live memory writes (`POKE`/`CALL`) and overlay edits (`OVC_MAP`) can cause immediate engine stall, limp mode, or mechanical damage if applied incorrectly. Always validate in Unicorn first, respect Level-2 forbidden ranges, and monitor safety channels at your own risk.

---

## 1. How Hardware Live Tuning Works (TC1796 DMU OVC)

Instead of rewriting flash or patching map-lookup functions, `SID 0xBA` programs the Infineon TC1796's built-in **DMU Hardware Data Access Overlay (`0xF8010100..0xF80101FF`)**:
- Hardware intercepts data reads to any 512-byte-aligned PFLASH calibration window (`0x8004xxxx` / `0xA004xxxx`) and transparently serves the corresponding 512-byte backing slot in on-chip **DMU SRAM** (`0xC000C000..0xC000DFFF` on MSV80 = 16 slots / 8 KB; `0xC000F000..0xC000FFFF` on MSD80/MSD81 = 8 slots / 4 KB).
- **Zero CPU overhead, zero flash wear, instant rollback:** Unmapping a slot (`ovc-unmap`) or cycling ignition immediately reverts reads to stock flash!

---

## 2. Wire Protocol (`SID 0xBA` → `0xFA`, v1.2 Hardened)

| Sub | Name | Request | Positive Response |
|---|---|---|---|
| `0x00` | `PING` | `BA 00` | `FA 00 4D 53 56 38 01 02` (`"MSV8"` v1.2) |
| `0x01` | `PEEK_BYTES` | `BA 01 <addr:u32be> <len:u8>` (`1..240`) | `FA 01 <data[len]>` |
| `0x02` | `POKE_BYTES` | `BA 02 <addr:u32be> <data[1..240]>` | `FA 02 <len:u8>` |
| `0x03` | `PEEK32` | `BA 03 <addr:u32be>` (4B aligned) | `FA 03 <val:u32be>` |
| `0x04` | `POKE32` | `BA 04 <addr:u32be> <val:u32be>` (4B aligned) | `FA 04 <readback:u32be>` |
| `0x05` | `OVC_MAP` | `BA 05 <slot:u8> <flash:u32be> <omask:u32be>` (`flash=0` disables) | `FA 05 <slot:u8> <ram_addr:u32be>` |
| `0x06` | `CALL` | `BA 06 <code:u32be> <arg0:u32be> <arg1:u32be>` | `FA 06 <ret_d2:u32be>` |

### On-Chip v1.2 Hardware Safety Invariants (Verified on TC1796 Silicon)
- **Functional `0xEF` Broadcast Silence:** Rejects `0x6F1` target `0xEF` broadcasts (`0xC03FC548` bit 8) with `NRC 0x11`, so CBOOT stays silent during vehicle-wide ISTA/OBD scans.
- **Cold-Boot DMU SRAM Parity Scrub:** One-time 32-bit zero-scrub of `0xC000C000..0xC000FFFF` (MSV80/MSV80.1) or `0xC000EE00..0xC000FFFF` (MSD80/MSD81) on first invocation per power cycle (`DMU_RABR0 == 0 && DMU_OMASK0 == 0`).
- **IRQ-Masked Atomic Writes & Remaps:** Masks `ICR.IE` across `POKE_BYTES` (`< 2 µs`) and `OVC_MAP` 512 B copy/enable (`~2.8 µs`) so preempting crank/GPTA/OSEK tasks never observe torn cells or stock Flash mid-remap.
- **Strict TC1796 Address-Window Filtering:** Rejects unmapped addresses, 8-bit accesses to 32-bit-only FPI SFRs/PSPR, writes to PFLASH/DFLASH, writes to live `BIV`/`BTV` PSPR (`0xD4000000..0xD4001FFF`), and self-writes to KWP SBRAM (`0xC03FC300..0xC03FC5FF`) with `NRC 0x31` instead of triggering a Class 4 Bus Error reset.
- **On-Chip Level-2 `Cks2` & Overlap Guard:** `OVC_MAP` reads `0xA0040414 == "Cks2"` directly on-chip and rejects any overlay overlapping `[*(u32*)0xA0040418, *(u32*)0xA004041C)`, SBOOT/CBOOT (`< 0x80020000`), misaligned masks, or active slots.
- **OVC-Aware Continuous Cyclic `CAL_0` CRC-32 Hooks:** ASW re-runs CBOOT's `*(0x8000C10C)` CRC-32 sweep over `SBOOT | CBOOT | ASW | CAL_0` every ~10 s. When no OVC slot has `OVEN == 1`, 100% stock `CAL_0` CRC checking runs; while any OVC slot is active, `SBOOT + CBOOT + ASW` CRC checks remain enforced while `CAL_0` takes the factory dev-SBOOT exemption branch (`0x80001DB0 == 0`), and unmapping the last OVC slot automatically triggers a clean `CAL_0` CRC re-sweep from pure Flash.
- **K+DCAN vs. SocketCAN Chunk Sizing:** `msv80_live.py` defaults to 128-byte chunks on FTDI K+DCAN cables (staying below the ~182 B / 30-CF ISO-TP RX buffer ceiling of `HX_D-CAN` bridge cables) and 240-byte chunks on SocketCAN (`--can-channel can0`).

---

## 3. Hard Safety Guardrails

1. **NEVER OVC-map or poke Level-2 runtime checksum calibration windows:**
   - `9QKML00S` / `9RKML00S`: `0x80042F20..0x80043944`
   - `9QKMI20S` / `9RKMI20S`: `0x80042BE4..0x80043608`
   - `4DCI8A0S`: `0x80043BE4..0x80044A74`
   - `4CCIJE0S`: `0x8004C9E8..0x8004D8E4`
   - `4CCIMC0S`: `0x8004BD7C..0x8004CC78`
   - Always run `python3 live_tune/tuning_query.py plan-ovc <tables...>` and `validate-edit` first!
2. **Always check operating-mode flags before assuming a map is active:** On MSV80, check `LV_ENG_RUN`, `LV_IS` (idle vs. off-idle), `VVT_ACT` / `VVT_EMERG` (Valvetronic vs. throttled limp), `F_ZW_RON_BLEND` (Safe vs. 98 RON spark blend), `lv_at` (MT vs. AT), and `LV_KNK` (active knock control). See `live_tune/tuning_pack/<profile>/control_loops.md`.
3. **Commit proven live edits to flash properly:** Live OVC edits live in volatile SRAM and vanish on key-off. Once verified, apply the edits to your calibration file, run `python3 xdf/dme_crc.py fix`, validate in Unicorn, and flash Stage 2.

---

## 4. Workflow Commands

```bash
# 1. Validate live-tune build + flashing + runtime SID 0xBA in Unicorn FIRST
python3 live_tune/validate_live_tune.py --profile 9QKML00S

# 2. Install dev-mode CBOOT + SID 0xBA ASW + calibration (on bench or --in-car)
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --live-tune \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da --reset

# 3. Verify live handler & run non-destructive silicon self-test (K+DCAN --port or SocketCAN --can-channel)
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ping
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 self-test
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 dump 0x80000000 0xC000 workspace/sboot/dme_sboot_48k.bin

# 4. Query Tuning Control Pack, plan 512 B OVC slots, validate & apply a live edit
python3 live_tune/tuning_query.py search "KF_ZW_VT98"
python3 live_tune/tuning_query.py plan-ovc KF_ZW_VT98 KF_ZWOPT_VT
python3 live_tune/tuning_query.py validate-edit KF_ZW_VT98 --row 5 --col 5 --new-val 22.0
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ovc-status
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 live-edit 0xA00596B6 "1234"
python3 live_tune/msv80_live.py --port /dev/ttyUSB0 ovc-unmap 0
```
