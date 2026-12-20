# Software Compatibility & SP-Daten Matrix

## 1. SP-Daten vs. PSdZData

| BMW Generation | DME Families | Factory Data Package | File Formats | Compatibility Tables | L3 Auth Keys |
|---|---|---|---|---|---|
| **E-Series** *(supported by this repo)* | **MSV70, MSV80, MSV80.1, MSD80, MSD81** | **BMW SP-Daten** (`ISTA-P` / `WinKFP`: `E60`, `E65`, `E70`, `E83`, `E85`, `E89`) | `.0pa` (program), `.0da` (cal) | `<FAMILY>.DAT`, `<FAMILY>.HIS`, `<FAMILY>.HWH`, `<FAMILY>.ATS` | `SGIDC.as2` (`AA0188`, `AB0238`, `AB0240`) |
| **F-Series** *(not covered here)* | MSV90, MSD85/87, MEVD17.2.x | **BMW PSdZData** (`E-Sys` / `ISTA+`) | `btld_*`, `swfl_*`, `swfk_*` + `.xml` | KIS DB (`kiswb`) + `blmap.xml` | F-series SWE / FSC / SecOC |

---

## 2. Supported Dev-Mode & Live-Tune Profiles

| DME Family | MCU / Arch | Target `.0pa` | Program SWID | Dev-Mode CBOOT | `--live-tune` (`SID 0xBA`) | OVC Slots (`ovram_base`) | Required `--cal` SWID Prefix | Stock CBOOT CRC-32 | Dev-Mode CBOOT CRC-32 |
|---|---|---|---|---|---|---|---:|---:|---:|
| **MSV70** (N52) | MPC563 PPC32 BE | `7577968A.0pa` | `9PP92L10` | **Yes** | Not ported | — | `CA9PP92L` | `0x3FC80C5F` | `0xDB9BF17C` |
| **MSV80** (Era 2, N51/N52KP) | TC1796 LE | `7639564A.0pa` | `9QKML00S` | **Yes** | **Yes** (`0x801D5200`) | 16 × 512 B (`0xC000C000`) | `CA9QKML0` | `0x4FFC8D31` | `0x3A7DE98B` |
| **MSV80.1** (Era 2, N51/N52KP) | TC1796 LE | `7639647A.0pa` | `9RKML00S` | **Yes** | **Yes** (`0x801D5200`) | 16 × 512 B (`0xC000C000`) | `CA9RKML0` | `0x14DA0992` | `0x615B6D28` |
| **MSV80** (Era 1, N51/N52KP) | TC1796 LE | `7602220A.0pa` | `9QKMI20S` | **Yes** | **Yes** (`0x801C1200`) | 16 × 512 B (`0xC000C000`) | `CA9QKMI2` | `0x38438C76` | `0xD3488DB4` |
| **MSV80.1** (Era 1, N51/N52KP) | TC1796 LE | `7602216A.0pa` | `9RKMI20S` | **Yes** | **Yes** (`0x801C1200`) | 16 × 512 B (`0xC000C000`) | `CA9RKMI2` | `0xD7DAF06B` | `0x3CD1F1A9` |
| **MSD80** (N54 `I8A0S`) | TC1796 LE | `7611397A.0pa` | `4DCI8A0S` | **Yes** | **Yes** (`0x801FF200`) | 8 × 512 B (`0xC000F000`) | `CA4DCI8A` | `0x413A2B1F` | `0x62FE0FE8` |
| **MSD81** (N54 `IJE0S`) | TC1796 LE | `7616431A.0pa` | `4CCIJE0S` | **Yes** | **Yes** (`0x801FC200`) | 8 × 512 B (`0xC000F000`) | `CA4CCIJE` | `0x83D7888C` | `0x476EE73B` |
| **MSD81** (N54 `IMC0S`, 2012) | TC1796 LE | `8610957A.0pa` | `4CCIMC0S` | **Yes** | **Yes** (`0x801F9200`) | 8 × 512 B (`0xC000F000`) | `CA4CCIMC` | `0x9D518829` | `0xE2A18A89` |

---

## 3. Reading BMW SP-Daten Compatibility Tables

### `<FAMILY>.HIS` (Supersession History)
Maps every historical ZB assembly number to its factory replacement (`ZB-ALT,ZB-NEU,FREIKENNUNG`). Walking `.HIS` forward until no successor exists yields the **terminal ZB** for your vehicle.

### `<FAMILY>.DAT` (Assembly → Program + Calibration Pairing)
Maps each `ZB-NR` to its exact paired program and calibration files:
```text
;ZB-NR  TYP-NR  HW-NR  IX SW-NR     AM          PIN S CS
8614162,7598080,7639564,A,8614163DA,0FFFFFFFFFD,000,1 ...
```
- Program `.0pa` = `<HW-NR><IX>.0pa` → `7639564A.0pa`
- Calibration `.0da` = `S<SW-NR without 'DA'>.0da` → `S8614163.0da`

Use `tools/compat_lookup.py` to automate this lookup:
```bash
# Resolve any ZB number to its terminal ZB, .0pa, .0da, and tool support
python3 tools/compat_lookup.py zb 8608330

# List all calibrations paired with a target .0pa program
python3 tools/compat_lookup.py opa 7639564A

# Pre-flight verify .0pa + .0da/.bin SWID match & checksums
python3 tools/compat_lookup.py check \
  --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
  --cal workspace/daten/MSV80/cal_0da/S8614163.0da
```

---

## 4. Hardware & Cross-Family Rules

1. **Never cross-flash across hardware families:** `MSV80` ≠ `MSV80.1` ≠ `MSD80` ≠ `MSD81` ≠ `MSV70`. SBOOT encodes the hardware/family ID (`NB0e...` at `0x80000400`) and CBOOT verifies hardware compatibility during flashing.
2. **MSV80 vs. MSV80.1 Compatibility:** Every shared MSV80 (`9QKM*`) and MSV80.1 (`9RKM*`/`9QK1*`) software revision has bit-for-bit identical ASW code and calibration layout (differing only in program ID string, RSA signature, and checksum), so the MSV80 XDFs in `xdf/` and Tuning Control Packs in `live_tune/` are 100% drop-in compatible with MSV80.1. Both Era-1 (`9RKMI20S` / `7602216A.0pa`) and Era-2 (`9RKML00S` / `7639647A.0pa`) MSV80.1 profiles are built in and Unicorn-validated for dev-mode enable and `--live-tune`.
3. **SWID Pairing Is Strict:** Upgrading an older MSV80 (e.g., `9QKMI20S`) to `9QKML00S` requires flashing a matching `CA9QKML0*` calibration in Stage 2. CBOOT checks `CAL[0x00..0x07]` against the installed ASW SWID and refuses to boot ASW on mismatch.
4. **Power Class & CAS (`2FA4`):** On MSV80/MSV80.1, `c_state_pow_clas_veh` (e.g., `0x4267A` on `9QKML00S`) must match the vehicle's CAS power class (or `lc_veh_pow_var_err_dis` must be handled) or the DME sets DTC `2FA4` and enters limp mode. See `xdf/patch_328i_to_330i_3stage.py` for an example of preserving US 328i Power Class, emissions, and IBS calibration while porting 330i 3-stage manifold maps.
5. **Checksums:** `xdf/dme_crc.py` (`xdf/msv80_crc.py`) supports **all 36 SP-Daten TC1796 SWID layouts** (MSV80, MSV80.1, MSD80, MSD81 — both `CAL_0` CRC-32/MPEG-2 and ASW Level-2 64-bit monitoring checksum) as well as **MSV70** (big-endian CBOOT/ASW/CAL CRC-32/MPEG-2).
