# BMW MSV80 (`9QKMI20S`) Live-Tuning Control Architecture & Mod Playbook

> **Reverse-Engineering & Safety Disclaimer:** All calibration addresses, RAM signals, scaling equations, and control-loop notes in this Tuning Control Pack were reverse-engineered from TriCore disassembly, Unicorn emulation, KWP2000 DID cross-checks, and bench hardware testing. They are **not** official BMW/Siemens/Continental documentation. Confidence tiers are recorded per entry in `tuning_tables.json`, `all_tables.json`, `tuning_scalars.json`, and `signals.json`. Always verify behavior in the emulator (`emu/tc1796_emu.py`) and with live logging on user-owned hardware before relying on any edit.
>
> Use `python3 live_tune/tuning_query.py` to query tables, decode exact cell addresses, pack 512 B OVC slots, and pre-flight validate every edit.

---

## 1. Hard Live-Tuning Guardrails (`SID 0xBA` + TC1796 DMU OVC)

1. **NEVER OVC-map or poke Level-2 runtime checksum calibration ranges:**
   - Forbidden CAL L2 window(s): `0x80042BE4..0x80043608` (mirrors `0xA004xxxx`).
   - Also avoid live-editing EGAS Level-2 monitoring maps (`*_mon`, `*_mon2` — `mon_level2: true`) unless intentionally matching torque-monitoring limits, or the DME will trip EGAS torque plausibility limp mode.
2. **TC1796 DMU OVC Hardware Budget:**
   - Maximum **16 slots × 512 B** (`0xC000C000..0xC000DFFF`), aligned to `0x200` boundaries (`0xA0xxxxxx`).
   - Always run `tuning_query.py plan-ovc <tables...>` first to pack adjacent tables into shared 512 B pages and confirm L2 safety.
   - Unmapping a slot (`msv80_live.py ovc-unmap <slot>`) instantly reverts Flash reads to stock.
3. **Closed-Loop & Abort Interlocks (Monitor via `BA 01 PEEK_BYTES` at 10–25 Hz):**
   - **Knock:** `LV_KNK`, `NL[0]`..`NL[5]`, `KNKS[0]`..`KNKS[5]` — abort & roll back immediately if knock activity spikes above baseline.
   - **Air-Fuel Ratio:** `LAMB_LS_UP[1]`, `LAMB_LS_UP[2]` vs `LAMB_BAS[0]`, `LAMB_BAS[1]` — abort if WOT lambda goes > +0.05 leaner than target.
   - **Fuel Trims:** `MFF_AD_ADD_MMV_REL[1]`, `MFF_AD_FAC_MMV_REL[1]`, `FAC_LAM_LIM[1]`, `FAC_LAM_LIM[2]` — large trims mean the **air/fuel model** is off, not the lambda target.
   - **Thermal / Oil:** `TCO`, `TIA`, `TOEL`, `P_OEL_IST`.
   - **DTC Watch:** Any `dtc_status` / `dtc_flag` byte in `signals.json` flipping nonzero during a pull.

---

## 2. Operating-Mode & Authority Checklist (*Check Before Assuming a Map Is Active!*)

MSV80 arbitrates between multiple operating modes. Always peek these flags alongside every log sample:

| Mode / Gate | Signal | Interpretation |
|---|---|---|
| Engine Running | `LV_ENG_RUN`, `STATE_ENG` | `LV_ENG_RUN == 1`, `STATE_ENG == 3` = normal running |
| Idle vs Off-Idle | `LV_IS`, `OPM_IS` | `LV_IS == 1` uses idle torque/spark reserve; `0` = part/full load |
| Valvetronic vs Throttled | `VVT_ACT`, `VVT_EMERG`, `VVT_FLT` | `VVT_ACT == 1` & `VVT_EMERG == 0` → `KF_ZW_VT98`/`KF_ZWOPT_VT`; throttled/limp → `KF_ZW_GD`/`KF_ZW_NL` |
| Ignition RON/Safe Blend | `F_ZW_RON_BLEND` | `0..255` linear blend between `*_S` (Safe/Layer) and main `98` base timing maps |
| Transmission Variant | `lv_at`, `GEAR` | `0 = MT` (`id_n_max_mt`), `1 = AT` (`id_n_max_at`) |
| DISA / VVT Air Model | `DISA_VVT_ENA`, `VIM_AV`, `VIMPWM_1`, `VIMPWM_2` | Confirms physical 3-stage flap actuation and active neural-net stage |
| Knock Active | `LV_KNK` | `1` = knock control actively pulling ignition below base map |

---

## 3. Core Subsystem Arbitration Chains

### A. Torque Request → Load / Air Charge → Breathing Actuators
```
Pedal (`PV_AV`)
  → Driver Torque Request → min(Torque Limiters, `KL_LAMX` (`0x8005D9C6`, 1×18, %), `KL_LAMX_FV` (`0x8005DA5E`, 1×18, %), Rev/Vmax Limiters)
  → Target Relative Air Charge (Rf)
  → Breathing Actuators:
      • Valvetronic Lift: `KF_VHUBMS` (`0x8005E552`, 6×6, kg), `KF_FLAEAN` (`0x8005C87E`, 16×16, mm*°CRK) → `ANG_EXC_VVL`
      • VANOS Intake/Exhaust: `KF_ESVNS` (`0x8005CC52`, 6×6, -), `KF_ASVNS` (`0x8005CBEE`, 6×6, -), `ip_cam_op_in_vvl` (`0x80043C78`, 1×6, °CRK)
        → `CAM_SP_IVVT_IN` / `PSN_CAM_IN_1`, `CAM_SP_IVVT_EX` / `PSN_CAM_EX_1`
      • DISA 3-Stage Manifold: `KF_DISA` (`0x80057EB2`, 8×6, -), `K_NKW_DISA1` (`0x80061B42`, stock=3270.0 rpm), `K_NKW_DISA2` (`0x80061B44`, stock=4470.0 rpm),
        `S_EISYEV_DISAISTON` (`0x80061B6F`, stock=1.0 -), `RFVISTNN_WEIGHTS` (`0x8006125C`, 6×40, -), `PIRGNN_WEIGHTS` (`0x80061640`, 6×40, -)
        → `VIMPWM_1`, `VIMPWM_2`, `VIM_AV`
  → Modeled Air Mass (`MAF_KGH_MES`, `LOAD_CLC`, `maf`)
```
*Key insight:* On N52, MSV80 uses **neural networks (`RFVISTNN_WEIGHTS`, `PIRGNN_WEIGHTS`)** plus MAF plausibility to model cylinder filling across DISA stages. Always align the breathing/air-charge model before tuning fuel or spark targets.

### B. Fueling & Closed-Loop Lambda
```
Modeled Air Mass (`MAF_KGH_MES`) / Target Lambda (`LAMB_BAS[0]`, `ip_lamb_sp_the_puc` (`0x80042848`, 1×4, -))
  → Base Fuel Mass → Cylinder Injection Time (`ti_1_0`..`ti_1_5`)
  × Closed-Loop Wideband Correction (`LAMB_LS_UP[1]`, `LAMB_LS_UP[2]`)
  → STFT / Integrator (`FAC_LAM_LIM[1]`, `FAC_LAM_LIM[2]`)
  → LTFT Additive/Multiplicative (`MFF_AD_ADD_MMV_REL[1]`, `MFF_AD_FAC_MMV_REL[1]`)
```
*Key insight:* Wideband O2 closed-loop runs continuously on N52. If actual AFR matches target AFR while STFT is `+10%`, **your fueling is NOT "fine"**—the DME's air/injector model is 10% off and open-loop transients/torque estimates are skewed.

### C. Ignition Timing & Optimal Torque Reference
```
Base Spark:
  • VVT Mode (VVT_ACT=1): blend(`KF_ZW_VT98` (`0x80061F16`, 20×16, °), `KF_ZW_VT98S` (`0x800620A2`, 20×16, °), `F_ZW_RON_BLEND`)
  • Throttled (VVT_ACT=0): blend(`KF_ZW_GD` (`0x80062292`, 20×16, °), `KF_ZW_GDS` (`0x8006241E`, 20×16, °), `F_ZW_RON_BLEND`)
  • WOT Full Load: `KF_ZW_VT_VL98` (`0x8006271E`, 20×4, °), `KF_ZW_GD_VL` (`0x800627A2`, 20×4, °)
  + Corrections: `KF_DZW_VNS_VT` (`0x8006295E`, 8×6, °), `KF_DZW_WL_VT` (`0x8006290E`, 8×6, °), `KF_DZW_TD98` (`0x80062206`, 8×8, °), `KF_DZW_KR_VT` (`0x80062A4E`, 8×6, °)
  - Knock Retard & Torque Interventions (clamped against `ip_iga_min_n_maf_opm_1` (`0x8004C80C`, 8×6, °CRK))
  → Actual Cylinder Spark (`IGA_IGC[0]`)

Torque-Efficiency Reference (DO NOT confuse with base spark!):
  • `KF_ZWOPT_VT` (`0x8005EC76`, 20×16, °) / `KF_ZWOPT_VTS` (`0x8005EE02`, 20×16, °) (VVT)
  • `KF_ZWOPT_GD` (`0x8005EF8E`, 20×16, °) / `KF_ZWOPT_GDS` (`0x8005F11A`, 20×16, °) (Throttled)
  Used to compute torque efficiency `eta(ZW_IST - ZW_OPT)`. Raising `KF_ZW_VT98` above `KF_ZWOPT_VT` clips efficiency at 1.0 or distorts reported torque!
```

### D. Limiters, Cooling & Oil
- **Rev Limiters:** `id_n_max_mt` (`0x80049B44`, 1×9, rpm), `id_n_max_at` (`0x80049ACC`, 1×9, rpm), `id_n_max_h_mt` (`0x80049B30`, 1×9, rpm), `id_n_max_h_at` (`0x80049B08`, 1×9, rpm), `id_n_max_h_at_man` (`0x80049B1C`, 1×9, rpm), `id_n_max_h_amt` (`0x80049AF4`, 1×9, rpm), `ip_n_max_1__tco` (`0x800411D0`, 1×4, rpm), `ip_n_max_2__tco` (`0x800411D8`, 1×4, rpm).
- **Speed Limiters (Vmax):** `c_vs_max_0_dft` (`0x80042306`, stock=206.0 km/h), `c_vs_max_1` (`0x80042307`, stock=235.0 km/h), `c_vs_max_2` (`0x80042308`, stock=250.0 km/h), `c_vs_max_3` (`0x80042309`, stock=243.0 km/h), `c_vs_max_hys` (`0x80042313`, stock=4.0 km/h).
- **Power Class / CAS Check:** `c_state_pow_clas_veh` (`0x80042191`, stock=2.0 -) (mismatch triggers DTC `2FA4` unless `lc_veh_pow_var_err_dis` (`0x80042402`, stock=0.0 -)=1).
- **Thermal & Oil:** `KF_EWPFCOOL` (`0x800552A6`, 8×6, -), `KF_GBTR` (`0x800574F2`, 8×6, -), `KF_OZTEMPMDL` (`0x800572FA`, 4×4, °C), `KF_POELREG_ERR` (`0x80057866`, 4×4, hPa).

---

## 4. Physical-Modification Order-of-Operations Playbooks

Always tune **model before targets** in this exact order:

### Mod 1: 3-Stage Intake Manifold (DISA Swap on 328i N52)
1. **Enable Hardware & Air-Charge Model:** Set `S_EISYEV_DISAISTON` (`0x80061B6F`, stock=1.0 -)=1, `S_DISAD_APP` (`0x8005BEB7`, stock=0.0 -)=0, `K_NKW_DISA1` (`0x80061B42`, stock=3270.0 rpm)=3270, `K_NKW_DISA2` (`0x80061B44`, stock=4470.0 rpm)=4470, load 330i `RFVISTNN_WEIGHTS` (`0x8006125C`, 6×40, -), `PIRGNN_WEIGHTS` (`0x80061640`, 6×40, -), `KF_DISA` (`0x80057EB2`, 8×6, -), and `ip_vim_1_sp` (`0x80041040`, 4×2, 0/1) / `ip_vim_2_sp` (`0x80041048`, 4×2, 0/1).
2. **Lift Full-Load Power Cap:** Update `KL_LAMX` (`0x8005D9C6`, 1×18, %), `KL_LAMX_2` (`0x8005DA12`, 1×18, %), `KL_LAMX_FV` (`0x8005DA5E`, 1×18, %), `KL_LAMX_FV_2` (`0x8005DAAA`, 1×18, %) to 330i filling curves.
3. **Verify Flap Switching & Trims:** Log `Nkw`, `VIMPWM_1`, `VIMPWM_2`, `MAF_KGH_MES`, `FAC_LAM_LIM[1]`, `FAC_LAM_LIM[2]` across a 2000–6500 RPM pull; confirm smooth airflow transitions at 3270 and 4470 RPM with trims within ±3%.
4. **Reconcile Spark & Torque Reference:** Update `KF_ZW_VT98` (`0x80061F16`, 20×16, °), `KF_ZW_VT_VL98` (`0x8006271E`, 20×4, °), and `KF_ZWOPT_VT` (`0x8005EC76`, 20×16, °) only after trims are clean and knock is zero.

### Mod 2: Headers / Catless Exhaust / High-Flow Intake
1. **Baseline Log:** Log RPM, Load, MAF, STFT/LTFT (Banks 1 & 2), Lambda target/actual, VANOS In/Ex, Ignition, Knock across part-throttle and WOT.
2. **Fix Air/Fuel Model First:** If STFT+LTFT drifts > ±4% in repeatable `(RPM, Load)` cells, correct airflow/VE tables (or MAF curve if intake housing diameter changed) before touching targets.
3. **Optimize VANOS & Breathing:** Sweep VANOS overlap/targets in ±3–4° CRK steps watching `MAF_KGH_MES` / `LOAD_CLC` at fixed RPM/WOT.
4. **Dial WOT Lambda & Ignition:** Target safe WOT lambda (~0.85–0.88 on NA N52) via `ip_lamb_sp_the_puc` (`0x80042848`, 1×4, -) / lambda tables, then advance `KF_ZW_VT98` (`0x80061F16`, 20×16, °) / `KF_ZW_VT_VL98` (`0x8006271E`, 20×4, °) in **+1.0° steps** (keeping `KF_ZWOPT_VT` (`0x8005EC76`, 20×16, °) ≥ base spark) stopping immediately at first knock activity (`LV_KNK`, `KNKS[0]`..`KNKS[5]`).

### Mod 3: Aftermarket Cams / Valvetrain
1. **Idle Stability First:** Stabilize idle airflow, VVT min lift, and idle target RPM (`N_SP_IS`) watching `LV_IS` and idle STFT.
2. **Re-Model Air Charge:** High-overlap cams alter scavenging and residual gas—re-dial air-charge / VE and VANOS targets across 1500–7000 RPM until STFT is within ±3%.
3. **Ignition & Rev Limit:** Dial spark carefully in the new torque peak RPM band; raise `id_n_max_mt` (`0x80049B44`, 1×9, rpm) / `id_n_max_at` (`0x80049ACC`, 1×9, rpm) only within verified mechanical spring/lifter limits.

---

## 5. Standard Live-Tuning Loop for an AI Agent

1. **Query:** `tuning_query.py diagnose <mod_or_symptom>` → get prioritized tables, exact RAM logging list, and mode flags.
2. **Plan OVC:** `tuning_query.py plan-ovc <table1> <table2>` → verify `l2_protected == false` and fit within ≤16 × 512 B slots.
3. **Log Baseline:** Stream `row_axis.ram_va`, `col_axis.ram_va`, mode flags, and downstream observables via `SID 0xBA` `PEEK_BYTES`.
4. **Locate Active Cells:** `tuning_query.py locate-cell <table_name> --row-val <r> --col-val <c>` → exact bracket `[r0..r1, c0..c1]` and `0xA0xxxxxx` byte addresses.
5. **Pre-Flight Check:** `tuning_query.py validate-edit <table_name> --row <r> --col <c> --new-val <v>` → verifies L2 safety & step bound, emits exact `msv80_live.py live-edit` bytes.
6. **Perturb & Verify:** Apply small step via OVC, re-log the exact same cell, confirm expected `downstream_ram` delta and zero knock/DTCs, then iterate or bake into a flashed `.0da` calibration.
