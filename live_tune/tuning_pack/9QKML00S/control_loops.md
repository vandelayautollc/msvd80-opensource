# BMW MSV80 (`9QKML00S`) Live-Tuning Control Architecture & Mod Playbook

> **Reverse-Engineering & Safety Disclaimer:** All calibration addresses, RAM signals, scaling equations, and control-loop notes in this Tuning Control Pack were reverse-engineered from TriCore disassembly, Unicorn emulation, KWP2000 DID cross-checks, and bench hardware testing. They are **not** official BMW/Siemens/Continental documentation. Confidence tiers are recorded per entry in `tuning_tables.json`, `all_tables.json`, `tuning_scalars.json`, and `signals.json`. Always verify behavior in the emulator (`emu/tc1796_emu.py`) and with live logging on user-owned hardware before relying on any edit.
>
> Use `python3 live_tune/tuning_query.py` to query tables, decode exact cell addresses, pack 512 B OVC slots, and pre-flight validate every edit.

---

## 1. Hard Live-Tuning Guardrails (`SID 0xBA` + TC1796 DMU OVC)

1. **NEVER OVC-map or poke Level-2 runtime checksum calibration ranges:**
   - Forbidden CAL L2 window(s): `0x80042F20..0x80043944` (mirrors `0xA004xxxx`).
   - Also avoid live-editing EGAS Level-2 monitoring maps (`*_mon`, `*_mon2` — `mon_level2: true`) unless intentionally matching torque-monitoring limits, or the DME will trip EGAS torque plausibility limp mode.
2. **TC1796 DMU OVC Hardware Budget:**
   - Maximum **16 slots × 512 B** (`0xC000C000..0xC000DFFF`), aligned to `0x200` boundaries (`0xA0xxxxxx`).
   - Always run `tuning_query.py plan-ovc <tables...>` first to pack adjacent tables into shared 512 B pages and confirm L2 safety.
   - Unmapping a slot (`msv80_live.py ovc-unmap <slot>`) instantly reverts Flash reads to stock.
3. **Closed-Loop & Abort Interlocks (Monitor via `BA 01 PEEK_BYTES` at 10–25 Hz):**
   - **Knock:** `LV_KNK` (`0xD00076C7`, DID `0x5A36`, 0/1), `NL[0]` (`0xD0008870`, DID `0x5A37`, V)..`NL[5]` (`0xD000887A`, DID `0x5A3A`, V), `KNKS[0]` (`0xD0009CF0`, DID `0x5A3D`, V)..`KNKS[5]` (`0xD0009CFA`, DID `0x5A3F`, V) — abort & roll back immediately if knock activity spikes above baseline.
   - **Air-Fuel Ratio:** `LAMB_LS_UP[1]` (`0xD0005B04`, DID `0x5A50`, -), `LAMB_LS_UP[2]` (`0xD0005E38`, DID `0x5A51`, -) vs `LAMB_BAS[0]` (`0xD000A804`, DID `0x4704`, -), `LAMB_BAS[1]` (`0xD000A8E4`, DID `0x4705`, -) — abort if WOT lambda goes > +0.05 leaner than target.
   - **Fuel Trims:** `MFF_AD_ADD_MMV_REL[1]` (`0xD000A7F2`, DID `0x5A83`, mg/stk), `MFF_AD_FAC_MMV_REL[1]` (`0xD000A7F4`, DID `0x5A85`, %), `FAC_LAM_LIM[1]` (`0xD0005862`, DID `0x5A81`, %), `FAC_LAM_LIM[2]` (`0xD00059DA`, DID `0x5A82`, %) — large trims mean the **air/fuel model** is off, not the lambda target.
   - **Thermal / Oil:** `TCO` (`0xD00068FD`, DID `0x4300`, °C), `TIA` (`0xD0007497`, DID `0x4200`, °C), `TOEL` (`0xC0000824`, DID `0x4402`, °C), `P_OEL_IST` (`0xD000C1D2`, DID `0x5A25`, hPa).
   - **DTC Watch:** Any `dtc_status` / `dtc_flag` byte in `signals.json` flipping nonzero during a pull.

---

## 2. Operating-Mode & Authority Checklist (*Check Before Assuming a Map Is Active!*)

MSV80 arbitrates between multiple operating modes. Always peek these flags alongside every log sample:

| Mode / Gate | Signal | Interpretation |
|---|---|---|
| Engine Running | `LV_ENG_RUN` (`0xD0007651`, 0/1), `STATE_ENG` (`0xD0006A6C`, enum) | `LV_ENG_RUN == 1`, `STATE_ENG == 3` = normal running |
| Idle vs Off-Idle | `LV_IS` (`0xD0007652`, DID `0x4809`, 0/1), `OPM_IS` (`0xD0006ACB`, enum) | `LV_IS == 1` uses idle torque/spark reserve; `0` = part/full load |
| Valvetronic vs Throttled | `VVT_ACT` (`0xD000C23E`, 0/1), `VVT_EMERG` (`0xC0004028`, 0/1), `VVT_FLT` (`0xD000C2A5`, 0/1) | `VVT_ACT == 1` & `VVT_EMERG == 0` → `KF_ZW_VT98`/`KF_ZWOPT_VT`; throttled/limp → `KF_ZW_GD`/`KF_ZW_NL` |
| Ignition RON/Safe Blend | `F_ZW_RON_BLEND` (`0xD000C472`, 0..255) | `0..255` linear blend between `*_S` (Safe/Layer) and main `98` base timing maps |
| Transmission Variant | `lv_at` (`0xD00071B7`, 0/1), `GEAR` (`0xD000760E`, gear) | `0 = MT` (`id_n_max_mt`), `1 = AT` (`id_n_max_at`) |
| DISA / VVT Air Model | `DISA_VVT_ENA` (`0xC0000790`, flags), `VIM_AV` (`0xD00088FA`, DID `0x4610`, %), `VIMPWM_1` (`0xD00088FC`, DID `0x5A71`, %), `VIMPWM_2` (`0xD00088FE`, DID `0x5A72`, %) | Confirms physical 3-stage flap actuation and active neural-net stage |
| Knock Active | `LV_KNK` (`0xD00076C7`, DID `0x5A36`, 0/1) | `1` = knock control actively pulling ignition below base map |

---

## 3. Core Subsystem Arbitration Chains

### A. Torque Request → Load / Air Charge → Breathing Actuators
```
Pedal (`PV_AV` (`0xD0007461`, DID `0x480B`, %))
  → Driver Torque Request → min(Torque Limiters, `KL_LAMX` (`0x80060BB6`, 1×18, %), `KL_LAMX_FV` (`0x80060C4E`, 1×18, %), Rev/Vmax Limiters)
  → Target Relative Air Charge (Rf)
  → Breathing Actuators:
      • Valvetronic Lift: `KF_VHUBMS` (`0x800603C6`, 6×6, kg), `KF_FLAEAN` (`0x800675FA`, 16×16, mm*°CRK) → `ANG_EXC_VVL` (`0xD00084A6`, DID `0x4500`, Grad)
      • VANOS Intake/Exhaust: `KF_ESVNS` (`0x800679CE`, 6×6, -), `KF_ASVNS` (`0x8006796A`, 6×6, -), `ip_cam_op_in_vvl` (`0x80052A70`, 1×6, °CRK)
        → `CAM_SP_IVVT_IN` (`0xD000820C`, DID `0x4505`, °CRK) / `PSN_CAM_IN_1` (`0xD000AC04`, DID `0x4506`, °CRK), `CAM_SP_IVVT_EX` (`0xD0007334`, DID `0x5A94`, °CRK) / `PSN_CAM_EX_1` (`0xD000AC20`, DID `0x4507`, °CRK)
      • DISA 3-Stage Manifold: `KF_DISA` (`0x80067DC6`, 8×6, -), `K_NKW_DISA1` (`0x8005BB96`, stock=4500.0 rpm), `K_NKW_DISA2` (`0x8005BB98`, stock=32767.0 rpm),
        `S_EISYEV_DISAISTON` (`0x8005BBC3`, stock=0.0 -), `RFVISTNN_WEIGHTS` (`0x8005B2B0`, 6×40, -), `PIRGNN_WEIGHTS` (`0x8005B694`, 6×40, -)
        → `VIMPWM_1` (`0xD00088FC`, DID `0x5A71`, %), `VIMPWM_2` (`0xD00088FE`, DID `0x5A72`, %), `VIM_AV` (`0xD00088FA`, DID `0x4610`, %)
  → Modeled Air Mass (`MAF_KGH_MES` (`0xD000823A`, DID `0x4203`, kg/h), `LOAD_CLC` (`0xD0007AF7`, DID `0x5A4B`, %), `maf` (`0xD0007608`, mg/stk))
```
*Key insight:* On N52, MSV80 uses **neural networks (`RFVISTNN_WEIGHTS`, `PIRGNN_WEIGHTS`)** plus MAF plausibility to model cylinder filling across DISA stages. Always align the breathing/air-charge model before tuning fuel or spark targets.

### B. Fueling & Closed-Loop Lambda
```
Modeled Air Mass (`MAF_KGH_MES` (`0xD000823A`, DID `0x4203`, kg/h)) / Target Lambda (`LAMB_BAS[0]` (`0xD000A804`, DID `0x4704`, -), `ip_lamb_sp_the_puc` (`0x800409F8`, 1×4, -))
  → Base Fuel Mass → Cylinder Injection Time (`ti_1_0` (`0xD00065D8`, DID `0x5A42`, ms)..`ti_1_5` (`0xD0006650`, DID `0x5A45`, ms))
  × Closed-Loop Wideband Correction (`LAMB_LS_UP[1]` (`0xD0005B04`, DID `0x5A50`, -), `LAMB_LS_UP[2]` (`0xD0005E38`, DID `0x5A51`, -))
  → STFT / Integrator (`FAC_LAM_LIM[1]` (`0xD0005862`, DID `0x5A81`, %), `FAC_LAM_LIM[2]` (`0xD00059DA`, DID `0x5A82`, %))
  → LTFT Additive/Multiplicative (`MFF_AD_ADD_MMV_REL[1]` (`0xD000A7F2`, DID `0x5A83`, mg/stk), `MFF_AD_FAC_MMV_REL[1]` (`0xD000A7F4`, DID `0x5A85`, %))
```
*Key insight:* Wideband O2 closed-loop runs continuously on N52. If actual AFR matches target AFR while STFT is `+10%`, **your fueling is NOT "fine"**—the DME's air/injector model is 10% off and open-loop transients/torque estimates are skewed.

### C. Ignition Timing & Optimal Torque Reference
```
Base Spark:
  • VVT Mode (VVT_ACT=1): blend(`KF_ZW_VT98` (`0x800596B6`, 20×16, °), `KF_ZW_VT98S` (`0x80059842`, 20×16, °), `F_ZW_RON_BLEND` (`0xD000C472`, 0..255))
  • Throttled (VVT_ACT=0): blend(`KF_ZW_GD` (`0x80059A32`, 20×16, °), `KF_ZW_GDS` (`0x80059BBE`, 20×16, °), `F_ZW_RON_BLEND` (`0xD000C472`, 0..255))
  • WOT Full Load: `KF_ZW_VT_VL98` (`0x80059EBE`, 20×4, °), `KF_ZW_GD_VL` (`0x80059F42`, 20×4, °)
  + Corrections: `KF_DZW_VNS_VT` (`0x8005A0FE`, 8×6, °), `KF_DZW_WL_VT` (`0x8005A0AE`, 8×6, °), `KF_DZW_TD98` (`0x800599A6`, 8×8, °), `KF_DZW_KR_VT` (`0x8005A1EE`, 8×6, °)
  - Knock Retard & Torque Interventions (clamped against `ip_iga_min_n_maf_opm_1` (`0x8004C448`, 8×6, °CRK))
  → Actual Cylinder Spark (`IGA_IGC[0]` (`0xD000765A`, DID `0x5A49`, °CRK))

Torque-Efficiency Reference (DO NOT confuse with base spark!):
  • `KF_ZWOPT_VT` (`0x8005A4DE`, 20×16, °) / `KF_ZWOPT_VTS` (`0x8005A66A`, 20×16, °) (VVT)
  • `KF_ZWOPT_GD` (`0x8005A7F6`, 20×16, °) / `KF_ZWOPT_GDS` (`0x8005A982`, 20×16, °) (Throttled)
  Used to compute torque efficiency `eta(ZW_IST - ZW_OPT)`. Raising `KF_ZW_VT98` above `KF_ZWOPT_VT` clips efficiency at 1.0 or distorts reported torque!
```

### D. Limiters, Cooling & Oil
- **Rev Limiters:** `id_n_max_mt` (`0x80049618`, 1×9, rpm), `id_n_max_at` (`0x800495A0`, 1×9, rpm), `id_n_max_h_mt` (`0x80049604`, 1×9, rpm), `id_n_max_h_at` (`0x800495DC`, 1×9, rpm), `id_n_max_h_at_man` (`0x800495F0`, 1×9, rpm), `id_n_max_h_amt` (`0x800495C8`, 1×9, rpm), `ip_n_max_1__tco` (`0x80041648`, 1×4, rpm), `ip_n_max_2__tco` (`0x80041650`, 1×4, rpm).
- **Speed Limiters (Vmax):** `c_vs_max_0_dft` (`0x800427F0`, stock=206.0 km/h), `c_vs_max_1` (`0x800427F1`, stock=235.0 km/h), `c_vs_max_2` (`0x800427F2`, stock=250.0 km/h), `c_vs_max_3` (`0x800427F3`, stock=243.0 km/h), `c_vs_max_hys` (`0x800427FE`, stock=4.0 km/h).
- **Power Class / CAS Check:** `c_state_pow_clas_veh` (`0x8004267A`, stock=1.0 -) (mismatch triggers DTC `2FA4` unless `lc_veh_pow_var_err_dis` (`0x800428FD`, stock=0.0 -)=1).
- **Thermal & Oil:** `KF_EWPFCOOL` (`0x80058B06`, 8×6, -), `KF_GBTR` (`0x80058B9A`, 8×6, -), `KF_OZTEMPMDL` (`0x800583F6`, 4×4, °C), `KF_POELREG_ERR` (`0x80058752`, 4×4, hPa).

---

## 4. Physical-Modification Order-of-Operations Playbooks

Always tune **model before targets** in this exact order:

### Mod 1: 3-Stage Intake Manifold (DISA Swap on 328i N52)
1. **Enable Hardware & Air-Charge Model:** Set `S_EISYEV_DISAISTON` (`0x8005BBC3`, stock=0.0 -)=1, `S_DISAD_APP` (`0x8005C96B`, stock=1.0 -)=0, `K_NKW_DISA1` (`0x8005BB96`, stock=4500.0 rpm)=3270, `K_NKW_DISA2` (`0x8005BB98`, stock=32767.0 rpm)=4470, load 330i `RFVISTNN_WEIGHTS` (`0x8005B2B0`, 6×40, -), `PIRGNN_WEIGHTS` (`0x8005B694`, 6×40, -), `KF_DISA` (`0x80067DC6`, 8×6, -), and `ip_vim_1_sp` / `ip_vim_2_sp`.
2. **Lift Full-Load Power Cap:** Update `KL_LAMX` (`0x80060BB6`, 1×18, %), `KL_LAMX_2` (`0x80060C02`, 1×18, %), `KL_LAMX_FV` (`0x80060C4E`, 1×18, %), `KL_LAMX_FV_2` (`0x80060C9A`, 1×18, %) to 330i filling curves.
3. **Verify Flap Switching & Trims:** Log `Nkw` (`0xD000C1BC`, rpm), `VIMPWM_1` (`0xD00088FC`, DID `0x5A71`, %), `VIMPWM_2` (`0xD00088FE`, DID `0x5A72`, %), `MAF_KGH_MES` (`0xD000823A`, DID `0x4203`, kg/h), `FAC_LAM_LIM[1]` (`0xD0005862`, DID `0x5A81`, %), `FAC_LAM_LIM[2]` (`0xD00059DA`, DID `0x5A82`, %) across a 2000–6500 RPM pull; confirm smooth airflow transitions at 3270 and 4470 RPM with trims within ±3%.
4. **Reconcile Spark & Torque Reference:** Update `KF_ZW_VT98` (`0x800596B6`, 20×16, °), `KF_ZW_VT_VL98` (`0x80059EBE`, 20×4, °), and `KF_ZWOPT_VT` (`0x8005A4DE`, 20×16, °) only after trims are clean and knock is zero.

### Mod 2: Headers / Catless Exhaust / High-Flow Intake
1. **Baseline Log:** Log RPM, Load, MAF, STFT/LTFT (Banks 1 & 2), Lambda target/actual, VANOS In/Ex, Ignition, Knock across part-throttle and WOT.
2. **Fix Air/Fuel Model First:** If STFT+LTFT drifts > ±4% in repeatable `(RPM, Load)` cells, correct airflow/VE tables (or MAF curve if intake housing diameter changed) before touching targets.
3. **Optimize VANOS & Breathing:** Sweep VANOS overlap/targets in ±3–4° CRK steps watching `MAF_KGH_MES` (`0xD000823A`, DID `0x4203`, kg/h) / `LOAD_CLC` (`0xD0007AF7`, DID `0x5A4B`, %) at fixed RPM/WOT.
4. **Dial WOT Lambda & Ignition:** Target safe WOT lambda (~0.85–0.88 on NA N52) via `ip_lamb_sp_the_puc` (`0x800409F8`, 1×4, -) / lambda tables, then advance `KF_ZW_VT98` (`0x800596B6`, 20×16, °) / `KF_ZW_VT_VL98` (`0x80059EBE`, 20×4, °) in **+1.0° steps** (keeping `KF_ZWOPT_VT` (`0x8005A4DE`, 20×16, °) ≥ base spark) stopping immediately at first knock activity (`LV_KNK` (`0xD00076C7`, DID `0x5A36`, 0/1), `KNKS[0]` (`0xD0009CF0`, DID `0x5A3D`, V)..`KNKS[5]` (`0xD0009CFA`, DID `0x5A3F`, V)).

### Mod 3: Aftermarket Cams / Valvetrain
1. **Idle Stability First:** Stabilize idle airflow, VVT min lift, and idle target RPM (`N_SP_IS` (`0xD0008360`, DID `0x4808`, rpm)) watching `LV_IS` (`0xD0007652`, DID `0x4809`, 0/1) and idle STFT.
2. **Re-Model Air Charge:** High-overlap cams alter scavenging and residual gas—re-dial air-charge / VE and VANOS targets across 1500–7000 RPM until STFT is within ±3%.
3. **Ignition & Rev Limit:** Dial spark carefully in the new torque peak RPM band; raise `id_n_max_mt` (`0x80049618`, 1×9, rpm) / `id_n_max_at` (`0x800495A0`, 1×9, rpm) only within verified mechanical spring/lifter limits.

---

## 5. Standard Live-Tuning Loop for an AI Agent

1. **Query:** `tuning_query.py diagnose <mod_or_symptom>` → get prioritized tables, exact RAM logging list, and mode flags.
2. **Plan OVC:** `tuning_query.py plan-ovc <table1> <table2>` → verify `l2_protected == false` and fit within ≤16 × 512 B slots.
3. **Log Baseline:** Stream `row_axis.ram_va`, `col_axis.ram_va`, mode flags, and downstream observables via `SID 0xBA` `PEEK_BYTES`.
4. **Locate Active Cells:** `tuning_query.py locate-cell <table_name> --row-val <r> --col-val <c>` → exact bracket `[r0..r1, c0..c1]` and `0xA0xxxxxx` byte addresses.
5. **Pre-Flight Check:** `tuning_query.py validate-edit <table_name> --row <r> --col <c> --new-val <v>` → verifies L2 safety & step bound, emits exact `msv80_live.py live-edit` bytes.
6. **Perturb & Verify:** Apply small step via OVC, re-log the exact same cell, confirm expected `downstream_ram` delta and zero knock/DTCs, then iterate or bake into a flashed `.0da` calibration.
