# BMW MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81 — Universal 6-Wire Bench Harness Guide

Wiring diagrams, real-hardware reference photo, and bring-up instructions for talking to a standalone **BMW MSV70, MSV80, MSV80.1, MSD80, or MSD81** DME on the bench.

> **Disclaimer:** These pinouts and diagrams are provided **"AS IS"** with no guarantee of accuracy across every model year, market, or hardware variant. Miswiring power or ground can **permanently destroy a DME or cable**. Always verify pin numbers and continuity with a multimeter before applying 12 V — use strictly at your own risk.

The **exact same 6-wire harness** has been verified directly on physical **MSV70, MSV80, and MSD81** DMEs:

- **Real Hardware Bench Photo (Ribbed Heatsink UP):** [bench_harness_wired.jpg](photos/bench_harness_wired.jpg)
- **Direct DME Male-Header Face View (Zero Mirroring Needed):** [msv80_dme_face_view.png](diagrams/msv80_dme_face_view.png) · [SVG](diagrams/msv80_dme_face_view.svg)
- **Standalone 6-Wire Bench Wiring Diagram:** [msv80_bench_wiring.png](diagrams/msv80_bench_wiring.png) · [SVG](diagrams/msv80_bench_wiring.svg)

![Direct DME Male-Header Pinout & 6-Wire Bench Routing (Heatsink UP)](diagrams/msv80_dme_face_view.png)

![Real hardware bench harness wired to small 58-pin DME bay](photos/bench_harness_wired.jpg)

---

## Key Architectural Findings

1. **The bench diagnostic & flashing bus is PT-CAN (500 kbps) — no JBE / KGM / CAS gateway required.**
   - Connect your USB-CAN / SocketCAN adapter (or an FTDI K+DCAN cable in 500 kbps D-CAN mode) directly to `X60001` Pins **1** and **14**.
   - On the bench, **MSV70, MSV80, MSV80.1, MSD80, and MSD81** all respond directly over PT-CAN (`0x6F1` target `0x12` → `0x612` source `0xF1`).
2. **All 6 required wires sit inside the Small 58-Pin Carrier Bay (`X60003`, `X60001`, `X60002`).**
   - Hold the DME with the **ribbed aluminum heatsink UP** and look straight into the connector face: you want the **narrower RIGHT bay** (`X60003` 6-pin wide blades on the left + two 26-pin blocks `X60001` top / `X60002` bottom on the right).
   - Leave the wide 88-pin left bay (`X60004`–`X60007`) completely disconnected.
3. **Only ONE ground wire is needed (`X60003` Pin 5), and leave `X60003` Pin 3 unconnected.**
   - All ground blades on `X60003` are internally commoned (`~0 Ω` continuity). Wiring a single ground to **Pin 5** (top-left of `X60003` with heatsink UP) is sufficient for bench diagnostics and flashing (~0.35–1.0 A draw).
   - **Why leave Pin 3 unconnected:** Some aftermarket MSD80/MSD81 pinouts list `X60003` Pin 3 as an additional +12 V feed, whereas on MSV80 Pin 3 is ground. Bench testing confirms **MSD81 does not need +12 V on Pin 3** for diagnostics or flashing — leaving Pin 3 open makes one single 6-wire harness safely drop-in across MSV70, MSV80/MSV80.1, MSD80, and MSD81 with zero risk of shorting +12 V to ground.
4. **`15WUP` (`X60002` Pin 1) is mandatory to wake PT-CAN.**
   - Without +12 V on `15WUP` (switched with Kl. 87), the DME stays asleep and ignores PT-CAN.
5. **Direct K+DCAN connection — no external terminating resistor needed.**
   - BMW K+DCAN cables already include an internal 120 Ω terminating resistor and connect directly to `X60001` Pins **14** (`PT-CAN H`) and **1** (`PT-CAN L`). *(If using a raw USB-CAN / SocketCAN adapter instead of K+DCAN, enable your adapter's internal termination if needed.)*

---

## Universal 6-Wire Bench Pinout (Small 58-Pin Bay, Heatsink UP)

Looking **straight into the DME male pins** with the **ribbed aluminum heatsink UP** (matching [bench_harness_wired.jpg](photos/bench_harness_wired.jpg)):

| Connector | Physical Position (Heatsink UP) | Pin | Signal | Bench Connection |
|---|---|---:|---|---|
| **`X60003`** (6-pin black wide blades) | **Bottom-left** (below wider gap) | **1** | Supply, Terminal 30 (`Kl. 30`) | **+12 V constant** (via 5–10 A fuse) |
| **`X60003`** (6-pin black wide blades) | **Bottom-right** (below wider gap) | **2** | Supply, Terminal 87 (`Kl. 87`) | **+12 V switched** (Ignition toggle ON) |
| **`X60003`** (6-pin black wide blades) | **Middle-left** (above wider gap) | **3** | *(Family-dependent)* | **LEAVE UNCONNECTED** (universal multi-DME safety) |
| **`X60003`** (6-pin black wide blades) | **Top-left** (above wider gap) | **5** | Ground, Terminal 31 (`Kl. 31`) | **Bench PSU GND (-)** *(Pins 4 & 6 are internally commoned)* |
| **`X60001`** (Upper 26-pin, **black** plug) | **Bottom-left** (next to `X60003`) | **1** | **PT-CAN Low** (`PT_CAN_L`) | **CAN_L** (or OBD-II **Pin 14**) |
| **`X60001`** (Upper 26-pin, **black** plug) | **Top-left** (next to `X60003`) | **14** | **PT-CAN High** (`PT_CAN_H`) | **CAN_H** (or OBD-II **Pin 6**) |
| **`X60002`** (Lower 26-pin, **white/grey** plug) | **Bottom-left** (next to `X60003`) | **1** | Terminal 15 Wake-Up (`15WUP`) | **+12 V switched** (tied with Kl. 87 on Ignition toggle) |

---

## Diagnostic Interface Wiring

### Option A — Direct USB-CAN / SocketCAN Adapter (CANable, PCAN-USB, Kvaser, etc.)
| Adapter Pin | Connect To |
|---|---|
| `CAN_H` | `X60001` Pin **14** (`PT_CAN_H`) |
| `CAN_L` | `X60001` Pin **1** (`PT_CAN_L`) |
| `GND` | Bench PSU GND (`X60003` Pin 5) |

### Option B — Female OBD-II Pigtail (FTDI BMW K+DCAN USB Cable)
Configure your K+DCAN cable in **D-CAN (500 kbps)** mode (pins 7 & 8 unbridged) and **set FTDI latency timer = 1 ms** (see [docs/KDCAN_SETUP.md](../docs/KDCAN_SETUP.md)):

| OBD-II Female Pin | Signal | Connect To |
|---:|---|---|
| **6** | D-CAN High (500 kbps) | `X60001` Pin **14** (`PT_CAN_H`) |
| **14** | D-CAN Low (500 kbps) | `X60001` Pin **1** (`PT_CAN_L`) |
| **16** | +12 V Power (cable transceiver) | Bench PSU **+12 V constant** (fused) |
| **4 & 5** | Signal / Chassis Ground | Bench PSU **GND** |
| **1** *(optional)* | Ignition Sense (Kl. 15) | Bench **+12 V switched** |

---

## Pre-Power Multimeter Checks (Mandatory!)

1. **Verify `X60003` polarity before energizing:** With heatsink UP, **Pins 1 & 2** sit **below the wider plastic gap** (bottom row). Measure resistance between Pin 1 ↔ Pin 5 and Pin 2 ↔ Pin 5 — they MUST NOT be shorted (`0 Ω`) to ground! Confirm Pin 5 reads `~0 Ω` to the DME aluminum case/ground plane.
2. **Verify PT-CAN wiring polarity:** Confirm `X60001` Pin **14** (`PT-CAN H`) goes to OBD Pin **6** / `CAN_H` and Pin **1** (`PT-CAN L`) goes to OBD Pin **14** / `CAN_L` (with your K+DCAN cable connected and power OFF, you will see ~120 Ω from the cable's internal termination).
3. **Power supply settings:** Set bench PSU to **12.5–13.5 V** (use **13.5 V** when flashing) with a **3–5 A** current limit. Idle draw with ignition ON is ~0.3–0.5 A; flashing draws ~0.5–1.0 A.

---

## Quick Smoke Test

**Read-only CBOOT inspection (works on stock locked DMEs, zero writes):**
```bash
# Over FTDI K+DCAN cable:
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect

# Over Linux SocketCAN (bring up can0 at 500 kbps first):
sudo ip link set can0 up type can bitrate 500000
python3 dev_mode_enable/flash_dev_mode.py --can-channel can0 --inspect
```
