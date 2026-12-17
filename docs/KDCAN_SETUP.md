# BMW FTDI K+DCAN Cable Setup Guide

Using a BMW USB K+DCAN cable (`--kdcan /dev/ttyUSB0`) for flashing and live tuning (`SID 0xBA`) requires **two mandatory settings**:
1. **D-CAN (500 kbps) mode** (pins 7 & 8 unbridged on switchable cables)
2. **FTDI USB Latency Timer = 1 ms** (the OS default of **16 ms** adds 16–32 ms of dead time to *every single* KWP2000 request/response — making flashes 10× slower and causing keep-alive / ISO-TP timeouts!)

---

## 1. Hardware Requirements

- **Use a genuine FTDI (`FT232RL` or `FT232RQ`) K+DCAN cable** (e.g., BimmerGeeks Pro K+DCAN or verified FTDI-chip INPA K+DCAN cable).
  - Avoid cheap **CH340 / PL2303** clone cables — they lack configurable 1 ms FTDI latency timers and frequently drop multi-frame ISO-TP / `0x36` TransferData chunks.
- **Pin 7–8 Switch Position:**
  - **D-CAN mode (pins 7 & 8 UNBRIDGED / open):** Required for **all bench flashing** (MSV70, MSV80, MSV80.1, MSD80, MSD81 over PT-CAN) and for **in-car OBD-II on 03/2007+ E-series vehicles**.
  - **Pre-03/2007 In-Car Caveat (Early E90/E60 MSV70):** Early pre-03/2007 vehicles route OBD-II diagnostics over **K-Line** rather than D-CAN. `dev_mode_enable/kdcan_uds.py` currently opens in 115200 8N1 D-CAN mode — use the 6-wire PT-CAN bench harness (or a D-CAN adapter directly on PT-CAN) for pre-03/2007 MSV70 DMEs.

---

## 2. Linux Setup (Recommended)

### Step A: Check the USB-Serial Device & FTDI Chip
Plug in your K+DCAN cable and run:
```bash
lsusb | grep -i ftdi
ls -l /dev/ttyUSB*
```
Expected: `0403:6001 Future Technology Devices International, Ltd FT232 Serial (UART) IC` and `/dev/ttyUSB0`.

### Step B: Set FTDI Latency Timer to 1 ms (Immediate)
```bash
echo 1 | sudo tee /sys/bus/usb-serial/devices/ttyUSB0/latency_timer
cat /sys/bus/usb-serial/devices/ttyUSB0/latency_timer   # must print: 1
```

### Step C: Make 1 ms Latency + Non-Root Permissions Persistent (`udev` Rule)
Create `/etc/udev/rules.d/99-bmw-kdcan.rules` so every time you plug the cable in, Linux automatically sets `latency_timer=1`, grants access to your user group, and stops ModemManager from probing the cable during flashing:

```bash
sudo tee /etc/udev/rules.d/99-bmw-kdcan.rules >/dev/null <<'EOF'
# BMW FTDI K+DCAN cable: 1 ms latency timer, group access, ignore ModemManager
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", \
    MODE="0666", ENV{ID_MM_DEVICE_IGNORE}="1"
ACTION=="add", SUBSYSTEM=="usb-serial", DRIVER=="ftdi_sio", \
    ATTRS{idVendor}=="0403", ATTRS{idProduct}=="6001", \
    ATTR{latency_timer}="1"
EOF

sudo udevadm control --reload-rules
sudo udevadm trigger
```

Add your user to the serial group (`dialout` on Debian/Ubuntu, `uucp` on Arch):
```bash
# Debian / Ubuntu:
sudo usermod -aG dialout "$USER"
# Arch / Manjaro:
sudo usermod -aG uucp "$USER"
```
Log out and back in (or replug the cable) and confirm `cat /sys/bus/usb-serial/devices/ttyUSB0/latency_timer` returns **`1`**.

---

## 3. Windows / WSL2 Setup

1. Install the official **FTDI VCP drivers** (`ftdichip.com`).
2. Open **Device Manager → Ports (COM & LPT) → USB Serial Port (COMx) → Properties → Port Settings → Advanced**.
3. Change **BM Options → Latency Timer (msec)** from `16` to **`1`**.
4. Click **OK** and unplug/replug the cable.
5. **If running our Python scripts inside WSL2:** Use [`usbipd-win`](https://github.com/dorssel/usbipd-win) to attach the FTDI USB device directly into WSL2 (`usbipd attach --wsl --busid <BUSID>`), then apply the Linux `latency_timer=1` command from Section 2 inside WSL2.

---

## 4. Cable & DME Smoke Test (Read-Only)

With your DME powered on the bench (12.5–13.5 V, `15WUP` ON, 120 Ω resistor across PT-CAN H/L) or in-car (KL15 ignition ON, engine OFF):

```bash
python3 dev_mode_enable/flash_dev_mode.py --kdcan /dev/ttyUSB0 --inspect
```

A healthy cable + DME immediately prints the DME family, installed CBOOT CRC-32 classification (`stock` vs. `dev_mode_ours`), and SBOOT OTP state without writing a single byte to flash.

### Quick Troubleshooting
- **No response / timeout on `--inspect`:**
  1. Check `cat /sys/bus/usb-serial/devices/ttyUSB0/latency_timer` is `1`.
  2. Verify pin 7–8 switch is in **D-CAN (unbridged)** position.
  3. On bench: verify `+12 V` on OBD Pin 16 (cable LED lit), `+12 V` on `X60002` Pin 1 (`15WUP`), and **~120 Ω** resistance across PT-CAN H/L (`X60001` Pins 14 ↔ 1) with power OFF.
  4. Try swapping PT-CAN H / L if you see zero bus traffic (inverted CAN H/L produces silent timeouts).
- **Random disconnects mid-flash:** Check that `ModemManager` is not probing `/dev/ttyUSB0`, power supply is ≥ 13.5 V, and FTDI latency timer is `1`.
