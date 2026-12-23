#!/usr/bin/env python3
"""Enable development-mode / service flashing (and optional live-tune ASW) on user-owned MSV70/MSV80/MSD80/MSD81 DMEs.

Three backends are provided:
  --emulate [RAW]   Use the Unicorn TC1796 emulator (validation/dry run).
  --can-channel IF  Use Linux SocketCAN (e.g. can0) on real hardware.
  --kdcan PORT      Use a BMW FTDI K+DCAN cable (e.g. /dev/ttyUSB0) on real hardware.

The real-hardware and emulator flows both authenticate via BMW's standard
Level 3 RSA-512 (e=7) programming handshake (1A 89 -> 31 07 03 -> 31 08 -> 10 85)
matching CBOOT's embedded Level 3 public key (SGIDC.as2 / AB0238). Use
--skip-session if you have already entered programming session 0x85/0x86.

Stage 1 — Program + patched staged CBOOT (byte-for-byte identical over CAN and emulator):
  1A 89                      read 4-byte ECU serial (resp[7:11])
  31 07 03 <userID 4B>       request Level 3 auth challenge (71 07 <8B>)
  31 08 00 00 00 10 <64B>    MD5 + raw RSA-512 signature (polled until 71 08 01)
  10 85                      programming session (50 85)
  31 02 08 00 00             RoutineControl eraseMemory (polled until 71 02 01)
  34/36/37                   program block 5 (0x80020000..0x8003FFFF)
  34/36/37                   program block 9 (0x80040000..0x8007FFFF; patched staged CBOOT + spare copies)
  34/36/37                   program blocks 6-8 (0x80080000..0x801FFFFF; ASW + redirected RSA table)
  31 09 02                   CheckSignature/Activate Program (polled): verifies ASW CRC-32,
                             redirected RSA-1024, and staged CBOOT CRC-32, writes 0x801FFD00 /
                             0x801FFE00 / 0x8007FE00, and triggers SBOOT reset handoff (0x201)
                             so SBOOT copies modified staged CBOOT to 0x8000C000..0x8001FDFF.

Optional --live-tune (MSV80 9QKML00S/9QKMI20S, MSD80 4DCI8A0S, MSD81 4CCIJE0S/4CCIMC0S):
  Because stock CBOOT enforces RSA-1024 over ASW during Stage 1, installing the
  SID 0xBA live-tune + peek/poke ASW patch on a stock DME runs two program passes:
    Stage 1a — stock-signed ASW + patched staged CBOOT -> SBOOT installs dev-mode CBOOT.
    Stage 1b — live-tune patched ASW + patched staged CBOOT -> verified by dev-mode CBOOT.
  Pass --already-dev-mode with --live-tune to skip Stage 1a on an already-unlocked DME.

Stage 2 (optional via --cal PATH) — Calibration block 9 flash so CBOOT boots ASW:
  1A 89 / 31 07 / 31 08 / 10 85  re-authenticate on newly installed patched CBOOT
  31 02 04 00 00             erase calibration block 9 only (polled until 71 02 01)
  34/36/37                   program block 9 (0x80040000..0x8007FFFF) from calibration .0da/.bin
  31 09 04                   CheckSignature/Activate Calibration (polled until 71 09 01;
                             patched CBOOT skips RSA and writes 0x8007FD00 / 0x8007FE00)
  11 01                      optional ECU hard reset -> CBOOT boots cleanly into ASW.
"""
from __future__ import annotations

import argparse
import select
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_payload import (  # noqa: E402
    CBOOT_LEN,
    DEFAULT_PROFILE,
    PROFILES,
    assemble_stock_flash,
    build_dev_mode_payload,
    load_cal_block,
)
from cboot_inspect import format_cboot_report, inspect_cboot  # noqa: E402
from in_car import FUNC_ADDR, InCarBusManager  # noqa: E402
from msv80_auth import authenticate_and_enter_programming  # noqa: E402
from workspace_paths import find_sboot  # noqa: E402

TESTER_ID = 0x6F1
ECU_ID = 0x612


class SocketCanUds:
    """Minimal BMW-FAST/ISO-TP UDS client over Linux SocketCAN (no external deps)."""

    def __init__(self, channel: str = "can0", target: int = 0x12):
        self.target = target
        self.keepalive_cb = None
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        # Filter in-kernel to DME response ID (0x612) only so cyclic in-car
        # PT-CAN/D-CAN traffic cannot overflow the socket buffer or stall ISO-TP.
        can_filter = struct.pack("=II", ECU_ID, 0x7FF)
        self.sock.setsockopt(socket.SOL_CAN_RAW, socket.CAN_RAW_FILTER, can_filter)
        self.sock.bind((channel,))
        self.sock.setblocking(False)

    def close(self) -> None:
        self.sock.close()

    def _tick_keepalive(self) -> None:
        if self.keepalive_cb is not None:
            self.keepalive_cb()

    def _send_raw(self, can_id: int, payload: bytes) -> None:
        data = bytes(payload).ljust(8, b"\x00")[:8]
        frame = struct.pack("=IB3x8s", can_id, len(data), data)
        self.sock.send(frame)

    def send_no_response(
        self,
        payload: bytes,
        *,
        target: int | None = None,
        functional: bool = False,
        regen_s: float = 0.005,
    ) -> None:
        """Send a single-frame no-response KWP2000/ISO-TP frame on 0x6F1."""
        req = bytes(payload)
        if not req or len(req) > 6:
            raise ValueError(f"Single-frame no-response payload must be 1..6 bytes, got {len(req)}")
        addr = FUNC_ADDR if functional else (self.target if target is None else target)
        self._send_raw(TESTER_ID, bytes([addr, len(req)]) + req)
        if regen_s > 0:
            time.sleep(regen_s)

    def send_functional(self, payload: bytes, regen_s: float = 0.005) -> None:
        """Send a functional broadcast frame on 0x6F1 [0xEF, len, payload...]."""
        self.send_no_response(payload, target=FUNC_ADDR, functional=True, regen_s=regen_s)

    def _recv_raw(self, timeout: float) -> tuple[int, bytes] | None:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            r, _, _ = select.select([self.sock], [], [], remaining)
            if not r:
                return None
            raw = self.sock.recv(16)
            if len(raw) < 16:
                continue
            can_id, dlc, data = struct.unpack("=IB3x8s", raw)
            return can_id & 0x1FFFFFFF, data[: min(dlc, 8)]

    def _wait_ecu(self, timeout: float) -> bytes | None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            fr = self._recv_raw(deadline - time.monotonic())
            if fr is None:
                return None
            cid, data = fr
            if cid == ECU_ID:
                return data
        return None

    def _wait_fc(self, timeout: float = 1.0) -> tuple[int, int, int] | None:
        data = self._wait_ecu(timeout)
        if not data or len(data) < 3:
            return None
        if data[0] != 0xF1 or (data[1] & 0xF0) != 0x30:
            return None
        fs = data[1] & 0x0F
        bs = data[2]
        stmin = data[3] if len(data) > 3 else 0
        return fs, bs, stmin

    def _send_isotp(self, req: bytes) -> None:
        req = bytes(req)
        n = len(req)
        if n <= 6:
            self._send_raw(TESTER_ID, bytes([0x12, n]) + req)
            return
        self._send_raw(TESTER_ID, bytes([0x12, 0x10 | ((n >> 8) & 0xF), n & 0xFF]) + req[:5])
        fc = self._wait_fc(2.0)
        while fc is not None and fc[0] == 1:  # FC.WAIT
            fc = self._wait_fc(2.0)
        if fc is None or fc[0] != 0:
            raise TimeoutError(f"No CTS flow control from ECU (got {fc})")
        _, bs, stmin = fc
        delay_s = (stmin / 1000.0) if stmin <= 0x7F else ((stmin - 0xF0) / 10000.0 if 0xF1 <= stmin <= 0xF9 else 0.0)
        idx = 5
        seq = 1
        sent_in_block = 0
        while idx < n:
            if delay_s > 0:
                time.sleep(delay_s)
            self._send_raw(TESTER_ID, bytes([0x12, 0x20 | (seq & 0xF)]) + req[idx : idx + 6])
            idx += 6
            seq += 1
            sent_in_block += 1
            if bs > 0 and sent_in_block >= bs and idx < n:
                fc = self._wait_fc(2.0)
                while fc is not None and fc[0] == 1:
                    fc = self._wait_fc(2.0)
                if fc is None or fc[0] != 0:
                    raise TimeoutError(f"No subsequent CTS flow control from ECU (got {fc})")
                _, bs, stmin = fc
                delay_s = (stmin / 1000.0) if stmin <= 0x7F else ((stmin - 0xF0) / 10000.0 if 0xF1 <= stmin <= 0xF9 else 0.0)
                sent_in_block = 0

    def request(self, req: bytes, timeout: float = 5.0, pending_timeout: float = 120.0) -> bytes | None:
        self._tick_keepalive()
        self._send_isotp(req)
        deadline = time.monotonic() + timeout
        while True:
            self._tick_keepalive()
            remain = max(0.0, deadline - time.monotonic())
            if remain <= 0:
                return None
            # Bound select wait to <=0.5s so full-duplex SocketCAN keeps firing
            # functional 3E 02 keep-alives during long 0x78 ResponsePending waits.
            data = self._wait_ecu(min(remain, 0.5))
            if data is None:
                continue
            if len(data) < 2 or data[0] != 0xF1:
                continue
            pci = data[1] & 0xF0
            if pci == 0x00:
                ln = data[1] & 0x0F
                msg = bytes(data[2 : 2 + ln])
                if len(msg) >= 3 and msg[0] == 0x7F and msg[2] == 0x78:
                    deadline = time.monotonic() + pending_timeout
                    continue
                return msg
            if pci == 0x10:
                total = ((data[1] & 0x0F) << 8) | data[2]
                buf = bytearray(data[3:])
                self._send_raw(TESTER_ID, bytes([0x12, 0x30, 0, 0, 0, 0, 0, 0]))
                rx_deadline = time.monotonic() + timeout
                while len(buf) < total:
                    fr = self._wait_ecu(max(0.0, rx_deadline - time.monotonic()))
                    if fr is None:
                        raise TimeoutError("ECU multi-frame response timed out")
                    if fr[0] == 0xF1 and (fr[1] & 0xF0) == 0x20:
                        buf.extend(fr[2:])
                return bytes(buf[:total])
            return bytes(data)

    def wait_alive(self, timeout: float = 30.0) -> bytes:
        """Wait until the DME responds to 1A 89 after a reset/copy."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                r = self.request(b"\x1A\x89", timeout=1.0)
                if r and r[:2] == b"\x5A\x89":
                    return r
            except (OSError, TimeoutError, ValueError):
                pass
            self._tick_keepalive()
            time.sleep(0.5)
        raise TimeoutError(f"ECU did not respond to 1A 89 within {timeout:.0f}s")

    def poll_routine(
        self,
        req: bytes,
        poll_interval: float = 0.25,
        timeout: float = 180.0,
        allow_reset_silence: bool = False,
    ) -> bytes | None:
        """Poll a KWP2000 0x31 routine past NRC 0x23 (routineNotComplete) / 0x78."""
        deadline = time.monotonic() + timeout
        saw_pending = False
        while time.monotonic() < deadline:
            resp = self.request(req, timeout=3.0, pending_timeout=60.0)
            if resp is None:
                if allow_reset_silence and saw_pending:
                    return None
                time.sleep(poll_interval)
                continue
            if len(resp) >= 3 and resp[0] == 0x7F and resp[2] in (0x23, 0x78):
                saw_pending = True
                time.sleep(poll_interval)
                continue
            return resp
        raise TimeoutError(f"Routine {req.hex(' ')} timed out after {timeout:.0f}s")

    def program(self, address: int, data: bytes, label: str, progress_every: int = 100) -> None:
        if address >= 0x80000000:
            if len(data) % 256:
                raise ValueError("TriCore program size must be a multiple of 256 bytes")
            offset = address - 0x80000000
            req = bytes([0x34]) + offset.to_bytes(3, "big") + bytes([0x02, 0x00]) + len(data).to_bytes(3, "big")
        elif 0 <= address < 0x01000000:
            if not data or len(data) % 128:
                raise ValueError("MSV70 program size must be a non-zero multiple of 128 bytes")
            req = bytes([0x34]) + address.to_bytes(3, "big") + bytes([0x00]) + len(data).to_bytes(3, "big")
        else:
            raise ValueError(f"Unsupported program address: {address:#010x}")
        resp = self.request(req)
        if not resp or resp[:1] != b"\x74":
            raise RuntimeError(f"{label}: RequestDownload failed: {resp.hex(' ') if resp else None}")
        pos = 0
        chunks = 0
        total = (len(data) + 253) // 254
        t0 = time.time()
        while pos < len(data):
            chunk = data[pos : pos + 254]
            pos += len(chunk)
            resp = self.request(b"\x36" + chunk)
            if not resp or resp[0] != 0x76 or (address < 0x01000000 and len(resp) >= 4 and resp[3] != 0x01):
                raise RuntimeError(
                    f"{label}: TransferData failed at {pos:#x}: {resp.hex(' ') if resp else None}"
                )
            chunks += 1
            if chunks % progress_every == 0:
                print(
                    f"  {label}: {chunks}/{total} chunks ({pos:#x}/{len(data):#x}) "
                    f"{time.time()-t0:.1f}s",
                    flush=True,
                )
        resp = self.request(b"\x37")
        if not resp or resp[0] != 0x77:
            raise RuntimeError(f"{label}: RequestTransferExit failed: {resp.hex(' ') if resp else None}")


def flash_stage1(
    client,
    target: bytes,
    skip_session: bool = False,
    session: int = 0x85,
    user_id: bytes = b"\x00\x00\x00\x00",
    auth_family: str = "MSV80",
    stage_label: str = "Stage1",
    in_car_bus=None,
    settle_asw_handoff: bool = False,
) -> bytes | None:
    """Stage 1: authenticate, erase user flash, write program + patched staged CBOOT, verify via 31 09 02.

    Returns the 31 09 02 response (b'\\x71\\x09\\x01' if CBOOT stayed running without reset,
    or None if CBOOT triggered the SBOOT 0x201 reset handoff).
    """
    if not skip_session:
        authenticate_and_enter_programming(
            client,
            user_id=user_id,
            session=session,
            auth_family=auth_family,
            verbose=True,
            in_car_bus=in_car_bus,
            settle_asw_handoff=settle_asw_handoff,
        )

    resp = client.poll_routine(bytes.fromhex("31 02 08 00 00"))
    print(f"{stage_label} 31 02 08 00 00 ->", resp.hex(" ") if resp else None)
    if resp != b"\x71\x02\x01":
        raise RuntimeError(f"{stage_label} erase 31 02 08 00 00 failed: {resp.hex(' ') if resp else None}")

    client.program(0x80020000, target[0x20000:0x40000], f"{stage_label}:block5")
    # Transfer only up to 0x80067CFF (0x27D00 B) and 0x801FFCFF (0x17FD00 B) so
    # CBOOT-owned verification/meta pages 0x8007FD00..FFFF and 0x801FFD00..FFFF
    # stay virgin erased (0x00) for 31 09 02 (avoids TC1796 double-page ECC faults).
    client.program(0x80040000, target[0x40000 : 0x40000 + 0x27D00], f"{stage_label}:block9")
    client.program(0x80080000, target[0x80000 : 0x80000 + 0x17FD00], f"{stage_label}:blocks6-8")

    # 31 09 02 verifies ASW CRC-32, redirected RSA-1024 (skipped once patched CBOOT is
    # installed), and staged CBOOT CRC-32, writes 0x801FFD00 / 0x801FFE00 / 0x8007FE00,
    # and triggers SBOOT reset handoff (0x201) if staged CBOOT differs from installed CBOOT.
    resp = client.poll_routine(bytes.fromhex("31 09 02"), allow_reset_silence=True)
    print(f"{stage_label} 31 09 02 ->", resp.hex(" ") if resp else "(SBOOT 0x201 reset handoff)")
    if resp is not None and resp != b"\x71\x09\x01":
        raise RuntimeError(f"{stage_label} program verification 31 09 02 failed: {resp.hex(' ')}")
    return resp


def flash_stage2_cal(
    client,
    cal_block: bytes,
    skip_session: bool = False,
    reset: bool = False,
    session: int = 0x85,
    user_id: bytes = b"\x00\x00\x00\x00",
    auth_family: str = "MSV80",
    in_car_bus=None,
) -> None:
    """Stage 2: authenticate, flash calibration block 9 (0x80040000..0x8007FFFF) and verify via 31 09 04."""
    if not skip_session:
        authenticate_and_enter_programming(
            client,
            user_id=user_id,
            session=session,
            auth_family=auth_family,
            verbose=True,
            in_car_bus=in_car_bus,
        )

    resp = client.poll_routine(bytes.fromhex("31 02 04 00 00"))
    print("Stage2 31 02 04 00 00 ->", resp.hex(" ") if resp else None)
    if resp != b"\x71\x02\x01":
        raise RuntimeError(f"Calibration erase 31 02 04 00 00 failed: {resp.hex(' ') if resp else None}")

    # Transfer 0x80040000..0x8007FCFF (0x3FD00 B) only, leaving CBOOT-owned
    # marker/meta pages 0x8007FD00..0x8007FFFF virgin erased (0x00) for 31 09 04.
    client.program(0x80040000, cal_block[:0x3FD00], "cal-block9")

    resp = client.poll_routine(bytes.fromhex("31 09 04"))
    print("Stage2 31 09 04 ->", resp.hex(" ") if resp else None)
    if resp != b"\x71\x09\x01":
        raise RuntimeError(f"Calibration verification 31 09 04 failed: {resp.hex(' ') if resp else None}")

    if reset:
        resp = client.request(bytes.fromhex("11 01"), timeout=5.0)
        print("Stage2 11 01 ->", resp.hex(" ") if resp else None)


def flash_msv70_stage1(
    client,
    m70_res: dict,
    skip_session: bool = False,
    session: int = 0x85,
    user_id: bytes = b"\x00\x00\x00\x00",
    in_car_bus=None,
    settle_asw_handoff: bool = False,
) -> bytes | None:
    """MSV70 Stage 1: authenticate (AA0188), erase CAL+Program, write redirected payload, verify via 31 09 02."""
    from msv70_payload import (
        MSV70_ASW_EXT_BASE,
        MSV70_ASW_EXT_DL_OFF,
        MSV70_ASW_INT_BASE,
        MSV70_CAL_BASE,
        MSV70_CBOOT_STAGED_BASE,
    )

    if not skip_session:
        authenticate_and_enter_programming(
            client,
            user_id=user_id,
            session=session,
            auth_family="MSV70",
            verbose=True,
            in_car_bus=in_car_bus,
            settle_asw_handoff=settle_asw_handoff,
        )

    for erase_cmd, label in (
        (bytes.fromhex("31 02 84 00 00"), "CAL"),
        (bytes.fromhex("31 02 08 00 00"), "Program+StagedCBOOT"),
    ):
        resp = client.poll_routine(erase_cmd)
        print(f"MSV70 Stage1 erase {label} ({erase_cmd.hex(' ')}) ->", resp.hex(" ") if resp else None)
        if resp != b"\x71\x02\x01":
            raise RuntimeError(f"MSV70 Stage1 erase {label} failed: {resp.hex(' ') if resp else None}")

    client.program(MSV70_CAL_BASE, m70_res["stage1_cal"], "MSV70:cal-orig-cboot")
    client.program(MSV70_CBOOT_STAGED_BASE, m70_res["mod_staged"], "MSV70:mod-staged-cboot")
    client.program(
        MSV70_ASW_EXT_BASE + MSV70_ASW_EXT_DL_OFF,
        m70_res["mod_asw_ext"][MSV70_ASW_EXT_DL_OFF:],
        "MSV70:asw-ext",
    )
    client.program(MSV70_ASW_INT_BASE, m70_res["asw_int"], "MSV70:asw-int")

    resp = client.poll_routine(bytes.fromhex("31 09 02"), allow_reset_silence=True)
    print("MSV70 Stage1 31 09 02 ->", resp.hex(" ") if resp else "(SBOOT reset handoff)")
    if resp is not None and resp != b"\x71\x09\x01":
        raise RuntimeError(f"MSV70 Stage1 31 09 02 failed: {resp.hex(' ')}")
    return resp


def flash_msv70_stage2_cal(
    client,
    cal_block: bytes,
    skip_session: bool = False,
    reset: bool = False,
    session: int = 0x85,
    user_id: bytes = b"\x00\x00\x00\x00",
    in_car_bus=None,
) -> None:
    """MSV70 Stage 2: authenticate on patched CBOOT, erase+flash calibration 0x00840000..0x0085FF7F, verify via 31 09 04."""
    from msv70_payload import MSV70_CAL_BASE, MSV70_CAL_DL_LEN

    if not skip_session:
        authenticate_and_enter_programming(
            client,
            user_id=user_id,
            session=session,
            auth_family="MSV70",
            verbose=True,
            in_car_bus=in_car_bus,
        )

    resp = client.poll_routine(bytes.fromhex("31 02 84 00 00"))
    print("MSV70 Stage2 31 02 84 00 00 ->", resp.hex(" ") if resp else None)
    if resp != b"\x71\x02\x01":
        raise RuntimeError(f"MSV70 calibration erase failed: {resp.hex(' ') if resp else None}")

    client.program(MSV70_CAL_BASE, cal_block[:MSV70_CAL_DL_LEN], "MSV70:cal-block")

    resp = client.poll_routine(bytes.fromhex("31 09 04"))
    print("MSV70 Stage2 31 09 04 ->", resp.hex(" ") if resp else None)
    if resp != b"\x71\x09\x01":
        raise RuntimeError(f"MSV70 calibration verify 31 09 04 failed: {resp.hex(' ') if resp else None}")

    if reset:
        resp = client.request(bytes.fromhex("11 01"), timeout=5.0)
        print("MSV70 Stage2 11 01 ->", resp.hex(" ") if resp else None)


class EmuClientAdapter:
    """Adapter presenting EmuUds with the same interface flash_stage1/flash_stage2_cal use."""

    def __init__(self, image_path: str, emulate_erase_success: bool = True):
        from emulator_uds import EmuUds

        self._emu = EmuUds(image_path, emulate_erase_success=emulate_erase_success)
        self.keepalive_cb = None
        self.no_response_frames: list[tuple[int, bytes]] = []

    def send_no_response(
        self,
        payload: bytes,
        *,
        target: int = 0x12,
        functional: bool = False,
        regen_s: float = 0.0,
    ) -> None:
        del regen_s
        req = bytes(payload)
        addr = FUNC_ADDR if functional else target
        frame = bytes([addr, len(req)]) + req
        self.no_response_frames.append((addr, req))
        self._emu._send_frame(frame)
        # Step enough instructions for CBOOT to process the frame (and confirm no reply for subfunc 0x02).
        self._emu.pc = self._emu.emu.step_chunks(self._emu.pc, 60_000, chunk=200)

    def send_functional(self, payload: bytes, regen_s: float = 0.0) -> None:
        self.send_no_response(payload, target=FUNC_ADDR, functional=True, regen_s=regen_s)

    def request(self, req: bytes, timeout: float = 5.0, pending_timeout: float = 120.0):
        del timeout, pending_timeout
        if self.keepalive_cb is not None:
            self.keepalive_cb()
        return self._emu.request(req, maxit=2_000_000)

    def wait_alive(self, timeout: float = 30.0) -> bytes:
        del timeout
        resp = self.request(b"\x1A\x89")
        if not resp or resp[:2] != b"\x5A\x89":
            raise TimeoutError(f"Emulated ECU did not respond to 1A 89: {resp}")
        return resp

    def poll_routine(
        self,
        req: bytes,
        poll_interval: float = 0.25,
        timeout: float = 180.0,
        allow_reset_silence: bool = False,
    ) -> bytes | None:
        del poll_interval, timeout, allow_reset_silence
        b = bytes(req)
        if b == bytes.fromhex("31 02 08 00 00"):
            return self._emu.erase_user_flash()
        if b == bytes.fromhex("31 02 04 00 00"):
            return self._emu.erase_cal_flash()
        if b == bytes.fromhex("31 09 02"):
            resp = self._emu.verify_program()
            if resp is None and self._emu.sboot_handoff:
                h = self._emu.sboot_handoff
                if h["cmd"] != 0x201 or h["magic1"] != 0xDEADBEEF or h["magic2"] != 0x21524110:
                    raise RuntimeError(f"Unexpected SBOOT handoff mailbox: {h}")
            return resp
        if b == bytes.fromhex("31 09 04"):
            return self._emu.verify_calibration()
        return self._emu.poll_routine(b)

    def program(self, address: int, data: bytes, label: str, progress_every: int = 100) -> None:
        self._emu.program(address, data, label, progress_every=progress_every)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--opa",
        default=PROFILES[DEFAULT_PROFILE]["opa_default"],
        help="program .0pa (default: 7639564A.0pa / 9QKML00S for 2010 US 328i)",
    )
    ap.add_argument(
        "--raw",
        default=None,
        help="Optional 2 MB donor/current read matching the .0pa (assembled from .0pa if omitted)",
    )
    ap.add_argument(
        "--cal",
        help="Optional Stage-2 calibration image (.0da, 256 KB .bin, or 2 MB .bin) to flash after SBOOT CBOOT copy",
    )
    ap.add_argument(
        "--live-tune",
        action="store_true",
        help="Also install live-tune + peek/poke ASW (SID 0xBA) for MSV80/MSD80/MSD81 profiles",
    )
    ap.add_argument(
        "--already-dev-mode",
        action="store_true",
        help="With --live-tune, skip Stage 1a because dev-mode CBOOT is already installed on the DME",
    )
    ap.add_argument(
        "--inspect",
        action="store_true",
        help="Read-only CBOOT check via unauthenticated SID 0x23 (reports stock vs our dev-mode vs unknown CRC-32) and exit",
    )
    ap.add_argument("--can-channel", help="Linux SocketCAN interface, e.g. can0")
    ap.add_argument("--kdcan", help="BMW FTDI K+DCAN serial device, e.g. /dev/ttyUSB0")
    ap.add_argument(
        "--chunk-size",
        type=int,
        default=240,
        help="TransferData 0x36 payload chunk size for --kdcan (default: 240)",
    )
    ap.add_argument(
        "--emulate",
        nargs="?",
        const="__AUTO__",
        metavar="BASE_IMAGE",
        help="Run against Unicorn emulator (optional BASE_IMAGE; auto-assembles stock image from --opa if omitted)",
    )
    ap.add_argument("--no-erase-fix-hook", action="store_true", help="(emulator only) do not force erase driver status success")
    ap.add_argument("--skip-session", action="store_true", help="Skip 31 07/31 08 + 10 85/86 (already in programming session)")
    ap.add_argument(
        "--session",
        default="85",
        choices=("85", "86"),
        help="Programming session subfunction: 85 (default, authenticates via Level 3 31 07/31 08) or 86 (blank-OTP/dev)",
    )
    ap.add_argument(
        "--user-id",
        default="00000000",
        help="4-byte hex tester userID sent in 31 07 03 (default: 00000000)",
    )
    ap.add_argument("--reset", action="store_true", help="Send 11 01 after Stage 2 calibration flash")
    ap.add_argument(
        "--in-car",
        action="store_true",
        help=(
            "In-car OBD flashing mode (ISTA-P/WinKFP choreography): silence non-target ECUs via "
            "functional 0xEF 28 02 + DME 0x12 29 02, interleave functional 0xEF 3E 02 keep-alives, "
            "settle ASW->CBOOT 10 85 handoff, and always restore normal bus traffic (0xEF 29 02) on exit"
        ),
    )
    ap.add_argument(
        "--keepalive-interval",
        type=float,
        default=2.0,
        help="Seconds between functional 0xEF 3E 02 keep-alives in --in-car mode (default: 2.0)",
    )
    dtc_grp = ap.add_mutually_exclusive_group()
    dtc_grp.add_argument(
        "--clear-dtcs",
        dest="clear_dtcs",
        action="store_true",
        default=None,
        help="With --in-car, send FS_LOESCHEN (14 FF FF) to DME after bus restore (default when --reset is used)",
    )
    dtc_grp.add_argument(
        "--no-clear-dtcs",
        dest="clear_dtcs",
        action="store_false",
        help="With --in-car, skip post-flash FS_LOESCHEN (14 FF FF) DTC clear",
    )
    ap.add_argument("--write-result", help="(emulator only) save resulting 2 MB flash image")
    args = ap.parse_args()

    session = int(args.session, 16)
    user_id = bytes.fromhex(args.user_id)
    if len(user_id) != 4:
        ap.error("--user-id must be exactly 4 bytes (8 hex chars)")
    if args.already_dev_mode and not args.live_tune:
        ap.error("--already-dev-mode requires --live-tune")
    if args.keepalive_interval <= 0:
        ap.error("--keepalive-interval must be > 0")

    if args.inspect:
        if args.can_channel or args.kdcan:
            if args.kdcan:
                from kdcan_uds import KdcanUds

                client = KdcanUds(args.kdcan, chunk_size=args.chunk_size)
            else:
                client = SocketCanUds(args.can_channel)
            try:
                info = inspect_cboot(client)
                print(format_cboot_report(info))
            finally:
                client.close()
            return
        if args.emulate:
            tmp_inspect = None
            try:
                if args.emulate == "__AUTO__":
                    res = build_dev_mode_payload(raw_path=args.raw, opa_path=args.opa)
                    prof = res["profile"]
                    base_bytes = bytearray(assemble_stock_flash(args.opa, cal_path=prof["cal_default"]))
                    if prof["name"] in ("4CCIJE0S", "4CCIMC0S"):
                        sboot_cand = find_sboot("MSD81")
                        if sboot_cand is not None:
                            base_bytes[0x0000:0xC000] = sboot_cand.read_bytes()[:0xC000]
                    base_bytes[0x0D00] = 0xFF if session == 0x85 else 0x00
                    base_bytes[0x1DB0] = 0xFF if session == 0x85 else 0x00
                else:
                    base_bytes = bytearray(Path(args.emulate).read_bytes())
                # Keep emulator in CBOOT CAN loop without touching CBOOT or OTP bytes.
                base_bytes[0x1FFE00:0x1FFE04] = b"\x00\x00\x00\x00"
                with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                    tf.write(base_bytes)
                    tmp_inspect = tf.name
                client = EmuClientAdapter(tmp_inspect, emulate_erase_success=True)
                info = inspect_cboot(client)
                print(format_cboot_report(info))
            finally:
                if tmp_inspect:
                    Path(tmp_inspect).unlink(missing_ok=True)
            return
        ap.error("--inspect requires --can-channel IF, --kdcan PORT, or --emulate [BASE_IMAGE]")

    from msv70_payload import (
        build_msv70_dev_mode_payload,
        is_msv70_opa,
        load_msv70_cal_block,
        verify_msv70_cal_block,
    )

    if is_msv70_opa(args.opa):
        if args.live_tune:
            ap.error("--live-tune is not yet supported for MSV70 (MPC563 PowerPC); dev-mode CBOOT unlock is supported")
        m70_res = build_msv70_dev_mode_payload(opa_path=args.opa)
        prof = m70_res["profile"]
        print(f"Target program: {prof['description']}")
        cal_block = None
        if args.cal:
            try:
                cal_block = load_msv70_cal_block(args.cal)
                cal_id = verify_msv70_cal_block(cal_block, prof["name"])
            except ValueError as e:
                ap.error(str(e))
            print(f"Calibration verified for {prof['name']}: {cal_id}")

        if args.emulate:
            import validate_msv70_emulator as v70

            v70.main()
            return

        if args.can_channel or args.kdcan:
            if args.kdcan:
                from kdcan_uds import KdcanUds

                client = KdcanUds(args.kdcan, chunk_size=args.chunk_size)
            else:
                client = SocketCanUds(args.can_channel)
            do_clear_dtcs = (
                args.clear_dtcs
                if args.clear_dtcs is not None
                else bool(args.in_car and args.reset and cal_block is not None)
            )
            try:
                if not args.skip_session:
                    try:
                        info = inspect_cboot(client)
                        print(info["summary"], flush=True)
                    except Exception as exc:
                        print(f"Note: pre-flash CBOOT inspect skipped ({exc})", flush=True)
                with InCarBusManager(
                    client,
                    enabled=args.in_car,
                    keepalive_interval=args.keepalive_interval,
                    clear_dtcs=do_clear_dtcs,
                ) as bus:
                    r1 = flash_msv70_stage1(
                        client,
                        m70_res,
                        skip_session=args.skip_session,
                        session=session,
                        user_id=user_id,
                        in_car_bus=bus,
                        settle_asw_handoff=True,
                    )
                    if cal_block is not None:
                        if r1 is None:
                            print(
                                "Waiting for MSV70 SBOOT CBOOT copy + reboot before Stage 2 calibration flash...",
                                flush=True,
                            )
                            bus.sleep(5.0)
                            if hasattr(client, "wait_alive"):
                                alive = client.wait_alive(timeout=30.0)
                                print(f"Post-SBOOT-copy 1A 89 -> {alive.hex(' ')}", flush=True)
                            stage2_skip = args.skip_session
                        else:
                            stage2_skip = True
                        flash_msv70_stage2_cal(
                            client,
                            cal_block,
                            skip_session=stage2_skip,
                            reset=args.reset,
                            session=session,
                            user_id=user_id,
                            in_car_bus=bus,
                        )
                        if args.reset and do_clear_dtcs:
                            bus.sleep(2.5)
                            if hasattr(client, "wait_alive"):
                                alive = client.wait_alive(timeout=20.0)
                                print(f"Post-reset 1A 89 -> {alive.hex(' ')}", flush=True)
            finally:
                client.close()
            return
        ap.error("Choose --can-channel IF, --kdcan PORT (real hardware), or --emulate")

    res = build_dev_mode_payload(raw_path=args.raw, opa_path=args.opa)
    prof = res["profile"]
    target = res["target"]
    cal_block = load_cal_block(args.cal) if args.cal else None
    print(f"Target program: {prof['description']}")

    live_target = None
    if args.live_tune:
        sys.path.insert(0, str(ROOT / "live_tune"))
        from build_live_tune_asw import (
            ASW_PROFILES,
            apply_live_tune_to_image,
            validate_cal_compatibility,
        )

        if prof["name"] not in ASW_PROFILES:
            ap.error(
                f"--live-tune is not supported for {prof['name']} ({prof['description']}); "
                f"supported profiles: {', '.join(sorted(ASW_PROFILES))}"
            )
        if cal_block is not None:
            try:
                cal_id = validate_cal_compatibility(cal_block, prof["name"])
            except ValueError as e:
                ap.error(str(e))
            print(f"Calibration verified for {prof['name']}: {cal_id}")
        live_target, live_meta = apply_live_tune_to_image(target, prof["name"])
        print(
            f"Live-tune ASW prepared ({prof['name']}): SID {live_meta['custom_sid']:#04x} "
            f"at {live_meta['handler_va']:#010x} ({live_meta['handler_size']} B), "
            f"ASW CRC={live_meta['asw_crc_new']:#010x}"
        )

    if args.emulate:
        tmp_base = None
        if args.emulate == "__AUTO__":
            base_bytes = bytearray(assemble_stock_flash(args.opa, cal_path=prof["cal_default"]))
            if prof["name"] in ("4CCIJE0S", "4CCIMC0S"):
                sboot_cand = find_sboot("MSD81")
                if sboot_cand is not None:
                    base_bytes[0x0000:0xC000] = sboot_cand.read_bytes()[:0xC000]
                    print(f"Auto-emulate: loaded REAL MSD81 SBOOT ({sboot_cand.name}) into 0x80000000..0x8000BFFF")
            # Production OTP (0xFF) + non-zero ECU serial; clear ASW meta so CBOOT stays in UDS loop.
            base_bytes[0x0D00] = 0xFF if session == 0x85 else 0x00
            base_bytes[0x1DB0] = 0xFF if session == 0x85 else 0x00
            if base_bytes[0x0739:0x073D] == b"\x00\x00\x00\x00":
                base_bytes[0x0734:0x0740] = bytes.fromhex("010203040512345678aabbcc")
            base_bytes[0x1FFE00:0x1FFE04] = b"\x00\x00\x00\x00"
            if args.already_dev_mode:
                print("Auto-emulate --already-dev-mode: pre-installing patched CBOOT at 0x8000C000")
                base_bytes[0x0C000 : 0x0C000 + CBOOT_LEN] = res["mod_staged"]
            with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                tf.write(base_bytes)
                tmp_base = tf.name
            base_path = tmp_base
        else:
            base_path = args.emulate

        def _run_emu_stage1(img_path: str, payload: bytes, stage_label: str) -> bytearray:
            c = EmuClientAdapter(
                img_path,
                emulate_erase_success=not args.no_erase_fix_hook,
            )
            with InCarBusManager(
                c,
                enabled=args.in_car,
                keepalive_interval=args.keepalive_interval,
                clear_dtcs=False,
            ) as bus:
                flash_stage1(
                    c,
                    payload,
                    skip_session=args.skip_session,
                    session=session,
                    user_id=user_id,
                    auth_family=prof["auth_family"],
                    stage_label=stage_label,
                    in_car_bus=bus,
                    settle_asw_handoff=args.in_car,
                )
            out_img = bytearray(c._emu.emu.flash)
            if c._emu.sboot_handoff and c._emu.sboot_handoff["cmd"] == 0x201:
                if c._emu.emu.has_sboot:
                    from validate_emulator import run_real_sboot_cboot_install

                    sbram_snap = bytes(c._emu.mu.mem_read(0xC03FC000, 0x4000))
                    print(
                        f"{stage_label}: executing REAL SBOOT (0x80000000) for 0x201 CBOOT install "
                        "0x80040000..0x80053DFF -> 0x8000C000..0x8001FDFF"
                    )
                    out_img = run_real_sboot_cboot_install(bytes(out_img), sbram_snap)
                else:
                    print(
                        f"{stage_label}: simulating SBOOT copy "
                        "0x80040000..0x80053DFF -> 0x8000C000..0x8001FDFF"
                    )
                    out_img[0x0C000 : 0x0C000 + CBOOT_LEN] = out_img[0x40000 : 0x40000 + CBOOT_LEN]
            return out_img

        try:
            if not args.live_tune:
                flash_img = _run_emu_stage1(base_path, target, "Stage1")
            elif args.already_dev_mode:
                flash_img = _run_emu_stage1(base_path, live_target, "Stage1b")
            else:
                flash_img = _run_emu_stage1(base_path, target, "Stage1a")
                with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                    tf.write(flash_img)
                    stage1b_path = tf.name
                try:
                    flash_img = _run_emu_stage1(stage1b_path, live_target, "Stage1b")
                finally:
                    Path(stage1b_path).unlink(missing_ok=True)

            if cal_block is not None:
                # Under production OTP, CBOOT stays in UDS mode naturally because block 9
                # still holds staged CBOOT (0x8007FD00 is blank) until Stage 2 flashes CAL.
                with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                    tf.write(flash_img)
                    stage2_path = tf.name
                try:
                    client2 = EmuClientAdapter(
                        stage2_path,
                        emulate_erase_success=not args.no_erase_fix_hook,
                    )
                    flash_stage2_cal(
                        client2,
                        cal_block,
                        skip_session=args.skip_session,
                        reset=args.reset,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                    )
                    flash_img = bytearray(client2._emu.emu.flash)
                finally:
                    Path(stage2_path).unlink(missing_ok=True)
            if args.write_result:
                Path(args.write_result).write_bytes(flash_img)
                print("Wrote emulated flash image:", args.write_result)
        finally:
            if tmp_base:
                Path(tmp_base).unlink(missing_ok=True)
        return

    if args.can_channel or args.kdcan:
        if args.kdcan:
            from kdcan_uds import KdcanUds

            client = KdcanUds(args.kdcan, chunk_size=args.chunk_size)
        else:
            client = SocketCanUds(args.can_channel)

        do_clear_dtcs = (
            args.clear_dtcs
            if args.clear_dtcs is not None
            else bool(args.in_car and args.reset and cal_block is not None)
        )

        def _wait_after_stage1(bus: InCarBusManager, stage1_resp: bytes | None, next_desc: str) -> bool:
            if stage1_resp is None:
                print(f"Waiting for SBOOT CBOOT copy + reboot before {next_desc}...", flush=True)
                bus.sleep(5.0)
                if hasattr(client, "wait_alive"):
                    alive = client.wait_alive(timeout=30.0)
                    print(f"Post-SBOOT-copy 1A 89 -> {alive.hex(' ')}", flush=True)
                return args.skip_session
            print(f"No SBOOT reset needed (CBOOT stayed in programming session); proceeding to {next_desc}...", flush=True)
            return True

        try:
            effective_already_dev = args.already_dev_mode
            if not args.skip_session:
                try:
                    info = inspect_cboot(client)
                    print(info["summary"], flush=True)
                    if args.live_tune and not effective_already_dev and info["status"] == "dev_mode_ours":
                        print("Detected our dev-mode CBOOT already installed — skipping Stage 1a.", flush=True)
                        effective_already_dev = True
                except Exception as exc:
                    print(f"Note: pre-flash CBOOT inspect skipped ({exc})", flush=True)

            with InCarBusManager(
                client,
                enabled=args.in_car,
                keepalive_interval=args.keepalive_interval,
                clear_dtcs=do_clear_dtcs,
            ) as bus:
                if not args.live_tune:
                    r1 = flash_stage1(
                        client,
                        target,
                        skip_session=args.skip_session,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                        stage_label="Stage1",
                        in_car_bus=bus,
                        settle_asw_handoff=args.in_car,
                    )
                    stage2_skip = (
                        _wait_after_stage1(bus, r1, "Stage 2 calibration flash")
                        if cal_block is not None
                        else False
                    )
                elif effective_already_dev:
                    r1b = flash_stage1(
                        client,
                        live_target,
                        skip_session=args.skip_session,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                        stage_label="Stage1b",
                        in_car_bus=bus,
                        settle_asw_handoff=args.in_car,
                    )
                    stage2_skip = (
                        _wait_after_stage1(bus, r1b, "Stage 2 calibration flash")
                        if cal_block is not None
                        else False
                    )
                else:
                    r1a = flash_stage1(
                        client,
                        target,
                        skip_session=args.skip_session,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                        stage_label="Stage1a",
                        in_car_bus=bus,
                        settle_asw_handoff=args.in_car,
                    )
                    stage1b_skip = _wait_after_stage1(bus, r1a, "Stage 1b live-tune ASW flash")
                    r1b = flash_stage1(
                        client,
                        live_target,
                        skip_session=stage1b_skip,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                        stage_label="Stage1b",
                        in_car_bus=bus,
                    )
                    stage2_skip = (
                        _wait_after_stage1(bus, r1b, "Stage 2 calibration flash")
                        if cal_block is not None
                        else False
                    )

                if cal_block is not None:
                    flash_stage2_cal(
                        client,
                        cal_block,
                        skip_session=stage2_skip,
                        reset=args.reset,
                        session=session,
                        user_id=user_id,
                        auth_family=prof["auth_family"],
                        in_car_bus=bus,
                    )
                    if args.reset and (args.live_tune or do_clear_dtcs):
                        if args.live_tune:
                            print("Waiting for ASW boot to verify SID 0xBA live-tune PING...", flush=True)
                        else:
                            print("Waiting for ASW boot after 11 01 reset...", flush=True)
                        bus.sleep(2.5)
                        if hasattr(client, "wait_alive"):
                            alive = client.wait_alive(timeout=20.0)
                            print(f"Post-reset 1A 89 -> {alive.hex(' ')}", flush=True)
                        if args.live_tune:
                            ping = client.request(bytes.fromhex("BA 00"), timeout=5.0)
                            print("Live-tune BA 00 PING ->", ping.hex(" ") if ping else None, flush=True)
                            if not ping or len(ping) != 8 or ping[:7] != bytes.fromhex("FA 00 4D 53 56 38 01"):
                                raise RuntimeError(
                                    f"Live-tune SID 0xBA PING check failed: got {ping.hex(' ') if ping else None}"
                                )
                            print(f"Live-tune SID 0xBA verified (MSV8 v{ping[6]}.{ping[7]})!", flush=True)
        finally:
            client.close()
        return

    ap.error("Choose --can-channel IF, --kdcan PORT (real hardware), or --emulate BASE_IMAGE")


if __name__ == "__main__":
    main()
