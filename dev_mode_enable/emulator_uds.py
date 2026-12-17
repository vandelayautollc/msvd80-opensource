#!/usr/bin/env python3
"""Emulator-backed UDS transport and verification helpers for right-to-repair work on user-owned MSV80 hardware.

This module drives the actual running CBOOT UDS handlers inside the Unicorn
TC1796 emulator without bypassing CBOOT's CRC-32/MPEG-2, SWID, magic-marker,
or RSA-1024 verification paths.

Emulator notes:
  * TC1796 flash driver erase status is not fully modelled yet (the driver
    verifies the controller's status register and gets error -14 in this
    emulator even though the flash macro command already erased the block).
    When emulate_erase_success=True, that single erase-driver status result at
    0x8000FECE is forced to 0 so the complete CBOOT erase plan executes.
  * Unicorn 2.1.4 mis-scales 16-bit LD.H displacement instructions; the
    workaround lives in emu/tc1796_emu.py.
"""
from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "emu"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import unicorn as uc  # noqa: E402
from unicorn import tricore_const as tc  # noqa: E402

from build_payload import detect_profile_from_flash  # noqa: E402
from msv80_auth import authenticate_and_enter_programming, authenticate_level3  # noqa: E402
from tc1796_emu import MSV80Emulator  # noqa: E402

TESTER_CAN_ID = 0x6F1
ECU_CAN_ID = 0x612

PFLASH_BASE = 0x80000000
USER_FLASH_START = 0x80020000
USER_FLASH_END = 0x80200000  # blocks 5, 9, 6, 7, 8 (CBOOT/SBOOT untouched)


class EmuUds:
    """ISO-TP/UDS client talking to CBOOT running in MSV80Emulator."""

    def __init__(self, image: str | Path, emulate_erase_success: bool = True):
        self.emu = MSV80Emulator(str(image), boot_mode="cboot", max_insns=400_000)
        self.profile = detect_profile_from_flash(self.emu.flash)
        self.pc = self.emu.step_chunks(self.emu.start_address(), 400_000, chunk=400_000)
        self.periph = self.emu.periph
        self.mu = self.emu.mu
        self.sboot_handoff: dict | None = None

        if emulate_erase_success:
            erase_pc = self.profile["erase_status_pc"]
            def _erase_status_ok(u, a, sz, ud):
                u.reg_write(tc.UC_TRICORE_REG_D8, 0)
            self.mu.hook_add(uc.UC_HOOK_CODE, _erase_status_ok, begin=erase_pc, end=erase_pc)

        reset_pc = self.profile["sboot_reset_pc"]
        def _reset_hook(u, a, sz, ud):
            cmd = struct.unpack("<I", bytes(u.mem_read(0xC03FCB80, 4)))[0]
            m1 = struct.unpack("<I", bytes(u.mem_read(0xC03FCC78, 4)))[0]
            m2 = struct.unpack("<I", bytes(u.mem_read(0xC03FCC7C, 4)))[0]
            self.sboot_handoff = {"pc": a, "cmd": cmd, "magic1": m1, "magic2": m2}
            self.emu.stop_reason = f"SBOOT reset handoff at 0x{a:08X} (cmd=0x{cmd:X}, magic=0x{m1:08X}/0x{m2:08X})"
            u.emu_stop()

        self.mu.hook_add(uc.UC_HOOK_CODE, _reset_hook, begin=reset_pc, end=reset_pc)

    # ---- low-level ISO-TP over emulated MultiCAN ----
    def _frames_from(self, tx0: int) -> list[bytes]:
        return [p for _, _, cid, p in self.periph.can_tx_log[tx0:] if cid == ECU_CAN_ID]

    def _wait_consumed(self, mos: list[int], chunk: int = 200, maxit: int = 10000) -> None:
        for _ in range(maxit):
            if self.emu.stop_reason:
                return
            if all((self.periph.mo_stat[mo] & 0x0009) == 0 for mo in mos):
                return
            self.pc = self.emu.step_chunks(self.pc, chunk, chunk=chunk)
        raise TimeoutError("ECU did not consume CAN frame")

    def _wait_response_frame(
        self, tx0: int, maxit: int = 500000, chunk: int = 200, skip_fc: bool = True
    ) -> bytes | None:
        for _ in range(maxit):
            if self.emu.stop_reason:
                return None
            frames = self._frames_from(tx0)
            data = [p for p in frames if (not skip_fc) or ((p[1] & 0xF0) != 0x30)]
            if data:
                return data[0]
            self.pc = self.emu.step_chunks(self.pc, chunk, chunk=chunk)
        return None

    def _send_frame(self, frame: bytes) -> None:
        padded = bytes(frame).ljust(8, b"\x00")[:8]
        mos = self.periph.inject_can_rx(TESTER_CAN_ID, padded)
        if not mos:
            raise RuntimeError("No matching CAN RX message object")
        self._wait_consumed(mos)

    def request(self, req: bytes, maxit: int = 500000, chunk: int = 200) -> bytes | None:
        """Send one UDS request (BMW-FAST/ISO-TP) and return the UDS response."""
        req = bytes(req)
        tx0 = len(self.periph.can_tx_log)
        n = len(req)
        if n <= 6:
            self._send_frame(bytes([0x12, n]) + req)
        else:
            ff = bytes([0x12, 0x10 | ((n >> 8) & 0x0F), n & 0xFF]) + req[:5]
            self._send_frame(ff)
            fc = self._wait_response_frame(tx0, maxit=5000, chunk=100, skip_fc=False)
            if fc is None or (fc[1] & 0xF0) != 0x30:
                return None
            idx = 5
            seq = 1
            while idx < n:
                seg = req[idx : idx + 6]
                self._send_frame(bytes([0x12, 0x20 | (seq & 0x0F)]) + seg)
                idx += 6
                seq += 1
        while True:
            pl = self._wait_response_frame(tx0, maxit=maxit, chunk=chunk, skip_fc=True)
            if pl is None:
                return None
            tx0 = len(self.periph.can_tx_log)
            pci = pl[1] & 0xF0
            if pci == 0x00:
                ln = pl[1] & 0x0F
                msg = bytes(pl[2 : 2 + ln])
                if len(msg) >= 3 and msg[0] == 0x7F and msg[2] == 0x78:
                    continue
                return msg
            if pci == 0x10:
                total = ((pl[1] & 0x0F) << 8) | pl[2]
                buf = bytearray(pl[3:])
                self._send_frame(bytes([0x12, 0x30, 0, 0, 0, 0, 0, 0]))
                while len(buf) < total:
                    cf = self._wait_response_frame(tx0, maxit=maxit, chunk=chunk, skip_fc=False)
                    if cf is None:
                        break
                    tx0 = len(self.periph.can_tx_log)
                    if (cf[1] & 0xF0) == 0x20:
                        buf.extend(cf[2:])
                return bytes(buf[:total])
            return bytes(pl)

    def poll_routine(
        self,
        req: bytes,
        step_insns: int | None = None,
        max_polls: int = 250,
        chunk: int | None = None,
    ) -> bytes | None:
        """Send an asynchronous KWP2000 0x31 routine and poll past NRC 0x23/0x78.

        Returns the final UDS response bytes, or None if the ECU triggered an
        SBOOT reset handoff (check self.sboot_handoff).
        """
        if step_insns is None or chunk is None:
            if bytes(req)[:2] == b"\x31\x08":
                step_insns = 200_000 if step_insns is None else step_insns
                chunk = 20_000 if chunk is None else chunk
            else:
                step_insns = 2_000_000 if step_insns is None else step_insns
                chunk = 100_000 if chunk is None else chunk
        for _ in range(max_polls):
            if self.emu.stop_reason:
                return None
            resp = self.request(req, maxit=50_000, chunk=10_000)
            if self.emu.stop_reason:
                return None
            if resp is None:
                self.pc = self.emu.step_chunks(self.pc, step_insns, chunk=chunk)
                continue
            if len(resp) >= 3 and resp[0] == 0x7F and resp[2] in (0x23, 0x78):
                self.pc = self.emu.step_chunks(self.pc, step_insns, chunk=chunk)
                continue
            return resp
        raise TimeoutError(f"Routine {req.hex(' ')} did not complete within {max_polls} polls")

    # ---- high-level flashing operations ----
    def authenticate_level3(
        self,
        user_id: bytes = b"\x00\x00\x00\x00",
        ecu_serial: bytes | None = None,
        auth_family: str | None = None,
        verbose: bool = True,
    ) -> bytes:
        """Perform 1A 89 -> 31 07 03 -> 31 08 Level 3 RSA-512 authentication."""
        fam = auth_family or self.profile.get("auth_family", "MSV80")
        return authenticate_level3(
            self, user_id=user_id, ecu_serial=ecu_serial, auth_family=fam, verbose=verbose
        )

    def enter_programming_session(
        self,
        session: int = 0x85,
        user_id: bytes = b"\x00\x00\x00\x00",
        auth_family: str | None = None,
        verbose: bool = False,
    ) -> bytes | None:
        """Authenticate (Level 3 for 0x85) and enter the requested programming session."""
        fam = auth_family or self.profile.get("auth_family", "MSV80")
        return authenticate_and_enter_programming(
            self, user_id=user_id, session=session, auth_family=fam, verbose=verbose
        )

    def erase_user_flash(self) -> bytes | None:
        """RoutineControl 0x31 0x02 08 00 00: erase blocks 5, 9, 6, 7, 8."""
        resp = self.poll_routine(bytes.fromhex("31 02 08 00 00"), step_insns=500_000, max_polls=100)
        if resp != b"\x71\x02\x01":
            raise RuntimeError(f"CBOOT 31 02 08 00 00 failed: {resp.hex(' ') if resp else None}")
        if any(v != 0 for v in self.emu.flash[0x20000:0x200000]):
            raise RuntimeError("CBOOT 31 02 08 00 00 returned OK but user flash is not fully erased")
        return resp

    def erase_cal_flash(self) -> bytes | None:
        """RoutineControl 0x31 0x02 04 00 00: erase calibration block 9 only."""
        resp = self.poll_routine(bytes.fromhex("31 02 04 00 00"), step_insns=500_000, max_polls=100)
        if resp != b"\x71\x02\x01":
            raise RuntimeError(f"CBOOT 31 02 04 00 00 failed: {resp.hex(' ') if resp else None}")
        if any(v != 0 for v in self.emu.flash[0x40000:0x80000]):
            raise RuntimeError("CBOOT 31 02 04 00 00 returned OK but block 9 is not fully erased")
        return resp

    def _verify_3109(self, subfunc: int, crc_mask: int, max_insns_budget: int) -> bytes | None:
        """Run real unhooked 31 09 <subfunc> without assuming CAN polling during MD5/RSA."""
        req = bytes([0x31, 0x09, subfunc])
        resp = self.request(req, maxit=50_000, chunk=10_000)
        if resp is not None and not (len(resp) >= 3 and resp[0] == 0x7F and resp[2] in (0x23, 0x78)):
            return resp
        step = 1_000_000
        executed = 0
        polled_after_crc = False
        tx0 = len(self.periph.can_tx_log)
        while executed < max_insns_budget and not self.emu.stop_reason:
            self.pc = self.emu.step_chunks(self.pc, step, chunk=250_000)
            executed += step
            if self.emu.stop_reason:
                return None
            frames = self._frames_from(tx0)
            if frames:
                tx0 = len(self.periph.can_tx_log)
                for fr in frames:
                    if (fr[1] & 0xF0) == 0x00:
                        ln = fr[1] & 0x0F
                        msg = bytes(fr[2 : 2 + ln])
                        if not (len(msg) >= 3 and msg[0] == 0x7F and msg[2] in (0x23, 0x78)):
                            return msg
            cached = bytes(self.mu.mem_read(0xC03FC69D, 1))[0]
            if cached != 0:
                return self.request(req, maxit=50_000, chunk=10_000)
            c_done = struct.unpack("<I", bytes(self.mu.mem_read(0xC03FC168, 4)))[0]
            if (c_done & crc_mask) == crc_mask and not polled_after_crc:
                # Non-blocking RX injection: CBOOT may already be inside its 250M-insn
                # MD5/RSA-1024 verifier and will read this frame if/when it polls CAN.
                polled_after_crc = True
                self.periph.inject_can_rx(TESTER_CAN_ID, bytes([0x12, 3, 0x31, 0x09, subfunc, 0, 0, 0]))
        return None

    def verify_program(self, max_insns_budget: int = 700_000_000) -> bytes | None:
        """Run real unhooked 31 09 02 (ASW + staged CBOOT CRC-32, RSA-1024, SBOOT 0x201 handoff)."""
        return self._verify_3109(0x02, 0x14, max_insns_budget)

    def verify_calibration(self, max_insns_budget: int = 120_000_000) -> bytes | None:
        """Run real unhooked 31 09 04 (CAL CRC-32, optional RSA, CAL_MAGIC + CAL_META write)."""
        return self._verify_3109(0x04, 0x08, max_insns_budget)

    def program(self, address: int, data: bytes, label: str = "", progress_every: int = 200) -> None:
        if address < PFLASH_BASE or len(data) % 256 != 0:
            raise ValueError("program address/size must be PFLASH and 256-byte aligned")
        offset = address - PFLASH_BASE
        req = bytes([0x34]) + offset.to_bytes(3, "big") + bytes([0x02, 0x00]) + len(data).to_bytes(3, "big")
        resp = self.request(req)
        if not resp or resp[:1] != b"\x74":
            raise RuntimeError(f"{label}: RequestDownload failed: {resp.hex() if resp else None}")
        pos = 0
        chunks = 0
        total = (len(data) + 253) // 254
        t0 = time.time()
        while pos < len(data):
            chunk = data[pos : pos + 254]
            pos += len(chunk)
            resp = self.request(b"\x36" + chunk)
            if not resp or resp[0] != 0x76:
                raise RuntimeError(
                    f"{label}: TransferData failed at {pos:#x}: {resp.hex() if resp else None}"
                )
            chunks += 1
            if progress_every and chunks % progress_every == 0:
                print(
                    f"  {label}: {chunks}/{total} chunks ({pos:#x}/{len(data):#x}) "
                    f"{time.time()-t0:.1f}s",
                    flush=True,
                )
        resp = self.request(b"\x37")
        if not resp or resp[0] != 0x77:
            raise RuntimeError(f"{label}: RequestTransferExit failed: {resp.hex() if resp else None}")

    def flash_regions(self, target_image: bytes) -> None:
        """Flash block 5, block 9 staging area, and blocks 6-8 up to 0x801FFCFF (leaving marker pages virgin)."""
        self.program(0x80020000, target_image[0x20000:0x40000], "block5")
        self.program(0x80040000, target_image[0x40000 : 0x40000 + 0x27D00], "block9")
        self.program(0x80080000, target_image[0x80000 : 0x80000 + 0x17FD00], "blocks6-8")


def direct_rsa_verify(image: str | Path, max_steps: int = 1000) -> int:
    """Invoke CBOOT's RSA verification function directly (auto-detected per program).

    Returns D2: 0 = signature/range stream valid, -1 = verification failed.
    Uses the RSA table at 0x801FFC00 and its original signature at 0x801FFC40.
    """
    emu = MSV80Emulator(str(image), boot_mode="cboot", max_insns=400_000)
    profile = detect_profile_from_flash(emu.flash)
    pc = emu.step_chunks(emu.start_address(), 400_000, chunk=400_000)
    mu = emu.mu
    table_off = 0x1FFC00
    count = struct.unpack_from("<I", emu.flash, table_off)[0]
    starts = bytearray()
    for i in range(count):
        starts += struct.pack("<I", struct.unpack_from("<I", emu.flash, table_off + 4 + 8 * i)[0])
    starts_addr = 0xC0008000
    mu.mem_write(starts_addr, bytes(starts))
    sentinel = 0xC0009000
    mu.mem_write(sentinel, b"\x00\x00\x00\x00")
    done = {"hit": False}

    def stop_hook(u, address, size, user_data):
        done["hit"] = True
        u.emu_stop()

    mu.hook_add(uc.UC_HOOK_CODE, stop_hook, begin=sentinel, end=sentinel)

    mu.reg_write(tc.UC_TRICORE_REG_D4, count)
    mu.reg_write(tc.UC_TRICORE_REG_D5, 0)
    mu.reg_write(tc.UC_TRICORE_REG_A4, starts_addr)
    mu.reg_write(tc.UC_TRICORE_REG_A5, 0x801FFC2C)
    mu.reg_write(tc.UC_TRICORE_REG_A6, 0x801FFC40)
    mu.reg_write(tc.UC_TRICORE_REG_A7, 0)
    mu.reg_write(tc.UC_TRICORE_REG_A11, sentinel)
    func_pc = profile["rsa_verify_pc"]
    t0 = time.time()
    for i in range(max_steps):
        if done["hit"] or emu.stop_reason:
            break
        pc = emu.step_chunks(func_pc, 500_000, chunk=100_000)
        func_pc = pc
        if i % 50 == 0:
            print(f"  verify progress {i*500_000/1_000_000:.0f}M insns {time.time()-t0:.1f}s", flush=True)
    return mu.reg_read(tc.UC_TRICORE_REG_D2)
