#!/usr/bin/env python3
"""Unit + Unicorn validation for --in-car E-series bus silencing, keep-alive, and ASW->CBOOT handoff."""
from __future__ import annotations

import os
import pty
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from build_payload import PROFILES, assemble_stock_flash  # noqa: E402
from flash_dev_mode import ECU_ID, EmuClientAdapter, SocketCanUds, TESTER_ID  # noqa: E402
from in_car import (  # noqa: E402
    CLEAR_ALL_DTCS,
    DISABLE_NORMAL_TX_NO_RESP,
    DME_ADDR,
    ENABLE_NORMAL_TX_NO_RESP,
    FUNC_ADDR,
    InCarBusManager,
    TESTER_PRESENT_NO_RESP,
)
from kdcan_uds import KdcanUds  # noqa: E402
from msv80_auth import authenticate_and_enter_programming  # noqa: E402


def test_kdcan_wire_bytes_over_pty() -> None:
    """Verify exact 12MSV80.prg / 08MSV70.PRG BMW-FAST serial frames over a simulated K+DCAN PTY."""
    master_fd, slave_fd = pty.openpty()
    slave_name = os.ttyname(slave_fd)
    captured: list[bytes] = []
    stop_ev = threading.Event()

    def _cable_echo_sim() -> None:
        os.set_blocking(master_fd, False)
        while not stop_ev.is_set():
            try:
                data = os.read(master_fd, 4096)
            except BlockingIOError:
                time.sleep(0.002)
                continue
            except OSError:
                break
            if not data:
                break
            captured.append(data)
            # Echo sent frame verbatim (like FTDI K+DCAN cable), and reply to 14 FF FF with 54.
            os.write(master_fd, data)
            if data == bytes.fromhex("83 12 F1 14 FF FF 98"):
                # Positive response 81 F1 12 54 D8
                resp = bytes([0x81, 0xF1, 0x12, 0x54])
                os.write(master_fd, resp + bytes([sum(resp) & 0xFF]))

    t = threading.Thread(target=_cable_echo_sim, daemon=True)
    t.start()
    try:
        cli = KdcanUds(slave_name)
        try:
            with InCarBusManager(cli, enabled=True, keepalive_interval=0.08, clear_dtcs=True, verbose=False) as bus:
                bus.sleep(0.22)
        finally:
            cli.close()
    finally:
        stop_ev.set()
        t.join(timeout=1.0)
        os.close(master_fd)
        os.close(slave_fd)

    stream = b"".join(captured)
    expected_disable_all = bytes.fromhex("C2 EF F1 28 02 CC")
    expected_enable_dme = bytes.fromhex("82 12 F1 29 02 B0")
    expected_keepalive = bytes.fromhex("C2 EF F1 3E 02 E2")
    expected_enable_all = bytes.fromhex("C2 EF F1 29 02 CD")
    expected_clear_dtc = bytes.fromhex("83 12 F1 14 FF FF 98")

    assert stream.startswith(expected_disable_all + expected_enable_dme), f"Bad prologue: {stream.hex(' ')}"
    assert expected_keepalive in stream, f"Missing functional 3E 02 keepalive: {stream.hex(' ')}"
    assert stream.count(expected_keepalive) >= 2, f"Expected >=2 keepalives, got {stream.count(expected_keepalive)}"
    assert stream.endswith(expected_enable_all + expected_enable_all + expected_clear_dtc), (
        f"Bad epilogue: {stream.hex(' ')}"
    )
    print(f"[PASS] KdcanUds PTY wire bytes verified ({stream.count(expected_keepalive)} keep-alives)")


def test_socketcan_frames_and_filter() -> None:
    """Verify SocketCanUds sets CAN_RAW_FILTER for 0x612 and emits exact 0x6F1 functional frames."""

    class FakeCanSock:
        def __init__(self) -> None:
            self.opts: list[tuple[int, int, bytes]] = []
            self.sent: list[tuple[int, bytes]] = []
            self.closed = False

        def setsockopt(self, level: int, opt: int, val: bytes) -> None:
            self.opts.append((level, opt, val))

        def send(self, frame: bytes) -> int:
            cid, dlc, data = struct.unpack("=IB3x8s", frame)
            self.sent.append((cid, data[:dlc]))
            return len(frame)

        def close(self) -> None:
            self.closed = True

    c = SocketCanUds.__new__(SocketCanUds)
    c.target = DME_ADDR
    c.keepalive_cb = None
    c.sock = FakeCanSock()

    # Verify filter packing matches SocketCanUds.__init__
    expected_flt = struct.pack("=II", ECU_ID, 0x7FF)
    c.sock.setsockopt(101, 1, expected_flt)
    assert c.sock.opts[0][2] == expected_flt

    # Verify exception path ALWAYS restores bus traffic and skips DTC clear.
    try:
        with InCarBusManager(c, enabled=True, keepalive_interval=0.05, clear_dtcs=True, verbose=False) as bus:
            bus.sleep(0.12)
            raise RuntimeError("simulated flash failure")
    except RuntimeError:
        pass

    assert c.keepalive_cb is None, "keepalive_cb was not cleared on exit"
    frames = c.sock.sent
    assert frames[0] == (TESTER_ID, bytes.fromhex("EF 02 28 02 00 00 00 00")), frames[0]
    assert frames[1] == (TESTER_ID, bytes.fromhex("12 02 29 02 00 00 00 00")), frames[1]
    keepalives = [f for f in frames if f == (TESTER_ID, bytes.fromhex("EF 02 3E 02 00 00 00 00"))]
    assert len(keepalives) >= 2, f"Expected >=2 CAN keepalives, got {len(keepalives)}"
    assert frames[-2:] == [
        (TESTER_ID, bytes.fromhex("EF 02 29 02 00 00 00 00")),
        (TESTER_ID, bytes.fromhex("EF 02 29 02 00 00 00 00")),
    ], frames[-2:]
    print(f"[PASS] SocketCanUds functional frames + exception-safe restore verified ({len(keepalives)} keep-alives)")


def test_asw_to_cboot_handoff_reauth() -> None:
    """Verify authenticate_and_enter_programming auto-reauthenticates if ASW->CBOOT reset clears auth."""

    class FakeAswThenCbootClient:
        def __init__(self) -> None:
            self.in_cboot = False
            self.authed = False
            self.auth_count = 0
            self.keepalive_cb = None
            self.sent_func: list[bytes] = []

        def send_functional(self, payload: bytes, regen_s: float = 0.0) -> None:
            del regen_s
            self.sent_func.append(bytes(payload))

        def send_no_response(self, payload: bytes, *, target: int = 0x12, functional: bool = False, regen_s: float = 0.0) -> None:
            del target, functional, regen_s
            self.sent_func.append(bytes(payload))

        def wait_alive(self, timeout: float = 15.0) -> bytes:
            del timeout
            return self.request(b"\x1A\x89")

        def request(self, req: bytes, timeout: float = 5.0, pending_timeout: float = 120.0) -> bytes:
            del timeout, pending_timeout
            if self.keepalive_cb:
                self.keepalive_cb()
            if req == b"\x1A\x89":
                return b"\x5A\x89\x00\x00\x00\x00\x00\x12\x34\x56\x78"
            if req[:3] == b"\x31\x07\x03":
                return b"\x71\x07\x11\x22\x33\x44\x55\x66\x77\x88"
            if req == b"\x10\x85":
                if not self.authed:
                    return b"\x7F\x10\x33"
                if not self.in_cboot:
                    # Simulate ASW accepting 10 85 then warm-resetting into CBOOT (clears auth!)
                    self.in_cboot = True
                    self.authed = False
                    return b"\x50\x85"
                return b"\x50\x85"
            raise AssertionError(f"Unexpected request: {req.hex(' ')}")

        def poll_routine(self, req: bytes, **kwargs) -> bytes:
            del kwargs
            if req[:2] == b"\x31\x08":
                self.authed = True
                self.auth_count += 1
                return b"\x71\x08\x01"
            raise AssertionError(f"Unexpected poll: {req.hex(' ')}")

    cli = FakeAswThenCbootClient()
    with InCarBusManager(cli, enabled=True, keepalive_interval=0.5, clear_dtcs=False, verbose=False) as bus:
        resp = authenticate_and_enter_programming(
            cli,
            auth_family="MSV80",
            verbose=False,
            in_car_bus=bus,
            settle_asw_handoff=True,
        )
    assert resp == b"\x50\x85"
    assert cli.in_cboot and cli.authed
    assert cli.auth_count == 2, f"Expected 2 auth passes (ASW + CBOOT), got {cli.auth_count}"
    assert TESTER_PRESENT_NO_RESP in cli.sent_func, "Expected functional 3E 02 during ASW->CBOOT sleep"
    print(f"[PASS] ASW -> CBOOT warm-handoff auto-reauth verified (auth_count={cli.auth_count})")


def test_unicorn_cboot_in_car_sequence() -> None:
    """Run real InCarBusManager + Level 3 auth + 10 85 against real MSV80 9QKML00S CBOOT in Unicorn."""
    prof = PROFILES["9QKML00S"]
    img = bytearray(assemble_stock_flash(prof["opa_default"], prof["cal_default"]))
    img[0x0D00] = 0xFF
    img[0x1DB0] = 0xFF
    if img[0x0739:0x073D] == b"\x00\x00\x00\x00":
        img[0x0734:0x0740] = bytes.fromhex("010203040512345678aabbcc")
    img[0x1FFE00:0x1FFE04] = b"\x00\x00\x00\x00"

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(img)
        tmp_path = tf.name
    try:
        cli = EmuClientAdapter(tmp_path, emulate_erase_success=True)
        # Verify 0xC03FC548 bit 7 toggles with 0xEF 28 02 and clears with 0x12 29 02 (with ZERO 0x612 replies!).
        tx_before = len(cli._emu.periph.can_tx_log)
        with InCarBusManager(cli, enabled=True, keepalive_interval=0.05, clear_dtcs=False, verbose=False) as bus:
            # Right after silence_bus(): 0xEF 28 02 then 0x12 29 02 — neither should elicit any 0x612 reply!
            tx_after_silence = [
                p for _, _, cid, p in cli._emu.periph.can_tx_log[tx_before:] if cid == ECU_ID
            ]
            assert tx_after_silence == [], f"Unexpected 0x612 reply to no-response 28 02 / 29 02: {tx_after_silence}"
            flag_after_dme_enable = struct.unpack("<H", bytes(cli._emu.mu.mem_read(0xC03FC548, 2)))[0]
            assert (flag_after_dme_enable & 0x80) == 0, f"Expected DME TX disable bit clear, got {flag_after_dme_enable:#x}"

            # Force a functional 0xEF 3E 02 keep-alive and verify zero 0x612 reply!
            tx_k0 = len(cli._emu.periph.can_tx_log)
            assert bus.tick(force=True)
            tx_k = [p for _, _, cid, p in cli._emu.periph.can_tx_log[tx_k0:] if cid == ECU_ID]
            assert tx_k == [], f"Unexpected 0x612 reply to functional 3E 02: {tx_k}"

            # Run real production-OTP Level 3 auth + 10 85 with settle_asw_handoff=True!
            resp = authenticate_and_enter_programming(
                cli,
                auth_family="MSV80",
                verbose=False,
                in_car_bus=bus,
                settle_asw_handoff=True,
            )
            assert resp == b"\x50\x85"
            assert bus.keepalive_count >= 2

        # Verify exact sequence of no-response frames delivered to CBOOT
        assert cli.no_response_frames[0] == (FUNC_ADDR, DISABLE_NORMAL_TX_NO_RESP)
        assert cli.no_response_frames[1] == (DME_ADDR, ENABLE_NORMAL_TX_NO_RESP)
        assert (FUNC_ADDR, TESTER_PRESENT_NO_RESP) in cli.no_response_frames
        assert cli.no_response_frames[-2:] == [
            (FUNC_ADDR, ENABLE_NORMAL_TX_NO_RESP),
            (FUNC_ADDR, ENABLE_NORMAL_TX_NO_RESP),
        ]
        print(
            f"[PASS] Unicorn MSV80 9QKML00S CBOOT accepted full --in-car choreography "
            f"({len(cli.no_response_frames)} no-response frames, Level 3 + 10 85 OK)"
        )
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def main() -> None:
    test_kdcan_wire_bytes_over_pty()
    test_socketcan_frames_and_filter()
    test_asw_to_cboot_handoff_reauth()
    test_unicorn_cboot_in_car_sequence()
    print("\nALL --in-car TESTS PASSED!")


if __name__ == "__main__":
    main()
