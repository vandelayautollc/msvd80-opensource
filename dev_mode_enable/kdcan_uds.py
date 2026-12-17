#!/usr/bin/env python3
"""Minimal BMW K+DCAN (FTDI serial / ISO 14230-2 KWP2000 over D-CAN) client for MSV80.

Presents the same .request() / .poll_routine() / .program() interface as
SocketCanUds in flash_dev_mode.py so msv80_auth and flashing routines work
identically over a USB K+DCAN cable (/dev/ttyUSB0).
"""
from __future__ import annotations

import fcntl
import os
import select
import struct
import termios
import time
from typing import Callable


TIOCMGET = 0x5415
TIOCMBIS = 0x5416
TIOCMBIC = 0x5417
TIOCM_DTR = 0x002
TIOCM_RTS = 0x004
TIOCM_CTS = 0x020
TIOCM_DSR = 0x100

FUNC_ADDR = 0xEF  # E-series BMW-FAST/KWP2000 functional broadcast address ("ALL")


class KdcanUds:
    """KWP2000-over-D-CAN client for BMW FTDI K+DCAN cables (115200 8N1)."""

    def __init__(
        self,
        port: str = "/dev/ttyUSB0",
        target: int = 0x12,
        source: int = 0xF1,
        chunk_size: int = 250,
    ):
        self.port = port
        self.target = target
        self.source = source
        self.chunk_size = chunk_size
        self.last_saw_pending = False
        self.keepalive_cb: Callable[[], None] | None = None
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = 0  # iflag
        attrs[1] = 0  # oflag
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0  # lflag
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        try:
            fcntl.ioctl(self.fd, TIOCMBIC, struct.pack("I", TIOCM_DTR | TIOCM_RTS))
        except OSError:
            pass
        time.sleep(0.05)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def modem_status(self) -> tuple[bool, bool]:
        mstat = struct.unpack("I", fcntl.ioctl(self.fd, TIOCMGET, struct.pack("I", 0)))[0]
        return bool(mstat & TIOCM_DSR), bool(mstat & TIOCM_CTS)

    def _encode_kwp(
        self,
        payload: bytes,
        *,
        target: int | None = None,
        functional: bool = False,
    ) -> bytes:
        n = len(payload)
        if n == 0 or n > 255:
            raise ValueError(f"KWP2000 payload length out of range (1..255): {n}")
        tgt = self.target if target is None else target
        fmt_base = 0xC0 if functional else 0x80
        if n <= 63:
            hdr = bytes([fmt_base | n, tgt, self.source])
        else:
            hdr = bytes([fmt_base, tgt, self.source, n])
        body = hdr + payload
        return body + bytes([sum(body) & 0xFF])

    def _write_and_read_echo(self, frame: bytes) -> None:
        termios.tcflush(self.fd, termios.TCIFLUSH)
        # Write full frame (handle partial non-blocking writes)
        mv = memoryview(frame)
        sent = 0
        w_deadline = time.monotonic() + 2.0
        while sent < len(frame):
            _, w, _ = select.select([], [self.fd], [], max(0.01, w_deadline - time.monotonic()))
            if not w:
                raise TimeoutError("Timed out writing to K+DCAN serial port")
            n = os.write(self.fd, mv[sent:])
            sent += n

        # Consume exact local echo from K+DCAN cable
        echo_deadline = time.monotonic() + max(1.0, len(frame) * 0.002 + 0.5)
        echo = self._read_exact(len(frame), echo_deadline)
        if echo != frame:
            raise IOError(
                f"K+DCAN echo mismatch (sent {len(frame)} B, got {len(echo) if echo else 0} B)"
            )

    def send_no_response(
        self,
        payload: bytes,
        *,
        target: int | None = None,
        functional: bool = False,
        regen_s: float = 0.010,
    ) -> None:
        """Transmit a fire-and-forget KWP2000/BMW-FAST telegram (no ECU reply expected).

        Used for E-series in-car bus control jobs from 12MSV80.prg / 11MSD80.prg / 08MSV70.PRG:
          - C2 EF F1 28 02 <cs>  NORMALER_DATENVERKEHR (NEIN;NEIN;JA)  disable normal TX (all ECUs)
          - 82 12 F1 29 02 <cs>  NORMALER_DATENVERKEHR (JA;NEIN;NEIN)  re-enable DME TX flag
          - C2 EF F1 3E 02 <cs>  DIAGNOSE_AUFRECHT     (NEIN;JA)       functional TesterPresent
          - C2 EF F1 29 02 <cs>  NORMALER_DATENVERKEHR (JA;NEIN;JA)    re-enable normal TX (all ECUs)
        """
        frame = self._encode_kwp(bytes(payload), target=target, functional=functional)
        self._write_and_read_echo(frame)
        if regen_s > 0:
            time.sleep(regen_s)

    def send_functional(self, payload: bytes, regen_s: float = 0.010) -> None:
        """Send a functional broadcast KWP2000 telegram to E-series address 0xEF (no response)."""
        self.send_no_response(payload, target=FUNC_ADDR, functional=True, regen_s=regen_s)

    def _tick_keepalive(self) -> None:
        if self.keepalive_cb is not None:
            self.keepalive_cb()

    def _read_exact(self, n: int, deadline: float) -> bytes | None:
        buf = bytearray()
        while len(buf) < n:
            remain = deadline - time.monotonic()
            if remain <= 0:
                return None if not buf else bytes(buf)
            r, _, _ = select.select([self.fd], [], [], min(0.05, remain))
            if not r:
                continue
            try:
                chunk = os.read(self.fd, n - len(buf))
            except BlockingIOError:
                continue
            if chunk:
                buf.extend(chunk)
        return bytes(buf)

    def _read_frame(self, deadline: float) -> bytes | None:
        """Read one complete KWP2000 response frame and return its payload."""
        # Read 3-byte header prefix: fmt, tgt, src
        hdr3 = self._read_exact(3, deadline)
        if not hdr3 or len(hdr3) < 3:
            return None
        fmt, tgt, src = hdr3[0], hdr3[1], hdr3[2]
        plen = fmt & 0x3F
        if plen == 0:
            lb = self._read_exact(1, deadline)
            if not lb:
                return None
            plen = lb[0]
            hdr = hdr3 + lb
        else:
            hdr = hdr3
        rest = self._read_exact(plen + 1, deadline)
        if not rest or len(rest) < plen + 1:
            raise TimeoutError(
                f"Truncated KWP2000 frame (expected {plen + 1} B, got {len(rest) if rest else 0})"
            )
        payload = rest[:-1]
        cs_wire = rest[-1]
        cs_calc = (sum(hdr) + sum(payload)) & 0xFF
        if cs_calc != cs_wire:
            raise ValueError(
                f"KWP2000 checksum mismatch: calc=0x{cs_calc:02x} wire=0x{cs_wire:02x} "
                f"frame={(hdr + rest).hex(' ')}"
            )
        if tgt != self.source or src != self.target:
            raise ValueError(
                f"Unexpected KWP2000 addresses tgt=0x{tgt:02x} src=0x{src:02x} "
                f"(expected tgt=0x{self.source:02x} src=0x{self.target:02x})"
            )
        return payload

    def request(self, req: bytes, timeout: float = 5.0, pending_timeout: float = 120.0) -> bytes | None:
        self._tick_keepalive()
        frame = self._encode_kwp(bytes(req))
        self._write_and_read_echo(frame)

        # Read ECU response (looping past NRC 0x78 responsePending)
        self.last_saw_pending = False
        deadline = time.monotonic() + timeout
        while True:
            msg = self._read_frame(deadline)
            if msg is None:
                return None
            if len(msg) >= 3 and msg[0] == 0x7F and msg[2] == 0x78:
                self.last_saw_pending = True
                deadline = time.monotonic() + pending_timeout
                continue
            return msg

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
        pending_wait = 15.0 if allow_reset_silence else 60.0
        while time.monotonic() < deadline:
            resp = self.request(req, timeout=3.0, pending_timeout=pending_wait)
            if self.last_saw_pending:
                saw_pending = True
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

    def wait_alive(self, timeout: float = 30.0) -> bytes:
        """Wait until the DME responds to 1A 89 after an SBOOT reset/copy."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self._tick_keepalive()
                r = self.request(b"\x1A\x89", timeout=1.0)
                if r and r[:2] == b"\x5A\x89":
                    return r
            except (IOError, TimeoutError, ValueError):
                pass
            time.sleep(0.5)
        raise TimeoutError(f"ECU did not respond to 1A 89 within {timeout:.0f}s")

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
        resp = self.request(req, timeout=5.0)
        if not resp or resp[:1] != b"\x74":
            raise RuntimeError(f"{label}: RequestDownload failed: {resp.hex(' ') if resp else None}")
        max_block = self.chunk_size
        if len(resp) >= 2 and resp[1] > 2:
            # KWP2000 74 response often reports maxNumberOfBlockLength (incl. 0x36 SID)
            ecu_max = resp[1] - 1
            if 16 <= ecu_max < max_block:
                max_block = ecu_max
        print(
            f"  {label}: RequestDownload OK ({resp.hex(' ')}), writing {len(data)} B "
            f"(0x{address:08X}..0x{address + len(data) - 1:08X}) in {max_block}-byte chunks",
            flush=True,
        )
        pos = 0
        chunks = 0
        total = (len(data) + max_block - 1) // max_block
        t0 = time.time()
        while pos < len(data):
            chunk = data[pos : pos + max_block]
            pos += len(chunk)
            resp = self.request(b"\x36" + chunk, timeout=5.0, pending_timeout=30.0)
            if not resp or resp[0] != 0x76 or (address < 0x01000000 and len(resp) >= 4 and resp[3] != 0x01):
                raise RuntimeError(
                    f"{label}: TransferData failed at {pos:#x}: {resp.hex(' ') if resp else None}"
                )
            chunks += 1
            if chunks % progress_every == 0 or pos == len(data):
                dt = time.time() - t0
                rate = (pos / 1024.0) / dt if dt > 0 else 0.0
                print(
                    f"  {label}: {chunks}/{total} chunks ({pos:#x}/{len(data):#x}) "
                    f"{dt:.1f}s ({rate:.1f} KB/s)",
                    flush=True,
                )
        resp = self.request(b"\x37", timeout=5.0)
        if not resp or resp[0] != 0x77:
            raise RuntimeError(f"{label}: RequestTransferExit failed: {resp.hex(' ') if resp else None}")
        print(f"  {label}: RequestTransferExit OK ({resp.hex(' ')})", flush=True)
