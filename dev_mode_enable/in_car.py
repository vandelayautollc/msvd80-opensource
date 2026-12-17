#!/usr/bin/env python3
"""BMW E-series in-car vehicle bus silencing and keep-alive manager for DME flashing.

Implements the exact KWP2000/BMW-FAST choreography from BMW's workshop PABDs
(12msv80.ipo, 11msd80.ipo, 08MSV70.IPO) and SGBDs (12MSV80.prg, 11MSD80.prg,
08MSV70.PRG):

  1. Pre-flash silence:
       - NORMALER_DATENVERKEHR (NEIN;NEIN;JA): functional 0xEF -> 28 02
         (DisableNormalMessageTransmission, no response) to quiet all modules
         on D-CAN / PT-CAN / K-CAN through the JBBFE/KGM gateway.
       - NORMALER_DATENVERKEHR (JA;NEIN;NEIN): physical 0x12 -> 29 02
         (EnableNormalMessageTransmission, no response) on the target DME.
  2. Periodic keep-alive (every ~2.0 s, well below non-target ECUs' 5 s S3 timeout):
       - DIAGNOSE_AUFRECHT (NEIN;JA): functional 0xEF -> 3E 02
         (TesterPresent, no response) interleaved between physical requests and
         during multi-second waits (ASW->CBOOT reset, SBOOT copy, etc.).
  3. Post-flash restore (always executed in finally:):
       - NORMALER_DATENVERKEHR (JA;NEIN;JA): functional 0xEF -> 29 02
         (EnableNormalMessageTransmission, no response) to re-enable normal bus
         traffic across all modules.
       - Optional FS_LOESCHEN (14 FF FF) on the DME (0x12) after final reset.
"""
from __future__ import annotations

import time
from typing import Any

FUNC_ADDR = 0xEF
DME_ADDR = 0x12

DISABLE_NORMAL_TX_NO_RESP = b"\x28\x02"
ENABLE_NORMAL_TX_NO_RESP = b"\x29\x02"
TESTER_PRESENT_NO_RESP = b"\x3E\x02"
CLEAR_ALL_DTCS = b"\x14\xFF\xFF"


class InCarBusManager:
    """Context manager that silences non-target E-series modules during in-car flashing."""

    def __init__(
        self,
        client: Any,
        *,
        enabled: bool = True,
        keepalive_interval: float = 2.0,
        clear_dtcs: bool = False,
        verbose: bool = True,
    ):
        self.client = client
        self.enabled = enabled
        self.keepalive_interval = keepalive_interval
        self.clear_dtcs = clear_dtcs
        self.verbose = verbose
        self.silenced = False
        self.keepalive_count = 0
        self._last_keepalive = 0.0
        self._in_tick = False

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg, flush=True)

    def silence_bus(self) -> None:
        if not self.enabled or self.silenced:
            return
        self._log(
            "[in-car] Pre-flight reminder: KL15 ignition ON, engine OFF, "
            "battery charger/supply connected (13.5-14.5 V)."
        )
        self._log("[in-car] NORMALER_DATENVERKEHR (NEIN;NEIN;JA): 0xEF -> 28 02 (silence vehicle buses)")
        self.client.send_functional(DISABLE_NORMAL_TX_NO_RESP)
        time.sleep(0.05)
        self._log("[in-car] NORMALER_DATENVERKEHR (JA;NEIN;NEIN): 0x12 -> 29 02 (re-enable DME TX flag)")
        self.client.send_no_response(ENABLE_NORMAL_TX_NO_RESP, target=DME_ADDR, functional=False)
        self._last_keepalive = time.monotonic()
        self.silenced = True
        if hasattr(self.client, "keepalive_cb"):
            self.client.keepalive_cb = self.tick

    def tick(self, *, force: bool = False) -> bool:
        """Send functional 0xEF 3E 02 keep-alive if keepalive_interval has elapsed."""
        if not self.enabled or not self.silenced or self._in_tick:
            return False
        now = time.monotonic()
        if not force and (now - self._last_keepalive) < self.keepalive_interval:
            return False
        self._in_tick = True
        try:
            self.client.send_functional(TESTER_PRESENT_NO_RESP)
            self._last_keepalive = time.monotonic()
            self.keepalive_count += 1
            return True
        except Exception as exc:
            # Never abort an in-progress flash over a transient keep-alive hiccup;
            # update timestamp so we retry on the next interval instead of tight-looping.
            self._last_keepalive = time.monotonic()
            self._log(f"[in-car] Warning: functional 3E 02 keep-alive failed ({exc})")
            return False
        finally:
            self._in_tick = False

    def sleep(self, seconds: float) -> None:
        """Sleep for `seconds` while firing periodic functional 0xEF 3E 02 keep-alives."""
        if not self.enabled or not self.silenced:
            time.sleep(seconds)
            return
        deadline = time.monotonic() + seconds
        while True:
            self.tick()
            remain = deadline - time.monotonic()
            if remain <= 0:
                break
            time.sleep(min(0.25, max(0.01, self.keepalive_interval / 2.0), remain))

    def clear_dme_dtcs(self) -> bytes | None:
        """Send KWP2000 FS_LOESCHEN (14 FF FF) to the DME (0x12)."""
        try:
            resp = self.client.request(CLEAR_ALL_DTCS, timeout=5.0)
            self._log(f"[in-car] FS_LOESCHEN 14 FF FF -> {resp.hex(' ') if resp else None}")
            return resp
        except Exception as exc:
            self._log(f"[in-car] Warning: FS_LOESCHEN 14 FF FF failed ({exc})")
            return None

    def restore_bus(self, *, clear_dtcs: bool | None = None) -> None:
        """Re-enable normal bus traffic across all ECUs (0xEF -> 29 02)."""
        if hasattr(self.client, "keepalive_cb") and self.client.keepalive_cb == self.tick:
            self.client.keepalive_cb = None
        if not self.enabled or not self.silenced:
            return
        self.silenced = False
        self._log(
            f"[in-car] NORMALER_DATENVERKEHR (JA;NEIN;JA): 0xEF -> 29 02 "
            f"(re-enable vehicle buses; sent {self.keepalive_count} functional 3E 02 keep-alives)"
        )
        for attempt in range(2):
            try:
                self.client.send_functional(ENABLE_NORMAL_TX_NO_RESP)
            except Exception as exc:
                self._log(f"[in-car] Warning: bus re-enable attempt {attempt + 1} failed ({exc})")
            if attempt == 0:
                time.sleep(0.10)
        do_clear = self.clear_dtcs if clear_dtcs is None else clear_dtcs
        if do_clear:
            self.clear_dme_dtcs()

    def __enter__(self) -> "InCarBusManager":
        self.silence_bus()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        # On exception, always restore normal bus traffic but skip DTC clear
        # so the user can inspect any fault state cleanly.
        self.restore_bus(clear_dtcs=False if exc_type is not None else None)
