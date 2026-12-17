#!/usr/bin/env python3
"""Infineon TriCore SAK-TC1796 / BMW MSV80 DME Emulator (Unicorn + Capstone).

Boots MSV80 CBOOT or ASW without an SBOOT dump by:
  - Mapping the TC1796 memory space (cached/uncached PFLASH, DFLASH, DSPR, PSPR, SBRAM, SFRs)
  - Synthesizing a minimal reset trampoline into CBOOT (0x8000C000 header) or ASW (0x80080200 header)
  - Emulating core TC1796 MMIO peripherals (SCU/WDT/PLL, STM timer, PMU/Flash, MultiCAN, GPTA, PCP, etc.)
  - Detecting SBOOT calls, TriCore traps, unmapped memory accesses, and peripheral polling spin-loops
"""

from __future__ import annotations

import argparse
import collections
import os
import struct
import sys
from typing import Optional

import capstone as cs
import unicorn as uc
from unicorn import tricore_const as tc

# TC1796 Memory Map Constants
PFLASH_CACHED = 0x80000000
PFLASH_UNCACHED = 0xA0000000
PFLASH_SIZE = 0x200000  # 2 MB

DFLASH_CACHED = 0x8FE00000
DFLASH_UNCACHED = 0xAFE00000
DFLASH_SIZE = 0x20000  # 128 KB (2x64 KB banks)

SBRAM_BASE = 0xC0000000  # DMU SRAM (64 KB)
SBRAM_SIZE = 0x10000

STBY_RAM_BASE = 0xC03FC000  # TC1796 Stand-By RAM (SBRAM, 16 KB, battery-backed)
STBY_RAM_SIZE = 0x4000

DSPR_BASE = 0xD0000000  # DMI Local Data RAM (56 KB physical, map 64 KB)
DSPR_SIZE = 0x10000

PSPR_BASE = 0xD4000000  # PMI Program Scratchpad RAM (48 KB physical, map 64 KB)
PSPR_SIZE = 0x10000

# Peripheral SFR window split around fast PCP PRAM/CMEM (0xF0050000-0xF006FFFF)
SFR_LO_BASE = 0xF0000000  # SCU, STM, Ports, GPTA, MultiCAN, ASC, SSC, ADC, DMA, PCP regs
SFR_LO_SIZE = 0x50000  # 320 KB (0xF0000000 - 0xF004FFFF)

PCP_MEM_BASE = 0xF0050000  # PCP PRAM (0xF0050000, 16KB) + PCP CMEM (0xF0060000, 32KB)
PCP_MEM_SIZE = 0x20000  # 128 KB (fast direct RAM)

SFR_HI_BASE = 0xF0070000  # Upper peripheral SFRs (ADC0/1, FADC, MSC, MLI, MultiCAN, etc.)
SFR_HI_SIZE = 0x390000  # 0xF0070000 - 0xF03FFFFF

SFR_BASE = SFR_LO_BASE
SFR_SIZE = 0x400000  # 4 MB backing buffer for offsets relative to 0xF0000000

CSFR_BASE = 0xF7E00000  # Core SFR / SBCU / CPS window
CSFR_SIZE = 0x20000  # 128 KB

PMU_BASE = 0xF8000000  # EBU (0xF8000000), Flash/PMU (0xF8002000), DMU (0xF8010000)
PMU_SIZE = 0x20000  # 128 KB

TRAP_CLASSES = {
    0: "MMU",
    1: "Internal Protection",
    2: "Instruction Error",
    3: "Context Management (CSA)",
    4: "System Bus / Peripheral Error",
    5: "Assertion",
    6: "System Call (SYSCALL)",
    7: "Non-Maskable Interrupt (NMI)",
}


def decode_reg_name_map() -> dict[int, str]:
    regs = {}
    for i in range(16):
        regs[getattr(tc, f"UC_TRICORE_REG_D{i}")] = f"D{i}"
        regs[getattr(tc, f"UC_TRICORE_REG_A{i}")] = f"A{i}"
    return regs


class TC1796Peripherals:
    """Minimal stateful TC1796 SFR / MMIO model."""

    def __init__(self, emu: "MSV80Emulator") -> None:
        self.emu = emu
        self.sfr = bytearray(SFR_SIZE)
        self.csfr = bytearray(CSFR_SIZE)
        self.pmu = bytearray(PMU_SIZE)

        self.read_counts: collections.Counter[int] = collections.Counter()
        self.write_counts: collections.Counter[int] = collections.Counter()
        self.recent_mmio: collections.deque[tuple[str, int, int, int]] = collections.deque(maxlen=64)

        # Pre-populate realistic TC1796 reset defaults
        self._write_u32(self.sfr, 0x0008, 0x0010C001)  # SCU_ID
        self._write_u32(self.sfr, 0x0020, 0xFFFC00F1)  # WDT_CON0 (ENDINIT=1, locked)
        self._write_u32(self.sfr, 0x0024, 0x00000008)  # WDT_CON1 (DR=1 disabled)
        self._write_u32(self.sfr, 0x0028, 0x00000001)  # WDT_SR
        self._write_u32(self.sfr, 0x0038, 0x00000010)  # RST_SR (power-on reset)
        self._write_u32(self.sfr, 0x0040, 0x00037601)  # PLL_CLC (LOCK=1, VCOBY=0, K/N/P locked)
        self._write_u32(self.sfr, 0x0070, 0x000000C1)  # MANID (Infineon)
        self._write_u32(self.sfr, 0x0074, 0x00008A02)  # CHIPID (TC1796 rev B)
        self._write_u32(self.sfr, 0x0208, 0x0000C005)  # STM_ID
        self._write_u32(self.sfr, 0x0D24, 0x00000001)  # P1_IN: P1.0 = 1 (SBC/WDT power-good ready)
        # Pre-seed ADC0/ADC1 result registers with valid mid-scale values (12-bit ~0x0800 + VF bit)
        for base in (0x100530, 0x100730):
            for ch in range(16):
                self._write_u32(self.sfr, base + ch * 4, 0x00010800)
        self._write_u32(self.pmu, 0x2008, 0x0042C001)  # FLASH0_ID
        self._write_u32(self.pmu, 0x2010, 0x00000000)  # FLASH0_FSR (not busy, no errors)
        self._write_u32(self.pmu, 0x10108, 0x002DC002)  # DMU_ID (TC1796 DMU rev 02)

        self.stm_ticks = 0
        self.stm_src_poll = 0

        # TC1796 MultiCAN Message Object state (128 MOs at 0xF0004600, stride 0x20)
        self.mo_stat = [0] * 128
        self.can_tx_log: list[tuple[int, int, int, bytes]] = []  # (insn, mo, can_id, payload)

        # TC1796 PFLASH command-interface state (AMD/Fujitsu-style unlock sequence observed
        # in CBOOT's flash kernel: 0x5554 / 0xAAA8 command registers + 0x55F0 page buffer).
        self.flash_cmd_state = 0
        self.flash_program_pending = False
        self.flash_page_buf = bytearray(0x100)
        self.flash_page_pos = 0
        self.flash_busy_reads = 0

    @staticmethod
    def _write_u32(buf: bytearray, off: int, val: int) -> None:
        struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)

    @staticmethod
    def _read_u(buf: bytearray, off: int, size: int) -> int:
        if off < 0 or off + size > len(buf):
            return 0
        if size == 1:
            return buf[off]
        if size == 2:
            return struct.unpack_from("<H", buf, off)[0]
        if size == 4:
            return struct.unpack_from("<I", buf, off)[0]
        return int.from_bytes(buf[off : off + size], "little")

    @staticmethod
    def _store_u(buf: bytearray, off: int, size: int, val: int) -> None:
        if off < 0 or off + size > len(buf):
            return
        if size == 1:
            buf[off] = val & 0xFF
        elif size == 2:
            struct.pack_into("<H", buf, off, val & 0xFFFF)
        elif size == 4:
            struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)
        else:
            buf[off : off + size] = (val & ((1 << (8 * size)) - 1)).to_bytes(size, "little")

    def read_sfr(self, uc_inst: uc.Uc, offset: int, size: int, user_data: object) -> int:
        addr = SFR_BASE + offset
        self.read_counts[addr] += 1

        # STM 56-bit free-running System Timer (0xF0000210..0xF000022C)
        if 0x0210 <= offset <= 0x022C:
            # Advance timer deterministically from instruction count + poll ticks
            self.stm_ticks += 64
            t = (self.emu.insn_count * 4) + self.stm_ticks
            if offset == 0x0210:  # TIM0 (bits 31:0)
                val = t & 0xFFFFFFFF
                self._write_u32(self.sfr, 0x022C, (t >> 32) & 0xFFFFFF)  # CAP latch
            elif offset == 0x0214:  # TIM1 (bits 35:4)
                val = (t >> 4) & 0xFFFFFFFF
            elif offset == 0x0218:  # TIM2 (bits 39:8)
                val = (t >> 8) & 0xFFFFFFFF
            elif offset == 0x021C:  # TIM3 (bits 43:12)
                val = (t >> 12) & 0xFFFFFFFF
            elif offset == 0x0220:  # TIM4 (bits 47:16)
                val = (t >> 16) & 0xFFFFFFFF
            elif offset == 0x0224:  # TIM5 (bits 51:20)
                val = (t >> 20) & 0xFFFFFFFF
            elif offset == 0x0228:  # TIM6 (bits 55:24)
                val = (t >> 24) & 0xFFFFFFFF
            else:  # 0x022C CAP
                val = self._read_u(self.sfr, 0x022C, 4)
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # STM_SRC0 (0xF00002FC) / STM_SRC1 (0xF00002F8):
        #   bit 13 = SRR (Service Request Flag), bit 14 = CLRR (W1C SRR), bit 15 = SETR (W1S SRR)
        if offset in (0x02F8, 0x02FC):
            self.stm_src_poll += 1
            val = self._read_u(self.sfr, offset, 4) & ~0xC000  # CLRR/SETR always read 0
            # Trigger a periodic 1ms-like timer tick every 4 polls (or when STM passes CMP0)
            if self.stm_src_poll % 4 == 0:
                val |= 0x2000  # set SRR
                self._write_u32(self.sfr, offset, val)
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # PLL_CLC (0xF0000040): keep LOCK bit (bit 0) set, VCOBY (bit 5) clear unless bypassed
        if offset == 0x0040:
            val = self._read_u(self.sfr, offset, size) | 0x1
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # MultiCAN PANCTR (0xF00041C4): keep BUSY (bit 8) and RBUSY (bit 9) clear so list commands finish immediately
        if offset == 0x41C4:
            val = self._read_u(self.sfr, offset, size) & ~0x300
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # MultiCAN Message Object MOSTAT (0xF0004600 + mo*0x20 + 0x1C)
        if 0x4600 <= offset < 0x5600 and (offset - 0x4600) % 0x20 == 0x1C:
            mo = (offset - 0x4600) // 0x20
            val = self.mo_stat[mo]
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # ADC0_SRC0 (0xF01005FC) / ADC1_SRC0 (0xF01007FC): CLRR/SETR always read 0
        if offset in (0x1005FC, 0x1007FC):
            val = self._read_u(self.sfr, offset, 4) & ~0xC000
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # ADC0/ADC1 result registers RESR0..RESR15 (0xF0100530..6C, 0xF0100730..6C):
        # report VF=1 (bit 28) and nominal ~12.6V bench reading (0x0380) so voltage-gated CBOOT boots.
        if (0x100530 <= offset < 0x100570) or (0x100730 <= offset < 0x100770):
            val = 0x10000380
            self.recent_mmio.append(("R", addr, size, val))
            return val

        # ADC0/ADC1 result/event status flags (0xF01005D4, 0xF01007D4): report conversion ready (bit 3)
        if offset in (0x1005D4, 0x1007D4):
            val = self._read_u(self.sfr, offset, size) | 0x00000008
            self.recent_mmio.append(("R", addr, size, val))
            return val

        val = self._read_u(self.sfr, offset, size)
        self.recent_mmio.append(("R", addr, size, val))
        return val

    def write_sfr(self, uc_inst: uc.Uc, offset: int, size: int, value: int, user_data: object) -> None:
        addr = SFR_BASE + offset
        self.write_counts[addr] += 1
        self.recent_mmio.append(("W", addr, size, value))
        self._store_u(self.sfr, offset, size, value)

        # MultiCAN Message Object MOCTR write (0xF0004600 + mo*0x20 + 0x1C):
        #   bits[15:0]  = RESET bits in MOSTAT
        #   bits[31:16] = SET bits in MOSTAT
        if 0x4600 <= offset < 0x5600 and (offset - 0x4600) % 0x20 == 0x1C:
            mo = (offset - 0x4600) // 0x20
            res_mask = value & 0xFFFF
            set_mask = (value >> 16) & 0xFFFF
            st = (self.mo_stat[mo] & ~res_mask) | set_mask
            # Check if TXRQ (bit 8) was set on a valid TX object (MSGVAL bit 15, DIR bit 11, TXEN0/1 bits 9/10)
            if (st & 0x0100) and (st & 0x0800):
                base = 0x4600 + mo * 0x20
                fcr = self._read_u(self.sfr, base + 0x00, 4)
                datal = self._read_u(self.sfr, base + 0x10, 4)
                datah = self._read_u(self.sfr, base + 0x14, 4)
                ar = self._read_u(self.sfr, base + 0x18, 4)
                dlc = min((fcr >> 24) & 0xF, 8)
                ide = (ar >> 29) & 1
                can_id = (ar & 0x1FFFFFFF) if ide else ((ar >> 18) & 0x7FF)
                payload = (struct.pack("<II", datal, datah))[:dlc]
                self.can_tx_log.append((self.emu.insn_count, mo, can_id, payload))
                # Complete transmission immediately: clear TXRQ (bit 8) & NEWDAT (bit 3), set TXPND (bit 1)
                st = (st & ~0x0108) | 0x0002
            self.mo_stat[mo] = st
            return

        # ADC0/ADC1 conversion trigger (CRMR1/CRPR1 at 0xF0100520/24, 0xF0100720/24):
        # complete conversion immediately by raising SRR (bit 13) in ADCx_SRC0.
        if offset in (0x100520, 0x100524) and value != 0:
            src = self._read_u(self.sfr, 0x1005FC, 4)
            self._write_u32(self.sfr, 0x1005FC, src | 0x2000)
            return
        if offset in (0x100720, 0x100724) and value != 0:
            src = self._read_u(self.sfr, 0x1007FC, 4)
            self._write_u32(self.sfr, 0x1007FC, src | 0x2000)
            return

        # TriCore SRC registers (STM_SRC0/1, ADC0_SRC0, ADC1_SRC0):
        #   bit 13 = SRR, bit 14 = CLRR (W1C SRR), bit 15 = SETR (W1S SRR)
        if offset in (0x02F8, 0x02FC, 0x1005FC, 0x1007FC):
            cur = self._read_u(self.sfr, offset, 4)
            new_val = (value & ~0xE000) | (cur & 0x2000)
            if value & 0x4000:  # CLRR
                new_val &= ~0x2000
            if value & 0x8000:  # SETR
                new_val |= 0x2000
            self._write_u32(self.sfr, offset, new_val)
            return

        # WDT_CON0 (0xF0000020): mirror ENDINIT bit 0 into WDT_SR bit 0
        if offset == 0x0020:
            sr = self._read_u(self.sfr, 0x0028, 4)
            if value & 1:
                sr |= 1
            else:
                sr &= ~1
            self._write_u32(self.sfr, 0x0028, sr)

    def active_can_mos(self) -> list[tuple[int, int, int, str, int]]:
        """Return list of (mo_idx, can_id, mask, 'TX'|'RX', stat) for all active MultiCAN MOs."""
        out = []
        for mo in range(128):
            st = self.mo_stat[mo]
            if not (st & 0x0020):  # MSGVAL
                continue
            base = 0x4600 + mo * 0x20
            ar = self._read_u(self.sfr, base + 0x18, 4)
            amr = self._read_u(self.sfr, base + 0x0C, 4)
            ide = (ar >> 29) & 1
            cid = (ar & 0x1FFFFFFF) if ide else ((ar >> 18) & 0x7FF)
            mask = (amr & 0x1FFFFFFF) if ide else ((amr >> 18) & 0x7FF)
            dstr = "TX" if (st & 0x0800) else "RX"
            out.append((mo, cid, mask, dstr, st))
        return out

    def inject_can_rx(self, can_id: int, payload: bytes) -> list[int]:
        """Inject a received standard 11-bit CAN frame into all matching MultiCAN RX Message Objects."""
        dlc = min(len(payload), 8)
        padded = payload[:8].ljust(8, b"\x00")
        datal, datah = struct.unpack("<II", padded)
        matched_mos: list[int] = []
        for mo in range(128):
            st = self.mo_stat[mo]
            # Must be MSGVAL=1 (bit 5 = 0x0020), RXEN=1 (bit 7 = 0x0080), and RX (DIR bit 11 == 0)
            if not (st & 0x0020) or not (st & 0x0080) or (st & 0x0800):
                continue
            base = 0x4600 + mo * 0x20
            ar = self._read_u(self.sfr, base + 0x18, 4)
            amr = self._read_u(self.sfr, base + 0x0C, 4)
            mo_id = (ar >> 18) & 0x7FF
            mask = (amr >> 18) & 0x7FF
            if (can_id & mask) == (mo_id & mask):
                # Store received ID (preserving PRI/IDE), payload, DLC, and set RXPND (bit 0) + NEWDAT (bit 3)
                new_ar = (ar & ~((0x7FF) << 18)) | ((can_id & 0x7FF) << 18)
                fcr = self._read_u(self.sfr, base + 0x00, 4)
                new_fcr = (fcr & ~(0xF << 24)) | (dlc << 24)
                self._write_u32(self.sfr, base + 0x00, new_fcr)
                self._write_u32(self.sfr, base + 0x10, datal)
                self._write_u32(self.sfr, base + 0x14, datah)
                self._write_u32(self.sfr, base + 0x18, new_ar)
                self.mo_stat[mo] = st | 0x0009  # RXPND | NEWDAT
                matched_mos.append(mo)
        return matched_mos

    def read_sfr_hi(self, uc_inst: uc.Uc, offset: int, size: int, user_data: object) -> int:
        return self.read_sfr(uc_inst, (SFR_HI_BASE - SFR_BASE) + offset, size, user_data)

    def write_sfr_hi(self, uc_inst: uc.Uc, offset: int, size: int, value: int, user_data: object) -> None:
        self.write_sfr(uc_inst, (SFR_HI_BASE - SFR_BASE) + offset, size, value, user_data)

    def read_csfr(self, uc_inst: uc.Uc, offset: int, size: int, user_data: object) -> int:
        addr = CSFR_BASE + offset
        self.read_counts[addr] += 1
        val = self._read_u(self.csfr, offset, size)
        self.recent_mmio.append(("R", addr, size, val))
        return val

    def write_csfr(self, uc_inst: uc.Uc, offset: int, size: int, value: int, user_data: object) -> None:
        addr = CSFR_BASE + offset
        self.write_counts[addr] += 1
        self.recent_mmio.append(("W", addr, size, value))
        self._store_u(self.csfr, offset, size, value)

    def read_pmu(self, uc_inst: uc.Uc, offset: int, size: int, user_data: object) -> int:
        addr = PMU_BASE + offset
        self.read_counts[addr] += 1
        if offset == 0x2010:
            # FLASH0_FSR: report flash ready/ok status.  The CBOOT flash kernel polls
            # bit 0 (busy) through a 1->0 transition after program/erase commands,
            # requires bits 6/7 after the 0x50/0x5D command, and checks bit 4 as the
            # successful program-verify indicator.  Error bits (10,11,14,15) stay 0.
            busy = self.flash_busy_reads > 0
            if busy:
                self.flash_busy_reads -= 1
            val = 0x000000D0 | (0x00000001 if busy else 0)
            self._write_u32(self.pmu, offset, val)
            self.recent_mmio.append(("R", addr, size, val))
            return val
        if offset == 0x0508:
            val = 0x00000001
            self._write_u32(self.pmu, offset, val)
            self.recent_mmio.append(("R", addr, size, val))
            return val
        val = self._read_u(self.pmu, offset, size)
        self.recent_mmio.append(("R", addr, size, val))
        return val

    def write_pmu(self, uc_inst: uc.Uc, offset: int, size: int, value: int, user_data: object) -> None:
        addr = PMU_BASE + offset
        self.write_counts[addr] += 1
        self.recent_mmio.append(("W", addr, size, value))
        self._store_u(self.pmu, offset, size, value)


class MSV80Emulator:
    def __init__(
        self,
        flash_path: str,
        boot_mode: str = "asw",
        max_insns: int = 200_000,
        trace: bool = False,
        spin_limit: int = 5000,
        sboot_path: Optional[str] = None,
        dflash_path: Optional[str] = None,
    ) -> None:
        self.flash_path = flash_path
        self.boot_mode = boot_mode
        self.max_insns = max_insns
        self.trace = trace
        self.spin_limit = spin_limit

        self.flash = bytearray(open(flash_path, "rb").read())
        if len(self.flash) != PFLASH_SIZE:
            raise ValueError(f"Expected 2 MB ({PFLASH_SIZE} B) flash image, got {len(self.flash)} B")

        if sboot_path:
            sb = open(sboot_path, "rb").read()
            if len(sb) == 0xC000:
                self.flash[0x00000:0x0C000] = sb
            elif len(sb) == PFLASH_SIZE:
                self.flash[0x00000:0x0C000] = sb[0x00000:0x0C000]
            else:
                raise ValueError(f"Unsupported SBOOT size {len(sb):#x} (expected 0xC000 or 0x200000)")

        default_dflash = os.path.join(os.path.dirname(os.path.abspath(__file__)), "msv80_dflash_128k.bin")
        eff_dflash = dflash_path if dflash_path is not None else (default_dflash if os.path.exists(default_dflash) else "")
        if eff_dflash and os.path.exists(eff_dflash):
            df = open(eff_dflash, "rb").read()
            if len(df) != DFLASH_SIZE:
                raise ValueError(f"Expected 128 KB ({DFLASH_SIZE} B) DFLASH image, got {len(df)} B")
            self.dflash = bytearray(df)
            self.dflash_source = eff_dflash
        else:
            self.dflash = bytearray(b"\xff" * DFLASH_SIZE)
            self.dflash_source = None

        self.has_sboot = any(b != 0 for b in self.flash[0x00800:0x0C000])
        self.cboot_entry = struct.unpack_from("<I", self.flash, 0x0C000)[0]
        self.asw_entry = struct.unpack_from("<I", self.flash, 0x80200)[0]

        self.md = cs.Cs(cs.CS_ARCH_TRICORE, cs.CS_MODE_TRICORE_131)
        self.mu = uc.Uc(uc.UC_ARCH_TRICORE, uc.UC_MODE_LITTLE_ENDIAN)

        self.periph = TC1796Peripherals(self)
        self.insn_count = 0
        self.pc_hist: collections.Counter[int] = collections.Counter()
        self.last_pcs: collections.deque[int] = collections.deque(maxlen=32)
        self.stop_reason: Optional[str] = None
        self.sboot_calls: list[tuple[int, int]] = []
        self.unmapped_events: list[tuple[int, int, int, int]] = []
        self.flash_dirty = False

        self._setup_memory()
        self._setup_hooks()

    def _setup_memory(self) -> None:
        mu = self.mu
        # PFLASH cached + uncached mirror.  Writable at the Unicorn level so that
        # CBOOT's flash-kernel command writes (0x5554/0xAAA8/0x55F0...) execute;
        # the memory write hook interprets the flash command interface and keeps
        # the logical self.flash image authoritative.
        mu.mem_map(PFLASH_CACHED, PFLASH_SIZE, uc.UC_PROT_ALL)
        mu.mem_write(PFLASH_CACHED, bytes(self.flash))

        mu.mem_map(PFLASH_UNCACHED, PFLASH_SIZE, uc.UC_PROT_ALL)
        mu.mem_write(PFLASH_UNCACHED, bytes(self.flash))

        # DFLASH cached + uncached (real 128 KB dump if present, else blank 0xFF EEPROM)
        dflash_init = bytes(self.dflash)
        mu.mem_map(DFLASH_CACHED, DFLASH_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        mu.mem_write(DFLASH_CACHED, dflash_init)
        mu.mem_map(DFLASH_UNCACHED, DFLASH_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        mu.mem_write(DFLASH_UNCACHED, dflash_init)

        # Internal RAMs
        mu.mem_map(SBRAM_BASE, SBRAM_SIZE, uc.UC_PROT_ALL)
        mu.mem_map(STBY_RAM_BASE, STBY_RAM_SIZE, uc.UC_PROT_ALL)
        mu.mem_map(DSPR_BASE, DSPR_SIZE, uc.UC_PROT_ALL)
        mu.mem_map(PSPR_BASE, PSPR_SIZE, uc.UC_PROT_ALL)
        mu.mem_map(PCP_MEM_BASE, PCP_MEM_SIZE, uc.UC_PROT_ALL)

        # SBOOT/CBOOT -> ASW Stand-By RAM handoff stubs (only when bypassing SBOOT):
        #   0xC03FC100: pointer to CBOOT flash block descriptor table (auto-detected from CBOOT)
        #   0xC03FCB0C: pointer to STM_SRC0 (0xF00002FC), used by CBOOT 0x80019D56
        if not (self.has_sboot and self.boot_mode in ("sboot", "reset")):
            cboot_desc = self._detect_cboot_desc_ptr()
            mu.mem_write(0xC03FC100, struct.pack("<I", cboot_desc))
            mu.mem_write(0xC03FCB0C, struct.pack("<I", 0xF00002FC))

        # MMIO Peripheral Windows
        mu.mmio_map(SFR_LO_BASE, SFR_LO_SIZE, self.periph.read_sfr, None, self.periph.write_sfr, None)
        mu.mmio_map(SFR_HI_BASE, SFR_HI_SIZE, self.periph.read_sfr_hi, None, self.periph.write_sfr_hi, None)
        mu.mmio_map(CSFR_BASE, CSFR_SIZE, self.periph.read_csfr, None, self.periph.write_csfr, None)
        mu.mmio_map(PMU_BASE, PMU_SIZE, self.periph.read_pmu, None, self.periph.write_pmu, None)
        # TC1796 LBCU/DMU/SBCU upper SFR window (0xF87F0000-0xF87FFFFF) & NULL-channel dummy page (0x00000000)
        mu.mem_map(0xF87F0000, 0x10000, uc.UC_PROT_ALL)
        mu.mem_map(0x00000000, 0x4000, uc.UC_PROT_ALL)

    def _setup_hooks(self) -> None:
        if self.trace:
            self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_trace)

        # Fast ranged hooks: only trap on SBOOT range when real SBOOT is absent
        if not self.has_sboot:
            self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_sboot, begin=0x80000020, end=0x8000BFFF)
            self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_sboot, begin=0xA0000020, end=0xA000BFFF)
        self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_trap, begin=0x8000C900, end=0x8000C9FF)
        self.mu.hook_add(uc.UC_HOOK_CODE, self._hook_trap, begin=0x80080800, end=0x800808FF)

        self.mu.hook_add(
            uc.UC_HOOK_MEM_READ_UNMAPPED
            | uc.UC_HOOK_MEM_WRITE_UNMAPPED
            | uc.UC_HOOK_MEM_FETCH_UNMAPPED,
            self._hook_unmapped,
        )
        self.mu.hook_add(uc.UC_HOOK_INTR, self._hook_intr)

        # PFLASH command interface + logical flash image synchronization
        self.mu.hook_add(
            uc.UC_HOOK_MEM_WRITE, self._hook_flash_write,
            begin=PFLASH_CACHED, end=PFLASH_CACHED + PFLASH_SIZE - 1,
        )
        self.mu.hook_add(
            uc.UC_HOOK_MEM_WRITE, self._hook_flash_write,
            begin=PFLASH_UNCACHED, end=PFLASH_UNCACHED + PFLASH_SIZE - 1,
        )
        self.mu.hook_add(
            uc.UC_HOOK_MEM_READ, self._hook_flash_read,
            begin=PFLASH_CACHED, end=PFLASH_CACHED + PFLASH_SIZE - 1,
        )
        self.mu.hook_add(
            uc.UC_HOOK_MEM_READ, self._hook_flash_read,
            begin=PFLASH_UNCACHED, end=PFLASH_UNCACHED + PFLASH_SIZE - 1,
        )

        # Work around a Unicorn 2.1.4 TriCore bug: the 16-bit short form
        # `LD.H D15, [A[b]]#(2*n)` (bytes 8c <base_nibble><n>) uses the raw
        # nibble as a byte displacement instead of scaling it by the halfword
        # size.  Hardware, the compiler and Capstone all use 2*n.  Emulate the
        # affected instructions in a code hook so RSA/SHA code in CBOOT works.
        self._install_short_ldh_workaround()

    def _hook_short_ldh(self, mu: uc.Uc, address: int, size: int, user_data: object) -> None:
        off = address - PFLASH_CACHED
        if not (0 <= off + 1 < len(self.flash)):
            return
        b0 = self.flash[off]
        b1 = self.flash[off + 1]
        if b0 != 0x8C:
            return
        base_idx = (b1 >> 4) & 0xF
        disp = (b1 & 0xF) * 2
        base_addr = mu.reg_read(getattr(tc, f"UC_TRICORE_REG_A{base_idx}"))
        raw = bytes(mu.mem_read((base_addr + disp) & 0xFFFFFFFF, 2))
        val = raw[0] | (raw[1] << 8)
        if val & 0x8000:
            val -= 0x10000  # LD.H sign-extends
        mu.reg_write(tc.UC_TRICORE_REG_D15, val & 0xFFFFFFFF)
        mu.reg_write(tc.UC_TRICORE_REG_PC, address + 2)

    def _install_short_ldh_workaround(self) -> None:
        # Find actual 16-bit `ld.h d15,[aN]#imm` instructions in SBOOT+CBOOT using
        # Capstone so we only add the minimum number of per-address hooks.
        md = cs.Cs(cs.CS_ARCH_TRICORE, cs.CS_MODE_TRICORE_131)
        md.skipdata = True
        scan_start = 0x00000 if self.has_sboot else 0x0C000
        code = bytes(self.flash[scan_start:0x20000])
        for insn in md.disasm(code, PFLASH_CACHED + scan_start):
            if (
                insn.size == 2
                and insn.mnemonic == "ld.h"
                and "#" in insn.op_str
                and insn.bytes[0] == 0x8C
            ):
                addr = insn.address
                self.mu.hook_add(
                    uc.UC_HOOK_CODE, self._hook_short_ldh,
                    begin=addr, end=addr,
                )

    def _detect_cboot_desc_ptr(self) -> int:
        """Auto-detect CBOOT flash block descriptor table pointer stored to 0xC03FC100 by CBOOT."""
        # Scan CBOOT (0x0C000..0x20000) for the exact store into 0xC03FC100 (or known table layouts):
        # In 9QKML00S (7639564A) it is 0x800186E0; in 9QKMI20S (7602220A) it is 0x80018774.
        # Look for the CBOOT flash-table entry pattern: 0x80000000 followed by block size/end in 0x80018000..0x80019000.
        if b"9QKML0" in self.flash[0x80000:0x81000]:
            return 0x800186E0
        for cand in (0x80018774, 0x800186E0):
            off = cand - 0x80000000
            w0, w1 = struct.unpack_from("<II", self.flash, off)
            if w0 != 0 and w0 != 0xFFFFFFFF and (0x80000000 <= w1 < 0x80200000 or 0xA0000000 <= w1 < 0xA0200000):
                return cand
        return 0x80018774

    def trigger_irq(self, srpn: int, pc: int) -> int:
        """
        Dispatch a TriCore 1.3 hardware interrupt to BIV | (srpn << 5) by performing
        exact hardware upper-context CSA save on FCX/PCXI and updating ICR & A11.
        Returns the ISR entry PC (ready for emu_start / step_chunks).
        """
        mu = self.mu
        icr = mu.reg_read(tc.UC_TRICORE_REG_ICR)
        # Check if interrupts enabled (IE bit 8 = 0x100) and srpn > CCPN (bits 7:0)
        ie = (icr >> 8) & 1
        ccpn = icr & 0xFF
        fcx = mu.reg_read(tc.UC_TRICORE_REG_FCX)
        pcxi = mu.reg_read(tc.UC_TRICORE_REG_PCXI)
        psw = mu.reg_read(tc.UC_TRICORE_REG_PSW)
        biv = mu.reg_read(tc.UC_TRICORE_REG_BIV)

        # Resolve free CSA physical address from FCX: seg = bits[19:16], off = bits[15:0]
        csa_addr = ((fcx & 0xF0000) << 12) | ((fcx & 0xFFFF) << 6)
        next_fcx = struct.unpack("<I", mu.mem_read(csa_addr, 4))[0]

        # Build upper-context CSA (16 words = 64 bytes per TriCore 1.3 Arch Manual):
        # [0]=PCXI, [1]=PSW, [2]=A10(SP), [3]=A11(RA),
        # [4..7]=D8..D11, [8..11]=A12..A15, [12..15]=D12..D15
        upper_regs = [
            pcxi, psw,
            mu.reg_read(tc.UC_TRICORE_REG_A10),
            mu.reg_read(tc.UC_TRICORE_REG_A11),
            mu.reg_read(tc.UC_TRICORE_REG_D8),
            mu.reg_read(tc.UC_TRICORE_REG_D9),
            mu.reg_read(tc.UC_TRICORE_REG_D10),
            mu.reg_read(tc.UC_TRICORE_REG_D11),
            mu.reg_read(tc.UC_TRICORE_REG_A12),
            mu.reg_read(tc.UC_TRICORE_REG_A13),
            mu.reg_read(tc.UC_TRICORE_REG_A14),
            mu.reg_read(tc.UC_TRICORE_REG_A15),
            mu.reg_read(tc.UC_TRICORE_REG_D12),
            mu.reg_read(tc.UC_TRICORE_REG_D13),
            mu.reg_read(tc.UC_TRICORE_REG_D14),
            mu.reg_read(tc.UC_TRICORE_REG_D15),
        ]
        mu.mem_write(csa_addr, struct.pack("<16I", *upper_regs))

        # Update FCX, PCXI (UL=1 bit22, PIE=ie bit21, PCPN=ccpn bits[31:24], link=fcx[19:0])
        new_pcxi = (ccpn << 24) | (1 << 22) | (ie << 21) | (fcx & 0xFFFFF)
        mu.reg_write(tc.UC_TRICORE_REG_FCX, next_fcx)
        mu.reg_write(tc.UC_TRICORE_REG_PCXI, new_pcxi)
        # Switch to interrupt stack (ISP) if PSW.IS (bit 9) == 0
        if (psw & (1 << 9)) == 0:
            isp = mu.reg_read(tc.UC_TRICORE_REG_ISP)
            mu.reg_write(tc.UC_TRICORE_REG_A10, isp)
            psw |= (1 << 9)
        # Clear call depth counter (CDC bits 6:0) & set IO=supervisor (2<<10)
        psw = (psw & ~0x7F) | (2 << 10)
        mu.reg_write(tc.UC_TRICORE_REG_PSW, psw)
        # Set ICR: IE=0, CCPN=srpn
        mu.reg_write(tc.UC_TRICORE_REG_ICR, srpn & 0xFF)
        # Return address for RFE is current PC
        mu.reg_write(tc.UC_TRICORE_REG_A11, pc)

        return (biv & ~0x1FFE) | ((srpn & 0xFF) << 5)

    def snapshot(self) -> dict:
        """Capture full CPU + RAM + peripheral state for fast deterministic perturbation tests."""
        mu = self.mu
        reg_ids = [
            tc.UC_TRICORE_REG_PC, tc.UC_TRICORE_REG_PSW, tc.UC_TRICORE_REG_PCXI,
            tc.UC_TRICORE_REG_FCX, tc.UC_TRICORE_REG_LCX, tc.UC_TRICORE_REG_ISP,
            tc.UC_TRICORE_REG_ICR, tc.UC_TRICORE_REG_BIV, tc.UC_TRICORE_REG_BTV,
            tc.UC_TRICORE_REG_A0, tc.UC_TRICORE_REG_A1, tc.UC_TRICORE_REG_A2, tc.UC_TRICORE_REG_A3,
            tc.UC_TRICORE_REG_A4, tc.UC_TRICORE_REG_A5, tc.UC_TRICORE_REG_A6, tc.UC_TRICORE_REG_A7,
            tc.UC_TRICORE_REG_A8, tc.UC_TRICORE_REG_A9, tc.UC_TRICORE_REG_A10, tc.UC_TRICORE_REG_A11,
            tc.UC_TRICORE_REG_A12, tc.UC_TRICORE_REG_A13, tc.UC_TRICORE_REG_A14, tc.UC_TRICORE_REG_A15,
            tc.UC_TRICORE_REG_D0, tc.UC_TRICORE_REG_D1, tc.UC_TRICORE_REG_D2, tc.UC_TRICORE_REG_D3,
            tc.UC_TRICORE_REG_D4, tc.UC_TRICORE_REG_D5, tc.UC_TRICORE_REG_D6, tc.UC_TRICORE_REG_D7,
            tc.UC_TRICORE_REG_D8, tc.UC_TRICORE_REG_D9, tc.UC_TRICORE_REG_D10, tc.UC_TRICORE_REG_D11,
            tc.UC_TRICORE_REG_D12, tc.UC_TRICORE_REG_D13, tc.UC_TRICORE_REG_D14, tc.UC_TRICORE_REG_D15,
        ]
        return {
            "regs": {r: mu.reg_read(r) for r in reg_ids},
            "dspr": bytes(mu.mem_read(DSPR_BASE, DSPR_SIZE)),
            "sbram": bytes(mu.mem_read(SBRAM_BASE, SBRAM_SIZE)),
            "stby": bytes(mu.mem_read(STBY_RAM_BASE, STBY_RAM_SIZE)),
            "stm_ticks": self.periph.stm_ticks,
        }

    def restore(self, snap: dict) -> None:
        """Restore CPU + RAM state from snapshot."""
        mu = self.mu
        self.stop_reason = None
        for r, v in snap["regs"].items():
            mu.reg_write(r, v)
        mu.mem_write(DSPR_BASE, snap["dspr"])
        mu.mem_write(SBRAM_BASE, snap["sbram"])
        mu.mem_write(STBY_RAM_BASE, snap["stby"])
        self.periph.stm_ticks = snap["stm_ticks"]

    def disasm_at(self, addr: int, count: int = 1) -> str:
        try:
            raw = bytes(self.mu.mem_read(addr, 4 * count))
            insns = list(self.md.disasm(raw, addr))[:count]
            return "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in insns) or raw[:4].hex()
        except Exception:
            return "<unreadable>"

    # ---- TC1796 PFLASH command-interface model ----
    # TC1796 2 MB PFLASH erase blocks (also present in CBOOT's block table).
    _PFLASH_BLOCKS = (
        (0x000000, 0x000400),  # 1 KB
        (0x000400, 0x001C00),  # 6 KB
        (0x001C00, 0x00C000),  # 40 KB
        (0x00C000, 0x020000),  # 80 KB CBOOT
        (0x020000, 0x040000),  # 128 KB
        (0x040000, 0x080000),  # 256 KB
        (0x080000, 0x100000),  # 512 KB
        (0x100000, 0x180000),  # 512 KB
        (0x180000, 0x200000),  # 512 KB
    )

    @classmethod
    def _flash_block_range(cls, off: int) -> tuple[int, int]:
        for start, end in cls._PFLASH_BLOCKS:
            if start <= off < end:
                return start, end
        return 0, PFLASH_SIZE

    def _sync_flash(self) -> None:
        """Copy the authoritative logical flash image into both Unicorn mirrors."""
        data = bytes(self.flash)
        self.mu.mem_write(PFLASH_CACHED, data)
        self.mu.mem_write(PFLASH_UNCACHED, data)
        self.flash_dirty = False

    def patch_flash(self, address: int, data: bytes) -> None:
        """Host-side helper: patch logical flash (cached or uncached address) and sync."""
        off = (address - PFLASH_CACHED) if address < PFLASH_UNCACHED else (address - PFLASH_UNCACHED)
        self.flash[off : off + len(data)] = data
        self._sync_flash()

    def _hook_flash_read(self, mu: uc.Uc, access: int, address: int, size: int, value: int, user_data: object) -> None:
        if self.flash_dirty:
            self._sync_flash()

    def _flash_write(self, off: int, size: int, val: int) -> None:
        """Interpret a guest write to the PFLASH address space.

        CBOOT's RAM-resident flash kernel uses the flash macro's command interface:
          - 0x5554 / 0xAAA8: unlock / command registers (written via uncached 0xA000xxxx)
          - 0x55F0..0x56EF: 256-byte page program buffer
          - writes to a flash target address trigger page program (0xA0 setup) or
            sector erase (0x80 + 0x30/0x40 setup).
        The actual PFLASH bytes live in ``self.flash`` and are synchronized back to
        both cached/uncached Unicorn mappings after each command/store.
        """
        p = self.periph
        mask = (1 << (8 * size)) - 1 if size < 8 else (1 << 64) - 1
        val &= mask

        CMD1 = 0x5554
        CMD2 = 0xAAA8
        PAGEBUF = 0x55F0
        PAGEBUF_END = PAGEBUF + 0x100

        # Page program buffer FIFO writes (st.d to the fixed 0x55F0 port address
        # fills consecutive bytes of the 256-byte flash page buffer).
        if PAGEBUF <= off < PAGEBUF_END:
            pos = p.flash_page_pos
            n = min(size, 0x100 - pos)
            if n > 0:
                p.flash_page_buf[pos : pos + n] = val.to_bytes(size, "little")[:n]
                p.flash_page_pos = pos + n
            return

        # Command register writes
        if off == CMD1:
            if p.flash_cmd_state == 0 and val == 0xAA:
                p.flash_cmd_state = 1
            elif p.flash_cmd_state == 0 and val in (0x50, 0x5D):
                # clear-status / command-prep: reset page-buffer FIFO pointer
                p.flash_page_pos = 0
                p.flash_cmd_state = 0
            elif p.flash_cmd_state == 0 and val in (0xF0, 0xF5):
                # reset/exit commands at end of operation
                if val == 0xF0:
                    p.flash_page_pos = 0
                p.flash_cmd_state = 0
            elif p.flash_cmd_state == 1:
                p.flash_cmd_state = 1 if val == 0xAA else 0
            elif p.flash_cmd_state == 2:
                if val == 0x80:
                    p.flash_cmd_state = 3
                elif val == 0xA0:
                    p.flash_program_pending = True
                    p.flash_cmd_state = 0
                else:
                    # 0x50/0x5D/0xF0/0xF5 reset/clear-status commands
                    p.flash_cmd_state = 0
            elif p.flash_cmd_state == 3:
                p.flash_cmd_state = 4 if val == 0xAA else 0
            elif p.flash_cmd_state == 5:
                # unexpected write to CMD1 during erase-address phase
                p.flash_cmd_state = 0
            else:
                p.flash_cmd_state = 0
            return

        if off == CMD2:
            if p.flash_cmd_state == 1 and val == 0x55:
                p.flash_cmd_state = 2
            elif p.flash_cmd_state == 4 and val == 0x55:
                p.flash_cmd_state = 5
            else:
                p.flash_cmd_state = 0
            return

        # Writes to normal flash address space: trigger program or erase if armed
        if p.flash_program_pending:
            # Program the 256-byte page buffer at the (page-aligned) target address.
            page_off = off & ~0xFF
            if 0 <= page_off and page_off + 0x100 <= PFLASH_SIZE:
                self.flash[page_off : page_off + 0x100] = p.flash_page_buf
                self.flash_dirty = True
                # Busy bit (FSR bit 0) remains set through the kernel's error
                # checks and the polling routine's first status reads, then clears.
                p.flash_busy_reads = 16
            p.flash_program_pending = False
            p.flash_page_pos = 0
            p.flash_cmd_state = 0
            return

        if p.flash_cmd_state == 5 and val in (0x30, 0x40):
            start, end = self._flash_block_range(off)
            self.flash[start:end] = b"\x00" * (end - start)
            self.flash_dirty = True
            p.flash_busy_reads = 16
            p.flash_cmd_state = 0
            return

        # Unknown direct write to flash: accept as raw data write (host/test convenience)
        # but never let it corrupt the flash command registers.
        if off + size <= PFLASH_SIZE:
            self.flash[off : off + size] = val.to_bytes(size, "little")
            self.flash_dirty = True

    def _hook_flash_write(self, mu: uc.Uc, access: int, address: int, size: int, value: int, user_data: object) -> None:
        if address < PFLASH_UNCACHED:
            off = address - PFLASH_CACHED
        else:
            off = address - PFLASH_UNCACHED
        if 0 <= off < PFLASH_SIZE:
            self._flash_write(off, size, value)
            # Keep mirrors authoritative as soon as possible; the guest store that
            # triggered this hook will still complete into the mapped page, so a
            # subsequent read hook / end-of-chunk sync restores the logical image.
            self.flash_dirty = True

    def _hook_trace(self, mu: uc.Uc, address: int, size: int, user_data: object) -> None:
        self.insn_count += 1
        self.last_pcs.append(address)
        self.pc_hist[address] += 1
        if self.insn_count <= 200:
            print(f"  [{self.insn_count:6d}] 0x{address:08X}: {self.disasm_at(address)}")

    def _hook_sboot(self, mu: uc.Uc, address: int, size: int, user_data: object) -> None:
        ra = mu.reg_read(tc.UC_TRICORE_REG_A11)
        self.sboot_calls.append((address, ra))
        self.stop_reason = f"Entered missing SBOOT code at 0x{address:08X} (caller A11=0x{ra:08X})"
        mu.emu_stop()

    def _hook_trap(self, mu: uc.Uc, address: int, size: int, user_data: object) -> None:
        btv = mu.reg_read(tc.UC_TRICORE_REG_BTV)
        if btv != 0 and btv <= address < btv + 0x100 and (address - btv) % 0x20 == 0:
            tclass = (address - btv) // 0x20
            tin = mu.reg_read(tc.UC_TRICORE_REG_D15)
            ra = mu.reg_read(tc.UC_TRICORE_REG_A11)
            tname = TRAP_CLASSES.get(tclass, f"Class {tclass}")
            self.stop_reason = (
                f"TriCore TRAP Class {tclass} ({tname}), TIN={tin}, "
                f"vector=0x{address:08X}, faulting PC (A11)=0x{ra:08X}"
            )
            mu.emu_stop()

    def _hook_unmapped(self, mu: uc.Uc, access: int, address: int, size: int, value: int, user_data: object) -> bool:
        pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
        kind = {
            uc.UC_MEM_READ_UNMAPPED: "READ",
            uc.UC_MEM_WRITE_UNMAPPED: "WRITE",
            uc.UC_MEM_FETCH_UNMAPPED: "FETCH",
        }.get(access, str(access))
        self.unmapped_events.append((pc, access, address, size))
        self.stop_reason = (
            f"Unmapped {kind} at 0x{address:08X} (size={size}, val=0x{value:X}) "
            f"from PC=0x{pc:08X} ({self.disasm_at(pc)})"
        )
        return False

    def _hook_intr(self, mu: uc.Uc, intno: int, user_data: object) -> None:
        pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
        self.stop_reason = f"CPU Interrupt/Exception intno={intno} at PC=0x{pc:08X} ({self.disasm_at(pc)})"
        mu.emu_stop()

    def start_address(self) -> int:
        if self.boot_mode == "asw":
            return self.asw_entry
        if self.boot_mode == "cboot":
            return self.cboot_entry
        if self.boot_mode in ("reset", "sboot"):
            return PFLASH_CACHED
        return int(self.boot_mode, 0)

    def step_chunks(self, pc: int, insns: int, chunk: int = 200_000) -> int:
        done = 0
        while done < insns and not self.stop_reason:
            step = min(chunk, insns - done)
            self.mu.emu_start(pc, 0, count=step)
            pc = self.mu.reg_read(tc.UC_TRICORE_REG_PC)
            done += step
            if not self.trace:
                self.insn_count += step
            self.periph.stm_ticks += step
            if self.flash_dirty:
                self._sync_flash()
        return pc

    def send_kwp(self, pc: int, service_bytes: bytes, ecu_addr: int = 0x12, tester_id: int = 0x6F1) -> tuple[int, bytes]:
        """Send a BMW-FAST/KWP2000 ISO-TP request over CAN and reassemble single/multi-frame reply."""
        if len(service_bytes) > 6:
            raise ValueError("Only single-frame KWP requests (<=6 bytes) are supported by send_kwp")
        frame = bytes([ecu_addr, len(service_bytes)]) + service_bytes
        frame = frame.ljust(8, b"\x00")
        prev_tx = len(self.periph.can_tx_log)
        self.periph.inject_can_rx(tester_id, frame)
        pc = self.step_chunks(pc, 400_000, chunk=100_000)

        new_frames = self.periph.can_tx_log[prev_tx:]
        if not new_frames:
            return pc, b""

        first_payload = new_frames[0][3]
        if len(first_payload) < 2:
            return pc, first_payload

        pci_hi = first_payload[1] & 0xF0
        if pci_hi == 0x00:  # ISO-TP Single Frame
            sf_len = first_payload[1] & 0x0F
            return pc, first_payload[2 : 2 + sf_len]

        if pci_hi == 0x10:  # ISO-TP First Frame -> send Flow Control (CTS)
            total_len = ((first_payload[1] & 0x0F) << 8) | first_payload[2]
            reassembled = bytearray(first_payload[3:])
            fc = bytes([ecu_addr, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            prev_cf = len(self.periph.can_tx_log)
            self.periph.inject_can_rx(tester_id, fc)
            pc = self.step_chunks(pc, 600_000, chunk=100_000)
            for _, _, _, cf in self.periph.can_tx_log[prev_cf:]:
                if len(cf) >= 2 and (cf[1] & 0xF0) == 0x20:
                    reassembled.extend(cf[2:])
            return pc, bytes(reassembled[:total_len])

        return pc, first_payload

    def dump_can_mos(self) -> None:
        mos = self.periph.active_can_mos()
        print(f"\n=== Active MultiCAN Message Objects ({len(mos)}) ===")
        for mo, cid, mask, dstr, st in mos:
            print(f"  MO{mo:3d}: {dstr} CAN_ID=0x{cid:03X} MASK=0x{mask:03X} STAT=0x{st:04X}")

    def run(self, kwp_cmds: Optional[list[str]] = None, show_can_mos: bool = False) -> None:
        entry = self.start_address()
        print(f"=== Starting TC1796 Emulation ===")
        print(f"  Image      : {self.flash_path}")
        print(f"  Boot mode  : {self.boot_mode} -> entry 0x{entry:08X}")
        print(f"  SBOOT      : {'present (48 KB)' if self.has_sboot else 'absent (stub)'}")
        print(f"  DFLASH     : {self.dflash_source or 'blank 0xFF (128 KB)'}")
        print(f"  CBOOT entry: 0x{self.cboot_entry:08X} | ASW entry: 0x{self.asw_entry:08X}")
        print(f"  Max insns  : {self.max_insns:,}")

        pc = entry
        chunk = 500_000
        executed = 0
        sample_pcs: list[int] = []
        try:
            while executed < self.max_insns and not self.stop_reason:
                step = min(chunk, self.max_insns - executed)
                self.mu.emu_start(pc, 0, count=step)
                pc = self.mu.reg_read(tc.UC_TRICORE_REG_PC)
                if not self.trace:
                    executed += step
                    self.insn_count = executed
                else:
                    executed = self.insn_count
                sample_pcs.append(pc)
                self.periph.stm_ticks += step
                if self.stop_reason:
                    break

            if kwp_cmds and not self.stop_reason:
                print("\n=== Interactive BMW KWP2000 / ISO-TP Exchange (0x6F1 -> 0x612) ===")
                for cmd_hex in kwp_cmds:
                    req = bytes.fromhex(cmd_hex)
                    pc, resp = self.send_kwp(pc, req)
                    req_s = req.hex(" ")
                    if resp:
                        resp_s = resp.hex(" ")
                        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in resp)
                        print(f"  TX [0x6F1 -> 0x12]: {req_s}")
                        print(f"  RX [0x612 -> 0xF1]: {resp_s}  |{asc}|")
                    else:
                        print(f"  TX [0x6F1 -> 0x12]: {req_s} -> (no response)")
        except uc.UcError as e:
            if not self.stop_reason:
                pc = self.mu.reg_read(tc.UC_TRICORE_REG_PC)
                self.stop_reason = f"Unicorn error: {e} at PC=0x{pc:08X} ({self.disasm_at(pc)})"

        self.sample_pcs = sample_pcs
        self.dump_report()
        if show_can_mos:
            self.dump_can_mos()

    def dump_report(self) -> None:
        mu = self.mu
        pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
        print(f"\n=== Emulation Stopped after {self.insn_count:,} instructions ===")
        print(f"  Reason : {self.stop_reason or 'Reached max_insns limit'}")
        print(f"  PC     : 0x{pc:08X} ({self.disasm_at(pc)})")
        print(
            f"  PSW=0x{mu.reg_read(tc.UC_TRICORE_REG_PSW):08X} "
            f"BTV=0x{mu.reg_read(tc.UC_TRICORE_REG_BTV):08X} "
            f"BIV=0x{mu.reg_read(tc.UC_TRICORE_REG_BIV):08X} "
            f"FCX=0x{mu.reg_read(tc.UC_TRICORE_REG_FCX):08X} "
            f"LCX=0x{mu.reg_read(tc.UC_TRICORE_REG_LCX):08X} "
            f"PCXI=0x{mu.reg_read(tc.UC_TRICORE_REG_PCXI):08X}"
        )

        d_regs = [f"D{i}={mu.reg_read(getattr(tc, f'UC_TRICORE_REG_D{i}')):08X}" for i in range(16)]
        a_regs = [f"A{i}={mu.reg_read(getattr(tc, f'UC_TRICORE_REG_A{i}')):08X}" for i in range(16)]
        print("  " + " ".join(d_regs[:8]))
        print("  " + " ".join(d_regs[8:]))
        print("  " + " ".join(a_regs[:8]))
        print("  " + " ".join(a_regs[8:]))

        print("\n=== Last 20 executed PCs ===")
        for p in list(self.last_pcs)[-20:]:
            print(f"  0x{p:08X}: {self.disasm_at(p)}")

        print("\n=== Hot PCs (top 10) ===")
        for p, cnt in self.pc_hist.most_common(10):
            print(f"  0x{p:08X} ({cnt:6d}x): {self.disasm_at(p)}")

        if getattr(self, "sample_pcs", None):
            print("\n=== PC samples across execution chunks ===")
            for idx, p in enumerate(self.sample_pcs[-15:]):
                print(f"  chunk {idx:2d}: 0x{p:08X} ({self.disasm_at(p)})")

        print("\n=== Recent MMIO accesses (last 20) ===")
        for op, addr, sz, val in list(self.periph.recent_mmio)[-20:]:
            print(f"  {op}{sz*8:2d} 0x{addr:08X} = 0x{val:08X}")

        print("\n=== Most accessed MMIO registers (top 15) ===")
        all_mmio = self.periph.read_counts + self.periph.write_counts
        for addr, cnt in all_mmio.most_common(15):
            r = self.periph.read_counts[addr]
            w = self.periph.write_counts[addr]
            print(f"  0x{addr:08X}: R={r:5d} W={w:5d}")


def main() -> None:
    ap = argparse.ArgumentParser(description="BMW MSV80 (TC1796) Unicorn Emulator")
    ap.add_argument("image", help="Path to 2 MB MSV80 PFLASH .bin image")
    ap.add_argument("--boot", default="asw", help="Entry: 'sboot', 'reset', 'cboot', 'asw', or hex address")
    ap.add_argument("--sboot", default=None, help="Optional 48 KB SBOOT .bin to overlay at 0x80000000..0x8000BFFF")
    ap.add_argument("--dflash", default=None, help="Optional 128 KB DFLASH .bin (default: emu/msv80_dflash_128k.bin if present)")
    ap.add_argument("--no-dflash", action="store_true", help="Use blank 0xFF DFLASH even if emu/msv80_dflash_128k.bin exists")
    ap.add_argument("--max-insns", type=int, default=200_000, help="Maximum instructions to execute")
    ap.add_argument("--spin-limit", type=int, default=5000, help="Halt if a single PC hits this count (trace mode)")
    ap.add_argument("--trace", action="store_true", help="Print first 200 instructions")
    ap.add_argument("--dump-can-mos", action="store_true", help="List all configured MultiCAN Message Objects")
    ap.add_argument(
        "--kwp",
        action="append",
        default=[],
        help="Send a hex BMW KWP2000 service payload over CAN 0x6F1 (repeatable, e.g. --kwp '10 81' --kwp '1A 80')",
    )
    args = ap.parse_args()

    emu = MSV80Emulator(
        flash_path=args.image,
        boot_mode=args.boot,
        max_insns=args.max_insns,
        trace=args.trace,
        spin_limit=args.spin_limit,
        sboot_path=args.sboot,
        dflash_path="" if args.no_dflash else args.dflash,
    )
    emu.run(kwp_cmds=args.kwp, show_can_mos=args.dump_can_mos)


if __name__ == "__main__":
    main()
