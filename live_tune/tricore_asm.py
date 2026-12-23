#!/usr/bin/env python3
"""Minimal Capstone-verified Infineon TriCore 1.3 (TC1796) Assembler.

Encodes the exact subset of 16-bit and 32-bit TriCore 1.3 instructions needed
for MSV80 / MSV80.1 / MSD80 / MSD81 ASW patches and PSPR RAM stubs, with label
resolution and automatic per-instruction disassembly verification via Capstone.
"""
from __future__ import annotations

import struct
from typing import Callable

import capstone as cs


def _check_reg(r: int, name: str = "reg") -> int:
    if not (0 <= r <= 15):
        raise ValueError(f"{name} out of range 0..15: {r}")
    return r


def _u(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    if val < 0 or val > mask:
        raise ValueError(f"unsigned {bits}-bit value out of range: {val:#x}")
    return val & mask


def _s(val: int, bits: int) -> int:
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if val < lo or val > hi:
        raise ValueError(f"signed {bits}-bit value out of range: {val} ({val:#x})")
    return val & ((1 << bits) - 1)


def _split_off16(off: int) -> tuple[int, int, int]:
    """Split signed 16-bit offset for BOL format (LEA/LD.*/ST.* [a]off16)."""
    u16 = _s(off, 16)
    return u16 & 0x3F, (u16 >> 6) & 0xF, (u16 >> 10) & 0x3F


def _split_off10(off: int) -> tuple[int, int]:
    """Split signed 10-bit offset for BO format (LD.*/ST.* [a+]off10 / [a]off10)."""
    u10 = _s(off, 10)
    return u10 & 0x3F, (u10 >> 6) & 0xF


def _bol(op: int, a: int, b: int, off16: int) -> bytes:
    """BOL 32-bit format: op1[7:0], s1/d[11:8]=a, s2/b[15:12]=b, off16 split."""
    o5_0, o9_6, o15_10 = _split_off16(off16)
    w = (o9_6 << 28) | (o15_10 << 22) | (o5_0 << 16) | (_check_reg(b) << 12) | (_check_reg(a) << 8) | op
    return struct.pack("<I", w)


def _bo(op1: int, op2: int, a: int, b: int, off10: int) -> bytes:
    """BO 32-bit format: op1[7:0], a[11:8], b[15:12], off10[5:0]@21:16, op2[5:0]@27:22, off10[9:6]@31:28."""
    o5_0, o9_6 = _split_off10(off10)
    w = (
        (o9_6 << 28)
        | ((op2 & 0x3F) << 22)
        | (o5_0 << 16)
        | (_check_reg(b) << 12)
        | (_check_reg(a) << 8)
        | (op1 & 0xFF)
    )
    return struct.pack("<I", w)


def _rlc(op1: int, c: int, s1: int, const16: int, signed: bool = True) -> bytes:
    """RLC 32-bit format: op1[7:0], s1[11:8], const16[27:12], c[31:28]."""
    imm = _s(const16, 16) if signed else _u(const16, 16)
    w = (_check_reg(c) << 28) | (imm << 12) | (_check_reg(s1) << 8) | (op1 & 0xFF)
    return struct.pack("<I", w)


def _rc(op1: int, op2: int, c: int, s1: int, const9: int, signed: bool = True) -> bytes:
    """RC 32-bit format: op1[7:0], s1[11:8], const9[20:12], op2[27:21], c[31:28]."""
    imm = _s(const9, 9) if signed else _u(const9, 9)
    w = (_check_reg(c) << 28) | ((op2 & 0x7F) << 21) | (imm << 12) | (_check_reg(s1) << 8) | (op1 & 0xFF)
    return struct.pack("<I", w)


def _rr(op1: int, op2: int, c: int, s2: int, s1: int, n: int = 0) -> bytes:
    """RR 32-bit format: op1[7:0], s1[11:8], s2[15:12], n[17:16], op2[27:20], c[31:28]."""
    w = (
        (_check_reg(c) << 28)
        | ((op2 & 0xFF) << 20)
        | ((n & 0x3) << 16)
        | (_check_reg(s2) << 12)
        | (_check_reg(s1) << 8)
        | (op1 & 0xFF)
    )
    return struct.pack("<I", w)


def _brc(op1: int, op2: int, s1: int, const4: int, disp15_bytes: int, signed_const: bool = True) -> bytes:
    """BRC 32-bit conditional branch format."""
    if disp15_bytes & 1:
        raise ValueError(f"branch displacement must be even: {disp15_bytes}")
    disp15 = _s(disp15_bytes >> 1, 15)
    c4 = _s(const4, 4) if signed_const else _u(const4, 4)
    w = ((op2 & 1) << 31) | (disp15 << 16) | (c4 << 12) | (_check_reg(s1) << 8) | (op1 & 0xFF)
    return struct.pack("<I", w)


def _brn(op1: int, op2: int, s1: int, bit_n: int, disp15_bytes: int) -> bytes:
    """BRN 32-bit bit-test conditional branch format (JZ.T / JNZ.T s1, #n, disp15)."""
    if not (0 <= bit_n <= 31):
        raise ValueError(f"bit index out of range 0..31: {bit_n}")
    if disp15_bytes & 1:
        raise ValueError(f"branch displacement must be even: {disp15_bytes}")
    disp15 = _s(disp15_bytes >> 1, 15)
    op1_full = (op1 & 0x7F) | ((bit_n >> 4) << 7)
    w = ((op2 & 1) << 31) | (disp15 << 16) | ((bit_n & 0xF) << 12) | (_check_reg(s1) << 8) | op1_full
    return struct.pack("<I", w)


def _brr(op1: int, op2: int, s1: int, s2: int, disp15_bytes: int) -> bytes:
    """BRR 32-bit register-compare branch format."""
    if disp15_bytes & 1:
        raise ValueError(f"branch displacement must be even: {disp15_bytes}")
    disp15 = _s(disp15_bytes >> 1, 15)
    w = ((op2 & 1) << 31) | (disp15 << 16) | (_check_reg(s2) << 12) | (_check_reg(s1) << 8) | (op1 & 0xFF)
    return struct.pack("<I", w)


def _b(op1: int, disp24_bytes: int) -> bytes:
    """B 32-bit unconditional branch/call format: op1[7:0], disp24[23:16]@15:8, disp24[15:0]@31:16."""
    if disp24_bytes & 1:
        raise ValueError(f"branch displacement must be even: {disp24_bytes}")
    d24 = _s(disp24_bytes >> 1, 24)
    lo16 = d24 & 0xFFFF
    hi8 = (d24 >> 16) & 0xFF
    w = (lo16 << 16) | (hi8 << 8) | (op1 & 0xFF)
    return struct.pack("<I", w)


class TriCoreAsm:
    """Two-pass TriCore 1.3 assembler with Capstone round-trip self-checking."""

    def __init__(self, base_addr: int) -> None:
        self.base_addr = base_addr
        self._items: list[tuple[str, int, Callable[[int, dict[str, int]], bytes] | str]] = []

    def label(self, name: str) -> None:
        self._items.append(("label", 0, name))

    def _emit(self, size: int, fn: Callable[[int, dict[str, int]], bytes]) -> None:
        self._items.append(("insn", size, fn))

    def _fixed(self, raw: bytes) -> None:
        self._emit(len(raw), lambda _pc, _lbl: raw)

    # --- Control & barriers ---
    def nop(self) -> None:
        self._fixed(struct.pack("<H", 0x0000))

    def ret(self) -> None:
        self._fixed(struct.pack("<H", 0x9000))

    def dsync(self) -> None:
        self._fixed(struct.pack("<I", 0x0480000D))

    def isync(self) -> None:
        self._fixed(struct.pack("<I", 0x04C0000D))

    def disable(self) -> None:
        self._fixed(struct.pack("<I", 0x0340000D))

    def enable(self) -> None:
        self._fixed(struct.pack("<I", 0x0300000D))

    def mfcr(self, dc: int, cr_off16: int) -> None:
        """MFCR dc, #const16 (RLC op1=0x4D, unsigned 16-bit CSFR offset e.g. 0xFE2C for ICR)."""
        self._fixed(_rlc(0x4D, dc, 0, cr_off16, signed=False))

    def calli(self, a: int) -> None:
        self._fixed(struct.pack("<I", (_check_reg(a) << 8) | 0x2D))

    def call(self, target: str) -> None:
        self._emit(4, lambda pc, lbl: _b(0x6D, lbl[target] - pc))

    def j(self, target: str) -> None:
        self._emit(4, lambda pc, lbl: _b(0x1D, lbl[target] - pc))

    # --- Conditional branches (32-bit BRC / BRR / BRN) ---
    def jeq_i(self, d: int, const4: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brc(0xDF, 0, d, const4, lbl[target] - pc, signed_const=True))

    def jne_i(self, d: int, const4: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brc(0xDF, 1, d, const4, lbl[target] - pc, signed_const=True))

    def jlt_u_i(self, d: int, const4: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brc(0xBF, 1, d, const4, lbl[target] - pc, signed_const=False))

    def jge_u_i(self, d: int, const4: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brc(0xFF, 1, d, const4, lbl[target] - pc, signed_const=False))

    def jeq(self, d1: int, d2: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brr(0x5F, 0, d1, d2, lbl[target] - pc))

    def jne(self, d1: int, d2: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brr(0x5F, 1, d1, d2, lbl[target] - pc))

    def jlt_u(self, d1: int, d2: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brr(0x3F, 1, d1, d2, lbl[target] - pc))

    def jge_u(self, d1: int, d2: int, target: str) -> None:
        self._emit(4, lambda pc, lbl: _brr(0x7F, 1, d1, d2, lbl[target] - pc))

    def jz_t(self, d: int, bit_n: int, target: str) -> None:
        """JZ.T d, #bit_n, target (BRN op1=0x6F, op2=0)."""
        self._emit(4, lambda pc, lbl: _brn(0x6F, 0, d, bit_n, lbl[target] - pc))

    def jnz_t(self, d: int, bit_n: int, target: str) -> None:
        """JNZ.T d, #bit_n, target (BRN op1=0x6F, op2=1)."""
        self._emit(4, lambda pc, lbl: _brn(0x6F, 1, d, bit_n, lbl[target] - pc))

    # --- Moves & constants ---
    def mov_i(self, dc: int, imm16: int) -> None:
        """MOV dc, #const16 (signed 16-bit, op1=0x3B)."""
        self._fixed(_rlc(0x3B, dc, 0, imm16, signed=True))

    def mov_u(self, dc: int, imm16: int) -> None:
        """MOV.U dc, #const16 (unsigned 16-bit, op1=0xBB)."""
        self._fixed(_rlc(0xBB, dc, 0, imm16, signed=False))

    def movh(self, dc: int, hi16: int) -> None:
        """MOVH dc, #const16 (op1=0x7B)."""
        self._fixed(_rlc(0x7B, dc, 0, hi16, signed=False))

    def movh_a(self, ac: int, hi16: int) -> None:
        """MOVH.A ac, #const16 (op1=0x91)."""
        self._fixed(_rlc(0x91, ac, 0, hi16, signed=False))

    def mov_r(self, dc: int, db: int) -> None:
        """MOV dc, db (16-bit SRR op1=0x02: s2[15:12]=db, d/s1[11:8]=dc)."""
        self._fixed(struct.pack("<H", (_check_reg(db) << 12) | (_check_reg(dc) << 8) | 0x02))

    def mov_a(self, ac: int, db: int) -> None:
        """MOV.A ac, db (16-bit SRR op1=0x60: s2[15:12]=db, d[11:8]=ac)."""
        self._fixed(struct.pack("<H", (_check_reg(db) << 12) | (_check_reg(ac) << 8) | 0x60))

    def mov_d(self, dc: int, ab: int) -> None:
        """MOV.D dc, ab (16-bit SRR op1=0x80: s2[15:12]=ab, d[11:8]=dc)."""
        self._fixed(struct.pack("<H", (_check_reg(ab) << 12) | (_check_reg(dc) << 8) | 0x80))

    def mov_aa(self, ac: int, ab: int) -> None:
        """MOV.AA ac, ab (16-bit SRR op1=0x40: s2[15:12]=ab, d[11:8]=ac)."""
        self._fixed(struct.pack("<H", (_check_reg(ab) << 12) | (_check_reg(ac) << 8) | 0x40))

    def load_u32(self, dc: int, val: int) -> None:
        """Load arbitrary 32-bit constant into data register dc."""
        val &= 0xFFFFFFFF
        lo = val & 0xFFFF
        hi = (val >> 16) & 0xFFFF
        if hi == 0:
            self.mov_u(dc, lo)
        elif lo == 0:
            self.movh(dc, hi)
        else:
            self.mov_u(dc, lo)
            self.addih(dc, dc, hi)

    def load_addr(self, ac: int, addr: int) -> None:
        """Load arbitrary 32-bit address into address register ac."""
        addr &= 0xFFFFFFFF
        lo = addr & 0xFFFF
        hi = (addr >> 16) & 0xFFFF
        if lo >= 0x8000:
            hi = (hi + 1) & 0xFFFF
            lo_s = lo - 0x10000
        else:
            lo_s = lo
        self.movh_a(ac, hi)
        if lo_s != 0:
            self.lea(ac, ac, lo_s)

    # --- Address arithmetic ---
    def lea(self, ac: int, ab: int, off16: int) -> None:
        """LEA ac, [ab]off16 (BOL op1=0xD9)."""
        self._fixed(_bol(0xD9, ac, ab, off16))

    def addsc_a(self, ac: int, ab: int, da: int, shift: int = 0) -> None:
        """ADDSC.A ac, ab, da, #shift (RR op1=0x01, op2=0x60, s1=da, s2=ab, n=shift)."""
        if not (0 <= shift <= 3):
            raise ValueError(f"shift must be 0..3: {shift}")
        self._fixed(_rr(0x01, 0x60, ac, ab, da, n=shift))

    # --- ALU / Shifts / Bitwise ---
    def addi(self, dc: int, da: int, imm16: int) -> None:
        """ADDI dc, da, #const16 (RLC op1=0x1B)."""
        self._fixed(_rlc(0x1B, dc, da, imm16, signed=True))

    def addih(self, dc: int, da: int, hi16: int) -> None:
        """ADDIH dc, da, #const16 (RLC op1=0x9B)."""
        self._fixed(_rlc(0x9B, dc, da, hi16, signed=False))

    def add_i(self, dc: int, da: int, imm9: int) -> None:
        """ADD dc, da, #const9 (RC op1=0x8B, op2=0x00)."""
        self._fixed(_rc(0x8B, 0x00, dc, da, imm9, signed=True))

    def add(self, dc: int, da: int, db: int) -> None:
        """ADD dc, da, db (RR op1=0x0B, op2=0x00)."""
        self._fixed(_rr(0x0B, 0x00, dc, db, da))

    def sub(self, dc: int, da: int, db: int) -> None:
        """SUB dc, da, db (RR op1=0x0B, op2=0x08)."""
        self._fixed(_rr(0x0B, 0x08, dc, db, da))

    def mul_i(self, dc: int, da: int, imm9: int) -> None:
        """MUL dc, da, #const9 (RC op1=0x53, op2=0x01)."""
        self._fixed(_rc(0x53, 0x01, dc, da, imm9, signed=True))

    def and_i(self, dc: int, da: int, imm9: int) -> None:
        """AND dc, da, #const9 (RC op1=0x8F, op2=0x08, unsigned)."""
        self._fixed(_rc(0x8F, 0x08, dc, da, imm9, signed=False))

    def and_r(self, dc: int, da: int, db: int) -> None:
        """AND dc, da, db (RR op1=0x0F, op2=0x08)."""
        self._fixed(_rr(0x0F, 0x08, dc, db, da))

    def or_r(self, dc: int, da: int, db: int) -> None:
        """OR dc, da, db (RR op1=0x0F, op2=0x0A)."""
        self._fixed(_rr(0x0F, 0x0A, dc, db, da))

    def sh_i(self, dc: int, da: int, cnt: int) -> None:
        """SH dc, da, #cnt (RC op1=0x8F, op2=0x00, signed 6-bit -32..31)."""
        if not (-32 <= cnt <= 31):
            raise ValueError(f"shift count out of range -32..31: {cnt}")
        self._fixed(_rc(0x8F, 0x00, dc, da, cnt, signed=True))

    # --- Loads & Stores ---
    def ld_bu(self, dc: int, ab: int, off10: int = 0) -> None:
        """LD.BU dc, [ab]off10 (BO op1=0x09, op2=0x21)."""
        self._fixed(_bo(0x09, 0x21, dc, ab, off10))

    def ld_bu_post(self, dc: int, ab: int, inc10: int = 1) -> None:
        """LD.BU dc, [ab+]inc10 (BO op1=0x09, op2=0x01)."""
        self._fixed(_bo(0x09, 0x01, dc, ab, inc10))

    def ld_hu(self, dc: int, ab: int, off10: int = 0) -> None:
        """LD.HU dc, [ab]off10 (BO op1=0x09, op2=0x23)."""
        self._fixed(_bo(0x09, 0x23, dc, ab, off10))

    def ld_w(self, dc: int, ab: int, off16: int = 0) -> None:
        """LD.W dc, [ab]off16 (BOL op1=0x19)."""
        self._fixed(_bol(0x19, dc, ab, off16))

    def ld_w_post(self, dc: int, ab: int, inc10: int = 4) -> None:
        """LD.W dc, [ab+]inc10 (BO op1=0x09, op2=0x04)."""
        self._fixed(_bo(0x09, 0x04, dc, ab, inc10))

    def ld_a(self, ac: int, ab: int, off16: int = 0) -> None:
        """LD.A ac, [ab]off16 (BOL op1=0x99)."""
        self._fixed(_bol(0x99, ac, ab, off16))

    def st_b(self, ab: int, da: int, off10: int = 0) -> None:
        """ST.B [ab]off10, da (BO op1=0x89, op2=0x20)."""
        self._fixed(_bo(0x89, 0x20, da, ab, off10))

    def st_b_post(self, ab: int, da: int, inc10: int = 1) -> None:
        """ST.B [ab+]inc10, da (BO op1=0x89, op2=0x00)."""
        self._fixed(_bo(0x89, 0x00, da, ab, inc10))

    def st_h(self, ab: int, da: int, off10: int = 0) -> None:
        """ST.H [ab]off10, da (BO op1=0x89, op2=0x22)."""
        self._fixed(_bo(0x89, 0x22, da, ab, off10))

    def st_w(self, ab: int, da: int, off16: int = 0) -> None:
        """ST.W [ab]off16, da (BOL op1=0x59)."""
        self._fixed(_bol(0x59, da, ab, off16))

    def st_w_post(self, ab: int, da: int, inc10: int = 4) -> None:
        """ST.W [ab+]inc10, da (BO op1=0x89, op2=0x04)."""
        self._fixed(_bo(0x89, 0x04, da, ab, inc10))

    # --- Assemble & verify ---
    def assemble(self, verify_capstone: bool = True) -> tuple[bytes, dict[str, int]]:
        labels: dict[str, int] = {}
        pc = self.base_addr
        for kind, size, payload in self._items:
            if kind == "label":
                assert isinstance(payload, str)
                if payload in labels:
                    raise ValueError(f"Duplicate label: {payload}")
                labels[payload] = pc
            else:
                pc += size

        out = bytearray()
        pc = self.base_addr
        for kind, size, payload in self._items:
            if kind == "label":
                continue
            assert callable(payload)
            raw = payload(pc, labels)
            if len(raw) != size:
                raise AssertionError(f"Insn at {pc:#x} expected {size} bytes, got {len(raw)}")
            out.extend(raw)
            pc += size

        code = bytes(out)
        if verify_capstone:
            md = cs.Cs(cs.CS_ARCH_TRICORE, cs.CS_MODE_TRICORE_130)
            decoded_bytes = 0
            for ins in md.disasm(code, self.base_addr):
                decoded_bytes += ins.size
            if decoded_bytes != len(code):
                raise AssertionError(
                    f"Capstone only decoded {decoded_bytes}/{len(code)} bytes (stopped at {self.base_addr + decoded_bytes:#x})"
                )
        return code, labels


def disasm_listing(code: bytes, base_addr: int, labels: dict[str, int] | None = None) -> str:
    md = cs.Cs(cs.CS_ARCH_TRICORE, cs.CS_MODE_TRICORE_130)
    rev_lbl: dict[int, list[str]] = {}
    if labels:
        for k, v in labels.items():
            rev_lbl.setdefault(v, []).append(k)
    lines = []
    for ins in md.disasm(code, base_addr):
        for lbl in rev_lbl.get(ins.address, ()):
            lines.append(f"{lbl}:")
        lines.append(f"  0x{ins.address:08X}: {ins.bytes.hex():8s} {ins.mnemonic:10s} {ins.op_str}")
    return "\n".join(lines)


if __name__ == "__main__":
    a = TriCoreAsm(0x801C1200)
    a.label("start")
    a.nop()
    a.dsync()
    a.isync()
    a.mfcr(1, 0xFE2C)
    a.disable()
    a.jz_t(1, 8, "start")
    a.jnz_t(1, 8, "start")
    a.enable()
    a.load_addr(14, 0xC03FC300)
    a.load_u32(4, 0xDEADBEEF)
    a.ld_bu(9, 12, 0)
    a.ld_bu_post(0, 2, 1)
    a.ld_hu(8, 14, 0x22)
    a.ld_w(0, 2, 4)
    a.ld_w_post(0, 3, 4)
    a.ld_a(12, 14, 0x2C)
    a.st_b(14, 0, 0x13C)
    a.st_b_post(3, 0, 1)
    a.st_h(14, 0, 0x22)
    a.st_w(2, 0, 8)
    a.st_w_post(4, 0, 4)
    a.mul_i(0, 10, 12)
    a.addsc_a(2, 2, 0, 0)
    a.sh_i(0, 10, 9)
    a.sh_i(1, 4, -24)
    a.and_i(0, 11, 3)
    a.and_r(0, 11, 1)
    a.or_r(0, 0, 1)
    a.jeq_i(9, 0, "start")
    a.jne_i(9, 1, "start")
    a.jlt_u_i(8, 2, "start")
    a.jge_u_i(10, 15, "start")
    a.jeq(8, 9, "start")
    a.jne(8, 9, "start")
    a.jlt_u(8, 9, "start")
    a.jge_u(8, 9, "start")
    a.call("start")
    a.calli(2)
    a.j("start")
    a.ret()
    code, lbls = a.assemble(verify_capstone=True)
    print(disasm_listing(code, 0x801C1200, lbls))
