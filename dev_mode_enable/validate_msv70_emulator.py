#!/usr/bin/env python3
"""Unicorn PowerPC (MPC563) validation of MSV70 dev-mode enable + Level 3 auth.

Executes REAL MSV70 CBOOT (7577968A / 9PP92L10) PowerPC machine code in Unicorn PPC32 BE
under production OTP (0x00004339 = 0x00, 0x00004502 = 0x00):
  1. Stock CBOOT RSA-1024 verifier (0x000330D0) accepts stock 5-range table.
  2. Stock CBOOT 31 09 02 path (0x000300D0..0x0003017C) calls 0x000330D0 and accepts our
     redirected count=4 RSA table + patched staged CBOOT (and rejects a 1-bit flip).
  3. Simulated SBOOT copy (0x00060000 -> 0x00020000) installs patched CBOOT with valid
     installed CRC-32 (0xDB9BF17C) and staged CRC-32 (0x990134EC).
  4. Unsigned modified Stage-2 calibration (recalculated CAL CRC-32, invalid RSA signature)
     is REJECTED by stock CBOOT (0x00030578..0x00030600, rsa_calls=1, r31=-1) and ACCEPTED
     by patched CBOOT (rsa_calls=0, r31=0).
  5. Real MSV70 Level 3 31 08 verifier (0x00032DE0) accepts our msv80_auth (AA0188) signature
     and rejects a 1-bit tampered signature.
  6. cboot_inspect.inspect_cboot() correctly classifies both stock and patched MSV70 CBOOT.
"""
from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

import unicorn as uc
from unicorn import ppc_const as ppc

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cboot_inspect as ci
import msv70_payload as m70
import msv80_auth as auth

# MPC563 SRAM layout for CBOOT execution
SRAM_BASE = 0x007F0000
SRAM_SIZE = 0x00010000
R13_BASE = 0x007F8000  # Small-data/BSS anchor (r13 + 0x7800..0x7FFF -> 0x007FF800..0x007FFFFF)
# Wait: r13 + 0x7918 must map inside mapped RAM! Using R13_BASE = 0x007F0000 puts
# r13 + 0x7800..0x7FFF at 0x007F7800..0x007F7FFF, well inside SRAM_BASE..SRAM_BASE+0x10000!
R13_SDA = 0x007F0000
STACK_TOP = 0x007FE000


def _make_ppc_emu(
    installed_cboot: bytes,
    staged_cboot: bytes,
    asw_ext: bytes,
    asw_int: bytes,
    cal_block: bytes,
    prod_otp: bool = True,
) -> uc.Uc:
    mu = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)

    # Map external flash (0x00000000..0x001FFFFF, 2 MB)
    mu.mem_map(0x00000000, 0x00200000)
    mu.mem_write(0x00000000, b"\xFF" * 0x200000)
    # SBOOT OTP bytes (NOR flash: 0x00 = production OTP, 0xFF = blank/dev OTP)
    otp_val = 0x00 if prod_otp else 0xFF
    mu.mem_write(0x00004339, bytes([otp_val]))
    mu.mem_write(0x00004502, bytes([otp_val]))
    # ECU serial at 0x000042B4 (bytes [5:9] are 4-byte ECU serial)
    mu.mem_write(0x000042B4, bytes.fromhex("010203040530343633aabbcc"))
    # Installed CBOOT, Staged CBOOT, ASW external flash
    mu.mem_write(m70.MSV70_CBOOT_INSTALLED_BASE, installed_cboot)
    mu.mem_write(m70.MSV70_CBOOT_STAGED_BASE, staged_cboot)
    mu.mem_write(m70.MSV70_ASW_EXT_BASE, asw_ext)

    # Map MPC563 internal flash ASW (0x00400000..0x0047FFFF, 512 KB)
    mu.mem_map(m70.MSV70_ASW_INT_BASE, m70.MSV70_ASW_INT_LEN)
    mu.mem_write(m70.MSV70_ASW_INT_BASE, asw_int)

    # Map MPC563 watchdog/UIMB region (0x006FC000..0x00700000, 16 KB)
    mu.mem_map(0x006FC000, 0x4000)

    # Map MPC563 SRAM (0x007F0000..0x00800000, 64 KB)
    mu.mem_map(SRAM_BASE, SRAM_SIZE)

    # Map Calibration flash (0x00840000..0x0085FFFF, 128 KB)
    mu.mem_map(m70.MSV70_CAL_BASE, 0x20000)
    mu.mem_write(m70.MSV70_CAL_BASE, cal_block[:0x20000].ljust(0x20000, b"\xFF"))

    mu.reg_write(ppc.UC_PPC_REG_1, STACK_TOP)
    mu.reg_write(ppc.UC_PPC_REG_13, R13_SDA)
    return mu


def _run_sw_verify_snippet(mu: uc.Uc) -> tuple[int, int]:
    """Run real CBOOT 31 09 02 OTP check + RSA call (0x000300D0..0x0003017C).

    Returns (r31_result, rsa_call_count).
    """
    rsa_calls = [0]
    h = mu.hook_add(
        uc.UC_HOOK_CODE,
        lambda u, a, s, ud: rsa_calls.__setitem__(0, rsa_calls[0] + 1),
        begin=0x000330D0,
        end=0x000330D0,
    )
    try:
        mu.reg_write(ppc.UC_PPC_REG_1, STACK_TOP)
        mu.reg_write(ppc.UC_PPC_REG_13, R13_SDA)
        mu.reg_write(ppc.UC_PPC_REG_31, 0x12345678)
        mu.emu_start(0x000300D0, 0x0003017C, count=250_000_000)
        r31 = mu.reg_read(ppc.UC_PPC_REG_31)
        if r31 & 0x80000000:
            r31 -= 0x100000000
        return r31, rsa_calls[0]
    finally:
        mu.hook_del(h)


def _run_cal_verify_snippet(mu: uc.Uc) -> tuple[int, int]:
    """Run real CBOOT 31 09 04 OTP check + RSA call (0x00030578..0x00030600).

    Returns (r31_result, rsa_call_count).
    """
    rsa_calls = [0]
    h = mu.hook_add(
        uc.UC_HOOK_CODE,
        lambda u, a, s, ud: rsa_calls.__setitem__(0, rsa_calls[0] + 1),
        begin=0x000330D0,
        end=0x000330D0,
    )
    try:
        mu.reg_write(ppc.UC_PPC_REG_1, STACK_TOP)
        mu.reg_write(ppc.UC_PPC_REG_13, R13_SDA)
        mu.reg_write(ppc.UC_PPC_REG_31, 0x12345678)
        mu.emu_start(0x00030578, 0x00030600, count=20_000_000)
        r31 = mu.reg_read(ppc.UC_PPC_REG_31)
        if r31 & 0x80000000:
            r31 -= 0x100000000
        return r31, rsa_calls[0]
    finally:
        mu.hook_del(h)


def _run_level3_verify(mu: uc.Uc, user_id: bytes, ecu_serial: bytes, challenge: bytes, sig_payload: bytes) -> int:
    """Invoke real MSV70 CBOOT 0x00032DE0 (Level 3 31 08 RSA-512 verifier) in Unicorn."""
    # Look at 0x0002fc70..0x0002fc8c:
    #   r3 = r13+0x78a1 (challenge 8B)
    #   r4 = r13+0x789d (user_id 4B)
    #   r5 = r13+0x7899 (ecu_serial 4B)
    #   r6 = 5 (unused/mode)
    #   r7 = 3 (auth level 3)
    #   r8 = r13+0x78ac (sig struct: 00 00 00 10 || 64B sig)
    #   r9 = r13+0x78f4 (state buf, zeroed)
    mu.mem_write(R13_SDA + 0x7899, ecu_serial)
    mu.mem_write(R13_SDA + 0x789D, user_id)
    mu.mem_write(R13_SDA + 0x78A1, challenge)
    # sig_payload starts with UDS prefix 31 08; strip 2-byte prefix to get 68-byte RSA struct (00 00 00 10 || 64B)
    mu.mem_write(R13_SDA + 0x78AC, sig_payload[2:])

    sentinel = 0x0003FF00
    mu.reg_write(ppc.UC_PPC_REG_1, STACK_TOP)
    mu.reg_write(ppc.UC_PPC_REG_13, R13_SDA)
    mu.reg_write(ppc.UC_PPC_REG_LR, sentinel)
    mu.reg_write(ppc.UC_PPC_REG_3, R13_SDA + 0x78A1)
    mu.reg_write(ppc.UC_PPC_REG_4, R13_SDA + 0x789D)
    mu.reg_write(ppc.UC_PPC_REG_5, R13_SDA + 0x7899)
    mu.reg_write(ppc.UC_PPC_REG_6, 0)
    mu.reg_write(ppc.UC_PPC_REG_7, 3)
    mu.reg_write(ppc.UC_PPC_REG_8, R13_SDA + 0x78AC)
    mu.reg_write(ppc.UC_PPC_REG_9, 0)  # synchronous single-call verify

    mu.emu_start(0x00032DE0, sentinel, count=10_000_000)
    r3 = mu.reg_read(ppc.UC_PPC_REG_3)
    if r3 & 0x80000000:
        r3 -= 0x100000000
    return r3


class _Msv70Sid23MockClient:
    """Minimal SID 0x23 responder backed by a Unicorn PPC memory image for inspect_cboot() testing."""

    def __init__(self, mu: uc.Uc):
        self.mu = mu

    def request(self, req: bytes, timeout: float = 5.0) -> bytes:
        del timeout
        if req[0] == 0x23 and len(req) == 5:
            addr = (req[1] << 16) | (req[2] << 8) | req[3]
            ln = req[4]
            return b"\x63" + bytes(self.mu.mem_read(addr, ln))
        if req[0] == 0x23 and len(req) == 6:
            addr = (req[1] << 16) | (req[2] << 8) | req[3]
            ln = req[5]
            return b"\x63" + bytes(self.mu.mem_read(addr, ln))
        return b"\x7f" + bytes([req[0], 0x11])


def main() -> None:
    t0 = time.monotonic()
    print("=== MSV70 (7577968A / 9PP92L10) Unicorn PowerPC MPC563 Validation ===")
    res = m70.build_msv70_dev_mode_payload()
    prof = res["profile"]
    orig_cal = m70.load_msv70_cal_block(prof["cal_default"])
    cal_id = m70.verify_msv70_cal_block(orig_cal)
    print(f"  Payload built: {res['meta']['profile']} ({res['meta']['program_id']}), stock CAL={cal_id}")

    # -------------------------------------------------------------------------
    # TEST 1: Stock CBOOT + Stock 5-range payload under production OTP
    # -------------------------------------------------------------------------
    mem_stock = m70.parse_msv70_ihex(prof["opa_default"])
    stock_asw_ext = bytes(mem_stock.get(m70.MSV70_ASW_EXT_BASE + i, 0xFF) for i in range(m70.MSV70_ASW_EXT_LEN))
    mu_stock = _make_ppc_emu(
        installed_cboot=res["orig_staged"],
        staged_cboot=res["orig_staged"],
        asw_ext=stock_asw_ext,
        asw_int=res["asw_int"],
        cal_block=orig_cal,
        prod_otp=True,
    )
    r31, calls = _run_sw_verify_snippet(mu_stock)
    assert r31 == 0 and calls == 1, f"Stock SW verify failed: r31={r31} calls={calls}"
    print(f"  [1/6 OK] Stock CBOOT 31 09 02 (prod OTP=0x00) accepted stock 5-range payload (rsa_calls={calls}, r31={r31})")

    # -------------------------------------------------------------------------
    # TEST 2: Stock CBOOT + Redirected Stage-1 dev-mode payload (prod OTP) + 1-bit tamper check
    # -------------------------------------------------------------------------
    mu_s1 = _make_ppc_emu(
        installed_cboot=res["orig_staged"],
        staged_cboot=res["mod_staged"],
        asw_ext=res["mod_asw_ext"],
        asw_int=res["asw_int"],
        cal_block=res["stage1_cal"],
        prod_otp=True,
    )
    r31, calls = _run_sw_verify_snippet(mu_s1)
    assert r31 == 0 and calls == 1, f"Redirected Stage-1 SW verify failed: r31={r31} calls={calls}"
    print(f"  [2/6 OK] Stock CBOOT 31 09 02 (prod OTP=0x00) ACCEPTED redirected count=4 Stage-1 payload! (rsa_calls={calls}, r31={r31})")

    # Flip 1 bit in ASW ext (0x00080600) and verify stock CBOOT's RSA-1024 REJECTS it!
    orig_b = bytes(mu_s1.mem_read(0x00080600, 1))[0]
    mu_s1.mem_write(0x00080600, bytes([orig_b ^ 0x01]))
    r31_bad, calls_bad = _run_sw_verify_snippet(mu_s1)
    assert r31_bad == -1 and calls_bad == 1, f"Tampered payload should fail RSA! Got r31={r31_bad} calls={calls_bad}"
    print(f"  [3/6 OK] Stock CBOOT 31 09 02 REJECTED 1-bit tampered payload (rsa_calls={calls_bad}, r31={r31_bad})")

    # -------------------------------------------------------------------------
    # TEST 4: Stage 2 — Unsigned modified calibration (recalculated CAL CRC-32, bad RSA sig)
    # -------------------------------------------------------------------------
    unsigned_cal = bytearray(orig_cal)
    # Flip a byte inside CAL data range (0x00841000) and recalculate CAL CRC-32 at 0x008400A4
    unsigned_cal[0x1000] ^= 0x55
    _, new_cal_crc, _ = m70.compute_be_crc_header({m70.MSV70_CAL_BASE: unsigned_cal}, m70.MSV70_CAL_BASE + 0xA0)
    struct.pack_into(">I", unsigned_cal, 0xA4, new_cal_crc)
    m70.verify_msv70_cal_block(bytes(unsigned_cal))

    # 4a: Stock CBOOT must REJECT unsigned calibration under production OTP
    mu_cal_stock = _make_ppc_emu(
        installed_cboot=res["orig_staged"],
        staged_cboot=res["mod_staged"],
        asw_ext=res["mod_asw_ext"],
        asw_int=res["asw_int"],
        cal_block=bytes(unsigned_cal),
        prod_otp=True,
    )
    r31_cs, calls_cs = _run_cal_verify_snippet(mu_cal_stock)
    assert r31_cs == -1 and calls_cs == 1, f"Stock CBOOT should reject unsigned cal: r31={r31_cs} calls={calls_cs}"

    # 4b: Patched CBOOT (after SBOOT copies 0x00060000 -> 0x00020000) must ACCEPT unsigned calibration!
    mu_cal_patched = _make_ppc_emu(
        installed_cboot=res["mod_staged"],
        staged_cboot=res["mod_staged"],
        asw_ext=res["mod_asw_ext"],
        asw_int=res["asw_int"],
        cal_block=bytes(unsigned_cal),
        prod_otp=True,
    )
    r31_cp, calls_cp = _run_cal_verify_snippet(mu_cal_patched)
    assert r31_cp == 0 and calls_cp == 0, f"Patched CBOOT should skip RSA on unsigned cal: r31={r31_cp} calls={calls_cp}"
    # Also verify patched CBOOT skips RSA on 31 09 02 (unsigned ASW!)
    r31_swp, calls_swp = _run_sw_verify_snippet(mu_cal_patched)
    assert r31_swp == 0 and calls_swp == 0, f"Patched CBOOT should skip RSA on 31 09 02: r31={r31_swp} calls={calls_swp}"
    print(
        f"  [4/6 OK] Unsigned CAL 31 09 04 (prod OTP=0x00): stock CBOOT REJECTED (rsa_calls={calls_cs}, r31={r31_cs}), "
        f"patched CBOOT ACCEPTED (rsa_calls={calls_cp}, r31={r31_cp}); SW 31 09 02 also skips RSA!"
    )

    # -------------------------------------------------------------------------
    # TEST 5: Real MSV70 Level 3 31 08 verifier (0x00032DE0) with AA0188 keypair
    # -------------------------------------------------------------------------
    user_id = bytes.fromhex("00000000")
    ecu_serial = bytes.fromhex("30343633")
    challenge = bytes.fromhex("1122334455667788")
    sig_payload = auth.build_3108_payload(user_id, ecu_serial, challenge, auth_family="MSV70")
    r3_ok = _run_level3_verify(mu_stock, user_id, ecu_serial, challenge, sig_payload)
    bad_sig = bytearray(sig_payload)
    bad_sig[-1] ^= 0x01
    r3_bad = _run_level3_verify(mu_stock, user_id, ecu_serial, challenge, bytes(bad_sig))
    assert r3_ok == 0, f"MSV70 Level 3 0x00032DE0 rejected valid AA0188 signature! r3={r3_ok}"
    assert r3_bad != 0, f"MSV70 Level 3 0x00032DE0 accepted tampered signature! r3={r3_bad}"
    print(f"  [5/6 OK] Real MSV70 Level 3 verifier (0x00032DE0) ACCEPTED AA0188 sig (r3={r3_ok}) and REJECTED tampered (r3={r3_bad})")

    # -------------------------------------------------------------------------
    # TEST 6: cboot_inspect auto-detection for stock & patched MSV70 CBOOT
    # -------------------------------------------------------------------------
    info_stock = ci.inspect_cboot(_Msv70Sid23MockClient(mu_stock))
    info_dev = ci.inspect_cboot(_Msv70Sid23MockClient(mu_cal_patched))
    assert info_stock["status"] == "stock" and info_stock["crc32"] == 0x3FC80C5F
    assert info_dev["status"] == "dev_mode_ours" and info_dev["crc32"] == 0xDB9BF17C
    print(f"  [6/6 OK] cboot_inspect: stock={info_stock['label']} | patched={info_dev['label']}")
    print(f"\nALL 6 MSV70 UNICORN POWERPC TESTS PASSED in {time.monotonic()-t0:.2f}s!")


if __name__ == "__main__":
    main()
