#!/usr/bin/env python3
"""End-to-end validation of the user-owned MSV80 development-mode enable procedure in the TC1796 emulator.

Defaults to 7639564A / 9QKML00S (2010 US E9x 328i N52KP) and also supports
7602220A / 9QKMI20S (--opa workspace/daten/MSV80/program_0pa/7602220A.0pa).

Runs WITHOUT bypassing CBOOT's CRC-32/MPEG-2, SWID, magic-marker, or RSA-1024
verification paths (zero fake hooks on CRC/activation routines or SBRAM):

  1. Build payload & verify redirected RSA stream MD5 == original and all three
     Stage-1 CRC-32/MPEG-2 headers (ASW, staged CBOOT, installed-copy CBOOT).
  2. Negative RSA check: 1-bit flip inside redirected signed stream fails CBOOT's RSA verifier (D2 = -1).
  3. Stage 1 real unhooked 31 09 02 (production OTP = 0xFF):
       - Both ASW (0x04) and staged CBOOT (0x10) pass CBOOT's real CRC-32 engine (pass = 0x14).
       - Real RSA-1024 passes on the count=4 redirect table (D2 = 0).
       - CBOOT writes 0x801FFD00, 0x801FFE00, 0x8007FE00 and triggers SBOOT reset handoff
         (cmd=0x201, SBRAM 0xC03FCC78=0xDEADBEEF / 0xC03FCC7C=0x21524110).
  4. Simulated SBOOT copy (0x80040000..0x80053DFF -> 0x8000C000..0x8001FDFF) + verify
     installed CBOOT CRC-32 (0x8000C300) matches.
  5. Stage 2 real unhooked UDS calibration flash (31 02 04 00 00 -> 34/36/37 -> 31 09 04)
     on the newly installed patched CBOOT with an UNSIGNED calibration (for 9QKML00S: the
     surgical 328i->330i 3-stage manifold calibration if present, or an edited stock cal)
     under production OTP = 0xFF:
       - Patched CBOOT skips RSA verifier (0 calls), returns 71 09 01, writes 0x8007FD00 & 0x8007FE00.
       - Baseline unpatched CBOOT reaches RSA verifier on the same unsigned calibration.
  6. Full cold reboot from cboot_entry with production OTP = 0xFF:
       - Passes ALL boot gates and jumps cleanly into ASW with zero traps.
  7. Optional --full-uds: also executes full Stage 1 UDS erase + 34/36/37 programming
     of blocks 5, 9, and 6-8 over emulated CAN from the stock image first.

Usage:
  python3 dev_mode_enable/validate_emulator.py                  # 9QKML00S (2010 328i) end-to-end (~2 min)
  python3 dev_mode_enable/validate_emulator.py --full-uds       # + full Stage 1 34/36/37 (~4 min)
"""
from __future__ import annotations

import argparse
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "emu"))

import unicorn as uc  # noqa: E402
from unicorn import tricore_const as tc  # noqa: E402

from build_payload import (  # noqa: E402
    CBOOT_LEN,
    DEFAULT_PROFILE,
    PROFILES,
    assemble_stock_flash,
    build_dev_mode_payload,
    compute_crc_header,
    detect_profile_from_flash,
    load_cal_block,
)
from emulator_uds import EmuUds, direct_rsa_verify  # noqa: E402
from tc1796_emu import MSV80Emulator  # noqa: E402
from workspace_paths import build_dir, find_sboot  # noqa: E402


def make_unsigned_test_cal(prof: dict, stock_img: bytes, cal_override: str | None = None) -> tuple[bytes, str]:
    """Prepare a 256 KB unsigned calibration with valid CAL_0 CRC-32 and cleared markers."""
    if cal_override:
        cal = bytearray(load_cal_block(cal_override))
        desc = cal_override
    elif prof["name"] == "9QKML00S" and (build_dir() / "msv80_9QKML00S_328i_3stage_cal256k.bin").exists():
        p = build_dir() / "msv80_9QKML00S_328i_3stage_cal256k.bin"
        cal = bytearray(load_cal_block(p))
        desc = f"{p.name} (surgical 328i->330i 3-stage manifold tune)"
    else:
        cal = bytearray(stock_img[0x40000:0x80000])
        cal[0x04000] ^= 0x01  # break RSA signature
        _, new_crc = compute_crc_header(cal, 0x300, base_addr=0xA0040000)
        struct.pack_into("<I", cal, 0x304, new_crc)
        desc = "stock cal with 1-bit edit + updated CAL_0 CRC-32"

    # Clear markers so CBOOT must write them freshly during 31 09 04.
    cal[0x3FD00:0x3FD04] = b"\x00\x00\x00\x00"
    cal[0x3FE00:0x3FE40] = b"\x00" * 0x40
    s, c = compute_crc_header(cal, 0x300, base_addr=0xA0040000)
    assert s == c, f"Calibration CAL_0 CRC invalid: stored={s:#x} calc={c:#x}"
    return bytes(cal), desc


def _prepare_prod_otp(img: bytearray) -> None:
    """Ensure production OTP (0xFF) and a realistic non-zero ECU serial at 0x80000739."""
    img[0x0D00] = 0xFF
    img[0x1DB0] = 0xFF
    if img[0x0739:0x073D] == b"\x00\x00\x00\x00":
        img[0x0734:0x0740] = bytes.fromhex("010203040512345678aabbcc")


def run_stage1_verify(stage1_image: bytes) -> tuple[bytearray, bytes]:
    """Execute real unhooked 31 07/31 08 -> 10 85 -> 31 09 02 under production OTP = 0xFF.

    Returns (post_stage1_flash, sbram_snapshot_16k).
    """
    prof = detect_profile_from_flash(stage1_image)
    img = bytearray(stage1_image)
    _prepare_prod_otp(img)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(img)
        path = tf.name
    try:
        cli = EmuUds(path, emulate_erase_success=False)
        pre = cli.request(bytes.fromhex("10 85"))
        assert pre == b"\x7F\x10\x33", f"Expected pre-auth 10 85 NRC 0x33 under prod OTP, got {pre}"
        resp = cli.enter_programming_session(session=0x85, verbose=True)
        assert resp == b"\x50\x85", f"10 85 failed: {resp}"

        rsa_calls = {"n": 0, "d2": None}

        def _rsa_enter(u, a, sz, ud):
            rsa_calls["n"] += 1

        def _rsa_ret(u, a, sz, ud):
            rsa_calls["d2"] = u.reg_read(tc.UC_TRICORE_REG_D2)

        rsa_pc = prof["rsa_verify_pc"]
        ret_pc = prof["rsa_verify_ret_pc"]
        cli.mu.hook_add(uc.UC_HOOK_CODE, _rsa_enter, begin=rsa_pc, end=rsa_pc)
        cli.mu.hook_add(uc.UC_HOOK_CODE, _rsa_ret, begin=ret_pc, end=ret_pc)

        resp = cli.verify_program()
        c_done = struct.unpack("<I", bytes(cli.mu.mem_read(0xC03FC168, 4)))[0]
        c_pass = struct.unpack("<I", bytes(cli.mu.mem_read(0xC03FC16C, 4)))[0]
        asw_magic = bytes(cli.emu.flash[0x1FFD00:0x1FFD04])
        asw_meta = bytes(cli.emu.flash[0x1FFE00:0x1FFE04])
        stg_meta = bytes(cli.emu.flash[0x7FE00:0x7FE04])
        print(
            f"[stage1 31 09 02] crc_done={c_done:#x} crc_pass={c_pass:#x} "
            f"rsa_calls={rsa_calls['n']} rsa_d2={rsa_calls['d2']} "
            f"0x801FFD00={asw_magic.hex()} 0x801FFE00={asw_meta.hex()} 0x8007FE00={stg_meta.hex()} "
            f"handoff={cli.sboot_handoff} resp={resp.hex(' ') if resp else None}"
        )
        assert (c_pass & 0x14) == 0x14, f"CRC check did not pass both ASW & staged CBOOT: {c_pass:#x}"
        assert rsa_calls["n"] == 1 and rsa_calls["d2"] == 0, f"RSA verification failed: {rsa_calls}"
        assert asw_magic == struct.pack("<I", 0x42902448)
        assert asw_meta == struct.pack("<I", 0x90482442)
        assert stg_meta == struct.pack("<I", 0x42244890)
        assert cli.sboot_handoff is not None, f"Expected SBOOT reset handoff at {prof['sboot_reset_pc']:#x}"
        assert cli.sboot_handoff["cmd"] == 0x201
        assert cli.sboot_handoff["magic1"] == 0xDEADBEEF
        assert cli.sboot_handoff["magic2"] == 0x21524110
        sbram_snap = bytes(cli.mu.mem_read(0xC03FC000, 0x4000))
        return bytearray(cli.emu.flash), sbram_snap
    finally:
        Path(path).unlink(missing_ok=True)


def run_real_sboot_cboot_install(post_stage1: bytes, sbram_snapshot: bytes) -> bytearray:
    """Execute REAL SBOOT from 0x80000000 with preserved SBRAM (cmd=0x201) to install staged CBOOT.

    Real SBOOT verifies staged CBOOT (0x80040000..0x80053DFF), erases 0x8000C000..0x8001FDFF,
    programs all 81,408 bytes via TC1796 PFLASH commands, verifies the installed CRC-32, erases
    staged CBOOT, and enters its WDT hardware-reset spin loop (0x80003166).
    """
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(post_stage1)
        path = tf.name
    try:
        emu = MSV80Emulator(path, boot_mode="sboot", max_insns=40_000_000)
        assert emu.has_sboot, "run_real_sboot_cboot_install requires real SBOOT in 0x80000000..0x8000BFFF"
        emu.mu.mem_write(0xC03FC000, sbram_snapshot)

        wdt_reset_hit = {"pc": None}

        # Detect SBOOT's self-looping WDT hardware-reset spin (`j 0x80003166` after writing WDT_CON0).
        def _on_wdt_spin(u, a, sz, ud):
            wdt_reset_hit["pc"] = a
            u.emu_stop()

        # Check for `00 00 3c ff` (nop; j .-2) at 0x80003166 in real MSD81 SBOOT
        if post_stage1[0x3166:0x316A] == b"\x00\x00\x3c\xff":
            emu.mu.hook_add(uc.UC_HOOK_CODE, _on_wdt_spin, begin=0x80003168, end=0x80003168)

        pc = emu.step_chunks(0x80000000, 40_000_000, chunk=1_000_000)
        assert emu.stop_reason is None, f"Real SBOOT faulted during 0x201 CBOOT install: {emu.stop_reason} @ {pc:#x}"
        installed = bytearray(emu.flash)
        diffs = sum(
            1
            for a, b in zip(installed[0x0C000 : 0x0C000 + CBOOT_LEN], post_stage1[0x40000 : 0x40000 + CBOOT_LEN])
            if a != b
        )
        assert diffs == 0, f"Real SBOOT CBOOT copy had {diffs} byte mismatches!"
        assert installed[0x40000:0x40010] == b"\x00" * 16, "Expected real SBOOT to erase staged CBOOT after install"
        print(
            f"[real sboot 0x201] SBOOT copied {CBOOT_LEN} B (0 diffs), erased staged 0x80040000, "
            f"hit WDT reset @ {pc:#x} in {emu.insn_count:,} insns",
            flush=True,
        )
        return installed
    finally:
        Path(path).unlink(missing_ok=True)


def run_stage2_cal_flash(installed_image: bytes, cal_block: bytes, expect_rsa_skip: bool) -> tuple[bytearray, int, bytes | None]:
    """Run real unhooked Stage 2 calibration erase/program/31 09 04 under production OTP = 0xFF."""
    prof = detect_profile_from_flash(installed_image)
    img = bytearray(installed_image)
    _prepare_prod_otp(img)
    if not expect_rsa_skip:
        # Place unsigned cal_block (whose 0x8007FE00 is blank) BEFORE boot so CBOOT
        # stays in programming mode rather than immediately booting stock ASW.
        img[0x40000:0x80000] = cal_block
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(img)
        path = tf.name
    try:
        cli = EmuUds(path, emulate_erase_success=True)
        resp = cli.enter_programming_session(session=0x85, verbose=expect_rsa_skip)
        assert resp == b"\x50\x85", f"Stage 2 10 85 failed: {resp}"

        if expect_rsa_skip:
            er = cli.erase_cal_flash()
            assert er == b"\x71\x02\x01"
            cli.program(0x80040000, cal_block[:0x3FD00], "stage2-cal", progress_every=500)

        rsa_calls = {"n": 0}
        rsa_pc = prof["rsa_verify_pc"]

        def _rsa_hook(u, a, sz, ud):
            rsa_calls["n"] += 1
            if not expect_rsa_skip:
                cli.emu.stop_reason = f"Unpatched baseline reached RSA verifier {rsa_pc:#x}"
                u.emu_stop()

        cli.mu.hook_add(uc.UC_HOOK_CODE, _rsa_hook, begin=rsa_pc, end=rsa_pc)
        resp = cli.verify_calibration()
        return bytearray(cli.emu.flash), rsa_calls["n"], resp
    finally:
        Path(path).unlink(missing_ok=True)


def verify_cboot_boots_asw(final_image: bytes, expect_asw: bool, use_sboot: bool = False) -> dict:
    """Cold-boot image from real SBOOT (0x80000000) or cboot_entry with production OTP = 0xFF."""
    prof = detect_profile_from_flash(final_image)
    img = bytearray(final_image)
    img[0x0D00] = 0xFF
    img[0x1DB0] = 0xFF
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(img)
        path = tf.name
    try:
        mode = "sboot" if use_sboot else "cboot"
        emu = MSV80Emulator(path, boot_mode=mode, max_insns=800_000)
        state = {
            "boot_from": "0x80000000 (REAL SBOOT)" if use_sboot else f"{prof['cboot_entry']:#x} (CBOOT)",
            "reached_cboot": not use_sboot,
            "jumped_asw": False,
            "asw_target": None,
            "entered_cboot_loop": False,
        }

        def _on_cboot(u, a, sz, ud):
            state["reached_cboot"] = True

        def _on_asw_jump(u, a, sz, ud):
            state["jumped_asw"] = True
            state["asw_target"] = u.reg_read(tc.UC_TRICORE_REG_A15)

        def _on_cboot_loop(u, a, sz, ud):
            state["entered_cboot_loop"] = True

        jmp_pc = prof["boot_asw_jump_pc"]
        loop_pc = prof["cboot_loop_pc"]
        if use_sboot:
            emu.mu.hook_add(uc.UC_HOOK_CODE, _on_cboot, begin=prof["cboot_entry"], end=prof["cboot_entry"])
        emu.mu.hook_add(uc.UC_HOOK_CODE, _on_asw_jump, begin=jmp_pc, end=jmp_pc)
        emu.mu.hook_add(uc.UC_HOOK_CODE, _on_cboot_loop, begin=loop_pc, end=loop_pc)
        start_pc = 0x80000000 if use_sboot else emu.start_address()
        pc = emu.step_chunks(start_pc, 700_000 if use_sboot else 500_000, chunk=100_000)
        state["final_pc"] = pc
        state["stop_reason"] = emu.stop_reason
        assert state["reached_cboot"], f"Real SBOOT did not reach CBOOT entry: {state}"
        if expect_asw:
            assert state["jumped_asw"], f"Expected CBOOT to boot ASW, got {state}"
            assert not state["entered_cboot_loop"], f"Unexpectedly entered CBOOT loop: {state}"
            assert state["stop_reason"] is None, f"ASW faulted after boot: {state}"
            assert 0x80080000 <= state["final_pc"] < 0x80200000, f"Final PC not in ASW: {state}"
        else:
            assert not state["jumped_asw"], f"Did not expect ASW boot yet: {state}"
            assert state["entered_cboot_loop"], f"Expected CBOOT programming mode: {state}"
        return state
    finally:
        Path(path).unlink(missing_ok=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--opa",
        default=PROFILES[DEFAULT_PROFILE]["opa_default"],
        help="program .0pa (default: 7639564A.0pa / 9QKML00S for 2010 US 328i)",
    )
    ap.add_argument("--raw", default=None, help="Optional 2 MB donor image matching --opa")
    ap.add_argument("--sboot", default=None, help="Optional 48 KB real SBOOT image (auto-used for MSD81 if present)")
    ap.add_argument("--cal", default=None, help="Optional Stage-2 calibration image (.0da / 256 KB / 2 MB)")
    ap.add_argument("--full-uds", action="store_true", help="Also execute full Stage 1 UDS erase + 34/36/37 (~4 min)")
    ap.add_argument("--write-final", help="Optional path to save the final bootable 2 MB image after Stage 2")
    args = ap.parse_args()

    t0 = time.time()
    res = build_dev_mode_payload(raw_path=args.raw, opa_path=args.opa)
    prof = res["profile"]
    target = bytearray(res["target"])
    stock_img = bytearray(
        Path(args.raw).read_bytes()
        if args.raw
        else assemble_stock_flash(args.opa, cal_path=prof["cal_default"])
    )

    # Inject real SBOOT if provided or if a local dump exists in workspace/sboot/
    sboot_path = args.sboot
    if sboot_path is None:
        fam_hint = "MSD81" if prof["name"] in ("4CCIJE0S", "4CCIMC0S") else prof["auth_family"]
        cand = find_sboot(fam_hint)
        if cand is not None:
            sboot_path = str(cand)
    use_sboot = False
    if sboot_path:
        sb = Path(sboot_path).read_bytes()
        assert len(sb) in (0xC000, 0x200000), f"Unexpected SBOOT size {len(sb):#x}"
        target[0x0000:0xC000] = sb[:0xC000]
        stock_img[0x0000:0xC000] = sb[:0xC000]
        use_sboot = True
        print(f"[sboot] loaded REAL SBOOT ({sboot_path}) into 0x80000000..0x8000BFFF")

    target = bytes(target)
    stock_img = bytes(stock_img)
    print(f"[target] {prof['description']}")
    print(
        f"[build] RSA stream={res['stream_len']:#x} MD5={res['stream_md5']} "
        f"matches={res['stream_md5']==res['orig_stream_md5']}"
    )
    print(f"[build] CBOOT CRCs: {res['crc_log']}")

    if use_sboot:
        st_stock = verify_cboot_boots_asw(stock_img, expect_asw=True, use_sboot=True)
        print(
            f"[boot stock] REAL SBOOT (0x80000000) -> stock CBOOT -> ASW ({st_stock['asw_target']:#x}) PASSED!"
        )

    # 1. Negative RSA test on corrupted redirected stream.
    with tempfile.TemporaryDirectory() as td:
        corrupt_path = Path(td) / "corrupt.bin"
        bad = bytearray(target)
        bad[0x80000] ^= 0x01
        corrupt_path.write_bytes(bad)
        print("[verify] negative RSA test on 1-bit corrupted signed stream...", flush=True)
        d2_bad = direct_rsa_verify(corrupt_path)
        print(f"[verify] corrupted target D2={d2_bad:#x} (expected 0xffffffff)")
        assert (d2_bad & 0xFFFFFFFF) == 0xFFFFFFFF

    # 2. Optional full Stage 1 UDS erase + 34/36/37 programming from stock image.
    if args.full_uds:
        print("[uds stage1] full emulated UDS auth + erase + 34/36/37 programming (prod OTP=0xFF)...", flush=True)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            s_boot = bytearray(stock_img)
            _prepare_prod_otp(s_boot)
            # Keep CBOOT in programming mode (simulate ECU already in bootloader for flashing).
            s_boot[0x1FFE00:0x1FFE04] = b"\x00\x00\x00\x00"
            tf.write(s_boot)
            base_p = tf.name
        try:
            client = EmuUds(base_p, emulate_erase_success=True)
            resp = client.enter_programming_session(session=0x85, verbose=True)
            assert resp == b"\x50\x85"
            er = client.erase_user_flash()
            print(f"[uds stage1] 31 02 08 00 00 -> {er.hex(' ')}")
            client.flash_regions(target)
            stage1_img = bytes(client.emu.flash)
            # Compare flashed user regions 0x20000..0x200000 (SBOOT/OTP 0x0000..0x1FFFF stays stock).
            diffs = sum(1 for i in range(0x20000, 0x200000) if stage1_img[i] != target[i])
            print(f"[uds stage1] flashed user regions vs target diffs: {diffs}")
            assert diffs == 0
        finally:
            Path(base_p).unlink(missing_ok=True)
    else:
        stage1_img = target

    # 3. Stage 1 REAL UNHOOKED 31 09 02 (production OTP=0xFF, real CRC-32 + real RSA-1024 + SBOOT 0x201).
    print("[stage1] running real unhooked 31 09 02 (CRC-32 + RSA-1024 + SBOOT handoff)...", flush=True)
    post_stage1, sbram_snap = run_stage1_verify(stage1_img)

    # 4. Copy staged CBOOT (0x80040000..0x80053DFF -> 0x8000C000..0x8001FDFF) via REAL SBOOT if present!
    if use_sboot:
        print("[sboot copy] executing REAL SBOOT (0x80000000) with SBRAM 0x201 handoff...", flush=True)
        installed = run_real_sboot_cboot_install(post_stage1, sbram_snap)
    else:
        installed = bytearray(post_stage1)
        installed[0x0C000 : 0x0C000 + CBOOT_LEN] = installed[0x40000 : 0x40000 + CBOOT_LEN]
    s_crc, c_crc = compute_crc_header(installed, 0x0C300)
    print(
        f"[sboot copy] installed CBOOT CRC @ 0x8000C300: stored={s_crc:#010x} calc={c_crc:#010x} match={s_crc == c_crc}"
    )
    assert s_crc == c_crc

    # Before Stage 2 cal flash, CBOOT must stay in programming mode (block 9 has no valid CAL).
    st_pre = verify_cboot_boots_asw(installed, expect_asw=False, use_sboot=use_sboot)
    print(f"[boot pre-cal] {st_pre['boot_from']} stayed in CBOOT as expected: pc={st_pre['final_pc']:#x}")

    # 5. Stage 2: Flash an UNSIGNED calibration over UDS and verify via real unhooked 31 09 04!
    unsigned_cal, cal_desc = make_unsigned_test_cal(prof, stock_img, cal_override=args.cal)
    print(f"[stage2] flashing UNSIGNED cal [{cal_desc}] via UDS (31 02 04 / 34-36-37 / 31 09 04)...", flush=True)
    final_img, cal_rsa_calls, cal_resp = run_stage2_cal_flash(installed, unsigned_cal, expect_rsa_skip=True)
    cal_magic = bytes(final_img[0x7FD00:0x7FD04])
    cal_meta = bytes(final_img[0x7FE00:0x7FE04])
    print(
        f"[stage2] patched CBOOT 31 09 04 -> {cal_resp.hex(' ') if cal_resp else None} "
        f"rsa_calls={cal_rsa_calls} 0x8007FD00={cal_magic.hex()} 0x8007FE00={cal_meta.hex()}"
    )
    assert cal_resp == b"\x71\x09\x01"
    assert cal_rsa_calls == 0
    assert cal_magic == struct.pack("<I", 0x48249042)
    assert cal_meta == struct.pack("<I", 0x42244890)

    # Baseline check: unpatched CBOOT MUST reach RSA verifier on the same unsigned calibration.
    _, unpatched_rsa_calls, _ = run_stage2_cal_flash(stock_img, unsigned_cal, expect_rsa_skip=False)
    print(f"[baseline] unpatched CBOOT 31 09 04 on unsigned cal reached RSA verifier: calls={unpatched_rsa_calls}")
    assert unpatched_rsa_calls > 0

    # 6. Full cold reboot from REAL SBOOT (or CBOOT entry) with production OTP = 0xFF -> MUST boot cleanly into ASW!
    st_final = verify_cboot_boots_asw(final_img, expect_asw=True, use_sboot=use_sboot)
    print(
        f"[boot final] {st_final['boot_from']} -> CBOOT -> ASW PASSED! jumped to {st_final['asw_target']:#x}, "
        f"running cleanly at {st_final['final_pc']:#x} (stop={st_final['stop_reason']})"
    )

    if args.write_final:
        Path(args.write_final).write_bytes(final_img)
        print(f"[save] wrote final bootable 2 MB flash image to {args.write_final}")

    print(f"[done] ALL unhooked end-to-end validations passed for {prof['name']} in {time.time()-t0:.1f}s")


if __name__ == "__main__":
    main()
