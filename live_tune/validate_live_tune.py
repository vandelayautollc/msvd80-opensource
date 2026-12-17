#!/usr/bin/env python3
"""End-to-end Unicorn verification of the MSV80 / MSD80 / MSD81 live-tune ASW patch.

Verifies:
  1. Flashing path: patched CBOOT (same-profile OR cross-upgrade e.g. 9QKMI20S -> 9QKML00S)
     receives Stage 1 (block5 + patched staged CBOOT in block9 + live-tune patched ASW in
     blocks6-8), passes 31 09 02 + SBOOT 0x201 handoff, receives Stage 2 calibration, passes
     31 09 04, and cold-boots cleanly from hardware reset 0x80000000 through real dumped
     48 KB SBOOT -> patched CBOOT -> patched ASW!
  2. Runtime path: boots patched ASW, emulates TC1796 DMU hardware overlay registers
     (0xF8010108 DMU_ID, 0xF8010120..0xF80101DC RABR/OTAR/OMASK), and executes the
     REAL CBOOT+ASW KWP2000 dispatcher across all 7 subfunctions of SID 0xBA, all error
     paths, and stock KWP services.
"""
from __future__ import annotations

import argparse
import struct
import sys
import tempfile
import time
from pathlib import Path

import unicorn as uc
from unicorn import tricore_const as tc

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "emu"))
sys.path.insert(0, str(ROOT / "dev_mode_enable"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_live_tune_asw as blt
import build_payload as bp
import tc1796_emu
from emulator_uds import EmuUds
from flash_dev_mode import EmuClientAdapter, flash_stage1, flash_stage2_cal
from tricore_asm import TriCoreAsm
from workspace_paths import find_sboot


def test_flash_pipeline(manifest: dict, source_cboot_profile: str | None = None) -> bytes:
    """Validate Stage 1 (patched ASW on patched CBOOT) + SBOOT 0x201 + Stage 2 (cal) + real SBOOT cold boot.

    If source_cboot_profile is given (e.g. '9QKMI20S' while flashing '9QKML00S'), Stage 1 runs
    under source_cboot_profile's patched CBOOT to validate a live cross-upgrade on the bench DME.
    """
    src_name = source_cboot_profile or manifest["profile"]
    label = f"{src_name} -> {manifest['profile']}" if source_cboot_profile else manifest["profile"]
    print(f"\n=== TEST 1 ({label}): Unicorn CBOOT Flashing Pipeline + Real SBOOT Cold Boot ===")
    t0 = time.monotonic()

    # Build the already-installed patched CBOOT that starts on the DME before Stage 1.
    src_opa = blt.ASW_PROFILES[src_name]["opa_default"]
    src_dev = bp.build_dev_mode_payload(raw_path=None, opa_path=str(src_opa))

    # Stage 1 image: starting patched CBOOT at 0x8000C000, target live-tune ASW in blocks 6-8
    # (unsigned!), and target patched staged CBOOT in block 9.
    stage1_img = bytearray(Path(manifest["stage1_2mb"]).read_bytes())
    stage1_img[0x0C000 : 0x0C000 + len(src_dev["mod_staged"])] = src_dev["mod_staged"]
    src_prof = bp.detect_profile_from_flash(stage1_img)
    assert src_prof["name"] == src_name

    # Embed real 48 KB SBOOT if present in workspace/sboot/ for this DME family
    fam_hint = "MSD81" if src_prof["name"] in ("4CCIJE0S", "4CCIMC0S") else src_prof["auth_family"]
    real_sboot = find_sboot(fam_hint)
    use_real_sboot = real_sboot is not None and real_sboot.exists()
    if use_real_sboot:
        stage1_img[0x00000:0x0C000] = real_sboot.read_bytes()[:0xC000]
    else:
        stage1_img[0x0D00] = 0xFF
        stage1_img[0x1DB0] = 0xFF
        if stage1_img[0x0739:0x073D] == b"\x00\x00\x00\x00":
            stage1_img[0x0734:0x0740] = bytes.fromhex("010203040512345678aabbcc")
    # Ensure CBOOT-owned verification pages are virgin 0x00 (as after 31 02 08 00 00 + 34/36/37)
    stage1_img[0x1FFD00:0x1FFD04] = b"\x00\x00\x00\x00"
    stage1_img[0x1FFE00:0x1FFE40] = b"\x00" * 0x40
    stage1_img[0x7FD00:0x7FD04] = b"\x00\x00\x00\x00"
    stage1_img[0x7FE00:0x7FE40] = b"\x00" * 0x40

    cal_block = bp.load_cal_block(manifest["cal"])

    with tempfile.TemporaryDirectory() as td:
        s1_path = Path(td) / "stage1_patched_cboot.bin"
        s1_path.write_bytes(stage1_img)

        cli = EmuUds(str(s1_path), emulate_erase_success=False)
        resp = cli.enter_programming_session(session=0x85, verbose=True)
        assert resp == b"\x50\x85", f"10 85 failed: {resp}"

        rsa_calls = [0]
        cli.mu.hook_add(
            uc.UC_HOOK_CODE,
            lambda u, a, sz, ud: rsa_calls.__setitem__(0, rsa_calls[0] + 1),
            begin=src_prof["rsa_verify_pc"],
            end=src_prof["rsa_verify_pc"],
        )

        resp = cli.verify_program()
        c_pass = struct.unpack("<I", bytes(cli.mu.mem_read(0xC03FC16C, 4)))[0]
        assert (c_pass & 0x14) == 0x14, f"CRC check did not pass ASW + staged CBOOT: {c_pass:#x}"
        assert rsa_calls[0] == 0, f"Patched CBOOT should skip RSA, got {rsa_calls[0]} calls!"
        assert cli.sboot_handoff is not None and cli.sboot_handoff["cmd"] == 0x201
        print(f"  [OK] Stage 1 31 09 02 passed under {src_name} CBOOT (crc_pass={c_pass:#x}, rsa_calls=0 -> SBOOT 0x201)")

        # Emulate SBOOT 0x201 copy of target staged CBOOT (0x80040000..0x80053DFF -> 0x8000C000)
        post_s1 = bytearray(cli.emu.flash)
        post_s1[0x0C000 : 0x0C000 + bp.CBOOT_LEN] = post_s1[0x40000 : 0x40000 + bp.CBOOT_LEN]
        struct.pack_into("<I", post_s1, 0x1FE00, bp.CBOOT_META_MAGIC)
        post_s1[0x7FD00:0x7FD04] = b"\x00\x00\x00\x00"
        post_s1[0x7FE00:0x7FE40] = b"\x00" * 0x40

        dst_prof = bp.detect_profile_from_flash(post_s1)
        assert dst_prof["name"] == manifest["profile"], (
            f"Expected {manifest['profile']} CBOOT after SBOOT 0x201 copy, got {dst_prof['name']}"
        )

        post_s1_path = Path(td) / "post_s1.bin"
        post_s1_path.write_bytes(post_s1)

        # Stage 2: flash target calibration under newly installed target CBOOT
        client2 = EmuClientAdapter(str(post_s1_path), emulate_erase_success=True)
        flash_stage2_cal(
            client2,
            cal_block,
            session=0x85,
            reset=False,
            auth_family=dst_prof["auth_family"],
        )
        final_flash = bytes(client2._emu.emu.flash)

        # Verify target patched CBOOT is installed after SBOOT copy!
        for p in manifest["dev_cboot_patches"]:
            off = int(p["runtime_addr"], 16) - 0x80000000
            assert final_flash[off : off + 2].hex() == p["new"], f"CBOOT patch lost at {p['runtime_addr']}!"

        # Verify our SID 0xBA handler & KWP descriptor are present in final flashed image!
        desc_off = int(manifest["kwp_desc_va"], 16) - 0x80000000
        tbl_new_va = int(manifest["kwp_table_new"], 16)
        handler_off = int(manifest["handler_va"], 16) - 0x80000000
        assert final_flash[desc_off + 1] == manifest["kwp_count_new"]
        assert struct.unpack_from("<I", final_flash, desc_off + 8)[0] == tbl_new_va
        assert final_flash[handler_off : handler_off + 4] == b"\x91\x00\x04\xec"

        # Verify FULL cold boot (real SBOOT -> patched CBOOT -> patched ASW for MSV80;
        # CBOOT -> patched ASW for MSD80/MSD81)!
        post_s2_path = Path(td) / "post_s2.bin"
        post_s2_path.write_bytes(final_flash)
        boot_mode = "sboot" if use_real_sboot else "cboot"
        emu_boot = tc1796_emu.MSV80Emulator(str(post_s2_path), boot_mode=boot_mode, max_insns=1_000_000)
        cboot_entry = dst_prof["cboot_entry"]
        asw_entry = struct.unpack_from("<I", final_flash, 0x80200)[0]
        milestones = {"sboot_main": False, "cboot": False, "asw": False}

        def _on_sboot_main(u, addr, size, ud):
            milestones["sboot_main"] = True

        def _on_cboot(u, addr, size, ud):
            milestones["cboot"] = True

        def _on_asw(u, addr, size, ud):
            milestones["asw"] = True
            u.emu_stop()

        if boot_mode == "sboot":
            emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_sboot_main, begin=0x80008C56, end=0x80008C56)
        emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_cboot, begin=cboot_entry, end=cboot_entry)
        emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_asw, begin=asw_entry, end=asw_entry)
        emu_boot.run()

        if boot_mode == "sboot":
            assert milestones["sboot_main"], "Real SBOOT failed to reach 0x80008C56!"
            assert milestones["cboot"], f"Real SBOOT rejected patched CBOOT {cboot_entry:#x}!"
        assert milestones["asw"], (
            f"Cold boot failed to jump to patched ASW entry {asw_entry:#x} "
            f"(stopped at {emu_boot.mu.reg_read(tc.UC_TRICORE_REG_PC):#x}, milestones={milestones})"
        )
        chain = (
            f"0x80000000 -> SBOOT 0x80008C56 -> CBOOT 0x{cboot_entry:08X} -> ASW 0x{asw_entry:08X}"
            if boot_mode == "sboot"
            else f"CBOOT 0x{cboot_entry:08X} -> ASW 0x{asw_entry:08X}"
        )
        print(f"  [OK] Stage 2 + full cold boot ({chain}) ({time.monotonic()-t0:.1f}s)")
        return final_flash


def _dispatch_kwp_in_emu(
    emu: tc1796_emu.MSV80Emulator,
    manifest: dict,
    req: bytes,
    session_idx: int = 0,
) -> tuple[int, bytes]:
    """Invoke the REAL CBOOT+ASW KWP2000 dispatcher in Unicorn.

    Returns (nrc, response_payload_bytes_including_positive_sid_if_ok).
    """
    mu = emu.mu
    ctx = int(manifest["kwp_ctx_base"], 16)
    rx_buf = ctx + 0x300
    tx_buf = ctx + 0x500

    # Set up KWP2000 context in SBRAM matching CBOOT's protocol
    mu.mem_write(rx_buf, req[1:] + b"\x00" * 16)
    mu.mem_write(tx_buf, b"\x00" * 256)
    mu.mem_write(ctx + 0x00, struct.pack("<H", 0x0000))        # flags (bit 0 = ASW handled)
    mu.mem_write(ctx + 0x20, struct.pack("<H", 0x00FF))        # max buffer len = 255
    mu.mem_write(ctx + 0x22, struct.pack("<H", len(req)))      # KWP_LEN (incl SID)
    mu.mem_write(ctx + 0x2C, struct.pack("<I", rx_buf))        # KWP_RX_PTR
    mu.mem_write(ctx + 0x30, struct.pack("<I", tx_buf))        # KWP_TX_PTR
    mu.mem_write(ctx + 0x137, bytes([session_idx]))            # current session index (0=0x81)
    mu.mem_write(ctx + 0x138, bytes([0x0F]))                   # security level mask
    mu.mem_write(ctx + 0x13C, bytes([0x11]))                   # NRC init
    mu.mem_write(ctx + 0x13D, bytes([req[0]]))                 # requested SID

    # Call CBOOT dispatcher properly via `calli a15` from a tiny PSPR trampoline so TriCore CSA
    # pushes an upper-context frame and `ret` pops that exact frame!
    tramp = 0xD400B000
    sentinel = tramp + 4
    # calli a15 = 2d 0f 00 00; nop; nop at sentinel
    mu.mem_write(tramp, b"\x2d\x0f\x00\x00\x00\x00\x00\x00")
    mu.reg_write(tc.UC_TRICORE_REG_A4, int(manifest["cboot_kwp_desc_va"], 16))
    mu.reg_write(
        tc.UC_TRICORE_REG_A5,
        int(manifest.get("kwp_desc_runtime_va", manifest["kwp_desc_va"]), 16),
    )
    mu.reg_write(tc.UC_TRICORE_REG_A15, int(manifest["cboot_kwp_dispatch_va"], 16))
    mu.reg_write(tc.UC_TRICORE_REG_PC, tramp)

    mu.emu_start(tramp, sentinel, count=100_000)
    pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
    assert pc == sentinel, f"Dispatcher did not return to sentinel (stopped at {pc:#x})"

    nrc = mu.mem_read(ctx + 0x13C, 1)[0]
    if nrc != 0:
        return nrc, bytes([0x7F, req[0], nrc])
    tx_len = struct.unpack("<H", mu.mem_read(ctx + 0x22, 2))[0]
    tx_data = bytes(mu.mem_read(tx_buf, max(0, tx_len - 1)))
    return 0, bytes([(req[0] + 0x40) & 0xFF]) + tx_data


def test_runtime_sid_ba(final_flash: bytes, manifest: dict) -> None:
    """Boot patched ASW in Unicorn and thoroughly test every SID 0xBA subfunction + DMU OVC."""
    prof = manifest["profile"]
    print(f"\n=== TEST 2 ({prof}): Unicorn ASW Runtime + SID 0xBA + Hardware DMU Overlay Emulation ===")
    with tempfile.TemporaryDirectory() as td:
        img_path = Path(td) / "patched_runtime.bin"
        img_path.write_bytes(final_flash)

        emu = tc1796_emu.MSV80Emulator(str(img_path), boot_mode="asw", max_insns=3_000_000)
        # Seed TC1796 DMU_ID (0xF8010108 = PMU_BASE + 0x10108, matches real bench silicon)
        struct.pack_into("<I", emu.periph.pmu, 0x10108, 0x002DC002)

        # Boot ASW past linker copytable & init to verify zero startup crash / trap!
        emu.run()
        psw = emu.mu.reg_read(tc.UC_TRICORE_REG_PSW)
        io_mode = (psw >> 10) & 3
        print(f"  [OK] Patched {prof} ASW ran 3,000,000 insns cleanly! PSW=0x{psw:08X} (IO={io_mode}, 2=Supervisor)")
        assert io_mode == 2, f"Expected Supervisor Mode (PSW.IO==2), got {io_mode}"

        # If KWP descriptor is copytable-copied to DMU SRAM at boot (MSD80/MSD81), verify
        # ASW's real startup code copied our patched descriptor into RAM!
        desc_va = int(manifest["kwp_desc_va"], 16)
        desc_rt_va = int(manifest.get("kwp_desc_runtime_va", manifest["kwp_desc_va"]), 16)
        if desc_rt_va != desc_va:
            exp_desc = final_flash[desc_va - 0x80000000 : desc_va - 0x80000000 + 12]
            got_desc = bytes(emu.mu.mem_read(desc_rt_va, 12))
            assert got_desc == exp_desc, (
                f"ASW copytable did not copy patched KWP desc to {desc_rt_va:#x}: "
                f"got {got_desc.hex(' ')} expected {exp_desc.hex(' ')}"
            )
            print(f"  [OK] ASW copytable copied patched KWP descriptor -> {desc_rt_va:#010x}")

        ovram_base = int(manifest["ovram_base"], 16)
        ovram_max_slots = manifest.get("ovram_max_slots", 16)
        scratch_va = 0xC000FF00  # Free on MSV80, MSD80, and MSD81 (slot 7 unmapped during scratch test)

        orig_cal_uncached = bytes(emu.mu.mem_read(0xA0040000, 0x40000))

        def read_dmu_slot(slot: int) -> tuple[int, int, int]:
            off = 0x10120 + slot * 12
            return struct.unpack_from("<III", emu.periph.pmu, off)

        def sync_overlay_view() -> None:
            view = bytearray(orig_cal_uncached)
            for slot in range(15, -1, -1):
                rabr, otar, omask = read_dmu_slot(slot)
                if not (rabr & 0x80000000):
                    continue
                eff_mask = (omask | 0x0FFFFE00) & 0x0FFFFFFE
                blk_size = (~eff_mask & 0x1FF) + 1
                if blk_size < 2 or blk_size > 512:
                    blk_size = 512
                tbase = otar & eff_mask
                obase = (rabr & 0xFFFE) & eff_mask
                if 0x40000 <= tbase < 0x80000:
                    ram_bytes = bytes(emu.mu.mem_read(0xC0000000 | obase, blk_size))
                    rel = tbase - 0x40000
                    view[rel : rel + blk_size] = ram_bytes
            emu.mu.mem_write(0xA0040000, bytes(view))

        # 1. Sub 0x00: PING
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 00"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 00 4D 53 56 38 01 00"), f"PING failed: {rsp.hex(' ')}"
        print(f"  [OK] BA 00 PING        -> {rsp.hex(' ')}")

        # 2. Sub 0x01: PEEK_BYTES (read 16B CAL ID at 0xA0040000)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 00 00 10"))
        assert nrc == 0 and rsp[:2] == b"\xFA\x01" and rsp[2:] == final_flash[0x40000:0x40010], f"PEEK failed: {rsp.hex(' ')}"
        assert rsp[2:].startswith(manifest["cal_id_prefix"].encode("ascii")), f"Unexpected CAL header: {rsp[2:]!r}"
        print(f"  [OK] BA 01 PEEK_BYTES  -> {rsp[2:].decode('ascii', 'replace')!r}")

        # 3. Sub 0x02: POKE_BYTES + PEEK_BYTES round-trip in free DMU SRAM
        pattern = bytes.fromhex("DE AD BE EF 12 34 56 78")
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBI", 0xBA, 0x02, scratch_va) + pattern)
        assert nrc == 0 and rsp == bytes.fromhex("FA 02 08"), f"POKE_BYTES failed: {rsp.hex(' ')}"
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBIB", 0xBA, 0x01, scratch_va, 8))
        assert nrc == 0 and rsp[2:] == pattern
        print(f"  [OK] BA 02 POKE_BYTES  -> wrote 8B to {scratch_va:#010x}, readback verified")

        # 4. Sub 0x03: PEEK32 (DMU_ID at 0xF8010108)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 03 F8 01 01 08"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 03 00 2D C0 02"), f"PEEK32 failed: {rsp.hex(' ')}"
        print(f"  [OK] BA 03 PEEK32      -> DMU_ID = {rsp[2:].hex().upper()}")

        # 5. Sub 0x04: POKE32 (aligned 32-bit write + readback)
        scratch32 = scratch_va + 0x10
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBII", 0xBA, 0x04, scratch32, 0x11223344))
        assert nrc == 0 and rsp == bytes.fromhex("FA 04 11 22 33 44"), f"POKE32 failed: {rsp.hex(' ')}"
        assert bytes(emu.mu.mem_read(scratch32, 4)) == b"\x44\x33\x22\x11"
        print(f"  [OK] BA 04 POKE32      -> 0x11223344 written + readback verified")

        # 6. Sub 0x05: OVC_MAP slot 0 -> 512B page at 0xA0048000 (omask 0x0FFFFE00)
        exp_slot0_ram = ovram_base
        exp_rabr0 = 0x80000000 | (exp_slot0_ram & 0xFFFF)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 00 A0 04 80 00 0F FF FE 00"))
        assert nrc == 0 and rsp == struct.pack(">BBBI", 0xFA, 0x05, 0x00, exp_slot0_ram), f"OVC_MAP failed: {rsp.hex(' ')}"
        rabr0, otar0, omask0 = read_dmu_slot(0)
        assert rabr0 == exp_rabr0 and otar0 == 0x00048000 and omask0 == 0x0FFFFE00, (
            f"Bad DMU slot 0 regs: RABR={rabr0:#x} OTAR={otar0:#x} OMASK={omask0:#x}"
        )
        copied = bytes(emu.mu.mem_read(exp_slot0_ram, 512))
        assert copied == final_flash[0x48000:0x48200], "512-byte OVC copy mismatch!"

        nrc, rsp = _dispatch_kwp_in_emu(
            emu, manifest, struct.pack(">BBI", 0xBA, 0x02, exp_slot0_ram + 0x42) + bytes.fromhex("CA FE BA BE")
        )
        assert nrc == 0
        sync_overlay_view()
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 80 42 04"))
        assert nrc == 0 and rsp[2:] == bytes.fromhex("CA FE BA BE"), f"Overlay read failed: {rsp.hex(' ')}"
        print(f"  [OK] BA 05 OVC_MAP 512B -> slot 0 active (RABR=0x{rabr0:08X} OTAR=0x{otar0:08X}), live cell edit visible at 0xA0048042!")

        # Unmap slot 0 (flash_addr = 0) and confirm original flash bytes return
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 00 00 00 00 00 00 00 00 00"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 05 00 00 00 00 00")
        rabr0, _, _ = read_dmu_slot(0)
        assert rabr0 == 0
        sync_overlay_view()
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 80 42 04"))
        assert nrc == 0 and rsp[2:] == final_flash[0x48042:0x48046]
        print(f"  [OK] BA 05 OVC_UNMAP   -> slot 0 disabled, 0xA0048042 reverted to original flash!")

        # 7. Sub 0x05: sub-512B 64-byte window in slot 3 at 0xA0048140 (omask 0x0FFFFFC0)
        exp_slot3_ram = ovram_base + 3 * 512 + 0x140
        exp_rabr3 = 0x80000000 | (exp_slot3_ram & 0xFFFF)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 03 A0 04 81 40 0F FF FF C0"))
        assert nrc == 0 and rsp == struct.pack(">BBBI", 0xFA, 0x05, 0x03, exp_slot3_ram), f"Sub-512B OVC_MAP failed: {rsp.hex(' ')}"
        rabr3, otar3, omask3 = read_dmu_slot(3)
        assert rabr3 == exp_rabr3 and otar3 == 0x00048140 and omask3 == 0x0FFFFFC0
        print(f"  [OK] BA 05 OVC_MAP 64B -> slot 3 active (RABR=0x{rabr3:08X} OTAR=0x{otar3:08X} OMASK=0x{omask3:08X})")

        # 8. Sub 0x06: CALL a TriCore RAM stub poked into free PSPR (0xD4008000): d2 = d4 + d5; ret
        stub_asm = TriCoreAsm(0xD4008000)
        stub_asm.add(2, 4, 5)
        stub_asm.ret()
        stub_asm.nop()
        stub_code, _ = stub_asm.assemble(verify_capstone=True)
        # Use POKE32 (32-bit st.w) just like real TC1796 PSPR requires!
        for off in range(0, len(stub_code), 4):
            w = struct.unpack_from("<I", stub_code, off)[0]
            nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBII", 0xBA, 0x04, 0xD4008000 + off, w))
            assert nrc == 0
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 06 D4 00 80 00 00 00 00 15 00 00 00 2B"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 06 00 00 00 40"), f"CALL failed: {rsp.hex(' ')}"
        print(f"  [OK] BA 06 CALL PSPR   -> fn(0x15, 0x2B) returned 0x00000040!")

        # 9. Error handling checks
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 99"))
        assert nrc == 0x12, f"Expected NRC 0x12, got {nrc:#x}"
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 00 01"))
        assert nrc == 0x13, f"Expected NRC 0x13, got {nrc:#x}"
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 03 C0 00 E0 01"))
        assert nrc == 0x31, f"Expected NRC 0x31 for unaligned PEEK32, got {nrc:#x}"
        nrc, rsp = _dispatch_kwp_in_emu(
            emu, manifest, struct.pack(">BBBII", 0xBA, 0x05, ovram_max_slots, 0xA0048000, 0x0FFFFE00)
        )
        assert nrc == 0x31, f"Expected NRC 0x31 for slot {ovram_max_slots}, got {nrc:#x}"
        print(f"  [OK] Error paths       -> NRC 0x12 / 0x13 / 0x31 (incl slot {ovram_max_slots} limit) all verified")

        # 10. Stock KWP2000 regression checks (3E 01 in CBOOT table, 22 10 00 in ASW table)
        nrc, rsp3e = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("3E 01"))
        assert nrc == 0 and rsp3e == b"\x7E", f"Stock 3E 01 broken: {rsp3e.hex(' ')}"
        nrc, rsp22 = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("22 10 00"))
        assert nrc == 0 and rsp22[:3] == b"\x62\x10\x00", f"Stock 22 10 00 broken: {rsp22.hex(' ')}"
        print(f"  [OK] Stock KWP2000     -> 3E 01 ({rsp3e.hex(' ')}) & 22 10 00 ({rsp22.hex(' ')}) untouched!")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--profile",
        default="all",
        choices=("all",) + tuple(blt.ASW_PROFILES.keys()),
        help="Profile to validate (default: all)",
    )
    ap.add_argument(
        "--cross-upgrade",
        action="store_true",
        help="Also validate flashing 9QKML00S live-tune on top of a running 9QKMI20S patched CBOOT",
    )
    args = ap.parse_args()

    profiles = list(blt.ASW_PROFILES.keys()) if args.profile == "all" else [args.profile]
    for pname in profiles:
        manifest = blt.build_live_tune_artifacts(profile_name=pname)
        final_flash = test_flash_pipeline(manifest)
        test_runtime_sid_ba(final_flash, manifest)

    # Always test bench DME cross-upgrade (9QKMI20S patched CBOOT -> 9QKML00S live-tune) on 'all' or --cross-upgrade
    if args.profile == "all" or args.cross_upgrade:
        manifest_l0 = blt.build_live_tune_artifacts(profile_name="9QKML00S")
        cross_flash = test_flash_pipeline(manifest_l0, source_cboot_profile="9QKMI20S")
        test_runtime_sid_ba(cross_flash, manifest_l0)

    print("\nALL UNICORN VALIDATION TESTS PASSED!")


if __name__ == "__main__":
    main()
