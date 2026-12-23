#!/usr/bin/env python3
"""End-to-end Unicorn verification of the MSV80 / MSV80.1 / MSD80 / MSD81 live-tune ASW v1.2 patch.

Verifies across all 7 profiles (9QKMI20S, 9RKMI20S, 9QKML00S, 9RKML00S, 4DCI8A0S, 4CCIJE0S, 4CCIMC0S):
  1. Flashing path: patched CBOOT (same-profile AND 9QKMI20S -> 9QKML00S cross-upgrade)
     receives Stage 1 (block5 + patched staged CBOOT in block9 + live-tune patched ASW in
     blocks6-8), passes 31 09 02 + SBOOT 0x201 handoff, receives Stage 2 calibration, passes
     31 09 04, and cold-boots cleanly (through real dumped 48 KB SBOOT if present in
     workspace/sboot/, else CBOOT -> patched ASW).
  2. Runtime path: boots patched ASW, uses the REAL aliased SBRAM KWP2000 buffer layout
     (OFF_RX == OFF_TX == 0xC03FC339, sec_mask = 0x01, chan_flags @ 0xC03FC548), verifies:
       - Functional 0xEF broadcast silent rejection (NRC 0x11)
       - One-time cold-boot DMU SRAM parity scrub (scrub_base..0xC000FFFF)
       - All 7 subfunctions of SID 0xBA (including 240B max aliased PEEK/POKE)
       - Machine-level interrupt masking (ICR.IE == 0 inside poke_loop & ovc_copy_loop, restored after)
       - On-chip TC1796 memory range guards, Level-2 Cks2 torque-monitoring guard, and active-slot
         overlap protection (all returning NRC 0x31 without disturbing active overlays or trapping)
       - OVC-aware Stage A & Stage B cyclic CAL_0 CRC-32 hooks + post-unmap CAL_0 CRC re-sweep
       - Full Msv80LiveClient + run_live_self_test() execution against the emulated ECU
       - Stock KWP2000 regression checks (3E 01, 22 10 00)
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
import msv80_live as ml
import tc1796_emu
from emulator_uds import EmuUds
from flash_dev_mode import EmuClientAdapter, flash_stage2_cal
from tricore_asm import TriCoreAsm
from workspace_paths import find_sboot


def _resolve_real_sboot(profile_name: str, _auth_family: str) -> Path | None:
    p = find_sboot(profile_name)
    return p if (p is not None and p.exists()) else None


def test_flash_pipeline(manifest: dict, source_cboot_profile: str | None = None) -> bytes:
    """Validate Stage 1 (patched ASW on patched CBOOT) + SBOOT 0x201 + Stage 2 (cal) + cold boot."""
    src_name = source_cboot_profile or manifest["profile"]
    label = f"{src_name} -> {manifest['profile']}" if source_cboot_profile else manifest["profile"]
    print(f"\n=== TEST 1 ({label}): Unicorn CBOOT Flashing Pipeline + Real SBOOT Cold Boot ===")
    t0 = time.monotonic()

    src_opa = blt.ASW_PROFILES[src_name]["opa_default"]
    src_dev = bp.build_dev_mode_payload(raw_path=None, opa_path=str(src_opa))

    stage1_img = bytearray(Path(manifest["stage1_2mb"]).read_bytes())
    stage1_img[0x0C000 : 0x0C000 + len(src_dev["mod_staged"])] = src_dev["mod_staged"]
    src_prof = bp.detect_profile_from_flash(stage1_img)
    assert src_prof["name"] == src_name

    real_sboot = _resolve_real_sboot(manifest["profile"], src_prof["auth_family"])
    if real_sboot is not None:
        stage1_img[0x00000:0x0C000] = real_sboot.read_bytes()[:0x0C000]
    else:
        stage1_img[0x0D00] = 0xFF
        stage1_img[0x1DB0] = 0xFF
        if stage1_img[0x0739:0x073D] == b"\x00\x00\x00\x00":
            stage1_img[0x0734:0x0740] = bytes.fromhex("010203040512345678aabbcc")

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

        cli.verify_program()
        c_pass = struct.unpack("<I", bytes(cli.mu.mem_read(0xC03FC16C, 4)))[0]
        assert (c_pass & 0x14) == 0x14, f"CRC check did not pass ASW + staged CBOOT: {c_pass:#x}"
        assert rsa_calls[0] == 0, f"Patched CBOOT should skip RSA, got {rsa_calls[0]} calls!"
        assert cli.sboot_handoff is not None and cli.sboot_handoff["cmd"] == 0x201
        print(f"  [OK] Stage 1 31 09 02 passed under {src_name} CBOOT (crc_pass={c_pass:#x}, rsa_calls=0 -> SBOOT 0x201)")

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

        client2 = EmuClientAdapter(str(post_s1_path), emulate_erase_success=True)
        flash_stage2_cal(
            client2,
            cal_block,
            session=0x85,
            reset=False,
            auth_family=dst_prof["auth_family"],
        )
        final_flash = bytes(client2._emu.emu.flash)

        for p in manifest["dev_cboot_patches"]:
            off = int(p["runtime_addr"], 16) - 0x80000000
            assert final_flash[off : off + 2].hex() == p["new"], f"CBOOT patch lost at {p['runtime_addr']}!"

        desc_off = int(manifest["kwp_desc_va"], 16) - 0x80000000
        tbl_new_va = int(manifest["kwp_table_new"], 16)
        handler_off = int(manifest["handler_va"], 16) - 0x80000000
        assert final_flash[desc_off + 1] == manifest["kwp_count_new"]
        assert struct.unpack_from("<I", final_flash, desc_off + 8)[0] == tbl_new_va
        assert final_flash[handler_off : handler_off + 4] == b"\x91\x00\x04\xec"

        post_s2_path = Path(td) / "post_s2.bin"
        post_s2_path.write_bytes(final_flash)
        boot_mode = "sboot" if real_sboot is not None else "cboot"
        emu_boot = tc1796_emu.MSV80Emulator(str(post_s2_path), boot_mode=boot_mode, max_insns=1_200_000)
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
            emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_sboot_main, begin=0x80008360, end=0x800083A0)
        emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_cboot, begin=cboot_entry, end=cboot_entry)
        emu_boot.mu.hook_add(uc.UC_HOOK_CODE, _on_asw, begin=asw_entry, end=asw_entry)
        emu_boot.run()

        if boot_mode == "sboot":
            assert milestones["sboot_main"], "Real SBOOT failed to reach DMU init!"
            assert milestones["cboot"], f"Real SBOOT rejected patched CBOOT {cboot_entry:#x}!"
        assert milestones["asw"], (
            f"Cold boot failed to jump to patched ASW entry {asw_entry:#x} "
            f"(stopped at {emu_boot.mu.reg_read(tc.UC_TRICORE_REG_PC):#x}, milestones={milestones})"
        )
        chain = (
            f"0x80000000 -> SBOOT ({real_sboot.name}) -> CBOOT 0x{cboot_entry:08X} -> ASW 0x{asw_entry:08X}"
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
    sec_mask: int = 0x01,
    functional: bool = False,
) -> tuple[int, bytes]:
    """Invoke the REAL CBOOT+ASW KWP2000 dispatcher using hardware's exact aliased SBRAM buffer!

    Hardware SBRAM layout verified from CBOOT disassembly and live silicon:
      0xC03FC338 = SID byte
      0xC03FC339 = shared RX & TX payload buffer (254 bytes: 0xC03FC339..0xC03FC436)
      0xC03FC437 = session_idx (must never be clobbered by TX/RX!)
      0xC03FC438 = sec_mask (0x01 in unauthenticated DefaultSession 0x81)
      0xC03FC43C = NRC
      0xC03FC43D = requested SID
      0xC03FC548 = channel flags (bit 8 = 0x0100 when functionally addressed to 0xEF)
    """
    assert 1 <= len(req) <= 255
    mu = emu.mu
    ctx = int(manifest["kwp_ctx_base"], 16)
    shared_buf = ctx + 0x39  # 0xC03FC339

    mu.mem_write(ctx + 0x38, bytes([req[0]]))
    mu.mem_write(shared_buf, req[1:])
    mu.mem_write(ctx + 0x00, struct.pack("<H", 0x00C0))
    mu.mem_write(ctx + 0x20, struct.pack("<H", 0x00FF))
    mu.mem_write(ctx + 0x22, struct.pack("<H", len(req)))
    mu.mem_write(ctx + 0x2C, struct.pack("<I", shared_buf))  # OFF_RX
    mu.mem_write(ctx + 0x30, struct.pack("<I", shared_buf))  # OFF_TX (aliased!)
    mu.mem_write(ctx + 0x137, bytes([session_idx]))
    mu.mem_write(ctx + 0x138, bytes([sec_mask]))
    mu.mem_write(ctx + 0x13C, bytes([0x11]))
    mu.mem_write(ctx + 0x13D, bytes([req[0]]))
    mu.mem_write(ctx + 0x248, struct.pack("<H", 0x0100 if functional else 0x0000))

    tramp = 0xD400B000
    sentinel = tramp + 4
    mu.mem_write(tramp, b"\x2d\x0f\x00\x00\x00\x00\x00\x00")
    mu.reg_write(tc.UC_TRICORE_REG_A4, int(manifest["cboot_kwp_desc_va"], 16))
    mu.reg_write(
        tc.UC_TRICORE_REG_A5,
        int(manifest.get("kwp_desc_runtime_va", manifest["kwp_desc_va"]), 16),
    )
    mu.reg_write(tc.UC_TRICORE_REG_A15, int(manifest["cboot_kwp_dispatch_va"], 16))
    mu.reg_write(tc.UC_TRICORE_REG_PC, tramp)

    mu.emu_start(tramp, sentinel, count=200_000)
    pc = mu.reg_read(tc.UC_TRICORE_REG_PC)
    assert pc == sentinel, f"Dispatcher did not return to sentinel (stopped at {pc:#x}, stop_reason={emu.stop_reason})"
    assert not emu.stop_reason, f"CPU faulted during KWP dispatch: {emu.stop_reason}"

    assert mu.mem_read(ctx + 0x137, 1)[0] == session_idx, "Aliased buffer overflowed into session_idx!"
    assert mu.mem_read(ctx + 0x138, 1)[0] == sec_mask, "Aliased buffer overflowed into sec_mask!"

    nrc = mu.mem_read(ctx + 0x13C, 1)[0]
    if nrc != 0:
        return nrc, bytes([0x7F, req[0], nrc])
    tx_len = struct.unpack("<H", mu.mem_read(ctx + 0x22, 2))[0]
    tx_data = bytes(mu.mem_read(shared_buf, max(0, tx_len - 1)))
    return 0, bytes([(req[0] + 0x40) & 0xFF]) + tx_data


class _EmuLiveTransport:
    """In-memory UDS transport adapter connecting Msv80LiveClient directly to Unicorn + OVC sync."""

    def __init__(self, emu: tc1796_emu.MSV80Emulator, manifest: dict, sync_cb) -> None:
        self.emu = emu
        self.manifest = manifest
        self.sync_cb = sync_cb

    def request(self, req: bytes, timeout: float = 2.0) -> bytes:
        del timeout
        _, rsp = _dispatch_kwp_in_emu(self.emu, self.manifest, req)
        if len(req) >= 2 and req[0] == 0xBA and req[1] in (0x02, 0x04, 0x05):
            self.sync_cb()
        return rsp

    def close(self) -> None:
        pass


def test_runtime_sid_ba(final_flash: bytes, manifest: dict) -> None:
    """Boot patched ASW in Unicorn and verify all SID 0xBA v1.2 hardening invariants + DMU OVC."""
    prof = manifest["profile"]
    print(f"\n=== TEST 2 ({prof}): Unicorn ASW Runtime + Hardened SID 0xBA v1.2 + DMU Overlay ===")
    with tempfile.TemporaryDirectory() as td:
        img_path = Path(td) / "patched_runtime.bin"
        img_path.write_bytes(final_flash)

        emu = tc1796_emu.MSV80Emulator(str(img_path), boot_mode="asw", max_insns=3_000_000)
        struct.pack_into("<I", emu.periph.pmu, 0x10108, 0x002DC002)

        emu.run()
        assert not emu.stop_reason, f"ASW boot stopped unexpectedly: {emu.stop_reason}"
        psw = emu.mu.reg_read(tc.UC_TRICORE_REG_PSW)
        io_mode = (psw >> 10) & 3
        print(f"  [OK] Patched {prof} ASW ran 3,000,000 insns cleanly! PSW=0x{psw:08X} (IO={io_mode}, 2=Supervisor)")
        assert io_mode == 2, f"Expected Supervisor Mode (PSW.IO==2), got {io_mode}"

        # Simulate post-boot background CRC completion & enable global IE=1 (as in live OSEK task)
        emu.mu.mem_write(0xC03FC168, struct.pack("<I", 0x0F))
        emu.mu.mem_write(0xC03FC16C, struct.pack("<I", 0x0F))
        emu.mu.reg_write(tc.UC_TRICORE_REG_ICR, 0x00000100)  # IE = 1, CCPN = 0

        desc_va = int(manifest["kwp_desc_va"], 16)
        desc_rt_va = int(manifest.get("kwp_desc_runtime_va", manifest["kwp_desc_va"]), 16)
        if desc_rt_va != desc_va:
            exp_desc = final_flash[desc_va - 0x80000000 : desc_va - 0x80000000 + 12]
            got_desc = bytes(emu.mu.mem_read(desc_rt_va, 12))
            assert got_desc == exp_desc
            print(f"  [OK] ASW copytable copied patched KWP descriptor -> {desc_rt_va:#010x}")

        ovram_base = int(manifest["ovram_base"], 16)
        ovram_max_slots = manifest.get("ovram_max_slots", 16)
        scrub_base = int(manifest["scrub_base"], 16)
        scratch_va = int(manifest["scratch_base"], 16)
        labels = {k: int(v, 16) for k, v in manifest["labels"].items()}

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

        # Install machine-level IRQ-atomicity hooks on poke_loop & ovc_copy_loop!
        irq_masked_checks = {"poke_loop": 0, "ovc_copy_loop": 0}

        def _assert_ie_disabled(tag: str):
            def _cb(u, addr, size, ud):
                icr = u.reg_read(tc.UC_TRICORE_REG_ICR)
                assert (icr & 0x100) == 0, f"ICR.IE was NOT masked inside {tag} (ICR={icr:#x})!"
                irq_masked_checks[tag] += 1
            return _cb

        emu.mu.hook_add(uc.UC_HOOK_CODE, _assert_ie_disabled("poke_loop"), begin=labels["poke_loop"], end=labels["poke_loop"])
        emu.mu.hook_add(uc.UC_HOOK_CODE, _assert_ie_disabled("ovc_copy_loop"), begin=labels["ovc_copy_loop"], end=labels["ovc_copy_loop"])

        # 0. Verify functional 0xEF broadcast returns NRC 0x11 (silent) BEFORE even touching DMU scrub!
        scrub_len = 0xC0010000 - scrub_base
        emu.mu.mem_write(scrub_base, b"\xA5" * scrub_len)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 00"), functional=True)
        assert nrc == 0x11, f"Functional 0xEF should return NRC 0x11 (silent), got {nrc:#x}"
        assert bytes(emu.mu.mem_read(scrub_base, 16)) == b"\xA5" * 16
        print("  [OK] Functional 0xEF   -> rejected with NRC 0x11 (CBOOT suppresses broadcast reply)")

        # 1. Sub 0x00: PING v1.2 + verify one-time cold-boot DMU SRAM parity scrub!
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 00"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 00 4D 53 56 38 01 02"), f"PING failed: {rsp.hex(' ')}"
        assert bytes(emu.mu.mem_read(scrub_base, scrub_len)) == b"\x00" * scrub_len, "Cold-boot OVRAM scrub failed!"
        rabr0, _, omask0 = read_dmu_slot(0)
        assert rabr0 == 0 and omask0 == 0x0FFFFE00, f"Unexpected scrub latch: RABR0={rabr0:#x} OMASK0={omask0:#x}"
        print(f"  [OK] BA 00 PING + SCRUB-> {rsp.hex(' ')} (scrubbed {scrub_base:#010x}..0xC000FFFF once)")

        # 2. Sub 0x01: PEEK_BYTES (read 16B CAL ID at 0xA0040000)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 00 00 10"))
        assert nrc == 0 and rsp[:2] == b"\xFA\x01" and rsp[2:] == final_flash[0x40000:0x40010]
        assert rsp[2:].startswith(manifest["cal_id_prefix"].encode("ascii"))
        print(f"  [OK] BA 01 PEEK_BYTES  -> {rsp[2:].decode('ascii', 'replace')!r}")

        # 3. Sub 0x02: Max 240B atomic POKE_BYTES + PEEK_BYTES on aliased buffer, verify ICR.IE restored
        pat240 = bytes(((i * 17) ^ 0x5C) & 0xFF for i in range(240))
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBI", 0xBA, 0x02, scratch_va) + pat240)
        assert nrc == 0 and rsp == bytes.fromhex("FA 02 F0"), f"240B POKE_BYTES failed: {rsp.hex(' ')}"
        assert irq_masked_checks["poke_loop"] >= 240, "poke_loop did not execute with ICR.IE==0!"
        assert (emu.mu.reg_read(tc.UC_TRICORE_REG_ICR) & 0x100) != 0, "ICR.IE was not restored after POKE_BYTES!"
        nrc, _ = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 00"))
        assert nrc == 0
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBIB", 0xBA, 0x01, scratch_va, 240))
        assert nrc == 0 and rsp[2:] == pat240, "Scratch data lost or corrupted!"
        print(f"  [OK] BA 02 POKE_BYTES  -> atomic 240B write to {scratch_va:#010x} (ICR.IE=0 verified, restored IE=1)")

        # 4. Sub 0x03 & 0x04: PEEK32 & POKE32
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 03 F8 01 01 08"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 03 00 2D C0 02")
        scratch32 = scratch_va + 0x100
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBII", 0xBA, 0x04, scratch32, 0x11223344))
        assert nrc == 0 and rsp == bytes.fromhex("FA 04 11 22 33 44")
        print("  [OK] BA 03/04 PEEK/POKE32 -> DMU_ID = 002DC002, 32-bit RAM write + readback OK")

        # 5. Sub 0x05: OVC_MAP 512B + atomic copy check + unmap
        exp_slot0_ram = ovram_base
        exp_rabr0 = 0x80000000 | (exp_slot0_ram & 0xFFFF)
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 00 A0 04 80 00 0F FF FE 00"))
        assert nrc == 0 and rsp == struct.pack(">BBBI", 0xFA, 0x05, 0x00, exp_slot0_ram)
        assert irq_masked_checks["ovc_copy_loop"] >= 128, "ovc_copy_loop did not execute with ICR.IE==0!"
        assert (emu.mu.reg_read(tc.UC_TRICORE_REG_ICR) & 0x100) != 0, "ICR.IE was not restored after OVC_MAP!"
        rabr0, otar0, omask0 = read_dmu_slot(0)
        assert rabr0 == exp_rabr0 and otar0 == 0x00048000 and omask0 == 0x0FFFFE00

        nrc, _ = _dispatch_kwp_in_emu(
            emu, manifest, struct.pack(">BBI", 0xBA, 0x02, exp_slot0_ram + 0x42) + bytes.fromhex("CA FE BA BE")
        )
        assert nrc == 0
        sync_overlay_view()
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 80 42 04"))
        assert nrc == 0 and rsp[2:] == bytes.fromhex("CA FE BA BE")

        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 00 00 00 00 00 00 00 00 00"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 05 00 00 00 00 00")
        sync_overlay_view()
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 01 A0 04 80 42 04"))
        assert nrc == 0 and rsp[2:] == final_flash[0x48042:0x48046]
        print("  [OK] BA 05 OVC_MAP     -> atomic 512B map/edit/unmap verified (ICR.IE=0 during copy)")

        # 6. Sub 0x05: 64B sub-window in slot 3 + active-slot overlap protection!
        exp_slot3_ram = ovram_base + 3 * 512 + 0x140
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 03 A0 04 81 40 0F FF FF C0"))
        assert nrc == 0 and rsp == struct.pack(">BBBI", 0xFA, 0x05, 0x03, exp_slot3_ram)
        nrc, _ = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 02 A0 04 80 00 0F FF FF C0"))
        assert nrc == 0, f"Disjoint 64B sub-window on same 512B page should succeed, got NRC {nrc:#x}"
        nrc, _ = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 00 A0 04 80 00 0F FF FE 00"))
        assert nrc == 0x31, f"Overlapping active OVC window should return NRC 0x31, got {nrc:#x}"
        _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 02 00 00 00 00 00 00 00 00"))
        _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 05 03 00 00 00 00 00 00 00 00"))
        print("  [OK] OVC overlap guard -> disjoint 64B allowed, overlapping 512B rejected with NRC 0x31")

        # 7. Sub 0x06: CALL PSPR stub
        stub_asm = TriCoreAsm(0xD4008000)
        stub_asm.add(2, 4, 5)
        stub_asm.ret()
        stub_asm.nop()
        stub_code, _ = stub_asm.assemble(verify_capstone=True)
        for off in range(0, len(stub_code), 4):
            w = struct.unpack_from("<I", stub_code, off)[0]
            nrc, _ = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBII", 0xBA, 0x04, 0xD4008000 + off, w))
            assert nrc == 0
        nrc, rsp = _dispatch_kwp_in_emu(emu, manifest, bytes.fromhex("BA 06 D4 00 80 00 00 00 00 15 00 00 00 2B"))
        assert nrc == 0 and rsp == bytes.fromhex("FA 06 00 00 00 40")
        print("  [OK] BA 06 CALL PSPR   -> fn(0x15, 0x2B) = 0x00000040")

        # 8. Comprehensive on-chip hardware safety / address-range / L2 Cks2 rejection tests!
        l2_s, _ = struct.unpack_from("<II", final_flash, 0x40418)
        l2_page = 0xA0000000 | (l2_s & 0x001FFE00)
        bad_requests = [
            ("unknown_sub", bytes.fromhex("BA 99"), 0x12),
            ("short_1B", bytes.fromhex("BA"), 0x13),
            ("ping_extra", bytes.fromhex("BA 00 01"), 0x13),
            ("peek_sfr_8bit", bytes.fromhex("BA 01 F8 01 01 08 04"), 0x31),
            ("peek_unmapped", bytes.fromhex("BA 01 50 00 00 00 04"), 0x31),
            ("peek_pspr_past_48k", bytes.fromhex("BA 01 D4 00 C0 00 04"), 0x31),
            ("peek_wraparound", bytes.fromhex("BA 01 FF FF FF FC 08"), 0x31),
            ("poke_pflash", bytes.fromhex("BA 02 A0 04 80 42 12 34"), 0x31),
            ("poke_pspr_8bit", bytes.fromhex("BA 02 D4 00 80 00 12 34"), 0x31),
            ("poke_kwp_self_ctx", bytes.fromhex("BA 02 C0 3F C3 39 12 34"), 0x31),
            ("poke_sfr_8bit", bytes.fromhex("BA 02 F8 01 01 20 00 00"), 0x31),
            ("peek32_unaligned", bytes.fromhex("BA 03 C0 00 EE 02"), 0x31),
            ("peek32_unmapped", bytes.fromhex("BA 03 50 00 00 00"), 0x31),
            ("poke32_pflash", bytes.fromhex("BA 04 80 08 00 00 00 00 00 00"), 0x31),
            ("poke32_biv_protected", bytes.fromhex("BA 04 D4 00 00 00 00 00 00 00"), 0x31),
            ("poke32_btv_protected", bytes.fromhex("BA 04 D4 00 0C 00 00 00 00 00"), 0x31),
            ("ovc_slot_limit", struct.pack(">BBBII", 0xBA, 0x05, ovram_max_slots, 0xA0048000, 0x0FFFFE00), 0x31),
            ("ovc_cboot_protected", bytes.fromhex("BA 05 00 80 00 C0 00 0F FF FE 00"), 0x31),
            ("ovc_bad_omask", bytes.fromhex("BA 05 00 A0 04 80 00 0F FF FE A0"), 0x31),
            ("ovc_misaligned_64B", bytes.fromhex("BA 05 00 A0 04 80 20 0F FF FF C0"), 0x31),
            ("ovc_l2_cks2_overlap", struct.pack(">BBBII", 0xBA, 0x05, 0, l2_page, 0x0FFFFE00), 0x31),
            ("call_null", bytes.fromhex("BA 06 00 00 00 00 00 00 00 00 00 00 00 00"), 0x31),
            ("call_odd", bytes.fromhex("BA 06 D4 00 80 01 00 00 00 00 00 00 00 00"), 0x31),
            ("call_nonexec_sram", bytes.fromhex("BA 06 C0 00 EE 00 00 00 00 00 00 00 00 00"), 0x31),
            ("call_protected_biv", bytes.fromhex("BA 06 D4 00 00 00 00 00 00 00 00 00 00 00"), 0x31),
        ]
        for case_name, req, exp_nrc in bad_requests:
            nrc, _ = _dispatch_kwp_in_emu(emu, manifest, req)
            assert nrc == exp_nrc, f"{prof} {case_name}: expected NRC {exp_nrc:#x}, got {nrc:#x}"
        print(f"  [OK] Hardware guards   -> all {len(bad_requests)} invalid/unsafe requests cleanly rejected (incl L2 @ {l2_page:#010x})")

        # 9. Verify v1.2 OVC-aware cyclic CAL_0 CRC-32 hooks (Stage A + Stage B + unmap CAL_0 re-sweep)!
        c10c_fn = struct.unpack("<I", bytes(emu.mu.mem_read(0x8000C10C, 4)))[0]
        emu.mu.mem_write(0x80001DB0, b"\xFF")

        def _call_hook(hook_va: int, a15_val: int = 0) -> int:
            tramp = 0xD400AF00
            emu.mu.mem_write(tramp, b"\x2d\x0e\x00\x00\x00\x00\x00\x00")
            emu.mu.reg_write(tc.UC_TRICORE_REG_A14, hook_va)
            emu.mu.reg_write(tc.UC_TRICORE_REG_A15, a15_val)
            emu.mu.reg_write(tc.UC_TRICORE_REG_PC, tramp)
            emu.mu.emu_start(tramp, tramp + 4, count=50_000)
            assert emu.mu.reg_read(tc.UC_TRICORE_REG_PC) == tramp + 4
            return emu.mu.reg_read(tc.UC_TRICORE_REG_D2)

        emu.mu.mem_write(0xC03FC16C, struct.pack("<I", 0x07))
        assert _call_hook(labels["stage_a_ovc_crc_hook"], c10c_fn) == 0x07
        assert _call_hook(labels["stage_b_ovc_gate_hook"]) == 0xFF

        nrc, _ = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBBII", 0xBA, 0x05, 0, 0xA0048000, 0x0FFFFE00))
        assert nrc == 0
        sync_overlay_view()
        assert _call_hook(labels["stage_a_ovc_crc_hook"], c10c_fn) == 0x0F
        assert _call_hook(labels["stage_b_ovc_gate_hook"]) == 0x00
        emu.mu.mem_write(0xC03FC16C, struct.pack("<I", 0x03))
        assert _call_hook(labels["stage_a_ovc_crc_hook"], c10c_fn) == 0x03

        emu.mu.mem_write(0xC03FC160, struct.pack("<I", 0x00))
        emu.mu.mem_write(0xC03FC168, struct.pack("<I", 0x0F))
        nrc, _ = _dispatch_kwp_in_emu(emu, manifest, struct.pack(">BBBII", 0xBA, 0x05, 0, 0, 0))
        assert nrc == 0
        sync_overlay_view()
        c_start = struct.unpack("<I", bytes(emu.mu.mem_read(0xC03FC160, 4)))[0]
        c_done = struct.unpack("<I", bytes(emu.mu.mem_read(0xC03FC168, 4)))[0]
        assert (c_start & 0x08) == 0x08 and (c_done & 0x08) == 0x00, (
            f"Unmap failed to restart CAL_0 CRC sweep: start={c_start:#x}, done={c_done:#x}"
        )
        emu.mu.mem_write(0xC03FC160, struct.pack("<I", 0x00))
        emu.mu.mem_write(0xC03FC168, struct.pack("<I", 0x0F))
        emu.mu.mem_write(0xC03FC16C, struct.pack("<I", 0x0F))
        print("  [OK] Cyclic CAL_0 CRC  -> Stage A/B OVC-aware hooks & unmap CAL_0 re-sweep verified!")

        # 10. Full Msv80LiveClient + run_live_self_test() integration against emulated ECU!
        live_cli = ml.Msv80LiveClient.__new__(ml.Msv80LiveClient)
        live_cli.uds = _EmuLiveTransport(emu, manifest, sync_overlay_view)
        live_cli.io_chunk_size = 240
        live_cli._target_info = None
        assert live_cli.peek(0xF8010108, 4) == b"\x02\xc0\x2d\x00"
        try:
            live_cli.live_edit_cal(0xA0000000 | (l2_s & 0x001FFFFF), b"\x00\x00")
            raise AssertionError("live_edit_cal should have rejected Level-2 Cks2 edit!")
        except ValueError:
            pass
        ml.run_live_self_test(live_cli)

        # 11. Stock KWP2000 regression checks (3E 01 in CBOOT table, 22 10 00 in ASW table)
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

    if args.profile == "all" or args.cross_upgrade:
        manifest_l0 = blt.build_live_tune_artifacts(profile_name="9QKML00S")
        cross_flash = test_flash_pipeline(manifest_l0, source_cboot_profile="9QKMI20S")
        test_runtime_sid_ba(cross_flash, manifest_l0)

    print("\nALL UNICORN VALIDATION TESTS PASSED!")


if __name__ == "__main__":
    main()
