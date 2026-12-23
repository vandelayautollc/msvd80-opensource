#!/usr/bin/env python3
"""Build MSV80 / MSV80.1 / MSD80 / MSD81 ASW with KWP2000 SID 0xBA Live-Tune & Peek/Poke Service.

What this patches in ASW (blocks 6-8 only; CBOOT & CAL untouched):
  1. Copies the ASW KWP2000 service table to free ASW PFLASH and appends SID 0xBA
     (allowed in all 4 sessions).
  2. Updates the ASW KWP2000 descriptor (in PFLASH ROM on MSV80/MSV80.1, or copytable
     ROM init source on MSD80/MSD81):
       - +0x01: service count + 1
       - +0x08: table pointer -> relocated table
  3. Places the Capstone-verified TriCore 1.3 handler (+0x200 after table, v1.2 hardened) supporting:
       BA 00                          -> PING ("MSV8" + v1.2)
       BA 01 <addr:u32> <len:u8>      -> PEEK_BYTES (1..240 bytes from valid Flash/RAM)
       BA 02 <addr:u32> <data[1..240]>-> POKE_BYTES (atomic IRQ-masked RAM write + dsync/isync)
       BA 03 <addr:u32>               -> PEEK32 (aligned 32-bit bus read, Flash/RAM/SFR-safe)
       BA 04 <addr:u32> <val:u32>     -> POKE32 (aligned 32-bit bus write + readback, RAM/free-PSPR/SFR-safe)
       BA 05 <slot:u8> <flash:u32> <omask:u32>
                                      -> OVC_MAP (atomic TC1796 DMU overlay setup using
                                         512-byte slots in free DMU SRAM, guarded against
                                         SBOOT/CBOOT, Level-2 Cks2 torque-mon, misaligned
                                         masks, and overlapping active slots; flash=0 disables
                                         and automatically re-queues clean CAL_0 CRC-32 sweep)
       BA 06 <code:u32> <a0:u32> <a1:u32>
                                      -> CALL (calli code(d4=a0, d5=a1) -> return d2;
                                         run code in free PSPR 0xD4002000..0xD400BFFF or PFLASH)
  4. Hooks ASW's Stage A (boot-time Level-2) and Stage B (10-second cyclic) CBOOT CAL_0
     CRC-32 checks so active DMU OVC calibration overlays take the OEM dev-ECU exemption
     branch while keeping SBOOT/CBOOT/ASW CRC checks 100% active (and 100% stock CAL_0
     CRC checking whenever no OVC slot is active).
  5. Recalculates ASW CRC-32/MPEG-2 at 0x80080304.
  6. Packages a dev-mode-preserving Stage 1 flash image (keeping patched staged CBOOT
     in block 9 so 31 09 02 + SBOOT 0x201 copy keeps dev-mode CBOOT permanently intact).
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dev_mode_enable"))
sys.path.insert(0, str(ROOT / "xdf"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_payload as bp
import msv80_crc
from tricore_asm import TriCoreAsm, _b, disasm_listing
from workspace_paths import build_dir, daten_path

FLASH_BASE = 0x80000000

# Verified MSV80 / MSV80.1 / MSD80 / MSD81 ASW profiles
ASW_PROFILES: dict[str, dict] = {
    "9QKMI20S": {
        "program_id": "7602220A",
        "opa_default": daten_path("MSV80", "program_0pa", "7602220A.0pa"),
        "cal_default": daten_path("MSV80", "cal_0da", "S8608329.0da"),
        "cal_id_prefix": "CA9QKMI2",
        "cboot_kwp_desc_va": 0x80018990,
        "cboot_kwp_dispatch_va": 0x800154DA,
        "kwp_desc_va": 0x80080D54,
        "kwp_desc_runtime_va": 0x80080D54,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x80087F60,
        "kwp_orig_table_desc_ptr": 0x80087F60,
        "kwp_new_table_va": 0x801C1000,
        "handler_va": 0x801C1200,
        "ovram_base": 0xC000C000,  # 16 x 512 B = 0xC000C000..0xC000DFFF (free DMU SRAM)
        "ovram_max_slots": 16,
        "scrub_base": 0xC000C000,  # Scrubs 0xC000C000..0xC000FFFF (OVRAM + 8 KB scratch) once after cold reset
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x8011ED9A,
        "stage_b_crc_va": 0x80163876,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "9RKMI20S": {
        "program_id": "7602216A",
        "opa_default": daten_path("MSV801", "program_0pa", "7602216A.0pa"),
        "cal_default": daten_path("MSV801", "cal_0da", "S7602629.0da"),
        "cal_id_prefix": "CA9RKMI2",
        "cboot_kwp_desc_va": 0x80018990,
        "cboot_kwp_dispatch_va": 0x800154DA,
        "kwp_desc_va": 0x80080D54,
        "kwp_desc_runtime_va": 0x80080D54,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x80087F60,
        "kwp_orig_table_desc_ptr": 0x80087F60,
        "kwp_new_table_va": 0x801C1000,
        "handler_va": 0x801C1200,
        "ovram_base": 0xC000C000,  # 16 x 512 B = 0xC000C000..0xC000DFFF (free DMU SRAM)
        "ovram_max_slots": 16,
        "scrub_base": 0xC000C000,
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x8011ED9A,
        "stage_b_crc_va": 0x80163876,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "9QKML00S": {
        "program_id": "7639564A",
        "opa_default": daten_path("MSV80", "program_0pa", "7639564A.0pa"),
        "cal_default": daten_path("MSV80", "cal_0da", "S8614163.0da"),
        "cal_id_prefix": "CA9QKML0",
        "cboot_kwp_desc_va": 0x80018050,
        "cboot_kwp_dispatch_va": 0x800114EA,
        "kwp_desc_va": 0x800825D4,
        "kwp_desc_runtime_va": 0x800825D4,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x800884E0,
        "kwp_orig_table_desc_ptr": 0x800884E0,
        "kwp_new_table_va": 0x801D5000,  # Blank ASW PFLASH: 0x801D4288..0x801FFBFF (outside L2 ranges)
        "handler_va": 0x801D5200,
        "ovram_base": 0xC000C000,  # 16 x 512 B = 0xC000C000..0xC000DFFF (DMU SRAM ends at 0xC0006304)
        "ovram_max_slots": 16,
        "scrub_base": 0xC000C000,
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x80134DAE,
        "stage_b_crc_va": 0x80159878,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "9RKML00S": {
        "program_id": "7639647A",
        "opa_default": daten_path("MSV801", "program_0pa", "7639647A.0pa"),
        "cal_default": daten_path("MSV801", "cal_0da", "S8614019.0da"),
        "cal_id_prefix": "CA9RKML0",
        "cboot_kwp_desc_va": 0x80018050,
        "cboot_kwp_dispatch_va": 0x800114EA,
        "kwp_desc_va": 0x800825D4,
        "kwp_desc_runtime_va": 0x800825D4,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x800884E0,
        "kwp_orig_table_desc_ptr": 0x800884E0,
        "kwp_new_table_va": 0x801D5000,  # Blank ASW PFLASH: 0x801D4288..0x801FFBFF (outside L2 ranges)
        "handler_va": 0x801D5200,
        "ovram_base": 0xC000C000,  # 16 x 512 B = 0xC000C000..0xC000DFFF (DMU SRAM ends at 0xC0006304)
        "ovram_max_slots": 16,
        "scrub_base": 0xC000C000,
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x80134DAE,
        "stage_b_crc_va": 0x80159878,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "4DCI8A0S": {
        "program_id": "7611397A",
        "opa_default": daten_path("MSD80", "program_0pa", "7611397A.0pa"),
        "cal_default": daten_path("MSD80", "cal_0da", "S7626159.0da"),
        "cal_id_prefix": "CA4DCI8A",
        "cboot_kwp_desc_va": 0x80018894,
        "cboot_kwp_dispatch_va": 0x8001540E,
        "kwp_desc_va": 0x801F30C8,          # Copytable ROM init -> copied to 0xC00052F8 at boot
        "kwp_desc_runtime_va": 0xC00052F8,
        "kwp_orig_count": 0x15,             # 21 services in stock MSD80 I8A0S ASW
        "kwp_orig_table_va": 0x801FA88C,    # Copytable ROM init -> copied to 0xC000CABC at boot
        "kwp_orig_table_desc_ptr": 0xC000CABC,
        "kwp_new_table_va": 0x801FF000,     # Blank ASW PFLASH: 0x801FE448..0x801FFBFF (6 KB)
        "handler_va": 0x801FF200,
        "ovram_base": 0xC000F000,           # 8 x 512 B = 0xC000F000..0xC000FFFF (DMU SRAM ends at 0xC000E784)
        "ovram_max_slots": 8,
        "scrub_base": 0xC000EE00,           # Scrubs 0xC000EE00..0xC000FFFF (512 B scratch + 4 KB OVRAM)
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x801489E6,
        "stage_b_crc_va": 0x801958FA,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "4CCIJE0S": {
        "program_id": "7616431A",
        "opa_default": daten_path("MSD81", "program_0pa", "7616431A.0pa"),
        "cal_default": daten_path("MSD81", "cal_0da", "S7617681.0da"),
        "cal_id_prefix": "CA4CCIJE",
        "cboot_kwp_desc_va": 0x80016CCC,
        "cboot_kwp_dispatch_va": 0x80010130,
        "kwp_desc_va": 0x801F1F1C,          # Copytable ROM init -> copied to 0xC0006B68 at boot
        "kwp_desc_runtime_va": 0xC0006B68,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x801F8120,    # Copytable ROM init -> copied to 0xC000CD6C at boot
        "kwp_orig_table_desc_ptr": 0xC000CD6C,
        "kwp_new_table_va": 0x801FC000,     # Blank ASW PFLASH: 0x801FBCC8..0x801FFBFF (15 KB)
        "handler_va": 0x801FC200,
        "ovram_base": 0xC000F000,           # 8 x 512 B = 0xC000F000..0xC000FFFF (DMU SRAM ends at 0xC000EAAC)
        "ovram_max_slots": 8,
        "scrub_base": 0xC000EE00,
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x80153084,
        "stage_b_crc_va": 0x80180096,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
    "4CCIMC0S": {
        "program_id": "8610957A",
        "opa_default": daten_path("MSD81", "program_0pa", "8610957A.0pa"),
        "cal_default": daten_path("MSD81", "cal_0da", "S8612593.0da"),
        "cal_id_prefix": "CA4CCIMC",
        "cboot_kwp_desc_va": 0x80016CF0,
        "cboot_kwp_dispatch_va": 0x80010130,
        "kwp_desc_va": 0x801EE604,          # Copytable ROM init -> copied to 0xC00070E4 at boot
        "kwp_desc_runtime_va": 0xC00070E4,
        "kwp_orig_count": 0x16,
        "kwp_orig_table_va": 0x801F4568,    # Copytable ROM init -> copied to 0xC000D048 at boot
        "kwp_orig_table_desc_ptr": 0xC000D048,
        "kwp_new_table_va": 0x801F9000,     # Blank ASW PFLASH: 0x801F80E8..0x801FFBFF (27 KB)
        "handler_va": 0x801F9200,
        "ovram_base": 0xC000F000,           # 8 x 512 B = 0xC000F000..0xC000FFFF (DMU SRAM ends at 0xC000ED88)
        "ovram_max_slots": 8,
        "scrub_base": 0xC000EE00,
        "scratch_base": 0xC000EE00,
        "stage_a_crc_va": 0x8014C052,
        "stage_b_crc_va": 0x8017B62C,
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
}


def assemble_sid_ba_handler(
    base_va: int,
    kwp_ctx_base: int = 0xC03FC300,
    ovram_base: int = 0xC000C000,
    ovram_max_slots: int = 16,
    scrub_base: int | None = None,
) -> tuple[bytes, dict[str, int]]:
    """Assemble the complete hardened SID 0xBA v1.2 handler + OVC-aware CAL_0 CRC hooks at base_va."""
    if scrub_base is None:
        scrub_base = ovram_base
    a = TriCoreAsm(base_va)

    # KWP2000 context offsets from a14 = kwp_ctx_base (0xC03FC300):
    OFF_LEN = 0x22        # u16: RX total len (incl SID) on entry; TX total len (incl pos SID) on exit
    OFF_RX = 0x2C         # ptr: RX payload bytes AFTER SID (shared 0xC03FC339 on hardware)
    OFF_TX = 0x30         # ptr: TX payload bytes AFTER pos SID (shared 0xC03FC339 on hardware)
    OFF_NRC = 0x13C       # u8:  NRC (0x00 = positive response)
    OFF_CHAN_FLG = 0x248  # u16: channel flags @ 0xC03FC548 (bit 8 = functional 0xEF broadcast)

    DMU_RABR0 = 0xF8010120
    CSFR_ICR = 0xFE2C     # bit 8 = IE
    CAL_CKS2_HDR = 0xA0040414
    CAL_CKS2_MAGIC = 0x436B7332

    def allow_range(lo: int, hi_incl: int) -> None:
        a.load_u32(6, lo)
        a.load_u32(7, hi_incl)
        a.call("test_bounds")

    # =========================================================================
    # Entry: void handle_sid_ba(void)
    # Upper-context regs (auto-saved/restored by TriCore CSA on call/ret):
    #   a14 = kwp_ctx_base (0xC03FC300)
    #   a12 = rx_ptr
    #   a13 = tx_ptr
    #   d8  = rx_len (including SID byte)
    #   d9  = subfunction (rx[0])
    # =========================================================================
    a.label("handle_sid_ba")
    a.load_addr(14, kwp_ctx_base)

    # 1. Ignore functional broadcasts (0x6F1 target 0xEF): return NRC 0x11 so
    #    CBOOT suppresses the reply and stays completely silent on broadcast scans.
    a.lea(2, 14, OFF_CHAN_FLG)
    a.ld_hu(0, 2, 0)
    a.jnz_t(0, 8, "err_nosvc")

    # 2. One-time cold-boot DMU SRAM parity scrub of scrub_base..0xC000FFFF:
    #    On power-on reset DMU_RABR0 == 0 and DMU_OMASK0 == 0 (never touched by OEM
    #    firmware). Writing 32-bit zeros once initializes hardware SRAM parity on
    #    all free scratch + OVRAM words before any PEEK or byte-POKE can touch them,
    #    then latches DMU_OMASK0 = 0x0FFFFE00 while leaving DMU_RABR0 = 0 (disabled).
    a.load_addr(2, DMU_RABR0)
    a.ld_w(0, 2, 0)               # DMU_RABR0
    a.jne_i(0, 0, "scrub_done")
    a.ld_w(0, 2, 8)               # DMU_OMASK0
    a.jne_i(0, 0, "scrub_done")
    a.load_addr(3, scrub_base)
    a.mov_u(0, 0)
    a.mov_u(1, (0xC0010000 - scrub_base) >> 2)
    a.label("scrub_loop")
    a.st_w_post(3, 0, 4)
    a.add_i(1, 1, -1)
    a.jne_i(1, 0, "scrub_loop")
    a.dsync()
    a.load_u32(0, 0x0FFFFE00)
    a.st_w(2, 0, 8)               # Latch DMU_OMASK0 != 0 (DMU_RABR0 remains 0)
    a.dsync()
    a.label("scrub_done")

    a.ld_hu(8, 14, OFF_LEN)
    a.ld_a(12, 14, OFF_RX)
    a.ld_a(13, 14, OFF_TX)

    # Need at least 2 bytes (SID + subfunction)
    a.jlt_u_i(8, 2, "err_len")
    a.ld_bu(9, 12, 0)         # d9 = subfunction (read before echoing into aliased tx[0])
    a.st_b(13, 9, 0)          # echo subfunction at tx[0]

    # Dispatch subfunction 0..6
    a.jeq_i(9, 0, "sub_ping")
    a.jeq_i(9, 1, "sub_peek_bytes")
    a.jeq_i(9, 2, "sub_poke_bytes")
    a.jeq_i(9, 3, "sub_peek32")
    a.jeq_i(9, 4, "sub_poke32")
    a.jeq_i(9, 5, "sub_ovc_map")
    a.jeq_i(9, 6, "sub_call")
    a.j("err_sub")

    # -------------------------------------------------------------------------
    # Sub 0x00: PING -> FA 00 4D 53 56 38 01 02 ("MSV8", v1.2 hardened)
    # -------------------------------------------------------------------------
    a.label("sub_ping")
    a.jne_i(8, 2, "err_len")
    a.mov_u(0, 0x4D); a.st_b(13, 0, 1)  # 'M'
    a.mov_u(0, 0x53); a.st_b(13, 0, 2)  # 'S'
    a.mov_u(0, 0x56); a.st_b(13, 0, 3)  # 'V'
    a.mov_u(0, 0x38); a.st_b(13, 0, 4)  # '8'
    a.mov_u(0, 0x01); a.st_b(13, 0, 5)  # major = 1
    a.mov_u(0, 0x02); a.st_b(13, 0, 6)  # minor = 2
    a.mov_u(0, 8)                       # total TX len = 8 (FA + 00 + 6 bytes)
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x01: PEEK_BYTES
    #   Req: BA 01 <addr:u32be> <len:u8>  (rx_len == 7)
    #   Rsp: FA 01 <data[len]>            (tx_len == len + 2)
    # -------------------------------------------------------------------------
    a.label("sub_peek_bytes")
    a.jne_i(8, 7, "err_len")
    a.lea(4, 12, 1)           # a4 = &rx[1] (addr)
    a.call("read_be32")       # d2 = addr
    a.mov_r(11, 2)            # d11 = src_addr
    a.ld_bu(10, 12, 5)        # d10 = len
    a.jeq_i(10, 0, "err_range")
    a.mov_u(0, 241)
    a.jge_u(10, 0, "err_range")
    a.mov_r(4, 11)
    a.mov_r(5, 10)
    a.call("check_peek_bytes")
    a.jeq_i(2, 0, "err_range")
    a.mov_a(2, 11)            # a2 = src_addr
    a.lea(3, 13, 1)           # a3 = &tx[1]
    a.mov_u(11, 0)            # i = 0
    a.label("peek_loop")
    a.ld_bu_post(0, 2, 1)
    a.st_b_post(3, 0, 1)
    a.add_i(11, 11, 1)
    a.jlt_u(11, 10, "peek_loop")
    a.add_i(0, 10, 2)         # tx_len = len + 2
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x02: POKE_BYTES (atomic IRQ-masked RAM write)
    #   Req: BA 02 <addr:u32be> <data[1..240]>  (7 <= rx_len <= 246)
    #   Rsp: FA 02 <len:u8>                     (tx_len == 3)
    # -------------------------------------------------------------------------
    a.label("sub_poke_bytes")
    a.jlt_u_i(8, 7, "err_len")
    a.mov_u(0, 247)
    a.jge_u(8, 0, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")       # d2 = dst_addr
    a.mov_r(11, 2)            # d11 = dst_addr
    a.add_i(10, 8, -6)        # d10 = n = rx_len - 6
    a.mov_r(4, 11)
    a.mov_r(5, 10)
    a.call("check_poke_ram")
    a.jeq_i(2, 0, "err_range")
    a.mov_a(2, 11)            # a2 = dst_addr
    a.lea(3, 12, 5)           # a3 = &rx[5] (data)
    a.mov_u(11, 0)            # i = 0
    # Mask interrupts across poke_loop (<2 us max) so preempting engine ISRs /
    # OSEK tasks never observe a torn u16/u32/f32 cell or half-written entry.
    a.mfcr(1, CSFR_ICR)
    a.disable()
    a.nop()
    a.nop()
    a.label("poke_loop")
    a.ld_bu_post(0, 3, 1)
    a.st_b_post(2, 0, 1)
    a.add_i(11, 11, 1)
    a.jlt_u(11, 10, "poke_loop")
    a.dsync()
    a.isync()
    a.jz_t(1, 8, "poke_no_en")
    a.enable()
    a.label("poke_no_en")
    a.st_b(13, 10, 1)         # tx[1] = n (written only after rx[5..5+n-1] consumed)
    a.mov_u(0, 3)             # tx_len = 3
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x03: PEEK32 (aligned 32-bit bus read, Flash/RAM/SFR-safe)
    #   Req: BA 03 <addr:u32be>   (rx_len == 6)
    #   Rsp: FA 03 <val:u32be>    (tx_len == 6)
    # -------------------------------------------------------------------------
    a.label("sub_peek32")
    a.jne_i(8, 6, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")       # d2 = addr
    a.mov_r(10, 2)            # d10 = addr
    a.and_i(0, 10, 3)
    a.jne_i(0, 0, "err_range")
    a.mov_r(4, 10)
    a.call("check_peek32")
    a.jeq_i(2, 0, "err_range")
    a.mov_a(2, 10)
    a.ld_w(4, 2, 0)           # d4 = *(u32*)addr
    a.lea(4, 13, 1)           # a4 = &tx[1]
    a.call("write_be32")
    a.mov_u(0, 6)             # tx_len = 6
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x04: POKE32 (aligned 32-bit bus write + readback, RAM/free-PSPR/SFR-safe)
    #   Req: BA 04 <addr:u32be> <val:u32be>  (rx_len == 10)
    #   Rsp: FA 04 <readback:u32be>          (tx_len == 6)
    # -------------------------------------------------------------------------
    a.label("sub_poke32")
    a.mov_u(0, 10)
    a.jne(8, 0, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")
    a.mov_r(10, 2)            # d10 = addr
    a.and_i(0, 10, 3)
    a.jne_i(0, 0, "err_range")
    a.mov_r(4, 10)
    a.call("check_poke32")
    a.jeq_i(2, 0, "err_range")
    a.lea(4, 12, 5)
    a.call("read_be32")       # d2 = val
    a.mov_a(2, 10)            # a2 = addr
    a.st_w(2, 2, 0)           # *(u32*)addr = val
    a.dsync()
    a.isync()
    a.ld_w(4, 2, 0)           # d4 = readback
    a.lea(4, 13, 1)
    a.call("write_be32")
    a.mov_u(0, 6)             # tx_len = 6
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x05: OVC_MAP (atomic, L2/overlap/alignment-validated TC1796 DMU overlay)
    #   Req: BA 05 <slot:u8> <flash_addr:u32be> <omask:u32be>  (rx_len == 11)
    #   Rsp: FA 05 <slot:u8> <ram_addr:u32be>                  (tx_len == 7)
    # -------------------------------------------------------------------------
    a.label("sub_ovc_map")
    a.mov_u(0, 11)
    a.jne(8, 0, "err_len")
    a.ld_bu(10, 12, 1)        # d10 = slot (0..ovram_max_slots-1)
    a.mov_u(0, ovram_max_slots)
    a.jge_u(10, 0, "err_range")
    a.lea(4, 12, 2)
    a.call("read_be32")
    a.mov_r(11, 2)            # d11 = flash_addr
    a.lea(4, 12, 6)
    a.call("read_be32")
    a.mov_r(12, 2)            # d12 = omask

    # a2 = &DMU_RABR[slot]
    a.load_addr(2, DMU_RABR0)
    a.mul_i(0, 10, 12)
    a.addsc_a(2, 2, 0, 0)

    # Unmap path (flash_addr == 0): disable slot and return ram_addr = 0.
    # When the last active OVC slot is unmapped, restart CBOOT's CAL_0 (bit 3 = 0x08)
    # background CRC-32 sweep from byte 0 so no half-overlaid in-flight sweep can false-fail
    # once normal pure-Flash CAL_0 monitoring resumes!
    a.jne_i(11, 0, "ovc_validate")
    a.mov_u(0, 0)
    a.st_w(2, 0, 0)           # DMU_RABRx = 0
    a.dsync()
    a.isync()
    a.call("any_ovc_active")
    a.jne_i(2, 0, "ovc_unmap_done")
    a.load_addr(3, 0x8000C10C)
    a.ld_w(0, 3, 0)
    a.load_u32(1, 0x8000C000)
    a.jlt_u(0, 1, "ovc_unmap_done")
    a.load_u32(1, 0x80020000)
    a.jge_u(0, 1, "ovc_unmap_done")
    a.mov_a(15, 0)            # a15 is CSA-saved across calli!
    a.mov_u(4, 8)
    a.mov_u(5, 5)
    a.nop()
    a.calli(15)               # cmd 5 (d4=8): stop any tainted mid-flight CAL_0 slice
    a.mov_u(4, 8)
    a.mov_u(5, 6)
    a.nop()
    a.calli(15)               # cmd 6 (d4=8): clear crc_done bit 3 & restart clean CAL_0 sweep
    a.label("ovc_unmap_done")
    a.mov_u(13, 0)
    a.j("ovc_done")

    # Validate flash_addr, omask, Level-2 Cks2 range, and active-slot overlaps
    # BEFORE touching DMU_RABR[slot] so rejected calls never disturb an active slot!
    a.label("ovc_validate")
    # 1. Segment nibble must be 0x8 (cached PFLASH) or 0xA (uncached PFLASH)
    a.sh_i(0, 11, -28)
    a.mov_u(1, 0x8)
    a.jeq(0, 1, "ovc_seg_ok")
    a.mov_u(1, 0xA)
    a.jne(0, 1, "err_range")
    a.label("ovc_seg_ok")

    # 2. 28-bit offset must be inside ASW/CAL PFLASH 0x00020000..0x001FFFFE (protects SBOOT/CBOOT)
    a.load_u32(1, 0x0FFFFFFF)
    a.and_r(14, 11, 1)        # d14 = 28-bit flash offset
    a.load_u32(1, 0x00020000)
    a.jlt_u(14, 1, "err_range")
    a.load_u32(1, 0x00200000)
    a.jge_u(14, 1, "err_range")

    # 3. Validate omask is one of the 9 power-of-2 TC1796 DMU masks (2..512 B)
    #    and flash_addr is naturally aligned to block size:
    a.load_u32(1, 0xFFFFFE01)
    a.and_r(0, 12, 1)
    a.load_u32(1, 0x0FFFFE00)
    a.jne(0, 1, "err_range")
    a.mov_u(1, 0x1FE)
    a.and_r(0, 12, 1)
    a.mov_u(1, 0x200)
    a.sub(15, 1, 0)           # d15 = block_size (2..512)
    a.add_i(0, 15, -1)        # d0  = block_size - 1
    a.and_r(1, 15, 0)
    a.jne_i(1, 0, "err_range")  # must be power of 2
    a.and_r(1, 14, 0)
    a.jne_i(1, 0, "err_range")  # flash_addr must be aligned to block_size
    a.add(15, 14, 15)         # d15 = win_end = win_start (d14) + block_size

    # 4. Reject any overlay overlapping ASW Runtime Level-2 Cks2 range (0xA0040414 == "Cks2")
    a.load_addr(3, CAL_CKS2_HDR)
    a.ld_w(0, 3, 0)
    a.load_u32(1, CAL_CKS2_MAGIC)
    a.jne(0, 1, "ovc_l2_ok")
    a.load_u32(1, 0x001FFFFF)
    a.ld_w(4, 3, 4)           # Cks2 start_va @ 0xA0040418
    a.and_r(4, 4, 1)
    a.ld_w(5, 3, 8)           # Cks2 end_va   @ 0xA004041C
    a.and_r(5, 5, 1)
    a.jge_u(14, 5, "ovc_l2_ok")   # win_start >= l2_end -> disjoint
    a.jge_u(4, 15, "ovc_l2_ok")   # l2_start >= win_end -> disjoint
    a.j("err_range")
    a.label("ovc_l2_ok")

    # 5. Reject overlapping windows across other active DMU OVC slots (0..15 != slot)
    a.load_addr(3, DMU_RABR0)
    a.mov_u(6, 0)             # i = 0
    a.label("ovc_chk_loop")
    a.jeq(6, 10, "ovc_chk_next")
    a.ld_w(0, 3, 0)           # DMU_RABR[i]
    a.jz_t(0, 31, "ovc_chk_next")
    a.ld_w(4, 3, 4)           # DMU_OTAR[i]
    a.ld_w(5, 3, 8)           # DMU_OMASK[i]
    a.mov_u(1, 0x1FE)
    a.and_r(0, 5, 1)          # omask_lo_i
    a.load_u32(1, 0x001FFE00)
    a.or_r(1, 1, 0)           # eff_mask_i (21-bit)
    a.and_r(4, 4, 1)          # start_i
    a.mov_u(1, 0x200)
    a.sub(0, 1, 0)            # size_i
    a.add(5, 4, 0)            # end_i = start_i + size_i
    a.jge_u(14, 5, "ovc_chk_next")  # win_start >= end_i -> disjoint
    a.jge_u(4, 15, "ovc_chk_next")  # start_i >= win_end -> disjoint
    a.j("err_range")
    a.label("ovc_chk_next")
    a.lea(3, 3, 12)
    a.add_i(6, 6, 1)
    a.mov_u(0, 16)
    a.jlt_u(6, 0, "ovc_chk_loop")

    # Step 2: compute ram_page = ovram_base + (slot << 9) and uncached src page
    a.sh_i(0, 10, 9)          # slot * 512
    a.load_u32(1, ovram_base)
    a.add(13, 1, 0)           # d13 = ram_page (512-byte aligned)

    a.load_u32(1, 0x001FFE00)
    a.and_r(0, 11, 1)
    a.load_u32(1, 0xA0000000)
    a.or_r(0, 0, 1)
    a.mov_a(3, 0)             # a3 = src (uncached PFLASH 512B page)
    a.mov_a(4, 13)            # a4 = dst (ram_page)

    # Atomic glitch-free transition (~2.8 us): mask IRQs across RABR=0 -> 512B copy -> RABR=OVEN
    # so preempting engine ISRs never see stock Flash mid-remap!
    a.mfcr(6, CSFR_ICR)
    a.disable()
    a.nop()
    a.nop()
    a.mov_u(0, 0)
    a.st_w(2, 0, 0)           # DMU_RABR[slot] = 0
    a.dsync()

    # Copy 128 x 32-bit words = 512 bytes (initializes DMU SRAM parity + exact page image)
    a.mov_u(5, 128)
    a.label("ovc_copy_loop")
    a.ld_w_post(0, 3, 4)
    a.st_w_post(4, 0, 4)
    a.add_i(5, 5, -1)
    a.jne_i(5, 0, "ovc_copy_loop")
    a.dsync()

    # Step 3: ram_addr = ram_page + (flash_addr & 0x1FE)
    a.mov_u(1, 0x1FE)
    a.and_r(0, 11, 1)
    a.add(13, 13, 0)          # d13 = exact ram_addr for flash_addr

    # Step 4: write DMU_OTARx = flash_addr & 0x0FFFFFFE, DMU_OMASKx = omask, DMU_RABRx = OVEN | ram_addr
    a.load_u32(1, 0x0FFFFFFE)
    a.and_r(0, 11, 1)
    a.st_w(2, 0, 4)           # DMU_OTARx
    a.st_w(2, 12, 8)          # DMU_OMASKx
    a.mov_u(1, 0xFFFE)
    a.and_r(0, 13, 1)
    a.movh(1, 0x8000)
    a.or_r(0, 0, 1)
    a.st_w(2, 0, 0)           # DMU_RABRx (OVEN=1)
    a.dsync()
    a.isync()
    a.jz_t(6, 8, "ovc_no_en")
    a.enable()
    a.label("ovc_no_en")

    a.label("ovc_done")
    a.st_b(13, 10, 1)         # tx[1] = slot
    a.mov_r(4, 13)            # d4 = ram_addr
    a.lea(4, 13, 2)           # a4 = &tx[2]
    a.call("write_be32")
    a.mov_u(0, 7)             # tx_len = 7 (FA 05 slot ram_addr[4])
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x06: CALL (execute RAM/Flash code stub: u32 fn(u32 d4, u32 d5) -> d2)
    #   Req: BA 06 <code_addr:u32be> <arg0:u32be> <arg1:u32be>  (rx_len == 14)
    #   Rsp: FA 06 <ret_d2:u32be>                               (tx_len == 6)
    # -------------------------------------------------------------------------
    a.label("sub_call")
    a.mov_u(0, 14)
    a.jne(8, 0, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")
    a.mov_r(10, 2)            # d10 = code_addr
    a.and_i(0, 10, 1)
    a.jne_i(0, 0, "err_range")
    a.mov_r(4, 10)
    a.call("check_exec")
    a.jeq_i(2, 0, "err_range")
    a.lea(4, 12, 5)
    a.call("read_be32")
    a.mov_r(11, 2)            # d11 = arg0
    a.lea(4, 12, 9)
    a.call("read_be32")       # d2 = arg1
    a.mov_r(5, 2)             # d5 = arg1
    a.mov_r(4, 11)            # d4 = arg0
    a.mov_a(2, 10)            # a2 = code_addr
    a.dsync()
    a.isync()
    a.nop()                   # TC1.3 safety nop before calli
    a.calli(2)                # d2 = fn(d4, d5)  (a12..a14, d8..d15 preserved by CSA!)
    a.mov_r(4, 2)             # d4 = ret_val
    a.lea(4, 13, 1)           # a4 = &tx[1]
    a.call("write_be32")
    a.mov_u(0, 6)             # tx_len = 6
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Common positive / negative response exits
    # -------------------------------------------------------------------------
    a.label("ok_ret")
    a.st_h(14, 0, OFF_LEN)    # KWP_LEN = d0
    a.mov_u(0, 0)
    a.st_b(14, 0, OFF_NRC)    # KWP_NRC = 0x00
    a.ret()

    a.label("err_nosvc")
    a.mov_u(0, 0x11)          # NRC 0x11: serviceNotSupported (silent on functional 0xEF)
    a.j("err_ret")

    a.label("err_sub")
    a.mov_u(0, 0x12)          # NRC 0x12: subFunctionNotSupported
    a.j("err_ret")

    a.label("err_len")
    a.mov_u(0, 0x13)          # NRC 0x13: incorrectMessageLength
    a.j("err_ret")

    a.label("err_range")
    a.mov_u(0, 0x31)          # NRC 0x31: requestOutOfRange

    a.label("err_ret")
    a.st_b(14, 0, OFF_NRC)
    a.ret()

    # -------------------------------------------------------------------------
    # On-chip TC1796 memory range validators (prevent Class 4 Bus Error resets)
    # -------------------------------------------------------------------------
    # void test_bounds(d4=start, d5=end_incl, d6=lo, d7=hi_incl, in/out d2)
    a.label("test_bounds")
    a.jlt_u(4, 6, "tb_no")
    a.jlt_u(7, 5, "tb_no")
    a.mov_u(2, 1)
    a.label("tb_no")
    a.ret()

    # u32 check_poke_ram(d4=addr, d5=len) -> d2 (1=valid byte-writable RAM, 0=reject)
    a.label("check_poke_ram")
    a.add(5, 4, 5)
    a.add_i(5, 5, -1)
    a.mov_u(2, 0)
    a.jlt_u(5, 4, "cpr_ret")              # 32-bit wraparound guard
    allow_range(0xC0000000, 0xC000FFFF)  # DMU SRAM (64 KB incl OVRAM & scratch)
    allow_range(0xC03FC000, 0xC03FC2FF)  # SBRAM below active KWP context/RX/TX buffer
    allow_range(0xC03FC600, 0xC03FFFFF)  # SBRAM above KWP context
    allow_range(0xD0000000, 0xD000FFFF)  # DSPR + DPRAM (64 KB)
    a.label("cpr_ret")
    a.ret()

    # u32 check_poke32(d4=addr) -> d2 (1=valid 32-bit writable RAM/free-PSPR/SFR, 0=reject)
    a.label("check_poke32")
    a.mov_u(5, 4)
    a.call("check_poke_ram")
    a.jne_i(2, 0, "cp32_ret")
    a.add_i(5, 4, 3)
    a.jlt_u(5, 4, "cp32_ret")
    allow_range(0xD4002000, 0xD400BFFF)  # Free PSPR (40 KB; protects 0xD4000000..1FFF live BIV/BTV/ISRs)
    allow_range(0xF0000000, 0xF03FFFFF)  # Peripheral SFRs + PCP PRAM/CMEM
    allow_range(0xF7E00000, 0xF7E1FFFF)  # Core SFR / SBCU / CPS
    allow_range(0xF8000000, 0xF801FFFF)  # EBU / PMU / DMU OVC registers
    allow_range(0xF87F0000, 0xF87FFFFF)  # Upper LBCU/DMU SFRs
    a.label("cp32_ret")
    a.ret()

    # u32 check_peek_bytes(d4=addr, d5=len) -> d2 (1=valid byte-readable Flash/RAM, 0=reject)
    a.label("check_peek_bytes")
    a.add(5, 4, 5)
    a.add_i(5, 5, -1)
    a.mov_u(2, 0)
    a.jlt_u(5, 4, "cpb_ret")
    allow_range(0x80000000, 0x801FFFFF)  # Cached PFLASH (2 MB)
    allow_range(0x8FE00000, 0x8FE1FFFF)  # Cached DFLASH (128 KB)
    allow_range(0xA0000000, 0xA01FFFFF)  # Uncached PFLASH (2 MB)
    allow_range(0xAFE00000, 0xAFE1FFFF)  # Uncached DFLASH (128 KB)
    allow_range(0xC0000000, 0xC000FFFF)  # DMU SRAM (64 KB)
    allow_range(0xC03FC000, 0xC03FFFFF)  # Stand-By RAM (16 KB)
    allow_range(0xD0000000, 0xD000FFFF)  # DSPR + DPRAM (64 KB)
    allow_range(0xD4000000, 0xD400BFFF)  # PSPR (48 KB)
    a.label("cpb_ret")
    a.ret()

    # u32 check_peek32(d4=addr) -> d2 (1=valid 32-bit readable Flash/RAM/SFR, 0=reject)
    a.label("check_peek32")
    a.mov_u(5, 4)
    a.call("check_peek_bytes")
    a.jne_i(2, 0, "ck32_ret")
    a.add_i(5, 4, 3)
    a.jlt_u(5, 4, "ck32_ret")
    allow_range(0xF0000000, 0xF03FFFFF)
    allow_range(0xF7E00000, 0xF7E1FFFF)
    allow_range(0xF8000000, 0xF801FFFF)
    allow_range(0xF87F0000, 0xF87FFFFF)
    a.label("ck32_ret")
    a.ret()

    # u32 check_exec(d4=code_addr) -> d2 (1=valid executable PSPR/PFLASH, 0=reject)
    a.label("check_exec")
    a.add_i(5, 4, 1)
    a.mov_u(2, 0)
    a.jlt_u(5, 4, "cex_ret")
    allow_range(0xD4002000, 0xD400BFFF)  # Free PSPR code stubs
    allow_range(0x80000000, 0x801FFFFF)  # Cached PFLASH
    allow_range(0xA0000000, 0xA01FFFFF)  # Uncached PFLASH
    a.label("cex_ret")
    a.ret()

    # -------------------------------------------------------------------------
    # Helper: u32 read_be32(a4) -> d2  (unaligned-safe)
    # -------------------------------------------------------------------------
    a.label("read_be32")
    a.ld_bu(2, 4, 0)
    a.sh_i(2, 2, 24)
    a.ld_bu(0, 4, 1)
    a.sh_i(0, 0, 16)
    a.or_r(2, 2, 0)
    a.ld_bu(0, 4, 2)
    a.sh_i(0, 0, 8)
    a.or_r(2, 2, 0)
    a.ld_bu(0, 4, 3)
    a.or_r(2, 2, 0)
    a.ret()

    # -------------------------------------------------------------------------
    # Helper: void write_be32(a4, d4)  (unaligned-safe)
    # -------------------------------------------------------------------------
    a.label("write_be32")
    a.sh_i(0, 4, -24)
    a.st_b(4, 0, 0)
    a.sh_i(0, 4, -16)
    a.st_b(4, 0, 1)
    a.sh_i(0, 4, -8)
    a.st_b(4, 0, 2)
    a.st_b(4, 4, 3)
    a.ret()

    # -------------------------------------------------------------------------
    # OVC-aware CAL_0 background cyclic CRC-32 hooks (v1.2):
    # ASW continuously re-runs CBOOT's *(0x8000C10C) CRC-32 sweep over 0x0F
    # (SBOOT|CBOOT|ASW|CAL_0, where CAL_0 hashes 0xA0040300..0xA007E2FF) every ~10 s.
    # Because TC1796 DMU_OTAR redirects Segment 0xA and Segment 0x8 data loads alike,
    # an active OVC calibration edit intentionally changes CAL_0's runtime CRC.
    #   - When NO OVC slot has OVEN==1: 100% stock CAL_0 CRC checking remains active!
    #   - When ANY OVC slot has OVEN==1: SBOOT (0x1), CBOOT (0x2), and ASW (0x4) CRC
    #     monitoring remain 100% enforced, while CAL_0 (0x8) takes the OEM dev-ECU
    #     exemption path (identical to factory dev SBOOT 0x80001DB0 == 0).
    # -------------------------------------------------------------------------
    a.label("any_ovc_active")
    a.load_addr(15, DMU_RABR0)
    a.mov_u(14, 16)
    a.mov_u(2, 0)
    a.label("aoa_loop")
    a.ld_w(15, 15, 0)
    a.jnz_t(15, 31, "aoa_yes")
    a.lea(15, 15, 12)
    a.add_i(14, 14, -1)
    a.jne_i(14, 0, "aoa_loop")
    a.ret()
    a.label("aoa_yes")
    a.mov_u(2, 1)
    a.ret()

    # Stage A hook (replaces `mov d4,#0xf; mov d5,#2; nop; calli a15` at boot-time Level-2 check):
    a.label("stage_a_ovc_crc_hook")
    a.mov_u(4, 0x0F)
    a.mov_u(5, 2)
    a.nop()
    a.calli(15)               # d2 = (*(0x8000C10C))(0x0F, 2) = crc_pass & 0x0F
    a.mov_u(14, 0x0F)
    a.jeq(2, 14, "sa_ret")
    a.and_i(14, 2, 0x07)
    a.jne_i(14, 7, "sa_ret")  # SBOOT, CBOOT, or ASW failed -> never mask!
    a.mov_r(13, 2)
    a.call("any_ovc_active")
    a.mov_r(14, 2)
    a.mov_r(2, 13)
    a.jeq_i(14, 0, "sa_ret")  # No OVC active -> real CAL_0 Flash corruption, fail!
    a.mov_u(2, 0x0F)          # Active OVC + SBOOT/CBOOT/ASW all valid -> pass!
    a.label("sa_ret")
    a.ret()

    # Stage B hook (replaces `movh.a a15,#0x8000; lea a15,[a15]#0x1db0; ld.bu d15,[a15]`
    # in the 10-second cyclic monitor; caller executes `mov d15, d2` then OEM `jz d15, #skip_cal0`):
    a.label("stage_b_ovc_gate_hook")
    a.call("any_ovc_active")
    a.jeq_i(2, 0, "sb_read_sboot")
    a.mov_u(2, 0)             # OVC active -> d2=0 -> OEM dev-ECU CAL_0 skip branch
    a.ret()
    a.label("sb_read_sboot")
    a.load_addr(15, 0x80001DB0)
    a.ld_bu(2, 15, 0)         # No OVC active -> return stock *(u8*)0x80001DB0 verbatim
    a.ret()

    return a.assemble(verify_capstone=True)


def validate_cal_compatibility(cal_block: bytes, profile_name: str) -> str:
    """Verify calibration SWID prefix and CAL_0 CRC-32 match profile_name before flashing."""
    if profile_name not in ASW_PROFILES:
        raise ValueError(
            f"Live-tune ASW is not supported for profile {profile_name!r}; "
            f"supported profiles: {', '.join(sorted(ASW_PROFILES))}"
        )
    prof = ASW_PROFILES[profile_name]
    if len(cal_block) != 0x40000:
        raise ValueError(f"Expected 256 KB calibration block, got {len(cal_block):#x} bytes")
    cal_hdr = cal_block[:16].decode("ascii", errors="replace")
    prefix = prof["cal_id_prefix"]
    if not cal_hdr.startswith(prefix):
        raise ValueError(
            f"Calibration SWID {cal_hdr!r} does not match target ASW {profile_name} "
            f"(expected prefix {prefix!r}); flashing a mismatched calibration will prevent ASW boot"
        )
    cal_crc = msv80_crc.calc_crc_block(cal_block, 0xA0040300, base_va=0xA0040000)
    if not cal_crc["ok"]:
        raise ValueError(
            f"Calibration CAL_0 CRC-32 mismatch: stored={cal_crc['stored']:#010x} "
            f"calc={cal_crc['calc']:#010x}"
        )
    return cal_hdr.rstrip("\x00")


def apply_live_tune_to_image(
    image: bytes | bytearray,
    profile_name: str,
    print_disasm: bool = False,
) -> tuple[bytearray, dict]:
    """Patch a 2 MB TC1796 DME image in memory with the SID 0xBA v1.2 handler and updated ASW CRC-32."""
    if profile_name not in ASW_PROFILES:
        raise ValueError(
            f"Live-tune ASW is not supported for profile {profile_name!r}; "
            f"supported profiles: {', '.join(sorted(ASW_PROFILES))}"
        )
    prof = ASW_PROFILES[profile_name]
    out = bytearray(image)
    desc_off = prof["kwp_desc_va"] - FLASH_BASE
    orig_tbl_off = prof["kwp_orig_table_va"] - FLASH_BASE
    new_tbl_off = prof["kwp_new_table_va"] - FLASH_BASE
    handler_off = prof["handler_va"] - FLASH_BASE

    orig_sessions, orig_cnt, orig_stride, orig_pad = struct.unpack_from("<BBBB", out, desc_off)
    orig_sess_ptr, orig_tbl_ptr = struct.unpack_from("<II", out, desc_off + 4)
    exp_desc_tbl_ptr = prof.get("kwp_orig_table_desc_ptr", prof["kwp_orig_table_va"])
    if orig_cnt != prof["kwp_orig_count"] or orig_stride != 12 or orig_tbl_ptr != exp_desc_tbl_ptr:
        raise AssertionError(
            f"Unexpected KWP2000 descriptor at {prof['kwp_desc_va']:#x}: "
            f"cnt={orig_cnt:#x} stride={orig_stride} tbl={orig_tbl_ptr:#x} (expected {exp_desc_tbl_ptr:#x})"
        )
    ovram_max_slots = prof.get("ovram_max_slots", 16)
    scrub_base = prof.get("scrub_base", prof["ovram_base"])
    handler_code, labels = assemble_sid_ba_handler(
        base_va=prof["handler_va"],
        kwp_ctx_base=prof["kwp_ctx_base"],
        ovram_base=prof["ovram_base"],
        ovram_max_slots=ovram_max_slots,
        scrub_base=scrub_base,
    )
    patch_end_off = handler_off + len(handler_code)
    if patch_end_off > 0x1FFC00:
        raise AssertionError(
            f"Handler end {FLASH_BASE + patch_end_off:#x} encroaches on RSA table at 0x801FFC00!"
        )
    if any(b != 0 for b in out[new_tbl_off:patch_end_off]):
        raise AssertionError(
            f"Target free flash {prof['kwp_new_table_va']:#x}..{FLASH_BASE + patch_end_off - 1:#x} is not blank!"
        )
    if print_disasm:
        print(disasm_listing(handler_code, prof["handler_va"], labels))

    orig_table_bytes = bytes(out[orig_tbl_off : orig_tbl_off + orig_cnt * 12])
    new_entry = struct.pack(
        "<IBBBBBBBB",
        prof["handler_va"],
        prof["custom_sid"],
        0x00,
        0x0F,  # session 0x81 (Default)
        0x0F,  # session 0x85 (Programming)
        0x0F,  # session 0x86 (Extended/Dev)
        0x0F,  # session 0x89
        0x00,
        0x00,
    )
    new_table_bytes = orig_table_bytes + new_entry

    out[new_tbl_off : new_tbl_off + len(new_table_bytes)] = new_table_bytes
    out[handler_off : handler_off + len(handler_code)] = handler_code
    out[desc_off + 1] = orig_cnt + 1
    struct.pack_into("<I", out, desc_off + 8, prof["kwp_new_table_va"])

    # Hook Stage A (boot-time Level-2 CRC check) and Stage B (10-second cyclic CAL_0 CRC gate)
    # so active DMU OVC calibration edits never trigger a false CAL_0 CRC fault/reset, while
    # preserving 100% stock SBOOT/CBOOT/ASW/CAL_0 CRC monitoring whenever no OVC slot is active!
    stage_a_va = prof["stage_a_crc_va"]
    stage_b_va = prof["stage_b_crc_va"]
    stage_a_off = stage_a_va - FLASH_BASE
    stage_b_off = stage_b_va - FLASH_BASE
    exp_stage_a = bytes.fromhex("3bf00040822500002d0f0000")
    exp_stage_b = bytes.fromhex("910000f8d9fff06114ff")
    if bytes(out[stage_a_off : stage_a_off + 12]) != exp_stage_a:
        raise AssertionError(
            f"Unexpected Stage A CRC bytes at {stage_a_va:#x} in {profile_name}: "
            f"{bytes(out[stage_a_off : stage_a_off + 12]).hex()}"
        )
    if bytes(out[stage_b_off : stage_b_off + 10]) != exp_stage_b:
        raise AssertionError(
            f"Unexpected Stage B CRC bytes at {stage_b_va:#x} in {profile_name}: "
            f"{bytes(out[stage_b_off : stage_b_off + 10]).hex()}"
        )
    patch_stage_a = _b(0x6D, labels["stage_a_ovc_crc_hook"] - stage_a_va) + (b"\x00\x00" * 4)
    patch_stage_b = _b(0x6D, labels["stage_b_ovc_gate_hook"] - stage_b_va) + bytes.fromhex("022f00000000")
    assert len(patch_stage_a) == 12 and len(patch_stage_b) == 10
    out[stage_a_off : stage_a_off + 12] = patch_stage_a
    out[stage_b_off : stage_b_off + 10] = patch_stage_b

    crc_before = msv80_crc.calc_crc_block(out, 0x80080300, base_va=FLASH_BASE)
    struct.pack_into("<I", out, 0x80304, crc_before["calc"])
    crc_after = msv80_crc.calc_crc_block(out, 0x80080300, base_va=FLASH_BASE)
    if not crc_after["ok"]:
        raise AssertionError("ASW CRC-32 self-check failed after live-tune patch!")

    meta = {
        "profile": profile_name,
        "custom_sid": prof["custom_sid"],
        "kwp_count_old": orig_cnt,
        "kwp_count_new": orig_cnt + 1,
        "kwp_table_new": prof["kwp_new_table_va"],
        "handler_va": prof["handler_va"],
        "handler_size": len(handler_code),
        "handler_code": handler_code,
        "asw_crc_new": crc_after["calc"],
        "labels": labels,
    }
    return out, meta


def build_live_tune_artifacts(
    profile_name: str = "9QKMI20S",
    opa_path: Path | None = None,
    cal_path: Path | None = None,
    out_dir: Path | None = None,
    print_disasm: bool = False,
) -> dict:
    prof = ASW_PROFILES[profile_name]
    opa = Path(opa_path) if opa_path else prof["opa_default"]
    cal = Path(cal_path) if cal_path else prof["cal_default"]
    out = Path(out_dir) if out_dir else (build_dir() / "live_tune")
    out.mkdir(parents=True, exist_ok=True)

    # 1. Start from dev-mode-enabled 2 MB image (which already has patched staged CBOOT
    #    in block 9 + patched installed CBOOT at 0x8000C000).
    stock_full = bytearray(bp.assemble_stock_flash(opa, cal))
    cboot_prof = bp.detect_profile_from_flash(stock_full)
    if cboot_prof["name"] != profile_name:
        raise ValueError(f"Expected profile {profile_name}, got {cboot_prof['name']}")

    # Build dev-mode Stage 1 base (has patched staged CBOOT at 0x80040000..0x80053DFF!)
    dev_res = bp.build_dev_mode_payload(raw_path=None, opa_path=str(opa))

    # Also build full runtime image (patched installed CBOOT + patched ASW + real CAL)
    runtime_base = bytearray(stock_full)
    mod_staged_cboot = dev_res["mod_staged"]
    runtime_base[0x0C000 : 0x0C000 + len(mod_staged_cboot)] = mod_staged_cboot

    # 2. Apply ASW live-tune patch to BOTH runtime image and Stage 1 flash image
    runtime, meta = apply_live_tune_to_image(runtime_base, profile_name, print_disasm=print_disasm)
    stage1, _ = apply_live_tune_to_image(dev_res["target"], profile_name, print_disasm=False)
    handler_code = meta["handler_code"]
    labels = meta["labels"]
    orig_cnt = meta["kwp_count_old"]

    # Verify all CRCs on runtime image
    cboot_crc = msv80_crc.calc_crc_block(runtime, 0x8000C300, base_va=FLASH_BASE)
    asw_crc = msv80_crc.calc_crc_block(runtime, 0x80080300, base_va=FLASH_BASE)
    cal_crc = msv80_crc.calc_crc_block(runtime, 0xA0040300, base_va=FLASH_BASE)
    if not (cboot_crc["ok"] and asw_crc["ok"] and cal_crc["ok"]):
        raise AssertionError(f"CRC check failed: cboot={cboot_crc['ok']} asw={asw_crc['ok']} cal={cal_crc['ok']}")

    # Verify staged CBOOT CRCs on Stage 1 image
    s_inst_s, s_inst_c = bp.compute_crc_header(stage1[0x40000:0x53E00], 0x300, base_addr=bp.CBOOT_INSTALLED_BASE)
    s_stg_s, s_stg_c = bp.compute_crc_header(stage1[0x40000:0x53E00], 0x340, base_addr=bp.CBOOT_STAGED_BASE)
    if s_inst_s != s_inst_c or s_stg_s != s_stg_c:
        raise AssertionError("Stage 1 patched staged CBOOT CRC verification failed!")

    # Save outputs inside gitignored workspace build dir
    runtime_path = out / f"{profile_name}_live_tune_runtime_2mb.bin"
    stage1_path = out / f"{profile_name}_live_tune_stage1_2mb.bin"
    handler_path = out / f"{profile_name}_sid_ba_handler.bin"
    manifest_path = out / f"{profile_name}_live_tune_manifest.json"

    runtime_path.write_bytes(runtime)
    stage1_path.write_bytes(stage1)
    handler_path.write_bytes(handler_code)

    manifest = {
        "profile": profile_name,
        "program_id": prof["program_id"],
        "opa": str(opa),
        "cal": str(cal),
        "cal_id_prefix": prof["cal_id_prefix"],
        "custom_sid": hex(prof["custom_sid"]),
        "cboot_kwp_desc_va": hex(prof["cboot_kwp_desc_va"]),
        "cboot_kwp_dispatch_va": hex(prof["cboot_kwp_dispatch_va"]),
        "kwp_ctx_base": hex(prof["kwp_ctx_base"]),
        "kwp_desc_va": hex(prof["kwp_desc_va"]),
        "kwp_desc_runtime_va": hex(prof.get("kwp_desc_runtime_va", prof["kwp_desc_va"])),
        "kwp_table_old": hex(prof["kwp_orig_table_va"]),
        "kwp_table_new": hex(prof["kwp_new_table_va"]),
        "kwp_count_old": orig_cnt,
        "kwp_count_new": orig_cnt + 1,
        "handler_va": hex(prof["handler_va"]),
        "handler_size": len(handler_code),
        "protocol_version": "1.2",
        "ovram_base": hex(prof["ovram_base"]),
        "ovram_max_slots": prof.get("ovram_max_slots", 16),
        "scrub_base": hex(prof.get("scrub_base", prof["ovram_base"])),
        "scratch_base": hex(prof.get("scratch_base", 0xC000EE00)),
        "stage_a_crc_va": hex(prof["stage_a_crc_va"]),
        "stage_b_crc_va": hex(prof["stage_b_crc_va"]),
        "asw_crc_new": hex(asw_crc["calc"]),
        "cboot_crc": hex(cboot_crc["calc"]),
        "cal_crc": hex(cal_crc["calc"]),
        "labels": {k: hex(v) for k, v in labels.items()},
        "runtime_2mb": str(runtime_path),
        "stage1_2mb": str(stage1_path),
        "dev_cboot_patches": dev_res["patch_log"],
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--profile", default="9QKMI20S", choices=tuple(ASW_PROFILES.keys()))
    ap.add_argument("--opa", type=Path, default=None)
    ap.add_argument("--cal", type=Path, default=None)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--disasm", action="store_true", help="Print full Capstone disassembly of handler")
    args = ap.parse_args()

    m = build_live_tune_artifacts(
        profile_name=args.profile,
        opa_path=args.opa,
        cal_path=args.cal,
        out_dir=args.out_dir,
        print_disasm=args.disasm,
    )
    print(json.dumps(m, indent=2))


if __name__ == "__main__":
    main()
