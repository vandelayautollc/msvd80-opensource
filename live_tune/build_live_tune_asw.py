#!/usr/bin/env python3
"""Build MSV80 / MSD80 / MSD81 ASW with KWP2000 SID 0xBA Live-Tune & Peek/Poke Service.

What this patches in ASW (blocks 6-8 only; CBOOT & CAL untouched):
  1. Copies the 22-entry ASW KWP2000 service table to free ASW PFLASH
     (0x801C1000 on 9QKMI20S, 0x801D5000 on 9QKML00S) and appends entry #23
     for SID 0xBA (allowed in all 4 sessions).
  2. Updates the ASW KWP2000 descriptor (0x80080D54 on 9QKMI20S, 0x800825D4 on 9QKML00S):
       - +0x01: service count 0x16 -> 0x17
       - +0x08: table pointer -> relocated 23-entry table
  3. Places the Capstone-verified TriCore 1.3 handler (+0x200 after table) supporting:
       BA 00                          -> PING ("MSV8" + v1.0)
       BA 01 <addr:u32> <len:u8>      -> PEEK_BYTES (1..240 bytes from any address)
       BA 02 <addr:u32> <data[1..240]>-> POKE_BYTES (write bytes + dsync/isync)
       BA 03 <addr:u32>               -> PEEK32 (aligned 32-bit bus read, SFR-safe)
       BA 04 <addr:u32> <val:u32>     -> POKE32 (aligned 32-bit bus write + readback, SFR-safe)
       BA 05 <slot:u8> <flash:u32> <omask:u32>
                                      -> OVC_MAP (atomic TC1796 DMU overlay setup using
                                         512-byte slots in free DMU SRAM 0xC000C000..0xC000DFFF;
                                         flash=0 disables slot)
       BA 06 <code:u32> <a0:u32> <a1:u32>
                                      -> CALL (calli code(d4=a0, d5=a1) -> return d2;
                                         run RAM code stubs in free PSPR 0xD4002000..0xD400BFFF)
  4. Recalculates ASW CRC-32/MPEG-2 at 0x80080304.
  5. Packages a dev-mode-preserving Stage 1 flash image (keeping patched staged CBOOT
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
from tricore_asm import TriCoreAsm, disasm_listing
from workspace_paths import daten_path

FLASH_BASE = 0x80000000

# Verified MSV80 / MSD80 / MSD81 ASW profiles (addresses verified by Capstone disassembly & linker copytable)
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
        "kwp_new_table_va": 0x801FF000,     # Blank ASW PFLASH: 0x801FE448..0x801FFBFF (3 KB)
        "handler_va": 0x801FF200,
        "ovram_base": 0xC000F000,           # 8 x 512 B = 0xC000F000..0xC000FFFF (DMU SRAM ends at 0xC000E784)
        "ovram_max_slots": 8,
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
        "kwp_ctx_base": 0xC03FC300,
        "custom_sid": 0xBA,
    },
}


def assemble_sid_ba_handler(
    base_va: int,
    kwp_ctx_base: int = 0xC03FC300,
    ovram_base: int = 0xC000C000,
    ovram_max_slots: int = 16,
) -> tuple[bytes, dict[str, int]]:
    """Assemble the complete SID 0xBA handler at base_va."""
    a = TriCoreAsm(base_va)

    # KWP2000 context offsets from a14 = kwp_ctx_base (0xC03FC300):
    OFF_LEN = 0x22     # u16: RX total len (incl SID) on entry; TX total len (incl pos SID) on exit
    OFF_RX = 0x2C      # ptr: RX payload bytes AFTER SID
    OFF_TX = 0x30      # ptr: TX payload bytes AFTER pos SID
    OFF_NRC = 0x13C    # u8:  NRC (0x00 = positive response)

    DMU_RABR0 = 0xF8010120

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
    a.ld_hu(8, 14, OFF_LEN)
    a.ld_a(12, 14, OFF_RX)
    a.ld_a(13, 14, OFF_TX)

    # Need at least 2 bytes (SID + subfunction)
    a.jlt_u_i(8, 2, "err_len")
    a.ld_bu(9, 12, 0)         # d9 = subfunction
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
    # Sub 0x00: PING -> FA 00 4D 53 56 38 01 00 ("MSV8", v1.0)
    # -------------------------------------------------------------------------
    a.label("sub_ping")
    a.jne_i(8, 2, "err_len")
    a.mov_u(0, 0x4D); a.st_b(13, 0, 1)  # 'M'
    a.mov_u(0, 0x53); a.st_b(13, 0, 2)  # 'S'
    a.mov_u(0, 0x56); a.st_b(13, 0, 3)  # 'V'
    a.mov_u(0, 0x38); a.st_b(13, 0, 4)  # '8'
    a.mov_u(0, 0x01); a.st_b(13, 0, 5)  # major = 1
    a.mov_u(0, 0x00); a.st_b(13, 0, 6)  # minor = 0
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
    a.mov_a(2, 2)             # a2 = src_addr
    a.ld_bu(10, 12, 5)        # d10 = len
    a.jeq_i(10, 0, "err_range")
    a.mov_u(0, 241)
    a.jge_u(10, 0, "err_range")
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
    # Sub 0x02: POKE_BYTES
    #   Req: BA 02 <addr:u32be> <data[1..240]>  (7 <= rx_len <= 246)
    #   Rsp: FA 02 <len:u8>                     (tx_len == 3)
    # -------------------------------------------------------------------------
    a.label("sub_poke_bytes")
    a.jlt_u_i(8, 7, "err_len")
    a.mov_u(0, 247)
    a.jge_u(8, 0, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")       # d2 = dst_addr
    a.mov_a(2, 2)             # a2 = dst_addr
    a.add_i(10, 8, -6)        # d10 = n = rx_len - 6
    a.lea(3, 12, 5)           # a3 = &rx[5] (data)
    a.mov_u(11, 0)            # i = 0
    a.label("poke_loop")
    a.ld_bu_post(0, 3, 1)
    a.st_b_post(2, 0, 1)
    a.add_i(11, 11, 1)
    a.jlt_u(11, 10, "poke_loop")
    a.dsync()
    a.isync()
    a.st_b(13, 10, 1)         # tx[1] = n
    a.mov_u(0, 3)             # tx_len = 3
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x03: PEEK32 (aligned 32-bit bus read, SFR-safe)
    #   Req: BA 03 <addr:u32be>   (rx_len == 6)
    #   Rsp: FA 03 <val:u32be>    (tx_len == 6)
    # -------------------------------------------------------------------------
    a.label("sub_peek32")
    a.jne_i(8, 6, "err_len")
    a.lea(4, 12, 1)
    a.call("read_be32")       # d2 = addr
    a.and_i(0, 2, 3)
    a.jne_i(0, 0, "err_range")
    a.mov_a(2, 2)
    a.ld_w(4, 2, 0)           # d4 = *(u32*)addr
    a.lea(4, 13, 1)           # a4 = &tx[1]
    a.call("write_be32")
    a.mov_u(0, 6)             # tx_len = 6
    a.j("ok_ret")

    # -------------------------------------------------------------------------
    # Sub 0x04: POKE32 (aligned 32-bit bus write + readback, SFR-safe)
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
    # Sub 0x05: OVC_MAP (atomic TC1796 DMU hardware overlay slot setup)
    #   Req: BA 05 <slot:u8> <flash_addr:u32be> <omask:u32be>  (rx_len == 11)
    #   Rsp: FA 05 <slot:u8> <ram_addr:u32be>                  (tx_len == 7)
    #
    #   If flash_addr == 0: disables slot (DMU_RABRx = 0), returns ram_addr = 0.
    #   Otherwise:
    #     1. Disables DMU_RABRx = 0; dsync
    #     2. Copies 512 bytes (128 u32s) from ((flash_addr & 0x001FFE00) | 0xA0000000)
    #        to ram_page = ovram_base + (slot << 9) (validates DMU SRAM parity + exact copy)
    #     3. Computes ram_addr = ram_page + (flash_addr & 0x1FE)
    #     4. Programs DMU_OTARx  = flash_addr & 0x0FFFFFFE
    #                 DMU_OMASKx = omask
    #                 DMU_RABRx  = 0x80000000 | (ram_addr & 0xFFFE)
    #     5. dsync; isync; returns slot + ram_addr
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

    # a2 = DMU_RABR0 + slot * 12
    a.load_addr(2, DMU_RABR0)
    a.mul_i(0, 10, 12)
    a.addsc_a(2, 2, 0, 0)     # a2 = &DMU_RABR[slot]

    # Step 1: disable slot first
    a.mov_u(0, 0)
    a.st_w(2, 0, 0)           # DMU_RABRx = 0
    a.dsync()

    # If flash_addr == 0, leave disabled and return ram_addr = 0
    a.mov_u(13, 0)            # d13 = ram_addr (0 if disabled)
    a.jeq_i(11, 0, "ovc_done")

    # Step 2: compute ram_page = ovram_base + (slot << 9)
    a.sh_i(0, 10, 9)          # slot * 512
    a.load_u32(1, ovram_base)
    a.add(13, 1, 0)           # d13 = ram_page (512-byte aligned)

    # src = (flash_addr & 0x001FFE00) | 0xA0000000
    a.load_u32(1, 0x001FFE00)
    a.and_r(0, 11, 1)
    a.load_u32(1, 0xA0000000)
    a.or_r(0, 0, 1)
    a.mov_a(3, 0)             # a3 = src (uncached PFLASH 512B page)
    a.mov_a(4, 13)            # a4 = dst (ram_page)

    # Copy 128 x 32-bit words = 512 bytes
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

    # Step 4: write DMU_OTARx = flash_addr & 0x0FFFFFFE
    a.load_u32(1, 0x0FFFFFFE)
    a.and_r(0, 11, 1)
    a.st_w(2, 0, 4)           # DMU_OTARx

    # Write DMU_OMASKx = omask
    a.st_w(2, 12, 8)          # DMU_OMASKx

    # Enable DMU_RABRx = 0x80000000 | (ram_addr & 0xFFFE)
    a.mov_u(1, 0xFFFE)
    a.and_r(0, 13, 1)
    a.movh(1, 0x8000)
    a.or_r(0, 0, 1)
    a.st_w(2, 0, 0)           # DMU_RABRx (OVEN=1)
    a.dsync()
    a.isync()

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
    a.jeq_i(10, 0, "err_range")
    a.and_i(0, 10, 1)
    a.jne_i(0, 0, "err_range")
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
    """Patch a 2 MB MSV80 image in memory with the SID 0xBA handler and updated ASW CRC-32."""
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
    if any(b != 0 for b in out[new_tbl_off : new_tbl_off + 0x800]):
        raise AssertionError(f"Target free flash {prof['kwp_new_table_va']:#x}..+0x800 is not blank!")

    ovram_max_slots = prof.get("ovram_max_slots", 16)
    handler_code, labels = assemble_sid_ba_handler(
        base_va=prof["handler_va"],
        kwp_ctx_base=prof["kwp_ctx_base"],
        ovram_base=prof["ovram_base"],
        ovram_max_slots=ovram_max_slots,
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
    out = Path(out_dir) if out_dir else (Path(__file__).resolve().parent / "build")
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

    # Save outputs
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
        "ovram_base": hex(prof["ovram_base"]),
        "ovram_max_slots": prof.get("ovram_max_slots", 16),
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
