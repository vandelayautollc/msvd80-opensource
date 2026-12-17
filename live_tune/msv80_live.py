#!/usr/bin/env python3
"""BMW MSV80 Live-Tuning, Hardware DMU Overlay, Peek/Poke & RAM-Stub CLI.

Talks to the custom KWP2000 SID 0xBA service installed in patched MSV80 ASW
over a BMW FTDI K+DCAN USB cable (/dev/ttyUSB0).

Subcommands:
  ping                                        Verify SID 0xBA handler is alive
  peek <addr> <len>                           Read arbitrary bytes (RAM, Flash, ...)
  poke <addr> <hexbytes>                      Write bytes to RAM (OVRAM/DSPR/PSPR/SBRAM)
  peek32 <addr>                               Aligned 32-bit read (SFR-safe)
  poke32 <addr> <val>                         Aligned 32-bit write + readback (SFR-safe)
  ovc-map <slot> <flash_addr> [--size 512]    Enable TC1796 DMU hardware overlay slot (0..15)
  ovc-unmap <slot>                            Disable overlay slot (revert to Flash)
  ovc-status                                  Read DMU_ID & all 16 OVC slots live
  live-edit <flash_addr> <hexbytes> [--slot]  Map 512B cal page if needed & poke cells live
  call <code_addr> [arg0] [arg1]              Call TriCore function in PSPR/Flash
  self-test                                   Run non-destructive live hardware verification on DME
  flash-asw                                   Flash live-tune patched ASW + restore cal on bench DME
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dev_mode_enable"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_live_tune_asw as blt
import build_payload as bp
from flash_dev_mode import flash_stage1, flash_stage2_cal
from kdcan_uds import KdcanUds
from tricore_asm import TriCoreAsm

DMU_ID_ADDR = 0xF8010108
DMU_RABR0_ADDR = 0xF8010120
DEFAULT_PSPR_STUB_ADDR = 0xD4008000


def size_to_omask(size: int) -> int:
    """Convert TC1796 DMU internal overlay block size (2..512, power of 2) to DMU_OMASK value."""
    if size not in (2, 4, 8, 16, 32, 64, 128, 256, 512):
        raise ValueError(f"TC1796 DMU internal overlay size must be power of 2 in 2..512, got {size}")
    return (0x0FFFFFFE & ~(size - 1)) & 0x0FFFFFFE


def omask_to_size(omask: int) -> int:
    eff = (omask | 0x0FFFFE00) & 0x0FFFFFFE
    # Bits below highest zero bit in [8:1] act as 0
    for n in range(9, 0, -1):
        if not (eff & (1 << (n - 1))):
            return 1 << n
    return 2


class Msv80LiveClient:
    """High-level client for MSV80 KWP2000 SID 0xBA live-tune & peek/poke service."""

    def __init__(self, port: str = "/dev/ttyUSB0", chunk_size: int = 240) -> None:
        self.uds = KdcanUds(port=port, chunk_size=chunk_size)

    def close(self) -> None:
        self.uds.close()

    def __enter__(self) -> "Msv80LiveClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _ba(self, sub: int, payload: bytes = b"", timeout: float = 2.0) -> bytes:
        req = bytes([0xBA, sub]) + payload
        rsp = self.uds.request(req, timeout=timeout)
        if rsp is None:
            raise TimeoutError(f"No response to BA {sub:02X}")
        if len(rsp) >= 3 and rsp[0] == 0x7F:
            raise RuntimeError(f"KWP2000 NRC 0x{rsp[2]:02X} for BA {sub:02X} (raw={rsp.hex(' ')})")
        if len(rsp) < 2 or rsp[0] != 0xFA or rsp[1] != sub:
            raise RuntimeError(f"Unexpected response for BA {sub:02X}: {rsp.hex(' ')}")
        return rsp[2:]

    def ping(self) -> tuple[str, int, int]:
        d = self._ba(0x00)
        if len(d) != 6:
            raise RuntimeError(f"Unexpected PING payload: {d.hex(' ')}")
        return d[:4].decode("ascii", "replace"), d[4], d[5]

    def peek(self, addr: int, length: int) -> bytes:
        out = bytearray()
        off = 0
        while off < length:
            n = min(128, length - off)
            d = self._ba(0x01, struct.pack(">IB", (addr + off) & 0xFFFFFFFF, n))
            if len(d) != n:
                raise RuntimeError(f"Short PEEK at {addr+off:#x}: expected {n}, got {len(d)}")
            out.extend(d)
            off += n
        return bytes(out)

    def poke(self, addr: int, data: bytes) -> int:
        # TC1796 PSPR (0xD4000000..0xD400FFFF) requires 32-bit word writes (st.w);
        # byte writes (st.b) are ignored by PMI hardware!
        if 0xD4000000 <= (addr & 0xFFFFFFFF) <= 0xD400FFFF:
            return self.poke_pspr(addr, data)
        off = 0
        while off < len(data):
            chunk = data[off : off + 240]
            d = self._ba(0x02, struct.pack(">I", (addr + off) & 0xFFFFFFFF) + chunk)
            if len(d) != 1 or d[0] != len(chunk):
                raise RuntimeError(f"Unexpected POKE ack at {addr+off:#x}: {d.hex(' ')}")
            off += len(chunk)
        return len(data)

    def poke_pspr(self, addr: int, data: bytes) -> int:
        """Write executable code/data to TC1796 PSPR (0xD400xxxx) using 32-bit aligned st.w."""
        if addr & 3:
            raise ValueError(f"PSPR write address must be 4-byte aligned: {addr:#x}")
        padded = data + b"\x00" * ((4 - (len(data) & 3)) & 3)
        for off in range(0, len(padded), 4):
            w = struct.unpack_from("<I", padded, off)[0]
            rb = self.poke32(addr + off, w)
            if rb != w:
                raise RuntimeError(f"PSPR write verify failed at {addr+off:#x}: wrote {w:#x}, read {rb:#x}")
        return len(padded)

    def peek32(self, addr: int) -> int:
        d = self._ba(0x03, struct.pack(">I", addr & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def poke32(self, addr: int, val: int) -> int:
        d = self._ba(0x04, struct.pack(">II", addr & 0xFFFFFFFF, val & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def ovc_map(self, slot: int, flash_addr: int, size: int = 512) -> int:
        omask = size_to_omask(size)
        if flash_addr & (size - 1):
            raise ValueError(f"flash_addr {flash_addr:#x} must be aligned to size {size}")
        d = self._ba(0x05, struct.pack(">BII", slot, flash_addr & 0xFFFFFFFF, omask))
        r_slot, ram_addr = struct.unpack(">BI", d)
        assert r_slot == slot
        return ram_addr

    def ovc_unmap(self, slot: int) -> None:
        d = self._ba(0x05, struct.pack(">BII", slot, 0, 0))
        r_slot, ram_addr = struct.unpack(">BI", d)
        assert r_slot == slot and ram_addr == 0

    def ovc_status(self) -> tuple[int, list[dict]]:
        dmu_id = self.peek32(DMU_ID_ADDR)
        slots = []
        for slot in range(16):
            base = DMU_RABR0_ADDR + slot * 12
            rabr = self.peek32(base + 0)
            otar = self.peek32(base + 4)
            omask = self.peek32(base + 8)
            enabled = bool(rabr & 0x80000000)
            size = omask_to_size(omask)
            slots.append(
                {
                    "slot": slot,
                    "enabled": enabled,
                    "rabr": rabr,
                    "otar": otar,
                    "omask": omask,
                    "size": size,
                    "flash_addr": (0xA0000000 | (otar & 0x0FFFFFFE)) if enabled else 0,
                    "ram_addr": (0xC0000000 | (rabr & 0xFFFE)) if enabled else 0,
                }
            )
        return dmu_id, slots

    def call(self, code_addr: int, arg0: int = 0, arg1: int = 0) -> int:
        d = self._ba(0x06, struct.pack(">III", code_addr & 0xFFFFFFFF, arg0 & 0xFFFFFFFF, arg1 & 0xFFFFFFFF))
        return struct.unpack(">I", d)[0]

    def live_edit_cal(self, flash_addr: int, new_bytes: bytes, slot: int | None = None) -> dict:
        """Map 512-byte cal page(s) via DMU OVC if not already mapped, poke new_bytes, and verify live readback."""
        flash_addr = (flash_addr & 0x001FFFFF) | 0xA0000000
        page_start = flash_addr & ~0x1FF
        page_end = (flash_addr + len(new_bytes) - 1) & ~0x1FF
        if page_start != page_end:
            raise ValueError(
                f"Edit {flash_addr:#x}..{flash_addr+len(new_bytes)-1:#x} crosses a 512-byte OVC page boundary; "
                f"split into per-page edits."
            )
        _, slots = self.ovc_status()
        chosen = None
        for s in slots:
            if s["enabled"] and s["flash_addr"] <= flash_addr and (flash_addr + len(new_bytes)) <= (s["flash_addr"] + s["size"]):
                chosen = s
                ram_base = s["ram_addr"] + (flash_addr - s["flash_addr"])
                break
        if chosen is None:
            if slot is None:
                free = [s["slot"] for s in slots if not s["enabled"]]
                if not free:
                    raise RuntimeError("All 16 TC1796 DMU OVC slots are in use; unmap one first.")
                slot = free[0]
            page_ram = self.ovc_map(slot, page_start, size=512)
            ram_base = page_ram + (flash_addr - page_start)
        else:
            slot = chosen["slot"]

        self.poke(ram_base, new_bytes)
        rb = self.peek(flash_addr, len(new_bytes))
        return {
            "slot": slot,
            "flash_addr": hex(flash_addr),
            "ram_addr": hex(ram_base),
            "written": new_bytes.hex(),
            "readback": rb.hex(),
            "verified": rb == new_bytes,
        }


def run_live_self_test(cli: Msv80LiveClient) -> None:
    """Non-destructive end-to-end hardware test on the live bench DME."""
    print("=== MSV80 Live Hardware Self-Test (SID 0xBA + TC1796 DMU OVC + PSPR CALL) ===")
    magic, maj, minv = cli.ping()
    print(f"  [1/6] PING       : {magic} v{maj}.{minv}")
    assert magic == "MSV8"

    dmu_id = cli.peek32(DMU_ID_ADDR)
    print(f"  [2/6] DMU_ID     : 0x{dmu_id:08X} (TC1796 DMU module ID = 0x002DC0xx)")
    assert (dmu_id >> 8) == 0x002DC0, f"Unexpected DMU_ID: 0x{dmu_id:08X}"

    cal_hdr = cli.peek(0xA0040000, 16)
    print(f"  [3/6] PEEK CAL   : {cal_hdr.decode('ascii', 'replace')!r}")
    assert cal_hdr.startswith((b"CA9QKM", b"CA4DCI8A", b"CA4CCIJE", b"CA4CCIMC")), (
        f"Unexpected MSV80/MSD80/MSD81 CAL header: {cal_hdr!r}"
    )

    # Test POKE + PEEK in free DMU SRAM 0xC000FF00 (free on MSV80, MSD80, and MSD81)
    pat = bytes.fromhex("DE AD BE EF 5A A5 12 34")
    cli.poke(0xC000FF00, pat)
    rb = cli.peek(0xC000FF00, len(pat))
    assert rb == pat, f"SRAM poke/peek mismatch: {rb.hex()}"
    print(f"  [4/6] POKE/PEEK  : 0xC000FF00 round-trip OK ({rb.hex()})")

    # Test REAL TC1796 hardware DMU Overlay on an unused calibration pad area (0xA007E800,
    # outside CAL_0 CRC 0xA0040700..0xA007E6FF and outside Level-2 range 0xA0042BE4..0xA0043608!)
    test_flash = 0xA007E800
    orig = cli.peek(test_flash, 4)
    ram_base = cli.ovc_map(0, test_flash, size=512)
    test_val = bytes.fromhex("CA FE BA BE")
    cli.poke(ram_base, test_val)
    overlaid = cli.peek(test_flash, 4)
    cli.ovc_unmap(0)
    reverted = cli.peek(test_flash, 4)
    print(
        f"  [5/6] TC1796 OVC : orig={orig.hex()} -> overlaid@{test_flash:#x}={overlaid.hex()} "
        f"-> unmapped={reverted.hex()}"
    )
    assert overlaid == test_val, f"Hardware DMU OVC redirection failed! Got {overlaid.hex()}"
    assert reverted == orig, f"Hardware DMU OVC unmap failed! Got {reverted.hex()}"

    # Test PSPR RAM stub CALL: d2 = d4 + d5; ret (written via 32-bit st.w for TC1796 PSPR!)
    asm = TriCoreAsm(DEFAULT_PSPR_STUB_ADDR)
    asm.add(2, 4, 5)
    asm.ret()
    asm.nop()
    code, _ = asm.assemble(verify_capstone=True)
    cli.poke_pspr(DEFAULT_PSPR_STUB_ADDR, code)
    res = cli.call(DEFAULT_PSPR_STUB_ADDR, 0x12340000, 0x00005678)
    print(f"  [6/6] PSPR CALL  : fn(0x12340000, 0x00005678) = 0x{res:08X}")
    assert res == 0x12345678, f"PSPR CALL returned {res:#x}"

    print("\nALL 6 LIVE HARDWARE TESTS PASSED ON REAL TC1796 SILICON!")


def cmd_flash_asw(port: str, profile: str, chunk_size: int, cal_path: Path | None = None) -> None:
    """Build and flash the live-tune patched ASW + restore calibration onto the bench DME."""
    t0 = time.monotonic()
    print(f"Building live-tune ASW artifacts for {profile}...")
    m = blt.build_live_tune_artifacts(profile_name=profile, cal_path=cal_path)
    stage1_img = Path(m["stage1_2mb"]).read_bytes()
    cal_block = bp.load_cal_block(m["cal"])

    uds = KdcanUds(port=port, chunk_size=chunk_size)
    try:
        print("\n=== STAGE 1: Flashing live-tune ASW + patched staged CBOOT ===")
        flash_stage1(uds, stage1_img, session=0x85)
        print("Waiting for SBOOT 0x201 CBOOT copy + reboot...")
        time.sleep(3.0)
        if not uds.wait_alive(timeout=30.0):
            raise RuntimeError("DME did not respond after SBOOT 0x201 handoff!")

        print("\n=== STAGE 2: Restoring calibration block 9 & resetting into ASW ===")
        flash_stage2_cal(uds, cal_block, session=0x85, reset=True)
        print("Waiting for ASW boot after 11 01 reset...")
        time.sleep(2.5)
        if not uds.wait_alive(timeout=20.0):
            raise RuntimeError("DME did not respond after 11 01 reset!")
    finally:
        uds.close()

    print(f"\nFlash complete in {time.monotonic() - t0:.1f}s! Running live hardware self-test...")
    with Msv80LiveClient(port=port, chunk_size=chunk_size) as cli:
        run_live_self_test(cli)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", default="/dev/ttyUSB0", help="K+DCAN serial device (default: /dev/ttyUSB0)")
    ap.add_argument("--chunk-size", type=int, default=240, help="K+DCAN TransferData chunk size (default: 240)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping")

    p_peek = sub.add_parser("peek")
    p_peek.add_argument("addr", type=lambda s: int(s, 0))
    p_peek.add_argument("length", type=lambda s: int(s, 0))

    p_poke = sub.add_parser("poke")
    p_poke.add_argument("addr", type=lambda s: int(s, 0))
    p_poke.add_argument("hexbytes")

    p_p32 = sub.add_parser("peek32")
    p_p32.add_argument("addr", type=lambda s: int(s, 0))

    p_w32 = sub.add_parser("poke32")
    p_w32.add_argument("addr", type=lambda s: int(s, 0))
    p_w32.add_argument("val", type=lambda s: int(s, 0))

    p_map = sub.add_parser("ovc-map")
    p_map.add_argument("slot", type=int)
    p_map.add_argument("flash_addr", type=lambda s: int(s, 0))
    p_map.add_argument("--size", type=int, default=512)

    p_unmap = sub.add_parser("ovc-unmap")
    p_unmap.add_argument("slot", type=int)

    sub.add_parser("ovc-status")

    p_edit = sub.add_parser("live-edit")
    p_edit.add_argument("flash_addr", type=lambda s: int(s, 0))
    p_edit.add_argument("hexbytes")
    p_edit.add_argument("--slot", type=int, default=None)

    p_call = sub.add_parser("call")
    p_call.add_argument("code_addr", type=lambda s: int(s, 0))
    p_call.add_argument("arg0", nargs="?", default=0, type=lambda s: int(s, 0))
    p_call.add_argument("arg1", nargs="?", default=0, type=lambda s: int(s, 0))

    sub.add_parser("self-test")

    p_fl = sub.add_parser("flash-asw")
    p_fl.add_argument("--profile", default="9QKMI20S", choices=tuple(blt.ASW_PROFILES.keys()))
    p_fl.add_argument("--cal", type=Path, default=None, help="Optional calibration .0da or 256 KB .bin override")

    args = ap.parse_args()

    if args.cmd == "flash-asw":
        cmd_flash_asw(args.port, args.profile, args.chunk_size, cal_path=args.cal)
        return

    with Msv80LiveClient(port=args.port, chunk_size=args.chunk_size) as cli:
        if args.cmd == "ping":
            magic, maj, minv = cli.ping()
            print(f"{magic} v{maj}.{minv}")
        elif args.cmd == "peek":
            data = cli.peek(args.addr, args.length)
            for off in range(0, len(data), 16):
                chunk = data[off : off + 16]
                ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
                print(f"0x{args.addr + off:08X}: {chunk.hex(' '):47s}  |{ascii_s}|")
        elif args.cmd == "poke":
            raw = bytes.fromhex(args.hexbytes.replace(" ", ""))
            n = cli.poke(args.addr, raw)
            print(f"Wrote {n} bytes to 0x{args.addr:08X}")
        elif args.cmd == "peek32":
            v = cli.peek32(args.addr)
            print(f"0x{args.addr:08X} = 0x{v:08X}")
        elif args.cmd == "poke32":
            rb = cli.poke32(args.addr, args.val)
            print(f"0x{args.addr:08X} <- 0x{args.val:08X} (readback 0x{rb:08X})")
        elif args.cmd == "ovc-map":
            ram = cli.ovc_map(args.slot, args.flash_addr, size=args.size)
            print(f"Slot {args.slot}: 0x{args.flash_addr:08X} ({args.size} B) -> 0x{ram:08X}")
        elif args.cmd == "ovc-unmap":
            cli.ovc_unmap(args.slot)
            print(f"Slot {args.slot}: disabled")
        elif args.cmd == "ovc-status":
            dmu_id, slots = cli.ovc_status()
            print(f"DMU_ID = 0x{dmu_id:08X}")
            for s in slots:
                if s["enabled"]:
                    print(
                        f"  slot {s['slot']:2d}: ENABLED  Flash 0x{s['flash_addr']:08X}..0x{s['flash_addr']+s['size']-1:08X} "
                        f"({s['size']:3d} B) -> RAM 0x{s['ram_addr']:08X}"
                    )
                else:
                    print(f"  slot {s['slot']:2d}: disabled")
        elif args.cmd == "live-edit":
            raw = bytes.fromhex(args.hexbytes.replace(" ", ""))
            res = cli.live_edit_cal(args.flash_addr, raw, slot=args.slot)
            print(json.dumps(res, indent=2))
        elif args.cmd == "call":
            ret = cli.call(args.code_addr, args.arg0, args.arg1)
            print(f"call(0x{args.code_addr:08X}, 0x{args.arg0:08X}, 0x{args.arg1:08X}) -> 0x{ret:08X}")
        elif args.cmd == "self-test":
            run_live_self_test(cli)


if __name__ == "__main__":
    main()
