#!/usr/bin/env python3
"""Export modified calibrations, dev-mode payloads, and live-tune/custom ASW images to BMW WinKFP `.0pa` / `.0da` files.

Supports **MSV80, MSV80.1, MSD80, MSD81** (`.0pa` & `.0da`) and **MSV70** (`.0da` & `verify`).

BMW WinKFP `.0pa` / `.0da` Format (100% verified against factory SP-Daten across all 5 DMEs):
  - Header comment lines (`;...`) + CRLF (`\\r\\n`) line endings
  - `$REFERENZ <REF> <CHK>`
  - `$CHECKSUMME <CRC16_ARC_4HEX> <CHK>`
      * `<CRC16_ARC_4HEX>`: CRC-16/IBM-ARC (`poly=0x8005` / reflected `0xA001`, `init=0x0000`)
        computed over all data bytes in `rt=0x00` and `rt=0x10` Intel-HEX records.
      * `<CHK>`: BMW base-36 weighted check character — take all alphanumeric chars (`0-9`, `A-Z`)
        of the `$` line before the check char, map `0..9 -> 0..9`, `A..Z -> 10..35`, weight
        left-to-right by alternating `3, 1, 3, 1, ...`, sum mod 36, index into `0-9A-Z`.
  - Block framing (each block stays within one 64 KB `0x10000` segment):
      `:020000020000FC` -> `:02000004<hi16><ck>` -> 16-byte `rt=0x00` records -> final record `rt=0x10`
  - BMW EOF trailer:
      `:020000020000FC` -> `:020000040000FA` -> `:00000010F0` -> `:00000001FF`

Usage:
  # 1. Export a modified calibration (.bin / .0da / 2MB) to WinKFP .0da (auto-fixes CRC if --fix-crc)
  python3 tools/export_winkfp.py cal \
    --in workspace/build/my_cal_256k.bin \
    --template workspace/daten/MSV80/cal_0da/S8614163.0da \
    --fix-crc \
    --out workspace/build/S8614163_mod.0da

  # 2. Export a Stage 1a dev-mode enable .0pa (MSV80 / MSV80.1 / MSD80 / MSD81)
  python3 tools/export_winkfp.py dev-mode \
    --opa workspace/daten/MSV80/program_0pa/7639564A.0pa \
    --out workspace/build/7639564A_devmode.0pa

  # 3. Export a Stage 1b SID 0xBA live-tune ASW .0pa (for an already dev-mode DME!)
  python3 tools/export_winkfp.py live-tune \
    --profile 9QKML00S \
    --out workspace/build/7639564A_livetune.0pa

  # 4. Export any custom 2 MB TC1796 flash image (ASW + patched staged CBOOT) to WinKFP .0pa
  python3 tools/export_winkfp.py program \
    --in workspace/build/my_custom_2mb.bin \
    --template workspace/daten/MSV80/program_0pa/7639564A.0pa \
    --out workspace/build/7639564A_custom.0pa

  # 5. Verify any factory or exported .0pa / .0da file
  python3 tools/export_winkfp.py verify workspace/build/S8614163_mod.0da

Notes for WinKFP flashing:
  - Always validate changes in Unicorn (`validate_emulator.py` / `validate_live_tune.py` /
    `tc1796_emu.py`) BEFORE flashing hardware.
  - Custom `.0da` and `live-tune` / custom `.0pa` require **dev-mode CBOOT** to already be
    installed on the DME (otherwise stock CBOOT rejects RSA-1024).
  - For MSV70 Stage 1a dev-mode enable, use `dev_mode_enable/flash_dev_mode.py` (MSV70 Stage 1a
    stores its spare CBOOT copy in the separate `0x00840000` CAL flash sector). Once MSV70 is in
    dev mode, `export_winkfp.py cal` exports WinKFP-ready MSV70 `.0da` files normally.
"""
from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "dev_mode_enable"))
sys.path.insert(0, str(REPO_ROOT / "live_tune"))

import build_live_tune_asw as blt  # noqa: E402
import build_payload as bp  # noqa: E402


def _run_dme_crc(mode: str, path: Path) -> int:
    r = subprocess.run([sys.executable, str(REPO_ROOT / "xdf" / "dme_crc.py"), mode, str(path)])
    return r.returncode

ALPH36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPH36_VAL = {c: i for i, c in enumerate(ALPH36)}

# Precomputed CRC-16/IBM-ARC table (poly=0x8005 reflected -> 0xA001, init=0x0000)
_CRC16_ARC_TABLE: list[int] = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = ((_c >> 1) ^ 0xA001) if (_c & 1) else (_c >> 1)
    _CRC16_ARC_TABLE.append(_c)


def crc16_arc(data: bytes | bytearray) -> int:
    """Compute BMW WinKFP `$CHECKSUMME` CRC-16/IBM-ARC (`poly=0xA001, init=0x0000`)."""
    crc = 0
    tbl = _CRC16_ARC_TABLE
    for b in data:
        crc = (crc >> 8) ^ tbl[(crc ^ b) & 0xFF]
    return crc & 0xFFFF


def bmw_dollar_check_char(prefix_and_arg: str) -> str:
    """Compute BMW's trailing base-36 weighted check character for `$REFERENZ` / `$CHECKSUMME`.

    Takes all alphanumeric characters (`0-9`, `A-Z`) left-to-right, multiplies by
    alternating weights `3, 1, 3, 1, ...`, sums modulo 36, and maps into `0-9A-Z`.
    """
    alnum = [c for c in prefix_and_arg.upper() if c in ALPH36_VAL]
    total = 0
    for idx, ch in enumerate(alnum):
        weight = 3 if (idx % 2 == 0) else 1
        total += weight * ALPH36_VAL[ch]
    return ALPH36[total % 36]


def format_dollar_line(keyword: str, value: str) -> str:
    kw = keyword.lstrip("$").upper()
    val = value.strip().upper()
    chk = bmw_dollar_check_char(f"{kw}{val}")
    return f"${kw} {val} {chk}"


def _ihex_line(addr16: int, rec_type: int, payload: bytes) -> str:
    body = bytes([len(payload), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type]) + payload
    ck = (-sum(body)) & 0xFF
    return ":" + (body + bytes([ck])).hex().upper()


def parse_bmw_file(path: Path) -> dict[str, Any]:
    """Parse a BMW `.0pa` or `.0da` file, returning comments, `$` directives, blocks, and data."""
    lines = path.read_text(encoding="latin-1").splitlines()
    header_comments: list[str] = []
    dollars: dict[str, tuple[str, str]] = {}
    blocks: list[tuple[int, bytearray]] = []
    mem: dict[int, int] = {}
    all_data = bytearray()
    line_errors: list[str] = []

    seen_hex = False
    ext_lin = 0
    ext_seg = 0
    cur_start: int | None = None
    cur_buf = bytearray()

    for lineno, raw_ln in enumerate(lines, start=1):
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith(";"):
            if not seen_hex:
                header_comments.append(raw_ln.rstrip("\r\n"))
            continue
        if ln.startswith("$"):
            parts = ln.split()
            if len(parts) >= 3:
                dollars[parts[0].upper()] = (parts[1], parts[2])
            continue
        if not ln.startswith(":"):
            continue
        seen_hex = True
        try:
            rec = bytes.fromhex(ln[1:])
        except ValueError:
            line_errors.append(f"line {lineno}: invalid hex")
            continue
        if len(rec) < 5 or len(rec) != 5 + rec[0]:
            line_errors.append(f"line {lineno}: invalid record length")
            continue
        if (sum(rec) & 0xFF) != 0:
            line_errors.append(f"line {lineno}: Intel-HEX checksum mismatch")
        n = rec[0]
        addr16 = (rec[1] << 8) | rec[2]
        rt = rec[3]
        payload = rec[4 : 4 + n]

        if rt == 0x02 and n == 2:
            ext_seg = ((payload[0] << 8) | payload[1]) << 4
        elif rt == 0x04 and n == 2:
            ext_lin = ((payload[0] << 8) | payload[1]) << 16
        elif rt in (0x00, 0x10):
            if n > 0:
                base = ext_lin + ext_seg + addr16
                if cur_start is None:
                    cur_start = base
                    cur_buf = bytearray(payload)
                elif cur_start + len(cur_buf) == base:
                    cur_buf.extend(payload)
                else:
                    blocks.append((cur_start, cur_buf))
                    cur_start = base
                    cur_buf = bytearray(payload)
                all_data.extend(payload)
                for i, b in enumerate(payload):
                    mem[base + i] = b
            if rt == 0x10 and cur_start is not None:
                blocks.append((cur_start, cur_buf))
                cur_start = None
                cur_buf = bytearray()
        elif rt == 0x01:
            if cur_start is not None:
                blocks.append((cur_start, cur_buf))
                cur_start = None
            break

    return {
        "header_comments": header_comments,
        "dollars": dollars,
        "blocks": [(s, bytes(b)) for s, b in blocks],
        "mem": mem,
        "all_data": bytes(all_data),
        "line_errors": line_errors,
    }


def split_64k_blocks(segments: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """Ensure no block crosses a 64 KB (`0x10000`) extended-linear-address boundary."""
    out: list[tuple[int, bytes]] = []
    for start, data in segments:
        pos = 0
        total = len(data)
        while pos < total:
            addr = start + pos
            next_64k = ((addr >> 16) + 1) << 16
            take = min(total - pos, next_64k - addr)
            out.append((addr, data[pos : pos + take]))
            pos += take
    return out


def emit_bmw_ihex(
    segments: list[tuple[int, bytes]],
    referenz: str,
    header_comments: list[str] | None = None,
    source_note: str | None = None,
) -> tuple[str, int]:
    """Serialize `(start_addr, bytes)` blocks into a BMW WinKFP `.0pa` / `.0da` string.

    Returns `(crlf_text, crc16_arc_value)`.
    """
    blocks = split_64k_blocks([(s, b) for s, b in segments if len(b) > 0])
    all_data = b"".join(b for _, b in blocks)
    chk16 = crc16_arc(all_data)

    out_lines: list[str] = []
    if header_comments:
        out_lines.extend(header_comments)
        if source_note:
            out_lines.append(f";;Exported-By:      {source_note}")
    else:
        out_lines.extend(
            [
                ";==========================================",
                ";Austausch-Datei",
                ";==========================================",
                ";",
                f";;Exported-By:      {source_note or 'msvd80-opensource/tools/export_winkfp.py'}",
                ";",
            ]
        )

    out_lines.append(format_dollar_line("REFERENZ", referenz))
    out_lines.append(format_dollar_line("CHECKSUMME", f"{chk16:04X}"))

    for start, data in blocks:
        hi16 = (start >> 16) & 0xFFFF
        out_lines.append(_ihex_line(0x0000, 0x02, b"\x00\x00"))
        out_lines.append(_ihex_line(0x0000, 0x04, struct.pack(">H", hi16)))

        n_total = len(data)
        off = 0
        while off < n_total:
            chunk_len = min(16, n_total - off)
            is_last = (off + chunk_len) == n_total
            rec_type = 0x10 if is_last else 0x00
            addr16 = (start + off) & 0xFFFF
            out_lines.append(_ihex_line(addr16, rec_type, data[off : off + chunk_len]))
            off += chunk_len

    # BMW EOF block + standard Intel-HEX EOF
    out_lines.append(_ihex_line(0x0000, 0x02, b"\x00\x00"))
    out_lines.append(_ihex_line(0x0000, 0x04, b"\x00\x00"))
    out_lines.append(_ihex_line(0x0000, 0x10, b""))
    out_lines.append(":00000001FF")

    return "\r\n".join(out_lines) + "\r\n", chk16


def _infer_cal_referenz(cal_bytes: bytes) -> str:
    """Extract BMW `$REFERENZ` from a TC1796 (`0x80040000`) or MSV70 (`0x00840000`) calibration."""
    # TC1796: bytes 0x10..0x21 hold 17-char SWID (e.g. "0049QK0ML00SMIF9S")
    if len(cal_bytes) >= 0x30 and cal_bytes[:2] == b"CA":
        cand = cal_bytes[0x10:0x21].decode("ascii", errors="ignore").strip()
        if len(cand) >= 12 and cand.startswith("004"):
            return cand
    # MSV70: check 0x0000..0x0400 for "0049PP..." 17-char reference
    idx = cal_bytes[:0x400].find(b"0049PP")
    if idx >= 0:
        cand = cal_bytes[idx : idx + 17].decode("ascii", errors="ignore").strip()
        if len(cand) >= 12:
            return cand
    raise ValueError("Could not infer $REFERENZ from calibration binary; pass --template <stock.0da> or --referenz.")


def _load_cal_image(path: Path) -> tuple[str, bytes]:
    """Load a calibration binary (.0da, 256 KB TC1796, 128 KB MSV70, or 2 MB full flash).

    Returns (arch, cal_bytes) where arch is 'tc1796' (256 KB @ 0x80040000) or 'msv70' (128 KB @ 0x00840000).
    """
    if path.suffix.lower() == ".0da":
        parsed = parse_bmw_file(path)
        if not parsed["blocks"]:
            raise ValueError(f"No data blocks found in {path}")
        first_addr = parsed["blocks"][0][0]
        if 0x80040000 <= first_addr < 0x80080000:
            buf = bytearray(0x40000)
            for s, b in parsed["blocks"]:
                off = s - 0x80040000
                if 0 <= off and off + len(b) <= 0x40000:
                    buf[off : off + len(b)] = b
            return "tc1796", bytes(buf)
        if 0x00840000 <= first_addr < 0x00860000:
            buf = bytearray(b"\xFF" * 0x20000)
            for s, b in parsed["blocks"]:
                off = s - 0x00840000
                if 0 <= off and off + len(b) <= 0x20000:
                    buf[off : off + len(b)] = b
            return "msv70", bytes(buf)
        raise ValueError(f"Unsupported .0da base address {first_addr:#010x}")

    raw = path.read_bytes()
    if len(raw) == 0x40000:
        return "tc1796", raw
    if len(raw) == 0x200000:
        return "tc1796", raw[0x40000:0x80000]
    if len(raw) == 0x20000:
        return "msv70", raw
    raise ValueError(f"Unsupported calibration size {len(raw):#x} (expected 128 KB MSV70, 256 KB TC1796, 2 MB, or .0da)")


def _default_tc1796_cal_segments(cal256k: bytes) -> list[tuple[int, bytes]]:
    """Standard BMW TC1796 `.0da` segment layout (matching factory SP-Daten .0da files)."""
    return [
        (0x80040000, cal256k[0x00000:0x00160]),
        (0x80040160, cal256k[0x00160:0x001E4]),
        (0x80040300, cal256k[0x00300:0x0034C]),
        (0x8004034C, cal256k[0x0034C:0x00350]),
        (0x80040350, cal256k[0x00350:0x3E700]),
    ]


def cmd_cal(args: argparse.Namespace) -> int:
    arch, cal_bytes = _load_cal_image(args.inp)
    cal_mut = bytearray(cal_bytes)

    # Verify or fix internal DME checksums (CAL_0 CRC-32 + Level-2 64-bit on TC1796; BE CRC-32 on MSV70)
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(cal_mut)
        tmp_path = Path(tf.name)
    try:
        if args.fix_crc:
            rc = _run_dme_crc("fix", tmp_path)
            if rc != 0:
                print("ERROR: dme_crc.py fix failed — refusing to export invalid calibration.", file=sys.stderr)
                return 1
            cal_mut = bytearray(tmp_path.read_bytes())
        elif not args.skip_crc_check:
            rc = _run_dme_crc("verify", tmp_path)
            if rc != 0:
                print(
                    "ERROR: Calibration checksum verification failed! Pass --fix-crc to fix "
                    "checksums automatically before exporting (or --skip-crc-check to override).",
                    file=sys.stderr,
                )
                return 1
    finally:
        tmp_path.unlink(missing_ok=True)

    cal_final = bytes(cal_mut)
    base = 0x80040000 if arch == "tc1796" else 0x00840000

    header_comments: list[str] | None = None
    referenz = args.referenz
    segments: list[tuple[int, bytes]]

    if args.template is not None:
        tpl = parse_bmw_file(args.template)
        header_comments = tpl["header_comments"]
        if referenz is None and "$REFERENZ" in tpl["dollars"]:
            referenz = tpl["dollars"]["$REFERENZ"][0]
        # Re-slice modified calibration bytes using the exact factory template block boundaries!
        segments = []
        for s, orig_b in tpl["blocks"]:
            off = s - base
            if off < 0 or off + len(orig_b) > len(cal_final):
                raise ValueError(
                    f"Template block {s:#010x}+{len(orig_b):#x} falls outside calibration buffer ({base:#010x}..)"
                )
            segments.append((s, cal_final[off : off + len(orig_b)]))
    else:
        if arch != "tc1796":
            print("ERROR: Exporting MSV70 .0da requires --template <stock.0da> to preserve factory block boundaries.", file=sys.stderr)
            return 1
        segments = _default_tc1796_cal_segments(cal_final)

    if not referenz:
        referenz = _infer_cal_referenz(cal_final)

    text, chk16 = emit_bmw_ihex(
        segments,
        referenz=referenz,
        header_comments=header_comments,
        source_note=f"msvd80-opensource/tools/export_winkfp.py cal ({arch.upper()})",
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(text.encode("latin-1"))

    print(f"[OK] Exported WinKFP calibration .0da -> {args.out}")
    print(f"  Arch        : {arch.upper()}")
    print(f"  $REFERENZ   : {format_dollar_line('REFERENZ', referenz)}")
    print(f"  $CHECKSUMME : {format_dollar_line('CHECKSUMME', f'{chk16:04X}')}")
    print(f"  Blocks      : {len(split_64k_blocks(segments))} ({sum(len(b) for _, b in segments):,} data bytes)")
    return 0


def _export_tc1796_program(
    flash_2mb: bytes,
    template_opa: Path,
    out_path: Path,
    *,
    include_stage1a_spares: bool,
    referenz_override: str | None,
    note: str,
) -> int:
    if len(flash_2mb) != bp.FLASH_SIZE:
        raise ValueError(f"Expected 2 MB (0x200000 B) TC1796 flash image, got {len(flash_2mb):#x}")

    tpl = parse_bmw_file(template_opa)
    referenz = referenz_override or (tpl["dollars"]["$REFERENZ"][0] if "$REFERENZ" in tpl["dollars"] else None)
    if not referenz:
        swid = flash_2mb[0x80624:0x80630].decode("ascii", errors="ignore").strip()
        if not swid.startswith("004"):
            raise ValueError("Could not determine $REFERENZ from template .0pa or ASW header; pass --referenz.")
        referenz = swid

    # Verify staged CBOOT CRC at 0x80040300 & 0x80040340 and ASW CRC at 0x80080300 before exporting!
    s_inst, c_inst = bp.compute_crc_header(flash_2mb[0x40000:0x53E00], 0x300, base_addr=bp.CBOOT_INSTALLED_BASE)
    s_stg, c_stg = bp.compute_crc_header(flash_2mb[0x40000:0x53E00], 0x340, base_addr=bp.CBOOT_STAGED_BASE)
    s_asw, c_asw = bp.compute_crc_header(flash_2mb, 0x80300, base_addr=bp.FLASH_BASE)
    if s_inst != c_inst or s_stg != c_stg:
        raise RuntimeError(
            f"Staged CBOOT CRC mismatch (inst {s_inst:#x}!={c_inst:#x} or stg {s_stg:#x}!={c_stg:#x}); refusing to export."
        )
    if s_asw != c_asw:
        raise RuntimeError(f"ASW CRC mismatch (stored={s_asw:#x} calc={c_asw:#x}); refusing to export.")

    # Build segments matching template .0pa block layout (+ optional Stage 1a spare copies in block 9)
    segments: list[tuple[int, bytes]] = []
    inserted_spares = False
    for s, orig_b in tpl["blocks"]:
        off = s - bp.FLASH_BASE
        if off < 0 or off + len(orig_b) > bp.FLASH_SIZE:
            raise ValueError(f"Template block {s:#010x}+{len(orig_b):#x} outside 2 MB PFLASH")
        segments.append((s, flash_2mb[off : off + len(orig_b)]))
        # Right after staged CBOOT (0x80050000..0x80053E00), append Stage 1a spare copies if requested
        if include_stage1a_spares and not inserted_spares and (s + len(orig_b)) == 0x80053E00:
            # Spare stock CBOOT (0x80053E00..0x80067BFF) + spare stock RSA table (0x80067C00..0x80067C3F)
            segments.append((0x80053E00, flash_2mb[0x53E00:0x67C40]))
            inserted_spares = True

    if include_stage1a_spares and not inserted_spares:
        segments.append((0x80053E00, flash_2mb[0x53E00:0x67C40]))

    text, chk16 = emit_bmw_ihex(
        segments,
        referenz=referenz,
        header_comments=tpl["header_comments"],
        source_note=note,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(text.encode("latin-1"))

    print(f"[OK] Exported WinKFP program .0pa -> {out_path}")
    print(f"  $REFERENZ   : {format_dollar_line('REFERENZ', referenz)}")
    print(f"  $CHECKSUMME : {format_dollar_line('CHECKSUMME', f'{chk16:04X}')}")
    print(f"  Staged CBOOT: installed CRC={s_inst:#010x} staged CRC={s_stg:#010x} (VALID)")
    print(f"  ASW CRC-32  : {s_asw:#010x} (VALID)")
    print(f"  Blocks      : {len(split_64k_blocks(segments))} ({sum(len(b) for _, b in segments):,} data bytes)")
    return 0


def cmd_dev_mode(args: argparse.Namespace) -> int:
    # Detect MSV70 vs TC1796
    parsed = parse_bmw_file(args.opa)
    if parsed["blocks"] and parsed["blocks"][0][0] < 0x80000000:
        print(
            "ERROR: MSV70 Stage 1a dev-mode enable stores its spare original CBOOT in the separate "
            "0x00840000 calibration sector without running 31 09 04, so it cannot be flashed via a single "
            "WinKFP .0pa. Use `dev_mode_enable/flash_dev_mode.py` to install dev-mode CBOOT on MSV70; "
            "once installed, `export_winkfp.py cal` exports WinKFP-flashable MSV70 .0da calibrations.",
            file=sys.stderr,
        )
        return 1

    res = bp.build_dev_mode_payload(raw_path=None, opa_path=str(args.opa))
    prof = res["profile"]
    print(
        f"[dev-mode] Built Stage 1a payload for {prof['name']} ({prof['program_id']}): "
        f"RSA MD5={res['stream_md5']} matches={res['stream_md5'] == res['orig_stream_md5']}"
    )
    rc = _export_tc1796_program(
        bytes(res["target"]),
        args.opa,
        args.out,
        include_stage1a_spares=True,
        referenz_override=args.referenz,
        note=f"msvd80-opensource/tools/export_winkfp.py dev-mode ({prof['name']})",
    )
    print(
        "\n[NOTE] This Stage 1a .0pa extends block 9 to 0x80067C40 (inside erased block 9) to carry\n"
        "       the spare stock CBOOT & RSA table copies. Remember to flash a matching .0da in Stage 2\n"
        "       afterward (Stage 1a overwrites block 9)."
    )
    return rc


def cmd_live_tune(args: argparse.Namespace) -> int:
    prof = blt.ASW_PROFILES[args.profile]
    opa_path = Path(args.opa) if args.opa else Path(prof["opa_default"])
    cal_path = Path(args.cal) if args.cal else Path(prof["cal_default"])
    with tempfile.TemporaryDirectory() as td:
        manifest = blt.build_live_tune_artifacts(
            profile_name=args.profile,
            opa_path=opa_path,
            cal_path=cal_path,
            out_dir=Path(td),
        )
        stage1_2mb = Path(manifest["stage1_2mb"]).read_bytes()
    print(f"[live-tune] Built Stage 1b SID 0xBA ASW + patched staged CBOOT for {args.profile} ({prof['program_id']})")
    rc = _export_tc1796_program(
        stage1_2mb,
        opa_path,
        args.out,
        include_stage1a_spares=False,
        referenz_override=args.referenz,
        note=f"msvd80-opensource/tools/export_winkfp.py live-tune ({args.profile})",
    )
    print(
        "\n[NOTE] Flashing live-tune .0pa requires DEV-MODE CBOOT to already be installed on the DME\n"
        "       (stock CBOOT will reject unsigned ASW). Patched staged CBOOT is preserved in block 9."
    )
    return rc


def cmd_program(args: argparse.Namespace) -> int:
    flash_2mb = args.inp.read_bytes()
    return _export_tc1796_program(
        flash_2mb,
        args.template,
        args.out,
        include_stage1a_spares=args.include_stage1a_spares,
        referenz_override=args.referenz,
        note="msvd80-opensource/tools/export_winkfp.py program",
    )


def cmd_verify(args: argparse.Namespace) -> int:
    p = args.file
    parsed = parse_bmw_file(p)
    ok = True

    print(f"Verifying WinKFP file: {p}")
    if parsed["line_errors"]:
        ok = False
        for err in parsed["line_errors"][:10]:
            print(f"  [FAIL] {err}")
    else:
        print(f"  [OK]   Intel-HEX syntax & line checksums ({len(parsed['blocks'])} blocks, {len(parsed['all_data']):,} data bytes)")

    for kw in ("$REFERENZ", "$CHECKSUMME"):
        if kw in parsed["dollars"]:
            val, chk = parsed["dollars"][kw]
            exp_chk = bmw_dollar_check_char(f"{kw[1:]}{val}")
            if chk.upper() == exp_chk:
                print(f"  [OK]   {kw:<11} {val} {chk} (check char valid)")
            else:
                ok = False
                print(f"  [FAIL] {kw:<11} {val} {chk} (expected check char {exp_chk})")
        else:
            print(f"  [WARN] Missing {kw} directive")

    calc_crc16 = crc16_arc(parsed["all_data"])
    if "$CHECKSUMME" in parsed["dollars"]:
        exp_hex = parsed["dollars"]["$CHECKSUMME"][0].upper()
        got_hex = f"{calc_crc16:04X}"
        if got_hex == exp_hex:
            print(f"  [OK]   CRC-16/ARC  == {got_hex} (matches $CHECKSUMME)")
        else:
            ok = False
            print(f"  [FAIL] CRC-16/ARC  == {got_hex} (expected {exp_hex} from $CHECKSUMME)")

    # Print address span summary
    if parsed["blocks"]:
        first_s = parsed["blocks"][0][0]
        last_s, last_b = parsed["blocks"][-1]
        print(f"  Span   : {first_s:#010x} .. {last_s + len(last_b) - 1:#010x}")

    # Internal DME checksum check for .0da files
    if p.suffix.lower() == ".0da" and parsed["blocks"]:
        rc = _run_dme_crc("verify", p)
        if rc != 0:
            ok = False
            print("  [FAIL] Internal DME calibration checksum check failed!")
        else:
            print("  [OK]   Internal DME calibration checksums valid!")

    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Export modified calibrations, dev-mode payloads, and live-tune/custom ASW images to BMW WinKFP .0pa / .0da files."
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cal = sub.add_parser("cal", help="Export a modified calibration (.bin / .0da / 2MB) to WinKFP .0da")
    p_cal.add_argument("--in", dest="inp", type=Path, required=True, help="Input calibration (.bin 256KB/128KB/2MB or .0da)")
    p_cal.add_argument("--template", type=Path, default=None, help="Factory stock .0da template (recommended; required for MSV70)")
    p_cal.add_argument("--out", type=Path, required=True, help="Output WinKFP .0da file path")
    p_cal.add_argument("--referenz", default=None, help="Optional explicit $REFERENZ override")
    p_cal.add_argument("--fix-crc", action="store_true", help="Automatically fix internal DME checksums (L2 + CRC-32) before exporting")
    p_cal.add_argument("--skip-crc-check", action="store_true", help="Skip internal DME checksum verification")

    p_dm = sub.add_parser("dev-mode", help="Build and export a TC1796 Stage 1a dev-mode enable .0pa")
    p_dm.add_argument("--opa", type=Path, required=True, help="Stock factory .0pa (MSV80 / MSV80.1 / MSD80 / MSD81)")
    p_dm.add_argument("--out", type=Path, required=True, help="Output WinKFP .0pa file path")
    p_dm.add_argument("--referenz", default=None, help="Optional explicit $REFERENZ override")

    p_lt = sub.add_parser("live-tune", help="Build and export a TC1796 Stage 1b SID 0xBA live-tune ASW .0pa")
    p_lt.add_argument("--profile", required=True, choices=tuple(blt.ASW_PROFILES.keys()), help="Target TC1796 ASW profile")
    p_lt.add_argument("--opa", type=Path, default=None, help="Optional explicit stock .0pa path")
    p_lt.add_argument("--cal", type=Path, default=None, help="Optional explicit matching .0da path")
    p_lt.add_argument("--out", type=Path, required=True, help="Output WinKFP .0pa file path")
    p_lt.add_argument("--referenz", default=None, help="Optional explicit $REFERENZ override")

    p_prog = sub.add_parser("program", help="Export any custom 2 MB TC1796 flash image to WinKFP .0pa")
    p_prog.add_argument("--in", dest="inp", type=Path, required=True, help="Input 2 MB TC1796 flash image (.bin)")
    p_prog.add_argument("--template", type=Path, required=True, help="Factory stock .0pa template")
    p_prog.add_argument("--out", type=Path, required=True, help="Output WinKFP .0pa file path")
    p_prog.add_argument("--include-stage1a-spares", action="store_true", help="Also emit 0x80053E00..0x80067C3F Stage 1a spare copies")
    p_prog.add_argument("--referenz", default=None, help="Optional explicit $REFERENZ override")

    p_ver = sub.add_parser("verify", help="Verify Intel-HEX, $REFERENZ, $CHECKSUMME (CRC-16/ARC), and DME checksums")
    p_ver.add_argument("file", type=Path, help="Path to .0pa or .0da file to verify")

    return ap


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()
    if args.cmd == "cal":
        return cmd_cal(args)
    if args.cmd == "dev-mode":
        return cmd_dev_mode(args)
    if args.cmd == "live-tune":
        return cmd_live_tune(args)
    if args.cmd == "program":
        return cmd_program(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
