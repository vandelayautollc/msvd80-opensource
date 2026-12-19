#!/usr/bin/env python3
"""Centralized local-workspace path helpers for msvd80-opensource.

All manufacturer files (SP-Daten .0pa/.0da/.DAT/.HIS/.HWH, SGIDC.as2 Level-3 keys,
and user-dumped target DME SBOOT images) live outside version control in `workspace/`
(or at custom paths configured via environment variables):

  MSVD80_DATEN_DIR  -> default: <repo>/workspace/daten
  MSVD80_SBOOT_DIR  -> default: <repo>/workspace/sboot
  MSVD80_KEYS_FILE  -> default: <repo>/workspace/keys.json
  MSVD80_BUILD_DIR  -> default: <repo>/workspace/build
  MSVD80_CODING_DIR -> default: <repo>/workspace/coding
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def daten_dir() -> Path:
    return Path(os.environ.get("MSVD80_DATEN_DIR", str(REPO_ROOT / "workspace" / "daten")))


def sboot_dir() -> Path:
    return Path(os.environ.get("MSVD80_SBOOT_DIR", str(REPO_ROOT / "workspace" / "sboot")))


def keys_file() -> Path:
    return Path(os.environ.get("MSVD80_KEYS_FILE", str(REPO_ROOT / "workspace" / "keys.json")))


def build_dir() -> Path:
    return Path(os.environ.get("MSVD80_BUILD_DIR", str(REPO_ROOT / "workspace" / "build")))


def coding_dir() -> Path:
    return Path(os.environ.get("MSVD80_CODING_DIR", str(REPO_ROOT / "workspace" / "coding")))


def daten_path(*parts: str) -> Path:
    return daten_dir().joinpath(*parts)


def find_sboot(family: str) -> Path | None:
    """Return the user's local 48 KB SBOOT dump for a TC1796 DME family if present."""
    fam = family.lower()
    sd = sboot_dir()
    candidates = [
        sd / f"{fam}_sboot_48k.bin",
        sd / f"sboot_{fam}_80000000_8000bfff.bin",
    ]
    if fam in ("msv80", "msv801"):
        candidates.append(sd / "msv80_sboot_48k.bin")
    for cand in candidates:
        if cand.exists():
            return cand
    return None
