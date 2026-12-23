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


def sboot_family_for_profile(profile_name: str, fallback: str = "msv80") -> str:
    """Map a profile or SWID prefix (9QK/9RK/4DC/4CC/9PP) to its exact hardware SBOOT family."""
    p = profile_name.upper()
    if p.startswith("9QK"):
        return "msv80"
    if p.startswith("9RK"):
        return "msv801"
    if p.startswith("4DC"):
        return "msd80"
    if p.startswith("4CC"):
        return "msd81"
    if p.startswith("9PP"):
        return "msv70"
    return fallback.lower()


def find_sboot(family: str) -> Path | None:
    """Return the user's local 48 KB SBOOT dump for a TC1796 DME family if present."""
    fam = sboot_family_for_profile(family, family)
    sd = sboot_dir()
    candidates = [
        sd / f"{fam}_sboot_48k.bin",
        sd / f"sboot_{fam}_80000000_8000bfff.bin",
    ]
    for cand in candidates:
        if cand.exists():
            return cand
    return None
