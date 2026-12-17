#!/usr/bin/env python3
"""Pre-commit / release hygiene audit for msvd80-opensource.

Verifies that NO manufacturer binaries, BMW private keys, ISTA assets,
personal paths, or vehicle VINs/ISNs are present in tracked or publishable files.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_EXTS = {
    ".0pa", ".0da", ".bin", ".s19", ".hex", ".prg", ".ipo",
    ".as2", ".da2", ".dat", ".his", ".hwh", ".ats", ".a2l",
    ".paf", ".pdx", ".sqlite", ".db", ".heic",
}

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Hardcoded personal path (/home/jj or /home/jake)", re.compile(r"/home/(jj|jake)/", re.I)),
    ("Hardcoded MSV80 L3 private exponent", re.compile(r"57cd5ad88d6b1caee8f97a68e3b4e8e8", re.I)),
    ("Hardcoded MSD80 L3 private exponent", re.compile(r"702c4ee9b829ba837472311b2b2bfc24", re.I)),
    ("Hardcoded MSV70 L3 private exponent", re.compile(r"480f920d6725eb8b3a3ee76874bc6004", re.I)),
    ("Personal VIN", re.compile(r"WBAVT13586KW22981", re.I)),
    ("Local donor dump reference", re.compile(r"\bL005696_E70\b")),
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "workspace"}


def iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(REPO_ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        files.append(p)
    return sorted(files)


def main() -> int:
    errors: list[str] = []
    files = iter_repo_files()
    for p in files:
        rel = p.relative_to(REPO_ROOT)
        if p.name == "check_clean_repo.py":
            continue
        ext = p.suffix.lower()
        if ext in FORBIDDEN_EXTS or ".odx" in p.name.lower() or p.name == "keys.json":
            errors.append(f"FORBIDDEN FILE TYPE: {rel}")
            continue
        if p.name.lower().startswith("ista_"):
            errors.append(f"FORBIDDEN ISTA ASSET: {rel}")
            continue
        # Scan text files
        if ext in {".py", ".md", ".txt", ".json", ".xdf", ".svg", ".sh", ".toml", ".yml", ".yaml"}:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                errors.append(f"READ ERROR {rel}: {exc}")
                continue
            for label, pat in FORBIDDEN_PATTERNS:
                if pat.search(text):
                    errors.append(f"{label} in {rel}")

    if errors:
        print(f"CLEAN REPO CHECK FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"CLEAN REPO CHECK PASSED ({len(files)} publishable files scanned, 0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
