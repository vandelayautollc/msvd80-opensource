#!/usr/bin/env python3
"""Universal BMW MSV70 / MSV80 / MSV80.1 / MSD80 / MSD81 Checksum Verifier & Fixer CLI.

Alias entry point for `xdf/msv80_crc.py` supporting all five E-series DME families.
"""
from msv80_crc import main

if __name__ == "__main__":
    raise SystemExit(main())
