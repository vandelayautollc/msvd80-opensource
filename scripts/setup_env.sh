#!/usr/bin/env bash
set -euo pipefail

# Setup Python environment and verify Unicorn TriCore + PowerPC + LD.H workaround.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${REPO_ROOT}/.venv"
PYTHON_BIN="${PYTHON:-python3}"

echo "[setup] Repository root: ${REPO_ROOT}"
if [[ ! -d "${VENV_DIR}" ]]; then
    echo "[setup] Creating virtual environment at ${VENV_DIR}..."
    "${PYTHON_BIN}" -m venv "${VENV_DIR}"
fi

# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"

echo "[setup] Installing Python dependencies..."
pip install --upgrade pip >/dev/null
pip install -r "${REPO_ROOT}/requirements.txt"

echo "[setup] Verifying Unicorn (TriCore + PPC) & Capstone + LD.H 16-bit workaround..."
python3 - <<'PY'
import struct
import unicorn as uc
from unicorn import tricore_const as tc, ppc_const as ppc
import capstone as cs

print(f"  Unicorn version : {uc.uc_version()}")
print(f"  Capstone version: {cs.cs_version()}")

# 1. Verify TriCore engine and test whether Unicorn's 16-bit LD.H D15,[A[b]]#(2*n) bug is present
mu = uc.Uc(uc.UC_ARCH_TRICORE, uc.UC_MODE_LITTLE_ENDIAN)
mu.mem_map(0x80000000, 0x1000)
mu.mem_map(0xD0000000, 0x1000)
# 8c 42 = ld.h d15, [a4]#4 (nibble=2 -> hardware/Capstone offset is 2*2 = 4)
mu.mem_write(0x80000000, bytes([0x8C, 0x42]))
mu.mem_write(0xD0000000, struct.pack("<HHH", 0x1111, 0x2222, 0x3333))
mu.reg_write(tc.UC_TRICORE_REG_A4, 0xD0000000)
mu.emu_start(0x80000000, 0x80000002)
raw_val = mu.reg_read(tc.UC_TRICORE_REG_D15) & 0xFFFF
if raw_val == 0x2222:
    print("  Unicorn 16-bit LD.H bug: PRESENT (read [a4]+2 instead of [a4]+4) — handled automatically by emu/tc1796_emu.py hook.")
elif raw_val == 0x3333:
    print("  Unicorn 16-bit LD.H bug: FIXED upstream (read [a4]+4). emu/tc1796_emu.py hook remains safe.")
else:
    raise RuntimeError(f"Unexpected LD.H result: {raw_val:#06x}")

# 2. Verify PowerPC32 BE engine (for MSV70 MPC563 validation)
mu_ppc = uc.Uc(uc.UC_ARCH_PPC, uc.UC_MODE_PPC32 | uc.UC_MODE_BIG_ENDIAN)
mu_ppc.mem_map(0x00020000, 0x1000)
mu_ppc.mem_write(0x00020000, bytes.fromhex("398000ff"))  # li r12, 0xff
mu_ppc.emu_start(0x00020000, 0x00020004)
assert mu_ppc.reg_read(ppc.UC_PPC_REG_12) == 0xFF
print("  Unicorn PPC32 BE (MSV70): OK")

# 3. Verify Capstone TriCore 1.3.1 disassembler
md = cs.Cs(cs.CS_ARCH_TRICORE, cs.CS_MODE_TRICORE_131)
insns = list(md.disasm(bytes([0x8C, 0x42]), 0x80000000))
assert len(insns) == 1 and insns[0].mnemonic == "ld.h"
print(f"  Capstone TriCore 1.3.1  : OK ({insns[0].mnemonic} {insns[0].op_str})")
PY

echo ""
echo "[setup] Environment ready!"
echo "  Activate with: source ${VENV_DIR}/bin/activate"
echo "  Next step    : python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten"
