#!/usr/bin/env python3
"""BMW MSV70 / MSV80 / MSD80 / MSD81 Level 3 (Programming Session 0x85) UDS 31 07 / 31 08 auth.

Protocol verified directly from CBOOT disassembly and validated in Unicorn under
production OTP:

  1. 1A 89                      -> 5A 89 <9B>; bytes [7:11] are the 4-byte ECU serial.
  2. 31 07 03 <userID 4B>       -> 71 07 <challenge 8B>.
  3. digest = MD5(userID_4B || ecuSerial_4B || challenge_8B)
     sig    = pow(int.from_bytes(digest, "little"), D, N)   (raw RSA-512, e = 7)
  4. 31 08 00 00 00 10 <16 BE u32 words of sig, LSW first>
                                -> poll past 7F 31 78 / 7F 31 23 until 71 08 01.
  5. 10 85                      -> 50 85 (Programming Session unlocked).

No manufacturer keys are bundled in this repository. Run:
    python3 tools/setup_daten.py --sp-daten /path/to/your/SP-Daten
to extract the Level 3 RSA-512 keypairs (AA0188 / AB0238 / AB0240) from your own
copy of BMW SP-Daten (SGIDC.as2) into gitignored `workspace/keys.json` (or set
`MSVD80_KEYS_FILE=/path/to/keys.json`).
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from workspace_paths import keys_file

L3_PUBLIC_EXPONENT = 7
MSV80_L3_E = L3_PUBLIC_EXPONENT

KEY_ID_BY_FAMILY: dict[str, str] = {
    "MSV70": "AA0188",
    "MSV80": "AB0238",
    "MSV801": "AB0238",
    "MSD80": "AB0240",
    "MSD81": "AB0240",
}

_KEY_CACHE: dict[str, tuple[int, int]] | None = None


def _parse_hex_int(val: str | int) -> int:
    if isinstance(val, int):
        return val
    return int(str(val).strip().replace(" ", "").removeprefix("0x").removeprefix("0X"), 16)


def load_key_store(path: str | Path | None = None, *, force_reload: bool = False) -> dict[str, tuple[int, int]]:
    """Load Level 3 (N, D) RSA-512 keypairs from user-extracted `workspace/keys.json`."""
    global _KEY_CACHE
    if path is None and not force_reload and _KEY_CACHE is not None:
        return _KEY_CACHE

    kp = Path(path) if path is not None else keys_file()
    if not kp.exists():
        raise FileNotFoundError(
            f"Level 3 key store not found at {kp}.\n"
            "This open-source repository does not bundle BMW cryptographic keys.\n"
            "Extract them locally from your own SP-Daten (SGIDC.as2) by running:\n"
            "  python3 tools/setup_daten.py --sp-daten /path/to/SP-Daten\n"
            "or point MSVD80_KEYS_FILE to your local keys.json."
        )

    raw = json.loads(kp.read_text(encoding="utf-8"))
    store: dict[str, tuple[int, int]] = {}
    for fam, entry in raw.items():
        if not isinstance(entry, dict) or "n" not in entry or "d" not in entry:
            continue
        n = _parse_hex_int(entry["n"])
        d = _parse_hex_int(entry["d"])
        e = int(entry.get("e", L3_PUBLIC_EXPONENT))
        # Mathematical self-check: verify (N, D) is a valid RSA keypair for e=7
        probe = 0x0123456789ABCDEF
        if pow(pow(probe, d, n), e, n) != probe:
            raise ValueError(f"Keypair for {fam!r} in {kp} failed RSA (e={e}) consistency check")
        store[fam.upper()] = (n, d)

    # Mirror shared family keys if only one alias was stored
    if "MSV80" in store and "MSV801" not in store:
        store["MSV801"] = store["MSV80"]
    if "MSD80" in store and "MSD81" not in store:
        store["MSD81"] = store["MSD80"]
    if "MSD81" in store and "MSD80" not in store:
        store["MSD80"] = store["MSD81"]

    if path is None:
        _KEY_CACHE = store
    return store


def get_level3_keypair(auth_family: str = "MSV80", keys_path: str | Path | None = None) -> tuple[int, int]:
    """Return (N, D) for the requested DME family (MSV70 / MSV80 / MSV801 / MSD80 / MSD81)."""
    fam = auth_family.upper()
    if fam not in KEY_ID_BY_FAMILY:
        raise ValueError(
            f"Unsupported auth_family {auth_family!r}; expected one of {sorted(KEY_ID_BY_FAMILY)}"
        )
    store = load_key_store(keys_path)
    if fam not in store:
        key_id = KEY_ID_BY_FAMILY[fam]
        raise KeyError(
            f"No Level 3 key loaded for {fam} (SP-Daten SGIDC.as2 key ID {key_id}). "
            f"Check {keys_path or keys_file()} or re-run tools/setup_daten.py."
        )
    return store[fam]


def build_3108_payload(
    user_id: bytes,
    ecu_serial: bytes,
    challenge: bytes,
    modulus: int | None = None,
    private_exp: int | None = None,
    auth_family: str = "MSV80",
) -> bytes:
    """Build the 70-byte UDS 31 08 ReleaseAuthentication request payload."""
    if modulus is None or private_exp is None:
        modulus, private_exp = get_level3_keypair(auth_family)
    if len(user_id) != 4:
        raise ValueError(f"user_id must be 4 bytes, got {len(user_id)}")
    if len(ecu_serial) != 4:
        raise ValueError(f"ecu_serial must be 4 bytes, got {len(ecu_serial)}")
    if len(challenge) != 8:
        raise ValueError(f"challenge must be 8 bytes, got {len(challenge)}")

    digest = hashlib.md5(user_id + ecu_serial + challenge).digest()
    m = int.from_bytes(digest, "little")
    sig = pow(m, private_exp, modulus)

    payload = bytearray(b"\x31\x08\x00\x00\x00\x10")
    for i in range(16):
        word = (sig >> (32 * i)) & 0xFFFFFFFF
        payload += struct.pack(">I", word)
    return bytes(payload)


def read_ecu_serial(client) -> bytes:
    """Read the 4-byte ECU serial used by 31 07 / 31 08 via UDS 1A 89."""
    resp = client.request(b"\x1A\x89")
    if not resp or len(resp) < 11 or resp[:2] != b"\x5A\x89":
        raise RuntimeError(
            f"1A 89 (ReadEcuIdentification serial) failed: {resp.hex(' ') if resp else None}"
        )
    return bytes(resp[7:11])


def authenticate_level3(
    client,
    user_id: bytes = b"\x00\x00\x00\x00",
    ecu_serial: bytes | None = None,
    auth_family: str = "MSV80",
    verbose: bool = True,
) -> bytes:
    """Perform 1A 89 -> 31 07 03 -> 31 08 Level 3 RSA-512 authentication.

    Works identically with SocketCanUds, KdcanUds, EmuUds, and EmuClientAdapter.
    Returns the final 31 08 response (b'\\x71\\x08\\x01' on success).
    """
    if ecu_serial is None:
        ecu_serial = read_ecu_serial(client)
        if verbose:
            print(f"1A 89 -> ECU serial {ecu_serial.hex()}", flush=True)

    r07 = client.request(b"\x31\x07\x03" + user_id)
    if verbose:
        print(f"31 07 03 -> {r07.hex(' ') if r07 else None}", flush=True)
    if not r07 or len(r07) != 10 or r07[:2] != b"\x71\x07":
        raise RuntimeError(f"31 07 03 (RequestForAuthentication) failed: {r07.hex(' ') if r07 else None}")

    challenge = bytes(r07[2:10])
    req_3108 = build_3108_payload(user_id, ecu_serial, challenge, auth_family=auth_family)
    r08 = client.poll_routine(req_3108)
    if verbose:
        print(f"31 08 ({auth_family}) -> {r08.hex(' ') if r08 else None}", flush=True)
    if r08 != b"\x71\x08\x01":
        raise RuntimeError(f"31 08 (ReleaseAuthentication) rejected: {r08.hex(' ') if r08 else None}")
    return r08


def authenticate_and_enter_programming(
    client,
    user_id: bytes = b"\x00\x00\x00\x00",
    session: int = 0x85,
    ecu_serial: bytes | None = None,
    auth_family: str = "MSV80",
    verbose: bool = True,
    in_car_bus=None,
    settle_asw_handoff: bool = False,
) -> bytes:
    """Authenticate at Level 3 (for session 0x85) and enter the programming session.

    When `settle_asw_handoff=True` (used in `--in-car` mode when connecting to a
    booted car running ASW), waits for the ECU's ASW -> CBOOT warm handoff
    (`ResetZeit`, ~1.5 s) after the first `10 85 -> 50 85`, verifies the DME is
    alive, and confirms programming session `0x85` inside CBOOT (re-authenticating
    once automatically if the ASW -> CBOOT reset cleared Level 3 auth state).
    """
    if session == 0x85:
        authenticate_level3(
            client,
            user_id=user_id,
            ecu_serial=ecu_serial,
            auth_family=auth_family,
            verbose=verbose,
        )
    resp = client.request(bytes([0x10, session]))
    if verbose:
        print(f"10 {session:02x} -> {resp.hex(' ') if resp else None}", flush=True)
    if not resp or resp[:2] != bytes([0x50, session]):
        raise RuntimeError(
            f"Could not enter programming session 0x{session:02x}: "
            f"{resp.hex(' ') if resp else None}"
        )

    if settle_asw_handoff:
        if verbose:
            print("[in-car] Waiting for potential ASW -> CBOOT handoff (ResetZeit)...", flush=True)
        if in_car_bus is not None:
            in_car_bus.sleep(1.5)
        else:
            import time

            time.sleep(1.5)
        if hasattr(client, "wait_alive"):
            alive = client.wait_alive(timeout=15.0)
            if verbose:
                print(f"[in-car] Post-ECUPM alive 1A 89 -> {alive.hex(' ')}", flush=True)
        confirm = client.request(bytes([0x10, session]))
        if verbose:
            print(f"[in-car] Confirm 10 {session:02x} -> {confirm.hex(' ') if confirm else None}", flush=True)
        if confirm == bytes([0x7F, 0x10, 0x33]) and session == 0x85:
            if verbose:
                print("[in-car] CBOOT reset cleared Level 3 auth — re-authenticating inside CBOOT...", flush=True)
            authenticate_level3(
                client,
                user_id=user_id,
                ecu_serial=ecu_serial,
                auth_family=auth_family,
                verbose=verbose,
            )
            confirm = client.request(bytes([0x10, session]))
            if verbose:
                print(f"[in-car] CBOOT 10 {session:02x} -> {confirm.hex(' ') if confirm else None}", flush=True)
        if not confirm or confirm[:2] != bytes([0x50, session]):
            raise RuntimeError(
                f"Could not confirm programming session 0x{session:02x} after handoff: "
                f"{confirm.hex(' ') if confirm else None}"
            )
        return confirm

    return resp
