"""TON address validation, normalization, and user-friendly formatting.

Canonical internal representation is lowercase raw form: "<workchain>:<64 hex chars>".
User-friendly base64url form (EQ.../UQ..., 48 chars with CRC16-XMODEM) is accepted on
input and emitted in human-facing reports (always in full, never shortened).
"""

from __future__ import annotations

import base64
import binascii
import re

BASECHAIN = 0
MASTERCHAIN = -1
VALID_WORKCHAINS = (BASECHAIN, MASTERCHAIN)

_RAW_RE = re.compile(r"^(-?\d+):([0-9a-fA-F]{64})$")
_FRIENDLY_RE = re.compile(r"^[A-Za-z0-9+/_-]{48}$")

_TAG_BOUNCEABLE = 0x11
_TAG_NON_BOUNCEABLE = 0x51
_TAG_TESTNET = 0x80


class AddressError(ValueError):
    """Raised when a string is not a valid TON mainnet address."""


def crc16(data: bytes) -> bytes:
    """Compute CRC16-XMODEM checksum used in user-friendly TON addresses."""
    reg = 0
    for byte in data:
        reg ^= byte << 8
        for _ in range(8):
            reg = ((reg << 1) ^ 0x1021) if reg & 0x8000 else (reg << 1)
            reg &= 0xFFFF
    return reg.to_bytes(2, "big")


def normalize(address: str, *, workchains: tuple[int, ...] = VALID_WORKCHAINS) -> str:
    """Return canonical lowercase raw form ('0:<64 hex>') or raise AddressError."""
    if not isinstance(address, str):
        raise AddressError("address must be a string")
    text = address.strip()
    if not text:
        raise AddressError("address is empty")

    raw_match = _RAW_RE.match(text)
    if raw_match:
        workchain, account = int(raw_match.group(1)), raw_match.group(2).lower()
    elif _FRIENDLY_RE.match(text):
        workchain, account = _parse_friendly(text)
    else:
        raise AddressError("expected raw '<wc>:<64 hex>' or 48-char user-friendly TON address")

    if workchain not in workchains:
        raise AddressError(f"unsupported workchain {workchain} (expected {workchains})")
    return f"{workchain}:{account}"


def safe_normalize(
    address: object, *, workchains: tuple[int, ...] = VALID_WORKCHAINS
) -> str | None:
    """Normalize an address string, returning None for empty or malformed inputs."""
    if not isinstance(address, str) or not address.strip():
        return None
    try:
        return normalize(address, workchains=workchains)
    except AddressError:
        return None


def _parse_friendly(text: str) -> tuple[int, str]:
    if any(c in text for c in "-_") and any(c in text for c in "+/"):
        raise AddressError("address mixes base64 and base64url alphabets")
    try:
        data = base64.urlsafe_b64decode(text.replace("+", "-").replace("/", "_"))
    except (binascii.Error, ValueError) as exc:
        raise AddressError("address is not valid base64") from exc
    if len(data) != 36:
        raise AddressError("user-friendly address must decode to 36 bytes")
    if crc16(data[:34]) != data[34:]:
        raise AddressError("CRC16 checksum mismatch")

    tag = data[0]
    if tag & _TAG_TESTNET:
        raise AddressError("testnet addresses are not supported on mainnet scanner")
    if tag not in (_TAG_BOUNCEABLE, _TAG_NON_BOUNCEABLE):
        raise AddressError(f"unknown address tag 0x{tag:02x}")
    workchain = int.from_bytes(data[1:2], "big", signed=True)
    return workchain, data[2:34].hex()


def to_raw_upper(address: str) -> str:
    """Return uppercase raw form ('0:<64 HEX>') expected by Toncenter v3 query parameters."""
    canonical = normalize(address, workchains=VALID_WORKCHAINS)
    wc, hex_part = canonical.split(":", 1)
    return f"{wc}:{hex_part.upper()}"


def to_friendly(address: str, *, bounceable: bool = True) -> str:
    """Return full 48-char base64url user-friendly TON address."""
    canonical = normalize(address, workchains=VALID_WORKCHAINS)
    wc_str, hex_part = canonical.split(":", 1)
    wc = int(wc_str)
    if not (-128 <= wc <= 127):
        raise AddressError(f"workchain {wc} out of int8 range")
    tag = _TAG_BOUNCEABLE if bounceable else _TAG_NON_BOUNCEABLE
    body = bytes([tag]) + wc.to_bytes(1, "big", signed=True) + bytes.fromhex(hex_part)
    return base64.urlsafe_b64encode(body + crc16(body)).decode("ascii")


def invalid_workchain(address: str | None) -> int | None:
    """Return workchain id if a well-formed TON address targets a non-existent workchain."""
    if not isinstance(address, str):
        return None
    text = address.strip()
    if not text:
        return None

    raw_match = _RAW_RE.match(text)
    if raw_match:
        wc = int(raw_match.group(1))
        return None if wc in VALID_WORKCHAINS else wc

    if _FRIENDLY_RE.match(text):
        try:
            wc, _ = _parse_friendly(text)
        except AddressError:
            return None
        return None if wc in VALID_WORKCHAINS else wc

    return None


def same(a: str | None, b: str | None) -> bool:
    """Return True iff both strings normalize to the same mainnet address."""
    na = safe_normalize(a)
    nb = safe_normalize(b)
    return na is not None and na == nb
