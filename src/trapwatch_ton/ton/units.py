"""Exact integer nanoTON formatting and UTC ISO-8601 timestamp helpers."""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import Decimal

NANO_PER_TON = 1_000_000_000
_NANO_DEC = Decimal(NANO_PER_TON)


def format_ton(nano: int, *, max_decimals: int = 4) -> str:
    """Format an exact integer nanoTON amount into a clean decimal TON string."""
    if not isinstance(nano, int) or isinstance(nano, bool):
        raise TypeError("nanoTON amount must be an int")
    if not isinstance(max_decimals, int) or isinstance(max_decimals, bool) or max_decimals < 0:
        raise ValueError("max_decimals must be a non-negative integer")
    sign = "-" if nano < 0 else ""
    abs_val = abs(nano)
    whole, frac = divmod(abs_val, NANO_PER_TON)
    if frac == 0 or max_decimals == 0:
        return "0" if whole == 0 else f"{sign}{whole}"
    frac_str = f"{frac:09d}"[:max_decimals].rstrip("0")
    if not frac_str:
        # Preserve tiny non-zero dust amounts (e.g. 1 nanoTON) when decimals are requested
        frac_str = f"{frac:09d}".rstrip("0")
    return f"{sign}{whole}.{frac_str}"


def iso_utc(timestamp: int | float | None) -> str | None:
    """Convert UNIX timestamp to UTC ISO-8601 string (Z suffix)."""
    if timestamp is None:
        return None
    return datetime.fromtimestamp(int(timestamp), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_iso() -> str:
    """Current UTC timestamp formatted as ISO-8601."""
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def nano_to_decimal(nano: int) -> Decimal:
    """Exact Decimal representation in TON."""
    if not isinstance(nano, int) or isinstance(nano, bool):
        raise TypeError("nanoTON amount must be an int")
    return Decimal(nano) / _NANO_DEC
