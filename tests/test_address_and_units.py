"""Unit tests for TON address normalization/formatting and exact nanoTON units."""

from __future__ import annotations

import base64

import pytest

from trapwatch_ton.ton.address import (
    AddressError,
    crc16,
    invalid_workchain,
    normalize,
    safe_normalize,
    same,
    to_friendly,
    to_raw_upper,
)
from trapwatch_ton.ton.units import format_ton, iso_utc, nano_to_decimal

USDT_FRIENDLY = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"
USDT_RAW = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"


def test_normalize_and_roundtrip_friendly() -> None:
    assert normalize(USDT_FRIENDLY) == USDT_RAW
    assert normalize(USDT_RAW.upper()) == USDT_RAW
    assert to_friendly(USDT_RAW, bounceable=True) == USDT_FRIENDLY
    assert to_raw_upper(USDT_FRIENDLY) == USDT_RAW.upper()
    assert same(USDT_FRIENDLY, USDT_RAW.upper()) is True


def test_rejects_corrupted_crc_and_invalid_inputs() -> None:
    corrupted = USDT_FRIENDLY[:-1] + ("A" if USDT_FRIENDLY[-1] != "A" else "B")
    with pytest.raises(AddressError, match="CRC16"):
        normalize(corrupted)
    assert safe_normalize(corrupted) is None
    assert safe_normalize("") is None
    assert safe_normalize(None) is None


def test_rejects_mixed_base64_and_invalid_workchain() -> None:
    with pytest.raises(AddressError, match="mixes"):
        normalize("EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_s+s")
    with pytest.raises(AddressError, match="workchain"):
        normalize("1:" + "a" * 64)

    assert invalid_workchain("0:" + "a" * 64) is None
    assert invalid_workchain("-1:" + "a" * 64) is None
    assert invalid_workchain("5:" + "a" * 64) == 5
    # Non-address strings containing colons must not false-positive
    assert invalid_workchain("12:30:00") is None

    # Friendly 48-char address encoding invalid workchain 5
    body = bytes([0x11, 5]) + bytes(32)
    bad_wc_friendly = base64.urlsafe_b64encode(body + crc16(body)).decode("ascii")
    assert invalid_workchain(bad_wc_friendly) == 5


def test_format_ton_exact_integer_arithmetic_and_guards() -> None:
    assert format_ton(0) == "0"
    assert format_ton(1_000_000_000) == "1"
    assert format_ton(1_500_000_000) == "1.5"
    assert format_ton(1_500_000_000, max_decimals=0) == "1"
    assert format_ton(-500_000_000, max_decimals=0) == "0"
    assert format_ton(-250_000_000) == "-0.25"
    assert format_ton(29_411_800_000) == "29.4118"
    assert format_ton(1) == "0.000000001"
    assert iso_utc(1700000000) == "2023-11-14T22:13:20Z"
    assert iso_utc(None) is None

    with pytest.raises(ValueError, match="max_decimals"):
        format_ton(1_000_000_000, max_decimals=-1)
    with pytest.raises(TypeError):
        format_ton(True)
    with pytest.raises(TypeError):
        nano_to_decimal(True)
