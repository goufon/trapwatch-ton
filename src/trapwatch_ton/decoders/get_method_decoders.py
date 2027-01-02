"""Pure offline decoders for Toncenter v3 `/api/v3/runGetMethod` TVM stack results.

Used strictly as a selective read-only fallback when a contract has an unknown `code_hash`
(not in `registry/contract_codes.json`) so BoC layout decoders cannot parse its storage.
Never executes untrusted code and enforces the same BoC size/depth limits as `boc_utils`.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from trapwatch_ton.decoders.boc_utils import load_msg_address, safe_cell_from_boc
from trapwatch_ton.decoders.sale_data import SaleDetails
from trapwatch_ton.ton.address import safe_normalize

# Getgems/TON standard get_sale_data magic headers:
# 0x46495850 ("FIXP" fixed-price sale) | 0x41554354 ("AUCT" auction) | 0x46495851 ("FIXQ" v4r1)
_FIXP_MAGICS = frozenset({0x46495850, 0x46495851})


@dataclass(frozen=True)
class GetNftDataResult:
    """Decoded TEP-62 `get_nft_data()` stack tuple."""

    initialized: bool
    index: int | None
    collection_address: str | None
    owner_address: str | None


@dataclass(frozen=True)
class GetJettonDataResult:
    """Decoded TEP-74 `get_jetton_data()` stack tuple."""

    total_supply: int
    mintable: bool
    admin_address: str | None
    wallet_code_hash: str | None


def parse_stack_int(item: object) -> int | None:
    """Decode a Toncenter v3 `runGetMethod` `num` stack item into a Python int."""
    if not isinstance(item, dict):
        return None
    if item.get("type") != "num":
        return None
    raw = item.get("value")
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if not text:
        return None
    try:
        if text.startswith(("-0x", "+0x", "0x")):
            return int(text, 16)
        return int(text, 10)
    except ValueError:
        return None


def parse_stack_address(item: object) -> str | None:
    """Decode a Toncenter v3 `slice`/`cell` stack item containing a TVM MsgAddress."""
    if not isinstance(item, dict):
        return None
    kind = item.get("type")
    if kind not in ("slice", "cell"):
        return None
    val = item.get("value")
    if not isinstance(val, str) or not val.strip():
        return None
    cell = safe_cell_from_boc(val)
    if cell is None:
        return None
    try:
        addr, _kind = load_msg_address(cell.begin_parse())
    except Exception:
        return None
    return addr


def parse_stack_cell_hash_b64(item: object) -> str | None:
    """Return base64-encoded 32-byte TVM hash of a `cell` stack item (e.g. jetton_wallet_code)."""
    if not isinstance(item, dict) or item.get("type") != "cell":
        return None
    val = item.get("value")
    if not isinstance(val, str) or not val.strip():
        return None
    cell = safe_cell_from_boc(val)
    if cell is None:
        return None
    try:
        return base64.b64encode(cell.hash).decode("ascii")
    except Exception:
        return None


def _is_ok_exit_code(payload: dict[str, Any] | None) -> bool:
    """Accept valid TVM success exit codes (0 or 1), strictly rejecting Python booleans."""
    if not isinstance(payload, dict):
        return False
    ec = payload.get("exit_code")
    return isinstance(ec, int) and not isinstance(ec, bool) and ec in (0, 1)


def parse_get_sale_data_stack(payload: dict[str, Any] | None) -> SaleDetails | None:
    """Decode standard TON/Getgems `get_sale_data()` TVM stack into `SaleDetails`.

    Supports both:
    - 11-element v3/v3r3/v4r1 tuple:
      `(magic, is_complete, created_at, marketplace, nft, owner, full_price,
        marketplace_fee_addr, marketplace_fee, royalty_addr, royalty_amount)`
    - 7-element v2/minimal tuple:
      `(marketplace, nft, owner, full_price, marketplace_fee_addr, marketplace_fee, ...)`
    """
    if not _is_ok_exit_code(payload):
        return None
    assert payload is not None
    stack = payload.get("stack")
    if not isinstance(stack, list) or len(stack) < 7:
        return None

    first_num = parse_stack_int(stack[0])
    # 11-element standard Getgems/TEP-62 fixed-price sale with leading magic int
    if first_num is not None and len(stack) >= 11:
        if first_num not in _FIXP_MAGICS:
            return None
        is_complete_int = parse_stack_int(stack[1])
        if is_complete_int is None:
            return None
        created_at = parse_stack_int(stack[2])
        marketplace = parse_stack_address(stack[3])
        nft = parse_stack_address(stack[4])
        owner = parse_stack_address(stack[5])
        full_price = parse_stack_int(stack[6])
        fee_wallet = parse_stack_address(stack[7])
        fee_amount = parse_stack_int(stack[8])
        royalty_addr = parse_stack_address(stack[9])
        royalty_amount = parse_stack_int(stack[10])
        if full_price is None or full_price < 0 or nft is None:
            return None
        initialized = owner is not None
        raw_complete = is_complete_int != 0
        # Match `sale_data.py`: pending sales with `owner=addr_none` are inactive (`complete=True`)
        effective_complete = raw_complete or (not initialized)
        fee_pct = (
            Fraction(fee_amount * 100, full_price)
            if (fee_amount is not None and fee_amount >= 0 and full_price > 0)
            else None
        )
        royalty_pct = (
            Fraction(royalty_amount * 100, full_price)
            if (royalty_amount is not None and royalty_amount >= 0 and full_price > 0)
            else None
        )
        return SaleDetails(
            version="unknown_get_sale_data",
            complete=effective_complete,
            nano=full_price,
            marketplace=marketplace,
            nft=nft,
            owner=owner,
            fee_wallet=fee_wallet,
            initialized=initialized,
            fee_percent=fee_pct,
            royalty_address=royalty_addr,
            royalty_percent=royalty_pct,
            created_at=created_at,
        )

    # 7-element legacy tuple: (marketplace, nft, owner, full_price, fee_addr, fee, ...)
    marketplace = parse_stack_address(stack[0])
    nft = parse_stack_address(stack[1])
    owner = parse_stack_address(stack[2])
    full_price = parse_stack_int(stack[3])
    if nft is None or full_price is None or full_price < 0:
        return None
    initialized = owner is not None
    fee_wallet = parse_stack_address(stack[4]) if len(stack) > 4 else None
    fee_amount = parse_stack_int(stack[5]) if len(stack) > 5 else None
    fee_pct = (
        Fraction(fee_amount * 100, full_price)
        if (fee_amount is not None and fee_amount >= 0 and full_price > 0)
        else None
    )
    return SaleDetails(
        version="unknown_get_sale_data",
        complete=(not initialized),
        nano=full_price,
        marketplace=marketplace,
        nft=nft,
        owner=owner,
        fee_wallet=fee_wallet,
        initialized=initialized,
        fee_percent=fee_pct,
    )


def parse_get_nft_data_stack(payload: dict[str, Any] | None) -> GetNftDataResult | None:
    """Decode TEP-62 `get_nft_data()` stack `(init?, index, collection, owner, content)`."""
    if not _is_ok_exit_code(payload):
        return None
    assert payload is not None
    stack = payload.get("stack")
    if not isinstance(stack, list) or len(stack) < 4:
        return None
    init_int = parse_stack_int(stack[0])
    if init_int is None:
        return None
    index = parse_stack_int(stack[1])
    collection = safe_normalize(parse_stack_address(stack[2]))
    owner = safe_normalize(parse_stack_address(stack[3]))
    return GetNftDataResult(
        initialized=(init_int != 0),
        index=index,
        collection_address=collection,
        owner_address=owner,
    )


def parse_get_authority_address_stack(payload: dict[str, Any] | None) -> str | None:
    """Decode TEP-85 SBT `get_authority_address()` stack `(authority_address)`."""
    if not _is_ok_exit_code(payload):
        return None
    assert payload is not None
    stack = payload.get("stack")
    if not isinstance(stack, list) or not stack:
        return None
    return safe_normalize(parse_stack_address(stack[0]))


def parse_get_jetton_data_stack(payload: dict[str, Any] | None) -> GetJettonDataResult | None:
    """Decode TEP-74 `get_jetton_data()` stack `(total_supply, mintable, admin, content, wallet_code)`."""
    if not _is_ok_exit_code(payload):
        return None
    assert payload is not None
    stack = payload.get("stack")
    if not isinstance(stack, list) or len(stack) < 5:
        return None
    total_supply = parse_stack_int(stack[0])
    mintable_int = parse_stack_int(stack[1])
    if total_supply is None or total_supply < 0 or mintable_int is None:
        return None
    admin = safe_normalize(parse_stack_address(stack[2]))
    wallet_code_hash = parse_stack_cell_hash_b64(stack[4])
    return GetJettonDataResult(
        total_supply=total_supply,
        mintable=(mintable_int != 0),
        admin_address=admin,
        wallet_code_hash=wallet_code_hash,
    )
