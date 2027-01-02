"""Pure offline TVM storage BoC decoder for TON NFT fixed-price sale contracts.

Supported verified contract layouts:
- `v2`, `v3`, `v3r2`, `v3r3` (Getgems open-source NftFixPriceSale):
    is_complete:1, created_at:32, marketplace:MsgAddress, nft:MsgAddress, owner:MsgAddress,
    full_price:Coins, ^fees (fee_addr:MsgAddress, mp_fee:Coins, royalty_addr:MsgAddress, royalty:Coins)
- `v4r1` (Getgems open-source NftFixPriceSaleV4R1):
    is_complete:1, marketplace:MsgAddress, owner:MsgAddress, full_price:Coins,
    sold_at:32, query_id:64,
    ^static (fee_addr:MsgAddress, royalty_addr:MsgAddress, mp_fee_bps_100k:17,
             royalty_bps_100k:17, nft:MsgAddress, created_at:32),
    jetton_price_dict (bounded HashMapE 256 Coins — DAG-bomb safe)
- `gift_v1` (Fragment / Telegram Gifts fixed-price sale, op 0x474d0001/2):
    seller_price:Coins, state:uint8 (0=pending, 1=active, 2=cancelled, 3=sold),
    ^info (seller:MsgAddress, nft:MsgAddress, initial_price:Coins, nonce:uint64,
           ^fee (fee_address:MsgAddress, fee_bps_10k:uint16))

Pure functions only: no network access. Hardened against DAG-bomb dicts, trailing padding
bits, `addr_none`/`addr_extern`/`addr_var`, and pending uninitialized listings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction

from pytoniq_core import Cell

from trapwatch_ton.decoders.boc_utils import (
    load_msg_address,
    parse_bounded_coins_dict,
    safe_cell_from_boc,
)
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.ton.address import invalid_workchain

LEGACY_V3_VERSIONS = ("v2", "v3", "v3r2", "v3r3")
SALE_VERSIONS = (*LEGACY_V3_VERSIONS, "v4r1", "gift_v1")
V4R1_FEE_BASE = 100_000
GIFT_V1_FEE_BASE = 10_000


@dataclass(frozen=True)
class SaleDetails:
    """Decoded storage terms of a TON fixed-price NFT sale contract."""

    version: str
    nano: int
    complete: bool
    marketplace: str | None
    nft: str | None
    owner: str | None
    fee_wallet: str | None
    initialized: bool = True
    jettons: dict[str, int] = field(default_factory=dict)
    jettons_truncated: bool = False
    fee_percent: Fraction | None = None
    royalty_address: str | None = None
    royalty_percent: Fraction | None = None
    created_at: int | None = None
    state_raw: int | None = None


def _decode_gift_v1_cell(cell: Cell) -> SaleDetails | None:
    try:
        s = cell.begin_parse()
        seller_nano = int(s.load_coins())
        state = int(s.load_uint(8))
        if not s.remaining_refs:
            return None
        info = s.load_ref().begin_parse()
        seller, _ = load_msg_address(info)
        nft, _ = load_msg_address(info)
        if not nft:
            return None
        info.load_coins()  # initial_price
        info.load_uint(64)  # nonce
        if not info.remaining_refs:
            return None
        fee_cell = info.load_ref().begin_parse()
        fee_wallet, _ = load_msg_address(fee_cell)
        fee_bps = int(fee_cell.load_uint(16))
        fee_nano = (seller_nano * fee_bps) // GIFT_V1_FEE_BASE
        total_nano = seller_nano + fee_nano
        fee_pct = Fraction(fee_bps * 100, GIFT_V1_FEE_BASE)
        initialized = state != 0
        # state == 1 -> active on sale; 0=pending deposit, 2=cancelled, 3=sold
        return SaleDetails(
            version="gift_v1",
            nano=total_nano,
            complete=(state != 1),
            marketplace=None,
            nft=nft,
            owner=seller,
            fee_wallet=fee_wallet,
            initialized=initialized,
            jettons={},
            jettons_truncated=False,
            fee_percent=fee_pct,
            royalty_address=None,
            royalty_percent=None,
            created_at=None,
            state_raw=state,
        )
    except Exception:
        return None


def decode_sale_cell(cell: Cell | None, version: str) -> SaleDetails | None:
    """Decode an already-parsed `Cell` of a verified sale contract (zero re-serialization)."""
    if cell is None or version not in SALE_VERSIONS:
        return None
    if version == "gift_v1":
        return _decode_gift_v1_cell(cell)
    try:
        s = cell.begin_parse()
        raw_complete = bool(s.load_bit())
        if version in LEGACY_V3_VERSIONS:
            created_at = int(s.load_uint(32)) or None
            marketplace, _ = load_msg_address(s)
            nft, _ = load_msg_address(s)
            owner, _ = load_msg_address(s)
            if not nft:
                return None
            nano = int(s.load_coins())
            fee_wallet = None
            fee_pct = None
            royalty_addr = None
            royalty_pct = None
            if s.remaining_refs:
                fees = s.load_ref().begin_parse()
                fee_wallet, _ = load_msg_address(fees)
                fee_val = int(fees.load_coins())
                royalty_addr, _ = load_msg_address(fees)
                roy_val = int(fees.load_coins())
                if nano > 0:
                    fee_pct = Fraction(fee_val * 100, nano)
                    royalty_pct = Fraction(roy_val * 100, nano)
            initialized = owner is not None
            # Uninitialized Getgems sales (owner=addr_none) are not actively buyable yet
            effective_complete = raw_complete or (not initialized)
            return SaleDetails(
                version=version,
                nano=nano,
                complete=effective_complete,
                marketplace=marketplace,
                nft=nft,
                owner=owner,
                fee_wallet=fee_wallet,
                initialized=initialized,
                jettons={},
                jettons_truncated=False,
                fee_percent=fee_pct,
                royalty_address=royalty_addr,
                royalty_percent=royalty_pct,
                created_at=created_at,
                state_raw=int(raw_complete),
            )

        # v4r1
        marketplace, _ = load_msg_address(s)
        owner, _ = load_msg_address(s)
        nano = int(s.load_coins())
        s.load_uint(32)  # sold_at
        s.load_uint(64)  # query_id
        if not s.remaining_refs:
            return None
        st = s.load_ref().begin_parse()
        fee_wallet, _ = load_msg_address(st)
        royalty_addr, _ = load_msg_address(st)
        mp_fee_u17 = int(st.load_uint(17))
        roy_u17 = int(st.load_uint(17))
        nft, _ = load_msg_address(st)
        created_at = int(st.load_uint(32)) or None
        if not nft:
            return None

        # Bounded iterative HashMapE walker — immune to DAG bombs and malformed dict values
        jettons, jettons_truncated = parse_bounded_coins_dict(s, key_bits=256)
        fee_pct = Fraction(mp_fee_u17 * 100, V4R1_FEE_BASE)
        royalty_pct = Fraction(roy_u17 * 100, V4R1_FEE_BASE)
        initialized = owner is not None
        effective_complete = raw_complete or (not initialized)
        return SaleDetails(
            version="v4r1",
            nano=nano,
            complete=effective_complete,
            marketplace=marketplace,
            nft=nft,
            owner=owner,
            fee_wallet=fee_wallet,
            initialized=initialized,
            jettons=jettons,
            jettons_truncated=jettons_truncated,
            fee_percent=fee_pct,
            royalty_address=royalty_addr,
            royalty_percent=royalty_pct,
            created_at=created_at,
            state_raw=int(raw_complete),
        )
    except Exception:
        return None


def decode_sale(data_boc: str | None, version: str) -> SaleDetails | None:
    """Decode `data_boc` of a verified `v2`/`v3`/`v3r2`/`v3r3`/`v4r1`/`gift_v1` sale contract."""
    if not data_boc or version not in SALE_VERSIONS:
        return None
    return decode_sale_cell(safe_cell_from_boc(data_boc), version)


def find_invalid_workchain(sd: SaleDetails) -> tuple[str, str, int] | None:
    """Return `(field_name, raw_address, workchain)` for the first non-mainnet workchain target."""
    for name, addr in (
        ("fee_wallet", sd.fee_wallet),
        ("royalty_address", sd.royalty_address),
        ("marketplace", sd.marketplace),
        ("owner", sd.owner),
        ("nft", sd.nft),
    ):
        wc = invalid_workchain(addr)
        if wc is not None and addr is not None:
            return name, addr, wc
    return None


def check_untrusted_marketplace(
    sd: SaleDetails,
    registry: VerifiedRegistry | None,
) -> str | None:
    """Detect untrusted/spoofed marketplace or fee-wallet control inside open-source sale BoCs.

    In Getgems `v2`–`v4r1`, `marketplace` holds admin privileges (e.g. `v4r1` opcode `0x0000022b`
    can send arbitrary messages from the sale contract, enabling hidden Teleitem auctions).
    We also validate `fee_wallet` against self-fee and known attacker clusters.
    """
    if sd.version in (*LEGACY_V3_VERSIONS, "v4r1", "unknown_get_sale_data"):
        mp = sd.marketplace
        if not mp:
            return "missing_marketplace"
        if sd.owner and mp == sd.owner:
            return "seller_is_marketplace"
        if registry is None:
            return "untrusted_marketplace"
        known_mp = (
            mp in registry.marketplace_by_factory
            or mp in registry.marketplace_by_fee_wallet
        )
        if not known_mp:
            return "untrusted_marketplace"
        if sd.fee_wallet:
            if sd.owner and sd.fee_wallet == sd.owner and (sd.fee_percent or 0) > 0:
                return "seller_is_fee_wallet"
            if registry.lookup_attacker(sd.fee_wallet) is not None:
                return "attacker_fee_wallet"
        return None

    if sd.version == "gift_v1":
        if not sd.fee_wallet:
            return "missing_gift_fee_wallet"
        if sd.owner and sd.fee_wallet == sd.owner:
            return "seller_is_fee_wallet"
        if registry is None:
            return "untrusted_gift_fee_wallet"
        if registry.marketplace_by_fee_wallet.get(sd.fee_wallet) == "Fragment":
            return None
        return "untrusted_gift_fee_wallet"

    return None
