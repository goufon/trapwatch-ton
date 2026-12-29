"""Offline unit tests for pure TVM BoC decoders (sale_data, telemint_data, nft_data, boc_utils)."""

from __future__ import annotations

import base64
import time
from fractions import Fraction

from pytoniq_core import Address, Cell, HashMap, begin_cell

from trapwatch_ton.decoders.boc_utils import extract_state_init_cells
from trapwatch_ton.decoders.nft_data import decode_nft_item
from trapwatch_ton.decoders.sale_data import (
    check_untrusted_marketplace,
    decode_sale,
    decode_sale_cell,
    find_invalid_workchain,
)
from trapwatch_ton.decoders.telemint_data import decode_telemint
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.ton.units import NANO_PER_TON

GETGEMS_FACTORY = "0:39d63083e48f46452ff8a04cd0d3733a90c8be299aa5951b62741759b2c17e0e"
GETGEMS_FEE = "0:a3935861f79daf59a13d6d182e1640210c02f98e3df18fda74b8f5ab141abf18"
FRAGMENT_TREASURY = "0:68f3a076d3451a18fd41e05c71b4c020545d46b2757064e65825ded0c49bf02c"
KNOWN_ATTACKER = "0:a87597fd1703ee3960c66d8e6e10c13dcf45d6ac228f55c23e8db7e8da6fff58"
SELLER = "0:" + "1" * 64
NFT = "0:" + "2" * 64
ROYALTY = "0:" + "3" * 64
FOREIGN = "0:" + "4" * 64
COLLECTION = "0:" + "5" * 64
BIDDER = "0:" + "6" * 64


def _boc_b64(cell) -> str:
    return base64.b64encode(cell.to_boc()).decode("ascii")


def build_v4r1_boc(
    *,
    complete: bool = False,
    marketplace: str | None = GETGEMS_FACTORY,
    owner: str | None = SELLER,
    price_nano: int = 50 * NANO_PER_TON,
    fee_wallet: str | None = GETGEMS_FEE,
    royalty_addr: str | None = ROYALTY,
    mp_fee_u17: int = 5000,
    roy_u17: int = 5000,
    nft: str = NFT,
    created_at: int = 1735000000,
    trailing_static_bits: int = 0,
    jetton_dict_cell=None,
) -> str:
    sb = (
        begin_cell()
        .store_address(Address(fee_wallet) if fee_wallet else None)
        .store_address(Address(royalty_addr) if royalty_addr else None)
        .store_uint(mp_fee_u17, 17)
        .store_uint(roy_u17, 17)
        .store_address(Address(nft))
        .store_uint(created_at, 32)
    )
    if trailing_static_bits > 0:
        sb.store_uint(1, trailing_static_bits)
    static = sb.end_cell()

    rb = (
        begin_cell()
        .store_bit(1 if complete else 0)
        .store_address(Address(marketplace) if marketplace else None)
        .store_address(Address(owner) if owner else None)
        .store_coins(price_nano)
        .store_uint(0, 32)  # sold_at
        .store_uint(0, 64)  # query_id
        .store_ref(static)
    )
    if jetton_dict_cell is not None:
        rb.store_bit(1).store_ref(jetton_dict_cell)
    else:
        rb.store_bit(0)
    return _boc_b64(rb.end_cell())


def build_v3r3_boc(
    *,
    complete: bool = False,
    marketplace: str | None = GETGEMS_FACTORY,
    nft: str = NFT,
    owner: str | None = SELLER,
    price_nano: int = 20 * NANO_PER_TON,
    fee_wallet: str | None = GETGEMS_FEE,
    fee_nano: int = 1 * NANO_PER_TON,
    royalty_addr: str | None = ROYALTY,
    royalty_nano: int = 1 * NANO_PER_TON,
) -> str:
    fees = (
        begin_cell()
        .store_address(Address(fee_wallet) if fee_wallet else None)
        .store_coins(fee_nano)
        .store_address(Address(royalty_addr) if royalty_addr else None)
        .store_coins(royalty_nano)
        .end_cell()
    )
    root = (
        begin_cell()
        .store_bit(1 if complete else 0)
        .store_uint(1735000000, 32)
        .store_address(Address(marketplace) if marketplace else None)
        .store_address(Address(nft))
        .store_address(Address(owner) if owner else None)
        .store_coins(price_nano)
        .store_ref(fees)
        .end_cell()
    )
    return _boc_b64(root)


def build_gift_v1_boc(
    *,
    seller_nano: int = 100 * NANO_PER_TON,
    state: int = 1,
    seller: str = SELLER,
    nft: str = NFT,
    fee_wallet: str = FRAGMENT_TREASURY,
    fee_bps: int = 200,
) -> str:
    fee_cell = begin_cell().store_address(Address(fee_wallet)).store_uint(fee_bps, 16).end_cell()
    info = (
        begin_cell()
        .store_address(Address(seller))
        .store_address(Address(nft))
        .store_coins(seller_nano)
        .store_uint(42, 64)
        .store_ref(fee_cell)
        .end_cell()
    )
    root = begin_cell().store_coins(seller_nano).store_uint(state, 8).store_ref(info).end_cell()
    return _boc_b64(root)


def build_telemint_boc(
    *,
    initialized: bool = True,
    owner: str = SELLER,
    collection: str = COLLECTION,
    has_auction: bool = False,
    buy_now: bool = False,
    end_time: int = 1736000000,
    beneficiary: str = SELLER,
    last_bidder: str | None = None,
    last_bid_nano: int = 0,
    last_bid_ts: int = 0,
) -> str:
    cfg = begin_cell().store_uint(777, 256).store_address(Address(collection)).end_cell()
    if not initialized:
        root = begin_cell().store_ref(cfg).store_maybe_ref(None).end_cell()
        return _boc_b64(root)

    content = begin_cell().store_uint(0, 8).end_cell()
    royalty = (
        begin_cell()
        .store_uint(5, 16)
        .store_uint(100, 16)
        .store_address(Address(FRAGMENT_TREASURY))
        .end_cell()
    )
    auction_cell = None
    if has_auction:
        lb_cell = None
        if last_bidder is not None and last_bid_nano > 0:
            lb_cell = (
                begin_cell()
                .store_address(Address(last_bidder))
                .store_coins(last_bid_nano)
                .store_uint(last_bid_ts, 32)
                .end_cell()
            )
        ast = (
            begin_cell()
            .store_maybe_ref(lb_cell)
            .store_coins(10 * NANO_PER_TON)
            .store_uint(end_time, 32)
            .end_cell()
        )
        max_bid = 10 * NANO_PER_TON if buy_now else 0
        acfg = (
            begin_cell()
            .store_address(Address(beneficiary))
            .store_coins(10 * NANO_PER_TON)
            .store_coins(max_bid)
            .store_uint(5, 8)
            .store_uint(300, 32)
            .store_uint(3600, 32)
            .end_cell()
        )
        auction_cell = begin_cell().store_ref(ast).store_ref(acfg).end_cell()

    state = (
        begin_cell()
        .store_address(Address(owner))
        .store_ref(content)
        .store_maybe_ref(auction_cell)
        .store_ref(royalty)
        .end_cell()
    )
    root = begin_cell().store_ref(cfg).store_maybe_ref(state).end_cell()
    return _boc_b64(root)


def build_nft_item_boc(
    *,
    initialized: bool = True,
    index: int = 42,
    collection: str = COLLECTION,
    owner: str = SELLER,
) -> str:
    b = begin_cell().store_uint(index, 64).store_address(Address(collection))
    if initialized:
        b.store_address(Address(owner)).store_ref(begin_cell().store_uint(0, 8).end_cell())
    return _boc_b64(b.end_cell())


def build_state_init_boc(*, code_cell, data_cell) -> str:
    # StateInit: split_depth=0, special=0, code=1(^code), data=1(^data), library=0
    cell = (
        begin_cell()
        .store_bit(0)
        .store_bit(0)
        .store_bit(1)
        .store_ref(code_cell)
        .store_bit(1)
        .store_ref(data_cell)
        .store_bit(0)
        .end_cell()
    )
    return _boc_b64(cell)


def test_decode_sale_v2_v3r3_v4r1_with_jetton_dict_and_gift_v1() -> None:
    reg = VerifiedRegistry.load_default()

    # Build a genuine 2-entry v4r1 jetton_price_dict using pytoniq_core.HashMap
    hm = HashMap(256, value_serializer=lambda v, b: b.store_coins(v))
    jw1 = int("a" * 64, 16)
    jw2 = int("b" * 64, 16)
    hm.set_int_key(jw1, 50_000_000)
    hm.set_int_key(jw2, 123_456_789)
    dict_cell = hm.serialize()

    sd_v4 = decode_sale(build_v4r1_boc(jetton_dict_cell=dict_cell), "v4r1")
    assert sd_v4 is not None
    assert sd_v4.complete is False
    assert sd_v4.initialized is True
    assert sd_v4.nano == 50 * NANO_PER_TON
    assert sd_v4.jettons_truncated is False
    assert sd_v4.jettons == {"0:" + "a" * 64: 50_000_000, "0:" + "b" * 64: 123_456_789}
    assert sd_v4.fee_percent == Fraction(5, 1)
    assert check_untrusted_marketplace(sd_v4, reg) is None
    assert find_invalid_workchain(sd_v4) is None

    for ver in ("v2", "v3", "v3r2", "v3r3"):
        sd_leg = decode_sale(build_v3r3_boc(), ver)
        assert sd_leg is not None and sd_leg.version == ver and sd_leg.nano == 20 * NANO_PER_TON

    sd_gift = decode_sale(build_gift_v1_boc(seller_nano=100 * NANO_PER_TON, fee_bps=200), "gift_v1")
    assert sd_gift is not None
    assert sd_gift.complete is False
    assert sd_gift.state_raw == 1
    assert sd_gift.nano == 102 * NANO_PER_TON
    assert check_untrusted_marketplace(sd_gift, reg) is None

    sd_gift_pending = decode_sale(build_gift_v1_boc(state=0), "gift_v1")
    assert sd_gift_pending is not None and sd_gift_pending.complete is True and sd_gift_pending.initialized is False


def _serialize_dag_boc_fast(root: Cell) -> str:
    """Linear-time O(unique_cells) BoC serializer so tests can craft depth-30 DAG bombs in <1ms."""
    # Post-order deduplication by Python object identity
    visited: set[int] = set()
    post_order: list[Cell] = []

    def dfs(cell: Cell) -> None:
        cid = id(cell)
        if cid in visited:
            return
        visited.add(cid)
        for ref in cell.refs:
            dfs(ref)
        post_order.append(cell)

    dfs(root)
    topo = list(reversed(post_order))
    idx_of = {id(c): i for i, c in enumerate(topo)}
    cells_count = len(topo)
    size_bytes = 1 if cells_count < 256 else 2

    body = bytearray()
    for cell in topo:
        d1 = len(cell.refs)
        bit_len = len(cell.bits)
        d2 = (bit_len // 8) + ((bit_len + 7) // 8)
        body.append(d1)
        body.append(d2)
        if bit_len % 8 == 0:
            body.extend(cell.bits.tobytes())
        else:
            padded = cell.bits.copy()
            padded.append(1)
            while len(padded) % 8 != 0:
                padded.append(0)
            body.extend(padded.tobytes())
        for ref in cell.refs:
            body.extend(idx_of[id(ref)].to_bytes(size_bytes, "big"))

    off_bytes = max(1, (len(body).bit_length() + 7) // 8)
    header = bytearray(b"\xb5\xee\x9c\x72")  # standard BoC magic
    header.append(size_bytes)  # has_idx=0, has_crc32c=0, has_cache_bits=0, flags=0, size=size_bytes
    header.append(off_bytes)
    header.extend(cells_count.to_bytes(size_bytes, "big"))
    header.extend((1).to_bytes(size_bytes, "big"))  # roots = 1
    header.extend((0).to_bytes(size_bytes, "big"))  # absent = 0
    header.extend(len(body).to_bytes(off_bytes, "big"))
    header.extend((0).to_bytes(size_bytes, "big"))  # root index = 0
    return base64.b64encode(bytes(header + body)).decode("ascii")


def test_v4r1_dag_bomb_dos_resistance_and_evasion_hardening() -> None:
    reg = VerifiedRegistry.load_default()

    # 1. Construct a genuine depth-30 shared-ref HashMapE DAG bomb (2^30 = 1.07B logical leaves!)
    # Serialized in <1ms via linear DAG BoC encoder, then tested against BOTH decode_sale & extract_state_init_cells.
    leaf = begin_cell().store_uint(0, 2).store_coins(1_000_000).end_cell()
    node = leaf
    for _ in range(30):
        node = begin_cell().store_uint(0, 2).store_ref(node).store_ref(node).end_cell()
    static_cell = (
        begin_cell()
        .store_address(Address(GETGEMS_FEE))
        .store_address(Address(ROYALTY))
        .store_uint(5000, 17)
        .store_uint(5000, 17)
        .store_address(Address(NFT))
        .store_uint(1735000000, 32)
        .end_cell()
    )
    bomb_root = (
        begin_cell()
        .store_bit(0)
        .store_address(Address(GETGEMS_FACTORY))
        .store_address(Address(SELLER))
        .store_coins(50 * NANO_PER_TON)
        .store_uint(0, 32)
        .store_uint(0, 64)
        .store_ref(static_cell)
        .store_bit(1)
        .store_ref(node)
        .end_cell()
    )
    bomb_boc = _serialize_dag_boc_fast(bomb_root)
    si_bomb_cell = (
        begin_cell()
        .store_bit(0)
        .store_bit(0)
        .store_bit(1)
        .store_ref(begin_cell().store_uint(1, 8).end_cell())
        .store_bit(1)
        .store_ref(bomb_root)
        .store_bit(0)
        .end_cell()
    )
    si_bomb_boc = _serialize_dag_boc_fast(si_bomb_cell)

    t0 = time.monotonic()
    sd_bomb = decode_sale(bomb_boc, "v4r1")
    _, si_data_cell = extract_state_init_cells(si_bomb_boc)
    sd_from_si = decode_sale_cell(si_data_cell, "v4r1")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.25, f"Depth-30 DAG bomb decoding took too long: {elapsed:.3f}s"
    assert sd_bomb is not None and sd_bomb.jettons_truncated is True and sd_bomb.nano == 50 * NANO_PER_TON
    assert sd_from_si is not None and sd_from_si.jettons_truncated is True

    # 2. Evasion attempts: marketplace=addr_none, trailing padding bits, malformed dict, pending owner=addr_none
    sd_none_mp = decode_sale(build_v4r1_boc(marketplace=None, trailing_static_bits=3), "v4r1")
    assert sd_none_mp is not None
    assert sd_none_mp.marketplace is None
    assert check_untrusted_marketplace(sd_none_mp, reg) == "missing_marketplace"

    bad_dict_leaf = begin_cell().store_uint(0, 2).end_cell()  # missing Coins value
    sd_bad_dict = decode_sale(build_v4r1_boc(jetton_dict_cell=bad_dict_leaf), "v4r1")
    assert sd_bad_dict is not None and sd_bad_dict.jettons_truncated is True

    # Pending v4r1 (owner=addr_none) decodes cleanly as uninitialized + catches invalid workchain
    sd_pending_wc = decode_sale(build_v4r1_boc(owner=None, fee_wallet="5:" + "9" * 64), "v4r1")
    assert sd_pending_wc is not None
    assert sd_pending_wc.initialized is False and sd_pending_wc.complete is True
    assert find_invalid_workchain(sd_pending_wc) == ("fee_wallet", "5:" + "9" * 64, 5)

    # 3. Fee-wallet spoofing checks
    sd_self_fee = decode_sale(build_v4r1_boc(marketplace=GETGEMS_FACTORY, owner=SELLER, fee_wallet=SELLER), "v4r1")
    assert sd_self_fee is not None and check_untrusted_marketplace(sd_self_fee, reg) == "seller_is_fee_wallet"

    sd_attacker_fee = decode_sale(
        build_v4r1_boc(marketplace=GETGEMS_FACTORY, owner=SELLER, fee_wallet=KNOWN_ATTACKER), "v4r1"
    )
    assert sd_attacker_fee is not None and check_untrusted_marketplace(sd_attacker_fee, reg) == "attacker_fee_wallet"

    assert decode_sale("not-a-valid-boc", "v4r1") is None
    assert decode_sale(build_v4r1_boc(), "unknown_ver") is None


def test_decode_telemint_nft_item_and_state_init() -> None:
    td_uninit = decode_telemint(build_telemint_boc(initialized=False))
    assert td_uninit is not None and td_uninit.initialized is False and td_uninit.has_auction is False

    td_bid = decode_telemint(
        build_telemint_boc(
            initialized=True,
            has_auction=True,
            last_bidder=BIDDER,
            last_bid_nano=15 * NANO_PER_TON,
            last_bid_ts=1735500000,
        )
    )
    assert td_bid is not None
    assert td_bid.has_auction is True
    assert td_bid.last_bidder == BIDDER
    assert td_bid.last_bid_nano == 15 * NANO_PER_TON
    assert td_bid.last_bid_ts == 1735500000

    ni_uninit = decode_nft_item(build_nft_item_boc(initialized=False))
    assert ni_uninit is not None and ni_uninit.initialized is False and ni_uninit.owner is None

    ni_init = decode_nft_item(build_nft_item_boc(initialized=True, owner=SELLER, collection=COLLECTION))
    assert ni_init is not None and ni_init.initialized is True and ni_init.owner == SELLER

    code_cell = begin_cell().store_uint(0x1234, 16).end_cell()
    data_cell = begin_cell().store_uint(0xABCD, 16).end_cell()
    si_boc = build_state_init_boc(code_cell=code_cell, data_cell=data_cell)
    got_code_hash, got_data_cell = extract_state_init_cells(si_boc)
    assert got_code_hash == base64.b64encode(code_cell.hash).decode("ascii")
    assert got_data_cell is not None and got_data_cell.hash == data_cell.hash
