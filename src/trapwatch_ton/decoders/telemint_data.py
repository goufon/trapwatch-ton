"""Pure offline TVM storage BoC decoder for Fragment / Telegram `Teleitem` contracts.

Verified bit-for-bit against `TelegramMessenger/telemint` (`telemint_common.fc`,
`telemint_item.fc`) across all 4 active code hashes (Usernames, Anonymous Numbers,
Telegram Gifts v1 & v2).

Crucial security invariant: while an active auction is present (`has_auction=True` and
either `last_bid_nano > 0` or `now < end_time`), Teleitem rejects TEP-62 `op::transfer`
(`0x5fcc3d14`) with `exit_code = 214` (`err::forbidden_not_stake` in `common.fc`), and
non-owner transfers fail with `exit_code = 216` (`err::forbidden_transfer`).
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction

from trapwatch_ton.decoders.boc_utils import load_msg_address, safe_cell_from_boc

TELEMINT_VERSIONS = ("usernames", "numbers", "gifts_v1", "gifts_v2")


@dataclass(frozen=True)
class TelemintDetails:
    """Decoded persistent storage of a Teleitem contract."""

    initialized: bool
    index: int
    collection: str | None
    owner: str | None
    has_auction: bool
    is_buy_now: bool = False
    beneficiary: str | None = None
    initial_min_bid_nano: int = 0
    min_bid_nano: int = 0
    max_bid_nano: int = 0
    min_bid_step_percent: int = 0
    min_extend_time: int = 0
    duration: int = 0
    end_time: int = 0
    last_bidder: str | None = None
    last_bid_nano: int = 0
    last_bid_ts: int = 0
    royalty_address: str | None = None
    royalty_percent: Fraction | None = None


def _pct(numerator: int, denominator: int) -> Fraction | None:
    if denominator <= 0:
        return None
    return Fraction(numerator * 100, denominator)


def decode_telemint(data_boc: str | None) -> TelemintDetails | None:
    """Decode a Teleitem contract's `data_boc`. Returns None on any parse error."""
    cell = safe_cell_from_boc(data_boc)
    if cell is None:
        return None
    try:
        root = cell.begin_parse()
        if not root.remaining_refs:
            return None
        cfg = root.load_ref().begin_parse()
        index = int(cfg.load_uint(256))
        collection, _ = load_msg_address(cfg)
        state_cell = root.load_maybe_ref()

        if state_cell is None:
            return TelemintDetails(
                initialized=False,
                index=index,
                collection=collection,
                owner=None,
                has_auction=False,
            )

        st = state_cell.begin_parse()
        owner, _ = load_msg_address(st)
        _content = st.load_ref()
        auction_cell = st.load_maybe_ref()
        roy = st.load_ref().begin_parse()
        roy_num = int(roy.load_uint(16))
        roy_den = int(roy.load_uint(16))
        roy_addr, _ = load_msg_address(roy)
        roy_pct = _pct(roy_num, roy_den)

        if auction_cell is None:
            return TelemintDetails(
                initialized=True,
                index=index,
                collection=collection,
                owner=owner,
                has_auction=False,
                royalty_address=roy_addr,
                royalty_percent=roy_pct,
            )

        ac = auction_cell.begin_parse()
        ast = ac.load_ref().begin_parse()
        acfg = ac.load_ref().begin_parse()

        last_bid_cell = ast.load_maybe_ref()
        min_bid = int(ast.load_coins())
        end_time = int(ast.load_uint(32))

        if last_bid_cell is not None:
            lb = last_bid_cell.begin_parse()
            last_bidder, _ = load_msg_address(lb)
            last_bid_nano = int(lb.load_coins())
            last_bid_ts = int(lb.load_uint(32))
        else:
            last_bidder = None
            last_bid_nano = 0
            last_bid_ts = 0

        beneficiary, _ = load_msg_address(acfg)
        initial_min_bid = int(acfg.load_coins())
        max_bid = int(acfg.load_coins())
        min_bid_step = int(acfg.load_uint(8))
        min_extend_time = int(acfg.load_uint(32))
        duration = int(acfg.load_uint(32))

        is_buy_now = max_bid > 0 and max_bid == initial_min_bid and last_bid_nano == 0

        return TelemintDetails(
            initialized=True,
            index=index,
            collection=collection,
            owner=owner,
            has_auction=True,
            is_buy_now=is_buy_now,
            beneficiary=beneficiary,
            initial_min_bid_nano=initial_min_bid,
            min_bid_nano=min_bid,
            max_bid_nano=max_bid,
            min_bid_step_percent=min_bid_step,
            min_extend_time=min_extend_time,
            duration=duration,
            end_time=end_time,
            last_bidder=last_bidder,
            last_bid_nano=last_bid_nano,
            last_bid_ts=last_bid_ts,
            royalty_address=roy_addr,
            royalty_percent=roy_pct,
        )
    except Exception:
        return None
