"""Shared atomic multi-asset outbound transfer extraction for drainer & anomaly detectors."""

from __future__ import annotations

from dataclasses import dataclass

from trapwatch_ton.decoders.boc_utils import (
    load_msg_address,
    parse_tep74_transfer_body,
    safe_cell_from_boc,
)
from trapwatch_ton.detectors.base import ScanContext
from trapwatch_ton.detectors.trace_graph import build_children_map, msg_dedup_key
from trapwatch_ton.models import TraceRecord, TransactionRecord
from trapwatch_ton.ton.address import safe_normalize

OP_JETTON_TRANSFER = "0x0f8a7ea5"
OP_JETTON_INTERNAL_TRANSFER = "0x178d4519"
OP_NFT_TRANSFER = "0x5fcc3d14"
OP_W5_SIGNED_INTERNAL = "0x73696e74"

RELAYER_MAX_GAS_NANO = 500_000_000  # 0.5 TON
MIN_NATIVE_TON_DRAIN_NANO = 500_000_000  # 0.5 TON
NEAR_EMPTY_BALANCE_NANO = 200_000_000  # 0.2 TON

_EXEMPT_PROTOCOL_ACTIONS = frozenset(
    {
        "jetton_swap",
        "dex_deposit_liquidity",
        "dex_withdraw_liquidity",
        "nft_purchase",
        "nft_put_on_sale",
        "nft_put_on_auction",
        "nft_cancel_sale",
        "ton_stake",
        "stake_deposit",
        "tonstakers_deposit",
        "liquid_staking_deposit",
        "election_deposit",
        "auction_bid",
    }
)

# Strictly protocol contract fields inside action details — NEVER referral_address/seller/recipient!
_PROTOCOL_CONTRACT_KEYS = (
    "pool",
    "router",
    "vault",
    "dex_pool",
    "dex_vault",
    "dex_router",
    "staking_pool",
    "nominator_pool",
    "sale",
    "sale_address",
    "sale_contract",
    "auction",
    "auction_address",
    "nft_collection",
)


@dataclass(frozen=True)
class DrainedAsset:
    """One non-exempt outbound asset transfer from a wallet inside an atomic trace."""

    kind: str  # "native_ton" | "jetton" | "nft"
    recipient: str
    asset_id: str  # "TON" | jetton_master/wallet | nft_item
    amount_raw: int
    value_nano: int = 0
    is_verified: bool = False
    is_plain_ton: bool = False


@dataclass(frozen=True)
class AtomicWalletOutflow:
    """Normalized summary of an atomic wallet transaction's non-exempt outbound transfers."""

    victim: str
    wallet_tx: TransactionRecord
    is_highload: bool
    balance_before_nano: int | None
    balance_after_nano: int | None
    total_native_ton_nano: int
    ton_drained_pct: int | None
    near_empty: bool
    assets: tuple[DrainedAsset, ...]
    by_recipient: dict[str, tuple[DrainedAsset, ...]]
    exempt_protocol_actions: tuple[str, ...]
    tx_hashes: tuple[str, ...]


def extract_atomic_wallet_outflow(
    trace: TraceRecord,
    ctx: ScanContext,
) -> AtomicWalletOutflow | None:
    """Extract non-exempt atomic outbound asset transfers from a single user wallet transaction."""
    if not trace.is_complete or not trace.transactions:
        return None

    ordered = trace.ordered_transactions()
    children_map = build_children_map(trace)
    wallet_tx = _locate_wallet_tx(ordered, children_map)
    if wallet_tx is None:
        return None
    if wallet_tx.aborted or wallet_tx.compute_failed or wallet_tx.action_failed:
        return None

    victim = wallet_tx.account
    victim_ifaces = (trace.address_book.get(victim) or {}).get("interfaces") or ()
    if ctx.registry.is_safe_infrastructure(victim, interfaces=victim_ifaces):
        return None
    is_highload = any(
        tag in str(i).lower()
        for i in victim_ifaces
        for tag in ("highload", "preprocessed")
    )

    # Narrowly collect ONLY protocol contract destinations from DeFi/marketplace/staking actions
    # (never arbitrary `referral_address`, `seller`, or `recipient` fields that drainers can spoof).
    exempt_protocol_contracts: set[str] = set()
    exempt_action_types: list[str] = []
    for act in trace.actions:
        if not act.success or act.action_type not in _EXEMPT_PROTOCOL_ACTIONS:
            continue
        d = act.details
        if not _action_involves_actor(d, victim):
            continue
        exempt_action_types.append(act.action_type)
        for key in _PROTOCOL_CONTRACT_KEYS:
            addr = safe_normalize(d.get(key))
            if addr and addr != victim:
                exempt_protocol_contracts.add(addr)
        # DEX swap/LP incoming transfer destination (vault/router/pool)
        for sub_key in ("dex_incoming_transfer", "lp_deposit"):
            sub = d.get(sub_key)
            if isinstance(sub, dict):
                dst = safe_normalize(sub.get("destination"))
                if dst and dst != victim:
                    exempt_protocol_contracts.add(dst)

    def _is_exempt_recipient(addr: str) -> bool:
        if addr == victim or addr in exempt_protocol_contracts:
            return True
        ifaces = (trace.address_book.get(addr) or {}).get("interfaces") or ()
        return ctx.registry.is_safe_infrastructure(addr, interfaces=ifaces)

    # Track failed child deliveries by exact message key (so one dummy fail to `collector`
    # cannot mask a separate succeeded 100 TON message to the same `collector`).
    tx_by_hash = {tx.tx_hash: tx for tx in ordered}
    direct_child_txs = [
        tx_by_hash[h]
        for h in children_map.get(wallet_tx.tx_hash, ())
        if h in tx_by_hash
    ]
    failed_msg_keys: set[tuple[object, ...]] = set()
    for ctx_tx in direct_child_txs:
        if (
            (ctx_tx.aborted or ctx_tx.compute_failed or ctx_tx.action_failed)
            and ctx_tx.in_msg is not None
        ):
            failed_msg_keys.add(
                msg_dedup_key(
                    ctx_tx.in_msg,
                    fallback_src=ctx_tx.in_msg.source or victim,
                    fallback_dst=ctx_tx.account,
                )
            )

    assets: list[DrainedAsset] = []
    covered_jetton_wallets: set[str] = set()
    covered_jetton_pairs: set[tuple[str, int]] = set()
    covered_nfts: set[str] = set()

    # 1. Decoded Jetton & NFT transfers from Toncenter actions
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "jetton_transfer":
            sender = safe_normalize(d.get("sender"))
            receiver = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            jw = safe_normalize(d.get("sender_jetton_wallet") or d.get("senders_jetton_wallet"))
            amount = _safe_int(d.get("amount")) or 0
            if jw:
                covered_jetton_wallets.add(jw)
            if receiver and amount > 0:
                covered_jetton_pairs.add((receiver, amount))
            if sender != victim or not receiver or amount <= 0 or _is_exempt_recipient(receiver):
                continue
            token_entry = ctx.registry.tokens_by_address.get(master) if master else None
            is_verified = (
                token_entry is not None and amount >= token_entry.min_non_dust_raw
            )
            assets.append(
                DrainedAsset(
                    kind="jetton",
                    recipient=receiver,
                    asset_id=master or jw or "unknown_jetton",
                    amount_raw=amount,
                    value_nano=0,
                    is_verified=is_verified,
                )
            )
        elif act.action_type == "nft_transfer":
            old_owner = safe_normalize(d.get("old_owner") or d.get("sender"))
            new_owner = safe_normalize(d.get("new_owner") or d.get("recipient"))
            nft_addr = safe_normalize(d.get("nft_item") or d.get("nft"))
            if nft_addr:
                covered_nfts.add(nft_addr)
            if old_owner != victim or not new_owner or not nft_addr or _is_exempt_recipient(new_owner):
                continue
            assets.append(
                DrainedAsset(
                    kind="nft",
                    recipient=new_owner,
                    asset_id=nft_addr,
                    amount_raw=1,
                    value_nano=0,
                    is_verified=True,
                )
            )

    # 2. Raw out_msgs fallback for Jetton (0x0f8a7ea5), NFT (0x5fcc3d14), and Native TON sweeps
    ton_by_recipient: dict[str, int] = {}
    plain_ton_by_recipient: dict[str, int] = {}
    for msg in wallet_tx.out_msgs:
        dst = msg.destination
        if not dst or dst == victim:
            continue
        mkey = msg_dedup_key(msg, fallback_src=victim, fallback_dst=dst)
        if mkey in failed_msg_keys:
            continue

        if msg.opcode == OP_JETTON_TRANSFER:
            if dst in covered_jetton_wallets:
                continue
            amount, j_dst, _resp = parse_tep74_transfer_body(msg.body_boc)
            if (
                amount
                and amount > 0
                and j_dst
                and (j_dst, amount) not in covered_jetton_pairs
                and not _is_exempt_recipient(j_dst)
            ):
                covered_jetton_wallets.add(dst)
                covered_jetton_pairs.add((j_dst, amount))
                assets.append(
                    DrainedAsset(
                        kind="jetton",
                        recipient=j_dst,
                        asset_id=dst,
                        amount_raw=amount,
                        value_nano=0,
                        is_verified=False,
                    )
                )
            continue

        if msg.opcode == OP_NFT_TRANSFER:
            if dst in covered_nfts:
                continue
            new_owner = _parse_tep62_new_owner(msg.body_boc)
            if new_owner and not _is_exempt_recipient(new_owner):
                covered_nfts.add(dst)
                assets.append(
                    DrainedAsset(
                        kind="nft",
                        recipient=new_owner,
                        asset_id=dst,
                        amount_raw=1,
                        value_nano=0,
                        is_verified=True,
                    )
                )
            continue

        if msg.opcode == OP_JETTON_INTERNAL_TRANSFER:
            continue

        if _is_exempt_recipient(dst):
            continue
        if msg.value_nano > 0:
            ton_by_recipient[dst] = ton_by_recipient.get(dst, 0) + msg.value_nano
            if msg.opcode in (None, "0x00000000"):
                plain_ton_by_recipient[dst] = plain_ton_by_recipient.get(dst, 0) + msg.value_nano

    # Subtract TON returned directly from each recipient back to `victim` (ignoring 0xd53276db
    # gas excesses refunded by unrelated Jetton/NFT contracts).
    returned_by_recipient: dict[str, int] = {}
    seen_returns: set[tuple[object, ...]] = set()
    for tx in ordered:
        if (
            tx.account in ton_by_recipient
            and not tx.aborted
            and not tx.compute_failed
            and not tx.action_failed
        ):
            for msg in tx.out_msgs:
                if msg.destination != victim or msg.value_nano <= 0:
                    continue
                k = msg_dedup_key(msg, fallback_src=tx.account, fallback_dst=victim)
                if k in seen_returns:
                    continue
                seen_returns.add(k)
                returned_by_recipient[tx.account] = (
                    returned_by_recipient.get(tx.account, 0) + msg.value_nano
                )
        if (
            tx.account == victim
            and tx.in_msg is not None
            and tx.in_msg.source in ton_by_recipient
            and tx.in_msg.value_nano > 0
        ):
            k = msg_dedup_key(tx.in_msg, fallback_src=tx.in_msg.source, fallback_dst=victim)
            if k in seen_returns:
                continue
            seen_returns.add(k)
            returned_by_recipient[tx.in_msg.source] = (
                returned_by_recipient.get(tx.in_msg.source, 0) + tx.in_msg.value_nano
            )

    total_native_ton = 0
    for recipient, amount_nano in sorted(ton_by_recipient.items()):
        net_nano = max(0, amount_nano - returned_by_recipient.get(recipient, 0))
        if net_nano >= MIN_NATIVE_TON_DRAIN_NANO:
            total_native_ton += net_nano
            net_plain = max(
                0, plain_ton_by_recipient.get(recipient, 0) - returned_by_recipient.get(recipient, 0)
            )
            assets.append(
                DrainedAsset(
                    kind="native_ton",
                    recipient=recipient,
                    asset_id="TON",
                    amount_raw=net_nano,
                    value_nano=net_nano,
                    is_verified=True,
                    is_plain_ton=net_plain >= MIN_NATIVE_TON_DRAIN_NANO,
                )
            )

    if not assets:
        return None

    grouped_lists: dict[str, list[DrainedAsset]] = {}
    for asset in assets:
        grouped_lists.setdefault(asset.recipient, []).append(asset)
    by_recipient = {r: tuple(items) for r, items in grouped_lists.items()}

    bal_before = wallet_tx.balance_before_nano
    bal_after = wallet_tx.balance_after_nano
    ton_drained_pct: int | None = None
    if bal_before is not None and bal_before > 0 and total_native_ton > 0:
        ton_drained_pct = min(100, (total_native_ton * 100) // bal_before)
    near_empty = (
        bal_after is not None
        and bal_after <= NEAR_EMPTY_BALANCE_NANO
        and total_native_ton >= MIN_NATIVE_TON_DRAIN_NANO
    )

    tx_hashes = tuple(dict.fromkeys([wallet_tx.tx_hash, *(tx.tx_hash for tx in direct_child_txs)]))
    return AtomicWalletOutflow(
        victim=victim,
        wallet_tx=wallet_tx,
        is_highload=is_highload,
        balance_before_nano=bal_before,
        balance_after_nano=bal_after,
        total_native_ton_nano=total_native_ton,
        ton_drained_pct=ton_drained_pct,
        near_empty=near_empty,
        assets=tuple(assets),
        by_recipient=by_recipient,
        exempt_protocol_actions=tuple(dict.fromkeys(exempt_action_types)),
        tx_hashes=tx_hashes,
    )


def _locate_wallet_tx(
    ordered: list[TransactionRecord],
    children_map: dict[str, list[str]],
) -> TransactionRecord | None:
    """Locate the spending wallet tx (unwrapping W5 `0x73696e74` & gasless Battery relayers)."""
    tx_by_hash = {tx.tx_hash: tx for tx in ordered}
    ext_root = next(
        (tx for tx in ordered if tx.in_msg is not None and tx.in_msg.source is None),
        None,
    )
    if ext_root is None:
        return None

    direct_children = [
        tx_by_hash[h]
        for h in children_map.get(ext_root.tx_hash, ())
        if h in tx_by_hash and tx_by_hash[h].account != ext_root.account
    ]
    # 1. Explicit W5 `auth_signed_internal` (0x73696e74) gasless/extension delegation
    w5_children = [
        ch
        for ch in direct_children
        if ch.in_msg is not None
        and ch.in_msg.opcode == OP_W5_SIGNED_INTERNAL
        and len(ch.out_msgs) >= 2
    ]
    if len(w5_children) == 1:
        return w5_children[0]

    # 2. Single-child low-gas relayer unwrap
    if (
        len(direct_children) == 1
        and direct_children[0].in_msg is not None
        and direct_children[0].in_msg.value_nano < RELAYER_MAX_GAS_NANO
        and len(direct_children[0].out_msgs) >= 2
    ):
        return direct_children[0]

    if len(ext_root.out_msgs) >= 2:
        return ext_root
    return None


def _parse_tep62_new_owner(body_boc: str | None) -> str | None:
    cell = safe_cell_from_boc(body_boc)
    if cell is None:
        return None
    try:
        s = cell.begin_parse()
        if int(s.load_uint(32)) != 0x5FCC3D14:
            return None
        s.load_uint(64)
        new_owner_raw, _ = load_msg_address(s)
        return safe_normalize(new_owner_raw)
    except Exception:
        return None


def _action_involves_actor(details: dict[str, object], actor: str) -> bool:
    for key in ("sender", "source", "buyer", "owner", "staker", "bidder", "dex_user", "user_wallet"):
        if safe_normalize(details.get(key)) == actor:
            return True
    inc = details.get("dex_incoming_transfer")
    if isinstance(inc, dict) and safe_normalize(inc.get("source")) == actor:
        return True
    return False


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
