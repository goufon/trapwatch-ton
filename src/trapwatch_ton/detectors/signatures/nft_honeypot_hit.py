"""Signature detector: live NFT honeypot hits in completed execution traces.

Detects real-world TON NFT sale honeypots directly from block traces (no emulation needed):
- Buyer sends TON to a sale contract (`v2`-`v4r1`, `gift_v1`, or custom clone);
- Sale contract executes with `exit_code == 0` and pays out TON to the seller;
- Downstream TEP-62 `op::transfer` (`0x5fcc3d14`) to the NFT fails with:
    * `exit_code == 216` (`err::forbidden_transfer` in Teleitem `common.fc` — phantom listing)
    * `exit_code == 214` (`err::forbidden_not_stake` in Teleitem `common.fc` — active auction)
    * `exit_code == 401` / `403` / `132` (unauthorized TEP-62 / Tact Ownable NFT transfer)
    * `exit_code == 413` (SBT transfer rejection)
    * or `compute_skipped` on an uninitialized/non-existent NFT target from a known sale contract
- Buyer does NOT receive their TON back within the `sale_tx` subtree.
"""

from __future__ import annotations

from trapwatch_ton.decoders.sale_data import SALE_VERSIONS, decode_sale
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    sum_ton_returned_in_subtree,
)
from trapwatch_ton.models import DetectorKind, Finding, TraceRecord, TransactionRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

OP_NFT_TRANSFER = "0x5fcc3d14"

HONEYPOT_EXIT_VARIANTS: dict[int, str] = {
    132: "ownable_access_denied_exit_132",
    214: "hidden_auction_exit_214",
    216: "phantom_listing_exit_216",
    401: "unauthorized_nft_transfer_exit_401",
    403: "forbidden_nft_transfer_exit_403",
    413: "sbt_transfer_rejected_exit_413",
}

MIN_NET_LOSS_NANO = 500_000_000  # 0.5 TON (well above normal gas/storage fees)
MIN_PAYOUT_NANO = 100_000_000  # 0.1 TON
_WALLET_IFACE_PREFIXES = ("wallet_", "highload_", "multisig")


class NftHoneypotHitDetector(BaseDetector):
    """Detects executed NFT honeypot attacks where purchase TON is lost on failed NFT transfer."""

    detector_id = "sig_nft_honeypot_hit"
    kind = DetectorKind.SIGNATURE
    description = (
        "Detects executed NFT sale honeypots where seller receives TON while NFT transfer "
        "fails (exit=214/216/401/403/413/132 or uninitialized NFT target)"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        if not trace.is_complete:
            return []

        ordered = trace.ordered_transactions()
        children_map = build_children_map(trace)
        findings: list[Finding] = []

        for nft_tx in ordered:
            if nft_tx.in_msg is None or nft_tx.in_msg.opcode != OP_NFT_TRANSFER:
                continue
            sale_addr = nft_tx.in_msg.source
            if not sale_addr or sale_addr == nft_tx.account:
                continue

            variant = _classify_nft_failure(nft_tx, ctx, sale_addr)
            if variant is None:
                continue

            sale_tx = _find_parent_sale_tx(trace, ordered, nft_tx, sale_addr)
            if (
                sale_tx is None
                or sale_tx.aborted
                or sale_tx.compute_failed
                or sale_tx.action_failed
                or sale_tx.in_msg is None
                or sale_tx.in_msg.bounced
                or not sale_tx.in_msg.source
            ):
                continue

            # Exclude standard user wallets/multisigs acting as batch routers
            if _is_wallet_interface(trace, sale_addr):
                continue

            buyer_addr = sale_tx.in_msg.source
            if buyer_addr in (sale_addr, nft_tx.account):
                continue

            buyer_sent_nano = sale_tx.in_msg.value_nano
            if buyer_sent_nano < MIN_NET_LOSS_NANO:
                continue

            # Scope refunds strictly to `sale_tx`'s subtree (avoids sibling batch cancellations)
            sale_subtree = collect_subtree(trace, sale_tx.tx_hash, children_map=children_map)
            if _buyer_received_nft_in_subtree(trace, sale_subtree, buyer_addr):
                continue

            buyer_received_nano = sum_ton_returned_in_subtree(sale_subtree, buyer_addr)
            net_loss_nano = max(0, buyer_sent_nano - buyer_received_nano)
            if net_loss_nano < MIN_NET_LOSS_NANO:
                continue

            # Aggregate outbound payouts by destination before applying payout threshold
            payout_totals: dict[str, int] = {}
            for msg in sale_tx.out_msgs:
                if (
                    msg.destination
                    and msg.destination not in (buyer_addr, nft_tx.account, sale_addr)
                    and msg.value_nano > 0
                ):
                    payout_totals[msg.destination] = payout_totals.get(msg.destination, 0) + msg.value_nano

            payouts = sorted(
                [(d, v) for d, v in payout_totals.items() if v >= MIN_PAYOUT_NANO],
                key=lambda kv: -kv[1],
            )
            if not payouts and net_loss_nano < NANO_PER_TON:
                continue

            attackers = _attribute_attackers(sale_addr, sale_tx, payouts, ctx)
            exit_label = (
                f"exit_code={nft_tx.compute_exit_code}"
                if nft_tx.compute_exit_code is not None
                else f"uninitialized_nft({nft_tx.end_status})"
            )
            findings.append(
                Finding(
                    detector_id=self.detector_id,
                    detector_kind=self.kind,
                    rule_code="nft_honeypot_hit",
                    title=f"NFT honeypot hit ({variant}): {format_ton(net_loss_nano)} TON lost",
                    summary=(
                        f"Buyer sent {format_ton(buyer_sent_nano)} TON to sale contract and lost "
                        f"{format_ton(net_loss_nano)} TON after NFT transfer (0x5fcc3d14) failed "
                        f"with {exit_label}."
                    ),
                    confidence=1.0,
                    mc_seqno=trace.mc_seqno,
                    trace_id=trace.trace_id,
                    tx_hashes=(sale_tx.tx_hash, nft_tx.tx_hash),
                    affected_addresses=(sale_addr, nft_tx.account),
                    attacker_addresses=attackers,
                    victim_addresses=(buyer_addr,),
                    loss_nano=net_loss_nano,
                    evidence={
                        "honeypot_variant": variant,
                        "exit_code": nft_tx.compute_exit_code,
                        "nft_end_status": nft_tx.end_status,
                        "sale_contract": sale_addr,
                        "nft": nft_tx.account,
                        "buyer_sent_nano": buyer_sent_nano,
                        "buyer_returned_nano": buyer_received_nano,
                        "payouts": [{"destination": d, "value_nano": v} for d, v in payouts],
                    },
                )
            )
        return findings


def _classify_nft_failure(
    nft_tx: TransactionRecord,
    ctx: ScanContext,
    sale_addr: str,
) -> str | None:
    if not nft_tx.compute_skipped and nft_tx.compute_exit_code in HONEYPOT_EXIT_VARIANTS:
        return HONEYPOT_EXIT_VARIANTS[nft_tx.compute_exit_code]
    if nft_tx.compute_skipped and nft_tx.end_status in ("uninit", "nonexist"):
        # Uninitialized target NFT hit by a confirmed sale contract
        snap = ctx.get_account_state(sale_addr)
        if snap is not None:
            ce = ctx.registry.lookup_code(snap.code_hash)
            if ce is not None and ce.contract_type == "fixprice_sale":
                return "uninitialized_nft_target"
    return None


def _is_wallet_interface(trace: TraceRecord, address: str) -> bool:
    entry = trace.address_book.get(address)
    if not isinstance(entry, dict):
        return False
    ifaces = entry.get("interfaces") or []
    return any(
        isinstance(i, str) and i.lower().startswith(_WALLET_IFACE_PREFIXES) for i in ifaces
    )


def _buyer_received_nft_in_subtree(
    trace: TraceRecord,
    sale_subtree: list[TransactionRecord],
    buyer_addr: str,
) -> bool:
    subtree_accounts = {tx.account for tx in sale_subtree}
    for act in trace.actions:
        if not act.success:
            continue
        if act.action_type in ("nft_transfer", "nft_purchase"):
            d = act.details
            new_owner = safe_normalize(d.get("new_owner") or d.get("buyer"))
            nft_item = safe_normalize(d.get("nft_item"))
            if new_owner == buyer_addr and (nft_item is None or nft_item in subtree_accounts):
                return True
    return False


def _attribute_attackers(
    sale_addr: str,
    sale_tx: TransactionRecord,
    payouts: list[tuple[str, int]],
    ctx: ScanContext,
) -> tuple[str, ...]:
    """Identify the seller/attacker without misattributing legitimate royalty or marketplace wallets."""
    # 1. If sale storage BoC decodes cleanly, the verified seller field (`sd.owner`) is exact!
    code_hash = sale_tx.code_hash_after
    data_boc = sale_tx.data_boc_after
    if not code_hash or not data_boc:
        snap = ctx.get_account_state(sale_addr)
        if snap is not None:
            code_hash = code_hash or snap.code_hash
            data_boc = data_boc or snap.data_boc
    if code_hash and data_boc:
        ce = ctx.registry.lookup_code(code_hash)
        if ce is not None and ce.contract_type == "fixprice_sale" and ce.version in SALE_VERSIONS:
            sd = decode_sale(data_boc, ce.version)
            if sd is not None:
                seller = safe_normalize(sd.owner)
                if seller and ctx.registry.lookup_marketplace_role(seller) is None:
                    return (seller,)

    # 2. Fallback: primary (largest) non-marketplace payout recipient, avoiding secondary royalty wallets
    non_market = [
        (dest, val)
        for dest, val in payouts
        if ctx.registry.lookup_marketplace_role(dest) is None
    ]
    if non_market:
        return (non_market[0][0],)

    # 3. If funds were retained on-contract or split below MIN_PAYOUT_NANO, attribute the sale contract
    return (sale_addr,)


def _find_parent_sale_tx(
    trace: TraceRecord,
    ordered: list[TransactionRecord],
    nft_tx: TransactionRecord,
    sale_addr: str,
) -> TransactionRecord | None:
    parent_hash = trace.parent_map.get(nft_tx.tx_hash)
    if parent_hash:
        parent = trace.transactions.get(parent_hash)
        if parent is not None and parent.account == sale_addr:
            return parent

    target_msg_hash = nft_tx.in_msg.msg_hash if nft_tx.in_msg else None
    if target_msg_hash:
        for tx in ordered:
            if tx.account != sale_addr:
                continue
            if any(m.msg_hash == target_msg_hash for m in tx.out_msgs):
                return tx

    for tx in ordered:
        if tx.account != sale_addr:
            continue
        if any(
            m.destination == nft_tx.account and m.opcode == OP_NFT_TRANSFER for m in tx.out_msgs
        ):
            return tx
    return None
