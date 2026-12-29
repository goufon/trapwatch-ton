"""Behavioral anomaly detector: per-branch unknown/zero-day honeypot catcher (`value_loss_on_failure`).

Code-agnostic heuristic checking universal TON/TVM value invariants strictly per independent
outbound branch (so CEX/Highload/W5 multi-output batches with one unrelated failing sibling
NEVER trigger false positives):
- Unwraps gasless / W5 extension / Tonkeeper Battery relayers to find the spending initiator;
- Evaluates each outbound branch (`>= 2 TON`) independently inside its own `parent_map` subtree;
- Requires a >= 2-hop failure pattern (intermediary succeeded while a deeper child failed/bounced,
  or a failed branch still routed `>= 1 TON` to a third party) to avoid 1-hop `bounce=False` FPs;
- Excludes branches where the initiator received a verified/non-dust asset, purchase, swap, or stake;
- Requires `>= 2 TON` (`>= 70%`) unreturned AND summed non-initiator net gain `>= 1 TON`
  (blocks split-payout bypasses across many small recipient wallets).
"""

from __future__ import annotations

from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    compute_subtree_net_flows,
    sum_ton_returned_in_subtree,
)
from trapwatch_ton.models import DetectorKind, Finding, TraceRecord, TransactionRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

MIN_SENT_NANO = 2 * NANO_PER_TON
MIN_LOSS_NANO = 2 * NANO_PER_TON
MIN_LOSS_RATIO_PCT = 70
MIN_TOTAL_BENEFICIARY_GAIN_NANO = 1 * NANO_PER_TON
MIN_RECORDED_BENEFICIARY_NANO = 100_000_000  # 0.1 TON
RELAYER_MAX_GAS_NANO = 500_000_000  # 0.5 TON
MIN_UNVERIFIED_JETTON_RAW_AMOUNT = 1_000  # blocks 1-unit dust scam jetton bypass


class ValueLossOnFailureDetector(BaseDetector):
    """Catches unknown honeypots per outbound branch where TON is lost after downstream failure."""

    detector_id = "anom_value_loss_on_failure"
    kind = DetectorKind.ANOMALY
    description = (
        "Universal behavioral heuristic catching unknown honeypots per independent outbound "
        "branch where an initiator loses >= 2 TON (>= 70%) after a downstream contract failure"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        if not trace.is_complete or len(trace.transactions) < 2:
            return []

        ordered = trace.ordered_transactions()
        children_map = build_children_map(trace)
        initiator, branch_roots = _find_initiator_and_branches(ordered, children_map)
        if initiator is None or not branch_roots:
            return []

        findings: list[Finding] = []
        for branch_root in branch_roots:
            if branch_root.in_msg is None:
                continue
            branch_sent_nano = branch_root.in_msg.value_nano
            if branch_sent_nano < MIN_SENT_NANO:
                continue

            subtree = collect_subtree(trace, branch_root.tx_hash, children_map=children_map)
            if len(subtree) < 2:
                # 1-hop direct tx (e.g., accidental bounce=False send to reverting contract) -> skip
                continue

            failed_descendants = [
                tx
                for tx in subtree
                if tx.tx_hash != branch_root.tx_hash
                and tx.account != initiator
                and (
                    tx.compute_failed
                    or tx.action_failed
                    or (tx.in_msg is not None and tx.in_msg.bounced)
                )
            ]
            root_failed = (
                branch_root.aborted
                or branch_root.compute_failed
                or branch_root.action_failed
            )
            if not failed_descendants and not root_failed:
                continue

            # Compute exact net flows strictly within this branch's subtree
            subtree_flows = compute_subtree_net_flows(subtree)
            if root_failed and not failed_descendants:
                # If root itself failed without deeper failures, require actual 3rd-party gain >= 1 TON
                third_party_gain = sum(
                    g
                    for addr, g in subtree_flows.items()
                    if addr not in (initiator, branch_root.account) and g > 0
                )
                if third_party_gain < MIN_TOTAL_BENEFICIARY_GAIN_NANO:
                    continue

            # False-positive killer: ignore branches where initiator received confirmed non-dust asset
            if _initiator_received_asset_in_subtree(trace, subtree, initiator, ctx):
                continue

            returned_nano = sum_ton_returned_in_subtree(subtree, initiator)
            net_loss_nano = max(0, branch_sent_nano - returned_nano)
            if net_loss_nano < MIN_LOSS_NANO:
                continue
            if net_loss_nano * 100 < branch_sent_nano * MIN_LOSS_RATIO_PCT:
                continue

            # Gate on SUMMED positive gain across all non-initiator addresses (defeats split-payout bypass)
            positive_gains = [
                (addr, gain)
                for addr, gain in sorted(subtree_flows.items(), key=lambda kv: -kv[1])
                if addr != initiator and gain > 0
            ]
            total_beneficiary_gain = sum(g for _, g in positive_gains)
            if total_beneficiary_gain < MIN_TOTAL_BENEFICIARY_GAIN_NANO:
                continue

            beneficiaries = [
                (addr, gain)
                for addr, gain in positive_gains
                if gain >= MIN_RECORDED_BENEFICIARY_NANO
            ]
            failed_nodes = failed_descendants or [branch_root]
            failed_accounts = {tx.account for tx in failed_nodes}
            # Exclude aborted child contracts (e.g. innocent NFT target) and <5% gas dust from attackers
            min_attacker_gain = max(MIN_RECORDED_BENEFICIARY_NANO, total_beneficiary_gain // 20)
            attackers = tuple(
                addr
                for addr, gain in beneficiaries
                if gain >= min_attacker_gain
                and addr not in failed_accounts
                and ctx.registry.lookup_marketplace_role(addr) is None
            ) or (branch_root.account,)
            failed_exit_codes = sorted(
                {tx.compute_exit_code for tx in failed_nodes if tx.compute_exit_code is not None}
            )
            high_signal = net_loss_nano >= 10 * NANO_PER_TON and any(
                c >= 100 for c in failed_exit_codes
            )
            confidence = 0.85 if high_signal else 0.75

            affected = tuple(
                dict.fromkeys([branch_root.account, *(tx.account for tx in failed_nodes)])
            )
            tx_hashes = tuple(
                dict.fromkeys([branch_root.tx_hash, *(tx.tx_hash for tx in failed_nodes)])
            )
            loss_pct = (net_loss_nano * 100) // branch_sent_nano

            findings.append(
                Finding(
                    detector_id=self.detector_id,
                    detector_kind=self.kind,
                    rule_code="value_loss_on_failure",
                    title=(
                        f"Behavioral honeypot anomaly: {format_ton(net_loss_nano)} TON ({loss_pct}%) "
                        "unreturned after downstream failure"
                    ),
                    summary=(
                        f"Initiator sent {format_ton(branch_sent_nano)} TON to branch target and lost "
                        f"{format_ton(net_loss_nano)} TON ({loss_pct}%) after downstream failure(s) "
                        f"(exit codes: {failed_exit_codes or ['action/bounce']}) with no confirmed asset delivery."
                    ),
                    confidence=confidence,
                    mc_seqno=trace.mc_seqno,
                    trace_id=trace.trace_id,
                    tx_hashes=tx_hashes,
                    affected_addresses=affected,
                    attacker_addresses=attackers,
                    victim_addresses=(initiator,),
                    loss_nano=net_loss_nano,
                    evidence={
                        "branch_root_tx": branch_root.tx_hash,
                        "branch_target": branch_root.account,
                        "initiator_sent_nano": branch_sent_nano,
                        "initiator_returned_nano": returned_nano,
                        "loss_percent": loss_pct,
                        "failed_exit_codes": failed_exit_codes,
                        "failed_accounts": sorted({tx.account for tx in failed_nodes}),
                        "total_beneficiary_gain_nano": total_beneficiary_gain,
                        "beneficiaries": [
                            {"address": addr, "net_gain_nano": gain}
                            for addr, gain in beneficiaries
                        ],
                    },
                )
            )
        return findings


def _find_initiator_and_branches(
    ordered: list[TransactionRecord],
    children_map: dict[str, list[str]],
) -> tuple[str | None, list[TransactionRecord]]:
    """Identify the spending initiator (unwrapping gasless relayers) and its top-level branches."""
    tx_by_hash = {tx.tx_hash: tx for tx in ordered}

    # Locate external-in root tx (if present)
    ext_root = next(
        (tx for tx in ordered if tx.in_msg is not None and tx.in_msg.source is None),
        None,
    )
    if ext_root is not None:
        direct_children = [
            tx_by_hash[h]
            for h in children_map.get(ext_root.tx_hash, ())
            if h in tx_by_hash and tx_by_hash[h].account != ext_root.account
        ]
        # Gasless / Tonkeeper Battery / W5 relayer unwrap:
        # if ext_root sent tiny gas (<0.5 TON) to 1 child wallet that then sent >=2 TON outbound
        if (
            len(direct_children) == 1
            and direct_children[0].in_msg is not None
            and direct_children[0].in_msg.value_nano < RELAYER_MAX_GAS_NANO
        ):
            wallet_tx = direct_children[0]
            wallet_branches = [
                tx_by_hash[h]
                for h in children_map.get(wallet_tx.tx_hash, ())
                if h in tx_by_hash and tx_by_hash[h].account != wallet_tx.account
            ]
            if any(
                b.in_msg is not None and b.in_msg.value_nano >= MIN_SENT_NANO
                for b in wallet_branches
            ):
                return wallet_tx.account, wallet_branches

        return ext_root.account, direct_children

    # Compact trace starting directly at first internal target tx (no external wallet tx included)
    first = ordered[0]
    if first.in_msg is not None and first.in_msg.source:
        return first.in_msg.source, [first]
    return None, []


def _initiator_received_asset_in_subtree(
    trace: TraceRecord,
    subtree: list[TransactionRecord],
    initiator: str,
    ctx: ScanContext,
) -> bool:
    """Return True if a legitimate asset delivery, purchase, swap, or stake succeeded for `initiator`."""
    subtree_accounts = {tx.account for tx in subtree}
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        t = act.action_type

        if t in ("nft_transfer", "nft_purchase", "nft_mint"):
            recipient = safe_normalize(d.get("new_owner") or d.get("buyer") or d.get("owner"))
            nft_addr = safe_normalize(d.get("nft_item"))
            if recipient == initiator and (nft_addr is None or nft_addr in subtree_accounts):
                return True

        elif t in ("jetton_transfer", "jetton_mint"):
            recipient = safe_normalize(d.get("receiver") or d.get("destination") or d.get("owner"))
            if recipient != initiator:
                continue
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount_raw = _safe_int(d.get("amount"))
            # Verified token master always counts; unverified tokens require non-dust raw amount
            if (master is not None and master in ctx.registry.tokens_by_address) or (
                amount_raw is not None and amount_raw > MIN_UNVERIFIED_JETTON_RAW_AMOUNT
            ):
                return True

        elif t in ("jetton_swap", "dex_deposit_liquidity", "dex_withdraw_liquidity"):
            actor = safe_normalize(
                d.get("sender") or d.get("dex_user") or d.get("user_wallet") or d.get("owner")
            )
            if actor == initiator:
                return True

        elif t in (
            "ton_stake",
            "stake_deposit",
            "tonstakers_deposit",
            "liquid_staking_deposit",
            "election_deposit",
            "auction_bid",
        ):
            actor = safe_normalize(
                d.get("staker")
                or d.get("sender")
                or d.get("bidder")
                or d.get("source")
                or d.get("owner")
            )
            if actor == initiator:
                return True

    return False


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
