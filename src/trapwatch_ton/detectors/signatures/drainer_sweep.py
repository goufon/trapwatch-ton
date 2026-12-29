"""Signature detector: atomic TON Connect / Wallet v4-v5R1 drainer sweep (`drainer_sweep`).

Standard human wallet UX sends one transfer per transaction. TON Connect drainers bundle
native TON (typically wiping >= 80% of balance) together with Jettons and/or NFTs inside a
single atomic external wallet batch aimed at a single collector address.

Guards strictly against DeFi LP deposits, DEX swaps, marketplace listings, staking, and
CEX/Highload batch payouts.
"""

from __future__ import annotations

from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.drain_analysis import extract_atomic_wallet_outflow
from trapwatch_ton.models import DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

MIN_HIGHLOAD_WIPE_PCT = 85
MIN_WALLET_WIPE_PCT = 80
MIN_VERIFIED_TON_PAIR_NANO = 1 * NANO_PER_TON


class DrainerSweepDetector(BaseDetector):
    """Detects high-confidence single-collector atomic multi-asset drainer sweeps."""

    detector_id = "sig_drainer_sweep"
    kind = DetectorKind.SIGNATURE
    description = (
        "Detects atomic wallet batches sweeping multiple distinct assets (TON + Jettons/NFTs) "
        "to a single unverified collector with balance-wipe or known-drainer indicators"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        outflow = extract_atomic_wallet_outflow(trace, ctx)
        if outflow is None:
            return []

        # Highload/exchange wallets only trigger if their own TON balance is nearly wiped
        if outflow.is_highload:
            if outflow.ton_drained_pct is None or outflow.ton_drained_pct < MIN_HIGHLOAD_WIPE_PCT:
                return []

        findings: list[Finding] = []
        for collector, items in sorted(outflow.by_recipient.items()):
            distinct_kinds = {a.kind for a in items}
            distinct_assets = {(a.kind, a.asset_id) for a in items}
            if len(distinct_assets) < 2:
                continue

            collector_ton = sum(a.value_nano for a in items if a.kind == "native_ton")
            collector_plain_ton = sum(
                a.value_nano for a in items if a.kind == "native_ton" and a.is_plain_ton
            )
            has_verified_non_ton = any(
                a.kind in ("jetton", "nft") and a.is_verified for a in items
            )
            collector_is_known = ctx.is_known_attacker(collector)
            wiped_balance = (
                (outflow.ton_drained_pct is not None and outflow.ton_drained_pct >= MIN_WALLET_WIPE_PCT)
                or outflow.near_empty
            )

            # High-precision drainer confirmation criteria
            confirmed_reasons: list[str] = []
            if len(distinct_kinds) >= 2 and wiped_balance:
                confirmed_reasons.append("multi_asset_with_balance_wipe")
            if len(distinct_assets) >= 3 and (len(distinct_kinds) >= 2 or wiped_balance):
                confirmed_reasons.append("three_plus_assets_single_collector")
            if collector_is_known:
                confirmed_reasons.append("known_attacker_collector")
            # Without balance wipe, require plain native TON transfer (not an unlisted DeFi call opcode)
            if (
                len(distinct_kinds) >= 2
                and has_verified_non_ton
                and (
                    collector_plain_ton >= MIN_VERIFIED_TON_PAIR_NANO
                    or ("jetton" in distinct_kinds and "nft" in distinct_kinds)
                )
            ):
                confirmed_reasons.append("verified_liquid_assets_consolidated")

            if not confirmed_reasons:
                continue

            high_conf = (
                wiped_balance
                or collector_is_known
                or len(distinct_assets) >= 3
            )
            confidence = 0.95 if high_conf else 0.90

            kinds_str = "+".join(sorted(distinct_kinds))
            ton_desc = f" ({format_ton(collector_ton)} TON)" if collector_ton > 0 else ""
            affected = tuple(
                dict.fromkeys(
                    [
                        outflow.victim,
                        collector,
                        *(a.asset_id for a in items if a.asset_id != "TON" and ":" in a.asset_id),
                    ]
                )
            )

            findings.append(
                Finding(
                    detector_id=self.detector_id,
                    detector_kind=self.kind,
                    rule_code="drainer_sweep",
                    title=(
                        f"Wallet drainer sweep: {len(distinct_assets)} assets ({kinds_str})"
                        f"{ton_desc} to single collector"
                    ),
                    summary=(
                        f"Single atomic wallet batch swept {len(distinct_assets)} distinct assets "
                        f"across {kinds_str} to one unverified collector "
                        f"({', '.join(confirmed_reasons)})."
                    ),
                    confidence=confidence,
                    mc_seqno=trace.mc_seqno,
                    trace_id=trace.trace_id,
                    tx_hashes=outflow.tx_hashes,
                    affected_addresses=affected,
                    attacker_addresses=(collector,),
                    victim_addresses=(outflow.victim,),
                    loss_nano=collector_ton,
                    evidence={
                        "victim": outflow.victim,
                        "collector": collector,
                        "reasons": confirmed_reasons,
                        "asset_kinds": sorted(distinct_kinds),
                        "asset_count": len(distinct_assets),
                        "native_ton_swept_nano": collector_ton,
                        "balance_before_nano": outflow.balance_before_nano,
                        "balance_after_nano": outflow.balance_after_nano,
                        "ton_drained_pct": outflow.ton_drained_pct,
                        "near_empty": outflow.near_empty,
                        "assets": [
                            {
                                "kind": a.kind,
                                "asset_id": a.asset_id,
                                "amount_raw": a.amount_raw,
                                "is_verified": a.is_verified,
                            }
                            for a in items
                        ],
                    },
                )
            )
        return findings
