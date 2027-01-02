"""Behavioral anomaly detector: multi-asset wallet drain (`multi_asset_drain`).

Code-agnostic behavioral heuristic that catches both single-collector and split-collector
atomic wallet drains (including 2- and 3-5 collector splits like TON->A, USDT->B, NFT->C when
the victim's TON balance is wiped).
"""

from __future__ import annotations

from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.drain_analysis import extract_atomic_wallet_outflow
from trapwatch_ton.models import DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

MAX_DRAIN_COLLECTORS_DEFAULT = 2
MAX_DRAIN_COLLECTORS_WIPED = 5
MIN_WIPE_PCT = 80
MIN_HIGHLOAD_WIPE_PCT = 85
MIN_PARTIAL_DRAIN_PCT = 50
MIN_NATIVE_TON_NO_BALANCE_NANO = 1 * NANO_PER_TON


class MultiAssetDrainDetector(BaseDetector):
    """Universal behavioral detector catching single- or split-collector multi-asset wallet drains."""

    detector_id = "anom_multi_asset_drain"
    kind = DetectorKind.ANOMALY
    description = (
        "Behavioral heuristic catching atomic multi-asset drains (>= 2 asset classes leaving one "
        "wallet to unverified collector(s) with balance wipe or no verified inbound asset return)"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        outflow = extract_atomic_wallet_outflow(trace, ctx)
        if outflow is None:
            return []

        distinct_kinds = {a.kind for a in outflow.assets}
        if len(distinct_kinds) < 2:
            return []

        wiped_balance = (
            (outflow.ton_drained_pct is not None and outflow.ton_drained_pct >= MIN_WIPE_PCT)
            or outflow.near_empty
        )

        if outflow.is_highload:
            if outflow.ton_drained_pct is None or outflow.ton_drained_pct < MIN_HIGHLOAD_WIPE_PCT:
                return []

        collectors = sorted(outflow.by_recipient.keys())
        max_collectors = (
            MAX_DRAIN_COLLECTORS_WIPED
            if (wiped_balance and not outflow.is_highload)
            else MAX_DRAIN_COLLECTORS_DEFAULT
        )
        if not (1 <= len(collectors) <= max_collectors):
            return []

        plain_ton_total = sum(
            a.value_nano for a in outflow.assets if a.kind == "native_ton" and a.is_plain_ton
        )
        split_mode = len(collectors) > 1
        # When `ton_drained_pct` is known, suppress benign partial-spend hot-wallet/user batches
        # (e.g. paying 17 TON + 0.75 USDT out of a 2,773 TON balance) while preserving genuine
        # multi-asset drains (wiped balance, >= 50% drain, Jetton+NFT sweep, or no-balance fallback).
        if outflow.ton_drained_pct is None:
            substantial_multi = (
                wiped_balance
                or plain_ton_total >= MIN_NATIVE_TON_NO_BALANCE_NANO
                or ("jetton" in distinct_kinds and "nft" in distinct_kinds)
            )
        else:
            substantial_multi = (
                wiped_balance
                or outflow.ton_drained_pct >= MIN_PARTIAL_DRAIN_PCT
                or ("jetton" in distinct_kinds and "nft" in distinct_kinds)
            )
        if not substantial_multi:
            return []

        # False-positive guard: only suppress if victim received a verified non-dust asset back
        if _victim_received_verified_asset_back(trace, outflow.victim, ctx):
            return []

        strong = wiped_balance or len(outflow.assets) >= 3
        confidence = 0.85 if strong else 0.75
        kinds_str = "+".join(sorted(distinct_kinds))
        mode_desc = f"{len(collectors)} split collectors" if split_mode else "1 collector"
        ton_desc = (
            f" ({format_ton(outflow.total_native_ton_nano)} TON)"
            if outflow.total_native_ton_nano > 0
            else ""
        )

        affected = tuple(
            dict.fromkeys(
                [
                    outflow.victim,
                    *collectors,
                    *(
                        a.asset_id
                        for a in outflow.assets
                        if a.asset_id != "TON" and ":" in a.asset_id
                    ),
                ]
            )
        )

        return [
            Finding(
                detector_id=self.detector_id,
                detector_kind=self.kind,
                rule_code="multi_asset_drain",
                title=(
                    f"Multi-asset drain anomaly: {kinds_str}{ton_desc} routed to {mode_desc}"
                ),
                summary=(
                    f"Atomic wallet transaction transferred {len(outflow.assets)} assets across "
                    f"{kinds_str} to {mode_desc} with no verified inbound swap, purchase, or return."
                ),
                confidence=confidence,
                mc_seqno=trace.mc_seqno,
                trace_id=trace.trace_id,
                tx_hashes=outflow.tx_hashes,
                affected_addresses=affected,
                attacker_addresses=tuple(collectors),
                victim_addresses=(outflow.victim,),
                loss_nano=outflow.total_native_ton_nano,
                evidence={
                    "victim": outflow.victim,
                    "collectors": collectors,
                    "split_collector": split_mode,
                    "asset_kinds": sorted(distinct_kinds),
                    "asset_count": len(outflow.assets),
                    "native_ton_drained_nano": outflow.total_native_ton_nano,
                    "balance_before_nano": outflow.balance_before_nano,
                    "balance_after_nano": outflow.balance_after_nano,
                    "ton_drained_pct": outflow.ton_drained_pct,
                    "near_empty": outflow.near_empty,
                },
            )
        ]


def _victim_received_verified_asset_back(
    trace: TraceRecord,
    victim: str,
    ctx: ScanContext,
) -> bool:
    """True only when victim received a verified non-dust token or confirmed purchase (not spam mints/junk)."""
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "nft_purchase":
            recipient = safe_normalize(d.get("buyer") or d.get("new_owner"))
            if recipient == victim:
                return True
        elif act.action_type == "jetton_transfer":
            recipient = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount = _safe_int(d.get("amount")) or 0
            token_entry = ctx.registry.tokens_by_address.get(master) if master else None
            if recipient == victim and token_entry is not None and amount >= token_entry.min_non_dust_raw:
                return True
    return False


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
