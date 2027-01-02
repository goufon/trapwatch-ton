"""Deterministic risk scoring engine computing 0-100 scores and Severity levels.

Ratings are always calculated in pure Python from verified on-chain facts — never guessed
by an LLM — and carry an explicit per-factor `score_breakdown` for full auditability.
"""

from __future__ import annotations

from trapwatch_ton.models import DetectorKind, Finding, ScoredFinding, Severity
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import NANO_PER_TON

RULE_BASE_WEIGHTS: dict[str, int] = {
    "nft_honeypot_hit": 70,
    "phantom_nft_listing": 65,
    "hidden_auction_lock": 65,
    "fake_marketplace_storage": 60,
    "invalid_workchain_storage": 65,
    "nft_trap": 60,
    "drainer_sweep": 75,
    "suspicious_jetton_wallet": 50,
    "fake_token_impersonation": 55,
    "comment_phishing": 40,
    "address_poisoning": 45,
    "value_loss_on_failure": 45,
    "multi_asset_drain": 60,
    "deployer_burst": 35,
    "taint_cluster_activity": 45,
    "unknown_contract_value_trap": 58,
    "confirmed_victim_hit": 70,
}

DEFAULT_BASE_BY_KIND: dict[DetectorKind, int] = {
    DetectorKind.SIGNATURE: 45,
    DetectorKind.ANOMALY: 35,
}


class ScoringEngine:
    """Computes transparent, reproducible severity scores from raw Finding facts."""

    def __init__(
        self,
        *,
        registry: VerifiedRegistry | None = None,
        store: SQLiteStore | None = None,
    ) -> None:
        self._registry = registry
        self._store = store

    def score(
        self,
        finding: Finding,
        *,
        watched_addresses: set[str] | None = None,
    ) -> ScoredFinding:
        base_raw = RULE_BASE_WEIGHTS.get(
            finding.rule_code,
            DEFAULT_BASE_BY_KIND[finding.detector_kind],
        )
        base_weighted = round(base_raw * finding.confidence)
        loss_bonus = _loss_bonus(finding.loss_nano)
        canonical_victims = {
            safe_normalize(a) or a.strip().lower()
            for a in finding.victim_addresses
            if isinstance(a, str) and a.strip()
        }
        victim_bonus = _victim_bonus(len(canonical_victims))
        cluster_bonus = (
            15 if self._matches_known_cluster(finding, watched_addresses=watched_addresses) else 0
        )

        breakdown = {
            "base_confidence_weighted": base_weighted,
            "loss_bonus": loss_bonus,
            "multi_victim_bonus": victim_bonus,
            "known_cluster_bonus": cluster_bonus,
        }
        total = max(0, min(100, sum(breakdown.values())))
        severity = _score_to_severity(total)
        return ScoredFinding(
            finding=finding,
            score=total,
            severity=severity,
            score_breakdown=breakdown,
        )

    def _matches_known_cluster(
        self,
        finding: Finding,
        *,
        watched_addresses: set[str] | None = None,
    ) -> bool:
        candidates = finding.attacker_addresses + finding.affected_addresses
        for addr in candidates:
            norm = safe_normalize(addr)
            if not norm:
                continue
            if self._registry is not None and self._registry.lookup_attacker(norm) is not None:
                return True
            if watched_addresses is not None:
                if norm in watched_addresses:
                    return True
            elif self._store is not None and self._store.is_watched_actor(norm):
                return True
        return False


def _loss_bonus(loss_nano: int) -> int:
    if loss_nano >= 1000 * NANO_PER_TON:
        return 25
    if loss_nano >= 100 * NANO_PER_TON:
        return 20
    if loss_nano >= 10 * NANO_PER_TON:
        return 12
    if loss_nano >= 1 * NANO_PER_TON:
        return 6
    if loss_nano > 0:
        return 2
    return 0


def _victim_bonus(unique_victims: int) -> int:
    if unique_victims >= 3:
        return 10
    if unique_victims == 2:
        return 5
    return 0


def _score_to_severity(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 40:
        return Severity.MEDIUM
    if score >= 20:
        return Severity.LOW
    return Severity.INFO
