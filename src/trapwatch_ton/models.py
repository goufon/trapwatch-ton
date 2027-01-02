"""Immutable domain models for traces, blocks, findings, and deterministic ratings."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.units import format_ton


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def meets(self, minimum: Severity) -> bool:
        return self.rank >= minimum.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 10,
    Severity.LOW: 20,
    Severity.MEDIUM: 30,
    Severity.HIGH: 40,
    Severity.CRITICAL: 50,
}


class DetectorKind(StrEnum):
    SIGNATURE = "signature"
    ANOMALY = "anomaly"


class ImpactStatus(StrEnum):
    """Whether a threat was caught pre-exploit or already has confirmed victim losses."""

    PRE_EXPLOIT = "pre_exploit"
    ATTEMPTED = "attempted"
    CONFIRMED_VICTIM = "confirmed_victim"


@dataclass(frozen=True)
class ImpactSummary:
    """Deterministic on-chain victim impact telemetry for a finding."""

    status: ImpactStatus = ImpactStatus.PRE_EXPLOIT
    victims_count: int = 0
    confirmed_loss_nano: int = 0
    lead_time_seconds: int | None = None
    first_hit_trace_id: str | None = None

    def __post_init__(self) -> None:
        if self.victims_count < 0:
            raise ValueError(f"victims_count must be >= 0, got {self.victims_count}")
        if self.confirmed_loss_nano < 0:
            raise ValueError(f"confirmed_loss_nano must be >= 0, got {self.confirmed_loss_nano}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": str(self.status),
            "victims_count": self.victims_count,
            "confirmed_loss_nano": self.confirmed_loss_nano,
            "confirmed_loss_ton": format_ton(self.confirmed_loss_nano),
            "lead_time_seconds": self.lead_time_seconds,
            "first_hit_trace_id": self.first_hit_trace_id,
        }


@dataclass(frozen=True)
class AccountSnapshot:
    """Normalized state of a single TON account or smart contract."""

    address: str
    status: str | None = None
    balance_nano: int = 0
    code_hash: str | None = None
    code_boc: str | None = None
    data_hash: str | None = None
    data_boc: str | None = None
    last_lt: int | None = None
    interfaces: tuple[str, ...] = ()
    domain: str | None = None

    @property
    def user_friendly(self) -> str:
        return to_friendly(self.address, bounceable=(self.status == "active"))


@dataclass(frozen=True)
class MessageRecord:
    """Normalized internal or external TON message (retains raw BoC & fees for Stage 2-4)."""

    msg_hash: str | None
    source: str | None
    destination: str | None
    value_nano: int = 0
    opcode: str | None = None
    bounced: bool = False
    bounce: bool = False
    comment_raw: str | None = None
    created_lt: int | None = None
    source_raw: str | None = None
    destination_raw: str | None = None
    fwd_fee_nano: int = 0
    ihr_fee_nano: int = 0
    body_boc: str | None = None
    init_state_boc: str | None = None


@dataclass(frozen=True)
class TransactionRecord:
    """Normalized transaction node inside a TON execution trace."""

    tx_hash: str
    account: str
    lt: int
    now: int
    mc_seqno: int | None = None
    orig_status: str | None = None
    end_status: str | None = None
    aborted: bool = False
    compute_skipped: bool = False
    compute_exit_code: int | None = None
    action_result_code: int | None = None
    action_success: bool | None = None
    action_valid: bool | None = None
    action_no_funds: bool = False
    action_skipped_actions: int = 0
    total_fees_nano: int = 0
    balance_before_nano: int | None = None
    balance_after_nano: int | None = None
    in_msg: MessageRecord | None = None
    out_msgs: tuple[MessageRecord, ...] = ()
    code_hash_after: str | None = None
    data_boc_after: str | None = None

    @property
    def is_deploy(self) -> bool:
        """True when an uninitialized/nonexistent account transitioned into 'active'."""
        return self.orig_status in ("uninit", "nonexist") and self.end_status == "active"

    @property
    def compute_failed(self) -> bool:
        if self.compute_skipped:
            return False
        return self.compute_exit_code is not None and self.compute_exit_code not in (0, 1)

    @property
    def action_failed(self) -> bool:
        if self.action_no_funds or self.action_success is False or self.action_valid is False:
            return True
        return self.action_result_code is not None and self.action_result_code != 0


@dataclass(frozen=True)
class ActionRecord:
    """High-level decoded semantic action attached to a trace by Toncenter v3."""

    action_id: str | None
    action_type: str
    success: bool
    trace_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TraceRecord:
    """Complete execution tree (DAG) of transactions triggered by one root event."""

    trace_id: str
    mc_seqno: int | None
    is_complete: bool
    transactions_order: tuple[str, ...]
    transactions: dict[str, TransactionRecord]
    actions: tuple[ActionRecord, ...] = ()
    address_book: dict[str, dict[str, Any]] = field(default_factory=dict)
    trace_info: dict[str, Any] = field(default_factory=dict)
    parent_map: dict[str, str | None] = field(default_factory=dict)

    def ordered_transactions(self) -> list[TransactionRecord]:
        """Return unique transactions in execution order."""
        seen: set[str] = set()
        ordered: list[TransactionRecord] = []
        for h in self.transactions_order:
            if h in seen:
                continue
            tx = self.transactions.get(h)
            if tx is not None:
                ordered.append(tx)
                seen.add(h)
        for h, tx in self.transactions.items():
            if h not in seen:
                ordered.append(tx)
                seen.add(h)
        return ordered

    def touched_addresses(self) -> set[str]:
        """All canonical addresses appearing as tx accounts or message endpoints."""
        addrs: set[str] = set()
        for tx in self.transactions.values():
            addrs.add(tx.account)
            if tx.in_msg:
                if tx.in_msg.source:
                    addrs.add(tx.in_msg.source)
                if tx.in_msg.destination:
                    addrs.add(tx.in_msg.destination)
            for out in tx.out_msgs:
                if out.source:
                    addrs.add(out.source)
                if out.destination:
                    addrs.add(out.destination)
        return addrs


@dataclass(frozen=True)
class BlockBatch:
    """All traces collected for a single masterchain block (`mc_seqno`)."""

    mc_seqno: int
    root_hash: str | None = None
    gen_utime: int | None = None
    traces: tuple[TraceRecord, ...] = ()
    truncated: bool = False


def make_fingerprint(
    *,
    detector_id: str,
    rule_code: str,
    trace_id: str | None,
    mc_seqno: int | None = None,
    entities: tuple[str, ...] = (),
) -> str:
    """Build a deterministic SHA-256 deduplication key using canonicalized addresses.

    When `trace_id` is absent (block-level/cross-trace anomalies), `mc_seqno` is included
    so repeated attacks in later blocks are not permanently suppressed.
    """
    canonical_entities = sorted(
        {
            safe_normalize(e) or e.strip().lower()
            for e in entities
            if isinstance(e, str) and e.strip()
        }
    )
    scope = trace_id if trace_id else f"block:{mc_seqno if mc_seqno is not None else 'none'}"
    payload = json.dumps(
        [detector_id, rule_code, scope, canonical_entities],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Finding:
    """Deterministic risk finding produced by a single detector."""

    detector_id: str
    detector_kind: DetectorKind
    rule_code: str
    title: str
    summary: str
    confidence: float
    mc_seqno: int | None = None
    trace_id: str | None = None
    tx_hashes: tuple[str, ...] = ()
    affected_addresses: tuple[str, ...] = ()
    attacker_addresses: tuple[str, ...] = ()
    victim_addresses: tuple[str, ...] = ()
    loss_nano: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)
    untrusted_text: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be within [0.0, 1.0], got {self.confidence}")
        if self.loss_nano < 0:
            raise ValueError(f"loss_nano must be non-negative, got {self.loss_nano}")
        if not self.fingerprint:
            entities = self.affected_addresses + self.attacker_addresses + self.victim_addresses
            object.__setattr__(
                self,
                "fingerprint",
                make_fingerprint(
                    detector_id=self.detector_id,
                    rule_code=self.rule_code,
                    trace_id=self.trace_id,
                    mc_seqno=self.mc_seqno,
                    entities=entities,
                ),
            )


@dataclass(frozen=True)
class ScoredFinding:
    """A Finding enriched with a deterministic score (0-100), severity, impact, and explanation."""

    finding: Finding
    score: int
    severity: Severity
    score_breakdown: dict[str, int] = field(default_factory=dict)
    explanation: str | None = None
    impact: ImpactSummary | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a clean JSON-safe dictionary with full user-friendly addresses."""
        f = self.finding
        return {
            "fingerprint": f.fingerprint,
            "detector_id": f.detector_id,
            "detector_kind": str(f.detector_kind),
            "rule_code": f.rule_code,
            "title": f.title,
            "summary": f.summary,
            "severity": str(self.severity),
            "score": self.score,
            "score_breakdown": dict(self.score_breakdown),
            "confidence": f.confidence,
            "mc_seqno": f.mc_seqno,
            "trace_id": f.trace_id,
            "tx_hashes": list(f.tx_hashes),
            "loss_nano": f.loss_nano,
            "loss_ton": format_ton(f.loss_nano),
            "affected_addresses": [_format_addr_entry(a, bounceable=True) for a in f.affected_addresses],
            "attacker_addresses": [_format_addr_entry(a, bounceable=False) for a in f.attacker_addresses],
            "victim_addresses": [_format_addr_entry(a, bounceable=False) for a in f.victim_addresses],
            "evidence": dict(f.evidence),
            "untrusted_text": dict(f.untrusted_text),
            "explanation": self.explanation,
            "impact": self.impact.to_dict() if self.impact is not None else None,
        }


def _format_addr_entry(address: str, *, bounceable: bool) -> dict[str, str]:
    raw = safe_normalize(address)
    if raw is None:
        return {"raw": address, "user_friendly": address}
    return {
        "raw": raw,
        "user_friendly": to_friendly(raw, bounceable=bounceable),
    }
