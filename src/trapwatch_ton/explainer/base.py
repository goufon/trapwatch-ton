"""Deterministic alert explainer and protocol for future free-tier LLM explainers.

The Explainer contract returns ONLY an explanation string so no custom or LLM explainer
can ever alter deterministic scores, severities, or on-chain evidence fields.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Protocol
from urllib.parse import quote

from trapwatch_ton.models import ImpactStatus, ScoredFinding
from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.units import format_ton
from trapwatch_ton.ton.untrusted import strip_control_chars

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_B64_HASH_RE = re.compile(r"^[A-Za-z0-9+/_-]{43,44}=?$")


class Explainer(Protocol):
    """Generates a human-readable explanation string over verified ScoredFinding facts."""

    name: str

    def explain(self, scored: ScoredFinding) -> str: ...


def tonviewer_tx_url(trace_or_tx_id: str) -> str:
    """Build a valid Tonviewer transaction URL, converting 32-byte Base64 hashes to lowercase hex."""
    cleaned = trace_or_tx_id.strip()
    if _HEX64_RE.match(cleaned):
        return f"https://tonviewer.com/transaction/{cleaned.lower()}"
    # Toncenter v3 returns 32-byte hashes in standard Base64 (often containing '/', '+', '=')
    if _B64_HASH_RE.match(cleaned) and len(cleaned) in (43, 44):
        try:
            padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
            decoded = base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_"))
            if len(decoded) == 32:
                return f"https://tonviewer.com/transaction/{decoded.hex()}"
        except (binascii.Error, ValueError):
            pass
    return f"https://tonviewer.com/transaction/{quote(cleaned, safe='')}"


class DeterministicExplainer:
    """Zero-LLM, hallucination-free factual explanation builder."""

    name = "deterministic"

    def explain(self, scored: ScoredFinding) -> str:
        f = scored.finding
        title = strip_control_chars(f.title)
        summary = strip_control_chars(f.summary)
        lines = [
            f"[{scored.severity.value.upper()} {scored.score}/100] {title}",
            f"Rule: {f.rule_code} ({f.detector_kind.value}, detector={f.detector_id}, confidence={f.confidence:.2f})",
            f"Summary: {summary}",
        ]
        if scored.impact is not None:
            imp = scored.impact
            if imp.status == ImpactStatus.CONFIRMED_VICTIM:
                parts = [f"CONFIRMED VICTIM ({imp.victims_count} victim(s)"]
                if imp.confirmed_loss_nano > 0:
                    parts.append(f", {format_ton(imp.confirmed_loss_nano)} TON confirmed")
                parts.append(")")
                if imp.lead_time_seconds is not None and imp.lead_time_seconds > 0:
                    parts.append(f" [detected {imp.lead_time_seconds}s before first victim]")
                lines.append("Impact: " + "".join(parts))
            elif imp.status == ImpactStatus.ATTEMPTED:
                lines.append("Impact: ATTEMPTED (no confirmed victim loss yet)")
            else:
                lines.append("Impact: PRE-EXPLOIT (0 victims so far)")
        if f.loss_nano > 0:
            lines.append(f"Estimated loss: {format_ton(f.loss_nano)} TON")
        if f.mc_seqno is not None:
            lines.append(f"Masterchain block: {f.mc_seqno}")
        if f.trace_id:
            lines.append(f"Trace: {tonviewer_tx_url(f.trace_id)}")
        if f.attacker_addresses:
            lines.append(
                "Attacker / suspect addresses: "
                + ", ".join(_friendly_list(f.attacker_addresses, bounceable=False))
            )
        if f.victim_addresses:
            lines.append(
                "Victim addresses: " + ", ".join(_friendly_list(f.victim_addresses, bounceable=False))
            )
        if f.affected_addresses:
            lines.append(
                "Affected contracts: "
                + ", ".join(_friendly_list(f.affected_addresses, bounceable=True))
            )
        if f.untrusted_text:
            flagged = [
                f"{strip_control_chars(str(k))} ({', '.join(v.get('flags', []))})"
                for k, v in f.untrusted_text.items()
                if isinstance(v, dict) and v.get("flags")
            ]
            if flagged:
                lines.append("Untrusted on-chain text flags: " + "; ".join(flagged))
        lines.append(
            "Note: risk signal based on on-chain evidence only; absence of alerts never guarantees safety."
        )
        return "\n".join(lines)


def _friendly_list(addresses: tuple[str, ...], *, bounceable: bool) -> list[str]:
    out: list[str] = []
    for addr in addresses:
        norm = safe_normalize(addr)
        out.append(to_friendly(norm, bounceable=bounceable) if norm else strip_control_chars(addr))
    return out
