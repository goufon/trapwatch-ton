"""Protocol and delivery receipt model for alert delivery sinks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from trapwatch_ton.models import ScoredFinding


@dataclass(frozen=True)
class DeliveryReceipt:
    """Optional delivery metadata returned by sinks (e.g. Telegram message_id & moderation status)."""

    external_id: str | None = None
    moderation_status: str | None = None


class AlertSink(Protocol):
    """Receives scored findings that meet the configured minimum severity."""

    name: str

    def emit(self, scored: ScoredFinding) -> DeliveryReceipt | None: ...
