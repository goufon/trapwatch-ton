"""Protocol for alert delivery sinks."""

from __future__ import annotations

from typing import Protocol

from trapwatch_ton.models import ScoredFinding


class AlertSink(Protocol):
    """Receives scored findings that meet the configured minimum severity."""

    name: str

    def emit(self, scored: ScoredFinding) -> None: ...
