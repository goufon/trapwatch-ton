"""Human-readable stdout/stream alert sink with terminal control-character sanitization."""

from __future__ import annotations

import sys
from typing import TextIO

from trapwatch_ton.models import ScoredFinding
from trapwatch_ton.ton.untrusted import strip_control_chars


class ConsoleSink:
    """Prints formatted threat alerts to a text stream (defaults to stdout)."""

    name = "console"

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream or sys.stdout

    def emit(self, scored: ScoredFinding) -> None:
        separator = "-" * 72
        raw_body = scored.explanation or (
            f"[{scored.severity.value.upper()} {scored.score}/100] "
            f"{scored.finding.title} ({scored.finding.rule_code})"
        )
        body = strip_control_chars(raw_body)
        self._stream.write(f"{separator}\n{body}\n{separator}\n")
        self._stream.flush()
