"""Append-only JSON Lines alert sink for downstream pipelines and threat feeds."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from trapwatch_ton.models import ScoredFinding


class JsonlSink:
    """Appends one JSON-encoded ScoredFinding per line."""

    name = "jsonl"

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def emit(self, scored: ScoredFinding) -> None:
        line = json.dumps(scored.to_dict(), ensure_ascii=False, sort_keys=True) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
