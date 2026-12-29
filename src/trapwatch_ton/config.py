"""Scanner configuration loaded purely from environment variables and `.env` without mutating globals."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from trapwatch_ton.models import Severity
from trapwatch_ton.ton.client import BASE_URL, validate_base_url


@dataclass(frozen=True)
class ScannerConfig:
    """Immutable runtime configuration for trapwatch-ton."""

    db_path: Path = Path("data/trapwatch.sqlite3")
    toncenter_api_key: str | None = field(default=None, repr=False)
    toncenter_base_url: str = BASE_URL
    min_severity: Severity = Severity.LOW
    jsonl_path: Path | None = None
    poll_interval_seconds: float = 3.0
    confirmation_lag: int = 2
    max_blocks_per_tick: int = 10
    enabled_detectors: tuple[str, ...] = ()
    disabled_detectors: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return (
            f"ScannerConfig(db_path={self.db_path!r}, "
            f"toncenter_api_key={'***' if self.toncenter_api_key else None}, "
            f"min_severity={self.min_severity.value!r}, "
            f"confirmation_lag={self.confirmation_lag}, "
            f"poll_interval_seconds={self.poll_interval_seconds}, "
            f"max_blocks_per_tick={self.max_blocks_per_tick})"
        )

    def __post_init__(self) -> None:
        if not str(self.db_path).strip() or str(self.db_path) == ".":
            raise ValueError("db_path must point to a SQLite file path or ':memory:'")
        if not math.isfinite(self.poll_interval_seconds) or self.poll_interval_seconds < 0.5:
            raise ValueError("poll_interval_seconds must be a finite number >= 0.5")
        if self.confirmation_lag < 0:
            raise ValueError("confirmation_lag must be >= 0")
        if self.max_blocks_per_tick < 1:
            raise ValueError("max_blocks_per_tick must be >= 1")
        validate_base_url(self.toncenter_base_url)

    @classmethod
    def from_env(
        cls,
        *,
        dotenv_path: Path | None = None,
        use_dotenv: bool = True,
    ) -> ScannerConfig:
        """Build config from `.env` (read purely without mutating `os.environ`) overlaid by `os.environ`."""
        merged: dict[str, str] = {}
        if use_dotenv:
            env_file = dotenv_path if dotenv_path is not None else Path(".env")
            if env_file.is_file():
                for k, v in dotenv_values(env_file).items():
                    if k and v is not None:
                        merged[k] = v
        for k, v in os.environ.items():
            merged[k] = v

        db_raw = merged.get("TRAPWATCH_DB_PATH", "data/trapwatch.sqlite3").strip()
        if not db_raw:
            raise ValueError("TRAPWATCH_DB_PATH must not be empty")
        jsonl_raw = merged.get("TRAPWATCH_JSONL_PATH", "").strip()
        min_sev_raw = merged.get("TRAPWATCH_MIN_SEVERITY", "low").strip().lower()
        try:
            min_severity = Severity(min_sev_raw)
        except ValueError as exc:
            valid = ", ".join(s.value for s in Severity)
            raise ValueError(
                f"Invalid TRAPWATCH_MIN_SEVERITY={min_sev_raw!r} (expected: {valid})"
            ) from exc

        poll_interval = float(merged.get("TRAPWATCH_POLL_INTERVAL", "3.0"))
        confirmation_lag = int(merged.get("TRAPWATCH_CONFIRMATION_LAG", "2"))
        max_blocks = int(merged.get("TRAPWATCH_MAX_BLOCKS_PER_TICK", "10"))
        enabled = _split_csv(merged.get("TRAPWATCH_ENABLED_DETECTORS", ""))
        disabled = _split_csv(merged.get("TRAPWATCH_DISABLED_DETECTORS", ""))
        base_url = merged.get("TONCENTER_BASE_URL", BASE_URL).strip() or BASE_URL

        return cls(
            db_path=Path(db_raw),
            toncenter_api_key=merged.get("TONCENTER_API_KEY") or None,
            toncenter_base_url=base_url,
            min_severity=min_severity,
            jsonl_path=Path(jsonl_raw) if jsonl_raw else None,
            poll_interval_seconds=poll_interval,
            confirmation_lag=confirmation_lag,
            max_blocks_per_tick=max_blocks,
            enabled_detectors=enabled,
            disabled_detectors=disabled,
        )


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())
