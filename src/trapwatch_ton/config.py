"""Scanner configuration loaded purely from environment variables and `.env` without mutating globals."""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from trapwatch_ton.models import Severity
from trapwatch_ton.ton.client import BASE_URL, validate_base_url

VALID_LLM_PROVIDERS = frozenset({"none", "nvidia", "groq", "gemini", "openrouter", "ollama", "custom"})
VALID_LLM_LANGUAGES = frozenset({"en", "ru"})
VALID_EMULATORS = frozenset({"none", "acton"})
_NUMERIC_CHAT_ID_RE = re.compile(r"^-?\d+$")

_PROVIDER_KEY_ENVS: dict[str, tuple[str, ...]] = {
    "nvidia": ("TRAPWATCH_LLM_API_KEY", "NVIDIA_API_KEY"),
    "groq": ("TRAPWATCH_LLM_API_KEY", "GROQ_API_KEY"),
    "gemini": ("TRAPWATCH_LLM_API_KEY", "GEMINI_API_KEY"),
    "openrouter": ("TRAPWATCH_LLM_API_KEY", "OPENROUTER_API_KEY"),
    "custom": ("TRAPWATCH_LLM_API_KEY",),
    "ollama": ("TRAPWATCH_LLM_API_KEY",),
    "none": (),
}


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

    # Stage 4: optional free-tier OpenAI-compatible LLM explainer
    llm_provider: str = "none"
    llm_api_key: str | None = field(default=None, repr=False)
    llm_base_url: str | None = None
    llm_models: tuple[str, ...] = ()
    llm_language: str = "en"
    llm_timeout_seconds: float = 25.0

    # Stage 4: optional Telegram human-in-the-loop pre-moderation sink
    telegram_bot_token: str | None = field(default=None, repr=False)
    telegram_admin_chat_id: str | None = None
    telegram_channel_chat_id: str | None = None
    telegram_admin_user_ids: tuple[int, ...] = ()

    # Stage 4: optional selective TVM emulation via local Acton CLI
    emulator_kind: str = "none"
    acton_bin: str = "acton"
    acton_project_dir: Path | None = None
    emulator_max_per_block: int = 3
    emulator_timeout_seconds: float = 10.0

    # Stage 5: optional quiet shadow blind-spot discovery collector
    shadow_discovery: bool = False

    def __repr__(self) -> str:
        return (
            f"ScannerConfig(db_path={self.db_path!r}, "
            f"toncenter_api_key={'***' if self.toncenter_api_key else None}, "
            f"min_severity={self.min_severity.value!r}, "
            f"confirmation_lag={self.confirmation_lag}, "
            f"poll_interval_seconds={self.poll_interval_seconds}, "
            f"max_blocks_per_tick={self.max_blocks_per_tick}, "
            f"llm_provider={self.llm_provider!r}, "
            f"llm_api_key={'***' if self.llm_api_key else None}, "
            f"llm_language={self.llm_language!r}, "
            f"telegram_configured={bool(self.telegram_bot_token and self.telegram_admin_chat_id)}, "
            f"emulator_kind={self.emulator_kind!r})"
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

        if self.llm_provider not in VALID_LLM_PROVIDERS:
            valid = ", ".join(sorted(VALID_LLM_PROVIDERS))
            raise ValueError(f"Invalid llm_provider={self.llm_provider!r} (expected: {valid})")
        if self.llm_language not in VALID_LLM_LANGUAGES:
            valid = ", ".join(sorted(VALID_LLM_LANGUAGES))
            raise ValueError(f"Invalid llm_language={self.llm_language!r} (expected: {valid})")
        if not math.isfinite(self.llm_timeout_seconds) or self.llm_timeout_seconds < 1.0:
            raise ValueError("llm_timeout_seconds must be a finite number >= 1.0")
        # Skip llm_base_url validation when LLM is disabled so leftover Ollama URLs don't break startup
        if self.llm_provider != "none" and self.llm_base_url is not None:
            validate_base_url(
                self.llm_base_url,
                allow_insecure_local=(self.llm_provider == "ollama"),
            )

        if self.telegram_admin_chat_id is not None:
            if not _NUMERIC_CHAT_ID_RE.match(self.telegram_admin_chat_id.strip()):
                raise ValueError(
                    "telegram_admin_chat_id must be a numeric Telegram chat ID (e.g. '123456' or '-100123456')"
                )
        for uid in self.telegram_admin_user_ids:
            if isinstance(uid, bool) or uid < 1:
                raise ValueError(f"telegram_admin_user_ids entries must be positive integers, got {uid!r}")

        if self.emulator_kind not in VALID_EMULATORS:
            valid = ", ".join(sorted(VALID_EMULATORS))
            raise ValueError(f"Invalid emulator_kind={self.emulator_kind!r} (expected: {valid})")
        if self.emulator_max_per_block < 1:
            raise ValueError("emulator_max_per_block must be >= 1")
        if not math.isfinite(self.emulator_timeout_seconds) or self.emulator_timeout_seconds < 1.0:
            raise ValueError("emulator_timeout_seconds must be a finite number >= 1.0")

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
        min_sev_raw = (merged.get("TRAPWATCH_MIN_SEVERITY") or "").strip().lower() or "low"
        try:
            min_severity = Severity(min_sev_raw)
        except ValueError as exc:
            valid = ", ".join(s.value for s in Severity)
            raise ValueError(
                f"Invalid TRAPWATCH_MIN_SEVERITY={min_sev_raw!r} (expected: {valid})"
            ) from exc

        poll_interval = _parse_float_env(merged, "TRAPWATCH_POLL_INTERVAL", 3.0)
        confirmation_lag = _parse_int_env(merged, "TRAPWATCH_CONFIRMATION_LAG", 2)
        max_blocks = _parse_int_env(merged, "TRAPWATCH_MAX_BLOCKS_PER_TICK", 10)
        enabled = _split_csv(merged.get("TRAPWATCH_ENABLED_DETECTORS", ""))
        disabled = _split_csv(merged.get("TRAPWATCH_DISABLED_DETECTORS", ""))
        base_url = merged.get("TONCENTER_BASE_URL", BASE_URL).strip() or BASE_URL

        llm_provider = (merged.get("TRAPWATCH_LLM_PROVIDER") or "").strip().lower() or "none"
        llm_api_key: str | None = None
        for env_name in _PROVIDER_KEY_ENVS.get(llm_provider, ("TRAPWATCH_LLM_API_KEY",)):
            candidate = (merged.get(env_name) or "").strip()
            if candidate:
                llm_api_key = candidate
                break
        llm_base_url = (merged.get("TRAPWATCH_LLM_BASE_URL") or "").strip() or None
        llm_models = _split_csv(merged.get("TRAPWATCH_LLM_MODELS", ""))
        llm_language = (merged.get("TRAPWATCH_LLM_LANGUAGE") or "").strip().lower() or "en"
        llm_timeout = _parse_float_env(merged, "TRAPWATCH_LLM_TIMEOUT", 25.0)

        tg_token = (
            (merged.get("TRAPWATCH_TELEGRAM_BOT_TOKEN") or "").strip()
            or (merged.get("TELEGRAM_BOT_TOKEN") or "").strip()
            or None
        )
        tg_admin_chat = (
            (merged.get("TRAPWATCH_TELEGRAM_ADMIN_CHAT_ID") or "").strip()
            or (merged.get("TELEGRAM_CHAT_ID") or "").strip()
            or None
        )
        tg_channel_chat = (merged.get("TRAPWATCH_TELEGRAM_CHANNEL_CHAT_ID") or "").strip() or None
        raw_admin_uids = (
            (merged.get("TRAPWATCH_TELEGRAM_ADMIN_USER_IDS") or "").strip()
            or (merged.get("TELEGRAM_USER_ID") or "").strip()
        )
        tg_admin_users = _split_int_csv(raw_admin_uids, env_name="TRAPWATCH_TELEGRAM_ADMIN_USER_IDS")

        emulator_kind = (merged.get("TRAPWATCH_EMULATOR") or "").strip().lower() or "none"
        acton_bin = (merged.get("TRAPWATCH_ACTON_BIN") or "").strip() or "acton"
        acton_dir_raw = (merged.get("TRAPWATCH_ACTON_PROJECT_DIR") or "").strip()
        acton_project_dir = Path(acton_dir_raw) if acton_dir_raw else None
        emu_max = _parse_int_env(merged, "TRAPWATCH_EMULATOR_MAX_PER_BLOCK", 3)
        emu_timeout = _parse_float_env(merged, "TRAPWATCH_EMULATOR_TIMEOUT", 10.0)
        shadow_discovery = _parse_bool_env(merged, "TRAPWATCH_SHADOW_DISCOVERY", False)

        return cls(
            db_path=Path(db_raw),
            toncenter_api_key=(merged.get("TONCENTER_API_KEY") or "").strip() or None,
            toncenter_base_url=base_url,
            min_severity=min_severity,
            jsonl_path=Path(jsonl_raw) if jsonl_raw else None,
            poll_interval_seconds=poll_interval,
            confirmation_lag=confirmation_lag,
            max_blocks_per_tick=max_blocks,
            enabled_detectors=enabled,
            disabled_detectors=disabled,
            llm_provider=llm_provider,
            llm_api_key=llm_api_key,
            llm_base_url=llm_base_url,
            llm_models=llm_models,
            llm_language=llm_language,
            llm_timeout_seconds=llm_timeout,
            telegram_bot_token=tg_token,
            telegram_admin_chat_id=tg_admin_chat,
            telegram_channel_chat_id=tg_channel_chat,
            telegram_admin_user_ids=tg_admin_users,
            emulator_kind=emulator_kind,
            acton_bin=acton_bin,
            acton_project_dir=acton_project_dir,
            emulator_max_per_block=emu_max,
            emulator_timeout_seconds=emu_timeout,
            shadow_discovery=shadow_discovery,
        )


def _parse_int_env(merged: dict[str, str], key: str, default: int) -> int:
    raw = (merged.get(key) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid integer for {key}={raw!r}") from exc


def _parse_float_env(merged: dict[str, str], key: str, default: float) -> float:
    raw = (merged.get(key) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid number for {key}={raw!r}") from exc


def _parse_bool_env(merged: dict[str, str], key: str, default: bool) -> bool:
    raw = (merged.get(key) or "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean for {key}={raw!r} (expected true/false)")


def _split_csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def _split_int_csv(value: str, *, env_name: str) -> tuple[int, ...]:
    out: list[int] = []
    for part in value.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        try:
            uid = int(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid integer {cleaned!r} in {env_name}") from exc
        if uid < 1:
            raise ValueError(f"{env_name} entries must be positive integers, got {uid}")
        out.append(uid)
    return tuple(out)
