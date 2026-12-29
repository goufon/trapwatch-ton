"""Optional read-only selective TVM emulator backed by local Acton CLI.

Guarantees:
- Strictly read-only: only invokes allowlisted trace/retrace subcommands (`acton rpc trace` /
  `acton retrace`), NEVER signing/wallet/broadcast subcommands.
- Canonicalizes all 32-byte TON hashes (hex, Base64, or `-`-prefixed Base64url) to 64-char
  lowercase hex (`^[0-9a-f]{64}$`) so 100% of real TON hashes work while CLI flag injection
  is mathematically impossible (`shell=False` always).
- Runs subprocesses with a minimal allowlisted `env` dict (zero parent secret inheritance!).
- Hard per-block invocation budget (`max_calls_per_block`) and subprocess timeout.
- Graceful fallback (`EmulationResult(supported=False, ...)`) if `acton` is not installed.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import subprocess
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.emulator.base import EmulationResult, NoopEmulator, TransactionEmulator
from trapwatch_ton.ton.address import normalize
from trapwatch_ton.ton.untrusted import strip_control_chars

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_B64_32B_RE = re.compile(r"^(?:[A-Za-z0-9+/_-]{43}=?|[A-Za-z0-9+/_-]{44})$")
_EXIT_CODE_RE = re.compile(r"\bexit[_ ]?code\s*[:=]\s*(-?\d+)\b", re.IGNORECASE)
_BOUNCED_TRUE_RE = re.compile(r'(?i)"?bounced"?\s*[:=]\s*(?:true|yes|1)\b')
_VALID_NETWORKS = frozenset({"mainnet", "testnet"})
_MAX_OUTPUT_CHARS = 32_768
_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SYSTEMROOT",
)

SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]


def normalize_tx_hash_hex(raw: object) -> str | None:
    """Validate and canonicalize a 32-byte TON tx/trace hash (hex or Base64/Base64url) to 64-char hex."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if _HEX64_RE.match(cleaned):
        return cleaned.lower()
    if _B64_32B_RE.match(cleaned):
        try:
            b64url = cleaned.replace("+", "-").replace("/", "_")
            padded = b64url + "=" * ((4 - len(b64url) % 4) % 4)
            decoded = base64.urlsafe_b64decode(padded)
            if len(decoded) == 32:
                return decoded.hex()
        except (binascii.Error, ValueError):
            return None
    return None


def _minimal_subprocess_env() -> dict[str, str]:
    """Return a clean, secret-free environment dict for external subprocesses."""
    return {k: v for k in _SAFE_SUBPROCESS_ENV_KEYS if (v := os.environ.get(k)) is not None}


class ActonEmulator:
    """Budgeted, read-only Acton CLI wrapper for selective trace/contract replay."""

    name = "acton"

    def __init__(
        self,
        *,
        binary: str = "acton",
        project_dir: Path | None = None,
        max_calls_per_block: int = 3,
        timeout_seconds: float = 10.0,
        network: str = "mainnet",
        runner: SubprocessRunner | None = None,
    ) -> None:
        if network not in _VALID_NETWORKS:
            raise ValueError(f"Unsupported network={network!r} (expected: mainnet or testnet)")
        if max_calls_per_block < 1:
            raise ValueError("max_calls_per_block must be >= 1")
        if timeout_seconds < 1.0:
            raise ValueError("timeout_seconds must be >= 1.0")
        self.binary = binary.strip() or "acton"
        self.project_dir = project_dir
        self.max_calls_per_block = int(max_calls_per_block)
        self.timeout_seconds = float(timeout_seconds)
        self.network = network
        self._runner: SubprocessRunner = runner or subprocess.run
        self._lock = threading.Lock()
        self._calls_in_block = 0

    def reset_block_budget(self) -> None:
        """Reset the per-block subprocess call budget at the start of each masterchain block."""
        with self._lock:
            self._calls_in_block = 0

    @property
    def calls_used_in_block(self) -> int:
        with self._lock:
            return self._calls_in_block

    def _resolve_binary(self) -> str | None:
        if "/" in self.binary or os.sep in self.binary:
            p = Path(self.binary).resolve()
            return str(p) if (p.is_file() and os.access(p, os.X_OK)) else None
        return shutil.which(self.binary)

    def _consume_budget(self) -> bool:
        with self._lock:
            if self._calls_in_block >= self.max_calls_per_block:
                return False
            self._calls_in_block += 1
            return True

    def simulate_contract_interaction(
        self,
        contract_address: str,
        *,
        scenario: str,
        context: dict[str, Any] | None = None,
    ) -> EmulationResult:
        """Run a strictly read-only Acton trace/retrace check under per-block budget & timeout."""
        ctx = context or {}
        try:
            canonical = normalize(contract_address) if contract_address else ""
        except Exception as exc:
            return EmulationResult(
                supported=False,
                details={"reason": f"invalid contract_address: {exc}", "scenario": scenario},
            )

        if scenario not in ("retrace_tx", "retrace_contract"):
            return EmulationResult(
                supported=False,
                details={"reason": f"unsupported scenario: {scenario}", "contract": canonical},
            )

        tx_hash_hex = normalize_tx_hash_hex(ctx.get("tx_hash") or ctx.get("trace_id"))
        if not tx_hash_hex:
            return EmulationResult(
                supported=False,
                details={"reason": "valid 32-byte tx_hash required for Acton retrace", "scenario": scenario},
            )

        net = str(ctx.get("network") or self.network).strip().lower()
        if net not in _VALID_NETWORKS:
            return EmulationResult(
                supported=False,
                details={"reason": f"unsupported network: {net}", "scenario": scenario},
            )

        resolved_bin = self._resolve_binary()
        if resolved_bin is None:
            return EmulationResult(
                supported=False,
                details={"reason": "acton binary not found or not executable", "binary": self.binary},
            )

        cwd: str | None = None
        if self.project_dir is not None:
            if not self.project_dir.is_dir():
                return EmulationResult(
                    supported=False,
                    details={"reason": "configured acton_project_dir does not exist"},
                )
            cwd = str(self.project_dir)

        if not self._consume_budget():
            return EmulationResult(
                supported=False,
                details={
                    "reason": "per-block emulation budget exhausted",
                    "limit": self.max_calls_per_block,
                },
            )

        if scenario == "retrace_tx":
            argv = [resolved_bin, "rpc", "trace", tx_hash_hex, "--net", net]
        else:
            argv = [resolved_bin, "retrace", tx_hash_hex, "--net", net]

        try:
            proc = self._runner(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                cwd=cwd,
                env=_minimal_subprocess_env(),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return EmulationResult(
                supported=True,
                success=False,
                details={"reason": "acton subprocess timed out", "timeout_seconds": self.timeout_seconds},
            )
        except OSError as exc:
            return EmulationResult(
                supported=False,
                details={"reason": f"failed to execute acton: {type(exc).__name__}"},
            )

        stdout = (proc.stdout or "")[:_MAX_OUTPUT_CHARS]
        stderr = (proc.stderr or "")[:2000]
        return _parse_acton_output(
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            contract=canonical,
            tx_hash=tx_hash_hex,
            scenario=scenario,
        )


def _parse_acton_output(
    *,
    returncode: int,
    stdout: str,
    stderr: str,
    contract: str,
    tx_hash: str,
    scenario: str,
) -> EmulationResult:
    parsed_json: dict[str, Any] | None = None
    stripped = stdout.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                parsed_json = obj
        except ValueError:
            parsed_json = None

    exit_code: int | None = None
    bounced = False
    success: bool | None = returncode == 0

    if parsed_json is not None:
        raw_exit = parsed_json.get("exit_code")
        if isinstance(raw_exit, int) and not isinstance(raw_exit, bool):
            exit_code = raw_exit
        bounced = bool(parsed_json.get("bounced"))
        if isinstance(parsed_json.get("success"), bool):
            success = parsed_json["success"]
        elif parsed_json.get("aborted") is True:
            success = False
    else:
        m = _EXIT_CODE_RE.search(stdout)
        if m:
            try:
                exit_code = int(m.group(1))
            except ValueError:
                exit_code = None
        if _BOUNCED_TRUE_RE.search(stdout):
            bounced = True
        if exit_code is not None and exit_code not in (0, 1):
            success = False

    clean_preview = strip_control_chars(stripped)[:500]
    clean_err = strip_control_chars(stderr.strip())[:300]
    return EmulationResult(
        supported=True,
        success=success,
        exit_code=exit_code,
        bounced=bounced,
        details={
            "scenario": scenario,
            "contract": contract,
            "tx_hash": tx_hash,
            "returncode": returncode,
            "output_preview": clean_preview,
            "stderr_preview": clean_err or None,
        },
    )


def build_emulator_from_config(config: ScannerConfig) -> TransactionEmulator:
    """Build the configured TransactionEmulator (NoopEmulator by default)."""
    if config.emulator_kind == "acton":
        return ActonEmulator(
            binary=config.acton_bin,
            project_dir=config.acton_project_dir,
            max_calls_per_block=config.emulator_max_per_block,
            timeout_seconds=config.emulator_timeout_seconds,
        )
    return NoopEmulator()
