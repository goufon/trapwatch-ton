"""Base detector protocol and shared lazy-cached ScanContext."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, Protocol, runtime_checkable

from trapwatch_ton.emulator.base import NoopEmulator, TransactionEmulator
from trapwatch_ton.models import AccountSnapshot, BlockBatch, DetectorKind, Finding, TraceRecord
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import safe_normalize

AccountLoader = Callable[[Sequence[str]], dict[str, AccountSnapshot]]
NftLoader = Callable[[Sequence[str]], dict[str, dict[str, Any]]]
JettonMasterLoader = Callable[[Sequence[str]], dict[str, dict[str, Any]]]


class ScanContext:
    """Shared read-only context passed to detectors during a block or trace scan.

    Caches batched `/accountStates`, `/nft/items`, and `/jetton/masters` lookups across
    all detectors in a scan (and optionally reuses a cross-block TTL cache) so free-tier
    RPC quota is not wasted on duplicate fetches.
    """

    def __init__(
        self,
        *,
        registry: VerifiedRegistry,
        store: SQLiteStore | None = None,
        emulator: TransactionEmulator | None = None,
        account_loader: AccountLoader | None = None,
        nft_loader: NftLoader | None = None,
        jetton_master_loader: JettonMasterLoader | None = None,
        watched_addresses: set[str] | None = None,
        error_sink: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.emulator: TransactionEmulator = emulator or NoopEmulator()
        self._account_loader = account_loader
        self._nft_loader = nft_loader
        self._jetton_master_loader = jetton_master_loader
        self._watched_addresses = watched_addresses
        self._error_sink = error_sink
        self._account_cache: dict[str, AccountSnapshot | None] = {}
        self._nft_cache: dict[str, dict[str, Any] | None] = {}
        self._jetton_master_cache: dict[str, dict[str, Any] | None] = {}

    def report_error(self, detector_id: str, scope: str, error: str) -> None:
        """Surface an isolated per-trace error from a block-level detector to the runner."""
        if self._error_sink is not None:
            self._error_sink(detector_id, scope, error)

    def get_account_states(self, addresses: Sequence[str]) -> dict[str, AccountSnapshot]:
        """Fetch AccountSnapshots for `addresses`, serving cached entries without extra RPC."""
        normalized: list[str] = []
        missing: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            normalized.append(norm)
            if norm not in self._account_cache:
                missing.append(norm)

        if missing and self._account_loader is not None:
            fetched = self._account_loader(missing)
            for norm in missing:
                self._account_cache[norm] = fetched.get(norm)

        return {
            norm: snap
            for norm in normalized
            if (snap := self._account_cache.get(norm)) is not None
        }

    def get_account_state(self, address: str) -> AccountSnapshot | None:
        norm = safe_normalize(address)
        if not norm:
            return None
        return self.get_account_states([norm]).get(norm)

    def get_nft_items(self, addresses: Sequence[str]) -> dict[str, dict[str, Any]]:
        """Fetch `/nft/items` metadata/owner snapshots with per-scan caching."""
        normalized: list[str] = []
        missing: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            normalized.append(norm)
            if norm not in self._nft_cache:
                missing.append(norm)

        if missing and self._nft_loader is not None:
            fetched = self._nft_loader(missing)
            for norm in missing:
                self._nft_cache[norm] = fetched.get(norm)

        return {
            norm: item
            for norm in normalized
            if (item := self._nft_cache.get(norm)) is not None
        }

    def get_jetton_masters(self, addresses: Sequence[str]) -> dict[str, dict[str, Any]]:
        """Fetch `/jetton/masters` snapshots with per-scan caching."""
        normalized: list[str] = []
        missing: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            normalized.append(norm)
            if norm not in self._jetton_master_cache:
                missing.append(norm)

        if missing and self._jetton_master_loader is not None:
            fetched = self._jetton_master_loader(missing)
            for norm in missing:
                self._jetton_master_cache[norm] = fetched.get(norm)

        return {
            norm: item
            for norm in normalized
            if (item := self._jetton_master_cache.get(norm)) is not None
        }

    def get_jetton_master(self, address: str) -> dict[str, Any] | None:
        norm = safe_normalize(address)
        if not norm:
            return None
        return self.get_jetton_masters([norm]).get(norm)

    def is_known_attacker(self, address: str | None) -> bool:
        """True if `address` is in the verified attacker registry or watched_actors table."""
        norm = safe_normalize(address)
        if not norm:
            return False
        if self.registry.lookup_attacker(norm) is not None:
            return True
        if self._watched_addresses is not None:
            return norm in self._watched_addresses
        return self.store is not None and self.store.is_watched_actor(norm)


@runtime_checkable
class Detector(Protocol):
    """Plugin interface implemented by all signature and behavioral anomaly detectors."""

    detector_id: str
    kind: DetectorKind
    description: str
    block_level: bool

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]: ...

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]: ...


class BaseDetector:
    """Convenience base class for detectors.

    Trace-level plugins override `analyze_trace` (`block_level = False`), getting
    automatic per-trace fault isolation in `DetectorRegistry.run_block`.
    Cross-trace stateful plugins set `block_level = True` and override `analyze_block`.
    """

    detector_id: str = "base"
    kind: DetectorKind = DetectorKind.SIGNATURE
    description: str = ""
    block_level: bool = False

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        return []

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for trace in block.traces:
            findings.extend(self.analyze_trace(trace, ctx))
        return findings
