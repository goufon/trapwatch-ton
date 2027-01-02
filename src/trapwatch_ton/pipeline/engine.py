"""End-to-end block ingestion, detection, scoring, persistence, and alert dispatch."""

from __future__ import annotations

import logging
import signal
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from trapwatch_ton.chain.parser import (
    parse_account_snapshot,
    parse_block_batch,
    parse_masterchain_head,
    parse_trace,
)
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.decoders.get_method_decoders import parse_get_sale_data_stack
from trapwatch_ton.decoders.jetton_data import decode_jetton_master
from trapwatch_ton.decoders.sale_data import SALE_VERSIONS, decode_sale
from trapwatch_ton.decoders.telemint_data import decode_telemint
from trapwatch_ton.detectors.base import ScanContext
from trapwatch_ton.detectors.registry import DetectorErrorRecord, DetectorRegistry
from trapwatch_ton.detectors.signatures.sale_storage_audit import audit_sale_contract
from trapwatch_ton.detectors.signatures.suspicious_jetton import audit_jetton_master
from trapwatch_ton.emulator.base import NoopEmulator, TransactionEmulator
from trapwatch_ton.explainer.base import DeterministicExplainer, Explainer
from trapwatch_ton.models import (
    AccountSnapshot,
    BlockBatch,
    DetectorKind,
    Finding,
    ImpactStatus,
    ImpactSummary,
    ScoredFinding,
    Severity,
    TraceRecord,
)
from trapwatch_ton.pipeline.impact import (
    classify_initial_impact,
    detect_victim_hits_in_batch,
    register_traps_for_finding,
)
from trapwatch_ton.pipeline.shadow import collect_shadow_candidates_in_batch
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.scoring.engine import ScoringEngine
from trapwatch_ton.sinks.base import AlertSink, DeliveryReceipt
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import normalize, to_friendly
from trapwatch_ton.ton.client import ToncenterClient, ToncenterError
from trapwatch_ton.ton.units import format_ton

logger = logging.getLogger(__name__)

_DEFAULT_ACCOUNT_CACHE_TTL = 60.0
_DEFAULT_ACCOUNT_CACHE_MAX = 2048


class _TTLAccountCache:
    """Bounded cross-block LRU/TTL cache avoiding redundant `/accountStates` RPC calls."""

    def __init__(
        self,
        *,
        ttl_seconds: float = _DEFAULT_ACCOUNT_CACHE_TTL,
        max_entries: int = _DEFAULT_ACCOUNT_CACHE_MAX,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._clock = clock
        self._entries: OrderedDict[str, tuple[float, AccountSnapshot]] = OrderedDict()

    def get(self, address: str) -> AccountSnapshot | None:
        item = self._entries.get(address)
        if item is None:
            return None
        expires_at, snap = item
        if self._clock() >= expires_at:
            self._entries.pop(address, None)
            return None
        self._entries.move_to_end(address)
        return snap

    def put(self, address: str, snap: AccountSnapshot) -> None:
        self._entries[address] = (self._clock() + self._ttl, snap)
        self._entries.move_to_end(address)
        while len(self._entries) > self._max:
            self._entries.popitem(last=False)

    def invalidate(self, addresses: Sequence[str] | set[str]) -> None:
        """Evict accounts mutated in the current block/trace so detectors never read stale BoCs."""
        for addr in addresses:
            self._entries.pop(addr, None)


@dataclass(frozen=True)
class BlockScanReport:
    """Result summary produced after scanning a masterchain block or single trace."""

    mc_seqno: int | None
    traces_scanned: int
    findings: tuple[ScoredFinding, ...] = ()
    new_findings: int = 0
    alerts_emitted: int = 0
    truncated: bool = False
    cursor_advanced: bool = False
    shadow_candidates_added: int = 0
    detector_errors: tuple[DetectorErrorRecord, ...] = ()
    sink_errors: tuple[str, ...] = field(default_factory=tuple)


class ScannerEngine:
    """Coordinates chain reads, pluggable detectors, deterministic scoring, SQLite WAL, and sinks."""

    def __init__(
        self,
        *,
        config: ScannerConfig,
        client: ToncenterClient,
        store: SQLiteStore,
        registry: VerifiedRegistry,
        detectors: DetectorRegistry,
        sinks: Sequence[AlertSink] = (),
        explainer: Explainer | None = None,
        emulator: TransactionEmulator | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        account_cache_ttl: float = _DEFAULT_ACCOUNT_CACHE_TTL,
    ) -> None:
        self.config = config
        self.client = client
        self.store = store
        self.registry = registry
        self.detectors = detectors
        self.sinks = list(sinks)
        self._fallback_explainer = DeterministicExplainer()
        self.explainer: Explainer = explainer or self._fallback_explainer
        self.emulator: TransactionEmulator = emulator or NoopEmulator()
        self.scorer = ScoringEngine(registry=registry, store=store)
        self._sleep = sleep
        self._account_cache = _TTLAccountCache(ttl_seconds=account_cache_ttl, clock=clock)
        self._jetton_master_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._clock = clock
        self._jetton_cache_ttl = max(account_cache_ttl, 300.0)
        self.store.seed_watched_actors(registry)

    def _make_context(self, *, watched_addresses: set[str]) -> ScanContext:
        def load_accounts(addresses: Sequence[str]) -> dict[str, AccountSnapshot]:
            out: dict[str, AccountSnapshot] = {}
            missing: list[str] = []
            for addr in addresses:
                cached = self._account_cache.get(addr)
                if cached is not None:
                    out[addr] = cached
                else:
                    missing.append(addr)
            if missing:
                raw_map, book = self.client.account_states(missing, include_boc=True)
                for norm, item in raw_map.items():
                    snap = parse_account_snapshot(item, address_book=book)
                    if snap is not None:
                        self._account_cache.put(norm, snap)
                        out[norm] = snap
            return out

        def load_nfts(addresses: Sequence[str]) -> dict[str, dict[str, Any]]:
            return self.client.nft_items(addresses)

        def load_jetton_masters(addresses: Sequence[str]) -> dict[str, dict[str, Any]]:
            out: dict[str, dict[str, Any]] = {}
            missing: list[str] = []
            now = self._clock()
            for addr in addresses:
                item = self._jetton_master_cache.get(addr)
                if item is not None and now < item[0]:
                    self._jetton_master_cache.move_to_end(addr)
                    out[addr] = item[1]
                else:
                    self._jetton_master_cache.pop(addr, None)
                    missing.append(addr)
            if missing:
                fetched = self.client.jetton_masters(missing)
                expires = self._clock() + self._jetton_cache_ttl
                for norm, meta in fetched.items():
                    self._jetton_master_cache[norm] = (expires, meta)
                    self._jetton_master_cache.move_to_end(norm)
                    out[norm] = meta
                while len(self._jetton_master_cache) > _DEFAULT_ACCOUNT_CACHE_MAX:
                    self._jetton_master_cache.popitem(last=False)
            return out

        return ScanContext(
            registry=self.registry,
            store=self.store,
            emulator=self.emulator,
            account_loader=load_accounts,
            nft_loader=load_nfts,
            jetton_master_loader=load_jetton_masters,
            get_method_loader=self.client.run_get_method,
            watched_addresses=watched_addresses,
        )

    def scan_block(
        self,
        mc_seqno: int,
        *,
        root_hash: str | None = None,
        gen_utime: int | None = None,
        update_cursor: bool = False,
        allow_truncated_cursor_advance: bool = False,
    ) -> BlockScanReport:
        """Fetch all traces for `mc_seqno`, run active detectors, score, persist, and alert."""
        if mc_seqno < 1:
            raise ValueError("mc_seqno must be >= 1")
        raw_traces, address_book, truncated = self.client.fetch_all_traces_for_block(
            mc_seqno, include_actions=True
        )
        block = parse_block_batch(
            mc_seqno,
            raw_traces,
            root_hash=root_hash,
            gen_utime=gen_utime,
            address_book=address_book,
            truncated=truncated,
        )
        report = self.process_block_batch(block)
        advanced = False
        if update_cursor:
            if truncated and not allow_truncated_cursor_advance:
                logger.warning(
                    "Block %s trace pagination was truncated; preserving cursor for safety",
                    mc_seqno,
                )
            else:
                advanced = self.store.update_cursor(mc_seqno, root_hash=root_hash)
        return replace(report, cursor_advanced=advanced)

    def process_block_batch(self, block: BlockBatch) -> BlockScanReport:
        """Run detectors over an already-parsed BlockBatch (also ideal for offline golden tests)."""
        reset_budget = getattr(self.emulator, "reset_block_budget", None)
        if callable(reset_budget):
            reset_budget()
        mutated = {tx.account for tr in block.traces for tx in tr.transactions.values()}
        self._account_cache.invalidate(mutated)
        for addr in mutated:
            self._jetton_master_cache.pop(addr, None)
        watched = self.store.list_watched_addresses()
        ctx = self._make_context(watched_addresses=watched)
        raw_findings, det_errors = self.detectors.run_block(
            block,
            ctx,
            enabled=self.config.enabled_detectors,
            disabled=self.config.disabled_detectors,
        )
        # Check for real victims sending funds to previously tracked traps (zero extra RPC)
        victim_escalations = detect_victim_hits_in_batch(
            block,
            store=self.store,
            registry=self.registry,
        )
        if victim_escalations:
            raw_findings = [*raw_findings, *victim_escalations]

        trace_utimes = _extract_trace_utimes(block.traces, fallback_utime=block.gen_utime)

        # Refresh watched set so newly propagated cluster edges in this block inform scoring
        watched = self.store.list_watched_addresses()
        report = self._finalize_findings(
            mc_seqno=block.mc_seqno,
            traces_scanned=len(block.traces),
            raw_findings=raw_findings,
            detector_errors=det_errors,
            truncated=block.truncated,
            watched_addresses=watched,
            trace_utimes=trace_utimes,
            fallback_utime=block.gen_utime,
        )
        shadow_added = 0
        if self.config.shadow_discovery:
            flagged_ids = {sf.finding.trace_id for sf in report.findings if sf.finding.trace_id}
            shadow_added = collect_shadow_candidates_in_batch(
                block,
                flagged_trace_ids=flagged_ids,
                registry=self.registry,
                store=self.store,
            )
            if shadow_added:
                report = replace(report, shadow_candidates_added=shadow_added)
        return report

    def scan_trace_hash(self, trace_or_tx_hash: str) -> BlockScanReport:
        """Fetch and analyze a single trace by `trace_id` or `tx_hash`."""
        payload = self.client.trace_by_hash(trace_or_tx_hash, include_actions=True)
        raw_traces = [t for t in (payload.get("traces") or []) if isinstance(t, dict)]
        address_book = (
            payload.get("address_book") if isinstance(payload.get("address_book"), dict) else {}
        )
        all_findings: list[Finding] = []
        all_errors: list[DetectorErrorRecord] = []
        parsed_traces: list[TraceRecord] = []
        mc_seqno: int | None = None
        for raw_trace in raw_traces:
            trace = parse_trace(raw_trace, address_book=address_book)
            if trace is None:
                continue
            parsed_traces.append(trace)
            mutated = {tx.account for tx in trace.transactions.values()}
            self._account_cache.invalidate(mutated)
            for addr in mutated:
                self._jetton_master_cache.pop(addr, None)
            watched = self.store.list_watched_addresses()
            ctx = self._make_context(watched_addresses=watched)
            if mc_seqno is None:
                mc_seqno = trace.mc_seqno
            findings, errors = self.detectors.run_trace(
                trace,
                ctx,
                enabled=self.config.enabled_detectors,
                disabled=self.config.disabled_detectors,
            )
            all_findings.extend(findings)
            all_errors.extend(errors)
        if parsed_traces:
            mini_batch = BlockBatch(mc_seqno=mc_seqno or 0, traces=tuple(parsed_traces))
            all_findings.extend(
                detect_victim_hits_in_batch(
                    mini_batch,
                    store=self.store,
                    registry=self.registry,
                )
            )
        trace_utimes = _extract_trace_utimes(parsed_traces)
        watched_final = self.store.list_watched_addresses()
        return self._finalize_findings(
            mc_seqno=mc_seqno,
            traces_scanned=len(parsed_traces),
            raw_findings=all_findings,
            detector_errors=all_errors,
            truncated=False,
            watched_addresses=watched_final,
            trace_utimes=trace_utimes,
        )

    def retry_failed_alerts(
        self,
        *,
        max_attempts: int = 3,
        retry_cooldown_seconds: int = 30,
    ) -> int:
        """Outbox retry pass for findings whose previous delivery failed older than cooldown."""
        retried_ok = 0
        for sink in self.sinks:
            pending_payloads = self.store.list_retryable_findings(
                sink.name,
                min_severity=self.config.min_severity,
                max_attempts=max_attempts,
                retry_cooldown_seconds=retry_cooldown_seconds,
            )
            for payload in pending_payloads:
                scored = _scored_from_payload(payload)
                if scored is None:
                    continue
                if scored.explanation is None:
                    scored = replace(scored, explanation=self._safe_explain(scored))
                    # Persist explanation before emitting so moderator approval publishes identical text
                    self.store.update_finding_payload(scored)
                try:
                    receipt = sink.emit(scored)
                except Exception as exc:
                    err_text = f"{sink.name}: {type(exc).__name__}: {exc}"
                    logger.warning("Alert retry failed for %s on %s: %s", scored.finding.fingerprint, sink.name, err_text)
                    self.store.record_alert(
                        scored.finding.fingerprint, sink.name, status="failed", error=err_text
                    )
                else:
                    ext_id = receipt.external_id if isinstance(receipt, DeliveryReceipt) else None
                    mod_st = receipt.moderation_status if isinstance(receipt, DeliveryReceipt) else None
                    self.store.record_alert(
                        scored.finding.fingerprint,
                        sink.name,
                        status="sent",
                        external_id=ext_id,
                        moderation_status=mod_st,
                    )
                    retried_ok += 1
        return retried_ok

    def inspect_contract(self, address: str) -> dict[str, Any]:
        """Inspect a single TON address against `/accountStates` and verified registries (uncached)."""
        canonical = normalize(address)
        self._account_cache.invalidate([canonical])
        self._jetton_master_cache.pop(canonical, None)
        raw_map, book = self.client.account_states([canonical], include_boc=True)
        raw_state = raw_map.get(canonical)
        snap = parse_account_snapshot(raw_state, address_book=book) if raw_state else None
        code_entry = self.registry.lookup_code(snap.code_hash) if snap else None
        market_role = self.registry.lookup_marketplace_role(canonical)
        token_entry = self.registry.tokens_by_address.get(canonical)
        attacker_entry = self.registry.lookup_attacker(canonical)
        watched_actor = self.store.get_watched_actor(canonical)
        bounceable = snap.status == "active" if snap is not None else False

        decoded_storage: dict[str, Any] | None = None
        security_findings: list[dict[str, Any]] = []
        if snap is not None and (
            snap.data_boc
            or snap.status == "active"
            or any(i in snap.interfaces for i in ("jetton_master", "nft_sale"))
        ):
            watched = self.store.list_watched_addresses()

            # Use a fresh uncached loader so live inspect_contract never reads stale TTL cache entries
            def _fresh_accounts(addresses: Sequence[str]) -> dict[str, AccountSnapshot]:
                r_map, r_book = self.client.account_states(addresses, include_boc=True)
                out_map: dict[str, AccountSnapshot] = {}
                for norm_a, item_a in r_map.items():
                    s_a = parse_account_snapshot(item_a, address_book=r_book)
                    if s_a is not None:
                        out_map[norm_a] = s_a
                return out_map

            ctx = ScanContext(
                registry=self.registry,
                store=self.store,
                emulator=self.emulator,
                account_loader=_fresh_accounts,
                nft_loader=self.client.nft_items,
                jetton_master_loader=self.client.jetton_masters,
                get_method_loader=self.client.run_get_method,
                watched_addresses=watched,
            )
            if (
                code_entry is not None
                and code_entry.contract_type == "fixprice_sale"
                and code_entry.version in SALE_VERSIONS
                and snap.data_boc
            ):
                sd = decode_sale(snap.data_boc, code_entry.version)
                if sd is not None:
                    decoded_storage = {
                        "kind": "fixprice_sale",
                        "version": sd.version,
                        "initialized": sd.initialized,
                        "active": not sd.complete and snap.status == "active",
                        "state_raw": sd.state_raw,
                        "price_nano": sd.nano,
                        "price_ton": format_ton(sd.nano),
                        "jettons": dict(sd.jettons),
                        "jettons_truncated": sd.jettons_truncated,
                        "fee_percent": str(sd.fee_percent) if sd.fee_percent is not None else None,
                        "royalty_percent": (
                            str(sd.royalty_percent) if sd.royalty_percent is not None else None
                        ),
                        "nft": sd.nft,
                        "seller": sd.owner,
                        "marketplace": sd.marketplace,
                        "fee_wallet": sd.fee_wallet,
                        "royalty_address": sd.royalty_address,
                    }
                    raw_findings = audit_sale_contract(canonical, snap, ctx)
                    for rf in raw_findings:
                        scored = self.scorer.score(rf, watched_addresses=watched)
                        scored = replace(
                            scored,
                            impact=classify_initial_impact(
                                scored,
                                stored_impact=self.store.get_impact_for_finding(rf.fingerprint),
                            ),
                        )
                        scored = replace(scored, explanation=self._fallback_explainer.explain(scored))
                        security_findings.append(scored.to_dict())
            elif code_entry is not None and code_entry.contract_type == "telemint" and snap.data_boc:
                td = decode_telemint(snap.data_boc)
                if td is not None:
                    decoded_storage = {
                        "kind": "telemint",
                        "initialized": td.initialized,
                        "collection": td.collection,
                        "owner": td.owner,
                        "has_auction": td.has_auction,
                        "is_buy_now": td.is_buy_now,
                        "min_bid_nano": td.min_bid_nano,
                        "last_bid_nano": td.last_bid_nano,
                        "last_bidder": td.last_bidder,
                        "end_time": td.end_time,
                        "royalty_address": td.royalty_address,
                    }
            else:
                jm_boc = decode_jetton_master(snap.data_boc) if snap.data_boc else None
                is_jetton_master = (
                    "jetton_master" in snap.interfaces
                    or token_entry is not None
                    or (jm_boc is not None and jm_boc.content_kind is not None)
                )
                is_non_sale_contract = is_jetton_master or any(
                    tag in str(i).lower()
                    for i in snap.interfaces
                    for tag in ("wallet_", "tg_wallet", "jetton_", "nft_item", "nft_collection", "teleitem")
                )
                gm_sale = None
                if snap.status == "active" and code_entry is None and not is_non_sale_contract:
                    try:
                        gm_sale = parse_get_sale_data_stack(
                            ctx.run_get_method(canonical, "get_sale_data")
                        )
                    except ToncenterError:
                        gm_sale = None
                if gm_sale is not None:
                    decoded_storage = {
                        "kind": "fixprice_sale",
                        "version": gm_sale.version,
                        "initialized": gm_sale.initialized,
                        "active": not gm_sale.complete and snap.status == "active",
                        "price_nano": gm_sale.nano,
                        "price_ton": format_ton(gm_sale.nano),
                        "fee_percent": (
                            str(gm_sale.fee_percent) if gm_sale.fee_percent is not None else None
                        ),
                        "royalty_percent": (
                            str(gm_sale.royalty_percent)
                            if gm_sale.royalty_percent is not None
                            else None
                        ),
                        "nft": gm_sale.nft,
                        "seller": gm_sale.owner,
                        "marketplace": gm_sale.marketplace,
                        "fee_wallet": gm_sale.fee_wallet,
                        "royalty_address": gm_sale.royalty_address,
                    }
                    raw_findings = audit_sale_contract(
                        canonical,
                        snap,
                        ctx,
                        preparsed_sale=gm_sale,
                        allow_get_method_fallback=True,
                    )
                    for rf in raw_findings:
                        scored = self.scorer.score(rf, watched_addresses=watched)
                        scored = replace(
                            scored,
                            impact=classify_initial_impact(
                                scored,
                                stored_impact=self.store.get_impact_for_finding(rf.fingerprint),
                            ),
                        )
                        scored = replace(scored, explanation=self._fallback_explainer.explain(scored))
                        security_findings.append(scored.to_dict())
                elif is_jetton_master:
                    jm_info = None
                    try:
                        jm_info = self.client.jetton_masters([canonical]).get(canonical)
                    except ToncenterError:
                        jm_info = None
                    if jm_boc is not None or jm_info is not None:
                        decoded_storage = {
                            "kind": "jetton_master",
                            "layout": jm_boc.layout if jm_boc else "indexed",
                            "total_supply": (
                                str(jm_boc.total_supply)
                                if jm_boc
                                else str((jm_info or {}).get("total_supply") or "")
                            ),
                            "admin_address": (
                                (jm_info or {}).get("admin_address")
                                or (jm_boc.admin_address if jm_boc else None)
                            ),
                            "jetton_wallet_code_hash": (
                                (jm_info or {}).get("jetton_wallet_code_hash")
                                or (jm_boc.jetton_wallet_code_hash if jm_boc else None)
                            ),
                            "symbol": (
                                ((jm_info or {}).get("metadata_token_info") or {}).get("symbol")
                                or ((jm_info or {}).get("jetton_content") or {}).get("symbol")
                                or (jm_boc.symbol if jm_boc else None)
                            ),
                            "name": (
                                ((jm_info or {}).get("metadata_token_info") or {}).get("name")
                                or ((jm_info or {}).get("jetton_content") or {}).get("name")
                                or (jm_boc.name if jm_boc else None)
                            ),
                            "is_verified_wallet_code": self.registry.is_verified_jetton_wallet_code(
                                (jm_info or {}).get("jetton_wallet_code_hash")
                                or (jm_boc.jetton_wallet_code_hash if jm_boc else None)
                            ),
                        }
                        raw_findings = audit_jetton_master(
                            canonical,
                            master_info=jm_info,
                            snap=snap,
                            ctx=ctx,
                            preparsed_boc=jm_boc,
                        )
                        for rf in raw_findings:
                            scored = self.scorer.score(rf, watched_addresses=watched)
                            scored = replace(
                                scored,
                                impact=classify_initial_impact(
                                    scored,
                                    stored_impact=self.store.get_impact_for_finding(rf.fingerprint),
                                ),
                            )
                            scored = replace(
                                scored, explanation=self._fallback_explainer.explain(scored)
                            )
                            security_findings.append(scored.to_dict())

        tracked_trap_rows = self.store.get_active_traps_for_addresses([canonical])

        return {
            "address": canonical,
            "user_friendly": to_friendly(canonical, bounceable=bounceable),
            "status": snap.status if snap else "unknown",
            "balance_nano": snap.balance_nano if snap else 0,
            "balance_ton": format_ton(snap.balance_nano) if snap else "0",
            "code_hash": snap.code_hash if snap else None,
            "has_data_boc": bool(snap and snap.data_boc),
            "interfaces": list(snap.interfaces) if snap else [],
            "domain": snap.domain if snap else None,
            "known_contract_code": (
                {
                    "type": code_entry.contract_type,
                    "family": code_entry.family,
                    "name": code_entry.name,
                    "version": code_entry.version,
                    "confirmed": code_entry.confirmed,
                }
                if code_entry
                else None
            ),
            "decoded_storage": decoded_storage,
            "security_findings": security_findings,
            "tracked_traps": tracked_trap_rows,
            "verified_marketplace_role": (
                {"marketplace": market_role[0], "role": market_role[1]} if market_role else None
            ),
            "verified_token": (
                {"symbol": token_entry.symbol, "name": token_entry.name, "decimals": token_entry.decimals}
                if token_entry
                else None
            ),
            "known_attacker_cluster": (
                {
                    "cluster_id": attacker_entry.cluster_id,
                    "role": attacker_entry.role,
                    "notes": attacker_entry.notes,
                }
                if attacker_entry
                else (
                    {
                        "cluster_id": watched_actor["cluster_id"],
                        "role": watched_actor["role"],
                        "notes": watched_actor["notes"],
                    }
                    if watched_actor
                    else None
                )
            ),
            "note": "Registry match identifies verified code/roles only; never a blanket safety guarantee.",
        }

    def watch_once(
        self,
        *,
        start_seqno: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> list[BlockScanReport]:
        """Advance masterchain cursor up to `head - confirmation_lag` (capped per tick)."""
        self.retry_failed_alerts()

        head_seqno, head_root_hash, head_utime = parse_masterchain_head(self.client.masterchain_info())
        safe_head = max(1, head_seqno - self.config.confirmation_lag)
        cursor = self.store.get_cursor()

        if start_seqno is not None and cursor is None:
            if start_seqno < 1:
                raise ValueError("start_seqno must be >= 1")
            first_seqno = start_seqno
        elif cursor is not None:
            first_seqno = cursor.last_mc_seqno + 1
        else:
            first_seqno = safe_head

        if first_seqno > safe_head:
            return []

        end_seqno = min(safe_head, first_seqno + self.config.max_blocks_per_tick - 1)
        reports: list[BlockScanReport] = []
        for seqno in range(first_seqno, end_seqno + 1):
            if stop_event is not None and stop_event.is_set():
                break
            is_live_head = seqno == head_seqno
            # Immutable finalized blocks exceeding pagination ceiling will never shrink, so
            # advance cursor after logging an explicit error instead of deadlocking live watch.
            report = self.scan_block(
                seqno,
                root_hash=head_root_hash if is_live_head else None,
                gen_utime=head_utime if is_live_head else None,
                update_cursor=True,
                allow_truncated_cursor_advance=True,
            )
            if report.truncated:
                logger.error(
                    "Finalized block %s exceeded trace pagination ceiling (%s traces scanned); "
                    "cursor advanced to prevent livelock",
                    seqno,
                    report.traces_scanned,
                )
            reports.append(report)
            if not report.cursor_advanced:
                break
        return reports

    def watch_forever(
        self,
        *,
        start_seqno: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Continuously monitor new masterchain blocks until SIGINT, SIGTERM, or `stop_event`."""
        if start_seqno is not None and start_seqno < 1:
            raise ValueError("start_seqno must be >= 1")
        event = stop_event or threading.Event()
        is_main = threading.current_thread() is threading.main_thread()
        prev_int = prev_term = None

        if is_main:
            def _handle_stop(_signum: int, _frame: object) -> None:
                # Async-signal-safe: only set the Event, never log or write I/O here.
                event.set()

            prev_int = signal.signal(signal.SIGINT, _handle_stop)
            prev_term = signal.signal(signal.SIGTERM, _handle_stop)

        prev_client_stop = self.client.set_stop_event(event)
        try:
            first_tick = True
            while not event.is_set():
                try:
                    reports = self.watch_once(
                        start_seqno=start_seqno if first_tick else None,
                        stop_event=event,
                    )
                    first_tick = False
                except (ToncenterError, ValueError) as exc:
                    logger.warning("Transient read/parse error (cursor preserved, will retry): %s", exc)
                    reports = []
                if event.is_set():
                    break
                # Always pause when no cursor progress was made to prevent zero-sleep livelocks.
                if not reports or not any(r.cursor_advanced for r in reports):
                    if stop_event is None and self._sleep is not time.sleep:
                        self._sleep(self.config.poll_interval_seconds)
                    else:
                        event.wait(self.config.poll_interval_seconds)
        finally:
            self.client.set_stop_event(prev_client_stop)
            if is_main and prev_int is not None and prev_term is not None:
                signal.signal(signal.SIGINT, prev_int)
                signal.signal(signal.SIGTERM, prev_term)
            if event.is_set():
                logger.info("Scanner watch loop stopped cleanly.")

    def _safe_explain(self, scored: ScoredFinding) -> str:
        """Run configured explainer, falling back deterministically on any error."""
        try:
            text = self.explainer.explain(scored)
            if isinstance(text, str) and text.strip():
                return text
        except Exception:
            logger.exception(
                "Explainer %s failed for %s; falling back to deterministic explainer",
                getattr(self.explainer, "name", "unknown"),
                scored.finding.fingerprint,
            )
        return self._fallback_explainer.explain(scored)

    def _finalize_findings(
        self,
        *,
        mc_seqno: int | None,
        traces_scanned: int,
        raw_findings: Sequence[Finding],
        detector_errors: Sequence[DetectorErrorRecord],
        truncated: bool,
        watched_addresses: set[str],
        trace_utimes: dict[str, int | None] | None = None,
        fallback_utime: int | None = None,
    ) -> BlockScanReport:
        scored_list: list[ScoredFinding] = []
        new_count = 0
        alerts_emitted = 0
        sink_errors: list[str] = []

        for finding in raw_findings:
            scored = self.scorer.score(finding, watched_addresses=watched_addresses)
            stored_impact = self.store.get_impact_for_finding(finding.fingerprint)
            scored = replace(
                scored,
                impact=classify_initial_impact(scored, stored_impact=stored_impact),
            )
            is_new = self.store.save_finding(scored)
            if is_new:
                new_count += 1

            det_utime = (
                trace_utimes.get(finding.trace_id)
                if (trace_utimes and finding.trace_id)
                else fallback_utime
            )
            if det_utime is None:
                det_utime = fallback_utime
            register_traps_for_finding(
                scored,
                store=self.store,
                registry=self.registry,
                detected_utime=det_utime,
            )

            meets_min = scored.severity.meets(self.config.min_severity)
            unsent_sinks = (
                [s for s in self.sinks if not self.store.was_alert_sent(finding.fingerprint, s.name)]
                if meets_min
                else []
            )

            # Always persist freshly generated explanations BEFORE emitting to sinks so
            # human-in-the-loop moderators approve and publish the exact same text.
            if unsent_sinks:
                explanation = self._safe_explain(scored)
                scored = replace(scored, explanation=explanation)
                self.store.update_finding_payload(scored)
            elif is_new:
                explanation = self._fallback_explainer.explain(scored)
                scored = replace(scored, explanation=explanation)
                self.store.update_finding_payload(scored)

            scored_list.append(scored)

            for sink in unsent_sinks:
                try:
                    receipt = sink.emit(scored)
                except Exception as exc:
                    err_text = f"{sink.name}: {type(exc).__name__}: {exc}"
                    logger.exception("Alert sink %s failed for %s", sink.name, finding.fingerprint)
                    self.store.record_alert(
                        finding.fingerprint, sink.name, status="failed", error=err_text
                    )
                    sink_errors.append(err_text)
                else:
                    ext_id = receipt.external_id if isinstance(receipt, DeliveryReceipt) else None
                    mod_st = receipt.moderation_status if isinstance(receipt, DeliveryReceipt) else None
                    self.store.record_alert(
                        finding.fingerprint,
                        sink.name,
                        status="sent",
                        external_id=ext_id,
                        moderation_status=mod_st,
                    )
                    alerts_emitted += 1

        return BlockScanReport(
            mc_seqno=mc_seqno,
            traces_scanned=traces_scanned,
            findings=tuple(scored_list),
            new_findings=new_count,
            alerts_emitted=alerts_emitted,
            truncated=truncated,
            detector_errors=tuple(detector_errors),
            sink_errors=tuple(sink_errors),
        )


def _scored_from_payload(payload: dict[str, Any]) -> ScoredFinding | None:
    """Reconstruct a ScoredFinding from a persisted SQLite payload for outbox retries."""
    try:
        finding = Finding(
            detector_id=str(payload["detector_id"]),
            detector_kind=DetectorKind(str(payload["detector_kind"])),
            rule_code=str(payload["rule_code"]),
            title=str(payload["title"]),
            summary=str(payload["summary"]),
            confidence=float(payload["confidence"]),
            mc_seqno=payload.get("mc_seqno"),
            trace_id=payload.get("trace_id"),
            tx_hashes=tuple(payload.get("tx_hashes") or ()),
            affected_addresses=tuple(
                a["raw"] if isinstance(a, dict) else str(a)
                for a in (payload.get("affected_addresses") or ())
            ),
            attacker_addresses=tuple(
                a["raw"] if isinstance(a, dict) else str(a)
                for a in (payload.get("attacker_addresses") or ())
            ),
            victim_addresses=tuple(
                a["raw"] if isinstance(a, dict) else str(a)
                for a in (payload.get("victim_addresses") or ())
            ),
            loss_nano=int(payload.get("loss_nano") or 0),
            evidence=dict(payload.get("evidence") or {}),
            untrusted_text=dict(payload.get("untrusted_text") or {}),
            fingerprint=str(payload["fingerprint"]),
        )
        raw_impact = payload.get("impact")
        impact: ImpactSummary | None = None
        if isinstance(raw_impact, dict) and raw_impact.get("status"):
            try:
                impact = ImpactSummary(
                    status=ImpactStatus(str(raw_impact["status"])),
                    victims_count=int(raw_impact.get("victims_count") or 0),
                    confirmed_loss_nano=int(raw_impact.get("confirmed_loss_nano") or 0),
                    lead_time_seconds=(
                        int(raw_impact["lead_time_seconds"])
                        if isinstance(raw_impact.get("lead_time_seconds"), int)
                        and not isinstance(raw_impact.get("lead_time_seconds"), bool)
                        else None
                    ),
                    first_hit_trace_id=(
                        str(raw_impact["first_hit_trace_id"])
                        if raw_impact.get("first_hit_trace_id")
                        else None
                    ),
                )
            except (TypeError, ValueError):
                impact = None
        return ScoredFinding(
            finding=finding,
            score=int(payload["score"]),
            severity=Severity(str(payload["severity"])),
            score_breakdown={
                str(k): int(v) for k, v in (payload.get("score_breakdown") or {}).items()
            },
            explanation=payload.get("explanation"),
            impact=impact,
        )
    except (KeyError, TypeError, ValueError):
        return None


def _extract_trace_utimes(
    traces: Sequence[TraceRecord],
    *,
    fallback_utime: int | None = None,
) -> dict[str, int | None]:
    out: dict[str, int | None] = {}
    for tr in traces:
        times = [tx.now for tx in tr.transactions.values() if tx.now > 0]
        out[tr.trace_id] = max(times) if times else fallback_utime
    return out
