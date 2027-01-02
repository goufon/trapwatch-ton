"""Deterministic Exploit Impact & Confirmed-Victim Tracker (`PRE_EXPLOIT` -> `CONFIRMED_VICTIM`).

Responsibilities:
- Classify every finding deterministically as `PRE_EXPLOIT`, `ATTEMPTED`, or `CONFIRMED_VICTIM`
  (never allowing an LLM to invent victim counts or losses).
- Register detected trap contracts and attacker addresses in SQLite `tracked_traps` (never
  tracking verified infrastructure, verified tokens, verified marketplace contracts, or victim
  Jetton wallets / Jetton master burn-notification receivers).
- Seed initial confirmed victim hits for immediate-victim rules so subsequent victims roll up
  additively without losing Victim #1 or double-counting on block replay.
- Monitor subsequent masterchain blocks (O(1) batched SQLite address lookup, zero extra RPC)
  for real victims sending non-dust native TON, verified non-dust Jettons, or NFTs into tracked
  traps, deduplicating physical hits by `(trap_address, victim_address, trace_id, asset_kind,
  asset_id)` so multiple findings referencing the same address NEVER inflate hit counts or losses.
"""

from __future__ import annotations

from typing import Any

from trapwatch_ton.decoders.boc_utils import parse_tep74_transfer_body
from trapwatch_ton.decoders.jetton_data import decode_jetton_wallet
from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    sum_ton_returned_in_subtree,
)
from trapwatch_ton.models import (
    BlockBatch,
    DetectorKind,
    Finding,
    ImpactStatus,
    ImpactSummary,
    ScoredFinding,
    TraceRecord,
    make_fingerprint,
)
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.units import format_ton

MIN_VICTIM_HIT_TON_NANO = 100_000_000  # 0.1 TON (strictly excludes dust/probes)
OP_JETTON_TRANSFER = "0x0f8a7ea5"

_IMMEDIATE_VICTIM_RULES = frozenset(
    {
        "nft_honeypot_hit",
        "drainer_sweep",
        "multi_asset_drain",
        "value_loss_on_failure",
        "confirmed_victim_hit",
    }
)

_PRE_EXPLOIT_RULES = frozenset(
    {
        "phantom_nft_listing",
        "fake_marketplace_storage",
        "invalid_workchain_storage",
        "hidden_auction_lock",
        "address_poisoning",
        "comment_phishing",
        "fake_token_impersonation",
        "taint_cluster_activity",
    }
)


def format_lead_time(seconds: int | None, *, language: str = "en") -> str | None:
    """Format strictly positive scanner lead time (`detected X before first victim`)."""
    if seconds is None or seconds <= 0:
        return None
    if seconds < 60:
        return f"{seconds} сек" if language == "ru" else f"{seconds}s"
    if seconds < 3600:
        mins = seconds // 60
        rem = seconds % 60
        if language == "ru":
            return f"{mins} мин {rem} сек" if rem else f"{mins} мин"
        return f"{mins}m {rem}s" if rem else f"{mins}m"
    hours = seconds // 3600
    mins = (seconds % 3600) // 60
    if language == "ru":
        return f"{hours} ч {mins} мин" if mins else f"{hours} ч"
    return f"{hours}h {mins}m" if mins else f"{hours}h"


def classify_initial_impact(
    scored: ScoredFinding,
    *,
    stored_impact: dict[str, Any] | None = None,
) -> ImpactSummary:
    """Compute deterministic `ImpactSummary` for a finding (merging persisted trap hits if any)."""
    f = scored.finding
    rule = f.rule_code

    if rule == "confirmed_victim_hit":
        ev = f.evidence
        raw_lead = ev.get("lead_time_seconds")
        lead = (
            int(raw_lead)
            if isinstance(raw_lead, int) and not isinstance(raw_lead, bool) and raw_lead > 0
            else None
        )
        return ImpactSummary(
            status=ImpactStatus.CONFIRMED_VICTIM,
            victims_count=max(1, int(ev.get("victims_count") or 1)),
            confirmed_loss_nano=max(f.loss_nano, int(ev.get("confirmed_loss_nano") or 0)),
            lead_time_seconds=lead,
            first_hit_trace_id=(
                str(ev["first_hit_trace_id"]) if ev.get("first_hit_trace_id") else f.trace_id
            ),
        )

    if stored_impact is not None and int(stored_impact.get("victims_count") or 0) > 0:
        raw_lead = stored_impact.get("lead_time_seconds")
        lead = (
            int(raw_lead)
            if isinstance(raw_lead, int) and not isinstance(raw_lead, bool) and raw_lead > 0
            else None
        )
        return ImpactSummary(
            status=ImpactStatus.CONFIRMED_VICTIM,
            victims_count=int(stored_impact["victims_count"]),
            confirmed_loss_nano=max(f.loss_nano, int(stored_impact.get("confirmed_loss_nano") or 0)),
            lead_time_seconds=lead,
            first_hit_trace_id=stored_impact.get("first_hit_trace_id"),
        )

    if rule == "suspicious_jetton_wallet":
        reason = str(f.evidence.get("reason") or "")
        if reason in ("silent_blackhole_transfer", "hidden_ton_siphon"):
            victims = max(1, len(set(f.victim_addresses)))
            return ImpactSummary(
                status=ImpactStatus.CONFIRMED_VICTIM,
                victims_count=victims,
                confirmed_loss_nano=f.loss_nano,
                first_hit_trace_id=f.trace_id,
            )
        if reason == "custom_transfer_lock":
            return ImpactSummary(
                status=ImpactStatus.ATTEMPTED,
                victims_count=0,
                confirmed_loss_nano=0,
            )
        return ImpactSummary(status=ImpactStatus.PRE_EXPLOIT)

    if rule == "unknown_contract_value_trap":
        victims = max(len(set(f.victim_addresses)), int(f.evidence.get("victim_count") or 0))
        if victims > 0 or f.loss_nano > 0:
            return ImpactSummary(
                status=ImpactStatus.CONFIRMED_VICTIM,
                victims_count=max(1, victims),
                confirmed_loss_nano=f.loss_nano,
                first_hit_trace_id=f.trace_id,
            )
        return ImpactSummary(status=ImpactStatus.PRE_EXPLOIT)

    if rule in _IMMEDIATE_VICTIM_RULES:
        if f.loss_nano > 0 or f.victim_addresses:
            return ImpactSummary(
                status=ImpactStatus.CONFIRMED_VICTIM,
                victims_count=max(1, len(set(f.victim_addresses))),
                confirmed_loss_nano=f.loss_nano,
                first_hit_trace_id=f.trace_id,
            )
        return ImpactSummary(status=ImpactStatus.ATTEMPTED)

    if rule in _PRE_EXPLOIT_RULES:
        return ImpactSummary(status=ImpactStatus.PRE_EXPLOIT)

    if f.loss_nano > 0 and f.victim_addresses:
        return ImpactSummary(
            status=ImpactStatus.CONFIRMED_VICTIM,
            victims_count=len(set(f.victim_addresses)),
            confirmed_loss_nano=f.loss_nano,
            first_hit_trace_id=f.trace_id,
        )
    return ImpactSummary(status=ImpactStatus.PRE_EXPLOIT)


def _is_trackable_trap_address(address: str | None, registry: VerifiedRegistry) -> str | None:
    """Return canonical address only if it is safe to register as a tracked trap."""
    norm = safe_normalize(address)
    if not norm:
        return None
    if registry.is_safe_infrastructure(norm):
        return None
    if norm in registry.tokens_by_address:
        return None
    if registry.lookup_marketplace_role(norm) is not None:
        return None
    return norm


def _extract_traps_from_finding(
    scored: ScoredFinding,
    registry: VerifiedRegistry,
) -> list[tuple[str, str, str | None, tuple[str, ...]]]:
    """Return list of `(trap_address, trap_kind, expected_victim, excluded_actors)` to track."""
    f = scored.finding
    rule = f.rule_code
    ev = f.evidence

    if rule == "confirmed_victim_hit":
        return []

    base_excluded = list(f.attacker_addresses)
    for k in ("seller", "marketplace", "fee_wallet", "deployer", "parent_address"):
        if isinstance(ev.get(k), str):
            base_excluded.append(ev[k])

    traps: list[tuple[str, str, str | None, tuple[str, ...]]] = []

    if rule in (
        "phantom_nft_listing",
        "fake_marketplace_storage",
        "invalid_workchain_storage",
        "hidden_auction_lock",
        "nft_honeypot_hit",
    ):
        cand = ev.get("contract") or ev.get("sale_contract") or (
            f.affected_addresses[0] if f.affected_addresses else None
        )
        addr = _is_trackable_trap_address(cand if isinstance(cand, str) else None, registry)
        if addr:
            traps.append((addr, "nft_sale_honeypot", None, tuple(base_excluded)))

    elif rule == "address_poisoning":
        expected_victim = f.victim_addresses[0] if f.victim_addresses else None
        for att in f.attacker_addresses:
            addr = _is_trackable_trap_address(att, registry)
            if addr:
                traps.append((addr, "address_poisoning", expected_victim, tuple(base_excluded)))

    elif rule == "comment_phishing":
        for att in f.attacker_addresses:
            addr = _is_trackable_trap_address(att, registry)
            if addr:
                traps.append((addr, "comment_phishing", None, tuple(base_excluded)))

    elif rule == "suspicious_jetton_wallet":
        # Track ONLY third-party siphon recipients (never the victim's own jetton_wallet or
        # jetton_master burn-notification gas receiver).
        siphoned = ev.get("siphoned_to")
        if isinstance(siphoned, list):
            rec_addrs = [item.get("address") for item in siphoned if isinstance(item, dict)]
        elif isinstance(siphoned, dict):
            rec_addrs = list(siphoned.keys())
        else:
            rec_addrs = []
        for rec_addr in rec_addrs:
            addr = _is_trackable_trap_address(
                rec_addr if isinstance(rec_addr, str) else None, registry
            )
            if addr:
                traps.append((addr, "malicious_jetton_siphon", None, tuple(base_excluded)))

    elif rule in ("drainer_sweep", "multi_asset_drain"):
        for att in f.attacker_addresses:
            addr = _is_trackable_trap_address(att, registry)
            if addr:
                traps.append((addr, "drainer_collector", None, tuple(base_excluded)))

    elif rule == "unknown_contract_value_trap":
        cand = ev.get("contract") or (f.affected_addresses[0] if f.affected_addresses else None)
        addr = _is_trackable_trap_address(cand if isinstance(cand, str) else None, registry)
        if addr:
            traps.append((addr, "unknown_contract_trap", None, tuple(base_excluded)))

    elif rule == "taint_cluster_activity" and ev.get("edge_type") == "contract_deploy":
        cand = f.affected_addresses[0] if f.affected_addresses else None
        addr = _is_trackable_trap_address(cand, registry)
        if addr:
            traps.append((addr, "taint_contract", None, tuple(base_excluded)))

    return traps


def register_traps_for_finding(
    scored: ScoredFinding,
    *,
    store: SQLiteStore,
    registry: VerifiedRegistry,
    detected_utime: int | None = None,
) -> int:
    """Register trackable trap addresses and seed initial confirmed hits for immediate-victim findings."""
    f = scored.finding
    traps = _extract_traps_from_finding(scored, registry)
    registered = 0
    for trap_addr, trap_kind, expected_victim, excluded in traps:
        ok = store.register_tracked_trap(
            trap_address=trap_addr,
            finding_fingerprint=f.fingerprint,
            trap_kind=trap_kind,
            detector_id=f.detector_id,
            rule_code=f.rule_code,
            expected_victim=expected_victim,
            excluded_actors=excluded,
            detected_mc_seqno=f.mc_seqno,
            detected_utime=detected_utime,
        )
        if ok:
            registered += 1

    # Seed initial confirmed victim(s) for immediate-victim findings so Victim #1 is preserved
    # when Victim #2+ hits later and so replaying the detection block never double-counts them.
    if (
        traps
        and scored.impact is not None
        and scored.impact.status == ImpactStatus.CONFIRMED_VICTIM
        and f.rule_code != "confirmed_victim_hit"
        and f.victim_addresses
    ):
        primary_trap_addr = traps[0][0]
        victim_losses = _extract_initial_victim_losses(f)
        for v_addr, v_loss, v_trace_id, v_tx_hash in victim_losses:
            store.record_victim_hit(
                finding_fingerprint=f.fingerprint,
                trap_address=primary_trap_addr,
                victim_address=v_addr,
                trace_id=v_trace_id,
                tx_hash=v_tx_hash,
                mc_seqno=f.mc_seqno,
                hit_utime=detected_utime,
                asset_kind="native_ton" if v_loss > 0 else "asset",
                asset_id="TON" if v_loss > 0 else f.rule_code,
                loss_nano=v_loss,
                evidence={"seeded_from_initial_finding": True},
                is_initial_finding_hit=True,
            )
    return registered


def _extract_initial_victim_losses(f: Finding) -> list[tuple[str, int, str, str]]:
    """Return `(victim_address, loss_nano, trace_id, tx_hash)` entries for initial seeding."""
    ev_losses = f.evidence.get("victim_losses_nano")
    ev_traces = f.evidence.get("victim_trace_ids")
    default_trace = f.trace_id or f"finding:{f.fingerprint[:16]}"
    default_tx = f.tx_hashes[0] if f.tx_hashes else default_trace
    out: list[tuple[str, int, str, str]] = []
    unique_victims = list(dict.fromkeys(f.victim_addresses))
    for idx, v_addr in enumerate(unique_victims):
        if isinstance(ev_losses, dict) and v_addr in ev_losses:
            loss = max(0, int(ev_losses[v_addr]))
        else:
            # Attribute finding.loss_nano cleanly once (to first victim when exact split unknown)
            loss = f.loss_nano if idx == 0 else 0
        tr_id = (
            str(ev_traces[v_addr])
            if isinstance(ev_traces, dict) and ev_traces.get(v_addr)
            else default_trace
        )
        out.append((v_addr, loss, tr_id, default_tx))
    return out


def detect_victim_hits_in_batch(
    batch: BlockBatch,
    *,
    store: SQLiteStore,
    registry: VerifiedRegistry,
) -> list[Finding]:
    """Check all complete traces in `batch` for real victims sending funds to tracked traps.

    Zero network RPC calls: relies on one batched SQLite lookup against `tracked_traps`.
    Deduplicates physical hits per `(trap_address, victim, trace_id, asset_kind, asset_id)` so
    multiple findings sharing a trap address never inflate victim counts, losses, or alerts.
    """
    complete_traces = [tr for tr in batch.traces if tr.is_complete and tr.transactions]
    if not complete_traces:
        return []

    touched: set[str] = set()
    for tr in complete_traces:
        touched.update(tr.touched_addresses())
    if not touched:
        return []

    traps = store.get_active_traps_for_addresses(sorted(touched))
    if not traps:
        return []

    traps_by_addr: dict[str, list[dict[str, Any]]] = {}
    for trap in traps:
        traps_by_addr.setdefault(str(trap["trap_address"]), []).append(trap)

    watched_cache: dict[str, bool] = {}
    finding_cache: dict[str, dict[str, Any] | None] = {}

    def _get_orig_finding(fp: str) -> dict[str, Any] | None:
        if fp not in finding_cache:
            finding_cache[fp] = store.get_finding(fp)
        return finding_cache[fp]

    escalations: list[Finding] = []

    for trace in complete_traces:
        trace_touched = trace.touched_addresses()
        matched_addrs = trace_touched & traps_by_addr.keys()
        if not matched_addrs:
            continue

        children_map = build_children_map(trace)
        trace_utime = _trace_utime(trace)

        for trap_addr in sorted(matched_addrs):
            addr_traps = traps_by_addr[trap_addr]

            # Union all excluded actors across traps for this address; collect listed NFTs if any
            combined_excluded: set[str] = {trap_addr}
            orig_trace_ids: set[str] = set()
            expected_nfts: set[str] = set()
            for trp in addr_traps:
                combined_excluded.update(trp.get("excluded_actors", ()))
                orig = _get_orig_finding(str(trp["finding_fingerprint"]))
                if orig is not None:
                    if orig.get("trace_id"):
                        orig_trace_ids.add(str(orig["trace_id"]))
                    ev = orig.get("evidence") or {}
                    nft_norm = safe_normalize(ev.get("nft"))
                    if nft_norm:
                        expected_nfts.add(nft_norm)
                    if isinstance(ev.get("victim_trace_ids"), dict):
                        orig_trace_ids.update(str(v) for v in ev["victim_trace_ids"].values() if v)

            # Never re-count an original detection trace as a post-detection victim hit
            if trace.trace_id in orig_trace_ids:
                continue

            def _is_excluded_sender(
                sender: str,
                *,
                _trace: TraceRecord = trace,
                _excl: set[str] = combined_excluded,
            ) -> bool:
                if sender in _excl:
                    return True
                ifaces = (_trace.address_book.get(sender) or {}).get("interfaces") or ()
                if registry.is_safe_infrastructure(sender, interfaces=ifaces):
                    return True
                if registry.lookup_attacker(sender) is not None:
                    return True
                if sender not in watched_cache:
                    watched_cache[sender] = store.is_watched_actor(sender)
                return watched_cache[sender]

            hits = _extract_hits_against_trap(
                trace=trace,
                trap_addr=trap_addr,
                expected_nfts=expected_nfts,
                children_map=children_map,
                registry=registry,
                is_excluded=_is_excluded_sender,
            )

            for hit in hits:
                victim = str(hit["victim"])
                # Select the single canonical trap to attribute this physical hit to:
                # 1. Exact `expected_victim == victim` match (e.g. address_poisoning)
                # 2. Otherwise the earliest general trap (`expected_victim is None`)
                canonical_trap = _select_canonical_trap(addr_traps, victim=victim)
                if canonical_trap is None:
                    continue

                recorded = store.record_victim_hit(
                    finding_fingerprint=str(canonical_trap["finding_fingerprint"]),
                    trap_address=trap_addr,
                    victim_address=victim,
                    trace_id=trace.trace_id,
                    tx_hash=hit["tx_hash"],
                    mc_seqno=trace.mc_seqno,
                    hit_utime=trace_utime,
                    asset_kind=hit["asset_kind"],
                    asset_id=hit["asset_id"],
                    loss_nano=hit["loss_nano"],
                    evidence=hit["evidence"],
                )
                if recorded is None:
                    continue

                for updated_fp in recorded.get("updated_fingerprints") or [
                    str(canonical_trap["finding_fingerprint"])
                ]:
                    _sync_original_finding_impact(store, updated_fp)
                    finding_cache.pop(updated_fp, None)

                escalations.append(
                    _build_escalation_finding(
                        trap=canonical_trap,
                        hit=hit,
                        recorded=recorded,
                        trace=trace,
                    )
                )

    return escalations


def _select_canonical_trap(
    addr_traps: list[dict[str, Any]],
    *,
    victim: str,
) -> dict[str, Any] | None:
    """Pick the single best trap row for `(trap_address, victim)` without inflating across siblings."""
    exact_matches = [t for t in addr_traps if t.get("expected_victim") == victim]
    if exact_matches:
        return exact_matches[0]
    general = [t for t in addr_traps if t.get("expected_victim") is None]
    if general:
        return general[0]
    # All traps for this address are victim-scoped (e.g. address_poisoning for other targets):
    # still attribute to earliest trap if an unlisted victim also fell for the vanity address.
    return addr_traps[0] if addr_traps else None


def _extract_hits_against_trap(
    *,
    trace: TraceRecord,
    trap_addr: str,
    expected_nfts: set[str],
    children_map: dict[str, list[str]],
    registry: VerifiedRegistry,
    is_excluded: Any,
) -> list[dict[str, Any]]:
    """Extract confirmed victim value transfers into `trap_addr` inside one trace."""
    hits: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    # 1. Native TON sent into `trap_addr` without bounce/refund or legitimate asset return
    for tx in trace.ordered_transactions():
        if tx.account != trap_addr or tx.in_msg is None or not tx.in_msg.source:
            continue
        if tx.in_msg.bounced or tx.in_msg.value_nano < MIN_VICTIM_HIT_TON_NANO:
            continue
        sender = tx.in_msg.source
        if is_excluded(sender):
            continue
        subtree = collect_subtree(trace, tx.tx_hash, children_map=children_map)
        returned_ton = sum_ton_returned_in_subtree(subtree, sender)
        net_loss = max(0, tx.in_msg.value_nano - returned_ton)
        if net_loss < MIN_VICTIM_HIT_TON_NANO:
            continue
        # Suppress only if sender received the EXPECTED NFT or a verified non-dust Jetton back
        if _sender_received_legit_asset_back(
            trace, sender, registry=registry, expected_nfts=expected_nfts
        ):
            continue
        key = (sender, "native_ton", "TON")
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hits.append(
            {
                "victim": sender,
                "tx_hash": tx.tx_hash,
                "asset_kind": "native_ton",
                "asset_id": "TON",
                "loss_nano": net_loss,
                "evidence": {
                    "inbound_nano": tx.in_msg.value_nano,
                    "returned_nano": returned_ton,
                    "net_loss_nano": net_loss,
                    "exit_code": tx.compute_exit_code,
                    "aborted": tx.aborted,
                },
            }
        )

    # 2. Verified non-dust Jetton transfers & NFT transfers routed to `trap_addr`
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "jetton_transfer":
            sender = safe_normalize(d.get("sender"))
            receiver = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount_raw = _safe_int(d.get("amount")) or 0
            if receiver != trap_addr or not sender or amount_raw <= 0 or is_excluded(sender):
                continue
            # Require verified trusted token above dust threshold so 1-unit promo spam never FPs!
            token = registry.tokens_by_address.get(master) if master else None
            if token is None or amount_raw < token.min_non_dust_raw:
                continue
            assert master is not None
            key = (sender, "jetton", master)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            hits.append(
                {
                    "victim": sender,
                    "tx_hash": trace.transactions_order[0] if trace.transactions_order else trace.trace_id,
                    "asset_kind": "jetton",
                    "asset_id": master,
                    "loss_nano": 0,
                    "evidence": {
                        "jetton_master": master,
                        "token_symbol": token.symbol,
                        "amount_raw": amount_raw,
                    },
                }
            )
        elif act.action_type == "nft_transfer":
            old_owner = safe_normalize(d.get("old_owner") or d.get("sender"))
            new_owner = safe_normalize(d.get("new_owner") or d.get("recipient"))
            nft_addr = safe_normalize(d.get("nft_item") or d.get("nft"))
            if new_owner != trap_addr or not old_owner or not nft_addr or is_excluded(old_owner):
                continue
            key = (old_owner, "nft", nft_addr)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            hits.append(
                {
                    "victim": old_owner,
                    "tx_hash": trace.transactions_order[0] if trace.transactions_order else trace.trace_id,
                    "asset_kind": "nft",
                    "asset_id": nft_addr,
                    "loss_nano": 0,
                    "evidence": {"nft_item": nft_addr},
                }
            )

    # 3. Fallback raw TEP-74 `0x0f8a7ea5` transfer targeting `trap_addr` (verified token only!)
    for tx in trace.ordered_transactions():
        if tx.aborted or tx.compute_failed or tx.action_failed:
            continue
        if tx.in_msg is None or tx.in_msg.opcode != OP_JETTON_TRANSFER or not tx.in_msg.source:
            continue
        sender = tx.in_msg.source
        if is_excluded(sender):
            continue
        amount_raw, dst_owner, _resp = parse_tep74_transfer_body(tx.in_msg.body_boc)
        if dst_owner != trap_addr or not amount_raw or amount_raw <= 0:
            continue
        jw_boc = decode_jetton_wallet(tx.data_boc_after) if tx.data_boc_after else None
        master = safe_normalize(jw_boc.jetton_master) if jw_boc else None
        token = registry.tokens_by_address.get(master) if master else None
        if token is None or amount_raw < token.min_non_dust_raw:
            continue
        assert master is not None
        key = (sender, "jetton", master)
        if key not in seen_keys:
            seen_keys.add(key)
            hits.append(
                {
                    "victim": sender,
                    "tx_hash": tx.tx_hash,
                    "asset_kind": "jetton",
                    "asset_id": master,
                    "loss_nano": 0,
                    "evidence": {
                        "jetton_wallet": tx.account,
                        "jetton_master": master,
                        "token_symbol": token.symbol,
                        "amount_raw": amount_raw,
                    },
                }
            )

    return hits


def _sender_received_legit_asset_back(
    trace: TraceRecord,
    sender: str,
    *,
    registry: VerifiedRegistry,
    expected_nfts: set[str],
) -> bool:
    """True only if `sender` received the expected NFT (for sale traps) or a verified non-dust Jetton.

    Prevents spam-NFT evasion where a honeypot steals 100 TON and sends back a worthless $0 NFT.
    """
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "nft_transfer" and expected_nfts:
            nft_addr = safe_normalize(d.get("nft_item") or d.get("nft"))
            if (
                nft_addr in expected_nfts
                and safe_normalize(d.get("new_owner") or d.get("recipient")) == sender
            ):
                return True
        elif act.action_type == "jetton_transfer":
            receiver = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount = _safe_int(d.get("amount")) or 0
            if receiver == sender and master in registry.tokens_by_address:
                if amount >= registry.tokens_by_address[master].min_non_dust_raw:
                    return True
    return False


def _sync_original_finding_impact(store: SQLiteStore, fingerprint: str) -> None:
    """Update the persisted JSON of the original finding with rolled-up victim impact."""
    orig = store.get_finding(fingerprint)
    impact_row = store.get_impact_for_finding(fingerprint)
    if orig is None or impact_row is None:
        return
    victims_count = int(impact_row["victims_count"])
    if victims_count <= 0:
        return
    confirmed_loss = max(int(orig.get("loss_nano") or 0), int(impact_row["confirmed_loss_nano"]))
    orig["impact"] = ImpactSummary(
        status=ImpactStatus.CONFIRMED_VICTIM,
        victims_count=victims_count,
        confirmed_loss_nano=confirmed_loss,
        lead_time_seconds=impact_row.get("lead_time_seconds"),
        first_hit_trace_id=impact_row.get("first_hit_trace_id"),
    ).to_dict()
    orig.pop("first_seen_at", None)
    orig.pop("status", None)
    store.update_finding_payload_json(fingerprint, orig)


def _build_escalation_finding(
    *,
    trap: dict[str, Any],
    hit: dict[str, Any],
    recorded: dict[str, Any],
    trace: TraceRecord,
) -> Finding:
    trap_addr = str(trap["trap_address"])
    trap_kind = str(trap["trap_kind"])
    orig_fp = str(trap["finding_fingerprint"])
    orig_rule = str(trap["rule_code"])
    victims_count = int(recorded["victims_count"])
    confirmed_loss_nano = int(recorded["confirmed_loss_nano"])
    lead_time = recorded.get("lead_time_seconds")
    lead_str = format_lead_time(lead_time, language="en")

    loss_part = (
        f", confirmed loss {format_ton(confirmed_loss_nano)} TON"
        if confirmed_loss_nano > 0
        else f", asset={hit['asset_kind']}"
    )
    lead_part = f" (detected {lead_str} before first victim)" if lead_str else ""
    trap_friendly = to_friendly(
        trap_addr,
        bounceable=(
            trap_kind
            in ("nft_sale_honeypot", "unknown_contract_trap", "taint_contract", "malicious_jetton_siphon")
        ),
    )

    # Distinct fingerprint per (trap_addr, victim, asset_kind, asset_id) so multi-asset hits
    # by the same victim in one trace are never silently dropped in save_finding.
    fp = make_fingerprint(
        detector_id="impact_tracker",
        rule_code="confirmed_victim_hit",
        trace_id=trace.trace_id,
        mc_seqno=trace.mc_seqno,
        entities=(trap_addr, hit["victim"], f"asset:{hit['asset_kind']}:{hit['asset_id']}"),
    )

    return Finding(
        detector_id="impact_tracker",
        detector_kind=DetectorKind.ANOMALY,
        rule_code="confirmed_victim_hit",
        title=(
            f"CONFIRMED VICTIM HIT on {trap_kind}: {victims_count} victim(s){loss_part}"
        ),
        summary=(
            f"Real victim fell for previously flagged {orig_rule} trap {trap_friendly}: "
            f"{victims_count} distinct victim(s){loss_part}{lead_part}."
        ),
        confidence=0.95,
        mc_seqno=trace.mc_seqno,
        trace_id=trace.trace_id,
        tx_hashes=(hit["tx_hash"],),
        affected_addresses=(trap_addr,),
        attacker_addresses=(trap_addr,),
        victim_addresses=(hit["victim"],),
        loss_nano=int(hit["loss_nano"]),
        evidence={
            "original_finding_fingerprint": orig_fp,
            "original_rule_code": orig_rule,
            "trap_address": trap_addr,
            "trap_kind": trap_kind,
            "asset_kind": hit["asset_kind"],
            "asset_id": hit["asset_id"],
            "victims_count": victims_count,
            "confirmed_loss_nano": confirmed_loss_nano,
            "lead_time_seconds": lead_time,
            "first_hit_trace_id": recorded.get("first_hit_trace_id"),
            "is_first_hit": bool(recorded.get("is_first_hit")),
            **hit["evidence"],
        },
        fingerprint=fp,
    )


def _trace_utime(trace: TraceRecord) -> int | None:
    times = [tx.now for tx in trace.transactions.values() if tx.now > 0]
    return max(times) if times else None


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
