"""Behavioral anomaly detector: dynamic attacker cluster taint graph (`taint_cluster_activity`).

Tracks outbound contract deployments and fresh-wallet seed funding originating from verified
or previously tainted attacker addresses (`watched_actors`) with strict anti-explosion controls:
- Hard hop-depth ceiling (`MAX_TAINT_HOP_DEPTH = 2`: seed=0 -> hop 1 -> hop 2, never beyond);
- Minimum funding threshold (`>= 0.2 TON`) defeating dust taint-poisoning attacks;
- Fresh-target requirement (`uninit`/`nonexist` or `balance_before <= 0.5 TON`) for funding
  propagation so active merchant or exchange wallets are NEVER added to `watched_actors`;
- Verified infrastructure + dynamic block-level non-dust hub exclusion (`>= 8` distinct
  non-dust inbound senders >= 0.05 TON in the same block, NEVER suppressing `tx.is_deploy`);
- Strictly verified Jetton-wallet `0x178d4519` auto-deploy exclusion (rejects spoofed
  `0x178d4519` payloads sent to EOAs or non-Jetton contracts);
- Persists every graph edge cleanly to `actor_edges` for full provenance auditing.
"""

from __future__ import annotations

import logging
from typing import Any

from trapwatch_ton.decoders.jetton_data import decode_jetton_wallet
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.models import BlockBatch, DetectorKind, Finding, TraceRecord, TransactionRecord
from trapwatch_ton.ton.client import ToncenterError
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

logger = logging.getLogger(__name__)

MAX_TAINT_HOP_DEPTH = 2
MIN_FUNDING_TAINT_NANO = 200_000_000  # 0.2 TON
FRESH_ACCOUNT_MAX_BALANCE_NANO = 500_000_000  # 0.5 TON
MIN_LARGE_OUTFLOW_ALERT_NANO = 5 * NANO_PER_TON  # 5 TON (alert-only, never auto-taints!)
MIN_HUB_INBOUND_NANO = 50_000_000  # 0.05 TON (defeats dust-tx dynamic hub evasion!)
HIGH_FANOUT_HUB_THRESHOLD = 8

OP_JETTON_INTERNAL_TRANSFER = "0x178d4519"


class TaintClusterDetector(BaseDetector):
    """Block-level dynamic taint graph tracking attacker deployments and fresh-wallet funding."""

    detector_id = "anom_taint_cluster"
    kind = DetectorKind.ANOMALY
    block_level = True
    description = (
        "Tracks outbound contract deployments, fresh-wallet funding, and large outflows from "
        "known attacker clusters with hop-depth caps and exchange/hub anti-explosion guards"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        dummy_block = BlockBatch(mc_seqno=trace.mc_seqno or 0, traces=(trace,))
        return self.analyze_block(dummy_block, ctx)

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        watched = _load_watched_map(ctx)
        if not watched:
            return []

        # Pass 1: count distinct NON-DUST inbound senders per destination to detect dynamic CEX hubs
        inbound_senders: dict[str, set[str]] = {}
        for trace in block.traces:
            if not trace.is_complete:
                continue
            for tx in trace.ordered_transactions():
                if (
                    tx.aborted
                    or tx.compute_failed
                    or tx.in_msg is None
                    or tx.in_msg.bounced
                    or not tx.in_msg.source
                    or tx.in_msg.source == tx.account
                    or tx.in_msg.value_nano < MIN_HUB_INBOUND_NANO
                ):
                    continue
                inbound_senders.setdefault(tx.account, set()).add(tx.in_msg.source)

        dynamic_hubs = {
            addr for addr, senders in inbound_senders.items() if len(senders) >= HIGH_FANOUT_HUB_THRESHOLD
        }

        # Pass 2: walk traces in order, detecting & propagating strictly guarded edges
        findings: list[Finding] = []
        for trace in block.traces:
            if not trace.is_complete:
                continue
            try:
                findings.extend(_analyze_trace_taint(trace, ctx, watched, dynamic_hubs))
            except ToncenterError:
                raise
            except Exception as exc:
                logger.exception(
                    "anom_taint_cluster failed on trace %s (block %s)",
                    trace.trace_id,
                    block.mc_seqno,
                )
                ctx.report_error(
                    self.detector_id,
                    f"trace:{trace.trace_id}",
                    f"{type(exc).__name__}: {exc}",
                )
        return findings


def _load_watched_map(ctx: ScanContext) -> dict[str, dict[str, Any]]:
    watched: dict[str, dict[str, Any]] = {}
    if ctx.store is not None:
        watched.update(ctx.store.list_watched_actors())
    for addr, actor in ctx.registry.attackers_by_address.items():
        watched.setdefault(
            addr,
            {
                "address": addr,
                "role": actor.role,
                "cluster_id": actor.cluster_id,
                "source": "registry",
                "notes": actor.notes,
                "hop_depth": 0,
                "confidence": 1.0,
                "parent_address": None,
            },
        )
    return watched


def _is_genuine_jetton_internal_transfer(
    tx: TransactionRecord,
    trace: TraceRecord,
    ctx: ScanContext,
) -> bool:
    """Confirm `0x178d4519` actually targets a Jetton wallet (blocks spoofed opcode evasion)."""
    if tx.in_msg is None or tx.in_msg.opcode != OP_JETTON_INTERNAL_TRANSFER:
        return False
    dst_ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
    if any("jetton_wallet" in str(i).lower() for i in dst_ifaces):
        return True
    if ctx.registry.is_verified_jetton_wallet_code(tx.code_hash_after):
        return True
    if tx.data_boc_after and decode_jetton_wallet(tx.data_boc_after) is not None:
        return True
    if tx.in_msg.source:
        src_ifaces = (trace.address_book.get(tx.in_msg.source) or {}).get("interfaces") or ()
        if any(
            str(i).lower() in ("jetton_wallet", "jetton_master")
            or "jetton_wallet" in str(i).lower()
            for i in src_ifaces
        ):
            return True
    return False


def _analyze_trace_taint(
    trace: TraceRecord,
    ctx: ScanContext,
    watched: dict[str, dict[str, Any]],
    dynamic_hubs: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    seen_edges: set[tuple[str, str, str]] = set()

    for tx in trace.ordered_transactions():
        if tx.aborted or tx.compute_failed or tx.action_failed or tx.in_msg is None:
            continue
        msg = tx.in_msg
        if msg.bounced or not msg.source or msg.source == tx.account:
            continue

        src = msg.source
        dst = tx.account
        src_actor = watched.get(src)
        if src_actor is None:
            continue

        src_hop = int(src_actor.get("hop_depth") or 0)
        cluster_id = str(src_actor.get("cluster_id") or "unknown")

        dst_ifaces = (trace.address_book.get(dst) or {}).get("interfaces") or ()
        if ctx.registry.is_safe_infrastructure(dst, interfaces=dst_ifaces):
            continue

        # Never let dynamic hubs suppress genuine contract deployments (`tx.is_deploy`)
        if dst in dynamic_hubs and not tx.is_deploy:
            continue

        # Exclude ONLY verified/confirmed Jetton wallet auto-deploys (`0x178d4519`)
        if _is_genuine_jetton_internal_transfer(tx, trace, ctx):
            continue

        existing_dst = watched.get(dst)
        new_hop = src_hop + 1
        if existing_dst is not None and int(existing_dst.get("hop_depth") or 0) <= new_hop:
            continue

        edge_type: str | None = None
        propagate = False
        confidence = 0.70

        if tx.is_deploy and src_hop < MAX_TAINT_HOP_DEPTH:
            edge_type = "contract_deploy"
            propagate = True
            confidence = 0.85 if new_hop == 1 else 0.70
        elif (
            msg.value_nano >= MIN_FUNDING_TAINT_NANO
            and src_hop < MAX_TAINT_HOP_DEPTH
            and _is_fresh_target(tx, msg.value_nano)
        ):
            edge_type = "gas_funding"
            propagate = True
            confidence = 0.80 if new_hop == 1 else 0.65
        elif src_hop == 0 and msg.value_nano >= MIN_LARGE_OUTFLOW_ALERT_NANO and existing_dst is None:
            edge_type = "cluster_outflow"
            propagate = False
            confidence = 0.70

        if edge_type is None:
            continue

        dedup_key = (src, dst, edge_type)
        if dedup_key in seen_edges:
            continue
        seen_edges.add(dedup_key)

        if ctx.store is not None:
            ctx.store.record_actor_edge(
                src,
                dst,
                edge_type=edge_type,
                cluster_id=cluster_id,
                value_nano=msg.value_nano,
                trace_id=trace.trace_id,
                mc_seqno=trace.mc_seqno,
                confidence=confidence,
            )

        if propagate:
            new_role = "tainted_contract" if edge_type == "contract_deploy" else "tainted_wallet"
            notes = f"Auto-tainted via {edge_type} (hop={new_hop}) from {src}"
            if ctx.store is not None:
                ctx.store.upsert_watched_actor(
                    dst,
                    role=new_role,
                    cluster_id=cluster_id,
                    source="taint_cluster",
                    notes=notes,
                    hop_depth=new_hop,
                    confidence=confidence,
                    parent_address=src,
                    last_seen_mc_seqno=trace.mc_seqno,
                )
            if existing_dst is None or new_hop < int(existing_dst.get("hop_depth") or 0):
                watched[dst] = {
                    "address": dst,
                    "role": new_role,
                    "cluster_id": cluster_id,
                    "source": "taint_cluster",
                    "notes": notes,
                    "hop_depth": new_hop,
                    "confidence": confidence,
                    "parent_address": src,
                }

        action_label = {
            "contract_deploy": "deployed a new contract",
            "gas_funding": f"funded a fresh wallet with {format_ton(msg.value_nano)} TON",
            "cluster_outflow": f"transferred {format_ton(msg.value_nano)} TON to an active address",
        }[edge_type]

        findings.append(
            Finding(
                detector_id="anom_taint_cluster",
                detector_kind=DetectorKind.ANOMALY,
                rule_code="taint_cluster_activity",
                title=(
                    f"Cluster '{cluster_id}' activity: {edge_type} "
                    f"(hop {src_hop} -> {new_hop if propagate else 'alert-only'})"
                ),
                summary=(
                    f"Watched actor in cluster '{cluster_id}' (hop={src_hop}) {action_label}."
                ),
                confidence=confidence,
                mc_seqno=trace.mc_seqno,
                trace_id=trace.trace_id,
                tx_hashes=(tx.tx_hash,),
                affected_addresses=(dst,),
                attacker_addresses=(src, dst) if propagate else (src,),
                victim_addresses=(),
                loss_nano=0,
                evidence={
                    "cluster_id": cluster_id,
                    "edge_type": edge_type,
                    "parent_actor": src,
                    "parent_hop_depth": src_hop,
                    "target_address": dst,
                    "target_hop_depth": new_hop if propagate else None,
                    "propagated": propagate,
                    "value_nano": msg.value_nano,
                    "target_orig_status": tx.orig_status,
                    "target_end_status": tx.end_status,
                },
            )
        )

    return findings


def _is_fresh_target(tx: Any, value_nano: int) -> bool:
    """True when the recipient is uninitialized/nonexistent or near-empty before receiving funds."""
    if tx.orig_status in ("uninit", "nonexist"):
        return True
    bal_before = tx.balance_before_nano
    if bal_before is not None and bal_before <= FRESH_ACCOUNT_MAX_BALANCE_NANO:
        return value_nano >= bal_before
    return False
