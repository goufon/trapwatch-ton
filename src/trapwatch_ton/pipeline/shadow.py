"""Quiet blind-spot / recall discovery collector (`shadow_candidates`).

Inspects traces NOT flagged by any built-in detector (zero extra RPC calls) and records
unusual / borderline on-chain events into SQLite `shadow_candidates` so operators and
periodic AI audits can systematically discover NEW, previously unseen exploit patterns.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    sum_ton_returned_in_subtree,
)
from trapwatch_ton.models import BlockBatch, TraceRecord
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import to_friendly
from trapwatch_ton.ton.units import format_ton
from trapwatch_ton.ton.untrusted import strip_control_chars

MIN_SHADOW_FAILED_LOSS_NANO = 250_000_000  # 0.25 TON
MIN_SHADOW_DEPLOY_INFLOW_NANO = 2_000_000_000  # 2 TON
MAX_SHADOW_DUST_NANO = 10_000_000  # 0.01 TON
MIN_SHADOW_RARE_EXIT_INBOUND_NANO = 100_000_000  # 0.1 TON

# Common benign TVM/TEP/Fragment exit codes excluded from `unusual_exit_code` noise
_COMMON_BENIGN_EXIT_CODES = frozenset(
    {
        0,
        1,
        11,
        32,
        33,
        34,
        35,
        36,
        37,
        45,
        74,
        75,
        211,  # Fragment / Teleitem auction outbid (refunded)
        333,
        401,
        402,
        403,
        404,
        705,
        706,
        707,
        708,
        709,
        710,
        711,
    }
)

_NFT_ACTION_KEYWORDS = ("nft", "auction", "sale", "teleitem", "dns")
_SHADOW_COMMENT_SIGNAL_RE = re.compile(
    r"(https?://|t\.me/|@[a-z0-9_]{4,}|\.[a-z]{2,8}(?:/|\b)|"
    r"claim|airdrop|reward|bonus|prize|gift|voucher|withdraw|connect|verify|"
    r"получить|подарок|приз|бонус|вывести|подтверд)",
    re.IGNORECASE,
)
_BENIGN_DUST_PREFIXES = ("gas-topup:", "ref#", "order_", "deposit", "market fee")


def _candidate_key(bucket: str, trace_id: str, subject: str | None) -> str:
    raw = json.dumps([bucket, trace_id, subject or ""], separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def collect_shadow_candidates_in_batch(
    batch: BlockBatch,
    *,
    flagged_trace_ids: set[str],
    registry: VerifiedRegistry,
    store: SQLiteStore,
) -> int:
    """Scan unflagged complete traces in `batch` and persist blind-spot candidates to SQLite."""
    inserted = 0
    for trace in batch.traces:
        if not trace.is_complete or not trace.transactions:
            continue
        if trace.trace_id in flagged_trace_ids:
            continue

        candidates = extract_shadow_candidates_for_trace(trace, registry=registry)
        for cand in candidates:
            ok = store.record_shadow_candidate(
                candidate_key=cand["candidate_key"],
                bucket=cand["bucket"],
                mc_seqno=trace.mc_seqno,
                trace_id=trace.trace_id,
                subject_address=cand.get("subject_address"),
                value_nano=int(cand.get("value_nano") or 0),
                novelty_score=int(cand.get("novelty_score") or 50),
                summary=str(cand["summary"]),
                details=cand["details"],
            )
            if ok:
                inserted += 1
    return inserted


def extract_shadow_candidates_for_trace(
    trace: TraceRecord,
    *,
    registry: VerifiedRegistry,
) -> list[dict[str, Any]]:
    """Pure offline extraction of unflagged blind-spot candidates from a single trace."""
    results: list[dict[str, Any]] = []
    children_map: dict[str, list[str]] | None = None

    def _get_cmap() -> dict[str, list[str]]:
        nonlocal children_map
        if children_map is None:
            children_map = build_children_map(trace)
        return children_map

    # 1. Active contract compute/action failure with net unreturned TON >= 0.25 TON
    #    (explicitly ignores `compute_skipped` on `uninit`/`nonexist` user wallets!)
    for tx in trace.ordered_transactions():
        if tx.in_msg is None or not tx.in_msg.source or tx.in_msg.bounced:
            continue
        ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
        if registry.is_safe_infrastructure(tx.account, interfaces=ifaces):
            continue

        failed_active = (
            (tx.aborted or tx.compute_failed or tx.action_failed)
            and not tx.compute_skipped
            and tx.orig_status not in ("uninit", "nonexist")
        )
        if failed_active and tx.in_msg.value_nano >= MIN_SHADOW_FAILED_LOSS_NANO:
            subtree = collect_subtree(trace, tx.tx_hash, children_map=_get_cmap())
            returned = sum_ton_returned_in_subtree(subtree, tx.in_msg.source)
            net_loss = max(0, tx.in_msg.value_nano - returned)
            if net_loss >= MIN_SHADOW_FAILED_LOSS_NANO:
                novelty = 85 if net_loss >= 2_000_000_000 else 70
                results.append(
                    {
                        "candidate_key": _candidate_key("failed_value_loss", trace.trace_id, tx.account),
                        "bucket": "failed_value_loss",
                        "subject_address": tx.account,
                        "value_nano": net_loss,
                        "novelty_score": novelty,
                        "summary": (
                            f"Active contract {to_friendly(tx.account, bounceable=True)} failed "
                            f"(exit={tx.compute_exit_code}) retaining {format_ton(net_loss)} TON"
                        ),
                        "details": {
                            "account": tx.account,
                            "sender": tx.in_msg.source,
                            "opcode": tx.in_msg.opcode,
                            "exit_code": tx.compute_exit_code,
                            "action_result_code": tx.action_result_code,
                            "in_nano": tx.in_msg.value_nano,
                            "net_unreturned_nano": net_loss,
                            "code_hash": tx.code_hash_after,
                            "interfaces": list(ifaces),
                        },
                    }
                )
        elif (
            failed_active
            and tx.in_msg.value_nano >= MIN_SHADOW_RARE_EXIT_INBOUND_NANO
            and tx.compute_exit_code is not None
            and tx.compute_exit_code >= 100
            and tx.compute_exit_code not in _COMMON_BENIGN_EXIT_CODES
            and not any("wallet_" in str(i).lower() for i in ifaces)
            and registry.lookup_code(tx.code_hash_after) is None
        ):
            results.append(
                {
                    "candidate_key": _candidate_key("unusual_exit_code", trace.trace_id, tx.account),
                    "bucket": "unusual_exit_code",
                    "subject_address": tx.account,
                    "value_nano": tx.in_msg.value_nano,
                    "novelty_score": 60,
                    "summary": (
                        f"Unknown contract exited with rare exit={tx.compute_exit_code} "
                        f"on {format_ton(tx.in_msg.value_nano)} TON inbound"
                    ),
                    "details": {
                        "account": tx.account,
                        "sender": tx.in_msg.source,
                        "opcode": tx.in_msg.opcode,
                        "exit_code": tx.compute_exit_code,
                        "in_nano": tx.in_msg.value_nano,
                        "code_hash": tx.code_hash_after,
                        "interfaces": list(ifaces),
                    },
                }
            )

        # 2. Brand-new unknown non-wallet contract deployed with >= 2 TON inbound
        if (
            tx.is_deploy
            and tx.in_msg.value_nano >= MIN_SHADOW_DEPLOY_INFLOW_NANO
            and registry.lookup_code(tx.code_hash_after) is None
            and not any(
                tag in str(i).lower()
                for i in ifaces
                for tag in ("wallet_", "tg_wallet", "jetton_", "nft_")
            )
        ):
            results.append(
                {
                    "candidate_key": _candidate_key("unknown_contract_inflow", trace.trace_id, tx.account),
                    "bucket": "unknown_contract_inflow",
                    "subject_address": tx.account,
                    "value_nano": tx.in_msg.value_nano,
                    "novelty_score": 65 if tx.in_msg.value_nano >= 10_000_000_000 else 55,
                    "summary": (
                        f"New unknown-code contract deployed with "
                        f"{format_ton(tx.in_msg.value_nano)} TON inbound"
                    ),
                    "details": {
                        "account": tx.account,
                        "deployer": tx.in_msg.source,
                        "in_nano": tx.in_msg.value_nano,
                        "code_hash": tx.code_hash_after,
                        "interfaces": list(ifaces),
                    },
                }
            )

        # 3. Unflagged dust transfer with suspicious comment lure
        comment = tx.in_msg.comment_raw
        if (
            0 < tx.in_msg.value_nano <= MAX_SHADOW_DUST_NANO
            and comment
            and len(comment.strip()) >= 8
        ):
            cleaned = strip_control_chars(comment.strip())
            lower = cleaned.lower()
            if (
                not lower.startswith(_BENIGN_DUST_PREFIXES)
                and not cleaned.isdigit()
                and _SHADOW_COMMENT_SIGNAL_RE.search(cleaned)
            ):
                results.append(
                    {
                        "candidate_key": _candidate_key("dust_comment_lure", trace.trace_id, tx.in_msg.source),
                        "bucket": "dust_comment_lure",
                        "subject_address": tx.in_msg.source,
                        "value_nano": tx.in_msg.value_nano,
                        "novelty_score": 55,
                        "summary": (
                            f"Unflagged dust transfer ({format_ton(tx.in_msg.value_nano)} TON) "
                            "carried link/lure comment"
                        ),
                        "details": {
                            "sender": tx.in_msg.source,
                            "recipient": tx.account,
                            "value_nano": tx.in_msg.value_nano,
                            "comment_preview": cleaned[:160],
                        },
                    }
                )

    # 4. Failed NFT/auction/sale/Teleitem actions (excluding routine refunded outbids exit=211)
    for act in trace.actions:
        if act.success or not any(k in act.action_type.lower() for k in _NFT_ACTION_KEYWORDS):
            continue
        if act.action_type == "auction_bid" and _is_routine_refunded_outbid(trace):
            continue
        subject = None
        for key in ("nft_item", "sale", "auction", "contract"):
            if isinstance(act.details.get(key), str):
                subject = act.details[key]
                break
        results.append(
            {
                "candidate_key": _candidate_key("failed_nft_action", trace.trace_id, subject),
                "bucket": "failed_nft_action",
                "subject_address": subject,
                "value_nano": 0,
                "novelty_score": 70,
                "summary": f"Unflagged failed NFT/marketplace action '{act.action_type}'",
                "details": {
                    "action_type": act.action_type,
                    "details_preview": strip_control_chars(str(act.details)[:280]),
                },
            }
        )

    return results


def _is_routine_refunded_outbid(trace: TraceRecord) -> bool:
    """True when a failed `auction_bid` is simply a Teleitem/Fragment `exit=211` outbid with bounce."""
    saw_211 = False
    for tx in trace.ordered_transactions():
        if tx.compute_exit_code == 211 and tx.in_msg is not None and tx.in_msg.source:
            saw_211 = True
            bounced = sum(
                m.value_nano for m in tx.out_msgs if m.bounced and m.destination == tx.in_msg.source
            )
            if bounced * 100 < tx.in_msg.value_nano * 95:
                return False
    return saw_211
