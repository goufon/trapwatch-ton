"""Pure offline parser translating Toncenter v3 JSON responses into immutable models.

No network calls happen here. Every address is normalized to canonical lowercase raw form
('<wc>:<64 hex>'), while raw un-normalized message endpoints are also retained so Stage 2
detectors can spot invalid-workchain targets.
"""

from __future__ import annotations

from typing import Any

from trapwatch_ton.models import (
    AccountSnapshot,
    ActionRecord,
    BlockBatch,
    MessageRecord,
    TraceRecord,
    TransactionRecord,
)
from trapwatch_ton.ton.address import safe_normalize


def parse_masterchain_head(payload: dict[str, Any]) -> tuple[int, str | None, int | None]:
    """Extract (seqno, root_hash, gen_utime) from `/api/v3/masterchainInfo`."""
    if not isinstance(payload, dict):
        raise ValueError("masterchainInfo payload must be a dict")
    last = payload.get("last")
    if not isinstance(last, dict) or last.get("seqno") is None:
        raise ValueError("masterchainInfo payload is missing 'last.seqno'")
    seqno = _to_int(last.get("seqno"))
    if seqno is None or seqno < 1:
        raise ValueError("masterchainInfo 'last.seqno' is not a positive integer")
    root_hash = _opt_str(last.get("root_hash"))
    gen_utime = _to_int(last.get("gen_utime"))
    return seqno, root_hash, gen_utime


def parse_account_snapshot(
    raw_account: dict[str, Any],
    address_book: dict[str, dict[str, Any]] | None = None,
) -> AccountSnapshot | None:
    """Convert a Toncenter `/accountStates` entry into an AccountSnapshot."""
    if not isinstance(raw_account, dict):
        return None
    addr_raw = raw_account.get("address")
    canonical = safe_normalize(addr_raw)
    if canonical is None:
        return None
    book_entry = _lookup_book(address_book, addr_raw, canonical)

    interfaces_list: list[str] = []
    for source_list in (
        raw_account.get("interfaces"),
        book_entry.get("interfaces") if isinstance(book_entry, dict) else None,
    ):
        if isinstance(source_list, list):
            for iface in source_list:
                s = str(iface).strip()
                if s and s not in interfaces_list:
                    interfaces_list.append(s)

    domain = _opt_str(book_entry.get("domain")) if isinstance(book_entry, dict) else None
    return AccountSnapshot(
        address=canonical,
        status=_opt_str(raw_account.get("status") or raw_account.get("account_status")),
        balance_nano=_to_int(raw_account.get("balance")) or 0,
        code_hash=_opt_str(raw_account.get("code_hash")),
        code_boc=_opt_str(raw_account.get("code_boc")),
        data_hash=_opt_str(raw_account.get("data_hash")),
        data_boc=_opt_str(raw_account.get("data_boc")),
        last_lt=_to_int(raw_account.get("last_transaction_lt")),
        interfaces=tuple(interfaces_list),
        domain=domain,
    )


def parse_message(raw_msg: dict[str, Any] | None) -> MessageRecord | None:
    """Parse a Toncenter v3 in_msg or out_msg dict (preserving BoC, fees, and raw endpoints)."""
    if not isinstance(raw_msg, dict):
        return None
    opcode = _normalize_opcode(raw_msg.get("opcode"))
    comment_raw = _extract_comment(raw_msg)
    content = raw_msg.get("message_content")
    body_boc = _opt_str(content.get("body")) if isinstance(content, dict) else None
    init_state = raw_msg.get("init_state")
    init_state_boc = _opt_str(init_state.get("body")) if isinstance(init_state, dict) else None

    src_raw = _opt_str(raw_msg.get("source"))
    dst_raw = _opt_str(raw_msg.get("destination"))
    return MessageRecord(
        msg_hash=_opt_str(raw_msg.get("hash")),
        source=safe_normalize(src_raw),
        destination=safe_normalize(dst_raw),
        value_nano=_to_int(raw_msg.get("value")) or 0,
        opcode=opcode,
        bounced=bool(raw_msg.get("bounced")),
        bounce=bool(raw_msg.get("bounce")),
        comment_raw=comment_raw,
        created_lt=_to_int(raw_msg.get("created_lt")),
        source_raw=src_raw,
        destination_raw=dst_raw,
        fwd_fee_nano=_to_int(raw_msg.get("fwd_fee")) or 0,
        ihr_fee_nano=_to_int(raw_msg.get("ihr_fee")) or 0,
        body_boc=body_boc,
        init_state_boc=init_state_boc,
    )


def parse_transaction(
    raw_tx: dict[str, Any], *, default_mc_seqno: int | None = None
) -> TransactionRecord | None:
    """Parse a Toncenter v3 transaction dict inside a trace."""
    if not isinstance(raw_tx, dict):
        return None
    tx_hash = _opt_str(raw_tx.get("hash"))
    account = safe_normalize(raw_tx.get("account"))
    if not tx_hash or not account:
        return None

    desc = raw_tx.get("description") if isinstance(raw_tx.get("description"), dict) else {}
    compute_ph = desc.get("compute_ph") if isinstance(desc.get("compute_ph"), dict) else {}
    action_ph = desc.get("action") if isinstance(desc.get("action"), dict) else {}

    compute_skipped = (
        bool(compute_ph.get("skipped"))
        or compute_ph.get("type") == "skipped"
        or compute_ph.get("type_") == "skipped"
    )
    compute_exit_code = None
    if not compute_skipped and "exit_code" in compute_ph:
        compute_exit_code = _to_int(compute_ph.get("exit_code"))

    action_result_code = _to_int(action_ph.get("result_code"))
    action_success = (
        bool(action_ph["success"]) if isinstance(action_ph.get("success"), bool) else None
    )
    action_valid = bool(action_ph["valid"]) if isinstance(action_ph.get("valid"), bool) else None
    action_no_funds = bool(action_ph.get("no_funds"))
    action_skipped = _to_int(action_ph.get("skipped_actions")) or 0

    out_msgs_raw = raw_tx.get("out_msgs") or []
    out_msgs = tuple(
        m for m in (parse_message(item) for item in out_msgs_raw) if m is not None
    )

    state_before = (
        raw_tx.get("account_state_before")
        if isinstance(raw_tx.get("account_state_before"), dict)
        else {}
    )
    state_after = (
        raw_tx.get("account_state_after")
        if isinstance(raw_tx.get("account_state_after"), dict)
        else {}
    )

    orig_status = _opt_str(raw_tx.get("orig_status") or state_before.get("account_status"))
    end_status = _opt_str(raw_tx.get("end_status") or state_after.get("account_status"))
    code_hash_after = _opt_str(state_after.get("code_hash"))
    data_boc_after = _opt_str(state_after.get("data_boc"))
    balance_before = _to_int(state_before.get("balance"))
    balance_after = _to_int(state_after.get("balance"))

    mc_seqno = _to_int(raw_tx.get("mc_block_seqno"))
    if mc_seqno is None:
        mc_seqno = default_mc_seqno

    return TransactionRecord(
        tx_hash=tx_hash,
        account=account,
        lt=_to_int(raw_tx.get("lt")) or 0,
        now=_to_int(raw_tx.get("now")) or 0,
        mc_seqno=mc_seqno,
        orig_status=orig_status,
        end_status=end_status,
        aborted=bool(desc.get("aborted")),
        compute_skipped=compute_skipped,
        compute_exit_code=compute_exit_code,
        action_result_code=action_result_code,
        action_success=action_success,
        action_valid=action_valid,
        action_no_funds=action_no_funds,
        action_skipped_actions=action_skipped,
        total_fees_nano=_to_int(raw_tx.get("total_fees")) or 0,
        balance_before_nano=balance_before,
        balance_after_nano=balance_after,
        in_msg=parse_message(raw_tx.get("in_msg")),
        out_msgs=out_msgs,
        code_hash_after=code_hash_after,
        data_boc_after=data_boc_after,
    )


def parse_action(
    raw_action: dict[str, Any], *, default_trace_id: str | None = None
) -> ActionRecord | None:
    """Parse a Toncenter v3 semantic action entry."""
    if not isinstance(raw_action, dict):
        return None
    action_type = _opt_str(raw_action.get("type"))
    if not action_type:
        return None
    details = raw_action.get("details")
    return ActionRecord(
        action_id=_opt_str(raw_action.get("action_id")),
        action_type=action_type,
        success=bool(raw_action.get("success", True)),
        trace_id=_opt_str(raw_action.get("trace_id")) or default_trace_id,
        details=dict(details) if isinstance(details, dict) else {},
    )


def parse_trace(
    raw_trace: dict[str, Any],
    *,
    address_book: dict[str, dict[str, Any]] | None = None,
    default_mc_seqno: int | None = None,
) -> TraceRecord | None:
    """Parse a Toncenter `/api/v3/traces` entry into a TraceRecord."""
    if not isinstance(raw_trace, dict):
        return None
    trace_id = _opt_str(raw_trace.get("trace_id"))
    if not trace_id:
        return None

    trace_info = (
        dict(raw_trace["trace_info"]) if isinstance(raw_trace.get("trace_info"), dict) else {}
    )
    trace_state = _opt_str(trace_info.get("trace_state"))
    pending = _to_int(trace_info.get("pending_messages")) or 0

    # Strictly conjunctive completeness check: any truncation, pending message, or non-complete state -> False
    is_complete = True
    if raw_trace.get("is_incomplete") is True:
        is_complete = False
    if pending > 0:
        is_complete = False
    if trace_state is not None and trace_state not in ("complete", "completed"):
        is_complete = False

    mc_seqno = _to_int(raw_trace.get("mc_seqno_end")) or _to_int(raw_trace.get("mc_seqno_start"))
    if mc_seqno is None:
        mc_seqno = default_mc_seqno

    raw_txs = raw_trace.get("transactions")
    tx_map: dict[str, TransactionRecord] = {}
    inferred_order: list[str] = []
    if isinstance(raw_txs, dict):
        for key_hash, item in raw_txs.items():
            if not isinstance(item, dict):
                continue
            item_with_hash = item if item.get("hash") else {**item, "hash": key_hash}
            tx = parse_transaction(item_with_hash, default_mc_seqno=mc_seqno)
            if tx is not None:
                tx_map[tx.tx_hash] = tx
                inferred_order.append(tx.tx_hash)
    elif isinstance(raw_txs, list):
        for item in raw_txs:
            tx = parse_transaction(item, default_mc_seqno=mc_seqno)
            if tx is not None:
                tx_map[tx.tx_hash] = tx
                inferred_order.append(tx.tx_hash)

    raw_order = raw_trace.get("transactions_order")
    if isinstance(raw_order, list) and raw_order:
        seen_order: set[str] = set()
        dedup_order: list[str] = []
        for h in raw_order:
            hs = str(h)
            if hs in tx_map and hs not in seen_order:
                dedup_order.append(hs)
                seen_order.add(hs)
        order = tuple(dedup_order)
    else:
        order = tuple(sorted(set(inferred_order), key=lambda h: (tx_map[h].lt, h)))

    raw_actions = raw_trace.get("actions") or []
    actions = tuple(
        a
        for a in (parse_action(item, default_trace_id=trace_id) for item in raw_actions)
        if a is not None
    )

    parent_map = _extract_parent_map(raw_trace.get("trace"))
    normalized_book = _normalize_address_book(address_book)
    return TraceRecord(
        trace_id=trace_id,
        mc_seqno=mc_seqno,
        is_complete=is_complete,
        transactions_order=order,
        transactions=tx_map,
        actions=actions,
        address_book=normalized_book,
        trace_info=trace_info,
        parent_map=parent_map,
    )


def parse_block_batch(
    mc_seqno: int,
    raw_traces: list[dict[str, Any]],
    *,
    root_hash: str | None = None,
    gen_utime: int | None = None,
    address_book: dict[str, dict[str, Any]] | None = None,
    truncated: bool = False,
) -> BlockBatch:
    """Parse all traces belonging to a masterchain block into a BlockBatch."""
    traces = tuple(
        t
        for t in (
            parse_trace(raw, address_book=address_book, default_mc_seqno=mc_seqno)
            for raw in raw_traces
        )
        if t is not None
    )
    return BlockBatch(
        mc_seqno=mc_seqno,
        root_hash=root_hash,
        gen_utime=gen_utime,
        traces=traces,
        truncated=truncated,
    )


def _extract_parent_map(tree_node: object) -> dict[str, str | None]:
    """Flatten Toncenter's recursive `trace` tree into child_tx_hash -> parent_tx_hash."""
    parents: dict[str, str | None] = {}
    if not isinstance(tree_node, dict):
        return parents
    stack: list[tuple[dict[str, Any], str | None]] = [(tree_node, None)]
    while stack:
        node, parent_hash = stack.pop()
        tx_hash = _opt_str(node.get("tx_hash"))
        if tx_hash:
            parents[tx_hash] = parent_hash
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    stack.append((child, tx_hash or parent_hash))
    return parents


def _extract_comment(raw_msg: dict[str, Any]) -> str | None:
    content = raw_msg.get("message_content")
    if not isinstance(content, dict):
        return None
    decoded = content.get("decoded")
    if not isinstance(decoded, dict):
        return None
    if decoded.get("type") == "text_comment" and isinstance(decoded.get("comment"), str):
        return decoded["comment"]
    return None


def _normalize_opcode(value: object) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"0x{value & 0xFFFFFFFF:08x}"
    text = str(value).strip().lower()
    if not text:
        return None
    if text.startswith(("0x", "-0x", "+0x")):
        try:
            return f"0x{int(text, 16) & 0xFFFFFFFF:08x}"
        except ValueError:
            return text
    try:
        return f"0x{int(text, 10) & 0xFFFFFFFF:08x}"
    except ValueError:
        return text


def _normalize_address_book(
    book: dict[str, dict[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    if not isinstance(book, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in book.items():
        norm = safe_normalize(k)
        if norm and isinstance(v, dict):
            out[norm] = dict(v)
    return out


def _lookup_book(
    book: dict[str, dict[str, Any]] | None,
    raw_key: object,
    canonical: str,
) -> dict[str, Any] | None:
    if not isinstance(book, dict):
        return None
    if isinstance(raw_key, str) and raw_key in book:
        return book[raw_key]
    if canonical in book:
        return book[canonical]
    upper = canonical.split(":", 1)[0] + ":" + canonical.split(":", 1)[1].upper()
    return book.get(upper)


def _to_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _opt_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
