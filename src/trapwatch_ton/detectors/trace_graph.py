"""Shared trace DAG subtree traversal and deduplicated internal TON flow accounting."""

from __future__ import annotations

from trapwatch_ton.models import MessageRecord, TraceRecord, TransactionRecord


def msg_dedup_key(
    msg: MessageRecord,
    *,
    fallback_src: str | None = None,
    fallback_dst: str | None = None,
) -> tuple[object, ...]:
    """Stable key deduplicating an outbound message against its delivered inbound counterpart."""
    if msg.msg_hash:
        return ("h", msg.msg_hash)
    src = msg.source or fallback_src
    dst = msg.destination or fallback_dst
    return ("f", src, dst, msg.value_nano, msg.created_lt, msg.opcode, msg.bounced)


def build_children_map(trace: TraceRecord) -> dict[str, list[str]]:
    """Build parent_tx_hash -> ordered child_tx_hashes using `parent_map` plus message matching."""
    ordered = trace.ordered_transactions()
    order_index = {tx.tx_hash: idx for idx, tx in enumerate(ordered)}
    children: dict[str, list[str]] = {tx.tx_hash: [] for tx in ordered}
    assigned_parent: dict[str, str] = {}

    # 1. Authoritative edges from Toncenter's recursive `trace` tree
    for child_hash, parent_hash in trace.parent_map.items():
        if parent_hash and parent_hash in children and child_hash in children and child_hash != parent_hash:
            children[parent_hash].append(child_hash)
            assigned_parent[child_hash] = parent_hash

    # 2. Fallback reconstruction from out_msg -> in_msg linkage for any unassigned nodes
    out_by_hash: dict[str, str] = {}
    out_by_tuple: dict[tuple[object, ...], list[str]] = {}
    for tx in ordered:
        for msg in tx.out_msgs:
            if msg.msg_hash:
                out_by_hash[msg.msg_hash] = tx.tx_hash
            if msg.destination:
                tkey = (tx.account, msg.destination, msg.value_nano, msg.created_lt)
                out_by_tuple.setdefault(tkey, []).append(tx.tx_hash)

    for tx in ordered:
        if tx.tx_hash in assigned_parent or tx.in_msg is None or tx.in_msg.source is None:
            continue
        parent_hash: str | None = None
        if tx.in_msg.msg_hash and tx.in_msg.msg_hash in out_by_hash:
            cand = out_by_hash[tx.in_msg.msg_hash]
            if cand != tx.tx_hash:
                parent_hash = cand
        if parent_hash is None:
            tkey = (tx.in_msg.source, tx.account, tx.in_msg.value_nano, tx.in_msg.created_lt)
            cands = out_by_tuple.get(tkey) or []
            for cand in cands:
                if cand != tx.tx_hash and order_index[cand] <= order_index[tx.tx_hash]:
                    parent_hash = cand
                    break
        if parent_hash is not None and parent_hash in children:
            children[parent_hash].append(tx.tx_hash)
            assigned_parent[tx.tx_hash] = parent_hash

    for p_hash, child_list in children.items():
        unique = list(dict.fromkeys(child_list))
        unique.sort(key=lambda h: order_index.get(h, 0))
        children[p_hash] = unique
    return children


def collect_subtree(
    trace: TraceRecord,
    root_tx_hash: str,
    *,
    children_map: dict[str, list[str]] | None = None,
) -> list[TransactionRecord]:
    """Return `root_tx_hash` and all descendant transactions in execution order."""
    if root_tx_hash not in trace.transactions:
        return []
    cmap = children_map if children_map is not None else build_children_map(trace)
    visited: set[str] = set()
    stack = [root_tx_hash]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        for child in cmap.get(cur, ()):
            if child not in visited:
                stack.append(child)
    return [tx for tx in trace.ordered_transactions() if tx.tx_hash in visited]


def sum_ton_returned_in_subtree(
    subtree_txs: list[TransactionRecord],
    recipient: str,
) -> int:
    """Sum internal TON sent back to `recipient` strictly within `subtree_txs` (zero double-counting)."""
    total = 0
    seen: set[tuple[object, ...]] = set()
    for tx in subtree_txs:
        if tx.account != recipient:
            tx_ok = not tx.aborted and not tx.compute_failed and not tx.action_failed
            for msg in tx.out_msgs:
                if msg.destination != recipient or msg.value_nano <= 0:
                    continue
                # Validator bounce phase emits `bounced=True` refunds even when `tx.aborted` is True.
                if not tx_ok and not msg.bounced:
                    continue
                key = msg_dedup_key(msg, fallback_src=tx.account, fallback_dst=recipient)
                if key in seen:
                    continue
                seen.add(key)
                total += msg.value_nano
        if (
            tx.account == recipient
            and tx.in_msg is not None
            and tx.in_msg.source not in (None, recipient)
            and tx.in_msg.value_nano > 0
        ):
            key = msg_dedup_key(tx.in_msg, fallback_src=tx.in_msg.source, fallback_dst=recipient)
            if key in seen:
                continue
            seen.add(key)
            total += tx.in_msg.value_nano
    return total


def compute_subtree_net_flows(subtree_txs: list[TransactionRecord]) -> dict[str, int]:
    """Compute deduplicated internal TON net delta per address strictly within `subtree_txs`."""
    flows: dict[str, int] = {}
    seen: set[tuple[object, ...]] = set()

    for tx in subtree_txs:
        if tx.in_msg is not None and tx.in_msg.source and tx.in_msg.value_nano > 0:
            key = msg_dedup_key(tx.in_msg, fallback_src=tx.in_msg.source, fallback_dst=tx.account)
            if key not in seen:
                seen.add(key)
                flows[tx.in_msg.source] = flows.get(tx.in_msg.source, 0) - tx.in_msg.value_nano
                flows[tx.account] = flows.get(tx.account, 0) + tx.in_msg.value_nano
        tx_ok = not tx.aborted and not tx.compute_failed and not tx.action_failed
        for msg in tx.out_msgs:
            if not msg.destination or msg.value_nano <= 0:
                continue
            if not tx_ok and not msg.bounced:
                continue
            key = msg_dedup_key(msg, fallback_src=tx.account, fallback_dst=msg.destination)
            if key in seen:
                continue
            seen.add(key)
            flows[tx.account] = flows.get(tx.account, 0) - msg.value_nano
            flows[msg.destination] = flows.get(msg.destination, 0) + msg.value_nano
    return flows
