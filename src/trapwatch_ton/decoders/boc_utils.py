"""Bounded, DoS-resistant TVM BoC parsing helpers (MsgAddress, HashMapE, Snake, StateInit).

All functions enforce strict input size and traversal budgets so adversarial on-chain
DAG-bomb BoCs cannot trigger CPU hangs or OOM crashes.
"""

from __future__ import annotations

import base64

from pytoniq_core import Cell, Slice

from trapwatch_ton.ton.address import safe_normalize

# Generous upper bound for legitimate contract storage BoCs while blocking huge payloads.
MAX_BOC_B64_LEN = 65_536
MAX_DICT_ENTRIES = 64
MAX_DICT_STEPS = 256
MAX_SNAKE_CELLS = 128
MAX_SNAKE_BYTES = 2048


def safe_cell_from_boc(data_boc: str | None, *, max_len: int = MAX_BOC_B64_LEN) -> Cell | None:
    """Decode a Base64 BoC into a Cell with strict input-size enforcement."""
    if not data_boc or not isinstance(data_boc, str) or len(data_boc) > max_len:
        return None
    try:
        return Cell.one_from_boc(data_boc)
    except Exception:
        return None


def load_msg_address(s: Slice) -> tuple[str | None, str]:
    """Safely parse any TL-B MsgAddress without raising on addr_none, addr_extern, or addr_var.

    Returns `(address_string_or_none, kind)` where `kind` is one of:
    `"none"`, `"std"`, `"extern"`, `"var"`.
    """
    tag = s.load_uint(2)
    if tag == 0:  # addr_none$00
        return None, "none"
    if tag == 2:  # addr_std$10 anycast:(Maybe Anycast) workchain_id:int8 address:bits256
        if s.load_bit():  # anycast present
            depth = s.load_uint(5)
            if depth > 0:
                s.load_bits(depth)
        wc = s.load_int(8)
        addr_bytes = s.load_bytes(32)
        return f"{wc}:{addr_bytes.hex()}", "std"
    if tag == 1:  # addr_extern$01 len:(## 9) external_address:(bits len)
        length = s.load_uint(9)
        if length > 0:
            s.load_bits(length)
        return None, "extern"
    # tag == 3: addr_var$11 anycast:(Maybe Anycast) addr_len:(## 9) workchain_id:int32 address:(bits addr_len)
    if s.load_bit():
        depth = s.load_uint(5)
        if depth > 0:
            s.load_bits(depth)
    addr_len = s.load_uint(9)
    wc = s.load_int(32)
    raw_bits = s.load_bits(addr_len) if addr_len > 0 else None
    hex_str = raw_bits.tobytes().hex() if raw_bits is not None else ""
    return f"{wc}:{hex_str}", "var"


def read_snake_bytes(
    s: Slice,
    *,
    max_cells: int = MAX_SNAKE_CELLS,
    max_bytes: int = MAX_SNAKE_BYTES,
) -> bytes:
    """Iteratively read a TVM snake-encoded byte string with hard cell and byte limits."""
    chunks: list[bytes] = []
    total = 0
    cur = s
    for _ in range(max_cells):
        rem_bytes = cur.remaining_bits // 8
        if rem_bytes > 0:
            take = min(rem_bytes, max_bytes - total)
            if take > 0:
                chunks.append(cur.load_bytes(take))
                total += take
        if total >= max_bytes or cur.remaining_refs < 1:
            break
        cur = cur.load_ref().begin_parse()
    return b"".join(chunks)


def read_snake_string(
    s: Slice,
    *,
    max_cells: int = MAX_SNAKE_CELLS,
    max_bytes: int = MAX_SNAKE_BYTES,
) -> str | None:
    """Decode a bounded TVM snake-encoded UTF-8 string."""
    raw = read_snake_bytes(s, max_cells=max_cells, max_bytes=max_bytes)
    if not raw:
        return None
    return raw.decode("utf-8", errors="replace")


def decode_text_comment_boc(body_boc: str | None, *, max_bytes: int = 1024) -> str | None:
    """Decode a standard `0x00000000` TON text comment directly from a message body BoC."""
    cell = safe_cell_from_boc(body_boc)
    if cell is None:
        return None
    try:
        s = cell.begin_parse()
        if s.remaining_bits < 32:
            return None
        if int(s.load_uint(32)) != 0:
            return None
        return read_snake_string(s, max_bytes=max_bytes)
    except Exception:
        return None


def parse_tep74_transfer_body_full(
    body_boc: str | None,
) -> tuple[int | None, str | None, str | None, int | None]:
    """Extract `(amount, destination, response_destination, forward_ton_amount)` from `0x0f8a7ea5`."""
    cell = safe_cell_from_boc(body_boc)
    if cell is None:
        return None, None, None, None
    try:
        s = cell.begin_parse()
        if s.remaining_bits < 96:
            return None, None, None, None
        if int(s.load_uint(32)) != 0x0F8A7EA5:
            return None, None, None, None
        s.load_uint(64)  # query_id
        amount = int(s.load_coins())
        dst_raw, _ = load_msg_address(s)
        resp_raw, _ = load_msg_address(s)
        forward_ton_amount: int | None = None
        if s.remaining_bits >= 1:
            has_custom = s.load_bit()
            if has_custom and s.remaining_refs >= 1:
                s.load_ref()
            if s.remaining_bits >= 4:
                forward_ton_amount = int(s.load_coins())
        return amount, safe_normalize(dst_raw), safe_normalize(resp_raw), forward_ton_amount
    except Exception:
        return None, None, None, None


def parse_tep74_transfer_body(
    body_boc: str | None,
) -> tuple[int | None, str | None, str | None]:
    """Extract `(amount, destination, response_destination)` from a TEP-74 `0x0f8a7ea5` transfer body."""
    amount, dst, resp, _fwd = parse_tep74_transfer_body_full(body_boc)
    return amount, dst, resp


def parse_tep74_notification_body(
    body_boc: str | None,
    *,
    max_comment_bytes: int = 1024,
) -> tuple[int | None, str | None, str | None]:
    """Extract `(amount, sender, comment_or_none)` from a TEP-74 `0x7362d09c` transfer_notification."""
    cell = safe_cell_from_boc(body_boc)
    if cell is None:
        return None, None, None
    try:
        s = cell.begin_parse()
        if s.remaining_bits < 96:
            return None, None, None
        if int(s.load_uint(32)) != 0x7362D09C:
            return None, None, None
        s.load_uint(64)  # query_id
        amount = int(s.load_coins())
        sender_raw, _ = load_msg_address(s)
        comment: str | None = None
        if s.remaining_bits >= 1:
            either_ref = s.load_bit()
            fwd_slice: Slice | None = None
            if either_ref:
                if s.remaining_refs >= 1:
                    fwd_slice = s.load_ref().begin_parse()
            else:
                fwd_slice = s
            if fwd_slice is not None and fwd_slice.remaining_bits >= 32:
                if int(fwd_slice.load_uint(32)) == 0:
                    comment = read_snake_string(fwd_slice, max_bytes=max_comment_bytes)
        return amount, safe_normalize(sender_raw), comment
    except Exception:
        return None, None, None


def parse_bounded_coins_dict(
    s: Slice,
    *,
    key_bits: int = 256,
    max_entries: int = MAX_DICT_ENTRIES,
    max_steps: int = MAX_DICT_STEPS,
) -> tuple[dict[str, int], bool]:
    """Iteratively decode a TL-B `HashMapE key_bits Coins` with hard step & entry caps.

    Prevents DAG-bomb OOM/CPU hangs (e.g. a 450-byte depth-30 shared-ref fork DAG that
    would expand to 2^30 logical keys under recursive `load_dict`).

    Returns `(entries_dict, truncated_or_malformed)`.
    """
    if s.remaining_bits < 1:
        return {}, False
    present = s.load_bit()
    if not present:
        return {}, False
    if s.remaining_refs < 1:
        return {}, True

    root = s.load_ref()
    entries: dict[str, int] = {}
    truncated = False
    steps = 0
    # Stack items: (cell, prefix_int, remaining_key_bits)
    stack: list[tuple[Cell, int, int]] = [(root, 0, key_bits)]

    try:
        while stack:
            steps += 1
            if steps > max_steps or len(entries) >= max_entries:
                truncated = True
                break
            cell, prefix, rem_bits = stack.pop()
            ns = cell.begin_parse()
            label_int, label_len = _read_hm_label(ns, rem_bits)
            new_prefix = (prefix << label_len) | label_int if label_len > 0 else prefix
            left_bits = rem_bits - label_len
            if left_bits < 0:
                truncated = True
                continue
            if left_bits == 0:
                # Leaf node: value is Coins (VarUInteger 16)
                try:
                    val = int(ns.load_coins())
                except Exception:
                    truncated = True
                    continue
                if key_bits == 256:
                    entries["0:" + format(new_prefix, "064x")] = val
                else:
                    entries[str(new_prefix)] = val
            else:
                if ns.remaining_refs < 2:
                    truncated = True
                    continue
                left_child = ns.load_ref()
                right_child = ns.load_ref()
                stack.append((right_child, (new_prefix << 1) | 1, left_bits - 1))
                stack.append((left_child, new_prefix << 1, left_bits - 1))
    except Exception:
        truncated = True

    return entries, truncated


def parse_bounded_cell_dict(
    s: Slice,
    *,
    key_bits: int = 256,
    max_entries: int = 32,
    max_steps: int = MAX_DICT_STEPS,
) -> tuple[dict[str, Cell], bool]:
    """Iteratively decode a TL-B `HashMapE key_bits ^Cell` (TEP-64 on-chain metadata) with hard caps."""
    if s.remaining_bits < 1:
        return {}, False
    present = s.load_bit()
    if not present:
        return {}, False
    if s.remaining_refs < 1:
        return {}, True

    root = s.load_ref()
    entries: dict[str, Cell] = {}
    truncated = False
    steps = 0
    stack: list[tuple[Cell, int, int]] = [(root, 0, key_bits)]

    try:
        while stack:
            steps += 1
            if steps > max_steps or len(entries) >= max_entries:
                truncated = True
                break
            cell, prefix, rem_bits = stack.pop()
            ns = cell.begin_parse()
            label_int, label_len = _read_hm_label(ns, rem_bits)
            new_prefix = (prefix << label_len) | label_int if label_len > 0 else prefix
            left_bits = rem_bits - label_len
            if left_bits < 0:
                truncated = True
                continue
            if left_bits == 0:
                if ns.remaining_refs < 1:
                    truncated = True
                    continue
                val_cell = ns.load_ref()
                key_hex = format(new_prefix, f"0{key_bits // 4}x") if key_bits % 4 == 0 else str(new_prefix)
                entries[key_hex] = val_cell
            else:
                if ns.remaining_refs < 2:
                    truncated = True
                    continue
                left_child = ns.load_ref()
                right_child = ns.load_ref()
                stack.append((right_child, (new_prefix << 1) | 1, left_bits - 1))
                stack.append((left_child, new_prefix << 1, left_bits - 1))
    except Exception:
        truncated = True

    return entries, truncated


def lookup_bounded_cell_dict(
    root: Cell,
    key_int: int,
    *,
    key_bits: int = 256,
    max_steps: int = 300,
) -> tuple[Cell | None, bool]:
    """Targeted single-path TVM `udict_get_ref?` radix-trie lookup immune to padding & DAG bombs.

    Returns `(value_cell_or_none, malformed_or_truncated)`.
    """
    cur = root
    rem_bits = key_bits
    mask = (1 << key_bits) - 1
    rem_key = key_int & mask

    try:
        for _ in range(max_steps):
            ns = cur.begin_parse()
            label_int, label_len = _read_hm_label(ns, rem_bits)
            if label_len > rem_bits:
                return None, True
            if label_len > 0:
                shift = rem_bits - label_len
                expected = (rem_key >> shift) & ((1 << label_len) - 1)
                if expected != label_int:
                    return None, False
                rem_bits -= label_len
                rem_key &= (1 << rem_bits) - 1 if rem_bits > 0 else 0
            if rem_bits == 0:
                if ns.remaining_refs < 1:
                    return None, True
                return ns.load_ref(), False
            if ns.remaining_refs < 2:
                return None, True
            branch_bit = (rem_key >> (rem_bits - 1)) & 1
            left_child = ns.load_ref()
            right_child = ns.load_ref()
            cur = right_child if branch_bit == 1 else left_child
            rem_bits -= 1
            rem_key &= (1 << rem_bits) - 1 if rem_bits > 0 else 0
        return None, True
    except Exception:
        return None, True


def _read_hm_label(s: Slice, max_len: int) -> tuple[int, int]:
    """Decode TL-B HmLabel (hml_short$0 / hml_long$10 / hml_same$11)."""
    first = s.load_bit()
    if first == 0:
        # hml_short$0 len:(Unary ~n) s:(n * Bit)
        n = 0
        while s.load_bit() == 1:
            n += 1
        if n == 0:
            return 0, 0
        return int(s.load_uint(n)), n

    second = s.load_bit()
    len_bits = max_len.bit_length()
    if second == 0:
        # hml_long$10 n:(#<= m) s:(n * Bit)
        n = int(s.load_uint(len_bits)) if len_bits > 0 else 0
        if n == 0:
            return 0, 0
        return int(s.load_uint(n)), n

    # hml_same$11 v:Bit n:(#<= m)
    v = s.load_bit()
    n = int(s.load_uint(len_bits)) if len_bits > 0 else 0
    if n == 0 or v == 0:
        return 0, n
    return (1 << n) - 1, n


def extract_state_init_cells(init_state_boc: str | None) -> tuple[str | None, Cell | None]:
    """Extract `(code_hash_b64, data_cell)` from a TL-B `StateInit` BoC without calling `to_boc()`.

    Avoids `pytoniq_core.Cell.to_boc()`'s exponential O(2^depth) traversal on shared-ref DAGs.
    TL-B `StateInit`:
      split_depth:(Maybe (## 5)) special:(Maybe TickTock)
      code:(Maybe ^Cell) data:(Maybe ^Cell) library:(Maybe ^Cell)
    """
    cell = safe_cell_from_boc(init_state_boc)
    if cell is None:
        return None, None
    try:
        s = cell.begin_parse()
        if s.load_bit():  # split_depth
            s.load_uint(5)
        if s.load_bit():  # special (TickTock: 2 bits)
            s.load_uint(2)
        code_cell = s.load_ref() if s.load_bit() else None
        data_cell = s.load_ref() if s.load_bit() else None
        code_hash = base64.b64encode(code_cell.hash).decode("ascii") if code_cell is not None else None
        return code_hash, data_cell
    except Exception:
        return None, None
