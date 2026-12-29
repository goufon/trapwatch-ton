"""Pure offline DoS-hardened TVM BoC decoders for TEP-74 Jetton Masters and Wallets.

Supports classic `ton-blockchain/token-contract` TEP-74 masters, governed `stablecoin-contract`
masters (e.g., Tether USD), TEP-64 on-chain snake (`0x00`) and chunked (`0x01`) metadata via
targeted radix-trie lookup (immune to junk-key padding and off-path DAG bombs), and stateful/
governed TEP-74 Jetton Wallets.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from pytoniq_core import Cell

from trapwatch_ton.decoders.boc_utils import (
    load_msg_address,
    lookup_bounded_cell_dict,
    read_snake_bytes,
    read_snake_string,
    safe_cell_from_boc,
)
from trapwatch_ton.ton.address import safe_normalize

_TEP64_KEY_INTS: dict[int, str] = {
    int.from_bytes(hashlib.sha256(field.encode("ascii")).digest(), "big"): field
    for field in ("name", "symbol", "decimals", "description", "uri", "image")
}
_ZERO_ADDR = "0:" + ("0" * 64)
_MAX_CHUNKED_PARTS = 32
_MAX_CHUNKED_BYTES = 2048


@dataclass(frozen=True)
class JettonMasterDetails:
    """Decoded TEP-74 Jetton Master storage snapshot."""

    layout: str  # "tep74_standard" | "tep74_governed"
    total_supply: int
    admin_address: str | None
    admin_kind: str
    jetton_wallet_code_hash: str | None
    content_kind: str | None = None  # "onchain" | "offchain" | "semichain" | None
    uri: str | None = None
    name: str | None = None
    symbol: str | None = None
    decimals: int | None = None
    description: str | None = None
    metadata_truncated: bool = False

    @property
    def has_active_admin(self) -> bool:
        """True if admin_address is present and NOT a zero/burn address."""
        if not self.admin_address:
            return False
        norm = safe_normalize(self.admin_address)
        return norm is not None and norm != _ZERO_ADDR


@dataclass(frozen=True)
class JettonWalletDetails:
    """Decoded TEP-74 Jetton Wallet storage snapshot."""

    balance: int
    owner: str | None
    jetton_master: str | None
    jetton_wallet_code_hash: str | None = None
    status_flags: int | None = None
    has_extra_state: bool = False


def decode_tep64_content_cell(
    content_cell: Cell | None,
) -> tuple[str | None, dict[str, str], bool]:
    """Decode a TEP-64 metadata content cell into `(kind, fields, truncated)`."""
    if content_cell is None:
        return None, {}, False
    try:
        s = content_cell.begin_parse()
        if s.remaining_bits < 8:
            return None, {}, False
        prefix = int(s.load_uint(8))
        if prefix == 0x01:
            uri = read_snake_string(s, max_bytes=1024)
            fields = {"uri": uri.strip()} if uri and uri.strip() else {}
            return "offchain", fields, False
        if prefix == 0x00:
            if s.remaining_bits < 1:
                return "onchain", {}, False
            present = s.load_bit()
            if not present:
                return "onchain", {}, False
            if s.remaining_refs < 1:
                return "onchain", {}, True
            dict_root = s.load_ref()
            fields: dict[str, str] = {}
            any_truncated = False
            for key_int, field_name in _TEP64_KEY_INTS.items():
                val_cell, malformed = lookup_bounded_cell_dict(dict_root, key_int, key_bits=256)
                if malformed:
                    any_truncated = True
                if val_cell is None:
                    continue
                val_str, val_trunc = _decode_tep64_value_cell(val_cell)
                if val_trunc:
                    any_truncated = True
                if val_str is not None:
                    fields[field_name] = val_str
            kind = "semichain" if "uri" in fields and len(fields) > 1 else "onchain"
            return kind, fields, any_truncated
        return None, {}, False
    except Exception:
        return None, {}, True


def _decode_tep64_value_cell(cell: Cell) -> tuple[str | None, bool]:
    try:
        s = cell.begin_parse()
        if s.remaining_bits < 8:
            return None, False
        tag = int(s.load_uint(8))
        if tag == 0x00:  # snake format
            return read_snake_string(s, max_bytes=1024), False
        if tag == 0x01:  # chunked format: HashmapE 32 ^SnakeData
            if s.remaining_bits < 1 or not s.load_bit():
                return None, False
            if s.remaining_refs < 1:
                return None, True
            dict_root = s.load_ref()
            chunks: list[bytes] = []
            total_bytes = 0
            truncated = False
            for idx in range(_MAX_CHUNKED_PARTS):
                part_cell, malformed = lookup_bounded_cell_dict(dict_root, idx, key_bits=32)
                if malformed:
                    truncated = True
                    break
                if part_cell is None:
                    break
                part_bytes = read_snake_bytes(
                    part_cell.begin_parse(),
                    max_bytes=max(0, _MAX_CHUNKED_BYTES - total_bytes),
                )
                chunks.append(part_bytes)
                total_bytes += len(part_bytes)
                if total_bytes >= _MAX_CHUNKED_BYTES:
                    truncated = True
                    break
            raw = b"".join(chunks)
            return (raw.decode("utf-8", errors="replace") if raw else None), truncated
        return None, False
    except Exception:
        return None, True


def decode_jetton_master_cell(cell: Cell) -> JettonMasterDetails | None:
    """Decode a Jetton Master storage Cell (standard TEP-74 or governed stablecoin layout)."""
    try:
        s = cell.begin_parse()
        total_supply = int(s.load_coins())
        admin_addr, admin_kind = load_msg_address(s)

        # Standard TEP-74: total_supply:Coins admin:MsgAddress content:^Cell wallet_code:^Cell
        if s.remaining_bits == 0 and s.remaining_refs == 2:
            content_cell = s.load_ref()
            wallet_code_cell = s.load_ref()
            layout = "tep74_standard"
        elif s.remaining_bits >= 2 and s.remaining_refs == 2:
            # Governed stablecoin layout (e.g. USDT/NOT): next_admin:MsgAddress, refs = (wallet_code, content)
            _next_admin, _next_kind = load_msg_address(s)
            if s.remaining_bits != 0:
                return None
            wallet_code_cell = s.load_ref()
            content_cell = s.load_ref()
            layout = "tep74_governed"
        else:
            return None

        wallet_code_hash = base64.b64encode(wallet_code_cell.hash).decode("ascii")
        content_kind, fields, truncated = decode_tep64_content_cell(content_cell)
        # Governed / v2 minters (e.g. USDT, NOT) store raw ASCII metadata URI without 0x01 prefix
        if layout == "tep74_governed" and content_kind is None and content_cell is not None:
            raw_uri = read_snake_string(content_cell.begin_parse(), max_bytes=1024)
            if raw_uri and raw_uri.strip().startswith(("https://", "http://", "ipfs://")):
                content_kind = "offchain"
                fields = {"uri": raw_uri.strip()}

        decimals: int | None = None
        if "decimals" in fields:
            try:
                decimals = int(fields["decimals"].strip())
            except ValueError:
                decimals = None

        return JettonMasterDetails(
            layout=layout,
            total_supply=total_supply,
            admin_address=admin_addr,
            admin_kind=admin_kind,
            jetton_wallet_code_hash=wallet_code_hash,
            content_kind=content_kind,
            uri=fields.get("uri"),
            name=fields.get("name"),
            symbol=fields.get("symbol"),
            decimals=decimals,
            description=fields.get("description"),
            metadata_truncated=truncated,
        )
    except Exception:
        return None


def decode_jetton_master(data_boc: str | None) -> JettonMasterDetails | None:
    """Pure offline decoder for a Base64 TEP-74 Jetton Master storage BoC."""
    cell = safe_cell_from_boc(data_boc)
    if cell is None:
        return None
    return decode_jetton_master_cell(cell)


def decode_jetton_wallet(data_boc: str | None) -> JettonWalletDetails | None:
    """Pure offline decoder for classic, stateful, or governed (`status:uint4`) TEP-74 wallets."""
    cell = safe_cell_from_boc(data_boc)
    if cell is None:
        return None

    # 1. Classic or stateful TEP-74 layout: balance:Coins owner:MsgAddressInt master:MsgAddressInt ...
    parsed = _try_parse_wallet_slice(cell, status_prefix_bits=0)
    if parsed is not None:
        return parsed

    # 2. Governed / USDT v2 layout: status:uint4 balance:Coins owner:MsgAddressInt master:MsgAddressInt ...
    return _try_parse_wallet_slice(cell, status_prefix_bits=4)


def _try_parse_wallet_slice(cell: Cell, *, status_prefix_bits: int) -> JettonWalletDetails | None:
    try:
        s = cell.begin_parse()
        status_flags: int | None = None
        if status_prefix_bits > 0:
            if s.remaining_bits < status_prefix_bits:
                return None
            status_flags = int(s.load_uint(status_prefix_bits))
        balance = int(s.load_coins())
        owner, owner_kind = load_msg_address(s)
        master, master_kind = load_msg_address(s)
        if owner_kind != "std" or master_kind != "std" or not owner or not master:
            return None
        norm_owner = safe_normalize(owner)
        norm_master = safe_normalize(master)
        if not norm_owner or not norm_master:
            return None

        wallet_code_hash: str | None = None
        if s.remaining_refs >= 1 and s.remaining_bits == 0 and s.remaining_refs == 1:
            wallet_code_cell = s.load_ref()
            wallet_code_hash = base64.b64encode(wallet_code_cell.hash).decode("ascii")
            has_extra = False
        else:
            has_extra = s.remaining_bits > 0 or s.remaining_refs > 0
            if s.remaining_refs >= 1:
                wallet_code_cell = s.load_ref()
                wallet_code_hash = base64.b64encode(wallet_code_cell.hash).decode("ascii")
        return JettonWalletDetails(
            balance=balance,
            owner=norm_owner,
            jetton_master=norm_master,
            jetton_wallet_code_hash=wallet_code_hash,
            status_flags=status_flags,
            has_extra_state=has_extra,
        )
    except Exception:
        return None
