"""Pure offline TVM storage BoC decoder for standard TEP-62 `NftItem` contracts.

Layout (`github.com/getgems-io/nft-contracts`, `nft-item.fc`):
- `index: uint64`
- `collection_address: MsgAddress`
- if `remaining_bits > 0` (initialized): `owner_address: MsgAddress`, `^content`

Decoding directly from `/accountStates` `data_boc` avoids indexer-lag TOCTOU races
between `/accountStates` and `/nft/items`.
"""

from __future__ import annotations

from dataclasses import dataclass

from trapwatch_ton.decoders.boc_utils import load_msg_address, safe_cell_from_boc


@dataclass(frozen=True)
class NftItemDetails:
    """Decoded persistent storage of a standard TEP-62 NftItem contract."""

    initialized: bool
    index: int
    collection: str | None
    owner: str | None


def decode_nft_item(data_boc: str | None) -> NftItemDetails | None:
    """Decode a standard TEP-62 NftItem `data_boc`. Returns None on parse error."""
    cell = safe_cell_from_boc(data_boc)
    if cell is None:
        return None
    try:
        s = cell.begin_parse()
        index = int(s.load_uint(64))
        collection, _ = load_msg_address(s)
        if s.remaining_bits == 0:
            return NftItemDetails(
                initialized=False,
                index=index,
                collection=collection,
                owner=None,
            )
        owner, _ = load_msg_address(s)
        return NftItemDetails(
            initialized=True,
            index=index,
            collection=collection,
            owner=owner,
        )
    except Exception:
        return None
