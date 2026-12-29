"""Signature detector: NFT transfer trap (`nft_trap`).

Observed on TON mainnet: a scam NFT accepts `nft_transfer` (`success=True`), does NOT
actually change owner, and either siphons attached TON to a third-party address (such as
the scam collection) OR silently retains the attached TON on its own balance. Unlike
Soulbound NFTs (TEP-85), which reject transfers with a failed exit code and bounce funds
back, trap NFTs report success and keep the money.
"""

from __future__ import annotations

from trapwatch_ton.decoders.boc_utils import load_msg_address, safe_cell_from_boc
from trapwatch_ton.decoders.nft_data import decode_nft_item
from trapwatch_ton.decoders.telemint_data import decode_telemint
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.trace_graph import msg_dedup_key
from trapwatch_ton.models import AccountSnapshot, DetectorKind, Finding, TraceRecord, TransactionRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import format_ton

OP_NFT_TRANSFER = "0x5fcc3d14"
OP_OWNERSHIP_ASSIGNED = "0x05138d91"
MIN_SIPHON_NANO = 50_000_000  # 0.05 TON
_SUPERSEDING_NFT_ACTIONS = frozenset(
    {
        "nft_purchase",
        "nft_put_on_sale",
        "nft_cancel_sale",
        "nft_put_on_auction",
        "nft_finish_auction",
        "nft_mint",
    }
)


class NftTrapDetector(BaseDetector):
    """Detects NFT transfer traps that report success, keep the old owner, and steal attached TON."""

    detector_id = "sig_nft_trap"
    kind = DetectorKind.SIGNATURE
    description = (
        "Detects trap NFTs where a successful nft_transfer leaves ownership unchanged "
        "while siphoning or retaining attached TON"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        if not trace.is_complete:
            return []

        ordered = trace.ordered_transactions()
        transfers_by_nft: dict[str, list[tuple[str, str, str | None, str | None]]] = {}
        for act in trace.actions:
            if act.action_type != "nft_transfer" or not act.success:
                continue
            d = act.details
            nft = safe_normalize(d.get("nft_item"))
            old_owner = safe_normalize(d.get("old_owner"))
            new_owner = safe_normalize(d.get("new_owner"))
            resp_dest = safe_normalize(d.get("response_destination"))
            coll = safe_normalize(d.get("nft_collection"))
            if nft and old_owner and new_owner and old_owner != new_owner:
                transfers_by_nft.setdefault(nft, []).append((old_owner, new_owner, resp_dest, coll))

        # Fallback: also detect unindexed custom trap contracts receiving 0x5fcc3d14 with exit=0
        # ONLY when no superseding marketplace/mint action already explains the transfer.
        if not transfers_by_nft:
            superseded_nfts: set[str] = set()
            has_unscoped_superseding = False
            for act in trace.actions:
                if act.success and act.action_type in _SUPERSEDING_NFT_ACTIONS:
                    act_nft = safe_normalize(act.details.get("nft_item"))
                    if act_nft:
                        superseded_nfts.add(act_nft)
                    else:
                        has_unscoped_superseding = True
            if has_unscoped_superseding:
                return []

            raw_findings: list[Finding] = []
            seen_raw_nfts: set[str] = set()
            for tx in ordered:
                if (
                    tx.account in seen_raw_nfts
                    or tx.account in superseded_nfts
                    or tx.aborted
                    or tx.compute_failed
                    or tx.action_failed
                    or tx.in_msg is None
                    or tx.in_msg.opcode != OP_NFT_TRANSFER
                    or not tx.in_msg.source
                    or tx.in_msg.value_nano < MIN_SIPHON_NANO
                ):
                    continue

                parsed_new_owner, parsed_resp = _parse_tep62_transfer_body(tx.in_msg.body_boc)
                # Legitimate TEP-62 transfers emit `ownership_assigned` (0x05138d91) to new_owner
                if any(
                    m.opcode == OP_OWNERSHIP_ASSIGNED
                    and (parsed_new_owner is None or m.destination == parsed_new_owner)
                    for m in tx.out_msgs
                ):
                    continue

                allowed = {
                    a
                    for a in (tx.account, tx.in_msg.source, parsed_new_owner, parsed_resp)
                    if a
                }
                siphoned_raw = _collect_siphoned_ton(trace, [tx], tx.account, allowed)
                retained_raw = _compute_retained_ton([tx])
                total_stolen = sum(siphoned_raw.values()) + retained_raw
                if total_stolen < MIN_SIPHON_NANO:
                    continue

                nft_txs = [t for t in ordered if t.account == tx.account]
                if _confirm_owner_unchanged(tx.account, tx.in_msg.source, nft_txs, ctx):
                    seen_raw_nfts.add(tx.account)
                    attackers = _trap_attackers(tx.account, siphoned_raw, ctx)
                    raw_findings.append(
                        _build_trap_finding(
                            trace=trace,
                            nft=tx.account,
                            old_owner=tx.in_msg.source,
                            new_owner=parsed_new_owner,
                            collection=None,
                            nft_tx_hashes=tuple(t.tx_hash for t in nft_txs),
                            siphoned=siphoned_raw,
                            retained_nano=retained_raw,
                            total_stolen=total_stolen,
                            attackers=attackers,
                        )
                    )
            return raw_findings

        findings: list[Finding] = []
        for nft, seq in transfers_by_nft.items():
            # Inspect the FINAL attempted transfer (handles legit A->B followed by trap B->C!)
            old_owner, new_owner, resp_dest, collection = seq[-1]
            allowed_dests = {a for a in (nft, old_owner, new_owner, resp_dest) if a}
            for o, n, r, _c in seq:
                allowed_dests.add(o)
                allowed_dests.add(n)
                if r:
                    allowed_dests.add(r)

            nft_txs = [tx for tx in ordered if tx.account == nft]
            siphoned = _collect_siphoned_ton(trace, nft_txs, nft, allowed_dests)
            retained_nano = _compute_retained_ton(nft_txs)
            total_stolen = sum(siphoned.values()) + retained_nano
            if total_stolen < MIN_SIPHON_NANO:
                continue

            # Exclude genuine round-trips where a later action explicitly transferred `nft` back
            explicitly_returned = len(seq) > 1 and seq[-1][1] == seq[0][0]
            if explicitly_returned:
                continue

            # Check if an earlier transfer in the same trace already failed to apply
            in_trace_unchanged = any(
                seq[i][0] == seq[i + 1][0] and seq[i][1] != seq[i][0]
                for i in range(len(seq) - 1)
            )
            if not in_trace_unchanged:
                if not _confirm_owner_unchanged(nft, old_owner, nft_txs, ctx):
                    continue

            attackers = _trap_attackers(nft, siphoned, ctx)
            findings.append(
                _build_trap_finding(
                    trace=trace,
                    nft=nft,
                    old_owner=old_owner,
                    new_owner=new_owner,
                    collection=collection,
                    nft_tx_hashes=tuple(tx.tx_hash for tx in nft_txs),
                    siphoned=siphoned,
                    retained_nano=retained_nano,
                    total_stolen=total_stolen,
                    attackers=attackers,
                )
            )
        return findings


def _build_trap_finding(
    *,
    trace: TraceRecord,
    nft: str,
    old_owner: str,
    new_owner: str | None,
    collection: str | None,
    nft_tx_hashes: tuple[str, ...],
    siphoned: dict[str, int],
    retained_nano: int,
    total_stolen: int,
    attackers: tuple[str, ...],
) -> Finding:
    mode = "siphoned to third party" if siphoned else "retained on NFT contract"
    return Finding(
        detector_id="sig_nft_trap",
        detector_kind=DetectorKind.SIGNATURE,
        rule_code="nft_trap",
        title=f"NFT transfer trap ({mode}): {format_ton(total_stolen)} TON lost",
        summary=(
            f"NFT reported a successful transfer without changing ownership and "
            f"{mode} ({format_ton(total_stolen)} TON)."
        ),
        confidence=0.95,
        mc_seqno=trace.mc_seqno,
        trace_id=trace.trace_id,
        tx_hashes=nft_tx_hashes,
        affected_addresses=(nft,),
        attacker_addresses=attackers,
        victim_addresses=(old_owner,),
        loss_nano=total_stolen,
        evidence={
            "nft": nft,
            "collection": collection,
            "old_owner": old_owner,
            "attempted_new_owner": new_owner,
            "retained_on_nft_nano": retained_nano,
            "siphoned_to": [
                {
                    "address": addr,
                    "value_nano": val,
                    "is_collection": addr == collection,
                }
                for addr, val in sorted(siphoned.items())
            ],
        },
    )


def _trap_attackers(nft: str, siphoned: dict[str, int], ctx: ScanContext) -> tuple[str, ...]:
    attackers = [
        addr
        for addr in sorted(siphoned)
        if ctx.registry.lookup_marketplace_role(addr) is None
    ]
    return tuple(attackers) if attackers else (nft,)


def _collect_siphoned_ton(
    trace: TraceRecord,
    nft_txs: list[TransactionRecord],
    nft: str,
    allowed_dests: set[str],
) -> dict[str, int]:
    """Sum TON sent out of `nft` to destinations outside allowed transfer participants."""
    siphoned: dict[str, int] = {}
    seen: set[tuple[object, ...]] = set()

    for tx in nft_txs:
        if tx.aborted or tx.compute_failed or tx.action_failed:
            continue
        for msg in tx.out_msgs:
            if not msg.destination or msg.destination in allowed_dests or msg.value_nano <= 0:
                continue
            key = msg_dedup_key(msg, fallback_src=nft, fallback_dst=msg.destination)
            if key in seen:
                continue
            seen.add(key)
            siphoned[msg.destination] = siphoned.get(msg.destination, 0) + msg.value_nano

    if not siphoned:
        for act in trace.actions:
            if act.action_type not in ("ton_transfer", "call_contract") or not act.success:
                continue
            d = act.details
            src = safe_normalize(d.get("source"))
            dst = safe_normalize(d.get("destination"))
            val = int(d.get("value") or 0)
            if src == nft and dst and dst not in allowed_dests and val > 0:
                siphoned[dst] = siphoned.get(dst, 0) + val

    return siphoned


def _compute_retained_ton(nft_txs: list[TransactionRecord]) -> int:
    """Measure TON attached to transfer txs that the NFT contract kept on its own balance."""
    retained = 0
    for tx in nft_txs:
        if tx.aborted or tx.compute_failed or tx.action_failed or tx.in_msg is None:
            continue
        if tx.in_msg.value_nano <= 0:
            continue
        sent_out = sum(m.value_nano for m in tx.out_msgs if m.value_nano > 0)
        # Keep only net balance kept by contract above gas/forward fees
        delta = tx.in_msg.value_nano - sent_out - tx.total_fees_nano
        if delta > 0:
            retained += delta
    return retained


def _parse_tep62_transfer_body(body_boc: str | None) -> tuple[str | None, str | None]:
    """Extract `(new_owner, response_destination)` from a TEP-62 `0x5fcc3d14` transfer body BoC."""
    cell = safe_cell_from_boc(body_boc)
    if cell is None:
        return None, None
    try:
        s = cell.begin_parse()
        op = int(s.load_uint(32))
        if op != 0x5FCC3D14:
            return None, None
        s.load_uint(64)  # query_id
        new_owner_raw, _ = load_msg_address(s)
        resp_raw, _ = load_msg_address(s)
        return safe_normalize(new_owner_raw), safe_normalize(resp_raw)
    except Exception:
        return None, None


def _decode_owner_from_snap(snap: AccountSnapshot, ctx: ScanContext) -> str | None:
    if not snap.data_boc:
        return None
    ce = ctx.registry.lookup_code(snap.code_hash)
    if ce is not None and ce.contract_type == "telemint":
        td = decode_telemint(snap.data_boc)
        return safe_normalize(td.owner) if td and td.initialized else None
    if ce is not None and ce.contract_type == "nft_item":
        ni = decode_nft_item(snap.data_boc)
        return safe_normalize(ni.owner) if ni and ni.initialized else None
    return None


def _confirm_owner_unchanged(
    nft: str,
    old_owner: str,
    nft_txs: list[TransactionRecord],
    ctx: ScanContext,
) -> bool:
    """Confirm ownership stayed `old_owner` while guarding against cross-block round-trip FPs."""
    # 1. Exact in-trace post-tx BoC proof (zero TOCTOU race!)
    max_tx_lt = 0
    for tx in nft_txs:
        max_tx_lt = max(max_tx_lt, tx.lt)
        if tx.data_boc_after and tx.code_hash_after:
            snap_after = AccountSnapshot(
                address=nft,
                status="active",
                code_hash=tx.code_hash_after,
                data_boc=tx.data_boc_after,
            )
            owner_after = _decode_owner_from_snap(snap_after, ctx)
            if owner_after is not None:
                return owner_after == old_owner

    # 2. Live `/accountStates` check with `last_lt` guard against later cross-block round-trips
    snap = ctx.get_account_state(nft)
    if snap is not None:
        if snap.last_lt is not None and max_tx_lt > 0 and snap.last_lt > max_tx_lt:
            # Later transactions occurred on this NFT after this trace -> skip live comparison
            return False
        boc_owner = _decode_owner_from_snap(snap, ctx)
        if boc_owner is not None:
            return boc_owner == old_owner

    # 3. Fallback to `/nft/items` when BoC format is custom
    items = ctx.get_nft_items([nft])
    item = items.get(nft)
    if isinstance(item, dict):
        return safe_normalize(item.get("owner_address")) == old_owner
    return False
