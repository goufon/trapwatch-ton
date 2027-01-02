"""Signature detector: block-batched TVM storage BoC audit for fixed-price NFT sale contracts.

Runs as a `block_level = True` plugin so all candidate sale contracts and referenced NFTs
across an entire masterchain block are batch-fetched in at most 2-3 HTTP calls (preserving
free-tier Toncenter rate limits) while maintaining strict per-trace error isolation.

Detects:
- `invalid_workchain_storage`: payout/marketplace/NFT field targets a non-existent workchain;
- `fake_marketplace_storage`: untrusted/self marketplace admin or attacker/self fee wallet;
- `hidden_auction_lock`: referenced Teleitem NFT has an active (non-expired or bid-bearing)
  Fragment auction lock (`exit=214`);
- `phantom_nft_listing`: active sale contract does not hold the NFT in escrow (including
  uninitialized/non-existent NFT targets and historical direct `gift_v1` `state=1` deploys).
"""

from __future__ import annotations

import logging
import time
from typing import Any

from pytoniq_core import Cell

from trapwatch_ton.decoders.boc_utils import extract_state_init_cells
from trapwatch_ton.decoders.get_method_decoders import (
    parse_get_nft_data_stack,
    parse_get_sale_data_stack,
)
from trapwatch_ton.decoders.nft_data import decode_nft_item
from trapwatch_ton.decoders.sale_data import (
    SALE_VERSIONS,
    SaleDetails,
    check_untrusted_marketplace,
    decode_sale,
    decode_sale_cell,
    find_invalid_workchain,
)
from trapwatch_ton.decoders.telemint_data import decode_telemint
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.models import AccountSnapshot, BlockBatch, DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.client import ToncenterError
from trapwatch_ton.ton.units import format_ton

logger = logging.getLogger(__name__)

OP_OWNERSHIP_ASSIGNED = "0x05138d91"
OP_NFT_TRANSFER = "0x5fcc3d14"
_LISTING_ACTION_TYPES = frozenset({"nft_put_on_sale", "nft_update_sale", "nft_fixed_sale_create"})
_UNINIT_STATUSES = frozenset({"uninit", "nonexist", "frozen"})


def audit_sale_contract(
    sale_addr: str,
    sale_snap: AccountSnapshot,
    ctx: ScanContext,
    *,
    mc_seqno: int | None = None,
    trace_id: str | None = None,
    tx_hashes: tuple[str, ...] = (),
    from_trace: TraceRecord | None = None,
    live_sale_snap: AccountSnapshot | None = None,
    ref_utime: int | None = None,
    preparsed_sale: SaleDetails | None = None,
    allow_get_method_fallback: bool = False,
) -> list[Finding]:
    """Audit a single fixed-price sale contract's BoC storage (or `get_sale_data`) and NFT custody."""
    code_entry = ctx.registry.lookup_code(sale_snap.code_hash)
    known_sale_ver = (
        code_entry.version
        if (
            code_entry is not None
            and code_entry.contract_type == "fixprice_sale"
            and code_entry.version in SALE_VERSIONS
        )
        else None
    )

    sd = preparsed_sale
    if sd is None and known_sale_ver is not None:
        sd = decode_sale(sale_snap.data_boc, known_sale_ver)
    if sd is None and sale_snap.status == "active":
        has_sale_iface = any("nft_sale" in str(i).lower() for i in sale_snap.interfaces)
        if allow_get_method_fallback or has_sale_iface:
            sd = parse_get_sale_data_stack(ctx.run_get_method(sale_addr, "get_sale_data"))
    if sd is None:
        return []

    findings: list[Finding] = []
    nft_norm = safe_normalize(sd.nft)
    owner_norm = safe_normalize(sd.owner)
    affected = (sale_addr, nft_norm) if nft_norm else (sale_addr,)

    # 1. Invalid workchain target inside storage (dangerous even on pending/uninitialized contracts)
    bad_wc = find_invalid_workchain(sd)
    if bad_wc is not None:
        field_name, raw_target, wc = bad_wc
        findings.append(
            Finding(
                detector_id="sig_sale_storage_audit",
                detector_kind=DetectorKind.SIGNATURE,
                rule_code="invalid_workchain_storage",
                title=f"Sale contract ({sd.version}) targets invalid workchain {wc}",
                summary=(
                    f"Storage field '{field_name}' points to non-existent workchain {wc}, "
                    "which can trap payouts or break settlement."
                ),
                confidence=1.0,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                affected_addresses=affected,
                attacker_addresses=(owner_norm,) if owner_norm else (),
                evidence={
                    "contract": sale_addr,
                    "sale_version": sd.version,
                    "field": field_name,
                    "raw_address": raw_target,
                    "workchain": wc,
                },
            )
        )

    # Inactive/sold/cancelled/uninitialized sales do not pose active listing risk
    if sd.complete or (from_trace is None and sale_snap.status != "active"):
        return findings

    # 2. Untrusted marketplace / fake or attacker fee wallet inside open-source sale bytecode
    mp_reason = check_untrusted_marketplace(sd, ctx.registry)
    if mp_reason is not None:
        suspect_list: list[str] = []
        for candidate in (owner_norm, safe_normalize(sd.marketplace), safe_normalize(sd.fee_wallet)):
            if candidate and candidate not in suspect_list:
                if ctx.registry.lookup_marketplace_role(candidate) is None:
                    suspect_list.append(candidate)
        conf = (
            0.95
            if mp_reason in ("seller_is_marketplace", "seller_is_fee_wallet", "attacker_fee_wallet")
            else 0.85
        )
        findings.append(
            Finding(
                detector_id="sig_sale_storage_audit",
                detector_kind=DetectorKind.SIGNATURE,
                rule_code="fake_marketplace_storage",
                title=f"Untrusted marketplace control in {sd.version} sale ({mp_reason})",
                summary=(
                    f"Open-source {sd.version} sale contract lists price {format_ton(sd.nano)} TON "
                    f"under unverified admin/fee control ({mp_reason})."
                ),
                confidence=conf,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                affected_addresses=affected,
                attacker_addresses=tuple(suspect_list),
                evidence={
                    "contract": sale_addr,
                    "sale_version": sd.version,
                    "reason": mp_reason,
                    "marketplace": sd.marketplace,
                    "fee_wallet": sd.fee_wallet,
                    "seller": sd.owner,
                    "price_nano": sd.nano,
                },
            )
        )

    if nft_norm is None:
        return findings

    # 3 & 4. Live NFT escrow custody + hidden Teleitem auction lock
    if from_trace is not None and not from_trace.is_complete:
        return findings

    check_live_custody = True
    if from_trace is not None:
        live_snap = live_sale_snap if live_sale_snap is not None else ctx.get_account_state(sale_addr)
        if known_sale_ver is not None:
            live_sd = (
                decode_sale(live_snap.data_boc, known_sale_ver)
                if live_snap is not None and live_snap.status == "active"
                else None
            )
        elif sd.version == "unknown_get_sale_data":
            # `get_sale_data` already queried live on-chain state
            live_sd = sd
        else:
            live_sd = None
        check_live_custody = bool(live_sd is not None and not live_sd.complete)

        # Historical offline guard: genuine Fragment gift_v1 deploys in state=0 and flips to
        # state=1 only upon receiving `ownership_assigned` (0x05138d91) from the NFT.
        if not check_live_custody and sd.version == "gift_v1" and sd.state_raw == 1:
            if _gift_v1_deployed_active_without_custody(from_trace, sale_addr, nft_norm):
                findings.append(
                    Finding(
                        detector_id="sig_sale_storage_audit",
                        detector_kind=DetectorKind.SIGNATURE,
                        rule_code="phantom_nft_listing",
                        title="Phantom gift_v1 sale deployed active without NFT custody",
                        summary=(
                            f"gift_v1 contract was deployed directly in state=1 ({format_ton(sd.nano)} TON) "
                            "without receiving ownership_assigned (0x05138d91) from the NFT."
                        ),
                        confidence=0.95,
                        mc_seqno=mc_seqno,
                        trace_id=trace_id,
                        tx_hashes=tx_hashes,
                        affected_addresses=affected,
                        attacker_addresses=(owner_norm,) if owner_norm else (),
                        evidence={
                            "contract": sale_addr,
                            "sale_version": sd.version,
                            "nft": nft_norm,
                            "seller": owner_norm,
                            "price_nano": sd.nano,
                            "historical_direct_state1_deploy": True,
                        },
                    )
                )
            return findings

    if not check_live_custody:
        return findings

    now_ts = ref_utime if ref_utime is not None else _trace_ref_utime(from_trace)
    nft_snap = ctx.get_account_state(nft_norm)

    # Uninitialized / non-existent / frozen NFT target is a guaranteed phantom listing
    if nft_snap is not None and nft_snap.status in _UNINIT_STATUSES:
        findings.append(
            _phantom_finding(
                sd=sd,
                sale_addr=sale_addr,
                nft_norm=nft_norm,
                owner_norm=owner_norm,
                affected=affected,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                actual_owner=None,
                actual_status=nft_snap.status,
            )
        )
        return findings

    td = None
    nft_item_boc = None
    if nft_snap is not None and nft_snap.data_boc:
        nft_code = ctx.registry.lookup_code(nft_snap.code_hash)
        if nft_code is not None and nft_code.contract_type == "telemint":
            td = decode_telemint(nft_snap.data_boc)
        elif nft_code is not None and nft_code.contract_type == "nft_item":
            nft_item_boc = decode_nft_item(nft_snap.data_boc)

    # Uninitialized Teleitem or TEP-62 NftItem cannot transfer ownership
    if (td is not None and not td.initialized) or (
        nft_item_boc is not None and not nft_item_boc.initialized
    ):
        findings.append(
            _phantom_finding(
                sd=sd,
                sale_addr=sale_addr,
                nft_norm=nft_norm,
                owner_norm=owner_norm,
                affected=affected,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                actual_owner=None,
                actual_status="uninitialized_storage",
            )
        )
        return findings

    # Teleitem auction lock check (ignore expired no-bid auctions that auto-clear in Teleitem)
    if td is not None and td.has_auction:
        expired_no_bids = (
            td.last_bid_nano == 0 and td.end_time > 0 and now_ts >= td.end_time
        )
        if not expired_no_bids:
            findings.append(
                Finding(
                    detector_id="sig_sale_storage_audit",
                    detector_kind=DetectorKind.SIGNATURE,
                    rule_code="hidden_auction_lock",
                    title=f"Active {sd.version} sale references auction-locked Teleitem NFT",
                    summary=(
                        f"Sale contract lists NFT for {format_ton(sd.nano)} TON while Teleitem "
                        "storage has an active auction lock (buying pays seller and bounces "
                        "transfer with exit=214)."
                    ),
                    confidence=1.0,
                    mc_seqno=mc_seqno,
                    trace_id=trace_id,
                    tx_hashes=tx_hashes,
                    affected_addresses=affected,
                    attacker_addresses=(owner_norm,) if owner_norm else (),
                    evidence={
                        "contract": sale_addr,
                        "sale_version": sd.version,
                        "nft": nft_norm,
                        "seller": owner_norm,
                        "price_nano": sd.nano,
                        "teleitem_end_time": td.end_time,
                        "teleitem_last_bid_nano": td.last_bid_nano,
                        "teleitem_beneficiary": td.beneficiary,
                        "teleitem_owner": td.owner,
                    },
                )
            )

    # Prefer direct `/accountStates` BoC owner (consistent view with `sale_addr`, zero indexer lag)
    boc_owner: str | None = None
    if td is not None:
        boc_owner = safe_normalize(td.owner)
    elif nft_item_boc is not None:
        boc_owner = safe_normalize(nft_item_boc.owner)

    live_nft_owner = boc_owner
    used_indexer_fallback = False
    if live_nft_owner is None:
        nft_items = ctx.get_nft_items([nft_norm])
        item = nft_items.get(nft_norm)
        if isinstance(item, dict):
            live_nft_owner = safe_normalize(item.get("owner_address"))
            used_indexer_fallback = True
    if live_nft_owner is None:
        # Selective read-only TVM getter fallback for unknown/unindexed NFT contracts
        nft_gm = parse_get_nft_data_stack(ctx.run_get_method(nft_norm, "get_nft_data"))
        if nft_gm is not None:
            if not nft_gm.initialized:
                findings.append(
                    _phantom_finding(
                        sd=sd,
                        sale_addr=sale_addr,
                        nft_norm=nft_norm,
                        owner_norm=owner_norm,
                        affected=affected,
                        mc_seqno=mc_seqno,
                        trace_id=trace_id,
                        tx_hashes=tx_hashes,
                        actual_owner=None,
                        actual_status="uninitialized_get_nft_data",
                    )
                )
                return findings
            live_nft_owner = nft_gm.owner_address
            used_indexer_fallback = False

    if live_nft_owner is not None and live_nft_owner != sale_addr:
        # Suppress `/nft/items` indexer-lag FP if this trace just delivered ownership_assigned to sale_addr
        if used_indexer_fallback and from_trace is not None:
            if _trace_delivered_nft_to_sale(from_trace, sale_addr, nft_norm):
                return findings
        findings.append(
            _phantom_finding(
                sd=sd,
                sale_addr=sale_addr,
                nft_norm=nft_norm,
                owner_norm=owner_norm,
                affected=affected,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                actual_owner=live_nft_owner,
                actual_status=nft_snap.status if nft_snap else None,
            )
        )

    return findings


def _phantom_finding(
    *,
    sd: SaleDetails,
    sale_addr: str,
    nft_norm: str,
    owner_norm: str | None,
    affected: tuple[str, ...],
    mc_seqno: int | None,
    trace_id: str | None,
    tx_hashes: tuple[str, ...],
    actual_owner: str | None,
    actual_status: str | None,
) -> Finding:
    reason_desc = (
        f"NFT status is '{actual_status}' (not an initialized contract)"
        if actual_owner is None and actual_status
        else "actual on-chain NFT owner is not the sale contract"
    )
    return Finding(
        detector_id="sig_sale_storage_audit",
        detector_kind=DetectorKind.SIGNATURE,
        rule_code="phantom_nft_listing",
        title=f"Phantom {sd.version} listing: NFT is NOT held by sale contract",
        summary=(
            f"Active {sd.version} contract lists NFT for {format_ton(sd.nano)} TON, "
            f"but {reason_desc} (buying pays seller and fails NFT transfer)."
        ),
        confidence=1.0,
        mc_seqno=mc_seqno,
        trace_id=trace_id,
        tx_hashes=tx_hashes,
        affected_addresses=affected,
        attacker_addresses=(owner_norm,) if owner_norm else (),
        evidence={
            "contract": sale_addr,
            "sale_version": sd.version,
            "nft": nft_norm,
            "seller": owner_norm,
            "actual_nft_owner": actual_owner,
            "actual_nft_status": actual_status,
            "price_nano": sd.nano,
        },
    )


def _trace_ref_utime(trace: TraceRecord | None) -> int:
    if trace is not None and trace.transactions:
        max_now = max((tx.now for tx in trace.transactions.values()), default=0)
        if max_now > 0:
            return max_now
    return int(time.time())


def _trace_delivered_nft_to_sale(trace: TraceRecord, sale_addr: str, nft_addr: str) -> bool:
    """True if `trace` delivered `ownership_assigned` from `nft_addr` to `sale_addr` without leaving."""
    delivered = False
    left_after = False
    for tx in trace.ordered_transactions():
        if (
            tx.account == sale_addr
            and not tx.aborted
            and not tx.compute_failed
            and tx.in_msg is not None
            and tx.in_msg.source == nft_addr
            and tx.in_msg.opcode == OP_OWNERSHIP_ASSIGNED
        ):
            delivered = True
        if (
            delivered
            and tx.account == sale_addr
            and not tx.aborted
            and not tx.compute_failed
            and any(
                m.destination == nft_addr and m.opcode == OP_NFT_TRANSFER for m in tx.out_msgs
            )
        ):
            left_after = True
    return delivered and not left_after


def _gift_v1_deployed_active_without_custody(
    trace: TraceRecord, sale_addr: str, nft_addr: str
) -> bool:
    deployed_here = any(
        tx.account == sale_addr and tx.is_deploy for tx in trace.transactions.values()
    )
    if not deployed_here:
        return False
    if _trace_delivered_nft_to_sale(trace, sale_addr, nft_addr):
        return False
    for act in trace.actions:
        if act.action_type == "nft_transfer" and act.success:
            d = act.details
            if (
                safe_normalize(d.get("nft_item")) == nft_addr
                and safe_normalize(d.get("new_owner")) == sale_addr
            ):
                return False
    return True


def _extract_trace_candidates(
    trace: TraceRecord,
    ctx: ScanContext,
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    """Collect candidate sale contracts from one trace, using StateInit BoC when data_boc_after is null."""
    candidates: dict[str, dict[str, Any]] = {}
    need_fetch: set[str] = set()

    for tx in trace.ordered_transactions():
        code_hash = tx.code_hash_after
        data_boc = tx.data_boc_after
        data_cell: Cell | None = None

        # On real Toncenter /traces, data_boc_after is often null; recover StateInit Cell on deploys
        # without ever calling `to_boc()` (safe against shared-ref DAG bombs).
        if tx.is_deploy and tx.in_msg is not None and tx.in_msg.init_state_boc:
            if not code_hash or not data_boc:
                si_code_hash, si_data_cell = extract_state_init_cells(tx.in_msg.init_state_boc)
                code_hash = code_hash or si_code_hash
                if not data_boc and si_data_cell is not None:
                    data_cell = si_data_cell

        code_entry = ctx.registry.lookup_code(code_hash)
        if (
            code_entry is not None
            and code_entry.contract_type == "fixprice_sale"
            and code_entry.version in SALE_VERSIONS
        ):
            entry = candidates.setdefault(
                tx.account,
                {"tx_hashes": [], "code_hash": code_hash, "data_boc": None, "data_cell": None},
            )
            entry["tx_hashes"].append(tx.tx_hash)
            if data_boc:
                entry["data_boc"] = data_boc
            if data_cell is not None:
                entry["data_cell"] = data_cell
            need_fetch.add(tx.account)
        elif tx.is_deploy and code_entry is None:
            ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
            is_non_sale_iface = any(
                tag in str(i).lower()
                for i in ifaces
                for tag in ("wallet_", "tg_wallet", "jetton_", "nft_item", "nft_collection", "teleitem")
            )
            if not is_non_sale_iface:
                entry = candidates.setdefault(
                    tx.account,
                    {
                        "tx_hashes": [],
                        "code_hash": code_hash,
                        "data_boc": data_boc,
                        "data_cell": data_cell,
                        "sale_hint": any("nft_sale" in str(i).lower() for i in ifaces),
                    },
                )
                entry["tx_hashes"].append(tx.tx_hash)
                need_fetch.add(tx.account)
        else:
            ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
            if any("nft_sale" in str(i).lower() for i in ifaces):
                entry = candidates.setdefault(
                    tx.account,
                    {
                        "tx_hashes": [],
                        "code_hash": code_hash,
                        "data_boc": data_boc,
                        "data_cell": data_cell,
                        "sale_hint": True,
                    },
                )
                entry["tx_hashes"].append(tx.tx_hash)
                entry["sale_hint"] = True
                need_fetch.add(tx.account)

    for act in trace.actions:
        if act.action_type in _LISTING_ACTION_TYPES:
            d = act.details
            sale_addr = safe_normalize(
                d.get("sale") or d.get("sale_address") or d.get("sale_contract")
            )
            if sale_addr:
                entry = candidates.setdefault(
                    sale_addr,
                    {
                        "tx_hashes": [],
                        "code_hash": None,
                        "data_boc": None,
                        "data_cell": None,
                        "sale_hint": True,
                    },
                )
                entry["sale_hint"] = True
                need_fetch.add(sale_addr)

    return candidates, need_fetch


class SaleStorageAuditDetector(BaseDetector):
    """Block-batched detector auditing fixed-price NFT sale storage BoCs across all traces."""

    detector_id = "sig_sale_storage_audit"
    kind = DetectorKind.SIGNATURE
    block_level = True
    description = (
        "Audits fixed-price NFT sale storage BoCs (v2-v4r1/gift_v1) for phantom listings, "
        "hidden Teleitem auction locks, untrusted marketplace admins, and invalid workchains"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        dummy_block = BlockBatch(mc_seqno=trace.mc_seqno or 0, traces=(trace,))
        return self.analyze_block(dummy_block, ctx)

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        # Pass 1: collect candidate sale addresses across the ENTIRE block
        per_trace_candidates: list[tuple[TraceRecord, dict[str, dict[str, Any]]]] = []
        all_sale_addrs: set[str] = set()
        for trace in block.traces:
            cands, need_fetch = _extract_trace_candidates(trace, ctx)
            if cands:
                per_trace_candidates.append((trace, cands))
                all_sale_addrs.update(need_fetch)

        if not per_trace_candidates:
            return []

        # Pass 2: ONE batched `/accountStates` call for all candidate sales in the block
        live_sales = ctx.get_account_states(sorted(all_sale_addrs)) if all_sale_addrs else {}

        # Pass 3: decode active live sales and collect ONLY NFTs that need live custody/auction checks
        resolved_per_trace: list[
            tuple[
                TraceRecord,
                list[tuple[str, AccountSnapshot, AccountSnapshot | None, SaleDetails | None, tuple[str, ...]]],
            ]
        ] = []
        all_nft_addrs: set[str] = set()

        for trace, cands in per_trace_candidates:
            resolved_sales: list[
                tuple[str, AccountSnapshot, AccountSnapshot | None, SaleDetails | None, tuple[str, ...]]
            ] = []
            for sale_addr, info in cands.items():
                live_snap = live_sales.get(sale_addr)
                code_hash = info["code_hash"] or (live_snap.code_hash if live_snap else None)
                code_entry = ctx.registry.lookup_code(code_hash)
                known_sale = (
                    code_entry is not None
                    and code_entry.contract_type == "fixprice_sale"
                    and code_entry.version in SALE_VERSIONS
                )
                data_boc = info["data_boc"]
                data_cell = info["data_cell"]
                live_sd: SaleDetails | None = None
                preparsed: SaleDetails | None = None
                if known_sale:
                    assert code_entry is not None
                    live_sd = (
                        decode_sale(live_snap.data_boc, code_entry.version)
                        if live_snap is not None and live_snap.status == "active" and live_snap.data_boc
                        else None
                    )
                    if data_boc:
                        preparsed = decode_sale(data_boc, code_entry.version)
                    elif data_cell is not None:
                        si_sd = decode_sale_cell(data_cell, code_entry.version)
                        # Single-trace deploy-then-activate listings have a pending StateInit
                        # (owner=addr_none / state=0) while live_snap holds the activated terms;
                        # prefer active live_sd there, keeping StateInit for historical cancelled deploys.
                        if live_sd is not None and not live_sd.complete and (
                            si_sd is None or si_sd.complete or len(info["tx_hashes"]) > 1
                        ):
                            preparsed = live_sd
                            data_boc = live_snap.data_boc if live_snap else None
                        else:
                            preparsed = si_sd
                    elif live_sd is not None:
                        preparsed = live_sd
                        data_boc = live_snap.data_boc if live_snap else None
                else:
                    # Unknown-bytecode sale contract: selectively probe `get_sale_data` when hinted
                    live_ifaces = live_snap.interfaces if live_snap is not None else ()
                    is_hinted_sale = bool(info.get("sale_hint")) or any(
                        "nft_sale" in str(i).lower() for i in live_ifaces
                    )
                    if (
                        is_hinted_sale
                        and live_snap is not None
                        and live_snap.status == "active"
                    ):
                        live_sd = parse_get_sale_data_stack(
                            ctx.run_get_method(sale_addr, "get_sale_data")
                        )
                        preparsed = live_sd
                if preparsed is None:
                    continue
                snap_for_audit = AccountSnapshot(
                    address=sale_addr,
                    status=live_snap.status if live_snap else "active",
                    balance_nano=live_snap.balance_nano if live_snap else 0,
                    code_hash=code_hash,
                    data_boc=data_boc,
                    interfaces=live_snap.interfaces if live_snap else (),
                )
                # Only prefetch live NFT if the sale is STILL live & active (avoid wasting RPC on sold/cancelled!)
                if trace.is_complete and live_sd is not None and not live_sd.complete:
                    nft_norm = safe_normalize(live_sd.nft)
                    if nft_norm:
                        all_nft_addrs.add(nft_norm)
                resolved_sales.append(
                    (
                        sale_addr,
                        snap_for_audit,
                        live_snap,
                        preparsed,
                        tuple(dict.fromkeys(info["tx_hashes"])),
                    )
                )
            if resolved_sales:
                resolved_per_trace.append((trace, resolved_sales))

        if not resolved_per_trace:
            return []

        # Pass 4: ONE batched `/accountStates` call for all active NFTs + ONE `/nft/items` fallback if needed
        if all_nft_addrs:
            nft_snaps = ctx.get_account_states(sorted(all_nft_addrs))
            need_indexer: list[str] = []
            for addr in sorted(all_nft_addrs):
                ns = nft_snaps.get(addr)
                if ns is not None and ns.status in _UNINIT_STATUSES:
                    continue
                if ns is not None and ns.data_boc:
                    nce = ctx.registry.lookup_code(ns.code_hash)
                    if nce is not None and nce.contract_type in ("telemint", "nft_item"):
                        continue
                need_indexer.append(addr)
            if need_indexer:
                ctx.get_nft_items(need_indexer)

        # Pass 5: run audits with per-trace fault isolation (still propagating ToncenterError!)
        findings: list[Finding] = []
        for trace, resolved_sales in resolved_per_trace:
            try:
                for sale_addr, snap_for_audit, live_snap, preparsed, tx_hashes in resolved_sales:
                    findings.extend(
                        audit_sale_contract(
                            sale_addr,
                            snap_for_audit,
                            ctx,
                            mc_seqno=trace.mc_seqno,
                            trace_id=trace.trace_id,
                            tx_hashes=tx_hashes,
                            from_trace=trace,
                            live_sale_snap=live_snap,
                            preparsed_sale=preparsed,
                        )
                    )
            except ToncenterError:
                raise
            except Exception as exc:
                logger.exception(
                    "sig_sale_storage_audit failed on trace %s (block %s)",
                    trace.trace_id,
                    block.mc_seqno,
                )
                ctx.report_error(
                    self.detector_id,
                    f"trace:{trace.trace_id}",
                    f"{type(exc).__name__}: {exc}",
                )
        return findings
