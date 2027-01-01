"""Signature detector: counterfeit Jetton impersonation & malicious TEP-74 Jetton wallets.

Runs as a `block_level = True` plugin batching all non-verified Jetton Master lookups in a
single `/jetton/masters` RPC call (plus at most one `/accountStates` call for suspicious wallets
or unindexed masters), avoiding false-positive storms on legitimate meme coins or Tact wallets.

Detects:
- `fake_token_impersonation`: non-verified Jetton Master spoofing the symbol, alias, or name
  (including Cyrillic/Greek/Armenian homoglyphs, decorations like `USDT✓`/`USDT™`/`🟢USDT`,
  and unindexed on-chain TEP-64 BoCs) of a canonical token in `registry/trusted_tokens.json`.
- `suspicious_jetton_wallet`: concrete malicious Jetton wallet behavior or high-signal risk:
  1. Toncenter indexer explicitly marks a non-verified master `is_scam=True`;
  2. Non-standard Jetton wallet code + active non-zero admin + corroborating risk signal;
  3. Trace-level Jetton wallet honeypot exploits on non-standard wallets:
     - silent blackhole `0x0f8a7ea5` transfer (owner transfer succeeds with exit=0 without
       emitting `internal_transfer` 0x178d4519 / `burn_notification` / `transfer_notification`,
       nor a verified net native-TON unwrap `0x01f3835d` to `dst_owner`);
     - hidden TON siphon (>= 0.05 TON routed to an unrelated third party during `0x0f8a7ea5`,
       even when disguised with `0xd53276db` excesses opcode!);
     - custom sell-block / transfer-lock rejection (owner has sufficient token balance AND
       attached TON >= `forward_ton_amount + 0.05 TON`, yet rejected with custom exit code).
"""

from __future__ import annotations

import logging
import re
from typing import Any

from trapwatch_ton.decoders.boc_utils import (
    extract_state_init_cells,
    parse_tep74_transfer_body_full,
)
from trapwatch_ton.decoders.jetton_data import (
    JettonMasterDetails,
    decode_jetton_master,
    decode_jetton_master_cell,
    decode_jetton_wallet,
)
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    msg_dedup_key,
)
from trapwatch_ton.models import (
    AccountSnapshot,
    BlockBatch,
    DetectorKind,
    Finding,
    MessageRecord,
    TraceRecord,
    TransactionRecord,
)
from trapwatch_ton.registry.loader import TrustedTokenEntry, VerifiedRegistry
from trapwatch_ton.ton import untrusted
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.client import ToncenterError
from trapwatch_ton.ton.units import format_ton

logger = logging.getLogger(__name__)

OP_JETTON_TRANSFER = "0x0f8a7ea5"
OP_JETTON_INTERNAL_TRANSFER = "0x178d4519"
OP_JETTON_TRANSFER_NOTIFICATION = "0x7362d09c"
OP_JETTON_BURN_NOTIFICATION = "0x7bdd97de"
OP_PTON_TON_TRANSFER = "0x01f3835d"
OP_EXCESSES = "0xd53276db"

MIN_WALLET_SIPHON_NANO = 50_000_000  # 0.05 TON
MIN_TRANSFER_GAS_NANO = 50_000_000  # 0.05 TON
MIN_PTON_UNWRAP_NET_NANO = 10_000_000  # 0.01 TON minimum net release for uncataloged pTON unwrap
_ZERO_ADDR = "0:" + ("0" * 64)

# Standard TEP-74 / Tact Jetton wallet user-error exit codes (NOT sell-block honeypots)
_STANDARD_JETTON_ERROR_CODES = frozenset({45, 74, 75, 333, 705, 706, 707, 708, 709, 710, 711})

# After homoglyph folding to ASCII, strip all non-alphanumeric symbol/emoji/badge decorations
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")


def normalize_token_key(text: str | None, *, strip_spaces: bool = True) -> str:
    """Fold homoglyphs, strip invisible/badge/emoji chars, and uppercase for spoof matching."""
    if not text:
        return ""
    # Strip badge/emoji/trademark symbols before NFKC folding (e.g. ™ -> TM)
    cleaned_raw = re.sub(r"[™®©✓✔☑✅❌★☆🟢🔴🔵🟡💎🔥🚀]+", "", text)
    folded = untrusted.fold_homoglyphs(cleaned_raw).strip()
    if strip_spaces:
        return _NON_ALNUM_RE.sub("", folded).upper()
    return " ".join(_NON_ALNUM_RE.sub(" ", folded).split()).upper()


def match_impersonated_token(
    master_addr: str,
    *,
    symbol: str | None,
    name: str | None,
    registry: VerifiedRegistry,
) -> tuple[TrustedTokenEntry, str] | None:
    """Return `(impersonated_token, match_reason)` if `master_addr` spoofs a verified token."""
    norm_master = safe_normalize(master_addr)
    if not norm_master or norm_master in registry.tokens_by_address:
        return None

    sym_key = normalize_token_key(symbol, strip_spaces=True)
    name_key = normalize_token_key(name, strip_spaces=False)
    name_compact = normalize_token_key(name, strip_spaces=True)

    for token in registry.tokens_by_address.values():
        official_syms = {normalize_token_key(token.symbol, strip_spaces=True)}
        official_names = {normalize_token_key(token.name, strip_spaces=False)}
        for alias in token.aliases:
            ak = normalize_token_key(alias, strip_spaces=True)
            if ak:
                official_syms.add(ak)
            an = normalize_token_key(alias, strip_spaces=False)
            if an:
                official_names.add(an)

        if sym_key and sym_key in official_syms:
            return token, "symbol_match"
        if name_key and name_key in official_names:
            return token, "name_match"
        if name_compact and name_compact in official_syms and len(name_compact) >= 4:
            return token, "name_matches_symbol"

    return None


def audit_jetton_master(
    master_addr: str,
    *,
    master_info: dict[str, Any] | None,
    snap: AccountSnapshot | None,
    ctx: ScanContext,
    mc_seqno: int | None = None,
    trace_id: str | None = None,
    tx_hashes: tuple[str, ...] = (),
    preparsed_boc: JettonMasterDetails | None = None,
) -> list[Finding]:
    """Audit a single Jetton Master for ticker impersonation and high-signal wallet risks."""
    norm_master = safe_normalize(master_addr)
    if not norm_master or norm_master in ctx.registry.tokens_by_address:
        return []

    boc_details = preparsed_boc
    if boc_details is None and snap is not None and snap.data_boc:
        boc_details = decode_jetton_master(snap.data_boc)

    meta = _merge_master_metadata(master_info, boc_details)
    symbol = meta["symbol"]
    name = meta["name"]
    description = meta["description"]
    uri = meta["uri"]
    admin_addr = meta["admin_address"]
    wallet_code_hash = meta["jetton_wallet_code_hash"]
    is_scam = meta["is_scam"]

    untrusted_fields = untrusted.sanitize_mapping(
        {
            "symbol": symbol,
            "name": name,
            "description": description,
            "uri": uri,
        }
    )

    findings: list[Finding] = []
    impersonated = match_impersonated_token(
        norm_master, symbol=symbol, name=name, registry=ctx.registry
    )

    if impersonated is not None:
        target_token, match_reason = impersonated
        has_homoglyphs = bool(
            (symbol and untrusted.has_confusable_homoglyphs(symbol))
            or (name and untrusted.has_confusable_homoglyphs(name))
        )
        confidence = 1.0 if (is_scam or has_homoglyphs) else 0.95
        attackers = (admin_addr,) if _is_active_admin(admin_addr) else ()
        findings.append(
            Finding(
                detector_id="sig_suspicious_jetton",
                detector_kind=DetectorKind.SIGNATURE,
                rule_code="fake_token_impersonation",
                title=f"Counterfeit {target_token.symbol} Jetton impersonation ({match_reason})",
                summary=(
                    f"Unverified Jetton Master impersonates canonical {target_token.symbol} "
                    f"({target_token.name}) using a non-canonical master address."
                ),
                confidence=confidence,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                affected_addresses=(norm_master,),
                attacker_addresses=attackers,
                evidence={
                    "jetton_master": norm_master,
                    "impersonated_symbol": target_token.symbol,
                    "official_master": target_token.address,
                    "match_reason": match_reason,
                    "has_confusable_homoglyphs": has_homoglyphs,
                    "admin_address": admin_addr,
                    "jetton_wallet_code_hash": wallet_code_hash,
                    "is_verified_wallet_code": ctx.registry.is_verified_jetton_wallet_code(
                        wallet_code_hash
                    ),
                    "indexer_scam_flag": is_scam,
                },
                untrusted_text=untrusted_fields,
            )
        )

    is_verified_wallet = ctx.registry.is_verified_jetton_wallet_code(wallet_code_hash)
    active_admin = _is_active_admin(admin_addr)
    admin_is_attacker = active_admin and ctx.is_known_attacker(admin_addr)
    meta_phishing_flags = any(
        any(f in entry["flags"] for f in ("phishing_migration_wording", "mixed_script_homoglyphs"))
        for entry in untrusted_fields.values()
    )

    wallet_risk_reasons: list[str] = []
    if is_scam:
        wallet_risk_reasons.append("indexer_scam_flag")
    if wallet_code_hash and not is_verified_wallet and active_admin:
        if admin_is_attacker:
            wallet_risk_reasons.append("nonstandard_wallet_with_known_attacker_admin")
        if impersonated is not None:
            wallet_risk_reasons.append("nonstandard_wallet_on_impersonated_token")
        if meta_phishing_flags:
            wallet_risk_reasons.append("nonstandard_wallet_with_phishing_metadata")

    if wallet_risk_reasons:
        confidence = 0.95 if (is_scam or admin_is_attacker) else 0.85
        attackers = (admin_addr,) if active_admin else ()
        findings.append(
            Finding(
                detector_id="sig_suspicious_jetton",
                detector_kind=DetectorKind.SIGNATURE,
                rule_code="suspicious_jetton_wallet",
                title=(
                    f"Suspicious Jetton wallet configuration ({', '.join(wallet_risk_reasons[:2])})"
                ),
                summary=(
                    f"Unverified Jetton Master exhibits high-risk wallet/admin signals "
                    f"({', '.join(wallet_risk_reasons)})."
                ),
                confidence=confidence,
                mc_seqno=mc_seqno,
                trace_id=trace_id,
                tx_hashes=tx_hashes,
                affected_addresses=(norm_master,),
                attacker_addresses=attackers,
                evidence={
                    "jetton_master": norm_master,
                    "reasons": wallet_risk_reasons,
                    "admin_address": admin_addr,
                    "active_admin": active_admin,
                    "jetton_wallet_code_hash": wallet_code_hash,
                    "is_verified_wallet_code": is_verified_wallet,
                    "indexer_scam_flag": is_scam,
                },
                untrusted_text=untrusted_fields,
            )
        )

    return findings


class SuspiciousJettonDetector(BaseDetector):
    """Block-batched detector for fake Jetton impersonation and malicious TEP-74 wallets."""

    detector_id = "sig_suspicious_jetton"
    kind = DetectorKind.SIGNATURE
    block_level = True
    description = (
        "Detects counterfeit Jetton impersonation (including homoglyphs) and malicious "
        "non-standard TEP-74 Jetton wallets (silent blackholes, TON siphons, sell-locks)"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        dummy_block = BlockBatch(mc_seqno=trace.mc_seqno or 0, traces=(trace,))
        return self.analyze_block(dummy_block, ctx)

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        # Pass 1: gather non-verified Jetton masters and suspicious Jetton wallet txs across block
        per_trace_masters: list[tuple[TraceRecord, dict[str, dict[str, Any]]]] = []
        all_masters: set[str] = set()
        masters_need_snap: set[str] = set()

        per_trace_wallet_cands: list[tuple[TraceRecord, list[dict[str, Any]]]] = []
        wallets_need_snap: set[str] = set()

        for trace in block.traces:
            if not trace.is_complete:
                continue
            trace_masters: dict[str, dict[str, Any]] = {}

            for act in trace.actions:
                d = act.details
                if act.action_type in ("jetton_transfer", "jetton_mint", "jetton_burn"):
                    master = safe_normalize(
                        d.get("asset") or d.get("jetton") or d.get("jetton_master")
                    )
                    if master and master not in ctx.registry.tokens_by_address:
                        trace_masters.setdefault(master, {"tx_hashes": [], "boc": None})
                        all_masters.add(master)
                elif act.action_type == "jetton_swap":
                    for key in ("asset_in", "asset_out"):
                        master = safe_normalize(d.get(key))
                        if master and master not in ctx.registry.tokens_by_address:
                            trace_masters.setdefault(master, {"tx_hashes": [], "boc": None})
                            all_masters.add(master)

            for tx in trace.ordered_transactions():
                ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
                # Exclude DEX pools / routers / infrastructure carrying jetton_master LP interfaces
                non_jm_ifaces = [i for i in ifaces if str(i).lower() != "jetton_master"]
                if ctx.registry.is_safe_infrastructure(tx.account, interfaces=non_jm_ifaces):
                    continue
                is_master_iface = any(str(i).lower() == "jetton_master" for i in ifaces)
                boc_parsed: JettonMasterDetails | None = None
                if tx.data_boc_after:
                    boc_parsed = decode_jetton_master(tx.data_boc_after)
                elif tx.is_deploy and tx.in_msg is not None and tx.in_msg.init_state_boc:
                    _ch, data_cell = extract_state_init_cells(tx.in_msg.init_state_boc)
                    if data_cell is not None:
                        boc_parsed = decode_jetton_master_cell(data_cell)

                if (is_master_iface or (boc_parsed is not None and boc_parsed.symbol)) and (
                    tx.account not in ctx.registry.tokens_by_address
                ):
                    entry = trace_masters.setdefault(tx.account, {"tx_hashes": [], "boc": None})
                    entry["tx_hashes"].append(tx.tx_hash)
                    if boc_parsed is not None:
                        entry["boc"] = boc_parsed
                    all_masters.add(tx.account)

            if trace_masters:
                per_trace_masters.append((trace, trace_masters))

            wallet_cands = _extract_suspicious_wallet_txs(trace, ctx)
            if wallet_cands:
                per_trace_wallet_cands.append((trace, wallet_cands))
                for cand in wallet_cands:
                    wallets_need_snap.add(cand["wallet"])

        if not per_trace_masters and not per_trace_wallet_cands:
            return []

        # Pass 2: ONE batched `/jetton/masters` + ONE batched `/accountStates` call for the whole block
        master_infos = ctx.get_jetton_masters(sorted(all_masters)) if all_masters else {}
        preparsed_masters = {
            m
            for _tr, tm in per_trace_masters
            for m, info in tm.items()
            if info["boc"] is not None
        }
        for m in all_masters:
            if m in preparsed_masters:
                continue
            mi = master_infos.get(m)
            has_indexed_meta = isinstance(mi, dict) and bool(
                (mi.get("metadata_token_info") or {}).get("symbol")
                or (mi.get("jetton_content") or {}).get("symbol")
            )
            if not has_indexed_meta:
                masters_need_snap.add(m)
        acct_addrs = sorted(masters_need_snap | wallets_need_snap)
        acct_snaps = ctx.get_account_states(acct_addrs) if acct_addrs else {}

        findings: list[Finding] = []

        # Pass 3A: Audit Jetton Masters (fake impersonation + scam/admin risk)
        for trace, trace_masters in per_trace_masters:
            try:
                for master_addr, info in trace_masters.items():
                    findings.extend(
                        audit_jetton_master(
                            master_addr,
                            master_info=master_infos.get(master_addr),
                            snap=acct_snaps.get(master_addr),
                            ctx=ctx,
                            mc_seqno=trace.mc_seqno,
                            trace_id=trace.trace_id,
                            tx_hashes=tuple(dict.fromkeys(info["tx_hashes"])),
                            preparsed_boc=info["boc"],
                        )
                    )
            except ToncenterError:
                raise
            except Exception as exc:
                logger.exception(
                    "sig_suspicious_jetton master audit failed on trace %s (block %s)",
                    trace.trace_id,
                    block.mc_seqno,
                )
                ctx.report_error(
                    self.detector_id,
                    f"trace:{trace.trace_id}",
                    f"{type(exc).__name__}: {exc}",
                )

        # Pass 3B: Confirm & emit trace-level malicious Jetton wallet behaviors
        for trace, wallet_cands in per_trace_wallet_cands:
            try:
                for cand in wallet_cands:
                    finding = _verify_wallet_anomaly(trace, cand, acct_snaps.get(cand["wallet"]), ctx)
                    if finding is not None:
                        findings.append(finding)
            except ToncenterError:
                raise
            except Exception as exc:
                logger.exception(
                    "sig_suspicious_jetton wallet audit failed on trace %s (block %s)",
                    trace.trace_id,
                    block.mc_seqno,
                )
                ctx.report_error(
                    self.detector_id,
                    f"trace:{trace.trace_id}",
                    f"{type(exc).__name__}: {exc}",
                )

        return findings


def _msg_matches_inbound(parent_tx: TransactionRecord, out_msg: MessageRecord, in_msg: MessageRecord) -> bool:
    if out_msg.msg_hash and in_msg.msg_hash:
        return out_msg.msg_hash == in_msg.msg_hash
    return (
        in_msg.source == parent_tx.account
        and in_msg.opcode == out_msg.opcode
        and in_msg.value_nano == out_msg.value_nano
        and in_msg.created_lt == out_msg.created_lt
    )


def _is_valid_pton_unwrap(
    trace: TraceRecord,
    tx: TransactionRecord,
    *,
    dst_owner: str | None,
    amount: int | None,
    children_map: dict[str, list[str]],
) -> bool:
    """Return True only when an uncataloged wallet emits a genuine, non-bounced native-TON unwrap.

    Requires:
    - `0x01f3835d` (STON.fi `pton::ton_transfer`) sent to `dst_owner`;
    - strict net native-TON release `out_val - in_val >= max(0.01 TON, 90% of amount)` so scam
      Jettons cannot bypass via 1-nanoTON gas deltas or 0-decimal dust amounts;
    - child delivery on `dst_owner` did not abort/fail or bounce the TON back to `tx.account`.
    """
    if dst_owner is None or amount is None or amount <= 0 or tx.in_msg is None:
        return False

    in_val = tx.in_msg.value_nano
    min_net = max(MIN_PTON_UNWRAP_NET_NANO, (amount * 9) // 10)
    child_hashes = children_map.get(tx.tx_hash, ())

    for m in tx.out_msgs:
        if m.opcode != OP_PTON_TON_TRANSFER or m.bounced or m.destination != dst_owner:
            continue
        net_released = m.value_nano - in_val
        if net_released < min_net:
            continue

        matched_children: list[TransactionRecord] = []
        for ch_hash in child_hashes:
            child = trace.transactions.get(ch_hash)
            if child is None or child.account != dst_owner or child.in_msg is None:
                continue
            if _msg_matches_inbound(tx, m, child.in_msg):
                matched_children.append(child)

        # Reject bounce-back spoofing: if child failed/aborted or emitted a bounced return, not a real unwrap
        if matched_children:
            failed_or_bounced = any(
                child.aborted
                or child.compute_failed
                or child.action_failed
                or any(o.bounced and o.destination == tx.account for o in child.out_msgs)
                for child in matched_children
            )
            if failed_or_bounced:
                continue
        elif m.bounce:
            # Bounceable unwrap with no observed delivery tx cannot be trusted as settled
            continue

        subtree = collect_subtree(trace, tx.tx_hash, children_map=children_map)
        bounced_back_to_wallet = any(
            desc.tx_hash != tx.tx_hash
            and desc.account == tx.account
            and desc.in_msg is not None
            and desc.in_msg.bounced
            and desc.in_msg.source == dst_owner
            for desc in subtree
        )
        if bounced_back_to_wallet:
            continue

        return True

    return False


def _extract_suspicious_wallet_txs(
    trace: TraceRecord,
    ctx: ScanContext,
) -> list[dict[str, Any]]:
    """Find candidate malicious TEP-74 `0x0f8a7ea5` Jetton wallet transactions in a trace."""
    known_wallets_in_trace: dict[str, str | None] = {}
    for act in trace.actions:
        if act.action_type == "jetton_transfer":
            d = act.details
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            for key in ("sender_jetton_wallet", "senders_jetton_wallet"):
                w = safe_normalize(d.get(key))
                if w:
                    known_wallets_in_trace[w] = master

    children_map: dict[str, list[str]] | None = None
    cands: list[dict[str, Any]] = []
    for tx in trace.ordered_transactions():
        if tx.in_msg is None or tx.in_msg.opcode != OP_JETTON_TRANSFER or not tx.in_msg.source:
            continue
        if tx.in_msg.bounced:
            continue
        if ctx.registry.is_verified_jetton_wallet_code(tx.code_hash_after):
            continue

        master_hint = known_wallets_in_trace.get(tx.account)
        if master_hint is not None and master_hint in ctx.registry.tokens_by_address:
            continue

        amount, dst_owner, resp_dest, fwd_ton = parse_tep74_transfer_body_full(tx.in_msg.body_boc)
        ifaces = (trace.address_book.get(tx.account) or {}).get("interfaces") or ()
        is_wallet_hint = (
            tx.account in known_wallets_in_trace
            or any("jetton_wallet" in str(i).lower() for i in ifaces)
            or (amount is not None and dst_owner is not None)
        )
        if not is_wallet_hint:
            continue

        # Case 1: Successful transfer that silently drops tokens (no internal_transfer / burn / notify)
        if not tx.aborted and not tx.compute_failed and not tx.action_failed:
            emitted_delivery = any(
                m.opcode
                in (
                    OP_JETTON_INTERNAL_TRANSFER,
                    OP_JETTON_BURN_NOTIFICATION,
                    OP_JETTON_TRANSFER_NOTIFICATION,
                )
                for m in tx.out_msgs
            )
            emitted_ton_unwrap = False
            if not emitted_delivery and any(m.opcode == OP_PTON_TON_TRANSFER for m in tx.out_msgs):
                if children_map is None:
                    children_map = build_children_map(trace)
                emitted_ton_unwrap = _is_valid_pton_unwrap(
                    trace,
                    tx,
                    dst_owner=dst_owner,
                    amount=amount,
                    children_map=children_map,
                )
            if not emitted_delivery and not emitted_ton_unwrap and (amount is None or amount > 0):
                cands.append(
                    {
                        "kind": "silent_blackhole_transfer",
                        "wallet": tx.account,
                        "tx": tx,
                        "sender": tx.in_msg.source,
                        "amount": amount,
                        "dst_owner": dst_owner,
                        "resp_dest": resp_dest,
                        "master_hint": master_hint,
                    }
                )
                continue

            # Case 2: Successful transfer that siphons >= 0.05 TON to an unrelated third party.
            # Destination-scoped opcode exemptions prevent disguising a siphon with OP_EXCESSES!
            allowed = {
                a
                for a in (tx.account, tx.in_msg.source, dst_owner, resp_dest, master_hint)
                if a
            }
            siphoned: dict[str, int] = {}
            seen_msgs: set[tuple[object, ...]] = set()
            internal_transfer_seen = False
            for msg in tx.out_msgs:
                if not msg.destination or msg.destination in allowed or msg.value_nano <= 0:
                    continue
                if msg.opcode == OP_JETTON_INTERNAL_TRANSFER and not internal_transfer_seen:
                    # Standard TEP-74 sends at most ONE internal_transfer to recipient's jetton wallet
                    internal_transfer_seen = True
                    continue
                if msg.opcode == OP_JETTON_TRANSFER_NOTIFICATION and msg.destination == dst_owner:
                    continue
                if msg.opcode == OP_JETTON_BURN_NOTIFICATION and (
                    master_hint is not None and msg.destination == master_hint
                ):
                    continue
                if msg.opcode == OP_EXCESSES and msg.destination in (tx.in_msg.source, resp_dest):
                    continue
                if ctx.registry.is_safe_infrastructure(msg.destination):
                    continue
                k = msg_dedup_key(msg, fallback_src=tx.account, fallback_dst=msg.destination)
                if k in seen_msgs:
                    continue
                seen_msgs.add(k)
                siphoned[msg.destination] = siphoned.get(msg.destination, 0) + msg.value_nano
            if sum(siphoned.values()) >= MIN_WALLET_SIPHON_NANO:
                cands.append(
                    {
                        "kind": "hidden_ton_siphon",
                        "wallet": tx.account,
                        "tx": tx,
                        "sender": tx.in_msg.source,
                        "amount": amount,
                        "dst_owner": dst_owner,
                        "resp_dest": resp_dest,
                        "master_hint": master_hint,
                        "siphoned": siphoned,
                    }
                )

        # Case 3: Custom transfer-lock / sell-block rejection with non-standard exit code
        # Require attached TON >= forward_ton_amount + MIN_TRANSFER_GAS_NANO to avoid Tact FPs!
        elif (
            tx.compute_failed
            and tx.compute_exit_code is not None
            and tx.compute_exit_code >= 100
            and tx.compute_exit_code not in _STANDARD_JETTON_ERROR_CODES
            and tx.in_msg.value_nano >= (fwd_ton or 0) + MIN_TRANSFER_GAS_NANO
            and (amount is None or amount > 0)
        ):
            cands.append(
                {
                    "kind": "custom_transfer_lock",
                    "wallet": tx.account,
                    "tx": tx,
                    "sender": tx.in_msg.source,
                    "amount": amount,
                    "dst_owner": dst_owner,
                    "resp_dest": resp_dest,
                    "master_hint": master_hint,
                    "exit_code": tx.compute_exit_code,
                    "forward_ton_amount": fwd_ton,
                }
            )

    return cands


def _verify_wallet_anomaly(
    trace: TraceRecord,
    cand: dict[str, Any],
    snap: AccountSnapshot | None,
    ctx: ScanContext,
) -> Finding | None:
    tx: TransactionRecord = cand["tx"]
    wallet_addr: str = cand["wallet"]
    code_hash = tx.code_hash_after or (snap.code_hash if snap else None)
    if ctx.registry.is_verified_jetton_wallet_code(code_hash):
        return None

    wallet_boc = (
        decode_jetton_wallet(tx.data_boc_after)
        or (decode_jetton_wallet(snap.data_boc) if snap and snap.data_boc else None)
    )
    ifaces = list((trace.address_book.get(wallet_addr) or {}).get("interfaces") or ())
    if snap is not None:
        ifaces.extend(snap.interfaces)
    confirmed_jetton_wallet = (
        wallet_boc is not None
        or cand["master_hint"] is not None
        or any("jetton_wallet" in str(i).lower() for i in ifaces)
    )
    if not confirmed_jetton_wallet:
        return None

    master = (
        safe_normalize(wallet_boc.jetton_master)
        if wallet_boc and wallet_boc.jetton_master
        else cand["master_hint"]
    )
    if master is not None and master in ctx.registry.tokens_by_address:
        return None

    kind: str = cand["kind"]
    sender: str = cand["sender"]
    amount: int | None = cand["amount"]

    if kind == "custom_transfer_lock":
        if wallet_boc is None:
            return None
        if safe_normalize(wallet_boc.owner) != sender:
            return None
        if amount is not None and wallet_boc.balance < amount:
            return None
        exit_code = int(cand["exit_code"])
        affected = (wallet_addr, master) if master else (wallet_addr,)
        return Finding(
            detector_id="sig_suspicious_jetton",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="suspicious_jetton_wallet",
            title=f"Jetton honeypot transfer-lock (non-standard wallet exit={exit_code})",
            summary=(
                f"Non-standard Jetton wallet rejected owner's transfer with custom exit={exit_code} "
                "despite sufficient token balance and gas."
            ),
            confidence=0.90,
            mc_seqno=trace.mc_seqno,
            trace_id=trace.trace_id,
            tx_hashes=(tx.tx_hash,),
            affected_addresses=affected,
            attacker_addresses=(master,) if master else (wallet_addr,),
            victim_addresses=(sender,),
            loss_nano=0,
            evidence={
                "reason": "custom_transfer_lock",
                "jetton_wallet": wallet_addr,
                "jetton_master": master,
                "wallet_code_hash": code_hash,
                "exit_code": exit_code,
                "owner_balance_raw": wallet_boc.balance,
                "attempted_amount_raw": amount,
                "forward_ton_amount_nano": cand.get("forward_ton_amount"),
            },
        )

    if kind == "hidden_ton_siphon":
        # Exclude resolved jetton master from siphoned map if master_hint was missing
        siphoned = {
            a: v for a, v in cand["siphoned"].items() if master is None or a != master
        }
        total_siphoned = sum(siphoned.values())
        if total_siphoned < MIN_WALLET_SIPHON_NANO:
            return None
        attackers = tuple(sorted(siphoned))
        affected = (wallet_addr, master) if master else (wallet_addr,)
        return Finding(
            detector_id="sig_suspicious_jetton",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="suspicious_jetton_wallet",
            title=(
                f"Malicious Jetton wallet siphoned {format_ton(total_siphoned)} TON during transfer"
            ),
            summary=(
                f"Non-standard Jetton wallet routed {format_ton(total_siphoned)} TON to an "
                "unrelated third-party address while handling TEP-74 transfer (0x0f8a7ea5)."
            ),
            confidence=0.95,
            mc_seqno=trace.mc_seqno,
            trace_id=trace.trace_id,
            tx_hashes=(tx.tx_hash,),
            affected_addresses=affected,
            attacker_addresses=attackers,
            victim_addresses=(sender,),
            loss_nano=total_siphoned,
            evidence={
                "reason": "hidden_ton_siphon",
                "jetton_wallet": wallet_addr,
                "jetton_master": master,
                "wallet_code_hash": code_hash,
                "siphoned_to": [
                    {"address": a, "value_nano": v} for a, v in sorted(siphoned.items())
                ],
            },
        )

    # silent_blackhole_transfer: if wallet storage is decoded, confirm caller is actual owner
    if wallet_boc is not None and safe_normalize(wallet_boc.owner) != sender:
        return None
    affected = (wallet_addr, master) if master else (wallet_addr,)
    return Finding(
        detector_id="sig_suspicious_jetton",
        detector_kind=DetectorKind.SIGNATURE,
        rule_code="suspicious_jetton_wallet",
        title="Malicious Jetton wallet silently swallowed transfer (no internal_transfer emitted)",
        summary=(
            "Non-standard Jetton wallet accepted TEP-74 transfer (0x0f8a7ea5, exit=0) "
            "without emitting internal_transfer (0x178d4519) or burn_notification."
        ),
        confidence=0.90,
        mc_seqno=trace.mc_seqno,
        trace_id=trace.trace_id,
        tx_hashes=(tx.tx_hash,),
        affected_addresses=affected,
        attacker_addresses=(master,) if master else (wallet_addr,),
        victim_addresses=(sender,),
        loss_nano=0,
        evidence={
            "reason": "silent_blackhole_transfer",
            "jetton_wallet": wallet_addr,
            "jetton_master": master,
            "wallet_code_hash": code_hash,
            "attempted_amount_raw": amount,
        },
    )


def _merge_master_metadata(
    master_info: dict[str, Any] | None,
    boc: JettonMasterDetails | None,
) -> dict[str, Any]:
    jc = (
        master_info.get("jetton_content")
        if isinstance(master_info, dict) and isinstance(master_info.get("jetton_content"), dict)
        else {}
    )
    ti = (
        master_info.get("metadata_token_info")
        if isinstance(master_info, dict)
        and isinstance(master_info.get("metadata_token_info"), dict)
        else {}
    )
    symbol = _first_str(ti.get("symbol"), jc.get("symbol"), boc.symbol if boc else None)
    name = _first_str(ti.get("name"), jc.get("name"), boc.name if boc else None)
    description = _first_str(
        ti.get("description"), jc.get("description"), boc.description if boc else None
    )
    extra = ti.get("extra") if isinstance(ti.get("extra"), dict) else {}
    uri = _first_str(jc.get("uri"), extra.get("uri"), boc.uri if boc else None)
    admin_raw = _first_str(
        master_info.get("admin_address") if isinstance(master_info, dict) else None,
        boc.admin_address if boc else None,
    )
    admin_addr = safe_normalize(admin_raw) if admin_raw else None
    wallet_code_hash = _first_str(
        master_info.get("jetton_wallet_code_hash") if isinstance(master_info, dict) else None,
        boc.jetton_wallet_code_hash if boc else None,
    )
    is_scam = bool(ti.get("is_scam") is True)
    return {
        "symbol": symbol,
        "name": name,
        "description": description,
        "uri": uri,
        "admin_address": admin_addr,
        "jetton_wallet_code_hash": wallet_code_hash,
        "is_scam": is_scam,
    }


def _is_active_admin(admin_addr: str | None) -> bool:
    norm = safe_normalize(admin_addr)
    return norm is not None and norm != _ZERO_ADDR


def _first_str(*values: object) -> str | None:
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None
