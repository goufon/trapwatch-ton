"""Signature detector: vanity address poisoning (`address_poisoning`).

Tracks legitimate non-dust counterparties (native TON >= 0.1 TON, verified Jettons >= 0.01
token adjusted for decimals, and NFT transfers — NEVER unverified meme/scam Jettons!) in a
bounded SQLite sliding window and flags unsolicited dust TON or Jetton transfers arriving from
a vanity lookalike address imitating a victim's recent counterparty in same-form (`UQ`/`EQ`) or
cross-form (`UQ`<->`EQ`) user-friendly representation.

Entropy discipline: in TON basechain (`wc=0`), chars 0..1 are always `UQ`/`EQ` (0 bits) and
char 2 has only 4 possible values (`A`/`B`/`C`/`D`, 2 bits). We require `>= 2` matching chars
after the tag, `>= 3` matching trailing chars, AND at least `32 bits` of affix entropy.
"""

from __future__ import annotations

import logging

from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.models import BlockBatch, DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.client import ToncenterError
from trapwatch_ton.ton.units import format_ton

logger = logging.getLogger(__name__)

MIN_LEGIT_TON_NANO = 100_000_000  # 0.1 TON
MAX_POISON_DUST_TON_NANO = 50_000_000  # 0.05 TON
MIN_PREFIX_AFTER_TAG = 2
MIN_SUFFIX_CHARS = 3
MIN_ENTROPY_BITS = 32

# Protocol internal opcodes that are NOT wallet-to-wallet dust transfers
_NON_DUST_INTERNAL_OPCODES = frozenset(
    {
        "0xd53276db",  # excesses
        "0x0f8a7ea5",  # jetton transfer
        "0x178d4519",  # jetton internal_transfer
        "0x7362d09c",  # jetton transfer_notification
        "0x595f07bc",  # jetton burn
        "0x7bdd97de",  # jetton burn_notification
        "0x5fcc3d14",  # nft transfer
        "0x05138d91",  # nft ownership_assigned
    }
)


def compute_affix_similarity(addr_a: str, addr_b: str) -> dict[str, object] | None:
    """Compare two canonical TON addresses across `UQ`/`EQ` same-form and cross-form views.

    Returns the strongest match meeting `>= 32` bits of affix entropy, or `None`.
    """
    norm_a = safe_normalize(addr_a)
    norm_b = safe_normalize(addr_b)
    if not norm_a or not norm_b or norm_a == norm_b:
        return None

    fa_uq = to_friendly(norm_a, bounceable=False)
    fa_eq = to_friendly(norm_a, bounceable=True)
    fb_uq = to_friendly(norm_b, bounceable=False)
    fb_eq = to_friendly(norm_b, bounceable=True)

    best: dict[str, object] | None = None
    best_bits = -1
    comparisons = (
        ("UQ", fa_uq, fb_uq, 2),
        ("EQ", fa_eq, fb_eq, 2),
        ("UQ->EQ", fa_uq, fb_eq, 0),
        ("EQ->UQ", fa_eq, fb_uq, 0),
    )
    for form, fa, fb, tag_bonus in comparisons:
        prefix_after = _common_prefix_len(fa[2:], fb[2:])
        suffix = _common_suffix_len(fa, fb)
        if prefix_after < MIN_PREFIX_AFTER_TAG or suffix < MIN_SUFFIX_CHARS:
            continue
        bits = 2 + 6 * (prefix_after - 1) + 6 * suffix
        if bits < MIN_ENTROPY_BITS:
            continue
        if bits > best_bits:
            best_bits = bits
            best = {
                "form": form,
                "sender_friendly": fa,
                "counterparty_friendly": fb,
                "prefix_match_total": tag_bonus + prefix_after,
                "prefix_match_after_tag": prefix_after,
                "suffix_match": suffix,
                "entropy_bits": bits,
            }
    return best


class AddressPoisoningDetector(BaseDetector):
    """Block-level detector catching vanity address poisoning against recent counterparties."""

    detector_id = "sig_address_poisoning"
    kind = DetectorKind.SIGNATURE
    block_level = True
    description = (
        "Detects vanity dust/zero-value or unverified-jetton transfers impersonating prefix+suffix "
        "characters of a victim's legitimate counterparties in UQ or EQ user-friendly format"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        dummy_block = BlockBatch(mc_seqno=trace.mc_seqno or 0, traces=(trace,))
        return self.analyze_block(dummy_block, ctx)

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        # Pass 1: extract & record legitimate non-dust counterparties across this block
        block_cps: dict[str, dict[str, int]] = {}
        batch_rows: list[tuple[str, str, int, int]] = []
        seqno = block.mc_seqno

        for trace in block.traces:
            if not trace.is_complete:
                continue
            trace_seq = trace.mc_seqno if trace.mc_seqno is not None else seqno
            for src, dst, val in _extract_legit_interactions(trace, ctx):
                if ctx.is_known_attacker(src):
                    continue
                for owner, cp in ((src, dst), (dst, src)):
                    prev = block_cps.setdefault(owner, {}).get(cp, 0)
                    if val >= prev:
                        block_cps[owner][cp] = val
                    batch_rows.append((owner, cp, trace_seq, val))

        if batch_rows and ctx.store is not None:
            ctx.store.record_counterparties_batch(batch_rows)

        # Pass 2: inspect dust TON and dust/unverified Jetton transfers for vanity lookalikes
        findings: list[Finding] = []
        for trace in block.traces:
            if not trace.is_complete:
                continue
            try:
                findings.extend(_scan_trace_for_poisoning(trace, ctx, block_cps))
            except ToncenterError:
                raise
            except Exception as exc:
                logger.exception(
                    "sig_address_poisoning failed on trace %s (block %s)",
                    trace.trace_id,
                    block.mc_seqno,
                )
                ctx.report_error(
                    self.detector_id,
                    f"trace:{trace.trace_id}",
                    f"{type(exc).__name__}: {exc}",
                )
        return findings


def _scan_trace_for_poisoning(
    trace: TraceRecord,
    ctx: ScanContext,
    block_cps: dict[str, dict[str, int]],
) -> list[Finding]:
    dust_events = _extract_dust_events(trace, ctx)
    if not dust_events:
        return []

    findings: list[Finding] = []
    seen_matches: set[tuple[str, str, str]] = set()

    for sender, victim, value_nano, vector, tx_hash in dust_events:
        sender_ifaces = (trace.address_book.get(sender) or {}).get("interfaces") or ()
        if ctx.registry.is_safe_infrastructure(sender, interfaces=sender_ifaces):
            continue

        # Never flag an already-established legitimate counterparty of this victim
        if sender in block_cps.get(victim, {}):
            continue
        if ctx.store is not None and ctx.store.is_known_counterparty(victim, sender):
            continue

        uq = to_friendly(sender, bounceable=False)
        eq = to_friendly(sender, bounceable=True)
        uq_p2, uq_s3 = uq[2:4], uq[-3:]
        eq_p2, eq_s3 = eq[2:4], eq[-3:]

        candidates: set[str] = set()
        if ctx.store is not None:
            for row in ctx.store.find_counterparties_by_affix(
                victim,
                uq_prefix2=uq_p2,
                uq_suffix3=uq_s3,
                eq_prefix2=eq_p2,
                eq_suffix3=eq_s3,
            ):
                candidates.add(str(row["counterparty_address"]))
        sender_affixes = {(uq_p2, uq_s3), (eq_p2, eq_s3)}
        for cp in block_cps.get(victim, ()):
            cp_uq = to_friendly(cp, bounceable=False)
            cp_eq = to_friendly(cp, bounceable=True)
            if (cp_uq[2:4], cp_uq[-3:]) in sender_affixes or (
                cp_eq[2:4],
                cp_eq[-3:],
            ) in sender_affixes:
                candidates.add(cp)

        for real_cp in sorted(candidates):
            if real_cp in (sender, victim):
                continue
            sim = compute_affix_similarity(sender, real_cp)
            if sim is None:
                continue
            key = (sender, victim, real_cp)
            if key in seen_matches:
                continue
            seen_matches.add(key)

            bits = int(sim["entropy_bits"])
            confidence = 0.95 if bits >= 38 else 0.85
            p_tot = int(sim["prefix_match_total"])
            s_tot = int(sim["suffix_match"])
            form = str(sim["form"])

            findings.append(
                Finding(
                    detector_id="sig_address_poisoning",
                    detector_kind=DetectorKind.SIGNATURE,
                    rule_code="address_poisoning",
                    title=(
                        f"Address poisoning ({form} {p_tot}+{s_tot} vanity match, "
                        f"{bits}-bit collision)"
                    ),
                    summary=(
                        f"Unsolicited {vector} transfer ({format_ton(value_nano)} TON) from a "
                        f"vanity address matching {p_tot} leading and {s_tot} trailing {form} "
                        "characters of a recent counterparty."
                    ),
                    confidence=confidence,
                    mc_seqno=trace.mc_seqno,
                    trace_id=trace.trace_id,
                    tx_hashes=(tx_hash,) if tx_hash else (),
                    affected_addresses=(real_cp,),
                    attacker_addresses=(sender,),
                    victim_addresses=(victim,),
                    loss_nano=0,
                    evidence={
                        "vector": vector,
                        "dust_value_nano": value_nano,
                        "matched_form": form,
                        "prefix_match_total": p_tot,
                        "prefix_match_after_tag": int(sim["prefix_match_after_tag"]),
                        "suffix_match": s_tot,
                        "matched_entropy_bits": bits,
                        "spoofed_counterparty": real_cp,
                        "spoofed_counterparty_friendly": str(sim["counterparty_friendly"]),
                        "poisoner_friendly": str(sim["sender_friendly"]),
                    },
                )
            )
    return findings


def _extract_legit_interactions(
    trace: TraceRecord,
    ctx: ScanContext,
) -> list[tuple[str, str, int]]:
    """Extract genuine non-dust counterparty pairs (TON >= 0.1, verified Jetton >= 0.01, or NFT)."""
    pairs: list[tuple[str, str, int]] = []
    seen: set[tuple[str, str]] = set()

    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "ton_transfer":
            src = safe_normalize(d.get("source") or d.get("sender"))
            dst = safe_normalize(d.get("destination") or d.get("recipient"))
            val = _safe_int(d.get("value") if d.get("value") is not None else d.get("amount")) or 0
            if src and dst and src != dst and val >= MIN_LEGIT_TON_NANO:
                if (src, dst) not in seen:
                    seen.add((src, dst))
                    pairs.append((src, dst, val))
        elif act.action_type == "jetton_transfer":
            src = safe_normalize(d.get("sender"))
            dst = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount = _safe_int(d.get("amount")) or 0
            # Never record unverified Jettons into recent_counterparties (blocks whitelist poisoning!)
            token_entry = ctx.registry.tokens_by_address.get(master) if master else None
            if (
                src
                and dst
                and src != dst
                and token_entry is not None
                and amount >= token_entry.min_non_dust_raw
            ):
                if (src, dst) not in seen:
                    seen.add((src, dst))
                    pairs.append((src, dst, MIN_LEGIT_TON_NANO))
        elif act.action_type == "nft_transfer":
            src = safe_normalize(d.get("old_owner") or d.get("sender"))
            dst = safe_normalize(d.get("new_owner") or d.get("recipient"))
            if src and dst and src != dst and (src, dst) not in seen:
                seen.add((src, dst))
                pairs.append((src, dst, MIN_LEGIT_TON_NANO))

    for tx in trace.ordered_transactions():
        if tx.aborted or tx.compute_failed or tx.in_msg is None:
            continue
        msg = tx.in_msg
        if msg.bounced or not msg.source or msg.source == tx.account:
            continue
        if msg.value_nano >= MIN_LEGIT_TON_NANO and msg.opcode in (None, "0x00000000"):
            if (msg.source, tx.account) not in seen:
                seen.add((msg.source, tx.account))
                pairs.append((msg.source, tx.account, msg.value_nano))

    return pairs


def _extract_dust_events(
    trace: TraceRecord,
    ctx: ScanContext,
) -> list[tuple[str, str, int, str, str | None]]:
    """Extract low-value TON (including unknown-opcode dust) or dust/unverified Jetton transfers."""
    events: list[tuple[str, str, int, str, str | None]] = []
    seen: set[tuple[str, str, str]] = set()

    # Check raw delivered transactions first so findings retain exact tx_hashes
    for tx in trace.ordered_transactions():
        if tx.aborted or tx.compute_failed or tx.in_msg is None:
            continue
        msg = tx.in_msg
        if msg.bounced or not msg.source or msg.source == tx.account:
            continue
        if msg.opcode in _NON_DUST_INTERNAL_OPCODES:
            continue
        if 0 <= msg.value_nano <= MAX_POISON_DUST_TON_NANO:
            key = (msg.source, tx.account, "ton_dust")
            if key not in seen:
                seen.add(key)
                events.append((msg.source, tx.account, msg.value_nano, "ton_dust", tx.tx_hash))

    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "ton_transfer":
            src = safe_normalize(d.get("source") or d.get("sender"))
            dst = safe_normalize(d.get("destination") or d.get("recipient"))
            val = _safe_int(d.get("value") if d.get("value") is not None else d.get("amount")) or 0
            if src and dst and src != dst and 0 <= val <= MAX_POISON_DUST_TON_NANO:
                key = (src, dst, "ton_dust")
                if key not in seen:
                    seen.add(key)
                    events.append((src, dst, val, "ton_dust", None))
        elif act.action_type == "jetton_transfer":
            src = safe_normalize(d.get("sender"))
            dst = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount = _safe_int(d.get("amount")) or 0
            token_entry = ctx.registry.tokens_by_address.get(master) if master else None
            # Dust verified token (< 0.01 token) OR any unverified Jetton transfer from unknown sender
            is_poison_candidate = (
                token_entry is None or amount < token_entry.min_non_dust_raw
            )
            if src and dst and src != dst and is_poison_candidate:
                key = (src, dst, "jetton_dust")
                if key not in seen:
                    seen.add(key)
                    events.append((src, dst, 0, "jetton_dust", None))

    return events


def _common_prefix_len(a: str, b: str) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def _common_suffix_len(a: str, b: str) -> int:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[len(a) - 1 - i] == b[len(b) - 1 - i]:
        i += 1
    return i


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
