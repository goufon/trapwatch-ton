"""Signature detector: dust comment phishing campaigns (`comment_phishing`).

Detects unsolicited low-value TON, decimal-aware dust verified Jetton, or unverified Jetton
messages carrying social-engineering lures (fake USDT/TON rewards, airdrop/voucher claims,
migration scams) paired with external links, Telegram phishing handles, fake balance
notifications, or mass-spam blasts.

Security invariant: attacker-controlled comment strings are strictly sanitized via `untrusted.clean()`
and placed ONLY in `Finding.untrusted_text` — never interpolated raw into `title` or `summary`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from trapwatch_ton.decoders.boc_utils import (
    decode_text_comment_boc,
    parse_tep74_notification_body,
)
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.models import DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton import untrusted
from trapwatch_ton.ton.address import safe_normalize

OP_JETTON_TRANSFER_NOTIFICATION = "0x7362d09c"
MAX_PHISHING_TON_NANO = 100_000_000  # 0.1 TON
MAX_FAKE_AMOUNT_TON_NANO = 50_000_000  # 0.05 TON
MAX_UNVERIFIED_JETTON_DUST_RAW = 1_000

_OFFICIAL_BENIGN_DOMAINS = frozenset(
    {
        "ton.org",
        "tonviewer.com",
        "tonscan.org",
        "getgems.io",
        "fragment.com",
        "ston.fi",
        "dedust.io",
        "tether.to",
        "github.com",
        "telegram.org",
    }
)

_URL_RE = re.compile(
    r"(?:https?://[^\s<>\"'()]+|www\.[^\s<>\"'()]+|\bt\.me/[^\s<>\"'()]+|\btg://[^\s<>\"'()]+)",
    re.IGNORECASE,
)

_BARE_DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"\.(?:ton|io|xyz|app|com|net|org|ru|co|gg|me|site|pro|cc|ly|top|club|vip|bot|claim|drop|"
    r"online|live|info|fun|click|link|gift|win|shop|store|space|icu|finance|exchange))"
    r"(?:/[^\s<>\"'()]*)?(?=$|[\s,;:!?.)\]])",
    re.IGNORECASE,
)

_TG_HANDLE_RE = re.compile(r"(?:^|[\s(:])@[a-z][a-z0-9_]{4,31}\b", re.IGNORECASE)

_LURE_RE = re.compile(
    r"\b("
    r"claim|airdrop|reward|voucher|bonus|raffle|giveaway|whitelist|unlock|verify|confirm|"
    r"won|winner|prize|free\s+mint|mint\s+now|migrat\w*|convert\w*|refund|pass|check\s+wallet|"
    r"get\s+your|receive[ds]?|withdraw|redeem|collect|"
    r"получи\w*|наград\w*|выигр\w*|бонус\w*|клейм\w*|аирдроп\w*|разблокир\w*|"
    r"подтверд\w*|ваучер\w*|забер\w*|обмен\w*|миграц\w*|возврат\w*|приз\w*|розыгрыш\w*"
    r")\b",
    re.IGNORECASE,
)

_FAKE_AMOUNT_RE = re.compile(
    r"(?:\+\s*|\$\s*|received\s+|won\s+|reward\s+|bonus\s+|получено\s+|награда\s+)?"
    r"(?:\$\s*\d[\d,\.\s]{0,12}|\d[\d,\.\s]{0,12}\s*(?:usdt|usdc|usd|ton|toncoin|not|dogs|btc|eth))\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _CommentCandidate:
    sender: str
    victim: str
    value_nano: int
    vector: str
    tx_hash: str | None
    comment: str
    is_dust_jetton: bool = True


@dataclass(frozen=True)
class _PhishingHit:
    sender: str
    victim: str
    value_nano: int
    vector: str
    tx_hash: str | None
    raw_comment: str
    clean_comment: dict[str, Any]
    signals: tuple[str, ...]
    suspicious_links: tuple[str, ...]


class CommentPhishingDetector(BaseDetector):
    """Detects dust comment phishing lures, fake reward notifications, and spam campaigns."""

    detector_id = "sig_comment_phishing"
    kind = DetectorKind.SIGNATURE
    description = (
        "Detects low-value TON or dust Jetton comment phishing lures containing "
        "suspicious links, fake reward amounts, homoglyphs, or mass phishing blasts"
    )

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        if not trace.is_complete:
            return []

        candidates = _collect_comment_candidates(trace, ctx)
        if not candidates:
            return []

        by_sender: dict[str, list[_CommentCandidate]] = {}
        for cand in candidates:
            by_sender.setdefault(cand.sender, []).append(cand)

        findings: list[Finding] = []
        for sender, items in by_sender.items():
            prelim: list[tuple[_CommentCandidate, dict[str, Any], list[str], list[str]]] = []
            link_victims: set[str] = set()
            for cand in items:
                clean_info = untrusted.clean(cand.comment)
                # Scan FULL bounded NFKC text (up to MAX_RAW_SCAN, not 300-char truncated display text)
                # so padding > 300 chars before a Russian lure cannot evade regex matching.
                nfkc_full = untrusted.normalize_nfkc(cand.comment)
                folded = untrusted.fold_homoglyphs(cand.comment)
                links = _extract_suspicious_links(folded)
                if links:
                    link_victims.add(cand.victim)
                signals = _evaluate_signals(
                    nfkc_full=nfkc_full,
                    folded=folded,
                    clean_flags=clean_info["flags"],
                    links=links,
                    cand=cand,
                )
                prelim.append((cand, clean_info, signals, links))

            is_link_blast = len(link_victims) >= 3
            hits: list[_PhishingHit] = []
            for cand, clean_info, signals, links in prelim:
                sig_set = set(signals)
                if is_link_blast and links:
                    sig_set.add("multi_victim_link_blast")

                # For large non-dust unverified Jettons (e.g. legitimate jUSDC/SCALE), require
                # explicit link + lure/fake_amount (never trigger on amount-free non-link text).
                if cand.vector == "jetton_comment" and not cand.is_dust_jetton:
                    triggered = "suspicious_link" in sig_set and (
                        "lure_keyword" in sig_set
                        or "fake_amount" in sig_set
                        or "multi_victim_link_blast" in sig_set
                    )
                else:
                    triggered = (
                        ("suspicious_link" in sig_set and bool(sig_set - {"suspicious_link"}))
                        or (
                            "fake_amount" in sig_set
                            and "lure_keyword" in sig_set
                            and cand.value_nano <= MAX_FAKE_AMOUNT_TON_NANO
                        )
                        or ("multi_victim_link_blast" in sig_set)
                    )
                if triggered:
                    hits.append(
                        _PhishingHit(
                            sender=sender,
                            victim=cand.victim,
                            value_nano=cand.value_nano,
                            vector=cand.vector,
                            tx_hash=cand.tx_hash,
                            raw_comment=cand.comment,
                            clean_comment=clean_info,
                            signals=tuple(sorted(sig_set)),
                            suspicious_links=tuple(links[:5]),
                        )
                    )

            if not hits:
                continue

            victims = tuple(dict.fromkeys(h.victim for h in hits))
            tx_hashes = tuple(dict.fromkeys(h.tx_hash for h in hits if h.tx_hash))
            all_signals = sorted({s for h in hits for s in h.signals})
            all_links = sorted({lk for h in hits for lk in h.suspicious_links})[:5]
            sample = hits[0]

            strong = (
                len(victims) >= 3
                or ("suspicious_link" in all_signals and "fake_amount" in all_signals)
                or ("suspicious_link" in all_signals and "obfuscated_text" in all_signals)
            )
            confidence = 0.95 if strong else 0.85
            plural = f"{len(victims)} recipients" if len(victims) > 1 else "1 recipient"

            findings.append(
                Finding(
                    detector_id=self.detector_id,
                    detector_kind=self.kind,
                    rule_code="comment_phishing",
                    title=f"Comment phishing detected ({plural}, {', '.join(all_signals[:3])})",
                    summary=(
                        f"Unsolicited low-value transfer(s) targeting {plural} carried "
                        f"phishing indicators ({', '.join(all_signals)})."
                    ),
                    confidence=confidence,
                    mc_seqno=trace.mc_seqno,
                    trace_id=trace.trace_id,
                    tx_hashes=tx_hashes,
                    affected_addresses=(sender,),
                    attacker_addresses=(sender,),
                    victim_addresses=victims,
                    loss_nano=0,
                    evidence={
                        "sender": sender,
                        "victim_count": len(victims),
                        "vectors": sorted({h.vector for h in hits}),
                        "signals": all_signals,
                        "max_attached_nano": max(h.value_nano for h in hits),
                    },
                    untrusted_text={
                        "sample_comment": sample.clean_comment,
                        "extracted_links": [untrusted.clean(lk) for lk in all_links],
                    },
                )
            )
        return findings


def _collect_comment_candidates(
    trace: TraceRecord,
    ctx: ScanContext,
) -> list[_CommentCandidate]:
    """Collect deduplicated low-value comment candidates across txs and semantic actions."""
    out: list[_CommentCandidate] = []
    seen: set[tuple[str, str, str]] = set()
    verified_jetton_notify_wallets: set[str] = set()
    covered_jetton_notify_victims: set[tuple[str, str]] = set()

    def _skip_sender(sender: str) -> bool:
        ifaces = (trace.address_book.get(sender) or {}).get("interfaces") or ()
        return ctx.registry.is_safe_infrastructure(sender, interfaces=ifaces)

    # 1. Inspect semantic ton_transfer & jetton_transfer actions first (to know verified tokens)
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "jetton_transfer":
            sender = safe_normalize(d.get("sender"))
            victim = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            rjw = safe_normalize(d.get("receiver_jetton_wallet") or d.get("recipients_jetton_wallet"))
            amount = _safe_int(d.get("amount")) or 0
            token_entry = ctx.registry.tokens_by_address.get(master) if master else None
            if token_entry is not None and amount >= token_entry.min_non_dust_raw:
                if rjw:
                    verified_jetton_notify_wallets.add(rjw)
                if sender and victim:
                    covered_jetton_notify_victims.add((sender, victim))
                continue
            comment = d.get("comment")
            if not isinstance(comment, str) or not comment.strip():
                continue
            if not sender or not victim or sender == victim or _skip_sender(sender):
                continue
            is_dust_jetton = (
                (token_entry is not None and amount < token_entry.min_non_dust_raw)
                or amount <= MAX_UNVERIFIED_JETTON_DUST_RAW
            )
            covered_jetton_notify_victims.add((sender, victim))
            dedup_key = (sender, victim, comment.strip()[:120])
            if dedup_key not in seen:
                seen.add(dedup_key)
                out.append(
                    _CommentCandidate(
                        sender=sender,
                        victim=victim,
                        value_nano=0,
                        vector="jetton_comment",
                        tx_hash=None,
                        comment=comment,
                        is_dust_jetton=is_dust_jetton,
                    )
                )
        elif act.action_type == "ton_transfer":
            comment = d.get("comment")
            if not isinstance(comment, str) or not comment.strip():
                continue
            sender = safe_normalize(d.get("source") or d.get("sender"))
            victim = safe_normalize(d.get("destination") or d.get("recipient"))
            val = _safe_int(d.get("value") if d.get("value") is not None else d.get("amount")) or 0
            if not sender or not victim or sender == victim or val > MAX_PHISHING_TON_NANO:
                continue
            if _skip_sender(sender):
                continue
            dedup_key = (sender, victim, comment.strip()[:120])
            if dedup_key not in seen:
                seen.add(dedup_key)
                out.append(
                    _CommentCandidate(
                        sender=sender,
                        victim=victim,
                        value_nano=val,
                        vector="ton_dust",
                        tx_hash=None,
                        comment=comment,
                    )
                )

    # 2. Inspect delivered raw native text comments & unclassified 0x7362d09c notifications
    for tx in trace.ordered_transactions():
        if tx.aborted or tx.compute_failed or tx.in_msg is None:
            continue
        msg = tx.in_msg
        if msg.bounced or not msg.source or msg.source == tx.account:
            continue

        if msg.opcode == OP_JETTON_TRANSFER_NOTIFICATION:
            if msg.source in verified_jetton_notify_wallets:
                continue
            if not msg.body_boc:
                continue
            j_amt, j_sender, j_comment = parse_tep74_notification_body(msg.body_boc)
            if not j_sender or j_sender == tx.account or not j_comment or not j_comment.strip():
                continue
            if (j_sender, tx.account) in covered_jetton_notify_victims or _skip_sender(j_sender):
                continue
            dedup_key = (j_sender, tx.account, j_comment.strip()[:120])
            if dedup_key not in seen:
                seen.add(dedup_key)
                out.append(
                    _CommentCandidate(
                        sender=j_sender,
                        victim=tx.account,
                        value_nano=0,
                        vector="jetton_comment",
                        tx_hash=tx.tx_hash,
                        comment=j_comment,
                        is_dust_jetton=(j_amt is None or j_amt <= MAX_UNVERIFIED_JETTON_DUST_RAW),
                    )
                )
            continue

        if msg.opcode not in (None, "0x00000000"):
            continue
        if msg.value_nano > MAX_PHISHING_TON_NANO:
            continue
        comment = msg.comment_raw
        if not comment and msg.body_boc:
            comment = decode_text_comment_boc(msg.body_boc)
        if not comment or not comment.strip() or _skip_sender(msg.source):
            continue
        dedup_key = (msg.source, tx.account, comment.strip()[:120])
        if dedup_key not in seen:
            seen.add(dedup_key)
            out.append(
                _CommentCandidate(
                    sender=msg.source,
                    victim=tx.account,
                    value_nano=msg.value_nano,
                    vector="ton_dust",
                    tx_hash=tx.tx_hash,
                    comment=comment,
                )
            )
        else:
            # Attach exact tx_hash onto an action-derived duplicate if it had tx_hash=None
            for idx, existing in enumerate(out):
                if (
                    existing.tx_hash is None
                    and existing.sender == msg.source
                    and existing.victim == tx.account
                    and existing.comment.strip()[:120] == comment.strip()[:120]
                ):
                    out[idx] = _CommentCandidate(
                        sender=existing.sender,
                        victim=existing.victim,
                        value_nano=existing.value_nano,
                        vector=existing.vector,
                        tx_hash=tx.tx_hash,
                        comment=existing.comment,
                        is_dust_jetton=existing.is_dust_jetton,
                    )
                    break

    return out


def _extract_suspicious_links(folded_text: str) -> list[str]:
    """Extract non-official URLs, domains, Telegram links, or handles from homoglyph-folded text."""
    found: list[str] = []
    seen: set[str] = set()

    for m in _URL_RE.finditer(folded_text):
        token = m.group(0).rstrip(".,;:!?)\"'")
        if _is_official_benign_url(token):
            continue
        low = token.lower()
        if low not in seen:
            seen.add(low)
            found.append(token)

    for m in _BARE_DOMAIN_RE.finditer(folded_text):
        host = m.group(1).lower()
        if _is_official_benign_host(host):
            continue
        if host not in seen and not any(host in existing for existing in seen):
            seen.add(host)
            found.append(host)

    for m in _TG_HANDLE_RE.finditer(folded_text):
        handle = m.group(0).strip().lstrip("(:")
        low = handle.lower()
        if low not in seen:
            seen.add(low)
            found.append(handle)

    return found


def _is_official_benign_url(raw_url: str) -> bool:
    low = raw_url.lower()
    if low.startswith(("t.me/", "tg://")):
        return False
    candidate = raw_url if "://" in raw_url else f"https://{raw_url}"
    try:
        host = (urlparse(candidate).hostname or "").lower()
    except ValueError:
        return False
    return _is_official_benign_host(host)


def _is_official_benign_host(host: str) -> bool:
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host:
        return False
    if clean_host in _OFFICIAL_BENIGN_DOMAINS:
        return True
    return any(clean_host.endswith(f".{d}") for d in _OFFICIAL_BENIGN_DOMAINS)


def _evaluate_signals(
    *,
    nfkc_full: str,
    folded: str,
    clean_flags: list[str],
    links: list[str],
    cand: _CommentCandidate,
) -> list[str]:
    signals: list[str] = []
    if links:
        signals.append("suspicious_link")
    if (
        _LURE_RE.search(nfkc_full)
        or _LURE_RE.search(folded)
        or "phishing_migration_wording" in clean_flags
    ):
        signals.append("lure_keyword")
    if (
        cand.vector == "jetton_comment" or cand.value_nano <= MAX_FAKE_AMOUNT_TON_NANO
    ) and (_FAKE_AMOUNT_RE.search(nfkc_full) or _FAKE_AMOUNT_RE.search(folded)):
        signals.append("fake_amount")
    if any(
        f in clean_flags
        for f in ("invisible_chars", "mixed_script_homoglyphs", "instruction_like")
    ):
        signals.append("obfuscated_text")
    return signals


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
