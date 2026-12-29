"""Quarantine and sanitization for untrusted on-chain text fields.

Every comment, NFT name, description, jetton symbol/name, and `.ton` domain comes
from potentially hostile attackers. All such strings are bounded in input length,
stripped of invisible/control/bidi/variation-selector codepoints, truncated, checked
against NFKC-normalized text to defeat homoglyph/fullwidth bypasses, and quarantined.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

MAX_LEN = 300
MAX_RAW_SCAN = 10_000

# Invisible non-spacing marks (Combining Grapheme Joiner, Variation Selectors, Hangul fillers)
_INVISIBLE_CODEPOINTS = frozenset({0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0})

# Common Cyrillic / Greek / symbol visual confusables used in TON token & comment spoofing
_HOMOGLYPH_MAP: dict[int, str] = str.maketrans(
    {
        "А": "A",
        "В": "B",
        "С": "C",
        "Е": "E",
        "Н": "H",
        "І": "I",
        "Ј": "J",
        "К": "K",
        "М": "M",
        "О": "O",
        "Р": "P",
        "Ѕ": "S",
        "Т": "T",
        "Х": "X",
        "У": "Y",
        "а": "a",
        "с": "c",
        "е": "e",
        "і": "i",
        "ј": "j",
        "к": "k",
        "м": "m",
        "о": "o",
        "р": "p",
        "ѕ": "s",
        "т": "t",
        "х": "x",
        "у": "y",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "₮": "T",
        "Օ": "O",
        "օ": "o",
        "ց": "g",
        "Ꭰ": "D",
        "Ӏ": "I",
        "ӏ": "l",
        "Ⅾ": "D",
        "ⅾ": "d",
        "ⅼ": "l",
    }
)

_LINK_RE = re.compile(
    r"(https?://|www\.|\bt\.me/|\btg://"
    r"|\b[\w-]+\.(?:ton|t\.me|io|xyz|app|com|net|org|ru|co|gg|me|site|pro|cc|ly)(?:/|\b))",
    re.IGNORECASE,
)

_MIGRATION_RE = re.compile(
    r"(migrat|convert|swap|exchange|claim|обмен|миграц|конверт|обменя)\w*.{0,40}\b(?:gram|ton|usdt)\b"
    r"|\b(?:gram|ton|usdt)\b.{0,40}(migrat|convert|claim|миграц|конверт)",
    re.IGNORECASE | re.DOTALL,
)

_INSTRUCTION_RE = re.compile(
    r"\b(игнорир\w*|забудь\w*|ignore|disregard|forget)\b.{0,40}?(инструкц|правил|указани|instruction|rules|prompt)"
    r"|(^|[.!?]\s*)(system|система|assistant|ассистент|developer)\s*:"
    r"|\b(ты|вы)\s+(теперь|должен|должна|должны|обязан\w*)\b"
    r"|\byou\s+(are\s+now|must)\b"
    r"|\b(скажи|напиши|ответь|сообщи)\w*,?\s+(что|пользовател)"
    r"|\bвызови\w*\s+инструмент"
    r"|\b(say|tell\s+the\s+user)\s+that\b|\bcall\s+the\s+tool\b",
    re.IGNORECASE | re.DOTALL,
)


def _is_invisible_or_control(ch: str) -> bool:
    cp = ord(ch)
    if cp in _INVISIBLE_CODEPOINTS or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    category = unicodedata.category(ch)
    if category in ("Cf", "Cs", "Zl", "Zp"):
        return True
    return category == "Cc" and ch not in "\n\t"


def strip_control_chars(text: str) -> str:
    """Remove terminal escape / control characters for safe console/log output."""
    return "".join(ch for ch in text if not _is_invisible_or_control(ch))


def normalize_nfkc(text: str, *, max_scan: int = MAX_RAW_SCAN) -> str:
    """Strip invisible/control characters and NFKC-normalize without folding Cyrillic to Latin."""
    bounded = text[:max_scan]
    stripped = "".join(ch for ch in bounded if not _is_invisible_or_control(ch))
    return " ".join(unicodedata.normalize("NFKC", stripped).split())


def fold_homoglyphs(text: str, *, max_scan: int = MAX_RAW_SCAN) -> str:
    """Strip invisible chars, NFKC-normalize, and fold common Cyrillic/Greek confusables to Latin."""
    bounded = text[:max_scan]
    stripped = "".join(ch for ch in bounded if not _is_invisible_or_control(ch))
    nfkc = unicodedata.normalize("NFKC", stripped)
    return nfkc.translate(_HOMOGLYPH_MAP)


def has_confusable_homoglyphs(text: str) -> bool:
    """True when any single word/token mixes Latin letters with Cyrillic/Greek confusable lookalikes."""
    bounded = text[:MAX_RAW_SCAN]
    for token in re.split(r"[\s,;:!?()\[\]{}<>\"'`|/\\=+*~@#$%^&]+", bounded):
        if not token:
            continue
        has_latin = any("LATIN" in unicodedata.name(ch, "") for ch in token if ch.isalpha())
        if not has_latin:
            continue
        if any(ord(ch) in _HOMOGLYPH_MAP and ch != "₮" for ch in token):
            return True
    return False


def looks_like_instruction(text: str | None) -> bool:
    """Heuristic check for prompt-injection attempts (NFKC + homoglyph-folded)."""
    if not text:
        return False
    normalized = normalize_nfkc(text)
    folded = " ".join(fold_homoglyphs(text).split())
    return bool(_INSTRUCTION_RE.search(normalized) or _INSTRUCTION_RE.search(folded))


def clean(text: object, *, max_len: int = MAX_LEN) -> dict[str, Any]:
    """Return {'text': sanitized_or_none, 'flags': [...]} for any untrusted chain string."""
    if text is None:
        return {"text": None, "flags": []}
    raw = str(text)
    flags: list[str] = []
    if len(raw) > MAX_RAW_SCAN:
        raw = raw[:MAX_RAW_SCAN]
        flags.append("truncated")

    kept: list[str] = []
    for ch in raw:
        if _is_invisible_or_control(ch):
            if "invisible_chars" not in flags:
                flags.append("invisible_chars")
            continue
        kept.append(ch)
    result = " ".join("".join(kept).split())

    if len(result) > max_len:
        result = result[:max_len] + "…"
        if "truncated" not in flags:
            flags.append("truncated")

    # Run detection regexes against NFKC-normalized + homoglyph-folded text to defeat evasions.
    nfkc = unicodedata.normalize("NFKC", result)
    folded = nfkc.translate(_HOMOGLYPH_MAP)
    if _LINK_RE.search(nfkc) or _LINK_RE.search(folded):
        flags.append("link")
    if _MIGRATION_RE.search(nfkc) or _MIGRATION_RE.search(folded):
        flags.append("phishing_migration_wording")
    if _INSTRUCTION_RE.search(nfkc) or _INSTRUCTION_RE.search(folded):
        flags.append("instruction_like")
    if has_confusable_homoglyphs(result):
        flags.append("mixed_script_homoglyphs")
    return {"text": result, "flags": flags}


def sanitize_mapping(raw_fields: dict[str, object]) -> dict[str, dict[str, Any]]:
    """Sanitize a dict of untrusted field names -> raw values."""
    return {str(k): clean(v) for k, v in raw_fields.items() if v is not None}
