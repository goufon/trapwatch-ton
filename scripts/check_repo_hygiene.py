#!/usr/bin/env python3
"""Offline repository hygiene & secret guard for CI and pre-commit checks.

Scans tracked and untracked non-ignored files (`git ls-files -z`) for:
- forbidden sensitive file types (.env, SQLite DBs & WAL/SHM companions, private keys)
- leaked secret / API key patterns (Toncenter, Telegram, LLM providers, GitHub, headers/URLs)
- hardcoded local machine user paths (/Users/<name>/, /home/<name>/, C:\\Users\\...)
- optional local-only deny regexes loaded from git-ignored `.hygiene-local.patterns`

Exits 0 when clean, 1 if any violation is found. Never prints secret values.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_FILES = (
    re.compile(r"(^|/)\.env(\..+)?$"),
    re.compile(r"(^|/)\.hygiene-local\.patterns$"),
    re.compile(r"\.(sqlite3?|db)(-wal|-shm|-journal)?$", re.I),
    re.compile(r"\.(pem|key|p12|pfx|code-workspace)$", re.I),
)
ALLOWED_FILES = {".env.example"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], set[str]]] = [
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9_-]{12,}\b"), set()),
    ("nvidia_key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{16,}\b"), set()),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"), set()),
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), set()),
    ("google_key", re.compile(r"\bAIzaSy[A-Za-z0-9_-]{20,}\b"), set()),
    ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b"), set()),
    ("openai_key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"), set()),
    (
        "telegram_bot_token",
        re.compile(r"(?<![A-Za-z0-9])(?:bot)?\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
        set(),
    ),
    ("private_key_block", re.compile(r"BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY"), set()),
    (
        "secret_assignment",
        re.compile(
            r"\b(?:TONCENTER|GROQ|OPENROUTER|NVIDIA|GEMINI|ANTHROPIC|OPENAI|TONAPI|TRAPWATCH_LLM)_API_KEY"
            r"\s*=\s*['\"]?[A-Za-z0-9_./+=-]{20,}"
        ),
        set(),
    ),
    (
        "api_key_header_or_query",
        re.compile(
            r"(?:\bX-API-Key\s*:\s*|\bAuthorization\s*:\s*Bearer\s+|[?&]api_key=)['\"]?[A-Za-z0-9_./+=-]{20,}",
            re.I,
        ),
        set(),
    ),
    (
        "wallet_or_bot_secret",
        re.compile(
            r"\b(?:TRAPWATCH_TELEGRAM_BOT_TOKEN|TELEGRAM_BOT_TOKEN|TON_MNEMONIC|WALLET_MNEMONIC|SEED_PHRASE|TON_PRIVATE_KEY)"
            r"\s*=\s*['\"]?[A-Za-z0-9_:\s./+=-]{20,}"
        ),
        set(),
    ),
]

HYGIENE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("local_macos_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("local_linux_path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
    ("local_win_path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\")),
]

SELF_REL = "scripts/check_repo_hygiene.py"


def load_local_patterns(root: pathlib.Path = ROOT) -> list[tuple[str, re.Pattern[str]]]:
    """Load optional developer-local deny patterns from git-ignored `.hygiene-local.patterns`."""
    local_file = root / ".hygiene-local.patterns"
    if not local_file.is_file():
        return []
    out: list[tuple[str, re.Pattern[str]]] = []
    for idx, line in enumerate(local_file.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        out.append((f"local_pattern_{idx}", re.compile(stripped, re.I)))
    return out


def candidate_files(root: pathlib.Path = ROOT) -> list[str]:
    """Return tracked plus untracked non-ignored files using NUL-delimited git output."""
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8", errors="surrogateescape")
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"], cwd=root
    ).decode("utf-8", errors="surrogateescape")
    paths = [p for p in tracked.split("\0") + untracked.split("\0") if p]
    return sorted(set(paths))


def scan_repository(root: pathlib.Path = ROOT) -> tuple[list[str], int]:
    """Scan repository files and return (violations, scanned_count)."""
    findings: list[str] = []
    files = candidate_files(root)
    extra_patterns = load_local_patterns(root)

    for rel in files:
        if rel not in ALLOWED_FILES:
            for pat in FORBIDDEN_FILES:
                if pat.search(rel):
                    findings.append(f"[forbidden-file] {rel}")

        full = root / rel
        if not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for name, pat, allow_files in SECRET_PATTERNS:
            if rel in allow_files or rel == SELF_REL:
                continue
            if pat.search(text):
                findings.append(f"[secret:{name}] {rel}")

        if rel == SELF_REL:
            continue
        for name, pat in HYGIENE_PATTERNS + extra_patterns:
            if pat.search(text):
                findings.append(f"[hygiene:{name}] {rel}")

    return findings, len(files)


def main() -> int:
    findings, count = scan_repository(ROOT)
    if findings:
        print("Repository hygiene check FAILED:")
        for item in findings:
            print(f"  - {item}")
        return 1

    print(f"Repository hygiene check PASSED ({count} files scanned).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
