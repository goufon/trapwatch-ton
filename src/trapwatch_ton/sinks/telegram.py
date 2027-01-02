"""Human-in-the-loop Telegram pre-moderation sink and callback worker.

Security & OPSEC design:
- Alerts NEVER auto-publish to a public Telegram channel: `TelegramModerationSink` posts a
  review card with Publish / Skip / False Positive inline buttons strictly to a private admin chat.
- Every dynamic field is escape-budgeted via `_escape_truncate()` BEFORE wrapping in HTML tags
  (NEVER slicing raw HTML strings), guaranteeing valid balanced Telegram HTML under 4096 chars.
- `defang_urls()` neutralizes clickable URLs, schemes (`https://`, `ton://`, `tc://`, `tg://`,
  `tonkeeper://`), Unicode dots, punycode, `tonviewer.com.<tld>` spoofs, underscore prefixes,
  and Telegram `@handles` (`[@]handle`) while preserving exact `tonviewer.com`.
- Public channel posts omit raw `untrusted_text` payloads and set `disable_web_page_preview=True`.
- Bot token is strictly validated, scrubbed from logs/exceptions/`repr()`, chained with `from None`,
  and protected with `follow_redirects=False` and explicit `certifi` TLS verification.
- Callback handlers fail closed on group chats without explicit `admin_user_ids`, verify private
  chat `user_id == admin_chat_id`, reject `bool` as `int`, and use atomic SQLite CAS.
"""

from __future__ import annotations

import html
import logging
import re
import signal
import ssl
import threading
from collections.abc import Sequence
from typing import Any

import certifi
import httpx

from trapwatch_ton.explainer.base import tonviewer_tx_url
from trapwatch_ton.models import ImpactStatus, ScoredFinding, Severity
from trapwatch_ton.pipeline.impact import format_lead_time
from trapwatch_ton.sinks.base import DeliveryReceipt
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.client import validate_base_url
from trapwatch_ton.ton.units import format_ton
from trapwatch_ton.ton.untrusted import strip_control_chars

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"
TELEGRAM_MODERATION_SINK_NAME = "telegram_moderation"
TELEGRAM_OFFSET_CHAIN_ID = "telegram-bot-offset"

MAX_TG_HTML_CHARS = 3900
_CALLBACK_RE = re.compile(r"^tw:(pub|skip|fp):([0-9a-f]{16,32})$")
_TOKEN_FORBIDDEN_CHARS_RE = re.compile(r"[\s/?#]")

_UNICODE_DOT_RE = re.compile(r"(?<=[A-Za-z0-9-])[\u3002\uFF0E\uFF61\uFE52](?=[A-Za-z0-9-])")
_SCHEME_URL_RE = re.compile(
    r"(?<![A-Za-z0-9])(https?|ftp|tg|ton|tc|tonkeeper)://([^\s<>\"'()\[\]]*)",
    re.IGNORECASE,
)
_FULL_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?<![A-Za-z0-9]\.)"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:xn--[A-Za-z0-9-]{2,}|"
    r"com|net|org|io|xyz|app|ton|me|ru|su|ai|dev|co|gg|tv|cc|ly|pro|site|online|live|info|fun|"
    r"click|link|gift|win|shop|store|space|icu|finance|exchange|top|club|vip|bot|claim|drop|"
    r"dog|biz|us|uk|de|fr|nl|eu|to|is|in|it|ch|ca|au|jp|kr|cn|br|pl|ua|kz|by|tr|tech|cloud|"
    r"digital|network|trade|money|cash|pay|wallet|crypto|nft|dao|defi|game|bet|casino|news|"
    r"media|agency|world|zone|today|center|group|team|work|page|run|sh|so|vc|im|gs|pw|tk|ml|"
    r"ga|cf|gq|ws))"
    r"(?![A-Za-z0-9-]|\.[A-Za-z0-9])",
    re.IGNORECASE,
)
_TG_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9_])@([A-Za-z][A-Za-z0-9_]{4,31})\b")


class TelegramError(RuntimeError):
    """Raised on Telegram Bot API errors. Never contains the bot token."""


def defang_urls(text: str) -> str:
    """Neutralize clickable phishing URLs, domains, deep links, Unicode dots, and @handles."""
    # 1. Defang Unicode dot lookalikes between domain labels
    out = _UNICODE_DOT_RE.sub("[.]", text)

    # 2. Defang scheme + authority host (preserving exact `tonviewer.com` only)
    def _replace_scheme(m: re.Match[str]) -> str:
        scheme = m.group(1).lower()
        rest = m.group(2)
        if scheme == "https":
            safe_scheme = "hxxps://"
        elif scheme == "http":
            safe_scheme = "hxxp://"
        elif scheme == "ftp":
            safe_scheme = "fxp://"
        else:
            safe_scheme = f"{scheme}[:]//"
        # Split authority/host from path/query/fragment
        split_idx = len(rest)
        for sep in ("/", "?", "#"):
            pos = rest.find(sep)
            if pos != -1 and pos < split_idx:
                split_idx = pos
        authority = rest[:split_idx]
        tail = rest[split_idx:]
        host_only = authority.split("@")[-1].split(":")[0].lower().rstrip(".")
        if host_only == "tonviewer.com":
            return f"{safe_scheme}{authority}{tail}"
        return f"{safe_scheme}{authority.replace('.', '[.]')}{tail}"

    out = _SCHEME_URL_RE.sub(_replace_scheme, out)

    # 3. Defang bare multi-label domains (greedily matching full host so `tonviewer.com.xyz` is caught!)
    def _replace_domain(m: re.Match[str]) -> str:
        full_host = m.group(1)
        if full_host.lower() == "tonviewer.com":
            return full_host
        return full_host.replace(".", "[.]")

    out = _FULL_DOMAIN_RE.sub(_replace_domain, out)

    # 4. Defang Telegram @handles so phishing bots are never auto-linked
    return _TG_HANDLE_RE.sub(r"[@]\1", out)


def _escape_truncate(plain: str, max_escaped_len: int) -> str:
    """HTML-escape `plain` and truncate cleanly on plain-text boundaries so entities/tags never split."""
    if max_escaped_len <= 0:
        return ""
    escaped = html.escape(plain, quote=True)
    if len(escaped) <= max_escaped_len:
        return escaped
    if max_escaped_len == 1:
        return "…"
    lo, hi = 0, len(plain)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        cand = html.escape(plain[:mid].rstrip(), quote=True)
        if len(cand) + 1 <= max_escaped_len:
            lo = mid
        else:
            hi = mid - 1
    return html.escape(plain[:lo].rstrip(), quote=True) + "…"


def format_telegram_html(
    scored: ScoredFinding,
    *,
    for_channel: bool = False,
    language: str = "en",
    status_tag: str | None = None,
    max_chars: int = MAX_TG_HTML_CHARS,
) -> str:
    """Render a safe, balanced Telegram HTML message strictly <= `max_chars` (never slices raw HTML)."""
    f = scored.finding
    sev_badge = {
        Severity.CRITICAL: "CRITICAL",
        Severity.HIGH: "HIGH",
        Severity.MEDIUM: "MEDIUM",
        Severity.LOW: "LOW",
        Severity.INFO: "INFO",
    }[scored.severity]

    title_safe = _escape_truncate(defang_urls(strip_control_chars(f.title)), 220)
    summary_safe = _escape_truncate(defang_urls(strip_control_chars(f.summary)), 450)
    rule_safe = _escape_truncate(f.rule_code, 80)
    det_safe = _escape_truncate(f.detector_id, 80)

    header_lines: list[str] = [
        f"<b>[{sev_badge} {scored.score}/100] {title_safe}</b>",
        f"<code>{rule_safe}</code> ({html.escape(f.detector_kind.value, quote=True)}, {det_safe}, conf={f.confidence:.2f})",
        "",
        summary_safe,
    ]

    meta_lines: list[str] = []
    if scored.impact is not None:
        imp = scored.impact
        lbl = "Статус" if language == "ru" else "Impact"
        if imp.status == ImpactStatus.CONFIRMED_VICTIM:
            lead = format_lead_time(imp.lead_time_seconds, language=language)
            loss_s = format_ton(imp.confirmed_loss_nano)
            if language == "ru":
                val = f"ПОДТВЕРЖДЁННЫЙ УЩЕРБ — жертв: {imp.victims_count}"
                if imp.confirmed_loss_nano > 0:
                    val += f", потери: {loss_s} TON"
                if lead:
                    val += f" (обнаружено за {lead} до первой жертвы)"
            else:
                val = f"CONFIRMED VICTIM — {imp.victims_count} victim(s)"
                if imp.confirmed_loss_nano > 0:
                    val += f", {loss_s} TON lost"
                if lead:
                    val += f" (detected {lead} before first victim)"
        elif imp.status == ImpactStatus.ATTEMPTED:
            val = (
                "Попытка атаки (потери не подтверждены)"
                if language == "ru"
                else "Attack attempted (no confirmed loss yet)"
            )
        else:
            val = (
                "Ловушка найдена ДО потерь (0 жертв)"
                if language == "ru"
                else "Caught pre-exploit (0 victims so far)"
            )
        meta_lines.append(f"<b>{lbl}:</b> {html.escape(val, quote=True)}")
    if f.loss_nano > 0:
        lbl = "Оценка потерь" if language == "ru" else "Estimated loss"
        meta_lines.append(f"<b>{lbl}:</b> {html.escape(format_ton(f.loss_nano), quote=True)} TON")
    if f.mc_seqno is not None:
        lbl = "Блок" if language == "ru" else "Masterchain block"
        meta_lines.append(f"<b>{lbl}:</b> <code>{f.mc_seqno}</code>")
    if f.trace_id:
        tx_url = tonviewer_tx_url(f.trace_id)
        safe_url = html.escape(tx_url, quote=True)
        lbl = "Трейс" if language == "ru" else "Trace"
        meta_lines.append(f'<b>{lbl}:</b> <a href="{safe_url}">Tonviewer</a>')

    if f.attacker_addresses:
        lbl = "Подозреваемые адреса" if language == "ru" else "Attacker / suspect"
        addrs = ", ".join(
            f"<code>{_escape_truncate(_friendly(a, bounceable=False), 64)}</code>"
            for a in f.attacker_addresses[:4]
        )
        meta_lines.append(f"<b>{lbl}:</b> {addrs}")
    if f.affected_addresses:
        lbl = "Затронутые контракты" if language == "ru" else "Affected contracts"
        addrs = ", ".join(
            f"<code>{_escape_truncate(_friendly(a, bounceable=True), 64)}</code>"
            for a in f.affected_addresses[:4]
        )
        meta_lines.append(f"<b>{lbl}:</b> {addrs}")
    if f.victim_addresses:
        lbl = "Пострадавшие" if language == "ru" else "Victims"
        if len(f.victim_addresses) <= 3:
            addrs = ", ".join(
                f"<code>{_escape_truncate(_friendly(a, bounceable=False), 64)}</code>"
                for a in f.victim_addresses
            )
            meta_lines.append(f"<b>{lbl}:</b> {addrs}")
        else:
            first_addr = _escape_truncate(_friendly(f.victim_addresses[0], bounceable=False), 64)
            meta_lines.append(
                f"<b>{lbl}:</b> {len(f.victim_addresses)} (e.g. <code>{first_addr}</code>)"
            )

    if f.untrusted_text:
        flags_summary: list[str] = []
        previews: list[str] = []
        for key, val in f.untrusted_text.items():
            if isinstance(val, dict):
                fl = [str(x) for x in (val.get("flags") or [])]
                if fl:
                    flags_summary.append(f"{key}: {', '.join(fl)}")
                txt = val.get("text")
                if not for_channel and isinstance(txt, str) and txt.strip():
                    defanged = defang_urls(strip_control_chars(txt.strip()[:160]))
                    previews.append(f"{key}={defanged}")
        if flags_summary:
            lbl = "Флаги untrusted-текста" if language == "ru" else "Untrusted text flags"
            meta_lines.append(f"<b>{lbl}:</b> {_escape_truncate('; '.join(flags_summary), 280)}")
        if not for_channel and previews:
            lbl = "Карантинный текст (defanged)" if language == "ru" else "Quarantined text (defanged)"
            meta_lines.append(f"<b>{lbl}:</b> <code>{_escape_truncate(' | '.join(previews[:2]), 320)}</code>")

    footer_text = (
        "Сигнал основан только на ончейн-фактах и не гарантирует безопасность других контрактов."
        if language == "ru"
        else "On-chain risk signal only; absence of alerts never guarantees contract safety."
    )
    footer_block = f"<i>{html.escape(footer_text, quote=True)}</i>"
    status_block = (
        f"<b>Status:</b> <code>{_escape_truncate(status_tag, 100)}</code>" if status_tag else ""
    )

    static_top = "\n".join(header_lines)
    static_mid = "\n".join(meta_lines)
    fixed_parts = [p for p in (static_top, static_mid, footer_block, status_block) if p]
    fixed_len = sum(len(p) for p in fixed_parts) + 2 * max(0, len(fixed_parts) - 1)

    explanation_block = ""
    if scored.explanation:
        exp_lbl = "Разбор" if language == "ru" else "Analysis"
        wrapper_overhead = len(f"<b>{exp_lbl}:</b>\n") + 2  # +2 for "\n\n" separator
        escaped_budget = max_chars - fixed_len - wrapper_overhead
        if escaped_budget >= 40:
            raw_exp = defang_urls(strip_control_chars(scored.explanation))
            exp_safe = _escape_truncate(raw_exp, escaped_budget)
            explanation_block = f"<b>{exp_lbl}:</b>\n{exp_safe}"

    parts = [p for p in (static_top, static_mid, explanation_block, footer_block, status_block) if p]
    return "\n\n".join(parts)


def build_moderation_keyboard(fingerprint: str, *, language: str = "en") -> dict[str, Any]:
    """Build inline keyboard with <= 32-byte callback_data (well under Telegram's 64-byte limit)."""
    fp_prefix = fingerprint.strip().lower()[:24]
    if language == "ru":
        labels = ("Опубликовать", "Пропустить", "Ложное")
    else:
        labels = ("Publish", "Skip", "False Positive")
    return {
        "inline_keyboard": [
            [
                {"text": labels[0], "callback_data": f"tw:pub:{fp_prefix}"},
                {"text": labels[1], "callback_data": f"tw:skip:{fp_prefix}"},
                {"text": labels[2], "callback_data": f"tw:fp:{fp_prefix}"},
            ]
        ]
    }


class TelegramBotClient:
    """Minimal, hardened HTTPS client for the Telegram Bot API (zero extra SDK dependencies)."""

    def __init__(
        self,
        bot_token: str,
        *,
        base_url: str = TELEGRAM_API_BASE,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned = bot_token.strip()
        if not cleaned or _TOKEN_FORBIDDEN_CHARS_RE.search(cleaned):
            raise ValueError("bot_token must be non-empty and must not contain whitespace or URL delimiters")
        validated_base = validate_base_url(base_url, allow_insecure_local=(transport is not None))
        self._token = cleaned
        self._base_url = validated_base
        verify: ssl.SSLContext | bool = (
            ssl.create_default_context(cafile=certifi.where()) if transport is None else True
        )
        self._http = httpx.Client(
            base_url=f"{validated_base}/bot{cleaned}",
            headers={"User-Agent": "trapwatch-ton/0.1", "Accept": "application/json"},
            timeout=timeout,
            transport=transport,
            verify=verify,
            follow_redirects=False,
        )

    def __repr__(self) -> str:
        return f"TelegramBotClient(base_url={self._base_url!r}, authenticated=True)"

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> TelegramBotClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def call(
        self,
        method: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        try:
            response = self._http.post(f"/{method}", json=payload or {}, timeout=timeout)
        except httpx.TimeoutException:
            # Always raise `from None` so raw httpx Request URLs (containing bot_token) never chain!
            raise TelegramError(f"{method}: timeout") from None
        except httpx.TransportError as exc:
            raise TelegramError(f"{method}: network error ({type(exc).__name__})") from None

        try:
            data = response.json()
        except ValueError:
            raise TelegramError(
                f"{method}: HTTP {response.status_code} non-JSON response"
            ) from None

        if response.status_code != 200 or not isinstance(data, dict) or not data.get("ok"):
            desc = ""
            if isinstance(data, dict) and data.get("description"):
                desc = _scrub_token(str(data["description"]), token=self._token)
            raise TelegramError(
                f"{method}: HTTP {response.status_code}" + (f": {desc}" if desc else "")
            )
        return data.get("result")

    def send_message(
        self,
        chat_id: str | int,
        text_html: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_web_page_preview: bool = True,
    ) -> int:
        body: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": disable_web_page_preview,
        }
        if reply_markup is not None:
            body["reply_markup"] = reply_markup
        result = self.call("sendMessage", body)
        if not isinstance(result, dict) or "message_id" not in result:
            raise TelegramError("sendMessage: missing message_id in response")
        msg_id = result["message_id"]
        if isinstance(msg_id, bool) or not isinstance(msg_id, int):
            raise TelegramError("sendMessage: invalid message_id type in response")
        return msg_id

    def edit_message_text(
        self,
        chat_id: str | int,
        message_id: int,
        text_html: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        disable_web_page_preview: bool = True,
    ) -> None:
        body: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": int(message_id),
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": disable_web_page_preview,
        }
        if reply_markup is not None:
            body["reply_markup"] = reply_markup
        self.call("editMessageText", body)

    def answer_callback_query(
        self,
        callback_query_id: str,
        text: str,
        *,
        show_alert: bool = False,
    ) -> None:
        self.call(
            "answerCallbackQuery",
            {
                "callback_query_id": callback_query_id,
                "text": text[:190],
                "show_alert": show_alert,
            },
        )

    def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 20,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "timeout": max(0, int(timeout)),
            "limit": max(1, min(100, int(limit))),
            "allowed_updates": ["callback_query"],
        }
        if offset is not None:
            body["offset"] = int(offset)
        result = self.call("getUpdates", body, timeout=float(timeout) + 10.0)
        if not isinstance(result, list):
            return []
        return [u for u in result if isinstance(u, dict)]


class TelegramModerationSink:
    """AlertSink sending human-review draft cards to a private moderator chat (never auto-publishes)."""

    name = TELEGRAM_MODERATION_SINK_NAME

    def __init__(
        self,
        client: TelegramBotClient,
        *,
        admin_chat_id: str,
        language: str = "en",
    ) -> None:
        if not admin_chat_id or not str(admin_chat_id).strip():
            raise ValueError("admin_chat_id must not be empty")
        self._client = client
        self.admin_chat_id = str(admin_chat_id).strip()
        self.language = language if language in ("en", "ru") else "en"

    def emit(self, scored: ScoredFinding) -> DeliveryReceipt:
        text_html = format_telegram_html(scored, for_channel=False, language=self.language)
        keyboard = build_moderation_keyboard(scored.finding.fingerprint, language=self.language)
        msg_id = self._client.send_message(
            self.admin_chat_id,
            text_html,
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )
        return DeliveryReceipt(external_id=str(msg_id), moderation_status="pending")


class TelegramModerationWorker:
    """Processes Telegram moderation callbacks (`Publish` / `Skip` / `False Positive`) idempotently."""

    def __init__(
        self,
        *,
        client: TelegramBotClient,
        store: SQLiteStore,
        admin_chat_id: str,
        channel_chat_id: str | None = None,
        admin_user_ids: Sequence[int] = (),
        language: str = "en",
        sink_name: str = TELEGRAM_MODERATION_SINK_NAME,
    ) -> None:
        cleaned_chat = str(admin_chat_id).strip() if admin_chat_id is not None else ""
        if not cleaned_chat or not re.match(r"^-?\d+$", cleaned_chat):
            raise ValueError("admin_chat_id must be a numeric Telegram chat ID")
        self.client = client
        self.store = store
        self.admin_chat_id = cleaned_chat
        self.channel_chat_id = str(channel_chat_id).strip() if channel_chat_id else None
        validated_uids: list[int] = []
        for uid in admin_user_ids:
            if isinstance(uid, bool) or not isinstance(uid, int) or uid < 1:
                raise ValueError(f"admin_user_ids entries must be positive ints, got {uid!r}")
            validated_uids.append(uid)
        self.admin_user_ids = frozenset(validated_uids)
        self.language = language if language in ("en", "ru") else "en"
        self.sink_name = sink_name

        # Fail closed on group/supergroup chats when no explicit moderator user IDs are set
        if self.admin_chat_id.startswith("-") and not self.admin_user_ids:
            raise ValueError(
                "Group admin_chat_id requires non-empty TRAPWATCH_TELEGRAM_ADMIN_USER_IDS "
                "(fail-closed authorization guard)"
            )

    def poll_once(self, *, timeout: int = 0) -> list[str]:
        """Fetch pending Telegram callback updates once, process them, and advance saved offset."""
        cursor = self.store.get_cursor(chain_id=TELEGRAM_OFFSET_CHAIN_ID)
        offset = (cursor.last_mc_seqno + 1) if cursor is not None else None
        updates = self.client.get_updates(offset=offset, timeout=timeout)
        outcomes: list[str] = []
        max_update_id: int | None = None
        for upd in updates:
            uid = upd.get("update_id")
            if isinstance(uid, int) and not isinstance(uid, bool):
                max_update_id = uid if max_update_id is None else max(max_update_id, uid)
            outcomes.append(self.process_update(upd))
        if max_update_id is not None:
            self.store.update_cursor(max_update_id, chain_id=TELEGRAM_OFFSET_CHAIN_ID)
        return outcomes

    def poll_forever(
        self,
        *,
        poll_timeout: int = 20,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Continuously poll Telegram moderation callbacks until SIGINT, SIGTERM, or `stop_event`."""
        event = stop_event or threading.Event()
        is_main = threading.current_thread() is threading.main_thread()
        prev_int = prev_term = None
        if is_main:
            def _handle_stop(_signum: int, _frame: object) -> None:
                event.set()

            prev_int = signal.signal(signal.SIGINT, _handle_stop)
            prev_term = signal.signal(signal.SIGTERM, _handle_stop)
        try:
            while not event.is_set():
                try:
                    self.poll_once(timeout=poll_timeout)
                except TelegramError as exc:
                    logger.warning("Telegram moderation poll error (will retry): %s", exc)
                    event.wait(3.0)
        finally:
            if is_main and prev_int is not None and prev_term is not None:
                signal.signal(signal.SIGINT, prev_int)
                signal.signal(signal.SIGTERM, prev_term)

    def process_update(self, update: dict[str, Any]) -> str:
        """Validate authorization, execute atomic CAS state transition, and update Telegram UI."""
        cb = update.get("callback_query")
        if not isinstance(cb, dict):
            return "ignored"

        cb_id = str(cb.get("id") or "")
        from_user = cb.get("from") if isinstance(cb.get("from"), dict) else {}
        user_id = from_user.get("id")
        msg = cb.get("message") if isinstance(cb.get("message"), dict) else {}
        chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
        chat_id = chat.get("id")
        message_id = msg.get("message_id")
        data = str(cb.get("data") or "")

        # 1. Strict authorization check (reject bool as int, verify user_id on both DM & group chats)
        valid_chat = (
            isinstance(chat_id, int)
            and not isinstance(chat_id, bool)
            and str(chat_id) == self.admin_chat_id
        )
        valid_user = isinstance(user_id, int) and not isinstance(user_id, bool)
        if not valid_chat or not valid_user:
            if cb_id:
                self._safe_answer(cb_id, "Unauthorized", show_alert=True)
            return "unauthorized"
        if self.admin_user_ids:
            if user_id not in self.admin_user_ids:
                if cb_id:
                    self._safe_answer(cb_id, "Unauthorized user", show_alert=True)
                return "unauthorized"
        elif str(user_id) != self.admin_chat_id:
            if cb_id:
                self._safe_answer(cb_id, "Unauthorized user", show_alert=True)
            return "unauthorized"

        # 2. Strict callback_data parsing
        match = _CALLBACK_RE.match(data)
        if not match:
            if cb_id:
                self._safe_answer(cb_id, "Unsupported action", show_alert=False)
            return "invalid_callback"
        action, fp_prefix = match.group(1), match.group(2)

        # 3. Resolve finding uniquely
        payload = self.store.get_finding_by_prefix(fp_prefix)
        if payload is None:
            if cb_id:
                self._safe_answer(cb_id, "Finding not found or ambiguous", show_alert=True)
            return "not_found"

        from trapwatch_ton.pipeline.engine import _scored_from_payload

        scored = _scored_from_payload(payload)
        if scored is None:
            if cb_id:
                self._safe_answer(cb_id, "Finding payload malformed", show_alert=True)
            return "malformed"

        fp = scored.finding.fingerprint
        existing = self.store.get_alert_moderation_state(fp, self.sink_name)
        if existing is None:
            if cb_id:
                self._safe_answer(cb_id, "No pending moderation record", show_alert=True)
            return "missing_alert_record"

        if action == "pub":
            if not self.channel_chat_id:
                if cb_id:
                    self._safe_answer(cb_id, "Channel ID not configured", show_alert=True)
                return "channel_not_configured"
            # Render channel HTML BEFORE claiming CAS so formatting errors never strand 'publishing'
            channel_html = format_telegram_html(scored, for_channel=True, language=self.language)
            if not self.store.claim_alert_for_moderation(
                fp, self.sink_name, target_status="publishing"
            ):
                fresh = self.store.get_alert_moderation_state(fp, self.sink_name) or existing
                cur_status = str(fresh.get("moderation_status") or "processed")
                if cb_id:
                    self._safe_answer(cb_id, f"Already processed ({cur_status})", show_alert=False)
                return f"already:{cur_status}"

            try:
                ch_msg_id = self.client.send_message(
                    self.channel_chat_id,
                    channel_html,
                    disable_web_page_preview=True,
                )
            except TelegramError as exc:
                self.store.revert_alert_moderation_pending(fp, self.sink_name)
                if cb_id:
                    self._safe_answer(cb_id, f"Publish failed: {exc}", show_alert=True)
                return "publish_failed"
            except Exception:
                self.store.revert_alert_moderation_pending(fp, self.sink_name)
                raise

            ext_combined = f"{existing.get('external_id') or ''}|ch:{ch_msg_id}"
            self.store.finalize_alert_moderation(
                fp,
                self.sink_name,
                moderation_status="published",
                finding_status="published",
                external_id=ext_combined,
                require_current_status="publishing",
            )
            self._safe_update_admin_card(message_id, scored, status_tag=f"PUBLISHED (#{ch_msg_id})")
            if cb_id:
                self._safe_answer(cb_id, f"Published to channel (#{ch_msg_id})")
            return "published"

        target_status = "skipped" if action == "skip" else "false_positive"
        if not self.store.transition_pending_alert_moderation(
            fp,
            self.sink_name,
            moderation_status=target_status,
            finding_status=target_status,
        ):
            fresh = self.store.get_alert_moderation_state(fp, self.sink_name) or existing
            cur_status = str(fresh.get("moderation_status") or "processed")
            if cb_id:
                self._safe_answer(cb_id, f"Already processed ({cur_status})", show_alert=False)
            return f"already:{cur_status}"

        tag = "SKIPPED" if target_status == "skipped" else "FALSE POSITIVE"
        self._safe_update_admin_card(message_id, scored, status_tag=tag)
        if cb_id:
            self._safe_answer(cb_id, f"Marked as {target_status}")
        return target_status

    def _safe_answer(self, cb_id: str, text: str, *, show_alert: bool = False) -> None:
        try:
            self.client.answer_callback_query(cb_id, text, show_alert=show_alert)
        except TelegramError as exc:
            logger.warning("answerCallbackQuery failed: %s", exc)

    def _safe_update_admin_card(
        self,
        message_id: object,
        scored: ScoredFinding,
        *,
        status_tag: str,
    ) -> None:
        if isinstance(message_id, bool) or not isinstance(message_id, int):
            return
        try:
            updated = format_telegram_html(
                scored,
                for_channel=False,
                language=self.language,
                status_tag=status_tag,
                max_chars=MAX_TG_HTML_CHARS,
            )
            self.client.edit_message_text(
                self.admin_chat_id,
                message_id,
                updated,
                reply_markup={"inline_keyboard": []},
                disable_web_page_preview=True,
            )
        except TelegramError as exc:
            logger.warning("Failed to edit admin moderation card %s: %s", message_id, exc)


def _friendly(address: str, *, bounceable: bool) -> str:
    norm = safe_normalize(address)
    return to_friendly(norm, bounceable=bounceable) if norm else strip_control_chars(address)


def _scrub_token(text: str, *, token: str) -> str:
    cleaned = text[:4096].replace(token, "[REDACTED]")
    cleaned = strip_control_chars(cleaned).replace("\r", " ").replace("\n", " ")
    return " ".join(cleaned.split())[:180]
