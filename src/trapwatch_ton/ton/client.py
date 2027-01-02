"""Hardened Toncenter v3 HTTP client: the single network boundary for chain reads.

Guarantees:
- strictly read-only HTTP GET requests plus allowlisted read-only POST `/runGetMethod`
  (never broadcasts external messages or mutates chain state);
- enforces HTTPS base URLs (local loopback HTTP allowed only for local mocks/proxies);
- explicit certifi CA bundle verification when using real network transport;
- custom User-Agent (Toncenter rejects default Python user-agents with 403);
- thread-safe pacing under free-tier limits (10 rps with free key, 1 rps without);
- Retry-After (numeric and HTTP-date) + jittered exponential backoff on 429/5xx/transport;
- API key and control characters are scrubbed from exceptions, logs, and repr.
"""

from __future__ import annotations

import email.utils
import os
import random
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import certifi
import httpx

from trapwatch_ton.ton.address import safe_normalize, to_raw_upper
from trapwatch_ton.ton.untrusted import strip_control_chars

BASE_URL = "https://toncenter.com/api/v3"
USER_AGENT = "trapwatch-ton/0.1"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
# Strict allowlist of read-only TVM get-methods for `/api/v3/runGetMethod`
ALLOWED_GET_METHODS = frozenset(
    {
        "get_sale_data",
        "get_nft_data",
        "get_authority_address",
        "get_jetton_data",
        "get_wallet_data",
    }
)


class ToncenterError(RuntimeError):
    """Raised when Toncenter fails to return a usable JSON payload. Never includes API keys."""


def validate_base_url(base_url: str, *, allow_insecure_local: bool = False) -> str:
    """Validate Toncenter base URL scheme, host, and absence of credentials/query params."""
    parsed = urlparse(base_url.strip())
    if parsed.username or parsed.password:
        raise ValueError("base_url must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain query parameters or fragments")
    if parsed.scheme == "https" and parsed.hostname:
        return base_url.strip().rstrip("/")
    if (
        allow_insecure_local
        and parsed.scheme == "http"
        and parsed.hostname in _LOOPBACK_HOSTS
    ):
        return base_url.strip().rstrip("/")
    raise ValueError("base_url must use https:// (plaintext http:// is rejected to protect API keys)")


class ToncenterClient:
    """Read-only, rate-limited Toncenter API v3 client."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = BASE_URL,
        timeout: float = 20.0,
        max_attempts: int = 4,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        stop_event: threading.Event | None = None,
        allow_insecure_local: bool = False,
    ) -> None:
        if api_key is None:
            api_key = os.environ.get("TONCENTER_API_KEY") or None
        validated_url = validate_base_url(
            base_url, allow_insecure_local=(allow_insecure_local or transport is not None)
        )
        self._api_key = api_key
        self._has_key = bool(api_key)
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        # Leave small jitter margin under documented limits (10 rps free key / 1 rps anon).
        self._min_interval = 0.11 if api_key else 1.05
        self._max_attempts = max(1, max_attempts)
        self._sleep = sleep
        self._clock = clock
        self._stop_event = stop_event
        self._lock = threading.Lock()
        self._last_request: float | None = None

        verify: ssl.SSLContext | bool = (
            ssl.create_default_context(cafile=certifi.where()) if transport is None else True
        )
        self._http = httpx.Client(
            base_url=validated_url,
            headers=headers,
            timeout=timeout,
            transport=transport,
            verify=verify,
            follow_redirects=False,
        )

    def __repr__(self) -> str:
        return f"ToncenterClient(authenticated={self._has_key}, min_interval={self._min_interval}s)"

    def set_stop_event(self, event: threading.Event | None) -> threading.Event | None:
        """Bind an interruptible shutdown event for rate-limit/backoff sleeps; returns previous event."""
        prev = self._stop_event
        self._stop_event = event
        return prev

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> ToncenterClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _pause(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self._stop_event is not None:
            self._stop_event.wait(seconds)
        else:
            self._sleep(seconds)

    def _request(
        self,
        http_method: str,
        path: str,
        *,
        params: list[tuple[str, Any]] | dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        return_none_on_404_422: bool = False,
    ) -> dict[str, Any] | None:
        """Execute a rate-limited, retried read-only HTTP request returning a JSON object."""
        last_problem = ""
        for attempt in range(1, self._max_attempts + 1):
            if self._stop_event is not None and self._stop_event.is_set():
                raise ToncenterError(f"{path}: aborted due to shutdown")
            self._wait_for_slot()
            if self._stop_event is not None and self._stop_event.is_set():
                raise ToncenterError(f"{path}: aborted due to shutdown")
            try:
                if http_method == "GET":
                    response = self._http.get(path, params=params)
                else:
                    response = self._http.post(path, json=json_body)
            except httpx.TransportError as exc:
                last_problem = f"network error: {type(exc).__name__}"
            else:
                if response.status_code == 200:
                    try:
                        payload = response.json()
                    except ValueError as exc:
                        raise ToncenterError(f"{path}: response is not valid JSON") from exc
                    if not isinstance(payload, dict):
                        raise ToncenterError(f"{path}: expected JSON object")
                    return payload
                if return_none_on_404_422 and response.status_code in (404, 422):
                    return None
                if response.status_code == 429 or response.status_code >= 500:
                    last_problem = f"HTTP {response.status_code}"
                    retry_after = _retry_after_seconds(response)
                    if retry_after is not None and attempt < self._max_attempts:
                        self._pause(retry_after + random.uniform(0.0, 0.25))  # noqa: S311
                        continue
                else:
                    raise ToncenterError(
                        f"{path}: HTTP {response.status_code}: "
                        f"{_safe_error_text(response, secret=self._api_key)}"
                    )
            if attempt < self._max_attempts:
                base_wait = min(2**attempt, 20)
                self._pause(base_wait * random.uniform(0.5, 1.0))  # noqa: S311
        raise ToncenterError(
            f"{path}: failed after {self._max_attempts} attempts ({last_problem})"
        )

    def get(
        self,
        path: str,
        params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a rate-limited, retried GET request returning a JSON object."""
        payload = self._request("GET", path, params=params)
        if payload is None:
            raise ToncenterError(f"{path}: unexpected empty response")
        return payload

    def run_get_method(
        self,
        address: str,
        method: str,
        *,
        stack: Sequence[dict[str, Any]] = (),
    ) -> dict[str, Any] | None:
        """Execute a strictly read-only allowlisted TVM get-method via `/api/v3/runGetMethod`.

        Returns None when the account is uninitialized/not found (HTTP 404/422), while still
        propagating transient rate-limit/5xx/network errors as `ToncenterError`.
        """
        cleaned_method = method.strip()
        if cleaned_method not in ALLOWED_GET_METHODS:
            raise ValueError(
                f"Disallowed get-method {cleaned_method!r} "
                f"(allowed: {', '.join(sorted(ALLOWED_GET_METHODS))})"
            )
        norm = safe_normalize(address)
        if norm is None:
            raise ValueError(f"Invalid TON address for run_get_method: {address!r}")
        return self._request(
            "POST",
            "/runGetMethod",
            json_body={
                "address": to_raw_upper(norm),
                "method": cleaned_method,
                "stack": list(stack),
            },
            return_none_on_404_422=True,
        )

    def _wait_for_slot(self) -> None:
        with self._lock:
            now = self._clock()
            if self._last_request is not None:
                pause = self._min_interval - (now - self._last_request)
                if pause > 0:
                    self._pause(pause)
            self._last_request = self._clock()

    # --- High-level read-only Toncenter v3 queries ---

    def masterchain_info(self) -> dict[str, Any]:
        """Fetch latest masterchain block metadata."""
        return self.get("/masterchainInfo")

    def traces_by_mc_seqno(
        self,
        mc_seqno: int,
        *,
        limit: int = 100,
        offset: int = 0,
        include_actions: bool = True,
        sort: str = "asc",
    ) -> dict[str, Any]:
        """Fetch a single page of traces finalized in masterchain block `mc_seqno`."""
        return self.get(
            "/traces",
            params={
                "mc_seqno": mc_seqno,
                "limit": limit,
                "offset": offset,
                "sort": sort,
                "include_actions": "true" if include_actions else "false",
            },
        )

    def fetch_all_traces_for_block(
        self,
        mc_seqno: int,
        *,
        page_size: int = 256,
        max_pages: int = 50,
        include_actions: bool = True,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], bool]:
        """Paginate all traces for `mc_seqno`. Returns (dedup_traces, address_book, truncated)."""
        if page_size < 1:
            raise ValueError("page_size must be >= 1")
        if max_pages < 1:
            raise ValueError("max_pages must be >= 1")

        traces: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        address_book: dict[str, dict[str, Any]] = {}
        truncated = False
        offset = 0

        for page_idx in range(max_pages):
            payload = self.traces_by_mc_seqno(
                mc_seqno,
                limit=page_size,
                offset=offset,
                include_actions=include_actions,
            )
            page_traces = [t for t in (payload.get("traces") or []) if isinstance(t, dict)]
            if isinstance(payload.get("address_book"), dict):
                address_book.update(payload["address_book"])
            for item in page_traces:
                tid = item.get("trace_id")
                if isinstance(tid, str) and tid:
                    if tid in seen_ids:
                        continue
                    seen_ids.add(tid)
                traces.append(item)
            if len(page_traces) < page_size:
                break
            offset += len(page_traces)
            if page_idx == max_pages - 1:
                # Probe one extra row so exact multiples of page_size * max_pages don't false-truncate
                probe = self.traces_by_mc_seqno(
                    mc_seqno, limit=1, offset=offset, include_actions=False
                )
                truncated = bool(probe.get("traces"))
        return traces, address_book, truncated

    def trace_by_hash(
        self,
        trace_or_tx_hash: str,
        *,
        include_actions: bool = True,
    ) -> dict[str, Any]:
        """Look up a single trace by `trace_id`, falling back to `tx_hash`."""
        cleaned = trace_or_tx_hash.strip()
        if not cleaned:
            raise ValueError("trace_or_tx_hash must not be empty")
        inc = "true" if include_actions else "false"
        payload = self.get("/traces", params={"trace_id": cleaned, "include_actions": inc})
        if payload.get("traces"):
            return payload
        return self.get("/traces", params={"tx_hash": cleaned, "include_actions": inc})

    def account_states(
        self,
        addresses: Sequence[str],
        *,
        include_boc: bool = True,
        batch_size: int = 50,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Batch-fetch `/accountStates` (default 50 per request to stay well under URI length limits)."""
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        unique_canonical: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if norm and norm not in seen:
                seen.add(norm)
                unique_canonical.append(norm)

        accounts_out: dict[str, dict[str, Any]] = {}
        address_book: dict[str, dict[str, Any]] = {}
        if not unique_canonical:
            return accounts_out, address_book

        for start in range(0, len(unique_canonical), batch_size):
            chunk = unique_canonical[start : start + batch_size]
            params: list[tuple[str, Any]] = [("address", to_raw_upper(a)) for a in chunk]
            params.append(("include_boc", "true" if include_boc else "false"))
            payload = self.get("/accountStates", params=params)
            if isinstance(payload.get("address_book"), dict):
                address_book.update(payload["address_book"])
            for item in payload.get("accounts") or []:
                if not isinstance(item, dict):
                    continue
                norm = safe_normalize(item.get("address"))
                if norm:
                    accounts_out[norm] = item
        return accounts_out, address_book

    def nft_items(
        self,
        addresses: Sequence[str],
        *,
        batch_size: int = 50,
    ) -> dict[str, dict[str, Any]]:
        """Batch-fetch `/nft/items` (up to 50 NFT addresses per request)."""
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        unique_canonical: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if norm and norm not in seen:
                seen.add(norm)
                unique_canonical.append(norm)

        items_out: dict[str, dict[str, Any]] = {}
        if not unique_canonical:
            return items_out

        for start in range(0, len(unique_canonical), batch_size):
            chunk = unique_canonical[start : start + batch_size]
            params: list[tuple[str, Any]] = [("address", to_raw_upper(a)) for a in chunk]
            params.append(("limit", len(chunk)))
            payload = self.get("/nft/items", params=params)
            for item in payload.get("nft_items") or []:
                if not isinstance(item, dict):
                    continue
                norm = safe_normalize(item.get("address"))
                if norm:
                    items_out[norm] = item
        return items_out

    def jetton_masters(
        self,
        addresses: Sequence[str],
        *,
        batch_size: int = 50,
    ) -> dict[str, dict[str, Any]]:
        """Batch-fetch `/jetton/masters` (merging resolved off-chain `metadata.token_info`)."""
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        unique_canonical: list[str] = []
        seen: set[str] = set()
        for addr in addresses:
            norm = safe_normalize(addr)
            if norm and norm not in seen:
                seen.add(norm)
                unique_canonical.append(norm)

        masters_out: dict[str, dict[str, Any]] = {}
        if not unique_canonical:
            return masters_out

        for start in range(0, len(unique_canonical), batch_size):
            chunk = unique_canonical[start : start + batch_size]
            params: list[tuple[str, Any]] = [("address", to_raw_upper(a)) for a in chunk]
            params.append(("limit", len(chunk)))
            payload = self.get("/jetton/masters", params=params)
            raw_meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            meta_by_norm: dict[str, dict[str, Any]] = {}
            for k, v in raw_meta.items():
                kn = safe_normalize(k)
                if kn and isinstance(v, dict):
                    meta_by_norm[kn] = v

            for item in payload.get("jetton_masters") or []:
                if not isinstance(item, dict):
                    continue
                norm = safe_normalize(item.get("address"))
                if not norm:
                    continue
                merged = dict(item)
                meta_entry = meta_by_norm.get(norm)
                if isinstance(meta_entry, dict):
                    token_infos = meta_entry.get("token_info")
                    if isinstance(token_infos, list):
                        for ti in token_infos:
                            if isinstance(ti, dict) and ti.get("type") in (
                                "jetton_masters",
                                "jetton_master",
                                None,
                            ):
                                merged["metadata_token_info"] = dict(ti)
                                break
                masters_out[norm] = merged
        return masters_out


def _retry_after_seconds(response: httpx.Response) -> float | None:
    value = response.headers.get("Retry-After")
    if value is None:
        return None
    try:
        return min(max(float(value), 0.0), 60.0)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    delta = (dt - datetime.now(tz=UTC)).total_seconds()
    return min(max(delta, 0.0), 60.0)


def _safe_error_text(response: httpx.Response, *, secret: str | None = None) -> str:
    try:
        body = response.json()
    except ValueError:
        raw = response.text[:200]
    else:
        if isinstance(body, dict):
            raw = str(body.get("error") or body.get("detail") or body)[:200]
        else:
            raw = str(body)[:200]
    if secret:
        raw = raw.replace(secret, "[REDACTED]")
    cleaned = strip_control_chars(raw).replace("\r", " ").replace("\n", " ")
    return " ".join(cleaned.split())
