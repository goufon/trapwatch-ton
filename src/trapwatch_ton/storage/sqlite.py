"""Crash-safe SQLite storage (WAL mode) for block cursors, findings, actors, and alert logs.

Design principles:
- WAL mode + synchronous=NORMAL + busy_timeout=30000ms for concurrent reads without locking;
- explicit schema_migrations version check rejecting databases from newer incompatible versions;
- monotonic masterchain cursor progression without stale root_hash carry-over;
- idempotent finding inserts keyed by deterministic SHA-256 `fingerprint`;
- registry provenance protection in `watched_actors` (automated taint cannot clobber verified rows);
- idempotent alert delivery & outbox retry queries (`alert_log`) ready for Stage 4 Telegram moderation.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from trapwatch_ton.models import ScoredFinding, Severity
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import utc_now_iso

SCHEMA_VERSION = 1

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingestion_cursor (
    chain_id TEXT PRIMARY KEY,
    last_mc_seqno INTEGER NOT NULL,
    root_hash TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    detector_id TEXT NOT NULL,
    detector_kind TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    score INTEGER NOT NULL,
    mc_seqno INTEGER,
    trace_id TEXT,
    loss_nano INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
);

CREATE INDEX IF NOT EXISTS idx_findings_mc_seqno ON findings (mc_seqno);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings (severity);
CREATE INDEX IF NOT EXISTS idx_findings_trace_id ON findings (trace_id);

CREATE TABLE IF NOT EXISTS watched_actors (
    address TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    source TEXT NOT NULL,
    notes TEXT,
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    sink_name TEXT NOT NULL,
    status TEXT NOT NULL,
    external_id TEXT,
    moderation_status TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (fingerprint) REFERENCES findings(fingerprint) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_log_sent_once
    ON alert_log (fingerprint, sink_name)
    WHERE status = 'sent';

CREATE INDEX IF NOT EXISTS idx_alert_log_fp_sink_status
    ON alert_log (fingerprint, sink_name, status);
"""


@dataclass(frozen=True)
class CursorState:
    chain_id: str
    last_mc_seqno: int
    root_hash: str | None
    updated_at: str


class SQLiteStore:
    """Thread-safe local SQLite WAL store for trapwatch-ton."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._init_db()
        except Exception:
            self._conn.close()
            raise

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=30000;")
            # Check existing schema version BEFORE executing DDL so newer databases are never mutated
            table_exists = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).fetchone()
            if table_exists is not None:
                row = self._conn.execute(
                    "SELECT MAX(version) AS max_ver FROM schema_migrations"
                ).fetchone()
                existing_ver = int(row["max_ver"]) if row and row["max_ver"] is not None else None
                if existing_ver is not None and existing_ver > SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Database schema version {existing_ver} is newer than supported version {SCHEMA_VERSION}"
                    )
            self._conn.executescript(_SCHEMA_SQL)
            with self._conn:
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, utc_now_iso()),
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- Cursor management ---

    def get_cursor(self, chain_id: str = "ton-mainnet") -> CursorState | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT chain_id, last_mc_seqno, root_hash, updated_at "
                "FROM ingestion_cursor WHERE chain_id = ?",
                (chain_id,),
            ).fetchone()
        if row is None:
            return None
        return CursorState(
            chain_id=str(row["chain_id"]),
            last_mc_seqno=int(row["last_mc_seqno"]),
            root_hash=row["root_hash"],
            updated_at=str(row["updated_at"]),
        )

    def update_cursor(
        self,
        mc_seqno: int,
        *,
        root_hash: str | None = None,
        chain_id: str = "ton-mainnet",
        allow_rewind: bool = False,
    ) -> bool:
        """Persist cursor monotonically (never carries stale root_hash forward).

        Returns True if the cursor row was inserted or updated.
        """
        now = utc_now_iso()
        with self._lock, self._conn:
            if allow_rewind:
                cur = self._conn.execute(
                    """
                    INSERT INTO ingestion_cursor (chain_id, last_mc_seqno, root_hash, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(chain_id) DO UPDATE SET
                        last_mc_seqno = excluded.last_mc_seqno,
                        root_hash = excluded.root_hash,
                        updated_at = excluded.updated_at
                    """,
                    (chain_id, int(mc_seqno), root_hash, now),
                )
            else:
                cur = self._conn.execute(
                    """
                    INSERT INTO ingestion_cursor (chain_id, last_mc_seqno, root_hash, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(chain_id) DO UPDATE SET
                        last_mc_seqno = excluded.last_mc_seqno,
                        root_hash = excluded.root_hash,
                        updated_at = excluded.updated_at
                    WHERE excluded.last_mc_seqno >= ingestion_cursor.last_mc_seqno
                    """,
                    (chain_id, int(mc_seqno), root_hash, now),
                )
            return cur.rowcount > 0

    # --- Findings (idempotent dedup) ---

    def save_finding(self, scored: ScoredFinding) -> bool:
        """Persist a scored finding idempotently. Returns True iff newly inserted."""
        f = scored.finding
        payload_json = json.dumps(scored.to_dict(), ensure_ascii=False, sort_keys=True)
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO findings (
                    fingerprint, detector_id, detector_kind, rule_code,
                    severity, score, mc_seqno, trace_id, loss_nano,
                    payload_json, first_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f.fingerprint,
                    f.detector_id,
                    str(f.detector_kind),
                    f.rule_code,
                    str(scored.severity),
                    int(scored.score),
                    f.mc_seqno,
                    f.trace_id,
                    int(f.loss_nano),
                    payload_json,
                    utc_now_iso(),
                ),
            )
            return cur.rowcount == 1

    def update_finding_payload(self, scored: ScoredFinding) -> None:
        """Update stored JSON payload (e.g. after attaching an explanation) without altering keys."""
        payload_json = json.dumps(scored.to_dict(), ensure_ascii=False, sort_keys=True)
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE findings SET payload_json = ? WHERE fingerprint = ?",
                (payload_json, scored.finding.fingerprint),
            )

    def list_findings(
        self,
        *,
        limit: int = 50,
        min_severity: Severity | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent persisted finding payloads filtered directly in SQL."""
        safe_limit = max(1, int(limit))
        with self._lock:
            if min_severity is not None:
                allowed = [s.value for s in Severity if s.meets(min_severity)]
                placeholders = ",".join("?" for _ in allowed)
                rows = self._conn.execute(
                    f"SELECT payload_json, first_seen_at, status FROM findings "  # noqa: S608
                    f"WHERE severity IN ({placeholders}) ORDER BY rowid DESC LIMIT ?",
                    (*allowed, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json, first_seen_at, status "
                    "FROM findings ORDER BY rowid DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = json.loads(row["payload_json"])
            item["first_seen_at"] = row["first_seen_at"]
            item["status"] = row["status"]
            results.append(item)
        return results

    def stats(self) -> dict[str, Any]:
        """Atomic snapshot of DB cursor, findings, actors, and delivered alerts."""
        with self._lock:
            cursor_row = self._conn.execute(
                "SELECT last_mc_seqno, updated_at FROM ingestion_cursor WHERE chain_id = ?",
                ("ton-mainnet",),
            ).fetchone()
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM findings GROUP BY severity"
            ).fetchall()
            actors_count = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM watched_actors"
            ).fetchone()["cnt"]
            alerts_sent = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM alert_log WHERE status = 'sent'"
            ).fetchone()["cnt"]
        by_severity = {str(r["severity"]): int(r["cnt"]) for r in sev_rows}
        return {
            "cursor_mc_seqno": int(cursor_row["last_mc_seqno"]) if cursor_row else None,
            "cursor_updated_at": str(cursor_row["updated_at"]) if cursor_row else None,
            "total_findings": sum(by_severity.values()),
            "findings_by_severity": by_severity,
            "watched_actors": int(actors_count),
            "alerts_sent": int(alerts_sent),
        }

    # --- Watched actors / dynamic attacker graph ---

    def seed_watched_actors(self, registry: VerifiedRegistry) -> int:
        """Idempotently seed `watched_actors` from verified registry attacker clusters."""
        inserted = 0
        now = utc_now_iso()
        with self._lock, self._conn:
            for addr, actor in registry.attackers_by_address.items():
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO watched_actors (
                        address, role, cluster_id, source, notes, added_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (addr, actor.role, actor.cluster_id, "registry", actor.notes, now),
                )
                inserted += cur.rowcount
        return inserted

    def upsert_watched_actor(
        self,
        address: str,
        *,
        role: str,
        cluster_id: str,
        source: str,
        notes: str = "",
    ) -> bool:
        """Insert or update a watched actor without allowing automated sources to clobber registry rows."""
        norm = safe_normalize(address)
        if not norm:
            return False
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO watched_actors (address, role, cluster_id, source, notes, added_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    role = excluded.role,
                    cluster_id = excluded.cluster_id,
                    source = excluded.source,
                    notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE watched_actors.notes END
                WHERE watched_actors.source != 'registry' OR excluded.source = 'registry'
                """,
                (norm, role, cluster_id, source, notes, utc_now_iso()),
            )
            return cur.rowcount > 0

    def get_watched_actor(self, address: str | None) -> dict[str, Any] | None:
        norm = safe_normalize(address)
        if not norm:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT address, role, cluster_id, source, notes, added_at "
                "FROM watched_actors WHERE address = ?",
                (norm,),
            ).fetchone()
        return dict(row) if row is not None else None

    def is_watched_actor(self, address: str | None) -> bool:
        return self.get_watched_actor(address) is not None

    def list_watched_addresses(self) -> set[str]:
        """Return all canonical watched actor addresses (used for fast in-memory lookups)."""
        with self._lock:
            rows = self._conn.execute("SELECT address FROM watched_actors").fetchall()
        return {str(r["address"]) for r in rows}

    # --- Alert delivery log & outbox retries ---

    def was_alert_sent(self, fingerprint: str, sink_name: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM alert_log WHERE fingerprint = ? AND sink_name = ? AND status = 'sent'",
                (fingerprint, sink_name),
            ).fetchone()
        return row is not None

    def failed_alert_attempts(self, fingerprint: str, sink_name: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM alert_log "
                "WHERE fingerprint = ? AND sink_name = ? AND status = 'failed'",
                (fingerprint, sink_name),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def list_retryable_findings(
        self,
        sink_name: str,
        *,
        min_severity: Severity,
        max_attempts: int = 3,
        retry_cooldown_seconds: int = 30,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return failed findings under max_attempts whose last attempt is older than cooldown."""
        allowed = [s.value for s in Severity if s.meets(min_severity)]
        placeholders = ",".join("?" for _ in allowed)
        cutoff = (
            datetime.now(tz=UTC) - timedelta(seconds=max(0, int(retry_cooldown_seconds)))
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT f.payload_json
                FROM findings f
                WHERE f.severity IN ({placeholders})
                  AND NOT EXISTS (
                      SELECT 1 FROM alert_log a
                      WHERE a.fingerprint = f.fingerprint
                        AND a.sink_name = ?
                        AND a.status = 'sent'
                  )
                  AND EXISTS (
                      SELECT 1 FROM alert_log a
                      WHERE a.fingerprint = f.fingerprint
                        AND a.sink_name = ?
                        AND a.status = 'failed'
                  )
                  AND (
                      SELECT COUNT(*) FROM alert_log a
                      WHERE a.fingerprint = f.fingerprint
                        AND a.sink_name = ?
                        AND a.status = 'failed'
                  ) < ?
                  AND (
                      SELECT MAX(a.created_at) FROM alert_log a
                      WHERE a.fingerprint = f.fingerprint
                        AND a.sink_name = ?
                        AND a.status = 'failed'
                  ) <= ?
                ORDER BY f.rowid ASC
                LIMIT ?
                """,  # noqa: S608
                (
                    *allowed,
                    sink_name,
                    sink_name,
                    sink_name,
                    int(max_attempts),
                    sink_name,
                    cutoff,
                    max(1, int(limit)),
                ),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def record_alert(
        self,
        fingerprint: str,
        sink_name: str,
        *,
        status: str,
        error: str | None = None,
        external_id: str | None = None,
        moderation_status: str | None = None,
    ) -> None:
        with self._lock, self._conn:
            if status == "sent":
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO alert_log (
                        fingerprint, sink_name, status, external_id, moderation_status, error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (fingerprint, sink_name, status, external_id, moderation_status, error, utc_now_iso()),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO alert_log (
                        fingerprint, sink_name, status, external_id, moderation_status, error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (fingerprint, sink_name, status, external_id, moderation_status, error, utc_now_iso()),
                )
