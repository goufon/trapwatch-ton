"""Crash-safe SQLite storage (WAL mode) for cursors, findings, attacker graphs, and alert logs.

Design principles:
- WAL mode + synchronous=NORMAL + busy_timeout=30000ms for concurrent reads without locking;
- explicit schema_migrations version check rejecting databases from newer incompatible versions,
  plus idempotent v1 -> v2 online migration adding `actor_edges`, `recent_counterparties`,
  and taint hop-depth/confidence metadata on `watched_actors`;
- monotonic masterchain cursor progression without stale root_hash carry-over;
- idempotent finding inserts keyed by deterministic SHA-256 `fingerprint`;
- registry provenance & shallow-hop protection in `watched_actors`;
- bounded `recent_counterparties` sliding window with UQ/EQ affix indexes for address poisoning;
- idempotent alert delivery & outbox retry queries (`alert_log`) ready for Stage 4 Telegram moderation.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from trapwatch_ton.models import ScoredFinding, Severity
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.ton.address import safe_normalize, to_friendly
from trapwatch_ton.ton.units import utc_now_iso

SCHEMA_VERSION = 3
DEFAULT_MAX_COUNTERPARTY_ROWS = 100_000
DEFAULT_MAX_SHADOW_ROWS = 20_000
_VALID_SHADOW_STATUSES = frozenset({"open", "reviewed_benign", "promoted_to_detector"})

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
    added_at TEXT NOT NULL,
    hop_depth INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 1.0,
    parent_address TEXT,
    last_seen_mc_seqno INTEGER
);

CREATE TABLE IF NOT EXISTS actor_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_address TEXT NOT NULL,
    dst_address TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    value_nano INTEGER NOT NULL DEFAULT 0,
    trace_id TEXT NOT NULL DEFAULT '',
    mc_seqno INTEGER,
    confidence REAL NOT NULL DEFAULT 0.75,
    first_seen_at TEXT NOT NULL,
    UNIQUE(src_address, dst_address, edge_type, trace_id)
);

CREATE INDEX IF NOT EXISTS idx_actor_edges_src ON actor_edges (src_address);
CREATE INDEX IF NOT EXISTS idx_actor_edges_dst ON actor_edges (dst_address);
CREATE INDEX IF NOT EXISTS idx_actor_edges_cluster ON actor_edges (cluster_id);

CREATE TABLE IF NOT EXISTS recent_counterparties (
    owner_address TEXT NOT NULL,
    counterparty_address TEXT NOT NULL,
    uq_prefix2 TEXT NOT NULL,
    uq_suffix3 TEXT NOT NULL,
    eq_prefix2 TEXT NOT NULL,
    eq_suffix3 TEXT NOT NULL,
    last_mc_seqno INTEGER NOT NULL,
    last_value_nano INTEGER NOT NULL DEFAULT 0,
    tx_count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (owner_address, counterparty_address)
);

CREATE INDEX IF NOT EXISTS idx_rc_owner_uq
    ON recent_counterparties (owner_address, uq_prefix2, uq_suffix3);
CREATE INDEX IF NOT EXISTS idx_rc_owner_eq
    ON recent_counterparties (owner_address, eq_prefix2, eq_suffix3);
CREATE INDEX IF NOT EXISTS idx_rc_seqno
    ON recent_counterparties (last_mc_seqno, updated_at);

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

CREATE TABLE IF NOT EXISTS tracked_traps (
    trap_address TEXT NOT NULL,
    finding_fingerprint TEXT NOT NULL,
    trap_kind TEXT NOT NULL,
    detector_id TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    expected_victim TEXT,
    excluded_actors_json TEXT NOT NULL DEFAULT '[]',
    detected_mc_seqno INTEGER,
    detected_utime INTEGER,
    detected_at TEXT NOT NULL,
    first_hit_mc_seqno INTEGER,
    first_hit_utime INTEGER,
    first_hit_trace_id TEXT,
    first_hit_at TEXT,
    victims_count INTEGER NOT NULL DEFAULT 0,
    confirmed_loss_nano INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    PRIMARY KEY (trap_address, finding_fingerprint),
    FOREIGN KEY (finding_fingerprint) REFERENCES findings(fingerprint) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tracked_traps_addr
    ON tracked_traps (trap_address, status);
CREATE INDEX IF NOT EXISTS idx_tracked_traps_fp
    ON tracked_traps (finding_fingerprint);

CREATE TABLE IF NOT EXISTS victim_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_fingerprint TEXT NOT NULL,
    trap_address TEXT NOT NULL,
    victim_address TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    tx_hash TEXT NOT NULL,
    mc_seqno INTEGER,
    hit_utime INTEGER,
    asset_kind TEXT NOT NULL,
    asset_id TEXT NOT NULL DEFAULT 'TON',
    loss_nano INTEGER NOT NULL DEFAULT 0,
    lead_time_seconds INTEGER,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    recorded_at TEXT NOT NULL,
    UNIQUE (trap_address, victim_address, trace_id, asset_kind, asset_id),
    FOREIGN KEY (finding_fingerprint) REFERENCES findings(fingerprint) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_victim_hits_fp
    ON victim_hits (finding_fingerprint);
CREATE INDEX IF NOT EXISTS idx_victim_hits_trap
    ON victim_hits (trap_address);

CREATE TABLE IF NOT EXISTS shadow_candidates (
    candidate_key TEXT PRIMARY KEY,
    bucket TEXT NOT NULL,
    mc_seqno INTEGER,
    trace_id TEXT NOT NULL,
    subject_address TEXT,
    value_nano INTEGER NOT NULL DEFAULT 0,
    novelty_score INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    first_seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shadow_status_score
    ON shadow_candidates (status, novelty_score DESC, mc_seqno DESC);
CREATE INDEX IF NOT EXISTS idx_shadow_mc_seqno
    ON shadow_candidates (mc_seqno);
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
            self._conn.execute("PRAGMA busy_timeout=30000;")
            # Check existing schema version BEFORE enabling WAL or executing DDL so
            # incompatible newer-version databases are never touched on disk.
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
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._migrate_v1_to_v2()
            with self._conn:
                self._conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, utc_now_iso()),
                )

    def _migrate_v1_to_v2(self) -> None:
        """Idempotently add Stage 3 columns to pre-existing v1 `watched_actors` tables."""
        cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(watched_actors)").fetchall()
        }
        alter_stmts: list[str] = []
        if "hop_depth" not in cols:
            alter_stmts.append(
                "ALTER TABLE watched_actors ADD COLUMN hop_depth INTEGER NOT NULL DEFAULT 0"
            )
        if "confidence" not in cols:
            alter_stmts.append(
                "ALTER TABLE watched_actors ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0"
            )
        if "parent_address" not in cols:
            alter_stmts.append("ALTER TABLE watched_actors ADD COLUMN parent_address TEXT")
        if "last_seen_mc_seqno" not in cols:
            alter_stmts.append("ALTER TABLE watched_actors ADD COLUMN last_seen_mc_seqno INTEGER")
        if alter_stmts:
            with self._conn:
                for stmt in alter_stmts:
                    self._conn.execute(stmt)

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

    def update_finding_payload_json(self, fingerprint: str, payload: dict[str, Any]) -> None:
        """Update stored JSON payload dictionary for an existing finding fingerprint."""
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE findings SET payload_json = ? WHERE fingerprint = ?",
                (payload_json, fingerprint),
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
        """Atomic snapshot of DB cursor, findings, actors, edges, and delivered alerts."""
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
            edges_count = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM actor_edges"
            ).fetchone()["cnt"]
            alerts_sent = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM alert_log WHERE status = 'sent'"
            ).fetchone()["cnt"]
            tracked_traps = self._conn.execute(
                """
                SELECT COUNT(DISTINCT t.trap_address) AS cnt
                FROM tracked_traps t
                JOIN findings f ON f.fingerprint = t.finding_fingerprint
                WHERE t.status IN ('active', 'exploited')
                  AND f.status != 'false_positive'
                """
            ).fetchone()["cnt"]
            exploited_traps = self._conn.execute(
                """
                SELECT COUNT(DISTINCT t.trap_address) AS cnt
                FROM tracked_traps t
                JOIN findings f ON f.fingerprint = t.finding_fingerprint
                WHERE t.victims_count > 0
                  AND t.status IN ('active', 'exploited')
                  AND f.status != 'false_positive'
                """
            ).fetchone()["cnt"]
            victim_hits_row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(vh.loss_nano), 0) AS total_loss
                FROM victim_hits vh
                JOIN findings f ON f.fingerprint = vh.finding_fingerprint
                WHERE f.status != 'false_positive'
                """
            ).fetchone()
            shadow_open = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM shadow_candidates WHERE status = 'open'"
            ).fetchone()["cnt"]
        by_severity = {str(r["severity"]): int(r["cnt"]) for r in sev_rows}
        return {
            "cursor_mc_seqno": int(cursor_row["last_mc_seqno"]) if cursor_row else None,
            "cursor_updated_at": str(cursor_row["updated_at"]) if cursor_row else None,
            "total_findings": sum(by_severity.values()),
            "findings_by_severity": by_severity,
            "watched_actors": int(actors_count),
            "actor_edges": int(edges_count),
            "alerts_sent": int(alerts_sent),
            "tracked_traps": int(tracked_traps),
            "exploited_traps": int(exploited_traps),
            "victim_hits": int(victim_hits_row["cnt"]),
            "confirmed_loss_nano": int(victim_hits_row["total_loss"]),
            "shadow_candidates_open": int(shadow_open),
        }

    # --- Watched actors / dynamic attacker graph ---

    def seed_watched_actors(self, registry: VerifiedRegistry) -> int:
        """Idempotently seed/promote `watched_actors` from verified registry attacker clusters."""
        changed = 0
        now = utc_now_iso()
        with self._lock, self._conn:
            for addr, actor in registry.attackers_by_address.items():
                cur = self._conn.execute(
                    """
                    INSERT INTO watched_actors (
                        address, role, cluster_id, source, notes, added_at,
                        hop_depth, confidence, parent_address, last_seen_mc_seqno
                    ) VALUES (?, ?, ?, 'registry', ?, ?, 0, 1.0, NULL, NULL)
                    ON CONFLICT(address) DO UPDATE SET
                        role = excluded.role,
                        cluster_id = excluded.cluster_id,
                        source = 'registry',
                        notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE watched_actors.notes END,
                        hop_depth = 0,
                        confidence = 1.0,
                        parent_address = NULL
                    WHERE watched_actors.source != 'registry'
                    """,
                    (addr, actor.role, actor.cluster_id, actor.notes, now),
                )
                changed += cur.rowcount
        return changed

    def upsert_watched_actor(
        self,
        address: str,
        *,
        role: str,
        cluster_id: str,
        source: str,
        notes: str = "",
        hop_depth: int = 0,
        confidence: float = 1.0,
        parent_address: str | None = None,
        last_seen_mc_seqno: int | None = None,
    ) -> bool:
        """Insert or update a watched actor protecting registry rows and shallower hop depths."""
        norm = safe_normalize(address)
        if not norm:
            return False
        norm_parent = safe_normalize(parent_address) if parent_address else None
        safe_hop = max(0, int(hop_depth))
        safe_conf = max(0.0, min(1.0, float(confidence)))
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO watched_actors (
                    address, role, cluster_id, source, notes, added_at,
                    hop_depth, confidence, parent_address, last_seen_mc_seqno
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(address) DO UPDATE SET
                    role = excluded.role,
                    cluster_id = excluded.cluster_id,
                    source = excluded.source,
                    notes = CASE WHEN excluded.notes != '' THEN excluded.notes ELSE watched_actors.notes END,
                    hop_depth = excluded.hop_depth,
                    confidence = MAX(watched_actors.confidence, excluded.confidence),
                    parent_address = COALESCE(excluded.parent_address, watched_actors.parent_address),
                    last_seen_mc_seqno = CASE
                        WHEN excluded.last_seen_mc_seqno IS NULL THEN watched_actors.last_seen_mc_seqno
                        WHEN watched_actors.last_seen_mc_seqno IS NULL THEN excluded.last_seen_mc_seqno
                        ELSE MAX(watched_actors.last_seen_mc_seqno, excluded.last_seen_mc_seqno)
                    END
                WHERE (watched_actors.source != 'registry' OR excluded.source = 'registry')
                  AND (excluded.hop_depth <= watched_actors.hop_depth OR excluded.source = 'registry')
                """,
                (
                    norm,
                    role,
                    cluster_id,
                    source,
                    notes,
                    utc_now_iso(),
                    safe_hop,
                    safe_conf,
                    norm_parent,
                    last_seen_mc_seqno,
                ),
            )
            return cur.rowcount > 0

    def get_watched_actor(self, address: str | None) -> dict[str, Any] | None:
        norm = safe_normalize(address)
        if not norm:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT address, role, cluster_id, source, notes, added_at, "
                "hop_depth, confidence, parent_address, last_seen_mc_seqno "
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

    def list_watched_actors(self) -> dict[str, dict[str, Any]]:
        """Return all watched actors keyed by canonical address."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT address, role, cluster_id, source, notes, added_at, "
                "hop_depth, confidence, parent_address, last_seen_mc_seqno "
                "FROM watched_actors"
            ).fetchall()
        return {str(r["address"]): dict(r) for r in rows}

    def record_actor_edge(
        self,
        src_address: str,
        dst_address: str,
        *,
        edge_type: str,
        cluster_id: str,
        value_nano: int = 0,
        trace_id: str | None = None,
        mc_seqno: int | None = None,
        confidence: float = 0.75,
    ) -> bool:
        """Idempotently persist an auditable attacker cluster graph edge."""
        src_norm = safe_normalize(src_address)
        dst_norm = safe_normalize(dst_address)
        if not src_norm or not dst_norm:
            return False
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO actor_edges (
                    src_address, dst_address, edge_type, cluster_id,
                    value_nano, trace_id, mc_seqno, confidence, first_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    src_norm,
                    dst_norm,
                    edge_type,
                    cluster_id,
                    max(0, int(value_nano)),
                    trace_id or "",
                    mc_seqno,
                    max(0.0, min(1.0, float(confidence))),
                    utc_now_iso(),
                ),
            )
            return cur.rowcount == 1

    def list_actor_edges(
        self,
        *,
        address: str | None = None,
        cluster_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List recorded attacker graph edges filtered by address or cluster."""
        safe_limit = max(1, int(limit))
        clauses: list[str] = []
        params: list[Any] = []
        if address:
            norm = safe_normalize(address)
            if not norm:
                return []
            clauses.append("(src_address = ? OR dst_address = ?)")
            params.extend([norm, norm])
        if cluster_id:
            clauses.append("cluster_id = ?")
            params.append(cluster_id)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT src_address, dst_address, edge_type, cluster_id, value_nano, "  # noqa: S608
                f"trace_id, mc_seqno, confidence, first_seen_at "
                f"FROM actor_edges {where}ORDER BY id DESC LIMIT ?",
                (*params, safe_limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Recent counterparties (for address poisoning detection) ---

    def record_counterparties_batch(
        self,
        entries: Sequence[tuple[str, str, int, int]],
        *,
        max_rows: int = DEFAULT_MAX_COUNTERPARTY_ROWS,
    ) -> int:
        """Batch-upsert `(owner, counterparty, mc_seqno, value_nano)` and prune oldest above cap."""
        if not entries:
            return 0
        now = utc_now_iso()
        rows_to_write: list[tuple[Any, ...]] = []
        for owner_raw, cp_raw, mc_seqno, value_nano in entries:
            owner = safe_normalize(owner_raw)
            cp = safe_normalize(cp_raw)
            if not owner or not cp or owner == cp:
                continue
            uq = to_friendly(cp, bounceable=False)
            eq = to_friendly(cp, bounceable=True)
            rows_to_write.append(
                (
                    owner,
                    cp,
                    uq[2:4],
                    uq[-3:],
                    eq[2:4],
                    eq[-3:],
                    int(mc_seqno),
                    max(0, int(value_nano)),
                    now,
                )
            )
        if not rows_to_write:
            return 0

        with self._lock, self._conn:
            self._conn.executemany(
                """
                INSERT INTO recent_counterparties (
                    owner_address, counterparty_address,
                    uq_prefix2, uq_suffix3, eq_prefix2, eq_suffix3,
                    last_mc_seqno, last_value_nano, tx_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(owner_address, counterparty_address) DO UPDATE SET
                    last_mc_seqno = MAX(recent_counterparties.last_mc_seqno, excluded.last_mc_seqno),
                    last_value_nano = MAX(recent_counterparties.last_value_nano, excluded.last_value_nano),
                    tx_count = recent_counterparties.tx_count + 1,
                    updated_at = excluded.updated_at
                """,
                rows_to_write,
            )
            if max_rows > 0:
                cnt = int(
                    self._conn.execute("SELECT COUNT(*) AS cnt FROM recent_counterparties").fetchone()[
                        "cnt"
                    ]
                )
                if cnt > max_rows:
                    # Hysteresis pruning: trim to 90% of cap (or exact max_rows for tiny test caps)
                    target = max(1, int(max_rows * 0.9)) if max_rows >= 20 else max_rows
                    to_delete = cnt - target
                    self._conn.execute(
                        """
                        DELETE FROM recent_counterparties
                        WHERE rowid IN (
                            SELECT rowid FROM recent_counterparties
                            ORDER BY last_mc_seqno ASC, updated_at ASC
                            LIMIT ?
                        )
                        """,
                        (to_delete,),
                    )
        return len(rows_to_write)

    def find_counterparties_by_affix(
        self,
        owner_address: str,
        *,
        uq_prefix2: str,
        uq_suffix3: str,
        eq_prefix2: str,
        eq_suffix3: str,
    ) -> list[dict[str, Any]]:
        """Indexed O(log N) MULTI-INDEX OR lookup covering both same-form and UQ<->EQ cross-form matches."""
        owner = safe_normalize(owner_address)
        if not owner:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT counterparty_address, last_mc_seqno, last_value_nano, tx_count
                FROM recent_counterparties
                WHERE (owner_address = ? AND uq_prefix2 = ? AND uq_suffix3 = ?)
                   OR (owner_address = ? AND eq_prefix2 = ? AND eq_suffix3 = ?)
                   OR (owner_address = ? AND uq_prefix2 = ? AND uq_suffix3 = ?)
                   OR (owner_address = ? AND eq_prefix2 = ? AND eq_suffix3 = ?)
                """,
                (
                    owner,
                    uq_prefix2,
                    uq_suffix3,
                    owner,
                    eq_prefix2,
                    eq_suffix3,
                    owner,
                    eq_prefix2,
                    eq_suffix3,
                    owner,
                    uq_prefix2,
                    uq_suffix3,
                ),
            ).fetchall()
        return [dict(r) for r in rows]

    def is_known_counterparty(self, owner_address: str, counterparty_address: str) -> bool:
        owner = safe_normalize(owner_address)
        cp = safe_normalize(counterparty_address)
        if not owner or not cp:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM recent_counterparties "
                "WHERE owner_address = ? AND counterparty_address = ?",
                (owner, cp),
            ).fetchone()
        return row is not None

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

    # --- Stage 4: Finding lookup & atomic pre-moderation state transitions ---

    def get_finding(self, fingerprint: str) -> dict[str, Any] | None:
        """Fetch a single persisted finding by exact SHA-256 fingerprint."""
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, first_seen_at, status FROM findings WHERE fingerprint = ?",
                (fingerprint.strip().lower(),),
            ).fetchone()
        if row is None:
            return None
        item = json.loads(row["payload_json"])
        item["first_seen_at"] = row["first_seen_at"]
        item["status"] = row["status"]
        return item

    def get_finding_by_prefix(self, fp_prefix: str) -> dict[str, Any] | None:
        """Resolve a finding uniquely by hex prefix using an indexed B-tree range scan."""
        cleaned = fp_prefix.strip().lower()
        if len(cleaned) < 8 or not all(ch in "0123456789abcdef" for ch in cleaned):
            return None
        # Compute exclusive upper bound for ASCII-lowercase hex prefix range scan on PRIMARY KEY
        upper_bound = _hex_prefix_upper_bound(cleaned)
        with self._lock:
            if upper_bound is not None:
                rows = self._conn.execute(
                    "SELECT payload_json, first_seen_at, status FROM findings "
                    "WHERE fingerprint >= ? AND fingerprint < ? LIMIT 2",
                    (cleaned, upper_bound),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json, first_seen_at, status FROM findings "
                    "WHERE fingerprint >= ? LIMIT 2",
                    (cleaned,),
                ).fetchall()
        if len(rows) != 1:
            return None
        item = json.loads(rows[0]["payload_json"])
        item["first_seen_at"] = rows[0]["first_seen_at"]
        item["status"] = rows[0]["status"]
        return item

    def get_alert_moderation_state(
        self, fingerprint: str, sink_name: str
    ) -> dict[str, Any] | None:
        """Return the delivered alert_log row for `(fingerprint, sink_name)`."""
        with self._lock:
            row = self._conn.execute(
                "SELECT id, fingerprint, sink_name, status, external_id, moderation_status, created_at "
                "FROM alert_log WHERE fingerprint = ? AND sink_name = ? AND status = 'sent'",
                (fingerprint, sink_name),
            ).fetchone()
        return dict(row) if row is not None else None

    def claim_alert_for_moderation(
        self,
        fingerprint: str,
        sink_name: str,
        *,
        target_status: str,
    ) -> bool:
        """Atomically claim a `pending` alert (CAS) to prevent double-click duplicate publishing."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE alert_log
                SET moderation_status = ?
                WHERE fingerprint = ?
                  AND sink_name = ?
                  AND status = 'sent'
                  AND moderation_status = 'pending'
                """,
                (target_status, fingerprint, sink_name),
            )
            return cur.rowcount == 1

    def transition_pending_alert_moderation(
        self,
        fingerprint: str,
        sink_name: str,
        *,
        moderation_status: str,
        finding_status: str,
    ) -> bool:
        """Atomically claim `pending` alert and update `findings.status` in one transaction."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE alert_log
                SET moderation_status = ?
                WHERE fingerprint = ?
                  AND sink_name = ?
                  AND status = 'sent'
                  AND moderation_status = 'pending'
                """,
                (moderation_status, fingerprint, sink_name),
            )
            if cur.rowcount != 1:
                return False
            self._conn.execute(
                "UPDATE findings SET status = ? WHERE fingerprint = ?",
                (finding_status, fingerprint),
            )
            if finding_status == "false_positive":
                self._conn.execute(
                    "UPDATE tracked_traps SET status = 'dismissed' WHERE finding_fingerprint = ?",
                    (fingerprint,),
                )
            return True

    def finalize_alert_moderation(
        self,
        fingerprint: str,
        sink_name: str,
        *,
        moderation_status: str,
        finding_status: str,
        external_id: str | None = None,
        require_current_status: str | None = None,
    ) -> bool:
        """Atomically persist final moderation state across both `alert_log` and `findings`."""
        with self._lock, self._conn:
            status_clause = " AND moderation_status = ?" if require_current_status is not None else ""
            if external_id is not None:
                params: list[Any] = [moderation_status, external_id, fingerprint, sink_name]
                if require_current_status is not None:
                    params.append(require_current_status)
                cur = self._conn.execute(
                    f"""
                    UPDATE alert_log
                    SET moderation_status = ?, external_id = ?
                    WHERE fingerprint = ? AND sink_name = ? AND status = 'sent'{status_clause}
                    """,  # noqa: S608
                    params,
                )
            else:
                params = [moderation_status, fingerprint, sink_name]
                if require_current_status is not None:
                    params.append(require_current_status)
                cur = self._conn.execute(
                    f"""
                    UPDATE alert_log
                    SET moderation_status = ?
                    WHERE fingerprint = ? AND sink_name = ? AND status = 'sent'{status_clause}
                    """,  # noqa: S608
                    params,
                )
            if cur.rowcount != 1:
                return False
            self._conn.execute(
                "UPDATE findings SET status = ? WHERE fingerprint = ?",
                (finding_status, fingerprint),
            )
            if finding_status == "false_positive":
                self._conn.execute(
                    "UPDATE tracked_traps SET status = 'dismissed' WHERE finding_fingerprint = ?",
                    (fingerprint,),
                )
            return True

    def revert_alert_moderation_pending(self, fingerprint: str, sink_name: str) -> None:
        """Revert an in-progress `publishing` claim back to `pending` after a transient error."""
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE alert_log
                SET moderation_status = 'pending'
                WHERE fingerprint = ?
                  AND sink_name = ?
                  AND status = 'sent'
                  AND moderation_status = 'publishing'
                """,
                (fingerprint, sink_name),
            )

    def recover_stuck_publishing_alerts(
        self, sink_name: str = "telegram_moderation"
    ) -> int:
        """Recover any alerts left in `publishing` state after an unexpected process crash."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                UPDATE alert_log
                SET moderation_status = 'pending'
                WHERE sink_name = ?
                  AND status = 'sent'
                  AND moderation_status = 'publishing'
                """,
                (sink_name,),
            )
            return int(cur.rowcount)

    def list_pending_moderations(
        self,
        sink_name: str = "telegram_moderation",
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List pending pre-moderation alerts awaiting human approval."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT a.fingerprint, a.external_id, a.moderation_status, a.created_at,
                       f.severity, f.score, f.rule_code, f.payload_json
                FROM alert_log a
                JOIN findings f ON f.fingerprint = a.fingerprint
                WHERE a.sink_name = ?
                  AND a.status = 'sent'
                  AND a.moderation_status = 'pending'
                ORDER BY a.id ASC
                LIMIT ?
                """,
                (sink_name, max(1, int(limit))),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = json.loads(r["payload_json"])
            item["alert_external_id"] = r["external_id"]
            item["moderation_status"] = r["moderation_status"]
            out.append(item)
        return out

    # --- Stage 5: Tracked traps, confirmed victim hits, and shadow blind-spot discovery ---

    def register_tracked_trap(
        self,
        *,
        trap_address: str,
        finding_fingerprint: str,
        trap_kind: str,
        detector_id: str,
        rule_code: str,
        expected_victim: str | None = None,
        excluded_actors: Sequence[str] = (),
        detected_mc_seqno: int | None = None,
        detected_utime: int | None = None,
    ) -> bool:
        """Idempotently register an active trap/attacker address for post-detection victim tracking."""
        norm_trap = safe_normalize(trap_address)
        if not norm_trap:
            return False
        norm_expected = safe_normalize(expected_victim) if expected_victim else None
        norm_excluded = sorted(
            {n for a in excluded_actors if (n := safe_normalize(a)) is not None}
        )
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO tracked_traps (
                    trap_address, finding_fingerprint, trap_kind, detector_id, rule_code,
                    expected_victim, excluded_actors_json, detected_mc_seqno, detected_utime,
                    detected_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    norm_trap,
                    finding_fingerprint,
                    trap_kind,
                    detector_id,
                    rule_code,
                    norm_expected,
                    json.dumps(norm_excluded, ensure_ascii=True),
                    detected_mc_seqno,
                    detected_utime,
                    now,
                ),
            )
            return cur.rowcount == 1

    def get_active_traps_for_addresses(
        self,
        addresses: Sequence[str],
    ) -> list[dict[str, Any]]:
        """Batch-fetch tracked traps matching any canonical address touched in a block."""
        unique = sorted({n for a in addresses if (n := safe_normalize(a)) is not None})
        if not unique:
            return []
        rows_out: list[dict[str, Any]] = []
        with self._lock:
            for start in range(0, len(unique), 400):
                chunk = unique[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"""
                    SELECT t.trap_address, t.finding_fingerprint, t.trap_kind, t.detector_id, t.rule_code,
                           t.expected_victim, t.excluded_actors_json, t.detected_mc_seqno, t.detected_utime,
                           t.detected_at, t.first_hit_mc_seqno, t.first_hit_utime, t.first_hit_trace_id,
                           t.first_hit_at, t.victims_count, t.confirmed_loss_nano, t.status
                    FROM tracked_traps t
                    JOIN findings f ON f.fingerprint = t.finding_fingerprint
                    WHERE t.trap_address IN ({placeholders})
                      AND t.status IN ('active', 'exploited')
                      AND f.status != 'false_positive'
                    ORDER BY COALESCE(t.detected_utime, 999999999999) ASC, t.detected_at ASC, t.rowid ASC
                    """,  # noqa: S608
                    chunk,
                ).fetchall()
                for r in rows:
                    item = dict(r)
                    try:
                        item["excluded_actors"] = json.loads(item.pop("excluded_actors_json") or "[]")
                    except ValueError:
                        item["excluded_actors"] = []
                    rows_out.append(item)
        return rows_out

    def record_victim_hit(
        self,
        *,
        finding_fingerprint: str,
        trap_address: str,
        victim_address: str,
        trace_id: str,
        tx_hash: str,
        mc_seqno: int | None,
        hit_utime: int | None,
        asset_kind: str,
        asset_id: str = "TON",
        loss_nano: int = 0,
        evidence: dict[str, Any] | None = None,
        is_initial_finding_hit: bool = False,
    ) -> dict[str, Any] | None:
        """Atomically record a physical confirmed victim hit (idempotent per trap/victim/trace/asset).

        Deduplicates physical hits by `(trap_address, victim_address, trace_id, asset_kind, asset_id)`
        so multiple findings referencing the same trap address NEVER inflate hit counts or losses.
        """
        norm_trap = safe_normalize(trap_address)
        norm_victim = safe_normalize(victim_address)
        if not norm_trap or not norm_victim:
            return None
        safe_loss = max(0, int(loss_nano))
        now = utc_now_iso()
        with self._lock, self._conn:
            trap_row = self._conn.execute(
                """
                SELECT t.detected_utime, t.first_hit_utime, t.first_hit_trace_id, t.victims_count
                FROM tracked_traps t
                JOIN findings f ON f.fingerprint = t.finding_fingerprint
                WHERE t.trap_address = ?
                  AND t.finding_fingerprint = ?
                  AND t.status IN ('active', 'exploited')
                  AND f.status != 'false_positive'
                """,
                (norm_trap, finding_fingerprint),
            ).fetchone()
            if trap_row is None:
                return None

            detected_utime = trap_row["detected_utime"]
            lead_time: int | None = None
            if (
                not is_initial_finding_hit
                and detected_utime is not None
                and hit_utime is not None
                and int(hit_utime) > int(detected_utime)
            ):
                lead_time = int(hit_utime) - int(detected_utime)

            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO victim_hits (
                    finding_fingerprint, trap_address, victim_address, trace_id, tx_hash,
                    mc_seqno, hit_utime, asset_kind, asset_id, loss_nano, lead_time_seconds,
                    evidence_json, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_fingerprint,
                    norm_trap,
                    norm_victim,
                    trace_id,
                    tx_hash,
                    mc_seqno,
                    hit_utime,
                    asset_kind,
                    asset_id,
                    safe_loss,
                    lead_time,
                    json.dumps(evidence or {}, ensure_ascii=False, sort_keys=True),
                    now,
                ),
            )
            if cur.rowcount != 1:
                return None

            was_first_hit = int(trap_row["victims_count"]) == 0
            # Aggregate across physical hits for this trap_address (scoped to expected_victim when set)
            matching_traps = self._conn.execute(
                """
                SELECT t.finding_fingerprint, t.expected_victim, t.detected_utime,
                       t.first_hit_utime, t.first_hit_trace_id
                FROM tracked_traps t
                JOIN findings f ON f.fingerprint = t.finding_fingerprint
                WHERE t.trap_address = ?
                  AND t.status IN ('active', 'exploited')
                  AND f.status != 'false_positive'
                """,
                (norm_trap,),
            ).fetchall()

            updated_fingerprints: list[str] = []
            primary_victims = 0
            primary_loss = 0
            primary_first_lead: int | None = None
            primary_first_trace: str | None = trace_id

            for tr in matching_traps:
                tr_fp = str(tr["finding_fingerprint"])
                exp_v = tr["expected_victim"]
                if exp_v is not None and exp_v != norm_victim and tr_fp != finding_fingerprint:
                    continue
                if exp_v is not None:
                    agg = self._conn.execute(
                        """
                        SELECT COUNT(DISTINCT victim_address) AS distinct_victims,
                               COALESCE(SUM(loss_nano), 0) AS total_loss
                        FROM victim_hits
                        WHERE trap_address = ?
                          AND (victim_address = ? OR finding_fingerprint = ?)
                        """,
                        (norm_trap, exp_v, tr_fp),
                    ).fetchone()
                else:
                    agg = self._conn.execute(
                        """
                        SELECT COUNT(DISTINCT victim_address) AS distinct_victims,
                               COALESCE(SUM(loss_nano), 0) AS total_loss
                        FROM victim_hits
                        WHERE trap_address = ?
                        """,
                        (norm_trap,),
                    ).fetchone()
                d_victims = int(agg["distinct_victims"])
                t_loss = int(agg["total_loss"])
                prev_first_utime = tr["first_hit_utime"]
                prev_first_trace = tr["first_hit_trace_id"]
                update_first = (
                    prev_first_trace is None
                    or (prev_first_utime is None and hit_utime is not None)
                    or (
                        hit_utime is not None
                        and prev_first_utime is not None
                        and int(hit_utime) < int(prev_first_utime)
                    )
                )
                if update_first:
                    self._conn.execute(
                        """
                        UPDATE tracked_traps
                        SET victims_count = ?,
                            confirmed_loss_nano = ?,
                            status = 'exploited',
                            first_hit_mc_seqno = ?,
                            first_hit_utime = ?,
                            first_hit_trace_id = ?,
                            first_hit_at = ?
                        WHERE trap_address = ? AND finding_fingerprint = ?
                        """,
                        (
                            d_victims,
                            t_loss,
                            mc_seqno,
                            hit_utime,
                            trace_id,
                            now,
                            norm_trap,
                            tr_fp,
                        ),
                    )
                    eff_first_utime = hit_utime
                    eff_first_trace = trace_id
                else:
                    self._conn.execute(
                        """
                        UPDATE tracked_traps
                        SET victims_count = ?,
                            confirmed_loss_nano = ?,
                            status = 'exploited'
                        WHERE trap_address = ? AND finding_fingerprint = ?
                        """,
                        (d_victims, t_loss, norm_trap, tr_fp),
                    )
                    eff_first_utime = prev_first_utime
                    eff_first_trace = prev_first_trace

                updated_fingerprints.append(tr_fp)
                if tr_fp == finding_fingerprint:
                    primary_victims = d_victims
                    primary_loss = t_loss
                    primary_first_trace = eff_first_trace
                    tr_det = tr["detected_utime"]
                    if (
                        not is_initial_finding_hit
                        and tr_det is not None
                        and eff_first_utime is not None
                        and int(eff_first_utime) > int(tr_det)
                    ):
                        primary_first_lead = int(eff_first_utime) - int(tr_det)

            return {
                "trap_address": norm_trap,
                "finding_fingerprint": finding_fingerprint,
                "updated_fingerprints": updated_fingerprints,
                "victim_address": norm_victim,
                "victims_count": primary_victims,
                "confirmed_loss_nano": primary_loss,
                "lead_time_seconds": primary_first_lead,
                "first_hit_trace_id": primary_first_trace,
                "is_first_hit": was_first_hit,
            }

    def get_impact_for_finding(self, fingerprint: str) -> dict[str, Any] | None:
        """Return rolled-up physical victim impact across all active traps of a finding."""
        with self._lock:
            traps = self._conn.execute(
                """
                SELECT trap_address, expected_victim, detected_utime
                FROM tracked_traps
                WHERE finding_fingerprint = ? AND status IN ('active', 'exploited')
                """,
                (fingerprint,),
            ).fetchall()
            if not traps:
                return None

            min_detected: int | None = None
            seen_victims: set[str] = set()
            seen_hit_ids: set[int] = set()
            total_loss = 0
            best_first_hit: tuple[int, int, str] | None = None  # (utime_sort, id, trace_id)
            best_first_utime: int | None = None

            for tr in traps:
                det_u = tr["detected_utime"]
                if det_u is not None and (min_detected is None or int(det_u) < min_detected):
                    min_detected = int(det_u)
                exp_v = tr["expected_victim"]
                if exp_v is not None:
                    rows = self._conn.execute(
                        """
                        SELECT id, victim_address, loss_nano, trace_id, hit_utime
                        FROM victim_hits
                        WHERE trap_address = ?
                          AND (victim_address = ? OR finding_fingerprint = ?)
                        """,
                        (tr["trap_address"], exp_v, fingerprint),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """
                        SELECT id, victim_address, loss_nano, trace_id, hit_utime
                        FROM victim_hits
                        WHERE trap_address = ?
                        """,
                        (tr["trap_address"],),
                    ).fetchall()
                for hr in rows:
                    hid = int(hr["id"])
                    if hid in seen_hit_ids:
                        continue
                    seen_hit_ids.add(hid)
                    seen_victims.add(str(hr["victim_address"]))
                    total_loss += int(hr["loss_nano"])
                    hu = hr["hit_utime"]
                    sort_key = (int(hu) if hu is not None else 999999999999, hid, str(hr["trace_id"]))
                    if best_first_hit is None or sort_key < best_first_hit:
                        best_first_hit = sort_key
                        best_first_utime = int(hu) if hu is not None else None

        lead_time: int | None = None
        if (
            best_first_utime is not None
            and min_detected is not None
            and best_first_utime > min_detected
        ):
            lead_time = best_first_utime - min_detected
        return {
            "victims_count": len(seen_victims),
            "confirmed_loss_nano": total_loss,
            "lead_time_seconds": lead_time,
            "first_hit_trace_id": best_first_hit[2] if best_first_hit is not None else None,
        }

    def list_tracked_traps(
        self,
        *,
        only_exploited: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List active/exploited tracked traps ordered by confirmed victim impact and recency."""
        safe_limit = max(1, int(limit))
        clauses = ["t.status IN ('active', 'exploited')", "f.status != 'false_positive'"]
        if only_exploited:
            clauses.append("t.victims_count > 0")
        where = "WHERE " + " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT t.trap_address, t.finding_fingerprint, t.trap_kind, t.detector_id,
                       t.rule_code, t.expected_victim, t.detected_mc_seqno, t.detected_utime,
                       t.detected_at, t.first_hit_mc_seqno, t.first_hit_utime,
                       t.first_hit_trace_id, t.first_hit_at, t.victims_count,
                       t.confirmed_loss_nano, t.status, f.severity, f.score
                FROM tracked_traps t
                JOIN findings f ON f.fingerprint = t.finding_fingerprint
                {where}
                ORDER BY t.victims_count DESC, t.confirmed_loss_nano DESC, t.detected_at DESC
                LIMIT ?
                """,  # noqa: S608
                (safe_limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            lead_time: int | None = None
            if (
                item["detected_utime"] is not None
                and item["first_hit_utime"] is not None
                and int(item["first_hit_utime"]) > int(item["detected_utime"])
            ):
                lead_time = int(item["first_hit_utime"]) - int(item["detected_utime"])
            item["lead_time_seconds"] = lead_time
            out.append(item)
        return out

    def list_victim_hits(
        self,
        finding_fingerprint: str | None = None,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List confirmed victim hits (optionally filtered to one finding)."""
        safe_limit = max(1, int(limit))
        with self._lock:
            if finding_fingerprint is not None:
                rows = self._conn.execute(
                    """
                    SELECT id, finding_fingerprint, trap_address, victim_address, trace_id,
                           tx_hash, mc_seqno, hit_utime, asset_kind, asset_id, loss_nano,
                           lead_time_seconds, evidence_json, recorded_at
                    FROM victim_hits
                    WHERE finding_fingerprint = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (finding_fingerprint, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT id, finding_fingerprint, trap_address, victim_address, trace_id,
                           tx_hash, mc_seqno, hit_utime, asset_kind, asset_id, loss_nano,
                           lead_time_seconds, evidence_json, recorded_at
                    FROM victim_hits
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["evidence"] = json.loads(item.pop("evidence_json") or "{}")
            except ValueError:
                item["evidence"] = {}
            out.append(item)
        return out

    def record_shadow_candidate(
        self,
        *,
        candidate_key: str,
        bucket: str,
        trace_id: str,
        summary: str,
        details: dict[str, Any],
        mc_seqno: int | None = None,
        subject_address: str | None = None,
        value_nano: int = 0,
        novelty_score: int = 50,
        max_rows: int = DEFAULT_MAX_SHADOW_ROWS,
    ) -> bool:
        """Persist an unflagged shadow blind-spot candidate with bounded table pruning."""
        norm_subj = safe_normalize(subject_address) if subject_address else None
        clamped_score = max(0, min(100, int(novelty_score)))
        now = utc_now_iso()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO shadow_candidates (
                    candidate_key, bucket, mc_seqno, trace_id, subject_address,
                    value_nano, novelty_score, summary, details_json, status, first_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
                """,
                (
                    candidate_key,
                    bucket,
                    mc_seqno,
                    trace_id,
                    norm_subj,
                    max(0, int(value_nano)),
                    clamped_score,
                    summary,
                    json.dumps(details, ensure_ascii=False, sort_keys=True),
                    now,
                ),
            )
            inserted = cur.rowcount == 1
            if inserted and max_rows > 0:
                total = int(
                    self._conn.execute("SELECT COUNT(*) AS cnt FROM shadow_candidates").fetchone()["cnt"]
                )
                excess = total - max_rows
                if excess > 0:
                    self._conn.execute(
                        """
                        DELETE FROM shadow_candidates
                        WHERE candidate_key IN (
                            SELECT candidate_key FROM shadow_candidates
                            ORDER BY CASE WHEN status = 'open' THEN 1 ELSE 0 END ASC,
                                     novelty_score ASC,
                                     first_seen_at ASC
                            LIMIT ?
                        )
                        """,
                        (excess,),
                    )
                    still_present = self._conn.execute(
                        "SELECT 1 FROM shadow_candidates WHERE candidate_key = ?",
                        (candidate_key,),
                    ).fetchone()
                    return still_present is not None
            return inserted

    def list_shadow_candidates(
        self,
        *,
        bucket: str | None = None,
        status: str | None = "open",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List shadow blind-spot candidates sorted by novelty score and recency."""
        safe_limit = max(1, int(limit))
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if bucket is not None:
            clauses.append("bucket = ?")
            params.append(bucket)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(safe_limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT candidate_key, bucket, mc_seqno, trace_id, subject_address,
                       value_nano, novelty_score, summary, details_json, status, first_seen_at
                FROM shadow_candidates
                {where}
                ORDER BY novelty_score DESC, COALESCE(mc_seqno, 0) DESC, first_seen_at DESC
                LIMIT ?
                """,  # noqa: S608
                params,
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except ValueError:
                item["details"] = {}
            out.append(item)
        return out

    def update_shadow_candidate_status(self, candidate_key: str, status: str) -> bool:
        """Mark a shadow candidate as `open`, `reviewed_benign`, or `promoted_to_detector`."""
        if status not in _VALID_SHADOW_STATUSES:
            raise ValueError(f"Invalid shadow status {status!r}")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE shadow_candidates SET status = ? WHERE candidate_key = ?",
                (status, candidate_key),
            )
            return cur.rowcount == 1


def _hex_prefix_upper_bound(prefix: str) -> str | None:
    """Return the smallest string strictly greater than every hex string starting with `prefix`."""
    chars = list(prefix)
    for idx in range(len(chars) - 1, -1, -1):
        val = int(chars[idx], 16)
        if val < 15:
            chars[idx] = format(val + 1, "x")
            return "".join(chars[: idx + 1])
    return None
