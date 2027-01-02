"""Offline end-to-end tests for SQLite WAL store, config, resilience, pipeline, hygiene, and CLI."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

import httpx
import pytest

from trapwatch_ton.cli import main as cli_main
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.registry import DetectorRegistry
from trapwatch_ton.models import AccountSnapshot, DetectorKind, Finding, ScoredFinding, Severity, TraceRecord
from trapwatch_ton.pipeline.engine import ScannerEngine
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.sinks.console import ConsoleSink
from trapwatch_ton.sinks.jsonl import JsonlSink
from trapwatch_ton.storage.sqlite import SCHEMA_VERSION, SQLiteStore
from trapwatch_ton.ton.client import ToncenterClient, ToncenterError
from trapwatch_ton.ton.units import NANO_PER_TON


class _Exit216TestDetector(BaseDetector):
    detector_id = "test_exit_216"
    kind = DetectorKind.SIGNATURE
    description = "Test plugin flagging any tx with exit_code=216"

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        out: list[Finding] = []
        for tx in trace.ordered_transactions():
            if tx.compute_exit_code == 216:
                ctx.get_account_state(tx.account)
                out.append(
                    Finding(
                        detector_id=self.detector_id,
                        detector_kind=self.kind,
                        rule_code="nft_honeypot_hit",
                        title="Detected exit=216 failure",
                        summary="NFT transfer rejected with err::forbidden_not_owner",
                        confidence=1.0,
                        mc_seqno=trace.mc_seqno,
                        trace_id=trace.trace_id,
                        tx_hashes=(tx.tx_hash,),
                        affected_addresses=(tx.account,),
                        loss_nano=30 * NANO_PER_TON,
                    )
                )
        return out


class _CrashingOnTrace1Detector(BaseDetector):
    detector_id = "test_crashing"
    kind = DetectorKind.ANOMALY
    description = "Raises on trace_bad, succeeds on other traces"

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        if trace.trace_id == "trace_bad":
            raise RuntimeError("simulated detector bug")
        return [
            Finding(
                detector_id=self.detector_id,
                detector_kind=self.kind,
                rule_code="value_loss_on_failure",
                title="Healthy trace finding",
                summary="Caught after trace_bad isolated",
                confidence=0.8,
                mc_seqno=trace.mc_seqno,
                trace_id=trace.trace_id,
            )
        ]


class _RpcFailingDetector(BaseDetector):
    detector_id = "test_rpc_fail"
    kind = DetectorKind.SIGNATURE
    description = "Raises ToncenterError to verify non-swallowing"

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        raise ToncenterError("upstream 503 during BoC check")


class _FlakySink:
    name = "flaky"

    def __init__(self, fail_first: int = 1) -> None:
        self.fail_first = fail_first
        self.calls = 0
        self.received: list[str] = []

    def emit(self, scored: ScoredFinding) -> None:
        self.calls += 1
        if self.calls <= self.fail_first:
            raise RuntimeError("simulated 503 outage")
        self.received.append(scored.finding.fingerprint)


class _FailingExplainer:
    name = "broken_llm"

    def __init__(self) -> None:
        self.calls = 0

    def explain(self, scored: ScoredFinding) -> str:
        self.calls += 1
        raise RuntimeError("LLM quota exceeded")


def test_config_from_env_does_not_mutate_os_environ_and_validates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "TRAPWATCH_DB_PATH=custom.sqlite3\nTRAPWATCH_CONFIRMATION_LAG=3\nTONCENTER_API_KEY=dotenv_key\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("TONCENTER_API_KEY", raising=False)
    monkeypatch.delenv("TRAPWATCH_DB_PATH", raising=False)
    monkeypatch.delenv("TRAPWATCH_CONFIRMATION_LAG", raising=False)

    cfg = ScannerConfig.from_env(dotenv_path=env_file)
    assert cfg.db_path == Path("custom.sqlite3")
    assert cfg.confirmation_lag == 3
    assert cfg.toncenter_api_key == "dotenv_key"
    assert "dotenv_key" not in repr(cfg)
    assert "TONCENTER_API_KEY" not in os.environ

    with pytest.raises(ValueError, match="finite"):
        ScannerConfig(poll_interval_seconds=float("nan"))
    with pytest.raises(ValueError, match="finite"):
        ScannerConfig(poll_interval_seconds=float("inf"))
    with pytest.raises(ValueError, match="db_path"):
        ScannerConfig(db_path=Path("."))


def test_sqlite_wal_list_findings_cursor_monotonic_registry_protection_and_schema(tmp_path: Path) -> None:
    db_file = tmp_path / "trapwatch.sqlite3"
    reg = VerifiedRegistry.load_default()
    with SQLiteStore(db_file) as store:
        mode = store._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

        # Monotonic cursor & no stale root_hash carry-over
        assert store.update_cursor(1000, root_hash="root_1000") is True
        assert store.update_cursor(1001, root_hash=None) is True
        cur = store.get_cursor()
        assert cur is not None and cur.last_mc_seqno == 1001 and cur.root_hash is None

        # Backwards rewind blocked unless allow_rewind=True
        assert store.update_cursor(999, root_hash="old") is False
        assert store.get_cursor().last_mc_seqno == 1001
        assert store.update_cursor(999, root_hash="old", allow_rewind=True) is True
        assert store.get_cursor().last_mc_seqno == 999

        # Seeded registry actor cannot be overwritten by automated detector source
        attacker = "UQCodZf9FwPuOWDGbY5uEME9z0XWrCKPVcI-jbfo2m__WPG9"
        assert store.seed_watched_actors(reg) >= 6
        assert store.upsert_watched_actor(
            attacker, role="overwritten", cluster_id="bad", source="detector", notes="nope"
        ) is False
        actor = store.get_watched_actor(attacker)
        assert actor is not None and actor["source"] == "registry" and actor["role"] == "attacker_wallet"

        # SQL-side min_severity filtering finds CRITICAL buried under 200 LOW findings
        crit = ScoredFinding(
            finding=Finding(
                detector_id="d",
                detector_kind=DetectorKind.SIGNATURE,
                rule_code="nft_honeypot_hit",
                title="Early critical",
                summary="Must not be dropped",
                confidence=1.0,
                mc_seqno=1,
                trace_id="tr_crit",
            ),
            score=90,
            severity=Severity.CRITICAL,
        )
        assert store.save_finding(crit) is True
        for i in range(200):
            low = ScoredFinding(
                finding=Finding(
                    detector_id="d",
                    detector_kind=DetectorKind.ANOMALY,
                    rule_code="deployer_burst",
                    title=f"Low {i}",
                    summary="noise",
                    confidence=0.6,
                    mc_seqno=2 + i,
                    trace_id=f"tr_low_{i}",
                ),
                score=21,
                severity=Severity.LOW,
            )
            store.save_finding(low)
        crits = store.list_findings(limit=5, min_severity=Severity.CRITICAL)
        assert len(crits) == 1 and crits[0]["trace_id"] == "tr_crit"

        # Simulate newer incompatible DB schema version
        with store._conn:
            store._conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, '2099-01-01T00:00:00Z')",
                (SCHEMA_VERSION + 1,),
            )

    with pytest.raises(RuntimeError, match="newer than supported"):
        SQLiteStore(db_file)


def test_scan_context_caches_account_states_across_calls() -> None:
    reg = VerifiedRegistry.load_default()
    calls: list[list[str]] = []
    addr = "0:" + "4" * 64

    def loader(addresses):
        calls.append(list(addresses))
        return {a: AccountSnapshot(address=a, status="active", balance_nano=10) for a in addresses}

    ctx = ScanContext(registry=reg, account_loader=loader)
    snap1 = ctx.get_account_state(addr)
    snap2 = ctx.get_account_state(addr.upper())
    assert snap1 is not None and snap2 == snap1
    assert len(calls) == 1


def test_pipeline_resilience_lag_retries_explainer_fallback_and_rpc_propagation(tmp_path: Path) -> None:
    addr_nft = "0:" + "3" * 64
    addr_known_v4r1 = "0:" + "5" * 64
    addr_unknown = "0:" + "6" * 64
    account_state_calls = [0]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/masterchainInfo"):
            return httpx.Response(
                200, json={"last": {"seqno": 505, "root_hash": "r505", "gen_utime": "1700000505"}}
            )
        if path.endswith("/traces"):
            if "trace_id" in request.url.params:
                return httpx.Response(
                    200,
                    json={
                        "traces": [
                            {
                                "trace_id": "tr_single",
                                "mc_seqno_end": 500,
                                "transactions_order": ["tx_s"],
                                "transactions": {
                                    "tx_s": {
                                        "hash": "tx_s",
                                        "account": addr_nft.upper(),
                                        "lt": "1",
                                        "now": 1700000500,
                                        "description": {"compute_ph": {"type": "vm", "exit_code": 216}},
                                    }
                                },
                                "actions": [],
                            }
                        ],
                        "address_book": {},
                    },
                )
            seqno = int(request.url.params.get("mc_seqno", "500"))
            if seqno == 500:
                return httpx.Response(
                    200,
                    json={
                        "traces": [
                            {
                                "trace_id": "trace_bad",
                                "mc_seqno_end": 500,
                                "transactions_order": ["tx_fail"],
                                "transactions": {
                                    "tx_fail": {
                                        "hash": "tx_fail",
                                        "account": addr_nft.upper(),
                                        "lt": "10",
                                        "now": 1700000500,
                                        "description": {"compute_ph": {"type": "vm", "exit_code": 216}},
                                    }
                                },
                                "actions": [],
                            },
                            {
                                "trace_id": "trace_ok",
                                "mc_seqno_end": 500,
                                "transactions_order": ["tx_ok"],
                                "transactions": {
                                    "tx_ok": {
                                        "hash": "tx_ok",
                                        "account": addr_nft.upper(),
                                        "lt": "11",
                                        "now": 1700000500,
                                        "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                                    }
                                },
                                "actions": [],
                            },
                        ],
                        "address_book": {},
                    },
                )
            return httpx.Response(200, json={"traces": [], "address_book": {}})
        if path.endswith("/accountStates"):
            account_state_calls[0] += 1
            addrs = request.url.params.get_list("address")
            accounts = []
            for a in addrs:
                if a.lower() == addr_unknown:
                    continue
                accounts.append(
                    {
                        "address": a,
                        "status": "active",
                        "balance": "5000000000",
                        "code_hash": "a5WmQYucnSNZBF0edVm41UmuDlBvJMqrWPowyPsf64Y=",
                        "data_boc": "te6ccg==",
                    }
                )
            return httpx.Response(200, json={"accounts": accounts, "address_book": {}})
        return httpx.Response(404)

    db_path = tmp_path / "scanner.sqlite3"
    jsonl_path = tmp_path / "alerts.jsonl"
    console_buf = io.StringIO()
    flaky_sink = _FlakySink(fail_first=1)
    broken_explainer = _FailingExplainer()

    config = ScannerConfig(
        db_path=db_path,
        min_severity=Severity.HIGH,
        jsonl_path=jsonl_path,
        confirmation_lag=2,  # head=505 -> safe_head=503
        max_blocks_per_tick=10,
    )
    registry = VerifiedRegistry.load_default()
    detectors = DetectorRegistry()
    detectors.register(_CrashingOnTrace1Detector())
    detectors.register(_Exit216TestDetector())

    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(handler), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=config,
            client=client,
            store=store,
            registry=registry,
            detectors=detectors,
            sinks=[ConsoleSink(console_buf), JsonlSink(jsonl_path), flaky_sink],
            explainer=broken_explainer,
        )

        # Per-trace isolation: trace_bad crashes _CrashingOnTrace1Detector, but trace_ok still produces its finding!
        # min_severity=HIGH: only CRITICAL exit=216 is emitted to sinks (and invokes explainer once, falling back cleanly).
        rep1 = engine.scan_block(500, update_cursor=True)
        assert rep1.traces_scanned == 2
        assert rep1.cursor_advanced is True
        assert len(rep1.detector_errors) == 1
        assert len(rep1.findings) == 2
        assert rep1.new_findings == 2
        assert rep1.alerts_emitted == 2  # console + jsonl succeeded, flaky failed on 1st call
        assert len(rep1.sink_errors) == 1
        assert broken_explainer.calls == 1  # NOT called for below-threshold LOW finding
        assert "Detected exit=216 failure" in console_buf.getvalue()

        # Outbox retry respects cooldown (0 immediate retries at 60s cooldown, succeeds at 0s cooldown)
        assert engine.retry_failed_alerts(retry_cooldown_seconds=60) == 0
        assert engine.retry_failed_alerts(retry_cooldown_seconds=0) == 1
        assert len(flaky_sink.received) == 1
        assert engine.retry_failed_alerts(retry_cooldown_seconds=0) == 0  # idempotent once sent

        # Cross-block TTL cache invalidation: mutated tx.account in block 500 triggers a fresh fetch
        calls_before_rescan = account_state_calls[0]
        assert engine._account_cache.get(addr_nft) is not None
        rep2 = engine.scan_block(500, update_cursor=False)
        assert account_state_calls[0] == calls_before_rescan + 1
        assert rep2.new_findings == 0
        assert rep2.alerts_emitted == 0
        assert broken_explainer.calls == 1

        # watch_once respects confirmation_lag=2: head=505 -> safe_head=503 -> scans 501, 502, 503
        watch_reports = engine.watch_once()
        assert [r.mc_seqno for r in watch_reports] == [501, 502, 503]
        assert store.get_cursor().last_mc_seqno == 503

        # scan_trace_hash works end-to-end (both detectors emit on tr_single)
        tr_rep = engine.scan_trace_hash("tr_single")
        assert tr_rep.traces_scanned == 1 and len(tr_rep.findings) == 2

        # inspect_contract uses bounceable=True for active contract and bounceable=False (UQ...) for unknown
        info_known = engine.inspect_contract(addr_known_v4r1)
        assert info_known["known_contract_code"]["version"] == "v4r1"
        assert info_known["user_friendly"].startswith("EQ")
        info_unknown = engine.inspect_contract(addr_unknown)
        assert info_unknown["status"] == "unknown"
        assert info_unknown["user_friendly"].startswith("UQ")

        # watch_forever fails fast on invalid start_seqno and stops cleanly when stop_event is set
        with pytest.raises(ValueError, match="start_seqno"):
            engine.watch_forever(start_seqno=0)
        ev = threading.Event()
        ev.set()
        engine.watch_forever(stop_event=ev)

        # ToncenterError inside a detector MUST propagate (not swallowed) and preserve cursor
        rpc_detectors = DetectorRegistry()
        rpc_detectors.register(_RpcFailingDetector())
        rpc_engine = ScannerEngine(
            config=config,
            client=client,
            store=store,
            registry=registry,
            detectors=rpc_detectors,
        )
        with pytest.raises(ToncenterError, match="upstream 503"):
            rpc_engine.scan_block(500, update_cursor=True)
        assert store.get_cursor().last_mc_seqno == 503


def test_cli_offline_status_detectors_and_error_guards(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "nonexistent_dir" / "cli.sqlite3"
    # Read-only status must NOT create or mutate DB when it doesn't exist yet
    rc = cli_main(["--db", str(db_path), "--json", "status"])
    assert rc == 0
    assert not db_path.exists()
    out = json.loads(capsys.readouterr().out)
    assert out["registry"]["contract_codes"] >= 10
    assert out["storage"]["db_initialized"] is False

    rc2 = cli_main(["--db", str(db_path), "--json", "detectors"])
    assert rc2 == 0
    det_ids = [d["detector_id"] for d in json.loads(capsys.readouterr().out)["detectors"]]
    assert det_ids == [
        "sig_sale_storage_audit",
        "sig_nft_honeypot_hit",
        "sig_nft_trap",
        "sig_comment_phishing",
        "sig_address_poisoning",
        "sig_drainer_sweep",
        "sig_suspicious_jetton",
        "anom_value_loss_on_failure",
        "anom_multi_asset_drain",
        "anom_taint_cluster",
        "anom_unknown_contract_trap",
    ]

    # Invalid mc_seqno rejected by argparse
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["scan-block", "0"])
    assert exc_info.value.code == 2

    # Invalid TON address returns exit code 2 cleanly
    rc3 = cli_main(["--db", str(tmp_path / "err.sqlite3"), "check-contract", "not-an-address"])
    assert rc3 == 2


def test_hygiene_script_catches_wal_secrets_and_local_paths(tmp_path: Path) -> None:
    spec = importlib.util.spec_from_file_location(
        "check_repo_hygiene", Path(__file__).resolve().parent.parent / "scripts" / "check_repo_hygiene.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run([git_bin, "init", "-q"], cwd=tmp_path, check=True)  # noqa: S603
    (tmp_path / "leak.sqlite3-wal").write_text("bin", encoding="utf-8")
    fake_header = "X-API-" + "Key: " + ("a" * 32)
    fake_path = "/" + "Users" + "/alice/secret"
    fake_anthropic = "sk-" + "ant-api03-" + ("1234567890abcdef" * 2)
    (tmp_path / ".hygiene-local.patterns").write_text("my_private_codename\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text(
        f"{fake_header}\n{fake_path}\n{fake_anthropic}\nmy_private_codename\n",
        encoding="utf-8",
    )
    violations, count = mod.scan_repository(tmp_path)
    assert count == 3
    joined = "\n".join(violations)
    assert "[forbidden-file] leak.sqlite3-wal" in joined
    assert "[forbidden-file] .hygiene-local.patterns" in joined
    assert "[secret:api_key_header_or_query]" in joined
    assert "[secret:anthropic_key]" in joined
    assert "[hygiene:local_macos_path]" in joined
    assert "[hygiene:local_pattern_1] notes.txt" in joined
