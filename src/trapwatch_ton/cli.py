"""Command-line entrypoint for trapwatch-ton."""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from trapwatch_ton import __version__
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.detectors.registry import build_default_registry
from trapwatch_ton.models import Severity
from trapwatch_ton.pipeline.engine import ScannerEngine
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.sinks.base import AlertSink
from trapwatch_ton.sinks.console import ConsoleSink
from trapwatch_ton.sinks.jsonl import JsonlSink
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.address import AddressError
from trapwatch_ton.ton.client import ToncenterClient, ToncenterError


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected integer, got {raw!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1, got {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trapwatch",
        description="Read-only TON blockchain threat, honeypot, and exploit scanner.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--db", type=Path, help="Override SQLite database path.")
    parser.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        help="Minimum severity emitted to alert sinks.",
    )
    parser.add_argument("--jsonl", type=Path, help="Optional JSONL output file path.")
    parser.add_argument("--json", action="store_true", help="Emit command summary as JSON.")
    parser.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: WARNING).",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show SQLite cursor state, finding counts, and registry stats.")
    sub.add_parser("detectors", help="List registered signature and behavioral anomaly detectors.")

    p_block = sub.add_parser("scan-block", help="Scan a specific masterchain block by mc_seqno.")
    p_block.add_argument("mc_seqno", type=_positive_int, help="Masterchain block sequence number (>= 1).")
    p_block.add_argument(
        "--update-cursor",
        action="store_true",
        help="Persist mc_seqno to the ingestion cursor after scanning.",
    )

    p_trace = sub.add_parser("check-trace", help="Analyze a single trace by trace_id or tx_hash.")
    p_trace.add_argument("hash", help="TON trace_id or transaction hash.")

    p_contract = sub.add_parser(
        "check-contract", help="Inspect a TON contract or wallet against verified registries."
    )
    p_contract.add_argument("address", help="TON address (EQ.../UQ... or raw 0:<hex>).")

    p_watch = sub.add_parser("watch", help="Monitor live TON masterchain blocks continuously.")
    p_watch.add_argument(
        "--from-seqno",
        type=_positive_int,
        default=None,
        help="Starting masterchain seqno (only used if DB has no cursor yet).",
    )
    p_watch.add_argument(
        "--once",
        action="store_true",
        help="Run a single catch-up tick and exit.",
    )
    return parser


def _resolve_config(args: argparse.Namespace) -> ScannerConfig:
    cfg = ScannerConfig.from_env()
    if args.db is not None:
        cfg = replace(cfg, db_path=args.db)
    if args.min_severity is not None:
        cfg = replace(cfg, min_severity=Severity(args.min_severity))
    if args.jsonl is not None:
        cfg = replace(cfg, jsonl_path=args.jsonl)
    return cfg


def _build_sinks(config: ScannerConfig, *, as_json: bool) -> list[AlertSink]:
    sinks: list[AlertSink] = []
    if not as_json:
        sinks.append(ConsoleSink())
    if config.jsonl_path is not None:
        sinks.append(JsonlSink(config.jsonl_path))
    return sinks


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        config = _resolve_config(args)
        registry = VerifiedRegistry.load_default()
        detectors = build_default_registry()

        if args.command == "detectors":
            items = [
                {
                    "detector_id": d.detector_id,
                    "kind": d.kind.value,
                    "description": d.description,
                }
                for d in detectors.active(
                    enabled=config.enabled_detectors, disabled=config.disabled_detectors
                )
            ]
            if args.json:
                print(json.dumps({"detectors": items}, ensure_ascii=False, indent=2))
            elif not items:
                print("No active detectors enabled.")
            else:
                for item in items:
                    print(f"- {item['detector_id']} [{item['kind']}]: {item['description']}")
            return 0

        if args.command == "status":
            if config.db_path.is_file():
                with SQLiteStore(config.db_path) as store:
                    storage_stats = store.stats()
            else:
                storage_stats = {
                    "cursor_mc_seqno": None,
                    "cursor_updated_at": None,
                    "total_findings": 0,
                    "findings_by_severity": {},
                    "watched_actors": 0,
                    "actor_edges": 0,
                    "alerts_sent": 0,
                    "db_initialized": False,
                }
            payload = {
                "version": __version__,
                "db_path": str(config.db_path),
                "authenticated_toncenter": bool(config.toncenter_api_key),
                "min_severity": config.min_severity.value,
                "confirmation_lag": config.confirmation_lag,
                "storage": storage_stats,
                "registry": registry.summary_counts(),
                "active_detectors": len(
                    detectors.active(
                        enabled=config.enabled_detectors,
                        disabled=config.disabled_detectors,
                    )
                ),
            }
            if args.json:
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(f"trapwatch-ton v{__version__}")
                print(f"DB: {config.db_path} (cursor={payload['storage']['cursor_mc_seqno']})")
                print(
                    f"Findings: {payload['storage']['total_findings']} | "
                    f"Watched actors: {payload['storage']['watched_actors']} | "
                    f"Detectors: {payload['active_detectors']}"
                )
                print(f"Registry: {payload['registry']}")
            return 0

        with SQLiteStore(config.db_path) as store:
            sinks = _build_sinks(config, as_json=args.json)
            with ToncenterClient(
                api_key=config.toncenter_api_key,
                base_url=config.toncenter_base_url,
            ) as client:
                engine = ScannerEngine(
                    config=config,
                    client=client,
                    store=store,
                    registry=registry,
                    detectors=detectors,
                    sinks=sinks,
                )

                if args.command == "scan-block":
                    report = engine.scan_block(args.mc_seqno, update_cursor=args.update_cursor)
                    _print_report(report, as_json=args.json)
                    return 0

                if args.command == "check-trace":
                    report = engine.scan_trace_hash(args.hash)
                    _print_report(report, as_json=args.json)
                    return 0

                if args.command == "check-contract":
                    info = engine.inspect_contract(args.address)
                    if args.json:
                        print(json.dumps(info, ensure_ascii=False, indent=2))
                    else:
                        print(f"Address:  {info['user_friendly']}")
                        print(f"Raw:      {info['address']}")
                        print(f"Status:   {info['status']} | Balance: {info['balance_ton']} TON")
                        print(f"CodeHash: {info['code_hash']}")
                        if info["known_contract_code"]:
                            c = info["known_contract_code"]
                            print(f"Contract: {c['name']} {c['version']} ({c['family']}, {c['type']})")
                        if info["verified_marketplace_role"]:
                            m = info["verified_marketplace_role"]
                            print(f"Market:   {m['marketplace']} ({m['role']})")
                        if info["verified_token"]:
                            t = info["verified_token"]
                            print(f"Token:    {t['symbol']} ({t['name']})")
                        if info["known_attacker_cluster"]:
                            a = info["known_attacker_cluster"]
                            print(
                                f"ALERT:    Known attacker cluster '{a['cluster_id']}' "
                                f"(role={a['role']}): {a['notes']}"
                            )
                        if info.get("decoded_storage"):
                            ds = info["decoded_storage"]
                            print(f"Storage:  {json.dumps(ds, ensure_ascii=False)}")
                        if info.get("security_findings"):
                            print(f"Findings: {len(info['security_findings'])} risk signal(s) detected:")
                            for sf in info["security_findings"]:
                                print(
                                    f"  - [{sf['severity'].upper()} {sf['score']}/100] "
                                    f"{sf['rule_code']}: {sf['title']}"
                                )
                        print(f"Note:     {info['note']}")
                    return 0

                if args.command == "watch":
                    if args.once:
                        reports = engine.watch_once(start_seqno=args.from_seqno)
                        if args.json:
                            print(
                                json.dumps(
                                    [_report_to_dict(r) for r in reports],
                                    ensure_ascii=False,
                                    indent=2,
                                )
                            )
                        else:
                            print(
                                f"Processed {len(reports)} block(s), "
                                f"{sum(r.traces_scanned for r in reports)} trace(s), "
                                f"{sum(len(r.findings) for r in reports)} finding(s)."
                            )
                    else:
                        engine.watch_forever(start_seqno=args.from_seqno)
                    return 0
    except (AddressError, ToncenterError, ValueError, sqlite3.Error, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    return 0


def _report_to_dict(report) -> dict:
    return {
        "mc_seqno": report.mc_seqno,
        "traces_scanned": report.traces_scanned,
        "findings_count": len(report.findings),
        "new_findings": report.new_findings,
        "alerts_emitted": report.alerts_emitted,
        "truncated": report.truncated,
        "cursor_advanced": report.cursor_advanced,
        "detector_errors": [
            {"detector_id": e.detector_id, "scope": e.scope, "error": e.error}
            for e in report.detector_errors
        ],
        "sink_errors": list(report.sink_errors),
        "findings": [f.to_dict() for f in report.findings],
    }


def _print_report(report, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(_report_to_dict(report), ensure_ascii=False, indent=2))
        return
    print(
        f"Block={report.mc_seqno} | traces={report.traces_scanned} | "
        f"findings={len(report.findings)} (new={report.new_findings}, alerts={report.alerts_emitted})"
    )
    if report.truncated:
        print("Warning: trace pagination reached safety limit; cursor was not advanced.")
    for err in report.detector_errors:
        print(f"Detector error [{err.detector_id}]: {err.error}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
