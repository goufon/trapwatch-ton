#!/usr/bin/env python3
"""Offline golden regression dataset verifier for trapwatch-ton detectors.

Replays every frozen scenario in `datasets/*_golden.json` through the full
ScannerEngine pipeline (parser -> detectors -> scoring -> SQLite) and asserts exact
expected rule matches, RPC budgets, and 0 false positives on benign controls.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
from typing import Any

import httpx

from trapwatch_ton.chain.parser import parse_block_batch
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.detectors.registry import build_default_registry
from trapwatch_ton.models import Severity
from trapwatch_ton.pipeline.engine import ScannerEngine
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.client import ToncenterClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATASETS_DIR = ROOT / "datasets"
DEFAULT_DATASET = DATASETS_DIR / "stage2_golden.json"


def run_case(case: dict[str, Any]) -> tuple[bool, str]:
    """Execute one single- or multi-block golden case offline and return (passed, detail_message)."""
    case_id = str(case["id"])
    accounts_by_addr: dict[str, dict[str, Any]] = {
        k.lower(): v for k, v in (case.get("account_states") or {}).items()
    }
    nfts_by_addr: dict[str, dict[str, Any]] = {
        k.lower(): v for k, v in (case.get("nft_items") or {}).items()
    }
    masters_by_addr: dict[str, dict[str, Any]] = {
        k.lower(): v for k, v in (case.get("jetton_masters") or {}).items()
    }
    masters_metadata: dict[str, dict[str, Any]] = {
        k.upper(): v for k, v in (case.get("jetton_metadata") or {}).items()
    }

    rpc_calls = [0]

    def mock_handler(request: httpx.Request) -> httpx.Response:
        rpc_calls[0] += 1
        path = request.url.path
        if path.endswith("/accountStates"):
            addrs = request.url.params.get_list("address")
            accounts = [
                accounts_by_addr[a.lower()] for a in addrs if a.lower() in accounts_by_addr
            ]
            return httpx.Response(200, json={"accounts": accounts, "address_book": {}})
        if path.endswith("/nft/items"):
            addrs = request.url.params.get_list("address")
            items = [nfts_by_addr[a.lower()] for a in addrs if a.lower() in nfts_by_addr]
            return httpx.Response(200, json={"nft_items": items})
        if path.endswith("/jetton/masters"):
            addrs = request.url.params.get_list("address")
            items = [masters_by_addr[a.lower()] for a in addrs if a.lower() in masters_by_addr]
            meta = {
                a.upper(): masters_metadata[a.upper()]
                for a in addrs
                if a.upper() in masters_metadata
            }
            return httpx.Response(200, json={"jetton_masters": items, "metadata": meta})
        return httpx.Response(404)

    all_findings = []
    all_errors = []

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = pathlib.Path(tmpdir) / "golden.sqlite3"
        config = ScannerConfig(db_path=db_path, min_severity=Severity.INFO)
        registry = VerifiedRegistry.load_default()
        detectors = build_default_registry()

        with (
            SQLiteStore(db_path) as store,
            ToncenterClient(
                api_key="golden_offline",
                transport=httpx.MockTransport(mock_handler),
                sleep=lambda _: None,
            ) as client,
        ):
            engine = ScannerEngine(
                config=config,
                client=client,
                store=store,
                registry=registry,
                detectors=detectors,
            )
            blocks_spec = case.get("blocks")
            if isinstance(blocks_spec, list) and blocks_spec:
                for bspec in blocks_spec:
                    block = parse_block_batch(
                        int(bspec.get("mc_seqno", 50000000)),
                        list(bspec.get("traces") or []),
                        address_book=bspec.get("address_book") or case.get("address_book") or {},
                    )
                    rep = engine.process_block_batch(block)
                    all_findings.extend(rep.findings)
                    all_errors.extend(rep.detector_errors)
            else:
                block = parse_block_batch(
                    int(case.get("mc_seqno", 50000000)),
                    list(case.get("traces") or []),
                    address_book=case.get("address_book") or {},
                )
                rep = engine.process_block_batch(block)
                all_findings.extend(rep.findings)
                all_errors.extend(rep.detector_errors)

            if "expected_watched_contains" in case:
                watched_now = store.list_watched_addresses()
                for req_addr in case["expected_watched_contains"]:
                    if req_addr.lower() not in watched_now:
                        return False, f"{case_id}: expected {req_addr} in watched_actors"

            if "expected_watched_excludes" in case:
                watched_now = store.list_watched_addresses()
                for forbid_addr in case["expected_watched_excludes"]:
                    if forbid_addr.lower() in watched_now:
                        return False, f"{case_id}: unexpected {forbid_addr} tainted in watched_actors"

    if all_errors:
        return False, f"{case_id}: unexpected detector errors: {all_errors}"

    got_rules = sorted(f.finding.rule_code for f in all_findings)
    expected_rules = sorted(case.get("expected_rules") or [])
    if got_rules != expected_rules:
        return False, f"{case_id}: expected rules={expected_rules}, got={got_rules}"

    min_sev = case.get("expected_min_severity")
    if min_sev is not None:
        required = Severity(min_sev)
        if not any(f.severity.meets(required) for f in all_findings):
            got_sevs = [f.severity.value for f in all_findings]
            return False, f"{case_id}: expected at least {required.value}, got {got_sevs}"

    if "expected_attackers" in case:
        want_attackers = sorted(a.lower() for a in case["expected_attackers"])
        got_attackers = sorted({a.lower() for f in all_findings for a in f.finding.attacker_addresses})
        if got_attackers != want_attackers:
            return False, f"{case_id}: expected attackers={want_attackers}, got={got_attackers}"

    if "expected_victims" in case:
        want_victims = sorted(a.lower() for a in case["expected_victims"])
        got_victims = sorted({a.lower() for f in all_findings for a in f.finding.victim_addresses})
        if got_victims != want_victims:
            return False, f"{case_id}: expected victims={want_victims}, got={got_victims}"

    if "expected_loss_nano" in case:
        want_loss = int(case["expected_loss_nano"])
        got_losses = [f.finding.loss_nano for f in all_findings]
        if want_loss not in got_losses:
            return False, f"{case_id}: expected loss_nano={want_loss}, got={got_losses}"

    if "max_rpc_calls" in case and rpc_calls[0] > int(case["max_rpc_calls"]):
        return False, f"{case_id}: RPC budget exceeded ({rpc_calls[0]} > {case['max_rpc_calls']})"

    return True, f"{case_id}: OK ({got_rules})"


def verify_dataset(dataset_path: pathlib.Path = DEFAULT_DATASET) -> tuple[int, int, list[str]]:
    payload = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = payload.get("cases") or []
    passed = 0
    failures: list[str] = []
    for case in cases:
        ok, msg = run_case(case)
        if ok:
            passed += 1
        else:
            failures.append(msg)
    return passed, len(cases), failures


def verify_all_datasets() -> tuple[int, int, list[str]]:
    paths = sorted(DATASETS_DIR.glob("*_golden.json"))
    total_passed = 0
    total_cases = 0
    all_failures: list[str] = []
    for path in paths:
        p, t, fails = verify_dataset(path)
        total_passed += p
        total_cases += t
        all_failures.extend(f"[{path.name}] {f}" for f in fails)
    return total_passed, total_cases, all_failures


def main() -> int:
    passed, total, failures = verify_all_datasets()
    if failures:
        print(f"Golden dataset check FAILED ({passed}/{total}):")
        for line in failures:
            print(f"  - {line}")
        return 1
    print(f"Golden dataset check PASSED ({passed}/{total} cases, 0 diffs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
