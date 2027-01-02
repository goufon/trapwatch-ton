"""Stage 5 tests: multi_asset_drain hot-wallet FP fix, read-only runGetMethod + stack decoders,
SQLite v3 migrations, Impact / Victim Tracker (`PRE_EXPLOIT` -> `CONFIRMED_VICTIM`),
`anom_unknown_contract_trap`, `ShadowDiscoveryCollector`, CLI commands, and Red-Team recall mutations.
"""

from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from pytoniq_core import Address, begin_cell

from trapwatch_ton.cli import main as cli_main
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.decoders.get_method_decoders import (
    parse_get_authority_address_stack,
    parse_get_jetton_data_stack,
    parse_get_nft_data_stack,
    parse_get_sale_data_stack,
)
from trapwatch_ton.detectors.anomalies.multi_asset_drain import MultiAssetDrainDetector
from trapwatch_ton.detectors.anomalies.unknown_contract_trap import UnknownContractTrapDetector
from trapwatch_ton.detectors.base import ScanContext
from trapwatch_ton.detectors.registry import build_default_registry
from trapwatch_ton.detectors.signatures.sale_storage_audit import SaleStorageAuditDetector
from trapwatch_ton.explainer.base import DeterministicExplainer
from trapwatch_ton.explainer.llm import build_quarantined_prompt_payload
from trapwatch_ton.models import (
    AccountSnapshot,
    ActionRecord,
    BlockBatch,
    DetectorKind,
    Finding,
    ImpactStatus,
    ImpactSummary,
    MessageRecord,
    Severity,
    TraceRecord,
    TransactionRecord,
)
from trapwatch_ton.pipeline.engine import ScannerEngine, _scored_from_payload
from trapwatch_ton.pipeline.shadow import extract_shadow_candidates_for_trace
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.sinks.telegram import format_telegram_html
from trapwatch_ton.storage.sqlite import SCHEMA_VERSION, SQLiteStore
from trapwatch_ton.ton.client import ToncenterClient
from trapwatch_ton.ton.units import NANO_PER_TON

USDT_MASTER = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"


def _addr_slice_b64(raw_addr: str) -> str:
    cell = begin_cell().store_address(Address(raw_addr)).end_cell()
    return base64.b64encode(cell.to_boc()).decode("ascii")


def test_multi_asset_drain_suppresses_hot_wallet_partial_batches_but_catches_real_drains() -> None:
    """Live-mainnet regression: preprocessed & high-balance partial-spend batches do not FP,
    while genuine >=80% wipe or single-collector >=50% drains still fire.
    """
    reg = VerifiedRegistry.load_default()
    det = MultiAssetDrainDetector()
    victim = "0:" + "1b" * 32
    rec1 = "0:" + "90" * 32
    rec2 = "0:" + "85" * 32
    jw = "0:" + "f7" * 32

    def _make_trace(
        *,
        trace_id: str,
        iface: str,
        balance_before: int,
        balance_after: int | None,
        ton_out: int,
        jetton_receiver: str,
    ) -> TraceRecord:
        return TraceRecord(
            trace_id=trace_id,
            mc_seqno=115606050,
            is_complete=True,
            transactions_order=("tx_w",),
            transactions={
                "tx_w": TransactionRecord(
                    tx_hash="tx_w",
                    account=victim,
                    lt=100,
                    now=1798806252,
                    balance_before_nano=balance_before,
                    balance_after_nano=balance_after,
                    in_msg=MessageRecord(msg_hash="ext", source=None, destination=victim, value_nano=0),
                    out_msgs=(
                        MessageRecord(
                            msg_hash="m_j",
                            source=victim,
                            destination=jw,
                            value_nano=50_000_000,
                            opcode="0x0f8a7ea5",
                        ),
                        MessageRecord(
                            msg_hash="m_t",
                            source=victim,
                            destination=rec1,
                            value_nano=ton_out,
                            opcode="0x00000000",
                        ),
                    ),
                )
            },
            actions=(
                ActionRecord(
                    action_id="a_j",
                    action_type="jetton_transfer",
                    success=True,
                    details={
                        "asset": USDT_MASTER,
                        "sender": victim,
                        "receiver": jetton_receiver,
                        "sender_jetton_wallet": jw,
                        "amount": "750000",
                    },
                ),
            ),
            address_book={victim: {"interfaces": [iface]}},
        )

    # 1. Exact live FP #1: wallet_v5r1 with 2,773 TON sending 17.12 TON + 0.75 USDT to 2 recipients (0.6%)
    fp1 = _make_trace(
        trace_id="tr_fp_v5r1_partial",
        iface="wallet_v5r1",
        balance_before=2773 * NANO_PER_TON,
        balance_after=None,
        ton_out=17 * NANO_PER_TON,
        jetton_receiver=rec2,
    )
    assert det.analyze_trace(fp1, ScanContext(registry=reg)) == []

    # 2. Exact live FP #2: wallet_preprocessed_v2 with 168,137 TON sending 3.95 TON + 32.9 USDT (0.002%)
    fp2 = _make_trace(
        trace_id="tr_fp_preprocessed",
        iface="wallet_preprocessed_v2",
        balance_before=168_137 * NANO_PER_TON,
        balance_after=None,
        ton_out=4 * NANO_PER_TON,
        jetton_receiver=rec1,
    )
    assert det.analyze_trace(fp2, ScanContext(registry=reg)) == []

    # 3. Real single-collector drain: wallet_v5r1 drains 60% of TON + USDT to ONE collector -> caught!
    real_single = _make_trace(
        trace_id="tr_real_single_60pct",
        iface="wallet_v5r1",
        balance_before=100 * NANO_PER_TON,
        balance_after=39 * NANO_PER_TON,
        ton_out=60 * NANO_PER_TON,
        jetton_receiver=rec1,
    )
    f_single = det.analyze_trace(real_single, ScanContext(registry=reg))
    assert len(f_single) == 1 and f_single[0].rule_code == "multi_asset_drain"

    # 4. Real split-collector drain: wallet_v5r1 wiped 92% TON -> rec1 + USDT -> rec2 -> caught!
    real_split = _make_trace(
        trace_id="tr_real_split_92pct",
        iface="wallet_v5r1",
        balance_before=50 * NANO_PER_TON,
        balance_after=4 * NANO_PER_TON,
        ton_out=46 * NANO_PER_TON,
        jetton_receiver=rec2,
    )
    f_split = det.analyze_trace(real_split, ScanContext(registry=reg))
    assert len(f_split) == 1 and f_split[0].evidence["split_collector"] is True


def test_run_get_method_allowlist_stack_decoders_and_unknown_sale_audit() -> None:
    """Read-only runGetMethod enforces allowlist, decodes TVM stacks, and catches unknown-code honeypots."""
    sale_addr = "0:" + "aa" * 32
    nft_addr = "0:" + "bb" * 32
    seller = "0:" + "cc" * 32
    real_owner = "0:" + "dd" * 32
    mp_addr = "0:" + "ee" * 32
    coll_addr = "0:" + "ff" * 32
    code_cell_b64 = base64.b64encode(begin_cell().store_uint(0x1234, 16).end_cell().to_boc()).decode("ascii")

    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/runGetMethod")
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        addr = body["address"].lower()
        calls.append((addr, method))
        if method == "get_sale_data" and addr == sale_addr:
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stack": [
                        {"type": "num", "value": "0x46495850"},  # FIXP
                        {"type": "num", "value": "0x0"},  # not complete
                        {"type": "num", "value": "1798800000"},
                        {"type": "slice", "value": _addr_slice_b64(mp_addr)},
                        {"type": "slice", "value": _addr_slice_b64(nft_addr)},
                        {"type": "slice", "value": _addr_slice_b64(seller)},
                        {"type": "num", "value": str(55 * NANO_PER_TON)},
                        {"type": "slice", "value": _addr_slice_b64(seller)},
                        {"type": "num", "value": str(2 * NANO_PER_TON)},
                        {"type": "slice", "value": _addr_slice_b64(mp_addr)},
                        {"type": "num", "value": "0"},
                    ],
                },
            )
        if method == "get_nft_data" and addr == nft_addr:
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stack": [
                        {"type": "num", "value": "-1"},
                        {"type": "num", "value": "42"},
                        {"type": "slice", "value": _addr_slice_b64(coll_addr)},
                        {"type": "slice", "value": _addr_slice_b64(real_owner)},
                    ],
                },
            )
        if method == "get_authority_address":
            return httpx.Response(
                200,
                json={"exit_code": 0, "stack": [{"type": "slice", "value": _addr_slice_b64(seller)}]},
            )
        if method == "get_jetton_data":
            return httpx.Response(
                200,
                json={
                    "exit_code": 0,
                    "stack": [
                        {"type": "num", "value": "1000000000"},
                        {"type": "num", "value": "-1"},
                        {"type": "slice", "value": _addr_slice_b64(seller)},
                        {"type": "cell", "value": code_cell_b64},
                        {"type": "cell", "value": code_cell_b64},
                    ],
                },
            )
        return httpx.Response(422, json={"error": "account uninitialized"})

    with ToncenterClient(api_key="test", transport=httpx.MockTransport(handler), sleep=lambda _: None) as client:
        # Strict allowlist enforcement: non-allowlisted method MUST raise ValueError
        with pytest.raises(ValueError, match="Disallowed get-method"):
            client.run_get_method(sale_addr, "send_raw_message")
        with pytest.raises(ValueError, match="Invalid TON address"):
            client.run_get_method("not-an-address", "get_sale_data")

        # 422 uninitialized account returns None cleanly (not exception)
        assert client.run_get_method("0:" + "99" * 32, "get_sale_data") is None

        # Verify pure stack decoders
        sd = parse_get_sale_data_stack(client.run_get_method(sale_addr, "get_sale_data"))
        assert sd is not None and sd.version == "unknown_get_sale_data" and sd.nano == 55 * NANO_PER_TON
        nft_res = parse_get_nft_data_stack(client.run_get_method(nft_addr, "get_nft_data"))
        assert nft_res is not None and nft_res.initialized is True and nft_res.owner_address == real_owner
        assert parse_get_authority_address_stack(client.run_get_method(nft_addr, "get_authority_address")) == seller
        jm_res = parse_get_jetton_data_stack(client.run_get_method(nft_addr, "get_jetton_data"))
        assert jm_res is not None and jm_res.total_supply == 1_000_000_000 and jm_res.wallet_code_hash

        # Red-Team Recall test: UNKNOWN-BYTECODE sale contract (mutated code_hash!) advertising `nft_sale`
        # -> BoC decoders are blind, yet `SaleStorageAuditDetector` catches BOTH untrusted marketplace & phantom NFT!
        trace = TraceRecord(
            trace_id="tr_unknown_sale_deploy",
            mc_seqno=900,
            is_complete=True,
            transactions_order=("tx_s1",),
            transactions={
                "tx_s1": TransactionRecord(
                    tx_hash="tx_s1",
                    account=sale_addr,
                    lt=10,
                    now=1798806252,
                    orig_status="uninit",
                    end_status="active",
                    code_hash_after="BrandNewMutatedSaleCodeHash=",
                )
            },
            address_book={sale_addr: {"interfaces": ["nft_sale"]}},
        )
        snaps = {
            sale_addr: AccountSnapshot(
                address=sale_addr,
                status="active",
                code_hash="BrandNewMutatedSaleCodeHash=",
                interfaces=("nft_sale",),
            ),
            nft_addr: AccountSnapshot(
                address=nft_addr,
                status="active",
                code_hash="BrandNewMutatedNftCodeHash=",
            ),
        }
        ctx = ScanContext(
            registry=VerifiedRegistry.load_default(),
            account_loader=lambda addrs: {a: snaps[a] for a in addrs if a in snaps},
            nft_loader=lambda _addrs: {},  # Simulate unindexed NFT so `get_nft_data` fallback triggers!
            get_method_loader=client.run_get_method,
            max_get_methods=4,
        )
        findings = SaleStorageAuditDetector().analyze_block(
            BlockBatch(mc_seqno=900, traces=(trace,)), ctx
        )
        rules = sorted(f.rule_code for f in findings)
        assert "fake_marketplace_storage" in rules
        assert "phantom_nft_listing" in rules

        # Budget enforcement: max_get_methods=1 blocks the second distinct getter
        budget_ctx = ScanContext(
            registry=VerifiedRegistry.load_default(),
            get_method_loader=client.run_get_method,
            max_get_methods=1,
        )
        assert budget_ctx.run_get_method(sale_addr, "get_sale_data") is not None
        assert budget_ctx.run_get_method(sale_addr, "get_sale_data") is not None  # cached!
        assert budget_ctx.run_get_method(nft_addr, "get_nft_data") is None  # budget exhausted


def test_sqlite_v2_to_v3_migration_and_shadow_pruning(tmp_path: Path) -> None:
    """Existing v2 DBs migrate cleanly to SCHEMA_VERSION == 3 and bounded shadow pruning works."""
    db_file = tmp_path / "legacy_v2.sqlite3"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
        INSERT INTO schema_migrations VALUES (2, '2026-12-29T00:00:00Z');
        CREATE TABLE ingestion_cursor (chain_id TEXT PRIMARY KEY, last_mc_seqno INTEGER NOT NULL, root_hash TEXT, updated_at TEXT NOT NULL);
        INSERT INTO ingestion_cursor VALUES ('ton-mainnet', 115000000, 'rh', '2026-12-29T00:00:00Z');
        CREATE TABLE findings (
            fingerprint TEXT PRIMARY KEY, detector_id TEXT NOT NULL, detector_kind TEXT NOT NULL,
            rule_code TEXT NOT NULL, severity TEXT NOT NULL, score INTEGER NOT NULL,
            mc_seqno INTEGER, trace_id TEXT, loss_nano INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL, first_seen_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new'
        );
        CREATE TABLE watched_actors (
            address TEXT PRIMARY KEY, role TEXT NOT NULL, cluster_id TEXT NOT NULL,
            source TEXT NOT NULL, notes TEXT, added_at TEXT NOT NULL,
            hop_depth INTEGER NOT NULL DEFAULT 0, confidence REAL NOT NULL DEFAULT 1.0,
            parent_address TEXT, last_seen_mc_seqno INTEGER
        );
        """
    )
    conn.commit()
    conn.close()

    with SQLiteStore(db_file) as store:
        assert SCHEMA_VERSION == 3
        assert store.get_cursor().last_mc_seqno == 115000000
        stats = store.stats()
        assert stats["tracked_traps"] == 0
        assert stats["victim_hits"] == 0
        assert stats["shadow_candidates_open"] == 0

        # Bounded shadow_candidates pruning keeps highest-novelty open candidates
        for idx in range(6):
            store.record_shadow_candidate(
                candidate_key=f"cand_{idx}",
                bucket="failed_value_loss",
                mc_seqno=100 + idx,
                trace_id=f"tr_{idx}",
                novelty_score=10 * (idx + 1),
                summary=f"Shadow {idx}",
                details={"i": idx},
                max_rows=3,
            )
        remaining = store.list_shadow_candidates(limit=10)
        assert len(remaining) == 3
        assert [c["novelty_score"] for c in remaining] == [60, 50, 40]
        assert store.update_shadow_candidate_status("cand_5", "reviewed_benign") is True
        assert len(store.list_shadow_candidates(status="open", limit=10)) == 2


def test_impact_victim_tracker_end_to_end_lead_time_and_false_hit_guards(tmp_path: Path) -> None:
    """End-to-end PRE_EXPLOIT -> CONFIRMED_VICTIM flow:
    1. Trap detected at block 1000 (`t=10000`) -> PRE_EXPLOIT (0 victims), registered in tracked_traps.
    2. Attacker self-topup, dust (<0.1 TON), and refunded/bounced calls are IGNORED.
    3. Victim #1 pays 39 TON at block 1020 (`t=10600`) -> CONFIRMED_VICTIM, lead_time=600s,
       escalation finding emitted, original finding impact updated, idempotent on replay!
    4. Victim #2 sends USDT to tracked address-poisoning vanity wallet -> CONFIRMED_VICTIM!
    """
    sale_addr = "0:" + "12" * 32
    nft_addr = "0:" + "34" * 32
    seller = "0:" + "56" * 32
    victim1 = "0:" + "78" * 32
    victim2 = "0:" + "9a" * 32
    poison_attacker = "0:" + "bc" * 32

    db_path = tmp_path / "impact.sqlite3"
    reg = VerifiedRegistry.load_default()

    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path, min_severity=Severity.INFO),
            client=client,
            store=store,
            registry=reg,
            detectors=build_default_registry(),
        )

        # Step 1: Persist a PRE_EXPLOIT phantom NFT listing + an address_poisoning alert at t=10000
        phantom_f = Finding(
            detector_id="sig_sale_storage_audit",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="phantom_nft_listing",
            title="Phantom v4r1 listing: NFT is NOT held by sale contract",
            summary="Active v4r1 lists NFT for 39 TON without custody.",
            confidence=1.0,
            mc_seqno=1000,
            trace_id="tr_deploy_phantom",
            affected_addresses=(sale_addr, nft_addr),
            attacker_addresses=(seller,),
            evidence={"contract": sale_addr, "seller": seller, "nft": nft_addr, "price_nano": 39 * NANO_PER_TON},
        )
        poison_f = Finding(
            detector_id="sig_address_poisoning",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="address_poisoning",
            title="Address poisoning (UQ 2+5 vanity match)",
            summary="Unsolicited dust from vanity address.",
            confidence=0.95,
            mc_seqno=1000,
            trace_id="tr_poison_dust",
            attacker_addresses=(poison_attacker,),
            victim_addresses=(victim2,),
            evidence={"vector": "ton_dust"},
        )
        rep0 = engine._finalize_findings(
            mc_seqno=1000,
            traces_scanned=2,
            raw_findings=[phantom_f, poison_f],
            detector_errors=[],
            truncated=False,
            watched_addresses=set(),
            trace_utimes={"tr_deploy_phantom": 10_000, "tr_poison_dust": 10_000},
            fallback_utime=10_000,
        )
        assert len(rep0.findings) == 2
        for sf in rep0.findings:
            assert sf.impact is not None
            assert sf.impact.status == ImpactStatus.PRE_EXPLOIT
            assert sf.impact.victims_count == 0
        assert store.stats()["tracked_traps"] == 2
        assert store.stats()["exploited_traps"] == 0

        # Step 2: Block 1010 contains ONLY noise (seller top-up, 0.01 TON dust, and fully bounced call) -> 0 hits!
        noise_traces = (
            TraceRecord(
                trace_id="tr_seller_topup",
                mc_seqno=1010,
                is_complete=True,
                transactions_order=("t_s",),
                transactions={
                    "t_s": TransactionRecord(
                        tx_hash="t_s",
                        account=sale_addr,
                        lt=10,
                        now=10_200,
                        in_msg=MessageRecord(msg_hash="ms", source=seller, destination=sale_addr, value_nano=5 * NANO_PER_TON),
                    )
                },
            ),
            TraceRecord(
                trace_id="tr_dust_probe",
                mc_seqno=1010,
                is_complete=True,
                transactions_order=("t_d",),
                transactions={
                    "t_d": TransactionRecord(
                        tx_hash="t_d",
                        account=sale_addr,
                        lt=11,
                        now=10_200,
                        in_msg=MessageRecord(msg_hash="md", source=victim1, destination=sale_addr, value_nano=10_000_000),
                    )
                },
            ),
            TraceRecord(
                trace_id="tr_bounced_refund",
                mc_seqno=1010,
                is_complete=True,
                transactions_order=("t_b",),
                transactions={
                    "t_b": TransactionRecord(
                        tx_hash="t_b",
                        account=sale_addr,
                        lt=12,
                        now=10_200,
                        in_msg=MessageRecord(msg_hash="mb1", source=victim1, destination=sale_addr, value_nano=39 * NANO_PER_TON),
                        out_msgs=(
                            MessageRecord(msg_hash="mb2", source=sale_addr, destination=victim1, value_nano=38_950_000_000, bounced=True),
                        ),
                    )
                },
            ),
        )
        rep_noise = engine.process_block_batch(BlockBatch(mc_seqno=1010, traces=noise_traces))
        assert [f for f in rep_noise.findings if f.finding.rule_code == "confirmed_victim_hit"] == []
        assert store.stats()["victim_hits"] == 0

        # Step 3: Block 1020 (+600s later) -> Victim #1 sends 39 TON to phantom sale (no return)
        # AND Victim #2 sends 250 USDT to address-poisoning vanity attacker!
        hit_batch = BlockBatch(
            mc_seqno=1020,
            gen_utime=10_600,
            traces=(
                TraceRecord(
                    trace_id="tr_victim1_buys_phantom",
                    mc_seqno=1020,
                    is_complete=True,
                    transactions_order=("t_v1",),
                    transactions={
                        "t_v1": TransactionRecord(
                            tx_hash="t_v1",
                            account=sale_addr,
                            lt=20,
                            now=10_600,
                            in_msg=MessageRecord(
                                msg_hash="mv1",
                                source=victim1,
                                destination=sale_addr,
                                value_nano=39 * NANO_PER_TON,
                            ),
                            out_msgs=(
                                MessageRecord(
                                    msg_hash="mv1_pay",
                                    source=sale_addr,
                                    destination=seller,
                                    value_nano=38 * NANO_PER_TON,
                                ),
                            ),
                        )
                    },
                ),
                TraceRecord(
                    trace_id="tr_victim2_sends_usdt_to_poisoner",
                    mc_seqno=1020,
                    is_complete=True,
                    transactions_order=("t_v2",),
                    transactions={
                        "t_v2": TransactionRecord(
                            tx_hash="t_v2",
                            account=poison_attacker,
                            lt=21,
                            now=10_900,
                            in_msg=MessageRecord(
                                msg_hash="mv2",
                                source=victim2,
                                destination=poison_attacker,
                                value_nano=1,
                                opcode="0x7362d09c",
                            ),
                        )
                    },
                    actions=(
                        ActionRecord(
                            action_id="a_usdt",
                            action_type="jetton_transfer",
                            success=True,
                            details={
                                "asset": USDT_MASTER,
                                "sender": victim2,
                                "receiver": poison_attacker,
                                "amount": "250000000",  # 250 USDT
                            },
                        ),
                    ),
                ),
            ),
        )
        rep_hits = engine.process_block_batch(hit_batch)
        escalations = [f for f in rep_hits.findings if f.finding.rule_code == "confirmed_victim_hit"]
        assert len(escalations) == 2

        phantom_esc = next(e for e in escalations if e.finding.evidence["trap_address"] == sale_addr)
        assert phantom_esc.severity in (Severity.HIGH, Severity.CRITICAL)
        assert phantom_esc.impact is not None
        assert phantom_esc.impact.status == ImpactStatus.CONFIRMED_VICTIM
        assert phantom_esc.impact.victims_count == 1
        assert phantom_esc.impact.confirmed_loss_nano == 39 * NANO_PER_TON
        assert phantom_esc.impact.lead_time_seconds == 600

        # Original persisted finding payload was synced to CONFIRMED_VICTIM!
        updated_orig = store.get_finding(phantom_f.fingerprint)
        assert updated_orig is not None
        assert updated_orig["impact"]["status"] == "confirmed_victim"
        assert updated_orig["impact"]["victims_count"] == 1
        assert updated_orig["impact"]["lead_time_seconds"] == 600
        rebuilt = _scored_from_payload(updated_orig)
        assert rebuilt is not None and rebuilt.impact is not None
        assert rebuilt.impact.lead_time_seconds == 600

        # Idempotency: replaying exact same block creates 0 duplicate hits!
        rep_replay = engine.process_block_batch(hit_batch)
        assert [f for f in rep_replay.findings if f.finding.rule_code == "confirmed_victim_hit"] == []
        assert store.stats()["victim_hits"] == 2
        assert store.stats()["exploited_traps"] == 2

        # Verify Impact rendering across DeterministicExplainer, LLM prompt payload, and Telegram HTML (RU & EN)
        det_text = DeterministicExplainer().explain(phantom_esc)
        assert "CONFIRMED VICTIM" in det_text and "600s before first victim" in det_text
        llm_payload = build_quarantined_prompt_payload(phantom_esc)
        assert llm_payload["verified_facts"]["impact"]["status"] == "confirmed_victim"
        tg_ru = format_telegram_html(phantom_esc, language="ru")
        assert "ПОДТВЕРЖДЁННЫЙ УЩЕРБ" in tg_ru and "10 мин" in tg_ru
        pre_scored = replace(
            phantom_esc,
            impact=ImpactSummary(status=ImpactStatus.PRE_EXPLOIT, victims_count=0, confirmed_loss_nano=0),
        )
        assert "ДО потерь" in format_telegram_html(pre_scored, language="ru")


def test_unknown_contract_trap_and_redteam_recall_mutations() -> None:
    """Red-Team recall suite: unknown-bytecode contracts trapping multiple victims are caught
    by `anom_unknown_contract_trap`, while legitimate returning/known contracts produce 0 FPs.
    """
    reg = VerifiedRegistry.load_default()
    det = UnknownContractTrapDetector()

    trap_fail = "0:" + "a1" * 32
    trap_oneway = "0:" + "a2" * 32
    benign_contract = "0:" + "a3" * 32
    payout_wallet = "0:" + "b1" * 32
    v1 = "0:" + "c1" * 32
    v2 = "0:" + "c2" * 32

    # Pattern A: unknown contract fails (exit=999, bounce=False) trapping 1 TON each from 2 distinct callers
    b1 = BlockBatch(
        mc_seqno=500,
        traces=(
            TraceRecord(
                trace_id="tr_fail_1",
                mc_seqno=500,
                is_complete=True,
                transactions_order=("tf1",),
                transactions={
                    "tf1": TransactionRecord(
                        tx_hash="tf1",
                        account=trap_fail,
                        lt=10,
                        now=1798806252,
                        orig_status="active",
                        end_status="active",
                        aborted=True,
                        compute_exit_code=999,
                        code_hash_after="UnknownTrapFailHash=",
                        in_msg=MessageRecord(msg_hash="mf1", source=v1, destination=trap_fail, value_nano=1 * NANO_PER_TON, bounce=False),
                    )
                },
            ),
            TraceRecord(
                trace_id="tr_fail_2",
                mc_seqno=500,
                is_complete=True,
                transactions_order=("tf2",),
                transactions={
                    "tf2": TransactionRecord(
                        tx_hash="tf2",
                        account=trap_fail,
                        lt=11,
                        now=1798806252,
                        orig_status="active",
                        end_status="active",
                        aborted=True,
                        compute_exit_code=999,
                        code_hash_after="UnknownTrapFailHash=",
                        in_msg=MessageRecord(msg_hash="mf2", source=v2, destination=trap_fail, value_nano=2 * NANO_PER_TON, bounce=False),
                    )
                },
            ),
        ),
    )
    f_fail = det.analyze_block(b1, ScanContext(registry=reg))
    assert len(f_fail) == 1
    assert f_fail[0].rule_code == "unknown_contract_value_trap"
    assert f_fail[0].evidence["pattern"] == "repeated_failure_value_trap"
    assert f_fail[0].loss_nano == 3 * NANO_PER_TON

    # Pattern B: newly deployed unknown fake presale/sale contract forwards 95% of 4 callers' 4 TON each
    # even when 1 Sybil attacker gets a refund (4/5 = 80% unreturned) and 1 victim gets a 1-unit junk token!
    deployer = "0:" + "d0" * 32
    sybil = "0:" + "d1" * 32
    v3 = "0:" + "c3" * 32
    v4 = "0:" + "c4" * 32
    junk_master = "0:" + "f9" * 32
    b2 = BlockBatch(
        mc_seqno=501,
        traces=(
            TraceRecord(
                trace_id="tr_ow_deploy",
                mc_seqno=501,
                is_complete=True,
                transactions_order=("to_dep",),
                transactions={
                    "to_dep": TransactionRecord(
                        tx_hash="to_dep",
                        account=trap_oneway,
                        lt=19,
                        now=1798806259,
                        orig_status="uninit",
                        end_status="active",
                        code_hash_after="UnknownOnewayHash=",
                        in_msg=MessageRecord(msg_hash="mo_dep", source=deployer, destination=trap_oneway, value_nano=500_000_000),
                    )
                },
            ),
            # Sybil self-refund attempt must NOT permanently poison Pattern B!
            TraceRecord(
                trace_id="tr_ow_sybil",
                mc_seqno=501,
                is_complete=True,
                transactions_order=("to_syb",),
                transactions={
                    "to_syb": TransactionRecord(
                        tx_hash="to_syb",
                        account=trap_oneway,
                        lt=20,
                        now=1798806260,
                        orig_status="active",
                        end_status="active",
                        code_hash_after="UnknownOnewayHash=",
                        in_msg=MessageRecord(msg_hash="mo_syb", source=sybil, destination=trap_oneway, value_nano=2 * NANO_PER_TON),
                        out_msgs=(
                            MessageRecord(msg_hash="mo_syb_r", source=trap_oneway, destination=sybil, value_nano=1_900_000_000),
                        ),
                    )
                },
            ),
            *(
                TraceRecord(
                    trace_id=f"tr_ow_{idx}",
                    mc_seqno=501,
                    is_complete=True,
                    transactions_order=(f"to{idx}",),
                    transactions={
                        f"to{idx}": TransactionRecord(
                            tx_hash=f"to{idx}",
                            account=trap_oneway,
                            lt=21 + idx,
                            now=1798806260 + idx,
                            orig_status="active",
                            end_status="active",
                            code_hash_after="UnknownOnewayHash=",
                            in_msg=MessageRecord(msg_hash=f"mo{idx}", source=vic, destination=trap_oneway, value_nano=4 * NANO_PER_TON),
                            out_msgs=(
                                MessageRecord(msg_hash=f"mo{idx}_p", source=trap_oneway, destination=payout_wallet, value_nano=3_800_000_000),
                            ),
                        )
                    },
                    # Unverified 1-unit junk token return must NOT suppress Pattern B!
                    actions=(
                        (
                            ActionRecord(
                                action_id=f"a_junk_{idx}",
                                action_type="jetton_transfer",
                                success=True,
                                details={"asset": junk_master, "sender": trap_oneway, "receiver": vic, "amount": "1"},
                            ),
                        )
                        if idx == 1
                        else ()
                    ),
                )
                for idx, vic in enumerate((v1, v2, v3, v4), 1)
            ),
        ),
    )
    # Self-destruct resilience: live snap returns status='nonexist', yet trap STILL fires!
    self_destruct_ctx = ScanContext(
        registry=reg,
        account_loader=lambda _addrs: {
            trap_oneway: AccountSnapshot(address=trap_oneway, status="nonexist", code_hash=None)
        },
    )
    f_ow = det.analyze_block(b2, self_destruct_ctx)
    assert len(f_ow) == 1
    assert f_ow[0].evidence["pattern"] == "multi_victim_oneway_extraction"
    assert f_ow[0].loss_nano == 16 * NANO_PER_TON

    # Benign control 1: pre-existing (not newly deployed) merchant payment router -> 0 FPs!
    b_merchant = BlockBatch(
        mc_seqno=502,
        traces=tuple(
            TraceRecord(
                trace_id=f"tr_merch_{idx}",
                mc_seqno=502,
                is_complete=True,
                transactions_order=(f"tm{idx}",),
                transactions={
                    f"tm{idx}": TransactionRecord(
                        tx_hash=f"tm{idx}",
                        account=benign_contract,
                        lt=30 + idx,
                        now=1798806270,
                        orig_status="active",
                        end_status="active",
                        code_hash_after="UnknownMerchantRouter=",
                        in_msg=MessageRecord(msg_hash=f"mm{idx}", source=vic, destination=benign_contract, value_nano=5 * NANO_PER_TON),
                        out_msgs=(
                            MessageRecord(msg_hash=f"mm{idx}_p", source=benign_contract, destination=payout_wallet, value_nano=4_800_000_000),
                        ),
                    )
                },
            )
            for idx, vic in enumerate((v1, v2, v3), 1)
        ),
    )
    assert det.analyze_block(b_merchant, ScanContext(registry=reg)) == []


def test_shadow_discovery_filters_benign_noise_and_cli_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Shadow collector ignores uninit wallet transfers & routine exit=211 outbids, catches real blind spots,
    and new CLI commands (`impact`, `shadow-audit`, `status`) work cleanly offline.
    """
    reg = VerifiedRegistry.load_default()
    sender = "0:" + "11" * 32
    acct = "0:" + "22" * 32

    # 1. Benign uninit wallet transfer (`compute_skipped=True`) -> ignored!
    uninit_tr = TraceRecord(
        trace_id="tr_uninit_benign",
        mc_seqno=10,
        is_complete=True,
        transactions_order=("t1",),
        transactions={
            "t1": TransactionRecord(
                tx_hash="t1",
                account=acct,
                lt=1,
                now=1798806000,
                orig_status="uninit",
                end_status="uninit",
                aborted=True,
                compute_skipped=True,
                in_msg=MessageRecord(msg_hash="m1", source=sender, destination=acct, value_nano=5 * NANO_PER_TON),
            )
        },
    )
    assert extract_shadow_candidates_for_trace(uninit_tr, registry=reg) == []

    # 2. Routine Fragment outbid (exit=211 with 99% bounce refund) -> ignored!
    outbid_tr = TraceRecord(
        trace_id="tr_outbid_211",
        mc_seqno=10,
        is_complete=True,
        transactions_order=("t2",),
        transactions={
            "t2": TransactionRecord(
                tx_hash="t2",
                account=acct,
                lt=2,
                now=1798806000,
                orig_status="active",
                end_status="active",
                aborted=True,
                compute_exit_code=211,
                in_msg=MessageRecord(msg_hash="m2", source=sender, destination=acct, value_nano=5 * NANO_PER_TON),
                out_msgs=(
                    MessageRecord(msg_hash="m2_b", source=acct, destination=sender, value_nano=4_990_000_000, bounced=True),
                ),
            )
        },
        actions=(
            ActionRecord(action_id="a_bid", action_type="auction_bid", success=False, details={"auction": acct}),
        ),
    )
    assert extract_shadow_candidates_for_trace(outbid_tr, registry=reg) == []

    # 3. Real blind-spot: active unknown contract fails with exit=777 keeping 1 TON -> captured!
    weird_tr = TraceRecord(
        trace_id="tr_weird_fail",
        mc_seqno=10,
        is_complete=True,
        transactions_order=("t3",),
        transactions={
            "t3": TransactionRecord(
                tx_hash="t3",
                account=acct,
                lt=3,
                now=1798806000,
                orig_status="active",
                end_status="active",
                aborted=True,
                compute_exit_code=777,
                code_hash_after="UnknownWeirdCode=",
                in_msg=MessageRecord(msg_hash="m3", source=sender, destination=acct, value_nano=1 * NANO_PER_TON),
            )
        },
    )
    cands = extract_shadow_candidates_for_trace(weird_tr, registry=reg)
    assert len(cands) == 1 and cands[0]["bucket"] == "failed_value_loss"

    # 4. Offline CLI commands `impact` and `shadow-audit` must NOT create missing DBs
    missing_db = tmp_path / "does_not_exist" / "tw.sqlite3"
    assert cli_main(["--db", str(missing_db), "--json", "impact"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["tracked_traps"] == 0
    assert cli_main(["--db", str(missing_db), "--json", "shadow-audit"]) == 0
    assert json.loads(capsys.readouterr().out)["candidates"] == []
    assert not missing_db.exists()
    # L4: --from-seqno without --blocks must fail loudly instead of silently ignoring
    assert cli_main(["--db", str(missing_db), "shadow-audit", "--from-seqno", "100"]) == 2


def test_stage5_round1_adversarial_regressions(tmp_path: Path) -> None:
    """Locks in every Round 1 XHigh audit fix: C1, H1, H3, H4, M1, M3, L1, L2, L3."""
    reg = VerifiedRegistry.load_default()
    sale_addr = "0:" + "41" * 32
    listed_nft = "0:" + "42" * 32
    spam_nft = "0:" + "43" * 32
    seller = "0:" + "44" * 32
    v1 = "0:" + "45" * 32
    v2 = "0:" + "46" * 32
    poison_addr = "0:" + "47" * 32
    junk_token = "0:" + "48" * 32

    # --- H4: Pending get_sale_data (owner=addr_none) -> complete=True, exit_code=1 ok, bool rejected ---
    addr_none_b64 = base64.b64encode(begin_cell().store_uint(0, 2).end_cell().to_boc()).decode("ascii")
    pending_sale_payload = {
        "exit_code": 1,  # valid TVM success exit code 1
        "stack": [
            {"type": "num", "value": "0x46495850"},
            {"type": "num", "value": "0"},
            {"type": "num", "value": "1798800000"},
            {"type": "slice", "value": _addr_slice_b64(seller)},
            {"type": "slice", "value": _addr_slice_b64(listed_nft)},
            {"type": "slice", "value": addr_none_b64},  # pending: owner=addr_none!
            {"type": "num", "value": str(10 * NANO_PER_TON)},
            {"type": "slice", "value": _addr_slice_b64(seller)},
            {"type": "num", "value": "0"},
            {"type": "slice", "value": _addr_slice_b64(seller)},
            {"type": "num", "value": "0"},
        ],
    }
    sd_pending = parse_get_sale_data_stack(pending_sale_payload)
    assert sd_pending is not None and sd_pending.initialized is False and sd_pending.complete is True
    # Bool exit_code=False must be rejected; non-numeric is_complete must return None
    assert parse_get_sale_data_stack({**pending_sale_payload, "exit_code": False}) is None
    bad_stack = list(pending_sale_payload["stack"])
    bad_stack[1] = {"type": "slice", "value": addr_none_b64}
    assert parse_get_sale_data_stack({"exit_code": 0, "stack": bad_stack}) is None

    # --- M1: 75% TON + 100% USDT 2-asset split-collector drain MUST still be caught ---
    rec_a = "0:" + "51" * 32
    rec_b = "0:" + "52" * 32
    jw = "0:" + "53" * 32
    split75 = TraceRecord(
        trace_id="tr_m1_split_75",
        mc_seqno=999,
        is_complete=True,
        transactions_order=("tw",),
        transactions={
            "tw": TransactionRecord(
                tx_hash="tw",
                account=v1,
                lt=10,
                now=1798806252,
                balance_before_nano=100 * NANO_PER_TON,
                balance_after_nano=24 * NANO_PER_TON,
                in_msg=MessageRecord(msg_hash="e", source=None, destination=v1, value_nano=0),
                out_msgs=(
                    MessageRecord(msg_hash="mj", source=v1, destination=jw, value_nano=50_000_000, opcode="0x0f8a7ea5"),
                    MessageRecord(msg_hash="mt", source=v1, destination=rec_a, value_nano=75 * NANO_PER_TON, opcode="0x00000000"),
                ),
            )
        },
        actions=(
            ActionRecord(
                action_id="aj",
                action_type="jetton_transfer",
                success=True,
                details={"asset": USDT_MASTER, "sender": v1, "receiver": rec_b, "sender_jetton_wallet": jw, "amount": "50000000"},
            ),
        ),
        address_book={v1: {"interfaces": ["wallet_v5r1"]}},
    )
    assert len(MultiAssetDrainDetector().analyze_trace(split75, ScanContext(registry=reg))) == 1

    # --- C1 + H1 + H3 + L1 + L2 + L3: SQLite & Impact Tracker adversarial regressions ---
    db_path = tmp_path / "r1_adv.sqlite3"
    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path, min_severity=Severity.INFO),
            client=client,
            store=store,
            registry=reg,
            detectors=build_default_registry(),
        )

        # C1: TWO findings sharing the SAME `sale_addr` (fake_marketplace + phantom_nft_listing)
        f_mp = Finding(
            detector_id="sig_sale_storage_audit",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="fake_marketplace_storage",
            title="Fake marketplace",
            summary="Untrusted marketplace",
            confidence=0.95,
            mc_seqno=2000,
            trace_id="tr_dep_dual",
            affected_addresses=(sale_addr, listed_nft),
            attacker_addresses=(seller,),
            evidence={"contract": sale_addr, "seller": seller, "nft": listed_nft},
        )
        f_ph = Finding(
            detector_id="sig_sale_storage_audit",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="phantom_nft_listing",
            title="Phantom listing",
            summary="No NFT custody",
            confidence=1.0,
            mc_seqno=2000,
            trace_id="tr_dep_dual",
            affected_addresses=(sale_addr, listed_nft),
            attacker_addresses=(seller,),
            evidence={"contract": sale_addr, "seller": seller, "nft": listed_nft},
        )
        # C1: TWO address_poisoning findings for different victims (v1 and v2) sharing `poison_addr`
        f_p1 = Finding(
            detector_id="sig_address_poisoning",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="address_poisoning",
            title="Poison v1",
            summary="Dust to v1",
            confidence=0.95,
            mc_seqno=2000,
            trace_id="tr_p1",
            attacker_addresses=(poison_addr,),
            victim_addresses=(v1,),
        )
        f_p2 = Finding(
            detector_id="sig_address_poisoning",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="address_poisoning",
            title="Poison v2",
            summary="Dust to v2",
            confidence=0.95,
            mc_seqno=2000,
            trace_id="tr_p2",
            attacker_addresses=(poison_addr,),
            victim_addresses=(v2,),
        )
        # H3.3: Immediate-victim finding (Victim #1 already lost 20 TON on an immediate honeypot hit)
        imm_sale = "0:" + "49" * 32
        f_imm = Finding(
            detector_id="sig_nft_honeypot_hit",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="nft_honeypot_hit",
            title="Immediate hit",
            summary="Buyer 1 lost 20 TON",
            confidence=1.0,
            mc_seqno=2000,
            trace_id="tr_imm_v1",
            affected_addresses=(imm_sale,),
            attacker_addresses=(seller,),
            victim_addresses=(v1,),
            loss_nano=20 * NANO_PER_TON,
            evidence={"contract": imm_sale, "seller": seller, "nft": listed_nft},
        )
        engine._finalize_findings(
            mc_seqno=2000,
            traces_scanned=4,
            raw_findings=[f_mp, f_ph, f_p1, f_p2, f_imm],
            detector_errors=[],
            truncated=False,
            watched_addresses=set(),
            trace_utimes={"tr_dep_dual": 20_000, "tr_p1": 20_000, "tr_p2": 20_000, "tr_imm_v1": 20_000},
            fallback_utime=20_000,
        )

        # H3.1: Unverified 1-unit promo Jetton sent to poison_addr MUST NOT trigger a victim hit!
        spam_batch = BlockBatch(
            mc_seqno=2005,
            traces=(
                TraceRecord(
                    trace_id="tr_unverified_spam_jetton",
                    mc_seqno=2005,
                    is_complete=True,
                    transactions_order=("ts",),
                    transactions={
                        "ts": TransactionRecord(tx_hash="ts", account=poison_addr, lt=5, now=20_100)
                    },
                    actions=(
                        ActionRecord(
                            action_id="a_spam",
                            action_type="jetton_transfer",
                            success=True,
                            details={"asset": junk_token, "sender": v1, "receiver": poison_addr, "amount": "1"},
                        ),
                    ),
                ),
            ),
        )
        rep_spam = engine.process_block_batch(spam_batch)
        assert [f for f in rep_spam.findings if f.finding.rule_code == "confirmed_victim_hit"] == []

        # C1 + H3.2 + H3.3:
        # 1) v1 pays 39 TON to dual-finding `sale_addr`, which sends back a worthless `spam_nft` (NOT `listed_nft`)
        #    -> MUST record ONLY 1 hit (39 TON, NOT 78 TON!) and emit ONLY 1 escalation!
        # 2) v1 sends BOTH 10 TON + 100 USDT in ONE trace to `poison_addr`
        #    -> updates ONLY f_p1 (NOT f_p2!) and emits 2 distinct escalation fingerprints!
        # 3) v2 pays 30 TON to `imm_sale` -> rolls up to 2 distinct victims & 50 TON (preserving Victim #1)!
        adv_batch = BlockBatch(
            mc_seqno=2010,
            traces=(
                TraceRecord(
                    trace_id="tr_v1_hits_dual_sale",
                    mc_seqno=2010,
                    is_complete=True,
                    transactions_order=("td1",),
                    transactions={
                        "td1": TransactionRecord(
                            tx_hash="td1",
                            account=sale_addr,
                            lt=10,
                            now=20_600,
                            in_msg=MessageRecord(msg_hash="md1", source=v1, destination=sale_addr, value_nano=39 * NANO_PER_TON),
                        )
                    },
                    actions=(
                        # Worthless spam NFT return MUST NOT suppress hit on `listed_nft` sale!
                        ActionRecord(
                            action_id="a_spam_nft",
                            action_type="nft_transfer",
                            success=True,
                            details={"nft_item": spam_nft, "old_owner": sale_addr, "new_owner": v1},
                        ),
                    ),
                ),
                TraceRecord(
                    trace_id="tr_v1_multi_asset_poison",
                    mc_seqno=2010,
                    is_complete=True,
                    transactions_order=("tp1",),
                    transactions={
                        "tp1": TransactionRecord(
                            tx_hash="tp1",
                            account=poison_addr,
                            lt=11,
                            now=20_600,
                            in_msg=MessageRecord(msg_hash="mp1", source=v1, destination=poison_addr, value_nano=10 * NANO_PER_TON),
                        )
                    },
                    actions=(
                        ActionRecord(
                            action_id="a_usdt_p",
                            action_type="jetton_transfer",
                            success=True,
                            details={"asset": USDT_MASTER, "sender": v1, "receiver": poison_addr, "amount": "100000000"},
                        ),
                    ),
                ),
                TraceRecord(
                    trace_id="tr_v2_hits_imm",
                    mc_seqno=2010,
                    is_complete=True,
                    transactions_order=("ti2",),
                    transactions={
                        "ti2": TransactionRecord(
                            tx_hash="ti2",
                            account=imm_sale,
                            lt=12,
                            now=20_600,
                            in_msg=MessageRecord(msg_hash="mi2", source=v2, destination=imm_sale, value_nano=30 * NANO_PER_TON),
                        )
                    },
                ),
            ),
        )
        rep_adv = engine.process_block_batch(adv_batch)
        escs = [f for f in rep_adv.findings if f.finding.rule_code == "confirmed_victim_hit"]
        # 1 for dual sale + 2 for multi-asset (TON + USDT) on poison_addr + 1 for imm_sale = 4 distinct escalations!
        assert len(escs) == 4
        assert len({e.finding.fingerprint for e in escs}) == 4
        # Exact total physical losses: 20 (seeded v1) + 39 (sale) + 10 (poison TON) + 0 (USDT) + 30 (imm v2) = 99 TON!
        assert store.stats()["confirmed_loss_nano"] == 99 * NANO_PER_TON
        # Expected-victim scoping: f_p1 is CONFIRMED_VICTIM, f_p2 stays PRE_EXPLOIT!
        assert store.get_finding(f_p1.fingerprint)["impact"]["status"] == "confirmed_victim"
        assert store.get_finding(f_p2.fingerprint)["impact"]["status"] == "pre_exploit"
        # Immediate-victim rollup preserved Victim #1 (20 TON) + Victim #2 (30 TON) = 2 victims, 50 TON!
        imm_stored = store.get_finding(f_imm.fingerprint)
        assert imm_stored["impact"]["victims_count"] == 2
        assert imm_stored["impact"]["confirmed_loss_nano"] == 50 * NANO_PER_TON

        # H1: Dismissing BOTH findings on `sale_addr` as `false_positive` stops all future victim escalations!
        for fp_to_dismiss in (f_mp.fingerprint, f_ph.fingerprint):
            store.record_alert(fp_to_dismiss, "telegram_moderation", status="sent", moderation_status="pending")
            assert store.transition_pending_alert_moderation(
                fp_to_dismiss,
                "telegram_moderation",
                moderation_status="false_positive",
                finding_status="false_positive",
            )
        after_dismiss = BlockBatch(
            mc_seqno=2020,
            traces=(
                TraceRecord(
                    trace_id="tr_v2_after_fp_dismiss",
                    mc_seqno=2020,
                    is_complete=True,
                    transactions_order=("td2",),
                    transactions={
                        "td2": TransactionRecord(
                            tx_hash="td2",
                            account=sale_addr,
                            lt=20,
                            now=21_000,
                            in_msg=MessageRecord(msg_hash="md2", source=v2, destination=sale_addr, value_nano=50 * NANO_PER_TON),
                        )
                    },
                ),
            ),
        )
        rep_dismissed = engine.process_block_batch(after_dismiss)
        assert [f for f in rep_dismissed.findings if f.finding.rule_code == "confirmed_victim_hit"] == []

        # L1: lead_time_seconds == 0 must NEVER render "0s before"
        zero_lead = replace(
            escs[0],
            impact=ImpactSummary(status=ImpactStatus.CONFIRMED_VICTIM, victims_count=1, confirmed_loss_nano=NANO_PER_TON, lead_time_seconds=0),
        )
        assert "0s before" not in DeterministicExplainer().explain(zero_lead)
        assert "0 сек" not in format_telegram_html(zero_lead, language="ru")

        # L3: shadow_candidates at max_rows returns False when newly inserted low-novelty row is pruned
        for idx in range(3):
            assert store.record_shadow_candidate(
                candidate_key=f"hi_{idx}",
                bucket="failed_value_loss",
                trace_id=f"thi_{idx}",
                novelty_score=80 + idx,
                summary="High",
                details={},
                max_rows=3,
            ) is True
        assert store.record_shadow_candidate(
            candidate_key="lo_pruned",
            bucket="failed_value_loss",
            trace_id="tlo",
            novelty_score=10,
            summary="Low",
            details={},
            max_rows=3,
        ) is False

        # --- R2-L1: dismissed `sale_addr` hits are excluded from stats() totals ---
        # After dismissing f_mp & f_ph (39 TON hit), confirmed_loss drops by 39 TON (99 -> 60 TON)!
        assert store.stats()["confirmed_loss_nano"] == 60 * NANO_PER_TON

        # --- R2-M2: unlisted victim `v3` hitting expected_victim-scoped `poison_addr` rolls up onto f_p1 (NOT 0!) ---
        v3 = "0:" + "4a" * 32
        unlisted_batch = BlockBatch(
            mc_seqno=2025,
            traces=(
                TraceRecord(
                    trace_id="tr_v3_unlisted_poison",
                    mc_seqno=2025,
                    is_complete=True,
                    transactions_order=("tp3",),
                    transactions={
                        "tp3": TransactionRecord(
                            tx_hash="tp3",
                            account=poison_addr,
                            lt=25,
                            now=21_200,
                            in_msg=MessageRecord(msg_hash="mp3", source=v3, destination=poison_addr, value_nano=15 * NANO_PER_TON),
                        )
                    },
                ),
            ),
        )
        rep_unlisted = engine.process_block_batch(unlisted_batch)
        unlisted_escs = [f for f in rep_unlisted.findings if f.finding.rule_code == "confirmed_victim_hit"]
        assert len(unlisted_escs) == 1
        assert unlisted_escs[0].impact is not None
        assert unlisted_escs[0].impact.victims_count == 2  # v1 + v3
        assert unlisted_escs[0].impact.confirmed_loss_nano == 25 * NANO_PER_TON  # 10 + 15 TON
        assert "0 victim(s)" not in unlisted_escs[0].finding.title
        # f_p2 (scoped to v2) MUST remain PRE_EXPLOIT!
        assert store.get_finding(f_p2.fingerprint)["impact"]["status"] == "pre_exploit"

        # --- R2-M1: suspicious_jetton_wallet `siphoned_to` list[dict] registers siphon recipient in tracked_traps ---
        siphon_dst = "0:" + "4b" * 32
        f_siphon = Finding(
            detector_id="sig_suspicious_jetton",
            detector_kind=DetectorKind.SIGNATURE,
            rule_code="suspicious_jetton_wallet",
            title="Hidden TON siphon",
            summary="Wallet siphoned 2 TON to third party",
            confidence=0.95,
            mc_seqno=2030,
            trace_id="tr_siphon_list",
            attacker_addresses=(siphon_dst,),
            victim_addresses=(v1,),
            loss_nano=2 * NANO_PER_TON,
            evidence={
                "reason": "hidden_ton_siphon",
                "siphoned_to": [{"address": siphon_dst, "value_nano": 2 * NANO_PER_TON}],
            },
        )
        engine._finalize_findings(
            mc_seqno=2030,
            traces_scanned=1,
            raw_findings=[f_siphon],
            detector_errors=[],
            truncated=False,
            watched_addresses=set(),
            trace_utimes={"tr_siphon_list": 21_500},
            fallback_utime=21_500,
        )
        siphon_traps = store.get_active_traps_for_addresses([siphon_dst])
        assert len(siphon_traps) == 1
        assert siphon_traps[0]["trap_kind"] == "malicious_jetton_siphon"
