"""Unit & golden regression tests for Stage 2 detectors, edge controls, and inspect_contract."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path

import httpx
from pytoniq_core import Address, Cell, begin_cell

from trapwatch_ton.chain.parser import parse_block_batch
from trapwatch_ton.config import ScannerConfig
from trapwatch_ton.detectors.registry import build_default_registry
from trapwatch_ton.pipeline.engine import ScannerEngine
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.storage.sqlite import SQLiteStore
from trapwatch_ton.ton.client import ToncenterClient
from trapwatch_ton.ton.units import NANO_PER_TON

from .test_decoders import (
    BIDDER,
    GETGEMS_FACTORY,
    NFT,
    SELLER,
    build_gift_v1_boc,
    build_state_init_boc,
    build_telemint_boc,
    build_v4r1_boc,
)

V4R1_HASH = "a5WmQYucnSNZBF0edVm41UmuDlBvJMqrWPowyPsf64Y="
GIFT_V1_HASH = "8k0Y8Bj2bsonmo84WeXCgQ2xUkCsKnQpJf/2jWVCtJA="
TELEMINT_GIFTS_V2_HASH = "i3EeaAlnLAM13GHR2h3MQFnJcySK9we9WGJFCF6nCzI="


def test_stage2_golden_dataset_passes_with_zero_diffs() -> None:
    root = Path(__file__).resolve().parent.parent
    script_path = root / "scripts" / "dataset_check.py"
    spec = importlib.util.spec_from_file_location("dataset_check", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    passed, total, failures = mod.verify_dataset(root / "datasets" / "stage2_golden.json")
    assert total >= 25
    assert not failures, "\n".join(failures)
    assert passed == total


def test_inspect_contract_uncached_status_guard_and_expired_teleitem_rules(tmp_path: Path) -> None:
    sale_phantom = "0:" + "a" * 64
    sale_expired_nobid = "0:" + "b" * 64
    sale_expired_withbid = "0:" + "c" * 64
    sale_frozen = "0:" + "d" * 64
    nft_expired_nobid = "0:" + "e" * 64
    nft_expired_withbid = "0:" + "f" * 64

    v4_phantom_boc = build_v4r1_boc(marketplace=GETGEMS_FACTORY, owner=SELLER, nft=NFT, price_nano=50 * NANO_PER_TON)
    gift_nobid_boc = build_gift_v1_boc(seller=SELLER, nft=nft_expired_nobid, seller_nano=30 * NANO_PER_TON)
    gift_withbid_boc = build_gift_v1_boc(seller=SELLER, nft=nft_expired_withbid, seller_nano=30 * NANO_PER_TON)

    # Expired in 2020 with NO bids -> Teleitem auto-clears on transfer (NOT a hidden_auction_lock)
    tele_expired_nobid = build_telemint_boc(
        initialized=True, owner=sale_expired_nobid, has_auction=True, end_time=1600000000, last_bid_nano=0
    )
    # Expired in 2020 WITH active bid -> ownership transfers to last_bidder (STILL a hidden_auction_lock!)
    tele_expired_withbid = build_telemint_boc(
        initialized=True,
        owner=sale_expired_withbid,
        has_auction=True,
        end_time=1600000000,
        last_bidder=BIDDER,
        last_bid_nano=15 * NANO_PER_TON,
        last_bid_ts=1599999000,
    )

    states = {
        sale_phantom: {
            "address": sale_phantom.upper(),
            "status": "active",
            "balance": "50000000",
            "code_hash": V4R1_HASH,
            "data_boc": v4_phantom_boc,
        },
        sale_expired_nobid: {
            "address": sale_expired_nobid.upper(),
            "status": "active",
            "balance": "50000000",
            "code_hash": GIFT_V1_HASH,
            "data_boc": gift_nobid_boc,
        },
        sale_expired_withbid: {
            "address": sale_expired_withbid.upper(),
            "status": "active",
            "balance": "50000000",
            "code_hash": GIFT_V1_HASH,
            "data_boc": gift_withbid_boc,
        },
        sale_frozen: {
            "address": sale_frozen.upper(),
            "status": "frozen",
            "balance": "0",
            "code_hash": V4R1_HASH,
            "data_boc": v4_phantom_boc,
        },
        nft_expired_nobid: {
            "address": nft_expired_nobid.upper(),
            "status": "active",
            "balance": "50000000",
            "code_hash": TELEMINT_GIFTS_V2_HASH,
            "data_boc": tele_expired_nobid,
        },
        nft_expired_withbid: {
            "address": nft_expired_withbid.upper(),
            "status": "active",
            "balance": "50000000",
            "code_hash": TELEMINT_GIFTS_V2_HASH,
            "data_boc": tele_expired_withbid,
        },
    }
    nfts = {NFT: {"address": NFT.upper(), "owner_address": SELLER.upper()}}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/accountStates"):
            addrs = request.url.params.get_list("address")
            return httpx.Response(
                200,
                json={"accounts": [states[a.lower()] for a in addrs if a.lower() in states], "address_book": {}},
            )
        if request.url.path.endswith("/nft/items"):
            addrs = request.url.params.get_list("address")
            return httpx.Response(
                200,
                json={"nft_items": [nfts[a.lower()] for a in addrs if a.lower() in nfts]},
            )
        return httpx.Response(404)

    db_path = tmp_path / "inspect.sqlite3"
    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(handler), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path),
            client=client,
            store=store,
            registry=VerifiedRegistry.load_default(),
            detectors=build_default_registry(),
        )

        # 1. Phantom v4r1 listing exposes extended decoded_storage fields & flags phantom_nft_listing
        res_phantom = engine.inspect_contract(sale_phantom)
        assert res_phantom["decoded_storage"]["kind"] == "fixprice_sale"
        assert res_phantom["decoded_storage"]["initialized"] is True
        assert res_phantom["decoded_storage"]["fee_percent"] == "5"
        assert [f["rule_code"] for f in res_phantom["security_findings"]] == ["phantom_nft_listing"]

        # 2. Frozen sale contract is NOT active -> 0 active listing findings
        res_frozen = engine.inspect_contract(sale_frozen)
        assert res_frozen["decoded_storage"]["active"] is False
        assert res_frozen["security_findings"] == []

        # 3. Expired Teleitem auction with 0 bids is NOT flagged; expired auction WITH bid IS flagged
        res_nobid = engine.inspect_contract(sale_expired_nobid)
        assert res_nobid["security_findings"] == []

        res_withbid = engine.inspect_contract(sale_expired_withbid)
        assert [f["rule_code"] for f in res_withbid["security_findings"]] == ["hidden_auction_lock"]


def test_gasless_relayer_unwrap_catches_w5_honeypot_loss(tmp_path: Path) -> None:
    relayer = "0:" + "1" * 64
    user_w5 = "0:" + "2" * 64
    router = "0:" + "3" * 64
    child_fail = "0:" + "4" * 64
    thief = "0:" + "5" * 64

    raw_trace = {
        "trace_id": "tr_gasless_w5",
        "trace_info": {"trace_state": "complete", "pending_messages": 0},
        "trace": {
            "tx_hash": "tx_relayer",
            "children": [
                {
                    "tx_hash": "tx_w5",
                    "children": [
                        {
                            "tx_hash": "tx_router",
                            "children": [
                                {"tx_hash": "tx_thief", "children": []},
                                {"tx_hash": "tx_child_fail", "children": []},
                            ],
                        }
                    ],
                }
            ],
        },
        "transactions_order": ["tx_relayer", "tx_w5", "tx_router", "tx_thief", "tx_child_fail"],
        "transactions": {
            "tx_relayer": {
                "hash": "tx_relayer",
                "account": relayer.upper(),
                "lt": "1",
                "now": 1735400500,
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {"hash": "m_ext", "source": None, "destination": relayer.upper(), "value": "0"},
                "out_msgs": [
                    {"hash": "m_gas", "source": relayer.upper(), "destination": user_w5.upper(), "value": "50000000"}
                ],
            },
            "tx_w5": {
                "hash": "tx_w5",
                "account": user_w5.upper(),
                "lt": "2",
                "now": 1735400501,
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {"hash": "m_gas", "source": relayer.upper(), "destination": user_w5.upper(), "value": "50000000"},
                "out_msgs": [
                    {"hash": "m_buy", "source": user_w5.upper(), "destination": router.upper(), "value": "20000000000"}
                ],
            },
            "tx_router": {
                "hash": "tx_router",
                "account": router.upper(),
                "lt": "3",
                "now": 1735400502,
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {"hash": "m_buy", "source": user_w5.upper(), "destination": router.upper(), "value": "20000000000"},
                "out_msgs": [
                    {"hash": "m_steal", "source": router.upper(), "destination": thief.upper(), "value": "19800000000"},
                    {"hash": "m_call", "source": router.upper(), "destination": child_fail.upper(), "value": "100000000"},
                ],
            },
            "tx_thief": {
                "hash": "tx_thief",
                "account": thief.upper(),
                "lt": "4",
                "now": 1735400503,
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {"hash": "m_steal", "source": router.upper(), "destination": thief.upper(), "value": "19800000000"},
                "out_msgs": [],
            },
            "tx_child_fail": {
                "hash": "tx_child_fail",
                "account": child_fail.upper(),
                "lt": "5",
                "now": 1735400504,
                "description": {"aborted": True, "compute_ph": {"type": "vm", "exit_code": 405}},
                "in_msg": {"hash": "m_call", "source": router.upper(), "destination": child_fail.upper(), "value": "100000000"},
                "out_msgs": [],
            },
        },
        "actions": [],
    }

    db_path = tmp_path / "gasless.sqlite3"
    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(
            api_key="k",
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={"accounts": [], "nft_items": []})),
            sleep=lambda _: None,
        ) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path),
            client=client,
            store=store,
            registry=VerifiedRegistry.load_default(),
            detectors=build_default_registry(),
        )
        rep = engine.process_block_batch(parse_block_batch(50000099, [raw_trace]))
        assert [f.finding.rule_code for f in rep.findings] == ["value_loss_on_failure"]
        assert rep.findings[0].finding.victim_addresses == (user_w5,)
        assert rep.findings[0].finding.attacker_addresses == (thief,)
        assert rep.findings[0].finding.loss_nano == 20 * NANO_PER_TON


def test_legit_nft_purchase_does_not_trigger_nft_trap_or_extra_rpc(tmp_path: Path) -> None:
    sale_addr = "0:" + "a" * 64
    buyer_addr = "0:" + "b" * 64
    nft_addr = "0:" + "c" * 64
    rpc_calls = [0]

    transfer_body = base64.b64encode(
        begin_cell()
        .store_uint(0x5FCC3D14, 32)
        .store_uint(1, 64)
        .store_address(Address(buyer_addr))
        .store_address(Address(buyer_addr))
        .end_cell()
        .to_boc()
    ).decode("ascii")

    raw_trace = {
        "trace_id": "tr_legit_nft_purchase_0x5fcc",
        "trace_info": {"trace_state": "complete", "pending_messages": 0},
        "transactions_order": ["tx_nft_buy"],
        "transactions": {
            "tx_nft_buy": {
                "hash": "tx_nft_buy",
                "account": nft_addr.upper(),
                "lt": "10",
                "now": 1735400600,
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {
                    "hash": "m_xfer",
                    "source": sale_addr.upper(),
                    "destination": nft_addr.upper(),
                    "value": "200000000",
                    "opcode": "0x5fcc3d14",
                    "message_content": {"body": transfer_body},
                },
                "out_msgs": [
                    {
                        "hash": "m_assigned",
                        "source": nft_addr.upper(),
                        "destination": buyer_addr.upper(),
                        "value": "100000000",
                        "opcode": "0x05138d91",
                    }
                ],
            }
        },
        # Superseding nft_purchase action (no raw nft_transfer) + lagging /nft/items showing old owner!
        "actions": [
            {
                "action_id": "a_p1",
                "type": "nft_purchase",
                "success": True,
                "details": {"nft_item": nft_addr.upper(), "buyer": buyer_addr.upper()},
            }
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        rpc_calls[0] += 1
        if request.url.path.endswith("/nft/items"):
            return httpx.Response(
                200,
                json={"nft_items": [{"address": nft_addr.upper(), "owner_address": sale_addr.upper()}]},
            )
        return httpx.Response(200, json={"accounts": [], "address_book": {}})

    db_path = tmp_path / "legit_purchase.sqlite3"
    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(handler), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path),
            client=client,
            store=store,
            registry=VerifiedRegistry.load_default(),
            detectors=build_default_registry(),
        )
        rep = engine.process_block_batch(parse_block_batch(50000100, [raw_trace]))
        assert rep.findings == ()
        assert rpc_calls[0] == 0


def test_single_trace_deploy_then_activate_prefers_active_live_snap(tmp_path: Path) -> None:
    sale_addr = "0:" + "d" * 64
    pending_v4_boc = build_v4r1_boc(marketplace=SELLER, owner=None, nft=NFT, price_nano=40 * NANO_PER_TON)
    active_v4_boc = build_v4r1_boc(marketplace=SELLER, owner=SELLER, nft=NFT, price_nano=40 * NANO_PER_TON)
    pending_state_init = build_state_init_boc(
        code_cell=begin_cell().store_uint(1, 8).end_cell(),
        data_cell=Cell.one_from_boc(pending_v4_boc),
    )

    raw_trace = {
        "trace_id": "tr_deploy_and_activate",
        "trace_info": {"trace_state": "complete", "pending_messages": 0},
        "transactions_order": ["tx_deploy", "tx_activate"],
        "transactions": {
            "tx_deploy": {
                "hash": "tx_deploy",
                "account": sale_addr.upper(),
                "lt": "20",
                "now": 1735400700,
                "orig_status": "uninit",
                "end_status": "active",
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {
                    "hash": "m_dep",
                    "source": SELLER.upper(),
                    "destination": sale_addr.upper(),
                    "value": "50000000",
                    "init_state": {"body": pending_state_init},
                },
                "account_state_after": {"code_hash": V4R1_HASH, "data_boc": None},
            },
            "tx_activate": {
                "hash": "tx_activate",
                "account": sale_addr.upper(),
                "lt": "21",
                "now": 1735400701,
                "orig_status": "active",
                "end_status": "active",
                "description": {"compute_ph": {"type": "vm", "exit_code": 0}},
                "in_msg": {
                    "hash": "m_own",
                    "source": NFT.upper(),
                    "destination": sale_addr.upper(),
                    "value": "50000000",
                    "opcode": "0x05138d91",
                },
                "account_state_after": {"code_hash": V4R1_HASH, "data_boc": None},
            },
        },
        "actions": [],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/accountStates"):
            addrs = request.url.params.get_list("address")
            accounts = []
            for a in addrs:
                if a.lower() == sale_addr:
                    accounts.append(
                        {
                            "address": sale_addr.upper(),
                            "status": "active",
                            "balance": "50000000",
                            "code_hash": V4R1_HASH,
                            "data_boc": active_v4_boc,
                        }
                    )
            return httpx.Response(200, json={"accounts": accounts, "address_book": {}})
        if request.url.path.endswith("/nft/items"):
            return httpx.Response(
                200, json={"nft_items": [{"address": NFT.upper(), "owner_address": sale_addr.upper()}]}
            )
        return httpx.Response(404)

    db_path = tmp_path / "deploy_activate.sqlite3"
    with (
        SQLiteStore(db_path) as store,
        ToncenterClient(api_key="k", transport=httpx.MockTransport(handler), sleep=lambda _: None) as client,
    ):
        engine = ScannerEngine(
            config=ScannerConfig(db_path=db_path),
            client=client,
            store=store,
            registry=VerifiedRegistry.load_default(),
            detectors=build_default_registry(),
        )
        rep = engine.process_block_batch(parse_block_batch(50000101, [raw_trace]))
        assert [f.finding.rule_code for f in rep.findings] == ["fake_marketplace_storage"]
