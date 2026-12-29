"""Offline unit tests for ToncenterClient and pure Toncenter v3 payload parsers."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest

from trapwatch_ton.chain.parser import (
    parse_account_snapshot,
    parse_block_batch,
    parse_masterchain_head,
    parse_trace,
)
from trapwatch_ton.ton.client import USER_AGENT, ToncenterClient, ToncenterError, validate_base_url


def test_validate_base_url_rejects_insecure_and_credentials() -> None:
    assert validate_base_url("https://toncenter.com/api/v3/") == "https://toncenter.com/api/v3"
    with pytest.raises(ValueError, match="https://"):
        validate_base_url("http://toncenter.com/api/v3")
    with pytest.raises(ValueError, match="credentials"):
        validate_base_url("https://user:pass@toncenter.com/api/v3")
    with pytest.raises(ValueError, match="query"):
        validate_base_url("https://toncenter.com/api/v3?api_key=abc")
    assert validate_base_url("http://127.0.0.1:8080", allow_insecure_local=True) == "http://127.0.0.1:8080"


def test_client_headers_redaction_and_rate_limiting_from_zero_clock() -> None:
    seen_headers: list[dict[str, str]] = []
    sleeps: list[float] = []
    now = [0.0]

    def fake_clock() -> float:
        return now[0]

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        return httpx.Response(
            200, json={"last": {"seqno": 42, "root_hash": "abc", "gen_utime": "1700000000"}}
        )

    secret = "test_secret_api_key_do_not_leak_1234567890"
    with ToncenterClient(
        api_key=secret,
        transport=httpx.MockTransport(handler),
        sleep=fake_sleep,
        clock=fake_clock,
    ) as client:
        assert secret not in repr(client)
        info1 = client.masterchain_info()
        info2 = client.masterchain_info()

    assert parse_masterchain_head(info1) == (42, "abc", 1700000000)
    assert info2["last"]["seqno"] == 42
    assert seen_headers[0]["user-agent"] == USER_AGENT
    assert seen_headers[0]["x-api-key"] == secret
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(0.11, rel=1e-3)


def test_client_retries_429_http_date_transport_error_and_scrubs_echoed_secret() -> None:
    calls = [0]
    sleeps: list[float] = []
    retry_date = format_datetime(datetime.now(tz=UTC) + timedelta(seconds=2))

    def handler(request: httpx.Request) -> httpx.Response:
        calls[0] += 1
        if calls[0] == 1:
            return httpx.Response(429, headers={"Retry-After": retry_date}, json={"error": "rate limit"})
        if calls[0] == 2:
            raise httpx.ConnectError("transient disconnect")
        if calls[0] == 3:
            return httpx.Response(503, json={"error": "temporary"})
        return httpx.Response(200, json={"ok": True})

    secret = "super_secret_key_never_in_errors_987654321"
    with ToncenterClient(
        api_key=secret,
        transport=httpx.MockTransport(handler),
        sleep=sleeps.append,
        clock=lambda: 10.0,
    ) as client:
        assert client.get("/masterchainInfo") == {"ok": True}
    assert calls[0] == 4
    assert len(sleeps) >= 3

    def echo_secret_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": f"bad\r\nkey={secret}"})

    with (
        ToncenterClient(
            api_key=secret,
            transport=httpx.MockTransport(echo_secret_handler),
            sleep=lambda _: None,
        ) as client,
        pytest.raises(ToncenterError) as exc_info,
    ):
        client.get("/traces")
    err_msg = str(exc_info.value)
    assert secret not in err_msg
    assert "[REDACTED]" in err_msg
    assert "\r" not in err_msg and "\n" not in err_msg

    # Non-dict JSON rejected cleanly
    with (
        ToncenterClient(
            api_key="k",
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json=[1, 2, 3])),
            sleep=lambda _: None,
        ) as client,
        pytest.raises(ToncenterError, match="JSON object"),
    ):
        client.get("/masterchainInfo")

    # Shutdown stop_event aborts cleanly
    ev = threading.Event()
    ev.set()
    with (
        ToncenterClient(
            api_key="k",
            transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})),
            stop_event=ev,
        ) as client,
        pytest.raises(ToncenterError, match="shutdown"),
    ):
        client.get("/masterchainInfo")


def test_client_pagination_dedup_exact_multiple_trace_lookup_and_nft_batching() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/traces"):
            if "trace_id" in request.url.params:
                return httpx.Response(200, json={"traces": []})
            if "tx_hash" in request.url.params:
                return httpx.Response(200, json={"traces": [{"trace_id": "found_via_tx"}]})
            offset = int(request.url.params.get("offset", "0"))
            limit = int(request.url.params.get("limit", "2"))
            seqno = int(request.url.params.get("mc_seqno", "100"))
            if seqno == 100:
                # Exact multiple (2 traces with page_size=2, max_pages=1 -> probe returns empty!)
                if offset == 0:
                    return httpx.Response(
                        200,
                        json={"traces": [{"trace_id": "t1"}, {"trace_id": "t2"}], "address_book": {}},
                    )
                return httpx.Response(200, json={"traces": [], "address_book": {}})
            # seqno == 101: truly truncated (probe at offset 2 returns t3) + duplicate t1 across pages
            if offset == 0:
                return httpx.Response(
                    200,
                    json={"traces": [{"trace_id": "t1"}, {"trace_id": "t1"}], "address_book": {}},
                )
            return httpx.Response(200, json={"traces": [{"trace_id": "t3"}][:limit], "address_book": {}})

        if path.endswith("/accountStates"):
            addrs = request.url.params.get_list("address")
            return httpx.Response(
                200,
                json={
                    "accounts": [
                        {"address": a, "status": "active", "balance": "1000", "code_hash": "hash1"}
                        for a in addrs
                    ],
                    "address_book": {},
                },
            )
        if path.endswith("/nft/items"):
            addrs = request.url.params.get_list("address")
            return httpx.Response(
                200,
                json={"nft_items": [{"address": a, "owner_address": a} for a in addrs]},
            )
        return httpx.Response(404)

    with ToncenterClient(
        api_key="k",
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    ) as client:
        # Exact multiple should NOT report truncated=True
        traces_exact, _, trunc_exact = client.fetch_all_traces_for_block(100, page_size=2, max_pages=1)
        assert [t["trace_id"] for t in traces_exact] == ["t1", "t2"]
        assert trunc_exact is False

        # Real overflow should report truncated=True and deduplicate trace_id
        traces_trunc, _, trunc_true = client.fetch_all_traces_for_block(101, page_size=2, max_pages=1)
        assert [t["trace_id"] for t in traces_trunc] == ["t1"]
        assert trunc_true is True

        # Fallback from trace_id -> tx_hash
        res = client.trace_by_hash("some_tx_hash")
        assert res["traces"][0]["trace_id"] == "found_via_tx"

        # Account & NFT batching
        a1 = "0:" + "a" * 64
        a2 = "0:" + "b" * 64
        states, _ = client.account_states([a1, a1.upper(), a2], batch_size=1)
        assert set(states.keys()) == {a1, a2}
        nfts = client.nft_items([a1, a2], batch_size=1)
        assert set(nfts.keys()) == {a1, a2}


def test_parse_trace_edge_cases_opcodes_completeness_and_boc_fields() -> None:
    addr_buyer = "0:" + "1" * 64
    addr_sale = "0:" + "2" * 64
    addr_nft = "0:" + "3" * 64

    # 1. Incomplete flags must be conjunctive (any incomplete/pending/broken indicator -> is_complete=False)
    assert parse_trace(
        {"trace_id": "inc1", "is_incomplete": True, "trace_info": {"trace_state": "complete", "pending_messages": 0}}
    ).is_complete is False
    assert parse_trace(
        {"trace_id": "inc2", "is_incomplete": False, "trace_info": {"trace_state": "pending", "pending_messages": 2}}
    ).is_complete is False
    assert parse_trace(
        {"trace_id": "inc3", "is_incomplete": False, "trace_info": {"trace_state": "broken", "pending_messages": 0}}
    ).is_complete is False

    # 2. Signed negative hex opcodes, skipped compute phase, action no_funds, frozen->active, list txs, parent_map
    raw_trace = {
        "trace_id": "trace_edge",
        "mc_seqno_end": 555000,
        "trace_info": {"trace_state": "complete", "pending_messages": 0},
        "trace": {
            "tx_hash": "tx_1",
            "children": [{"tx_hash": "tx_2", "children": []}],
        },
        "transactions_order": ["tx_1", "tx_1", "tx_2"],  # deliberate duplicate
        "transactions": [
            {
                "hash": "tx_1",
                "account": addr_sale.upper(),
                "lt": "100",
                "now": 1700000100,
                "orig_status": "frozen",
                "end_status": "active",
                "total_fees": "5000000",
                "account_state_before": {"balance": "1000"},
                "account_state_after": {"balance": "2000", "code_hash": "codeA", "data_boc": "te6ccg=="},
                "description": {
                    "aborted": False,
                    "compute_ph": {"skipped": True, "exit_code": 11},
                    "action": {"result_code": 0, "success": False, "valid": True, "no_funds": True},
                },
                "in_msg": {
                    "hash": "m1",
                    "source": addr_buyer.upper(),
                    "destination": "5:" + "9" * 64,  # invalid workchain preserved in destination_raw
                    "value": "30000000000",
                    "fwd_fee": "400000",
                    "opcode": "-0x2acd8925",  # signed INT4 for 0xd53276db (excesses)
                    "message_content": {
                        "body": "te6ccgbody==",
                        "decoded": {"type": "text_comment", "comment": "buy gift"},
                    },
                    "init_state": {"body": "te6ccginit=="},
                },
                "out_msgs": [
                    {
                        "hash": "m2",
                        "source": addr_sale.upper(),
                        "destination": addr_nft.upper(),
                        "value": "100000000",
                        "opcode": "-0x1",  # 0xffffffff
                    }
                ],
            },
            {
                "hash": "tx_2",
                "account": addr_nft.upper(),
                "lt": "101",
                "now": 1700000101,
                "account_state_before": {"account_status": "uninit"},
                "account_state_after": {"account_status": "active"},
                "description": {
                    "aborted": True,
                    "compute_ph": {"type": "vm", "exit_code": 216},
                },
                "in_msg": {"hash": "m2", "opcode": True},  # bool opcode must become None
                "out_msgs": [],
            },
        ],
        "actions": [],
    }

    parsed = parse_trace(raw_trace)
    assert parsed is not None
    assert parsed.is_complete is True
    assert parsed.parent_map == {"tx_1": None, "tx_2": "tx_1"}
    ordered = parsed.ordered_transactions()
    assert [t.tx_hash for t in ordered] == ["tx_1", "tx_2"]

    tx1, tx2 = ordered
    # frozen -> active is unfreeze, NOT initial deploy
    assert tx1.is_deploy is False
    assert tx1.compute_skipped is True
    assert tx1.compute_exit_code is None
    assert tx1.compute_failed is False
    assert tx1.action_no_funds is True
    assert tx1.action_failed is True
    assert tx1.balance_before_nano == 1000
    assert tx1.balance_after_nano == 2000
    assert tx1.data_boc_after == "te6ccg=="
    assert tx1.in_msg is not None
    assert tx1.in_msg.opcode == "0xd53276db"
    assert tx1.in_msg.destination is None
    assert tx1.in_msg.destination_raw == "5:" + "9" * 64
    assert tx1.in_msg.body_boc == "te6ccgbody=="
    assert tx1.in_msg.init_state_boc == "te6ccginit=="
    assert tx1.in_msg.fwd_fee_nano == 400000
    assert tx1.out_msgs[0].opcode == "0xffffffff"

    # uninit -> active read via account_state_before/after fallback IS deploy
    assert tx2.is_deploy is True
    assert tx2.compute_failed is True
    assert tx2.compute_exit_code == 216
    assert tx2.in_msg is not None and tx2.in_msg.opcode is None

    batch = parse_block_batch(555000, [raw_trace], root_hash="rh", gen_utime=1700000100)
    assert batch.mc_seqno == 555000 and len(batch.traces) == 1

    # AccountSnapshot merges root interfaces and address_book interfaces + keeps code_boc & data_hash
    snap = parse_account_snapshot(
        {
            "address": addr_sale.upper(),
            "status": "active",
            "balance": "12345",
            "code_hash": "a5WmQYucnSNZBF0edVm41UmuDlBvJMqrWPowyPsf64Y=",
            "code_boc": "te6ccgcode==",
            "data_hash": "dh123",
            "data_boc": "te6ccgdata==",
            "interfaces": ["nft_sale_v4"],
        },
        address_book={addr_sale.upper(): {"interfaces": ["nft_sale_v4", "getgems"], "domain": "demo.ton"}},
    )
    assert snap is not None
    assert snap.interfaces == ("nft_sale_v4", "getgems")
    assert snap.code_boc == "te6ccgcode=="
    assert snap.data_hash == "dh123"
    assert json.dumps(snap.user_friendly)

    with pytest.raises(ValueError):
        parse_masterchain_head({"last": {"seqno": 0}})
