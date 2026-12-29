"""Unit tests for bundled verified registries, fingerprinting, Tonviewer URLs, and scoring."""

from __future__ import annotations

import base64
import importlib.resources as resources
import json

from trapwatch_ton.explainer.base import tonviewer_tx_url
from trapwatch_ton.models import DetectorKind, Finding, Severity, make_fingerprint
from trapwatch_ton.registry.loader import VerifiedRegistry
from trapwatch_ton.scoring.engine import ScoringEngine
from trapwatch_ton.ton.address import normalize, to_friendly
from trapwatch_ton.ton.units import NANO_PER_TON


def test_default_registry_loads_filters_unconfirmed_and_addresses_match() -> None:
    reg = VerifiedRegistry.load_default()
    counts = reg.summary_counts()
    assert counts["contract_codes"] >= 15
    assert counts["marketplace_fee_wallets"] >= 4
    assert counts["trusted_tokens"] >= 8
    assert counts["infrastructure"] >= 4
    assert counts["known_attacker_actors"] >= 6
    assert reg.is_verified_jetton_wallet_code("jSjqQht36AX+pSrPM1KWSZ8Drsjp/SHdtfJWSqZcSN4=")
    assert reg.is_safe_infrastructure("EQDa4VOnTYlLvDJ0gZjNYm5PXfSmmtL6Vs6A_CZEtXCNICq_")
    assert reg.is_safe_infrastructure("0:" + "9" * 64, interfaces=("dedust_vault",))

    # Unconfirmed code hashes are ignored consistently
    custom = VerifiedRegistry.from_payloads(
        codes_payload={"codes": [{"code_hash": "abc", "type": "sale", "confirmed": False}]},
        markets_payload={"marketplaces": []},
        tokens_payload={"tokens": []},
        clusters_payload={"clusters": []},
    )
    assert custom.lookup_code("abc") is None

    pkg = resources.files("trapwatch_ton.registry")
    markets = json.loads(pkg.joinpath("marketplaces.json").read_text(encoding="utf-8"))
    for market in markets["marketplaces"]:
        for group in ("fee_wallets", "factories", "supervisors"):
            for entry in market.get(group, []):
                assert normalize(entry["user_friendly"]) == normalize(entry["address"])

    tokens = json.loads(pkg.joinpath("trusted_tokens.json").read_text(encoding="utf-8"))
    for token in tokens["tokens"]:
        assert normalize(token["user_friendly"]) == normalize(token["address"])

    clusters = json.loads(pkg.joinpath("attacker_clusters.json").read_text(encoding="utf-8"))
    for cluster in clusters["clusters"]:
        for actor in cluster["actors"]:
            assert normalize(actor["user_friendly"]) == normalize(actor["address"])

    infra = json.loads(pkg.joinpath("infrastructure.json").read_text(encoding="utf-8"))
    for entry in infra["infrastructure"]:
        assert normalize(entry["user_friendly"]) == normalize(entry["address"])


def test_fingerprint_canonicalizes_addresses_and_scopes_block_anomalies() -> None:
    raw_addr = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
    friendly = to_friendly(raw_addr, bounceable=True)
    fp1 = make_fingerprint(detector_id="d", rule_code="r", trace_id="tr1", entities=(raw_addr,))
    fp2 = make_fingerprint(detector_id="d", rule_code="r", trace_id="tr1", entities=(friendly,))
    assert fp1 == fp2

    # Block-level findings (trace_id=None) in different blocks get distinct fingerprints
    b1 = make_fingerprint(detector_id="d", rule_code="deployer_burst", trace_id=None, mc_seqno=100, entities=(raw_addr,))
    b2 = make_fingerprint(detector_id="d", rule_code="deployer_burst", trace_id=None, mc_seqno=101, entities=(raw_addr,))
    assert b1 != b2


def test_tonviewer_url_converts_base64_trace_hash_to_hex() -> None:
    # 32 bytes whose standard Base64 contains '/', '+', and '='
    raw_bytes = bytes([0xFF, 0xEF, 0xFE, 0xFB] * 8)
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    assert "/" in b64 or "+" in b64
    assert tonviewer_tx_url(b64) == f"https://tonviewer.com/transaction/{raw_bytes.hex()}"
    assert tonviewer_tx_url(raw_bytes.hex().upper()) == f"https://tonviewer.com/transaction/{raw_bytes.hex()}"
    # Non-base64 44-char string must NOT be silently decoded via b64decode
    not_b64 = "!" * 44
    assert tonviewer_tx_url(not_b64) == f"https://tonviewer.com/transaction/{'%21' * 44}"


def test_scoring_engine_canonicalizes_victims_and_computes_breakdown() -> None:
    reg = VerifiedRegistry.load_default()
    scorer = ScoringEngine(registry=reg)

    known_attacker = "0:a87597fd1703ee3960c66d8e6e10c13dcf45d6ac228f55c23e8db7e8da6fff58"
    victim_raw = "0:" + "1" * 64
    victim_friendly = to_friendly(victim_raw, bounceable=False)

    # Same victim supplied in 3 formats must NOT earn multi_victim_bonus
    f_dedup = Finding(
        detector_id="sig_nft_honeypot",
        detector_kind=DetectorKind.SIGNATURE,
        rule_code="nft_honeypot_hit",
        title="Phantom NFT sale honeypot",
        summary="Buyer lost 114 TON on exit=216",
        confidence=1.0,
        mc_seqno=500,
        trace_id="trace_abc",
        attacker_addresses=(known_attacker,),
        victim_addresses=(victim_raw, victim_raw.upper(), victim_friendly),
        loss_nano=114 * NANO_PER_TON,
    )
    scored = scorer.score(f_dedup)
    assert scored.score_breakdown["multi_victim_bonus"] == 0
    assert scored.score == 100  # 70 + 20 + 0 + 15 = 105 -> clamped to 100
    assert scored.severity == Severity.CRITICAL

    f_low = Finding(
        detector_id="anom_value_loss",
        detector_kind=DetectorKind.ANOMALY,
        rule_code="value_loss_on_failure",
        title="Low-confidence failure loss",
        summary="Small failed interaction",
        confidence=0.5,
        trace_id="trace_small",
        loss_nano=0,
    )
    scored_low = scorer.score(f_low)
    assert scored_low.score == 22
    assert scored_low.severity == Severity.LOW
