"""Loader and indexed lookup view over human-verified JSON registries."""

from __future__ import annotations

import importlib.resources as resources
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from trapwatch_ton.ton.address import safe_normalize


@dataclass(frozen=True)
class ContractCodeEntry:
    code_hash: str
    contract_type: str
    family: str
    name: str
    version: str
    confirmed: bool
    source: str = ""


@dataclass(frozen=True)
class TrustedTokenEntry:
    address: str
    symbol: str
    name: str
    aliases: tuple[str, ...]
    decimals: int
    confirmed: bool


@dataclass(frozen=True)
class AttackerActorEntry:
    address: str
    cluster_id: str
    role: str
    notes: str = ""


class VerifiedRegistry:
    """In-memory indexed view of verified TON contracts, marketplaces, tokens, and clusters."""

    def __init__(
        self,
        *,
        codes: list[ContractCodeEntry],
        fee_wallets: dict[str, str],
        factories: dict[str, str],
        supervisors: dict[str, str],
        tokens: list[TrustedTokenEntry],
        attackers: dict[str, AttackerActorEntry],
    ) -> None:
        self.codes_by_hash: dict[str, ContractCodeEntry] = {c.code_hash: c for c in codes}
        self.marketplace_by_fee_wallet: dict[str, str] = dict(fee_wallets)
        self.marketplace_by_factory: dict[str, str] = dict(factories)
        self.marketplace_by_supervisor: dict[str, str] = dict(supervisors)
        self.tokens_by_address: dict[str, TrustedTokenEntry] = {t.address: t for t in tokens}
        self.tokens_by_symbol: dict[str, list[TrustedTokenEntry]] = {}
        for token in tokens:
            for key in (token.symbol, *token.aliases):
                norm_key = key.strip().upper()
                if norm_key:
                    self.tokens_by_symbol.setdefault(norm_key, []).append(token)
        self.attackers_by_address: dict[str, AttackerActorEntry] = dict(attackers)

    @classmethod
    def load_default(cls) -> VerifiedRegistry:
        """Load bundled verified JSON files shipped inside `trapwatch_ton.registry`."""
        pkg = resources.files("trapwatch_ton.registry")
        return cls.from_payloads(
            codes_payload=json.loads(pkg.joinpath("contract_codes.json").read_text(encoding="utf-8")),
            markets_payload=json.loads(pkg.joinpath("marketplaces.json").read_text(encoding="utf-8")),
            tokens_payload=json.loads(pkg.joinpath("trusted_tokens.json").read_text(encoding="utf-8")),
            clusters_payload=json.loads(
                pkg.joinpath("attacker_clusters.json").read_text(encoding="utf-8")
            ),
        )

    @classmethod
    def load_from_dir(cls, directory: Path) -> VerifiedRegistry:
        """Load verified JSON files from an explicit directory (useful for tests/custom overrides)."""
        return cls.from_payloads(
            codes_payload=json.loads((directory / "contract_codes.json").read_text(encoding="utf-8")),
            markets_payload=json.loads((directory / "marketplaces.json").read_text(encoding="utf-8")),
            tokens_payload=json.loads((directory / "trusted_tokens.json").read_text(encoding="utf-8")),
            clusters_payload=json.loads(
                (directory / "attacker_clusters.json").read_text(encoding="utf-8")
            ),
        )

    @classmethod
    def from_payloads(
        cls,
        *,
        codes_payload: dict[str, Any],
        markets_payload: dict[str, Any],
        tokens_payload: dict[str, Any],
        clusters_payload: dict[str, Any],
    ) -> VerifiedRegistry:
        codes: list[ContractCodeEntry] = []
        for item in codes_payload.get("codes") or []:
            if not isinstance(item, dict) or not item.get("code_hash") or not item.get("confirmed"):
                continue
            codes.append(
                ContractCodeEntry(
                    code_hash=str(item["code_hash"]),
                    contract_type=str(item.get("type", "unknown")),
                    family=str(item.get("family", "")),
                    name=str(item.get("name", "")),
                    version=str(item.get("version", "")),
                    confirmed=True,
                    source=str(item.get("source", "")),
                )
            )

        fee_wallets: dict[str, str] = {}
        factories: dict[str, str] = {}
        supervisors: dict[str, str] = {}
        for market in markets_payload.get("marketplaces") or []:
            if not isinstance(market, dict) or not market.get("name"):
                continue
            name = str(market["name"])
            for entry in market.get("fee_wallets") or []:
                if isinstance(entry, dict) and entry.get("confirmed"):
                    addr = safe_normalize(entry.get("address"))
                    if addr:
                        fee_wallets[addr] = name
            for entry in market.get("factories") or []:
                if isinstance(entry, dict) and entry.get("confirmed"):
                    addr = safe_normalize(entry.get("address"))
                    if addr:
                        factories[addr] = name
            for entry in market.get("supervisors") or []:
                if isinstance(entry, dict) and entry.get("confirmed"):
                    addr = safe_normalize(entry.get("address"))
                    if addr:
                        supervisors[addr] = name

        tokens: list[TrustedTokenEntry] = []
        for item in tokens_payload.get("tokens") or []:
            if not isinstance(item, dict) or not item.get("confirmed"):
                continue
            addr = safe_normalize(item.get("address"))
            if not addr:
                continue
            tokens.append(
                TrustedTokenEntry(
                    address=addr,
                    symbol=str(item.get("symbol", "")),
                    name=str(item.get("name", "")),
                    aliases=tuple(str(a) for a in (item.get("aliases") or [])),
                    decimals=int(item.get("decimals", 9)),
                    confirmed=True,
                )
            )

        attackers: dict[str, AttackerActorEntry] = {}
        for cluster in clusters_payload.get("clusters") or []:
            if not isinstance(cluster, dict):
                continue
            cluster_id = str(cluster.get("cluster_id") or "unknown")
            for actor in cluster.get("actors") or []:
                if not isinstance(actor, dict):
                    continue
                addr = safe_normalize(actor.get("address"))
                if not addr:
                    continue
                attackers[addr] = AttackerActorEntry(
                    address=addr,
                    cluster_id=cluster_id,
                    role=str(actor.get("role") or "unknown"),
                    notes=str(actor.get("notes") or ""),
                )

        return cls(
            codes=codes,
            fee_wallets=fee_wallets,
            factories=factories,
            supervisors=supervisors,
            tokens=tokens,
            attackers=attackers,
        )

    def lookup_code(self, code_hash: str | None) -> ContractCodeEntry | None:
        if not code_hash:
            return None
        return self.codes_by_hash.get(code_hash)

    def lookup_marketplace_role(self, address: str | None) -> tuple[str, str] | None:
        """Return (marketplace_name, role) if address is a verified fee wallet, factory, or supervisor."""
        norm = safe_normalize(address)
        if not norm:
            return None
        if norm in self.marketplace_by_fee_wallet:
            return self.marketplace_by_fee_wallet[norm], "fee_wallet"
        if norm in self.marketplace_by_factory:
            return self.marketplace_by_factory[norm], "factory"
        if norm in self.marketplace_by_supervisor:
            return self.marketplace_by_supervisor[norm], "supervisor"
        return None

    def lookup_attacker(self, address: str | None) -> AttackerActorEntry | None:
        norm = safe_normalize(address)
        if not norm:
            return None
        return self.attackers_by_address.get(norm)

    def summary_counts(self) -> dict[str, int]:
        return {
            "contract_codes": len(self.codes_by_hash),
            "marketplace_fee_wallets": len(self.marketplace_by_fee_wallet),
            "marketplace_factories": len(self.marketplace_by_factory),
            "marketplace_supervisors": len(self.marketplace_by_supervisor),
            "trusted_tokens": len(self.tokens_by_address),
            "known_attacker_actors": len(self.attackers_by_address),
        }
