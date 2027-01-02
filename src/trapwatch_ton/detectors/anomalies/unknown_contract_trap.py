"""Behavioral anomaly detector: unknown/zero-day contract value traps (`unknown_contract_value_trap`).

Code-agnostic detector designed to catch brand-new scam/exploit contracts whose `code_hash`
has never been seen in any signature registry. Tracks strictly bounded rolling multi-block state
for unverified, non-wallet, non-infrastructure contracts and triggers ONLY on strong
multi-victim asymmetric extraction patterns:

1. `repeated_failure_value_trap`:
   An unknown contract fails (`compute_failed` or `action_failed` with non-zero exit) for
   >= 2 distinct non-deployer callers while retaining >= 0.5 TON net unreturned per caller
   (>= 1.0 TON total) — catches novel broken-refund / non-bounceable honeypot contracts even
   if the contract self-destructs immediately afterward.
2. `multi_victim_oneway_extraction`:
   A newly deployed (`is_deploy` observed within the rolling window) unknown-bytecode contract
   receives >= 2.0 TON each from >= 3 distinct non-deployer callers (>= 10.0 TON total),
   immediately forwards >= 80% of incoming TON to 1-2 unverified payout wallets, and >= 80% of
   callers receive neither TON refunds nor verified non-dust tokens back — resisting both
   legitimate merchant-router FPs and Sybil single-self-refund or 1-unit junk-token poisoning.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from trapwatch_ton.detectors.base import BaseDetector, ScanContext
from trapwatch_ton.detectors.trace_graph import (
    build_children_map,
    collect_subtree,
    sum_ton_returned_in_subtree,
)
from trapwatch_ton.models import BlockBatch, DetectorKind, Finding, TraceRecord
from trapwatch_ton.ton.address import safe_normalize
from trapwatch_ton.ton.units import NANO_PER_TON, format_ton

MIN_FAILURE_LOSS_PER_CALLER_NANO = 500_000_000  # 0.5 TON
MIN_FAILURE_TOTAL_LOSS_NANO = 1 * NANO_PER_TON
MIN_ONEWAY_PER_CALLER_NANO = 2 * NANO_PER_TON
MIN_ONEWAY_TOTAL_NANO = 10 * NANO_PER_TON
MIN_ONEWAY_VICTIMS = 3
MIN_ONEWAY_UNRETURNED_RATIO = 0.80
MIN_FORWARD_RATIO = 0.80
MAX_ONEWAY_PAYOUT_TARGETS = 2
MAX_TRACKED_CONTRACTS = 2048
MAX_WINDOW_CALLERS = 64
MAX_WINDOW_PAYOUTS = 16
MAX_WINDOW_EXIT_CODES = 32
WINDOW_BLOCKS = 120

_BENIGN_INTERFACE_SUBSTRINGS = (
    "wallet_",
    "tg_wallet",
    "jetton_wallet",
    "jetton_master",
    "nft_item",
    "nft_collection",
    "teleitem",
    "dns",
    "dedust",
    "stonfi",
    "nominator",
    "tonstakers",
    "validator",
    "elector",
    "multisig",
)

_DEFI_MARKETPLACE_ACTIONS = frozenset(
    {
        "jetton_swap",
        "dex_deposit_liquidity",
        "dex_withdraw_liquidity",
        "nft_purchase",
        "ton_stake",
        "stake_deposit",
        "tonstakers_deposit",
        "liquid_staking_deposit",
        "election_deposit",
    }
)


@dataclass
class _ContractTrapWindow:
    contract: str
    first_mc_seqno: int
    last_mc_seqno: int
    deployer: str | None = None
    deployed_in_window: bool = False
    code_hash: str | None = None
    failure_victims: dict[str, int] = field(default_factory=dict)
    failure_victim_traces: dict[str, str] = field(default_factory=dict)
    failure_exit_codes: set[int] = field(default_factory=set)
    oneway_victims: dict[str, int] = field(default_factory=dict)
    oneway_victim_traces: dict[str, str] = field(default_factory=dict)
    returned_callers: set[str] = field(default_factory=set)
    payout_targets: dict[str, int] = field(default_factory=dict)
    oneway_disabled: bool = False
    sample_trace_id: str | None = None
    sample_tx_hashes: list[str] = field(default_factory=list)
    emitted_patterns: set[str] = field(default_factory=set)


class UnknownContractTrapDetector(BaseDetector):
    """Code-agnostic behavioral detector for brand-new unknown contract value traps."""

    detector_id = "anom_unknown_contract_trap"
    kind = DetectorKind.ANOMALY
    block_level = True
    description = (
        "Catches unknown-bytecode contracts exhibiting multi-victim failure-with-value-loss "
        "or newly deployed one-way TON extraction to unverified payout wallets"
    )

    def __init__(
        self,
        *,
        max_tracked_contracts: int = MAX_TRACKED_CONTRACTS,
        window_blocks: int = WINDOW_BLOCKS,
    ) -> None:
        self._max_tracked = max(16, int(max_tracked_contracts))
        self._window_blocks = max(1, int(window_blocks))
        self._windows: OrderedDict[str, _ContractTrapWindow] = OrderedDict()

    def analyze_trace(self, trace: TraceRecord, ctx: ScanContext) -> list[Finding]:
        return self.analyze_block(BlockBatch(mc_seqno=trace.mc_seqno or 0, traces=(trace,)), ctx)

    def analyze_block(self, block: BlockBatch, ctx: ScanContext) -> list[Finding]:
        cur_seqno = block.mc_seqno
        self._prune_old(cur_seqno)

        touched_candidates: set[str] = set()

        for trace in block.traces:
            if not trace.is_complete or not trace.transactions:
                continue
            children_map = build_children_map(trace)

            for tx in trace.ordered_transactions():
                acct = tx.account
                ifaces = (trace.address_book.get(acct) or {}).get("interfaces") or ()
                if self._is_excluded_contract(acct, tx.code_hash_after, ifaces, ctx):
                    continue
                if tx.in_msg is None or not tx.in_msg.source or tx.in_msg.bounced:
                    continue

                caller = tx.in_msg.source
                if caller == acct:
                    continue

                # Ignore uninitialized empty-wallet deposits (compute skipped on uninit/nonexist)
                if tx.compute_skipped and tx.orig_status in ("uninit", "nonexist") and not tx.is_deploy:
                    continue

                state = self._get_or_create(acct, cur_seqno)
                if tx.code_hash_after and not state.code_hash:
                    state.code_hash = tx.code_hash_after
                if tx.is_deploy:
                    state.deployed_in_window = True
                    if state.deployer is None:
                        state.deployer = caller
                    continue

                if caller == state.deployer:
                    continue

                # Bound memory: stop mutating if both patterns have already fired
                if (
                    "repeated_failure_value_trap" in state.emitted_patterns
                    and ("multi_victim_oneway_extraction" in state.emitted_patterns or state.oneway_disabled)
                ):
                    continue

                in_val = tx.in_msg.value_nano
                if in_val < MIN_FAILURE_LOSS_PER_CALLER_NANO:
                    continue

                subtree = collect_subtree(trace, tx.tx_hash, children_map=children_map)
                returned_ton = sum_ton_returned_in_subtree(subtree, caller)
                caller_got_verified_asset = _caller_received_verified_asset_in_trace(
                    trace, caller, ctx
                )
                if returned_ton >= in_val // 2 or caller_got_verified_asset:
                    if len(state.returned_callers) < MAX_WINDOW_CALLERS:
                        state.returned_callers.add(caller)
                    continue

                net_unreturned = max(0, in_val - returned_ton)

                # Pattern A: repeated compute/action failure trapping net >= 0.5 TON per caller
                if (tx.aborted or tx.compute_failed or tx.action_failed) and (
                    not tx.compute_skipped
                ):
                    if (
                        "repeated_failure_value_trap" not in state.emitted_patterns
                        and net_unreturned >= MIN_FAILURE_LOSS_PER_CALLER_NANO
                    ):
                        if caller in state.failure_victims or len(state.failure_victims) < MAX_WINDOW_CALLERS:
                            state.failure_victims[caller] = (
                                state.failure_victims.get(caller, 0) + net_unreturned
                            )
                            state.failure_victim_traces.setdefault(caller, trace.trace_id)
                        if (
                            tx.compute_exit_code is not None
                            and tx.compute_exit_code != 0
                            and len(state.failure_exit_codes) < MAX_WINDOW_EXIT_CODES
                        ):
                            state.failure_exit_codes.add(tx.compute_exit_code)
                        state.sample_trace_id = trace.trace_id
                        if tx.tx_hash not in state.sample_tx_hashes and len(state.sample_tx_hashes) < 8:
                            state.sample_tx_hashes.append(tx.tx_hash)
                        touched_candidates.add(acct)
                    continue

                # Pattern B: newly deployed contract immediately forwarding >= 80% of >= 2 TON
                # across >= 3 callers to 1-2 unverified payout wallets with >= 80% unreturned ratio.
                if (
                    state.deployed_in_window
                    and not state.oneway_disabled
                    and "multi_victim_oneway_extraction" not in state.emitted_patterns
                    and in_val >= MIN_ONEWAY_PER_CALLER_NANO
                    and not _trace_has_benign_defi_action(trace, caller)
                ):
                    direct_outs = [
                        m
                        for m in tx.out_msgs
                        if m.destination
                        and m.destination not in (acct, caller)
                        and m.value_nano > 0
                        and not m.bounced
                    ]
                    if direct_outs:
                        fwd_by_dst: dict[str, int] = {}
                        for m in direct_outs:
                            assert m.destination is not None
                            dst_ifaces = (trace.address_book.get(m.destination) or {}).get("interfaces") or ()
                            if ctx.registry.is_safe_infrastructure(m.destination, interfaces=dst_ifaces):
                                continue
                            fwd_by_dst[m.destination] = fwd_by_dst.get(m.destination, 0) + m.value_nano
                        total_fwd = sum(fwd_by_dst.values())
                        if total_fwd >= int(in_val * MIN_FORWARD_RATIO):
                            if caller in state.oneway_victims or len(state.oneway_victims) < MAX_WINDOW_CALLERS:
                                state.oneway_victims[caller] = (
                                    state.oneway_victims.get(caller, 0) + net_unreturned
                                )
                                state.oneway_victim_traces.setdefault(caller, trace.trace_id)
                            for dst, amt in fwd_by_dst.items():
                                if dst in state.payout_targets or len(state.payout_targets) < MAX_WINDOW_PAYOUTS:
                                    state.payout_targets[dst] = state.payout_targets.get(dst, 0) + amt
                            if len(state.payout_targets) > MAX_ONEWAY_PAYOUT_TARGETS:
                                state.oneway_disabled = True
                            state.sample_trace_id = trace.trace_id
                            if tx.tx_hash not in state.sample_tx_hashes and len(state.sample_tx_hashes) < 8:
                                state.sample_tx_hashes.append(tx.tx_hash)
                            touched_candidates.add(acct)

        if not touched_candidates:
            return []

        triggered: list[tuple[str, str]] = []
        for acct in sorted(touched_candidates):
            st = self._windows.get(acct)
            if st is None:
                continue
            if (
                "repeated_failure_value_trap" not in st.emitted_patterns
                and len(st.failure_victims) >= 2
                and sum(st.failure_victims.values()) >= MIN_FAILURE_TOTAL_LOSS_NANO
            ):
                triggered.append((acct, "repeated_failure_value_trap"))
            elif (
                st.deployed_in_window
                and not st.oneway_disabled
                and "multi_victim_oneway_extraction" not in st.emitted_patterns
                and len(st.oneway_victims) >= MIN_ONEWAY_VICTIMS
                and sum(st.oneway_victims.values()) >= MIN_ONEWAY_TOTAL_NANO
                and 1 <= len(st.payout_targets) <= MAX_ONEWAY_PAYOUT_TARGETS
            ):
                # Ratio-based guard (resistant to Sybil single-self-refund poisoning)
                distinct_all = set(st.oneway_victims.keys()) | st.returned_callers
                unreturned_only = set(st.oneway_victims.keys()) - st.returned_callers
                if distinct_all and (len(unreturned_only) / len(distinct_all)) >= MIN_ONEWAY_UNRETURNED_RATIO:
                    triggered.append((acct, "multi_victim_oneway_extraction"))

        if not triggered:
            return []

        # Batch-verify live account states ONLY for triggered candidates to suppress known codes/wallets
        # (do NOT suppress if contract self-destructed after trapping victims!).
        live_snaps = ctx.get_account_states([acct for acct, _ in triggered])

        findings: list[Finding] = []
        for acct, pattern in triggered:
            st = self._windows[acct]
            snap = live_snaps.get(acct)
            if snap is not None:
                if self._is_excluded_contract(acct, snap.code_hash, snap.interfaces, ctx):
                    continue
                if snap.code_hash:
                    st.code_hash = snap.code_hash

            st.emitted_patterns.add(pattern)
            if pattern == "repeated_failure_value_trap":
                victims = tuple(sorted(st.failure_victims.keys()))
                total_loss = sum(st.failure_victims.values())
                attackers = tuple(a for a in (st.deployer,) if a) or (acct,)
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        detector_kind=self.kind,
                        rule_code="unknown_contract_value_trap",
                        title=(
                            f"Unknown contract trap: {len(victims)} callers lost "
                            f"{format_ton(total_loss)} TON on failed calls"
                        ),
                        summary=(
                            f"Unverified contract trapped {format_ton(total_loss)} TON across "
                            f"{len(victims)} distinct callers whose calls failed without TON bounce."
                        ),
                        confidence=0.90,
                        mc_seqno=cur_seqno,
                        trace_id=st.sample_trace_id,
                        tx_hashes=tuple(st.sample_tx_hashes),
                        affected_addresses=(acct,),
                        attacker_addresses=attackers,
                        victim_addresses=victims,
                        loss_nano=total_loss,
                        evidence={
                            "pattern": pattern,
                            "contract": acct,
                            "code_hash": st.code_hash,
                            "deployer": st.deployer,
                            "victim_count": len(victims),
                            "total_loss_nano": total_loss,
                            "victim_losses_nano": dict(st.failure_victims),
                            "victim_trace_ids": dict(st.failure_victim_traces),
                            "exit_codes": sorted(st.failure_exit_codes),
                        },
                    )
                )
            else:
                victims = tuple(sorted(st.oneway_victims.keys()))
                total_loss = sum(st.oneway_victims.values())
                payouts = tuple(sorted(st.payout_targets.keys()))
                attackers = tuple(dict.fromkeys([*payouts, *(a for a in (st.deployer,) if a)]))
                findings.append(
                    Finding(
                        detector_id=self.detector_id,
                        detector_kind=self.kind,
                        rule_code="unknown_contract_value_trap",
                        title=(
                            f"Newly deployed unknown contract extraction: {format_ton(total_loss)} TON "
                            f"from {len(victims)} callers"
                        ),
                        summary=(
                            f"Newly deployed unverified contract collected {format_ton(total_loss)} TON "
                            f"from {len(victims)} distinct callers and forwarded funds to "
                            f"{len(payouts)} unverified payout address(es) without returning verified assets."
                        ),
                        confidence=0.85,
                        mc_seqno=cur_seqno,
                        trace_id=st.sample_trace_id,
                        tx_hashes=tuple(st.sample_tx_hashes),
                        affected_addresses=(acct, *payouts),
                        attacker_addresses=attackers,
                        victim_addresses=victims,
                        loss_nano=total_loss,
                        evidence={
                            "pattern": pattern,
                            "contract": acct,
                            "code_hash": st.code_hash,
                            "deployer": st.deployer,
                            "victim_count": len(victims),
                            "total_loss_nano": total_loss,
                            "victim_losses_nano": dict(st.oneway_victims),
                            "victim_trace_ids": dict(st.oneway_victim_traces),
                            "payout_targets": list(payouts),
                        },
                    )
                )
        return findings

    def _is_excluded_contract(
        self,
        address: str,
        code_hash: str | None,
        interfaces: object,
        ctx: ScanContext,
    ) -> bool:
        if code_hash and ctx.registry.lookup_code(code_hash) is not None:
            return True
        if address in ctx.registry.tokens_by_address:
            return True
        if ctx.registry.lookup_marketplace_role(address) is not None:
            return True
        iface_list = [str(i).lower() for i in (interfaces or ())]
        if ctx.registry.is_safe_infrastructure(address, interfaces=iface_list):
            return True
        for iface in iface_list:
            if any(tag in iface for tag in _BENIGN_INTERFACE_SUBSTRINGS):
                return True
        return False

    def _get_or_create(self, contract: str, seqno: int) -> _ContractTrapWindow:
        st = self._windows.get(contract)
        if st is not None:
            st.last_mc_seqno = seqno
            self._windows.move_to_end(contract)
            return st
        st = _ContractTrapWindow(contract=contract, first_mc_seqno=seqno, last_mc_seqno=seqno)
        self._windows[contract] = st
        while len(self._windows) > self._max_tracked:
            self._windows.popitem(last=False)
        return st

    def _prune_old(self, cur_seqno: int) -> None:
        if cur_seqno <= 0:
            return
        cutoff = cur_seqno - self._window_blocks
        stale = [k for k, v in self._windows.items() if v.last_mc_seqno < cutoff]
        for k in stale:
            self._windows.pop(k, None)


def _caller_received_verified_asset_in_trace(
    trace: TraceRecord,
    caller: str,
    ctx: ScanContext,
) -> bool:
    """True only when `caller` received a verified non-dust token (blocks 1-unit junk-token poisoning)."""
    for act in trace.actions:
        if not act.success:
            continue
        d = act.details
        if act.action_type == "jetton_transfer":
            receiver = safe_normalize(d.get("receiver") or d.get("recipient"))
            master = safe_normalize(d.get("asset") or d.get("jetton") or d.get("jetton_master"))
            amount_raw = _safe_int(d.get("amount")) or 0
            if receiver == caller and master in ctx.registry.tokens_by_address:
                if amount_raw >= ctx.registry.tokens_by_address[master].min_non_dust_raw:
                    return True
    return False


def _trace_has_benign_defi_action(trace: TraceRecord, caller: str) -> bool:
    for act in trace.actions:
        if not act.success or act.action_type not in _DEFI_MARKETPLACE_ACTIONS:
            continue
        for val in act.details.values():
            if isinstance(val, str) and safe_normalize(val) == caller:
                return True
    return False


def _safe_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None
