"""Extension boundary for selective TVM transaction emulation (Acton / pytvm)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class EmulationResult:
    """Outcome of a simulated contract call or purchase check."""

    supported: bool
    success: bool | None = None
    exit_code: int | None = None
    bounced: bool = False
    details: dict[str, Any] = field(default_factory=dict)


class TransactionEmulator(Protocol):
    """Protocol for selective off-chain TVM emulation of suspicious contracts."""

    name: str

    def simulate_contract_interaction(
        self,
        contract_address: str,
        *,
        scenario: str,
        context: dict[str, Any] | None = None,
    ) -> EmulationResult: ...


class NoopEmulator:
    """Default offline placeholder when selective TVM emulation is not configured."""

    name = "noop"

    def simulate_contract_interaction(
        self,
        contract_address: str,
        *,
        scenario: str,
        context: dict[str, Any] | None = None,
    ) -> EmulationResult:
        return EmulationResult(
            supported=False,
            details={"reason": "emulator not enabled", "contract": contract_address, "scenario": scenario},
        )
