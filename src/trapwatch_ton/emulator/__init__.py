"""Optional selective TVM transaction emulation interface (Stage 4 hook)."""

from trapwatch_ton.emulator.base import EmulationResult, NoopEmulator, TransactionEmulator

__all__ = ["EmulationResult", "NoopEmulator", "TransactionEmulator"]
