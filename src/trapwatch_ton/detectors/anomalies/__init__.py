"""Behavioral anomaly detectors targeting unknown and zero-day on-chain exploits."""

from trapwatch_ton.detectors.anomalies.value_loss_on_failure import ValueLossOnFailureDetector

__all__ = ["ValueLossOnFailureDetector"]
