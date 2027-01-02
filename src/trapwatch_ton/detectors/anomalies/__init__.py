"""Built-in behavioral anomaly detectors (code-agnostic zero-day & graph rules)."""

from trapwatch_ton.detectors.anomalies.multi_asset_drain import MultiAssetDrainDetector
from trapwatch_ton.detectors.anomalies.taint_cluster import TaintClusterDetector
from trapwatch_ton.detectors.anomalies.unknown_contract_trap import UnknownContractTrapDetector
from trapwatch_ton.detectors.anomalies.value_loss_on_failure import ValueLossOnFailureDetector

__all__ = [
    "MultiAssetDrainDetector",
    "TaintClusterDetector",
    "UnknownContractTrapDetector",
    "ValueLossOnFailureDetector",
]
