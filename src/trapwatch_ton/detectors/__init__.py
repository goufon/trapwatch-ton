"""Pluggable two-contour threat detection framework (signatures + behavioral anomalies)."""

from trapwatch_ton.detectors.base import BaseDetector, Detector, ScanContext
from trapwatch_ton.detectors.registry import DetectorErrorRecord, DetectorRegistry

__all__ = [
    "BaseDetector",
    "Detector",
    "DetectorErrorRecord",
    "DetectorRegistry",
    "ScanContext",
]
