"""Plugin registry and fault-isolated runner for signature & anomaly detectors.

Key invariants:
- transient RPC errors (`ToncenterError`) are NEVER swallowed — they propagate up so the
  pipeline preserves its block cursor and retries cleanly;
- logic bugs inside an individual detector are isolated per-trace (for trace-level plugins)
  or per-block (for block-level plugins) so one buggy rule cannot kill the scanner;
- unknown detector IDs in enabled/disabled lists are logged loudly to catch config typos.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from trapwatch_ton.detectors.base import Detector, ScanContext
from trapwatch_ton.models import BlockBatch, Finding, TraceRecord
from trapwatch_ton.ton.client import ToncenterError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DetectorErrorRecord:
    """Captured logic failure of an individual detector without aborting the block scan."""

    detector_id: str
    scope: str
    error: str


class DetectorRegistry:
    """Manages registered detectors with allow/deny filtering and isolated execution."""

    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector) -> None:
        if not detector.detector_id or not detector.detector_id.strip():
            raise ValueError("detector_id must be a non-empty string")
        if detector.detector_id in self._detectors:
            raise ValueError(f"duplicate detector_id: {detector.detector_id}")
        self._detectors[detector.detector_id] = detector

    def list_all(self) -> list[Detector]:
        return list(self._detectors.values())

    def active(
        self,
        *,
        enabled: Sequence[str] = (),
        disabled: Sequence[str] = (),
    ) -> list[Detector]:
        """Return detectors filtered by optional enabled allowlist and disabled denylist."""
        enabled_set = {d.strip() for d in enabled if d.strip()}
        disabled_set = {d.strip() for d in disabled if d.strip()}

        unknown_enabled = sorted(enabled_set - set(self._detectors))
        if unknown_enabled:
            logger.warning("Unknown detector ID(s) in enabled_detectors: %s", unknown_enabled)
        unknown_disabled = sorted(disabled_set - set(self._detectors))
        if unknown_disabled:
            logger.warning("Unknown detector ID(s) in disabled_detectors: %s", unknown_disabled)

        out: list[Detector] = []
        for det in self._detectors.values():
            if enabled_set and det.detector_id not in enabled_set:
                continue
            if det.detector_id in disabled_set:
                continue
            out.append(det)
        return out

    def run_trace(
        self,
        trace: TraceRecord,
        ctx: ScanContext,
        *,
        enabled: Sequence[str] = (),
        disabled: Sequence[str] = (),
    ) -> tuple[list[Finding], list[DetectorErrorRecord]]:
        findings: list[Finding] = []
        errors: list[DetectorErrorRecord] = []
        prev_sink = ctx._error_sink

        def _capture_error(det_id: str, scope: str, err: str) -> None:
            errors.append(DetectorErrorRecord(detector_id=det_id, scope=scope, error=err))
            if prev_sink is not None:
                prev_sink(det_id, scope, err)

        ctx._error_sink = _capture_error
        try:
            for det in self.active(enabled=enabled, disabled=disabled):
                try:
                    findings.extend(det.analyze_trace(trace, ctx))
                except ToncenterError:
                    raise
                except Exception as exc:
                    logger.exception("Detector %s failed on trace %s", det.detector_id, trace.trace_id)
                    errors.append(
                        DetectorErrorRecord(
                            detector_id=det.detector_id,
                            scope=f"trace:{trace.trace_id}",
                            error=f"{type(exc).__name__}: {exc}",
                        )
                    )
        finally:
            ctx._error_sink = prev_sink
        return findings, errors

    def run_block(
        self,
        block: BlockBatch,
        ctx: ScanContext,
        *,
        enabled: Sequence[str] = (),
        disabled: Sequence[str] = (),
    ) -> tuple[list[Finding], list[DetectorErrorRecord]]:
        findings: list[Finding] = []
        errors: list[DetectorErrorRecord] = []
        prev_sink = ctx._error_sink

        def _capture_error(det_id: str, scope: str, err: str) -> None:
            errors.append(DetectorErrorRecord(detector_id=det_id, scope=scope, error=err))
            if prev_sink is not None:
                prev_sink(det_id, scope, err)

        ctx._error_sink = _capture_error
        try:
            for det in self.active(enabled=enabled, disabled=disabled):
                if getattr(det, "block_level", False):
                    try:
                        findings.extend(det.analyze_block(block, ctx))
                    except ToncenterError:
                        raise
                    except Exception as exc:
                        logger.exception(
                            "Detector %s failed on block %s", det.detector_id, block.mc_seqno
                        )
                        errors.append(
                            DetectorErrorRecord(
                                detector_id=det.detector_id,
                                scope=f"block:{block.mc_seqno}",
                                error=f"{type(exc).__name__}: {exc}",
                            )
                        )
                else:
                    for trace in block.traces:
                        try:
                            findings.extend(det.analyze_trace(trace, ctx))
                        except ToncenterError:
                            raise
                        except Exception as exc:
                            logger.exception(
                                "Detector %s failed on trace %s (block %s)",
                                det.detector_id,
                                trace.trace_id,
                                block.mc_seqno,
                            )
                            errors.append(
                                DetectorErrorRecord(
                                    detector_id=det.detector_id,
                                    scope=f"trace:{trace.trace_id}",
                                    error=f"{type(exc).__name__}: {exc}",
                                )
                            )
        finally:
            ctx._error_sink = prev_sink
        return findings, errors


def build_default_registry() -> DetectorRegistry:
    """Create the default DetectorRegistry populated with all built-in plugins."""
    from trapwatch_ton.detectors.anomalies import (
        MultiAssetDrainDetector,
        TaintClusterDetector,
        UnknownContractTrapDetector,
        ValueLossOnFailureDetector,
    )
    from trapwatch_ton.detectors.signatures import (
        AddressPoisoningDetector,
        CommentPhishingDetector,
        DrainerSweepDetector,
        NftHoneypotHitDetector,
        NftTrapDetector,
        SaleStorageAuditDetector,
        SuspiciousJettonDetector,
    )

    registry = DetectorRegistry()
    registry.register(SaleStorageAuditDetector())
    registry.register(NftHoneypotHitDetector())
    registry.register(NftTrapDetector())
    registry.register(CommentPhishingDetector())
    registry.register(AddressPoisoningDetector())
    registry.register(DrainerSweepDetector())
    registry.register(SuspiciousJettonDetector())
    registry.register(ValueLossOnFailureDetector())
    registry.register(MultiAssetDrainDetector())
    registry.register(TaintClusterDetector())
    registry.register(UnknownContractTrapDetector())
    return registry
