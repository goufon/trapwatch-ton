"""Signature-based detectors for known TON scams, BoC storage traps, and exploits."""

from trapwatch_ton.detectors.signatures.nft_honeypot_hit import NftHoneypotHitDetector
from trapwatch_ton.detectors.signatures.nft_trap import NftTrapDetector
from trapwatch_ton.detectors.signatures.sale_storage_audit import (
    SaleStorageAuditDetector,
    audit_sale_contract,
)

__all__ = [
    "NftHoneypotHitDetector",
    "NftTrapDetector",
    "SaleStorageAuditDetector",
    "audit_sale_contract",
]
