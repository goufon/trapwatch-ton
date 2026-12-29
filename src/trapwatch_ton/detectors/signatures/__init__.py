"""Built-in signature detectors (high-precision known exploit & scam rules)."""

from trapwatch_ton.detectors.signatures.address_poisoning import AddressPoisoningDetector
from trapwatch_ton.detectors.signatures.comment_phishing import CommentPhishingDetector
from trapwatch_ton.detectors.signatures.drainer_sweep import DrainerSweepDetector
from trapwatch_ton.detectors.signatures.nft_honeypot_hit import NftHoneypotHitDetector
from trapwatch_ton.detectors.signatures.nft_trap import NftTrapDetector
from trapwatch_ton.detectors.signatures.sale_storage_audit import (
    SaleStorageAuditDetector,
    audit_sale_contract,
)
from trapwatch_ton.detectors.signatures.suspicious_jetton import (
    SuspiciousJettonDetector,
    audit_jetton_master,
)

__all__ = [
    "AddressPoisoningDetector",
    "CommentPhishingDetector",
    "DrainerSweepDetector",
    "NftHoneypotHitDetector",
    "NftTrapDetector",
    "SaleStorageAuditDetector",
    "SuspiciousJettonDetector",
    "audit_jetton_master",
    "audit_sale_contract",
]
