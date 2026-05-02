"""Layer 3: Trust tiering at retrieval."""

from .scorer import (
    TrustScorer,
    compute_trust_score,
    compute_recency_decay,
    compute_consistency_bonus,
    get_tier,
)
from .tiered_injector import tiered_injection, format_tiered_entry

__all__ = [
    "TrustScorer",
    "compute_trust_score", "compute_recency_decay", "compute_consistency_bonus",
    "get_tier",
    "tiered_injection", "format_tiered_entry",
]
