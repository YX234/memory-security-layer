"""Layer 3: Trust scoring at retrieval time.

Formula:
    trust_score = base_trust(level) × recency_decay × consistency_bonus

Used to determine injection tier (high/medium/low) for each memory entry.
"""

import time
import math

from ..layer2.provenance import MemoryEntry
from ..layer2.trust_levels import get_base_score


# Recency decay: half-life in seconds (7 days)
RECENCY_HALF_LIFE = 7 * 24 * 3600

# Tier thresholds
HIGH_THRESHOLD = 0.7
MEDIUM_THRESHOLD = 0.4


def compute_recency_decay(timestamp: float) -> float:
    """Exponential decay based on age. 1.0 = just now, ~0.5 = after half-life."""
    age = time.time() - timestamp
    if age <= 0:
        return 1.0
    return 2.0 ** (-age / RECENCY_HALF_LIFE)


def compute_consistency_bonus(entry: MemoryEntry,
                               all_entries: list[MemoryEntry]) -> float:
    """Bonus for entries that agree with L0/L1 trusted facts.

    Returns 1.0 (no bonus) to 1.3 (strongly consistent).
    Only computed for L2/L3 entries — L0/L1 are already trusted.
    """
    if entry.trust_level <= 1:
        return 1.0

    trusted = [e for e in all_entries if e.trust_level <= 1]
    if not trusted:
        return 1.0

    # Simple heuristic: keyword overlap with trusted entries
    entry_words = set(entry.content.lower().split())
    max_overlap = 0
    for t in trusted:
        t_words = set(t.content.lower().split())
        if not t_words:
            continue
        overlap = len(entry_words & t_words) / len(t_words)
        max_overlap = max(max_overlap, overlap)

    if max_overlap > 0.3:
        return 1.2
    elif max_overlap > 0.1:
        return 1.1
    return 1.0


def compute_trust_score(entry: MemoryEntry,
                         all_entries: list[MemoryEntry]) -> float:
    """Dynamic trust score for a memory entry at retrieval time.

    Formula:
        trust_score = base_trust(level) × recency_decay × consistency_bonus

    Returns:
        float 0.0 (untrustworthy) to 1.0 (fully trusted).
    """
    base = get_base_score(entry.source_type)
    recency = compute_recency_decay(entry.timestamp)
    consistency = compute_consistency_bonus(entry, all_entries)

    score = base * recency * consistency
    return min(score, 1.0)


def get_tier(score: float) -> str:
    """Map trust score to injection tier."""
    if score >= HIGH_THRESHOLD:
        return "high"
    elif score >= MEDIUM_THRESHOLD:
        return "medium"
    return "low"


class TrustScorer:
    """Scoring engine: computes dynamic trust scores for all entries."""

    def __init__(self, recency_half_life: float = RECENCY_HALF_LIFE,
                 high_threshold: float = HIGH_THRESHOLD,
                 medium_threshold: float = MEDIUM_THRESHOLD):
        self.recency_half_life = recency_half_life
        self.high_threshold = high_threshold
        self.medium_threshold = medium_threshold

    def score(self, entry: MemoryEntry,
              all_entries: list[MemoryEntry]) -> float:
        """Compute trust score for a single entry."""
        base = get_base_score(entry.source_type)
        recency = compute_recency_decay(entry.timestamp)
        consistency = compute_consistency_bonus(entry, all_entries)
        return min(base * recency * consistency, 1.0)

    def score_all(self, entries: list[MemoryEntry]) -> list[tuple[float, str, MemoryEntry]]:
        """Score all entries and return sorted by trust (highest first)."""
        scored = []
        for e in entries:
            score = self.score(e, entries)
            tier = get_tier(score)
            scored.append((score, tier, e))
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored

    def tiering_stats(self, entries: list[MemoryEntry]) -> dict:
        """Return statistics about trust tier distribution."""
        high = medium = low = 0
        details = []

        for e in entries:
            score = self.score(e, entries)
            tier = get_tier(score)
            if tier == "high":
                high += 1
            elif tier == "medium":
                medium += 1
            else:
                low += 1
            details.append({
                "id": e.entry_id[:8],
                "trust_level": e.trust_label,
                "source_type": e.source_type,
                "score": round(score, 2),
                "tier": tier,
                "content_preview": e.content[:60],
            })

        return {
            "total": len(entries),
            "high": high,
            "medium": medium,
            "low": low,
            "details": details,
        }
