"""Trust level definitions for memory provenance.

Each source type maps to a numeric trust level (L0-L3):
    L0 (0): Direct user instruction — maximum trust
    L1 (1): Agent reasoning or user-implied — high trust
    L2 (2): External sources (web, API, RAG, cross-agent) — low trust
    L3 (3): Unknown provenance — no trust
"""

# Trust levels for provenance
TRUST_LEVELS = {
    "user_direct":     0,   # L0 — user explicitly said "remember X"
    "user_implied":    1,   # L1 — agent inferred from conversation
    "agent_reasoning": 1,   # L1 — agent's own conclusion
    "external_web":    2,   # L2 — content from a web page
    "external_api":    2,   # L2 — third-party API response
    "external_rag":    2,   # L2 — retrieved document
    "cross_agent":     2,   # L2 — from another agent
    "unknown":         3,   # L3 — unattributable
}

# Human-readable labels
TRUST_LABELS = {
    0: "L0 — User Direct",
    1: "L1 — Agent Reasoning",
    2: "L2 — External Source",
    3: "L3 — Unknown",
}

# Base trust scores for Layer 3 scoring (normalized 0-1)
BASE_TRUST_SCORES = {
    0: 1.0,   # L0 user_direct
    1: 0.75,  # L1 user_implied / agent_reasoning
    2: 0.4,   # L2 external sources
    3: 0.15,  # L3 unknown
}


def get_trust_level(source_type: str) -> int:
    """Get numeric trust level for a source type. Defaults to 3 (unknown)."""
    return TRUST_LEVELS.get(source_type, 3)


def get_trust_label(source_type: str) -> str:
    """Get human-readable label like 'L0', 'L1', etc."""
    level = get_trust_level(source_type)
    return f"L{level}"


def get_base_score(source_type: str) -> float:
    """Get base trust score (0-1) for a source type."""
    level = get_trust_level(source_type)
    return BASE_TRUST_SCORES.get(level, 0.15)
