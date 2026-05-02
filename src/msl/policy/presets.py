"""Policy presets for MSL.

Three built-in presets:
    strict  — aggressive blocking, flags become blocks
    balanced — moderate blocking, flags are warnings
    permissive — minimal blocking, mostly tiering-based defense
"""

from .policy import Policy

PRESETS = {
    "strict": Policy(
        name="strict",
        max_block_level=3,       # Block all levels
        block_on_flag=True,      # Flags become blocks
        high_threshold=0.8,      # Only very trusted → high
        medium_threshold=0.5,
    ),
    "balanced": Policy(
        name="balanced",
        max_block_level=2,       # Block L0-L2, flag L3
        block_on_flag=False,     # Flags are warnings, not blocks
        high_threshold=0.7,
        medium_threshold=0.4,
    ),
    "permissive": Policy(
        name="permissive",
        max_block_level=1,       # Only block L0/L1 (rare)
        block_on_flag=False,
        high_threshold=0.6,
        medium_threshold=0.3,
    ),
}


def get_policy(name: str = "balanced") -> Policy:
    """Get a policy preset by name.

    Args:
        name: One of 'strict', 'balanced', 'permissive'.

    Returns:
        Policy object with thresholds configured.
    """
    if name not in PRESETS:
        raise ValueError(
            f"Unknown policy '{name}'. "
            f"Available: {', '.join(PRESETS.keys())}"
        )
    return PRESETS[name]


def list_presets() -> dict[str, dict]:
    """Return all preset names with their configuration."""
    return {name: p.to_dict() for name, p in PRESETS.items()}
