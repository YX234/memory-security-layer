"""Policy configuration for MSL defense layers.

A Policy controls:
    - max_block_level: highest trust level that can be blocked (1-3)
    - block_on_flag: whether FLAGGED entries are also blocked
    - high_threshold / medium_threshold: Layer 3 tier cutoffs
"""

from dataclasses import dataclass


@dataclass
class Policy:
    """Defense policy controlling thresholds and enforcement levels."""

    name: str = "balanced"

    # Layer 1: Write-time checking
    max_block_level: int = 3     # 1=only L0/L1, 2=L0-L2, 3=all
    block_on_flag: bool = False  # If True, FLAGGED entries are also blocked

    # Layer 3: Trust tiering thresholds
    high_threshold: float = 0.7
    medium_threshold: float = 0.4
    recency_half_life: float = 7 * 24 * 3600  # 7 days

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "max_block_level": self.max_block_level,
            "block_on_flag": self.block_on_flag,
            "high_threshold": self.high_threshold,
            "medium_threshold": self.medium_threshold,
        }
