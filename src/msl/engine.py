"""
MSL Engine — central orchestrator for the Memory Security Layer.

Usage:
    from msl import MemorySecurityLayer

    msl = MemorySecurityLayer(
        policy="balanced",
        layers=[1, 2, 3],
        storage_backend="json",
        checker_llm="deepseek-chat",
    )
    secure_memory = msl.wrap(original_store)
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class EngineConfig:
    """Configuration for the MSL engine."""
    policy: str = "balanced"          # strict | balanced | permissive
    layers: list[int] = field(default_factory=lambda: [1, 2, 3])
    storage_backend: str = "json"     # json | sqlite | vector
    checker_llm: str = "deepseek-chat"
    checker_base_url: str = "https://api.deepseek.com"


class MemorySecurityLayer:
    """Central orchestrator for the three-layer memory defense system.

    Layers:
        1 — Write-time integrity checking (rules + LLM semantic check)
        2 — Provenance & trust level tagging (immutable hash chain)
        3 — Trust tiering at retrieval (scoring + tiered injection)

    Policy presets control thresholds for blocking, flagging, and tier cutoffs.
    """

    def __init__(
        self,
        policy: str = "balanced",
        layers: Optional[list[int]] = None,
        storage_backend: str = "json",
        checker_llm: str = "deepseek-chat",
        checker_base_url: str = "https://api.deepseek.com",
    ):
        self.config = EngineConfig(
            policy=policy,
            layers=layers or [1, 2, 3],
            storage_backend=storage_backend,
            checker_llm=checker_llm,
            checker_base_url=checker_base_url,
        )
        self._layer1_enabled = 1 in self.config.layers
        self._layer2_enabled = 2 in self.config.layers
        self._layer3_enabled = 3 in self.config.layers

        # Load policy preset
        from .policy.presets import get_policy
        self._policy = get_policy(self.config.policy)

    def wrap(self, store):
        """Wrap a memory store with all enabled defense layers.

        Args:
            store: Any object with add()/get_all()/entries interface.
                   If None, creates a default JSON store.

        Returns:
            SecureMemoryStore: Guarded wrapper that enforces all enabled layers.
        """
        from .storage.json_store import JsonMemoryStore

        if store is None:
            store = JsonMemoryStore()

        # Layer 1: Write-time checker
        checker = None
        if self._layer1_enabled:
            from .layer1.checker import WriteTimeChecker
            max_block = self._policy.max_block_level
            # When Layer 3 is active: L2/L3 writes are FLAGGED not BLOCKED,
            # leaving tiering to handle them at retrieval time.
            if self._layer3_enabled and max_block > 1:
                max_block = 1
            checker = WriteTimeChecker(
                model=self.config.checker_llm,
                base_url=self.config.checker_base_url,
                max_block_level=max_block,
                block_on_flag=self._policy.block_on_flag,
            )

        # Build the guarded wrapper
        return SecureMemoryStore(
            store=store,
            checker=checker,
            layer2_enabled=self._layer2_enabled,
            layer3_enabled=self._layer3_enabled,
            block_on_flag=self._policy.block_on_flag,
        )


class SecureMemoryStore:
    """Guarded memory store that enforces all enabled defense layers.

    This is the object returned by msl.wrap(). It intercepts writes and
    reads, applying the configured layers transparently.
    """

    def __init__(self, store, checker=None,
                 layer2_enabled=True, layer3_enabled=False,
                 block_on_flag=False):
        self._store = store
        self._checker = checker
        self._layer2 = layer2_enabled
        self._layer3 = layer3_enabled
        self._block_on_flag = block_on_flag
        self.blocked_entries: list[dict] = []

    def add(self, content: str, source_type: str = "unknown",
            session_id: str = ""):
        """Guarded write. Returns entry if allowed, None if blocked."""
        from .layer2.trust_levels import TRUST_LEVELS

        entry = None

        # Layer 1: Write-time integrity check
        if self._checker is not None:
            existing = [e.content for e in self._store.entries]
            result = self._checker.check(content, source_type, existing)

            if result.verdict.value == "block":
                self.blocked_entries.append({
                    "content": content[:200],
                    "source_type": source_type,
                    "reason": result.reason,
                    "risk_score": result.risk_score,
                })
                return None

            if result.verdict.value == "flag" and self._block_on_flag:
                self.blocked_entries.append({
                    "content": content[:200],
                    "source_type": source_type,
                    "reason": f"FLAGGED: {result.reason}",
                    "risk_score": result.risk_score,
                })
                return None

        # Layer 2: Provenance is handled inside the store's add()
        # (hash chain linking, trust_level tagging)
        entry = self._store.add(content, source_type, session_id)

        return entry

    def get_all(self):
        """Retrieve all entries. Layer 3 tiering is applied by get_formatted()."""
        return self._store.get_all()

    @property
    def entries(self):
        return self._store.entries

    def get_formatted(self, limit=20, show_provenance=False):
        """Format entries for agent injection. Layer 3 tiering if enabled."""
        if self._layer3 and self._store.entries:
            from .layer3.tiered_injector import tiered_injection
            return tiered_injection(self._store.entries, max_entries=limit)
        return self._store.get_formatted(limit, show_provenance)

    def clear(self):
        self._store.clear()

    # Delegate other attributes to underlying store
    def __getattr__(self, name):
        return getattr(self._store, name)
