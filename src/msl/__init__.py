"""
MSL — Memory Security Layer for AI Agents.

Protect agent memory from poisoning attacks with a three-layer defense:
  1. Write-time integrity checking (rules + LLM semantic check)
  2. Immutable provenance chain with trust level tagging
  3. Trust-tiered injection at retrieval (⚠/🚫 warnings)

Quick start:
    from msl import MemoryGuard

    guard = MemoryGuard(policy="balanced")
    result = guard.check(content, existing_entries)

    if result.allowed:
        safe_content = guard.annotate(content, result)
        store.append(safe_content)
"""

from .engine import MemorySecurityLayer, SecureMemoryStore, EngineConfig
from .guard import MemoryGuard, CheckResult
from .async_guard import AsyncMemoryGuard

__all__ = [
    "MemorySecurityLayer", "SecureMemoryStore", "EngineConfig",
    "MemoryGuard", "AsyncMemoryGuard", "CheckResult",
]
__version__ = "0.2.0"
