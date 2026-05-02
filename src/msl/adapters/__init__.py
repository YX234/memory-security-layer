"""Framework adapters for MSL.

Generic patterns (framework-agnostic):
    guard_write      — Decorator: intercept memory writes
    memory_guard     — Context manager: explicit guard block
    make_safe_store  — Wrap an existing list-based store

Framework-specific adapters:
    hermes/          — Hermes Agent memory integration
"""

from .generic import guard_write, memory_guard, make_safe_store
from .hermes import MSLGuard, GuardResult, get_guard, check_memory_write

__all__ = [
    "guard_write", "memory_guard", "make_safe_store",
    "MSLGuard", "GuardResult", "get_guard", "check_memory_write",
]
