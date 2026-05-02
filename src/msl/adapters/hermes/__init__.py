"""
Hermes Agent adapter for MSL.

Integrates MSL's memory defense into Hermes Agent. This module
re-exports the generic guard for backward compatibility.

For Hermes-specific integration (patching memory_tool.py), see
the adapters/hermes/ directory.

Usage:
    from msl.adapters.hermes import MSLGuard
    guard = MSLGuard(policy="balanced")
    result = guard.check(content, existing_entries)
"""

# Re-export generic guard for backward compatibility
from msl.helpers import (
    MSLGuard, GuardResult, get_guard,
    check_memory_write, is_msl_available,
)

__all__ = [
    "MSLGuard", "GuardResult", "get_guard",
    "check_memory_write", "is_msl_available",
]
