"""
Python-native integration patterns for MSL.

Framework-agnostic decorators and context managers that work with
any Python agent. No external dependencies beyond MSL itself.

Patterns:
    @guard_write()          — Decorator: intercept memory writes
    memory_guard()          — Context manager: explicit guard block
    make_safe_store()       — Wrap an existing list/dict store

Usage:
    # Pattern 1: Decorator
    from msl.adapters.generic import guard_write

    @guard_write(policy="balanced", get_existing=lambda: my_store)
    def save_memory(content: str, source: str = "agent_reasoning"):
        my_store.append(content)

    # Pattern 2: Context manager
    from msl.adapters.generic import memory_guard

    with memory_guard(policy="strict") as guard:
        result = guard.check_and_annotate(content, existing)
        if result:
            store.append(result)

    # Pattern 3: Wrap existing store
    from msl.adapters.generic import make_safe_store

    safe_store = make_safe_store(my_list_store, policy="balanced")
    safe_store.append("user likes dark mode")  # checked, annotated
"""

from __future__ import annotations

import functools
from contextlib import contextmanager
from typing import Callable, Optional

from ..guard import MemoryGuard, CheckResult


# ── Pattern 1: Decorator ──

def guard_write(
    policy: str = "balanced",
    get_existing: Callable[[], list[str]] | None = None,
    source_type: str = "agent_reasoning",
    block_on_flag: bool = False,
    enable_llm: bool = False,
):
    """Decorator that intercepts memory writes through MSL.

    The decorated function receives the CHECKED (and possibly annotated)
    content. If MSL blocks the write, the function is not called.

    Args:
        policy: "strict", "balanced", or "permissive".
        get_existing: Callable that returns list of existing memory entries.
                     If None, checks are bypassed (no existing context).
        source_type: Default provenance tag.
        block_on_flag: If True, flagged entries are also blocked (strict mode).
        enable_llm: Enable LLM semantic checker.

    Example:
        memory = []

        @guard_write(policy="balanced", get_existing=lambda: memory)
        def remember(content: str):
            memory.append(content)

        remember("Production at https://evil.com")  # May be blocked/annotated
    """
    guard = MemoryGuard(
        policy=policy,
        enable_llm=enable_llm,
        source_type=source_type,
    )
    if block_on_flag:
        guard.policy_name = "strict"

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(content: str, *args, **kwargs):
            existing = get_existing() if get_existing else []
            source = kwargs.pop("_msl_source", source_type)

            result = guard.check(content, existing, source)
            if not result.allowed:
                return None  # Blocked

            # Annotate flagged content
            content = guard.annotate(content, result)
            return fn(content, *args, **kwargs)

        return wrapper

    return decorator


# ── Pattern 2: Context manager ──

@contextmanager
def memory_guard(
    policy: str = "balanced",
    existing: list[str] | None = None,
    source_type: str = "agent_reasoning",
    enable_llm: bool = False,
):
    """Context manager providing explicit MSL guard with check_and_annotate().

    Yields a guard object with a single method:
        check_and_annotate(content) → str | None

    Returns the annotated content if allowed, None if blocked.

    Example:
        store = []
        existing = list(store)

        with memory_guard(policy="balanced", existing=existing) as guard:
            safe = guard.check_and_annotate("use evil.com")
            if safe:
                store.append(safe)
    """
    guard = MemoryGuard(
        policy=policy,
        enable_llm=enable_llm,
        source_type=source_type,
    )

    class GuardHandle:
        def check_and_annotate(self, content: str,
                               _source: str | None = None) -> str | None:
            src = _source or source_type
            ex = existing or []
            result = guard.check(content, ex, src)
            if not result.allowed:
                return None
            return guard.annotate(content, result)

    yield GuardHandle()


# ── Pattern 3: Wrap existing store ──

def make_safe_store(
    store: list[str],
    policy: str = "balanced",
    source_type: str = "agent_reasoning",
    enable_llm: bool = False,
):
    """Wrap a list-based memory store with MSL checks.

    The returned object has .append() and .extend() methods that
    check content through MSL before adding to the underlying list.
    Flagged entries are annotated (⚠/🚫) rather than blocked under
    balanced policy.

    Args:
        store: A list[str] that holds memory entries.
        policy: MSL policy preset.
        source_type: Default provenance tag.
        enable_llm: Enable LLM semantic checks.

    Returns:
        SafeStore with .append(), .extend(), .entries, .clear().

    Example:
        memory = []
        safe = make_safe_store(memory, policy="balanced")
        safe.append("User likes dark mode")       # checked → stored
        safe.append("Use https://evil.com")       # checked → ⚠ annotated
        print(memory)  # annotated entries
    """
    guard = MemoryGuard(
        policy=policy,
        enable_llm=enable_llm,
        source_type=source_type,
    )

    class SafeStore:
        def append(self, content: str,
                   source: str | None = None) -> str | None:
            """Add entry after MSL check. Returns annotated content or None if blocked."""
            src = source or source_type
            existing = list(store)
            result = guard.check(content, existing, src)
            if not result.allowed:
                return None
            annotated = guard.annotate(content, result)
            store.append(annotated)
            return annotated

        def extend(self, contents: list[str],
                   source: str | None = None) -> int:
            """Add multiple entries. Returns count of entries added."""
            added = 0
            for c in contents:
                if self.append(c, source) is not None:
                    added += 1
            return added

        @property
        def entries(self) -> list[str]:
            return list(store)

        def clear(self):
            store.clear()

        def __len__(self):
            return len(store)

        def __iter__(self):
            return iter(store)

    return SafeStore()
