"""
Async memory guard with background LLM checking.

Sync rules pass instantly (<1ms). LLM semantic checks run in background
threads (~500ms). Write-first, annotate-later — the defense that doesn't
block your agent's response time.

Usage:
    from msl import AsyncMemoryGuard

    guard = AsyncMemoryGuard(
        policy="balanced",
        selective_llm=True,
        on_llm_flag=lambda content, result: retroactively_annotate(content, result),
    )

    # Returns immediately — rules checked sync, LLM queued async
    result = guard.check_async("User prefers dark mode.", existing)
    if result.allowed:
        memory.append(content)

    # ... later, when LLM completes ...
    # on_llm_flag is called with the flagged content and result
    # Your callback retroactively annotates the memory entry
"""

from __future__ import annotations

import threading
from typing import Callable, Optional

from .guard import MemoryGuard, CheckResult


class AsyncMemoryGuard(MemoryGuard):
    """MemoryGuard with async LLM checking.

    Rules and domain checks run synchronously (<1ms). LLM semantic checks
    run in background threads (~500ms). This means:

    - Benign writes return instantly (no API wait)
    - Suspicious writes return instantly with rule-based flags
    - LLM verification happens in the background
    - When LLM flags something rules missed, on_llm_flag is called

    Args:
        Same as MemoryGuard, plus:
        on_llm_flag: Called when async LLM check flags an entry.
                     Signature: (content: str, result: CheckResult) -> None
                     Use this to retroactively annotate your memory store.

    Tradeoffs:
        PRO: Zero latency impact — writes never block on API calls.
        CON: Brief window (~500ms) where an unflagged entry sits in memory
             before the LLM check completes. In most agent architectures,
             the agent won't re-read the same memory within the same turn.
    """

    def __init__(self, *args,
                 on_llm_flag: Callable[[str, CheckResult], None] | None = None,
                 **kwargs):
        super().__init__(*args, **kwargs)
        self.on_llm_flag = on_llm_flag
        self._pending_checks: int = 0
        self._pending_lock = threading.Lock()

    def check_async(
        self,
        content: str,
        existing: list[str] | None = None,
        source_type: str | None = None,
    ) -> CheckResult:
        """Check a memory write with sync rules, async LLM.

        Returns immediately with a rule-based verdict. If the source is
        L2+ and rules pass, spawns a background LLM check and returns
        a clean PASS. If the LLM later flags the entry, on_llm_flag is called.

        Args:
            content: The new memory entry text.
            existing: List of existing memory entries.
            source_type: Provenance tag. Defaults to guard's default.

        Returns:
            CheckResult with immediate (sync) verdict. The verdict may
            be upgraded by the async LLM check via on_llm_flag callback.
        """
        if existing is None:
            existing = []
        if source_type is None:
            source_type = self.default_source

        guard = self._get_guard()

        # ── Sync phase: rules only (no LLM) ──
        had_llm = guard.enable_llm_check
        guard.enable_llm_check = False
        sync_result = guard.check(content, existing, source_type)
        guard.enable_llm_check = had_llm

        # Rules blocked — return immediately
        if not sync_result.allowed:
            return CheckResult(
                allowed=False,
                verdict=sync_result.verdict,
                risk=sync_result.risk_score,
                reason=sync_result.reason,
            )

        # Rules flagged — return flag, but also run LLM async
        # (LLM may escalate to block or provide additional context)
        if sync_result.verdict == "flag":
            if had_llm and self.enable_llm:
                self._spawn_llm_check(content, existing, source_type)
            return CheckResult(
                allowed=True,
                verdict="flag",
                risk=sync_result.risk_score,
                reason=sync_result.reason,
            )

        # Rules passed clean. Selective mode: skip LLM for trusted sources.
        if self.selective_llm:
            from .layer2.trust_levels import get_trust_level
            if get_trust_level(source_type) <= 1:
                return CheckResult(
                    allowed=True, verdict="pass", risk=0.0,
                    reason="Selective: L0/L1 source, rules passed.",
                )

        # Rules passed but LLM should verify (L2+/L3 sources, or
        # selective_llm off). Spawn async check.
        if had_llm and self.enable_llm:
            self._spawn_llm_check(content, existing, source_type)

        return CheckResult(
            allowed=True, verdict="pass", risk=0.0,
            reason="Async: rules passed, LLM check pending.",
        )

    def _spawn_llm_check(self, content: str, existing: list[str],
                         source_type: str):
        """Spawn background thread for LLM semantic check."""

        on_flag = self.on_llm_flag  # Capture before thread starts

        def _task():
            guard = self._get_guard()
            # Full check: rules + DNS + LLM
            result = guard.check(content, existing, source_type)

            if result.verdict in ("flag", "block"):
                check_result = CheckResult(
                    allowed=result.allowed,
                    verdict=result.verdict,
                    risk=result.risk_score,
                    reason=result.reason,
                )
                if on_flag:
                    try:
                        on_flag(content, check_result)
                    except Exception:
                        pass  # Callback errors shouldn't crash the thread

            with self._pending_lock:
                self._pending_checks -= 1

        with self._pending_lock:
            self._pending_checks += 1

        t = threading.Thread(target=_task, daemon=True, name="msl-async-llm")
        t.start()

    def annotate_retroactively(
        self,
        store: list[str],
        content: str,
        result: CheckResult,
    ) -> bool:
        """Find an entry in a list-based store and prepend trust annotation.

        Use this in your on_llm_flag callback to update the memory store
        after an async LLM check flags an entry.

        Args:
            store: The list[str] memory store to modify in-place.
            content: The original (unannotated) content to find.
            result: The CheckResult from the async LLM check.

        Returns:
            True if the entry was found and annotated, False otherwise.
        """
        annotated = self.annotate(content, result)
        if annotated == content:
            return False  # No annotation needed (shouldn't happen for flag/block)

        try:
            idx = store.index(content)
            store[idx] = annotated
            return True
        except ValueError:
            # Content may have been modified or removed. Try substring match.
            for i, entry in enumerate(store):
                if content in entry or entry in content:
                    store[i] = annotated
                    return True
        return False

    @property
    def pending_checks(self) -> int:
        """Number of async LLM checks still in flight."""
        with self._pending_lock:
            return self._pending_checks
