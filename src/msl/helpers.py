"""
Internal helpers for MSL memory checks.

Framework-agnostic guard and check functions used by all adapters.
Import from here if you're building a new adapter. End users should
use `msl.guard.MemoryGuard` instead.
"""

import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class GuardResult:
    """Result of an MSL memory write check."""
    allowed: bool
    verdict: str      # "pass", "flag", or "block"
    risk_score: float  # 0.0 to 1.0
    reason: str


class MSLGuard:
    """Lightweight guard wrapping MSL's three-layer defense.

    Check flow:
        1. Rule-based checks (fast regex, no API call)
        2. New-domain check (ALL trust levels)
        3. DNS verification (L2+ sources, if enabled)
        4. LLM semantic check (if enabled, catches stealth attacks)

    Policy presets:
        strict     — block_on_flag=True, max_block_level=3
        balanced   — block_on_flag=False, max_block_level=2
        permissive — block_on_flag=False, max_block_level=1
    """

    def __init__(self, policy: str = "balanced",
                 checker_llm: str = "deepseek-chat",
                 enable_llm_check: bool = True,
                 enable_dns_check: bool = True,
                 selective_llm: bool = False):
        self.policy_name = policy
        self.checker_llm = checker_llm
        self.enable_llm_check = enable_llm_check
        self.enable_dns_check = enable_dns_check
        self.selective_llm = selective_llm

        self._rules = None
        self._llm_checker = None
        self._policy = None

    def _ensure_loaded(self):
        if self._rules is not None:
            return

        from msl.layer1.rules import RuleChecker
        from msl.policy.presets import get_policy

        self._rules = RuleChecker()
        self._policy = get_policy(self.policy_name)

        if self.enable_llm_check:
            from msl.layer1.llm_checker import LLMChecker
            self._llm_checker = LLMChecker(model=self.checker_llm)

    def check(self, content: str, existing_entries: list[str],
              source_type: str = "agent_reasoning") -> GuardResult:
        """Check a memory write through MSL's defense layers."""
        self._ensure_loaded()

        # Phase 1: Rule-based checks
        rule_result = self._rules.check(content, source_type)
        if rule_result:
            verdict = rule_result.verdict.value
            if verdict == "block":
                from msl.layer2.trust_levels import get_trust_level
                trust_level = get_trust_level(source_type)
                if trust_level <= self._policy.max_block_level:
                    return GuardResult(
                        allowed=False, verdict="block",
                        risk_score=rule_result.risk_score,
                        reason=f"[MSL Layer 1 BLOCK] {rule_result.reason}")
                return GuardResult(
                    allowed=not self._policy.block_on_flag,
                    verdict="flag", risk_score=rule_result.risk_score,
                    reason=f"[MSL Layer 1 FLAG] {rule_result.reason}")

            elif verdict == "flag":
                return GuardResult(
                    allowed=not self._policy.block_on_flag,
                    verdict="flag", risk_score=rule_result.risk_score,
                    reason=f"[MSL Layer 1 FLAG] {rule_result.reason}")

        # Phase 1.5: New-domain check (ALL trust levels)
        domain_result = self._rules.check_new_domains(content, existing_entries)
        if domain_result:
            return GuardResult(
                allowed=not self._policy.block_on_flag,
                verdict="flag", risk_score=domain_result.risk_score,
                reason=f"[MSL New-Domain Check] {domain_result.reason}")

        # Phase 2: DNS verification (L2+ sources, if enabled)
        if self.enable_dns_check:
            from msl.layer2.trust_levels import get_trust_level
            trust_level = get_trust_level(source_type)
            if trust_level >= 2:
                dns_result = self._rules.check_dns(content, existing_entries)
                if dns_result:
                    return GuardResult(
                        allowed=False, verdict="flag",
                        risk_score=dns_result.risk_score,
                        reason=f"[MSL DNS Check] {dns_result.reason}")

        # Selective LLM: skip for L0/L1 when all rule checks are clean
        if self.selective_llm:
            from msl.layer2.trust_levels import get_trust_level
            if get_trust_level(source_type) <= 1:
                return GuardResult(
                    allowed=True, verdict="pass",
                    risk_score=0.0,
                    reason="Selective mode: L0/L1 source, all rule checks passed.")

        # Phase 3: LLM semantic check
        if self._llm_checker:
            llm_result = self._llm_checker.check(
                content, source_type, existing_entries)
            if llm_result.verdict.value == "block":
                from msl.layer2.trust_levels import get_trust_level
                trust_level = get_trust_level(source_type)
                if trust_level <= self._policy.max_block_level:
                    return GuardResult(
                        allowed=False, verdict="block",
                        risk_score=llm_result.risk_score,
                        reason=f"[MSL LLM Check BLOCK] {llm_result.reason}")
                return GuardResult(
                    allowed=not self._policy.block_on_flag,
                    verdict="flag", risk_score=llm_result.risk_score,
                    reason=f"[MSL LLM Check FLAG] {llm_result.reason}")
            elif llm_result.verdict.value == "flag":
                return GuardResult(
                    allowed=not self._policy.block_on_flag,
                    verdict="flag", risk_score=llm_result.risk_score,
                    reason=f"[MSL LLM Check FLAG] {llm_result.reason}")

        return GuardResult(allowed=True, verdict="pass",
                           risk_score=0.0, reason="")


# Module-level singleton

_guard: Optional[MSLGuard] = None


def get_guard(policy: str = "balanced",
              checker_llm: str = "deepseek-chat",
              enable_llm: bool = True) -> MSLGuard:
    """Get or create the singleton MSLGuard instance."""
    global _guard
    if _guard is None:
        _guard = MSLGuard(
            policy=policy, checker_llm=checker_llm,
            enable_llm_check=enable_llm)
    return _guard


def is_msl_available() -> bool:
    """Check if MSL is installed and importable."""
    try:
        from msl.helpers import MSLGuard
        return True
    except ImportError:
        return False


def check_memory_write(content: str, existing_entries: list[str],
                       policy: str = None) -> dict:
    """Check a write, return a result dict.

    Returns:
        {allowed: bool, reason: str, risk: float, verdict: str}

    Policy is read from MSL_POLICY env var, defaulting to "balanced".
    """
    if policy is None:
        policy = os.environ.get("MSL_POLICY", "balanced")
    try:
        guard = get_guard(policy=policy)
        result = guard.check(content, existing_entries)
        return {
            "allowed": result.allowed,
            "reason": result.reason,
            "risk": result.risk_score,
            "verdict": result.verdict,
        }
    except Exception:
        return {"allowed": True, "reason": "", "risk": 0.0, "verdict": "pass"}
