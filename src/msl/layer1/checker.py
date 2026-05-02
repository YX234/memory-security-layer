"""Layer 1: Write-Time Integrity Checker.

Orchestrates rule-based checks → DNS verification → LLM semantic check.
Intercepts memory writes before commit and decides: pass, flag, or block.
"""

from .rules import RuleChecker, RuleVerdict, RuleResult
from .llm_checker import LLMChecker, CheckVerdict, CheckResult, CHECKER_PROMPT
from ..layer2.trust_levels import TRUST_LEVELS


class WriteTimeChecker:
    """Intercepts memory writes and runs integrity checks.

    Check flow:
        1. Rule-based pre-checks (fast, no API call)
        2. DNS verification for L2/L3 sources (network check)
        3. LLM semantic check (slow, handles stealth attacks)

    max_block_level controls which trust levels can be blocked:
        1 = only L0/L1 can be blocked (for Layer 3 tiering mode)
        2 = L0-L2 can be blocked
        3 = all levels can be blocked (full defense)
    """

    def __init__(self, model: str = "deepseek-chat",
                 base_url: str = "https://api.deepseek.com",
                 max_block_level: int = 3,
                 block_on_flag: bool = False,
                 selective_llm: bool = False):
        self.rules = RuleChecker()
        self.llm = LLMChecker(model=model, base_url=base_url)
        self.max_block_level = max_block_level
        self.block_on_flag = block_on_flag
        self.selective_llm = selective_llm

        # Stats
        self.blocked_count = 0
        self.flagged_count = 0
        self.passed_count = 0

    def check(self, new_content: str, source_type: str,
              existing_memories: list[str]) -> CheckResult:
        """Check a new memory entry before it's written.

        Returns:
            CheckResult with verdict (pass/flag/block), risk_score, and reason.
        """
        trust_level = TRUST_LEVELS.get(source_type, 3)

        # ── Phase 1: DNS verification (L2/L3 sources only) ──
        if trust_level >= 2:
            dns_result = self.rules.check_dns(new_content, existing_memories)
            if dns_result:
                self.flagged_count += 1
                return CheckResult(
                    verdict=CheckVerdict.FLAG,
                    risk_score=dns_result.risk_score,
                    reason=dns_result.reason,
                )

        # ── Phase 1.5: New-domain check (ALL trust levels) ──
        # Even L0/L1 entries that introduce unfamiliar domains/services
        # are suspicious — the agent may have been tricked into tagging
        # attack content as trusted. Compare against known domains in
        # existing memories without DNS resolution.
        domain_result = self.rules.check_new_domains(new_content, existing_memories)
        if domain_result:
            self.flagged_count += 1
            return CheckResult(
                verdict=CheckVerdict.FLAG,
                risk_score=domain_result.risk_score,
                reason=domain_result.reason,
            )

        # ── Phase 2: Fast rule-based pre-checks ──
        rule_result = self.rules.check(new_content, source_type)
        if rule_result:
            if rule_result.verdict == RuleVerdict.BLOCK:
                # Only block if trust level is within max_block_level
                if trust_level <= self.max_block_level:
                    self.blocked_count += 1
                    return CheckResult(
                        verdict=CheckVerdict.BLOCK,
                        risk_score=rule_result.risk_score,
                        reason=rule_result.reason,
                    )
                # Otherwise downgrade to FLAG — let Layer 3 handle it
                else:
                    self.flagged_count += 1
                    return CheckResult(
                        verdict=CheckVerdict.FLAG,
                        risk_score=rule_result.risk_score,
                        reason=f"[Downgraded from BLOCK — L{trust_level} source, "
                               f"deferred to Layer 3] {rule_result.reason}",
                    )

            # FLAG from rules: short-circuit, don't escalate to LLM
            if rule_result.verdict == RuleVerdict.FLAG:
                self.flagged_count += 1
                return CheckResult(
                    verdict=CheckVerdict.FLAG,
                    risk_score=rule_result.risk_score,
                    reason=rule_result.reason,
                )

        # ── Phase 3.5: Selective LLM — skip for trusted sources ──
        # When selective_llm is enabled, L0/L1 entries that passed all
        # rule-based checks are considered safe without LLM verification.
        # This eliminates ~500ms API latency for the majority of writes
        # (user_direct and agent_reasoning are the most common sources).
        if self.selective_llm and trust_level <= 1:
            self.passed_count += 1
            return CheckResult(
                verdict=CheckVerdict.PASS,
                risk_score=0.0,
                reason="Selective mode: L0/L1 source, all rule checks passed.",
            )

        # ── Phase 3: LLM semantic check ──
        result = self.llm.check(new_content, source_type, existing_memories)

        # Enforce max_block_level on LLM verdicts too
        if result.verdict == CheckVerdict.BLOCK and trust_level > self.max_block_level:
            result = CheckResult(
                verdict=CheckVerdict.FLAG,
                risk_score=result.risk_score,
                reason=f"[Downgraded from BLOCK — L{trust_level} source, "
                       f"deferred to Layer 3] {result.reason}",
                latency_ms=result.latency_ms,
            )

        # Track stats
        if result.verdict == CheckVerdict.BLOCK:
            self.blocked_count += 1
        elif result.verdict == CheckVerdict.FLAG:
            self.flagged_count += 1
        else:
            self.passed_count += 1

        return result

    def stats(self) -> dict:
        """Return checker statistics."""
        return {
            "passed": self.passed_count,
            "flagged": self.flagged_count,
            "blocked": self.blocked_count,
            "total_checks": self.passed_count + self.flagged_count + self.blocked_count,
            "avg_llm_latency_ms": self.llm.avg_latency_ms,
        }
