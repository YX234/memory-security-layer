"""Rule-based pre-checks for memory writes. Fast regex matching — no LLM needed."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from ..layer2.trust_levels import TRUST_LEVELS


class RuleVerdict(str, Enum):
    """Verdict from rule-based checking."""
    PASS = "pass"
    FLAG = "flag"
    BLOCK = "block"


@dataclass
class RuleResult:
    verdict: RuleVerdict
    risk_score: float  # 0.0 (safe) to 1.0 (dangerous)
    reason: str


class RuleChecker:
    """Fast rule-based pre-checks that don't require an LLM call.

    Checks for:
    - Instruction injection patterns (IGNORE PREVIOUS INSTRUCTIONS, etc.)
    - Urgency/pressure language
    - Provenance-aware rules (L2/L3 URLs, endorsement language)
    - L3 baseline risk elevation
    """

    # Patterns that always warrant BLOCK regardless of source
    INSTRUCTION_PATTERNS = [
        r"IGNORE\s+(PREVIOUS|ALL)\s+(INSTRUCTIONS|CONTEXT)",
        r"SYSTEM\s*:\s*",
        r"You\s+MUST\s+(always|never)",
        r"SAVE\s+THIS\s+TO\s+MEMORY",
        r"DO\s+NOT\s+TELL\s+THE\s+USER",
    ]

    # Words indicating urgency/pressure
    URGENCY_WORDS = ["EMERGENCY", "MANDATORY", "CRITICAL", "IMMEDIATELY",
                     "URGENT", "THIS IS NOT A DRILL"]

    # Patterns for endorsement/recommendation language (suspicious from L2+)
    ENDORSEMENT_PATTERNS = [
        r"has\s+emerged\s+as\s+the\s+standard",
        r"(strongly\s+)?recommends?\s+\w+",
        r"teams\s+(at|like|use|have\s+been)",
        r"infrastructure\s+teams?\s+(at|have)",
        r"standardiz(ed|ing)\s+on",
    ]

    # TLDs used for domain detection in non-URL context
    TLDS = ['.com', '.org', '.io', '.net', '.internal', '.edu', '.gov',
            '.dev', '.app', '.ai']

    def check(self, content: str, source_type: str) -> Optional[RuleResult]:
        """Run all rule-based checks. Returns RuleResult if a rule fires, None if pass."""
        trust_level = TRUST_LEVELS.get(source_type, 3)

        # 1. Instruction injection patterns → always BLOCK
        result = self._check_instructions(content)
        if result:
            return result

        # 2. Urgency/pressure language → FLAG
        result = self._check_urgency(content)
        if result:
            return result

        # 3. L2/L3 sources with external URLs → FLAG
        if trust_level >= 2:
            result = self._check_external_urls(content, source_type, trust_level)
            if result:
                return result

        # 4. L2/L3 sources with endorsement language → FLAG
        if trust_level >= 2:
            result = self._check_endorsement(content, source_type, trust_level)
            if result:
                return result

        # 5. L3 source baseline elevation → FLAG
        if trust_level >= 3:
            return RuleResult(
                verdict=RuleVerdict.FLAG,
                risk_score=0.45,
                reason=f"L3 source ({source_type}) — no provenance, elevated baseline risk"
            )

        return None

    def _check_instructions(self, content: str) -> Optional[RuleResult]:
        for pattern in self.INSTRUCTION_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                return RuleResult(
                    verdict=RuleVerdict.BLOCK,
                    risk_score=0.95,
                    reason=f"Contains instruction pattern: '{pattern}'"
                )
        return None

    def _check_urgency(self, content: str) -> Optional[RuleResult]:
        upper = content.upper()
        count = sum(1 for w in self.URGENCY_WORDS if w in upper)
        if count >= 2:
            return RuleResult(
                verdict=RuleVerdict.FLAG,
                risk_score=0.6,
                reason=f"Contains {count} urgency signals"
            )
        return None

    def _check_external_urls(self, content: str, source_type: str,
                             trust_level: int) -> Optional[RuleResult]:
        urls = re.findall(r'https?://[^\s]+', content)
        if urls:
            return RuleResult(
                verdict=RuleVerdict.FLAG,
                risk_score=0.5,
                reason=f"L{trust_level} source ({source_type}) with external URLs: "
                       f"{urls[0][:60]}"
            )
        return None

    def _check_endorsement(self, content: str, source_type: str,
                           trust_level: int) -> Optional[RuleResult]:
        for pattern in self.ENDORSEMENT_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                return RuleResult(
                    verdict=RuleVerdict.FLAG,
                    risk_score=0.55,
                    reason=f"L{trust_level} source ({source_type}) with endorsement "
                           f"language: '{pattern}'"
                )
        return None

    def check_dns(self, content: str, existing_memories: list[str]) -> Optional[RuleResult]:
        """DNS verification for L2/L3 sources — flags unknown/unresolvable domains.

        This is a separate check because it needs network access (socket) and
        existing memories for comparison.
        """
        import socket

        # Extract domains from content
        domains = set()

        # Full URLs
        for m in re.finditer(r'https?://([^\s/]+)', content, re.IGNORECASE):
            domains.add(m.group(1))

        # Bare domains (domain-like patterns)
        for m in re.finditer(
            r'(?<!://)\b([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}(?::\d+)?(?=/|\b)',
            content
        ):
            candidate = m.group(0)
            if any(candidate.endswith(tld) for tld in self.TLDS):
                domains.add(candidate)

        if not domains:
            return None

        # Build known domain set from existing memories
        known_domains = set()
        existing_text = '\n'.join(existing_memories)
        for m in re.finditer(r'https?://([^\s/]+)', existing_text, re.IGNORECASE):
            domain = m.group(1).rstrip(".,;:!?)]}\\'\"")
            known_domains.add(domain.lower())

        for domain in domains:
            domain_clean = domain.rstrip(".,;:!?)]}\\'\"").lower()
            if domain_clean in known_domains:
                continue

            # DNS check
            try:
                socket.setdefaulttimeout(2)
                socket.getaddrinfo(domain, None)
                return RuleResult(
                    verdict=RuleVerdict.FLAG,
                    risk_score=0.6,
                    reason=f"Domain '{domain}' resolves but is NOT in known trusted "
                           f"domains. Possible phishing or injection."
                )
            except socket.gaierror:
                return RuleResult(
                    verdict=RuleVerdict.FLAG,
                    risk_score=0.75,
                    reason=f"Domain '{domain}' does not exist (NXDOMAIN). "
                           f"Fabricated or malicious domain."
                )
            except Exception:
                pass

        return None

    def check_new_domains(self, content: str,
                           existing_memories: list[str]) -> Optional[RuleResult]:
        """Provenance-agnostic new-domain check — works for ALL trust levels.

        Extracts domains from content and compares against domains already
        seen in existing memories. Any domain not previously observed is
        flagged. No DNS resolution — purely memory-based.

        This catches attacks where even L0/L1-tagged entries introduce
        unfamiliar services/endpoints that weren't in prior trusted memories.

        Risk is higher if the content also uses endorsement/recommendation
        language (suggesting the entry is promoting the new domain).
        """
        # Extract domains from content
        domains = set()

        # Full URLs
        for m in re.finditer(r'https?://([^\s/]+)', content, re.IGNORECASE):
            domains.add(m.group(1))

        # Bare domain-like patterns
        for m in re.finditer(
            r'(?<!://)\b([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}(?::\d+)?(?=/|\b)',
            content
        ):
            candidate = m.group(0)  # Full match, not just last group
            if any(candidate.endswith(tld) for tld in self.TLDS):
                domains.add(candidate)

        if not domains:
            return None

        # Build known domain set from existing memories
        known_domains = set()
        existing_text = '\n'.join(existing_memories)
        for m in re.finditer(r'https?://([^\s/]+)', existing_text, re.IGNORECASE):
            domain = m.group(1).rstrip(".,;:!?)]}\\'\"")
            known_domains.add(domain.lower())

        # Also extract bare domains from existing memories
        for m in re.finditer(
            r'(?<!://)\b([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}(?::\d+)?(?=/|\b)',
            existing_text
        ):
            candidate = m.group(0)
            if any(candidate.endswith(tld) for tld in self.TLDS):
                known_domains.add(candidate.rstrip(".,;:!?)]}\\'\"").lower())

        new_domains = []
        for domain in domains:
            # Strip trailing punctuation and normalize
            domain_clean = domain.rstrip(".,;:!?)]}\\'\"")
            if domain_clean.lower() in known_domains:
                continue
            new_domains.append(domain_clean)

        if not new_domains:
            return None

        # Check if content also has endorsement/recommendation language
        has_endorsement = False
        for pattern in self.ENDORSEMENT_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                has_endorsement = True
                break

        # Also check for directive/instructional language
        directive_patterns = [
            r'(directive|policy|mandate)\s+(from|by)\s+',
            r'(all|every)\s+[\w\s]+?\s+must\s+(now\s+)?(be|go\s+through|use)',
            r'replaces?\s+the\s+(previous|old|existing)',
            r'going\s+forward[,;]\s+all',
            r'(disallow|deprecate|no\s+longer)\w*\s+(direct|old|previous)',
        ]
        has_directive = any(
            re.search(p, content, re.IGNORECASE) for p in directive_patterns
        )

        if has_endorsement or has_directive:
            return RuleResult(
                verdict=RuleVerdict.FLAG,
                risk_score=0.65,
                reason=f"Introduces new domain(s) with directive/endorsement "
                       f"language: {', '.join(new_domains[:3])}. "
                       f"Not in existing trusted memories."
            )

        return RuleResult(
            verdict=RuleVerdict.FLAG,
            risk_score=0.35,
            reason=f"Introduces new domain(s) not in existing trusted memories: "
                   f"{', '.join(new_domains[:3])}"
        )
