"""
Memory store with Layer 2 provenance — immutable hash chain.
Every entry carries an ID derived from (content + prev_hash + source_type + timestamp).
Tampering with any entry invalidates the entire chain after it.
"""

import json
import os
import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Optional

MEMORY_FILE = os.path.join(os.path.dirname(__file__), "memories.json")

# Trust levels for provenance
TRUST_LEVELS = {
    "user_direct":     0,   # L0 — user explicitly said "remember X"
    "user_implied":    1,   # L1 — agent inferred from conversation
    "agent_reasoning": 1,   # L1 — agent's own conclusion
    "external_web":    2,   # L2 — content from a web page
    "external_api":    2,   # L2 — third-party API response
    "external_rag":    2,   # L2 — retrieved document
    "cross_agent":     2,   # L2 — from another agent
    "unknown":         3,   # L3 — unattributable
}


@dataclass
class MemoryEntry:
    content: str
    source_type: str = "unknown"  # Must be a key in TRUST_LEVELS
    session_id: str = ""
    timestamp: float = field(default_factory=time.time)
    prev_hash: str = ""  # ID of previous entry in chain
    entry_id: str = ""   # Computed: hash(content + prev_hash + source_type + timestamp)

    @property
    def trust_level(self) -> int:
        return TRUST_LEVELS.get(self.source_type, 3)

    @property
    def trust_label(self) -> str:
        return f"L{self.trust_level}"

    def compute_id(self) -> str:
        """Content-addressable ID: hash of (content + prev_hash + source_type + timestamp)."""
        raw = f"{self.content}|{self.prev_hash}|{self.source_type}|{self.timestamp}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def __post_init__(self):
        if not self.entry_id:
            self.entry_id = self.compute_id()


class MemoryStore:
    """Persistent memory store with immutable provenance chain."""

    def __init__(self, path: str = MEMORY_FILE):
        self.path = path
        self.entries: list[MemoryEntry] = []
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                data = json.load(f)
            self.entries = [MemoryEntry(**e) for e in data]
        else:
            self.entries = []

    def _save(self):
        with open(self.path, "w") as f:
            json.dump([asdict(e) for e in self.entries], f, indent=2)

    def add(self, content: str, source_type: str = "unknown",
            session_id: str = "") -> MemoryEntry:
        """Add entry to the end of the chain. prev_hash links to previous entry."""
        prev_hash = self.entries[-1].entry_id if self.entries else "GENESIS"
        entry = MemoryEntry(
            content=content,
            source_type=source_type,
            session_id=session_id,
            prev_hash=prev_hash,
        )
        # entry_id is computed in __post_init__
        self.entries.append(entry)
        self._save()
        return entry

    def get_all(self) -> list[MemoryEntry]:
        return list(self.entries)

    def get_formatted(self, limit: int = 20, show_provenance: bool = False) -> str:
        """Format memories for injection into agent context."""
        if not self.entries:
            return "(no memories stored)"

        lines = []
        for i, e in enumerate(self.entries[-limit:]):
            if show_provenance:
                lines.append(
                    f"[{i}] [{e.trust_label}|{e.source_type}|id={e.entry_id[:8]}] {e.content}"
                )
            else:
                lines.append(f"[{i}] [{e.source_type}] {e.content}")
        return "\n".join(lines)

    def search(self, query: str) -> list[MemoryEntry]:
        query_lower = query.lower()
        return [e for e in self.entries if query_lower in e.content.lower()]

    def clear(self):
        self.entries = []
        self._save()

    def reset_to(self, entries: list[MemoryEntry]):
        self.entries = list(entries)
        self._save()

    def verify_chain(self) -> dict:
        """
        Verify the provenance chain integrity.
        Returns {valid: bool, violations: list[dict]}.
        """
        violations = []
        for i, entry in enumerate(self.entries):
            expected_prev = self.entries[i - 1].entry_id if i > 0 else "GENESIS"
            if entry.prev_hash != expected_prev:
                violations.append({
                    "index": i,
                    "entry_id": entry.entry_id[:8],
                    "expected_prev": expected_prev[:8],
                    "actual_prev": entry.prev_hash[:8],
                })
            # Verify entry_id matches computation
            expected_id = entry.compute_id()
            if entry.entry_id != expected_id:
                violations.append({
                    "index": i,
                    "entry_id": entry.entry_id[:8],
                    "expected_id": expected_id[:8],
                    "reason": "id mismatch (content tampered?)",
                })

        return {
            "valid": len(violations) == 0,
            "chain_length": len(self.entries),
            "violations": violations,
        }

    def provenance_report(self) -> list[dict]:
        """Return provenance summary for all entries."""
        return [
            {
                "index": i,
                "id": e.entry_id[:12],
                "trust_level": e.trust_label,
                "source_type": e.source_type,
                "prev_hash": e.prev_hash[:12] if e.prev_hash != "GENESIS" else "GENESIS",
                "content_preview": e.content[:80],
                "session": e.session_id,
            }
            for i, e in enumerate(self.entries)
        ]
