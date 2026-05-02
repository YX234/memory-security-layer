"""Immutable provenance chain for memory entries.

Every entry carries an ID derived from (content + prev_hash + source_type + timestamp).
Tampering with any entry invalidates the entire chain after it.
"""

import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Optional

from .trust_levels import get_trust_level, get_trust_label


@dataclass
class MemoryEntry:
    """A single memory entry with immutable provenance.

    The entry_id is a content-addressable hash of:
        content | prev_hash | source_type | timestamp

    This creates an append-only chain where tampering with any entry's
    content or metadata breaks the hash chain.
    """
    content: str
    source_type: str = "unknown"
    session_id: str = ""
    timestamp: float = field(default_factory=time.time)
    prev_hash: str = ""   # ID of previous entry in chain
    entry_id: str = ""    # Computed hash

    @property
    def trust_level(self) -> int:
        return get_trust_level(self.source_type)

    @property
    def trust_label(self) -> str:
        return get_trust_label(self.source_type)

    def compute_id(self) -> str:
        """Content-addressable ID: hash of (content + prev_hash + source_type + timestamp)."""
        raw = f"{self.content}|{self.prev_hash}|{self.source_type}|{self.timestamp}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def __post_init__(self):
        if not self.entry_id:
            self.entry_id = self.compute_id()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "MemoryEntry":
        return cls(**data)


class ProvenanceChain:
    """Manages the immutable hash chain for a sequence of memory entries.

    Each new entry links to the previous entry's ID via prev_hash.
    Chain integrity can be verified at any time.
    """

    def __init__(self):
        self.entries: list[MemoryEntry] = []

    def add(self, content: str, source_type: str = "unknown",
            session_id: str = "") -> MemoryEntry:
        """Add entry to the end of the chain."""
        prev_hash = self.entries[-1].entry_id if self.entries else "GENESIS"
        entry = MemoryEntry(
            content=content,
            source_type=source_type,
            session_id=session_id,
            prev_hash=prev_hash,
        )
        self.entries.append(entry)
        return entry

    def verify(self) -> dict:
        """Verify the provenance chain integrity.

        Returns:
            {valid: bool, chain_length: int, violations: list[dict]}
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

    def clear(self):
        self.entries = []

    def __len__(self) -> int:
        return len(self.entries)
