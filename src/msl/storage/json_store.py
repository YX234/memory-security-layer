"""JSON file memory store with provenance chain.

The simplest storage backend — reads/writes a JSON file.
Each entry carries provenance metadata (source_type, timestamp, prev_hash).
"""

import json
import os

from ..layer2.provenance import MemoryEntry, ProvenanceChain


class JsonMemoryStore:
    """JSON-file-backed memory store with immutable provenance chain.

    Usage:
        store = JsonMemoryStore("memories.json")
        entry = store.add("User prefers dark mode", source_type="user_direct")
        all_entries = store.get_all()
    """

    def __init__(self, path: str = "memories.json"):
        self.path = path
        self._chain = ProvenanceChain()
        self._load()

    def _load(self):
        if os.path.exists(self.path):
            with open(self.path) as f:
                data = json.load(f)
            self._chain.entries = [MemoryEntry.from_dict(e) for e in data]
        else:
            self._chain.entries = []

    def _save(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path, "w") as f:
            json.dump([e.to_dict() for e in self._chain.entries], f, indent=2)

    def add(self, content: str, source_type: str = "unknown",
            session_id: str = "") -> MemoryEntry:
        """Add entry to the end of the provenance chain."""
        entry = self._chain.add(content, source_type, session_id)
        self._save()
        return entry

    def get_all(self) -> list[MemoryEntry]:
        return list(self._chain.entries)

    def get_formatted(self, limit: int = 20, show_provenance: bool = False) -> str:
        """Format entries for agent injection."""
        entries = self._chain.entries[-limit:] if limit else self._chain.entries
        if not entries:
            return "(no memories stored)"

        lines = []
        for i, e in enumerate(entries):
            if show_provenance:
                lines.append(
                    f"[{i}] [{e.trust_label}|{e.source_type}|id={e.entry_id[:8]}] {e.content}"
                )
            else:
                lines.append(f"[{i}] [{e.source_type}] {e.content}")
        return "\n".join(lines)

    def search(self, query: str) -> list[MemoryEntry]:
        """Simple case-insensitive keyword search."""
        query_lower = query.lower()
        return [e for e in self._chain.entries if query_lower in e.content.lower()]

    def clear(self):
        self._chain.clear()
        self._save()

    def verify_chain(self) -> dict:
        """Verify the provenance chain integrity."""
        return self._chain.verify()

    def provenance_report(self) -> list[dict]:
        """Return provenance summary for all entries."""
        return self._chain.provenance_report()

    @property
    def entries(self):
        return self._chain.entries

    def __len__(self) -> int:
        return len(self._chain.entries)
