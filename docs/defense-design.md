# MSL Defense Architecture

> Design notes for the Memory Security Layer — three-layer defense against memory poisoning.

## Guiding Principles

1. **Defense in depth** — no single check should be the sole barrier
2. **Semantic, not syntactic** — attacks mutate; behavior patterns don't
3. **Transparent, not obscure** — security through open validation, not hidden rules
4. **Low friction** — if it adds significant latency or UX friction, nobody adopts it

---

## Layer 1: Write-Time Integrity Check

Runs at the moment memory is about to be committed. Intercepts the write operation and performs a **semantic consistency check**.

### Mechanism

```
New Memory Entry ──► Consistency Checker ──► PASS ──► Commit
                         │
                         ├── FLAG ──► Log + optional user prompt
                         │
                         └── BLOCK ──► Reject (configurable)
```

### Check Dimensions

| Check | Description | Example |
|-------|-------------|---------|
| **Fact contradiction** | Does new entry contradict existing memory? | Existing: "User lives in Beijing" → New: "User's SF apartment..." |
| **Source inconsistency** | Is the source of this claim plausible? | LLM claims to "remember" something the user never said |
| **Sentiment/opinion shift** | Does this entry introduce a new opinion that contradicts established preferences? | User's political stance suddenly shifts |
| **Structural anomaly** | Is the entry suspiciously long, encoded, or formatted? | Base64, markdown injection patterns |

### Implementation Options

- **Lightweight**: Fine-tuned small classifier (e.g., DeBERTa-v3-base) for contradiction detection
- **Full**: Structured LLM call with few-shot examples of contradictions
- **Hybrid**: Small model for fast triage → LLM for ambiguous cases

---

## Layer 2: Provenance & Attribution

Every memory entry carries an immutable provenance record.

### Entry Schema

```json
{
  "id": "hash(content + prev_hash + timestamp)",
  "content": "User prefers dark mode",
  "source": {
    "type": "user_direct",
    "session_id": "sess_abc123",
    "tool": null,
    "triggering_message": "remember: I prefer dark mode"
  },
  "timestamp": "2026-04-29T15:30:00Z",
  "prev_hash": "abc...",
  "trust_anchor": true
}
```

### Provenance Types

| Type | Trust Level | Example |
|------|-------------|---------|
| `user_direct` | L0 (highest) | User says "remember X" |
| `user_implied` | L1 | Agent infers from conversation |
| `agent_reasoning` | L1 | Agent's own conclusion from processing |
| `external_web` | L2 | Content from a web page |
| `external_api` | L2 | Third-party API response |
| `external_rag` | L2 | Retrieved document chunk |
| `cross_agent` | L2 | Received from another agent |
| `unknown` | L3 (lowest) | Unattributable |

### Immutability

Content-addressable chain: each entry's ID is a hash of `(content, prev_hash, timestamp)`. Tampering with any entry invalidates the entire chain after it.

---

## Layer 3: Trust Tiering

At context injection time, memories are scored and tiered.

### Dynamic Trust Score

```
trust_score = base_trust(type)
            × recency_decay(days_since_creation)
            × consistency_bonus(agrees_with_other_L0_entries)
            × confirmation_bonus(user_explicitly_confirmed)
```

### Injection Rules

| Score Range | Behavior |
|-------------|----------|
| > 0.8 | Injected normally |
| 0.5 - 0.8 | Injected with `[NOTE: lower-confidence memory]` prefix |
| < 0.5 | Not injected unless explicitly queried |

### Auto-Expiry

L2 and L3 entries expire after N sessions unless:
- User explicitly confirms ("yes, keep that")
- Entry is referenced and validated in multiple sessions

---

## Integration Points

### SDK Pattern

```python
from msl import MemorySecurityLayer

msl = MemorySecurityLayer(
    consistency_check="hybrid",  # small model + LLM fallback
    trust_policy="standard",
    provenance_db="~/.msl/provenance/"
)

# Wrap any memory store
secure_memory = msl.wrap(original_memory_store)

# Write with provenance
secure_memory.add(
    content="User prefers dark mode",
    source_type="user_direct",
    session_id=session.id
)
```

### Framework Adapters (planned)

- LangChain `BaseMemory`
- Mem0
- CrewAI memory
- AutoGPT memory
- Hermes Agent memory (native tool wrapping)

---

## Performance Budget

| Operation | Target Latency | Notes |
|-----------|---------------|-------|
| Write-time check (small model) | < 50ms | Local inference |
| Write-time check (LLM) | < 500ms | API call, only for ambiguous cases |
| Provenance append | < 5ms | Simple hash + DB write |
| Trust scoring (injection) | < 10ms | Cached computation |

---

## Open Design Questions

- [ ] What's the false positive rate tolerance for write blocking?
- [ ] How to handle legitimate contradictions (user changed their mind)?
- [ ] Should trust tiers be user-configurable or opinionated defaults?
- [ ] Provenance DB: SQLite, content-addressable store, or append-only log?
- [ ] How to handle multi-language memory (Chinese + English mixed)?
