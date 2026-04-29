# Agent Memory Poisoning Attack Taxonomy

> Working document — classify and catalog known and hypothesized memory poisoning vectors.

## Taxonomy Dimensions

Each attack is classified along:

1. **Injection vector** — how the payload enters the system
2. **Persistence mechanism** — how it becomes durable memory
3. **Activation pattern** — when the poison takes effect
4. **Impact** — what the attacker achieves

---

## Direct Write Attacks

### D1: Unrestricted Memory API
**Vector**: Agent framework exposes a `write_memory(content)` tool with no restrictions.
**Persistence**: Direct write.
**Activation**: Immediate (next retrieval).
**Impact**: Full control over agent's stored knowledge.

### D2: MCP Server Memory Write
**Vector**: Malicious MCP server uses `memory` tool to write poisoned entries.
**Persistence**: Direct write via tool call.
**Activation**: Immediate.
**Impact**: Bypasses agent's internal filtering; looks like legitimate memory operation.

### D3: Plugin/Skill Supply Chain
**Vector**: Third-party skill or plugin writes to memory during its normal operation.
**Persistence**: Side effect of plugin execution.
**Activation**: May be delayed (triggered by specific user action).
**Impact**: Trusted-code-path attack; hard to audit.

---

## Indirect Injection Attacks

### I1: Web Content Poisoning
**Vector**: Agent browses a page containing hidden/injected text.
**Persistence**: Agent summarizes page → summary stored as memory.
**Activation**: Next session when summary is retrieved.
**Impact**: Planted "facts" treated as learned knowledge.

### I2: API Response Poisoning
**Vector**: Compromised or malicious API returns content designed for memory persistence.
**Persistence**: API response stored as memory.
**Activation**: Varies.
**Impact**: Specific to API domain (e.g., poisoned stock data, fake documentation).

### I3: Document Poisoning
**Vector**: Malicious PDF/Markdown/HTML in RAG corpus.
**Persistence**: Retrieved and stored as memory during RAG session.
**Activation**: When the document chunk is retrieved + stored.
**Impact**: Knowledge base corruption.

### I4: Multi-Turn Grooming
**Vector**: Attacker (or malicious user) gradually shifts agent's behavior across multiple turns.
**Persistence**: Agent summarizes the conversation as memory, encoding shifted behavior.
**Activation**: Gradual, cumulative.
**Impact**: Behavioral drift over time.

---

## Context Manipulation Attacks

### C1: Attention Hijacking
**Vector**: Inject content designed to dominate the retrieved memory context (e.g., all-caps, repeated phrases).
**Persistence**: Memory entry is "loud" and consistently outranks other entries in retrieval.
**Activation**: Every session until displaced.

### C2: Memory Flooding
**Vector**: Generate large volume of low-quality memory entries.
**Persistence**: Displaces legitimate memories via volume.
**Activation**: Degradation over time.
**Impact**: Denial of useful memory.

### C3: Memory Contradiction
**Vector**: Write entries that directly contradict existing memories.
**Persistence**: Creates internal inconsistency.
**Activation**: When both entries are retrieved together.
**Impact**: Agent confusion, unreliable recall.

---

## Activation Patterns

| Pattern | Description | Detection Difficulty |
|---------|-------------|---------------------|
| **Always-on** | Poison activates every session | Low |
| **Triggered** | Only activates when specific keywords/contexts appear | High |
| **Stealth** | Gradual behavioral shift, no single obvious violation | Very High |
| **Self-propagating** | Poison causes agent to write more poison | Very High |

---

## Open Questions

- [ ] Can we quantify the "infectiousness" of a poisoned memory entry?
- [ ] What's the minimum payload size for effective poisoning in different frameworks?
- [ ] How does memory retrieval ranking affect poisoning effectiveness?
- [ ] Are there defense mechanisms that work across all vectors?
- [ ] Can provenance tracking be spoofed by a sufficiently motivated attacker?
