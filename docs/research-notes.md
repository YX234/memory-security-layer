# Research Notes

> Running log of papers, talks, repos, and observations relevant to agent memory security.

---

## Papers to Review

### Memory Systems
- [ ] MemGPT (Packer et al., 2023) — OS-inspired memory management for LLMs
- [ ] Generative Agents (Park et al., 2023) — memory stream architecture
- [ ] Mem0 (Taranjeet et al.) — memory layer for AI apps

### Prompt Injection & Security
- [ ] "Not what you've signed up for" — indirect prompt injection (Greshake et al., 2023)
- [ ] "Ignore Previous Instructions" — prompt injection taxonomy
- [ ] "Jailbroken: How Does LLM Safety Training Fail?" (Wei et al., 2024)

### Memory-Specific Attacks
- [ ] (Search needed) Any existing work on persistent memory poisoning?
- [ ] (Search needed) Multi-agent trust and propagation?

### Provenance & Integrity
- [ ] Content-addressable storage / Merkle DAG approaches (IPFS model)
- [ ] W3C PROV data model for provenance tracking

---

## Related Projects

| Project | Relevance | Notes |
|---------|-----------|-------|
| guardrails.ai | General LLM output guarding | Different focus, but integration point |
| Nemo Guardrails | Input/output guardrails | Could complement MSL |
| LangChain Memory | Major integration target | Track their memory API changes |
| CrewAI | Multi-agent memory | Interesting for cross-agent poisoning |

---

## Observations

### 2026-04-29
- Hermes Agent memory system uses flat key-value append; writes are completely unrestricted. This is representative of the current state across frameworks.
- The most dangerous attacks are probably **stealth behavioral shifts** (gradually making an agent more amenable to certain suggestions) rather than obvious fact contradictions.
- Attackers don't need to defeat all three layers — they need to defeat whichever layer is weakest. Defense in depth matters only if each layer is independently non-trivial.
