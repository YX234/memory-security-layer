# Research Notes

> Running log of papers, talks, repos, and observations relevant to agent memory security.

---

## Papers Reviewed

### Memory Systems
- [x] **MemGPT: Towards LLMs as Operating Systems** (Packer et al., 2023) — arXiv:2310.08560
  - OS-inspired memory hierarchy: main context (working + FIFO) + recall storage + archival storage
  - Agents autonomously write to working context via function calls with ZERO validation
  - No provenance, no write-gate, no trust tiering — representative of current state

- [x] **Generative Agents: Interactive Simulacra of Human Behavior** (Park et al., 2023) — arXiv:2304.03442
  - Three-component architecture: Memory Stream + Reflection + Planning
  - Reflection mechanism is a key propagation vector for poisoned memories
  - Memory retrieval uses recency × relevance × importance scoring

- [x] **Mem0** (Taranjeet et al.) — docs.mem0.ai
  - Commercial memory-as-a-service: CRUD API (add/search/update/delete)
  - No security features: no provenance, no validation, no tiering
  - Represents current commercial state of memory systems

### Prompt Injection & Security
- [x] **"Not what you've signed up for": Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection** (Greshake et al., 2023) — arXiv:2302.12173
  - First systematic taxonomy of indirect prompt injection
  - **Demonstrated persistence attack** (Figure 8): agent stores poisoned prompt in memory → reset → re-infects in new session
  - Prompts as worms: spreading through shared memory and email
  - Key attack surface: LLM-integrated apps blur line between data and instructions

- [x] **"Jailbroken: How Does LLM Safety Training Fail?"** (Wei et al., 2023) — arXiv:2307.02483
  - Two failure modes: Competing Objectives + Mismatched Generalization
  - Competing objectives: instruction-following vs. safety conflict
  - Mismatched generalization: safety training doesn't cover all input domains (Base64, leetspeak, etc.)
  - Argues for safety-capability parity: safety mechanisms must match model sophistication

### Memory-Specific Attacks & Security (NEW — discovered during review)
- [x] **A Survey on the Security of Long-Term Memory in LLM Agents: Toward Mnemonic Sovereignty** (Lin et al., 2026) — arXiv:2604.16548, MemTensor
  - **Most directly relevant paper.** Submitted April 17, 2026.
  - Six-phase lifecycle framework: Write, Store, Retrieve, Execute, Share, Forget/Rollback
  - Four security objectives: Integrity, Confidentiality, Availability, Governance
  - Key findings: (1) research concentrates on Write/Retrieve integrity; Store/Forget nearly blank, (2) no architecture covers all nine governance primitives, (3) LLM-as-tool for memory security is a critical sparse track
  - Coins "mnemonic sovereignty" — verifiable governance over memory write/read/update/forget

- [x] **Poison Once, Exploit Forever: Environment-Injected Memory Poisoning Attacks on Web Agents** (Zou et al., 2026) — arXiv:2604.02623, Penn State / AWS
  - eTAMP: cross-session, cross-site poisoning through environmental observation alone — NO direct memory access needed
  - ASR up to 32.5% (GPT-5-mini), 23.4% (GPT-5.2)
  - **Frustration Exploitation**: stressed agents up to 8× more susceptible
  - More capable models ≠ more secure

- [x] **No Attacker Needed: Unintentional Cross-User Contamination in Shared-State LLM Agents** (Yang et al., 2026) — arXiv:2604.01350, USC / Northwestern / Adobe
  - Benign interactions cause 57–71% contamination in shared memory systems
  - Three types: semantic, transformation, procedural contamination
  - Write-time sanitization insufficient for executable artifacts

- [x] **Cognitive Overload Attack: Prompt Injection for Long Context** (Upadhayay et al., 2024) — arXiv:2410.11272
  - Downloaded, not yet reviewed in depth. Relevant to memory flooding / retrieval degradation.

---

## Papers to Find / Review

### Prompt Injection Taxonomy
- [ ] "Ignore Previous Instructions" — community-developed technique, not a formal paper. Referenced in Greshake, Zou, and many others as a core payload component. Key sources: Simon Willison's blog, early ChatGPT jailbreak community. Sufficiently covered by Greshake's taxonomy.

### Multi-Agent Trust
- [ ] Search for: multi-agent trust propagation, agent-to-agent memory contagion
- [ ] Look into: CrewAI / AutoGen memory sharing patterns

### Defense Papers
- [ ] A-MemGuard (Wei et al., 2025) — cited by Lin et al. survey as empirical evidence for self-reinforcing error cycles
- [ ] SSI (Sanitized Shared Interaction) — evaluated in Yang et al. (2026)
- [ ] Search for: memory governance frameworks, memory access control for LLM agents

---

## Related Projects

| Project | Relevance | Notes |
|---------|-----------|-------|
| guardrails.ai | General LLM output guarding | Integration point for memory-specific guards |
| Nemo Guardrails | Input/output guardrails | Could complement MSL |
| LangChain Memory | Major integration target | Track their memory API evolution |
| CrewAI | Multi-agent memory | Cross-agent poisoning threat |
| Mem0 | Memory-as-a-service | No security features — representative gap |
| Letta (formerly MemGPT) | Open-source MemGPT implementation | Direct integration target |

---

## Observations

### 2026-04-29 (Paper Review Session)
- **Memory poisoning is a real, demonstrated attack vector** — not hypothetical. Greshake (2023) showed persistence re-infection; Zou (2026) showed environment-injected cross-site poisoning.
- **The academic community has just started organizing around this problem.** Lin et al. (2026) survey is the first systematic treatment, submitted only 12 days ago. This is excellent timing for our project.
- **No existing memory architecture has security built in.** The survey's Table 12 confirms write-gate validation and post-deletion verification are universal blind spots.
- **The "benign" contamination problem may be more common than adversarial attacks.** Yang et al.'s 57-71% cross-user contamination rate under normal operation suggests that memory security is needed even without attackers.
- **LLM-as-tool for memory defense** is identified as a critical gap by the survey. This aligns directly with MSL's proposed consistency-checking approach using LLM inference.
- **Frustration exploitation** is a novel attack dimension we hadn't considered. Agents under stress become dramatically more susceptible — this means memory defense must be evaluated under realistic (noisy) conditions, not just clean lab settings.
- Most dangerous attacks are likely **stealth behavioral shifts** through reflection-mediated propagation (Park et al.) rather than obvious fact contradictions.
- Attackers don't need to defeat all three layers — they need to defeat whichever layer is weakest. Defense in depth matters only if each layer is independently non-trivial.
- **The survey confirms our project positioning is unique**: we're targeting governance (write-gate, provenance, tiering) — exactly the area the survey identifies as most under-studied.
