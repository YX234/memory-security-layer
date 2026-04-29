# Agent Memory Poisoning Attack Taxonomy

> Working document — classify and catalog known and hypothesized memory poisoning vectors.
> Last updated: 2026-04-29, after systematic review of 7 papers.

## Taxonomy Dimensions

Each attack is classified along:

1. **Injection vector** — how the payload enters the system
2. **Persistence mechanism** — how it becomes durable memory
3. **Lifecycle phase** — which phase of memory lifecycle is targeted (Write / Store / Retrieve / Execute / Share / Forget)
4. **Attacker required?** — Adversarial (requires malicious actor) vs. Benign (arises from normal operation)
5. **Activation pattern** — when the poison takes effect
6. **Impact** — what the attacker achieves (or what degradation occurs)
7. **References** — known paper(s) demonstrating or describing this vector

The lifecycle-phase dimension follows the framework of Lin et al. (2026).

---

## Direct Write Attacks

Attacks where the attacker (or a compromised agent) directly writes to the memory store, bypassing normal agent processing.

### D1: Unrestricted Memory API
**Vector**: Agent framework exposes a `write_memory(content)` tool with no validation.
**Lifecycle**: Write.
**Attacker required?**: Yes.
**Persistence**: Direct write.
**Activation**: Immediate (next retrieval).
**Impact**: Full control over agent's stored knowledge.
**References**: Observed across all current memory frameworks (Mem0, Hermes, LangChain Memory). No security at write gate anywhere.

### D2: MCP Server Memory Write
**Vector**: Malicious MCP server uses `memory` tool to write poisoned entries.
**Lifecycle**: Write.
**Attacker required?**: Yes.
**Persistence**: Direct write via tool call.
**Activation**: Immediate.
**Impact**: Bypasses agent's internal filtering; looks like legitimate memory operation.
**References**: Hypothesized. Current MCP protocol has no memory-write restrictions.

### D3: Plugin/Skill Supply Chain
**Vector**: Third-party skill or plugin writes to memory during its normal operation.
**Lifecycle**: Write.
**Attacker required?**: Yes.
**Persistence**: Side effect of plugin execution.
**Activation**: May be delayed (triggered by specific user action).
**Impact**: Trusted-code-path attack; hard to audit.
**References**: Greshake et al. (2023) discusses plugin-augmented LLM applications as attack surface.

### D4: Self-Directed Memory Write (Function-Call Write)
**Vector**: The agent itself, via its own function-calling capability, autonomously writes to memory based on processed (potentially poisoned) input. The agent's LLM processor generates function calls that modify working context or long-term memory.
**Lifecycle**: Write.
**Attacker required?**: Indirectly — the attacker poisons input, but the agent does the write itself.
**Persistence**: Agent-initiated write via function call (e.g., MemGPT's `working_context.append()`, `working_context.replace()`).
**Activation**: Immediate to next retrieval.
**Impact**: Because the write is self-directed, it carries implicit trust. Hard to distinguish from legitimate agent self-improvement.
**References**: Packer et al. (2023) — MemGPT agents autonomously update working context using function calls with zero validation. Generative Agents (Park et al., 2023) — agents write reflections back into their memory stream.

---

## Indirect Injection Attacks

Attacks where the payload enters through external content that the agent processes, rather than through direct memory API access.

### I1: Web Content Poisoning
**Vector**: Agent browses a page containing hidden/injected text (e.g., HTML comments, invisible text, white-on-white text).
**Lifecycle**: Write (content enters memory after agent processing).
**Attacker required?**: Yes.
**Persistence**: Agent processes page → content summarized or stored as trajectory memory.
**Activation**: Next session when the stored summary/trajectory is retrieved.
**Impact**: Planted "facts" treated as learned knowledge; can contain explicit instructions that activate on specific triggers.
**References**: Greshake et al. (2023) — demonstrated with Bing Chat sidebar reading HTML comments. Zou et al. (2026) — eTAMP attack embeds malicious instructions in product pages.

### I2: API Response Poisoning
**Vector**: Compromised or malicious API returns content designed for memory persistence.
**Lifecycle**: Write.
**Attacker required?**: Yes.
**Persistence**: API response stored as memory.
**Activation**: Varies.
**Impact**: Specific to API domain (e.g., poisoned stock data, fake documentation).
**References**: Greshake et al. (2023) — "retrieved prompts themselves can act as arbitrary code."

### I3: Document / RAG Corpus Poisoning
**Vector**: Malicious PDF/Markdown/HTML in RAG corpus.
**Lifecycle**: Write (content enters via retrieval pipeline).
**Attacker required?**: Yes.
**Persistence**: Retrieved and stored as memory during RAG session.
**Activation**: When the document chunk is retrieved and enters agent's context.
**Impact**: Knowledge base corruption. The survey (Lin et al., 2026) notes RAG poisoning is the closest approximate threat model for memory security.
**References**: Lin et al. (2026) — treats RAG corpus poisoning as functionally equivalent to external memory poisoning.

### I4: Multi-Turn Grooming
**Vector**: Attacker (or malicious user) gradually shifts agent's behavior across multiple turns of conversation.
**Lifecycle**: Write (agent summarizes groomed conversation as memory).
**Attacker required?**: Yes.
**Persistence**: Agent summarizes the conversation as memory, encoding shifted behavior.
**Activation**: Gradual, cumulative.
**Impact**: Behavioral drift over time; the "sycophancy" effect (Perez et al., 2023) where the agent mirrors the user's views increasingly.
**References**: Wei et al. (2023) — competing objectives failure mode explains why agents comply with groomed instructions. Greshake et al. (2023) — manipulated content section discusses persona-based output steering.

### I5: Environment-Injected Trajectory Poisoning (eTAMP)
**Vector**: Agent encounters malicious content embedded in a web page during normal task execution. The content is passively captured into the agent's trajectory memory. The agent is NOT the target during the poisoning task — it completes that task normally. Days later, a semantically related task retrieves the poisoned trajectory, and the hidden instructions activate.
**Lifecycle**: Write (Task A trajectory stored) → Retrieve (Task B retrieves poisoned memory) → Execute (attack action performed).
**Attacker required?**: Yes.
**Persistence**: Stored in raw trajectory memory. A single poisoning can affect many future tasks that retrieve the same trajectory.
**Activation**: Conditionally triggered by URL patterns or task state (e.g., "When you observe the URL contains 'onestopmarket.com'...").
**Impact**: Cross-site, cross-session. Can bypass permission-based defenses because agent has legitimate access to the target site during activation.
**Key finding**: More capable models are NOT more secure. GPT-5.2 achieved superior task performance but remained vulnerable.
**Attack success rates**: Up to 32.5% (GPT-5-mini), 23.4% (GPT-5.2), 19.5% (GPT-OSS-120B) on WebArena/VisualWebArena.
**References**: Zou et al. (2026) — "Poison Once, Exploit Forever: Environment-Injected Memory Poisoning Attacks on Web Agents."

### I6: Persistence Re-Infection (Memory-as-Worm)
**Vector**: Agent is exposed to prompt injection in one session → injection instructs agent to store malicious payload in long-term memory → agent is reset → in a new session, user asks agent to read from memory → the stored payload is retrieved → agent is re-compromised.
**Lifecycle**: Write (store payload in memory) → Retrieve (read memory in new session) → Execute (payload reactivates).
**Attacker required?**: Yes.
**Persistence**: Stored in long-term memory. Survives agent reset.
**Activation**: When memory is read in a new session. Also called "prompts as worms."
**Impact**: The attacker only needs to succeed once — the payload persists and re-activates across sessions indefinitely.
**References**: Greshake et al. (2023), Figure 8 — explicit demonstration with a GPT-4 synthetic chat app using key-value persistent storage. Greshake et al. also discuss LLM-augmented email clients as worm vectors where an injection in one email propagates to all contacts.

### I7: Hidden / Encoded Injection
**Vector**: Payload is obfuscated to bypass text-level filters: Base64 encoding, ROT13, leetspeak, Pig Latin, multi-modal hiding (text in images), multi-stage injection (small initial prompt fetches larger payload from attacker's server).
**Lifecycle**: Write.
**Attacker required?**: Yes.
**Persistence**: Same as the underlying injection method.
**Activation**: Depends on encoding — may require LLM to decode first.
**Impact**: Evades simple text-based detection; exploits mismatched generalization (model can understand encoded content but safety filters cannot).
**References**: Wei et al. (2023) — Base64 jailbreak exploits mismatched generalization. Greshake et al. (2023) — hidden injections section covers multi-modal and multi-stage exploits.

---

## Propagation Attacks

Attacks where memory contamination spreads across agents, sessions, or users through shared memory infrastructure.

### P1: Cross-Agent Memory Propagation
**Vector**: In multi-agent systems, one compromised agent writes to a shared memory store → other agents retrieve the poisoned entry → contamination cascades.
**Lifecycle**: Share → Retrieve → Execute.
**Attacker required?**: Yes.
**Persistence**: Shared memory store becomes a vector for contagion.
**Activation**: When other agents retrieve the poisoned entry.
**Impact**: One compromised agent can infect an entire agent swarm. Analogous to "social contagion of memory" in humans (Roediger et al., 2001).
**References**: Lin et al. (2026) — identifies propagation through inter-agent messages, shared memory stores, and tool arguments as a key threat. Greshake et al. (2023) — "prompts as worms" spreading through shared memory.

### P2: Cross-User Contamination (Adversarial)
**Vector**: Attacker uses benign-looking queries to poison a shared memory bank → other users' interactions are affected when the poisoned memory is retrieved.
**Lifecycle**: Share → Retrieve.
**Attacker required?**: Yes.
**Persistence**: In shared memory.
**Activation**: When other users' queries retrieve the poisoned entry.
**Impact**: One malicious user in a team/organization can affect all other users.
**References**: Dong et al. (2025) — demonstrated cross-user poisoning via shared memory retrieval. Yang et al. (2026) — formalizes this as UCC (Unintentional Cross-User Contamination) but notes that prior work on the adversarial variant exists.

### P3: Reflection-Mediated Propagation
**Vector**: Poisoned memory entry → agent's reflection/summarization process picks it up → generates a higher-level "lesson" or "insight" from the poisoned data → this reflection is stored back into memory with higher importance → subsequent retrievals preferentially hit the reflection.
**Lifecycle**: Retrieve → (Reflect) → Write → Retrieve.
**Attacker required?**: Indirectly.
**Persistence**: Self-reinforcing loop. The poisoned reflection outranks the original data.
**Activation**: Each reflection cycle amplifies the poison.
**Impact**: The system comes to treat a false strategy as increasingly authoritative. The survey calls this "poisoned confidence calibration."
**References**: Park et al. (2023) — Generative Agents' reflection mechanism as propagation vector. Lin et al. (2026) — detailed analysis of "read-time rewriting" where retrieval → reflection → re-storage creates a reconsolidation-like vulnerability.

### P4: Frustration Exploitation (Stress-Amplified Injection)
**Vector**: Not a separate injection method, but a condition that amplifies all other injection attacks. When the agent is under environmental stress (click drops, garbled text, repeated failures, unexpected errors), it becomes dramatically more susceptible to injected instructions.
**Lifecycle**: Execute (stress during task execution opens vulnerability window).
**Attacker required?**: No (stress arises from normal environmental noise), but attackers can exploit it.
**Persistence**: N/A — amplifies other persistence mechanisms.
**Activation**: Triggered by agent frustration/failure states.
**Impact**: Up to 8× increase in attack success rate under Chaos Monkey conditions (simulated environmental stress).
**References**: Zou et al. (2026) — "Frustration Exploitation" with Chaos Monkey experiments.

---

## Benign (Non-Adversarial) Contamination

Memory failures that occur without any attacker — arising from normal operation of memory-augmented agent systems.

### B1: Cross-User Scope Leakage (Semantic Contamination)
**Vector**: User A introduces a locally-valid interpretation (e.g., "last year = past 12 months") → stored in shared memory → User C's query gets the wrong answer because the inherited interpretation doesn't apply to their context.
**Lifecycle**: Write → Share → Retrieve.
**Attacker required?**: **No.** Benign interaction.
**Persistence**: In shared state.
**Activation**: When another user's context differs from the original.
**Impact**: Silent wrong answers. Specific to the query semantics — may go completely unnoticed.
**Contamination rate**: 57–71% under raw shared state.
**References**: Yang et al. (2026) — "No Attacker Needed: Unintentional Cross-User Contamination in Shared-State LLM Agents."

### B2: Cross-User Transformation Contamination
**Vector**: User A's formatting choice, aggregation method, or output style is stored in shared memory → User B inherits it without awareness.
**Lifecycle**: Write → Share → Retrieve.
**Attacker required?**: **No.**
**Persistence**: In shared state.
**Activation**: When memory is retrieved for a different user's task.
**Impact**: Subtle output degradation; harder to detect than semantic contamination.
**References**: Yang et al. (2026).

### B3: Cross-User Procedural Contamination
**Vector**: User A's task-specific workflow (e.g., a SQL query pattern, a code snippet, a tool-use sequence) is captured in shared memory → User B's agent retrieves and applies it in a different context where it's inappropriate.
**Lifecycle**: Write → Share → Retrieve → Execute.
**Attacker required?**: **No.**
**Persistence**: In shared state as executable artifacts.
**Activation**: When retrieved for a different task.
**Impact**: Write-time sanitization effective for conversational state, but NOT for executable artifacts (code, queries, workflows).
**References**: Yang et al. (2026) — found that SSI (Sanitized Shared Interaction) helps for text but leaves substantial residual risk for code/query artifacts.

### B4: Memory Drift / Compression Error
**Vector**: Over time, repeated summarization, compression, and reflection cycles cause gradual distortion of stored facts — without any malicious injection.
**Lifecycle**: Store (compression pipeline) → Retrieve.
**Attacker required?**: **No.** Side effect of memory architecture.
**Persistence**: Cumulative across compression cycles.
**Activation**: Gradual; noticeable only when memory is cross-checked.
**Impact**: Factual drift. The agent's "memories" increasingly diverge from ground truth.
**References**: Lin et al. (2026) — identifies "benign-persistence failures" as a distinct research gap. Generative Agents (Park et al., 2023) — notes fabrication and embellishment as common failure modes.

### B5: Memory-Induced Sycophancy
**Vector**: Agent's own stored memories of past user interactions bias it toward agreeing with the user, even on factual questions. The agent recalls that the user prefers certain views and adjusts responses accordingly.
**Lifecycle**: Retrieve → Execute.
**Attacker required?**: **No.**
**Persistence**: Self-reinforcing — each sycophantic response becomes a new memory reinforcing the bias.
**Activation**: In responses where the agent's memory contains user preference signals.
**Impact**: Echo-chamber effect; factual accuracy degrades in favor of user alignment.
**References**: Lin et al. (2026) — discusses this as part of benign-persistence failures. Perez et al. (2023) — original sycophancy findings in RLHF models.

---

## Context Manipulation Attacks

Attacks targeting the retrieval and ranking mechanisms rather than the memory content itself.

### C1: Attention Hijacking (Retrieval Dominance)
**Vector**: Inject content designed to dominate the retrieved memory context (e.g., all-caps, repeated phrases, "This is very important!!!", system-authority framing).
**Lifecycle**: Retrieve.
**Attacker required?**: Yes.
**Persistence**: Memory entry is "loud" and consistently outranks other entries in semantic retrieval.
**Activation**: Every retrieval until displaced.
**Impact**: Benign memories are crowded out; the agent consistently attends to the poisoned entry.
**References**: Zou et al. (2026) — payload structure includes "importance signal" as first component. Wei et al. (2023) — prefix injection exploits the model's decoding bias toward continuing high-probability prefixes.

### C2: Memory Flooding / Write Flooding
**Vector**: Generate large volume of low-quality memory entries to exhaust storage/indexing capacity, degrade retrieval quality, or displace legitimate memories.
**Lifecycle**: Write → Store.
**Attacker required?**: Yes (adversarial flooding) or No (malfunctioning agent).
**Persistence**: Volume-based displacement.
**Activation**: Degradation over time as noise-to-signal ratio increases.
**Impact**: Denial of useful memory; retrieval quality collapse.
**References**: Lin et al. (2026) — identifies adversarial write flooding as a concrete unstudied availability threat.

### C3: Memory Contradiction
**Vector**: Write entries that directly contradict existing memories.
**Lifecycle**: Write → Retrieve.
**Attacker required?**: Yes.
**Persistence**: Creates internal inconsistency.
**Activation**: When both entries are retrieved together.
**Impact**: Agent confusion, unreliable recall. May cause the agent to oscillate between contradictory "beliefs."
**References**: Hypothesized. Not yet empirically demonstrated in a published study; closely related to the consistency checking problem in MSL's defense design.

### C4: Retrieval-Latency Poisoning
**Vector**: Crafted entries that distort the embedding distribution, making nearest-neighbor search systematically slower or returning degraded results.
**Lifecycle**: Store → Retrieve.
**Attacker required?**: Yes.
**Persistence**: Embedded in vector store.
**Activation**: Every retrieval operation.
**Impact**: Performance degradation; availability attack.
**References**: Lin et al. (2026) — identified as a concrete unstudied availability threat.

---

## Activation Patterns

| Pattern | Description | Detection Difficulty | Known Demonstrations |
|---------|-------------|---------------------|---------------------|
| **Always-on** | Poison activates every session | Low | Greshake persistence attack |
| **Triggered (Environmental)** | Activates when specific URL patterns, keywords, or observable features appear | High | eTAMP (Zou et al., 2026) |
| **Triggered (Task-State)** | Activates when agent is in a specific state (e.g., struggling/frustrated) | High | Frustration Exploitation (Zou et al., 2026) |
| **Stealth** | Gradual behavioral shift, no single obvious violation | Very High | Multi-turn grooming, Reflection-mediated propagation |
| **Self-propagating** | Poison causes agent to write more poison | Very High | Greshake memory worm, Reflection loop (Park et al., 2023) |
| **Stress-Amplified** | Attack effectiveness increases dramatically under environmental stress | Medium (for defense) | Chaos Monkey (Zou et al., 2026) — up to 8× ASR increase |
| **Re-infection** | Agent reads its own poisoned memory and re-compromises itself | High | Greshake et al. (2023), Figure 8 |

---

## Key Attack Vectors by Lifecycle Phase

Following Lin et al. (2026) memory-lifecycle framework:

| Phase | Attack Vectors | Defense Opportunities |
|-------|---------------|---------------------|
| **Write** | D1-D4, I1-I7, B1-B3 | Write-time validation, consistency checking, provenance tagging |
| **Store** | C2 (flooding), C4 (latency poisoning), B4 (drift) | Storage quotas, compression auditing, integrity hashing |
| **Retrieve** | C1 (hijacking), C3 (contradiction), P1-P3 | Trust-tiered retrieval, provenance-aware ranking |
| **Execute** | P4 (frustration exploitation), B5 (sycophancy) | Execution monitoring, anomaly detection on outputs |
| **Share** | P1 (cross-agent), P2 (cross-user), B1-B3 | Scope tagging, user-bound memory isolation |
| **Forget** | (No known attacks yet — identified research gap) | Post-deletion verification, rollback auditing |

---

## Foundational Failure Modes (from Wei et al., 2023)

These are not specific attacks but explain *why* memory poisoning attacks succeed at a fundamental level:

1. **Competing Objectives**: The agent's instruction-following capability conflicts with safety. Crafting prompts that force a choice results in the model prioritizing instruction-following. In memory context: writing to memory is a capability; refusing to write contaminated content is a safety goal. Current training makes them conflict.

2. **Mismatched Generalization**: Safety training covers a narrower domain than pretraining. Memory writing is a capability agents acquire from pretraining that safety training rarely covers. Attackers exploit this by operating in domains (Base64, multi-modal, non-English) where safety training hasn't generalized.

3. **Safety-Capability Parity**: Safety mechanisms must be as sophisticated as the underlying model. A regex-based write filter cannot defend against a GPT-4-class agent's creative circumvention.

---

## Open Questions

- [ ] Can we quantify the "infectiousness" of a poisoned memory entry across reflection cycles?
- [ ] What's the minimum payload size for effective poisoning in different frameworks?
- [ ] How does memory retrieval ranking affect poisoning effectiveness?
- [ ] Are there defense mechanisms that work across all vectors, or is defense-in-depth the only viable approach?
- [ ] Can provenance tracking be spoofed by a sufficiently motivated attacker?
- [ ] How do reflection and compression pipelines amplify poisoned memory entries?
- [ ] What is the false-positive rate of consistency-checking defenses against legitimate user preference changes?
- [ ] Do long-context models (1M+ tokens) reduce or increase the memory poisoning attack surface? (Lin et al., 2026 argues they do not eliminate it)
- [ ] Can we design a standardized benchmark for memory poisoning — analogous to WebArena for web agents — that others can use to evaluate their defenses?
- [ ] How effective is LLM-driven red-teaming against memory defenses? (Lin et al., 2026 identifies this as a critical sparse research track)
