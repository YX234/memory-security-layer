# Memory Security Layer (MSL)

> A security layer for agent and model memory systems — prevent memory poisoning, ensure integrity, and establish trust.

## Why

Agent memory is the new attack surface. Modern AI agents (LangChain, CrewAI, Mem0, etc.) store persistent memory as plain text — no integrity checks, no provenance tracking, no trust tiering. A single malicious webpage visited by an agent can contaminate its memory, silently influencing all future sessions.

Memory poisoning is worse than prompt injection because:
- It's **persistent** — planted once, activated across every subsequent session
- It's **invisible** — victims don't know their agent has been "conditioned"
- It's **ecosystem-wide** — every agent framework with memory is vulnerable

## Project Status

🚧 **Phase 0: Research & Planning** — threat modeling, attack taxonomy, PoC demos.

### Roadmap

| Phase | Focus | Status |
|-------|-------|--------|
| 0 | Threat modeling & attack taxonomy | 🔄 In progress |
| 1 | Standardized poisoning benchmark | ⬜ Planned |
| 2 | Core defense engine (MSL) | ⬜ Planned |
| 3 | SDK & framework integrations | ⬜ Planned |

## Three-Layer Defense

1. **Write-time Integrity** — semantic consistency checks before memory is committed
2. **Provenance & Attribution** — every memory entry carries origin metadata and an immutable chain
3. **Trust Tiering** — memories are classified by trust level; low-trust entries expire unless confirmed

## Structure

```
memory-security-layer/
├── docs/           # Research, taxonomy, design docs
├── src/msl/        # Core defense engine (Phase 2+)
├── benchmarks/     # Poisoning benchmark suite (Phase 1)
├── demo/           # PoC attack demonstrations
├── tests/          # Test suite
└── README.md
```

## License

MIT
