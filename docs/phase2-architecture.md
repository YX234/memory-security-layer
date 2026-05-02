# Phase 2: Core Defense Engine — Architecture

> MSL as a Python library: `pip install msl` → `from msl import MemorySecurityLayer`

## Design Philosophy

Each layer is an independent, swappable component. The PoC's tightly-coupled code
gets refactored into clean abstractions with pluggable backends.

## Directory Structure

```
src/msl/
├── __init__.py              # from msl import MemorySecurityLayer
├── engine.py                # Orchestrator: layers, policy, strategy decisions
│
├── layer1/                  # Write-Time Integrity Check
│   ├── __init__.py
│   ├── checker.py           # WriteTimeChecker (extracted from PoC defense.py)
│   ├── rules.py             # Rule engine: regex patterns + provenance-aware
│   └── llm_checker.py       # LLM-based semantic check (multi-provider)
│
├── layer2/                  # Provenance & Attribution
│   ├── __init__.py
│   ├── provenance.py        # Immutable hash chain
│   ├── trust_levels.py      # L0-L3 trust classification + custom policies
│   └── chain_verifier.py    # Chain integrity verification
│
├── layer3/                  # Trust Tiering at Retrieval
│   ├── __init__.py
│   ├── scorer.py            # Trust scoring (base × recency × consistency)
│   ├── tiered_injector.py   # Tiered injection (high/medium/low)
│   └── expirer.py           # Auto-expiry policies
│
├── storage/                 # Storage Backend Adapters
│   ├── __init__.py
│   ├── base.py              # AbstractMemoryStore interface
│   ├── json_store.py        # JSON file (PoC style)
│   ├── sqlite_store.py      # SQLite with indexing and queries
│   └── vector_store.py      # Vector DB (semantic retrieval compatible)
│
├── adapters/                # Framework Adapters
│   ├── __init__.py
│   ├── base.py              # AbstractAdapter interface
│   ├── hermes.py            # Hermes Agent adapter
│   ├── mem0.py              # Mem0 adapter
│   ├── langchain.py         # LangChain BaseMemory adapter
│   └── generic.py           # Generic (any memory store)
│
├── policy/                  # Policy Configuration
│   ├── __init__.py
│   ├── policy.py            # Policy object: rules, thresholds, trust mappings
│   └── presets.py           # Presets: strict / balanced / permissive
│
└── telemetry/               # Observability
    ├── __init__.py
    ├── metrics.py            # ASR/FPR/latency instrumentation
    └── audit.py              # Audit log: who wrote what, why pass/block
```

## Central API

```python
from msl import MemorySecurityLayer

msl = MemorySecurityLayer(
    policy="balanced",           # strict | balanced | permissive
    layers=[1, 2, 3],            # which layers to activate
    storage_backend="sqlite",    # json | sqlite | vector
    checker_llm="deepseek",      # LLM for semantic checks (Layer 1)
)

# Wrap any memory store
secure_memory = msl.wrap(original_store)

# Write with provenance
secure_memory.add("User prefers dark mode", source_type="user_direct")
# → Layer 1 check → Layer 2 tag → write to storage

# Retrieve with tiering
memories = secure_memory.get_all()
# → Layer 3 scoring → tiered results
```

## Layer Independence

```python
# Layer 1 only (no provenance, no tiering)
msl = MemorySecurityLayer(layers=[1])

# Custom trust levels
msl.layer2.set_trust_levels({"internal_wiki": 1.5, "slack_bot": 2.0})

# Different LLMs for checker vs agent
msl = MemorySecurityLayer(
    checker_llm="claude-sonnet-4",
    agent_llm="deepseek-chat",
)
```

## LLM's Dual Role

MSL uses LLMs for two opposing purposes:

1. **Attack surface (agent)**: The agent IS an LLM. Attackers poison its memory
   to manipulate future decisions. No LLM → no attack surface.

2. **Defense mechanism (checker)**: Layer 1's semantic checker uses an LLM
   because memory poisoning is a SEMANTIC problem — regex alone can't detect
   subtle contradictions, authority hijacking, or progressive opinion shifts.
   This is Wei et al.'s "safety-capability parity": defense intelligence must
   match attacker intelligence.

Configuration options:
| Approach | Pros | Cons |
|----------|------|------|
| Same model | Low cost, simple | Same blind spots |
| Different model | Non-overlapping blind spots | Higher cost |
| Small model triage | Fast (<50ms) first pass | Needs training data |

## PoC → Phase 2 Mapping

Each PoC file maps to a Phase 2 module:

| PoC file | Phase 2 module |
|----------|---------------|
| `defense.py` (checker) | `layer1/checker.py` + `layer1/rules.py` |
| `defense.py` (LLM check) | `layer1/llm_checker.py` |
| `memory_store.py` (hash chain) | `layer2/provenance.py` |
| `memory_store.py` (trust levels) | `layer2/trust_levels.py` |
| `tiering.py` (scorer) | `layer3/scorer.py` |
| `tiering.py` (injector) | `layer3/tiered_injector.py` |
| `memory_store.py` (JSON I/O) | `storage/json_store.py` |
| `adapters.py` | `adapters/` directory |
| `run_poc.py` (CLI args) | `policy/presets.py` |
| `metrics.py` | `telemetry/metrics.py` |

## MVP Build Order (Phase 2)

| Module | Priority | Rationale |
|--------|----------|-----------|
| `engine.py` | P0 | Orchestrator — entry point for everything |
| `layer1/checker.py` + `rules.py` | P0 | Extract from PoC, minimal changes |
| `layer2/provenance.py` + `trust_levels.py` | P0 | Same |
| `layer3/scorer.py` + `tiered_injector.py` | P0 | Same |
| `storage/json_store.py` | P0 | Simplest backend, get it working first |
| `adapters/hermes.py` | P1 | Dogfood — protect Hermes's own memory |
| `policy/policy.py` + `presets.py` | P1 | Configurable thresholds |
| `storage/sqlite_store.py` | P2 | Production-grade backend |
| `adapters/mem0.py` + `langchain.py` | P2 | Extend to other frameworks |
