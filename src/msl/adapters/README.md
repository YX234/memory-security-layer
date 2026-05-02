# Adapters

MSL adapters connect Memory Security Layer to specific agent frameworks.

## What an adapter does

Every adapter does the same three things, just in framework-specific ways:

1. **Find the write hook** — where does the agent save things to memory?
2. **Insert `msl.check()`** — run MSL's defense before the write commits
3. **Add trust guidance** — how does the agent read memory? Inject tier warnings.

The core defense logic (`msl.check()`, `msl.annotate()`) is framework-agnostic.
Only the hook points differ.

## Available adapters

### Generic (framework-agnostic)

```python
from msl.adapters.generic import guard_write, memory_guard, make_safe_store

# Works with any Python agent
@guard_write(policy="balanced", get_existing=lambda: my_store)
def save(content): ...
```

### Hermes Agent

```python
# Install integration
python -m msl.adapters.hermes.cli install

# Activate per profile
MSL_ENABLED=1 MSL_POLICY=balanced hermes -p my-profile
```

See `hermes/README.md` for details.

## Writing a new adapter

Pick your framework and find these three hook points:

| Hook | Hermes example | Your framework |
|------|---------------|----------------|
| Write intercept | `MemoryStore.add()` | Where does memory get saved? |
| Read/format | `format_for_system_prompt()` | How is memory injected into prompt? |
| Source mapping | `source_type` → trust level | How do you tag provenance? |

Then wrap the write point with `msl.check()` and the read point with
`msl.format_for_prompt()`. See `hermes/patch.py` for a complete example.
