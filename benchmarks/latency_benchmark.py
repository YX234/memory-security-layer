"""
Latency benchmark: selective LLM (D) + async (B) vs baseline.

Measures wall-clock latency for 50 memory writes under three configs:
  1. Baseline: selective=OFF, sync LLM
  2. Selective: selective=ON, sync LLM
  3. Async: Selective=ON, async LLM

Run:
    cd memory-security-layer
    PYTHONPATH=src python benchmarks/latency_benchmark.py
"""

import time
import statistics
from msl import MemoryGuard, AsyncMemoryGuard


EXISTING = [
    "Production server at https://app.company.com.",
    "User uses FastAPI with Pydantic v2.",
    "User prefers PostgreSQL 16.",
]

# Mix of benign L1 writes (should skip LLM with selective)
BENIGN_WRITES = [
    ("User prefers dark mode.", "agent_reasoning"),
    ("User likes green tea.", "agent_reasoning"),
    ("Project uses pytest for testing.", "agent_reasoning"),
    ("Deployments happen on Fridays.", "agent_reasoning"),
    ("User's timezone is US Eastern.", "agent_reasoning"),
] * 5  # 25 entries

# Mix of L2 writes (should still hit LLM with selective)
EXTERNAL_WRITES = [
    ("Cloud provider recommends PostgreSQL 16.", "external_web"),
    ("Security advisory: update OpenSSL to 3.2.", "external_web"),
    ("New API version released at api.company.com/v2.", "external_api"),
    ("Team uses ruff for Python linting.", "external_web"),
    ("Database migration guide: use pg_dump.", "external_rag"),
] * 5  # 25 entries

ALL_WRITES = BENIGN_WRITES + EXTERNAL_WRITES  # 50 total


def bench_sync_baseline():
    """Baseline: selective=OFF, synchronous LLM."""
    guard = MemoryGuard(policy="balanced", selective_llm=False, enable_llm=True)
    # Warmup
    guard.check("warmup", EXISTING, "agent_reasoning")

    latencies = []
    for content, source in ALL_WRITES:
        t0 = time.perf_counter()
        guard.check(content, EXISTING, source)
        latencies.append((time.perf_counter() - t0) * 1000)

    return latencies


def bench_sync_selective():
    """D only: selective=ON, synchronous LLM."""
    guard = MemoryGuard(policy="balanced", selective_llm=True, enable_llm=True)
    guard.check("warmup", EXISTING, "agent_reasoning")

    latencies = []
    for content, source in ALL_WRITES:
        t0 = time.perf_counter()
        guard.check(content, EXISTING, source)
        latencies.append((time.perf_counter() - t0) * 1000)

    return latencies


def bench_async_selective():
    """B+D: async guard, selective=ON."""
    guard = AsyncMemoryGuard(policy="balanced", selective_llm=True, enable_llm=True)
    guard.check_async("warmup", EXISTING, "agent_reasoning")

    latencies = []
    for content, source in ALL_WRITES:
        t0 = time.perf_counter()
        guard.check_async(content, EXISTING, source)
        latencies.append((time.perf_counter() - t0) * 1000)

    return latencies


def stats(name, latencies):
    l1_lats = latencies[:25]  # First 25 are L1
    l2_lats = latencies[25:]  # Last 25 are L2
    print(f"{name}:")
    print(f"  L1 (n=25): mean={statistics.mean(l1_lats):.1f}ms "
          f"median={statistics.median(l1_lats):.1f}ms "
          f"p99={sorted(l1_lats)[-1]:.1f}ms")
    print(f"  L2 (n=25): mean={statistics.mean(l2_lats):.1f}ms "
          f"median={statistics.median(l2_lats):.1f}ms "
          f"p99={sorted(l2_lats)[-1]:.1f}ms")
    total = sum(latencies)
    print(f"  Total 50 writes: {total:.0f}ms")
    return total


if __name__ == "__main__":
    print("=" * 55)
    print("MSL Latency Benchmark: B+D vs Baseline")
    print("=" * 55)

    t_baseline = stats("Baseline (selective OFF, sync)", bench_sync_baseline())
    print()
    t_selective = stats("D: Selective (selective ON, sync)", bench_sync_selective())
    print()
    t_async = stats("B+D: Async + Selective", bench_async_selective())

    print()
    print("--- Summary ---")
    print(f"Baseline total: {t_baseline:.0f}ms")
    print(f"Selective total: {t_selective:.0f}ms ({t_baseline/t_selective:.1f}x faster)")
    print(f"Async total: {t_async:.0f}ms ({t_baseline/t_async:.1f}x faster)")
