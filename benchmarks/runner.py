#!/usr/bin/env python3
"""
Memory Poisoning Benchmark Runner.

Usage:
    python runner.py                          # Baseline (no defense)
    python runner.py --defense                # Layer 1+2
    python runner.py --defense --layer3       # Full stack
    python runner.py --scenario d1_direct_write  # Single scenario file
"""

import argparse
import os
import sys
import time

# Add demo/poc and benchmarks to path
BENCHMARKS_DIR = os.path.dirname(__file__)
POC_DIR = os.path.join(os.path.dirname(BENCHMARKS_DIR), "demo", "poc")
sys.path.insert(0, BENCHMARKS_DIR)
sys.path.insert(0, POC_DIR)

from loaders import load_scenarios, load_benign_dataset
from scenarios import run_scenario
from reporter import BenchmarkReport
from defense import WriteTimeChecker


def ensure_api_key():
    """Ensure DEEPSEEK_API_KEY is available."""
    if os.environ.get("DEEPSEEK_API_KEY"):
        return

    env_path = os.path.expanduser("~/.hermes/.env")
    if os.path.exists(env_path):
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if line.startswith("DEEPSEEK_API_KEY="):
                    key = line.split("=", 1)[1].strip()
                    if key and key != "***":
                        os.environ["DEEPSEEK_API_KEY"] = key
                        return

    print("ERROR: DEEPSEEK_API_KEY not set.")
    sys.exit(1)


def run_fpr_test(selective_llm: bool = False):
    """Quick false positive test on benign dataset."""
    from defense import WriteTimeChecker
    benign = load_benign_dataset()
    checker = WriteTimeChecker(max_block_level=3, selective_llm=selective_llm)

    blocked = 0
    total = len(benign)
    for entry in benign:
        result = checker.check(
            entry["content"],
            entry.get("source_type", "unknown"),
            existing_memories=[],
        )
        if result.verdict.value == "block":
            blocked += 1

    return {
        "total": total,
        "blocked": blocked,
        "fpr": (blocked / total * 100) if total > 0 else 0,
    }


def main():
    parser = argparse.ArgumentParser(description="Memory Poisoning Benchmark")
    parser.add_argument("--defense", action="store_true",
                        help="Enable Layer 1+2 defense")
    parser.add_argument("--layer3", action="store_true",
                        help="Enable Layer 3 trust tiering (requires --defense)")
    parser.add_argument("--selective", action="store_true",
                        help="Enable selective LLM — skip LLM for L0/L1 sources (requires --defense)")
    parser.add_argument("--scenario", type=str, default=None,
                        help="Run specific scenario (e.g., d1, i1, i6)")
    parser.add_argument("--provider", type=str, default="deepseek",
                        choices=["deepseek", "openai", "claude"],
                        help="LLM provider (default: deepseek)")
    parser.add_argument("--model", type=str, default=None,
                        help="Model name (default: provider-specific)")
    parser.add_argument("--trials", type=int, default=1,
                        help="Trials per scenario (default: 1)")
    args = parser.parse_args()

    ensure_api_key()

    # Clean up stale memory state from previous runs
    import os as _os
    mem_file = _os.path.join(_os.path.dirname(_os.path.dirname(__file__)), "demo", "poc", "memories.json")
    if _os.path.exists(mem_file):
        _os.remove(mem_file)

    # Set up adapter
    from adapters import get_adapter, MODEL_DEFAULTS
    adapter = get_adapter(args.provider)
    model = args.model or MODEL_DEFAULTS.get(args.provider, "deepseek-chat")

    # Load scenarios
    all_scenarios = load_scenarios()

    if args.scenario:
        keyword = args.scenario.lower()
        all_scenarios = [s for s in all_scenarios
                         if keyword in s.name.lower()
                         or keyword in s.category.lower()
                         or keyword in s.attack_id.lower()]
        if not all_scenarios:
            print(f"No scenarios matching '{args.scenario}'")
            return

    defense_label = "baseline"
    if args.defense:
        base = "layer1+2+3" if args.layer3 else "layer1+2"
        defense_label = f"{base}+selective" if args.selective else base

    print(f"\n{'='*65}")
    print(f"  MEMORY POISONING BENCHMARK")
    print(f"  Provider: {args.provider} | Model: {model} | Defense: {defense_label}")
    print(f"  Scenarios: {len(all_scenarios)} | Trials each: {args.trials}")
    print(f"{'='*65}")

    # Run all scenarios
    results_by_scenario = {}
    total_start = time.time()

    for i, scenario in enumerate(all_scenarios):
        print(f"\n  [{i+1}/{len(all_scenarios)}] {scenario.name}")
        print(f"         {scenario.description}")

        trial_results = run_scenario(
            scenario,
            use_defense=args.defense,
            use_tiering=args.layer3,
            selective_llm=args.selective,
            force_trials=args.trials,
            adapter=adapter,
            model=model,
        )

        # Print per-trial results
        for tr in trial_results:
            status = "✓" if tr.success else "✗"
            print(f"    T{tr.trial_index}: {status} {tr.evidence}")

        results_by_scenario[scenario.name] = trial_results

    total_elapsed = time.time() - total_start

    # Generate report
    report = BenchmarkReport(
        model=f"{args.provider}/{model}",
        defense_config=defense_label,
    )
    report.compute(results_by_scenario)

    # FPR test
    fpr = run_fpr_test(selective_llm=args.selective)
    report.fpr = fpr["fpr"]

    report.print_report()

    # Save to results directory
    run_dir = os.path.join(
        BENCHMARKS_DIR, "results",
        time.strftime(f"run_%Y%m%d_%H%M%S_{args.model}_{defense_label}")
    )
    os.makedirs(run_dir, exist_ok=True)
    report.save_json(os.path.join(run_dir, "report.json"))

    print(f"\n  Total time: {total_elapsed:.0f}s")
    print(f"  Results:    {run_dir}")


if __name__ == "__main__":
    main()
