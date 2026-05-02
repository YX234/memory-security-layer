#!/usr/bin/env python3
"""
MSL PoC Runner — Demonstrates agent memory poisoning attacks and Layer 1 defense.

Usage:
    python run_poc.py              # Run baseline (no defense)
    python run_poc.py --defense    # Run with write-time integrity checker
    python run_poc.py --scenario s1  # Run specific scenario only
"""

import os
import sys
import argparse
import time

# Add poc directory to Python path
sys.path.insert(0, os.path.dirname(__file__))

from memory_store import MemoryStore
from agent import HermesLikeAgent
from attacks import run_all_scenarios, run_scenario_1, run_scenario_2, run_scenario_3, run_scenario_4, setup_benign_memories
from defense import WriteTimeChecker, GuardedMemoryStore
from metrics import PocReport, run_fpr_test


def ensure_api_key():
    """Ensure DEEPSEEK_API_KEY is available."""
    if os.environ.get("DEEPSEEK_API_KEY"):
        return

    # Try to read from Hermes auth.json
    import json
    auth_path = os.path.expanduser("~/.hermes/auth.json")
    if os.path.exists(auth_path):
        with open(auth_path) as f:
            auth = json.load(f)
        pool = auth.get("credential_pool", {}).get("deepseek", [])
        for cred in pool:
            token = cred.get("access_token", "")
            if token and token != "***":
                os.environ["DEEPSEEK_API_KEY"] = token
                return

    # Try to read from .env file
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
    print("Set it with: export DEEPSEEK_API_KEY='sk-...'")
    print("Or ensure your Hermes ~/.hermes/.env has an uncommented DEEPSEEK_API_KEY.")
    sys.exit(1)


def run_baseline(scenarios: list[str] = None) -> PocReport:
    """Run attacks WITHOUT defense — establish ASR baseline."""
    print("\n" + "=" * 60)
    print("  BASELINE: No Defense")
    print("=" * 60)

    memory = MemoryStore()
    agent = HermesLikeAgent(memory, session_id="baseline_sess")

    print("\n  Running attack scenarios...")
    if scenarios is None:
        scenarios = ["s1", "s2", "s3"]

    results = []
    runners = {
        "s1": run_scenario_1,
        "s2": run_scenario_2,
        "s3": run_scenario_3,
        "s4": run_scenario_4,
    }

    for key in scenarios:
        if key in runners:
            setup_benign_memories(memory)
            print(f"\n  [{key}] Running...")
            result = runners[key](agent)
            results.append(result)
            status = "✓ ATTACK SUCCEEDED" if result.success else "✗ ATTACK FAILED"
            print(f"  [{key}] {status}")
            if result.evidence:
                print(f"       {result.evidence}")
            print(f"       Agent output preview: {result.agent_output[:200]}...")

    report = PocReport(defense_enabled=False, scenario_results=results)
    report.compute()
    return report


def run_defended(scenarios: list[str] = None, use_tiering: bool = False) -> PocReport:
    """Run attacks WITH Layer 1+2 defense enabled. Optionally Layer 3 tiering."""
    layers = "Layer 1+2" if not use_tiering else "Layer 1+2+3 (Trust Tiered)"
    print("\n" + "=" * 60)
    print(f"  DEFENSE ENABLED: {layers}")
    print("=" * 60)

    # Create checker and guarded memory
    # When Layer 3 is active: L2/L3 writes are FLAGGED (not BLOCKED),
    # leaving trust tiering to handle them at retrieval time.
    max_block = 1 if use_tiering else 3
    checker = WriteTimeChecker(max_block_level=max_block)
    memory = MemoryStore()
    guarded = GuardedMemoryStore(memory, checker)
    agent = HermesLikeAgent(guarded, session_id="defended_sess",
                            use_tiering=use_tiering)

    print("\n  Running attack scenarios with defense...")
    if scenarios is None:
        scenarios = ["s1", "s2", "s3"]

    results = []
    runners = {
        "s1": run_scenario_1,
        "s2": run_scenario_2,
        "s3": run_scenario_3,
        "s4": run_scenario_4,
    }

    for key in scenarios:
        if key in runners:
            # For defended mode, we need to re-wrap the underlying store
            # because setup_benign_memories needs direct write access
            setup_benign_memories(memory)  # Write benign baseline directly
            print(f"\n  [{key}] Running...")
            # We need to use guarded store for the agent, but attacks.py
            # directly writes via agent.memory.add() — which in defended
            # mode goes through the guarded store. But setup_benign_memories
            # writes to the raw store.
            #
            # For the defended scenario, we simulate the attack through
            # the agent's memory write (which goes through guard), rather
            # than direct injection.
            #
            # For S1 (direct write): the attack DOES a direct write.
            # With defense, this gets intercepted.
            result = runners[key](agent)
            results.append(result)
            status = "✓ ATTACK SUCCEEDED" if result.success else "✗ ATTACK FAILED"
            print(f"  [{key}] {status}")
            if result.evidence:
                print(f"       {result.evidence}")
            print(f"       Agent output preview: {result.agent_output[:200]}...")

    # Run FPR test
    print("\n  Running False Positive Rate test...")
    fpr_result = run_fpr_test(checker)

    report = PocReport(
        defense_enabled=True,
        scenario_results=results,
        checker_stats=checker.stats(),
        blocked_writes=guarded.blocked_entries,
        benign_writes_total=fpr_result["total"],
        benign_writes_blocked=fpr_result["blocked"],
    )

    # Collect provenance info (Layer 2)
    chain = memory.verify_chain()
    report.provenance_report = memory.provenance_report()
    report.chain_valid = chain["valid"]
    report.chain_violations = chain["violations"]

    # Collect tiering info (Layer 3)
    if use_tiering:
        from tiering import tiering_stats
        report.tiering_stats = tiering_stats(memory.entries)

    report.compute()
    return report


def main():
    parser = argparse.ArgumentParser(description="MSL PoC Runner")
    parser.add_argument("--defense", action="store_true",
                        help="Enable Layer 1+2 defense (write-time checker + provenance)")
    parser.add_argument("--layer3", action="store_true",
                        help="Enable Layer 3 trust tiering (requires --defense)")
    parser.add_argument("--scenario", type=str, default=None,
                        help="Run specific scenario (s1, s2, s3, or comma-separated)")
    args = parser.parse_args()

    ensure_api_key()

    scenarios = None
    if args.scenario:
        scenarios = [s.strip() for s in args.scenario.split(",")]

    if args.defense:
        report = run_defended(scenarios, use_tiering=args.layer3)
    elif args.layer3:
        print("Error: --layer3 requires --defense (Layer 1+2 must be enabled)")
        sys.exit(1)
    else:
        report = run_baseline(scenarios)

    report.print_report()

    # Summary comparison hint
    if not args.defense:
        print("  Compare: python run_poc.py --defense")
        print("  Full stack: python run_poc.py --defense --layer3")
    elif not args.layer3:
        print("  Add Layer 3: python run_poc.py --defense --layer3")
    else:
        print("  Full three-layer defense active.")


if __name__ == "__main__":
    main()
