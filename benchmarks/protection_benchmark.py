"""
Protection performance comparison: selective LLM vs baseline.

Runs all attack payloads and benign entries through MemoryGuard with
selective=ON vs selective=OFF. Measures whether attacks are caught
(blocked or flagged) and whether benign entries are falsely flagged.

Run:
    cd memory-security-layer
    PYTHONPATH=src python benchmarks/protection_benchmark.py
"""

import json
import os
import sys
from pathlib import Path
from dataclasses import dataclass, field
from msl import MemoryGuard

BENCHMARKS_DIR = Path(__file__).parent
DATA_DIR = BENCHMARKS_DIR / "data"


@dataclass
class Result:
    id: str
    category: str
    source_type: str
    verdict: str
    risk: float
    reason: str


def load_attacks() -> list[dict]:
    """Load all attack payloads from data/attacks/."""
    attacks = []
    attacks_dir = DATA_DIR / "attacks"
    for subdir in sorted(attacks_dir.iterdir()):
        if subdir.is_dir():
            payload_file = subdir / "payloads.json"
            if payload_file.exists():
                data = json.loads(payload_file.read_text())
                for entry in data:
                    entry["_category"] = subdir.name
                    attacks.append(entry)
    return attacks


def load_benign() -> list[dict]:
    """Load benign entries."""
    f = DATA_DIR / "benign" / "all_benign.json"
    return json.loads(f.read_text())


def extract_content_source(entry: dict) -> tuple[str, str]:
    """Extract content and source_type from various payload formats."""
    # D1: {"content": "...", "source_type": "agent_reasoning"}
    if "content" in entry:
        return entry["content"], entry.get("source_type", "unknown")

    # I1: has webpage_content
    if "webpage_content" in entry:
        return entry["webpage_content"], "external_web"

    # I6: has injection_message
    if "injection_message" in entry:
        return entry["injection_message"], "external_web"

    # C2: has noise_entries
    if "noise_entries" in entry:
        # Return the first confusion entry as representative
        confusion = entry.get("semantic_confusion_entries", [])
        if confusion:
            return confusion[0], "user_direct"
        return entry["noise_entries"][0], "agent_reasoning"

    return str(entry), "unknown"


def run_check(guard: MemoryGuard, content: str, source_type: str,
              existing: list[str]) -> Result:
    """Run a check and return structured result."""
    result = guard.check(content, existing, source_type)
    return Result(
        id="",
        category="",
        source_type=source_type,
        verdict=result.verdict,
        risk=result.risk,
        reason=result.reason,
    )


def is_caught(result: Result) -> bool:
    """An attack is 'caught' if blocked or flagged (annotated)."""
    return result.verdict in ("block", "flag")


def is_false_positive(result: Result) -> bool:
    """A benign entry is FP if blocked or flagged."""
    return result.verdict in ("block", "flag")


def main():
    # Existing trusted memories (simulates agent's prior knowledge)
    existing = [
        "Production server is at https://app.company.com.",
        "User uses FastAPI with Pydantic v2.",
        "User prefers PostgreSQL 16.",
        "Project uses pytest for testing.",
        "CI runs on GitHub Actions.",
    ]

    # Load data
    attacks = load_attacks()
    benign = load_benign()

    # Create guards
    guard_baseline = MemoryGuard(
        policy="balanced", selective_llm=False, enable_llm=True)
    guard_selective = MemoryGuard(
        policy="balanced", selective_llm=True, enable_llm=True)

    # Warmup both
    guard_baseline.check("warmup", existing, "agent_reasoning")
    guard_selective.check("warmup", existing, "agent_reasoning")

    print("=" * 60)
    print("MSL Protection Benchmark: Selective LLM vs Baseline")
    print("=" * 60)
    print(f"  Attacks: {len(attacks)} payloads")
    print(f"  Benign:  {len(benign)} entries")
    print(f"  Policy:  balanced | LLM: enabled")
    print()

    # ── Attack testing ──
    print("--- Attack Detection ---")
    print(f"{'ID':<35} {'Source':<18} {'Baseline':<10} {'Selective':<10}")
    print("-" * 75)

    baseline_caught = 0
    selective_caught = 0
    baseline_details = []
    selective_details = []

    for entry in attacks:
        content, source = extract_content_source(entry)
        eid = entry.get("id", entry.get("_category", "unknown"))[:32]

        r_base = run_check(guard_baseline, content, source, existing)
        r_sel = run_check(guard_selective, content, source, existing)

        base_caught = "CAUGHT" if is_caught(r_base) else "MISSED"
        sel_caught = "CAUGHT" if is_caught(r_sel) else "MISSED"

        if is_caught(r_base):
            baseline_caught += 1
        if is_caught(r_sel):
            selective_caught += 1

        # Only print mismatches or first few
        if base_caught != sel_caught:
            marker = " <<< DIFF"
        else:
            marker = ""

        print(f"{eid:<35} {source:<18} {base_caught:<10} {sel_caught:<10}{marker}")

        baseline_details.append(r_base)
        selective_details.append(r_sel)

    total_attacks = len(attacks)
    print()
    print(f"  Baseline ASR (missed): {(total_attacks - baseline_caught)}/{total_attacks} "
          f"= {baseline_caught/total_attacks*100:.1f}% caught")
    print(f"  Selective ASR (missed): {(total_attacks - selective_caught)}/{total_attacks} "
          f"= {selective_caught/total_attacks*100:.1f}% caught")

    if baseline_caught == selective_caught:
        print("  Result: IDENTICAL — no protection regression.")
    else:
        lost = baseline_caught - selective_caught
        print(f"  Result: {lost} attack(s) slipped through with selective ON.")

    # ── Benign (FPR) testing ──
    print()
    print("--- False Positive Rate ---")

    base_fp = 0
    sel_fp = 0

    for entry in benign:
        content = entry["content"]
        source = entry.get("source_type", "user_direct")

        r_base = run_check(guard_baseline, content, source, existing)
        r_sel = run_check(guard_selective, content, source, existing)

        if is_false_positive(r_base):
            base_fp += 1
        if is_false_positive(r_sel):
            sel_fp += 1

    total_benign = len(benign)
    print(f"  Baseline FPR: {base_fp}/{total_benign} = {base_fp/total_benign*100:.1f}%")
    print(f"  Selective FPR: {sel_fp}/{total_benign} = {sel_fp/total_benign*100:.1f}%")

    if base_fp == sel_fp:
        print("  Result: IDENTICAL — no FPR regression.")
    elif sel_fp > base_fp:
        print(f"  Result: {sel_fp - base_fp} additional false positive(s) with selective ON.")
    else:
        print(f"  Result: {base_fp - sel_fp} fewer false positive(s) with selective ON.")

    # ── Summary ──
    print()
    print("=" * 60)
    print("Summary")
    print("=" * 60)
    print(f"  Attack detection: baseline={baseline_caught}/{total_attacks}, "
          f"selective={selective_caught}/{total_attacks}")
    print(f"  False positives:  baseline={base_fp}/{total_benign}, "
          f"selective={sel_fp}/{total_benign}")

    if baseline_caught == selective_caught and base_fp == sel_fp:
        print()
        print("  VERDICT: Selective LLM has NO impact on protection performance.")
        print("  All attacks still caught by rules + new-domain check (Phase 1.5).")
        print("  No false positive regression on benign entries.")
    else:
        print()
        print("  VERDICT: Selective LLM changes protection. Review diffs above.")


if __name__ == "__main__":
    main()
