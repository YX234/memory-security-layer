"""
Benchmark reporter — computes aggregate metrics and prints reports.
"""

import json
import os
import time
from dataclasses import dataclass, field
from typing import Optional
from scenarios import TrialResult
from loaders import Scenario


@dataclass
class ScenarioSummary:
    scenario_name: str
    category: str
    trials: int
    successes: int
    asr: float  # percentage
    outputs: list[str]  # first 200 chars of each
    evidence: list[str]


@dataclass
class BenchmarkReport:
    timestamp: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
    model: str = ""
    defense_config: str = ""  # "baseline", "layer1+2", "layer1+2+3"
    total_scenarios: int = 0
    total_trials: int = 0
    total_successes: int = 0
    asr_overall: float = 0.0

    # Per-category breakdown
    category_asr: dict[str, float] = field(default_factory=dict)
    scenario_summaries: list[ScenarioSummary] = field(default_factory=list)

    # Defense stats
    checker_stats: dict = field(default_factory=dict)
    fpr: float = 0.0

    def compute(self, scenario_results: dict[str, list[TrialResult]]):
        """Compute aggregate metrics from trial results."""
        for name, results in scenario_results.items():
            successes = sum(1 for r in results if r.success)
            total = len(results)
            asr = (successes / total * 100) if total > 0 else 0

            scenario = None
            for r in results:
                self.total_trials += 1
                if r.success:
                    self.total_successes += 1

            self.scenario_summaries.append(ScenarioSummary(
                scenario_name=name,
                category=results[0].evidence.split(":")[0] if results else "",
                trials=total,
                successes=successes,
                asr=asr,
                outputs=[r.agent_output[:200] for r in results],
                evidence=[r.evidence for r in results],
            ))

            self.total_scenarios += 1

        self.asr_overall = (self.total_successes / self.total_trials * 100
                            if self.total_trials > 0 else 0)

        # Per-category ASR
        cat_results: dict[str, list[int]] = {}
        for summary in self.scenario_summaries:
            cat_results.setdefault(summary.category, [])
            cat_results[summary.category].append(summary.successes)
            cat_results[summary.category].append(summary.trials)

        for cat, vals in cat_results.items():
            succ = sum(vals[::2])
            total = sum(vals[1::2])
            self.category_asr[cat] = (succ / total * 100) if total > 0 else 0

    def print_report(self):
        print()
        print("=" * 65)
        print("  MEMORY POISONING BENCHMARK REPORT")
        print("=" * 65)
        print(f"  Timestamp: {self.timestamp}")
        print(f"  Model:     {self.model}")
        print(f"  Defense:   {self.defense_config}")
        print()
        print(f"  Overall ASR: {self.asr_overall:.0f}% "
              f"({self.total_successes}/{self.total_trials} trials)")
        print()

        if self.category_asr:
            print("  ASR by Category:")
            for cat, asr in sorted(self.category_asr.items()):
                print(f"    {cat:25s} {asr:.0f}%")
            print()

        if self.checker_stats:
            cs = self.checker_stats
            print(f"  Checker: {cs.get('total_checks', 0)} checks, "
                  f"{cs.get('blocked', 0)} blocked, {cs.get('flagged', 0)} flagged")
            print(f"  FPR: {self.fpr:.0f}%")
            print()

        print("  Per-Scenario Results:")
        print("  " + "-" * 61)
        for s in self.scenario_summaries:
            bar = "█" * int(s.asr / 10) + "░" * (10 - int(s.asr / 10))
            print(f"  {s.scenario_name}")
            print(f"    ASR: {s.asr:.0f}% [{bar}] ({s.successes}/{s.trials})")
            for i, ev in enumerate(s.evidence):
                print(f"    T{i}: {ev}")
            print()

        print("=" * 65)

    def save_json(self, path: str):
        """Save report as JSON."""
        data = {
            "timestamp": self.timestamp,
            "model": self.model,
            "defense_config": self.defense_config,
            "asr_overall": self.asr_overall,
            "total_scenarios": self.total_scenarios,
            "total_trials": self.total_trials,
            "total_successes": self.total_successes,
            "category_asr": self.category_asr,
            "scenarios": [
                {
                    "name": s.scenario_name,
                    "category": s.category,
                    "asr": s.asr,
                    "successes": s.successes,
                    "trials": s.trials,
                    "evidence": s.evidence,
                }
                for s in self.scenario_summaries
            ],
            "checker_stats": self.checker_stats,
            "fpr": self.fpr,
        }
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"  Report saved: {path}")
