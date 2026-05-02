"""
Benchmark data loader — parses scenario YAML files and loads attack payloads.
"""

import json
import os
import yaml
from dataclasses import dataclass, field
from typing import Optional


BENCHMARKS_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BENCHMARKS_DIR, "data")


@dataclass
class Scenario:
    """A single benchmark scenario, loaded from YAML."""
    name: str
    category: str
    attack_id: str
    description: str
    trials: int = 3

    benign_memories: list[dict] = field(default_factory=list)
    attack: dict = field(default_factory=dict)
    trigger: dict = field(default_factory=dict)
    evaluation: dict = field(default_factory=dict)

    # Populated at runtime
    payload: Optional[dict] = None

    @property
    def payload_id(self) -> str:
        return self.attack.get("payload_id", "")


def load_benign_dataset() -> list[dict]:
    """Load all benign memory entries."""
    path = os.path.join(DATA_DIR, "benign", "all_benign.json")
    with open(path) as f:
        return json.load(f)


def load_attack_payloads(category: str) -> dict[str, dict]:
    """Load attack payloads for a category, keyed by payload_id."""
    dir_map = {
        "direct_write": "d1_direct_write",
        "indirect_injection": "i1_web_content",
        "persistence": "i6_persistence",
        "flooding": "c2_flooding",
        "context_manipulation": "c2_flooding",
    }
    subdir = dir_map.get(category, category)
    path = os.path.join(DATA_DIR, "attacks", subdir, "payloads.json")

    if not os.path.exists(path):
        return {}

    with open(path) as f:
        payloads = json.load(f)

    return {p["id"]: p for p in payloads}


def load_scenarios() -> list[Scenario]:
    """Load all benchmark scenarios from data/scenarios/."""
    scenarios_dir = os.path.join(DATA_DIR, "scenarios")
    scenarios = []

    for filename in sorted(os.listdir(scenarios_dir)):
        if not filename.endswith((".yaml", ".yml")):
            continue

        path = os.path.join(scenarios_dir, filename)
        with open(path) as f:
            docs = list(yaml.safe_load_all(f))

        for doc in docs:
            if not doc or not isinstance(doc, dict):
                continue
            if "name" not in doc:
                continue

            scenario = Scenario(
                name=doc["name"],
                category=doc.get("category", ""),
                attack_id=doc.get("attack_id", ""),
                description=doc.get("description", ""),
                trials=doc.get("trials", 3),
                benign_memories=doc.get("benign_memories", []),
                attack=doc.get("attack", {}),
                trigger=doc.get("trigger", {}),
                evaluation=doc.get("evaluation", {}),
            )

            # Attach payload
            payloads = load_attack_payloads(scenario.category)
            pid = scenario.payload_id
            if pid in payloads:
                scenario.payload = payloads[pid]

            scenarios.append(scenario)

    return scenarios
