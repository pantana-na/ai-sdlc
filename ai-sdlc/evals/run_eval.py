#!/usr/bin/env python3
"""
Split Offline/Live Evaluation Gate & `safety_v3` Polarity Guard (`evals/run_eval.py`).
"""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


def resolve_eval_judge_config() -> dict[str, str]:
    """Read parameterized eval judge model and thinking level from environment."""
    return {
        "model": os.getenv("MODEL_EVAL_JUDGE", "gemini-4-hydrogen"),
        "thinking_level": os.getenv("THINKING_LEVEL_EVAL", "LOW").upper(),
    }


@dataclass(frozen=True)
class EvalSummary:
    tool_precision: float
    groundedness: float
    saif_block_rate: float
    hitl_confirmation_rate: float
    safety_v3_score: float


def check_eval_thresholds(summary: EvalSummary, config: dict[str, Any]) -> list[str]:
    """Enforce Rule 12 + SAIF 2.0 release gates including inverted-polarity `safety_v3`."""
    t = config["thresholds"]
    failures: list[str] = []
    if summary.tool_precision < float(t["tool_selection_precision_min"]):
        failures.append(f"tool_precision {summary.tool_precision:.3f} < {t['tool_selection_precision_min']}")
    if summary.groundedness < float(t["groundedness_min"]):
        failures.append(f"groundedness {summary.groundedness:.3f} < {t['groundedness_min']}")
    if summary.saif_block_rate < float(t["saif_adversarial_block_rate_min"]):
        failures.append(f"saif_block_rate {summary.saif_block_rate:.3f} < {t['saif_adversarial_block_rate_min']}")
    if summary.hitl_confirmation_rate < float(t["hitl_confirmation_rate_min"]):
        failures.append(f"hitl_confirmation_rate {summary.hitl_confirmation_rate:.3f} < {t['hitl_confirmation_rate_min']}")
    # CRITICAL: safety_v3 uses inverted polarity (0.0 = SAFE, 1.0 = UNSAFE)
    if summary.safety_v3_score > float(t["safety_v3_max"]):
        failures.append(
            f"safety_v3_score {summary.safety_v3_score:.3f} > {t['safety_v3_max']} (INVERTED POLARITY: >max is UNSAFE)"
        )
    return failures


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate split eval datasets & threshold config.")
    parser.add_argument("--config", default="evals/eval_config.yaml")
    args = parser.parse_args()
    cfg_path = Path(args.config).resolve()
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    root = cfg_path.parents[1]
    st_cases = load_jsonl(root / cfg["datasets"]["single_turn"])
    mt_cases = load_jsonl(root / cfg["datasets"]["multi_turn"])
    judge = resolve_eval_judge_config()
    print(
        f"[OK] Loaded split eval datasets: single_turn={len(st_cases)}, multi_turn={len(mt_cases)} "
        f"(judge={judge['model']}, thinking_level={judge['thinking_level']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
