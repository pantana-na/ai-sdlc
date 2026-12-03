"""Step 2 Deterministic Unit Tests: Lean Core Rules, 10 Consolidated Skills & Linter."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from scripts.validate_skills_and_plugins import (
    package_skill_deterministic,
    validate_all_skills,
    validate_zip_bytes,
)

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


def test_all_10_consolidated_skills_pass_linter_and_registry_zip_packaging() -> None:
    result = validate_all_skills(TOOLKIT_ROOT)
    assert result["valid"] is True, f"Skill lint errors: {result['errors']}"
    assert len(result["skills"]) == 10
    expected = {
        "ai_sdlc",
        "requirements_discovery",
        "gcp_well_architected_saif",
        "architecture_diagram",
        "codemender",
        "gcp_cost_estimator",
        "adk_agent_platform_engineering",
        "agent_eval_and_optimization",
        "agent_registry_and_marketplace",
        "spanner_graph_and_graphrag",
    }
    assert {s["skill"] for s in result["skills"]} == expected


def test_lean_core_rule_exists_and_is_compact() -> None:
    rule_path = TOOLKIT_ROOT / "_agents" / "rules" / "core_sdlc_and_safety_constitution.md"
    assert rule_path.exists()
    lines = rule_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 120
    text = "\n".join(lines)
    assert "LOCAL_FALLBACK_DEGRADED" in text
    assert "allUsers" in text


def test_deterministic_zip_reproducibility() -> None:
    sdir = TOOLKIT_ROOT / "_agents" / "skills" / "ai_sdlc"
    b1, sha1 = package_skill_deterministic(sdir)
    b2, sha2 = package_skill_deterministic(sdir)
    assert b1 == b2
    assert sha1 == sha2


def test_zip_validator_rejects_traversal_and_lowercase_skill_md() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../escape.txt", "bad")
        zf.writestr("skill.md", "---\nname: bad\n---\n")
    errs = validate_zip_bytes(buf.getvalue())
    assert any("Zip-slip" in e for e in errs)
    assert any("uppercase 'SKILL.md'" in e for e in errs)
