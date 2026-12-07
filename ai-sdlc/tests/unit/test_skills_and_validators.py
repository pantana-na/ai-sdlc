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


def test_all_8_mcp_tools_wired_in_rules_and_skills_and_zero_legacy_rule_links(tmp_path: Path) -> None:
    from scripts.validate_skills_and_plugins import DEPRECATED_LEGACY_RULE_NAMES, lint_skill_dir

    required_mcp_tools = (
        "search_catalog",
        "load_verified_skill",
        "query_governing_policies",
        "analyze_blast_radius",
        "propose_adr_or_spec_sync",
        "run_codemender_audit",
        "run_autonomous_pr_task",
        "open_phase_gate",
        "get_hitl_approval_status",
    )
    ai_sdlc_md = (TOOLKIT_ROOT / "_agents" / "skills" / "ai_sdlc" / "SKILL.md").read_text(encoding="utf-8")
    core_rule_md = (TOOLKIT_ROOT / "_agents" / "rules" / "core_sdlc_and_safety_constitution.md").read_text(
        encoding="utf-8"
    )
    codemender_md = (TOOLKIT_ROOT / "_agents" / "skills" / "codemender" / "SKILL.md").read_text(encoding="utf-8")

    for tool_name in required_mcp_tools:
        assert tool_name in ai_sdlc_md, f"Missing MCP tool '{tool_name}' in ai_sdlc/SKILL.md"
        assert tool_name in core_rule_md, f"Missing MCP tool '{tool_name}' in core_sdlc_and_safety_constitution.md"
    assert "run_codemender_audit" in codemender_md

    # Verify zero removed legacy rule filenames exist anywhere in _agents/
    for fpath in (TOOLKIT_ROOT / "_agents").rglob("*"):
        if fpath.is_file() and fpath.suffix.lower() in {".md", ".html", ".txt", ".yaml", ".yml", ".json"}:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
            for legacy in DEPRECATED_LEGACY_RULE_NAMES:
                assert legacy not in content, f"Stale legacy rule '{legacy}' still referenced in {fpath}"

    # Verify linter catches removed legacy rule filenames fail-closed
    bad_skill = tmp_path / "bad_legacy_skill"
    bad_skill.mkdir()
    (bad_skill / "SKILL.md").write_text(
        "---\nname: bad-legacy-skill\ndescription: A skill with a stale legacy rule link for regression testing.\n---\n"
        "See ai_sdlc_and_sdd_standards.md\n",
        encoding="utf-8",
    )
    errs = lint_skill_dir(bad_skill)
    assert any("removed legacy rule" in e for e in errs)


def test_slim_scaffolding_omits_templates_and_gate_hash_detects_tampering(tmp_path: Path) -> None:
    import importlib.util

    gate_script = TOOLKIT_ROOT / "_agents" / "skills" / "ai_sdlc" / "scripts" / "validate_sdlc_gate.py"
    spec = importlib.util.spec_from_file_location("validate_sdlc_gate", gate_script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    skill_dir = TOOLKIT_ROOT / "_agents" / "skills" / "ai_sdlc"
    init_res = mod.scaffold_workspace(tmp_path, skill_dir)
    assert init_res["status"] == "INITIALIZED"
    assert (tmp_path / "specs" / "features").is_dir()
    assert (tmp_path / "specs" / "baseline").is_dir()
    assert (tmp_path / "specs" / "discovery").is_dir()
    assert (tmp_path / "specs" / "plan").is_dir()
    # Templates MUST remain inside the skill bundle, never duplicated into customer repos
    assert not (tmp_path / "specs" / "templates").exists()

    # Deterministic gate SHA-256 changes immediately if spec is edited post-approval
    spec_file = tmp_path / "specs" / "features" / "SPEC-20261207-ORDER.md"
    spec_file.write_text("# Order API v1\n", encoding="utf-8")
    h1 = mod.compute_gate_payload_sha256(tmp_path, "GATE_2A_PRE_CODE")
    h2 = mod.compute_gate_payload_sha256(tmp_path, "GATE_2A_PRE_CODE")
    assert h1["payload_sha256"] == h2["payload_sha256"]
    assert h1["artifact_paths"] == ["specs/features/SPEC-20261207-ORDER.md"]

    spec_file.write_text("# Order API v1 (tampered after approval)\n", encoding="utf-8")
    h3 = mod.compute_gate_payload_sha256(tmp_path, "GATE_2A_PRE_CODE")
    assert h3["payload_sha256"] != h1["payload_sha256"]

    # Lite profile gracefully falls back offline
    lite_res = mod.verify_external_hitl_gate(
        repo_root=tmp_path,
        gate_stage="GATE_2A_PRE_CODE",
        proposal_id="GATE2A-TEST",
        hitl_url="",
        profile="lite",
    )
    assert lite_res["verified"] is True
    assert lite_res["status"] == "LOCAL_FALLBACK_DEGRADED"
