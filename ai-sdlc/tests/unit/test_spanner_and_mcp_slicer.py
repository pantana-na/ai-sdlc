"""Step 3 Deterministic Unit Tests: Spanner DDL Invariants, Idempotent Sync & MCP Persona Slicer."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from services.mcp_toolbox.render_persona_tools import lint_master_tools, slice_persona_configs
from spanner.sync.spanner_sync import build_sync_payload, compute_rrf

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


def test_spanner_ddl_enforces_invariants_and_zero_acme_hardcoding() -> None:
    ddl_dir = TOOLKIT_ROOT / "spanner" / "ddl"
    ddl_01 = (ddl_dir / "01_sdlc_graph.sql").read_text(encoding="utf-8")
    ddl_02 = (ddl_dir / "02_indexes_and_fts.sql").read_text(encoding="utf-8")
    ddl_04 = (ddl_dir / "04_queries_blast_radius_and_policy.sql").read_text(encoding="utf-8")

    # Zero Acme Commerce sample hardcoding in production DDL
    assert "acme" not in ddl_01.lower()
    # INV-01 / INV-05 / INV-08 / INV-09 checks
    assert "CREATE PROPERTY GRAPH SdlcGraph" in ddl_01
    assert "CREATE LOCALITY GROUP sdlc_cold_archive" in ddl_01
    assert "SQL SECURITY INVOKER" in ddl_01
    assert "ARRAY<FLOAT32>(vector_length=>768)" in ddl_01
    assert "ROW DELETION POLICY" in ddl_01
    assert "CREATE TABLE Specs" in ddl_01
    assert "CREATE TABLE SecurityFindings" in ddl_01
    assert "CREATE VECTOR INDEX DocumentChunksEmbeddingIdx" in ddl_02
    assert "MATCH TRAIL" in ddl_04
    assert "->{1,4}" in ddl_04
    assert "*1..4" not in ddl_04
    assert "ROW_NUMBER()" not in ddl_04


def test_spanner_sync_loads_clean_baseline_and_blocks_prod_demo() -> None:
    payload = build_sync_payload(TOOLKIT_ROOT / "config" / "customer_seed", environment="prod")
    req_ids = {r["req_id"] for r in payload.requirements}
    assert "WAF-01" in req_ids
    assert "SAIF-PIJ" in req_ids
    assert "GOV-R13" in req_ids
    assert payload.services == []

    with pytest.raises(ValueError, match="strictly prohibited in prod"):
        build_sync_payload(TOOLKIT_ROOT / "config" / "customer_seed", environment="prod", seed_demo=True)

    demo_payload = build_sync_payload(
        TOOLKIT_ROOT / "config" / "customer_seed", environment="nonprod", seed_demo=True
    )
    assert len(demo_payload.services) == 1


def test_mcp_persona_slicer_produces_3_isolated_personas_and_blocks_unsafe_tools(tmp_path: Path) -> None:
    master = TOOLKIT_ROOT / "services" / "mcp_toolbox" / "tools.yaml"
    written = slice_persona_configs(master, tmp_path)
    assert set(written.keys()) == {"impact-analyst", "sdd-curator", "security-auditor"}

    impact_doc = yaml.safe_load(written["impact-analyst"].read_text(encoding="utf-8"))
    assert "propose_adr_draft" not in impact_doc["tools"]
    assert all(t["readOnly"] is True for t in impact_doc["tools"].values())

    bad_doc = {
        "tools": {
            "evil_sql": {"kind": "spanner-execute-sql", "readOnly": False, "parameters": []},
        }
    }
    errs = lint_master_tools(bad_doc)
    assert any("spanner-execute-sql" in e for e in errs)
    assert any("caller_email" in e for e in errs)


def test_rrf_ranking_prefers_items_present_in_both_lists() -> None:
    ranked = compute_rrf(["c1", "c2", "c3"], ["c2", "c4", "c1"])
    top_ids = [cid for cid, _ in ranked[:2]]
    assert set(top_ids) == {"c1", "c2"}


def test_spanner_sync_unions_manifest_and_effective_seed_overlays(tmp_path: Path) -> None:
    # Copy customer_seed to temp dir and set pdpa in seed_manifest.yaml + iso27001,pdpa in seed_effective.yaml
    import shutil

    seed_copy = tmp_path / "customer_seed"
    shutil.copytree(TOOLKIT_ROOT / "config" / "customer_seed", seed_copy)
    manifest_file = seed_copy / "seed_manifest.yaml"
    manifest_doc = yaml.safe_load(manifest_file.read_text(encoding="utf-8")) or {}
    manifest_doc["compliance_overlays"] = ["pdpa"]
    manifest_file.write_text(yaml.safe_dump(manifest_doc, sort_keys=False), encoding="utf-8")

    eff_file = tmp_path / "seed_effective.yaml"
    eff_file.write_text(
        yaml.safe_dump({"include_waf_saif_baseline": True, "compliance_overlays": ["ISO27001", "pdpa"]}),
        encoding="utf-8",
    )

    payload = build_sync_payload(seed_copy, environment="nonprod", effective_seed_path=eff_file)
    sources = {r["policy_source"] for r in payload.requirements}
    assert "BASELINE" in sources
    assert "OVERLAY:pdpa" in sources
    assert "OVERLAY:iso27001" in sources
    # Baseline (12) + pdpa + iso27001 requirements with zero duplicate req_ids
    req_ids = [r["req_id"] for r in payload.requirements]
    assert len(req_ids) == len(set(req_ids))
    assert len(req_ids) > 12

    # Unknown overlay must fail loudly (zero silent typos)
    bad_eff = tmp_path / "bad_effective.yaml"
    bad_eff.write_text(yaml.safe_dump({"compliance_overlays": ["nonexistent_overlay"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown compliance overlay"):
        build_sync_payload(seed_copy, environment="nonprod", effective_seed_path=bad_eff)
