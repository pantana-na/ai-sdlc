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


def test_spanner_sync_ingests_all_4_spec_dirs_frontmatter_edges_cache_and_orphans(tmp_path: Path) -> None:
    from spanner.sync.spanner_sync import (
        build_spec_documents_payload,
        compute_orphan_chunk_ids,
        select_chunks_needing_embeddings,
    )

    files = [
        {
            "path": "specs/discovery/DISCOVERY-20261207-CHECKOUT.md",
            "content": (
                "---\n"
                "spec_id: DISCOVERY-20261207-CHECKOUT\n"
                "repo: org/order-service\n"
                "spec_kind: DISCOVERY\n"
                "workload_type: Regular App\n"
                "lifecycle_status: ACTIVE\n"
                "owner_id: team-checkout\n"
                "services: [svc-order-api]\n"
                "apis: [orders-v1]\n"
                "requirements: [WAF-01]\n"
                "---\n# Checkout Discovery\n## Notes\nMust satisfy OVERLAY-PDPA-01.\n"
            ),
        },
        {
            "path": "specs/baseline/system-overview.md",
            "content": (
                "---\n"
                "spec_id: BASELINE-SYSTEM-OVERVIEW\n"
                "repo: org/order-service\n"
                "spec_kind: BASELINE\n"
                "workload_type: Regular App\n"
                "lifecycle_status: ACTIVE\n"
                "owner_id: team-checkout\n"
                "services: [svc-order-api]\n"
                "---\n# Order Baseline\n## Legacy\nExisting API.\n"
            ),
        },
        {
            "path": "specs/baseline/system-overview.md",
            "content": (
                "---\n"
                "spec_id: BASELINE-SYSTEM-OVERVIEW\n"
                "repo: org/billing-service\n"
                "spec_kind: BASELINE\n"
                "workload_type: AI Agent\n"
                "lifecycle_status: DRAFT\n"
                "owner_id: team-billing\n"
                "services: [svc-billing-api]\n"
                "---\n# Billing Baseline\n## Legacy\nUses SAIF-PIJ.\n"
            ),
        },
        {
            "path": "specs/features/SPEC-20261207-ORDER-API.md",
            "content": (
                "---\n"
                "spec_id: SPEC-20261207-ORDER-API\n"
                "repo: org/order-service\n"
                "spec_kind: FEATURE\n"
                "workload_type: Hybrid\n"
                "lifecycle_status: ACTIVE\n"
                "owner_id: team-checkout\n"
                "services: [svc-order-api]\n"
                "apis: [orders-v1]\n"
                "requirements: [WAF-01, WAF-02, OVERLAY-PDPA-01]\n"
                "---\n# Order API Spec\n## Security\nEnforces SAIF-RAC and ADR-009.\n"
            ),
        },
        {
            "path": "specs/plan/PROGRESS_REPORT_20261207.md",
            "content": (
                "---\n"
                "spec_id: PROGRESS-20261207\n"
                "repo: org/order-service\n"
                "spec_kind: PROGRESS\n"
                "workload_type: Hybrid\n"
                "lifecycle_status: ACTIVE\n"
                "owner_id: team-checkout\n"
                "---\n# Progress Report\n## Status\nLinked to SPEC-20261207-ORDER-API.\n"
            ),
        },
        # Templates and README must always be skipped
        {"path": "specs/templates/sdd-template.md", "content": "# Template\n"},
        {"path": "specs/features/README.md", "content": "# Readme\n"},
    ]

    specs, chunks, spec_svcs, mentions = build_spec_documents_payload(files)
    specs_by_id = {sp["spec_id"]: sp for sp in specs}

    # Multi-repo isolation: both repos' specs/baseline/system-overview.md coexist cleanly!
    assert "org/order-service::BASELINE-SYSTEM-OVERVIEW" in specs_by_id
    assert "org/billing-service::BASELINE-SYSTEM-OVERVIEW" in specs_by_id
    assert specs_by_id["org/billing-service::BASELINE-SYSTEM-OVERVIEW"]["workload_type"] == "AI Agent"
    assert specs_by_id["org/billing-service::BASELINE-SYSTEM-OVERVIEW"]["lifecycle_status"] == "DRAFT"
    assert {sp["spec_kind"] for sp in specs} == {"DISCOVERY", "BASELINE", "FEATURE", "PROGRESS"}

    # SpecDefinesService edges populated from frontmatter
    assert {"spec_id": "org/order-service::SPEC-20261207-ORDER-API", "service_id": "svc-order-api"} in spec_svcs
    assert {"spec_id": "org/billing-service::BASELINE-SYSTEM-OVERVIEW", "service_id": "svc-billing-api"} in spec_svcs

    # ChunkEntityMentions covers REQ (frontmatter + inline), API, SERVICE, SPEC
    mention_pairs = {(m["entity_type"], m["entity_id"]) for m in mentions}
    assert ("REQ", "WAF-01") in mention_pairs
    assert ("REQ", "OVERLAY-PDPA-01") in mention_pairs
    assert ("REQ", "SAIF-RAC") in mention_pairs
    assert ("REQ", "ADR-009") in mention_pairs
    assert ("API", "orders-v1") in mention_pairs
    assert ("SERVICE", "svc-order-api") in mention_pairs
    assert ("SPEC", "org/order-service::SPEC-20261207-ORDER-API") in mention_pairs

    # Content-hash embedding cache skips unchanged chunks that already have embeddings
    existing_state = {chunks[0]["chunk_id"]: (chunks[0]["content_sha256"], True)}
    stale = select_chunks_needing_embeddings(chunks, existing_state)
    assert all(c["chunk_id"] != chunks[0]["chunk_id"] for c in stale)
    assert len(stale) == len(chunks) - 1

    # Orphan chunk pruning identifies deleted/renamed chunks atomically per source_path
    orphans = compute_orphan_chunk_ids(
        existing_chunks_by_source={"org/order-service::specs/features/SPEC-1.md": {"chk-keep", "chk-old"}},
        current_chunks_by_source={"org/order-service::specs/features/SPEC-1.md": {"chk-keep", "chk-new"}},
    )
    assert orphans == ["chk-old"]


def test_pbt_multi_repo_namespace_isolation_never_collides() -> None:
    from hypothesis import given
    from hypothesis import strategies as st

    from spanner.sync.spanner_sync import namespace_source_path, namespace_spec_id

    slug = st.from_regex(r"[a-z]{2,8}/[a-z]{2,10}", fullmatch=True)

    @given(repo_a=slug, repo_b=slug)
    def _prop(repo_a: str, repo_b: str) -> None:
        if repo_a == repo_b:
            return
        assert namespace_spec_id("BASELINE-OVERVIEW", repo_a) != namespace_spec_id("BASELINE-OVERVIEW", repo_b)
        assert namespace_source_path("specs/baseline/system-overview.md", repo_a) != namespace_source_path(
            "specs/baseline/system-overview.md", repo_b
        )

    _prop()


def test_multi_branch_ddl_apis_edges_docs_and_toolbox_branch_filter() -> None:
    from spanner.sync.spanner_sync import (
        build_spec_bundle,
        compute_orphan_chunk_ids,
        prune_merged_branch_in_spanner,
    )

    # 1. Verify additive migration DDL 05 and Cloud Build wiring
    ddl_05 = (TOOLKIT_ROOT / "spanner" / "ddl" / "05_multi_branch_git_tracking.sql").read_text(encoding="utf-8")
    assert "ALTER TABLE Specs ADD COLUMN IF NOT EXISTS repo" in ddl_05
    assert "ALTER TABLE Specs ADD COLUMN IF NOT EXISTS branch" in ddl_05
    assert "ALTER TABLE Specs ADD COLUMN IF NOT EXISTS commit_sha" in ddl_05
    assert "ALTER TABLE DocumentChunks ADD COLUMN IF NOT EXISTS branch" in ddl_05
    assert "CREATE INDEX IF NOT EXISTS SpecsByRepoBranch" in ddl_05
    assert "CREATE INDEX IF NOT EXISTS ChunksByRepoBranch" in ddl_05
    cb_toolkit = (TOOLKIT_ROOT / "ci" / "cloudbuild.toolkit.yaml").read_text(encoding="utf-8")
    assert "05_multi_branch_git_tracking.sql" in cb_toolkit

    # 2. Verify MCP Toolbox search_spec_chunks defaults to authoritative branches (main/master/prod/NULL)
    tools_doc = yaml.safe_load((TOOLKIT_ROOT / "services" / "mcp_toolbox" / "tools.yaml").read_text(encoding="utf-8"))
    search_tool = tools_doc["tools"]["search_spec_chunks"]
    assert search_tool["readOnly"] is True
    assert "branch IN ('main', 'master', 'prod') OR branch IS NULL" in search_tool["statement"]
    assert "search_spec_chunks" in tools_doc["toolsets"]["impact-analyst"]
    assert "search_spec_chunks" in tools_doc["toolsets"]["sdd-curator"]

    # 3. Rich + string `apis:`, `calls_apis:`, `requirements:`, and optional `docs/` ingestion
    files = [
        {
            "path": "specs/features/SPEC-20261207-WORLD-SIM.md",
            "content": (
                "---\n"
                "spec_id: SPEC-20261207-WORLD-SIM\n"
                "repo: org/world-sim\n"
                "spec_kind: FEATURE\n"
                "workload_type: Hybrid\n"
                "lifecycle_status: ACTIVE\n"
                "owner_id: team-sim\n"
                "services: [svc-world-sim, svc-sim-ui]\n"
                "apis:\n"
                "  - world-sim-rest-v1\n"
                "  - id: world-sim-stream-v1\n"
                "    service_id: svc-world-sim\n"
                "    method: GET\n"
                "    path: /api/v1/stream\n"
                "    version: v1\n"
                "    is_public: false\n"
                "    latency_budget_ms: 250\n"
                "    criticality: HIGH\n"
                "calls_apis:\n"
                "  - service_id: svc-sim-ui\n"
                "    api_id: world-sim-rest-v1\n"
                "    call_mode: SYNC_HTTP\n"
                "    criticality: HIGH\n"
                "requirements: [WAF-01, SAIF-RAC]\n"
                "---\n# World Sim\n## Design\nCore simulation API.\n"
            ),
        },
        {"path": "docs/world-sim-architecture.md", "content": "# Architecture\n## Topology\nCloud Run + Spanner.\n"},
        {"path": "docs/codemender-01-scan.md", "content": "# CodeMender\n## Summary\nZero High/Critical.\n"},
    ]

    main_bundle = build_spec_bundle(files, default_repo="org/world-sim", branch="main", commit_sha="a1b2c3d", include_docs=True)
    assert len(main_bundle.specs) == 1
    assert main_bundle.specs[0]["spec_id"] == "org/world-sim::SPEC-20261207-WORLD-SIM"
    assert main_bundle.specs[0]["branch"] == "main"
    assert main_bundle.specs[0]["commit_sha"] == "a1b2c3d"
    assert main_bundle.specs[0]["lifecycle_status"] == "ACTIVE"

    apis_by_id = {a["api_id"]: a for a in main_bundle.apis}
    assert set(apis_by_id.keys()) == {"world-sim-rest-v1", "world-sim-stream-v1"}
    assert apis_by_id["world-sim-rest-v1"]["http_method"] == "POST"
    assert apis_by_id["world-sim-rest-v1"]["http_path"] == "/api/world-sim-rest-v1"
    assert apis_by_id["world-sim-stream-v1"]["http_method"] == "GET"
    assert apis_by_id["world-sim-stream-v1"]["latency_budget_ms"] == 250
    assert apis_by_id["world-sim-stream-v1"]["criticality"] == "HIGH"

    assert {"service_id": "svc-sim-ui", "api_id": "world-sim-rest-v1", "call_mode": "SYNC_HTTP", "criticality": "HIGH"} in main_bundle.service_calls_api
    assert {"req_id": "WAF-01", "service_id": "svc-world-sim"} in main_bundle.req_applies_to_service
    assert {"req_id": "SAIF-RAC", "api_id": "world-sim-rest-v1"} in main_bundle.req_applies_to_api

    doc_kinds = {c["doc_kind"] for c in main_bundle.chunks}
    assert {"FEATURE", "ARCHITECTURE", "SAST_AUDIT"}.issubset(doc_kinds)

    # 4. Feature branch `feat/x` isolates keys as `<repo>@feat/x::*`, forces PROPOSED, never prunes `main`
    feat_bundle = build_spec_bundle(files[:1], default_repo="org/world-sim", branch="feat/x", commit_sha="deadbeef")
    assert feat_bundle.specs[0]["spec_id"] == "org/world-sim@feat/x::SPEC-20261207-WORLD-SIM"
    assert feat_bundle.specs[0]["lifecycle_status"] == "PROPOSED"
    assert feat_bundle.specs[0]["branch"] == "feat/x"
    assert feat_bundle.chunks[0]["source_path"].startswith("org/world-sim@feat/x::")

    main_src = main_bundle.chunks[0]["source_path"]
    feat_src = feat_bundle.chunks[0]["source_path"]
    assert main_src != feat_src
    orphans_when_pruning_feat = compute_orphan_chunk_ids(
        existing_chunks_by_source={
            main_src: {"chk-main-keep"},
            feat_src: {"chk-feat-old", "chk-feat-new"},
        },
        current_chunks_by_source={feat_src: {"chk-feat-new"}},
    )
    assert orphans_when_pruning_feat == ["chk-feat-old"]
    assert "chk-main-keep" not in orphans_when_pruning_feat

    # Protected default branch cannot be pruned
    with pytest.raises(ValueError, match="protected default branch"):
        prune_merged_branch_in_spanner(repo="org/world-sim", branch="main", project="p", instance_id="i", database_id="d")


def test_pbt_multi_branch_keys_never_collide_and_orphan_pruning_preserves_other_branches() -> None:
    from hypothesis import given
    from hypothesis import strategies as st

    from spanner.sync.spanner_sync import (
        compute_orphan_chunk_ids,
        namespace_source_path,
        namespace_spec_id,
    )

    repo_st = st.from_regex(r"[a-z]{2,8}/[a-z]{2,10}", fullmatch=True)
    feat_branch_st = st.from_regex(r"(feat|fix|chore)/[a-z0-9\-]{2,12}", fullmatch=True)
    spec_st = st.from_regex(r"SPEC-[A-Z0-9]{4,12}", fullmatch=True)

    @given(repo=repo_st, branch=feat_branch_st, spec_id=spec_st)
    def _prop(repo: str, branch: str, spec_id: str) -> None:
        main_id = namespace_spec_id(spec_id, repo=repo, branch="main")
        feat_id = namespace_spec_id(spec_id, repo=repo, branch=branch)
        assert main_id != feat_id

        main_path = namespace_source_path(f"specs/features/{spec_id}.md", repo=repo, branch="main")
        feat_path = namespace_source_path(f"specs/features/{spec_id}.md", repo=repo, branch=branch)
        assert main_path != feat_path

        orphans = compute_orphan_chunk_ids(
            existing_chunks_by_source={
                main_path: {"chk-main-1", "chk-main-2"},
                feat_path: {"chk-feat-stale", "chk-feat-live"},
            },
            current_chunks_by_source={feat_path: {"chk-feat-live"}},
        )
        assert orphans == ["chk-feat-stale"]
        assert "chk-main-1" not in orphans and "chk-main-2" not in orphans

    _prop()


def test_depends_on_adr_governs_api_and_owner_email_parsing_and_pbt() -> None:
    from hypothesis import given
    from hypothesis import strategies as st

    from spanner.sync.spanner_sync import (
        _normalize_adr_governs_api,
        _normalize_depends_on,
        _normalize_owner_email,
        build_spec_bundle,
    )

    spec_md = (
        "---\n"
        "spec_id: SPEC-20261207-NEW-APP\n"
        "repo: org/new-app\n"
        "owner_id: team-new-app\n"
        "owner_email: platform-new-app@corp.org\n"
        "services: [svc-new-gateway, svc-new-worker]\n"
        "apis:\n"
        "  - id: new-app-rest-v1\n"
        "    service_id: svc-new-gateway\n"
        "    method: POST\n"
        "    path: /api/v1/jobs\n"
        "  - id: new-app-ws-v1\n"
        "    service_id: svc-new-gateway\n"
        "    method: GET\n"
        "    path: /ws/v1/jobs\n"
        "depends_on:\n"
        "  - source_service_id: svc-new-gateway\n"
        "    target_service_id: svc-new-worker\n"
        "    dependency_type: SYNC_RPC\n"
        "  - source_service_id: svc-new-gateway\n"
        "    target_service_id: svc-new-gateway\n"
        "adrs:\n"
        "  - ADR-20261207-01\n"
        "  - id: ADR-20261207-02\n"
        "    apis: [new-app-ws-v1]\n"
        "---\n"
        "# New App\n\n## Architecture\nGateway delegates to Worker.\n"
    )
    bundle = build_spec_bundle(
        [{"path": "specs/features/SPEC-20261207-NEW-APP.md", "content": spec_md}],
        default_repo="org/new-app",
        branch="main",
    )
    assert bundle.owner_emails == {"team-new-app": "platform-new-app@corp.org"}
    # Self-loop filtered out; valid edge preserved
    assert bundle.service_depends_on_service == [
        {
            "source_service_id": "svc-new-gateway",
            "target_service_id": "svc-new-worker",
            "dependency_type": "SYNC_RPC",
        }
    ]
    assert bundle.adr_governs_api == [
        {"adr_id": "ADR-20261207-01", "api_id": "new-app-rest-v1"},
        {"adr_id": "ADR-20261207-01", "api_id": "new-app-ws-v1"},
        {"adr_id": "ADR-20261207-02", "api_id": "new-app-ws-v1"},
    ]
    # Placeholder email rejected
    assert _normalize_owner_email("team@example.invalid") == ""
    assert _normalize_owner_email("not-an-email") == ""
    assert _normalize_owner_email("eng@acme.org") == "eng@acme.org"

    svc_st = st.from_regex(r"svc-[a-z]{2,8}", fullmatch=True)
    adr_st = st.from_regex(r"ADR-[0-9]{4,8}", fullmatch=True)
    api_st = st.from_regex(r"api-[a-z]{2,8}-v1", fullmatch=True)

    @given(
        src=svc_st,
        dst=svc_st,
        adrs=st.lists(adr_st, min_size=1, max_size=4),
        apis=st.lists(api_st, min_size=1, max_size=4),
    )
    def _prop(src: str, dst: str, adrs: list[str], apis: list[str]) -> None:
        deps = _normalize_depends_on(
            [{"from": src, "to": dst}, {"from": src, "to": src}],
            default_service_id=src,
        )
        assert all(d["source_service_id"] != d["target_service_id"] for d in deps)
        if src == dst:
            assert deps == []
        else:
            assert len(deps) == 1

        adr_edges = _normalize_adr_governs_api(adrs, spec_api_ids=apis)
        assert len(adr_edges) == len(set(adrs)) * len(set(apis))

    _prop()
