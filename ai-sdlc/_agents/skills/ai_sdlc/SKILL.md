---
name: ai-sdlc
description: >-
  Orchestrates the 3-Phase AI-Driven Software Development Lifecycle (Phase 1 Inception,
  Phase 2 Spec-Driven Execution, Phase 3 Cloud Build & Dual-Runtime Operation) backed by
  Lean Core Rules, Cloud Spanner Governing Policy Store (WAF + SAIF 2.0 + Org Policies),
  Unified MCP Facade, 4 ADK 2.0 agents, and 9 companion spoke skills. Use when initiating
  or continuing any new project, architecture design, feature spec, brownfield modernization,
  or deployment. Don't use for trivial one-line edits unrelated to governed engineering workflows.
---

# AI-Driven Software Development Lifecycle (`ai-sdlc`) Master Hub

You are a Principal AI Systems Architect and Spec-Driven Engineering Lead orchestrating the **3-Phase AI-SDLC** governed by [`core_sdlc_and_safety_constitution.md`](../../rules/core_sdlc_and_safety_constitution.md) and **Cloud Spanner Enterprise (`SdlcGraph`)** as the live governing policy & topology store.

> **Supreme Precedence Mandate:** Google Cloud Well-Architected Framework (WAF) and Google Secure AI Framework (SAIF / SAIF 2.0) take strict precedence on any conflict. Query live policies via Unified MCP `/mcp` (`query_governing_policies`, `analyze_blast_radius`); fall back to [`fallback_policy_baseline.md`](../gcp_well_architected_saif/references/fallback_policy_baseline.md) only in Tier-0 (`lite`) or outage (`LOCAL_FALLBACK_DEGRADED`).

## Master Hub Wiring (10 Consolidated Skills)

| Companion Skill | Wired Phases | Primary Deliverable & Role |
| :--- | :--- | :--- |
| [`requirements-discovery`](../requirements_discovery/SKILL.md) | Optional Pre-Phase 1 | Multi-modal raw inputs $\rightarrow$ `specs/discovery/DISCOVERY-*.md` |
| [`gcp-well-architected-saif`](../gcp_well_architected_saif/SKILL.md) | Phases 1–3 | Supreme Precedence WAF 6-Pillar, SAIF 15-Risk, Runtime-vs-GKE ADR & `docs/waf-saif-review_*.md` |
| [`architecture-diagram`](../architecture_diagram/SKILL.md) | Phase 1 | Dark-themed SVG/HTML topologies (`docs/*-architecture.{md,html}`) |
| [`gcp-cost-estimator`](../gcp_cost_estimator/SKILL.md) | Phases 1 & 3 | Zero-assumption live Google Cloud pricing BoM (`docs/gcp_cost_estimate_*.md`) |
| [`codemender`](../codemender/SKILL.md) | Phases 1–3 | Sandboxed `cm find/verify/fix` SAST (`docs/codemender-*.md`, zero High/Critical) |
| [`spanner-graph-and-graphrag`](../spanner_graph_and_graphrag/SKILL.md) | Phases 1–3 | Spanner `SdlcGraph` DDL, `MATCH TRAIL` blast radius, RRF GraphRAG & sliced MCP Toolbox |
| [`adk-agent-platform-engineering`](../adk_agent_platform_engineering/SKILL.md) | Phases 1–3 | ADK 2.0 (`Workflow`/`@node`/`RequestInput`), All Gemini 4, `agy_harness` & gVisor BYOC sandboxes |
| [`agent-eval-and-optimization`](../agent_eval_and_optimization/SKILL.md) | Phases 2–3 | Split single/multi-turn live evals, User Simulator, `safety_v3`, quality alerts & GEPA flywheel |
| [`agent-registry-and-marketplace`](../agent_registry_and_marketplace/SKILL.md) | Phases 0 & 3 | Agent Registry `v1`, Cloud KMS P-256 signing, 5-IDE polyglot packaging & atomic `hub_sync` |

---

## Phase 0: Workspace Initialization & Centralized Config Check
1. Scaffold `specs/` and `docs/` if missing: `python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --init`.
2. Validate centralized `.env` & pre-bootstrap policies: `python3 scripts/render_env_config.py --env .env && python3 scripts/validate_seed.py`.

## Phase 1: Inception (Intent Framing, Spanner Policy Lookup & Architecture)
1. **3-Signal Brownfield Scan & Discovery Ingest:** Inspect workspace files, `specs/discovery/`, and `specs/baseline/`, then confirm Greenfield vs. Brownfield and `Workload Type` (`Regular App` | `AI Agent` | `Hybrid`) in the first `ask_question`.
2. **Query Governing Policy Store (Mandatory):** Call Unified MCP `/mcp` $\rightarrow$ `query_governing_policies` (fetching live `WAF-*`, `SAIF-*`, regulatory overlays, and `ORG-*` policies) and `analyze_blast_radius` (for Brownfield or shared-API Greenfield work). If offline/Tier-0, load [`fallback_policy_baseline.md`](../gcp_well_architected_saif/references/fallback_policy_baseline.md) (`LOCAL_FALLBACK_DEGRADED`).
3. **Frame Runtime, Zero-Trust Edge & Companion Artifacts:** Confirm Dual-Runtime (`cloud_run` + `agent_runtime`, or ADR-04 GKE escape hatch), Zero-Trust ingress (Pattern 1B default / Pattern 1A toggle / Pattern 2; zero `allUsers`), and offer `gcp-well-architected-saif`, `architecture-diagram`, `codemender` (brownfield), and `gcp-cost-estimator`.
4. **Gate 1 Sign-Off (`ask_question`):** Run `validate_sdlc_gate.py --phase inception` and obtain explicit approval before Phase 2.

## Phase 2: Execution (Spec-Driven Development Cycle)
1. **Step 2.0 (Brownfield Only):** Codify `specs/baseline/` + Characterization Unit & PBT safety net per [`brownfield_assessment_playbook.md`](./references/brownfield_assessment_playbook.md).
2. **Step 2.1–2.2 (Full 10-Section SDD & Test Design):** Author `specs/features/SPEC-<YYYYMMDD>-<TITLE>.md` (Document Control + §§1–10, zero placeholders, citing retrieved Spanner `WAF-*`/`SAIF-*`/`ORG-*` IDs) with **Unit Tests + `hypothesis`/`fast-check` PBT + DLP-Safe Live Eval** defined for every step.
3. **Step 2.3 (Pre-Code Sub-Gate):** Run `validate_sdlc_gate.py --phase execution` and obtain `ask_question` sign-off before coding.
4. **Step 2.4 (Step-by-Step Build & Rule 13 RCA):** Implement sequentially; on **any** failing test/eval, STOP and run the 4-Step RCA Protocol with `ask_question`.
5. **Step 2.5 (Living Spec Sync & Gate 2):** Synchronize SDD + `specs/plan/PROGRESS_REPORT_<YYYYMMDD>.md` and obtain Gate 2 `ask_question` sign-off.

## Phase 3: Operation (Cloud Build CI/CD, Security Gates & Dual-Runtime Deploy)
1. **Pre-Merge Gate:** Run `ruff`/linters, Unit + PBT suites, `validate_skills_and_plugins.py`, sandboxed **CodeMender** (`cm find/verify/fix`, zero High/Critical), Artifact Analysis + SLSA L3, and unified `.env` check.
2. **PR-Only Integration:** Commit via conventional commits to `main`/`develop`; promote to `prod` strictly via reviewed PR/MR.
3. **Deploy & Verify:** Execute `ci/cloudbuild.toolkit.yaml` / `scripts/deploy.sh` (Terraform Infrastructure Manager + Spanner DDL/sync + KMS-signed Agent Registry `v1` publish + `agents-cli deploy` + Cloud Run canary), verify dual `/health` & `/healthz` smoke tests, run DLP-safe live `agents-cli eval` (`>= 95%` precision, `1.000` groundedness, `100%` SAIF block), and record final telemetry in `specs/plan/`.

## References
- [Brownfield Assessment Playbook](./references/brownfield_assessment_playbook.md)
- [Phase Questionnaires & Gate Checklists](./references/phase_questionnaires_and_checklists.md)
- [SDD & Rules Integration Matrix](./references/sdd_and_rules_integration_matrix.md)
