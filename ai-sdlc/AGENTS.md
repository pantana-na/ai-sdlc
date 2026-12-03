# Agent Operating Manual & Executive Governance Router (`ai-sdlc/AGENTS.md`)

This repository is the **Redeployable Enterprise AI-SDLC Toolkit** governed by the **3-Phase AI-SDLC**, **Spec-Driven Development (SDD)**, **Lean Core Static Rules** (`_agents/rules/`), and **Cloud Spanner Enterprise (`SdlcGraph`)** as the authoritative **Governing Policy & Knowledge Store** (hosting Google Cloud WAF 6 Pillars, Google SAIF / SAIF 2.0, Technical Standards, Regulatory Overlays, Customer Corporate Policies, ADRs, Services, APIs, Specs, and CodeMender SecurityFindings).

> **Supreme Precedence Mandate:** Google Cloud Well-Architected Framework (WAF) and Google Secure AI Framework (SAIF / SAIF 2.0) take strict precedence over any legacy heuristic or template. Query the Spanner Governing Policy Store via the Unified MCP Gateway (`/mcp` $\rightarrow$ `query_governing_policies`) at Phase 1 & Phase 2; use `_agents/skills/gcp_well_architected_saif/references/fallback_policy_baseline.md` **only** in Tier-0 (`lite`) or when Spanner is degraded (`LOCAL_FALLBACK_DEGRADED`).

## 1. Lean Core Rules (`_agents/rules/`)
| Rule File | Trigger | Core Scope |
| :--- | :--- | :--- |
| [`_agents/rules/core_sdlc_and_safety_constitution.md`](./_agents/rules/core_sdlc_and_safety_constitution.md) | `always_on` | **Lean Core Constitution:** 3-Phase AI-SDLC & interactive gates (`ask_question`), zero-placeholder SDD, mandatory Spanner WAF/SAIF/Org policy lookup, **Rule 13 (4-Step RCA & WAF Graceful Degradation)**, and non-negotiable local safety rails (zero `allUsers`, zero hardcoded secrets, zero regex routing or fake fallbacks, PR-only merges). |

## 2. Consolidated Skill Hub & 9 Companion Spokes (`_agents/skills/`)
- **Master Hub:** [`ai-sdlc`](./_agents/skills/ai_sdlc/SKILL.md) — Orchestrates Phase 0–3, scaffolds `specs/` & `docs/`, enforces Spanner policy citation & gate validators (`validate_sdlc_gate.py`).
- **Governance & Discovery Spokes:**
  - [`requirements-discovery`](./_agents/skills/requirements_discovery/SKILL.md) — Optional Pre-Phase 1 multi-modal consolidation into 15-section Discovery Docs.
  - [`gcp-well-architected-saif`](./_agents/skills/gcp_well_architected_saif/SKILL.md) — Supreme Precedence WAF 6-Pillar, SAIF 15-Risk, Runtime-vs-GKE ADR matrix & local degraded-mode policy fallback.
  - [`architecture-diagram`](./_agents/skills/architecture_diagram/SKILL.md) — Dark-themed Markdown + interactive standalone SVG/HTML diagrams.
  - [`gcp-cost-estimator`](./_agents/skills/gcp_cost_estimator/SKILL.md) — Zero-assumption live Google Cloud Billing API / official pricing BoM & FinOps calculator.
  - [`codemender`](./_agents/skills/codemender/SKILL.md) — Sandboxed `cm find` / `cm verify` / `cm fix` AppSec & SAIF SAST orchestrator.
- **Enterprise Platform Spokes (Consolidated from Reference Workshops):**
  - [`adk-agent-platform-engineering`](./_agents/skills/adk_agent_platform_engineering/SKILL.md) — ADK 2.0 (`Workflow`/`@node`/`JoinNode`/`RequestInput`), All Gemini 4, `agy_harness`, and air-gapped gVisor BYOC sandboxes.
  - [`agent-eval-and-optimization`](./_agents/skills/agent_eval_and_optimization/SKILL.md) — Split single/multi-turn live evals, User Simulator, `safety_v3` guard, quality alerts, and GEPA zero-redeploy optimization.
  - [`agent-registry-and-marketplace`](./_agents/skills/agent_registry_and_marketplace/SKILL.md) — Agent Registry `v1` GA, 5-IDE polyglot packaging, Cloud KMS P-256 signing, atomic `hub_sync`, and fail-closed `PreToolUse` hooks.
  - [`spanner-graph-and-graphrag`](./_agents/skills/spanner_graph_and_graphrag/SKILL.md) — Industry-agnostic Cloud Spanner `SdlcGraph` DDL, ISO GQL `MATCH TRAIL`, ScaNN+FTS RRF GraphRAG, FGAC views, and per-persona sliced MCP Toolbox.

## 3. Centralized Configuration & Redeployment Entrypoints
1. Configure **one unified file**: copy [`.env.example`](./.env.example) $\rightarrow$ `.env` and customize [`config/customer_seed/seed_manifest.yaml`](./config/customer_seed/seed_manifest.yaml).
2. Validate & render all downstream configs: `python3 scripts/render_env_config.py --env .env && python3 scripts/validate_seed.py`.
3. Deploy via Cloud Build & Terraform Infrastructure Manager: `./scripts/deploy.sh --env nonprod` (or `prod`).
4. Wire customer IDEs (Antigravity, Claude Code, VS Code/Copilot, OpenAI Codex): `./scripts/wire-ide.sh --ide all`.
