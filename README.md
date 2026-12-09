# Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)

A self-contained, industry-agnostic, region-parameterized **AI-Driven Software Development Lifecycle (AI-SDLC)** platform designed to deploy into **any brand-new or existing Google Cloud project** via **Google Cloud Build** and **Terraform Infrastructure Manager**.

> **Architecture Diagrams:** See [`ai-sdlc/docs/ai-sdlc-toolkit-architecture.md`](./ai-sdlc/docs/ai-sdlc-toolkit-architecture.md) (Mermaid) and [`ai-sdlc/docs/ai-sdlc-toolkit-architecture.html`](./ai-sdlc/docs/ai-sdlc-toolkit-architecture.html) (standalone dark-themed SVG).  
> **Operator & Onboarding Runbook:** See [`ai-sdlc/README.md`](./ai-sdlc/README.md) for step-by-step GCP deployment, laptop onboarding (Paths A–D), and customer repo CI wiring.

---

## 1. Platform Overview

The **Enterprise AI-SDLC Toolkit** (packaged under **[`./ai-sdlc/`](./ai-sdlc/)**) combines **3-Phase AI-SDLC & Spec-Driven Development (SDD)** governance, **[Google Cloud Well-Architected Framework (WAF — 6 Pillars)](https://docs.cloud.google.com/architecture/framework)**, and **[Google Secure AI Framework (SAIF / SAIF 2.0)](https://safety.google/intl/en/safety/saif/)** into one redeployable control plane:

- **Governing Knowledge Plane (Cloud Spanner Enterprise — `SdlcGraph`, DDL `01`–`06`):** Stores authoritative WAF 6 Pillars, SAIF 2.0 controls, optional regulatory overlays, customer org policies, `Owners`, `Services`, `Apis`, `Adrs`, `Specs`, `SecurityFindings`, `DocumentChunks`, `AuditEvents`, and `AuditJobs` (async LRO tracking) with ISO GQL (`MATCH TRAIL`), `ScaNN` 768-dim vector search, full-text RRF hybrid retrieval, and FGAC (`SQL SECURITY INVOKER`) views.
- **Lean Core Static Rules + 10 Consolidated Skills:** Local IDE rules hold only the compact **Core SDLC & Safety Constitution** ([`core_sdlc_and_safety_constitution.md`](./ai-sdlc/_agents/rules/core_sdlc_and_safety_constitution.md) — 3-Phase gates, Rule 13 4-Step RCA, local safety rails), eliminating IDE context bloat while dynamic policies live in Cloud Spanner (with a compact offline fallback for `--lite` / degraded mode).
- **ADK 2.0 Multi-Agent Runtime (`agent_runtime`, All Gemini 4):** Root `orchestrator` + 4 risk-partitioned specialist agents with `ContextCacheConfig` prompt/tool caching, direct single-specialist routing, 4-point live Model Armor + Cloud DLP callbacks, and 2 air-gapped gVisor BYOC sandboxes.
- **Zero-Trust Cloud Run Plane (`cloud_run` — Zero `allUsers`):**
  - **Unified MCP Gateway & KMS-Signed Marketplace Middleware (`/mcp`):** Always-warm (`min_instance_count >= 1`, `cpu_idle = false`, `SIGTERM` interruption handler marking in-flight `AuditJobs` as `INTERRUPTED_RETRY_REQUIRED`, OTel `roles/monitoring.metricWriter`) exposing all **10 MCP tools**, `POST /v1/specs/sync`, `DELETE /v1/specs/branch`, and Cloud KMS ECDSA P-256 signed skill endpoints (`/v1/catalog`, `/v1/skills/{name}.zip`, `/v1/kms/public-key`).
  - **3 Isolated Per-Persona Cloud Run MCP Toolboxes:** `impact-analyst`, `sdd-curator`, and `security-auditor` (least-privilege SAs + per-secret YAML configs).
  - **Externalized HITL Policy Gate (API + Dedicated Direct Cloud Run IAP Approval UI):** Split into `ai-sdlc-hitl-gate-<env>` (Cloud Run IAM API/CLI) and `ai-sdlc-hitl-gate-<env>-ui` (**Direct Cloud Run IAP `iap_enabled = true`**, 1-click Google Sign-In SSO, \$0 idle), enforcing tamper-evident `payload_sha256`, four-eyes control in `sovereign`/`prod`, and automatic promotion of `Adrs.lifecycle_status` → `ACCEPTED` upon ADR approval.
- **Mechanical Governance & 4-IDE Wiring (`wire-ide.sh`):** Atomically wires **Google Antigravity**, **Claude Code**, **VS Code / GitHub Copilot**, and **OpenAI Codex** with fail-closed `PreToolUse` hooks (`policy_guard.py` blocks destructive commands, `allUsers`, HITL self-approval, and `gcloud builds submit --tag` CI bypasses), mechanical test/PBT/eval/`cloudbuild.yaml`/`.gcloudignore` validation (`validate_sdlc_gate.py`), and a zero-proxy OIDC bridge (`mcp_oidc_bridge.py`).

---

## 2. How to Activate & Use the `ai-sdlc` Master Skill

The **`ai-sdlc`** skill ([`SKILL.md`](./ai-sdlc/_agents/skills/ai_sdlc/SKILL.md)) is the **Master Hub Orchestrator** that coordinates all 9 companion spoke skills, all 10 Unified MCP tools, and every phase gate from initial idea through production deployment.

### Step 1 — Wire Your IDE Once (Global User Scope or Repo Scope)
```bash
cd ai-sdlc
# Connected Enterprise mode (applies to EVERY repo on your laptop):
./scripts/wire-ide.sh --scope user --ide all --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp" --verify

# Or 100% offline IDE-only mode ($0 cloud, no gcloud required):
./scripts/wire-ide.sh --lite --scope user --ide all --verify
```

### Step 2 — Activate the Master Skill in Any Project
Because `wire-ide.sh` installs `core_sdlc_and_safety_constitution.md` (`trigger: always_on`) and `AGENTS.md`, any governed engineering prompt automatically activates `ai-sdlc`. You can also invoke it explicitly in your IDE chat:

| Scenario | Example Prompt to Activate `ai-sdlc` | What `ai-sdlc` Does Automatically |
| :--- | :--- | :--- |
| **New Greenfield Project** | *"Use the `ai-sdlc` skill to design and build a new hybrid AI service for `<goal>`. Start from Phase 1."* | Checks Day-0 `README.md`/`main` branch, runs `--init`, queries Spanner `WAF-*`/`SAIF-*`/`ORG-*` policies via `/mcp`, asks clarifying `ask_question` prompts (zero assumptions), produces architecture diagram + WAF/SAIF review + cost estimate, and opens `GATE_1_INCEPTION`. |
| **Brownfield Modernization / Feature** | *"Activate `ai-sdlc` to modernize this repo and add `<feature>`. Run brownfield discovery first."* | Runs 3-signal brownfield scan, invokes `analyze_blast_radius` + `run_codemender_audit` (`mode="cached"`), codifies `specs/baseline/` + characterization tests before drafting `specs/features/SPEC-*.md`. |
| **Raw Stakeholder Inputs (Pre-Phase 1)** | *"Use `requirements-discovery` then hand off into `ai-sdlc` for these transcripts/RFPs/drawings."* | Consolidates unstructured inputs into a citation-grounded 15-section `specs/discovery/DISCOVERY-*.md` that feeds straight into `ai-sdlc` Phase 1. |
| **Resume / Advance a Phase** | *"Continue `ai-sdlc` Phase 2 Execution for `SPEC-YYYYMMDD-TITLE`."* | Runs `validate_sdlc_gate.py --phase execution --run-tests`, verifies Unit + Hypothesis/`fast-check` PBT + Agent Evals, binds `artifacts/*.xml\|json` into `GATE_2_OPERATION` `payload_sha256`, and opens the HITL gate. |

### Step 3 — End-to-End 3-Phase Lifecycle & Mechanical Commands
1. **Phase 0 (Initialize):**
   - For empty greenfield repos, initialize on GitHub/GitLab with a `README.md` first so `main` exists as the protected default branch before cutting `feat/*` PR branches.
   - Scaffold slim `specs/` & `docs/`: `python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --init`
   - Add `artifacts/` to `.gitignore`, copy `examples/cloudbuild.app-template.yaml` → `cloudbuild.yaml`, and keep `specs/` + `!.env.example` out of `.gcloudignore`.
2. **Phase 1 (Inception → `GATE_1_INCEPTION`):**
   - Queries live governing policies (`query_governing_policies`) & blast radius (`analyze_blast_radius`), creates optional `docs/*-architecture.{md,html}`, `docs/waf-saif-review_*.md`, and `docs/gcp_cost_estimate_*.md`.
   - Computes Phase 1 SHA-256 (`--compute-gate-hash GATE_1_INCEPTION`), opens `open_phase_gate`, and waits for human approval via 1-click SSO UI or `./scripts/hitl-approve.sh`.
3. **Phase 2 (Execution / SDD → `GATE_2A_PRE_CODE` → Code → `GATE_2_OPERATION`):**
   - Authors a zero-placeholder 10-section `specs/features/SPEC-*.md` with structured YAML frontmatter (`owner_email`, rich `apis` objects, `calls_apis`, `depends_on`, `adrs`, `requirements`), persists `PROPOSED` ADRs via `propose_adr_or_spec_sync`, and passes `GATE_2A_PRE_CODE` before coding.
   - Builds step-by-step with Unit + PBT + Agent Evals (enforcing Rule 13 4-Step RCA on any red test).
   - Mechanically verifies tests & binds reports before `GATE_2_OPERATION`:
     ```bash
     python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase execution --run-tests --strict
     ```
4. **Phase 3 (Operation → PR-Only Cloud Build → `GATE_3_PROD_DEPLOY`):**
   - Mechanically validates SAST reports, test evidence, `.gcloudignore`, and non-stubbed `cloudbuild.yaml`:
     ```bash
     python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase operation --strict
     ```
   - Builds & deploys strictly via `gcloud builds submit --config=cloudbuild.yaml` (or automated PR + `main` Cloud Build triggers; `--tag` bypasses are blocked by `policy_guard.py`), runs live `/health` smoke check + automatic rollback, and posts `specs/` (+ `docs/`) to `POST /v1/specs/sync`.

---

## 3. Consolidated Skills Catalog (1 Master Hub + 9 Companion Spokes)

All 10 skills live under [`ai-sdlc/_agents/skills/`](./ai-sdlc/_agents/skills/), are validated by `scripts/validate_skills_and_plugins.py`, signed with Cloud KMS ECDSA P-256, and hydrated globally or per-repo by `wire-ide.sh`:

| Skill | Role & Phases | Primary Deliverable / Capability |
| :--- | :--- | :--- |
| **[`ai-sdlc`](./ai-sdlc/_agents/skills/ai_sdlc/SKILL.md)** *(Master Hub)* | Phases 0–3 | End-to-end 3-Phase AI-SDLC & SDD orchestrator, `--init` scaffolder, mechanical gate validator (`validate_sdlc_gate.py`), and bundled canonical `examples/cloudbuild.app-template.yaml`. |
| **[`requirements-discovery`](./ai-sdlc/_agents/skills/requirements_discovery/SKILL.md)** | Optional Pre-Phase 1 | Synthesizes raw transcripts, drawings, emails, SOPs, and RFPs into a citation-grounded 15-section `specs/discovery/DISCOVERY-*.md`. |
| **[`gcp-well-architected-saif`](./ai-sdlc/_agents/skills/gcp_well_architected_saif/SKILL.md)** | Phases 1–3 *(Supreme Precedence)* | Enforces Google Cloud WAF (6 Pillars + AI/ML & FSI) and Google SAIF / SAIF 2.0 (15 Risks, 4-point guardrails, Runtime-vs-GKE ADR) + `docs/waf-saif-review_*.md` & offline `fallback_policy_baseline.md`. |
| **[`architecture-diagram`](./ai-sdlc/_agents/skills/architecture_diagram/SKILL.md)** | Phase 1 | Generates dark-themed Markdown + interactive standalone HTML/SVG technical and Zero-Trust architecture diagrams (`docs/*-architecture.{md,html}`). |
| **[`gcp-cost-estimator`](./ai-sdlc/_agents/skills/gcp_cost_estimator/SKILL.md)** | Phases 1 & 3 | Zero-assumption live Google Cloud Billing API / official pricing BoM, CUD & FinOps calculator (`docs/gcp_cost_estimate_*.md`). |
| **[`codemender`](./ai-sdlc/_agents/skills/codemender/SKILL.md)** | Phases 1–3 | Orchestrates sandboxed `cm find` / `cm verify` / `cm fix` SAST & SAIF vulnerability audits (`docs/codemender-*.md`, zero unaddressed High/Critical). |
| **[`spanner-graph-and-graphrag`](./ai-sdlc/_agents/skills/spanner_graph_and_graphrag/SKILL.md)** | Phases 1–3 | Cloud Spanner `SdlcGraph` DDL, ISO GQL `MATCH TRAIL` blast radius, ScaNN 768d + FTS RRF GraphRAG, FGAC views, and per-persona sliced MCP Toolbox. |
| **[`adk-agent-platform-engineering`](./ai-sdlc/_agents/skills/adk_agent_platform_engineering/SKILL.md)** | Phases 1–3 | ADK 2.0 (`LlmAgent`/`App`/`ContextCacheConfig`), All Gemini 4 model routing, `agy_harness`, and air-gapped gVisor BYOC sandboxes. |
| **[`agent-eval-and-optimization`](./ai-sdlc/_agents/skills/agent_eval_and_optimization/SKILL.md)** | Phases 2–3 | DLP-safe live agent evaluations (`evals/run_eval.py` / `agents-cli eval`), User Simulator, `safety_v3` guards, quality alerts, and GEPA optimization. |
| **[`agent-registry-and-marketplace`](./ai-sdlc/_agents/skills/agent_registry_and_marketplace/SKILL.md)** | Phases 0 & 3 | Deterministic skill ZIP packaging, Cloud KMS P-256 signing, GCS registry publishing, 4-IDE `hub_sync`, and fail-closed `PreToolUse` hooks. |

---

## 4. Unified MCP Gateway (10 Tools) & Per-Persona MCP Toolboxes

The Cloud Run Unified MCP Middleware ([`services/marketplace_middleware/app.py`](./ai-sdlc/services/marketplace_middleware/app.py)) exposes a single Zero-Trust JSON-RPC 2.0 endpoint (`/mcp`, protocol `2025-03-26`) with **10 governed tools** (`approve` is **never** exposed to agents — SAIF `RAC`):

| # | MCP Tool | Execution Mode & Latency | Access / HITL | Live Cloud Backend |
| :---: | :--- | :--- | :---: | :--- |
| 1 | **`search_catalog`** | Sync (`<1s`, TTL cached) | Read-Only | GCS KMS-signed skill catalog (`/v1/catalog`) |
| 2 | **`load_verified_skill`** | Sync (`<1s`, TTL cached) | Read-Only | Returns signed skill ZIP + `/v1/kms/public-key` endpoints |
| 3 | **`query_governing_policies`** | Sync (`<1s`) | Read-Only | `impact-analyst` MCP Toolbox → Spanner `Requirements` (`WAF-*`, `SAIF-*`, `ORG-*`) |
| 4 | **`analyze_blast_radius`** | Sync (`<1s`) | Read-Only | `impact-analyst` MCP Toolbox → ISO GQL `MATCH TRAIL` across `ServiceCallsApi` / `ServiceDependsOnService` |
| 5 | **`propose_adr_or_spec_sync`** | Sync (bounded `<= 90s`, `TIMEOUT_DEGRADED` fallback) | `PROPOSED` only + HITL | `sdd_curator` agent (`agent_runtime`) → `sdd-curator` Toolbox + Spanner `Adrs` / `AuditEvents` |
| 6 | **`run_codemender_audit`** | **`mode="cached"`** *(default, `<2s` Spanner read)* \| **`mode="async"`** *(`<2s` LRO dispatch)* \| `mode="sync"` *(bounded `<= 90s`)* | Read-Only | `security-auditor` Toolbox (`SecurityComplianceImpactView`) + async `security_codemender` worker → `AuditJobs` |
| 7 | **`run_autonomous_pr_task`** | **`mode="async"`** *(default, `<2s` LRO dispatch)* \| `mode="sync"` *(bounded `<= 90s`)* | PR-Only + HITL | Async `autonomous_coder` worker (`agent_runtime`) → `AuditJobs` |
| 8 | **`get_audit_job_status`** | Sync (`<1s`) | Read-Only | Polls Cloud Spanner `AuditJobs` (`PENDING` \| `RUNNING` \| `SUCCEEDED` \| `FAILED` \| `INTERRUPTED_RETRY_REQUIRED`) |
| 9 | **`open_phase_gate`** | Sync (`<1s`) | Propose Only *(never approves)* | `hitl_policy_gate` `/v1/hitl/propose` → returns 1-click SSO Approval UI URL + CLI command |
| 10 | **`get_hitl_approval_status`** | Sync (`<1s`) | Read-Only | `hitl_policy_gate` `/v1/hitl/status/{proposal_id}` (cryptographic SHA-256 & tamper check) |

### 3 Isolated Per-Persona Cloud Run MCP Toolboxes (`services/mcp_toolbox/`)
Generated cleanly by `render_persona_tools.py` with separate least-privilege Service Accounts and per-secret YAML mounts:
- **`impact-analyst`:** Read-only `query_governing_policies`, `analyze_api_blast_radius`, `search_spec_chunks` (defaults to `main`/`master`/`prod` branches, excluding unmerged feature branches unless requested).
- **`sdd-curator`:** Policy lookup + `search_spec_chunks` + `PROPOSED`-only ADR persistence.
- **`security-auditor`:** Read-only `audit_security_compliance_impact` over `SecurityComplianceImpactView`.

---

## 5. ADK 2.0 Agent Architecture (Orchestrator + 4 Specialists)

Deployed on **Vertex AI `agent_runtime`** ([`agents/main.py`](./ai-sdlc/agents/main.py) + [`agents/adk_runtime.py`](./ai-sdlc/agents/adk_runtime.py)), every agent turn enforces **4-point live Model Armor + Cloud DLP** (`before_agent`, `before_model`, `after_tool` Indirect PIJ, `after_model`), **ADK `ContextCacheConfig`** (`min_tokens=2048`, `ttl_seconds=1800`, `cache_intervals=10`), and **direct single-specialist routing** (skipping unnecessary `orchestrator` hops when MCP targets a specialist directly):

| Agent ID | Model & Thinking Level | IAM & Tool Scope | Primary Responsibility |
| :--- | :--- | :--- | :--- |
| **`orchestrator`** | `gemini-4-hydrogen` (`LOW`) | MECE Intent Router + `sub_agents` | Classifies multi-domain sessions into MECE intents and routes to specialists while preserving cached prefixes via `ContextCacheConfig`. |
| **`architect_graphrag`** | `gemini-4-neon` (`HIGH`) | Read-Only (`impact-analyst` Toolbox) | WAF/SAIF compliance grounding and multi-hop API blast-radius analysis. |
| **`sdd_curator`** | `gemini-4-hydrogen` (`MEDIUM`) | Dual-Path Write (`PROPOSED` only + HITL) | Drafts and persists `PROPOSED` ADRs (`PROPOSED_AWAITING_HITL`) with `payload_sha256` into Spanner & `hitl_policy_gate`. |
| **`security_codemender`** | `gemini-4-neon` (`HIGH`) | Read-Only Audit + optional `security-sandbox` | Queries `SecurityComplianceImpactView`, audits SAIF 15-Risk posture, and runs sandboxed `cm find/verify/fix` when `ENABLE_AGENT_CODEMENDER=true`. |
| **`autonomous_coder`** | `gemini-4-hydrogen` (`MEDIUM`) + `gemini-4-neon` reviewer | PR-Only + `coding-sandbox` (`agy_harness`) | Produces SDD-aligned, Unit + PBT verified, PR-only implementation plans and isolated gVisor sandbox execution (opt-in via `ENABLE_AGENT_AUTONOMOUS_CODER`). |

---

## 6. Supported Installation & Deployment Modes

### A. Cloud Infrastructure Profiles (`TOOLKIT_PROFILE` in `.env`)

| Profile | Target Use Case | Cloud Cost Footprint | What Is Provisioned |
| :--- | :--- | :---: | :--- |
| **`lite`** *(Tier 0)* | Small greenfield teams, local evaluation, or offline PoCs | **\$0 / mo** *(0 cloud resources)* | Local Lean Core Rules, 10 consolidated skills, auto-registered fail-closed `PreToolUse` hooks, non-destructive `AGENTS.md`, local skill/seed/SDD linters. |
| **`standard`** *(Tier 1 — Default)* | General enterprise engineering teams (Greenfield & Brownfield) | Regional Non-Prod / Prod | Tier 0 + **23-API brand-new project bootstrap** + **Cloud Build** (SLSA L3 + Dual-Mode SAST) + **Cloud Spanner Enterprise** (`100` PU Non-Prod / `1,000` PU Prod, DDL `01`–`06`) + **Cloud Run** (Always-warm Unified MCP `/mcp`, HITL API + Direct IAP UI, 3x Per-Persona Toolboxes, `roles/monitoring.metricWriter`) + **Vertex AI `agent_runtime`** (ADK 2.0 + `ContextCacheConfig` + live Model Armor/DLP) + **2 gVisor BYOC Sandboxes** + **Cloud KMS P-256** signed skill registry. |
| **`sovereign`** *(Tier 2 — Regulated)* | Regulated industries (PDPA, GDPR, HIPAA, PCI-DSS, SOX) | Tier 1 + ALB/WAF/CMEK | Tier 1 + automatic upgrade to **Pattern 1A** (Global External ALB + Cloud Armor OWASP Top 10 WAF + IAP), **four-eyes HITL enforcement**, **VPC-SC**, **Cloud KMS HSM CMEK**, WORM audit logs, optional zero-egress sandbox mode, and optional GKE escape hatch. |

### B. Developer IDE Wiring Modes (`ai-sdlc/scripts/wire-ide.sh`)

| Dimension | Supported Options | Behavior |
| :--- | :--- | :--- |
| **Install Scope (`--scope`)** | `user` \| `repo` *(default)* | **`user`**: Installs once globally (`~/.gemini/config/`, `~/.claude.json`, `~/.claude/settings.json`, `~/.config/Code/User/`, `~/.codex/`) so every repo inherits rules, 10 skills, hooks & `/mcp`.<br>**`repo`**: Installs into `--target-dir` (including Antigravity plugin `_agents/plugins/ai-sdlc/` + `_agents/hooks.json`) for Git-committed team templates. |
| **Target IDEs (`--ide`)** | `all` *(default)* \| `antigravity` \| `claude` \| `copilot` \| `codex` | Comma-separated selection; non-destructively preserves all existing user MCP servers, hooks, and `AGENTS.md` content. |
| **MCP Transport (`--transport` / `--use-proxy`)** | `auto` *(default)* \| `bridge` \| `http` \| `--use-proxy` | **`auto` / `bridge`** *(Zero-Proxy)*: Wires `mcp_oidc_bridge.py` (`python3` stdlib), auto-refreshing `gcloud auth print-identity-token` on every call.<br>**`--use-proxy` / `http`**: Streamable HTTP to `http://127.0.0.1:8080/mcp` for `gcloud run services proxy`. |
| **Skill Source** | Local toolkit *(default)* \| `--from-hub --kms-public-key <PEM>` | **`--from-hub`**: Pulls versioned `.zip` skill bundles from `/v1/catalog` & `/v1/skills/{name}.zip` and verifies **Cloud KMS ECDSA P-256** signatures fail-closed before extracting (with Zip-Slip protection). |
| **Lifecycle Flags** | `--lite`, `--env nonprod\|prod`, `--verify`, `--upgrade`, `--uninstall` | **`--lite`**: Offline IDE-only Tier-0 wiring (zero cloud MCP or `gcloud`).<br>**`--env`**: Auto-discovers live Cloud Run URL via `scripts/ide-wiring.json` + `gcloud`.<br>**`--verify`**: Checks live auth + `/health` + all **10 MCP tools** (or local hook/skill check in `--lite`).<br>**`--upgrade`**: Re-hydrates and prunes retired skills.<br>**`--uninstall`**: Reversibly removes only toolkit-managed entries. |

---

## 7. Governing Seed Data, Compliance Overlays & Optional Demo Data

By default, Cloud Spanner is seeded with a **Clean Production-Ready Baseline (zero fake companies or hardcoded org data)**:

- **Default `Requirements` (12 Baseline Rows):** `WAF-01`..`WAF-06`, `SAIF-PIJ`, `SAIF-EDH`, `SAIF-RAC`, `SAIF-DMS`, `SAIF-MST`, and `GOV-R13` (Rule 13 4-Step RCA). All entity tables (`Owners`, `Services`, `Apis`, `Adrs`, `Specs`, `SecurityFindings`, `DocumentChunks`, `AuditEvents`, `AuditJobs`) start empty.
- **Pre-Bootstrap Customization (`ai-sdlc/config/customer_seed/`):**
  1. Enable regulatory overlays via `COMPLIANCE_OVERLAYS=pdpa,gdpr,hipaa,pci_dss,sox,iso27001` in `.env` or `seed_manifest.yaml`.
  2. Drop corporate policy Markdown files into `custom_policies/*.md`.
  3. Pre-populate brownfield catalogs in `org_catalog/{owners,services,apis}.yaml`.
  4. Validate before deploying: `python3 scripts/validate_seed.py --seed-dir config/customer_seed --env nonprod`.
- **Optional Non-Prod Demo Data:** Set `NONPROD_SPANNER_SEED_DEMO=true` to insert synthetic RFC 2606 `.invalid` demo rows (`team-demo-platform`, `svc-demo-gateway`). **`PROD_SPANNER_SEED_DEMO=true` is hard-blocked** by both Pydantic and `spanner_sync.py`.

---

## 8. Configurable Parameters (`.env`) & How to Reconfigure

All platform settings live in **one unified `.env` file** (`Shared Core` + `NONPROD_*` + `PROD_*`), templated at **[`ai-sdlc/.env.example`](./ai-sdlc/.env.example)** and validated by **[`ai-sdlc/scripts/config_schema.py`](./ai-sdlc/scripts/config_schema.py)**. Never commit `ai-sdlc/.env` or raw secrets.

#### 1. Profile & Regional Topology *(Default: Co-Located Singapore `asia-southeast1`)*
| Variable | Default | Allowed Values / Notes |
| :--- | :--- | :--- |
| `TOOLKIT_PROFILE` | `standard` | `lite` \| `standard` \| `sovereign` (auto-enforces Pattern 1A + four-eyes + VPC-SC + CMEK when `sovereign`) |
| `ARTIFACT_REGISTRY_REPO` | `ai-sdlc-toolkit` | Regional Docker Artifact Registry repository name |
| `GCP_REGION` / `AI_REGION` | `asia-southeast1` | Primary region for Spanner/Cloud Run/Cloud Build/KMS/GCS and Vertex AI/Model Armor/DLP |
| `MODEL_LOCATION` | `global` | `global` (Gemini 4 Hydrogen/Neon) \| regional (auto-switches to `MODEL_REGIONAL_FALLBACK`) |

#### 2. Foundation Models, Thinking Levels & Agent Budgets *(Forwarded Live to `agent_runtime`)*
| Variable | Default | Notes |
| :--- | :--- | :--- |
| `MODEL_ORCHESTRATOR` / `THINKING_LEVEL_ORCHESTRATOR` | `gemini-4-hydrogen` / `LOW` | Root orchestrator & MECE intent router (`LOW` \| `MEDIUM` \| `HIGH` \| `XHIGH`) |
| `MODEL_DEEP_REASONING` / `THINKING_LEVEL_DEEP` | `gemini-4-neon` / `HIGH` | Architect GraphRAG, CodeMender & independent code reviewer |
| `MODEL_CODING_TOOL` / `THINKING_LEVEL_CODING` | `gemini-4-hydrogen` / `MEDIUM` | SDD Curator & inner `agy` coding harness |
| `MODEL_EVAL_JUDGE` / `THINKING_LEVEL_EVAL` | `gemini-4-hydrogen` / `LOW` | Split single/multi-turn eval judge (`evals/run_eval.py`) |
| `MODEL_REGIONAL_FALLBACK` / `MODEL_EMBEDDING` | `gemini-4-argon` / `gemini-embedding-001` | Regional fallback + content-hash-cached 768-dim Spanner embeddings |
| `AGENT_MAX_STEPS` / `AGENT_MAX_FIX_ROUNDS` | `25` / `3` | Hard SAIF `DMS` loop bounds (`RunConfig.max_llm_calls` + fix rounds) |
| `SANDBOX_EXEC_TIMEOUT_SEC` | `300` | gVisor process-group execution timeout (seconds) |

#### 3. Zero-Trust Security, Compliance Overlays & Runtime Sizing *(Active Live)*
| Variable | Default | Notes |
| :--- | :--- | :--- |
| `INGRESS_PATTERN` | `1B` | `1B` (**Live:** Direct Cloud Run IAP/IAM) \| `1A` (Cloud Armor + internal LB; full Global ALB/NEG **[Pending]**) \| `2` (**[Pending]**) |
| `IAP_ALLOWED_PRINCIPALS` | `group:engineering@example.com` | Comma-separated `user:` / `group:` principals (**`allUsers` / `allAuthenticatedUsers` strictly rejected**) |
| `ENABLE_CMEK` | `false` | Provisions KMS CMEK key; auto-forced `true` in `sovereign` |
| `COMPLIANCE_OVERLAYS` | *(empty)* | Comma-separated: `pdpa,gdpr,hipaa,pci_dss,sox,iso27001` |
| `SPANNER_EDITION` | `ENTERPRISE` | `ENTERPRISE` \| `ENTERPRISE_PLUS` |
| `CLOUD_RUN_CPU` / `CLOUD_RUN_MEMORY` / `MIDDLEWARE_CACHE_TTL_SEC` | `1` / `1Gi` / `60` | Container limits & catalog cache TTL (`ai-sdlc-mcp-middleware` enforces `min_instance_count >= 1` & `cpu_idle = false` for async LRO durability) |
| `ENABLE_AGENT_AUTONOMOUS_CODER` / `ENABLE_AGENT_CODEMENDER` | `true` / `false` | Toggles Agent 4 (`autonomous_coder`) and live `cm` CLI (`security_codemender` stays active in Spanner/SAIF audit mode when `false`) |
| `ENABLE_SPANNER_DUAL_PATH_WRITE` | `true` | `true` = Cloud Build + Agent 2 HITL `PROPOSED` writes; `false` = Cloud Build only |
| `SECRET_NAME_HITL_HMAC` | `ai-sdlc-hitl-signing-key` | Secret Manager base ID (`<name>-<env>`, never raw secret values) |
| `COST_CENTER` / `OWNER_TEAM` / `ALERT_NOTIFICATION_CHANNEL` | `platform-engineering` / `platform-ai-sdlc` / *(empty)* | FinOps labels + Cloud Monitoring SLO alert channel |

#### 4. Environment-Isolated Blocks (`NONPROD_*` and `PROD_*`)
Each environment defines strictly isolated namespaces (validated against collision): `*_GCP_PROJECT`, `*_DEPLOYMENT_ID`, `*_SPANNER_INSTANCE`, `*_SPANNER_DATABASE`, `*_SPANNER_PU` (`100` Non-Prod / `1000` Prod), `*_SPANNER_SEED_DEMO`, `*_MIN_INSTANCES` (`0` for scale-to-zero toolboxes/UI in Non-Prod; middleware always `>= 1` with `cpu_idle=false`), `*_MAX_INSTANCES`, `*_REQUIRE_KMS_SIGNATURE`, `*_MIDDLEWARE_SERVICE_NAME`, `*_HITL_SERVICE_NAME`, `*_AGENT_RESOURCE_NAME`.

#### 5. Org-Managed / Future Extension Parameters *(Validated & Rendered; Org-Level IaC Pending)*
`ENABLE_VPC_SC`, `ENABLE_SANDBOX_ZERO_EGRESS`, `ENABLE_GKE_SANDBOX_ESCAPE_HATCH`, `SPANNER_SSD_TO_HDD_SPILL_DAYS`, `SPANNER_AUDIT_TTL_DAYS`, `MONTHLY_BUDGET_USD`, `*_PROVISIONED_THROUGHPUT_GSUS`, and `SCM_*` / `GITHUB_REPO` / `SECRET_NAME_SCM_TOKEN`.

### Reconfigure & Redeploy Commands
```bash
cd ai-sdlc
cp .env.example .env && $EDITOR .env
python3 scripts/render_env_config.py --env .env
./scripts/deploy.sh --env nonprod --dry-run
./scripts/deploy.sh --env nonprod          # Brand-new project bootstrap + Cloud Build + Infra Manager + Spanner + Agent Engine
./scripts/deploy.sh --env prod             # Promote via reviewed PR to `prod`
```

---

## 9. Multi-Repo `specs/` 2-Speed Sync & Externalized HITL Phase Gates

### A. Structured Frontmatter, Multi-Branch Isolation & 2-Speed Sync (Zero Spanner IAM in App Repos)
- **Rich YAML Frontmatter:** Every doc in `specs/{discovery,baseline,features,plan}/` starts with standardized frontmatter (`spec_id`, `repo`, `spec_kind`, `workload_type`, `lifecycle_status`, `owner_id`, `owner_email`, `services`, rich `apis` objects with explicit `service_id`/`method`/`path`, `calls_apis`, `depends_on`, `adrs`, `requirements`).
- **Speed 1 — Post-Merge Authoritative Sync (`POST /v1/specs/sync` + `DELETE /v1/specs/branch`):** The canonical 10-stage [`cloudbuild.app-template.yaml`](./ai-sdlc/ci/cloudbuild.app-template.yaml) (also bundled in `skills/ai_sdlc/examples/cloudbuild.app-template.yaml`, `timeout: "2400s"`, Step 2 `timeout: "1800s"`) or [`scripts/sync-specs.sh`](./ai-sdlc/scripts/sync-specs.sh) posts merged `specs/` (+ `docs/*architecture*.md` & `docs/codemender-*.md` via `--include-docs`) via OIDC (`roles/run.invoker` only, **zero Spanner IAM**):
  - Auto-registers `Owners` (upgrading `@example.invalid` placeholders when `owner_email` is supplied), `Services`, `Apis` (preserving curated `org_catalog` rows), `SpecDefinesService`, `ServiceCallsApi`, `ServiceDependsOnService`, `AdrGovernsApi`, `ReqAppliesToService`, `ReqAppliesToApi`, `ChunkEntityMentions`, and content-hash-cached 768-dim embeddings.
  - Isolates feature branches as `<repo>@<branch>::<spec_id>` (`PROPOSED`, branch-scoped orphan pruning, auto-cleaned on PR merge via `merged_branch` or `DELETE /v1/specs/branch`), while `main`/`master`/`prod` use canonical `<repo>::<spec_id>` (`ACTIVE`, auto-promoted from `DRAFT` once `GATE_2_OPERATION` is `APPROVED`).
- **Speed 2 — Pre-Merge Draft Sync (`propose_adr_or_spec_sync`):** IDE agents draft `PROPOSED` ADRs/Specs + `HITL_PROPOSAL` records without mutating `ACTIVE` graph nodes.

### B. Externalized HITL Inter-Phase Gates & Anti-Self-Approval (`SAIF RAC`)
- **Inside a phase** *(requirements Q&A, brownfield triage, Rule 13 RCA)*: fast local IDE `ask_question`.
- **Across every inter-phase boundary** (`GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, `GATE_3_PROD_DEPLOY`):
  1. Compute tamper-evident SHA-256 (binding `artifacts/*.xml\|json` test/eval reports on `GATE_2_OPERATION` & `GATE_3_PROD_DEPLOY`): `validate_sdlc_gate.py --compute-gate-hash <GATE_STAGE>`
  2. Open proposal via MCP `open_phase_gate` → returns 1-click SSO Approval UI URL (`/ui/approve/{id}`) + `./scripts/hitl-approve.sh <id>` (`policy_guard.py` blocks agents from self-approving).
  3. Approving an `ADR_PROPOSAL` atomically promotes `Adrs.lifecycle_status` → `ACCEPTED` in the same Spanner transaction as `AuditEvents`.
  4. Verify in IDE or Cloud Build: `validate_sdlc_gate.py --verify-hitl-gate <GATE_STAGE> --proposal-id <ID>` (post-approval edits trigger `TAMPERED_REAPPROVAL_REQUIRED`; `sovereign`/`prod` enforces four-eyes control).

---

## 10. Local Verification & Testing
```bash
cd ai-sdlc
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v                                                                  # 72 Unit + Hypothesis PBT tests
.venv/bin/ruff check scripts/ spanner/ services/ agents/ sandboxes/ distribution/ evals/ tests/  # Lint + Bandit S-rules
.venv/bin/python scripts/validate_skills_and_plugins.py                              # Audit all 10 skills
./scripts/verify_zero_residual.sh --env nonprod --dry-run                            # Zero-residual teardown audit
```

See **[`ai-sdlc/README.md`](./ai-sdlc/README.md)** for full step-by-step developer onboarding (Paths A–D, `--from-hub`, manual `curl` verification, Cloud Build worker SA IAM) and **[`ai-sdlc/AGENTS.md`](./ai-sdlc/AGENTS.md)** for the AI-SDLC operating manual.
