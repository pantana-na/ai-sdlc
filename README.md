# Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)

A self-contained, industry-agnostic, region-parameterized **AI-Driven Software Development Lifecycle (AI-SDLC)** platform designed to deploy into **any brand-new or existing Google Cloud project** via **Google Cloud Build** and **Terraform Infrastructure Manager**.

---

## 1. What It Is

The **Enterprise AI-SDLC Toolkit** (packaged under **[`./ai-sdlc/`](./ai-sdlc/)**) combines **3-Phase AI-SDLC & Spec-Driven Development (SDD)** governance, **[Google Cloud Well-Architected Framework (WAF — 6 Pillars)](https://docs.cloud.google.com/architecture/framework)**, and **[Google Secure AI Framework (SAIF / SAIF 2.0)](https://safety.google/intl/en/safety/saif/)** into a single redeployable platform:

- **Governing Knowledge Plane (Cloud Spanner Enterprise — `SdlcGraph`):** Stores authoritative WAF 6 Pillars, SAIF 2.0 controls, optional regulatory overlays, customer org policies, ADRs, Services, APIs, Specs, CodeMender SecurityFindings, and `DocumentChunks` with ISO GQL (`MATCH TRAIL`), `ScaNN` 768-dim vector search, full-text RRF hybrid retrieval, and FGAC (`SQL SECURITY INVOKER`) views.
- **Lean Core Static Rules + 10 Consolidated Skills:** Local IDE rules hold only the compact **Core SDLC & Safety Constitution** ([`core_sdlc_and_safety_constitution.md`](./ai-sdlc/_agents/rules/core_sdlc_and_safety_constitution.md) — 3-Phase gates, Rule 13 4-Step RCA, hard safety rails), eliminating IDE context bloat while dynamic policies live in Cloud Spanner (with a compact degraded-mode fallback for Tier-0 / offline use).
- **4 Risk-Partitioned ADK 2.0 Agents (All Gemini 4) on Vertex AI `agent_runtime`:**
  1. **Architect & GraphRAG Agent** *(Read-Only IAM, `gemini-4-neon`)* — WAF/SAIF compliance & multi-hop API blast radius.
  2. **SDD & Knowledge Curator Agent** *(Dual-Path Write + Externalized HITL, `gemini-4-hydrogen`)* — drafts `PROPOSED` ADRs/Specs behind human approval.
  3. **Security & CodeMender Agent** *(`security-sandbox` `cm find/verify/fix` + Spanner findings, `gemini-4-neon`)* — SAIF 15-Risk audit & HITL patch gating.
  4. **Autonomous Coding Agent (`agy_harness`)** *(`coding-sandbox` + parallel `pytest`/`hypothesis`/`ruff` + separate `gemini-4-neon` reviewer, PR-only output)*.
- **Zero-Trust Cloud Run Plane (`cloud_run` — Zero `allUsers`):**
  - **Unified MCP Gateway & KMS-Signed Marketplace Middleware (`/mcp`):** Exposes all **9 MCP tools** (`search_catalog`, `load_verified_skill`, `query_governing_policies`, `analyze_blast_radius`, `propose_adr_or_spec_sync`, `run_codemender_audit`, `run_autonomous_pr_task`, `open_phase_gate`, `get_hitl_approval_status` — `approve` is **never** exposed via MCP) connected live to the 3 per-persona MCP Toolboxes, `agent_runtime`, and the HITL Gate, plus `POST /v1/specs/sync` (Zero-Spanner-IAM multi-repo spec sync with Model Armor/DLP screening, content-hash-cached 768-dim embeddings & orphan chunk pruning), `GET /v1/catalog`, `GET /v1/skills/{name}.zip` (`X-AI-SDLC-KMS-Signature`), and `GET /v1/kms/public-key`.
  - **3 Isolated Per-Persona Cloud Run MCP Toolbox Services:** `impact-analyst`, `sdd-curator`, and `security-auditor`, actively routed over MCP JSON-RPC (`/mcp` + OIDC) with per-persona least-privilege Service Accounts and per-secret YAMLs.
  - **Externalized HITL Policy Gate (API + Dedicated Direct Cloud Run IAP Approval UI):** Splits cleanly into `ai-sdlc-hitl-gate-<env>` (Cloud Run IAM API for MCP `open_phase_gate`, `get_hitl_approval_status`, CI `--verify-hitl-gate`, and `./scripts/hitl-approve.sh`) and `ai-sdlc-hitl-gate-<env>-ui` (**Direct Cloud Run IAP `iap_enabled = true`** + `roles/iap.httpsResourceAccessor` for `IAP_ALLOWED_PRINCIPALS`, scale-to-zero \$0 idle, 1-click Google Sign-In SSO directly in Chrome). Both share Secret Manager `HITL_HMAC_SECRET` and Cloud Spanner `AuditEvents`, enforcing tamper-evident `payload_sha256` across `GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, and `GATE_3_PROD_DEPLOY` with profile-aware strictness (`lite` local fallback / `standard` audited / `sovereign`+`prod` four-eyes control).
- **4-Point SAIF 2.0 Defense-in-Depth:** Live Google Cloud Model Armor (`sanitizeUserPrompt` / `sanitizeModelResponse`) + bound Cloud DLP (`sdpSettings`) across `before_agent`, `before_model`, `after_tool` (Indirect PIJ), and `after_model` (URL allowlist), plus **Dual-Mode CI SAST** (`cm find` when allowlisted, or explicit `SAST_MODE=FALLBACK_STATIC` via Ruff Bandit `--select S` + optional `semgrep`/`trivy`), **SLSA Level 3** provenance via Container Analysis, and **Cloud KMS ECDSA P-256** skill signing.
- **1-Command 4-IDE Wiring (`wire-ide.sh` / `hub_sync.py`):** Atomically wires **Google Antigravity**, **Claude Code**, **VS Code / GitHub Copilot**, and **OpenAI Codex** with auto-registered fail-closed `PreToolUse` hooks, non-destructive `AGENTS.md` managed blocks, and a zero-dependency Stdio-to-HTTP OIDC bridge (`mcp_oidc_bridge.py`).

> **Architecture Diagrams:** See [`ai-sdlc/docs/ai-sdlc-toolkit-architecture.md`](./ai-sdlc/docs/ai-sdlc-toolkit-architecture.md) (Mermaid) and [`ai-sdlc/docs/ai-sdlc-toolkit-architecture.html`](./ai-sdlc/docs/ai-sdlc-toolkit-architecture.html) (standalone dark-themed SVG).

---

## 2. Supported Installation & Deployment Modes

### A. Cloud Infrastructure Profiles (`TOOLKIT_PROFILE` in `.env`)

| Profile | Target Use Case | Cloud Cost Footprint | What Is Provisioned |
| :--- | :--- | :---: | :--- |
| **`lite`** *(Tier 0)* | Small greenfield teams, local evaluation, or offline PoCs | **\$0 / mo** *(0 cloud resources)* | Local Lean Core Rules, 10 consolidated skills, auto-registered fail-closed `PreToolUse` hooks, non-destructive `AGENTS.md`, local skill/seed/SDD linters. |
| **`standard`** *(Tier 1 — Default)* | General enterprise engineering teams (Greenfield & Brownfield) | Regional Non-Prod / Prod | Tier 0 + **23-API brand-new project bootstrap** + **Cloud Build** (SLSA L3 + Dual-Mode SAST) + **Cloud Spanner Enterprise** (`100` PU Non-Prod / `1,000` PU Prod) + **Cloud Run** (Unified MCP `/mcp`, HITL Gate, 3x Per-Persona MCP Toolboxes, Zero-Trust IAM/IAP) + **Vertex AI `agent_runtime`** (ADK 2.0 + live Model Armor + Cloud DLP) + **2 gVisor BYOC Sandboxes** + **Cloud KMS P-256** signed skill registry. |
| **`sovereign`** *(Tier 2 — Regulated)* | Regulated industries (any sector: PDPA, GDPR, HIPAA, PCI-DSS, SOX) | Tier 1 + ALB/WAF/CMEK | Tier 1 + automatic upgrade to **Pattern 1A** (Global External ALB + Cloud Armor OWASP Top 10 WAF + IAP), **VPC Service Controls (VPC-SC)**, **Cloud KMS HSM CMEK**, WORM audit logs, optional zero-egress sandbox mode, and optional GKE Agent Sandbox escape hatch. |

### B. Developer IDE Wiring Modes (`ai-sdlc/scripts/wire-ide.sh`)

| Dimension | Supported Options | Behavior |
| :--- | :--- | :--- |
| **Install Scope (`--scope`)** | `user` \| `repo` *(default)* | **`user`**: Installs once globally on a developer's laptop (`~/.gemini/config/`, `~/.claude.json`, `~/.claude/settings.json`, `~/.config/Code/User/`, `~/.codex/`) so every repo inherits rules, skills, hooks & `/mcp` automatically.<br>**`repo`**: Installs into `--target-dir` (including a native Antigravity plugin at `_agents/plugins/ai-sdlc/` + `_agents/hooks.json`) for Git-committed team templates. |
| **Target IDEs (`--ide`)** | `all` *(default)* \| `antigravity` \| `claude` \| `copilot` \| `codex` | Comma-separated selection; merges non-destructively while preserving all existing user MCP servers, user hooks, and user `AGENTS.md` content. |
| **MCP Transport (`--transport` / `--use-proxy`)** | `auto` *(default)* \| `bridge` \| `http` \| `--use-proxy` | **`auto` / `bridge`** *(Zero-Proxy)*: Wires `mcp_oidc_bridge.py` (`command: "python3"`), which auto-refreshes `gcloud auth print-identity-token` on every call—no open proxy terminal required.<br>**`--use-proxy` / `http`**: Wires Streamable HTTP to `http://127.0.0.1:8080/mcp` for use with `gcloud run services proxy`. |
| **Skill Source** | Local toolkit *(default)* \| `--from-hub --kms-public-key <PEM>` | **`--from-hub`**: Pulls versioned `.zip` skill bundles directly from the deployed `/v1/catalog` & `/v1/skills/{name}.zip` endpoints and verifies their **Cloud KMS ECDSA P-256** signatures fail-closed before extracting (with Zip-Slip protection). |
| **Lifecycle Flags** | `--lite`, `--env nonprod\|prod`, `--verify`, `--upgrade`, `--uninstall` | **`--lite`**: Offline IDE-only Tier-0 wiring (rules, 10 skills, `AGENTS.md`, `policy_guard.py` hooks — zero cloud MCP or `gcloud` required; skips/prunes managed MCP entries and runs local self-test on `--verify`).<br>**`--env`**: Auto-discovers live Cloud Run URL via `scripts/ide-wiring.json` + `gcloud`.<br>**`--verify`**: Checks `gcloud` auth + live `/health` + live `POST /mcp` (`tools/list`), or local hook/skill check in `--lite`.<br>**`--upgrade`**: Re-hydrates and cleanly prunes retired managed skills.<br>**`--uninstall`**: Reversibly removes **only** toolkit-managed MCP keys, hooks, scripts, skills & `AGENTS.md` blocks. |

---

## 3. Governing Seed Data, Compliance Overlays & Optional Mock/Demo Data

By default, Cloud Spanner is seeded with a **Clean Production-Ready Baseline (zero fake sample companies or hardcoded org data)**:

### Default Baseline Seeded Into Cloud Spanner (`Requirements` = 12 Rows)
- **6 Google Cloud WAF Pillars:** `WAF-01` (Operational Excellence) through `WAF-06` (Sustainability & GreenOps)
- **5 Core Google SAIF 2.0 Controls:** `SAIF-PIJ`, `SAIF-EDH`, `SAIF-RAC`, `SAIF-DMS`, `SAIF-MST`
- **1 Core AI-SDLC Governance Mandate:** `GOV-R13` (Rule 13: Mandatory 4-Step RCA & Zero Fake Fallbacks)
- All entity catalog tables (`Owners`, `Services`, `Apis`, `Adrs`, `Specs`, `SecurityFindings`, `DocumentChunks`, `AuditEvents`) start at **0 rows** until you add your organization's catalog or merge specs via CI/CD.

### Customizing Policies & Org Catalog Before Bootstrap (`ai-sdlc/config/customer_seed/`)
Edit any of these Git-tracked files **before** running `./scripts/deploy.sh`:
1. **Activate Regulatory Overlays:** Edit [`ai-sdlc/config/customer_seed/seed_manifest.yaml`](./ai-sdlc/config/customer_seed/seed_manifest.yaml) or set `COMPLIANCE_OVERLAYS=pdpa,gdpr,hipaa,pci_dss,sox,iso27001` in `.env` (6 industry-agnostic overlay packs live under `ai-sdlc/config/customer_seed/overlays/`).
2. **Add Custom Organization Policies:** Drop Markdown policy documents into `ai-sdlc/config/customer_seed/custom_policies/*.md` (automatically chunked & ingested into `DocumentChunks`).
3. **Pre-Populate Existing Services & APIs (Brownfield / Greenfield):** Fill in `ai-sdlc/config/customer_seed/org_catalog/{owners,services,apis}.yaml`.
4. **Validate Before Deploying:**
   ```bash
   cd ai-sdlc
   python3 scripts/validate_seed.py --seed-dir config/customer_seed --env nonprod
   ```
   *(Blocks accidental secrets, invalid severities, broken foreign keys, and demo data in production.)*

### Optional Non-Prod Mock / Demo Data (`NONPROD_SPANNER_SEED_DEMO`)
If you want synthetic sample rows to test GraphRAG / blast-radius queries in a **Non-Prod sandbox**:
- Set **`NONPROD_SPANNER_SEED_DEMO=true`** in `ai-sdlc/.env` (or pass `--seed-demo` to `spanner/sync/spanner_sync.py --env nonprod`).
- **What Mock Data It Inserts (Strictly Synthetic, `.invalid` RFC 2606 Domains):**
  - `Owners`: `team-demo-platform` (`Demo Platform Team`, `demo-platform@example.invalid`)
  - `Services`: `svc-demo-gateway` (`Demo API Gateway`, `TIER_1`, `HIGH`, SLA `99.9%`)
- **Production Safety Guardrail:** Setting **`PROD_SPANNER_SEED_DEMO=true`** (or running `spanner_sync.py --env prod --seed-demo`) is **hard-blocked** by both Pydantic schema validation (`config_schema.py`) and `spanner_sync.py`.

---

## 4. Configurable Parameters (`.env`) & How to Reconfigure

All platform configuration is centralized in **one unified `.env` file** (`Shared Core` + `NONPROD_*` + `PROD_*`), templated at **[`ai-sdlc/.env.example`](./ai-sdlc/.env.example)** and validated by Pydantic ([`ai-sdlc/scripts/config_schema.py`](./ai-sdlc/scripts/config_schema.py)).

> **Never commit `ai-sdlc/.env` or place raw secrets inside it.** Secret variables hold Google Cloud Secret Manager *resource names* only.

### Parameter Reference

#### 1. Profile & Regional Topology *(Default: Co-Located Singapore `asia-southeast1`)*
| Variable | Default | Allowed Values / Notes |
| :--- | :--- | :--- |
| `TOOLKIT_PROFILE` | `standard` | `lite` \| `standard` \| `sovereign` (auto-enforces Pattern 1A + VPC-SC + CMEK when `sovereign`) |
| `ARTIFACT_REGISTRY_REPO` | `ai-sdlc-toolkit` | Regional Docker Artifact Registry repository name |
| `GCP_REGION` | `asia-southeast1` | Primary region for Spanner, Cloud Run, Cloud Build, AR, KMS, Secrets & GCS |
| `AI_REGION` | `asia-southeast1` | Region for Vertex AI `agent_runtime`, Sandboxes, Model Armor & DLP |
| `MODEL_LOCATION` | `global` | `global` (Gemini 4 Hydrogen/Neon) \| regional (e.g., `asia-southeast1` — auto-switches to `MODEL_REGIONAL_FALLBACK`) |

#### 2. Foundation Models, Thinking Levels & Agent Budgets *(Forwarded Live to `agent_runtime`)*
| Variable | Default | Notes |
| :--- | :--- | :--- |
| `MODEL_ORCHESTRATOR` / `THINKING_LEVEL_ORCHESTRATOR` | `gemini-4-hydrogen` / `LOW` | Root orchestrator & MECE intent router (`LOW` \| `MEDIUM` \| `HIGH` \| `XHIGH`) |
| `MODEL_DEEP_REASONING` / `THINKING_LEVEL_DEEP` | `gemini-4-neon` / `HIGH` | Architect GraphRAG, CodeMender & independent code reviewer |
| `MODEL_CODING_TOOL` / `THINKING_LEVEL_CODING` | `gemini-4-hydrogen` / `MEDIUM` | SDD Curator & inner `agy` coding harness |
| `MODEL_EVAL_JUDGE` / `THINKING_LEVEL_EVAL` | `gemini-4-hydrogen` / `LOW` | Split single/multi-turn eval judge (`evals/run_eval.py`) |
| `MODEL_REGIONAL_FALLBACK` | `gemini-4-argon` | Auto-selected if `MODEL_LOCATION != global` |
| `MODEL_EMBEDDING` | `gemini-embedding-001` | **Active Live:** Computes content-hash-cached 768-dim vectors in `spanner_sync.py` & `POST /v1/specs/sync` (skips unchanged chunks) |
| `AGENT_MAX_STEPS` / `AGENT_MAX_FIX_ROUNDS` | `25` / `3` | Hard SAIF `DMS` loop bounds (`RunConfig.max_llm_calls` + fix rounds) |
| `SANDBOX_EXEC_TIMEOUT_SEC` | `300` | gVisor process-group execution timeout (seconds) |

#### 3. Zero-Trust Security, Compliance Overlays & Runtime Sizing *(Active Live)*
| Variable | Default | Notes |
| :--- | :--- | :--- |
| `INGRESS_PATTERN` | `1B` | `1B` (**Live:** Direct Cloud Run IAP/IAM) \| `1A` (Cloud Armor + internal LB ingress; full Global ALB/NEG **[Pending]**) \| `2` (**[Pending]**) |
| `IAP_ALLOWED_PRINCIPALS` | `group:engineering@example.com` | Comma-separated `user:` / `group:` principals granted `roles/run.invoker` (**`allUsers` / `allAuthenticatedUsers` strictly rejected**) |
| `ENABLE_CMEK` | `false` | Provisions KMS CMEK key; auto-forced `true` when `TOOLKIT_PROFILE=sovereign` |
| `COMPLIANCE_OVERLAYS` | *(empty)* | Comma-separated: `pdpa,gdpr,hipaa,pci_dss,sox,iso27001` (rendered into `spanner/seed_effective.yaml` and automatically unioned with `config/customer_seed/seed_manifest.yaml` during Cloud Build) |
| `SPANNER_EDITION` | `ENTERPRISE` | `ENTERPRISE` \| `ENTERPRISE_PLUS` |
| `CLOUD_RUN_CPU` / `CLOUD_RUN_MEMORY` / `MIDDLEWARE_CACHE_TTL_SEC` | `1` / `1Gi` / `60` | Cloud Run container limits & single-flight catalog cache TTL |
| `ENABLE_AGENT_AUTONOMOUS_CODER` | `true` | Enables Agent 4 (`autonomous_coder` / `coding-sandbox`) |
| `ENABLE_AGENT_CODEMENDER` | `false` | Toggles live `cm find/verify/fix` CLI (`security_codemender` stays active in Read-Only Audit / `SAST_MODE=FALLBACK_STATIC` mode when `false`) |
| `ENABLE_SPANNER_DUAL_PATH_WRITE` | `true` | `true` = Cloud Build + Agent 2 HITL `PROPOSED` writes; `false` = Cloud Build only |
| `SECRET_NAME_HITL_HMAC` | `ai-sdlc-hitl-signing-key` | Secret Manager base ID for HITL HMAC signing key (`<name>-<env>`, never raw secret values) |
| `COST_CENTER` / `OWNER_TEAM` | `platform-engineering` / `platform-ai-sdlc` | FinOps resource labels across Cloud Run, Spanner, GCS & Model Armor |
| `ALERT_NOTIFICATION_CHANNEL` | *(empty)* | Optional Cloud Monitoring notification channel ID attached to the Cloud Run P50 latency SLO alert policy |

#### 4. Pending / Org-Managed Parameters *(Validated & Rendered; Terraform/Runtime Wiring Pending)*
These parameters are validated by `config_schema.py` and rendered into downstream config files for org-level IaC/GitOps extension, but do **not** yet provision GCP resources automatically:

| Variable(s) | Default | Status / Notes |
| :--- | :--- | :--- |
| `ENABLE_VPC_SC` | `false` | **[Pending / Org-Managed]** Auto-forced `true` in `sovereign`; VPC-SC perimeters require Org-level Access Context Manager IAM outside project Terraform. |
| `ENABLE_SANDBOX_ZERO_EGRESS` / `ENABLE_GKE_SANDBOX_ESCAPE_HATCH` | `false` / `false` | **[Pending]** Sovereign allowlist-only Cloud NAT & ADR-04 GKE Autopilot escape-hatch Terraform modules. |
| `SPANNER_SSD_TO_HDD_SPILL_DAYS` / `SPANNER_AUDIT_TTL_DAYS` | `30` / `90` | **[Pending]** Currently static (`30d` / `90 DAY`) in `spanner/ddl/01_sdlc_graph.sql`. |
| `MONTHLY_BUDGET_USD` | `2000` | **[Pending / Org-Managed]** Requires Org Billing Account ID to provision `google_billing_budget`. |
| `NONPROD_PROVISIONED_THROUGHPUT_GSUS` / `PROD_PROVISIONED_THROUGHPUT_GSUS` | `0` / `0` | **[Pending]** `0` = PayGo; Vertex AI Provisioned Throughput reservation resource pending. |
| `SCM_PROVIDER`, `SCM_CONNECTION_NAME`, `GITHUB_REPO`, `NONPROD_BRANCH`, `PROD_BRANCH`, `SECRET_NAME_SCM_TOKEN` | `github` / `main` / `prod` | **[Pending]** Metadata for automated Cloud Build 2nd Gen GitHub/GitLab triggers (deploy via `deploy.sh` or external trigger today). |

#### 5. Environment-Isolated Blocks (`NONPROD_*` and `PROD_*`)
Every environment defines its own strictly isolated namespace (validated so Non-Prod and Prod can never collide):
- `*_GCP_PROJECT`, `*_DEPLOYMENT_ID`, `*_SPANNER_INSTANCE`, `*_SPANNER_DATABASE`
- `*_SPANNER_PU` (`100` Non-Prod / `1000` Prod — must be valid Spanner increments: `100..900` by 100 or multiples of `1000`)
- `*_SPANNER_SEED_DEMO` (`false` default; `PROD_SPANNER_SEED_DEMO=true` is hard-blocked)
- `*_MIN_INSTANCES` (`0` Non-Prod scale-to-zero / `1` Prod warm) & `*_MAX_INSTANCES` (`3` / `10`)
- `*_REQUIRE_KMS_SIGNATURE` (`true`)
- `*_MIDDLEWARE_SERVICE_NAME`, `*_HITL_SERVICE_NAME`, `*_AGENT_RESOURCE_NAME`

### How to Reconfigure & Redeploy
```bash
cd ai-sdlc

# 1. Copy template (first time) and edit your target region, project IDs, models, profile & overlays
cp .env.example .env
$EDITOR .env

# 2. Validate & compile .env into Terraform tfvars, Cloud Build substitutions,
#    agents-cli-manifest.yaml, spanner/seed_effective.yaml & scripts/ide-wiring.json
python3 scripts/render_env_config.py --env .env

# 3. Validate customer_seed overlays & dry-run deployment preflight
./scripts/deploy.sh --env nonprod --dry-run

# 4. Deploy (bootstraps brand-new projects: 23 APIs, AR, KMS, Secrets, Buckets, IAM,
#    Cloud Build SLSA L3, Infrastructure Manager, Spanner DDL/Sync, KMS skill signing & agent_runtime)
./scripts/deploy.sh --env nonprod
# Promote to production via reviewed PR to `prod`:
./scripts/deploy.sh --env prod
```

---

## 5. Quickstart: Fresh Developer Laptop Setup (No Admin Setup or `.env` Required)

Everyday developers do **not** run `deploy.sh` or touch `.env`. Ask your Platform Admin to add your Google account/group to `IAP_ALLOWED_PRINCIPALS` (`roles/run.invoker` only) and share your `LIVE_MCP_URL`, then run:

```bash
# 1. Authenticate with your corporate Google account (requires git, python3 >= 3.11, gcloud CLI)
gcloud auth login

# 2. Clone the toolkit repo
git clone https://github.com/pantana-na/ai-sdlc.git
cd ai-sdlc/ai-sdlc

# 3. Wire all 4 IDEs globally ONCE (--scope user) using the zero-proxy OIDC bridge
#    and immediately verify live auth + /health + all 9 MCP tools:
./scripts/wire-ide.sh \
  --scope user \
  --ide all \
  --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp" \
  --verify

# Or run 100% offline / IDE-only (--lite, $0 cloud, no gcloud or GCP project required):
./scripts/wire-ide.sh --lite --scope repo --target-dir /path/to/your-app-repo --ide all --verify

# Upgrade later (re-hydrates & prunes retired skills cleanly):
git pull && ./scripts/wire-ide.sh --scope user --ide all --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp" --upgrade --verify

# Uninstall cleanly (removes only toolkit-managed entries; preserves user MCP servers, hooks & AGENTS.md):
./scripts/wire-ide.sh --scope user --uninstall
```

---

## 6. Multi-Repo `specs/` 2-Speed Sync & Externalized HITL Phase Gates

### A. Structured `specs/` Frontmatter, Multi-Branch Isolation & 2-Speed Sync (Zero Spanner IAM in App Repos)
- **Git is the Single Source of Truth:** For empty greenfield repos, initialize the repository on GitHub/GitLab with a `README.md` first so `main` exists as the protected default branch from day 0 before cutting `feat/*` PR branches. Running `validate_sdlc_gate.py --init` scaffolds slim `specs/{discovery,baseline,features,plan}/` folders (templates stay inside the `ai-sdlc` skill bundle, never duplicated into app repos). Every spec file starts with standardized YAML frontmatter (`spec_id`, `repo`, `spec_kind`, `workload_type`, `lifecycle_status`, `owner_id`, `services`, `apis` [strings or rich objects], optional `calls_apis`, `requirements`).
- **Speed 1 — Post-Merge Authoritative Sync (`POST /v1/specs/sync` + `DELETE /v1/specs/branch`):** App CI ([`ai-sdlc/ci/cloudbuild.app-template.yaml`](./ai-sdlc/ci/cloudbuild.app-template.yaml)) or [`ai-sdlc/scripts/sync-specs.sh`](./ai-sdlc/scripts/sync-specs.sh) (auto-detecting current Git branch & commit SHA, with optional `--include-docs` & `--merged-branch`) posts merged `specs/` to Unified MCP Middleware via OIDC (`roles/run.invoker` only, **zero Cloud Spanner IAM**).
  - **Auto-Registered Graph Nodes & Edges:** Populates `Owners`, `Services`, `Apis` (insert-or-merge preserving curated `org_catalog` rows), `SpecDefinesService`, `ServiceCallsApi` (lighting up ISO GQL `analyze_blast_radius` across repos), `ReqAppliesToService`, `ReqAppliesToApi`, `ChunkEntityMentions`, and content-hash-cached 768-dim `gemini-embedding-001` embeddings.
  - **Multi-Branch Isolation & Cleanup:** `main`/`master`/`prod` use canonical `<repo>::<spec_id>` keys (`ACTIVE`, auto-promoted from `DRAFT` once `GATE_2_OPERATION` is `APPROVED`); feature branches isolate as `<repo>@<branch>::<spec_id>` (`PROPOSED`) with branch-scoped orphan pruning and automatic cleanup via `merged_branch` or `DELETE /v1/specs/branch`. MCP Toolbox `search_spec_chunks` defaults to `main`/`master`/`prod` (excluding unmerged feature branches unless explicitly requested).
- **Speed 2 — Pre-Merge Draft Sync (`propose_adr_or_spec_sync`):** During Phase 2, IDE agents write `PROPOSED` ADRs/Specs + `HITL_PROPOSAL` audit records without mutating `ACTIVE` graph nodes.

### B. Externalized HITL Inter-Phase Gates & Anti-Self-Approval (`SAIF RAC`)
- **Inside a phase** *(requirements Q&A, brownfield triage, Rule 13 RCA)*: fast local IDE `ask_question`.
- **Across every inter-phase boundary** (`GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, `GATE_3_PROD_DEPLOY`):
  1. Compute deterministic artifact SHA-256: `python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --compute-gate-hash <GATE_STAGE>`
  2. Open tamper-evident gate via MCP `open_phase_gate` (persists `PROPOSED_AWAITING_HITL` in Spanner and returns the Approval UI link + CLI command).
  3. Human approves outside LLM context via `GET/POST /ui/approve/{proposal_id}` or `./scripts/hitl-approve.sh <proposal_id>` (auto-installed by `wire-ide.sh`; `policy_guard.py` strictly blocks the IDE agent from running `hitl-approve.sh`, `/v1/hitl/approve`, or `/ui/approve/`).
  4. Verify tamper-evident sign-off in IDE or Cloud Build: `validate_sdlc_gate.py --verify-hitl-gate <GATE_STAGE> --proposal-id <ID>` (any post-approval spec edit triggers `TAMPERED_REAPPROVAL_REQUIRED`).
  5. **Profile-Aware Strictness:** `lite` uses local `ask_question` (`LOCAL_FALLBACK_DEGRADED`); `standard` (`nonprod`) audits developer sign-off in Spanner; `sovereign` / `prod` enforces **four-eyes control** (`approver_email != proposer_email`, HTTP `403`).

---

## 7. Local Verification & Testing
```bash
cd ai-sdlc
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v                                                                  # 70 Unit + Hypothesis PBT tests
.venv/bin/ruff check scripts/ spanner/ services/ agents/ sandboxes/ distribution/ evals/ tests/  # Lint + Bandit S-rules
./scripts/verify_zero_residual.sh --env nonprod --dry-run                            # Zero-residual teardown audit
```

See **[`ai-sdlc/README.md`](./ai-sdlc/README.md)** for full step-by-step developer onboarding paths (Paths A/B/C, `--from-hub`, manual `curl` verification) and **[`ai-sdlc/AGENTS.md`](./ai-sdlc/AGENTS.md)** for the AI-SDLC governance manual.
