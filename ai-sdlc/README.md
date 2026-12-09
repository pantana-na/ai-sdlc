# Redeployable Enterprise AI-SDLC Toolkit — Operator & Developer Runbook (`ai-sdlc/`)

Step-by-step deployment, developer onboarding, skill activation, and customer application CI/CD wiring runbook for the **Enterprise AI-SDLC Toolkit**.

> For full architecture overview, **10 Skills Catalog**, **10 Unified MCP Tools**, **ADK 2.0 Agents (Orchestrator + 4 Specialists)**, and complete `.env` parameter reference, see **[`../README.md`](../README.md)**.

---

## 1. Prerequisites
- Active `gcloud` CLI authenticated to a GCP project with Billing enabled (`gcloud auth login` + `gcloud auth application-default login`).
- Python `>= 3.11` (`uv` optional) for local config validation & testing.
- *(No local Docker required — all container images build remotely in Google Cloud Build with SLSA Level 3 provenance.)*

---

## 2. Step-by-Step Deployment (Brand-New or Existing GCP Project)

### Step A — Configure Centralized `.env` & Optional Customer Policy Overlays
```bash
cd ai-sdlc
cp .env.example .env
```
Edit `.env` to set your customer values:
- `NONPROD_GCP_PROJECT` / `PROD_GCP_PROJECT` (e.g., `my-org-ai-sdlc-nonprod` / `my-org-ai-sdlc-prod`)
- `IAP_ALLOWED_PRINCIPALS` (e.g., `user:admin@your-org.com` or `group:engineering@your-org.com` — **never `allUsers`**)
- `GCP_REGION` / `AI_REGION` (default co-located **`asia-southeast1`**, reconfigurable to any region)
- `TOOLKIT_PROFILE` (`lite` | `standard` | `sovereign`) and `COMPLIANCE_OVERLAYS` (`pdpa,gdpr,hipaa,pci_dss,sox,iso27001`)

Optionally customize pre-bootstrap policies & org catalog before deploying:
- [`config/customer_seed/seed_manifest.yaml`](./config/customer_seed/seed_manifest.yaml)
- [`config/customer_seed/custom_policies/`](./config/customer_seed/custom_policies/README.md)
- [`config/customer_seed/org_catalog/`](./config/customer_seed/org_catalog/README.md)

### Step B — Dry-Run Validation & Live Deployment
`scripts/deploy.sh` automatically bootstraps a **brand-new GCP project** (enables all 23 required APIs, materializes IAP/Vertex/Agent Registry service identities, creates the Artifact Registry repo, provisions `roles/monitoring.metricWriter` + least-privilege IAM, submits `ci/cloudbuild.toolkit.yaml`, applies Terraform Infrastructure Manager, applies Spanner DDL `01`–`06` including multi-branch tracking & `AuditJobs` LRO, uploads per-persona MCP secrets, runs `spanner_sync.py`, signs & publishes all 10 KMS-signed skills, deploys ADK 2.0 `agent_runtime` with `ContextCacheConfig`, and executes live `/health` + `/mcp` smoke checks):

```bash
# 1. Dry-run preflight (validates .env, customer_seed, 10 skills & prints Cloud Build command):
./scripts/deploy.sh --env nonprod --dry-run

# 2. Live Non-Prod bootstrap & deployment:
./scripts/deploy.sh --env nonprod

# 3. Promote verified release to Production (strictly via reviewed PR to `prod` branch):
./scripts/deploy.sh --env prod
```

---

## 3. Fresh Developer Laptop Onboarding (No Admin Setup or `.env` Required)

Everyday developers do **not** run `deploy.sh`, do **not** need `.env`, and do **not** need Terraform, Spanner, or GCP admin permissions.

### One-Time Platform Admin Prerequisite
1. Add the developer's Google account or Google Group (e.g., `group:engineering@your-org.com`) to `IAP_ALLOWED_PRINCIPALS` in `.env` and run `./scripts/deploy.sh` (grants least-privilege `roles/run.invoker` + `roles/iap.httpsResourceAccessor` on the HITL Approval UI).
2. Share **`LIVE_MCP_URL`** (`https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp`) with developers.

### Fresh Laptop Prerequisites
- `git`, `python3` (`>= 3.11`), and `gcloud` CLI *(not required for `--lite` offline mode)*.

---

### Choose Your Developer Onboarding Path

#### Path A — Global Workstation Setup (`--scope user`, Recommended for All Repos)
Installs rules, all **10 consolidated skills** (including bundled `cloudbuild.app-template.yaml`), non-destructive `AGENTS.md`, auto-registered fail-closed `PreToolUse` hooks (`policy_guard.py`), and the zero-proxy OIDC MCP bridge (`mcp_oidc_bridge.py`) **once globally** so every repository opened on the laptop inherits them automatically:

```bash
# 1. Sign in with your corporate Google account
gcloud auth login

# 2. Clone the toolkit repo (no .env or deploy.sh required)
git clone https://github.com/pantana-na/ai-sdlc.git
cd ai-sdlc/ai-sdlc

# 3. Wire all 4 IDEs globally and verify live auth + /health + all 10 MCP tools:
./scripts/wire-ide.sh \
  --scope user \
  --ide all \
  --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp" \
  --verify
```
*(Or wire a single IDE with `--ide antigravity`, `--ide claude`, `--ide copilot`, or `--ide codex`. Pass `--use-proxy` only if you prefer a manual `gcloud run services proxy` tunnel on `http://127.0.0.1:8080/mcp`.)*

#### Path B — Pre-Wired Team Repository (`--scope repo`)
A Tech Lead runs `--scope repo` **once** against an application repository and commits the generated IDE config files (`.claude/`, `.mcp.json`, `.vscode/`, `.codex/`, `_agents/plugins/ai-sdlc/`, `_agents/hooks.json`, `AGENTS.md`):

```bash
./scripts/wire-ide.sh \
  --scope repo \
  --target-dir /path/to/your-app-repo \
  --ide all \
  --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp"
git -C /path/to/your-app-repo add . && git -C /path/to/your-app-repo commit -m "chore: wire AI-SDLC IDE governance & Unified MCP"
```
Teammates simply run `gcloud auth login`, clone the app repo, and open it in Antigravity, Claude Code, VS Code/Copilot, or Codex — the zero-proxy `mcp_oidc_bridge.py` handles OIDC automatically.

#### Path C — Platform Admin Auto-Discovery & Remote KMS-Verified Pull (`--from-hub`)
If you ran `deploy.sh` locally (so `scripts/ide-wiring.json` exists), omit `--mcp-url` and pass `--env nonprod|prod`:
```bash
./scripts/wire-ide.sh --scope user --ide all --env nonprod --upgrade --verify

# Remote pull + fail-closed Cloud KMS ECDSA P-256 signature verification:
./scripts/wire-ide.sh --scope repo --target-dir /path/to/your-project-repo --env nonprod \
  --from-hub --kms-public-key /path/to/kms-p256-pub.pem --verify
```

#### Path D — Offline IDE-Only Mode (`--lite`, \$0 Cloud / No `gcloud` Required)
Uses the 3-Phase AI-SDLC, all 10 skills, local WAF/SAIF fallback (`LOCAL_FALLBACK_DEGRADED`), `validate_sdlc_gate.py --profile lite`, local `ask_question` gates, and `policy_guard.py` hooks with zero GCP dependencies:
```bash
./scripts/wire-ide.sh --lite --scope user --ide all --verify
# Or per-repo:
./scripts/wire-ide.sh --lite --scope repo --target-dir /path/to/your-app-repo --ide all --verify
```

---

### Activating the `ai-sdlc` Master Skill & Daily Workflow
Once wired, open **any** project in your IDE and start with a prompt such as:
- **Greenfield:** *"Use the `ai-sdlc` skill to design and build `<your app>` starting from Phase 1."*
- **Brownfield:** *"Activate `ai-sdlc` to baseline this repo (`specs/baseline/`), check blast radius & findings, and implement `<feature>`."*
- **Raw Discovery Docs:** *"Run `requirements-discovery` on these stakeholder notes/PDFs, then hand off to `ai-sdlc` Phase 1."*

Key mechanical commands enforced by `ai-sdlc`:
```bash
# Scaffold slim specs/ & docs/ (add artifacts/ to .gitignore)
python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --init

# Phase 2 Pre-Operation gate (runs pytest, subfolder npm run test, evals/run_eval.py -> artifacts/)
python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase execution --run-tests --strict

# Phase 3 Pre-Deploy gate (audits SAST, test evidence, .gcloudignore & non-stubbed cloudbuild.yaml)
python3 ~/.gemini/config/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase operation --strict
```

### What `wire-ide.sh` Configures (Non-Destructive & Reversible)

| IDE | Repo Configs (`--scope repo`) | Global Laptop Configs (`--scope user`) |
| :--- | :--- | :--- |
| **Google Antigravity** | `_agents/plugins/ai-sdlc/{plugin.json,mcp_config.json}` + `_agents/hooks.json` | `~/.gemini/config/mcp_config.json` + `~/.gemini/config/hooks.json` |
| **Claude Code** | `.mcp.json` + `.claude/settings.json` (`hooks.PreToolUse`) | `~/.claude.json` + `~/.claude/settings.json` |
| **VS Code / GitHub Copilot** | `.vscode/mcp.json` + `.vscode/ai-sdlc-hooks.json` | `~/.config/Code/User/mcp.json` + `ai-sdlc-hooks.json` |
| **OpenAI Codex** | `.codex/mcp_config.json` + `.codex/hooks.json` | `~/.codex/mcp_config.json` + `hooks.json` |

- **Human CLI Helpers Auto-Installed:** Installs `hitl-approve.sh` (human-only HITL approval; blocked from agents by `policy_guard.py`) and `sync-specs.sh` (`POST /v1/specs/sync`) into `.ai-sdlc/scripts/` (`repo`) or `~/.gemini/config/scripts/` (`user`).
- **Upgrade:** `git pull && ./scripts/wire-ide.sh --scope user --ide all --mcp-url "https://<LIVE_MW_URL>/mcp" --upgrade --verify`
- **Uninstall:** `./scripts/wire-ide.sh --scope user --uninstall` *(or `--scope repo --target-dir <DIR> --uninstall`)*

### Manual Connectivity Verification (Optional `curl` Check)
```bash
export LIVE_MW_URL="https://<YOUR_MIDDLEWARE_SERVICE_URL>"
TOKEN="$(gcloud auth print-identity-token)"

# 1. Verify /health (Cloud Run Zero-Trust IAM):
curl -fsS -H "Authorization: Bearer ${TOKEN}" "${LIVE_MW_URL}/health"

# 2. Verify all 10 Unified MCP tools (including get_audit_job_status):
curl -fsS -X POST "${LIVE_MW_URL}/mcp" \
  -H "X-Serverless-Authorization: Bearer ${TOKEN}" \
  -H "Authorization: Bearer ide-session-verified-token" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# 3. Verify unauthenticated access is strictly blocked (expect HTTP 401/403):
curl -s -o /dev/null -w "Unauthenticated HTTP %{http_code}\n" "${LIVE_MW_URL}/mcp"
```

---

## 4. Wiring Customer Application Repos (10-Stage Cloud Build, Multi-Repo Sync & HITL)
1. **Drop In Canonical 10-Stage CI Template:** Copy [`ci/cloudbuild.app-template.yaml`](./ci/cloudbuild.app-template.yaml) (also bundled at `~/.gemini/config/skills/ai_sdlc/examples/cloudbuild.app-template.yaml`, top-level `timeout: "2400s"`, SLSA L3 `requestedVerifyOption: VERIFIED`, `logging: CLOUD_LOGGING_ONLY`) to your app repo root as `cloudbuild.yaml` and wire PR (`_DRY_RUN_PR=true`) + `main` (`_DRY_RUN_PR=false`) Cloud Build 2nd Gen triggers:
   - **Steps 1 / 1b / 1c:** SDD structural gate (`validate_sdlc_gate.py --phase execution --strict`), Python `ruff` + `mypy` + `pytest` (Unit + Hypothesis PBT), Frontend `npm ci` + `typecheck` + `test` (Vitest + `fast-check` PBT) + `build`, and AI Agent eval gate (`evals/run_eval.py` / `agents-cli eval`).
   - **Step 2 (`timeout: "1800s"`):** CodeMender SAST gate (`cm find` or `SAST_MODE=FALLBACK_STATIC` via Ruff Bandit `--select S`).
   - **Steps 3a / 3b:** Container build & push (`gcr.io/cloud-builders/docker`), digest pinning (`@sha256:...`), and Artifact Analysis CVE vulnerability scan (`google-cloud-cli:slim`).
   - **Step 4:** Cryptographic Externalized HITL Gate SHA-256 verification (via `iamcredentials.googleapis.com:generateIdToken` + bundled `PY_BIN`; mandatory `GATE_3_PROD_DEPLOY` on `prod` with four-eyes in `sovereign`/`prod`).
   - **Steps 5 / 6:** Terraform/Direct-IAP-preserving Cloud Run deploy (`gcloud run services update` + `--to-latest`) and Zero-Trust `/health` + Direct IAP `HTTP 302` / `Ready=True` smoke check with automatic traffic rollback.
   - **Step 7 (Zero Spanner IAM):** OIDC-authenticated `POST ${_MIDDLEWARE_URL}/v1/specs/sync` populating multi-repo/multi-branch `Specs`, `Owners` (`owner_email` upgrade), `Apis`, `ServiceCallsApi`, `ServiceDependsOnService`, `AdrGovernsApi`, `ReqAppliesToService`, `ReqAppliesToApi`, `DocumentChunks` (+ `docs/`), `ChunkEntityMentions`, and content-hash-cached 768-dim embeddings.
   - **Required Cloud Build Worker SA IAM & APIs:** Enable `iamcredentials.googleapis.com` and `containerscanning.googleapis.com`; grant the Cloud Build SA `roles/iam.serviceAccountTokenCreator` (on itself for `generateIdToken`), `roles/run.developer`, `roles/containeranalysis.occurrences.viewer`, `roles/iam.serviceAccountUser` (scoped to the Cloud Run runtime SA), and `roles/run.invoker` on the `ai-sdlc` Unified MCP Middleware & HITL Gate services.
   - *(Tip for empty greenfield repos: initialize with a `README.md` on GitHub/GitLab so `main` exists as the protected default branch from day 0 before cutting `feat/*` branches. Keep `specs/` and `!.env.example` out of `.gcloudignore` and add `artifacts/` to `.gitignore`.)*
2. **Human HITL Gate Approval (One-Click Browser SSO UI or 1-Line CLI):**
   - `ai-sdlc-hitl-gate-<env>-ui` runs with **Direct Cloud Run IAP (`iap_enabled = true`)** and grants `roles/iap.httpsResourceAccessor` strictly to `IAP_ALLOWED_PRINCIPALS` (\$0 idle), while `ai-sdlc-hitl-gate-<env>` serves Cloud Run IAM API/CLI traffic — both sharing Secret Manager `HITL_HMAC_SECRET` and Cloud Spanner `AuditEvents` (and atomically promoting approved `Adrs.lifecycle_status` → `ACCEPTED`).
   - Click the `approval_ui_url` returned by `open_phase_gate` in Chrome **or** run `./scripts/hitl-approve.sh <PROPOSAL_ID> --reason "Reviewed SDD & WAF/SAIF compliance"`.
   - Manual ad-hoc spec sync (optional outside CI): `./scripts/sync-specs.sh --repo org/my-service --middleware-url "https://<LIVE_MW_URL>" --include-docs`.

---

## 5. Local Verification & Zero-Residual Teardown Audit
```bash
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v                         # 72 Deterministic Unit + Hypothesis PBT tests
.venv/bin/ruff check .                      # Static quality check (0 errors)
.venv/bin/python scripts/validate_skills_and_plugins.py
./scripts/verify_zero_residual.sh --env nonprod --project "${PROJECT_ID}" --region "${REGION}"
```
