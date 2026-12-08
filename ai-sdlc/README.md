# Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)

A self-contained, industry-agnostic, region-parameterized **AI-Driven Software Development Lifecycle (AI-SDLC)** platform designed to be deployed into **any brand-new or existing customer Google Cloud project** via **Google Cloud Build** and **Terraform Infrastructure Manager**, governed by **Cloud Spanner Enterprise (`SdlcGraph`)**, powered by **4 ADK 2.0 agents (All Gemini 4)** on **`agent_runtime`**, and wired into **4 developer IDEs** in one command.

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

### Step B — Dry-Run Validation & Live Non-Prod Deployment
`scripts/deploy.sh` automatically bootstraps a **brand-new GCP project** (enables all 22 required APIs, materializes IAP/Vertex/Agent Registry service identities, creates the Artifact Registry repo, sets up the Infrastructure Manager runner SA with least-privilege IAM, submits `ci/cloudbuild.toolkit.yaml`, applies Terraform Infrastructure Manager, applies Spanner DDL `01`–`03`, uploads per-persona MCP secrets, runs `spanner_sync.py`, and executes live `/health` smoke checks):

```bash
# 1. Dry-run preflight (validates .env, customer_seed, 10 skills & prints Cloud Build command):
./scripts/deploy.sh --env nonprod --dry-run

# 2. Live Non-Prod bootstrap & deployment (automatically enables APIs on brand-new projects):
./scripts/deploy.sh --env nonprod

# 3. Promote verified release to Production (strictly via reviewed PR to `prod` branch):
./scripts/deploy.sh --env prod
```

---

## 3. Fresh Developer Laptop Onboarding (No Admin Setup or `.env` Required)

Everyday developers do **not** run `deploy.sh`, do **not** need `.env`, and do **not** need Terraform, Spanner, or GCP admin permissions.

### One-Time Platform Admin Prerequisite
1. Add the developer's Google account or Google Group (e.g., `group:engineering@your-org.com`) to `IAP_ALLOWED_PRINCIPALS` in `.env` and run `./scripts/deploy.sh` (grants least-privilege `roles/run.invoker` only).
2. Share these 3 non-secret values with your developers:
   - **`PROJECT_ID`** (e.g., `<YOUR_GCP_PROJECT>`)
   - **`REGION`** (e.g., `asia-southeast1`)
   - **`LIVE_MCP_URL`** (e.g., `https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp`)

### Fresh Laptop Prerequisites
Install on the developer's laptop (macOS / Linux / WSL2):
- `git`
- `python3` (`>= 3.11`)
- Google Cloud SDK (`gcloud` CLI)

---

### Choose Your Developer Onboarding Path

#### Path A — Global Workstation Setup (`--scope user`, Recommended for Fresh Laptops)
Installs rules, 10 skills, non-destructive `AGENTS.md`, auto-registered fail-closed `PreToolUse` hooks, and the `/mcp` endpoint **once globally** so every repository opened on the laptop inherits them automatically:

```bash
# 1. Sign in with your corporate Google account
gcloud auth login

# 2. Clone the toolkit repo (no .env or deploy.sh required)
git clone https://github.com/pantana-na/ai-sdlc.git
cd ai-sdlc/ai-sdlc

# 3. Wire all 4 IDEs globally using the LIVE_MCP_URL shared by your Platform Admin,
#    and verify live auth + /health + all 9 MCP tools immediately:
./scripts/wire-ide.sh \
  --scope user \
  --ide all \
  --mcp-url "https://<YOUR_MIDDLEWARE_SERVICE_URL>/mcp" \
  --verify
```
*(Or wire a single IDE by passing `--ide antigravity`, `--ide claude`, `--ide copilot`, or `--ide codex`.)*

> **Using the Local Authenticated Cloud Run Proxy (`--use-proxy`):**
> Because Cloud Run enforces `--no-allow-unauthenticated` (Zero Trust, zero `allUsers`), if your IDE does not inject Google OIDC headers natively, run Google Cloud's local authenticated tunnel in a terminal and wire with `--use-proxy`:
> ```bash
> # Terminal 1 — start local OIDC-authenticated tunnel (auto-refreshes tokens, zero static keys):
> gcloud run services proxy ai-sdlc-mcp-middleware-nonprod \
>   --project=<YOUR_GCP_PROJECT> \
>   --region=<YOUR_GCP_REGION> \
>   --port=8080
>
> # Terminal 2 — point your IDEs to http://127.0.0.1:8080/mcp and verify:
> ./scripts/wire-ide.sh --scope user --ide all --use-proxy --verify
> ```

#### Path B — Pre-Wired Team Repository (`--scope repo`, Zero Setup for Individual Devs)
A Tech Lead runs `--scope repo` **once** against an application repository and commits the generated IDE files (`.antigravity/`, `.claude/`, `.mcp.json`, `.vscode/`, `.codex/`, `_agents/`, `.ai-sdlc/hooks/`, `AGENTS.md`):

```bash
# Tech Lead runs once on the app repo (merges into existing AGENTS.md, MCP servers & hooks safely):
./scripts/wire-ide.sh \
  --scope repo \
  --target-dir /path/to/your-app-repo \
  --ide all \
  --use-proxy
git -C /path/to/your-app-repo add . && git -C /path/to/your-app-repo commit -m "chore: wire AI-SDLC IDE governance & Unified MCP"
```
Every other developer on a fresh laptop then **only** runs:
```bash
gcloud auth login
git clone <your-app-repo>
gcloud run services proxy ai-sdlc-mcp-middleware-nonprod \
  --project=<YOUR_GCP_PROJECT> --region=<YOUR_GCP_REGION> --port=8080
```
Open the repo in **Antigravity, Claude Code, VS Code/Copilot, or OpenAI Codex** — rules, skills, `PreToolUse` hooks, and `/mcp` are active immediately.

#### Path C — Platform Admin Auto-Discovery & Remote KMS-Verified Pull (`--from-hub`)
If you ran `deploy.sh` locally (so `scripts/ide-wiring.json` exists), omit `--mcp-url` and pass `--env nonprod|prod` to auto-discover the live Cloud Run URL automatically:
```bash
# Auto-discover live Cloud Run URL from ide-wiring.json + gcloud:
./scripts/wire-ide.sh --scope user --ide all --env nonprod --verify

# Remote pull + fail-closed Cloud KMS ECDSA P-256 signature verification:
./scripts/wire-ide.sh --scope repo --target-dir /path/to/your-project-repo --env nonprod \
  --from-hub --kms-public-key /path/to/kms-p256-pub.pem --verify
```

#### Path D — Offline IDE-Only Mode (`--lite`, \$0 Cloud / No `gcloud` Required)
Want to use the 3-Phase AI-SDLC, 10 consolidated skills, local WAF/SAIF fallback baseline (`LOCAL_FALLBACK_DEGRADED`), slim `specs/` scaffolding, `validate_sdlc_gate.py --profile lite`, local `ask_question` phase gates, and fail-closed `policy_guard.py` hooks without deploying any GCP infrastructure?
```bash
# Repo-scoped offline IDE wiring (pure Python stdlib — no .venv, no gcloud):
./scripts/wire-ide.sh --lite --scope repo --target-dir /path/to/your-app-repo --ide all --verify

# Or global workstation offline wiring:
./scripts/wire-ide.sh --lite --scope user --ide all --verify
```

---

### What `wire-ide.sh` Configures (Non-Destructive & Reversible)

| IDE | Repo Configs (`--scope repo`) | Global Laptop Configs (`--scope user`) |
| :--- | :--- | :--- |
| **Google Antigravity** | `_agents/plugins/ai-sdlc/{plugin.json,mcp_config.json}` + `_agents/hooks.json` | `~/.gemini/config/mcp_config.json` + `~/.gemini/config/hooks.json` |
| **Claude Code** | `.mcp.json` + `.claude/settings.json` (`hooks.PreToolUse`) | `~/.claude.json` + `~/.claude/settings.json` |
| **VS Code / GitHub Copilot** | `.vscode/mcp.json` + `.vscode/ai-sdlc-hooks.json` | `~/.config/Code/User/mcp.json` + `ai-sdlc-hooks.json` |
| **OpenAI Codex** | `.codex/mcp_config.json` + `.codex/hooks.json` | `~/.codex/mcp_config.json` + `hooks.json` |

- **Zero-Proxy Automatic OIDC (`mcp_oidc_bridge.py`):** When wiring an HTTPS Cloud Run `/mcp` URL (`--transport auto`, the default), `wire-ide.sh` registers a zero-dependency Stdio-to-HTTP OIDC bridge (`mcp_oidc_bridge.py`) that auto-refreshes `gcloud auth print-identity-token` on every call—no manual `gcloud run services proxy` terminal required! (Pass `--use-proxy` if you prefer `http://127.0.0.1:8080/mcp`.)
- **Human CLI Helpers Auto-Installed:** `wire-ide.sh` also installs `hitl-approve.sh` (1-line externalized HITL gate approval for humans; blocked from agent execution in `policy_guard.py`) and `sync-specs.sh` (lightweight `POST /v1/specs/sync` uploader) into `.ai-sdlc/scripts/` (`--scope repo`) or `~/.gemini/config/scripts/` (`--scope user`).

- **Non-Destructive Merge:** Preserves all existing user MCP servers, existing user hooks, and existing `AGENTS.md` content (uses a delimited `<!-- BEGIN AI-SDLC MANAGED -->` block).
- **Upgrade (Prunes Retired Skills Safely):**
  ```bash
  git pull && ./scripts/wire-ide.sh --scope user --ide all --mcp-url "https://<LIVE_MW_URL>/mcp" --upgrade --verify
  ```
- **Uninstall (Reverses Only Toolkit-Managed Entries):**
  ```bash
  ./scripts/wire-ide.sh --scope user --uninstall
  # Or for a wired repo:
  ./scripts/wire-ide.sh --scope repo --target-dir /path/to/your-app-repo --uninstall
  ```

### Manual Connectivity Verification (Optional `curl` Check)
```bash
export LIVE_MW_URL="https://<YOUR_MIDDLEWARE_SERVICE_URL>"

# 1. Verify /health directly via Cloud Run Zero-Trust IAM (user account token):
TOKEN="$(gcloud auth print-identity-token)"
curl -fsS -H "Authorization: Bearer ${TOKEN}" "${LIVE_MW_URL}/health"

# 2. Verify all 9 Unified MCP tools are discoverable:
#    Note: Cloud Run IAM consumes Authorization when it contains a Google OIDC token,
#    so direct HTTPS curl passes X-Serverless-Authorization (for Cloud Run IAM) + Authorization (for app auth):
curl -fsS -X POST "${LIVE_MW_URL}/mcp" \
  -H "X-Serverless-Authorization: Bearer ${TOKEN}" \
  -H "Authorization: Bearer ide-session-verified-token" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# 3. Verify unauthenticated access is strictly blocked (expect HTTP 401/403):
curl -s -o /dev/null -w "Unauthenticated HTTP %{http_code}\n" "${LIVE_MW_URL}/mcp"
```

---

## 4. Wiring Customer Application Repos (Multi-Repo `specs/` Sync & HITL Phase Gates)
1. **Drop In Canonical 10-Stage CI Template:** Copy [`ci/cloudbuild.app-template.yaml`](./ci/cloudbuild.app-template.yaml) (also bundled in `~/.gemini/config/skills/ai_sdlc/examples/cloudbuild.app-template.yaml`) to your customer GitHub or GitLab repository root as `cloudbuild.yaml` and wire PR (`_DRY_RUN_PR=true`) + `main` (`_DRY_RUN_PR=false`) Cloud Build 2nd Gen triggers:
   - **Steps 1 / 1b / 1c:** SDD structural gate (`validate_sdlc_gate.py --phase execution --strict`), Python `ruff` + `mypy` + `pytest` (Unit + Hypothesis PBT), Frontend `npm ci` + `typecheck` + `test` (Vitest + `fast-check` PBT) + `build`, and AI Agent eval gate (`evals/run_eval.py` / `agents-cli eval`).
   - **Step 2:** CodeMender SAST gate (`cm find` or `SAST_MODE=FALLBACK_STATIC` via Ruff Bandit `--select S`).
   - **Steps 3a / 3b:** Container build & push (`gcr.io/cloud-builders/docker`), digest pinning (`@sha256:...`), and Artifact Analysis CVE vulnerability scan (`google-cloud-cli:slim`).
   - **Step 4:** Cryptographic Externalized HITL Gate SHA-256 verification (via `iamcredentials.googleapis.com:generateIdToken` + bundled `PY_BIN`; mandatory `GATE_3_PROD_DEPLOY` on `prod` with four-eyes in `sovereign`/`prod`).
   - **Steps 5 / 6:** Terraform/Direct-IAP-preserving Cloud Run deploy (`gcloud run services update` + `--to-latest`) and Zero-Trust `/health` + Direct IAP `HTTP 302` / `Ready=True` smoke check with automatic traffic rollback.
   - **Step 7 (Zero Spanner IAM):** OIDC-authenticated `POST ${_MIDDLEWARE_URL}/v1/specs/sync` populating multi-repo/multi-branch `Specs`, `Apis`, `ServiceCallsApi`, `ServiceDependsOnService`, `AdrGovernsApi`, `ReqAppliesToService`, `ReqAppliesToApi`, `DocumentChunks` (+ `docs/`), `ChunkEntityMentions`, and content-hash-cached 768-dim embeddings.
   - **Required Cloud Build Worker SA IAM & APIs:** Enable `iamcredentials.googleapis.com` and `containerscanning.googleapis.com`; grant the Cloud Build SA `roles/iam.serviceAccountTokenCreator` (on itself for `generateIdToken`), `roles/run.developer`, `roles/containeranalysis.occurrences.viewer`, `roles/iam.serviceAccountUser` (scoped to the Cloud Run runtime SA), and `roles/run.invoker` on the `ai-sdlc` Unified MCP Middleware & HITL Gate services.
   - *(Tip for empty greenfield repos: initialize with a `README.md` on GitHub/GitLab so `main` exists as the protected default branch from day 0 before cutting `feat/*` branches. Keep `specs/` and `!.env.example` out of `.gcloudignore` and add `artifacts/` to `.gitignore`.)*
2. **Human HITL Gate Approval (One-Click Browser SSO UI or 1-Line CLI):**
   - `ai-sdlc-hitl-gate-<env>-ui` runs with **Direct Cloud Run IAP (`iap_enabled = true`)** and grants `roles/iap.httpsResourceAccessor` strictly to `IAP_ALLOWED_PRINCIPALS` (scale-to-zero \$0 idle), while `ai-sdlc-hitl-gate-<env>` serves Cloud Run IAM API/CLI traffic — both sharing Secret Manager `HITL_HMAC_SECRET` and Cloud Spanner `AuditEvents`.
   - When the IDE agent opens `GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, or `GATE_3_PROD_DEPLOY` via MCP `open_phase_gate`, click the returned `approval_ui_url` directly in your browser (1-click Google Sign-In SSO) **or** run:
     ```bash
     ./scripts/hitl-approve.sh <PROPOSAL_ID> --reason "Reviewed SDD & WAF/SAIF compliance"
     ```
   - *(In `--lite` offline mode, no cloud HITL gate is used — human sign-off uses local IDE `ask_question` and `validate_sdlc_gate.py --profile lite`.)*
   - Manual ad-hoc spec sync (optional outside CI):
     ```bash
     ./scripts/sync-specs.sh --repo org/my-service --middleware-url "https://<LIVE_MW_URL>"
     ```

---

## 5. Local Verification & Zero-Residual Teardown Audit
```bash
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v                         # 72 Deterministic Unit + Hypothesis PBT tests
.venv/bin/ruff check .                      # Static quality check (0 errors)
./scripts/verify_zero_residual.sh --env nonprod --project "${PROJECT_ID}" --region "${REGION}"
```
