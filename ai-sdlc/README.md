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
- `NONPROD_GCP_PROJECT` / `PROD_GCP_PROJECT` (e.g., `ai-sdlc-516608`)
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

## 3. Wiring Your IDE to the Live Deployed Environment

All 4 central `agent_runtime` agents, Cloud Spanner GraphRAG, and the Agent Registry `v1` catalog are exposed behind **ONE Unified MCP Streamable HTTP endpoint (`/mcp`)** protected by Zero-Trust IAM/IAP (zero `allUsers`).

### Step 1 — Retrieve Your Live Deployed Unified MCP URL
```bash
export PROJECT_ID="ai-sdlc-516608"        # Your deployed GCP project ID
export REGION="asia-southeast1"          # Your configured GCP_REGION
export MW_SERVICE="ai-sdlc-mcp-middleware-nonprod"

export LIVE_MW_URL="$(gcloud run services describe "${MW_SERVICE}" \
  --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')"
echo "Live Unified MCP URL: ${LIVE_MW_URL}/mcp"
```

### Step 2 — Connect Zero-Trust Auth (Recommended Local IAP/OIDC Tunnel)
Because Cloud Run enforces `--no-allow-unauthenticated` (Rule 10), developers authenticate seamlessly from their workstation using Google Cloud's native **authenticated Cloud Run proxy** (no static API keys, automatic OIDC token refresh):

```bash
# Start local authenticated tunnel to the deployed Unified MCP Gateway:
gcloud run services proxy "${MW_SERVICE}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --port=8080
# Tunnel is now live at: http://127.0.0.1:8080/mcp
```
*(Alternatively, for IDEs/CI pipelines that inject `Authorization: Bearer $(gcloud auth print-identity-token --audiences="${LIVE_MW_URL}")` directly, pass `--mcp-url "${LIVE_MW_URL}/mcp"`.)*

### Step 3 — Run 1-Command Atomic IDE Hydration & Lifecycle (`wire-ide.sh`)
`scripts/wire-ide.sh` atomically installs the Lean Core Rules (`_agents/rules/`), 10 Consolidated Skills (`_agents/skills/`), non-destructive `AGENTS.md` managed block (`<!-- BEGIN AI-SDLC MANAGED -->`), Fail-Closed `PreToolUse` Hooks (`.ai-sdlc/hooks/policy_guard.py`) **auto-registered into each IDE's hook config**, and the Unified MCP endpoint **without overwriting existing user MCP servers, hooks, or instructions**:

```bash
# Option A (Zero Per-Repo Toil): Install ONCE globally for your workstation (--scope user)
# Auto-discovers your live Cloud Run URL from ide-wiring.json + gcloud AND verifies auth + /health + tools/list!
./scripts/wire-ide.sh --scope user --ide all --env nonprod --verify

# Option B (Team Repo Template): Wire a specific repository using local gcloud proxy + verify
./scripts/wire-ide.sh --scope repo --target-dir /path/to/your-project-repo --ide all --use-proxy --verify

# Option C (No Toolkit Clone Required): Pull & Cloud KMS P-256 verify skill ZIPs directly from the hub
./scripts/wire-ide.sh --scope repo --target-dir /path/to/your-project-repo --env nonprod \
  --from-hub --kms-public-key /path/to/kms-p256-pub.pem --verify

# Upgrade (re-hydrate + cleanly prune retired managed skills while keeping user skills)
./scripts/wire-ide.sh --scope user --ide all --env nonprod --upgrade

# Uninstall (reversibly removes ONLY toolkit-managed MCP keys, hooks, skills & AGENTS.md block)
./scripts/wire-ide.sh --scope user --uninstall
```

| IDE | Repo MCP & Hook Configs (`--scope repo`) | Global Workstation Configs (`--scope user`) |
| :--- | :--- | :--- |
| **Google Antigravity** | `.antigravity/mcp_config.json` + `.antigravity/hooks.json` | `~/.gemini/antigravity/mcp_config.json` + `hooks.json` |
| **Claude Code** | `.mcp.json` + `.claude/settings.json` (`hooks.PreToolUse`) | `~/.claude.json` + `~/.claude/settings.json` |
| **VS Code / GitHub Copilot** | `.vscode/mcp.json` + `.vscode/ai-sdlc-hooks.json` | `~/.config/Code/User/mcp.json` + `ai-sdlc-hooks.json` |
| **OpenAI Codex** | `.codex/mcp_config.json` + `.codex/hooks.json` | `~/.codex/mcp_config.json` + `hooks.json` |

### Step 4 — Verify Live Connectivity From Your Workstation
```bash
# 1. Verify /health directly via Cloud Run Zero-Trust IAM (user account token):
TOKEN="$(gcloud auth print-identity-token)"
curl -fsS -H "Authorization: Bearer ${TOKEN}" "${LIVE_MW_URL}/health"

# 2. Verify all 8 Unified MCP tools are discoverable:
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

## 4. Wiring Customer Application Repositories into Cloud Build
Copy [`ci/cloudbuild.app-template.yaml`](./ci/cloudbuild.app-template.yaml) to your customer GitHub or GitLab repository root as `cloudbuild.yaml` and attach a Cloud Build 2nd Gen trigger to enable automated Unit/PBT testing, CodeMender SAST PR gating, Cloud Run/`agent_runtime` deployment, and post-merge Spanner Knowledge Graph sync.

---

## 5. Local Verification & Zero-Residual Teardown Audit
```bash
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v                         # 47 Deterministic Unit + Hypothesis PBT tests
.venv/bin/ruff check .                      # Static quality check (0 errors)
./scripts/verify_zero_residual.sh --env nonprod --project "${PROJECT_ID}" --region "${REGION}"
```
