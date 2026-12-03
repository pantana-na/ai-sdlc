# Redeployable Enterprise AI-SDLC Toolkit

A self-contained, industry-agnostic, region-parameterized **AI-Driven Software Development Lifecycle (AI-SDLC)** platform packaged in **[`./ai-sdlc/`](./ai-sdlc/README.md)** — ready to deploy into any customer Google Cloud environment via **Google Cloud Build** and **Terraform Infrastructure Manager**, governed by **Cloud Spanner Enterprise (`SdlcGraph`)**, powered by **4 risk-partitioned ADK 2.0 agents (All Gemini 4)** on **Gemini Enterprise Agent Platform (`agent_runtime`)**, and wired into **4 developer IDEs** in one command.

---

## Architecture Highlights ([`./ai-sdlc/`](./ai-sdlc/))

- **Single Centralized `.env` Compiler ([`.env.example`](./ai-sdlc/.env.example) + [`render_env_config.py`](./ai-sdlc/scripts/render_env_config.py)):** One Pydantic-validated `.env` (`Shared Core` + `NONPROD_*` + `PROD_*`) deterministically generates Terraform `.tfvars`, Cloud Build substitutions, `agents-cli-manifest.yaml`, Spanner sync manifests, and IDE wiring JSON (default co-located **Singapore `asia-southeast1`**, fully parameterized for any region).
- **Modular Deployment Profiles (`TOOLKIT_PROFILE`):**
  - `lite` *(Tier 0 — \$0 cloud baseline)*: Lean Core Static Rules, 10 consolidated skills, fail-closed `PreToolUse` hooks, and local linters.
  - `standard` *(Tier 1 — Default)*: Pattern 1B Direct Cloud Run IAP (zero `allUsers`) + **Cloud Spanner Enterprise (`SdlcGraph`)** + **4 ADK 2.0 Agents** + **2 Air-Gapped gVisor BYOC Sandboxes** (`coding-sandbox` & `security-sandbox`) + **Google Cloud Build** (GitHub & GitLab 2nd Gen) + **Agent Registry `v1`** (`EC_SIGN_P256_SHA256` KMS signing).
  - `sovereign` *(Tier 2 — Regulated, Industry-Agnostic)*: Automatically upgrades to **Pattern 1A** (Global External ALB + Cloud Armor WAF/DDoS + IAP), **VPC Service Controls (VPC-SC)**, **Cloud KMS HSM CMEK**, **WORM Audit Logs**, zero-egress sandbox toggle, and optional **GKE Agent Sandbox (`v1.0.6`)** escape hatch.
- **Lean Core Static Rules + Cloud Spanner Governing Policy Store:** Static [`core_sdlc_and_safety_constitution.md`](./ai-sdlc/_agents/rules/core_sdlc_and_safety_constitution.md) keeps IDE overhead tiny (0 ms SDLC gates, Rule 13 4-Step RCA, local safety rails), while detailed **Google Cloud WAF 6 Pillars, Google SAIF 15 Risks, Technical Standards, Regulatory Overlays (`pdpa`, `gdpr`, `hipaa`, `pci_dss`, `sox`, `iso27001`), Custom Org Policies, ADRs, Services, APIs, Specs & CodeMender SecurityFindings** live dynamically in Cloud Spanner via [`config/customer_seed/`](./ai-sdlc/config/customer_seed/seed_manifest.yaml) + `validate_seed.py` (with a compact local degraded-mode fallback for Tier-0 / outage).
- **4 Risk-Partitioned ADK 2.0 Agents (All Gemini 4) Behind a Unified MCP-Only Facade (`/mcp`):**
  1. **Architect & GraphRAG Agent** *(Read-Only IAM, `gemini-4-neon`)*
  2. **SDD & Knowledge Curator Agent** *(Dual-Path Write + Externalized `RequestInput` HITL, `gemini-4-hydrogen`)*
  3. **Security & CodeMender Agent** *(Isolated `security-sandbox` `cm find/verify/fix` Delegator + HITL, `gemini-4-neon`)*
  4. **Autonomous Coding Agent (`agy_harness`)** *(Isolated `coding-sandbox` `agy` + Parallel `pytest`/`hypothesis`/`ruff` + Separate `gemini-4-neon` Reviewer + PR-Only Output)*
- **Built-In SAIF 2.0 Defense-in-Depth:** 4-point **Model Armor + bound Cloud DLP (`sdpSettings`)** callbacks, `inspect_for_memory_poisoning()`, per-persona sliced MCP Toolbox with server-side OIDC `@caller_email` binding, non-bypassable fail-closed `PreToolUse` hooks, dual `/health` & `/healthz` probes, SLSA Level 3 Cloud Build provenance, and split single/multi-turn live evals with `safety_v3` inverted-polarity guard.

---

## Quickstart: Brand-New Project Deploy & IDE Wiring

```bash
cd ai-sdlc

# 1. Configure centralized .env (set NONPROD_GCP_PROJECT, IAP_ALLOWED_PRINCIPALS, etc.)
cp .env.example .env

# 2. Deploy to a brand-new or existing GCP project (auto-enables all 22 GCP APIs,
#    bootstraps Artifact Registry & Infra Manager IAM, runs Cloud Build SLSA L3 + Spanner DDL/Sync)
./scripts/deploy.sh --env nonprod --dry-run
./scripts/deploy.sh --env nonprod

# 3. Start authenticated Zero-Trust proxy to your live deployed Unified MCP Gateway (/mcp)
gcloud run services proxy ai-sdlc-mcp-middleware-nonprod \
  --project=<YOUR_GCP_PROJECT> --region=asia-southeast1 --port=8080

# 4. Wire customer IDEs (auto-discovers live Cloud Run URL, auto-registers PreToolUse hooks,
#    merges AGENTS.md non-destructively, and verifies live /health + MCP tools/list!)
./scripts/wire-ide.sh --scope user --ide all --env nonprod --verify
# Or wire a specific team repository via local authenticated proxy (--upgrade / --uninstall supported):
./scripts/wire-ide.sh --scope repo --target-dir /path/to/customer-repo --ide all --use-proxy --verify

# 5. Run full local verification (47 Unit + Hypothesis PBT tests + ruff with Bandit S-rules)
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v && .venv/bin/ruff check scripts/ spanner/ services/ agents/ sandboxes/ distribution/ evals/ tests/
```

See **[`ai-sdlc/README.md`](./ai-sdlc/README.md)** (including step-by-step live IDE verification & OIDC token tests) and **[`ai-sdlc/AGENTS.md`](./ai-sdlc/AGENTS.md)** for complete operational details.
