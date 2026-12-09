# Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)

This directory contains the installable Python package, Terraform Infrastructure Manager IaC, Cloud Build pipelines, Cloud Spanner `SdlcGraph` DDL/sync engine, ADK 2.0 `agent_runtime` agents, Unified MCP Middleware, Externalized HITL Policy Gate, and all 10 consolidated skills for the **Enterprise AI-SDLC Toolkit**.

> **Full Documentation (Single Source of Truth):** See **[`../README.md`](../README.md)** for complete architecture, **How to Activate the `ai-sdlc` Master Skill**, **10 Skills Catalog**, **10 Unified MCP Tools**, **ADK 2.0 Agents**, GCP deployment, developer IDE onboarding (Paths A–D), customer repo 10-stage CI/CD, and `.env` reference.  
> **Agent Operating Manual:** See [`AGENTS.md`](./AGENTS.md).

## Quick Commands
```bash
# Deploy to GCP (Non-Prod / Prod):
cp .env.example .env && $EDITOR .env
./scripts/deploy.sh --env nonprod --dry-run
./scripts/deploy.sh --env nonprod

# Wire all 4 developer IDEs globally (--scope user) or offline (--lite):
./scripts/wire-ide.sh --scope user --ide all --mcp-url "https://<LIVE_MW_URL>/mcp" --verify
./scripts/wire-ide.sh --lite --scope user --ide all --verify

# Local verification (72 Unit + Hypothesis PBT tests):
uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/pytest -v && .venv/bin/ruff check .
```
