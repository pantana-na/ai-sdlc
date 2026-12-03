# System Architecture: Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)

> **Interactive Visual Diagram:** Open [`docs/ai-sdlc-toolkit-architecture.html`](./ai-sdlc-toolkit-architecture.html) in any modern browser to view the standalone dark-themed SVG architecture topology.
> **Linked SDD:** [`specs/features/SPEC-20261203-REDEPLOYABLE-AI-SDLC-TOOLKIT.md`](../specs/features/SPEC-20261203-REDEPLOYABLE-AI-SDLC-TOOLKIT.md)
> **WAF & SAIF 2.0 Audit:** [`docs/waf-saif-review_ai-sdlc-toolkit.md`](./waf-saif-review_ai-sdlc-toolkit.md)

---

## 1. Architectural Overview & Modular Deployment Profiles

The **Redeployable Enterprise AI-SDLC Toolkit (`ai-sdlc/`)** is a self-contained, industry-agnostic, region-parameterized engineering platform combining **3-Phase AI-SDLC & SDD Governance**, **Cloud Spanner Enterprise Knowledge Graph + GraphRAG**, **Google Cloud Build CI/CD**, **4 Risk-Partitioned ADK 2.0 Agents on Gemini Enterprise Agent Platform (`agent_runtime`)**, **Air-Gapped gVisor BYOC Sandboxes (for `agy` & `CodeMender`)**, and **Agent Registry `v1` 4-IDE Polyglot Distribution**.

| Profile Flag (`terraform`) | Target Use Case | Provisioned Planes |
| :--- | :--- | :--- |
| **`lite` (Tier 0)** | Small greenfield teams / PoCs (`$0` cloud baseline) | Local `_agents/` (10 consolidated skills + Lean Core Rules), auto-registered fail-closed `PreToolUse` hooks, non-destructive `AGENTS.md` managed block, 6-rule skill linter & `validate_sdlc_gate.py`. |
| **`standard` (Tier 1 — Default)** | General Enterprise multi-repo teams (Greenfield + Brownfield) | Tier 0 + **23-API Bootstrap (`deploy.sh`)** + **Cloud Build** (GitHub/GitLab 2nd Gen, SLSA L3 via Container Analysis, `SAST_MODE=FALLBACK_STATIC`) + **Cloud Spanner Enterprise** (`100` PU Non-Prod / `1,000` PU Prod, clean 12-row baseline) + **Cloud Run** (Pattern 1B Direct IAP: Unified MCP Middleware `/mcp`, HITL Policy Gate & Per-Persona MCP Toolbox secrets) + **4 ADK 2.0 Agents on `agent_runtime`** + **2 gVisor BYOC Sandboxes** + **Agent Registry `v1`** (`EC_SIGN_P256_SHA256` KMS signing + `wire-ide.sh` / `hub_sync` 4-IDE lifecycle CLI). |
| **`sovereign` (Tier 2 — Regulated)** | Regulated Enterprise (any industry: PDPA, GDPR, HIPAA, PCI-DSS, SOX) | Tier 1 + **Pattern 1A** (`enable_tier1_alb_cloud_armor = true`: Global External ALB + Cloud Armor WAF/DDoS + IAP) + **VPC Service Controls (VPC-SC)** + **Private Service Connect** + **CMEK** + WORM Cloud Audit Logs + optional non-streaming Semantic Governance / GKE Agent Sandbox (`v1.0.6`) escape hatch. |

---

## 2. End-to-End Dual-Runtime & Trust-Boundary Topology

```mermaid
flowchart TB
    subgraph DevPlane ["Developer Workstations (4-IDE Polyglot Plane)"]
        IDEs["Antigravity • Claude Code • VS Code/Copilot • OpenAI Codex<br/>wire-ide.sh (--scope user|repo, --env, --verify, --from-hub, --upgrade/--uninstall)<br/>Auto-Registered PreToolUse Hooks + Delimited AGENTS.md + .sync-manifest.json v2"]
    end

    subgraph Edge ["Zero-Trust Ingress Edge (Rule 10 — Zero allUsers)"]
        IAP["Pattern 1B Default: Direct Cloud Run IAP / OIDC Proxy (gcloud run services proxy)<br/>Direct HTTPS: X-Serverless-Authorization + Bearer | Pattern 1A Toggle: ALB + Cloud Armor + IAP"]
    end

    subgraph CloudRunPlane ["Google Cloud Run Plane (cloud_run — GCP_REGION: asia-southeast1)"]
        MW["Unified MCP Gateway & Polyglot Middleware (/mcp — 8 Tools)<br/>(4-IDE Feeds • KMS P-256 Verify • TTL Single-Flight Cache • /health + /healthz)"]
        MCP["Per-Persona Sliced MCP Toolbox (3 Isolated Persona Configs in Secret Manager)<br/>impact-analyst • sdd-curator • security-auditor (OIDC @caller_email)"]
        HITL["Externalized Deterministic HITL & SSE Policy Gate<br/>(CSPRNG/Secret-Manager HMAC Approval Tokens + X-Idempotency-Key + /healthz)"]
    end

    subgraph AgentPlane ["Gemini Enterprise Agent Platform (agent_runtime — AI_REGION: asia-southeast1)"]
        Guard["4-Point Inline SAIF 2.0 Guardrails<br/>Model Armor (PIJ + Bound Cloud DLP sdpSettings; US/EU Malicious URI toggle)<br/>before_agent • before_model • after_tool (Indirect PIJ) • after_model (URL Allowlist)"]
        Orch["ADK 2.0 OrchestratorAgent (Gemini 4 Hydrogen/Neon or Regional Argon)<br/>Managed Sessions + Memory Bank (Poisoning Sanitizer) + OTel Parent Logging"]
        A1["1. Architect & GraphRAG Agent<br/>(Read-Only IAM • WAF/SAIF + Blast Radius)"]
        A2["2. SDD & Knowledge Curator Agent<br/>(Bounded Write + Externalized HITL)"]
        A3["3. Security & CodeMender Agent<br/>(SAIF 15-Risk Triage + HITL Patch Gate)"]
        A4["4. Autonomous Coding Agent<br/>(agy_harness Workflow + Independent Reviewer)"]
        Guard --> Orch
        Orch --> A1 & A2 & A3 & A4
    end

    subgraph SandboxPlane ["Air-Gapped gVisor BYOC Sandboxes (Zero IAM / Zero ADC / No Metadata)"]
        SBX_SEC["security-sandbox<br/>CodeMender CLI (cm find / verify / fix)"]
        SBX_CODE["coding-sandbox<br/>agy Headless CLI + pytest + hypothesis + ruff"]
    end

    subgraph DataAndCatalog ["Governing Knowledge, KMS & Catalog Plane"]
        Spanner["Cloud Spanner Enterprise (SdlcGraph — 19 Tables, 4 Search + ScaNN 768d, 3 FGAC Roles)<br/>Clean 12-Row Baseline (WAF-01..06, SAIF-*, GOV-R13) + PK-Qualified INVOKER Views"]
        Reg["Google Cloud Agent Registry v1 (GA)<br/>Global Skills (ENABLED_BLOCKING) + Regional MCP/A2A Services"]
        KMS["Bootstrapped Persistent Cloud KMS (EC_SIGN_P256_SHA256) + Per-Secret Secret Manager<br/>(Referenced via Terraform data blocks for clean delete-and-redeploy cycles)"]
    end

    subgraph CICD ["Google Cloud Build CI/CD Spine (GitHub + GitLab 2nd Gen • Regional GCS Logs & Staging)"]
        CB["cloudbuild.toolkit.yaml & cloudbuild.app-template.yaml<br/>51 Unit/PBT -> Dual-Mode SAST (cm or SAST_MODE=FALLBACK_STATIC Ruff Bandit/Semgrep/Trivy)<br/>-> SLSA L3 (Container Analysis) -> Infra Manager (--gcs-source) -> Spanner DDL/Sync -> iamcredentials OIDC Smoke"]
    end

    IDEs -->|"HTTPS + IAP / OIDC"| IAP
    IAP --> MW & MCP & HITL
    MW -->|"4-Gate Verify + ?alt=media"| Reg
    MW -.->|"Verify P-256"| KMS
    MCP -->|"Parameter-Bound SQL/GQL"| Spanner
    HITL -->|"Verified User Auth + SSE"| Guard
    A1 & A2 -->|"MCP Toolset (OIDC)"| MCP
    A3 -->|"Isolated Job Dispatch"| SBX_SEC
    A4 -->|"Isolated Coding & Test Dispatch"| SBX_CODE
    CB -->|"KMS Sign & Publish"| Reg
    CB -->|"Deploy Infra & Containers"| CloudRunPlane
    CB -->|"Deploy & Live Eval"| AgentPlane
    CB -->|"Post-Merge Specs/Findings Sync"| Spanner
```

---

## 3. Regional Placement & Data Residency Map (Parameterized Default: Single-Region Singapore `asia-southeast1`)

All regions are independently parameterized in `.env` (`GCP_REGION`, `AI_REGION`, `MODEL_LOCATION`, `REGISTRY_SKILLS_LOCATION`) so customers can redeploy to any region or split-region topology (e.g., Bangkok `asia-southeast3` + Singapore `asia-southeast1`, `us-central1`, or `europe-west1`):

| Plane / Service | Default Region | Rationale |
| :--- | :--- | :--- |
| **Unified Regional Stack:** Cloud Spanner Enterprise (`SdlcGraph`), Cloud Run (`Unified MCP Middleware`, `HITL Policy Gate` + Per-Persona MCP configs), Cloud Build + Container Analysis (SLSA L3), Artifact Registry, Secret Manager, Cloud KMS (bootstrapped idempotently), Regional GCS Logs/Staging Buckets, Cloud Logging & Monitoring (Cloud Run P50 Latency SLO `ALIGN_PERCENTILE_50`), Agent Registry `Services`, **Gemini Enterprise `agent_runtime`**, Managed gVisor BYOC Sandboxes (Standard Cloud NAT egress), Model Armor (PIJ + bound Cloud DLP `sdpSettings`; `malicious_uri` gated to US/EU and compensated by ADK Callback Point 4 URL allowlist), `gemini-embedding-001`, Managed Sessions, Memory Bank, Agent Identity `AuthProvider` | **`asia-southeast1` (Singapore)** | Co-locates 100% of data, compute, CI/CD, managed AI, and security inspection in one region (~0 ms cross-region RTT, simplified VPC-SC perimeter). |
| **Global Control Plane:** Frontier Gemini 4 (`gemini-4-hydrogen` / `gemini-4-neon`), Agent Registry `v1` Standalone Skills, Gen AI Eval Loss Clustering, optional Tier-2 Global ALB + Cloud Armor | **`global`** | GCP-mandated global endpoints; automatic regional fallback to `gemini-4-argon` in `asia-southeast1` if `global` is restricted by customer Org Policy. |

---

## 4. Key Security & Operational Flows

1. **Lean Core Rules + Spanner Policy Store (Zero Context Bloat):** Local `_agents/rules/` holds only the compact **Core SDLC & Safety Constitution** (3-Phase gates, Rule 13 RCA, mandatory Spanner lookup, hard local safety rails), while **Cloud Spanner** stores all detailed **WAF 6 Pillars, SAIF 15 Risks, Technical Standards, Regulatory Overlays, and Customer Org Policies** (seeded cleanly via Git-tracked `config/customer_seed/` + `validate_seed.py`, zero Acme data, with opt-in `--seed-demo` and a compact local degraded-mode fallback for Tier-0 / outage).
2. **Developer IDE Wiring & Lifecycle via Unified MCP-Only Facade:** Developer runs `./ai-sdlc/scripts/wire-ide.sh --scope user --ide all --env nonprod --verify` (or `--scope repo --target-dir <REPO>`) $\rightarrow$ auto-discovers live Cloud Run URL via `scripts/ide-wiring.json` + `gcloud` (or `--use-proxy`) $\rightarrow$ optionally pulls remote skills with `--from-hub --kms-public-key` verified via Cloud KMS `EC_SIGN_P256_SHA256` $\rightarrow$ atomically hydrates skills, lean core rules, non-destructive `AGENTS.md` managed block (`<!-- BEGIN AI-SDLC MANAGED -->`), **auto-registered fail-closed `PreToolUse` hooks**, and a **single unified MCP endpoint** across **Antigravity, Claude Code, VS Code/Copilot, and OpenAI Codex**, with `--verify`, `--upgrade` (retired skill pruning), and reversible `--uninstall` backed by `.sync-manifest.json` v2.0.
3. **Dual-Path Spanner Knowledge Loop & Dual-Mode CI SAST Gate:** In **Phase 1**, IDEs & Agent 1 (*Architect & GraphRAG*) query Spanner `SdlcGraph` for WAF/SAIF/Org policies, ADRs, and multi-hop blast radius. On **Phase 3 deploy/PR merge**, Cloud Build runs all 51 Unit/Hypothesis PBT tests, executes the **Dual-Mode SAST Gate** (`cm find` when allowlisted, or explicit `SAST_MODE=FALLBACK_STATIC` via Ruff Bandit `--select S` + optional `semgrep`/`trivy`), attests SLSA Level 3 via Container Analysis, applies Infrastructure Manager from regional `--gcs-source`, upserts updated `specs/` & `config/customer_seed/` into Spanner, and runs Zero-Trust `/health` smoke checks via `iamcredentials:generateIdToken` — while **Agent 2 (`SddCuratorAgent`)** can also write `PROPOSED` ADRs/specs directly behind an externalized `RequestInput` HITL gate.
4. **Autonomous Coding + CodeMender Security Loop:** Agent 4 (`agy_harness` using `gemini-4-neon` planner/reviewer + `gemini-4-hydrogen` inner `agy` coder) executes inside `coding-sandbox` (Standard Cloud NAT egress; Tier-2 zero-egress toggle), runs independent parallel `pytest`/`hypothesis`/`ruff`, passes independent `CodeReviewReport`, and opens a **Pull/Merge Request**. The PR triggers **Cloud Build + Agent 3 (CodeMender in `security-sandbox`)** to run `cm find`/`cm verify`, logging findings to `SecurityFindings` and blocking merge on any High/Critical finding until human-approved `cm fix` passes regression tests.
