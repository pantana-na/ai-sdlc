---
trigger: always_on
description: "Lean Core AI-SDLC Constitution: enforces the 3-Phase AI-SDLC interactive gates, zero-placeholder SDD, mandatory Cloud Spanner Governing Policy Store lookup (WAF, SAIF, Org Policies), Rule 13 4-Step RCA, and non-negotiable local safety rails."
---

# Lean Core Rule: AI-SDLC Gates, Spanner Policy Lookup & Safety Constitution

> **Architecture Split (ADR-07):** This static file stays intentionally compact for 0 ms IDE enforcement and offline/Tier-0 resilience. All detailed **Google Cloud WAF (6 Pillars)**, **Google SAIF / SAIF 2.0 (15 Risks & 4-Point Guardrails)**, **Technical Standards (Rules 1–12)**, **Regulatory Overlays**, and **Customer Org Policies** live dynamically in **Cloud Spanner Enterprise (`SdlcGraph`)**, queried via the Unified MCP Gateway (`/mcp`).

---

## 1. Mandatory 3-Phase AI-SDLC, Structured Frontmatter & Externalized HITL Gates
1. **Intra-Phase Q&A (`ask_question`) vs. Inter-Phase Gates (`hitl_policy_gate`):**
   - **Inside a phase** (requirements clarification, brownfield triage, Rule 13 RCA options): inspect `specs/discovery/`, `specs/baseline/`, repo files, and live Spanner policies first, then use fast local IDE `ask_question` with `(Recommended)` WAF/SAIF choices.
   - **Across every inter-phase boundary** (`GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, `GATE_3_PROD_DEPLOY`): compute the canonical `payload_sha256` (`validate_sdlc_gate.py --compute-gate-hash <GATE>`), call Unified MCP `open_phase_gate` to open a tamper-evident proposal on `hitl_policy_gate`, present the one-click Approval UI link (`/ui/approve/{proposal_id}`) and `./scripts/hitl-approve.sh {proposal_id}` to the human reviewer, and verify `approved: true` via `get_hitl_approval_status` / `validate_sdlc_gate.py --verify-hitl-gate` before advancing.
   - **Profile-Aware Strictness:** `lite` (offline) falls back to local `ask_question` (`LOCAL_FALLBACK_DEGRADED`); `standard` (`nonprod`) audits developer sign-off in Spanner; `sovereign` / `prod` enforces four-eyes control (`approver_email != proposer_email`). Agents are strictly blocked from self-approving (`policy_guard.py` blocks `hitl-approve.sh`, `/v1/hitl/approve`, and `/ui/approve/`).
2. **Code Is Downstream of Specs & 2-Speed Multi-Repo Sync:**
   - Every Markdown doc under `specs/{discovery,baseline,features,plan}/` starts with standardized YAML frontmatter (`spec_id`, `repo`, `spec_kind`, `workload_type`, `lifecycle_status`, `owner_id`, `services`, `apis`, `requirements`). Templates stay in the `ai-sdlc` skill bundle (never duplicated into app `specs/templates/`).
   - **Speed 1 (Post-Merge Authoritative Sync):** App CI (canonical starter in `skills/ai_sdlc/examples/cloudbuild.app-template.yaml` / `ci/cloudbuild.app-template.yaml`) posts merged `specs/` to `POST /v1/specs/sync` (zero Spanner IAM in app repos), upserting `ACTIVE` nodes, `SpecDefinesService`, `ChunkEntityMentions`, content-hash-cached 768-dim embeddings, and pruning orphan chunks. Keep `specs/` & `!.env.example` out of `.gcloudignore` and add `artifacts/` to `.gitignore`.
   - **Speed 2 (Pre-Merge Draft Sync):** IDE agents call `propose_adr_or_spec_sync` (`PROPOSED` only) + `open_phase_gate` before PR merge.
   - Every feature requires a zero-placeholder SDD (`validate_sdlc_gate.py --phase execution`), **Deterministic Unit Tests (`pytest`/`vitest`) + Generative Property-Based Tests (`hypothesis`/`fast-check`) + Agent Evals (if AI/Hybrid)** mechanically verified via `validate_sdlc_gate.py --phase execution --run-tests` (binding `artifacts/*.xml|json` into `GATE_2_OPERATION` `payload_sha256`), and living progress tracking in `specs/plan/PROGRESS_REPORT_<YYYYMMDD>.md`.

---

## 2. Mandatory Unified MCP Tool Triggers & Graceful Degradation
1. **Phase → Unified MCP (`/mcp`) Trigger Matrix (All 10 Tools):**
   | Lifecycle Phase | Mandatory / Conditional MCP Tool(s) | Cloud Backend & Purpose |
   | :--- | :--- | :--- |
   | **Phase 0 (Setup / Discovery)** | `search_catalog`, `load_verified_skill` | Discover and load Cloud KMS P-256 verified toolkit skills from GCS / Registry. |
   | **Phase 1 (Inception + Gate 1)** | `query_governing_policies`, `analyze_blast_radius`, `open_phase_gate` *(+ `run_codemender_audit` / `get_audit_job_status` if Brownfield)* | Fetch authoritative `WAF-*`, `SAIF-*`, regulatory overlay & `ORG-*` policies, ISO GQL blast radius, baseline findings (`mode="cached"` <2s or `mode="async"` LRO), and open `GATE_1_INCEPTION` bound to Phase 1 `payload_sha256`. |
   | **Phase 2 (Steps 2.1–2.3 + Gate 2A)** | `propose_adr_or_spec_sync`, `run_codemender_audit`, `get_audit_job_status`, `open_phase_gate`, `get_hitl_approval_status` | Draft/persist `PROPOSED` ADRs/SDDs via `sdd_curator`, run pre-code SAIF audit via `security_codemender`, and open/verify `GATE_2A_PRE_CODE` bound to the 10-section `SPEC-*.md` digest. |
   | **Phase 2 (Step 2.5 Sync + Gate 2)** | `propose_adr_or_spec_sync`, `open_phase_gate`, `get_hitl_approval_status` | Synchronize living spec deltas and open/verify `GATE_2_OPERATION` on `hitl_policy_gate` before Phase 3. |
   | **Phase 3 (Operation + Gate 3)** | `run_codemender_audit`, `get_audit_job_status`, `open_phase_gate`, `get_hitl_approval_status` *(+ `run_autonomous_pr_task` async LRO only on explicit user request)* | Run pre-merge SAIF/CodeMender gate, open/verify `GATE_3_PROD_DEPLOY` (enforced in Cloud Build before `prod`), and optionally delegate PR-only implementation planning to `autonomous_coder`. |
2. **Deterministic Citation Gate:** Every SDD must cite the retrieved policy IDs (`WAF-*`, `SAIF-*`, `ORG-*`) and any tracked `proposal_id`.
3. **Tier-0 (`lite`) & Outage Graceful Degradation (WAF Pillar 3):** If running Tier 0 (`lite`) or if Spanner MCP returns `UPSTREAM_UNAVAILABLE_DEGRADED`, fall back to `_agents/skills/gcp_well_architected_saif/references/fallback_policy_baseline.md` and stamp the SDD explicitly with `policy_source: "LOCAL_FALLBACK_DEGRADED"` and `as_of_timestamp`. Never silently skip WAF/SAIF compliance.

---

## 3. Mandatory 4-Step RCA Protocol & Zero Quick-Patch Standard (Rule 13)
Whenever **any** Unit Test, Property-Based Test (PBT), Integration Test, or Live Agent Evaluation fails:
- **STRICTLY PROHIBITED:** Synthetic mockup fallback records, regex/keyword intent routing patches, special-case `if/else` prompt workarounds, or weakening/deleting failing assertions.
- **MANDATORY 4-STEP RCA:**
  1. **Deep Root Cause Analysis:** Inspect live data, schemas, prompts, tool docstrings, and stack traces.
  2. **Transparent Diagnostic Report:** Explain exact failure mechanics and evidence to the user.
  3. **Present $\ge 2$ Sustainable Architectural Options:** Compare pros, cons, and blast radius.
  4. **Await User Sign-Off (`ask_question`):** Never modify code until the user selects the fix.
- **WAF Graceful Degradation Harmonization:** On transient upstream failure after bounded retries/circuit breaking, return typed `503 UPSTREAM_UNAVAILABLE_DEGRADED` or verified cached read-only data stamped `is_cached_degraded: true` + `as_of_timestamp` — never fake records.

---

## 4. Non-Negotiable Local Safety Rails (Always Enforced)
1. **Zero Public IAM Shortcuts:** Never write `allUsers` or `allAuthenticatedUsers` in Terraform or `gcloud` commands. Internal & AI Cloud Run services require Pattern 1B (Direct IAP `--iap` + JWT verify), Pattern 1A (Global ALB + Cloud Armor + IAP), or Pattern 2 (App OAuth2 + Cloud Armor).
2. **Zero Hardcoded Secrets or Unsafe Config Execution:** Never commit credentials, never pass secrets inline in YAML/TF, and never run raw `source .env` or `eval` on untrusted config strings. Use unified `.env` + `render_env_config.py` + Google Cloud Secret Manager.
3. **Air-Gapped Untrusted Execution & PR-Only Promotion:** Untrusted code (`agy`) and exploit verification (`CodeMender cm verify`) run strictly inside air-gapped gVisor BYOC sandboxes (zero IAM/ADC/metadata). Agents never push directly to `main`/`prod` — all code changes go through reviewed Pull/Merge Requests.
4. **Fail-Closed Client Hooks, Non-Bypassable CI/CD & 4-Point AI Guardrails:** Respect fail-closed `PreToolUse` hooks locally (`policy_guard.py` blocks HITL self-approval and `gcloud builds submit --tag` CI bypasses when `cloudbuild.yaml` exists), always build via `--config=cloudbuild.yaml` (`requestedVerifyOption: VERIFIED`, `logging: CLOUD_LOGGING_ONLY`), and enforce 4-point Model Armor + bound Cloud DLP (`sdpSettings`) callbacks + externalized HITL (`RequestInput`) on all mutating agent tools.
