---
trigger: always_on
description: "Lean Core AI-SDLC Constitution: enforces the 3-Phase AI-SDLC interactive gates, zero-placeholder SDD, mandatory Cloud Spanner Governing Policy Store lookup (WAF, SAIF, Org Policies), Rule 13 4-Step RCA, and non-negotiable local safety rails."
---

# Lean Core Rule: AI-SDLC Gates, Spanner Policy Lookup & Safety Constitution

> **Architecture Split (ADR-07):** This static file stays intentionally compact for 0 ms IDE enforcement and offline/Tier-0 resilience. All detailed **Google Cloud WAF (6 Pillars)**, **Google SAIF / SAIF 2.0 (15 Risks & 4-Point Guardrails)**, **Technical Standards (Rules 1–12)**, **Regulatory Overlays**, and **Customer Org Policies** live dynamically in **Cloud Spanner Enterprise (`SdlcGraph`)**, queried via the Unified MCP Gateway (`/mcp`).

---

## 1. Mandatory 3-Phase AI-SDLC & Interactive Gate Protocol
1. **Analyze Context First $\rightarrow$ Zero Silent Assumptions (`ask_question`):** Inspect `specs/discovery/`, `specs/baseline/`, repo files, and live Spanner policies first. Whenever any required input or architectural trade-off remains ambiguous, **stop and call `ask_question`** with `(Recommended)` WAF/SAIF-compliant choices.
2. **Strict Interactive Phase Gates:** Never transition **Phase 1 (Inception) $\rightarrow$ Phase 2 (SDD Execution)**, **Step 2.3 (Spec Alignment) $\rightarrow$ Step 2.4 (Coding)**, or **Phase 2 $\rightarrow$ Phase 3 (Operation)** without explicit user sign-off via `ask_question`.
3. **Code Is Downstream of Specs:** Every feature/change requires a zero-placeholder SDD in `specs/features/SPEC-<YYYYMMDD>-<TITLE>.md` (validated by `validate_sdlc_gate.py --phase execution`), **Deterministic Unit Tests (`pytest`/`vitest`) + Generative Property-Based Tests (`hypothesis`/`fast-check`)** for every step, and living progress tracking in `specs/plan/PROGRESS_REPORT_<YYYYMMDD>.md`.

---

## 2. Mandatory Spanner Governing Policy Lookup & Graceful Degradation
1. **Phase 1 & Phase 2 Lookup Mandate:** Before approving Phase 1 architecture or completing Phase 2 SDD Sections 3–8, **MUST invoke Unified MCP `/mcp` $\rightarrow$ `query_governing_policies` and `analyze_blast_radius`** to fetch the customer's authoritative `WAF-*`, `SAIF-*`, `GOV-*`, regulatory overlay, and `ORG-*` requirements + governing ADRs from Cloud Spanner.
2. **Deterministic Citation Gate:** Every SDD must cite the retrieved policy IDs (`WAF-*`, `SAIF-*`, `ORG-*`).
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
4. **Fail-Closed Client Hooks & 4-Point AI Guardrails:** Respect fail-closed `PreToolUse` hooks locally and enforce 4-point Model Armor + bound Cloud DLP (`sdpSettings`) callbacks + externalized HITL (`RequestInput`) on all mutating agent tools.
