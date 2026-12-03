# Compact Local Degraded-Mode Policy Baseline (`LOCAL_FALLBACK_DEGRADED`)

> **Usage Scope:** Use this compact baseline **ONLY** when operating in **Tier 0 (`lite`, no Spanner)** or when the Cloud Spanner Governing Policy Store (`/mcp` $\rightarrow$ `query_governing_policies`) returns `UPSTREAM_UNAVAILABLE_DEGRADED`. Always stamp SDDs with `policy_source: "LOCAL_FALLBACK_DEGRADED"` and `as_of_timestamp`.

## 1. Google Cloud WAF 6 Pillars (`WAF-01`..`WAF-06`)
- **`WAF-01` Operational Excellence:** 100% Terraform Infrastructure Manager IaC, Cloud Build CI/CD canary + auto-rollback, dual `/health` (external GFE) & `/healthz` (internal Cloud Run) probes, OpenTelemetry Cloud Trace, structured JSON Cloud Logging, SLO burn-rate alerts.
- **`WAF-02` Security, Privacy & Compliance:** Zero `allUsers`/`allAuthenticatedUsers`; Pattern 1B (Direct Cloud Run IAP + JWT verify) default or Pattern 1A (ALB + Cloud Armor + IAP) for Tier-1/Regulated; per-resource least-privilege SAs; CodeMender SAST + Artifact Analysis + SLSA L3 / Binary Auth; Tier-2 VPC-SC + CMEK + WORM Audit Logs.
- **`WAF-03` Reliability:** Realistic SLOs (<100%, default `99.9%`), explicit RTO/RPO (`<= 30m` / `<= 5m`), multi-zone HA, circuit breakers, exponential backoff + jitter, Provisioned Throughput + PayGo spillover, and transparent graceful degradation (`503 UPSTREAM_UNAVAILABLE_DEGRADED`, zero synthetic mockups).
- **`WAF-04` Cost Optimization (FinOps):** Mandatory labels (`env`, `service`, `owner`, `cost_center`), live Billing API cost models (zero cached prices), `nonprod` scale-to-zero, Context Caching, tiered model routing, Spanner Locality Group 30d SSD$\rightarrow$HDD spill, CUDs.
- **`WAF-05` Performance Optimization:** Single-region co-location (`asia-southeast1` default), TTL + single-flight caching, SSE streaming (`X-Accel-Buffering: no`), Startup CPU Boost + `prod` `min-instances >= 1`.
- **`WAF-06` Sustainability:** High-`CFE %` region selection within residency/RTT bounds, scale-to-zero idle compute, 90d TTL dark-data purging, Carbon Footprint BigQuery export.

## 2. Google SAIF & SAIF 2.0 15 Risks (`SAIF-DP`..`SAIF-RAC`)
- **Data (`DP`, `UTD`, `EDH`):** Locked ingestion IAM + SHA-256 checksums; `GOOGLE_GENAI_USE_ENTERPRISE=TRUE` zero training; `before_agent` Cloud DLP tokenization + `inspect_for_memory_poisoning()`.
- **Infrastructure (`MST`, `MXF`, `MDT`, `DMS`):** CodeMender + SLSA L3 + KMS P-256 skill signing; VPC-SC/CMEK; Infra Manager drift control; hard `AGENT_MAX_STEPS` / `AGENT_MAX_FIX_ROUNDS` / token / timeout execution budgets.
- **Model (`MRE`, `IIC`, `PIJ`, `MEV`, `SDD`, `ISD`):** Per-user rate caps; vetted `FunctionTool`/MCP allowlists; **4-point Model Armor + bound Cloud DLP (`sdpSettings`)** (`before_agent`, `before_model`, `after_tool` Indirect `PIJ`, `after_model` outbound DLP + URL allowlist); `User Auth` + server-side OIDC `@caller_email` binding.
- **Application (`IMO`, `RAC`):** $1.000$ groundedness citations, Pydantic validation, independent test/review separation, air-gapped gVisor BYOC sandboxes (zero IAM/metadata), externalized `RequestInput` HITL + `X-Idempotency-Key`, PR-only merges.
