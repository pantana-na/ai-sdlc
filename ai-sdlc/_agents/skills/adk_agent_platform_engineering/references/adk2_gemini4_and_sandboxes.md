# ADK 2.0, Gemini 4 & gVisor BYOC Sandbox Reference

## 1. Gemini 4 Client & Thinking Contract
- Always set `GOOGLE_GENAI_USE_ENTERPRISE=TRUE` (Zero Data Retention enterprise path).
- Pass `ThinkingConfig(thinking_level=...)` (`LOW` for routing/eval, `MEDIUM` for coding/curation, `HIGH` for architecture/security/review). Never pass `MINIMAL`, `thinking_budget`, `temperature`, `top_p`, or `top_k`.
- If `MODEL_LOCATION != "global"`, automatically switch `gemini-4-hydrogen`/`gemini-4-neon` to `MODEL_REGIONAL_FALLBACK` (`gemini-4-argon` in `asia-southeast1`).

## 2. Four Risk-Partitioned Toolkit Agents (`agents/`)
1. **`ArchitectGraphRagAgent` (`gemini-4-neon`, Read-Only):** Queries Spanner `SdlcGraph` for WAF/SAIF/Org policies and multi-hop blast radius.
2. **`SddCuratorAgent` (`gemini-4-hydrogen`, Dual-Path HITL):** Writes `PROPOSED`-only ADRs/specs behind `RequestInput` + `X-Idempotency-Key` (never overwrites `ACCEPTED`/`SUPERSEDED`).
3. **`SecurityCodeMenderAgent` (`gemini-4-neon`, Sandbox Delegator):** Runs `cm find`/`verify`/`fix` inside `security-sandbox`; maps to SAIF 15 Risks; gates `cm fix` behind HITL.
4. **`AutonomousCodingAgent` (`agy_harness` `Workflow`):** `SpecPlan` (`neon`) $\rightarrow$ `agy` (`hydrogen`) in `coding-sandbox` $\rightarrow$ parallel `pytest`/`hypothesis`/`ruff` `JoinNode` $\rightarrow$ bounded `MAX_FIX_ROUNDS` $\rightarrow$ independent `CodeReviewReport` (`neon`) $\rightarrow$ `RequestInput` HITL $\rightarrow$ PR-only output.

## 3. Production Terraform & FastAPI Runtime Gotchas
- Wire explicit `depends_on` for all 3 Google-managed service agents (`gcp-sa-aiplatform-re`, `gcp-sa-vertex-sandbox`, `gcp-sa-aiplatform`) scoped to repo-level Artifact Registry reader.
- BYOC Runtime FastAPI adapter must expose `GET /`, `GET /is_busy`, `POST /api/reasoning_engine`, and `POST /api/stream_reasoning_engine`.
- Never use unpinned `curl | sh` in production Dockerfiles; pin base images and CLI binaries by SHA-256 checksums.
