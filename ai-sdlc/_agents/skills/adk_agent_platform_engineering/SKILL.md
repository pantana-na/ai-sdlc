---
name: adk-agent-platform-engineering
description: >-
  Guides building, sandboxing, and deploying production Google ADK 2.0 agents using
  All Gemini 4 models, the agy headless CLI harness, air-gapped gVisor BYOC sandboxes,
  Managed Sessions/Memory Bank poisoning hygiene, and parent-runtime OTel logging on
  Gemini Enterprise Agent Platform. Use when designing or implementing ADK 2.0 workflows,
  Gemini 4 model factories, or sandboxed coding/security agents. Don't use for non-AI
  regular web apps or static cost estimation.
---

# ADK 2.0, Gemini 4 & Air-Gapped Sandbox Engineering Skill

## Core Architecture Standards
1. **ADK 2.0 Native Primitives:** Build deterministic workflows using `Workflow`, `@node`, `JoinNode`, `RetryConfig`, `RequestInput` (externalized HITL), `GlobalInstructionPlugin`, and `EnvironmentToolset` — avoid legacy ADK 1.x `SequentialAgent`/`LoopAgent` workarounds.
2. **All Gemini 4 Contract (`GOOGLE_GENAI_USE_ENTERPRISE=TRUE`):**
   - Use parameterized `.env` variables (`MODEL_ORCHESTRATOR=gemini-4-hydrogen`, `MODEL_DEEP_REASONING=gemini-4-neon`, `MODEL_CODING_TOOL=gemini-4-hydrogen`, `MODEL_REGIONAL_FALLBACK=gemini-4-argon`).
   - Configure `ThinkingConfig(thinking_level="LOW"|"MEDIUM"|"HIGH"|"XHIGH")` strictly — **never** pass `thinking_budget`, `temperature`, `top_p`, or `top_k` (HTTP 400 or ignored on Gemini 4).
   - Use `client_kwargs` (never legacy `api_client`) and automatic regional fallback to `gemini-4-argon` (`asia-southeast1`) when `MODEL_LOCATION != global`.
3. **Trusted Runtime vs. Air-Gapped gVisor BYOC Sandbox:**
   - Trusted `ReasoningEngine` holds dedicated least-privilege SA / SPIFFE `AGENT_IDENTITY`, invokes Gemini 4, enforces **4-point Model Armor + bound Cloud DLP (`sdpSettings`) callbacks**, and logs OTel traces.
   - Untrusted code (`agy`, `pytest`, `hypothesis`, `ruff`) and security PoCs (`CodeMender cm`) execute strictly in **gVisor BYOC sandboxes** (`USER appuser` UID 1000, read-only `runner.py`, `cwd` confinement, `ALLOWED_EXEC_ENV_KEYS`, OS process-group `SIGTERM`/`SIGKILL` timeouts, **zero IAM / zero ADC / blocked metadata server**).
4. **Outer ADK Factory + Inner `agy` Harness:** Always separate planning (`gemini-4-neon` `SpecPlan`), coding (`agy` via `gemini-4-hydrogen` with `--conversation` continuity & 4-tier exit codes `0/1/2/3`), independent parallel verification (`pytest`/`hypothesis`/`ruff`), independent review (`CodeReviewReport` via `gemini-4-neon`), and externalized HITL (`RequestInput`) — the coder never grades itself.
5. **State, Memory Hygiene & Parent-Runtime Telemetry:** Pair `VertexAiSessionService` + `VertexAiMemoryBankService` with `inspect_for_memory_poisoning()` (stripping `<untrusted_content>` and secrets before ingestion) and emit redacted JSON Cloud Logs on the parent `ReasoningEngine` resource.

## References
- [ADK 2.0, Gemini 4 & gVisor Sandbox Patterns](./references/adk2_gemini4_and_sandboxes.md)
- [Skill Maintenance Manifest](./references/maintenance.md)
