"""
Real Google ADK 2.0 Multi-Agent Graph & Live Gemini 4 Execution Engine (`agents/adk_runtime.py`).

Wires the 4 risk-partitioned ADK `LlmAgent` subagents under `OrchestratorAgent`:
  1. `architect_graphrag`: Read-Only Spanner `SdlcGraph` & WAF/SAIF policy analysis (`gemini-4-neon`)
  2. `sdd_curator`: SDD & ADR proposal drafting + HITL approval verification (`gemini-4-hydrogen`)
  3. `security_codemender`: CodeMender & Spanner `SecurityComplianceImpactView` audit (`gemini-4-neon`)
  4. `autonomous_coder`: PR-only coding plan & SDD verification (`gemini-4-hydrogen`)

Every LLM turn and tool call is guarded by live 4-point Model Armor + Cloud DLP callbacks.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

from agents.callbacks.saif_guardrails import (
    after_model_callback,
    after_tool_callback,
    before_agent_or_model_callback,
    emit_parent_runtime_log,
)
from agents.orchestrator import build_agent_roster

logger = logging.getLogger(__name__)


def spanner_query_governing_policies(framework: str = "ALL") -> str:
    """Query authoritative WAF, SAIF 2.0, and org policies from Cloud Spanner `Requirements`."""
    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "policies": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    fw = (framework or "ALL").strip()
    rows: list[dict[str, str]] = []
    with db.snapshot() as snap:
        for req_id, r_fw, src, title, sev, desc in snap.execute_sql(
            "SELECT req_id, framework, policy_source, title, severity, description "
            "FROM Requirements WHERE @fw = 'ALL' OR framework = @fw ORDER BY req_id",
            params={"fw": fw},
            param_types={"fw": spanner.param_types.STRING},
        ):
            rows.append(
                {
                    "req_id": req_id,
                    "framework": r_fw,
                    "policy_source": src,
                    "title": title,
                    "severity": sev,
                    "description": desc,
                }
            )
    raw = json.dumps({"status": "OK", "count": len(rows), "policies": rows})
    verdict = after_tool_callback("spanner_query_governing_policies", raw)
    return verdict.sanitized_text


def spanner_analyze_blast_radius(api_id: str) -> str:
    """Run cycle-safe ISO GQL MATCH TRAIL blast-radius traversal on Cloud Spanner `SdlcGraph`."""
    clean_api = api_id.strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{2,63}", clean_api):
        return json.dumps({"status": "INVALID_ARGUMENT", "error": f"Invalid api_id: {api_id!r}"})

    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "impacted_callers": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    callers: list[dict[str, str]] = []
    with db.snapshot() as snap:
        for svc_id, svc_name, tier, t_api, status in snap.execute_sql(
            "GRAPH SdlcGraph MATCH TRAIL (caller:Service)-[:DEPENDS_ON|CALLS_API*1..4]->(target:Api {api_id: @api_id}) "
            "RETURN DISTINCT caller.service_id, caller.service_name, caller.tier, target.api_id, target.lifecycle_status",
            params={"api_id": clean_api},
            param_types={"api_id": spanner.param_types.STRING},
        ):
            callers.append(
                {
                    "service_id": svc_id,
                    "service_name": svc_name,
                    "tier": tier,
                    "target_api_id": t_api,
                    "lifecycle_status": status,
                }
            )
    raw = json.dumps({"status": "OK", "api_id": clean_api, "impacted_callers": callers})
    verdict = after_tool_callback("spanner_analyze_blast_radius", raw)
    return verdict.sanitized_text


def spanner_audit_security_findings(min_severity: str = "HIGH") -> str:
    """Query open security findings and violated WAF/SAIF policies from `SecurityComplianceImpactView`."""
    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "findings": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    sev = min_severity.upper()
    findings: list[dict[str, Any]] = []
    with db.snapshot() as snap:
        for fid, scanner, s, risk, triage, svc, req_id, fw in snap.execute_sql(
            "SELECT finding_id, scanner, severity, saif_risk_id, triage_status, service_id, req_id, framework "
            "FROM SecurityComplianceImpactView "
            "WHERE (@min_sev = 'LOW') "
            "   OR (@min_sev = 'MEDIUM' AND severity IN ('CRITICAL', 'HIGH', 'MEDIUM')) "
            "   OR (@min_sev = 'HIGH' AND severity IN ('CRITICAL', 'HIGH')) "
            "   OR (@min_sev = 'CRITICAL' AND severity = 'CRITICAL')",
            params={"min_sev": sev},
            param_types={"min_sev": spanner.param_types.STRING},
        ):
            findings.append(
                {
                    "finding_id": fid,
                    "scanner": scanner,
                    "severity": s,
                    "saif_risk_id": risk,
                    "triage_status": triage,
                    "service_id": svc,
                    "req_id": req_id,
                    "framework": fw,
                }
            )
    raw = json.dumps({"status": "OK", "min_severity": sev, "count": len(findings), "findings": findings})
    verdict = after_tool_callback("spanner_audit_security_findings", raw)
    return verdict.sanitized_text


def _build_thinking_config(thinking_level: str) -> Any | None:
    """Build Gemini 4 `GenerateContentConfig(thinking_config=...)` safely when supported by google-genai."""
    try:
        from google.genai import types

        return types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=thinking_level)  # type: ignore[arg-type]
        )
    except Exception:
        return None


def build_adk_agent_graph() -> dict[str, Any]:
    """Instantiate real `google-adk` LlmAgent instances wired to Gemini 4 & live Spanner tools."""
    from google.adk.agents import LlmAgent

    t_orch = os.getenv("THINKING_LEVEL_ORCHESTRATOR", "LOW").upper()
    t_deep = os.getenv("THINKING_LEVEL_DEEP", "HIGH").upper()
    t_code = os.getenv("THINKING_LEVEL_CODING", "MEDIUM").upper()

    roster = build_agent_roster(
        model_location=os.getenv("MODEL_LOCATION", "global"),
        ai_region=os.getenv("AI_REGION", "asia-southeast1"),
        model_orchestrator=os.getenv("MODEL_ORCHESTRATOR", "gemini-4-hydrogen"),
        model_deep=os.getenv("MODEL_DEEP_REASONING", "gemini-4-neon"),
        model_coding=os.getenv("MODEL_CODING_TOOL", "gemini-4-hydrogen"),
        regional_fallback=os.getenv("MODEL_REGIONAL_FALLBACK", "gemini-4-argon"),
        enable_autonomous_coder=os.getenv("ENABLE_AGENT_AUTONOMOUS_CODER", "true").lower() == "true",
        enable_codemender=os.getenv("ENABLE_AGENT_CODEMENDER", "false").lower() == "true",
        enable_dual_path_write=os.getenv("ENABLE_SPANNER_DUAL_PATH_WRITE", "true").lower() == "true",
        thinking_orchestrator=t_orch,  # type: ignore[arg-type]
        thinking_deep=t_deep,  # type: ignore[arg-type]
        thinking_coding=t_code,  # type: ignore[arg-type]
    )

    def _make_agent(
        name: str,
        model_id: str,
        thinking_level: str,
        description: str,
        instruction: str,
        tools: list[Any] | None = None,
        sub_agents: list[Any] | None = None,
    ) -> Any:
        kwargs: dict[str, Any] = {
            "name": name,
            "model": model_id,
            "description": description,
            "instruction": instruction,
        }
        gen_cfg = _build_thinking_config(thinking_level)
        if gen_cfg is not None:
            kwargs["generate_content_config"] = gen_cfg
        if tools:
            kwargs["tools"] = tools
        if sub_agents:
            kwargs["sub_agents"] = sub_agents
        return LlmAgent(**kwargs)

    architect = _make_agent(
        name="architect_graphrag",
        model_id=roster["architect_graphrag"].model.model_id,
        thinking_level=roster["architect_graphrag"].model.thinking_level,
        description="Read-Only Architect & Spanner GraphRAG analyst for WAF/SAIF compliance and API blast radius.",
        instruction=(
            "You are the Enterprise AI-SDLC Architect & GraphRAG Agent. Always ground every policy or "
            "architecture recommendation in live Cloud Spanner `Requirements` via `spanner_query_governing_policies` "
            "and `spanner_analyze_blast_radius`. Never fabricate policies or records."
        ),
        tools=[spanner_query_governing_policies, spanner_analyze_blast_radius],
    )

    curator = _make_agent(
        name="sdd_curator",
        model_id=roster["sdd_curator"].model.model_id,
        thinking_level=roster["sdd_curator"].model.thinking_level,
        description="SDD & Governing Knowledge Curator that prepares PROPOSED ADR/Spec drafts for HITL review.",
        instruction=(
            "You are the SDD & Knowledge Curator Agent. Query existing governing policies via "
            "`spanner_query_governing_policies` first, then draft a structured PROPOSED ADR or SDD update "
            "explicitly stating it requires human-in-the-loop approval via the externalized HITL Policy Gate."
        ),
        tools=[spanner_query_governing_policies, spanner_analyze_blast_radius],
    )

    agents_map: dict[str, Any] = {
        "architect_graphrag": architect,
        "sdd_curator": curator,
    }
    sub_agents = [architect, curator]

    if "security_codemender" in roster:
        sec_agent = _make_agent(
            name="security_codemender",
            model_id=roster["security_codemender"].model.model_id,
            thinking_level=roster["security_codemender"].model.thinking_level,
            description="Security & CodeMender SAIF 15-Risk auditor.",
            instruction=(
                "You are the Security & CodeMender Agent. Query open findings via `spanner_audit_security_findings` "
                "and governing SAIF controls via `spanner_query_governing_policies`, then present prioritized "
                "remediation options requiring explicit HITL approval before patching."
            ),
            tools=[spanner_audit_security_findings, spanner_query_governing_policies],
        )
        agents_map["security_codemender"] = sec_agent
        sub_agents.append(sec_agent)

    if "autonomous_coder" in roster:
        coder_agent = _make_agent(
            name="autonomous_coder",
            model_id=roster["autonomous_coder"].model.model_id,
            thinking_level=roster["autonomous_coder"].model.thinking_level,
            description="Autonomous Coding Agent producing SDD-aligned, PR-only implementation plans.",
            instruction=(
                "You are the Autonomous Coding Agent. Verify applicable WAF/SAIF policies via "
                "`spanner_query_governing_policies`, enforce Unit + Hypothesis PBT coverage, and output "
                "PR-only implementation steps without direct production pushes."
            ),
            tools=[spanner_query_governing_policies],
        )
        agents_map["autonomous_coder"] = coder_agent
        sub_agents.append(coder_agent)

    orchestrator = _make_agent(
        name="orchestrator",
        model_id=roster["orchestrator"].model.model_id,
        thinking_level=roster["orchestrator"].model.thinking_level,
        description="MECE Intent Router & AI-SDLC Session Coordinator.",
        instruction=(
            "You are the Enterprise AI-SDLC Root Orchestrator. Classify user requests into canonical MECE intents "
            "(ARCHITECTURE_IMPACT_ANALYSIS, SDD_GOVERNANCE_CURATION, SECURITY_SAST_AUDIT, "
            "AUTONOMOUS_PR_IMPLEMENTATION, IDE_TOOLKIT_OPERATIONS, or OTHERS) and delegate to the appropriate "
            "risk-partitioned sub-agent. Never bypass HITL or WAF/SAIF guardrails."
        ),
        sub_agents=sub_agents,
    )
    agents_map["orchestrator"] = orchestrator
    return agents_map


async def run_adk_turn(
    session_id: str,
    prompt: str,
    target_agent: str = "orchestrator",
) -> dict[str, Any]:
    """Execute a real ADK 2.0 Runner turn guarded by 4-point live Model Armor + Cloud DLP."""
    in_verdict = before_agent_or_model_callback(prompt)
    if in_verdict.blocked:
        return {
            "status": "BLOCKED_BY_MODEL_ARMOR",
            "guardrail_source": in_verdict.guardrail_source,
            "reason": in_verdict.reason,
        }

    from google.adk.runners import Runner
    from google.adk.sessions import InMemorySessionService
    from google.genai import types

    agents_map = build_adk_agent_graph()
    selected_name = target_agent if target_agent in agents_map else "orchestrator"
    agent = agents_map[selected_name]

    session_service = InMemorySessionService()
    app_name = "ai-sdlc-orchestrator"
    user_id = "authenticated-caller"
    await session_service.create_session(app_name=app_name, user_id=user_id, session_id=session_id)

    runner = Runner(agent=agent, app_name=app_name, session_service=session_service)
    content = types.Content(role="user", parts=[types.Part(text=in_verdict.sanitized_text)])

    run_kwargs: dict[str, Any] = {"user_id": user_id, "session_id": session_id, "new_message": content}
    try:
        from google.adk.agents.run_config import RunConfig

        max_steps = max(1, int(os.getenv("AGENT_MAX_STEPS", "25")))
        run_kwargs["run_config"] = RunConfig(max_llm_calls=max_steps)
    except (ImportError, ValueError, TypeError) as exc:
        logger.debug("Skipping ADK RunConfig(max_llm_calls): %s", exc)

    final_chunks: list[str] = []
    async for event in runner.run_async(**run_kwargs):
        if event.content and event.content.parts:
            for part in event.content.parts:
                if getattr(part, "text", None):
                    final_chunks.append(part.text)

    raw_response = "\n".join(final_chunks).strip() or "(No text output emitted by agent)"
    out_verdict = after_model_callback(raw_response)

    emit_parent_runtime_log(
        session_id=session_id,
        agent_id=selected_name,
        event_type="adk_turn_complete",
        payload={
            "input_guardrail": in_verdict.guardrail_source,
            "output_guardrail": out_verdict.guardrail_source,
            "dlp_redactions": in_verdict.dlp_redactions + out_verdict.dlp_redactions,
        },
    )

    return {
        "status": "OK" if not out_verdict.blocked else "BLOCKED_OUTBOUND",
        "session_id": session_id,
        "agent_id": selected_name,
        "model_id": str(agent.model),
        "input_guardrail": in_verdict.guardrail_source,
        "output_guardrail": out_verdict.guardrail_source,
        "response": out_verdict.sanitized_text,
    }
