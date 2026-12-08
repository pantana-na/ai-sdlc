"""
Real Google ADK 2.0 Multi-Agent Graph & Live Gemini 4 Execution Engine (`agents/adk_runtime.py`).

Wires the 4 risk-partitioned ADK `LlmAgent` subagents under `OrchestratorAgent`:
  1. `architect_graphrag`: Read-Only Spanner `SdlcGraph` & WAF/SAIF policy analysis (`gemini-4-neon`)
  2. `sdd_curator`: SDD & `PROPOSED`-only ADR persistence + HITL proposal tracking (`gemini-4-hydrogen`)
  3. `security_codemender`: Always-active Spanner `SecurityComplianceImpactView` & SAIF 15-Risk audit (`gemini-4-neon`)
  4. `autonomous_coder`: PR-only coding plan, SDD verification & optional gVisor sandbox delegation (`gemini-4-hydrogen`)

Every LLM turn and tool call is guarded by live 4-point Model Armor + Cloud DLP callbacks,
prefers the deployed per-persona Cloud Run MCP Toolboxes (`TOOLBOX_*_URL`) via OIDC ID tokens,
and persists multi-turn sessions across turns in a process-scoped session service.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import logging
import os
import re
import uuid
from typing import Any

from agents.callbacks.saif_guardrails import (
    after_model_callback,
    after_tool_callback,
    before_agent_or_model_callback,
    emit_parent_runtime_log,
)
from agents.orchestrator import build_agent_roster

logger = logging.getLogger(__name__)

_SESSION_SERVICE: Any | None = None


def _get_session_service() -> Any:
    """Return a process-scoped persistent ADK session service so multi-turn sessions retain state."""
    global _SESSION_SERVICE
    if _SESSION_SERVICE is None:
        from google.adk.sessions import InMemorySessionService

        _SESSION_SERVICE = InMemorySessionService()
    return _SESSION_SERVICE


def _parse_mcp_toolbox_rows(body: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Parse standard MCP Toolbox `/mcp` JSON-RPC `tools/call` responses into row dicts."""
    if not isinstance(body, dict) or body.get("error"):
        return None
    res = body.get("result")
    if isinstance(res, dict):
        if res.get("isError"):
            return None
        content = res.get("content")
        if isinstance(content, list):
            rows: list[dict[str, Any]] = []
            for item in content:
                if not isinstance(item, dict):
                    continue
                txt = item.get("text")
                if not isinstance(txt, str) or not txt.strip():
                    continue
                parsed = json.loads(txt)
                if isinstance(parsed, list):
                    rows.extend(dict(r) for r in parsed if isinstance(r, dict))
                elif isinstance(parsed, dict):
                    rows.append(dict(parsed))
            return rows
    if isinstance(res, str):
        parsed = json.loads(res) if res.strip() else []
        if isinstance(parsed, list):
            return [dict(r) for r in parsed if isinstance(r, dict)]
    if isinstance(res, list):
        return [dict(r) for r in res if isinstance(r, dict)]
    return None


def _invoke_persona_toolbox(
    env_var: str,
    tool_name: str,
    params: dict[str, Any],
) -> tuple[list[dict[str, Any]], str] | None:
    """Call a deployed per-persona Cloud Run MCP Toolbox service via standard MCP `/mcp` + OIDC ID token."""
    toolbox_url = os.getenv(env_var, "").strip().rstrip("/")
    if not toolbox_url.startswith("https://"):
        return None
    try:
        import google.auth.transport.requests
        import google.oauth2.id_token
        import requests

        id_token = str(
            google.oauth2.id_token.fetch_id_token(google.auth.transport.requests.Request(), toolbox_url)
        )
        endpoint = f"{toolbox_url}/mcp"
        rpc_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": params},
        }
        resp = requests.post(
            endpoint,
            headers={"Authorization": f"Bearer {id_token}", "Content-Type": "application/json"},
            json=rpc_body,
            timeout=20,
        )
        if resp.status_code != 200:
            return None
        rows = _parse_mcp_toolbox_rows(resp.json())
        if rows is not None:
            return rows, f"mcp_toolbox://{endpoint}#{tool_name}"
    except Exception as exc:
        logger.debug("Persona toolbox %s/%s fallback to Spanner SDK: %s", env_var, tool_name, exc)
    return None


def spanner_query_governing_policies(framework: str = "ALL") -> str:
    """Query authoritative WAF, SAIF 2.0, regulatory overlays, and org policies from Spanner `Requirements`."""
    fw = (framework or "ALL").strip()
    tbx = _invoke_persona_toolbox("TOOLBOX_ANALYST_URL", "query_governing_policies", {"framework_filter": fw})
    if tbx is not None:
        rows, src = tbx
        raw = json.dumps({"status": "OK", "source": src, "count": len(rows), "policies": rows})
        return after_tool_callback("spanner_query_governing_policies", raw).sanitized_text

    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "policies": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    rows_fb: list[dict[str, str]] = []
    with db.snapshot() as snap:
        for req_id, r_fw, src_val, title, sev, desc in snap.execute_sql(
            "SELECT req_id, framework, policy_source, title, severity, description "
            "FROM Requirements WHERE @fw = 'ALL' OR framework = @fw ORDER BY req_id",
            params={"fw": fw},
            param_types={"fw": spanner.param_types.STRING},
        ):
            rows_fb.append(
                {
                    "req_id": req_id,
                    "framework": r_fw,
                    "policy_source": src_val,
                    "title": title,
                    "severity": sev,
                    "description": desc,
                }
            )
    raw = json.dumps({"status": "OK", "source": "spanner", "count": len(rows_fb), "policies": rows_fb})
    verdict = after_tool_callback("spanner_query_governing_policies", raw)
    return verdict.sanitized_text


def spanner_analyze_blast_radius(api_id: str) -> str:
    """Run cycle-safe ISO GQL MATCH TRAIL blast-radius traversal on Cloud Spanner `SdlcGraph`."""
    clean_api = api_id.strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{2,63}", clean_api):
        return json.dumps({"status": "INVALID_ARGUMENT", "error": f"Invalid api_id: {api_id!r}"})

    tbx = _invoke_persona_toolbox("TOOLBOX_ANALYST_URL", "analyze_api_blast_radius", {"api_id": clean_api})
    if tbx is not None:
        callers, src = tbx
        raw = json.dumps({"status": "OK", "source": src, "api_id": clean_api, "impacted_callers": callers})
        return after_tool_callback("spanner_analyze_blast_radius", raw).sanitized_text

    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "impacted_callers": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    callers_fb: list[dict[str, str]] = []
    with db.snapshot() as snap:
        for svc_id, svc_name, tier, t_api, status in snap.execute_sql(
            "GRAPH SdlcGraph MATCH TRAIL (caller:Service)-[:DEPENDS_ON|CALLS_API]->{1,4}(target:Api {api_id: @api_id}) "
            "RETURN DISTINCT caller.service_id, caller.service_name, caller.tier, target.api_id, target.lifecycle_status",
            params={"api_id": clean_api},
            param_types={"api_id": spanner.param_types.STRING},
        ):
            callers_fb.append(
                {
                    "service_id": svc_id,
                    "service_name": svc_name,
                    "tier": tier,
                    "target_api_id": t_api,
                    "lifecycle_status": status,
                }
            )
    raw = json.dumps({"status": "OK", "source": "spanner", "api_id": clean_api, "impacted_callers": callers_fb})
    verdict = after_tool_callback("spanner_analyze_blast_radius", raw)
    return verdict.sanitized_text


def spanner_audit_security_findings(min_severity: str = "HIGH") -> str:
    """Query open security findings and violated WAF/SAIF policies from `SecurityComplianceImpactView`."""
    sev = (min_severity or "HIGH").upper()
    tbx = _invoke_persona_toolbox("TOOLBOX_AUDITOR_URL", "audit_security_compliance_impact", {"min_severity": sev})
    if tbx is not None:
        rows, src = tbx
        raw = json.dumps({"status": "OK", "source": src, "min_severity": sev, "count": len(rows), "findings": rows})
        return after_tool_callback("spanner_audit_security_findings", raw).sanitized_text

    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")
    if not (project and instance_id and database_id):
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "findings": []})

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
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
    raw = json.dumps({"status": "OK", "source": "spanner", "min_severity": sev, "count": len(findings), "findings": findings})
    verdict = after_tool_callback("spanner_audit_security_findings", raw)
    return verdict.sanitized_text


def _normalize_adr_id(raw_adr_id: str, title: str) -> str:
    candidate = (raw_adr_id or "").strip().upper()
    if re.fullmatch(r"ADR-[0-9]{3,6}", candidate):
        return candidate
    num = int(hashlib.sha256(f"{candidate}:{title}".encode()).hexdigest()[:6], 16) % 900000 + 100000
    return f"ADR-{num}"


def spanner_propose_adr_draft(
    title: str,
    summary: str,
    adr_id: str = "",
    owner_id: str = "team-platform-governance",
) -> str:
    """Persist a bounded PROPOSED-only ADR draft + HITL_PROPOSAL AuditEvent for externalized HITL approval.

    Cannot overwrite ACCEPTED or SUPERSEDED ADRs. Returns `{proposal_id, payload_sha256, status}`
    so callers can track approval via `get_hitl_approval_status` and `hitl_policy_gate`.
    """
    clean_title = (title or "").strip()[:512]
    clean_summary = (summary or "").strip()
    if not clean_title or not clean_summary:
        return json.dumps({"status": "INVALID_ARGUMENT", "error": "title and summary are required"})

    clean_owner = (owner_id or "team-platform-governance").strip().lower()
    if not re.fullmatch(r"team-[a-z0-9\-]{2,58}", clean_owner):
        clean_owner = "team-platform-governance"

    norm_adr_id = _normalize_adr_id(adr_id, clean_title)
    canonical = json.dumps(
        {"adr_id": norm_adr_id, "owner_id": clean_owner, "summary": clean_summary, "title": clean_title},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical).hexdigest()
    idempotency_key = f"adr-{payload_sha256[:24]}"
    proposer_email = os.getenv("AGENT_PROPOSER_EMAIL", "sdd-curator@ai-sdlc.internal")
    hitl_gate_url = os.getenv("HITL_GATE_URL", "").strip()

    dual_write = os.getenv("ENABLE_SPANNER_DUAL_PATH_WRITE", "true").lower() == "true"
    project = os.getenv("GCP_PROJECT") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance_id = os.getenv("SPANNER_INSTANCE", "")
    database_id = os.getenv("SPANNER_DATABASE", "")

    if not dual_write:
        return json.dumps(
            {
                "status": "PROPOSED_GIT_PR_ONLY",
                "proposal_id": norm_adr_id,
                "adr_id": norm_adr_id,
                "owner_id": clean_owner,
                "payload_sha256": payload_sha256,
                "idempotency_key": idempotency_key,
                "persisted_in_spanner": False,
                "hitl_gate_url": hitl_gate_url,
            }
        )

    if not (project and instance_id and database_id):
        return json.dumps(
            {
                "status": "PROPOSED_AWAITING_HITL",
                "proposal_id": norm_adr_id,
                "adr_id": norm_adr_id,
                "owner_id": clean_owner,
                "payload_sha256": payload_sha256,
                "idempotency_key": idempotency_key,
                "persisted_in_spanner": False,
                "reason": "SPANNER_INSTANCE not configured (offline/test mode)",
                "hitl_gate_url": hitl_gate_url,
            }
        )

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    today_date = datetime.datetime.now(tz=datetime.UTC).date()

    def _txn(transaction: Any) -> dict[str, Any]:
        # Guard: never overwrite ACCEPTED or SUPERSEDED ADRs
        existing_adr = list(
            transaction.execute_sql(
                "SELECT lifecycle_status FROM Adrs WHERE adr_id = @aid",
                params={"aid": norm_adr_id},
                param_types={"aid": spanner.param_types.STRING},
            )
        )
        if existing_adr and existing_adr[0][0] in ("ACCEPTED", "SUPERSEDED"):
            return {
                "status": "CONFLICT_IMMUTABLE_ADR",
                "proposal_id": norm_adr_id,
                "adr_id": norm_adr_id,
                "existing_status": existing_adr[0][0],
                "persisted_in_spanner": False,
            }

        # Ensure FK parent owner exists so clean-start Spanner DBs never hit fk_adrs_owner error
        existing_owner = list(
            transaction.execute_sql(
                "SELECT owner_id FROM Owners WHERE owner_id = @oid",
                params={"oid": clean_owner},
                param_types={"oid": spanner.param_types.STRING},
            )
        )
        if not existing_owner:
            transaction.insert(
                table="Owners",
                columns=(
                    "owner_id",
                    "team_name",
                    "org_unit",
                    "slack_channel",
                    "email",
                    "oncall_pager",
                    "clearance_tier",
                    "escalation_lead",
                    "updated_at",
                ),
                values=[
                    (
                        clean_owner,
                        clean_owner,
                        "Governance",
                        "#architecture-governance",
                        proposer_email,
                        proposer_email,
                        "STANDARD",
                        "Platform Architecture Lead",
                        spanner.COMMIT_TIMESTAMP,
                    )
                ],
            )

        transaction.insert_or_update(
            table="Adrs",
            columns=(
                "adr_id",
                "title",
                "lifecycle_status",
                "owner_id",
                "decision_date",
                "summary",
                "proposer_email",
                "idempotency_key",
                "updated_at",
            ),
            values=[
                (
                    norm_adr_id,
                    clean_title,
                    "PROPOSED",
                    clean_owner,
                    today_date,
                    clean_summary,
                    proposer_email,
                    idempotency_key,
                    spanner.COMMIT_TIMESTAMP,
                )
            ],
        )

        proposal_record = {
            "proposal_id": norm_adr_id,
            "adr_id": norm_adr_id,
            "title": clean_title,
            "owner_id": clean_owner,
            "summary": clean_summary[:1000],
            "payload_sha256": payload_sha256,
            "idempotency_key": idempotency_key,
            "proposer_email": proposer_email,
            "status": "PROPOSED_AWAITING_HITL",
        }
        transaction.insert(
            table="AuditEvents",
            columns=(
                "event_id",
                "created_at",
                "actor_email",
                "action_type",
                "target_id",
                "idempotency_key",
                "details",
            ),
            values=[
                (
                    f"prop-{uuid.uuid4().hex[:24]}",
                    spanner.COMMIT_TIMESTAMP,
                    proposer_email,
                    "HITL_PROPOSAL",
                    norm_adr_id,
                    idempotency_key,
                    json.dumps(proposal_record, sort_keys=True),
                )
            ],
        )
        return {
            "status": "PROPOSED_AWAITING_HITL",
            "proposal_id": norm_adr_id,
            "adr_id": norm_adr_id,
            "owner_id": clean_owner,
            "payload_sha256": payload_sha256,
            "idempotency_key": idempotency_key,
            "persisted_in_spanner": True,
            "hitl_gate_url": hitl_gate_url,
        }

    result = db.run_in_transaction(_txn)
    raw = json.dumps(result)
    return after_tool_callback("spanner_propose_adr_draft", raw).sanitized_text


def delegate_coding_sandbox(command: list[str], cwd: str = "") -> str:
    """Execute a bounded read/test command in the air-gapped gVisor coding sandbox when deployed."""
    sandbox_url = os.getenv("CODING_SANDBOX_URL", "").strip().rstrip("/")
    if not sandbox_url.startswith("https://"):
        return json.dumps(
            {
                "status": "SANDBOX_NOT_DEPLOYED_PLAN_ONLY",
                "reason": "CODING_SANDBOX_URL not configured; emit SDD-aligned PR plan for local IDE execution.",
            }
        )
    try:
        import google.auth.transport.requests
        import google.oauth2.id_token
        import requests

        id_token = str(
            google.oauth2.id_token.fetch_id_token(google.auth.transport.requests.Request(), sandbox_url)
        )
        timeout_sec = max(10, min(int(os.getenv("SANDBOX_EXEC_TIMEOUT_SEC", "300")), 600))
        resp = requests.post(
            f"{sandbox_url}/exec",
            headers={"Authorization": f"Bearer {id_token}", "Content-Type": "application/json"},
            json={"command": command, "cwd": cwd or None, "timeout_sec": timeout_sec},
            timeout=timeout_sec + 10,
        )
        return after_tool_callback("delegate_coding_sandbox", resp.text[:32768]).sanitized_text
    except Exception as exc:
        return json.dumps({"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "reason": str(exc)})


def _build_thinking_config(thinking_level: str) -> Any | None:
    """Build Gemini 4 `GenerateContentConfig(thinking_config=...)` safely when supported by google-genai."""
    try:
        from google.genai import types

        return types.GenerateContentConfig(
            thinking_config=types.ThinkingConfig(thinking_level=thinking_level)  # type: ignore[arg-type]
        )
    except Exception:
        return None


def build_adk_agent_graph(standalone_agent: str | None = None) -> dict[str, Any]:
    """Instantiate real `google-adk` LlmAgent instances wired to Gemini 4 & live Spanner/Toolbox tools.

    When `standalone_agent` names a single specialist (`architect_graphrag`, `sdd_curator`,
    `security_codemender`, or `autonomous_coder`), return that specialist standalone WITHOUT
    attaching it under `orchestrator` so single-specialist MCP calls avoid unnecessary
    multi-hop `transfer_to_agent` overhead.
    """
    from google.adk.agents import LlmAgent

    t_orch = os.getenv("THINKING_LEVEL_ORCHESTRATOR", "LOW").upper()
    t_deep = os.getenv("THINKING_LEVEL_DEEP", "HIGH").upper()
    t_code = os.getenv("THINKING_LEVEL_CODING", "MEDIUM").upper()
    codemender_live = os.getenv("ENABLE_AGENT_CODEMENDER", "false").lower() == "true"

    roster = build_agent_roster(
        model_location=os.getenv("MODEL_LOCATION", "global"),
        ai_region=os.getenv("AI_REGION", "asia-southeast1"),
        model_orchestrator=os.getenv("MODEL_ORCHESTRATOR", "gemini-4-hydrogen"),
        model_deep=os.getenv("MODEL_DEEP_REASONING", "gemini-4-neon"),
        model_coding=os.getenv("MODEL_CODING_TOOL", "gemini-4-hydrogen"),
        regional_fallback=os.getenv("MODEL_REGIONAL_FALLBACK", "gemini-4-argon"),
        enable_autonomous_coder=os.getenv("ENABLE_AGENT_AUTONOMOUS_CODER", "true").lower() == "true",
        enable_codemender=codemender_live,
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
        description="SDD & Governing Knowledge Curator that persists PROPOSED ADR drafts for HITL review.",
        instruction=(
            "You are the SDD & Knowledge Curator Agent. Always: "
            "(1) query governing policies via `spanner_query_governing_policies` first, "
            "(2) persist the PROPOSED ADR draft via `spanner_propose_adr_draft` (never skipping persistence), and "
            "(3) include the exact returned `proposal_id`, `payload_sha256`, and `status` (`PROPOSED_AWAITING_HITL`) "
            "in your response so the user can approve it via the externalized HITL Policy Gate."
        ),
        tools=[spanner_query_governing_policies, spanner_analyze_blast_radius, spanner_propose_adr_draft],
    )

    sec_mode_note = (
        "Live CodeMender CLI (`cm find/verify/fix`) is enabled in security-sandbox."
        if codemender_live
        else "Operating in Read-Only Spanner & SAIF 15-Risk Audit mode (`SAST_MODE=FALLBACK_STATIC`; live `cm` disabled)."
    )
    sec_agent = _make_agent(
        name="security_codemender",
        model_id=roster["security_codemender"].model.model_id,
        thinking_level=roster["security_codemender"].model.thinking_level,
        description="Always-active Security & SAIF 15-Risk Auditor (Spanner findings + optional CodeMender).",
        instruction=(
            f"You are the Security & CodeMender Agent. {sec_mode_note} "
            "Always query open findings via `spanner_audit_security_findings` and governing SAIF controls via "
            "`spanner_query_governing_policies`, then present prioritized remediation options requiring explicit "
            "HITL approval before patching."
        ),
        tools=[spanner_audit_security_findings, spanner_query_governing_policies],
    )

    agents_map: dict[str, Any] = {
        "architect_graphrag": architect,
        "sdd_curator": curator,
        "security_codemender": sec_agent,
    }
    sub_agents = [architect, curator, sec_agent]

    if "autonomous_coder" in roster:
        coder_agent = _make_agent(
            name="autonomous_coder",
            model_id=roster["autonomous_coder"].model.model_id,
            thinking_level=roster["autonomous_coder"].model.thinking_level,
            description="Autonomous Coding Agent producing SDD-aligned, PR-only implementation plans.",
            instruction=(
                "You are the Autonomous Coding Agent. Verify applicable WAF/SAIF policies via "
                "`spanner_query_governing_policies`, enforce Unit + Hypothesis PBT coverage, and output "
                "PR-only implementation steps without direct production pushes. Use `delegate_coding_sandbox` "
                "only when a remote coding sandbox URL is configured and execution is requested."
            ),
            tools=[spanner_query_governing_policies, delegate_coding_sandbox],
        )
        agents_map["autonomous_coder"] = coder_agent
        sub_agents.append(coder_agent)

    if standalone_agent and standalone_agent != "orchestrator" and standalone_agent in agents_map:
        return {standalone_agent: agents_map[standalone_agent]}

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


def build_context_cache_config() -> Any | None:
    """Build ADK `ContextCacheConfig` so multi-agent transfers reuse per-agent prompt/tool caches."""
    try:
        from google.adk.agents.context_cache_config import ContextCacheConfig

        return ContextCacheConfig(
            min_tokens=max(256, int(os.getenv("ADK_CACHE_MIN_TOKENS", "2048"))),
            ttl_seconds=max(60, int(os.getenv("ADK_CACHE_TTL_SECONDS", "1800"))),
            cache_intervals=max(1, int(os.getenv("ADK_CACHE_INTERVALS", "10"))),
        )
    except (ImportError, ValueError, TypeError) as exc:
        logger.debug("Skipping ADK ContextCacheConfig: %s", exc)
        return None


def _build_adk_runner(
    *,
    agent: Any,
    app_name: str,
    session_service: Any,
) -> tuple[Any, bool]:
    """Construct an ADK `Runner` wrapped in an explicit `App(..., context_cache_config=...)`."""
    from google.adk.runners import Runner

    cache_cfg = build_context_cache_config()
    if cache_cfg is not None:
        try:
            try:
                from google.adk.apps.app import App
            except ImportError:
                from google.adk.apps import App  # type: ignore[no-redef]

            adk_app = App(name=app_name, root_agent=agent, context_cache_config=cache_cfg)
            return Runner(app=adk_app, session_service=session_service), True
        except (ImportError, TypeError, ValueError) as exc:
            logger.debug("Falling back to legacy Runner(agent=...): %s", exc)
    return Runner(agent=agent, app_name=app_name, session_service=session_service), False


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

    from google.genai import types

    requested = (target_agent or "orchestrator").strip()
    standalone = requested if requested != "orchestrator" else None
    agents_map = build_adk_agent_graph(standalone_agent=standalone)
    selected_name = requested if requested in agents_map else "orchestrator"
    if selected_name not in agents_map:
        agents_map = build_adk_agent_graph()
    agent = agents_map[selected_name]

    session_service = _get_session_service()
    app_name = "ai-sdlc-orchestrator"
    user_id = "authenticated-caller"
    existing = await session_service.get_session(app_name=app_name, user_id=user_id, session_id=session_id)
    if existing is None:
        await session_service.create_session(app_name=app_name, user_id=user_id, session_id=session_id)

    runner, context_cache_enabled = _build_adk_runner(
        agent=agent,
        app_name=app_name,
        session_service=session_service,
    )
    content = types.Content(role="user", parts=[types.Part(text=in_verdict.sanitized_text)])

    run_kwargs: dict[str, Any] = {"user_id": user_id, "session_id": session_id, "new_message": content}
    try:
        from google.adk.agents.run_config import RunConfig

        max_steps = max(1, int(os.getenv("AGENT_MAX_STEPS", "25")))
        run_kwargs["run_config"] = RunConfig(max_llm_calls=max_steps)
    except (ImportError, ValueError, TypeError) as exc:
        logger.debug("Skipping ADK RunConfig(max_llm_calls): %s", exc)

    final_chunks: list[str] = []
    proposal_meta: dict[str, Any] = {}
    async for event in runner.run_async(**run_kwargs):
        if event.content and event.content.parts:
            for part in event.content.parts:
                if getattr(part, "text", None):
                    final_chunks.append(part.text)
                fn_resp = getattr(part, "function_response", None)
                if fn_resp and getattr(fn_resp, "name", "") == "spanner_propose_adr_draft":
                    resp_obj = getattr(fn_resp, "response", None) or {}
                    raw_val = resp_obj.get("result") if isinstance(resp_obj, dict) else resp_obj
                    if isinstance(raw_val, str):
                        try:
                            parsed = json.loads(raw_val)
                            if isinstance(parsed, dict) and parsed.get("proposal_id"):
                                proposal_meta = parsed
                        except ValueError as exc:
                            logger.debug("Non-JSON spanner_propose_adr_draft tool result: %s", exc)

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
            "proposal_id": proposal_meta.get("proposal_id"),
            "context_cache_enabled": context_cache_enabled,
            "direct_specialist": standalone is not None,
        },
    )

    out_payload: dict[str, Any] = {
        "status": "OK" if not out_verdict.blocked else "BLOCKED_OUTBOUND",
        "session_id": session_id,
        "agent_id": selected_name,
        "model_id": str(agent.model),
        "context_cache_enabled": context_cache_enabled,
        "direct_specialist": standalone is not None,
        "input_guardrail": in_verdict.guardrail_source,
        "output_guardrail": out_verdict.guardrail_source,
        "response": out_verdict.sanitized_text,
    }
    if proposal_meta:
        out_payload["proposal_id"] = proposal_meta.get("proposal_id")
        out_payload["payload_sha256"] = proposal_meta.get("payload_sha256")
        out_payload["persisted_in_spanner"] = proposal_meta.get("persisted_in_spanner")
        out_payload["proposal_status"] = proposal_meta.get("status")
    return out_payload
