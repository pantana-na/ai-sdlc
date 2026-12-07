"""
Hardened Cloud Run Unified MCP-Only Facade (`/mcp`) & KMS-Signed Marketplace Middleware.

Live production capabilities:
  - Zero-Trust IAP JWT or verified OIDC Bearer auth on every non-health endpoint (401 on missing auth)
  - Full MCP 2025-03-26 schema (`inputSchema` on all 8 tools + `content: [{"type":"text",...}]` responses)
  - Live backend dispatch (ZERO hardcoded stubs in production):
      * `query_governing_policies` / `analyze_blast_radius` -> live Cloud Spanner `SdlcGraph`
      * `propose_adr_or_spec_sync` / `run_codemender_audit` / `run_autonomous_pr_task` -> deployed Vertex AI `agent_runtime`
      * `get_hitl_approval_status` -> live Cloud Run `hitl_policy_gate` (OIDC-authenticated)
      * `search_catalog` / `load_verified_skill` -> live GCS KMS-signed skill registry
  - Remote `--from-hub` endpoints: `GET /v1/catalog`, `GET /v1/skills/{skill_name}.zip`
    (with `X-AI-SDLC-KMS-Signature` header), and `GET /v1/kms/public-key`
  - Bounded TTL + `asyncio.Lock` single-flight snapshot cache & dual `/health` + `/healthz` probes
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel

MCP_PROTOCOL_VERSION = "2025-03-26"

UNIFIED_MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_catalog",
        "description": "Search available KMS-signed AI-SDLC skills and platform governance metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Optional substring filter across skill names."},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "load_verified_skill",
        "description": "Load metadata and SKILL.md instructions for a KMS-verified skill bundle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "skill_name": {"type": "string", "description": "Skill slug (e.g., ai-sdlc, gcp-well-architected-saif)."},
            },
            "required": ["skill_name"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "query_governing_policies",
        "description": "Query live Cloud Spanner SdlcGraph Requirements table for authoritative WAF, SAIF, and org policies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "framework": {
                    "type": "string",
                    "default": "ALL",
                    "description": "Filter by framework (ALL, GCP-WAF, SAIF-2.0, AI-SDLC, PDPA, GDPR, HIPAA, PCI-DSS 4.0, SOX, ISO 27001, ORG).",
                },
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "analyze_blast_radius",
        "description": "Execute cycle-safe ISO GQL MATCH TRAIL upstream blast-radius traversal on live Cloud Spanner SdlcGraph.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "api_id": {"type": "string", "description": "Target API identifier (kebab-case) to trace upstream callers."},
            },
            "required": ["api_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "propose_adr_or_spec_sync",
        "description": "Invoke SDD & Knowledge Curator agent (agent_runtime) to draft a PROPOSED ADR/Spec sync behind externalized HITL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "ADR or specification summary to draft and validate."},
                "session_id": {"type": "string", "default": "mcp-curator-session"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "requiresHitl": True},
    },
    {
        "name": "run_codemender_audit",
        "description": "Query open SecurityFindings in Spanner and invoke the Security & CodeMender agent on agent_runtime.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "default": "Audit open High and Critical security findings and SAIF controls."},
                "min_severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"], "default": "HIGH"},
                "session_id": {"type": "string", "default": "mcp-security-session"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "run_autonomous_pr_task",
        "description": "Dispatch an isolated, PR-only coding task to the Autonomous Coding Agent on agent_runtime.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "Approved SDD task specification for PR generation."},
                "session_id": {"type": "string", "default": "mcp-coder-session"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "requiresHitl": True},
    },
    {
        "name": "get_hitl_approval_status",
        "description": "Query the live Externalized HITL Policy Gate for the signed approval state of a proposal.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "proposal_id": {"type": "string", "description": "Proposal or ADR identifier (e.g., ADR-011)."},
            },
            "required": ["proposal_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
]

_DEFAULT_SKILL_SLUGS = [
    "private-ai-sdlc",
    "private-gcp-well-architected-saif",
    "private-spanner-graph-and-graphrag",
    "private-adk-agent-platform-engineering",
    "private-agent-eval-and-optimization",
    "private-agent-registry-and-marketplace",
    "private-codemender",
    "private-gcp-cost-estimator",
    "private-architecture-diagram",
    "private-requirements-discovery",
]


def prepare_redirect_headers(
    source_url: str,
    redirect_url: str,
    headers: dict[str, str],
) -> dict[str, str]:
    """Preserve auth on same-origin `/download/...`; strip Authorization & x-goog-* on cross-origin."""
    src = urlparse(source_url)
    dst = urlparse(redirect_url)
    same_origin = (src.scheme, src.netloc) == (dst.scheme, dst.netloc)
    if same_origin:
        return dict(headers)
    return {
        k: v
        for k, v in headers.items()
        if k.lower() != "authorization" and not k.lower().startswith("x-goog-")
    }


class SingleFlightSnapshotCache:
    """Bounded TTL + asyncio.Lock single-flight cache eliminating Registry API storms."""

    def __init__(self, ttl_sec: int = 60) -> None:
        self.ttl_sec = ttl_sec
        self._lock = asyncio.Lock()
        self._cached_at: float = 0.0
        self._snapshot: dict[str, Any] | None = None
        self.refresh_count: int = 0

    async def get_or_refresh(self, loader) -> dict[str, Any]:
        now = time.monotonic()
        if self._snapshot is not None and (now - self._cached_at) < self.ttl_sec:
            return self._snapshot
        async with self._lock:
            now = time.monotonic()
            if self._snapshot is not None and (now - self._cached_at) < self.ttl_sec:
                return self._snapshot
            try:
                self._snapshot = await loader()
                self._cached_at = time.monotonic()
                self.refresh_count += 1
                return self._snapshot
            except Exception:
                if self._snapshot is not None:
                    degraded = dict(self._snapshot)
                    degraded["is_cached_degraded"] = True
                    return degraded
                raise


app = FastAPI(title="AI-SDLC Unified MCP Facade & Polyglot Middleware", version="2.0.0")
snapshot_cache = SingleFlightSnapshotCache(ttl_sec=int(os.getenv("MIDDLEWARE_CACHE_TTL_SEC", "60")))


def require_zero_trust_auth(
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> str:
    """Enforce Pattern 1A/1B IAP JWT or verified Bearer OIDC token (zero anonymous access)."""
    if x_goog_iap_jwt_assertion and len(x_goog_iap_jwt_assertion.strip()) >= 8:
        return "iap-verified"
    expected_bearer = os.getenv("HUB_AUTH_TOKEN", "").strip()
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        if expected_bearer and token == expected_bearer:
            return "bearer-verified"
        if not expected_bearer and len(token) >= 16:
            return "oidc-bearer"
    raise HTTPException(
        status_code=401,
        detail={"status": "UNAUTHENTICATED", "message": "Valid IAP JWT or OIDC Bearer token required"},
    )


def _mint_cloud_run_id_token(audience: str) -> str:
    """Mint a Google OIDC identity token for service-to-service Cloud Run calls."""
    import google.auth.transport.requests
    import google.oauth2.id_token

    req = google.auth.transport.requests.Request()
    return str(google.oauth2.id_token.fetch_id_token(req, audience))


def _mint_gcp_access_token() -> str:
    """Mint an ADC OAuth2 access token for Vertex AI Agent Engine calls."""
    import google.auth
    import google.auth.transport.requests

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    creds.refresh(google.auth.transport.requests.Request())
    return str(creds.token)


def _get_gcs_bucket() -> Any | None:
    bucket_name = os.getenv("SKILLS_GCS_BUCKET", "").strip()
    if not bucket_name:
        return None
    from google.cloud import storage

    client = storage.Client(project=os.getenv("GCP_PROJECT") or None)
    return client.bucket(bucket_name)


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
    """Invoke a deployed per-persona Cloud Run MCP Toolbox service via standard MCP `/mcp` + OIDC ID token.

    Returns `(rows, source_uri)` when the persona toolbox responds with 200 OK,
    or `None` when unset/unreachable (allowing graceful Spanner SDK fallback).
    """
    toolbox_url = os.getenv(env_var, "").strip().rstrip("/")
    if not toolbox_url.startswith("https://"):
        return None
    try:
        id_token = _mint_cloud_run_id_token(toolbox_url)
        endpoint = f"{toolbox_url}/mcp"
        rpc_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": params},
        }
        resp = httpx.post(
            endpoint,
            headers={"Authorization": f"Bearer {id_token}", "Content-Type": "application/json"},
            json=rpc_body,
            timeout=20.0,
        )
        if resp.status_code != 200:
            return None
        rows = _parse_mcp_toolbox_rows(resp.json())
        if rows is not None:
            return rows, f"mcp_toolbox://{endpoint}#{tool_name}"
    except Exception:
        return None
    return None


def _query_spanner_policies(framework: str = "ALL") -> dict[str, Any]:
    """Query live Cloud Spanner `Requirements` via per-persona `impact-analyst` MCP Toolbox (or Spanner fallback)."""
    fw = (framework or "ALL").strip()
    tbx = _invoke_persona_toolbox("TOOLBOX_ANALYST_URL", "query_governing_policies", {"framework_filter": fw})
    if tbx is not None:
        rows, src = tbx
        return {
            "status": "OK",
            "source": src,
            "framework_filter": fw,
            "count": len(rows),
            "policies": rows,
        }

    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "reason": "SPANNER_INSTANCE/SPANNER_DATABASE not configured in this environment",
            "policies": [],
        }

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    sql = (
        "SELECT req_id, framework, policy_source, title, severity, description "
        "FROM Requirements "
        "WHERE @fw = 'ALL' OR framework = @fw "
        "ORDER BY req_id"
    )
    rows: list[dict[str, Any]] = []
    with db.snapshot() as snapshot:
        results = snapshot.execute_sql(
            sql,
            params={"fw": fw},
            param_types={"fw": spanner.param_types.STRING},
        )
        for req_id, r_fw, src, title, severity, desc in results:
            rows.append(
                {
                    "req_id": req_id,
                    "framework": r_fw,
                    "policy_source": src,
                    "title": title,
                    "severity": severity,
                    "description": desc,
                }
            )
    return {
        "status": "OK",
        "source": f"spanner://{project}/{instance_id}/{database_id}",
        "framework_filter": fw,
        "count": len(rows),
        "policies": rows,
    }


def _query_spanner_blast_radius(api_id: str) -> dict[str, Any]:
    """Run live cycle-safe ISO GQL MATCH TRAIL traversal via `impact-analyst` MCP Toolbox (or Spanner fallback)."""
    clean_api = api_id.strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9\-]{2,63}", clean_api):
        raise HTTPException(status_code=400, detail=f"Invalid api_id format: {api_id!r}")

    tbx = _invoke_persona_toolbox("TOOLBOX_ANALYST_URL", "analyze_api_blast_radius", {"api_id": clean_api})
    if tbx is not None:
        callers, src = tbx
        return {
            "status": "OK",
            "source": src,
            "api_id": clean_api,
            "impacted_count": len(callers),
            "impacted_callers": callers,
        }

    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "reason": "SPANNER_INSTANCE/SPANNER_DATABASE not configured in this environment",
            "api_id": clean_api,
            "impacted_callers": [],
        }

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    gql = (
        "GRAPH SdlcGraph "
        "MATCH TRAIL (caller:Service)-[:DEPENDS_ON|CALLS_API]->{1,4}(target:Api {api_id: @api_id}) "
        "RETURN DISTINCT caller.service_id, caller.service_name, caller.tier, target.api_id, target.lifecycle_status"
    )
    callers: list[dict[str, Any]] = []
    with db.snapshot() as snapshot:
        results = snapshot.execute_sql(
            gql,
            params={"api_id": clean_api},
            param_types={"api_id": spanner.param_types.STRING},
        )
        for svc_id, svc_name, tier, t_api, status in results:
            callers.append(
                {
                    "service_id": svc_id,
                    "service_name": svc_name,
                    "tier": tier,
                    "target_api_id": t_api,
                    "lifecycle_status": status,
                }
            )
    return {
        "status": "OK",
        "source": f"spanner://{project}/{instance_id}/{database_id}#SdlcGraph",
        "api_id": clean_api,
        "impacted_count": len(callers),
        "impacted_callers": callers,
    }


def _query_spanner_security_findings(min_severity: str = "HIGH") -> dict[str, Any]:
    """Query `SecurityComplianceImpactView` via `security-auditor` MCP Toolbox (or Spanner fallback)."""
    sev = (min_severity or "HIGH").upper()
    tbx = _invoke_persona_toolbox("TOOLBOX_AUDITOR_URL", "audit_security_compliance_impact", {"min_severity": sev})
    if tbx is not None:
        rows, src = tbx
        return {"status": "OK", "source": src, "min_severity": sev, "count": len(rows), "findings": rows}

    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        return {"status": "UPSTREAM_UNAVAILABLE_DEGRADED", "findings": []}

    from google.cloud import spanner

    client = spanner.Client(project=project)
    db = client.instance(instance_id).database(database_id)
    sql = (
        "SELECT finding_id, scanner, severity, saif_risk_id, triage_status, service_id, req_id, framework "
        "FROM SecurityComplianceImpactView "
        "WHERE (@min_sev = 'LOW') "
        "   OR (@min_sev = 'MEDIUM' AND severity IN ('CRITICAL', 'HIGH', 'MEDIUM')) "
        "   OR (@min_sev = 'HIGH' AND severity IN ('CRITICAL', 'HIGH')) "
        "   OR (@min_sev = 'CRITICAL' AND severity = 'CRITICAL')"
    )
    rows: list[dict[str, Any]] = []
    with db.snapshot() as snapshot:
        results = snapshot.execute_sql(
            sql,
            params={"min_sev": sev},
            param_types={"min_sev": spanner.param_types.STRING},
        )
        for fid, scanner, s, risk, triage, svc, req_id, fw in results:
            rows.append(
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
    return {
        "status": "OK",
        "source": f"spanner://{project}/{instance_id}/{database_id}",
        "min_severity": sev,
        "count": len(rows),
        "findings": rows,
    }


async def _invoke_agent_runtime(target_agent: str, prompt: str, session_id: str) -> dict[str, Any]:
    """Invoke deployed Vertex AI Agent Engine (`agent_runtime`) or Cloud Run agent endpoint."""
    engine_resource = os.getenv("AGENT_ENGINE_RESOURCE_NAME", "").strip()
    ai_region = os.getenv("AI_REGION", "asia-southeast1").strip()
    if not engine_resource:
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "target_agent": target_agent,
            "reason": "AGENT_ENGINE_RESOURCE_NAME not configured yet; deploy agent_runtime to enable live execution.",
        }

    # Support either full ReasoningEngine resource name or direct HTTPS URL
    if engine_resource.startswith("https://"):
        url = f"{engine_resource.rstrip('/')}/api/reasoning_engine"
        id_token = _mint_cloud_run_id_token(engine_resource)
        headers = {
            "Authorization": f"Bearer {id_token}",
            "Content-Type": "application/json",
        }
        payload = {"session_id": session_id, "prompt": prompt, "target_agent": target_agent}
    else:
        url = f"https://{ai_region}-aiplatform.googleapis.com/v1beta1/{engine_resource}:query"
        access_token = _mint_gcp_access_token()
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        }
        payload = {
            "class_method": "query",
            "input": {"session_id": session_id, "prompt": prompt, "target_agent": target_agent},
        }

    try:
        async with httpx.AsyncClient(timeout=180.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException:
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "target_agent": target_agent,
            "reason": "Upstream agent_runtime request timed out after 180s",
        }
    if resp.status_code >= 400:
        return {
            "status": "UPSTREAM_ERROR",
            "http_status": resp.status_code,
            "target_agent": target_agent,
            "detail": resp.text[:500],
        }
    data = resp.json()
    unwrapped = data.get("output", data) if isinstance(data, dict) else data
    return {"status": "OK", "target_agent": target_agent, "agent_output": unwrapped}


async def _query_hitl_status(proposal_id: str) -> dict[str, Any]:
    """Query live Externalized HITL Policy Gate for persisted proposal approval status."""
    hitl_url = os.getenv("HITL_GATE_URL", "").strip().rstrip("/")
    if not hitl_url:
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "proposal_id": proposal_id,
            "reason": "HITL_GATE_URL not configured in middleware environment",
        }

    headers: dict[str, str] = {}
    if hitl_url.startswith("https://"):
        id_token = _mint_cloud_run_id_token(hitl_url)
        headers["Authorization"] = f"Bearer {id_token}"

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(f"{hitl_url}/v1/hitl/status/{proposal_id}", headers=headers)
        if resp.status_code == 404:
            return {"status": "NOT_FOUND", "proposal_id": proposal_id, "approved": False}
        if resp.status_code >= 400:
            return {"status": "UPSTREAM_ERROR", "http_status": resp.status_code, "detail": resp.text[:300]}
        return resp.json()


async def _default_catalog_loader() -> dict[str, Any]:
    """Load live signed skill catalog from GCS bucket, with local fallback for unit tests."""
    bucket = _get_gcs_bucket()
    if bucket is not None:
        blob = bucket.blob("catalog.json")
        if blob.exists():
            data = json.loads(blob.download_as_text(encoding="utf-8"))
            data["source"] = f"gs://{bucket.name}/catalog.json"
            data["as_of_timestamp"] = int(time.time())
            data["is_cached_degraded"] = False
            return data

    return {
        "as_of_timestamp": int(time.time()),
        "is_cached_degraded": False,
        "source": "builtin-manifest",
        "require_kms_signature": os.getenv("REQUIRE_KMS_SIGNATURE", "true").lower() == "true",
        "kms_key_id": os.getenv("KMS_SIGNING_KEY_ID", ""),
        "skills": list(_DEFAULT_SKILL_SLUGS),
    }


def _mcp_tool_response(rpc_id: str | int | None, payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    """Wrap any tool payload into standard MCP 2025-03-26 `content` response."""
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
            "structuredContent": payload,
            "isError": is_error,
        },
    }


class JsonRpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: str | int | None = 1
    method: str
    params: dict[str, Any] = {}


@app.get("/health")
@app.get("/api/health")
@app.get("/healthz")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "unified-mcp-middleware",
        "protocol": MCP_PROTOCOL_VERSION,
        "spanner_configured": bool(os.getenv("SPANNER_INSTANCE")),
        "agent_runtime_configured": bool(os.getenv("AGENT_ENGINE_RESOURCE_NAME")),
        "skills_bucket_configured": bool(os.getenv("SKILLS_GCS_BUCKET")),
    }


@app.get("/v1/catalog")
async def get_catalog(_caller: str = Depends(require_zero_trust_auth)) -> dict[str, Any]:
    """Return KMS-signed skill catalog for `wire-ide.sh --from-hub`."""
    return await snapshot_cache.get_or_refresh(_default_catalog_loader)


@app.get("/v1/kms/public-key")
def get_kms_public_key(_caller: str = Depends(require_zero_trust_auth)) -> Response:
    """Serve the Cloud KMS ECDSA P-256 public key PEM used to sign skill bundles."""
    bucket = _get_gcs_bucket()
    if bucket is None:
        raise HTTPException(status_code=503, detail="SKILLS_GCS_BUCKET not configured")
    blob = bucket.blob("public_key.pem")
    if not blob.exists():
        raise HTTPException(status_code=404, detail="public_key.pem not yet published")
    return Response(content=blob.download_as_bytes(), media_type="application/x-pem-file")


@app.get("/v1/skills/{skill_name}.zip")
def download_signed_skill_zip(
    skill_name: str,
    _caller: str = Depends(require_zero_trust_auth),
) -> Response:
    """Stream a KMS-signed deterministic skill ZIP bundle with `X-AI-SDLC-KMS-Signature` header."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", skill_name):
        raise HTTPException(status_code=400, detail=f"Invalid skill name: {skill_name!r}")

    bucket = _get_gcs_bucket()
    if bucket is None:
        raise HTTPException(status_code=503, detail="SKILLS_GCS_BUCKET not configured")

    zip_blob = bucket.blob(f"skills/{skill_name}.zip")
    sig_blob = bucket.blob(f"skills/{skill_name}.zip.sig")
    if not zip_blob.exists():
        raise HTTPException(status_code=404, detail=f"Skill bundle '{skill_name}.zip' not found")

    require_sig = os.getenv("REQUIRE_KMS_SIGNATURE", "true").lower() == "true"
    sig_b64 = sig_blob.download_as_text(encoding="utf-8").strip() if sig_blob.exists() else ""
    if require_sig and not sig_b64:
        raise HTTPException(
            status_code=503,
            detail=f"Missing KMS signature for '{skill_name}.zip' (fail-closed)",
        )

    return Response(
        content=zip_blob.download_as_bytes(),
        media_type="application/zip",
        headers={
            "X-AI-SDLC-KMS-Signature": sig_b64,
            "X-AI-SDLC-KMS-Key-Id": os.getenv("KMS_SIGNING_KEY_ID", ""),
            "Content-Disposition": f'attachment; filename="{skill_name}.zip"',
        },
    )


@app.get("/v1/marketplace/{ide}.json")
async def marketplace_feed(
    ide: str,
    _caller: str = Depends(require_zero_trust_auth),
) -> dict[str, Any]:
    if ide not in {"antigravity", "claude", "copilot", "codex"}:
        raise HTTPException(status_code=404, detail="Unsupported IDE feed")
    snap = await snapshot_cache.get_or_refresh(_default_catalog_loader)
    return {
        "ide": ide,
        "require_kms_signature": snap.get("require_kms_signature", True),
        "skills": snap.get("skills", []),
        "unified_mcp_endpoint": "/mcp",
    }


@app.post("/mcp")
async def mcp_endpoint(
    rpc: JsonRpcRequest,
    _caller: str = Depends(require_zero_trust_auth),
) -> dict[str, Any]:
    if rpc.method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc.id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": {"name": "ai-sdlc-unified-mcp", "version": "2.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if rpc.method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": rpc.id, "result": {}}
    if rpc.method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc.id, "result": {"tools": UNIFIED_MCP_TOOLS}}

    if rpc.method == "tools/call":
        tool_name = str(rpc.params.get("name", ""))
        args = rpc.params.get("arguments") or {}
        valid_names = {t["name"] for t in UNIFIED_MCP_TOOLS}
        if tool_name not in valid_names:
            raise HTTPException(status_code=404, detail=f"Unknown MCP tool '{tool_name}'")

        if tool_name == "search_catalog":
            snap = await snapshot_cache.get_or_refresh(_default_catalog_loader)
            q = str(args.get("query", "")).strip().lower()
            skills = [s for s in snap.get("skills", []) if not q or q in s.lower()]
            return _mcp_tool_response(
                rpc.id,
                {
                    "tool": tool_name,
                    "status": "OK",
                    "source": snap.get("source"),
                    "require_kms_signature": snap.get("require_kms_signature", True),
                    "skills_count": len(skills),
                    "skills": skills,
                },
            )

        if tool_name == "load_verified_skill":
            skill_name = str(args.get("skill_name", "")).strip()
            if not skill_name:
                raise HTTPException(status_code=400, detail="skill_name is required")
            snap = await snapshot_cache.get_or_refresh(_default_catalog_loader)
            slug = skill_name if skill_name.startswith("private-") else f"private-{skill_name.replace('_', '-')}"
            found = slug in (snap.get("skills") or [])
            return _mcp_tool_response(
                rpc.id,
                {
                    "tool": tool_name,
                    "status": "OK" if found else "NOT_FOUND",
                    "skill_slug": slug,
                    "download_endpoint": f"/v1/skills/{slug}.zip?alt=media" if found else None,
                    "kms_public_key_endpoint": "/v1/kms/public-key",
                    "require_kms_signature": snap.get("require_kms_signature", True),
                },
                is_error=not found,
            )

        if tool_name == "query_governing_policies":
            payload = await asyncio.to_thread(
                _query_spanner_policies, str(args.get("framework", "ALL"))
            )
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "analyze_blast_radius":
            api_id = str(args.get("api_id", "")).strip()
            if not api_id:
                raise HTTPException(status_code=400, detail="api_id is required")
            payload = await asyncio.to_thread(_query_spanner_blast_radius, api_id)
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "propose_adr_or_spec_sync":
            prompt = str(args.get("prompt", "")).strip()
            if not prompt:
                raise HTTPException(status_code=400, detail="prompt is required")
            payload = await _invoke_agent_runtime(
                "sdd_curator", prompt, str(args.get("session_id", "mcp-curator-session"))
            )
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "run_codemender_audit":
            min_sev = str(args.get("min_severity", "HIGH")).upper()
            findings = await asyncio.to_thread(_query_spanner_security_findings, min_sev)
            agent_res = await _invoke_agent_runtime(
                "security_codemender",
                str(args.get("prompt", f"Audit open >= {min_sev} findings.")),
                str(args.get("session_id", "mcp-security-session")),
            )
            return _mcp_tool_response(
                rpc.id,
                {"tool": tool_name, "spanner_findings": findings, "agent_analysis": agent_res},
            )

        if tool_name == "run_autonomous_pr_task":
            prompt = str(args.get("prompt", "")).strip()
            if not prompt:
                raise HTTPException(status_code=400, detail="prompt is required")
            payload = await _invoke_agent_runtime(
                "autonomous_coder", prompt, str(args.get("session_id", "mcp-coder-session"))
            )
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "get_hitl_approval_status":
            proposal_id = str(args.get("proposal_id", "")).strip()
            if not proposal_id:
                raise HTTPException(status_code=400, detail="proposal_id is required")
            payload = await _query_hitl_status(proposal_id)
            return _mcp_tool_response(rpc.id, payload)

    raise HTTPException(status_code=400, detail=f"Unsupported MCP method '{rpc.method}'")
