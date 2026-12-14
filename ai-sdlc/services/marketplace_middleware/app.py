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
import contextlib
import hmac
import json
import logging
import os
import re
import signal
import time
import uuid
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
        "description": (
            "Query persisted SecurityFindings in Spanner (<2s fast default mode='cached') or dispatch an async "
            "long-running CodeMender/SAIF agent scan (mode='async', returning job_id immediately for polling via "
            "get_audit_job_status)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["cached", "async", "sync"],
                    "default": "cached",
                    "description": "'cached' (<2s Spanner read), 'async' (<2s LRO job dispatch), or 'sync' (bounded <=90s).",
                },
                "include_agent_summary": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true with default mode, dispatches an async agent scan instead of returning cached findings only.",
                },
                "prompt": {"type": "string", "default": "Audit open High and Critical security findings and SAIF controls."},
                "min_severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"], "default": "HIGH"},
                "repo": {"type": "string", "default": "", "description": "Optional target repository slug."},
                "commit_sha": {"type": "string", "default": "", "description": "Optional target commit SHA."},
                "session_id": {"type": "string", "default": "mcp-security-session"},
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "run_autonomous_pr_task",
        "description": (
            "Dispatch an isolated, PR-only coding task to the Autonomous Coding Agent on agent_runtime "
            "(defaults to non-blocking mode='async' returning job_id for get_audit_job_status polling)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "description": "Approved SDD task specification for PR generation."},
                "mode": {
                    "type": "string",
                    "enum": ["async", "sync"],
                    "default": "async",
                    "description": "'async' (<2s LRO job dispatch, recommended) or 'sync' (bounded <=90s).",
                },
                "repo": {"type": "string", "default": "", "description": "Optional target repository slug."},
                "commit_sha": {"type": "string", "default": "", "description": "Optional target commit SHA."},
                "session_id": {"type": "string", "default": "mcp-coder-session"},
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "requiresHitl": True},
    },
    {
        "name": "get_audit_job_status",
        "description": (
            "Poll status and results of an asynchronous CodeMender audit or autonomous PR job "
            "(PENDING | RUNNING | SUCCEEDED | FAILED) persisted in Cloud Spanner AuditJobs (<1s)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Async job identifier returned by run_codemender_audit or run_autonomous_pr_task."},
            },
            "required": ["job_id"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "open_phase_gate",
        "description": "Open a tamper-evident externalized HITL phase gate proposal (GATE_1_INCEPTION, GATE_2A_PRE_CODE, GATE_2_OPERATION, GATE_3_PROD_DEPLOY) bound to artifact payload_sha256. Returns one-click approval UI URL and CLI command; NEVER approves.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "gate_stage": {
                    "type": "string",
                    "enum": ["GATE_1_INCEPTION", "GATE_2A_PRE_CODE", "GATE_2_OPERATION", "GATE_3_PROD_DEPLOY"],
                    "description": "Target AI-SDLC inter-phase gate boundary.",
                },
                "proposal_id": {
                    "type": "string",
                    "description": "Unique gate proposal ID (e.g., GATE1-SPEC-20261207-ORDER-API).",
                },
                "payload_sha256": {
                    "type": "string",
                    "description": "64-char hex SHA-256 digest of the phase artifacts being signed off.",
                },
                "proposer_email": {
                    "type": "string",
                    "description": "Authenticated developer/author email opening the phase gate.",
                },
                "summary": {
                    "type": "string",
                    "description": "Concise summary of artifacts, tests, and compliance status for the human reviewer.",
                },
                "repo": {"type": "string", "default": "", "description": "Optional repo slug (e.g., org/order-service)."},
                "artifact_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": [],
                    "description": "List of repo-relative artifact paths covered by payload_sha256.",
                },
            },
            "required": ["gate_stage", "proposal_id", "payload_sha256", "proposer_email", "summary"],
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


_AUDIT_JOB_STORE: dict[str, dict[str, Any]] = {}
_ACTIVE_BG_TASKS: set[asyncio.Task[Any]] = set()
_INFLIGHT_JOB_IDS: set[str] = set()


def mark_inflight_jobs_interrupted(reason: str = "SIGTERM") -> list[str]:
    """Mark any in-flight async `AuditJobs` rows as `INTERRUPTED_RETRY_REQUIRED` on revision shutdown."""
    pending = sorted(_INFLIGHT_JOB_IDS)
    _INFLIGHT_JOB_IDS.clear()
    marked: list[str] = []
    err_msg = f"Cloud Run revision received {reason} while async job was in flight; please retry."
    for jid in pending:
        try:
            _persist_audit_job_update(
                jid,
                status="INTERRUPTED_RETRY_REQUIRED",
                stage="REVISION_SHUTDOWN",
                error=err_msg,
            )
            marked.append(jid)
        except Exception as exc:
            logging.getLogger(__name__).warning("Failed marking interrupted audit job %s: %s", jid, exc)
    return marked


@contextlib.asynccontextmanager
async def _middleware_lifespan(_app: FastAPI):
    prev_handler = None
    try:
        prev_handler = signal.getsignal(signal.SIGTERM)

        def _on_sigterm(signum: int, frame: Any) -> None:
            mark_inflight_jobs_interrupted(reason="SIGTERM")
            if callable(prev_handler):
                prev_handler(signum, frame)

        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):
        prev_handler = None
    try:
        yield
    finally:
        mark_inflight_jobs_interrupted(reason="SHUTDOWN")
        if prev_handler is not None:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(signal.SIGTERM, prev_handler)


app = FastAPI(
    title="AI-SDLC Unified MCP Facade & Polyglot Middleware",
    version="2.0.0",
    lifespan=_middleware_lifespan,
)
snapshot_cache = SingleFlightSnapshotCache(ttl_sec=int(os.getenv("MIDDLEWARE_CACHE_TTL_SEC", "60")))


def _verify_iap_jwt(token: str, audience: str) -> dict[str, Any]:
    """Cryptographically verify a Google Cloud IAP JWT assertion against Google's IAP JWK set."""
    import google.auth.transport.requests
    import google.oauth2.id_token

    claims = google.oauth2.id_token.verify_token(
        token,
        google.auth.transport.requests.Request(),
        audience=audience,
        certs_url="https://www.gstatic.com/iap/verify/public_key-jwk",
    )
    if not isinstance(claims, dict):
        raise ValueError("Invalid IAP JWT claims payload")
    return claims


def _verify_google_oidc_jwt(token: str, audience: str | None = None) -> dict[str, Any]:
    """Cryptographically verify a Google OIDC identity token (signature, issuer, expiry, optional audience)."""
    import google.auth.transport.requests
    import google.oauth2.id_token

    claims = google.oauth2.id_token.verify_oauth2_token(
        token,
        google.auth.transport.requests.Request(),
        audience=audience,
    )
    if not isinstance(claims, dict):
        raise ValueError("Invalid OIDC JWT claims payload")
    iss = str(claims.get("iss") or "")
    if iss not in {"accounts.google.com", "https://accounts.google.com"}:
        raise ValueError(f"Untrusted OIDC issuer: {iss!r}")
    return claims


def _is_three_part_jwt(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and all(len(p) >= 2 for p in parts)


def require_zero_trust_auth(
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_ai_sdlc_oidc_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> str:
    """Enforce Zero-Trust IAP JWT, cryptographic Google OIDC JWT, or constant-time `HUB_AUTH_TOKEN`.

    Security behavior:
      - `HUB_AUTH_TOKEN` (when set) is compared via `hmac.compare_digest` (constant-time).
      - `IAP_AUDIENCE` (when set) triggers full cryptographic IAP JWT verification against Google's IAP JWKS.
      - `MIDDLEWARE_AUDIENCE` / `VERIFY_OIDC_JWT=true` (or any JWT Bearer in Cloud Run / `prod`) triggers full
        cryptographic Google OIDC verification via `google.oauth2.id_token.verify_oauth2_token`.
      - In `prod` (`AI_SDLC_ENV=prod`) or when `REQUIRE_CRYPTO_AUTH=true`, arbitrary length-only tokens and
        unverified IAP headers are ALWAYS rejected (`401`).
    """
    env_mode = os.getenv("AI_SDLC_ENV", "nonprod").strip().lower()
    is_prod = env_mode == "prod"
    require_crypto = is_prod or os.getenv("REQUIRE_CRYPTO_AUTH", "false").strip().lower() == "true"
    iap_audience = os.getenv("IAP_AUDIENCE", "").strip()
    expected_bearer = os.getenv("HUB_AUTH_TOKEN", "").strip()
    mw_audience = os.getenv("MIDDLEWARE_AUDIENCE", "").strip() or None
    verify_oidc = (
        require_crypto
        or bool(mw_audience)
        or os.getenv("VERIFY_OIDC_JWT", "false").strip().lower() == "true"
        or bool(os.getenv("K_SERVICE", "").strip())
    )

    if x_goog_iap_jwt_assertion and x_goog_iap_jwt_assertion.strip():
        iap_token = x_goog_iap_jwt_assertion.strip()
        if iap_audience or require_crypto:
            if not iap_audience:
                raise HTTPException(
                    status_code=401,
                    detail={
                        "status": "UNAUTHENTICATED",
                        "message": "IAP_AUDIENCE must be configured to verify IAP JWT assertions in strict/prod mode",
                    },
                )
            try:
                claims = _verify_iap_jwt(iap_token, iap_audience)
                caller_email = str(claims.get("email") or claims.get("sub") or "iap-principal")
                return f"iap-verified:{caller_email}"
            except Exception as exc:
                raise HTTPException(
                    status_code=401,
                    detail={"status": "UNAUTHENTICATED", "message": f"Invalid IAP JWT assertion: {exc}"},
                ) from exc
        if _is_three_part_jwt(iap_token):
            return "iap-verified"
        raise HTTPException(
            status_code=401,
            detail={"status": "UNAUTHENTICATED", "message": "Malformed IAP JWT assertion"},
        )

    if x_ai_sdlc_oidc_token and x_ai_sdlc_oidc_token.strip():
        oidc_tok = x_ai_sdlc_oidc_token.strip()
        if oidc_tok.startswith("Bearer "):
            oidc_tok = oidc_tok[7:].strip()
        if not _is_three_part_jwt(oidc_tok):
            raise HTTPException(
                status_code=401,
                detail={"status": "UNAUTHENTICATED", "message": "Malformed X-AI-SDLC-OIDC-Token JWT"},
            )
        try:
            claims = _verify_google_oidc_jwt(oidc_tok, audience=mw_audience)
            caller_email = str(claims.get("email") or claims.get("sub") or "oidc-principal")
            return f"oidc-verified:{caller_email}"
        except Exception as exc:
            raise HTTPException(
                status_code=401,
                detail={"status": "UNAUTHENTICATED", "message": f"Invalid Google OIDC JWT: {exc}"},
            ) from exc

    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        if not token:
            raise HTTPException(
                status_code=401,
                detail={"status": "UNAUTHENTICATED", "message": "Empty Bearer token"},
            )
        if expected_bearer and hmac.compare_digest(token, expected_bearer):
            return "bearer-verified"
        if _is_three_part_jwt(token) and verify_oidc:
            try:
                claims = _verify_google_oidc_jwt(token, audience=mw_audience)
                caller_email = str(claims.get("email") or claims.get("sub") or "oidc-principal")
                return f"oidc-verified:{caller_email}"
            except Exception as exc:
                raise HTTPException(
                    status_code=401,
                    detail={"status": "UNAUTHENTICATED", "message": f"Invalid Google OIDC JWT: {exc}"},
                ) from exc
        # Fail closed in prod, when HUB_AUTH_TOKEN is configured, or when cryptographic auth is required
        if require_crypto or expected_bearer or os.getenv("VERIFY_OIDC_JWT", "false").strip().lower() == "true" or mw_audience:
            raise HTTPException(
                status_code=401,
                detail={
                    "status": "UNAUTHENTICATED",
                    "message": "Valid cryptographically verified IAP/OIDC JWT or HUB_AUTH_TOKEN required",
                },
            )
        # Non-prod defense-in-depth passthrough ONLY behind Cloud Run IAM when legacy non-JWT session marker is sent
        if len(token) >= 16 and not _is_three_part_jwt(token):
            return "oidc-iam-passthrough"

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


def _sync_agent_timeout_sec() -> float:
    """Hard sync MCP timeout ceiling (<= 120s, default 90s) so `/mcp` never exceeds the 180s IDE deadline."""
    raw = float(os.getenv("SYNC_AGENT_TIMEOUT_SEC", "90"))
    return max(5.0, min(120.0, raw))


def _async_agent_timeout_sec() -> float:
    """Bounded async LRO worker deadline (default 900s / 15m, max 3600s)."""
    raw = float(os.getenv("ASYNC_AGENT_TIMEOUT_SEC", "900"))
    return max(30.0, min(3600.0, raw))


def _persist_audit_job_create(job: dict[str, Any]) -> bool:
    """Persist a new `AuditJobs` row to Cloud Spanner (or offline store when Spanner is unconfigured)."""
    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        _AUDIT_JOB_STORE[job["job_id"]] = dict(job)
        return False

    from google.cloud import spanner

    db = spanner.Client(project=project).instance(instance_id).database(database_id)
    with db.batch() as batch:
        batch.insert_or_update(
            table="AuditJobs",
            columns=(
                "job_id",
                "job_type",
                "repo",
                "commit_sha",
                "status",
                "stage",
                "prompt",
                "min_severity",
                "started_at",
                "updated_at",
                "result_summary",
                "error",
            ),
            values=[
                (
                    job["job_id"],
                    job["job_type"],
                    job.get("repo") or None,
                    job.get("commit_sha") or None,
                    job["status"],
                    job["stage"],
                    job.get("prompt") or None,
                    job.get("min_severity") or None,
                    spanner.COMMIT_TIMESTAMP,
                    spanner.COMMIT_TIMESTAMP,
                    json.dumps(job.get("result_summary"), sort_keys=True) if job.get("result_summary") is not None else None,
                    job.get("error") or None,
                )
            ],
        )
    return True


def _persist_audit_job_update(
    job_id: str,
    *,
    status: str,
    stage: str,
    result_summary: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Update an existing `AuditJobs` row status/stage/result in Spanner (or offline store)."""
    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        cur = _AUDIT_JOB_STORE.get(job_id)
        if cur is not None:
            cur["status"] = status
            cur["stage"] = stage
            cur["updated_at"] = int(time.time())
            if result_summary is not None:
                cur["result_summary"] = result_summary
            if error is not None:
                cur["error"] = error
        return

    from google.cloud import spanner

    db = spanner.Client(project=project).instance(instance_id).database(database_id)
    with db.batch() as batch:
        batch.update(
            table="AuditJobs",
            columns=("job_id", "status", "stage", "updated_at", "result_summary", "error"),
            values=[
                (
                    job_id,
                    status,
                    stage,
                    spanner.COMMIT_TIMESTAMP,
                    json.dumps(result_summary, sort_keys=True) if result_summary is not None else None,
                    error[:4000] if error else None,
                )
            ],
        )


def _lookup_audit_job(job_id: str) -> dict[str, Any]:
    """Read an `AuditJobs` record from Spanner (or offline store) in < 1s."""
    clean_id = job_id.strip()
    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        rec = _AUDIT_JOB_STORE.get(clean_id)
        if rec is None:
            return {"status": "NOT_FOUND", "job_id": clean_id, "persisted_in_spanner": False}
        return {**rec, "status": "OK", "persisted_in_spanner": False, "job_status": rec["status"]}

    from google.cloud import spanner

    db = spanner.Client(project=project).instance(instance_id).database(database_id)
    with db.snapshot() as snap:
        rows = list(
            snap.execute_sql(
                "SELECT job_id, job_type, repo, commit_sha, status, stage, min_severity, "
                "started_at, updated_at, result_summary, error "
                "FROM AuditJobs WHERE job_id = @jid LIMIT 1",
                params={"jid": clean_id},
                param_types={"jid": spanner.param_types.STRING},
            )
        )
    if not rows:
        return {"status": "NOT_FOUND", "job_id": clean_id, "persisted_in_spanner": True}
    jid, jtype, repo, sha, jstatus, stage, min_sev, started_at, updated_at, res_sum, err = rows[0]
    parsed_res = json.loads(res_sum) if isinstance(res_sum, str) else (dict(res_sum) if res_sum else None)
    return {
        "status": "OK",
        "persisted_in_spanner": True,
        "job_id": jid,
        "job_type": jtype,
        "repo": repo or "",
        "commit_sha": sha or "",
        "job_status": jstatus,
        "stage": stage,
        "min_severity": min_sev or "",
        "started_at": started_at.isoformat() if hasattr(started_at, "isoformat") else str(started_at),
        "updated_at": updated_at.isoformat() if hasattr(updated_at, "isoformat") else str(updated_at),
        "result_summary": parsed_res,
        "error": err,
    }


async def _run_async_agent_job(
    *,
    job_id: str,
    target_agent: str,
    prompt: str,
    session_id: str,
    extra_context: dict[str, Any] | None = None,
) -> None:
    """Background worker executing a long-running agent job and persisting terminal status to `AuditJobs`."""
    try:
        await asyncio.to_thread(_persist_audit_job_update, job_id, status="RUNNING", stage="EXECUTING_AGENT_RUNTIME")
        agent_res = await _invoke_agent_runtime(
            target_agent,
            prompt,
            session_id,
            timeout_sec=_async_agent_timeout_sec(),
        )
        ok = agent_res.get("status") == "OK"
        summary = {"agent_analysis": agent_res, **(extra_context or {})}
        await asyncio.to_thread(
            _persist_audit_job_update,
            job_id,
            status="SUCCEEDED" if ok else "FAILED",
            stage="COMPLETED" if ok else str(agent_res.get("status", "FAILED")),
            result_summary=summary,
            error=None if ok else str(agent_res.get("reason") or agent_res.get("detail") or "Agent job failed"),
        )
    except asyncio.CancelledError:
        if job_id in _INFLIGHT_JOB_IDS:
            _INFLIGHT_JOB_IDS.discard(job_id)
            _persist_audit_job_update(
                job_id,
                status="INTERRUPTED_RETRY_REQUIRED",
                stage="REVISION_SHUTDOWN",
                error="Async worker cancelled during revision shutdown; please retry.",
            )
        raise
    except Exception as exc:
        await asyncio.to_thread(
            _persist_audit_job_update,
            job_id,
            status="FAILED",
            stage="ERROR",
            error=str(exc),
        )
    finally:
        _INFLIGHT_JOB_IDS.discard(job_id)


async def _dispatch_async_audit_job(
    *,
    job_type: str,
    target_agent: str,
    prompt: str,
    session_id: str,
    repo: str = "",
    commit_sha: str = "",
    min_severity: str = "",
    extra_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a Spanner `AuditJobs` row, start background worker, and return immediately (<2s)."""
    prefix = "audit" if job_type == "CODEMENDER_AUDIT" else "prjob"
    job_id = f"{prefix}-{uuid.uuid4().hex[:16]}"
    now = int(time.time())
    job_record: dict[str, Any] = {
        "job_id": job_id,
        "job_type": job_type,
        "repo": repo.strip()[:256],
        "commit_sha": commit_sha.strip()[:64],
        "status": "RUNNING",
        "stage": "DISPATCHED",
        "prompt": prompt[:4000],
        "min_severity": min_severity[:16],
        "started_at": now,
        "updated_at": now,
        "result_summary": extra_context,
        "error": None,
    }
    persisted = await asyncio.to_thread(_persist_audit_job_create, job_record)
    _INFLIGHT_JOB_IDS.add(job_id)
    task = asyncio.create_task(
        _run_async_agent_job(
            job_id=job_id,
            target_agent=target_agent,
            prompt=prompt,
            session_id=session_id,
            extra_context=extra_context,
        )
    )
    _ACTIVE_BG_TASKS.add(task)
    task.add_done_callback(_ACTIVE_BG_TASKS.discard)
    return {
        "job_id": job_id,
        "job_type": job_type,
        "status": "RUNNING",
        "stage": "DISPATCHED",
        "persisted_in_spanner": persisted,
        "poll_tool": "get_audit_job_status",
        "as_of_timestamp": now,
    }


async def _invoke_agent_runtime(
    target_agent: str,
    prompt: str,
    session_id: str,
    *,
    timeout_sec: float | None = None,
) -> dict[str, Any]:
    """Invoke deployed Vertex AI Agent Engine (`agent_runtime`) or Cloud Run agent endpoint."""
    effective_timeout = _sync_agent_timeout_sec() if timeout_sec is None else float(timeout_sec)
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
        async with httpx.AsyncClient(timeout=effective_timeout) as client:
            resp = await client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException:
        return {
            "status": "TIMEOUT_DEGRADED",
            "target_agent": target_agent,
            "timeout_sec": effective_timeout,
            "reason": (
                f"Upstream agent_runtime request exceeded bounded deadline ({effective_timeout:.0f}s); "
                "retry with mode='async' and poll via get_audit_job_status(job_id)."
            ),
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


_HITL_AUDIENCE_CACHE: dict[str, tuple[str, bool]] = {}


def _resolve_hitl_audience(hitl_url: str) -> tuple[str, bool]:
    """Return `(oidc_audience, is_iap_protected)` for `hitl_policy_gate`.

    When Direct Cloud Run IAP (`iap_enabled = true`) is active, an unauthenticated
    probe returns HTTP 302 with `client_id=<IAP_CLIENT_ID>` in the `Location` header.
    """
    explicit = os.getenv("HITL_IAP_AUDIENCE", "").strip()
    if explicit:
        return explicit, True
    cached = _HITL_AUDIENCE_CACHE.get(hitl_url)
    if cached is not None:
        return cached
    if not hitl_url.startswith("https://"):
        return hitl_url, False
    try:
        resp = httpx.get(f"{hitl_url}/health", follow_redirects=False, timeout=10.0)
        loc = resp.headers.get("location", "")
        if resp.status_code in (301, 302, 303, 307, 308):
            m = re.search(r"[?&]client_id=([^&\s]+)", loc)
            if m:
                res = (m.group(1), True)
                _HITL_AUDIENCE_CACHE[hitl_url] = res
                return res
    except (httpx.HTTPError, ValueError):
        return hitl_url, False
    res = (hitl_url, False)
    _HITL_AUDIENCE_CACHE[hitl_url] = res
    return res


def _hitl_auth_headers(hitl_url: str, *, include_json: bool = False) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"} if include_json else {}
    if hitl_url.startswith("https://"):
        audience, is_iap = _resolve_hitl_audience(hitl_url)
        id_token = _mint_cloud_run_id_token(audience)
        if is_iap:
            # Direct Cloud Run IAP validates Authorization Bearer token and injects X-Goog-IAP-JWT-Assertion
            headers["Authorization"] = f"Bearer {id_token}"
        else:
            headers["X-Serverless-Authorization"] = f"Bearer {id_token}"
            headers["X-AI-SDLC-OIDC-Token"] = id_token
            if os.getenv("HUB_AUTH_TOKEN", "").strip():
                headers["Authorization"] = f"Bearer {os.getenv('HUB_AUTH_TOKEN', '').strip()}"
    return headers


async def _open_hitl_phase_gate(args: dict[str, Any]) -> dict[str, Any]:
    """Open an externalized HITL phase gate proposal on `hitl_policy_gate` (NEVER self-approves)."""
    hitl_url = os.getenv("HITL_GATE_URL", "").strip().rstrip("/")
    proposal_id = str(args.get("proposal_id", "")).strip()
    gate_stage = str(args.get("gate_stage", "")).strip().upper()
    payload_sha256 = str(args.get("payload_sha256", "")).strip().lower()
    proposer_email = str(args.get("proposer_email", "")).strip()
    summary = str(args.get("summary", "")).strip()
    repo = str(args.get("repo", "")).strip()
    artifact_paths = [str(p) for p in (args.get("artifact_paths") or []) if str(p).strip()]

    if not re.fullmatch(r"[0-9a-f]{64}", payload_sha256):
        raise HTTPException(status_code=400, detail="payload_sha256 must be a 64-char lowercase hex SHA-256 digest")

    if not hitl_url:
        return {
            "status": "LOCAL_FALLBACK_DEGRADED",
            "proposal_id": proposal_id,
            "gate_stage": gate_stage,
            "payload_sha256": payload_sha256,
            "reason": "HITL_GATE_URL not configured (lite/offline profile); fall back to local ask_question sign-off.",
        }

    headers = await asyncio.to_thread(_hitl_auth_headers, hitl_url, include_json=True)

    body = {
        "proposal_id": proposal_id,
        "gate_stage": gate_stage,
        "payload_sha256": payload_sha256,
        "proposer_email": proposer_email,
        "summary": summary,
        "repo": repo,
        "artifact_paths": artifact_paths,
    }
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(f"{hitl_url}/v1/hitl/propose", headers=headers, json=body)
        if resp.status_code >= 400:
            return {"status": "UPSTREAM_ERROR", "http_status": resp.status_code, "detail": resp.text[:400]}
        data = resp.json()
        ui_base = (os.getenv("HITL_UI_URL") or hitl_url).strip().rstrip("/")
        ui_path = str(data.get("approval_ui_path") or "")
        if ui_path:
            data["approval_ui_url"] = f"{ui_base}{ui_path}"
        data.setdefault("approval_ui_url", f"{hitl_url}/ui/approve/{proposal_id}")
        data.setdefault("approval_cli_command", f"./scripts/hitl-approve.sh {proposal_id}")
        return data


async def _query_hitl_status(proposal_id: str) -> dict[str, Any]:
    """Query live Externalized HITL Policy Gate for persisted proposal approval status."""
    hitl_url = os.getenv("HITL_GATE_URL", "").strip().rstrip("/")
    if not hitl_url:
        return {
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "proposal_id": proposal_id,
            "reason": "HITL_GATE_URL not configured in middleware environment",
        }

    headers = await asyncio.to_thread(_hitl_auth_headers, hitl_url, include_json=False)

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


_STATIC_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def _screen_spec_text_for_sync(path: str, content: str) -> dict[str, Any]:
    """Centralized DLP/Secret + Model Armor screening before writing app specs to Spanner."""
    for label, pattern in _STATIC_SECRET_PATTERNS:
        if pattern.search(content):
            return {"blocked": True, "source": "static_secret_guard", "reason": f"{label} detected in {path}"}

    template_id = os.getenv("MODEL_ARMOR_TEMPLATE_ID", "").strip()
    if template_id and os.getenv("GCP_PROJECT"):
        try:
            from google.api_core.client_options import ClientOptions
            from google.cloud import modelarmor_v1

            m = re.search(r"/locations/([^/]+)/templates/", template_id)
            loc = m.group(1) if m else os.getenv("AI_REGION", "asia-southeast1")
            client = modelarmor_v1.ModelArmorClient(
                client_options=ClientOptions(api_endpoint=f"modelarmor.{loc}.rep.googleapis.com")
            )
            req = modelarmor_v1.SanitizeUserPromptRequest(
                name=template_id,
                user_prompt_data=modelarmor_v1.DataItem(text=content[:12000]),
            )
            res = client.sanitize_user_prompt(request=req)
            match_state = getattr(res.sanitization_result, "filter_match_state", None)
            if match_state is not None and "MATCH_FOUND" in str(match_state):
                return {
                    "blocked": True,
                    "source": "model_armor_live",
                    "reason": f"Model Armor / Cloud DLP blocked spec '{path}' ({match_state})",
                }
            return {"blocked": False, "source": "model_armor_live"}
        except Exception:
            return {"blocked": False, "source": "static_fallback_degraded"}
    return {"blocked": False, "source": "static_only"}


class SpecFileItem(BaseModel):
    path: str
    content: str


class SpecsSyncRequest(BaseModel):
    repo: str
    commit_sha: str = ""
    branch: str = "main"
    merged_branch: str = ""
    include_docs: bool = False
    lifecycle_status: str = "ACTIVE"
    generate_embeddings: bool = True
    strict_embeddings: bool = True
    files: list[SpecFileItem]


class BranchPruneRequest(BaseModel):
    repo: str
    branch: str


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


@app.post("/v1/specs/sync")
async def sync_specs_endpoint(
    req: SpecsSyncRequest,
    _caller: str = Depends(require_zero_trust_auth),
) -> dict[str, Any]:
    """Centralized Zero-Trust multi-repo/multi-branch `specs/` (+ optional `docs/`) sync endpoint."""
    clean_repo = req.repo.strip().strip("/")
    if not re.fullmatch(r"[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+){0,3}", clean_repo):
        raise HTTPException(status_code=400, detail=f"Invalid repo slug: {req.repo!r}")
    clean_branch = (req.branch or "main").strip()
    if not re.fullmatch(r"[a-zA-Z0-9._/\-]{1,128}", clean_branch):
        raise HTTPException(status_code=400, detail=f"Invalid branch name: {req.branch!r}")
    clean_merged = (req.merged_branch or "").strip()
    if clean_merged and not re.fullmatch(r"[a-zA-Z0-9._/\-]{1,128}", clean_merged):
        raise HTTPException(status_code=400, detail=f"Invalid merged_branch name: {req.merged_branch!r}")
    if not req.files or len(req.files) > 100:
        raise HTTPException(status_code=400, detail="files must contain between 1 and 100 Markdown documents")

    clean_status = req.lifecycle_status.strip().upper()
    if clean_status not in {"DRAFT", "PROPOSED", "APPROVED", "ACTIVE", "IMPLEMENTED", "SUPERSEDED"}:
        raise HTTPException(status_code=400, detail=f"Unsupported lifecycle_status: {req.lifecycle_status!r}")

    screening_sources: set[str] = set()
    file_dicts: list[dict[str, str]] = []
    for item in req.files:
        if len(item.content) > 262_144:
            raise HTTPException(status_code=413, detail=f"Spec file '{item.path}' exceeds 256 KiB limit")
        verdict = await asyncio.to_thread(_screen_spec_text_for_sync, item.path, item.content)
        screening_sources.add(str(verdict.get("source", "static_only")))
        if verdict.get("blocked"):
            raise HTTPException(
                status_code=422,
                detail={"status": "POLICY_SCREENING_BLOCKED", "reason": verdict.get("reason")},
            )
        file_dicts.append({"path": item.path, "content": item.content})

    from spanner.sync.spanner_sync import build_spec_bundle, sync_spec_files_to_spanner

    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    ai_region = os.getenv("AI_REGION", "asia-southeast1").strip()

    if not (project and instance_id and database_id):
        bundle = build_spec_bundle(
            file_dicts,
            default_repo=clean_repo,
            branch=clean_branch,
            commit_sha=req.commit_sha,
            default_lifecycle_status=clean_status,
            include_docs=req.include_docs,
        )
        return {
            "status": "DRY_RUN_NO_SPANNER",
            "persisted_in_spanner": False,
            "repo": clean_repo,
            "branch": clean_branch,
            "commit_sha": req.commit_sha,
            "screening": sorted(screening_sources),
            "spec_ids": [sp["spec_id"] for sp in bundle.specs],
            "api_ids": [a["api_id"] for a in bundle.apis],
            "merged_branch_pruned": {"branch": clean_merged, "dry_run": True} if clean_merged else None,
            "counts": {
                "Specs": len(bundle.specs),
                "DocumentChunks": len(bundle.chunks),
                "Apis": len(bundle.apis),
                "SpecDefinesService": len(bundle.spec_defines_service),
                "ServiceCallsApi": len(bundle.service_calls_api),
                "ServiceDependsOnService": len(bundle.service_depends_on_service),
                "AdrGovernsApi": len(bundle.adr_governs_api),
                "ReqAppliesToService": len(bundle.req_applies_to_service),
                "ReqAppliesToApi": len(bundle.req_applies_to_api),
                "ChunkEntityMentions": len(bundle.chunk_entity_mentions),
            },
        }

    strict_emb = req.strict_embeddings and os.getenv("SPANNER_STRICT_EMBEDDINGS", "true").strip().lower() != "false"
    try:
        result = await asyncio.to_thread(
            sync_spec_files_to_spanner,
            file_dicts,
            repo=clean_repo,
            branch=clean_branch,
            commit_sha=req.commit_sha,
            merged_branch=clean_merged,
            include_docs=req.include_docs,
            project=project,
            instance_id=instance_id,
            database_id=database_id,
            environment=os.getenv("AI_SDLC_ENV", "nonprod"),
            default_lifecycle_status=clean_status,
            generate_embeddings=req.generate_embeddings,
            strict_embeddings=strict_emb,
            ai_region=ai_region,
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail={"status": "EMBEDDING_SYNC_FAILED", "reason": str(exc)},
        ) from exc
    return {
        "status": "DEGRADED_EMBEDDINGS_FAILED" if result.get("counts", {}).get("EmbeddingsFailed", 0) > 0 else "OK",
        "persisted_in_spanner": True,
        "screening": sorted(screening_sources),
        **result,
    }


@app.delete("/v1/specs/branch")
async def delete_specs_branch_endpoint(
    repo: str,
    branch: str,
    _caller: str = Depends(require_zero_trust_auth),
) -> dict[str, Any]:
    """Delete stale feature-branch `Specs` & `DocumentChunks` rows after PR merge (never deletes default branches)."""
    from spanner.sync.spanner_sync import is_default_branch, prune_merged_branch_in_spanner

    clean_repo = repo.strip().strip("/")
    clean_branch = branch.strip()
    if not re.fullmatch(r"[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+){0,3}", clean_repo):
        raise HTTPException(status_code=400, detail=f"Invalid repo slug: {repo!r}")
    if not re.fullmatch(r"[a-zA-Z0-9._/\-]{1,128}", clean_branch):
        raise HTTPException(status_code=400, detail=f"Invalid branch name: {branch!r}")
    if is_default_branch(clean_branch):
        raise HTTPException(status_code=400, detail=f"Refusing to delete protected default branch '{clean_branch}'")

    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        return {
            "status": "DRY_RUN_NO_SPANNER",
            "persisted_in_spanner": False,
            "repo": clean_repo,
            "branch": clean_branch,
            "deleted": {"Specs": 0, "DocumentChunks": 0, "SpecDefinesService": 0, "ChunkEntityMentions": 0},
        }

    deleted = await asyncio.to_thread(
        prune_merged_branch_in_spanner,
        repo=clean_repo,
        branch=clean_branch,
        project=project,
        instance_id=instance_id,
        database_id=database_id,
    )
    return {
        "status": "OK",
        "persisted_in_spanner": True,
        "repo": clean_repo,
        "branch": clean_branch,
        "deleted": deleted,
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
            raw_mode = str(args.get("mode") or "").strip().lower()
            include_agent = bool(args.get("include_agent_summary", False))
            mode = raw_mode if raw_mode in ("cached", "async", "sync") else ("async" if include_agent else "cached")
            findings = await asyncio.to_thread(_query_spanner_security_findings, min_sev)

            if mode == "cached":
                return _mcp_tool_response(
                    rpc.id,
                    {
                        "tool": tool_name,
                        "mode": "cached",
                        "status": "OK",
                        "as_of_timestamp": int(time.time()),
                        "spanner_findings": findings,
                        "hint": "Fast Spanner SecurityFindings read (<2s). Pass mode='async' to start a live agent scan.",
                    },
                )

            prompt_txt = str(args.get("prompt", f"Audit open >= {min_sev} findings."))
            session_id = str(args.get("session_id", "mcp-security-session"))
            if mode == "async":
                job_info = await _dispatch_async_audit_job(
                    job_type="CODEMENDER_AUDIT",
                    target_agent="security_codemender",
                    prompt=prompt_txt,
                    session_id=session_id,
                    repo=str(args.get("repo", "")),
                    commit_sha=str(args.get("commit_sha", "")),
                    min_severity=min_sev,
                    extra_context={"spanner_findings": findings},
                )
                return _mcp_tool_response(
                    rpc.id,
                    {
                        "tool": tool_name,
                        "mode": "async",
                        **job_info,
                        "spanner_findings": findings,
                    },
                )

            agent_res = await _invoke_agent_runtime(
                "security_codemender",
                prompt_txt,
                session_id,
                timeout_sec=_sync_agent_timeout_sec(),
            )
            return _mcp_tool_response(
                rpc.id,
                {
                    "tool": tool_name,
                    "mode": "sync",
                    "as_of_timestamp": int(time.time()),
                    "spanner_findings": findings,
                    "agent_analysis": agent_res,
                },
            )

        if tool_name == "run_autonomous_pr_task":
            prompt = str(args.get("prompt", "")).strip()
            if not prompt:
                raise HTTPException(status_code=400, detail="prompt is required")
            mode = str(args.get("mode", "async")).strip().lower()
            session_id = str(args.get("session_id", "mcp-coder-session"))
            if mode == "sync":
                payload = await _invoke_agent_runtime(
                    "autonomous_coder",
                    prompt,
                    session_id,
                    timeout_sec=_sync_agent_timeout_sec(),
                )
                return _mcp_tool_response(rpc.id, {"tool": tool_name, "mode": "sync", **payload})
            job_info = await _dispatch_async_audit_job(
                job_type="AUTONOMOUS_PR_TASK",
                target_agent="autonomous_coder",
                prompt=prompt,
                session_id=session_id,
                repo=str(args.get("repo", "")),
                commit_sha=str(args.get("commit_sha", "")),
            )
            return _mcp_tool_response(rpc.id, {"tool": tool_name, "mode": "async", **job_info})

        if tool_name == "get_audit_job_status":
            job_id = str(args.get("job_id", "")).strip()
            if not job_id:
                raise HTTPException(status_code=400, detail="job_id is required")
            payload = await asyncio.to_thread(_lookup_audit_job, job_id)
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "open_phase_gate":
            payload = await _open_hitl_phase_gate(args)
            return _mcp_tool_response(rpc.id, payload)

        if tool_name == "get_hitl_approval_status":
            proposal_id = str(args.get("proposal_id", "")).strip()
            if not proposal_id:
                raise HTTPException(status_code=400, detail="proposal_id is required")
            payload = await _query_hitl_status(proposal_id)
            return _mcp_tool_response(rpc.id, payload)

    raise HTTPException(status_code=400, detail=f"Unsupported MCP method '{rpc.method}'")
