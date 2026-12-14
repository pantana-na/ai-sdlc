"""
Externalized Deterministic HITL Policy Gate (`services/hitl_policy_gate/app.py`).

Enforces SAIF 2.0 `RAC` across all inter-phase AI-SDLC transitions:
  - Phase Gates: `GATE_1_INCEPTION`, `GATE_2A_PRE_CODE`, `GATE_2_OPERATION`, `GATE_3_PROD_DEPLOY`, `ADR_PROPOSAL`
  - Mounts HMAC-SHA256 signing key from Secret Manager (`HITL_HMAC_SECRET`)
  - Persists proposal, approval, and idempotency records in Cloud Spanner `AuditEvents`
    (falls back to in-memory store strictly for offline unit tests when SPANNER_INSTANCE is unset)
  - Profile-aware strictness:
      * `lite` (offline): IDE falls back to local `ask_question` (`LOCAL_FALLBACK_DEGRADED`)
      * `standard` (`nonprod`): authenticated developer may approve via UI/CLI (100% audited in Spanner)
      * `sovereign` / `prod`: enforces four-eyes control (`approver_email != proposer_email`, HTTP 403)
  - Tamper-evident `payload_sha256` verification (`?expected_sha256=...` flags post-approval edits)
  - One-click Human Approval UI (`GET/POST /ui/approve/{proposal_id}`) behind IAP/OIDC
    (NEVER exposed as an MCP tool — prevents agent self-approval)
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
import urllib.parse
import uuid
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(title="AI-SDLC Externalized HITL Policy Gate", version="2.1.0")

VALID_GATE_STAGES = frozenset(
    {
        "GATE_1_INCEPTION",
        "GATE_2A_PRE_CODE",
        "GATE_2_OPERATION",
        "GATE_3_PROD_DEPLOY",
        "ADR_PROPOSAL",
    }
)

# Ephemeral per-process CSPRNG fallback ONLY when running offline tests (prod fails closed).
_EPHEMERAL_RUNTIME_KEY: bytes = secrets.token_bytes(32)
_IDEMPOTENCY_STORE: dict[str, tuple[str, dict[str, Any]]] = {}
_PROPOSAL_STORE: dict[str, dict[str, Any]] = {}
_APPROVAL_STORE: dict[str, dict[str, Any]] = {}
_ADR_STATUS_STORE: dict[str, str] = {}


def _signing_secret() -> bytes:
    configured = os.getenv("HITL_HMAC_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    if os.getenv("AI_SDLC_ENV", "nonprod").strip().lower() == "prod":
        raise RuntimeError("HITL_HMAC_SECRET must be mounted from Secret Manager in prod")
    return _EPHEMERAL_RUNTIME_KEY


def _requires_four_eyes() -> bool:
    """Enforce four-eyes control (`approver != proposer`) in `sovereign` profile or `prod` env."""
    profile = os.getenv("TOOLKIT_PROFILE", "standard").strip().lower()
    env_name = os.getenv("AI_SDLC_ENV", "nonprod").strip().lower()
    return profile == "sovereign" or env_name == "prod"


def _spanner_db() -> Any | None:
    project = os.getenv("GCP_PROJECT", "").strip()
    instance_id = os.getenv("SPANNER_INSTANCE", "").strip()
    database_id = os.getenv("SPANNER_DATABASE", "").strip()
    if not (project and instance_id and database_id):
        return None
    from google.cloud import spanner

    return spanner.Client(project=project).instance(instance_id).database(database_id)


def _is_three_part_jwt(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and all(len(p) >= 2 for p in parts)


def _verify_iap_jwt(token: str, audience: str | None = None) -> dict[str, Any]:
    """Cryptographically verify a Google Cloud IAP JWT assertion against Google's IAP JWK set."""
    import google.auth.transport.requests
    import google.oauth2.id_token

    claims = google.oauth2.id_token.verify_token(
        token,
        google.auth.transport.requests.Request(),
        audience=audience or None,
        certs_url="https://www.gstatic.com/iap/verify/public_key-jwk",
    )
    if not isinstance(claims, dict):
        raise ValueError("Invalid IAP JWT claims payload")
    iss = str(claims.get("iss") or "")
    if iss != "https://cloud.google.com/iap":
        raise ValueError(f"Untrusted IAP issuer: {iss!r}")
    return claims


def _verify_google_oidc_jwt(token: str, audience: str | None = None) -> dict[str, Any]:
    """Cryptographically verify a Google OIDC identity token (signature, issuer, expiry, optional audience)."""
    import google.auth.transport.requests
    import google.oauth2.id_token

    claims = google.oauth2.id_token.verify_oauth2_token(
        token,
        google.auth.transport.requests.Request(),
        audience=audience or None,
    )
    if not isinstance(claims, dict):
        raise ValueError("Invalid OIDC JWT claims payload")
    iss = str(claims.get("iss") or "")
    if iss not in {"accounts.google.com", "https://accounts.google.com"}:
        raise ValueError(f"Untrusted OIDC issuer: {iss!r}")
    return claims


def _normalize_email(raw: str | None) -> str:
    val = (raw or "").strip()
    if val.startswith("accounts.google.com:"):
        val = val.split(":", 1)[1].strip()
    return val


def _verify_caller_auth(
    x_goog_iap_jwt_assertion: str | None,
    authorization: str | None,
    x_authenticated_email: str | None = None,
    x_goog_authenticated_user_email: str | None = None,
    *,
    x_ai_sdlc_oidc_token: str | None = None,
    require_email: bool = True,
) -> str:
    """Cryptographically verify IAP JWT, Google OIDC JWT, or constant-time `HUB_AUTH_TOKEN`.

    Prevents CWE-287 / CWE-306 auth bypass and Four-Eyes spoofing:
      - Unverified arbitrary Bearer strings (e.g., `Bearer 0123456789abcdef`) are ALWAYS rejected (`401`).
      - On Cloud Run (`K_SERVICE`), in `prod`, in `sovereign` profile, or when `IAP_AUDIENCE` /
        `HITL_AUDIENCE` / `REQUIRE_CRYPTO_AUTH=true` is set, IAP and Google OIDC JWTs are
        cryptographically verified and identity (`email`) is taken STRICTLY from verified JWT
        claims (never trusting caller-spoofable `X-Authenticated-Email`).
      - `HUB_AUTH_TOKEN` (when configured) is compared with constant-time `hmac.compare_digest`.
    """
    env_name = os.getenv("AI_SDLC_ENV", "nonprod").strip().lower()
    is_prod = env_name == "prod"
    is_sovereign = _requires_four_eyes()
    on_cloud_run = bool(os.getenv("K_SERVICE", "").strip())
    iap_audience = os.getenv("IAP_AUDIENCE", "").strip()
    hitl_audience = os.getenv("HITL_AUDIENCE", "").strip()
    expected_bearer = os.getenv("HUB_AUTH_TOKEN", "").strip()
    require_crypto = (
        is_prod
        or is_sovereign
        or on_cloud_run
        or bool(iap_audience)
        or bool(hitl_audience)
        or os.getenv("REQUIRE_CRYPTO_AUTH", "false").strip().lower() == "true"
        or os.getenv("VERIFY_OIDC_JWT", "false").strip().lower() == "true"
    )

    if x_goog_iap_jwt_assertion and x_goog_iap_jwt_assertion.strip():
        iap_token = x_goog_iap_jwt_assertion.strip()
        if not _is_three_part_jwt(iap_token):
            raise HTTPException(status_code=401, detail="Malformed IAP JWT assertion")
        if require_crypto:
            if is_prod and not iap_audience:
                raise HTTPException(
                    status_code=401,
                    detail="IAP_AUDIENCE must be configured to verify IAP JWT assertions in prod",
                )
            try:
                claims = _verify_iap_jwt(iap_token, audience=iap_audience or None)
            except Exception as exc:
                raise HTTPException(status_code=401, detail=f"Invalid IAP JWT assertion: {exc}") from exc
            verified_email = _normalize_email(str(claims.get("email") or ""))
            if require_email and ("@" not in verified_email):
                raise HTTPException(status_code=401, detail="Verified IAP JWT missing email claim")
            return verified_email or str(claims.get("sub") or "iap-principal")

        # Offline unit-test mode only (not Cloud Run, not prod/sovereign, no audience env)
        email = _normalize_email(x_goog_authenticated_user_email or x_authenticated_email)
        if require_email and ("@" not in email):
            raise HTTPException(status_code=401, detail="Authenticated approver email header required")
        return email or "iap-test-principal"

    if x_ai_sdlc_oidc_token and x_ai_sdlc_oidc_token.strip():
        oidc_tok = x_ai_sdlc_oidc_token.strip()
        if oidc_tok.startswith("Bearer "):
            oidc_tok = oidc_tok[7:].strip()
        if not _is_three_part_jwt(oidc_tok):
            raise HTTPException(status_code=401, detail="Malformed X-AI-SDLC-OIDC-Token JWT")
        if is_prod and not hitl_audience:
            raise HTTPException(
                status_code=401,
                detail="HITL_AUDIENCE must be configured to verify OIDC JWTs in prod",
            )
        try:
            claims = _verify_google_oidc_jwt(oidc_tok, audience=hitl_audience or None)
        except Exception as exc:
            raise HTTPException(status_code=401, detail=f"Invalid Google OIDC JWT: {exc}") from exc
        verified_email = _normalize_email(str(claims.get("email") or ""))
        if require_email and ("@" not in verified_email):
            raise HTTPException(status_code=401, detail="Verified Google OIDC JWT missing email claim")
        return verified_email or str(claims.get("sub") or "oidc-principal")

    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        if not token:
            raise HTTPException(status_code=401, detail="Empty Bearer token")
        if expected_bearer and hmac.compare_digest(token, expected_bearer):
            email = _normalize_email(x_goog_authenticated_user_email or x_authenticated_email)
            if require_email and ("@" not in email):
                raise HTTPException(status_code=401, detail="Authenticated approver email header required")
            return email or "hub-bearer-principal"

        if _is_three_part_jwt(token):
            if require_crypto:
                if is_prod and not hitl_audience:
                    raise HTTPException(
                        status_code=401,
                        detail="HITL_AUDIENCE must be configured to verify OIDC JWTs in prod",
                    )
                try:
                    claims = _verify_google_oidc_jwt(token, audience=hitl_audience or None)
                except Exception as exc:
                    raise HTTPException(status_code=401, detail=f"Invalid Google OIDC JWT: {exc}") from exc
                verified_email = _normalize_email(str(claims.get("email") or ""))
                if require_email and ("@" not in verified_email):
                    raise HTTPException(status_code=401, detail="Verified Google OIDC JWT missing email claim")
                return verified_email or str(claims.get("sub") or "oidc-principal")

            email = _normalize_email(x_goog_authenticated_user_email or x_authenticated_email)
            if require_email and ("@" not in email):
                raise HTTPException(status_code=401, detail="Authenticated approver email header required")
            return email or "oidc-test-principal"

        # Non-JWT arbitrary Bearer strings are NEVER accepted (blocks CWE-287 & CWE-306 bypass)
        raise HTTPException(
            status_code=401,
            detail="Valid cryptographically signed IAP/OIDC JWT or HUB_AUTH_TOKEN required for HITL action",
        )

    raise HTTPException(status_code=401, detail="Verified IAP JWT or OIDC Bearer token required for HITL action")


def _extract_verified_identity(
    x_goog_iap_jwt_assertion: str | None,
    authorization: str | None,
    x_authenticated_email: str | None,
    x_goog_authenticated_user_email: str | None,
    x_ai_sdlc_oidc_token: str | None = None,
) -> str:
    return _verify_caller_auth(
        x_goog_iap_jwt_assertion,
        authorization,
        x_authenticated_email,
        x_goog_authenticated_user_email,
        x_ai_sdlc_oidc_token=x_ai_sdlc_oidc_token,
        require_email=True,
    )


CSRF_TTL_SECONDS = 900


def generate_csrf_token(
    proposal_id: str,
    payload_sha256: str,
    viewer_email: str,
    issued_at: int | None = None,
) -> str:
    """Mint a stateless HMAC-SHA256 Anti-CSRF token bound to `(proposal_id, payload_sha256, viewer_email)`."""
    ts = int(time.time()) if issued_at is None else int(issued_at)
    msg = f"csrf|{proposal_id.strip()}|{payload_sha256.strip().lower()}|{viewer_email.strip().lower()}|{ts}".encode("utf-8")
    sig = hmac.new(_signing_secret(), msg, hashlib.sha256).hexdigest()
    return f"{ts}.{sig}"


def verify_csrf_token(
    token: str,
    proposal_id: str,
    payload_sha256: str,
    approver_email: str,
    now: int | None = None,
) -> bool:
    """Verify Anti-CSRF token HMAC signature, TTL (15m), and exact binding to proposal, digest & approver."""
    if not token or "." not in token:
        return False
    ts_str, provided_sig = token.split(".", 1)
    if not ts_str.isdigit() or not provided_sig:
        return False
    issued_at = int(ts_str)
    cur = int(time.time()) if now is None else int(now)
    if cur < issued_at - 30 or (cur - issued_at) > CSRF_TTL_SECONDS:
        return False
    expected = generate_csrf_token(proposal_id, payload_sha256, approver_email, issued_at=issued_at)
    return hmac.compare_digest(f"{ts_str}.{provided_sig}", expected)


def _enforce_same_origin(request: Request) -> None:
    """Reject cross-origin browser form submissions (CWE-352 defense-in-depth)."""
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        raise HTTPException(status_code=403, detail=f"Cross-site request rejected (Sec-Fetch-Site={sec_fetch_site})")

    req_host = (request.headers.get("host") or "").strip().lower()
    for hdr_name in ("origin", "referer"):
        hdr_val = (request.headers.get(hdr_name) or "").strip()
        if not hdr_val:
            continue
        parsed = urllib.parse.urlparse(hdr_val)
        hdr_host = (parsed.netloc or "").strip().lower()
        if req_host and hdr_host and hdr_host != req_host:
            raise HTTPException(
                status_code=403,
                detail=f"Cross-origin request rejected ({hdr_name} host mismatch)",
            )


def _lookup_idempotency_spanner(idem_key: str) -> tuple[str, dict[str, Any]] | None:
    db = _spanner_db()
    if db is None:
        return _IDEMPOTENCY_STORE.get(idem_key)

    from google.cloud import spanner

    with db.snapshot() as snap:
        rows = list(
            snap.execute_sql(
                "SELECT details FROM AuditEvents "
                "WHERE action_type = 'HITL_APPROVAL' AND idempotency_key = @idem "
                "ORDER BY created_at DESC LIMIT 1",
                params={"idem": idem_key},
                param_types={"idem": spanner.param_types.STRING},
            )
        )
    if not rows:
        return None
    details = rows[0][0]
    if isinstance(details, str):
        details = json.loads(details)
    return str(details.get("payload_sha256", "")), dict(details)


def _persist_proposal_spanner(record: dict[str, Any]) -> None:
    db = _spanner_db()
    if db is None:
        _PROPOSAL_STORE[record["proposal_id"]] = record
        return

    from google.cloud import spanner

    event_id = f"prop-{uuid.uuid4().hex[:24]}"
    with db.batch() as batch:
        batch.insert(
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
                    event_id,
                    spanner.COMMIT_TIMESTAMP,
                    record.get("proposer_email") or "developer@unknown",
                    "HITL_PROPOSAL",
                    record["proposal_id"],
                    f"prop-{record['proposal_id']}-{record['payload_sha256'][:12]}",
                    json.dumps(record, sort_keys=True),
                )
            ],
        )


def _persist_approval_spanner(idem_key: str, record: dict[str, Any]) -> bool:
    """Persist `HITL_APPROVAL` and atomically promote matching `Adrs.lifecycle_status` -> `'ACCEPTED'`."""
    db = _spanner_db()
    proposal_id = str(record["proposal_id"])
    if db is None:
        _IDEMPOTENCY_STORE[idem_key] = (record["payload_sha256"], record)
        _APPROVAL_STORE[proposal_id] = record
        is_adr = record.get("gate_stage") == "ADR_PROPOSAL" or proposal_id.upper().startswith("ADR-")
        if is_adr:
            _ADR_STATUS_STORE[proposal_id] = "ACCEPTED"
            return True
        return False

    from google.cloud import spanner

    event_id = f"hitl-{uuid.uuid4().hex[:24]}"
    adr_promoted = False

    def _txn(transaction: Any) -> None:
        nonlocal adr_promoted
        adr_promoted = False
        existing_adrs = list(
            transaction.execute_sql(
                "SELECT lifecycle_status FROM Adrs WHERE adr_id = @aid",
                params={"aid": proposal_id},
                param_types={"aid": spanner.param_types.STRING},
            )
        )
        if existing_adrs:
            cur_status = str(existing_adrs[0][0] or "").upper()
            if cur_status != "ACCEPTED":
                transaction.execute_update(
                    "UPDATE Adrs SET lifecycle_status = 'ACCEPTED', updated_at = PENDING_COMMIT_TIMESTAMP() "
                    "WHERE adr_id = @aid",
                    params={"aid": proposal_id},
                    param_types={"aid": spanner.param_types.STRING},
                )
                adr_promoted = True
        record["adr_promoted"] = adr_promoted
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
                    event_id,
                    spanner.COMMIT_TIMESTAMP,
                    record["approver_email"],
                    "HITL_APPROVAL",
                    proposal_id,
                    idem_key,
                    json.dumps(record, sort_keys=True),
                )
            ],
        )

    db.run_in_transaction(_txn)
    return adr_promoted


def _lookup_proposal_and_approval(proposal_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Return `(latest_proposal, latest_approval)` for a given `proposal_id`."""
    db = _spanner_db()
    if db is None:
        return _PROPOSAL_STORE.get(proposal_id), _APPROVAL_STORE.get(proposal_id)

    from google.cloud import spanner

    proposal_rec: dict[str, Any] | None = None
    approval_rec: dict[str, Any] | None = None
    with db.snapshot() as snap:
        rows = list(
            snap.execute_sql(
                "SELECT action_type, details FROM AuditEvents "
                "WHERE action_type IN ('HITL_APPROVAL', 'HITL_PROPOSAL') AND target_id = @pid "
                "ORDER BY created_at DESC LIMIT 20",
                params={"pid": proposal_id},
                param_types={"pid": spanner.param_types.STRING},
            )
        )
    for action_type, details in rows:
        parsed = json.loads(details) if isinstance(details, str) else dict(details)
        if action_type == "HITL_APPROVAL" and approval_rec is None:
            approval_rec = parsed
        elif action_type == "HITL_PROPOSAL" and proposal_rec is None:
            proposal_rec = parsed
        if approval_rec is not None and proposal_rec is not None:
            break
    return proposal_rec, approval_rec


def sign_hitl_approval(proposal_id: str, payload_sha256: str, approver_email: str, expires_at: int) -> str:
    msg = f"{proposal_id}|{payload_sha256}|{approver_email}|{expires_at}".encode()
    return hmac.new(_signing_secret(), msg, hashlib.sha256).hexdigest()


def verify_hitl_approval(
    proposal_id: str,
    payload_sha256: str,
    approver_email: str,
    expires_at: int,
    signature: str,
    now: int | None = None,
) -> bool:
    current = int(time.time()) if now is None else now
    if current > expires_at:
        return False
    expected = sign_hitl_approval(proposal_id, payload_sha256, approver_email, expires_at)
    return hmac.compare_digest(expected, signature)


class ProposalRequest(BaseModel):
    proposal_id: str = Field(min_length=3, max_length=128)
    gate_stage: str = Field(default="ADR_PROPOSAL", max_length=64)
    payload_sha256: str = Field(min_length=64, max_length=64)
    proposer_email: str = Field(min_length=3, max_length=256)
    summary: str = Field(default="", max_length=2000)
    repo: str = Field(default="", max_length=128)
    artifact_paths: list[str] = Field(default_factory=list)


class ApprovalRequest(BaseModel):
    proposal_id: str = Field(min_length=3, max_length=128)
    payload_sha256: str = Field(min_length=64, max_length=64)
    ttl_seconds: int = Field(default=3600, ge=30, le=86400)
    reason: str = Field(default="", max_length=512)


class VerifyRequest(BaseModel):
    proposal_id: str
    payload_sha256: str
    approver_email: str
    expires_at: int
    signature: str


def _execute_approval(
    *,
    proposal_id: str,
    payload_sha256: str,
    approver_email: str,
    idem_key: str,
    ttl_seconds: int,
    reason: str = "",
) -> dict[str, Any]:
    existing = _lookup_idempotency_spanner(idem_key)
    if existing is not None:
        prev_hash, prev_resp = existing
        if prev_hash != payload_sha256:
            raise HTTPException(status_code=409, detail="Idempotency key conflict: payload digest mismatch")
        return prev_resp

    proposal_rec, _ = _lookup_proposal_and_approval(proposal_id)
    proposer_email = ""
    gate_stage = "ADR_PROPOSAL" if proposal_id.upper().startswith("ADR-") else "PHASE_GATE"
    repo = ""
    if proposal_rec is not None:
        proposer_email = str(proposal_rec.get("proposer_email") or "").strip()
        gate_stage = str(proposal_rec.get("gate_stage") or "ADR_PROPOSAL")
        repo = str(proposal_rec.get("repo") or "")
        expected_prop_sha = str(proposal_rec.get("payload_sha256") or "").strip().lower()
        if expected_prop_sha and expected_prop_sha != payload_sha256.lower():
            raise HTTPException(
                status_code=409,
                detail="PAYLOAD_HASH_MISMATCH: approval payload_sha256 does not match latest proposed artifact digest",
            )

    if _requires_four_eyes() and proposer_email and approver_email.lower() == proposer_email.lower():
        raise HTTPException(
            status_code=403,
            detail={
                "error": "FOUR_EYES_VIOLATION",
                "message": "Sovereign/Prod profile enforces four-eyes control: approver_email must differ from proposer_email.",
                "proposer_email": proposer_email,
                "approver_email": approver_email,
            },
        )

    expires_at = int(time.time()) + ttl_seconds
    sig = sign_hitl_approval(proposal_id, payload_sha256, approver_email, expires_at)
    resp = {
        "proposal_id": proposal_id,
        "gate_stage": gate_stage,
        "repo": repo,
        "payload_sha256": payload_sha256,
        "proposer_email": proposer_email or None,
        "approver_email": approver_email,
        "reason": reason,
        "expires_at": expires_at,
        "signature": sig,
        "status": "APPROVED",
        "four_eyes_enforced": _requires_four_eyes(),
        "persisted_in_spanner": bool(os.getenv("SPANNER_INSTANCE")),
        "adr_promoted": False,
    }
    resp["adr_promoted"] = _persist_approval_spanner(idem_key, resp)
    return resp


@app.get("/health")
@app.get("/api/health")
@app.get("/healthz")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "hitl-policy-gate",
        "profile": os.getenv("TOOLKIT_PROFILE", "standard"),
        "environment": os.getenv("AI_SDLC_ENV", "nonprod"),
        "four_eyes_required": _requires_four_eyes(),
        "secret_manager_key_mounted": bool(os.getenv("HITL_HMAC_SECRET")),
        "spanner_persistence_enabled": bool(os.getenv("SPANNER_INSTANCE")),
    }


@app.post("/v1/hitl/propose")
def propose(
    req: ProposalRequest,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_ai_sdlc_oidc_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    """Open a tamper-evident phase gate or ADR proposal (`PROPOSED_AWAITING_HITL`)."""
    caller_identity = _verify_caller_auth(
        x_goog_iap_jwt_assertion,
        authorization,
        x_ai_sdlc_oidc_token=x_ai_sdlc_oidc_token,
        require_email=False,
    )

    gate_stage = req.gate_stage.strip().upper()
    if gate_stage not in VALID_GATE_STAGES:
        raise HTTPException(status_code=400, detail=f"Invalid gate_stage '{req.gate_stage}'. Valid: {sorted(VALID_GATE_STAGES)}")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", req.payload_sha256):
        raise HTTPException(status_code=400, detail="payload_sha256 must be a 64-char hex SHA-256 digest")

    proposer_email = req.proposer_email.strip()
    if not proposer_email and "@" in caller_identity:
        proposer_email = caller_identity

    record = {
        "proposal_id": req.proposal_id.strip(),
        "gate_stage": gate_stage,
        "payload_sha256": req.payload_sha256.lower(),
        "proposer_email": proposer_email,
        "authenticated_proposer_caller": caller_identity,
        "summary": req.summary.strip(),
        "repo": req.repo.strip(),
        "artifact_paths": [str(p).strip() for p in req.artifact_paths if str(p).strip()],
        "status": "PROPOSED_AWAITING_HITL",
        "created_at_epoch": int(time.time()),
    }
    _persist_proposal_spanner(record)
    return {
        **record,
        "four_eyes_required": _requires_four_eyes(),
        "approval_ui_path": f"/ui/approve/{record['proposal_id']}",
        "persisted_in_spanner": bool(os.getenv("SPANNER_INSTANCE")),
    }


@app.post("/v1/hitl/approve")
def approve(
    req: ApprovalRequest,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_ai_sdlc_oidc_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_authenticated_email: str | None = Header(default=None),
    x_goog_authenticated_user_email: str | None = Header(default=None),
    x_idempotency_key: str | None = Header(default=None),
) -> dict[str, Any]:
    approver_email = _extract_verified_identity(
        x_goog_iap_jwt_assertion,
        authorization,
        x_authenticated_email,
        x_goog_authenticated_user_email,
        x_ai_sdlc_oidc_token=x_ai_sdlc_oidc_token,
    )
    if not x_idempotency_key or len(x_idempotency_key.strip()) < 8:
        raise HTTPException(status_code=400, detail="X-Idempotency-Key header (>=8 chars) is required")

    return _execute_approval(
        proposal_id=req.proposal_id.strip(),
        payload_sha256=req.payload_sha256.strip().lower(),
        approver_email=approver_email,
        idem_key=x_idempotency_key.strip(),
        ttl_seconds=req.ttl_seconds,
        reason=req.reason.strip(),
    )


@app.post("/v1/hitl/verify")
def verify(req: VerifyRequest) -> dict[str, Any]:
    valid = verify_hitl_approval(
        req.proposal_id, req.payload_sha256, req.approver_email, req.expires_at, req.signature
    )
    if not valid:
        raise HTTPException(status_code=403, detail="Invalid or expired HITL approval signature")
    return {"valid": True, "proposal_id": req.proposal_id, "approver_email": req.approver_email}


def _build_status(proposal_id: str, expected_sha256: str | None = None) -> dict[str, Any]:
    proposal_rec, approval_rec = _lookup_proposal_and_approval(proposal_id)
    if proposal_rec is None and approval_rec is None:
        raise HTTPException(status_code=404, detail=f"No HITL proposal or approval record found for '{proposal_id}'")

    gate_stage = str(
        (approval_rec or {}).get("gate_stage")
        or (proposal_rec or {}).get("gate_stage")
        or "ADR_PROPOSAL"
    )
    proposer_email = (proposal_rec or {}).get("proposer_email") or (approval_rec or {}).get("proposer_email")
    repo = (proposal_rec or {}).get("repo") or (approval_rec or {}).get("repo") or ""
    summary = (proposal_rec or {}).get("summary") or ""
    artifact_paths = (proposal_rec or {}).get("artifact_paths") or []

    if approval_rec is None:
        return {
            "proposal_id": proposal_id,
            "gate_stage": gate_stage,
            "repo": repo,
            "summary": summary,
            "artifact_paths": artifact_paths,
            "proposer_email": proposer_email,
            "approved": False,
            "expired": False,
            "tamper_detected": False,
            "approver_email": None,
            "expires_at": None,
            "payload_sha256": (proposal_rec or {}).get("payload_sha256"),
            "four_eyes_required": _requires_four_eyes(),
            "approval_ui_path": f"/ui/approve/{proposal_id}",
            "status": "PROPOSED_AWAITING_HITL",
        }

    expired = int(time.time()) > int(approval_rec.get("expires_at", 0))
    approved_sha = str(approval_rec.get("payload_sha256") or "").lower()
    clean_expected = expected_sha256.strip().lower() if isinstance(expected_sha256, str) and expected_sha256.strip() else None
    tamper_detected = bool(clean_expected and clean_expected != approved_sha)

    if tamper_detected:
        status = "TAMPERED_REAPPROVAL_REQUIRED"
        approved_flag = False
    elif expired:
        status = "EXPIRED"
        approved_flag = False
    else:
        status = "APPROVED"
        approved_flag = True

    return {
        "proposal_id": proposal_id,
        "gate_stage": gate_stage,
        "repo": repo,
        "summary": summary,
        "artifact_paths": artifact_paths,
        "proposer_email": proposer_email,
        "approved": approved_flag,
        "expired": expired,
        "tamper_detected": tamper_detected,
        "approver_email": approval_rec.get("approver_email"),
        "expires_at": approval_rec.get("expires_at"),
        "payload_sha256": approved_sha,
        "four_eyes_required": _requires_four_eyes(),
        "approval_ui_path": f"/ui/approve/{proposal_id}",
        "status": status,
    }


@app.get("/v1/hitl/status/{proposal_id}")
def get_status(
    proposal_id: str,
    expected_sha256: str | None = Query(default=None, description="Optional current artifact SHA-256 to detect post-approval edits"),
) -> dict[str, Any]:
    return _build_status(proposal_id, expected_sha256=expected_sha256)


def _render_approval_html(
    *,
    proposal_id: str,
    status_data: dict[str, Any],
    viewer_email: str = "",
    banner_html: str = "",
) -> str:
    esc = html.escape
    pid = esc(proposal_id)
    stage = esc(str(status_data.get("gate_stage") or "ADR_PROPOSAL"))
    status = esc(str(status_data.get("status") or "UNKNOWN"))
    sha = esc(str(status_data.get("payload_sha256") or ""))
    proposer = esc(str(status_data.get("proposer_email") or "n/a"))
    approver = esc(str(status_data.get("approver_email") or "Pending human sign-off"))
    repo = esc(str(status_data.get("repo") or "n/a"))
    summary = esc(str(status_data.get("summary") or "No summary provided."))
    artifacts = status_data.get("artifact_paths") or []
    artifacts_html = "".join(f"<li><code>{esc(str(a))}</code></li>" for a in artifacts) or "<li><em>None listed</em></li>"
    four_eyes = bool(status_data.get("four_eyes_required"))
    policy_badge = "FOUR-EYES REQUIRED (Sovereign / Prod)" if four_eyes else "STANDARD AUDIT (Non-Prod)"
    idem_default = f"ui-{proposal_id}-{sha[:12]}-{int(time.time())}"
    csrf_tok = generate_csrf_token(proposal_id, str(status_data.get("payload_sha256") or ""), viewer_email)
    is_approved = bool(status_data.get("approved"))

    action_block = (
        f'<div class="approved-box">Approved by <strong>{approver}</strong> &mdash; HMAC-SHA256 persisted in Cloud Spanner.</div>'
        if is_approved
        else f"""
        <form method="POST" action="/ui/approve/{pid}">
          <input type="hidden" name="payload_sha256" value="{sha}" />
          <input type="hidden" name="idempotency_key" value="{esc(idem_default)}" />
          <input type="hidden" name="csrf_token" value="{esc(csrf_tok)}" />
          <label for="reason">Approval Note (optional):</label>
          <input id="reason" name="reason" type="text" placeholder="Reviewed WAF/SAIF compliance and test evidence" />
          <button type="submit">Approve &amp; Sign Gate ({stage})</button>
        </form>
        """
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AI-SDLC HITL Gate — {pid}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 2rem; }}
    .card {{ max-width: 760px; margin: 0 auto; background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 2rem; }}
    h1 {{ margin-top: 0; font-size: 1.4rem; color: #58a6ff; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.65rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; background: #1f6feb33; color: #79c0ff; border: 1px solid #388bfd66; margin-right: 0.5rem; }}
    .grid {{ display: grid; grid-template-columns: 180px 1fr; gap: 0.6rem 1rem; margin: 1.25rem 0; font-size: 0.92rem; }}
    .label {{ color: #8b949e; font-weight: 600; }}
    code {{ background: #0d1117; padding: 0.15rem 0.4rem; border-radius: 4px; word-break: break-all; color: #a5d6ff; }}
    input[type=text] {{ width: 100%; box-sizing: border-box; padding: 0.6rem; margin: 0.4rem 0 1rem; border-radius: 6px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; }}
    button {{ background: #238636; color: #fff; border: 0; padding: 0.75rem 1.4rem; border-radius: 8px; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
    button:hover {{ background: #2ea043; }}
    .approved-box {{ background: #23863626; border: 1px solid #2ea043; padding: 1rem; border-radius: 8px; color: #7ee787; }}
    .banner {{ background: #1f6feb26; border: 1px solid #58a6ff; padding: 0.85rem 1rem; border-radius: 8px; margin-bottom: 1rem; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>AI-SDLC Externalized HITL Policy Gate</h1>
    <div><span class="badge">{stage}</span><span class="badge">{status}</span><span class="badge">{esc(policy_badge)}</span></div>
    {banner_html}
    <div class="grid">
      <div class="label">Proposal ID</div><div><code>{pid}</code></div>
      <div class="label">Repository</div><div><code>{repo}</code></div>
      <div class="label">Proposer</div><div>{proposer}</div>
      <div class="label">Signed Viewer</div><div>{esc(viewer_email or 'Authenticated via IAP/OIDC')}</div>
      <div class="label">Artifact SHA-256</div><div><code>{sha}</code></div>
      <div class="label">Summary</div><div>{summary}</div>
      <div class="label">Artifacts</div><div><ul style="margin:0;padding-left:1.2rem;">{artifacts_html}</ul></div>
    </div>
    {action_block}
  </div>
</body>
</html>"""


@app.get("/ui/approve/{proposal_id}", response_class=HTMLResponse)
def approval_ui_get(
    proposal_id: str,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_ai_sdlc_oidc_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_authenticated_email: str | None = Header(default=None),
    x_goog_authenticated_user_email: str | None = Header(default=None),
) -> HTMLResponse:
    """One-click Human Approval UI behind Cloud Run IAP / OIDC (emits HMAC Anti-CSRF token)."""
    status_data = _build_status(proposal_id)
    viewer = ""
    if x_goog_iap_jwt_assertion or x_ai_sdlc_oidc_token or authorization:
        try:
            viewer = _verify_caller_auth(
                x_goog_iap_jwt_assertion,
                authorization,
                x_authenticated_email,
                x_goog_authenticated_user_email,
                x_ai_sdlc_oidc_token=x_ai_sdlc_oidc_token,
                require_email=False,
            )
        except HTTPException:
            viewer = ""
    if not viewer or "@" not in viewer:
        viewer = _normalize_email(x_goog_authenticated_user_email or x_authenticated_email)
    return HTMLResponse(
        content=_render_approval_html(proposal_id=proposal_id, status_data=status_data, viewer_email=viewer)
    )


@app.post("/ui/approve/{proposal_id}", response_class=HTMLResponse)
async def approval_ui_post(
    proposal_id: str,
    request: Request,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_ai_sdlc_oidc_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    x_authenticated_email: str | None = Header(default=None),
    x_goog_authenticated_user_email: str | None = Header(default=None),
) -> HTMLResponse:
    """Handle one-click form submission from the Human Approval UI (enforces full auth, CSRF & four-eyes)."""
    _enforce_same_origin(request)
    approver_email = _extract_verified_identity(
        x_goog_iap_jwt_assertion,
        authorization,
        x_authenticated_email,
        x_goog_authenticated_user_email,
        x_ai_sdlc_oidc_token=x_ai_sdlc_oidc_token,
    )
    raw_body = (await request.body()).decode("utf-8", errors="ignore")
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        form_data = json.loads(raw_body) if raw_body.strip() else {}
    else:
        parsed = urllib.parse.parse_qs(raw_body)
        form_data = {k: (v[0] if v else "") for k, v in parsed.items()}

    payload_sha256 = str(form_data.get("payload_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", payload_sha256):
        raise HTTPException(
            status_code=400,
            detail="Explicit 64-char payload_sha256 from the approval form is required",
        )
    csrf_token = str(form_data.get("csrf_token") or "").strip()
    if not verify_csrf_token(csrf_token, proposal_id, payload_sha256, approver_email):
        raise HTTPException(
            status_code=403,
            detail="Missing, expired, or invalid Anti-CSRF token; reload the approval page and try again.",
        )
    idem_key = str(form_data.get("idempotency_key") or f"ui-{proposal_id}-{payload_sha256[:12]}").strip()
    reason = str(form_data.get("reason") or "Approved via HITL Web UI").strip()

    receipt = _execute_approval(
        proposal_id=proposal_id.strip(),
        payload_sha256=payload_sha256,
        approver_email=approver_email,
        idem_key=idem_key,
        ttl_seconds=3600,
        reason=reason,
    )
    updated = _build_status(proposal_id)
    banner = (
        f'<div class="banner">Gate <strong>{html.escape(proposal_id)}</strong> signed by '
        f'<strong>{html.escape(approver_email)}</strong> (sig=<code>{html.escape(receipt["signature"][:16])}...</code>).</div>'
    )
    return HTMLResponse(
        content=_render_approval_html(
            proposal_id=proposal_id,
            status_data=updated,
            viewer_email=approver_email,
            banner_html=banner,
        )
    )
