"""
Externalized Deterministic HITL Policy Gate (`services/hitl_policy_gate/app.py`).

Enforces SAIF 2.0 `RAC`:
  - Issues HMAC-SHA256 approval tokens bound to (proposal_id, payload_sha256, approver_email, expires_at)
  - Enforces `X-Idempotency-Key` deduplication (409 on payload mismatch replay)
  - Exposes dual health endpoints: `/health` + `/api/health` (external GFE) and `/healthz` (internal probe)
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="AI-SDLC Externalized HITL Policy Gate", version="1.0.0")

# In production, loaded from Secret Manager via secret_key_ref (`SECRET_NAME_HITL_HMAC`).
# For ephemeral local/nonprod instances without Secret Manager injection, use a per-process CSPRNG key.
_EPHEMERAL_RUNTIME_KEY: bytes = secrets.token_bytes(32)
_IDEMPOTENCY_STORE: dict[str, tuple[str, dict[str, Any]]] = {}


def _signing_secret() -> bytes:
    configured = os.getenv("HITL_HMAC_SECRET", "").strip()
    if configured:
        return configured.encode("utf-8")
    if os.getenv("AI_SDLC_ENV", "nonprod").strip().lower() == "prod":
        raise RuntimeError("HITL_HMAC_SECRET must be mounted from Secret Manager in prod")
    return _EPHEMERAL_RUNTIME_KEY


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


class ApprovalRequest(BaseModel):
    proposal_id: str = Field(min_length=3, max_length=128)
    payload_sha256: str = Field(min_length=64, max_length=64)
    ttl_seconds: int = Field(default=600, ge=30, le=3600)


class VerifyRequest(BaseModel):
    proposal_id: str
    payload_sha256: str
    approver_email: str
    expires_at: int
    signature: str


@app.get("/health")
@app.get("/api/health")
@app.get("/healthz")
def health() -> dict[str, Any]:
    return {"status": "ok", "service": "hitl-policy-gate"}


@app.post("/v1/hitl/approve")
def approve_proposal(
    req: ApprovalRequest,
    x_goog_iap_jwt_assertion: str | None = Header(default=None),
    x_authenticated_email: str | None = Header(default=None),
    x_idempotency_key: str | None = Header(default=None),
) -> dict[str, Any]:
    if not x_goog_iap_jwt_assertion:
        raise HTTPException(status_code=401, detail="UNAUTHENTICATED: missing x-goog-iap-jwt-assertion")
    if not x_idempotency_key:
        raise HTTPException(status_code=400, detail="VALIDATION_ERROR: missing X-Idempotency-Key")

    approver = (x_authenticated_email or "verified-iap-user").strip()
    fingerprint = f"{req.proposal_id}:{req.payload_sha256}"

    if x_idempotency_key in _IDEMPOTENCY_STORE:
        prev_fp, prev_resp = _IDEMPOTENCY_STORE[x_idempotency_key]
        if prev_fp != fingerprint:
            raise HTTPException(status_code=409, detail="IDEMPOTENCY_CONFLICT: payload differs for key")
        return prev_resp

    expires_at = int(time.time()) + req.ttl_seconds
    sig = sign_hitl_approval(req.proposal_id, req.payload_sha256, approver, expires_at)
    resp = {
        "status": "APPROVED",
        "proposal_id": req.proposal_id,
        "payload_sha256": req.payload_sha256,
        "approver_email": approver,
        "expires_at": expires_at,
        "signature": sig,
    }
    _IDEMPOTENCY_STORE[x_idempotency_key] = (fingerprint, resp)
    return resp


@app.post("/v1/hitl/verify")
def verify_proposal(req: VerifyRequest) -> dict[str, bool]:
    valid = verify_hitl_approval(
        req.proposal_id, req.payload_sha256, req.approver_email, req.expires_at, req.signature
    )
    if not valid:
        raise HTTPException(status_code=403, detail="FORBIDDEN_POLICY_OR_SIGNATURE")
    return {"verified": True}
