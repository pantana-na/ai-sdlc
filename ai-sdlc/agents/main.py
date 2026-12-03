"""
FastAPI BYOC Agent Runtime HTTP Adapter (`agents/main.py`).

Exposes Vertex AI Agent Engine (`agent_runtime`) container contract:
  - `GET /` & `GET /health` & `GET /healthz`: Readiness/liveness probes
  - `GET /is_busy`: Agent Engine autoscaling probe
  - `POST /api/reasoning_engine` & `POST /query`: Executes real Google ADK 2.0 `LlmAgent` turns
    with Gemini 4 + live Spanner tools + 4-point live Model Armor / Cloud DLP callbacks.
"""

from __future__ import annotations

import importlib.util
import json
import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from agents.adk_runtime import run_adk_turn
from agents.callbacks.saif_guardrails import before_agent_or_model_callback
from agents.orchestrator import build_agent_roster

app = FastAPI(title="AI-SDLC ADK 2.0 Agent Runtime", version="2.0.0")


class QueryRequest(BaseModel):
    session_id: str = "default-session"
    prompt: str
    target_agent: str = "orchestrator"


def _parse_query_payload(body: dict[str, Any]) -> QueryRequest:
    """Accept both flat QueryRequest and Vertex Agent Engine `{\"input\": {...}}` envelopes."""
    inner = body.get("input") if isinstance(body.get("input"), dict) else body
    prompt = str(inner.get("prompt") or inner.get("message") or "").strip()
    if not prompt:
        raise HTTPException(status_code=422, detail="Missing required 'prompt' (or 'message') field")
    return QueryRequest(
        session_id=str(inner.get("session_id") or inner.get("user_id") or "default-session"),
        prompt=prompt,
        target_agent=str(inner.get("target_agent") or "orchestrator"),
    )


@app.get("/")
@app.get("/health")
@app.get("/healthz")
def root_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "runtime": "agent_runtime",
        "adk": "2.0",
        "google_adk_installed": importlib.util.find_spec("google.adk") is not None,
        "model_armor_configured": bool(os.getenv("MODEL_ARMOR_TEMPLATE_ID")),
        "spanner_configured": bool(os.getenv("SPANNER_INSTANCE")),
    }


@app.get("/is_busy")
def is_busy() -> dict[str, bool]:
    return {"busy": False}


async def _execute_query(req: QueryRequest) -> dict[str, Any]:
    in_verdict = before_agent_or_model_callback(req.prompt)
    if in_verdict.blocked:
        raise HTTPException(
            status_code=403,
            detail={
                "status": "BLOCKED_BY_MODEL_ARMOR",
                "guardrail_source": in_verdict.guardrail_source,
                "reason": in_verdict.reason,
            },
        )

    roster = build_agent_roster(
        model_location=os.getenv("MODEL_LOCATION", "global"),
        ai_region=os.getenv("AI_REGION", "asia-southeast1"),
        enable_codemender=os.getenv("ENABLE_AGENT_CODEMENDER", "false").lower() == "true",
    )
    if req.target_agent not in roster:
        raise HTTPException(status_code=404, detail=f"Unknown agent '{req.target_agent}'")

    if importlib.util.find_spec("google.adk") is None:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
                "reason": "google-adk runtime package is not installed in this environment",
            },
        )

    result = await run_adk_turn(
        session_id=req.session_id,
        prompt=req.prompt,
        target_agent=req.target_agent,
    )
    if result.get("status") == "BLOCKED_BY_MODEL_ARMOR":
        raise HTTPException(status_code=403, detail=result)
    result["requires_external_hitl"] = roster[req.target_agent].requires_external_hitl
    return result


@app.post("/api/reasoning_engine")
@app.post("/api/stream_reasoning_engine")
@app.post("/query")
@app.post("/v1/query")
async def query_agent(request: Request) -> dict[str, Any]:
    raw_bytes = await request.body()
    try:
        body: Any = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {}
        if isinstance(body, str):
            body = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON request body: {exc}") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    result = await _execute_query(_parse_query_payload(body))
    if request.url.path.startswith("/api/"):
        return {"output": result}
    return result
