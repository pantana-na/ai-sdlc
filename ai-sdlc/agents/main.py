"""FastAPI BYOC Agent Runtime HTTP Adapter (`GET /`, `GET /is_busy`, `POST /api/reasoning_engine`)."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from agents.callbacks.saif_guardrails import (
    after_model_callback,
    before_agent_or_model_callback,
)
from agents.orchestrator import build_agent_roster

app = FastAPI(title="AI-SDLC ADK 2.0 Agent Runtime", version="1.0.0")


class QueryRequest(BaseModel):
    session_id: str
    prompt: str
    target_agent: str = "orchestrator"


@app.get("/")
def root_health() -> dict[str, Any]:
    return {"status": "ok", "runtime": "agent_runtime", "adk": "2.0"}


@app.get("/is_busy")
def is_busy() -> dict[str, bool]:
    return {"busy": False}


@app.post("/api/reasoning_engine")
def query_agent(req: QueryRequest) -> dict[str, Any]:
    in_verdict = before_agent_or_model_callback(req.prompt)
    if in_verdict.blocked:
        raise HTTPException(
            status_code=403,
            detail={"status": "BLOCKED_BY_MODEL_ARMOR", "reason": in_verdict.reason},
        )
    roster = build_agent_roster(
        model_location=os.getenv("MODEL_LOCATION", "global"),
        ai_region=os.getenv("AI_REGION", "asia-southeast1"),
    )
    if req.target_agent not in roster:
        raise HTTPException(status_code=404, detail=f"Unknown agent '{req.target_agent}'")
    spec = roster[req.target_agent]
    out = after_model_callback(
        f"Routed session {req.session_id} to {spec.agent_id} ({spec.model.model_id})"
    )
    return {
        "session_id": req.session_id,
        "agent_id": spec.agent_id,
        "model_id": spec.model.model_id,
        "requires_external_hitl": spec.requires_external_hitl,
        "response": out.sanitized_text,
    }
