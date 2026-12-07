"""
ADK 2.0 Root Orchestrator & 4 Risk-Partitioned Subagent Contracts (`orchestrator.py`).

Enforces:
  - Canonical MECE Intent Enum (`OTHERS` included; zero regex/keyword intent routing)
  - All Gemini 4 model routing (`gemini-4-hydrogen` / `gemini-4-neon` / regional `gemini-4-argon`)
  - 4 Risk-Partitioned Subagents:
      1. ArchitectGraphRagAgent (Read-Only IAM)
      2. SddCuratorAgent (Dual-Path Bounded Write + Externalized HITL)
      3. SecurityCodeMenderAgent (security-sandbox Delegator + HITL)
      4. AutonomousCodingAgent (agy_harness ADK 2.0 Workflow + Separate Reviewer + PR-only)
  - Hard per-session execution budgets (`AGENT_MAX_STEPS`, `AGENT_MAX_FIX_ROUNDS`)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, Field

from agents.models import ModelSpec, ThinkingLevel, resolve_gemini4_model


class CanonicalIntent(StrEnum):
    ARCHITECTURE_IMPACT_ANALYSIS = "ARCHITECTURE_IMPACT_ANALYSIS"
    SDD_GOVERNANCE_CURATION = "SDD_GOVERNANCE_CURATION"
    SECURITY_SAST_AUDIT = "SECURITY_SAST_AUDIT"
    AUTONOMOUS_PR_IMPLEMENTATION = "AUTONOMOUS_PR_IMPLEMENTATION"
    IDE_TOOLKIT_OPERATIONS = "IDE_TOOLKIT_OPERATIONS"
    OTHERS = "OTHERS"


class IntentClassification(BaseModel):
    intent: CanonicalIntent
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=5)


class SpecPlan(BaseModel):
    spec_id: str
    target_files: list[str]
    invariants: list[str]
    acceptance_criteria: list[str]


class CodeReviewReport(BaseModel):
    approved: bool
    reviewer_model: str
    blocking_issues: list[str] = Field(default_factory=list)
    saif_checks_passed: bool


class ApprovalDecision(BaseModel):
    proposal_id: str
    approved: bool
    approver_email: str
    hitl_signature: str


@dataclass(frozen=True)
class SubagentSpec:
    agent_id: str
    role: str
    iam_privilege: str
    requires_external_hitl: bool
    sandbox_template: str | None
    model: ModelSpec
    reviewer_model: ModelSpec | None = None


def build_agent_roster(
    model_location: str = "global",
    ai_region: str = "asia-southeast1",
    model_orchestrator: str = "gemini-4-hydrogen",
    model_deep: str = "gemini-4-neon",
    model_coding: str = "gemini-4-hydrogen",
    regional_fallback: str = "gemini-4-argon",
    enable_autonomous_coder: bool = True,
    enable_codemender: bool = True,
    enable_dual_path_write: bool = True,
    thinking_orchestrator: ThinkingLevel = "LOW",
    thinking_deep: ThinkingLevel = "HIGH",
    thinking_coding: ThinkingLevel = "MEDIUM",
) -> dict[str, SubagentSpec]:
    """Build the risk-partitioned ADK 2.0 agent roster from centralized config."""
    orch_model = resolve_gemini4_model(
        "orchestrator", model_orchestrator, model_location, regional_fallback, ai_region, thinking_orchestrator
    )
    deep_model = resolve_gemini4_model(
        "deep_reasoning", model_deep, model_location, regional_fallback, ai_region, thinking_deep
    )
    coding_model = resolve_gemini4_model(
        "coding_tool", model_coding, model_location, regional_fallback, ai_region, thinking_coding
    )

    roster: dict[str, SubagentSpec] = {
        "orchestrator": SubagentSpec(
            agent_id="orchestrator",
            role="MECE Intent Router & Session Coordinator",
            iam_privilege="READ_ONLY_COORDINATOR",
            requires_external_hitl=False,
            sandbox_template=None,
            model=orch_model,
        ),
        "architect_graphrag": SubagentSpec(
            agent_id="architect_graphrag",
            role="Architect & Spanner GraphRAG Analyst",
            iam_privilege="SPANNER_READ_ONLY",
            requires_external_hitl=False,
            sandbox_template=None,
            model=deep_model,
        ),
        "sdd_curator": SubagentSpec(
            agent_id="sdd_curator",
            role="SDD & Governing Knowledge Curator",
            iam_privilege="SPANNER_PROPOSED_WRITE_HITL" if enable_dual_path_write else "GIT_PR_ONLY",
            requires_external_hitl=True,
            sandbox_template=None,
            model=coding_model,
        ),
    }

    roster["security_codemender"] = SubagentSpec(
        agent_id="security_codemender",
        role=(
            "Security & CodeMender SAST Orchestrator"
            if enable_codemender
            else "Security & SAIF 15-Risk Auditor (SAST_MODE=FALLBACK_STATIC)"
        ),
        iam_privilege="SANDBOX_DELEGATOR_HITL_FIX" if enable_codemender else "SPANNER_READ_ONLY_AUDIT",
        requires_external_hitl=True,
        sandbox_template="security-sandbox" if enable_codemender else None,
        model=deep_model,
    )

    if enable_autonomous_coder:
        roster["autonomous_coder"] = SubagentSpec(
            agent_id="autonomous_coder",
            role="Autonomous Coding Harness (agy_harness Workflow, PR-Only)",
            iam_privilege="SANDBOX_CODING_PR_ONLY",
            requires_external_hitl=True,
            sandbox_template="coding-sandbox",
            model=coding_model,
            reviewer_model=deep_model,
        )

    return roster
