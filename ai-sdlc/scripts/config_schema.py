"""Pydantic v2 configuration schema & safe non-executing `.env` parser for `ai-sdlc/`."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

SUPPORTED_OVERLAYS = frozenset({"pdpa", "gdpr", "hipaa", "pci_dss", "sox", "iso27001"})
VALID_THINKING_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "XHIGH"})
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def parse_env_file_safe(env_path: Path) -> dict[str, str]:
    """Safely parse KEY=VALUE lines without invoking a shell (`source`)."""
    raw_values: dict[str, str] = {}
    for lineno, raw_line in enumerate(env_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{env_path}:{lineno}: malformed line (missing '=')")
        key, val = line.split("=", 1)
        key = key.strip()
        if not ENV_KEY_RE.match(key):
            raise ValueError(f"{env_path}:{lineno}: invalid env key '{key}'")
        val = val.strip()
        # Strip inline comments only outside quotes
        if val and val[0] in ("'", '"'):
            quote = val[0]
            end_idx = val.find(quote, 1)
            if end_idx == -1:
                raise ValueError(f"{env_path}:{lineno}: unclosed quote for key '{key}'")
            val = val[1:end_idx]
        else:
            if val.startswith("#"):
                val = ""
            elif " #" in val:
                val = val.split(" #", 1)[0].strip()
        # Block shell command substitution syntax in configuration values
        if "$(" in val or "`" in val:
            raise ValueError(f"{env_path}:{lineno}: shell command substitution forbidden in '{key}'")
        raw_values[key] = val
    return raw_values


def _parse_bool(value: str, default: bool = False) -> bool:
    if value == "":
        return default
    lowered = value.strip().lower()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    raise ValueError(f"Invalid boolean value: '{value}'")


class EnvironmentConfig(BaseModel):
    environment_name: Literal["nonprod", "prod"]
    gcp_project: str = Field(min_length=6, max_length=30)
    deployment_id: str = Field(min_length=3, max_length=63)
    spanner_instance: str = Field(min_length=2, max_length=64)
    spanner_database: str = Field(min_length=2, max_length=30)
    spanner_pu: int = Field(ge=100)
    spanner_seed_demo: bool = False
    cloud_run_min_instances: int = Field(ge=0, le=100)
    cloud_run_max_instances: int = Field(ge=1, le=200)
    require_kms_signature: bool = True
    provisioned_throughput_gsus: int = Field(default=0, ge=0)
    middleware_service_name: str = Field(min_length=3, max_length=63)
    hitl_service_name: str = Field(min_length=3, max_length=63)
    agent_resource_name: str = Field(min_length=3, max_length=63)

    @field_validator("gcp_project")
    @classmethod
    def validate_project_id(cls, value: str) -> str:
        if not PROJECT_ID_RE.match(value):
            raise ValueError(f"Invalid GCP project ID '{value}'")
        return value

    @model_validator(mode="after")
    def validate_environment_invariants(self) -> EnvironmentConfig:
        valid_pu = (self.spanner_pu < 1000 and self.spanner_pu % 100 == 0) or (
            self.spanner_pu >= 1000 and self.spanner_pu % 1000 == 0
        )
        if not valid_pu:
            raise ValueError(
                f"spanner_pu={self.spanner_pu} invalid: must be 100..900 (step 100) or >=1000 (step 1000)"
            )
        if self.environment_name == "prod" and self.spanner_seed_demo:
            raise ValueError("PROD_SPANNER_SEED_DEMO=true is strictly prohibited in production")
        if self.cloud_run_max_instances < self.cloud_run_min_instances:
            raise ValueError("cloud_run_max_instances must be >= cloud_run_min_instances")
        return self


class ToolkitSettings(BaseModel):
    toolkit_profile: Literal["lite", "standard", "sovereign"] = "standard"
    toolkit_org_name: str = Field(default="enterprise-org", min_length=2, max_length=64)
    artifact_registry_repo: str = Field(default="ai-sdlc-toolkit", min_length=2, max_length=63)
    github_repo: str = Field(default="org/ai-sdlc-toolkit", min_length=3)

    gcp_region: str = "asia-southeast1"
    ai_region: str = "asia-southeast1"
    model_location: str = "global"
    registry_skills_location: str = "global"
    enable_gke_sandbox_escape_hatch: bool = False

    google_genai_use_enterprise: bool = True
    model_orchestrator: str = "gemini-4-hydrogen"
    thinking_level_orchestrator: Literal["LOW", "MEDIUM", "HIGH", "XHIGH"] = "LOW"
    model_deep_reasoning: str = "gemini-4-neon"
    thinking_level_deep: Literal["LOW", "MEDIUM", "HIGH", "XHIGH"] = "HIGH"
    model_coding_tool: str = "gemini-4-hydrogen"
    thinking_level_coding: Literal["LOW", "MEDIUM", "HIGH", "XHIGH"] = "MEDIUM"
    model_eval_judge: str = "gemini-4-hydrogen"
    thinking_level_eval: Literal["LOW", "MEDIUM", "HIGH", "XHIGH"] = "LOW"
    model_regional_fallback: str = "gemini-4-argon"
    model_embedding: str = "gemini-embedding-001"

    agent_max_steps: int = Field(default=25, ge=1, le=100)
    agent_max_fix_rounds: int = Field(default=3, ge=1, le=10)
    agent_max_tokens_per_session: int = Field(default=128000, ge=4096, le=2000000)
    sandbox_exec_timeout_sec: int = Field(default=300, ge=30, le=900)

    ingress_pattern: Literal["1A", "1B", "2"] = "1B"
    enable_vpc_sc: bool = False
    enable_cmek: bool = False
    enable_sandbox_zero_egress: bool = False
    enable_semantic_governance: bool = False
    iap_allowed_principals: str = Field(min_length=3)
    compliance_overlays: list[str] = Field(default_factory=list)

    spanner_edition: Literal["ENTERPRISE", "ENTERPRISE_PLUS"] = "ENTERPRISE"
    spanner_ssd_to_hdd_spill_days: int = Field(default=30, ge=1, le=365)
    spanner_audit_ttl_days: int = Field(default=90, ge=7, le=3650)
    cloud_run_cpu: int = Field(default=1, ge=1, le=8)
    cloud_run_memory: str = "1Gi"
    middleware_cache_ttl_sec: int = Field(default=60, ge=5, le=3600)

    scm_provider: Literal["github", "gitlab", "both"] = "github"
    scm_connection_name: str = "ai-sdlc-scm-conn"
    nonprod_branch: str = "main"
    prod_branch: str = "prod"
    enable_agent_autonomous_coder: bool = True
    enable_agent_codemender: bool = False
    enable_spanner_dual_path_write: bool = True

    secret_name_scm_token: str = "ai-sdlc-scm-token"  # noqa: S105 - Secret Manager resource ID, not a secret value
    secret_name_hitl_hmac: str = "ai-sdlc-hitl-signing-key"  # noqa: S105 - Secret Manager resource ID, not a secret value

    cost_center: str = "platform-engineering"
    owner_team: str = "platform-ai-sdlc"
    monthly_budget_usd: int = Field(default=2000, ge=50)
    alert_notification_channel: str = ""
    region_cfe_pct: int = Field(default=58, ge=0, le=100)

    nonprod: EnvironmentConfig
    prod: EnvironmentConfig

    @field_validator("iap_allowed_principals")
    @classmethod
    def forbid_public_principals(cls, value: str) -> str:
        tokens = [t.strip() for t in value.split(",") if t.strip()]
        for tok in tokens:
            if tok.lower() in {"allusers", "allauthenticatedusers"}:
                raise ValueError(
                    f"Prohibited principal '{tok}' violates Rule 10 (Zero-Trust IAM / Domain Restricted Sharing)"
                )
        if not tokens:
            raise ValueError("IAP_ALLOWED_PRINCIPALS must contain at least one authorized identity/group")
        return value

    @field_validator("compliance_overlays")
    @classmethod
    def validate_overlays(cls, overlays: list[str]) -> list[str]:
        cleaned = [o.strip().lower() for o in overlays if o.strip()]
        unknown = [o for o in cleaned if o not in SUPPORTED_OVERLAYS]
        if unknown:
            raise ValueError(
                f"Unsupported compliance overlay(s): {unknown}. Supported: {sorted(SUPPORTED_OVERLAYS)}"
            )
        return cleaned

    @model_validator(mode="after")
    def enforce_profile_and_residency_rules(self) -> ToolkitSettings:
        # Sovereign profile automatically enforces Pattern 1A + VPC-SC + CMEK
        if self.toolkit_profile == "sovereign":
            self.ingress_pattern = "1A"
            self.enable_vpc_sc = True
            self.enable_cmek = True
        # When MODEL_LOCATION != global, auto-route Gemini 4 models to regional fallback
        if self.model_location != "global":
            for attr in (
                "model_orchestrator",
                "model_deep_reasoning",
                "model_coding_tool",
                "model_eval_judge",
            ):
                if getattr(self, attr) in {"gemini-4-hydrogen", "gemini-4-neon"}:
                    setattr(self, attr, self.model_regional_fallback)
        # Validate non-overlapping service names if nonprod and prod share a GCP project
        if self.nonprod.gcp_project == self.prod.gcp_project:
            if self.nonprod.deployment_id == self.prod.deployment_id:
                raise ValueError("NONPROD and PROD must use distinct deployment_id when sharing a project")
            if self.nonprod.spanner_instance == self.prod.spanner_instance:
                raise ValueError("NONPROD and PROD must use distinct Spanner instances when sharing a project")
        return self

    @classmethod
    def from_env_dict(cls, env: dict[str, str]) -> ToolkitSettings:
        def req(key: str) -> str:
            if key not in env or env[key] == "":
                raise ValueError(f"Missing required environment variable: {key}")
            return env[key]

        overlays_raw = env.get("COMPLIANCE_OVERLAYS", "")
        overlays = [x.strip() for x in overlays_raw.split(",") if x.strip()]

        nonprod = EnvironmentConfig(
            environment_name="nonprod",
            gcp_project=req("NONPROD_GCP_PROJECT"),
            deployment_id=env.get("NONPROD_DEPLOYMENT_ID", "ai-sdlc-toolkit-nonprod"),
            spanner_instance=env.get("NONPROD_SPANNER_INSTANCE", "ai-sdlc-graph-nonprod"),
            spanner_database=env.get("NONPROD_SPANNER_DATABASE", "sdlc-knowledge-graph"),
            spanner_pu=int(env.get("NONPROD_SPANNER_PU", "100")),
            spanner_seed_demo=_parse_bool(env.get("NONPROD_SPANNER_SEED_DEMO", "false")),
            cloud_run_min_instances=int(env.get("NONPROD_MIN_INSTANCES", "0")),
            cloud_run_max_instances=int(env.get("NONPROD_MAX_INSTANCES", "3")),
            require_kms_signature=_parse_bool(env.get("NONPROD_REQUIRE_KMS_SIGNATURE", "true"), True),
            provisioned_throughput_gsus=int(env.get("NONPROD_PROVISIONED_THROUGHPUT_GSUS", "0")),
            middleware_service_name=env.get("NONPROD_MIDDLEWARE_SERVICE_NAME", "ai-sdlc-mcp-middleware-nonprod"),
            hitl_service_name=env.get("NONPROD_HITL_SERVICE_NAME", "ai-sdlc-hitl-gate-nonprod"),
            agent_resource_name=env.get("NONPROD_AGENT_RESOURCE_NAME", "ai-sdlc-orchestrator-nonprod"),
        )
        prod = EnvironmentConfig(
            environment_name="prod",
            gcp_project=req("PROD_GCP_PROJECT"),
            deployment_id=env.get("PROD_DEPLOYMENT_ID", "ai-sdlc-toolkit-prod"),
            spanner_instance=env.get("PROD_SPANNER_INSTANCE", "ai-sdlc-graph-prod"),
            spanner_database=env.get("PROD_SPANNER_DATABASE", "sdlc-knowledge-graph"),
            spanner_pu=int(env.get("PROD_SPANNER_PU", "1000")),
            spanner_seed_demo=_parse_bool(env.get("PROD_SPANNER_SEED_DEMO", "false")),
            cloud_run_min_instances=int(env.get("PROD_MIN_INSTANCES", "1")),
            cloud_run_max_instances=int(env.get("PROD_MAX_INSTANCES", "10")),
            require_kms_signature=_parse_bool(env.get("PROD_REQUIRE_KMS_SIGNATURE", "true"), True),
            provisioned_throughput_gsus=int(env.get("PROD_PROVISIONED_THROUGHPUT_GSUS", "0")),
            middleware_service_name=env.get("PROD_MIDDLEWARE_SERVICE_NAME", "ai-sdlc-mcp-middleware-prod"),
            hitl_service_name=env.get("PROD_HITL_SERVICE_NAME", "ai-sdlc-hitl-gate-prod"),
            agent_resource_name=env.get("PROD_AGENT_RESOURCE_NAME", "ai-sdlc-orchestrator-prod"),
        )
        return cls(
            toolkit_profile=env.get("TOOLKIT_PROFILE", "standard"),  # type: ignore[arg-type]
            toolkit_org_name=env.get("TOOLKIT_ORG_NAME", "enterprise-org"),
            artifact_registry_repo=env.get("ARTIFACT_REGISTRY_REPO", "ai-sdlc-toolkit"),
            github_repo=env.get("GITHUB_REPO", "org/ai-sdlc-toolkit"),
            gcp_region=env.get("GCP_REGION", "asia-southeast1"),
            ai_region=env.get("AI_REGION", "asia-southeast1"),
            model_location=env.get("MODEL_LOCATION", "global"),
            registry_skills_location=env.get("REGISTRY_SKILLS_LOCATION", "global"),
            enable_gke_sandbox_escape_hatch=_parse_bool(env.get("ENABLE_GKE_SANDBOX_ESCAPE_HATCH", "false")),
            google_genai_use_enterprise=_parse_bool(env.get("GOOGLE_GENAI_USE_ENTERPRISE", "TRUE"), True),
            model_orchestrator=env.get("MODEL_ORCHESTRATOR", "gemini-4-hydrogen"),
            thinking_level_orchestrator=env.get("THINKING_LEVEL_ORCHESTRATOR", "LOW"),  # type: ignore[arg-type]
            model_deep_reasoning=env.get("MODEL_DEEP_REASONING", "gemini-4-neon"),
            thinking_level_deep=env.get("THINKING_LEVEL_DEEP", "HIGH"),  # type: ignore[arg-type]
            model_coding_tool=env.get("MODEL_CODING_TOOL", "gemini-4-hydrogen"),
            thinking_level_coding=env.get("THINKING_LEVEL_CODING", "MEDIUM"),  # type: ignore[arg-type]
            model_eval_judge=env.get("MODEL_EVAL_JUDGE", "gemini-4-hydrogen"),
            thinking_level_eval=env.get("THINKING_LEVEL_EVAL", "LOW"),  # type: ignore[arg-type]
            model_regional_fallback=env.get("MODEL_REGIONAL_FALLBACK", "gemini-4-argon"),
            model_embedding=env.get("MODEL_EMBEDDING", "gemini-embedding-001"),
            agent_max_steps=int(env.get("AGENT_MAX_STEPS", "25")),
            agent_max_fix_rounds=int(env.get("AGENT_MAX_FIX_ROUNDS", "3")),
            agent_max_tokens_per_session=int(env.get("AGENT_MAX_TOKENS_PER_SESSION", "128000")),
            sandbox_exec_timeout_sec=int(env.get("SANDBOX_EXEC_TIMEOUT_SEC", "300")),
            ingress_pattern=env.get("INGRESS_PATTERN", "1B"),  # type: ignore[arg-type]
            enable_vpc_sc=_parse_bool(env.get("ENABLE_VPC_SC", "false")),
            enable_cmek=_parse_bool(env.get("ENABLE_CMEK", "false")),
            enable_sandbox_zero_egress=_parse_bool(env.get("ENABLE_SANDBOX_ZERO_EGRESS", "false")),
            enable_semantic_governance=_parse_bool(env.get("ENABLE_SEMANTIC_GOVERNANCE", "false")),
            iap_allowed_principals=req("IAP_ALLOWED_PRINCIPALS"),
            compliance_overlays=overlays,
            spanner_edition=env.get("SPANNER_EDITION", "ENTERPRISE"),  # type: ignore[arg-type]
            spanner_ssd_to_hdd_spill_days=int(env.get("SPANNER_SSD_TO_HDD_SPILL_DAYS", "30")),
            spanner_audit_ttl_days=int(env.get("SPANNER_AUDIT_TTL_DAYS", "90")),
            cloud_run_cpu=int(env.get("CLOUD_RUN_CPU", "1")),
            cloud_run_memory=env.get("CLOUD_RUN_MEMORY", "1Gi"),
            middleware_cache_ttl_sec=int(env.get("MIDDLEWARE_CACHE_TTL_SEC", "60")),
            scm_provider=env.get("SCM_PROVIDER", "github"),  # type: ignore[arg-type]
            scm_connection_name=env.get("SCM_CONNECTION_NAME", "ai-sdlc-scm-conn"),
            nonprod_branch=env.get("NONPROD_BRANCH", "main"),
            prod_branch=env.get("PROD_BRANCH", "prod"),
            enable_agent_autonomous_coder=_parse_bool(env.get("ENABLE_AGENT_AUTONOMOUS_CODER", "true"), True),
            enable_agent_codemender=_parse_bool(env.get("ENABLE_AGENT_CODEMENDER", "false"), False),
            enable_spanner_dual_path_write=_parse_bool(env.get("ENABLE_SPANNER_DUAL_PATH_WRITE", "true"), True),
            secret_name_scm_token=env.get("SECRET_NAME_SCM_TOKEN", "ai-sdlc-scm-token"),
            secret_name_hitl_hmac=env.get("SECRET_NAME_HITL_HMAC", "ai-sdlc-hitl-signing-key"),
            cost_center=env.get("COST_CENTER", "platform-engineering"),
            owner_team=env.get("OWNER_TEAM", "platform-ai-sdlc"),
            monthly_budget_usd=int(env.get("MONTHLY_BUDGET_USD", "2000")),
            alert_notification_channel=env.get("ALERT_NOTIFICATION_CHANNEL", ""),
            region_cfe_pct=int(env.get("REGION_CFE_PCT", "58")),
            nonprod=nonprod,
            prod=prod,
        )

    @classmethod
    def from_env_file(cls, env_path: Path) -> ToolkitSettings:
        return cls.from_env_dict(parse_env_file_safe(env_path))
