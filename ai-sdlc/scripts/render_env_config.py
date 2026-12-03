#!/usr/bin/env python3
"""
Centralized `.env` Compiler (`render_env_config.py`).

Parses and validates `ai-sdlc/.env` via Pydantic (`ToolkitSettings`) without shell
execution and renders deterministic downstream configs for:
  - Terraform Infrastructure Manager (`terraform/env/{nonprod,prod}.tfvars.json`)
  - Google Cloud Build (`ci/substitutions.{nonprod,prod}.json`)
  - Gemini Enterprise Agent Platform (`agents/agents-cli-manifest.yaml`)
  - Spanner Sync Effective Manifest (`spanner/seed_effective.yaml`)
  - Developer IDE Wiring (`scripts/ide-wiring.json`)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

try:
    from scripts.config_schema import EnvironmentConfig, ToolkitSettings
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.config_schema import EnvironmentConfig, ToolkitSettings


def build_tfvars(settings: ToolkitSettings, env_cfg: EnvironmentConfig) -> dict[str, Any]:
    """Generate deterministic Terraform variables for a single environment."""
    return {
        "environment": env_cfg.environment_name,
        "deployment_id": env_cfg.deployment_id,
        "project_id": env_cfg.gcp_project,
        "toolkit_profile": settings.toolkit_profile,
        "org_name": settings.toolkit_org_name,
        "gcp_region": settings.gcp_region,
        "ai_region": settings.ai_region,
        "model_location": settings.model_location,
        "registry_skills_location": settings.registry_skills_location,
        "artifact_registry_repo": settings.artifact_registry_repo,
        "spanner_instance_name": env_cfg.spanner_instance,
        "spanner_database_name": env_cfg.spanner_database,
        "spanner_processing_units": env_cfg.spanner_pu,
        "spanner_edition": settings.spanner_edition,
        "spanner_ssd_to_hdd_spill_days": settings.spanner_ssd_to_hdd_spill_days,
        "spanner_audit_ttl_days": settings.spanner_audit_ttl_days,
        "cloud_run_cpu": settings.cloud_run_cpu,
        "cloud_run_memory": settings.cloud_run_memory,
        "cloud_run_min_instances": env_cfg.cloud_run_min_instances,
        "cloud_run_max_instances": env_cfg.cloud_run_max_instances,
        "middleware_service_name": env_cfg.middleware_service_name,
        "hitl_service_name": env_cfg.hitl_service_name,
        "middleware_cache_ttl_sec": settings.middleware_cache_ttl_sec,
        "require_kms_signature": env_cfg.require_kms_signature,
        "ingress_pattern": settings.ingress_pattern,
        "enable_tier1_alb_cloud_armor": settings.ingress_pattern == "1A",
        "enable_vpc_sc": settings.enable_vpc_sc,
        "enable_cmek": settings.enable_cmek,
        "enable_sandbox_zero_egress": settings.enable_sandbox_zero_egress,
        "enable_semantic_governance": settings.enable_semantic_governance,
        "enable_gke_sandbox_escape_hatch": settings.enable_gke_sandbox_escape_hatch,
        "enable_agent_autonomous_coder": settings.enable_agent_autonomous_coder,
        "enable_agent_codemender": settings.enable_agent_codemender,
        "enable_spanner_dual_path_write": settings.enable_spanner_dual_path_write,
        "iap_allowed_principals": [p.strip() for p in settings.iap_allowed_principals.split(",") if p.strip()],
        "scm_provider": settings.scm_provider,
        "scm_connection_name": settings.scm_connection_name,
        "labels": {
            "env": env_cfg.environment_name,
            "service": "ai-sdlc-toolkit",
            "owner": settings.owner_team,
            "cost_center": settings.cost_center,
        },
        "monthly_budget_usd": settings.monthly_budget_usd,
        "alert_notification_channel": settings.alert_notification_channel,
        "region_cfe_pct": settings.region_cfe_pct,
    }


def build_cloudbuild_substitutions(settings: ToolkitSettings, env_cfg: EnvironmentConfig) -> dict[str, str]:
    """Generate Cloud Build substitution map for `cloudbuild.toolkit.yaml`."""
    return {
        "_ENVIRONMENT": env_cfg.environment_name,
        "_GCP_PROJECT": env_cfg.gcp_project,
        "_GCP_REGION": settings.gcp_region,
        "_AI_REGION": settings.ai_region,
        "_MODEL_LOCATION": settings.model_location,
        "_TOOLKIT_PROFILE": settings.toolkit_profile,
        "_ARTIFACT_REGISTRY_REPO": settings.artifact_registry_repo,
        "_DEPLOYMENT_ID": env_cfg.deployment_id,
        "_SPANNER_INSTANCE": env_cfg.spanner_instance,
        "_SPANNER_DATABASE": env_cfg.spanner_database,
        "_SPANNER_SEED_DEMO": str(env_cfg.spanner_seed_demo).lower(),
        "_MIDDLEWARE_SERVICE": env_cfg.middleware_service_name,
        "_HITL_SERVICE": env_cfg.hitl_service_name,
        "_AGENT_RESOURCE_NAME": env_cfg.agent_resource_name,
        "_REQUIRE_KMS_SIGNATURE": str(env_cfg.require_kms_signature).lower(),
        "_REGISTRY_SKILLS_LOCATION": settings.registry_skills_location,
        "_ENABLE_AUTONOMOUS_CODER": str(settings.enable_agent_autonomous_coder).lower(),
        "_ENABLE_CODEMENDER": str(settings.enable_agent_codemender).lower(),
    }


def build_agents_manifest(settings: ToolkitSettings) -> dict[str, Any]:
    """Generate Gemini Enterprise Agent Platform manifest (`agents-cli-manifest.yaml`)."""
    return {
        "name": settings.nonprod.agent_resource_name,
        "agent_directory": "agents",
        "region": settings.ai_region,
        "deployment_target": "agent_runtime",
        "base_template": "adk",
        "env": {
            "GOOGLE_GENAI_USE_ENTERPRISE": "TRUE" if settings.google_genai_use_enterprise else "FALSE",
            "GCP_REGION": settings.gcp_region,
            "AI_REGION": settings.ai_region,
            "MODEL_LOCATION": settings.model_location,
            "MODEL_ORCHESTRATOR": settings.model_orchestrator,
            "THINKING_LEVEL_ORCHESTRATOR": settings.thinking_level_orchestrator,
            "MODEL_DEEP_REASONING": settings.model_deep_reasoning,
            "THINKING_LEVEL_DEEP": settings.thinking_level_deep,
            "MODEL_CODING_TOOL": settings.model_coding_tool,
            "THINKING_LEVEL_CODING": settings.thinking_level_coding,
            "MODEL_EVAL_JUDGE": settings.model_eval_judge,
            "THINKING_LEVEL_EVAL": settings.thinking_level_eval,
            "MODEL_REGIONAL_FALLBACK": settings.model_regional_fallback,
            "MODEL_EMBEDDING": settings.model_embedding,
            "AGENT_MAX_STEPS": str(settings.agent_max_steps),
            "AGENT_MAX_FIX_ROUNDS": str(settings.agent_max_fix_rounds),
            "AGENT_MAX_TOKENS_PER_SESSION": str(settings.agent_max_tokens_per_session),
            "SANDBOX_EXEC_TIMEOUT_SEC": str(settings.sandbox_exec_timeout_sec),
            "ENABLE_SEMANTIC_GOVERNANCE": str(settings.enable_semantic_governance).lower(),
            "ENABLE_AGENT_AUTONOMOUS_CODER": str(settings.enable_agent_autonomous_coder).lower(),
            "ENABLE_AGENT_CODEMENDER": str(settings.enable_agent_codemender).lower(),
            "ENABLE_SPANNER_DUAL_PATH_WRITE": str(settings.enable_spanner_dual_path_write).lower(),
        },
    }


def render_all(settings: ToolkitSettings, output_root: Path) -> dict[str, Path]:
    """Write all rendered downstream config artifacts deterministically."""
    written: dict[str, Path] = {}

    tf_env_dir = output_root / "terraform" / "env"
    ci_dir = output_root / "ci"
    agents_dir = output_root / "agents"
    spanner_dir = output_root / "spanner"
    scripts_dir = output_root / "scripts"
    for d in (tf_env_dir, ci_dir, agents_dir, spanner_dir, scripts_dir):
        d.mkdir(parents=True, exist_ok=True)

    for env_cfg in (settings.nonprod, settings.prod):
        tf_path = tf_env_dir / f"{env_cfg.environment_name}.tfvars.json"
        tf_path.write_text(json.dumps(build_tfvars(settings, env_cfg), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written[f"tfvars_{env_cfg.environment_name}"] = tf_path

        cb_path = ci_dir / f"substitutions.{env_cfg.environment_name}.json"
        cb_path.write_text(
            json.dumps(build_cloudbuild_substitutions(settings, env_cfg), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        written[f"cloudbuild_{env_cfg.environment_name}"] = cb_path

    manifest_path = agents_dir / "agents-cli-manifest.yaml"
    manifest_path.write_text(yaml.safe_dump(build_agents_manifest(settings), sort_keys=False), encoding="utf-8")
    written["agents_manifest"] = manifest_path

    seed_eff_path = spanner_dir / "seed_effective.yaml"
    seed_eff = {
        "include_waf_saif_baseline": True,
        "compliance_overlays": settings.compliance_overlays,
        "nonprod_seed_demo": settings.nonprod.spanner_seed_demo,
        "prod_seed_demo": False,
        "embedding_model": settings.model_embedding,
        "embedding_region": settings.ai_region,
    }
    seed_eff_path.write_text(yaml.safe_dump(seed_eff, sort_keys=False), encoding="utf-8")
    written["spanner_seed_effective"] = seed_eff_path

    ide_wiring_path = scripts_dir / "ide-wiring.json"
    ide_wiring = {
        "toolkit_profile": settings.toolkit_profile,
        "org_name": settings.toolkit_org_name,
        "ingress_pattern": settings.ingress_pattern,
        "unified_mcp_protocol_version": "2025-03-26",
        "environments": {
            "nonprod": {
                "project": settings.nonprod.gcp_project,
                "region": settings.gcp_region,
                "middleware_service": settings.nonprod.middleware_service_name,
                "require_kms_signature": settings.nonprod.require_kms_signature,
            },
            "prod": {
                "project": settings.prod.gcp_project,
                "region": settings.gcp_region,
                "middleware_service": settings.prod.middleware_service_name,
                "require_kms_signature": settings.prod.require_kms_signature,
            },
        },
        "supported_ides": ["antigravity", "claude", "copilot", "codex"],
    }
    ide_wiring_path.write_text(json.dumps(ide_wiring, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    written["ide_wiring"] = ide_wiring_path

    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate unified .env and render downstream configs.")
    parser.add_argument("--env", default=".env", help="Path to unified .env file (default: .env)")
    parser.add_argument("--root", default=".", help="Toolkit root directory (default: .)")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    env_path = Path(args.env)
    if not env_path.is_absolute():
        env_path = root / env_path
    if not env_path.exists():
        print(f"[ERROR] Env file not found: {env_path}", file=sys.stderr)
        return 1

    settings = ToolkitSettings.from_env_file(env_path)
    written = render_all(settings, root)
    print(f"[OK] Validated {env_path.name} (profile={settings.toolkit_profile}, region={settings.gcp_region})")
    for label, path in written.items():
        print(f"  -> {label}: {path.relative_to(root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
