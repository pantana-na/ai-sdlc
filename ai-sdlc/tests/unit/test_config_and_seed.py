"""Step 1 Deterministic Unit Tests: Unified `.env` Compiler & Customer Seed Validator."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from scripts.config_schema import ToolkitSettings, parse_env_file_safe
from scripts.render_env_config import render_all
from scripts.validate_seed import validate_seed_directory

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


def test_env_example_parses_and_renders_cleanly(tmp_path: Path) -> None:
    settings = ToolkitSettings.from_env_file(TOOLKIT_ROOT / ".env.example")
    assert settings.gcp_region == "asia-southeast1"
    assert settings.ai_region == "asia-southeast1"
    assert settings.model_orchestrator == "gemini-4-hydrogen"
    assert settings.model_deep_reasoning == "gemini-4-neon"
    assert settings.ingress_pattern == "1B"
    assert settings.nonprod.spanner_pu == 100
    assert settings.prod.spanner_pu == 1000

    written = render_all(settings, tmp_path)
    assert len(written) == 7
    nonprod_tf = json.loads(written["tfvars_nonprod"].read_text(encoding="utf-8"))
    prod_tf = json.loads(written["tfvars_prod"].read_text(encoding="utf-8"))
    assert nonprod_tf["spanner_processing_units"] == 100
    assert prod_tf["spanner_processing_units"] == 1000
    assert nonprod_tf["cloud_run_min_instances"] == 0
    assert prod_tf["cloud_run_min_instances"] == 1
    assert prod_tf["enable_tier1_alb_cloud_armor"] is False
    assert nonprod_tf["secret_name_hitl_hmac"] == "ai-sdlc-hitl-signing-key"
    assert nonprod_tf["alert_notification_channel"] == ""


def test_sovereign_profile_auto_enforces_pattern_1a_vpc_sc_cmek() -> None:
    env = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")
    env["TOOLKIT_PROFILE"] = "sovereign"
    env["INGRESS_PATTERN"] = "1B"
    env["ENABLE_VPC_SC"] = "false"
    env["ENABLE_CMEK"] = "false"
    settings = ToolkitSettings.from_env_dict(env)
    assert settings.ingress_pattern == "1A"
    assert settings.enable_vpc_sc is True
    assert settings.enable_cmek is True


def test_regional_model_location_auto_switches_to_gemini_4_argon() -> None:
    env = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")
    env["MODEL_LOCATION"] = "asia-southeast1"
    settings = ToolkitSettings.from_env_dict(env)
    assert settings.model_orchestrator == "gemini-4-argon"
    assert settings.model_deep_reasoning == "gemini-4-argon"
    assert settings.model_coding_tool == "gemini-4-argon"
    assert settings.model_eval_judge == "gemini-4-argon"


def test_prod_seed_demo_is_hard_blocked() -> None:
    env = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")
    env["PROD_SPANNER_SEED_DEMO"] = "true"
    with pytest.raises(ValueError, match="PROD_SPANNER_SEED_DEMO=true"):
        ToolkitSettings.from_env_dict(env)


def test_allusers_principal_is_strictly_rejected() -> None:
    env = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")
    env["IAP_ALLOWED_PRINCIPALS"] = "allUsers"
    with pytest.raises(ValueError, match="Rule 10"):
        ToolkitSettings.from_env_dict(env)


def test_invalid_spanner_pu_increment_rejected() -> None:
    env = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")
    env["PROD_SPANNER_PU"] = "1500"
    with pytest.raises(ValueError, match="spanner_pu"):
        ToolkitSettings.from_env_dict(env)


def test_shell_substitution_in_env_rejected(tmp_path: Path) -> None:
    bad_env = tmp_path / ".env"
    bad_env.write_text("OWNER_TEAM=$(rm -rf /)\n", encoding="utf-8")
    with pytest.raises(ValueError, match="shell command substitution"):
        parse_env_file_safe(bad_env)


def test_default_customer_seed_validates_cleanly() -> None:
    res = validate_seed_directory(TOOLKIT_ROOT / "config" / "customer_seed", environment="prod")
    assert res["valid"] is True
    assert res["overlay_req_count"] >= 12


def test_seed_validator_blocks_secrets_and_broken_fk(tmp_path: Path) -> None:
    (tmp_path / "overlays").mkdir()
    (tmp_path / "org_catalog").mkdir()
    (tmp_path / "seed_manifest.yaml").write_text(
        yaml.safe_dump({"schema_version": "1.0", "compliance_overlays": [], "seed_demo": False}),
        encoding="utf-8",
    )
    (tmp_path / "org_catalog" / "owners.yaml").write_text(
        yaml.safe_dump({"owners": [{"owner_id": "team-a"}]}), encoding="utf-8"
    )
    (tmp_path / "org_catalog" / "services.yaml").write_text(
        yaml.safe_dump({"services": [{"service_id": "svc-1", "owner_id": "team-missing"}]}),
        encoding="utf-8",
    )
    (tmp_path / "leaked.md").write_text("key=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")

    res = validate_seed_directory(tmp_path, environment="nonprod")
    assert res["valid"] is False
    assert any("unknown owner_id" in e for e in res["errors"])
    assert any("AWS Access Key" in e for e in res["errors"])
