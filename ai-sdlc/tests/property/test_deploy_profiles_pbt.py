"""Step 6 Property-Based Tests (Hypothesis): Multi-Profile Terraform & Cloud Build Safety Invariants."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from scripts.config_schema import ToolkitSettings, parse_env_file_safe
from scripts.render_env_config import build_cloudbuild_substitutions, build_tfvars

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
BASE_ENV = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")


@given(
    profile=st.sampled_from(["lite", "standard", "sovereign"]),
    region=st.sampled_from(["asia-southeast1", "asia-southeast3", "us-central1", "europe-west1"]),
    ingress=st.sampled_from(["1A", "1B", "2"]),
    pu=st.sampled_from([100, 300, 1000, 2000]),
)
def test_rendered_tfvars_and_cloudbuild_always_uphold_waf_saif_invariants(
    profile: str,
    region: str,
    ingress: str,
    pu: int,
) -> None:
    env = dict(BASE_ENV)
    env["TOOLKIT_PROFILE"] = profile
    env["GCP_REGION"] = region
    env["AI_REGION"] = region
    env["INGRESS_PATTERN"] = ingress
    env["PROD_SPANNER_PU"] = str(pu)

    settings = ToolkitSettings.from_env_dict(env)
    tf_prod = build_tfvars(settings, settings.prod)
    cb_prod = build_cloudbuild_substitutions(settings, settings.prod)

    # Zero allUsers / allAuthenticatedUsers in any rendered principal list
    assert all(
        p.lower() not in {"allusers", "allauthenticatedusers"}
        for p in tf_prod["iap_allowed_principals"]
    )
    # Prod demo seed is ALWAYS false
    assert cb_prod["_SPANNER_SEED_DEMO"] == "false"
    # Mandatory FinOps labels always present
    assert set(tf_prod["labels"].keys()) == {"env", "service", "owner", "cost_center"}
    # Sovereign profile always activates ALB/WAF + VPC-SC + CMEK
    if profile == "sovereign":
        assert tf_prod["enable_tier1_alb_cloud_armor"] is True
        assert tf_prod["enable_vpc_sc"] is True
        assert tf_prod["enable_cmek"] is True
