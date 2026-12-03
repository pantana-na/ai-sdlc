"""Step 1 Property-Based Tests (Hypothesis): Unified `.env` Isolation & Invariants."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from scripts.config_schema import ToolkitSettings, parse_env_file_safe
from scripts.render_env_config import build_tfvars

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
BASE_ENV = parse_env_file_safe(TOOLKIT_ROOT / ".env.example")

VALID_PU = st.sampled_from([100, 200, 300, 500, 900, 1000, 2000, 4000])
INVALID_PU = st.integers(min_value=1, max_value=3500).filter(
    lambda x: not ((100 <= x < 1000 and x % 100 == 0) or (x >= 1000 and x % 1000 == 0))
)


@given(
    nonprod_pu=VALID_PU,
    prod_pu=VALID_PU,
    nonprod_min=st.integers(min_value=0, max_value=5),
    nonprod_extra=st.integers(min_value=1, max_value=10),
    prod_min=st.integers(min_value=1, max_value=5),
    prod_extra=st.integers(min_value=1, max_value=10),
    profile=st.sampled_from(["lite", "standard", "sovereign"]),
)
def test_nonprod_and_prod_namespace_isolation_invariant(
    nonprod_pu: int,
    prod_pu: int,
    nonprod_min: int,
    nonprod_extra: int,
    prod_min: int,
    prod_extra: int,
    profile: str,
) -> None:
    env = dict(BASE_ENV)
    env["TOOLKIT_PROFILE"] = profile
    env["NONPROD_SPANNER_PU"] = str(nonprod_pu)
    env["PROD_SPANNER_PU"] = str(prod_pu)
    env["NONPROD_MIN_INSTANCES"] = str(nonprod_min)
    env["NONPROD_MAX_INSTANCES"] = str(nonprod_min + nonprod_extra)
    env["PROD_MIN_INSTANCES"] = str(prod_min)
    env["PROD_MAX_INSTANCES"] = str(prod_min + prod_extra)

    settings = ToolkitSettings.from_env_dict(env)
    tf_nonprod = build_tfvars(settings, settings.nonprod)
    tf_prod = build_tfvars(settings, settings.prod)

    # Strict environment isolation
    assert tf_nonprod["environment"] == "nonprod"
    assert tf_prod["environment"] == "prod"
    assert tf_nonprod["spanner_processing_units"] == nonprod_pu
    assert tf_prod["spanner_processing_units"] == prod_pu
    assert tf_nonprod["cloud_run_max_instances"] >= tf_nonprod["cloud_run_min_instances"]
    assert tf_prod["cloud_run_max_instances"] >= tf_prod["cloud_run_min_instances"]

    # Sovereign security invariant always holds
    if profile == "sovereign":
        assert tf_prod["ingress_pattern"] == "1A"
        assert tf_prod["enable_tier1_alb_cloud_armor"] is True
        assert tf_prod["enable_vpc_sc"] is True
        assert tf_prod["enable_cmek"] is True


@given(bad_pu=INVALID_PU)
def test_invalid_spanner_pu_always_rejected(bad_pu: int) -> None:
    env = dict(BASE_ENV)
    env["NONPROD_SPANNER_PU"] = str(bad_pu)
    try:
        ToolkitSettings.from_env_dict(env)
    except ValueError:
        return
    raise AssertionError(f"Expected ValueError for invalid Spanner PU: {bad_pu}")
