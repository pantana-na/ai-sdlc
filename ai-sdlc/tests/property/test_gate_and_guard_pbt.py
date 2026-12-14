"""Generative Property-Based Tests (Hypothesis) for Gate Hash Invariance & Shell Policy Guard."""

from __future__ import annotations

import importlib.util
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from distribution.hooks.policy_guard import evaluate_pre_tool_use

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


def _load_gate_module():
    path = TOOLKIT_ROOT / "_agents" / "skills" / "ai_sdlc" / "scripts" / "validate_sdlc_gate.py"
    spec = importlib.util.spec_from_file_location("validate_sdlc_gate_pbt", str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_GATE_MOD = _load_gate_module()


@settings(max_examples=40)
@given(
    ts1=st.text(alphabet="0123456789TZ:-.", min_size=4, max_size=24),
    ts2=st.text(alphabet="0123456789TZ:-.", min_size=4, max_size=24),
    dur1=st.floats(min_value=0.0, max_value=999.0, allow_nan=False, allow_infinity=False),
    dur2=st.floats(min_value=0.0, max_value=999.0, allow_nan=False, allow_infinity=False),
    host1=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=3, max_size=16),
    host2=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=3, max_size=16),
)
def test_pbt_junit_xml_digest_invariant_to_volatile_metadata(
    ts1: str,
    ts2: str,
    dur1: float,
    dur2: float,
    host1: str,
    host2: str,
) -> None:
    """Invariant: JUnit XML canonical digest is identical across arbitrary timestamps, durations & hostnames."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        art = root / "artifacts"
        art.mkdir()
        p = art / "pytest.xml"
        p.write_text(
            f'<testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0" '
            f'timestamp="{ts1}" time="{dur1:.4f}" hostname="{host1}">'
            f'<testcase classname="mod.a" name="test_one" time="{dur1:.4f}"/>'
            f'<testcase classname="mod.b" name="test_two" time="{dur2:.4f}"/>'
            f"</testsuite></testsuites>",
            encoding="utf-8",
        )
        d1 = _GATE_MOD._canonical_artifact_digest(root, p)

        p.write_text(
            f'<testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0" '
            f'timestamp="{ts2}" time="{dur2:.4f}" hostname="{host2}">'
            f'<testcase classname="mod.a" name="test_one" time="{dur2:.4f}"/>'
            f'<testcase classname="mod.b" name="test_two" time="{dur1:.4f}"/>'
            f"</testsuite></testsuites>",
            encoding="utf-8",
        )
        d2 = _GATE_MOD._canonical_artifact_digest(root, p)
        assert d1 == d2


@settings(max_examples=40)
@given(
    branch=st.sampled_from(["main", "master", "prod", "production"]),
    remote=st.sampled_from(["origin", "upstream"]),
    flag=st.sampled_from(["--force", "-f", "--force-with-lease", "--mirror"]),
)
def test_pbt_policy_guard_always_blocks_force_push_to_protected_branches(
    branch: str,
    remote: str,
    flag: str,
) -> None:
    """Invariant: policy_guard blocks every force/refspec push combination to protected branches."""
    cmd_flag = f"git push {flag} {remote} {branch}"
    cmd_refspec = f"git push {remote} +{branch}"
    assert evaluate_pre_tool_use({"tool_name": "run_command", "tool_input": {"command": cmd_flag}})["decision"] == "deny"
    assert evaluate_pre_tool_use({"tool_name": "run_command", "tool_input": {"command": cmd_refspec}})["decision"] == "deny"
