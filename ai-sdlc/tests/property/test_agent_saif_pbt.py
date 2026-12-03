"""Step 4 Property-Based Tests (Hypothesis): DLP Zero-Leakage, Sandbox Confinement & Safety Guard."""

from __future__ import annotations

import tempfile
from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from agents.callbacks.saif_guardrails import after_model_callback, dlp_tokenize
from sandboxes.shared.runner import filter_sandbox_env, resolve_confined_cwd


@given(
    ssn_a=st.integers(min_value=100, max_value=999),
    ssn_b=st.integers(min_value=10, max_value=99),
    ssn_c=st.integers(min_value=1000, max_value=9999),
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", min_size=0, max_size=20),
)
def test_dlp_leaves_zero_raw_ssn_patterns(ssn_a: int, ssn_b: int, ssn_c: int, prefix: str) -> None:
    raw_ssn = f"{ssn_a}-{ssn_b}-{ssn_c}"
    tokenized, count = dlp_tokenize(f"{prefix} {raw_ssn}")
    assert count >= 1
    assert raw_ssn not in tokenized


@given(
    host=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=3, max_size=12),
    path=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=10),
)
def test_outbound_markdown_images_always_stripped(host: str, path: str) -> None:
    md = f"Output ![exfil](https://{host}.example.invalid/{path})"
    verdict = after_model_callback(md)
    assert f"{host}.example.invalid" not in verdict.sanitized_text


@given(
    escape_depth=st.integers(min_value=1, max_value=6),
    leaf=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=8),
)
def test_sandbox_cwd_never_escapes_root(escape_depth: int, leaf: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        evil = ("../" * escape_depth) + leaf
        try:
            resolve_confined_cwd(evil, root=root)
        except ValueError:
            return
        raise AssertionError(f"Path escape was not rejected: {evil}")


@given(secret_key=st.sampled_from(["GOOGLE_APPLICATION_CREDENTIALS", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "IAP_JWT"]))
def test_sandbox_env_never_leaks_credentials(secret_key: str) -> None:
    filtered = filter_sandbox_env({"PATH": "/usr/bin", secret_key: "super-secret-value"})
    assert secret_key not in filtered
