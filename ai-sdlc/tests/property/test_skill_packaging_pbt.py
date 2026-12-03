"""Step 2 Property-Based Tests (Hypothesis): Skill ZIP Packaging & Path Safety."""

from __future__ import annotations

import io
import zipfile

from hypothesis import given
from hypothesis import strategies as st

from scripts.validate_skills_and_plugins import MAX_ARCHIVE_DEPTH, validate_zip_bytes


@given(
    segments=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=8),
        min_size=1,
        max_size=12,
    )
)
def test_archive_depth_invariant(segments: list[str]) -> None:
    rel_path = "/".join(segments) + ".md"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: pbt-skill\ndescription: valid test skill\n---\n")
        zf.writestr(rel_path, "content")
    errs = validate_zip_bytes(buf.getvalue())
    if len(segments) > MAX_ARCHIVE_DEPTH:
        assert any("max depth" in e for e in errs)
    else:
        assert errs == []


@given(
    prefix=st.sampled_from(["../", "/etc/", "a/../../", "sub\\win\\"]),
    fname=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=10),
)
def test_zip_slip_always_rejected(prefix: str, fname: str) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("SKILL.md", "---\nname: pbt-skill\ndescription: valid test skill\n---\n")
        zf.writestr(f"{prefix}{fname}.txt", "payload")
    errs = validate_zip_bytes(buf.getvalue())
    assert any("Zip-slip" in e for e in errs)
