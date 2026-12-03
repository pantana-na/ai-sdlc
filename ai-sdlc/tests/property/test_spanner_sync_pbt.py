"""Step 3 Property-Based Tests (Hypothesis): RRF Fusion & Idempotent Spanner Sync."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given
from hypothesis import strategies as st

from spanner.sync.spanner_sync import build_sync_payload, compute_rrf

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


@given(
    vec_ids=st.lists(
        st.text(alphabet="abcdefghij", min_size=2, max_size=4),
        min_size=0,
        max_size=10,
        unique=True,
    ),
    fts_ids=st.lists(
        st.text(alphabet="abcdefghij", min_size=2, max_size=4),
        min_size=0,
        max_size=10,
        unique=True,
    ),
)
def test_rrf_scores_are_non_negative_bounded_and_sorted(
    vec_ids: list[str], fts_ids: list[str]
) -> None:
    ranked = compute_rrf(vec_ids, fts_ids, k=60.0)
    assert {cid for cid, _ in ranked} == set(vec_ids) | set(fts_ids)
    scores = [s for _, s in ranked]
    assert all(0.0 < s <= (2.0 / 61.0) + 1e-12 for s in scores)
    assert scores == sorted(scores, reverse=True)


@given(seed_demo=st.booleans())
def test_sync_payload_is_strictly_idempotent(seed_demo: bool) -> None:
    p1 = build_sync_payload(TOOLKIT_ROOT / "config" / "customer_seed", "nonprod", seed_demo=seed_demo)
    p2 = build_sync_payload(TOOLKIT_ROOT / "config" / "customer_seed", "nonprod", seed_demo=seed_demo)
    assert p1.content_digest() == p2.content_digest()


@given(
    overlays=st.lists(
        st.sampled_from(["pdpa", "gdpr", "hipaa", "pci_dss", "sox", "iso27001"]),
        min_size=0,
        max_size=6,
    )
)
def test_effective_seed_overlay_union_is_order_and_duplicate_invariant(overlays: list[str]) -> None:
    import tempfile

    import yaml

    with tempfile.TemporaryDirectory() as td:
        eff_fwd = Path(td) / "eff_fwd.yaml"
        eff_rev = Path(td) / "eff_rev.yaml"
        eff_fwd.write_text(yaml.safe_dump({"compliance_overlays": overlays}), encoding="utf-8")
        eff_rev.write_text(
            yaml.safe_dump({"compliance_overlays": list(reversed(overlays)) + overlays}),
            encoding="utf-8",
        )
        p_fwd = build_sync_payload(
            TOOLKIT_ROOT / "config" / "customer_seed", "nonprod", effective_seed_path=eff_fwd
        )
        p_rev = build_sync_payload(
            TOOLKIT_ROOT / "config" / "customer_seed", "nonprod", effective_seed_path=eff_rev
        )
        assert p_fwd.content_digest() == p_rev.content_digest()
        loaded_overlays = {
            r["policy_source"].split(":", 1)[1]
            for r in p_fwd.requirements
            if r["policy_source"].startswith("OVERLAY:")
        }
        assert loaded_overlays == set(overlays)
