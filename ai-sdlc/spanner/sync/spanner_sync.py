#!/usr/bin/env python3
"""
Idempotent Cloud Spanner SDLC Knowledge Graph Sync Engine (`spanner_sync.py`).

Collects baseline WAF + SAIF + Core Governance rules, customer_seed overlays,
custom policies, org_catalog entities, project `specs/`, and CodeMender findings
into deterministic, content-hashed records for idempotent Spanner upserts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

BASELINE_REQUIREMENTS: list[dict[str, str]] = [
    {"req_id": "WAF-01", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "HIGH", "title": "Operational Excellence (IaC, SLOs, OTel, Canary)", "description": "Enforce Terraform Infrastructure Manager IaC, Cloud Build canary rollouts, dual /health + /healthz probes, OTel Cloud Trace, and SLO burn-rate alerts."},
    {"req_id": "WAF-02", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Security, Privacy & Compliance (Zero Trust)", "description": "Prohibit allUsers/allAuthenticatedUsers; enforce Pattern 1B Direct IAP or Pattern 1A ALB+Cloud Armor+IAP, SLSA L3, CodeMender SAST, and Tier-2 VPC-SC/CMEK."},
    {"req_id": "WAF-03", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "HIGH", "title": "Reliability & Graceful Degradation", "description": "Define <100% SLOs, RTO/RPO, multi-zone HA, circuit breakers, exponential backoff + jitter, and transparent degraded-mode status (zero synthetic mockups)."},
    {"req_id": "WAF-04", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "MEDIUM", "title": "Cost Optimization & FinOps Unit Economics", "description": "Apply mandatory cost labels, live GCP Billing API cost estimation, nonprod scale-to-zero, Context Caching, Spanner Locality Groups, and CUD modeling."},
    {"req_id": "WAF-05", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "MEDIUM", "title": "Performance Optimization & Single-Region Co-Location", "description": "Co-locate data, compute, and AI planes in one region, enforce TTL + single-flight caching, SSE streaming, and Startup CPU Boost."},
    {"req_id": "WAF-06", "framework": "GCP-WAF", "policy_source": "BASELINE", "severity": "MEDIUM", "title": "Sustainability & GreenOps", "description": "Document region CFE %, tier model routing, enforce 90-day dark-data TTLs, and export Carbon Footprint to BigQuery."},
    {"req_id": "SAIF-PIJ", "framework": "SAIF-2.0", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Direct & Indirect Prompt Injection Defense", "description": "Enforce 4-point Model Armor callbacks across before_agent, before_model, after_tool (Indirect PIJ), and after_model plus memory poisoning sanitization."},
    {"req_id": "SAIF-EDH", "framework": "SAIF-2.0", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Excessive Data Handling & DLP Tokenization", "description": "Bind Cloud DLP sdpSettings to Model Armor for bidirectional PII/secret tokenization before prompts reach LLMs, caches, sessions, or logs."},
    {"req_id": "SAIF-RAC", "framework": "SAIF-2.0", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Rogue Actions, Anti-Confused-Deputy & Externalized HITL", "description": "Enforce risk-partitioned agents, User Auth + OIDC @caller_email binding, air-gapped gVisor sandboxes, externalized RequestInput HITL, and PR-only merges."},
    {"req_id": "SAIF-DMS", "framework": "SAIF-2.0", "policy_source": "BASELINE", "severity": "HIGH", "title": "Denial of ML Service & Execution Budgets", "description": "Enforce hard AGENT_MAX_STEPS, AGENT_MAX_FIX_ROUNDS, token ceilings, sandbox process-group timeouts, and Provisioned Throughput + PayGo spillover."},
    {"req_id": "SAIF-MST", "framework": "SAIF-2.0", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Supply Chain, CodeMender SAST & KMS Skill Signing", "description": "Enforce CodeMender SAST, Artifact Analysis, SLSA L3, Binary Authorization, SHA-256 pinned images, and Cloud KMS EC_SIGN_P256_SHA256 verified skills."},
    {"req_id": "GOV-R13", "framework": "AI-SDLC", "policy_source": "BASELINE", "severity": "CRITICAL", "title": "Rule 13: Mandatory 4-Step RCA & Zero Fake Fallbacks", "description": "On any failing unit test, PBT, or live eval, stop and run 4-Step RCA with stakeholder ask_question; zero mockup fallbacks or regex intent routing."},
]


@dataclass(frozen=True)
class SyncPayload:
    environment: str
    requirements: list[dict[str, Any]]
    owners: list[dict[str, Any]]
    services: list[dict[str, Any]]
    apis: list[dict[str, Any]]
    specs: list[dict[str, Any]]
    chunks: list[dict[str, Any]]

    def content_digest(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def chunk_markdown(source_path: str, doc_kind: str, text: str) -> list[dict[str, Any]]:
    """Deterministically chunk Markdown documents by H2/H3 sections."""
    chunks: list[dict[str, Any]] = []
    heading = "Document Overview"
    buffer: list[str] = []

    def flush(idx: int) -> None:
        body = "\n".join(buffer).strip()
        if not body:
            return
        cid = f"chk-{sha256_text(f'{source_path}:{idx}:{heading}')[:16]}"
        chunks.append(
            {
                "chunk_id": cid,
                "source_path": source_path,
                "doc_kind": doc_kind,
                "section_heading": heading,
                "chunk_text": body,
                "content_sha256": sha256_text(body),
            }
        )

    idx = 0
    for line in text.splitlines():
        if re.match(r"^#{1,3}\s+", line):
            flush(idx)
            idx += 1
            heading = re.sub(r"^#{1,3}\s+", "", line).strip()
            buffer = []
        else:
            buffer.append(line)
    flush(idx)
    return chunks


def compute_rrf(
    vec_ids: list[str],
    fts_ids: list[str],
    k: float = 60.0,
) -> list[tuple[str, float]]:
    """Deterministic Reciprocal Rank Fusion (k=60) matching Spanner SQL Query B."""
    scores: dict[str, float] = {}
    for rank, cid in enumerate(vec_ids, start=1):
        scores[cid] = scores.get(cid, 0.0) + (1.0 / (k + rank))
    for rank, cid in enumerate(fts_ids, start=1):
        scores[cid] = scores.get(cid, 0.0) + (1.0 / (k + rank))
    return sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))


def build_sync_payload(
    seed_dir: Path,
    environment: str = "nonprod",
    specs_dir: Path | None = None,
    seed_demo: bool = False,
) -> SyncPayload:
    """Build deterministic, idempotent Spanner upsert payload from Git sources."""
    if environment == "prod" and seed_demo:
        raise ValueError("--seed-demo is strictly prohibited in prod environment")

    manifest = yaml.safe_load((seed_dir / "seed_manifest.yaml").read_text(encoding="utf-8")) or {}
    reqs_by_id: dict[str, dict[str, Any]] = {}

    if manifest.get("include_waf_saif_baseline", True):
        for r in BASELINE_REQUIREMENTS:
            rec = dict(r)
            rec["content_sha256"] = sha256_text(f"{rec['req_id']}:{rec['title']}:{rec['description']}")
            reqs_by_id[rec["req_id"]] = rec

    for ov in manifest.get("compliance_overlays") or []:
        ov_path = seed_dir / "overlays" / f"{str(ov).strip().lower()}.yaml"
        if ov_path.exists():
            ov_doc = yaml.safe_load(ov_path.read_text(encoding="utf-8")) or {}
            for r in ov_doc.get("requirements") or []:
                rec = {
                    "req_id": r["req_id"],
                    "framework": r["framework"],
                    "policy_source": f"OVERLAY:{ov}",
                    "title": r["title"],
                    "severity": r["severity"],
                    "description": r["description"],
                    "content_sha256": sha256_text(f"{r['req_id']}:{r['title']}:{r['description']}"),
                }
                reqs_by_id[rec["req_id"]] = rec

    chunks: list[dict[str, Any]] = []
    custom_dir = seed_dir / str(manifest.get("custom_policies_dir", "custom_policies"))
    if custom_dir.exists():
        for md_file in sorted(custom_dir.glob("*.md")):
            if md_file.name.lower() == "readme.md":
                continue
            chunks.extend(
                chunk_markdown(
                    f"custom_policies/{md_file.name}",
                    "CUSTOM_POLICY",
                    md_file.read_text(encoding="utf-8"),
                )
            )

    org_dir = seed_dir / str(manifest.get("org_catalog_dir", "org_catalog"))
    owners: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    apis: list[dict[str, Any]] = []
    if org_dir.exists():
        for fname, key, target in (
            ("owners.yaml", "owners", owners),
            ("services.yaml", "services", services),
            ("apis.yaml", "apis", apis),
        ):
            fp = org_dir / fname
            if fp.exists():
                doc = yaml.safe_load(fp.read_text(encoding="utf-8")) or {}
                target.extend(doc.get(key) or [])

    if seed_demo:
        owners.append(
            {
                "owner_id": "team-demo-platform",
                "team_name": "Demo Platform Team",
                "org_unit": "Sandbox",
                "slack_channel": "#demo-platform",
                "email": "demo-platform@example.invalid",
                "oncall_pager": "pd-demo@example.invalid",
                "clearance_tier": "STANDARD",
                "escalation_lead": "Demo Lead",
            }
        )
        services.append(
            {
                "service_id": "svc-demo-gateway",
                "service_name": "Demo API Gateway",
                "tier": "TIER_1",
                "criticality": "HIGH",
                "owner_id": "team-demo-platform",
                "sla_target_pct": 99.9,
                "domain": "demo",
                "lifecycle_status": "ACTIVE",
                "description": "Synthetic non-prod verification service.",
            }
        )

    specs_list: list[dict[str, Any]] = []
    if specs_dir and specs_dir.exists():
        for spec_md in sorted(specs_dir.rglob("SPEC-*.md")):
            text = spec_md.read_text(encoding="utf-8")
            rel = spec_md.relative_to(specs_dir).as_posix()
            specs_list.append(
                {
                    "spec_id": spec_md.stem,
                    "spec_kind": "FEATURE",
                    "workload_type": "Hybrid",
                    "title": spec_md.stem,
                    "lifecycle_status": "ACTIVE",
                    "source_path": f"specs/{rel}",
                    "content_sha256": sha256_text(text),
                }
            )
            chunks.extend(chunk_markdown(f"specs/{rel}", "SDD_SPEC", text))

    return SyncPayload(
        environment=environment,
        requirements=sorted(reqs_by_id.values(), key=lambda x: x["req_id"]),
        owners=sorted(owners, key=lambda x: x["owner_id"]),
        services=sorted(services, key=lambda x: x["service_id"]),
        apis=sorted(apis, key=lambda x: x["api_id"]),
        specs=sorted(specs_list, key=lambda x: x["spec_id"]),
        chunks=sorted(chunks, key=lambda x: x["chunk_id"]),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & validate idempotent Spanner sync payload.")
    parser.add_argument("--seed-dir", default="config/customer_seed")
    parser.add_argument("--specs-dir", default="specs")
    parser.add_argument("--env", default="nonprod", choices=["nonprod", "prod"])
    parser.add_argument("--seed-demo", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    payload = build_sync_payload(
        seed_dir=Path(args.seed_dir).resolve(),
        environment=args.env,
        specs_dir=Path(args.specs_dir).resolve() if Path(args.specs_dir).exists() else None,
        seed_demo=args.seed_demo,
    )
    print(
        f"[OK] Spanner sync payload ready (env={payload.environment}, "
        f"reqs={len(payload.requirements)}, services={len(payload.services)}, "
        f"specs={len(payload.specs)}, chunks={len(payload.chunks)}, "
        f"digest={payload.content_digest()[:12]})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
