#!/usr/bin/env python3
"""
Idempotent Cloud Spanner SDLC Knowledge Graph Sync Engine (`spanner_sync.py`).

Collects baseline WAF + SAIF + Core Governance rules, customer_seed overlays,
custom policies, org_catalog entities, and multi-repo `specs/` (`discovery/`,
`baseline/`, `features/`, `plan/`) with structured YAML frontmatter into
deterministic, content-hashed records for idempotent Spanner upserts:
  - Multi-repo isolation via `<repo>::<spec_id>` & `<repo>::specs/<rel>`
  - Full `SdlcGraph` edge population (`SpecDefinesService`, `ChunkEntityMentions`)
  - Content-hash-cached 768-dim `gemini-embedding-001` embeddings (skips unchanged chunks)
  - Atomic per-`source_path` orphan chunk & mention pruning
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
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

VALID_SPEC_KINDS = frozenset({"DISCOVERY", "BASELINE", "FEATURE", "PROGRESS"})
VALID_WORKLOAD_TYPES = frozenset({"Regular App", "AI Agent", "Hybrid"})
VALID_LIFECYCLE_STATUSES = frozenset({"DRAFT", "PROPOSED", "ACTIVE", "IMPLEMENTED", "SUPERSEDED"})

_FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
_INLINE_REQ_RE = re.compile(
    r"\b(WAF-\d{2}|SAIF-[A-Z0-9_-]{2,24}|OVERLAY-[A-Z0-9_-]{2,48}|GOV-[A-Z0-9_-]{2,24}|ORG-[A-Z0-9_-]{2,32}|ADR-[A-Z0-9_-]{2,32})\b"
)
_INLINE_SPEC_RE = re.compile(r"\b(SPEC-[A-Z0-9_-]{4,64})\b")


@dataclass(frozen=True)
class SyncPayload:
    environment: str
    requirements: list[dict[str, Any]]
    owners: list[dict[str, Any]]
    services: list[dict[str, Any]]
    apis: list[dict[str, Any]]
    specs: list[dict[str, Any]]
    chunks: list[dict[str, Any]]
    spec_defines_service: list[dict[str, Any]] = field(default_factory=list)
    chunk_entity_mentions: list[dict[str, Any]] = field(default_factory=list)

    def content_digest(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Extract leading YAML frontmatter dict and return `(frontmatter, body_markdown)`."""
    match = _FRONTMATTER_RE.match(text)
    if not match:
        return {}, text
    raw_yaml = match.group(1)
    body = text[match.end() :]
    try:
        loaded = yaml.safe_load(raw_yaml)
    except yaml.YAMLError:
        return {}, text
    if not isinstance(loaded, dict):
        return {}, body
    return dict(loaded), body


def _normalize_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",")]
    elif isinstance(value, (list, tuple, set)):
        items = [str(part).strip() for part in value]
    else:
        return []
    return sorted({item for item in items if item and item.lower() not in {"none", "n/a", "null"}})


def classify_spec_path(path_str: str) -> tuple[str, str] | None:
    """Classify a `specs/` markdown path into `(spec_kind, doc_kind)`, or `None` if skipped."""
    norm = path_str.replace("\\", "/").lstrip("./")
    if norm.startswith("specs/"):
        rel = norm[len("specs/") :]
    else:
        rel = norm

    parts = [p for p in rel.split("/") if p]
    if not parts:
        return None
    filename = parts[-1]
    if not filename.lower().endswith(".md") or filename.lower() == "readme.md":
        return None
    if "templates" in {p.lower() for p in parts[:-1]}:
        return None

    top_dir = parts[0].lower() if len(parts) > 1 else ""
    if top_dir == "discovery":
        return ("DISCOVERY", "DISCOVERY")
    if top_dir == "baseline":
        return ("BASELINE", "BASELINE")
    if top_dir == "features":
        return ("FEATURE", "FEATURE")
    if top_dir == "plan":
        return ("PROGRESS", "PROGRESS")

    # Backward compatibility for legacy root-level SPEC-*.md files
    if filename.upper().startswith("SPEC-"):
        return ("FEATURE", "FEATURE")
    if filename.upper().startswith("DISCOVERY-"):
        return ("DISCOVERY", "DISCOVERY")
    if filename.upper().startswith("PROGRESS_REPORT_"):
        return ("PROGRESS", "PROGRESS")
    return None


def _bounded_key(raw: str, max_len: int = 128) -> str:
    if len(raw) <= max_len:
        return raw
    suffix = sha256_text(raw)[:12]
    return f"{raw[: max_len - 13]}-{suffix}"


def namespace_spec_id(raw_spec_id: str, repo: str = "") -> str:
    """Namespace spec_id as `<repo>::<spec_id>` when `repo` is provided (multi-repo safe)."""
    clean_id = raw_spec_id.strip()
    clean_repo = repo.strip().strip("/")
    if not clean_repo or clean_id.startswith(f"{clean_repo}::"):
        return _bounded_key(clean_id, 128)
    return _bounded_key(f"{clean_repo}::{clean_id}", 128)


def namespace_source_path(rel_specs_path: str, repo: str = "") -> str:
    """Namespace source_path as `<repo>::specs/<rel>` when `repo` is provided."""
    norm = rel_specs_path.replace("\\", "/").lstrip("./")
    if not norm.startswith("specs/"):
        norm = f"specs/{norm}"
    clean_repo = repo.strip().strip("/")
    if not clean_repo:
        return norm[:512]
    return f"{clean_repo}::{norm}"[:512]


def _extract_first_h1(body: str, fallback: str) -> str:
    for line in body.splitlines():
        m = re.match(r"^#\s+(.+?)\s*$", line)
        if m:
            return m.group(1).strip()[:512]
    return fallback[:512]


def chunk_markdown(source_path: str, doc_kind: str, text: str) -> list[dict[str, Any]]:
    """Deterministically chunk Markdown documents by H1/H2/H3 sections."""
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
                "section_heading": heading[:512],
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


def extract_chunk_entity_mentions(
    chunk: dict[str, Any],
    namespaced_spec_id: str,
    frontmatter_services: list[str],
    frontmatter_apis: list[str],
    frontmatter_requirements: list[str],
) -> list[dict[str, Any]]:
    """Extract deterministic `ChunkEntityMentions` rows (`REQ`, `API`, `SERVICE`, `SPEC`)."""
    cid = chunk["chunk_id"]
    best: dict[tuple[str, str], float] = {}

    def record(entity_type: str, entity_id: str, confidence: float) -> None:
        clean = entity_id.strip()[:128]
        if not clean:
            return
        key = (entity_type, clean)
        if confidence > best.get(key, 0.0):
            best[key] = confidence

    # Always link chunk to its owning Spec node
    record("SPEC", namespaced_spec_id, 1.0)

    # Frontmatter-declared entities apply with confidence 1.0 across the spec's chunks
    for svc in frontmatter_services:
        record("SERVICE", svc, 1.0)
    for api in frontmatter_apis:
        record("API", api, 1.0)
    for req in frontmatter_requirements:
        record("REQ", req, 1.0)

    # Inline citations inside heading + body text
    haystack = f"{chunk.get('section_heading', '')}\n{chunk.get('chunk_text', '')}"
    for m in _INLINE_REQ_RE.finditer(haystack):
        record("REQ", m.group(1), 0.95)
    for m in _INLINE_SPEC_RE.finditer(haystack):
        cited = m.group(1)
        if cited != namespaced_spec_id:
            record("SPEC", cited, 0.90)

    return [
        {
            "chunk_id": cid,
            "entity_type": etype,
            "entity_id": eid,
            "confidence": conf,
        }
        for (etype, eid), conf in sorted(best.items())
    ]


def build_spec_documents_payload(
    files: list[dict[str, str]],
    default_repo: str = "",
    default_lifecycle_status: str = "ACTIVE",
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Parse structured Markdown files from `specs/{discovery,baseline,features,plan}/`.

    Returns `(specs, chunks, spec_defines_service, chunk_entity_mentions)`.
    """
    specs_by_id: dict[str, dict[str, Any]] = {}
    chunks_by_id: dict[str, dict[str, Any]] = {}
    spec_svc_edges: set[tuple[str, str]] = set()
    mentions_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}

    for item in sorted(files, key=lambda f: f.get("path", "")):
        raw_path = str(item.get("path", "")).strip()
        content = str(item.get("content", ""))
        classified = classify_spec_path(raw_path)
        if classified is None:
            continue
        inferred_kind, inferred_doc_kind = classified
        fm, body = parse_frontmatter(content)

        repo = str(fm.get("repo") or default_repo or "").strip()
        stem = Path(raw_path).stem
        raw_spec_id = str(fm.get("spec_id") or stem).strip()
        spec_id = namespace_spec_id(raw_spec_id, repo=repo)
        source_path = namespace_source_path(raw_path, repo=repo)

        raw_kind = str(fm.get("spec_kind") or inferred_kind).strip().upper()
        spec_kind = raw_kind if raw_kind in VALID_SPEC_KINDS else inferred_kind
        doc_kind = spec_kind if spec_kind in VALID_SPEC_KINDS else inferred_doc_kind

        raw_wt = str(fm.get("workload_type") or "Hybrid").strip()
        workload_type = raw_wt if raw_wt in VALID_WORKLOAD_TYPES else "Hybrid"

        raw_lc = str(fm.get("lifecycle_status") or default_lifecycle_status).strip().upper()
        lifecycle_status = raw_lc if raw_lc in VALID_LIFECYCLE_STATUSES else default_lifecycle_status

        owner_id_raw = str(fm.get("owner_id") or "").strip()
        owner_id = owner_id_raw[:64] if owner_id_raw else None
        title = str(fm.get("title") or _extract_first_h1(body, raw_spec_id)).strip()[:512]

        fm_services = _normalize_string_list(fm.get("services"))
        fm_apis = _normalize_string_list(fm.get("apis"))
        fm_reqs = _normalize_string_list(fm.get("requirements"))

        specs_by_id[spec_id] = {
            "spec_id": spec_id,
            "spec_kind": spec_kind,
            "workload_type": workload_type,
            "title": title,
            "lifecycle_status": lifecycle_status,
            "source_path": source_path,
            "owner_id": owner_id,
            "content_sha256": sha256_text(content),
            "repo": repo,
        }

        for svc_id in fm_services:
            spec_svc_edges.add((spec_id, svc_id[:64]))

        doc_chunks = chunk_markdown(source_path, doc_kind, body if body.strip() else content)
        for ch in doc_chunks:
            chunks_by_id[ch["chunk_id"]] = ch
            for mention in extract_chunk_entity_mentions(
                chunk=ch,
                namespaced_spec_id=spec_id,
                frontmatter_services=fm_services,
                frontmatter_apis=fm_apis,
                frontmatter_requirements=fm_reqs,
            ):
                mkey = (mention["chunk_id"], mention["entity_type"], mention["entity_id"])
                prev = mentions_by_key.get(mkey)
                if prev is None or mention["confidence"] > prev["confidence"]:
                    mentions_by_key[mkey] = mention

    return (
        sorted(specs_by_id.values(), key=lambda x: x["spec_id"]),
        sorted(chunks_by_id.values(), key=lambda x: x["chunk_id"]),
        [{"spec_id": sid, "service_id": svcid} for sid, svcid in sorted(spec_svc_edges)],
        [mentions_by_key[k] for k in sorted(mentions_by_key.keys())],
    )


def select_chunks_needing_embeddings(
    chunks: list[dict[str, Any]],
    existing_chunk_state: dict[str, tuple[str, bool]],
) -> list[dict[str, Any]]:
    """Content-hash cache: return only chunks whose `content_sha256` changed or embedding is NULL."""
    stale: list[dict[str, Any]] = []
    for ch in chunks:
        prev = existing_chunk_state.get(ch["chunk_id"])
        if prev is not None:
            prev_sha, has_embedding = prev
            if prev_sha == ch["content_sha256"] and has_embedding:
                continue
        stale.append(ch)
    return stale


def compute_orphan_chunk_ids(
    existing_chunks_by_source: dict[str, set[str]],
    current_chunks_by_source: dict[str, set[str]],
) -> list[str]:
    """Identify deleted/renamed `chunk_id`s per `source_path` for atomic orphan pruning."""
    orphans: set[str] = set()
    for src_path, current_ids in current_chunks_by_source.items():
        existing_ids = existing_chunks_by_source.get(src_path, set())
        orphans.update(existing_ids - current_ids)
    return sorted(orphans)


def compute_chunk_embeddings(
    chunks: list[dict[str, Any]],
    project: str,
    ai_region: str = "asia-southeast1",
    model_name: str | None = None,
    batch_size: int = 32,
) -> dict[str, list[float]]:
    """Compute 768-dim `gemini-embedding-001` vectors via Vertex AI for the given chunks."""
    if not chunks or not project:
        return {}
    resolved_model = (model_name or os.getenv("MODEL_EMBEDDING", "gemini-embedding-001")).strip()
    try:
        from google import genai
        from google.genai import types as genai_types
    except ImportError:
        return {}

    client = genai.Client(vertexai=True, project=project, location=ai_region)
    vectors: dict[str, list[float]] = {}
    for start in range(0, len(chunks), batch_size):
        batch = chunks[start : start + batch_size]
        texts = [f"{c['section_heading']}\n\n{c['chunk_text'][:6000]}" for c in batch]
        resp = client.models.embed_content(
            model=resolved_model,
            contents=texts,
            config=genai_types.EmbedContentConfig(output_dimensionality=768),
        )
        embeddings = getattr(resp, "embeddings", None) or []
        for chunk, emb in zip(batch, embeddings, strict=False):
            vals = list(getattr(emb, "values", None) or [])
            if len(vals) == 768:
                vectors[chunk["chunk_id"]] = [float(v) for v in vals]
    return vectors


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
    effective_seed_path: Path | None = None,
    repo: str = "",
) -> SyncPayload:
    """Build deterministic, idempotent Spanner upsert payload from Git sources."""
    if environment == "prod" and seed_demo:
        raise ValueError("--seed-demo is strictly prohibited in prod environment")

    manifest = yaml.safe_load((seed_dir / "seed_manifest.yaml").read_text(encoding="utf-8")) or {}
    effective: dict[str, Any] = {}
    if effective_seed_path and effective_seed_path.exists():
        effective = yaml.safe_load(effective_seed_path.read_text(encoding="utf-8")) or {}

    reqs_by_id: dict[str, dict[str, Any]] = {}

    include_baseline = bool(
        effective.get("include_waf_saif_baseline", manifest.get("include_waf_saif_baseline", True))
    )
    if include_baseline:
        for r in BASELINE_REQUIREMENTS:
            rec = dict(r)
            rec["content_sha256"] = sha256_text(f"{rec['req_id']}:{rec['title']}:{rec['description']}")
            reqs_by_id[rec["req_id"]] = rec

    manifest_overlays = [
        str(ov).strip().lower() for ov in (manifest.get("compliance_overlays") or []) if str(ov).strip()
    ]
    effective_overlays = [
        str(ov).strip().lower() for ov in (effective.get("compliance_overlays") or []) if str(ov).strip()
    ]
    active_overlays = sorted(set(manifest_overlays) | set(effective_overlays))

    for ov in active_overlays:
        ov_path = seed_dir / "overlays" / f"{ov}.yaml"
        if not ov_path.exists():
            raise ValueError(f"Unknown compliance overlay '{ov}': expected file {ov_path}")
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
    spec_defines_service: list[dict[str, Any]] = []
    chunk_entity_mentions: list[dict[str, Any]] = []

    if specs_dir and specs_dir.exists():
        spec_files: list[dict[str, str]] = []
        for md_path in sorted(specs_dir.rglob("*.md")):
            rel = md_path.relative_to(specs_dir).as_posix()
            if classify_spec_path(rel) is None:
                continue
            spec_files.append({"path": f"specs/{rel}", "content": md_path.read_text(encoding="utf-8")})

        specs_list, spec_chunks, spec_defines_service, chunk_entity_mentions = build_spec_documents_payload(
            spec_files,
            default_repo=repo,
            default_lifecycle_status="ACTIVE",
        )
        chunks.extend(spec_chunks)

    return SyncPayload(
        environment=environment,
        requirements=sorted(reqs_by_id.values(), key=lambda x: x["req_id"]),
        owners=sorted(owners, key=lambda x: x["owner_id"]),
        services=sorted(services, key=lambda x: x["service_id"]),
        apis=sorted(apis, key=lambda x: x["api_id"]),
        specs=sorted(specs_list, key=lambda x: x["spec_id"]),
        chunks=sorted(chunks, key=lambda x: x["chunk_id"]),
        spec_defines_service=spec_defines_service,
        chunk_entity_mentions=chunk_entity_mentions,
    )


def apply_payload_to_spanner(
    payload: SyncPayload,
    project: str,
    instance_id: str,
    database_id: str,
    *,
    generate_embeddings: bool = True,
    ai_region: str | None = None,
    embedding_model: str | None = None,
) -> dict[str, int]:
    """Idempotently upsert SyncPayload tables, edges, cached embeddings & prune orphan chunks."""
    from google.cloud import spanner  # Imported lazily so offline tests require zero GCP SDK

    client = spanner.Client(project=project)
    database = client.instance(instance_id).database(database_id)
    counts: dict[str, int] = {}

    # 1. Inspect existing chunk hashes & embeddings per synced source_path (content-hash cache + orphan diff)
    synced_sources = sorted({c["source_path"] for c in payload.chunks})
    existing_chunk_state: dict[str, tuple[str, bool]] = {}
    existing_chunks_by_source: dict[str, set[str]] = {}
    if synced_sources:
        with database.snapshot() as snap:
            rows = snap.execute_sql(
                "SELECT chunk_id, source_path, content_sha256, embedding IS NOT NULL "
                "FROM DocumentChunks WHERE source_path IN UNNEST(@paths)",
                params={"paths": synced_sources},
                param_types={"paths": spanner.param_types.Array(spanner.param_types.STRING)},
            )
            for cid, spath, csha, has_emb in rows:
                existing_chunk_state[str(cid)] = (str(csha), bool(has_emb))
                existing_chunks_by_source.setdefault(str(spath), set()).add(str(cid))

    current_chunks_by_source: dict[str, set[str]] = {}
    for ch in payload.chunks:
        current_chunks_by_source.setdefault(ch["source_path"], set()).add(ch["chunk_id"])
    orphan_chunk_ids = compute_orphan_chunk_ids(existing_chunks_by_source, current_chunks_by_source)

    # 2. Compute 768-dim embeddings ONLY for chunks with changed content_sha256 or NULL embedding
    new_embeddings: dict[str, list[float]] = {}
    if generate_embeddings and payload.chunks:
        stale_chunks = select_chunks_needing_embeddings(payload.chunks, existing_chunk_state)
        if stale_chunks:
            resolved_region = (ai_region or os.getenv("AI_REGION") or os.getenv("GCP_REGION") or "asia-southeast1").strip()
            try:
                new_embeddings = compute_chunk_embeddings(
                    stale_chunks,
                    project=project,
                    ai_region=resolved_region,
                    model_name=embedding_model,
                )
            except Exception:
                # Graceful degradation: proceed with FTS + GraphRAG upsert if embedding API is unavailable
                new_embeddings = {}
    counts["EmbeddingsComputed"] = len(new_embeddings)
    counts["EmbeddingsCacheSkipped"] = max(0, len(payload.chunks) - len(new_embeddings))

    # 3. Inspect existing Services/Owners so SpecDefinesService FK edges never fail on new services
    referenced_services = sorted({e["service_id"] for e in payload.spec_defines_service})
    known_service_ids: set[str] = {s["service_id"] for s in payload.services}
    missing_service_ids: list[str] = []
    if referenced_services:
        with database.snapshot() as snap:
            for (sid,) in snap.execute_sql(
                "SELECT service_id FROM Services WHERE service_id IN UNNEST(@sids)",
                params={"sids": referenced_services},
                param_types={"sids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                known_service_ids.add(str(sid))
        missing_service_ids = [sid for sid in referenced_services if sid not in known_service_ids]

    # Map missing service_ids to their declaring spec's owner_id (defaulting to team-spec-catalog)
    spec_owner_by_id = {sp["spec_id"]: (sp.get("owner_id") or "team-spec-catalog") for sp in payload.specs}
    auto_owner_ids: set[str] = set()
    auto_services: list[dict[str, Any]] = []
    if missing_service_ids:
        svc_to_owner: dict[str, str] = {}
        for edge in payload.spec_defines_service:
            svc_to_owner.setdefault(edge["service_id"], spec_owner_by_id.get(edge["spec_id"], "team-spec-catalog"))
        for sid in missing_service_ids:
            oid = svc_to_owner.get(sid, "team-spec-catalog")[:64]
            auto_owner_ids.add(oid)
            auto_services.append(
                {
                    "service_id": sid,
                    "service_name": sid,
                    "tier": "TIER_2",
                    "criticality": "MEDIUM",
                    "owner_id": oid,
                    "sla_target_pct": 99.9,
                    "domain": "spec-discovered",
                    "lifecycle_status": "ACTIVE",
                    "description": f"Auto-registered service node discovered from specs/ frontmatter ({sid}).",
                }
            )

    existing_owners: set[str] = {o["owner_id"] for o in payload.owners}
    auto_owners: list[dict[str, Any]] = []
    if auto_owner_ids:
        with database.snapshot() as snap:
            for (oid,) in snap.execute_sql(
                "SELECT owner_id FROM Owners WHERE owner_id IN UNNEST(@oids)",
                params={"oids": sorted(auto_owner_ids)},
                param_types={"oids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                existing_owners.add(str(oid))
        for oid in sorted(auto_owner_ids - existing_owners):
            auto_owners.append(
                {
                    "owner_id": oid,
                    "team_name": oid,
                    "org_unit": "Engineering",
                    "slack_channel": f"#{oid}",
                    "email": f"{oid}@example.invalid",
                    "oncall_pager": f"oncall-{oid}@example.invalid",
                    "clearance_tier": "STANDARD",
                    "escalation_lead": oid,
                }
            )

    # 4. Atomic Read-Write Transaction: prune orphans + upsert nodes + edges + mentions
    def _txn(transaction: Any) -> None:
        if payload.requirements:
            transaction.insert_or_update(
                table="Requirements",
                columns=(
                    "req_id",
                    "framework",
                    "policy_source",
                    "title",
                    "severity",
                    "description",
                    "content_sha256",
                    "updated_at",
                ),
                values=[
                    (
                        r["req_id"],
                        r["framework"],
                        r["policy_source"],
                        r["title"],
                        r["severity"],
                        r["description"],
                        r["content_sha256"],
                        spanner.COMMIT_TIMESTAMP,
                    )
                    for r in payload.requirements
                ],
            )
            counts["Requirements"] = len(payload.requirements)

        all_owners = list(payload.owners) + auto_owners
        if all_owners:
            transaction.insert_or_update(
                table="Owners",
                columns=(
                    "owner_id",
                    "team_name",
                    "org_unit",
                    "slack_channel",
                    "email",
                    "oncall_pager",
                    "clearance_tier",
                    "escalation_lead",
                    "updated_at",
                ),
                values=[
                    (
                        o["owner_id"],
                        o["team_name"],
                        o.get("org_unit", ""),
                        o.get("slack_channel", ""),
                        o.get("email", ""),
                        o.get("oncall_pager", ""),
                        o.get("clearance_tier", "STANDARD"),
                        o.get("escalation_lead", ""),
                        spanner.COMMIT_TIMESTAMP,
                    )
                    for o in all_owners
                ],
            )
            counts["Owners"] = len(all_owners)

        all_services = list(payload.services) + auto_services
        if all_services:
            transaction.insert_or_update(
                table="Services",
                columns=(
                    "service_id",
                    "service_name",
                    "tier",
                    "criticality",
                    "owner_id",
                    "sla_target_pct",
                    "domain",
                    "lifecycle_status",
                    "description",
                    "updated_at",
                ),
                values=[
                    (
                        s["service_id"],
                        s["service_name"],
                        s.get("tier", "TIER_2"),
                        s.get("criticality", "MEDIUM"),
                        s["owner_id"],
                        float(s.get("sla_target_pct", 99.9)),
                        s.get("domain", ""),
                        s.get("lifecycle_status", "ACTIVE"),
                        s.get("description", ""),
                        spanner.COMMIT_TIMESTAMP,
                    )
                    for s in all_services
                ],
            )
            counts["Services"] = len(all_services)

        if payload.specs:
            transaction.insert_or_update(
                table="Specs",
                columns=(
                    "spec_id",
                    "spec_kind",
                    "workload_type",
                    "title",
                    "lifecycle_status",
                    "source_path",
                    "owner_id",
                    "content_sha256",
                    "updated_at",
                ),
                values=[
                    (
                        sp["spec_id"],
                        sp["spec_kind"],
                        sp["workload_type"],
                        sp["title"],
                        sp["lifecycle_status"],
                        sp["source_path"],
                        sp.get("owner_id"),
                        sp["content_sha256"],
                        spanner.COMMIT_TIMESTAMP,
                    )
                    for sp in payload.specs
                ],
            )
            counts["Specs"] = len(payload.specs)

            # Replace SpecDefinesService edges atomically for synced specs
            synced_spec_ids = [sp["spec_id"] for sp in payload.specs]
            transaction.execute_update(
                "DELETE FROM SpecDefinesService WHERE spec_id IN UNNEST(@sids)",
                params={"sids": synced_spec_ids},
                param_types={"sids": spanner.param_types.Array(spanner.param_types.STRING)},
            )
            if payload.spec_defines_service:
                transaction.insert_or_update(
                    table="SpecDefinesService",
                    columns=("spec_id", "service_id"),
                    values=[(e["spec_id"], e["service_id"]) for e in payload.spec_defines_service],
                )
            counts["SpecDefinesService"] = len(payload.spec_defines_service)

        # Prune orphan chunks (delete child ChunkEntityMentions BEFORE parent DocumentChunks)
        if orphan_chunk_ids:
            transaction.execute_update(
                "DELETE FROM ChunkEntityMentions WHERE chunk_id IN UNNEST(@cids)",
                params={"cids": orphan_chunk_ids},
                param_types={"cids": spanner.param_types.Array(spanner.param_types.STRING)},
            )
            transaction.execute_update(
                "DELETE FROM DocumentChunks WHERE chunk_id IN UNNEST(@cids)",
                params={"cids": orphan_chunk_ids},
                param_types={"cids": spanner.param_types.Array(spanner.param_types.STRING)},
            )
        counts["OrphanChunksPruned"] = len(orphan_chunk_ids)

        if payload.chunks:
            chunks_with_emb = [c for c in payload.chunks if c["chunk_id"] in new_embeddings]
            chunks_without_emb = [c for c in payload.chunks if c["chunk_id"] not in new_embeddings]

            if chunks_with_emb:
                transaction.insert_or_update(
                    table="DocumentChunks",
                    columns=(
                        "chunk_id",
                        "source_path",
                        "doc_kind",
                        "section_heading",
                        "chunk_text",
                        "content_sha256",
                        "embedding",
                        "updated_at",
                    ),
                    values=[
                        (
                            c["chunk_id"],
                            c["source_path"],
                            c["doc_kind"],
                            c["section_heading"],
                            c["chunk_text"],
                            c["content_sha256"],
                            new_embeddings[c["chunk_id"]],
                            spanner.COMMIT_TIMESTAMP,
                        )
                        for c in chunks_with_emb
                    ],
                )
            if chunks_without_emb:
                # Omit `embedding` column so cached embeddings on unchanged chunks are preserved
                transaction.insert_or_update(
                    table="DocumentChunks",
                    columns=(
                        "chunk_id",
                        "source_path",
                        "doc_kind",
                        "section_heading",
                        "chunk_text",
                        "content_sha256",
                        "updated_at",
                    ),
                    values=[
                        (
                            c["chunk_id"],
                            c["source_path"],
                            c["doc_kind"],
                            c["section_heading"],
                            c["chunk_text"],
                            c["content_sha256"],
                            spanner.COMMIT_TIMESTAMP,
                        )
                        for c in chunks_without_emb
                    ],
                )
            counts["DocumentChunks"] = len(payload.chunks)

            # Refresh ChunkEntityMentions atomically for all currently synced chunks
            active_chunk_ids = [c["chunk_id"] for c in payload.chunks]
            transaction.execute_update(
                "DELETE FROM ChunkEntityMentions WHERE chunk_id IN UNNEST(@cids)",
                params={"cids": active_chunk_ids},
                param_types={"cids": spanner.param_types.Array(spanner.param_types.STRING)},
            )
            if payload.chunk_entity_mentions:
                transaction.insert_or_update(
                    table="ChunkEntityMentions",
                    columns=("chunk_id", "entity_type", "entity_id", "confidence"),
                    values=[
                        (
                            m["chunk_id"],
                            m["entity_type"],
                            m["entity_id"],
                            float(m["confidence"]),
                        )
                        for m in payload.chunk_entity_mentions
                    ],
                )
            counts["ChunkEntityMentions"] = len(payload.chunk_entity_mentions)

    database.run_in_transaction(_txn)
    return counts


def sync_spec_files_to_spanner(
    files: list[dict[str, str]],
    *,
    repo: str,
    project: str,
    instance_id: str,
    database_id: str,
    environment: str = "nonprod",
    default_lifecycle_status: str = "ACTIVE",
    generate_embeddings: bool = True,
    ai_region: str = "asia-southeast1",
    embedding_model: str | None = None,
) -> dict[str, Any]:
    """Sync in-memory `specs/` Markdown files (e.g., from `POST /v1/specs/sync`) to Spanner."""
    specs, chunks, spec_defines_service, chunk_entity_mentions = build_spec_documents_payload(
        files,
        default_repo=repo,
        default_lifecycle_status=default_lifecycle_status,
    )
    payload = SyncPayload(
        environment=environment,
        requirements=[],
        owners=[],
        services=[],
        apis=[],
        specs=specs,
        chunks=chunks,
        spec_defines_service=spec_defines_service,
        chunk_entity_mentions=chunk_entity_mentions,
    )
    counts = apply_payload_to_spanner(
        payload,
        project=project,
        instance_id=instance_id,
        database_id=database_id,
        generate_embeddings=generate_embeddings,
        ai_region=ai_region,
        embedding_model=embedding_model,
    )
    return {
        "repo": repo,
        "spec_ids": [sp["spec_id"] for sp in specs],
        "counts": counts,
        "content_digest": payload.content_digest()[:16],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & apply idempotent Spanner sync payload.")
    parser.add_argument("--seed-dir", default="config/customer_seed")
    parser.add_argument("--effective-seed", default="spanner/seed_effective.yaml")
    parser.add_argument("--specs-dir", default="specs")
    parser.add_argument("--repo", default="", help="Optional repo slug (e.g., org/order-service) for multi-repo isolation")
    parser.add_argument("--env", default="nonprod", choices=["nonprod", "prod"])
    parser.add_argument("--project", default="")
    parser.add_argument("--instance", default="")
    parser.add_argument("--database", default="")
    parser.add_argument("--ai-region", default=os.getenv("AI_REGION", "asia-southeast1"))
    parser.add_argument("--no-embeddings", action="store_true", help="Skip 768-dim embedding computation")
    parser.add_argument("--seed-demo", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    eff_path = Path(args.effective_seed).resolve() if args.effective_seed and Path(args.effective_seed).exists() else None
    payload = build_sync_payload(
        seed_dir=Path(args.seed_dir).resolve(),
        environment=args.env,
        specs_dir=Path(args.specs_dir).resolve() if Path(args.specs_dir).exists() else None,
        seed_demo=args.seed_demo,
        effective_seed_path=eff_path,
        repo=args.repo,
    )
    overlays_loaded = sorted(
        {
            str(r["policy_source"]).split(":", 1)[1]
            for r in payload.requirements
            if str(r.get("policy_source", "")).startswith("OVERLAY:")
        }
    )
    print(
        f"[OK] Spanner sync payload ready (env={payload.environment}, "
        f"reqs={len(payload.requirements)}, overlays={overlays_loaded}, services={len(payload.services)}, "
        f"specs={len(payload.specs)}, chunks={len(payload.chunks)}, "
        f"spec_services={len(payload.spec_defines_service)}, mentions={len(payload.chunk_entity_mentions)}, "
        f"digest={payload.content_digest()[:12]})"
    )
    if not args.dry_run and args.project and args.instance and args.database:
        counts = apply_payload_to_spanner(
            payload,
            args.project,
            args.instance,
            args.database,
            generate_embeddings=not args.no_embeddings,
            ai_region=args.ai_region,
        )
        print(f"[OK] Upserted live Spanner tables ({args.project}/{args.instance}/{args.database}): {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
