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
import logging
import os
import re
import time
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

DEFAULT_BRANCHES = frozenset({"main", "master", "prod"})
VALID_SPEC_KINDS = frozenset({"DISCOVERY", "BASELINE", "FEATURE", "PROGRESS"})
VALID_WORKLOAD_TYPES = frozenset({"Regular App", "AI Agent", "Hybrid"})
VALID_LIFECYCLE_STATUSES = frozenset({"DRAFT", "PROPOSED", "APPROVED", "ACTIVE", "IMPLEMENTED", "SUPERSEDED"})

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
    service_calls_api: list[dict[str, Any]] = field(default_factory=list)
    service_depends_on_service: list[dict[str, Any]] = field(default_factory=list)
    adr_governs_api: list[dict[str, Any]] = field(default_factory=list)
    req_applies_to_service: list[dict[str, Any]] = field(default_factory=list)
    req_applies_to_api: list[dict[str, Any]] = field(default_factory=list)
    owner_emails: dict[str, str] = field(default_factory=dict)

    def content_digest(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_default_branch(branch: str) -> bool:
    """Return True for authoritative default branches (`main`, `master`, `prod`, or unset)."""
    clean = (branch or "").strip().lower()
    return not clean or clean in DEFAULT_BRANCHES


def normalize_branch(branch: str) -> str:
    clean = (branch or "").strip()
    return clean if clean else "main"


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
        items = [str(part).strip() for part in value if not isinstance(part, dict)]
    else:
        return []
    return sorted({item for item in items if item and item.lower() not in {"none", "n/a", "null"}})


def _normalize_api_entries(
    raw_apis: Any,
    *,
    default_service_id: str,
    repo: str,
    spec_id: str,
    lifecycle_status: str,
) -> list[dict[str, Any]]:
    """Parse `apis:` frontmatter supporting both simple strings and rich object dicts."""
    if raw_apis is None:
        return []
    entries = (
        [raw_apis]
        if isinstance(raw_apis, (str, dict))
        else list(raw_apis)
        if isinstance(raw_apis, (list, tuple))
        else []
    )
    parsed: dict[str, dict[str, Any]] = {}
    for item in entries:
        if isinstance(item, str):
            aid = item.strip()[:64]
            if not aid or aid.lower() in {"none", "n/a", "null"}:
                continue
            parsed[aid] = {
                "api_id": aid,
                "service_id": default_service_id[:64],
                "http_method": "POST",
                "http_path": f"/api/{aid}",
                "api_version": "v1",
                "lifecycle_status": lifecycle_status,
                "criticality": "MEDIUM",
                "is_public": False,
                "latency_budget_ms": 500,
                "description": f"Spec-discovered API ({aid}) declared in {spec_id}.",
                "metadata": {"repo": repo, "spec_id": spec_id, "source": "spec-discovered"},
            }
        elif isinstance(item, dict):
            aid = str(item.get("id") or item.get("api_id") or "").strip()[:64]
            if not aid:
                continue
            svc_id = str(item.get("service_id") or default_service_id).strip()[:64]
            method = str(item.get("method") or item.get("http_method") or "POST").strip().upper()[:16]
            path = str(item.get("path") or item.get("http_path") or f"/api/{aid}").strip()[:512]
            version = str(item.get("version") or item.get("api_version") or "v1").strip()[:32]
            crit = str(item.get("criticality") or "MEDIUM").strip().upper()[:32]
            is_pub = bool(item.get("is_public", False))
            latency = int(item.get("latency_budget_ms", 500))
            desc = str(item.get("description") or f"Spec-discovered API ({aid}) declared in {spec_id}.").strip()
            meta = dict(item.get("metadata") or {})
            meta.setdefault("repo", repo)
            meta.setdefault("spec_id", spec_id)
            meta.setdefault("source", "spec-discovered")
            parsed[aid] = {
                "api_id": aid,
                "service_id": svc_id,
                "http_method": method,
                "http_path": path,
                "api_version": version,
                "lifecycle_status": str(item.get("lifecycle_status") or lifecycle_status).strip().upper()[:32],
                "criticality": crit,
                "is_public": is_pub,
                "latency_budget_ms": latency,
                "description": desc,
                "metadata": meta,
            }
    return [parsed[k] for k in sorted(parsed.keys())]


def _normalize_calls_apis(
    raw_calls: Any,
    *,
    default_service_id: str,
) -> list[dict[str, Any]]:
    """Parse `calls_apis:` frontmatter into `ServiceCallsApi` edge dicts."""
    if raw_calls is None:
        return []
    entries = (
        [raw_calls]
        if isinstance(raw_calls, (str, dict))
        else list(raw_calls)
        if isinstance(raw_calls, (list, tuple))
        else []
    )
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for item in entries:
        if isinstance(item, str):
            aid = item.strip()[:64]
            if not aid or not default_service_id:
                continue
            key = (default_service_id[:64], aid)
            edges[key] = {
                "service_id": key[0],
                "api_id": key[1],
                "call_mode": "SYNC_HTTP",
                "criticality": "MEDIUM",
            }
        elif isinstance(item, dict):
            svc_id = str(item.get("service_id") or default_service_id).strip()[:64]
            aid = str(item.get("api_id") or item.get("id") or "").strip()[:64]
            if not svc_id or not aid:
                continue
            key = (svc_id, aid)
            edges[key] = {
                "service_id": svc_id,
                "api_id": aid,
                "call_mode": str(item.get("call_mode") or "SYNC_HTTP").strip().upper()[:32],
                "criticality": str(item.get("criticality") or "MEDIUM").strip().upper()[:32],
            }
    return [edges[k] for k in sorted(edges.keys())]


def _normalize_depends_on(
    raw_deps: Any,
    *,
    default_service_id: str,
) -> list[dict[str, Any]]:
    """Parse `depends_on:` frontmatter into `ServiceDependsOnService` edge dicts."""
    if raw_deps is None:
        return []
    entries = (
        [raw_deps]
        if isinstance(raw_deps, (str, dict))
        else list(raw_deps)
        if isinstance(raw_deps, (list, tuple))
        else []
    )
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    for item in entries:
        if isinstance(item, str):
            dst = item.strip()[:64]
            src = default_service_id.strip()[:64]
            if not src or not dst or src == dst:
                continue
            edges[(src, dst)] = {
                "source_service_id": src,
                "target_service_id": dst,
                "dependency_type": "SYNC_RPC",
            }
        elif isinstance(item, dict):
            src = str(
                item.get("source_service_id") or item.get("service_id") or item.get("from") or default_service_id
            ).strip()[:64]
            dst = str(item.get("target_service_id") or item.get("to") or item.get("target") or "").strip()[:64]
            if not src or not dst or src == dst:
                continue
            dep_type = str(item.get("dependency_type") or item.get("type") or "SYNC_RPC").strip().upper()[:32]
            edges[(src, dst)] = {
                "source_service_id": src,
                "target_service_id": dst,
                "dependency_type": dep_type or "SYNC_RPC",
            }
    return [edges[k] for k in sorted(edges.keys())]


def _normalize_adr_governs_api(
    raw_adrs: Any,
    *,
    spec_api_ids: list[str],
) -> list[dict[str, Any]]:
    """Parse `adrs:` frontmatter into `AdrGovernsApi` edge dicts."""
    if raw_adrs is None:
        return []
    entries = (
        [raw_adrs]
        if isinstance(raw_adrs, (str, dict))
        else list(raw_adrs)
        if isinstance(raw_adrs, (list, tuple))
        else []
    )
    edges: set[tuple[str, str]] = set()
    for item in entries:
        if isinstance(item, str):
            adr_id = item.strip()[:64]
            if not adr_id:
                continue
            for aid in spec_api_ids:
                edges.add((adr_id, aid[:64]))
        elif isinstance(item, dict):
            adr_id = str(item.get("adr_id") or item.get("id") or "").strip()[:64]
            if not adr_id:
                continue
            explicit_apis = _normalize_string_list(item.get("apis"))
            target_apis = explicit_apis if explicit_apis else spec_api_ids
            for aid in target_apis:
                edges.add((adr_id, aid[:64]))
    return [{"adr_id": adr_id, "api_id": aid} for adr_id, aid in sorted(edges)]


def _normalize_owner_email(raw_email: Any) -> str:
    """Validate optional `owner_email:` frontmatter value (rejecting placeholder domains)."""
    email = str(raw_email or "").strip()[:256]
    if not email or "@" not in email or " " in email:
        return ""
    if email.lower().endswith("@example.invalid"):
        return ""
    return email


def classify_spec_path(path_str: str, *, include_docs: bool = False) -> tuple[str, str] | None:
    """Classify a `specs/` (or optional `docs/`) markdown path into `(spec_kind, doc_kind)`."""
    norm = path_str.replace("\\", "/").lstrip("./")
    parts_full = [p for p in norm.split("/") if p]
    if not parts_full:
        return None
    filename = parts_full[-1]
    if not filename.lower().endswith(".md") or filename.lower() == "readme.md":
        return None

    if parts_full[0].lower() == "docs":
        if not include_docs:
            return None
        lname = filename.lower()
        if "architecture" in lname:
            return ("DOCS_ONLY", "ARCHITECTURE")
        if lname.startswith("codemender-"):
            return ("DOCS_ONLY", "SAST_AUDIT")
        if "waf" in lname and "saif" in lname:
            return ("DOCS_ONLY", "WAF_SAIF_REVIEW")
        return None

    rel = norm[len("specs/") :] if norm.startswith("specs/") else norm
    parts = [p for p in rel.split("/") if p]
    if not parts:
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


def _repo_branch_prefix(repo: str, branch: str = "main") -> str:
    clean_repo = repo.strip().strip("/")
    clean_branch = normalize_branch(branch)
    if is_default_branch(clean_branch):
        return clean_repo
    return f"{clean_repo}@{clean_branch}" if clean_repo else f"@{clean_branch}"


def namespace_spec_id(raw_spec_id: str, repo: str = "", branch: str = "main") -> str:
    """Namespace spec_id as `<repo>::<spec_id>` on default branches or `<repo>@<branch>::<spec_id>` on feature branches."""
    clean_id = raw_spec_id.strip()
    prefix = _repo_branch_prefix(repo, branch)
    if not prefix or clean_id.startswith(f"{prefix}::"):
        return _bounded_key(clean_id, 128)
    return _bounded_key(f"{prefix}::{clean_id}", 128)


def namespace_source_path(rel_path: str, repo: str = "", branch: str = "main") -> str:
    """Namespace source_path as `<repo>::<path>` on default branches or `<repo>@<branch>::<path>` on feature branches."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if not (norm.startswith("specs/") or norm.startswith("docs/")):
        norm = f"specs/{norm}"
    prefix = _repo_branch_prefix(repo, branch)
    if not prefix:
        return norm[:512]
    return f"{prefix}::{norm}"[:512]


def _extract_first_h1(body: str, fallback: str) -> str:
    for line in body.splitlines():
        m = re.match(r"^#\s+(.+?)\s*$", line)
        if m:
            return m.group(1).strip()[:512]
    return fallback[:512]


def chunk_markdown(
    source_path: str,
    doc_kind: str,
    text: str,
    *,
    repo: str = "",
    branch: str = "main",
    commit_sha: str = "",
) -> list[dict[str, Any]]:
    """Deterministically chunk Markdown documents by H1/H2/H3 sections."""
    chunks: list[dict[str, Any]] = []
    heading = "Document Overview"
    buffer: list[str] = []
    norm_branch = normalize_branch(branch)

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
                "repo": repo.strip().strip("/")[:256] or None,
                "branch": norm_branch[:128],
                "commit_sha": (commit_sha or "").strip()[:64] or None,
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
    namespaced_spec_id: str | None,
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

    if namespaced_spec_id:
        record("SPEC", namespaced_spec_id, 1.0)

    for svc in frontmatter_services:
        record("SERVICE", svc, 1.0)
    for api in frontmatter_apis:
        record("API", api, 1.0)
    for req in frontmatter_requirements:
        record("REQ", req, 1.0)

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


@dataclass(frozen=True)
class ParsedSpecsBundle:
    specs: list[dict[str, Any]]
    chunks: list[dict[str, Any]]
    spec_defines_service: list[dict[str, Any]]
    chunk_entity_mentions: list[dict[str, Any]]
    apis: list[dict[str, Any]]
    service_calls_api: list[dict[str, Any]]
    req_applies_to_service: list[dict[str, Any]]
    req_applies_to_api: list[dict[str, Any]]
    service_depends_on_service: list[dict[str, Any]] = field(default_factory=list)
    adr_governs_api: list[dict[str, Any]] = field(default_factory=list)
    owner_emails: dict[str, str] = field(default_factory=dict)


def build_spec_bundle(
    files: list[dict[str, str]],
    *,
    default_repo: str = "",
    branch: str = "main",
    commit_sha: str = "",
    default_lifecycle_status: str = "ACTIVE",
    include_docs: bool = False,
) -> ParsedSpecsBundle:
    """Parse `specs/` (and optional `docs/`) files into a multi-branch `SdlcGraph` bundle."""
    specs_by_id: dict[str, dict[str, Any]] = {}
    chunks_by_id: dict[str, dict[str, Any]] = {}
    apis_by_id: dict[str, dict[str, Any]] = {}
    spec_svc_edges: set[tuple[str, str]] = set()
    calls_api_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    depends_on_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    adr_api_edges: set[tuple[str, str]] = set()
    req_svc_edges: set[tuple[str, str]] = set()
    req_api_edges: set[tuple[str, str]] = set()
    owner_emails: dict[str, str] = {}
    mentions_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}

    norm_branch = normalize_branch(branch)
    feature_branch = not is_default_branch(norm_branch)
    clean_sha = (commit_sha or "").strip()[:64]

    for item in sorted(files, key=lambda f: f.get("path", "")):
        raw_path = str(item.get("path", "")).strip()
        content = str(item.get("content", ""))
        classified = classify_spec_path(raw_path, include_docs=include_docs)
        if classified is None:
            continue
        inferred_kind, inferred_doc_kind = classified
        fm, body = parse_frontmatter(content)

        repo = str(fm.get("repo") or default_repo or "").strip().strip("/")
        stem = Path(raw_path).stem
        source_path = namespace_source_path(raw_path, repo=repo, branch=norm_branch)

        fm_services = _normalize_string_list(fm.get("services"))
        fm_reqs = _normalize_string_list(fm.get("requirements"))

        if inferred_kind == "DOCS_ONLY":
            doc_chunks = chunk_markdown(
                source_path,
                inferred_doc_kind,
                body if body.strip() else content,
                repo=repo,
                branch=norm_branch,
                commit_sha=clean_sha,
            )
            fm_api_ids = [
                a["api_id"]
                for a in _normalize_api_entries(
                    fm.get("apis"),
                    default_service_id=fm_services[0] if fm_services else "svc-spec-default",
                    repo=repo,
                    spec_id=stem,
                    lifecycle_status="PROPOSED" if feature_branch else "ACTIVE",
                )
            ]
            for ch in doc_chunks:
                chunks_by_id[ch["chunk_id"]] = ch
                for mention in extract_chunk_entity_mentions(
                    chunk=ch,
                    namespaced_spec_id=None,
                    frontmatter_services=fm_services,
                    frontmatter_apis=fm_api_ids,
                    frontmatter_requirements=fm_reqs,
                ):
                    mkey = (mention["chunk_id"], mention["entity_type"], mention["entity_id"])
                    prev = mentions_by_key.get(mkey)
                    if prev is None or mention["confidence"] > prev["confidence"]:
                        mentions_by_key[mkey] = mention
            continue

        raw_spec_id = str(fm.get("spec_id") or stem).strip()
        spec_id = namespace_spec_id(raw_spec_id, repo=repo, branch=norm_branch)

        raw_kind = str(fm.get("spec_kind") or inferred_kind).strip().upper()
        spec_kind = raw_kind if raw_kind in VALID_SPEC_KINDS else inferred_kind
        doc_kind = spec_kind if spec_kind in VALID_SPEC_KINDS else inferred_doc_kind

        raw_wt = str(fm.get("workload_type") or "Hybrid").strip()
        workload_type = raw_wt if raw_wt in VALID_WORKLOAD_TYPES else "Hybrid"

        if feature_branch:
            lifecycle_status = "PROPOSED"
        else:
            raw_lc = str(fm.get("lifecycle_status") or default_lifecycle_status).strip().upper()
            lifecycle_status = raw_lc if raw_lc in VALID_LIFECYCLE_STATUSES else default_lifecycle_status

        owner_id_raw = str(fm.get("owner_id") or "").strip()
        owner_id = owner_id_raw[:64] if owner_id_raw else None
        owner_email_val = _normalize_owner_email(fm.get("owner_email"))
        if owner_email_val:
            owner_emails[owner_id or "team-spec-catalog"] = owner_email_val
        title = str(fm.get("title") or _extract_first_h1(body, raw_spec_id)).strip()[:512]

        default_svc = fm_services[0] if fm_services else (
            f"svc-{repo.split('/')[-1]}"[:64] if repo else "svc-spec-default"
        )
        parsed_apis = _normalize_api_entries(
            fm.get("apis"),
            default_service_id=default_svc,
            repo=repo,
            spec_id=spec_id,
            lifecycle_status=lifecycle_status,
        )
        api_ids = [a["api_id"] for a in parsed_apis]
        parsed_calls = _normalize_calls_apis(fm.get("calls_apis"), default_service_id=default_svc)
        parsed_deps = _normalize_depends_on(fm.get("depends_on"), default_service_id=default_svc)
        parsed_adr_apis = _normalize_adr_governs_api(fm.get("adrs"), spec_api_ids=api_ids)

        specs_by_id[spec_id] = {
            "spec_id": spec_id,
            "spec_kind": spec_kind,
            "workload_type": workload_type,
            "title": title,
            "lifecycle_status": lifecycle_status,
            "source_path": source_path,
            "owner_id": owner_id,
            "content_sha256": sha256_text(content),
            "repo": repo[:256] or None,
            "branch": norm_branch[:128],
            "commit_sha": clean_sha or None,
        }

        for svc_id in fm_services:
            spec_svc_edges.add((spec_id, svc_id[:64]))
        for api_rec in parsed_apis:
            apis_by_id[api_rec["api_id"]] = api_rec
        for call_edge in parsed_calls:
            calls_api_by_key[(call_edge["service_id"], call_edge["api_id"])] = call_edge
        for dep_edge in parsed_deps:
            depends_on_by_key[(dep_edge["source_service_id"], dep_edge["target_service_id"])] = dep_edge
        for adr_edge in parsed_adr_apis:
            adr_api_edges.add((adr_edge["adr_id"], adr_edge["api_id"]))
        for req_id in fm_reqs:
            clean_req = req_id[:64]
            for svc_id in fm_services:
                req_svc_edges.add((clean_req, svc_id[:64]))
            for aid in api_ids:
                req_api_edges.add((clean_req, aid[:64]))

        doc_chunks = chunk_markdown(
            source_path,
            doc_kind,
            body if body.strip() else content,
            repo=repo,
            branch=norm_branch,
            commit_sha=clean_sha,
        )
        for ch in doc_chunks:
            chunks_by_id[ch["chunk_id"]] = ch
            for mention in extract_chunk_entity_mentions(
                chunk=ch,
                namespaced_spec_id=spec_id,
                frontmatter_services=fm_services,
                frontmatter_apis=api_ids,
                frontmatter_requirements=fm_reqs,
            ):
                mkey = (mention["chunk_id"], mention["entity_type"], mention["entity_id"])
                prev = mentions_by_key.get(mkey)
                if prev is None or mention["confidence"] > prev["confidence"]:
                    mentions_by_key[mkey] = mention

    return ParsedSpecsBundle(
        specs=sorted(specs_by_id.values(), key=lambda x: x["spec_id"]),
        chunks=sorted(chunks_by_id.values(), key=lambda x: x["chunk_id"]),
        spec_defines_service=[{"spec_id": sid, "service_id": svcid} for sid, svcid in sorted(spec_svc_edges)],
        chunk_entity_mentions=[mentions_by_key[k] for k in sorted(mentions_by_key.keys())],
        apis=sorted(apis_by_id.values(), key=lambda x: x["api_id"]),
        service_calls_api=[calls_api_by_key[k] for k in sorted(calls_api_by_key.keys())],
        req_applies_to_service=[{"req_id": r, "service_id": s} for r, s in sorted(req_svc_edges)],
        req_applies_to_api=[{"req_id": r, "api_id": a} for r, a in sorted(req_api_edges)],
        service_depends_on_service=[depends_on_by_key[k] for k in sorted(depends_on_by_key.keys())],
        adr_governs_api=[{"adr_id": adr_id, "api_id": aid} for adr_id, aid in sorted(adr_api_edges)],
        owner_emails=dict(sorted(owner_emails.items())),
    )


def build_spec_documents_payload(
    files: list[dict[str, str]],
    default_repo: str = "",
    default_lifecycle_status: str = "ACTIVE",
    branch: str = "main",
    commit_sha: str = "",
    include_docs: bool = False,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Backward-compatible wrapper returning `(specs, chunks, spec_defines_service, chunk_entity_mentions)`."""
    bundle = build_spec_bundle(
        files,
        default_repo=default_repo,
        branch=branch,
        commit_sha=commit_sha,
        default_lifecycle_status=default_lifecycle_status,
        include_docs=include_docs,
    )
    return bundle.specs, bundle.chunks, bundle.spec_defines_service, bundle.chunk_entity_mentions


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
    branch: str = "main",
    commit_sha: str = "",
    include_docs: bool = False,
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
    service_calls_api: list[dict[str, Any]] = []
    service_depends_on_service: list[dict[str, Any]] = []
    adr_governs_api: list[dict[str, Any]] = []
    req_applies_to_service: list[dict[str, Any]] = []
    req_applies_to_api: list[dict[str, Any]] = []
    owner_emails: dict[str, str] = {}

    if specs_dir and specs_dir.exists():
        spec_files: list[dict[str, str]] = []
        for md_path in sorted(specs_dir.rglob("*.md")):
            rel = md_path.relative_to(specs_dir).as_posix()
            if classify_spec_path(rel, include_docs=include_docs) is None:
                continue
            spec_files.append({"path": f"specs/{rel}", "content": md_path.read_text(encoding="utf-8")})

        bundle = build_spec_bundle(
            spec_files,
            default_repo=repo,
            branch=branch,
            commit_sha=commit_sha,
            default_lifecycle_status="ACTIVE",
            include_docs=include_docs,
        )
        specs_list = bundle.specs
        chunks.extend(bundle.chunks)
        spec_defines_service = bundle.spec_defines_service
        chunk_entity_mentions = bundle.chunk_entity_mentions
        service_calls_api = bundle.service_calls_api
        service_depends_on_service = bundle.service_depends_on_service
        adr_governs_api = bundle.adr_governs_api
        req_applies_to_service = bundle.req_applies_to_service
        req_applies_to_api = bundle.req_applies_to_api
        owner_emails = bundle.owner_emails

        catalog_api_ids = {a["api_id"] for a in apis}
        for spec_api in bundle.apis:
            if spec_api["api_id"] not in catalog_api_ids:
                apis.append(spec_api)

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
        service_calls_api=service_calls_api,
        service_depends_on_service=service_depends_on_service,
        adr_governs_api=adr_governs_api,
        req_applies_to_service=req_applies_to_service,
        req_applies_to_api=req_applies_to_api,
        owner_emails=owner_emails,
    )


def _has_approved_operation_gate(database: Any, repo: str) -> bool:
    """Return True if an unexpired `GATE_2_OPERATION` or `GATE_3_PROD_DEPLOY` approval exists for `repo`."""
    if not repo:
        return False
    now = int(time.time())
    with database.snapshot() as snap:
        rows = snap.execute_sql(
            "SELECT details FROM AuditEvents "
            "WHERE action_type = 'HITL_APPROVAL' "
            "ORDER BY created_at DESC LIMIT 50"
        )
        for (details,) in rows:
            parsed = json.loads(details) if isinstance(details, str) else dict(details or {})
            if str(parsed.get("repo") or "").strip().strip("/") != repo:
                continue
            if str(parsed.get("gate_stage") or "").upper() not in {"GATE_2_OPERATION", "GATE_3_PROD_DEPLOY"}:
                continue
            if int(parsed.get("expires_at") or 0) >= now:
                return True
    return False


def prune_merged_branch_in_spanner(
    *,
    repo: str,
    branch: str,
    project: str,
    instance_id: str,
    database_id: str,
) -> dict[str, int]:
    """Atomically delete stale `<repo>@<branch>` rows after a feature branch merges to `main`."""
    clean_repo = repo.strip().strip("/")
    clean_branch = branch.strip()
    if not clean_repo or not clean_branch:
        raise ValueError("Both repo and branch are required to prune a merged branch")
    if is_default_branch(clean_branch):
        raise ValueError(f"Refusing to prune protected default branch '{clean_branch}'")

    from google.cloud import spanner

    client = spanner.Client(project=project)
    database = client.instance(instance_id).database(database_id)
    deleted: dict[str, int] = {}

    def _txn(transaction: Any) -> None:
        params = {"repo": clean_repo, "branch": clean_branch}
        ptypes = {"repo": spanner.param_types.STRING, "branch": spanner.param_types.STRING}

        deleted["ChunkEntityMentions"] = int(
            transaction.execute_update(
                "DELETE FROM ChunkEntityMentions WHERE chunk_id IN ("
                "SELECT chunk_id FROM DocumentChunks WHERE repo = @repo AND branch = @branch"
                ")",
                params=params,
                param_types=ptypes,
            )
        )
        deleted["DocumentChunks"] = int(
            transaction.execute_update(
                "DELETE FROM DocumentChunks WHERE repo = @repo AND branch = @branch",
                params=params,
                param_types=ptypes,
            )
        )
        deleted["SpecDefinesService"] = int(
            transaction.execute_update(
                "DELETE FROM SpecDefinesService WHERE spec_id IN ("
                "SELECT spec_id FROM Specs WHERE repo = @repo AND branch = @branch"
                ")",
                params=params,
                param_types=ptypes,
            )
        )
        deleted["Specs"] = int(
            transaction.execute_update(
                "DELETE FROM Specs WHERE repo = @repo AND branch = @branch",
                params=params,
                param_types=ptypes,
            )
        )

    database.run_in_transaction(_txn)
    return deleted


def apply_payload_to_spanner(
    payload: SyncPayload,
    project: str,
    instance_id: str,
    database_id: str,
    *,
    generate_embeddings: bool = True,
    strict_embeddings: bool = True,
    ai_region: str | None = None,
    embedding_model: str | None = None,
    scope_repo: str = "",
    scope_branch: str = "",
) -> dict[str, int]:
    """Idempotently upsert SyncPayload nodes, Apis, edges, cached embeddings & branch-scoped orphan pruning."""
    from google.cloud import spanner

    client = spanner.Client(project=project)
    database = client.instance(instance_id).database(database_id)
    counts: dict[str, int] = {}

    # 1. Inspect existing chunk hashes & embeddings strictly scoped to synced (repo, branch, source_path)
    synced_sources = sorted({c["source_path"] for c in payload.chunks})
    existing_chunk_state: dict[str, tuple[str, bool]] = {}
    existing_chunks_by_source: dict[str, set[str]] = {}
    if synced_sources:
        with database.snapshot() as snap:
            if scope_repo and scope_branch:
                rows = snap.execute_sql(
                    "SELECT chunk_id, source_path, content_sha256, embedding IS NOT NULL "
                    "FROM DocumentChunks "
                    "WHERE source_path IN UNNEST(@paths) "
                    "AND (repo = @repo OR repo IS NULL) "
                    "AND (branch = @branch OR branch IS NULL)",
                    params={"paths": synced_sources, "repo": scope_repo, "branch": scope_branch},
                    param_types={
                        "paths": spanner.param_types.Array(spanner.param_types.STRING),
                        "repo": spanner.param_types.STRING,
                        "branch": spanner.param_types.STRING,
                    },
                )
            else:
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
    logger = logging.getLogger(__name__)
    new_embeddings: dict[str, list[float]] = {}
    stale_chunks: list[dict[str, Any]] = []
    embedding_error: str = ""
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
            except Exception as exc:
                embedding_error = f"{type(exc).__name__}: {exc}"
                logger.error(
                    "Embedding generation failed for %d stale chunk(s) (region=%s, model=%s): %s",
                    len(stale_chunks),
                    resolved_region,
                    embedding_model or os.getenv("MODEL_EMBEDDING", "gemini-embedding-001"),
                    embedding_error,
                )
                if strict_embeddings:
                    raise RuntimeError(
                        f"Embedding generation failed for {len(stale_chunks)} chunk(s) in {resolved_region}: {embedding_error}"
                    ) from exc
                new_embeddings = {}
    cache_hits = max(0, len(payload.chunks) - len(stale_chunks)) if generate_embeddings else 0
    embeddings_failed = max(0, len(stale_chunks) - len(new_embeddings)) if generate_embeddings else 0
    if generate_embeddings and strict_embeddings and embeddings_failed > 0:
        raise RuntimeError(
            f"Incomplete embedding generation: computed {len(new_embeddings)} of {len(stale_chunks)} stale chunk(s)"
        )
    counts["EmbeddingsComputed"] = len(new_embeddings)
    counts["EmbeddingsCacheSkipped"] = cache_hits
    counts["EmbeddingsFailed"] = embeddings_failed

    # 3. Inspect existing Services, Owners, Apis, and Requirements so all FK edges stay valid
    #    and curated org_catalog rows (`domain != 'spec-discovered'`) are NEVER overwritten.
    referenced_services: set[str] = {e["service_id"] for e in payload.spec_defines_service}
    referenced_services.update(a["service_id"] for a in payload.apis)
    referenced_services.update(e["service_id"] for e in payload.service_calls_api)
    referenced_services.update(e["source_service_id"] for e in payload.service_depends_on_service)
    referenced_services.update(e["target_service_id"] for e in payload.service_depends_on_service)
    referenced_services.update(e["service_id"] for e in payload.req_applies_to_service)

    known_service_domains: dict[str, str] = {s["service_id"]: str(s.get("domain", "")) for s in payload.services}
    if referenced_services:
        with database.snapshot() as snap:
            for sid, dom in snap.execute_sql(
                "SELECT service_id, domain FROM Services WHERE service_id IN UNNEST(@sids)",
                params={"sids": sorted(referenced_services)},
                param_types={"sids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                known_service_domains[str(sid)] = str(dom or "")

    missing_service_ids = sorted(referenced_services - set(known_service_domains.keys()))
    spec_owner_by_id = {sp["spec_id"]: (sp.get("owner_id") or "team-spec-catalog") for sp in payload.specs}
    svc_to_owner: dict[str, str] = {}
    for edge in payload.spec_defines_service:
        svc_to_owner.setdefault(edge["service_id"], spec_owner_by_id.get(edge["spec_id"], "team-spec-catalog"))

    auto_owner_ids: set[str] = set()
    auto_services: list[dict[str, Any]] = []
    for sid in missing_service_ids:
        oid = svc_to_owner.get(sid, "team-spec-catalog")[:64]
        auto_owner_ids.add(oid)
        known_service_domains[sid] = "spec-discovered"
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

    existing_owner_emails: dict[str, str] = {o["owner_id"]: str(o.get("email", "")) for o in payload.owners}
    auto_owners: list[dict[str, Any]] = []
    owner_email_upgrades: list[tuple[str, str]] = []
    candidate_owner_ids = auto_owner_ids | set(payload.owner_emails.keys())
    if candidate_owner_ids:
        with database.snapshot() as snap:
            for oid, cur_email in snap.execute_sql(
                "SELECT owner_id, email FROM Owners WHERE owner_id IN UNNEST(@oids)",
                params={"oids": sorted(candidate_owner_ids)},
                param_types={"oids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                existing_owner_emails[str(oid)] = str(cur_email or "")
        for oid in sorted(auto_owner_ids - set(existing_owner_emails.keys())):
            resolved_email = payload.owner_emails.get(oid) or f"{oid}@example.invalid"
            auto_owners.append(
                {
                    "owner_id": oid,
                    "team_name": oid,
                    "org_unit": "Engineering",
                    "slack_channel": f"#{oid}",
                    "email": resolved_email,
                    "oncall_pager": f"oncall-{oid}@example.invalid",
                    "clearance_tier": "STANDARD",
                    "escalation_lead": oid,
                }
            )
        for oid, new_email in sorted(payload.owner_emails.items()):
            if oid in existing_owner_emails:
                cur = existing_owner_emails[oid].strip().lower()
                if (not cur or cur.endswith("@example.invalid")) and new_email:
                    owner_email_upgrades.append((oid, new_email))

    referenced_apis: set[str] = {a["api_id"] for a in payload.apis}
    referenced_apis.update(e["api_id"] for e in payload.service_calls_api)
    referenced_apis.update(e["api_id"] for e in payload.req_applies_to_api)

    existing_apis_meta: dict[str, tuple[str, dict[str, Any]]] = {}
    if referenced_apis:
        with database.snapshot() as snap:
            for aid, svc_id, meta in snap.execute_sql(
                "SELECT api_id, service_id, metadata FROM Apis WHERE api_id IN UNNEST(@aids)",
                params={"aids": sorted(referenced_apis)},
                param_types={"aids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                parsed_meta = json.loads(meta) if isinstance(meta, str) else dict(meta or {})
                existing_apis_meta[str(aid)] = (str(svc_id), parsed_meta)

    apis_to_upsert: list[dict[str, Any]] = []
    apis_by_id_payload = {a["api_id"]: a for a in payload.apis}
    for api_rec in payload.apis:
        aid = api_rec["api_id"]
        is_spec_discovered = (api_rec.get("metadata") or {}).get("source") == "spec-discovered"
        if aid in existing_apis_meta and is_spec_discovered:
            existing_svc, existing_meta = existing_apis_meta[aid]
            existing_dom = known_service_domains.get(existing_svc, "")
            if existing_meta.get("source") != "spec-discovered" and existing_dom != "spec-discovered":
                continue
        apis_to_upsert.append(api_rec)

    for call_edge in payload.service_calls_api:
        aid = call_edge["api_id"]
        if aid not in existing_apis_meta and aid not in apis_by_id_payload:
            stub_svc = call_edge["service_id"]
            apis_by_id_payload[aid] = {
                "api_id": aid,
                "service_id": stub_svc,
                "http_method": "POST",
                "http_path": f"/api/{aid}",
                "api_version": "v1",
                "lifecycle_status": "ACTIVE",
                "criticality": call_edge.get("criticality", "MEDIUM"),
                "is_public": False,
                "latency_budget_ms": 500,
                "description": f"Auto-registered target API referenced via calls_apis ({aid}).",
                "metadata": {"source": "spec-discovered"},
            }
            apis_to_upsert.append(apis_by_id_payload[aid])

    candidate_reqs: set[str] = {e["req_id"] for e in payload.req_applies_to_service}
    candidate_reqs.update(e["req_id"] for e in payload.req_applies_to_api)
    valid_reqs: set[str] = {r["req_id"] for r in payload.requirements}
    if candidate_reqs:
        with database.snapshot() as snap:
            for (rid,) in snap.execute_sql(
                "SELECT req_id FROM Requirements WHERE req_id IN UNNEST(@rids)",
                params={"rids": sorted(candidate_reqs)},
                param_types={"rids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                valid_reqs.add(str(rid))

    valid_req_svc_edges = [e for e in payload.req_applies_to_service if e["req_id"] in valid_reqs]
    known_api_ids = set(existing_apis_meta.keys()) | {a["api_id"] for a in apis_to_upsert}
    valid_req_api_edges = [
        e for e in payload.req_applies_to_api if e["req_id"] in valid_reqs and e["api_id"] in known_api_ids
    ]

    candidate_adrs = sorted({e["adr_id"] for e in payload.adr_governs_api})
    valid_adrs: set[str] = set()
    if candidate_adrs:
        with database.snapshot() as snap:
            for (aid,) in snap.execute_sql(
                "SELECT adr_id FROM Adrs WHERE adr_id IN UNNEST(@aids)",
                params={"aids": candidate_adrs},
                param_types={"aids": spanner.param_types.Array(spanner.param_types.STRING)},
            ):
                valid_adrs.add(str(aid))
    valid_adr_api_edges = [
        e for e in payload.adr_governs_api if e["adr_id"] in valid_adrs and e["api_id"] in known_api_ids
    ]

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

        for oid, new_email in owner_email_upgrades:
            transaction.execute_update(
                "UPDATE Owners SET email = @email, updated_at = PENDING_COMMIT_TIMESTAMP() WHERE owner_id = @oid",
                params={"oid": oid, "email": new_email},
                param_types={"oid": spanner.param_types.STRING, "email": spanner.param_types.STRING},
            )
        if owner_email_upgrades:
            counts["OwnersEmailUpgraded"] = len(owner_email_upgrades)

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

        if apis_to_upsert:
            transaction.insert_or_update(
                table="Apis",
                columns=(
                    "api_id",
                    "service_id",
                    "http_method",
                    "http_path",
                    "api_version",
                    "lifecycle_status",
                    "criticality",
                    "is_public",
                    "latency_budget_ms",
                    "description",
                    "metadata",
                    "updated_at",
                ),
                values=[
                    (
                        a["api_id"],
                        a["service_id"],
                        a.get("http_method", "POST"),
                        a.get("http_path", f"/api/{a['api_id']}"),
                        a.get("api_version", "v1"),
                        a.get("lifecycle_status", "ACTIVE"),
                        a.get("criticality", "MEDIUM"),
                        bool(a.get("is_public", False)),
                        int(a.get("latency_budget_ms", 500)),
                        a.get("description", ""),
                        json.dumps(a.get("metadata") or {}, sort_keys=True),
                        spanner.COMMIT_TIMESTAMP,
                    )
                    for a in apis_to_upsert
                ],
            )
        counts["Apis"] = len(apis_to_upsert)

        if payload.service_calls_api:
            transaction.insert_or_update(
                table="ServiceCallsApi",
                columns=("service_id", "api_id", "call_mode", "criticality"),
                values=[
                    (
                        e["service_id"],
                        e["api_id"],
                        e.get("call_mode", "SYNC_HTTP"),
                        e.get("criticality", "MEDIUM"),
                    )
                    for e in payload.service_calls_api
                ],
            )
        counts["ServiceCallsApi"] = len(payload.service_calls_api)

        if payload.service_depends_on_service:
            transaction.insert_or_update(
                table="ServiceDependsOnService",
                columns=("source_service_id", "target_service_id", "dependency_type"),
                values=[
                    (
                        e["source_service_id"],
                        e["target_service_id"],
                        e.get("dependency_type", "SYNC_RPC"),
                    )
                    for e in payload.service_depends_on_service
                ],
            )
        counts["ServiceDependsOnService"] = len(payload.service_depends_on_service)

        if valid_adr_api_edges:
            transaction.insert_or_update(
                table="AdrGovernsApi",
                columns=("adr_id", "api_id"),
                values=[(e["adr_id"], e["api_id"]) for e in valid_adr_api_edges],
            )
        counts["AdrGovernsApi"] = len(valid_adr_api_edges)

        if valid_req_svc_edges:
            transaction.insert_or_update(
                table="ReqAppliesToService",
                columns=("req_id", "service_id"),
                values=[(e["req_id"], e["service_id"]) for e in valid_req_svc_edges],
            )
        counts["ReqAppliesToService"] = len(valid_req_svc_edges)

        if valid_req_api_edges:
            transaction.insert_or_update(
                table="ReqAppliesToApi",
                columns=("req_id", "api_id"),
                values=[(e["req_id"], e["api_id"]) for e in valid_req_api_edges],
            )
        counts["ReqAppliesToApi"] = len(valid_req_api_edges)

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
                    "repo",
                    "branch",
                    "commit_sha",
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
                        sp.get("repo"),
                        sp.get("branch"),
                        sp.get("commit_sha"),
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
                        "repo",
                        "branch",
                        "commit_sha",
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
                            c.get("repo"),
                            c.get("branch"),
                            c.get("commit_sha"),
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
                        "repo",
                        "branch",
                        "commit_sha",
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
                            c.get("repo"),
                            c.get("branch"),
                            c.get("commit_sha"),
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
    branch: str = "main",
    commit_sha: str = "",
    merged_branch: str = "",
    include_docs: bool = False,
    environment: str = "nonprod",
    default_lifecycle_status: str = "ACTIVE",
    generate_embeddings: bool = True,
    strict_embeddings: bool = True,
    ai_region: str = "asia-southeast1",
    embedding_model: str | None = None,
) -> dict[str, Any]:
    """Sync in-memory `specs/` (+ optional `docs/`) files to Spanner with branch isolation & merged-branch cleanup."""
    norm_branch = normalize_branch(branch)
    bundle = build_spec_bundle(
        files,
        default_repo=repo,
        branch=norm_branch,
        commit_sha=commit_sha,
        default_lifecycle_status=default_lifecycle_status,
        include_docs=include_docs,
    )

    auto_promoted = False
    specs_out = list(bundle.specs)
    if is_default_branch(norm_branch) and specs_out:
        from google.cloud import spanner

        db = spanner.Client(project=project).instance(instance_id).database(database_id)
        if _has_approved_operation_gate(db, repo.strip().strip("/")):
            promoted_specs: list[dict[str, Any]] = []
            for sp in specs_out:
                if sp.get("lifecycle_status") in {"DRAFT", "PROPOSED"}:
                    updated = dict(sp)
                    updated["lifecycle_status"] = "ACTIVE"
                    promoted_specs.append(updated)
                    auto_promoted = True
                else:
                    promoted_specs.append(sp)
            specs_out = promoted_specs

    payload = SyncPayload(
        environment=environment,
        requirements=[],
        owners=[],
        services=[],
        apis=bundle.apis,
        specs=specs_out,
        chunks=bundle.chunks,
        spec_defines_service=bundle.spec_defines_service,
        chunk_entity_mentions=bundle.chunk_entity_mentions,
        service_calls_api=bundle.service_calls_api,
        service_depends_on_service=bundle.service_depends_on_service,
        adr_governs_api=bundle.adr_governs_api,
        req_applies_to_service=bundle.req_applies_to_service,
        req_applies_to_api=bundle.req_applies_to_api,
        owner_emails=bundle.owner_emails,
    )
    counts = apply_payload_to_spanner(
        payload,
        project=project,
        instance_id=instance_id,
        database_id=database_id,
        generate_embeddings=generate_embeddings,
        strict_embeddings=strict_embeddings,
        ai_region=ai_region,
        embedding_model=embedding_model,
        scope_repo=repo.strip().strip("/"),
        scope_branch=norm_branch,
    )

    merged_branch_pruned: dict[str, int] | None = None
    clean_merged = (merged_branch or "").strip()
    if clean_merged and is_default_branch(norm_branch) and not is_default_branch(clean_merged):
        merged_branch_pruned = prune_merged_branch_in_spanner(
            repo=repo,
            branch=clean_merged,
            project=project,
            instance_id=instance_id,
            database_id=database_id,
        )

    return {
        "repo": repo.strip().strip("/"),
        "branch": norm_branch,
        "commit_sha": (commit_sha or "").strip(),
        "auto_promoted_from_gate2": auto_promoted,
        "spec_ids": [sp["spec_id"] for sp in specs_out],
        "api_ids": [a["api_id"] for a in bundle.apis],
        "counts": counts,
        "merged_branch_pruned": merged_branch_pruned,
        "content_digest": payload.content_digest()[:16],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & apply idempotent Spanner sync payload.")
    parser.add_argument("--seed-dir", default="config/customer_seed")
    parser.add_argument("--effective-seed", default="spanner/seed_effective.yaml")
    parser.add_argument("--specs-dir", default="specs")
    parser.add_argument("--repo", default="", help="Optional repo slug (e.g., org/order-service) for multi-repo isolation")
    parser.add_argument("--branch", default="main", help="Git branch name (feature branches isolate as <repo>@<branch>)")
    parser.add_argument("--commit-sha", default="", help="Git commit SHA to stamp on synced specs and chunks")
    parser.add_argument("--include-docs", action="store_true", help="Also ingest docs/*architecture*.md & docs/codemender-*.md")
    parser.add_argument("--env", default="nonprod", choices=["nonprod", "prod"])
    parser.add_argument("--project", default="")
    parser.add_argument("--instance", default="")
    parser.add_argument("--database", default="")
    parser.add_argument("--ai-region", default=os.getenv("AI_REGION", "asia-southeast1"))
    parser.add_argument("--no-embeddings", action="store_true", help="Skip 768-dim embedding computation")
    parser.add_argument(
        "--allow-degraded-embeddings",
        action="store_true",
        help="Do not fail closed if Vertex AI embedding generation fails; record EmbeddingsFailed instead.",
    )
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
        branch=args.branch,
        commit_sha=args.commit_sha,
        include_docs=args.include_docs,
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
        f"apis={len(payload.apis)}, specs={len(payload.specs)}, chunks={len(payload.chunks)}, "
        f"spec_services={len(payload.spec_defines_service)}, calls_api={len(payload.service_calls_api)}, "
        f"req_svc={len(payload.req_applies_to_service)}, req_api={len(payload.req_applies_to_api)}, "
        f"mentions={len(payload.chunk_entity_mentions)}, digest={payload.content_digest()[:12]})"
    )
    if not args.dry_run and args.project and args.instance and args.database:
        counts = apply_payload_to_spanner(
            payload,
            args.project,
            args.instance,
            args.database,
            generate_embeddings=not args.no_embeddings,
            strict_embeddings=not args.allow_degraded_embeddings,
            ai_region=args.ai_region,
            scope_repo=args.repo,
            scope_branch=args.branch,
        )
        print(f"[OK] Upserted live Spanner tables ({args.project}/{args.instance}/{args.database}): {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
