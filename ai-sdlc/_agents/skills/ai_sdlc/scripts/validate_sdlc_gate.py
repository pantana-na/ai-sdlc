#!/usr/bin/env python3
"""
AI-SDLC Workspace Scaffolder & Gate Readiness Validator (`validate_sdlc_gate.py`)

Scaffolds the `specs/` and `docs/` directory structures from `_agents/skills/ai_sdlc/examples/`
into the repository root upon skill activation (`--init`), and validates artifacts across the
3 phases of the AI-SDLC for both `Regular App` (Non-AI) and `AI Agent` / `Hybrid` workloads:
  - Phase 0 (Activation): Scaffold `specs/` (`baseline/`, `features/`, `plan/`, `templates/`) and `docs/`
  - Phase 1: Inception (Intent Framing & Architecture)
  - Phase 2: Execution (Spec-Driven Development Cycle)
  - Phase 3: Operation (SAST, Repository Integration & Deployment)

Usage:
  python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --init
  python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase inception
  python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase execution
  python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase operation
  python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --phase all [--json]
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Tuple


REQUIRED_SDD_SECTIONS = [
    "Document Control",
    "1. Executive Summary",
    "2. System Architecture",
    "3. Security, Privacy",
    "4. Resiliency, Reliability",
    "5. Observability",
    "6. Performance Optimization",
    "7. Architectural Decision Records",
    "8. Failure Mode",
    "9. Step-by-Step Implementation Plan",
    "10. Plan Progress Tracking",
]

SDD_PLACEHOLDER_PATTERNS: List[Tuple[str, str]] = [
    (r"\[SPEC-YYYYMMDD-TITLE\]", "Unfilled spec title [SPEC-YYYYMMDD-TITLE]"),
    (r"^\s*\|\s*\*{0,2}Workload Type\*{0,2}\s*\|[^\n]*`Regular App`\s*\\?\|\s*`AI Agent`", "Unselected Workload Type union in Document Control"),
    (r"^\s*\|\s*\*{0,2}Status\*{0,2}\s*\|[^\n]*`Draft`\s*\\?\|\s*`In Review`", "Unselected Status union in Document Control"),
    (r"`YYYY-MM-DD`", "Unfilled Date placeholder `YYYY-MM-DD`"),
    (r"\[e\.g\.,[^\]]*\]", "Unfilled SLA/KPI example placeholder [e.g., ...]"),
    (r"\[Decision Title\]", "Unfilled ADR title placeholder [Decision Title]"),
    (r"\bTBD\b", "Unresolved 'TBD' placeholder"),
]


def find_unfilled_sdd_placeholders(content: str) -> List[str]:
    """Detect leftover template placeholders in authored SDD body/table lines (ignoring '>' callouts)."""
    non_callout_content = "\n".join(
        line for line in content.splitlines()
        if not line.lstrip().startswith(">")
    )
    findings: List[str] = []
    for pattern, label in SDD_PLACEHOLDER_PATTERNS:
        if re.search(pattern, non_callout_content, flags=re.IGNORECASE | re.MULTILINE):
            findings.append(label)
    return findings


def _load_waf_saif_module():
    """Dynamically load sibling gcp_well_architected_saif validator module."""
    waf_script = (
        Path(__file__).resolve().parents[2]
        / "gcp_well_architected_saif"
        / "scripts"
        / "validate_waf_saif.py"
    )
    if not waf_script.exists():
        return None
    spec = importlib.util.spec_from_file_location("validate_waf_saif", waf_script)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_discovery_module():
    """Dynamically load sibling requirements_discovery validator module."""
    disc_script = (
        Path(__file__).resolve().parents[2]
        / "requirements_discovery"
        / "scripts"
        / "validate_discovery.py"
    )
    if not disc_script.exists():
        return None
    spec = importlib.util.spec_from_file_location("validate_discovery", disc_script)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def scaffold_workspace(repo_root: Path, skill_dir: Path) -> Dict[str, Any]:
    """
    Copy `specs/` (`discovery/`, `baseline/`, `features/`, `plan/`, `README.md`)
    and `docs/` from `_agents/skills/ai_sdlc/examples/` into `repo_root` without
    overwriting existing files. Intentionally skips `specs/templates/` so templates
    stay authoritative inside the `ai-sdlc` skill bundle.
    """
    examples_dir = skill_dir / "examples"
    created_files: List[str] = []
    skipped_existing: List[str] = []

    for folder_name in ("specs", "docs"):
        src_root = examples_dir / folder_name
        dst_root = repo_root / folder_name
        if not src_root.exists():
            continue

        dst_root.mkdir(parents=True, exist_ok=True)
        for src_path in sorted(src_root.rglob("*")):
            rel_path = src_path.relative_to(src_root)
            if folder_name == "specs" and rel_path.parts and rel_path.parts[0].lower() == "templates":
                continue
            dst_path = dst_root / rel_path
            if src_path.is_dir():
                dst_path.mkdir(parents=True, exist_ok=True)
            elif src_path.is_file():
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                if not dst_path.exists():
                    shutil.copy2(src_path, dst_path)
                    created_files.append(str(dst_path.relative_to(repo_root)))
                else:
                    skipped_existing.append(str(dst_path.relative_to(repo_root)))

    return {
        "action": "AI-SDLC Workspace Initialization (--init)",
        "status": "INITIALIZED",
        "repo_root": str(repo_root),
        "source_templates": str(examples_dir.relative_to(repo_root)) if examples_dir.is_relative_to(repo_root) else str(examples_dir),
        "created_files": created_files,
        "skipped_existing_files": skipped_existing,
        "recommended_next_steps": [
            "Add `artifacts/` to `.gitignore` so `--run-tests` JUnit/JSON evidence reports do not dirty `working_tree_clean`.",
            "Copy `examples/cloudbuild.app-template.yaml` from the `ai-sdlc` skill bundle to `cloudbuild.yaml` and ensure `.gcloudignore` keeps `specs/` and `!.env.example`.",
        ],
    }


VALID_HITL_GATES = ("GATE_1_INCEPTION", "GATE_2A_PRE_CODE", "GATE_2_OPERATION", "GATE_3_PROD_DEPLOY")


_VOLATILE_REPORT_KEYS = frozenset(
    {
        "timestamp",
        "as_of_timestamp",
        "duration",
        "duration_ms",
        "duration_sec",
        "elapsed",
        "elapsed_sec",
        "time",
        "startTime",
        "endTime",
        "hostname",
        "output_tail",
    }
)


def _strip_volatile_json_keys(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_volatile_json_keys(v) for k, v in sorted(obj.items()) if k not in _VOLATILE_REPORT_KEYS}
    if isinstance(obj, list):
        return [_strip_volatile_json_keys(item) for item in obj]
    return obj


def _canonical_artifact_digest(repo_root: Path, path: Path) -> str:
    """Hash source/spec files directly, and canonicalize test/eval reports under `artifacts/` to strip timestamps."""
    rel_parts = [part.lower() for part in path.relative_to(repo_root).parts]
    in_artifacts = len(rel_parts) >= 2 and rel_parts[0] == "artifacts"
    if not in_artifacts:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    if path.suffix.lower() == ".xml":
        xml_text = path.read_text(encoding="utf-8", errors="ignore")
        if "<!DOCTYPE" not in xml_text.upper() and "<!ENTITY" not in xml_text.upper():
            try:
                root = ET.fromstring(xml_text)  # noqa: S314
                suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
                cases = []
                for tc in root.findall(".//testcase"):
                    outcome = "pass"
                    if tc.find("failure") is not None:
                        outcome = "failure"
                    elif tc.find("error") is not None:
                        outcome = "error"
                    elif tc.find("skipped") is not None:
                        outcome = "skipped"
                    cases.append((tc.attrib.get("classname", ""), tc.attrib.get("name", ""), outcome))
                canonical = {
                    "format": "junit_xml",
                    "tests": sum(int(s.attrib.get("tests", 0)) for s in suites),
                    "failures": sum(int(s.attrib.get("failures", 0)) for s in suites),
                    "errors": sum(int(s.attrib.get("errors", 0)) for s in suites),
                    "skipped": sum(int(s.attrib.get("skipped", 0)) for s in suites),
                    "cases": sorted(cases),
                }
                return hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            except (ET.ParseError, ValueError):
                pass
    elif path.suffix.lower() == ".json":
        try:
            parsed = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            canonical_obj = _strip_volatile_json_keys(parsed)
            return hashlib.sha256(json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        except (json.JSONDecodeError, ValueError):
            pass
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_code_and_test_files(repo_root: Path) -> List[Path]:
    """Collect production code, tests, evals, IaC, and CI files so Gate 2/3 hashes detect post-approval code tampering."""
    code_suffixes = {
        ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".cs",
        ".sql", ".tf", ".tfvars", ".yaml", ".yml", ".json", ".toml", ".sh",
    }
    code_names = {"dockerfile", "makefile", ".env.example", ".gcloudignore", ".dockerignore"}
    out: List[Path] = []
    for p in _iter_repo_files(repo_root):
        rel_parts = [part.lower() for part in p.relative_to(repo_root).parts]
        if rel_parts and rel_parts[0] in ("artifacts", "reports", "test-results", "docs", "specs"):
            continue
        lname = p.name.lower()
        if lname in (".env", "package-lock.json", "uv.lock", "poetry.lock", "yarn.lock", "pnpm-lock.yaml"):
            continue
        if p.suffix.lower() in code_suffixes or lname in code_names or lname.startswith("dockerfile"):
            out.append(p)
    return out


def collect_gate_artifacts(repo_root: Path, gate_stage: str) -> List[Path]:
    """Deterministically collect repo artifact files bound to a given AI-SDLC inter-phase gate."""
    stage = gate_stage.strip().upper()
    specs_dir = repo_root / "specs"
    docs_dir = repo_root / "docs"
    candidates: List[Path] = []

    def _add_glob(base: Path, pattern: str) -> None:
        if not base.exists():
            return
        for p in sorted(base.glob(pattern)):
            if p.is_file() and p.name.lower() != "readme.md":
                candidates.append(p)

    if stage == "GATE_1_INCEPTION":
        _add_glob(specs_dir / "discovery", "*.md")
        _add_glob(specs_dir / "baseline", "*.md")
        _add_glob(specs_dir / "features", "*.md")
        _add_glob(docs_dir, "*waf*saif*.md")
        _add_glob(docs_dir, "*architecture*.md")
    elif stage == "GATE_2A_PRE_CODE":
        _add_glob(specs_dir / "features", "*.md")
    elif stage == "GATE_2_OPERATION":
        _add_glob(specs_dir / "features", "*.md")
        _add_glob(specs_dir / "plan", "*.md")
        _add_glob(repo_root / "artifacts", "*.xml")
        _add_glob(repo_root / "artifacts", "*.json")
        candidates.extend(_collect_code_and_test_files(repo_root))
    elif stage == "GATE_3_PROD_DEPLOY":
        _add_glob(specs_dir / "features", "*.md")
        _add_glob(specs_dir / "plan", "*.md")
        _add_glob(docs_dir, "codemender-*.md")
        _add_glob(repo_root / "artifacts", "*.xml")
        _add_glob(repo_root / "artifacts", "*.json")
        candidates.extend(_collect_code_and_test_files(repo_root))
    else:
        raise ValueError(f"Unsupported gate_stage '{gate_stage}'. Valid: {VALID_HITL_GATES}")

    seen: set[Path] = set()
    unique: List[Path] = []
    for p in sorted(candidates, key=lambda x: x.relative_to(repo_root).as_posix()):
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def compute_gate_payload_sha256(repo_root: Path, gate_stage: str) -> Dict[str, Any]:
    """Compute a deterministic tamper-evident SHA-256 over all artifacts for `gate_stage`."""
    artifacts = collect_gate_artifacts(repo_root, gate_stage)
    hasher = hashlib.sha256()
    rel_paths: List[str] = []
    for p in artifacts:
        rel = p.relative_to(repo_root).as_posix()
        rel_paths.append(rel)
        file_digest = _canonical_artifact_digest(repo_root, p)
        hasher.update(f"{rel}:{file_digest}\n".encode("utf-8"))
    return {
        "gate_stage": gate_stage.strip().upper(),
        "artifact_paths": rel_paths,
        "artifact_count": len(rel_paths),
        "payload_sha256": hasher.hexdigest(),
    }


def verify_external_hitl_gate(
    repo_root: Path,
    gate_stage: str,
    proposal_id: str,
    hitl_url: str = "",
    profile: str = "standard",
    auth_token: str = "",
) -> Dict[str, Any]:
    """Verify tamper-evident externalized HITL gate sign-off against `hitl_policy_gate`."""
    digest_info = compute_gate_payload_sha256(repo_root, gate_stage)
    computed_sha = digest_info["payload_sha256"]
    clean_profile = (profile or os.getenv("TOOLKIT_PROFILE", "standard")).strip().lower()
    resolved_url = (hitl_url or os.getenv("AI_SDLC_HITL_URL", "")).strip().rstrip("/")

    if clean_profile == "lite" and not resolved_url:
        return {
            **digest_info,
            "proposal_id": proposal_id,
            "profile": "lite",
            "verified": True,
            "status": "LOCAL_FALLBACK_DEGRADED",
            "reason": "Offline/lite profile uses local IDE ask_question gate sign-off.",
        }

    if not resolved_url:
        return {
            **digest_info,
            "proposal_id": proposal_id,
            "profile": clean_profile,
            "verified": False,
            "status": "MISSING_HITL_GATE_URL",
            "reason": "Pass --hitl-url or set AI_SDLC_HITL_URL to verify externalized HITL gate.",
        }

    token = auth_token or os.getenv("AI_SDLC_HITL_TOKEN", "").strip()
    is_iap = False
    iap_aud = ""
    if resolved_url.startswith("https://"):
        try:
            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(_NoRedirect)
            try:
                opener.open(f"{resolved_url}/health", timeout=10)
            except urllib.error.HTTPError as probe_err:
                loc = probe_err.headers.get("Location", "") if probe_err.headers else ""
                m = re.search(r"[?&]client_id=([^&\s]+)", loc)
                if m:
                    is_iap = True
                    iap_aud = m.group(1)
        except (urllib.error.URLError, OSError, ValueError):
            is_iap = False

    if not token and resolved_url.startswith("https://"):
        gcloud_bin = shutil.which("gcloud")
        if gcloud_bin:
            target_aud = iap_aud or resolved_url
            proc = subprocess.run(  # noqa: S603
                [gcloud_bin, "auth", "print-identity-token", f"--audiences={target_aud}"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                proc = subprocess.run(  # noqa: S603
                    [gcloud_bin, "auth", "print-identity-token"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
            if proc.returncode == 0:
                token = proc.stdout.strip()

    parsed_url = urllib.parse.urlparse(resolved_url)
    if parsed_url.scheme not in ("http", "https"):
        return {
            **digest_info,
            "proposal_id": proposal_id,
            "profile": clean_profile,
            "verified": False,
            "status": "INVALID_HITL_URL_SCHEME",
            "reason": f"Only http/https schemes permitted for hitl_url (got {parsed_url.scheme!r})",
        }

    query = urllib.parse.urlencode({"expected_sha256": computed_sha})
    endpoint = f"{resolved_url}/v1/hitl/status/{urllib.parse.quote(proposal_id, safe='')}?{query}"
    headers: Dict[str, str] = {"Accept": "application/json"}
    if token:
        if is_iap:
            headers["Authorization"] = f"Bearer {token}"
        else:
            headers["X-Serverless-Authorization"] = f"Bearer {token}"
            headers["Authorization"] = f"Bearer {os.getenv('HUB_AUTH_TOKEN', '').strip() or 'gcloud-oidc-verified-session'}"

    req = urllib.request.Request(endpoint, headers=headers, method="GET")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
            remote = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        return {
            **digest_info,
            "proposal_id": proposal_id,
            "profile": clean_profile,
            "verified": False,
            "status": f"HTTP_{exc.code}",
            "reason": body[:400],
        }
    except Exception as exc:
        return {
            **digest_info,
            "proposal_id": proposal_id,
            "profile": clean_profile,
            "verified": False,
            "status": "UPSTREAM_UNAVAILABLE_DEGRADED",
            "reason": str(exc),
        }

    approved_sha = str(remote.get("payload_sha256") or "").lower()
    tamper_detected = bool(remote.get("tamper_detected")) or (bool(approved_sha) and approved_sha != computed_sha)
    verified = bool(remote.get("approved")) and not tamper_detected and approved_sha == computed_sha
    status = "TAMPERED_REAPPROVAL_REQUIRED" if tamper_detected else str(remote.get("status") or "UNKNOWN")

    return {
        **digest_info,
        "proposal_id": proposal_id,
        "profile": clean_profile,
        "verified": verified,
        "tamper_detected": tamper_detected,
        "approved_payload_sha256": approved_sha,
        "approver_email": remote.get("approver_email"),
        "status": status,
    }


def validate_inception(repo_root: Path) -> Dict[str, Any]:
    """Check Phase 1 (Inception) artifacts, optional Discovery Docs, and readiness indicators."""
    specs_dir = repo_root / "specs"
    docs_dir = repo_root / "docs"
    disc_mod = _load_discovery_module()
    validate_disc_fn = getattr(disc_mod, "validate_discovery_text", None) if disc_mod else None

    discovery_paths = sorted(
        p for p in (specs_dir / "discovery").glob("*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ) if (specs_dir / "discovery").exists() else []

    discovery_validation: List[Dict[str, Any]] = []
    for dp in discovery_paths:
        if validate_disc_fn is not None:
            res = validate_disc_fn(dp.read_text(encoding="utf-8", errors="ignore"))
            discovery_validation.append({
                "file": str(dp.relative_to(repo_root)),
                "valid": res["valid"],
                "candidate_workload_type": res["candidate_workload_type"],
                "missing_sections": res["missing_sections"],
                "unfilled_placeholders": res["unfilled_placeholders"],
            })
        else:
            discovery_validation.append({"file": str(dp.relative_to(repo_root))})

    baseline_files = [
        p.name for p in (specs_dir / "baseline").glob("*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ] if (specs_dir / "baseline").exists() else []

    arch_docs = [
        p.name for p in docs_dir.glob("*architecture*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ] if docs_dir.exists() else []

    cost_docs = [
        p.name for p in docs_dir.glob("gcp_cost_estimate*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ] if docs_dir.exists() else []

    waf_saif_docs = [
        p.name for p in docs_dir.glob("*waf*saif*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ] if docs_dir.exists() else []

    checks = {
        "specs_directory_exists": specs_dir.exists(),
        "docs_directory_exists": docs_dir.exists(),
        "optional_discovery_docs_found": discovery_validation,
        "baseline_specs_found": baseline_files,
        "architecture_diagrams_found": arch_docs,
        "cost_estimates_found": cost_docs,
        "waf_saif_reviews_found": waf_saif_docs,
    }
    reminders = [
        "If specs/ or docs/ are missing, run: python3 _agents/skills/ai_sdlc/scripts/validate_sdlc_gate.py --init",
        "Optional Pre-Step: If raw transcripts, drawings, emails, or manuals exist, consolidate them into specs/discovery/DISCOVERY-*.md via `requirements-discovery`.",
        "Ingest specs/discovery/DISCOVERY-*.md (if present) + repo context first; then use ask_question to resolve §2.5/§8 blockers, Workload Type, personas, goals, and non-goals.",
        "Confirm runtime topology: Single-Runtime Cloud Run (`cloud_run`) for Regular Apps vs Dual-Runtime (`cloud_run` + `agent_runtime`) for AI Agent / Hybrid Apps.",
        "Confirm Google Cloud WAF 6-Pillar posture (and SAIF 2.0 posture if AI Agent/Hybrid): Pattern 1A ALB+Cloud Armor+IAP, Pattern 1B Direct Cloud Run IAP, or Pattern 2 App OAuth.",
        "Offer companion skills (gcp-well-architected-saif, architecture-diagram, codemender [brownfield], and gcp-cost-estimator) and obtain Gate 1 sign-off via ask_question.",
    ]
    return {
        "phase": "Phase 1: Inception (Intent Framing & Architecture)",
        "status": "READY_FOR_GATE_1_REVIEW" if specs_dir.exists() and docs_dir.exists() else "NEEDS_INIT (--init)",
        "checks": checks,
        "gate_reminders": reminders,
    }


_IGNORED_SCAN_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".hypothesis",
        ".mypy_cache",
        ".ruff_cache",
        ".terraform",
        ".cache",
        ".tox",
        ".nox",
        ".next",
        "~",
        "coverage",
        "dist",
        "build",
        "_agents",
    }
)

_FRONTEND_APP_SUBDIRS = ("frontend", "web", "client", "app", "ui")

_PBT_CODE_PATTERNS = (
    re.compile(r"\bfrom\s+hypothesis\b|\bimport\s+hypothesis\b|@given\s*\("),
    re.compile(r"""['"]fast-check['"]|\bfc\.(assert|property|asyncProperty)\s*\("""),
)


def _is_ignored_dir(dirname: str) -> bool:
    if dirname in _IGNORED_SCAN_DIRS or dirname.endswith(".egg-info"):
        return True
    if dirname.startswith(".") and dirname != ".github":
        return True
    return False


def _iter_repo_files(repo_root: Path) -> List[Path]:
    """Walk `repo_root` skipping virtualenvs, hidden caches, node_modules, terraform, and toolkit metadata."""
    found: List[Path] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if not _is_ignored_dir(d))
        root_path = Path(root)
        for fname in sorted(files):
            found.append(root_path / fname)
    return found


def _parse_test_evidence_report(report_path: Path) -> Dict[str, Any]:
    """Parse JUnit XML or JSON test/eval evidence report (pure stdlib)."""
    rel = report_path.name
    if report_path.suffix.lower() == ".xml":
        try:
            xml_text = report_path.read_text(encoding="utf-8", errors="ignore")
            if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
                return {"file": rel, "format": "junit_xml", "valid_pass": False, "error": "Rejected XML with DOCTYPE/ENTITY"}
            root = ET.fromstring(xml_text)  # noqa: S314
            suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
            tests = sum(int(s.attrib.get("tests", 0)) for s in suites)
            failures = sum(int(s.attrib.get("failures", 0)) for s in suites)
            errors = sum(int(s.attrib.get("errors", 0)) for s in suites)
            skipped = sum(int(s.attrib.get("skipped", 0)) for s in suites)
            passed = max(0, tests - failures - errors - skipped)
            return {
                "file": rel,
                "format": "junit_xml",
                "tests": tests,
                "passed": passed,
                "failures": failures,
                "errors": errors,
                "valid_pass": tests > 0 and failures == 0 and errors == 0,
            }
        except (ET.ParseError, ValueError, OSError) as exc:
            return {"file": rel, "format": "junit_xml", "valid_pass": False, "error": str(exc)}

    try:
        data = json.loads(report_path.read_text(encoding="utf-8", errors="ignore"))
    except (json.JSONDecodeError, OSError) as exc:
        return {"file": rel, "format": "json", "valid_pass": False, "error": str(exc)}

    if not isinstance(data, dict):
        return {"file": rel, "format": "json", "valid_pass": False, "error": "Top-level JSON must be an object"}

    # Support Vitest JSON, pytest-json-report, and custom agent eval JSON reports
    if "numTotalTests" in data:
        total = int(data.get("numTotalTests", 0))
        failed = int(data.get("numFailedTests", 0))
        passed = int(data.get("numPassedTests", max(0, total - failed)))
        ok = bool(data.get("success", failed == 0)) and total > 0 and failed == 0
        return {"file": rel, "format": "vitest_json", "tests": total, "passed": passed, "failures": failed, "valid_pass": ok}

    if "passed" in data and isinstance(data["passed"], bool):
        return {
            "file": rel,
            "format": "eval_or_runner_json",
            "valid_pass": bool(data["passed"]),
            "summary": {k: v for k, v in data.items() if k in ("precision", "groundedness", "saif_block_rate", "returncode", "tests", "failures")},
        }

    total = int(data.get("total", data.get("tests", 0)))
    failures = int(data.get("failures", data.get("failed", 0)))
    errors = int(data.get("errors", 0))
    status = str(data.get("status", "")).upper()
    ok = (status in ("PASS", "PASSED", "OK") or total > 0) and failures == 0 and errors == 0
    return {"file": rel, "format": "json", "tests": total, "failures": failures, "errors": errors, "valid_pass": ok}


def audit_test_and_eval_inventory(repo_root: Path, workload_type: str = "hybrid") -> Dict[str, Any]:
    """Mechanically verify actual unit test files, PBT code (`hypothesis`/`fast-check`), eval runners, and reports."""
    all_files = _iter_repo_files(repo_root)
    unit_test_files: List[str] = []
    pbt_files: List[str] = []
    eval_files: List[str] = []
    evidence_reports: List[Dict[str, Any]] = []

    for p in all_files:
        rel = p.relative_to(repo_root).as_posix()
        lname = p.name.lower()
        parts_lower = [part.lower() for part in p.relative_to(repo_root).parts]

        is_py_test = p.suffix == ".py" and (lname.startswith("test_") or lname.endswith("_test.py"))
        is_js_test = bool(re.search(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$", lname))
        if is_py_test or is_js_test:
            unit_test_files.append(rel)
            text = p.read_text(encoding="utf-8", errors="ignore")
            if any(pat.search(text) for pat in _PBT_CODE_PATTERNS):
                pbt_files.append(rel)

        if "evals" in parts_lower and p.suffix in (".py", ".json", ".jsonl", ".yaml", ".yml"):
            eval_files.append(rel)

        in_report_dir = any(d in parts_lower[:-1] for d in ("artifacts", "reports", "test-results"))
        is_report_name = any(tok in lname for tok in ("junit", "pytest", "vitest", "eval", "test-report", "test_report"))
        if p.suffix.lower() in (".xml", ".json") and (in_report_dir or is_report_name) and not lname.startswith("package"):
            parsed = _parse_test_evidence_report(p)
            parsed["file"] = rel
            evidence_reports.append(parsed)

    requires_evals = workload_type != "regular"
    has_unit_tests = len(unit_test_files) > 0
    has_pbt = len(pbt_files) > 0
    has_evals = (len(eval_files) > 0) if requires_evals else True
    passing_reports = [r for r in evidence_reports if r.get("valid_pass")]
    failing_reports = [r for r in evidence_reports if not r.get("valid_pass")]

    return {
        "workload_type": workload_type,
        "unit_test_files_count": len(unit_test_files),
        "unit_test_files": unit_test_files[:25],
        "pbt_files_count": len(pbt_files),
        "pbt_files": pbt_files[:25],
        "eval_files_count": len(eval_files),
        "eval_files": eval_files[:25] if requires_evals else "N/A (Regular App)",
        "has_unit_tests": has_unit_tests,
        "has_pbt": has_pbt,
        "has_evals": has_evals,
        "evidence_reports": evidence_reports,
        "has_passing_evidence": len(passing_reports) > 0 and len(failing_reports) == 0,
        "inventory_valid": has_unit_tests and has_pbt and has_evals,
    }


def run_local_test_and_eval_suites(repo_root: Path, workload_type: str = "hybrid") -> Dict[str, Any]:
    """Execute real local Unit/PBT/Eval runners and persist evidence reports under `artifacts/`."""
    artifacts_dir = repo_root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    runs: List[Dict[str, Any]] = []

    # 1. Python pytest (Unit + Hypothesis PBT)
    py_tests_exist = any(
        p.suffix == ".py" and (p.name.startswith("test_") or p.name.endswith("_test.py"))
        for p in _iter_repo_files(repo_root)
    )
    if py_tests_exist:
        pytest_bin = repo_root / ".venv" / "bin" / "pytest"
        resolved_pytest = str(pytest_bin) if pytest_bin.exists() else (shutil.which("pytest") or "pytest")
        cmd = [resolved_pytest, "-v", f"--junitxml={artifacts_dir / 'pytest-junit.xml'}"]
        try:
            proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=600)  # noqa: S603
            runs.append({
                "runner": "pytest",
                "command": " ".join(cmd),
                "returncode": proc.returncode,
                "passed": proc.returncode == 0,
                "report": "artifacts/pytest-junit.xml",
                "output_tail": (proc.stdout + "\n" + proc.stderr).strip()[-800:],
            })
        except (OSError, subprocess.SubprocessError) as exc:
            runs.append({"runner": "pytest", "passed": False, "error": str(exc)})

    # 2. Frontend npm run test (Vitest + fast-check PBT) at repo root and first-level app subdirectories
    pkg_candidates: List[Path] = []
    root_pkg = repo_root / "package.json"
    if root_pkg.is_file():
        pkg_candidates.append(root_pkg)
    seen_dirs = {repo_root.resolve()}
    for sub in _FRONTEND_APP_SUBDIRS:
        cand = repo_root / sub / "package.json"
        if cand.is_file() and cand.parent.resolve() not in seen_dirs:
            pkg_candidates.append(cand)
            seen_dirs.add(cand.parent.resolve())
    for child in sorted(repo_root.iterdir()):
        if child.is_dir() and not _is_ignored_dir(child.name):
            cand = child / "package.json"
            if cand.is_file() and cand.parent.resolve() not in seen_dirs:
                pkg_candidates.append(cand)
                seen_dirs.add(cand.parent.resolve())

    npm_bin = shutil.which("npm") or "npm"
    for pkg_json in pkg_candidates:
        pkg_dir = pkg_json.parent
        rel_dir = "." if pkg_dir.resolve() == repo_root.resolve() else pkg_dir.relative_to(repo_root).as_posix()
        report_name = (
            "frontend-test-report.json"
            if rel_dir in (".", "frontend") and len(pkg_candidates) == 1
            else (
                "frontend-test-report.json"
                if rel_dir == "."
                else f"frontend-{re.sub(r'[^a-zA-Z0-9_-]+', '-', rel_dir)}-test-report.json"
            )
        )
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(pkg.get("scripts"), dict) and "test" in pkg["scripts"]:
                test_script = str(pkg["scripts"]["test"])
                cmd = (
                    [npm_bin, "run", "test", "--", "--run"]
                    if ("vitest" in test_script.lower() and "--run" not in test_script.lower() and "vitest run" not in test_script.lower())
                    else [npm_bin, "run", "test"]
                )
                proc = subprocess.run(cmd, cwd=pkg_dir, capture_output=True, text=True, timeout=600)  # noqa: S603
                fe_report = {
                    "runner": "npm_test",
                    "package_dir": rel_dir,
                    "command": " ".join(cmd),
                    "returncode": proc.returncode,
                    "passed": proc.returncode == 0,
                }
                (artifacts_dir / report_name).write_text(json.dumps(fe_report, indent=2), encoding="utf-8")
                runs.append({
                    **fe_report,
                    "report": f"artifacts/{report_name}",
                    "output_tail": (proc.stdout + "\n" + proc.stderr).strip()[-800:],
                })
        except (json.JSONDecodeError, OSError, subprocess.SubprocessError) as exc:
            runs.append({"runner": "npm_test", "package_dir": rel_dir, "passed": False, "error": str(exc)})

    # 3. AI Agent evaluation runner (`evals/run_eval.py`) for AI Agent / Hybrid workloads
    eval_runner = repo_root / "evals" / "run_eval.py"
    if workload_type != "regular" and eval_runner.exists():
        py_bin = repo_root / ".venv" / "bin" / "python"
        cmd = [str(py_bin) if py_bin.exists() else sys.executable, str(eval_runner)]
        try:
            proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, timeout=600)  # noqa: S603
            ev_report = {
                "runner": "agent_eval",
                "command": " ".join(cmd),
                "returncode": proc.returncode,
                "passed": proc.returncode == 0,
            }
            (artifacts_dir / "agent-eval-report.json").write_text(json.dumps(ev_report, indent=2), encoding="utf-8")
            runs.append({**ev_report, "report": "artifacts/agent-eval-report.json", "output_tail": (proc.stdout + "\n" + proc.stderr).strip()[-800:]})
        except (OSError, subprocess.SubprocessError) as exc:
            runs.append({"runner": "agent_eval", "passed": False, "error": str(exc)})

    return {
        "executed": len(runs) > 0,
        "all_passed": len(runs) > 0 and all(r.get("passed") is True for r in runs),
        "runs": runs,
    }


def _strip_comments_and_echo_lines(text: str) -> str:
    """Remove YAML/shell comment lines and no-op `echo`/`printf` statements before checking real invocations."""
    kept: List[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Strip whole-line echo/printf statements (including YAML list item form `- "echo ..."` or `- 'echo ...'`)
        unquoted = stripped.lstrip("- ").strip().strip("'\"")
        if re.match(r"^(echo|printf)\b", unquoted, re.IGNORECASE):
            continue
        # Strip inline `echo ...` clauses inside `-c '...'` single-line commands
        cleaned = re.sub(r"""\b(?:echo|printf)\s+(?:"[^"]*"|'[^']*'|[^;&|\n]+)""", "", raw_line, flags=re.IGNORECASE)
        kept.append(cleaned)
    return "\n".join(kept)


def audit_gcloudignore(repo_root: Path) -> List[str]:
    """Check `.gcloudignore` for patterns that break Cloud Build HITL SHA-256, config tests, or spec sync."""
    gi_path = repo_root / ".gcloudignore"
    if not gi_path.is_file():
        return []
    errors: List[str] = []
    specs_ignored = False
    env_example_ignored = False
    for raw in gi_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pat = line[1:].strip() if negated else line
        norm = pat.lstrip("/").rstrip("/")

        if norm in ("specs", "specs/*", "specs/**"):
            specs_ignored = not negated
        if norm in (".env.example", ".env.*", ".env*", "*.env.example"):
            if negated and norm == ".env.example":
                env_example_ignored = False
            elif not negated:
                env_example_ignored = True

    if specs_ignored:
        errors.append(
            ".gcloudignore excludes 'specs/' (breaks Cloud Build HITL SHA-256 verification and POST /v1/specs/sync; "
            "exclude 'specs/' in .dockerignore instead)."
        )
    if env_example_ignored:
        errors.append(
            ".gcloudignore excludes '.env.example' (e.g. via '.env.*' without '!.env.example'), "
            "which breaks configuration unit tests in Cloud Build."
        )
    return errors


def audit_cloudbuild_yaml(repo_root: Path, workload_type: str = "hybrid") -> Dict[str, Any]:
    """Verify `cloudbuild.yaml` and `.gcloudignore` enforce SLSA L3, Cloud Logging, real tests/evals, HITL, and spec sync."""
    cb_path = repo_root / "cloudbuild.yaml"
    if not cb_path.exists():
        return {
            "exists": False,
            "valid": False,
            "errors": ["Missing cloudbuild.yaml at repository root (all CI/CD builds must run via --config=cloudbuild.yaml)."],
            "warnings": [],
        }

    text = cb_path.read_text(encoding="utf-8", errors="ignore")
    active_text = _strip_comments_and_echo_lines(text)
    errors: List[str] = []
    warnings: List[str] = []

    if not re.search(r"requestedVerifyOption\s*:\s*VERIFIED\b", active_text):
        errors.append("cloudbuild.yaml missing SLSA Level 3 provenance option: `requestedVerifyOption: VERIFIED`.")

    if re.search(r"logging\s*:\s*LEGACY\b", active_text):
        errors.append("cloudbuild.yaml uses prohibited `logging: LEGACY`; require `logging: CLOUD_LOGGING_ONLY`.")
    elif not (
        re.search(r"logging\s*:\s*CLOUD_LOGGING_ONLY\b", active_text)
        or re.search(r"defaultLogsBucketBehavior\s*:\s*REGIONAL_USER_OWNED_BUCKET\b", active_text)
    ):
        errors.append("cloudbuild.yaml missing `logging: CLOUD_LOGGING_ONLY` (or `defaultLogsBucketBehavior: REGIONAL_USER_OWNED_BUCKET`).")

    if not re.search(r"\b(pytest|vitest|npm\s+(run\s+)?test|go\s+test|cargo\s+test|mvn\s+test)\b", active_text):
        errors.append("cloudbuild.yaml does not invoke any automated test suite (`pytest`, `vitest`, `npm run test`, etc.).")

    if workload_type != "regular" and not re.search(r"(evals/|agents-cli\s+eval|run_eval\.py)", active_text):
        errors.append("AI Agent / Hybrid cloudbuild.yaml missing agent evaluation step (`evals/run_eval.py` or `agents-cli eval`).")

    # Detect stubbed HITL gate check (checking non-empty env var or echo without calling --verify-hitl-gate or /v1/hitl/)
    has_hitl_mention = bool(re.search(r"hitl", text, re.IGNORECASE))
    has_real_hitl_verify = bool(
        re.search(r"--verify-hitl-gate", active_text)
        or (
            re.search(r"/v1/hitl/(?:status|verify)", active_text)
            and re.search(r"\b(curl|urllib\.request|httpx|requests|GET|POST)\b", active_text)
        )
    )
    if has_hitl_mention and not has_real_hitl_verify:
        errors.append("cloudbuild.yaml HITL gate step is stubbed (must run `validate_sdlc_gate.py --verify-hitl-gate` or query `/v1/hitl/status`).")

    # Detect stubbed Spanner spec sync (ignoring comments and `echo` lines; require actual script/HTTP invocation)
    has_sync_mention = bool(re.search(r"(sync[-_ ]?specs|spanner[-_ ]?sync|/v1/specs/sync)", text, re.IGNORECASE))
    has_real_spec_sync = bool(
        re.search(r"\bsync-specs\.sh\b", active_text)
        or (
            "/v1/specs/sync" in active_text
            and re.search(r"\b(curl|urllib\.request|httpx|requests\.post|POST)\b", active_text)
        )
    )
    if has_sync_mention and not has_real_spec_sync:
        errors.append(
            "cloudbuild.yaml spec-sync step is stubbed (ignoring echo/comments, no real HTTP POST to `/v1/specs/sync` or `sync-specs.sh` invocation found)."
        )

    errors.extend(audit_gcloudignore(repo_root))

    if not re.search(r"(ruff|mypy|semgrep|trivy|cm\s+find|codemender)", active_text, re.IGNORECASE):
        warnings.append("cloudbuild.yaml has no SAST / static security linter step (CodeMender `cm find` or `ruff --select S` / `trivy`).")
    if not re.search(r"(list-vulnerabilities|trivy\s+image|grype|artifact.*vulnerabilit)", active_text, re.IGNORECASE):
        warnings.append("cloudbuild.yaml has no Artifact Analysis CVE vulnerability scan step (`gcloud artifacts docker images list-vulnerabilities`).")
    if not re.search(r"(/healthz|/health\b)", active_text):
        warnings.append("cloudbuild.yaml has no post-deploy live `/healthz` smoke test step.")

    return {
        "exists": True,
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }


def validate_execution(
    repo_root: Path,
    *,
    require_test_evidence: bool = False,
    run_tests: bool = False,
) -> Dict[str, Any]:
    """Check Phase 2 (Execution / SDD) specifications, workload-aware WAF/SAIF audit, and plan reports."""
    features_dir = repo_root / "specs" / "features"
    plan_dir = repo_root / "specs" / "plan"
    waf_mod = _load_waf_saif_module()
    scan_waf_saif = getattr(waf_mod, "scan_text", None) if waf_mod else None
    detect_wtype = getattr(waf_mod, "detect_workload_type", None) if waf_mod else None

    feature_specs = sorted(
        p for p in features_dir.glob("*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ) if features_dir.exists() else []

    progress_reports = sorted(
        p for p in plan_dir.glob("*.md")
        if p.is_file() and p.name.lower() != "readme.md"
    ) if plan_dir.exists() else []

    spec_validation: List[Dict[str, Any]] = []
    for spec_path in feature_specs:
        content = spec_path.read_text(encoding="utf-8", errors="ignore")
        workload_type = detect_wtype(content) if detect_wtype else "hybrid"
        requires_saif = workload_type != "regular"

        missing_sections = [
            sec for sec in REQUIRED_SDD_SECTIONS
            if sec.lower() not in content.lower()
        ]
        unfilled_placeholders = find_unfilled_sdd_placeholders(content)
        has_unit_tests = "unit test" in content.lower()
        has_pbt = "property-based test" in content.lower() or "pbt" in content.lower()
        has_waf = "well-architected" in content.lower() or "sustainability" in content.lower()
        has_saif = ("saif" in content.lower() or "model armor" in content.lower()) if requires_saif else True

        waf_saif_audit = None
        no_waf_conflicts = True
        if scan_waf_saif is not None:
            passed_ws, warnings_ws, errors_ws = scan_waf_saif(content, workload_type=workload_type)
            no_waf_conflicts = len(errors_ws) == 0
            waf_saif_audit = {
                "workload_type": workload_type,
                "passed_count": len(passed_ws),
                "warnings": warnings_ws,
                "conflicts": errors_ws,
            }

        spec_validation.append({
            "file": str(spec_path.relative_to(repo_root)),
            "workload_type": workload_type,
            "missing_sections": missing_sections,
            "unfilled_placeholders": unfilled_placeholders,
            "defines_unit_tests": has_unit_tests,
            "defines_property_based_tests": has_pbt,
            "defines_waf_6_pillars": has_waf,
            "defines_saif_controls": has_saif if requires_saif else "N/A (Regular App)",
            "chained_waf_saif_audit": waf_saif_audit,
            "valid": (
                len(missing_sections) == 0
                and len(unfilled_placeholders) == 0
                and has_unit_tests
                and has_pbt
                and has_waf
                and has_saif
                and no_waf_conflicts
            ),
        })

    all_specs_valid = len(spec_validation) > 0 and all(s["valid"] for s in spec_validation)
    has_progress_report = len(progress_reports) > 0
    ws_workload_type = (
        "regular"
        if spec_validation and all(s["workload_type"] == "regular" for s in spec_validation)
        else "hybrid"
    )
    execution_run = run_local_test_and_eval_suites(repo_root, workload_type=ws_workload_type) if run_tests else None
    test_eval_audit = audit_test_and_eval_inventory(repo_root, workload_type=ws_workload_type)

    tests_ok = True
    if run_tests:
        tests_ok = bool(
            test_eval_audit["inventory_valid"]
            and execution_run is not None
            and execution_run["all_passed"]
        )
    elif require_test_evidence:
        tests_ok = bool(test_eval_audit["inventory_valid"] and test_eval_audit["has_passing_evidence"])

    passed = all_specs_valid and has_progress_report and tests_ok
    if passed:
        status = "PASSED"
    elif not (all_specs_valid and has_progress_report):
        status = "INCOMPLETE_SDD_ARTIFACTS"
    else:
        status = "MISSING_OR_FAILING_TEST_EVIDENCE"

    return {
        "phase": "Phase 2: Execution (Spec-Driven Development Cycle)",
        "status": status,
        "checks": {
            "feature_specs_count": len(feature_specs),
            "feature_specs_validation": spec_validation,
            "progress_reports_found": [str(p.relative_to(repo_root)) for p in progress_reports],
            "mechanical_test_and_eval_audit": test_eval_audit,
            **({"test_execution_results": execution_run} if execution_run is not None else {}),
        },
        "gate_reminders": [
            "Analyze requirements/codebase first and use ask_question to complete all required sections of sdd-template.md (Document Control + Sections 1–10; zero TBD or [e.g., ...] placeholders).",
            "Ensure Document Control selects a single Workload Type (`Regular App`, `AI Agent`, or `Hybrid`) and omits `[AI-Agent Only]` items for Regular Apps.",
            "Before GATE_2_OPERATION, run `validate_sdlc_gate.py --phase execution --run-tests` to mechanically verify Unit Tests, Hypothesis/fast-check PBT, and Agent Evals and bind artifacts/*.xml|json into the gate SHA-256.",
            "Ensure any test or agent eval failures were resolved via the Mandatory 4-Step RCA Protocol (Rule 13).",
            "Ensure SDD in specs/features/ is synchronized with code (Zero Spec Drift) and specs/plan/ (Section 10) is updated.",
            "Obtain explicit Gate 2 sign-off via open_phase_gate + get_hitl_approval_status before entering Phase 3 (Operation).",
        ],
    }


def audit_codemender_reports(repo_root: Path) -> Dict[str, Any]:
    """Inspect `docs/codemender-*.md` content so failed scans or open Critical/High findings fail closed."""
    docs_dir = repo_root / "docs"
    report_paths = sorted(p for p in docs_dir.glob("codemender-*.md") if p.is_file()) if docs_dir.exists() else []
    if not report_paths:
        return {
            "reports_found": [],
            "valid": False,
            "errors": ["Missing docs/codemender-*.md SAST audit report."],
        }

    errors: List[str] = []
    valid_completed = 0
    for rp in report_paths:
        rel = rp.relative_to(repo_root).as_posix()
        text = rp.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"\*\*Status:\*\*\s*(?:FAILED|COMPLETED WITH WARNINGS)", text, re.IGNORECASE):
            errors.append(f"{rel}: CodeMender scan did not complete cleanly (FAILED / COMPLETED WITH WARNINGS).")
            continue
        if re.search(r"Scanner Exit Code:\*\*\s*`[1-9]\d*`", text):
            errors.append(f"{rel}: CodeMender exited with non-zero status code.")
            continue
        if re.search(r"cm:\s*command not found|Executable not found on PATH:\s*cm", text, re.IGNORECASE) and "SAST_MODE=FALLBACK_STATIC" not in text:
            errors.append(f"{rel}: CodeMender binary 'cm' was missing during scan (invalid 0-finding pass).")
            continue
        # Check table rows for unaddressed OPEN CRITICAL / HIGH findings
        for line in text.splitlines():
            if "|" in line and re.search(r"\b(CRITICAL|HIGH)\b", line) and re.search(r"\bOPEN\b", line, re.IGNORECASE):
                errors.append(f"{rel}: unaddressed OPEN CRITICAL/HIGH finding row detected.")
                break
        valid_completed += 1

    return {
        "reports_found": [p.relative_to(repo_root).as_posix() for p in report_paths],
        "valid_reports_count": valid_completed,
        "valid": valid_completed > 0 and len(errors) == 0,
        "errors": errors,
    }


def validate_operation(repo_root: Path, *, run_tests: bool = False) -> Dict[str, Any]:
    """Check Phase 3 (Operation) SAST reports, workload-aware WAF/SAIF audit, unified .env, deployment manifests, and Git state."""
    features_dir = repo_root / "specs" / "features"
    codemender_audit = audit_codemender_reports(repo_root)
    codemender_reports = codemender_audit["reports_found"]

    env_files_checked: Dict[str, Any] = {}
    for env_name in [".env.example", ".env"]:
        env_path = repo_root / env_name
        if env_path.exists():
            text = env_path.read_text(encoding="utf-8", errors="ignore")
            env_files_checked[env_name] = {
                "exists": True,
                "has_nonprod_block": "NONPROD_" in text,
                "has_prod_block": "PROD_" in text,
            }
        else:
            env_files_checked[env_name] = {"exists": False}

    waf_mod = _load_waf_saif_module()
    scan_waf_saif = getattr(waf_mod, "scan_text", None) if waf_mod else None
    detect_wtype = getattr(waf_mod, "detect_workload_type", None) if waf_mod else None

    # Determine workspace workload type from specs/features/*.md (default 'hybrid' if none exist)
    ws_workload_type = "hybrid"
    if features_dir.exists() and detect_wtype is not None:
        spec_files = [
            p for p in features_dir.glob("*.md")
            if p.is_file() and p.name.lower() != "readme.md"
        ]
        if spec_files:
            detected_types = {detect_wtype(p.read_text(encoding="utf-8", errors="ignore")) for p in spec_files}
            ws_workload_type = "regular" if detected_types == {"regular"} else "hybrid"

    deployment_artifacts = {
        "workload_type": ws_workload_type,
        "agents_cli_manifest": (repo_root / "agents-cli-manifest.yaml").exists() if ws_workload_type != "regular" else "N/A (Regular App)",
        "cloudbuild_yaml": (repo_root / "cloudbuild.yaml").exists(),
        "terraform_dir": (repo_root / "terraform").exists(),
    }
    cloudbuild_audit = audit_cloudbuild_yaml(repo_root, workload_type=ws_workload_type)
    op_test_run = run_local_test_and_eval_suites(repo_root, workload_type=ws_workload_type) if run_tests else None
    test_eval_audit = audit_test_and_eval_inventory(repo_root, workload_type=ws_workload_type)

    waf_saif_workspace_audit: Dict[str, Any] = {"available": scan_waf_saif is not None}
    no_waf_conflicts = True
    if scan_waf_saif is not None:
        project_files = [
            p for p in _iter_repo_files(repo_root)
            if p.suffix in (".md", ".py", ".tf", ".yaml", ".yml")
        ]
        combined = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in sorted(project_files))
        passed_ws, warnings_ws, errors_ws = scan_waf_saif(combined, workload_type=ws_workload_type)
        no_waf_conflicts = len(errors_ws) == 0
        waf_saif_workspace_audit = {
            "workload_type": ws_workload_type,
            "scanned_files_count": len(project_files),
            "passed_count": len(passed_ws),
            "warnings_count": len(warnings_ws),
            "conflicts": errors_ws,
        }

    git_info: Dict[str, Any] = {"is_git_repo": False}
    git_bin = shutil.which("git")
    try:
        branch_proc = subprocess.run(  # noqa: S603
            [git_bin or "git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        status_proc = subprocess.run(  # noqa: S603
            [git_bin or "git", "status", "--porcelain"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if branch_proc.returncode == 0:
            git_info = {
                "is_git_repo": True,
                "active_branch": branch_proc.stdout.strip(),
                "working_tree_clean": len(status_proc.stdout.strip()) == 0,
                "uncommitted_entries_count": len(status_proc.stdout.strip().splitlines()) if status_proc.stdout.strip() else 0,
            }
    except Exception as exc:
        git_info["error"] = str(exc)

    tests_ready = bool(
        test_eval_audit["inventory_valid"]
        and (op_test_run["all_passed"] if op_test_run is not None else test_eval_audit["has_passing_evidence"])
    )
    ready = bool(
        codemender_audit["valid"]
        and git_info.get("working_tree_clean")
        and no_waf_conflicts
        and cloudbuild_audit["valid"]
        and tests_ready
    )
    return {
        "phase": "Phase 3: Operation (Repository Integration & Deployment)",
        "status": "READY" if ready else "PENDING_OPERATIONAL_GATES",
        "checks": {
            "codemender_sast_reports": codemender_reports,
            "codemender_sast_audit": codemender_audit,
            "chained_waf_saif_workspace_audit": waf_saif_workspace_audit,
            "unified_env_validation": env_files_checked,
            "deployment_manifests": deployment_artifacts,
            "cloudbuild_pipeline_audit": cloudbuild_audit,
            "mechanical_test_and_eval_audit": test_eval_audit,
            **({"test_execution_results": op_test_run} if op_test_run is not None else {}),
            "git_repository_state": git_info,
        },
        "gate_reminders": [
            "Verify CodeMender SAST (cm find, cm verify, cm fix) shows zero unaddressed High/Critical vulnerabilities.",
            "Verify chained Google Cloud WAF [& SAIF] audit (validate_waf_saif.py) shows zero conflicts.",
            "Verify real Unit Tests, PBT (`hypothesis`/`fast-check`), and Agent Evals passed with reports under `artifacts/` (add `artifacts/` to `.gitignore` so test reports never dirty `working_tree_clean`).",
            "Verify non-stubbed `cloudbuild.yaml` (`requestedVerifyOption: VERIFIED`, `logging: CLOUD_LOGGING_ONLY`, real HITL & `/v1/specs/sync`, starter template at `_agents/skills/ai_sdlc/examples/cloudbuild.app-template.yaml`) — NEVER bypass via `gcloud builds submit --tag`.",
            "Verify `.gcloudignore` keeps `specs/` and `.env.example` (`!.env.example`) available to Cloud Build while `.dockerignore` excludes them from container images.",
            "Verify clean Git working tree on target branch (PR-only merge to `main`/`prod`).",
            "Execute Cloud Build (`gcloud builds submit --config=cloudbuild.yaml`) & Terraform Infra Manager deploy, live `/healthz` smoke test, and Speed-1 Spanner spec sync.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Scaffold AI-SDLC Workspace & Validate Phase Gates")
    parser.add_argument(
        "--init",
        action="store_true",
        help="Scaffold specs/ and docs/ directories into the project root from _agents/skills/ai_sdlc/examples/",
    )
    parser.add_argument(
        "--phase",
        choices=["inception", "execution", "operation", "all"],
        default=None,
        help="Target AI-SDLC phase to validate (defaults to 'all' when --init is not passed)",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to repository root (defaults to auto-detected project root)",
    )
    parser.add_argument(
        "--compute-gate-hash",
        choices=list(VALID_HITL_GATES),
        default=None,
        help="Compute canonical tamper-evident payload_sha256 for the given AI-SDLC inter-phase gate",
    )
    parser.add_argument(
        "--verify-hitl-gate",
        choices=list(VALID_HITL_GATES),
        default=None,
        help="Verify tamper-evident externalized HITL gate approval against hitl_policy_gate (fail-closed exit 1)",
    )
    parser.add_argument(
        "--proposal-id",
        default="",
        help="HITL proposal ID to verify when using --verify-hitl-gate",
    )
    parser.add_argument(
        "--hitl-url",
        default="",
        help="Externalized HITL Policy Gate base URL (or AI_SDLC_HITL_URL)",
    )
    parser.add_argument(
        "--profile",
        choices=["lite", "standard", "sovereign"],
        default=os.getenv("TOOLKIT_PROFILE", "standard"),
        help="Toolkit strictness profile (lite|standard|sovereign)",
    )
    parser.add_argument(
        "--require-test-evidence",
        action="store_true",
        help="Mechanically require Unit tests, PBT (`hypothesis`/`fast-check`), Agent Evals (if AI/Hybrid), and passing test/eval reports under artifacts/",
    )
    parser.add_argument(
        "--run-tests",
        action="store_true",
        help="Execute local Unit, PBT, and Agent Eval suites and write evidence reports under artifacts/ (implies --require-test-evidence)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero (1) if any validated phase gate does not pass",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as formatted JSON",
    )
    args = parser.parse_args()

    skill_dir = Path(__file__).resolve().parents[1]
    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[4]

    if args.compute_gate_hash:
        digest = compute_gate_payload_sha256(repo_root, args.compute_gate_hash)
        if args.json:
            print(json.dumps(digest, indent=2))
        else:
            print(f"[{digest['gate_stage']}] payload_sha256={digest['payload_sha256']} ({digest['artifact_count']} files)")
            for p in digest["artifact_paths"]:
                print(f"  - {p}")
        return

    if args.verify_hitl_gate:
        if not args.proposal_id and args.profile != "lite":
            print("[FAIL] --proposal-id is required with --verify-hitl-gate", file=sys.stderr)
            raise SystemExit(1)
        res = verify_external_hitl_gate(
            repo_root=repo_root,
            gate_stage=args.verify_hitl_gate,
            proposal_id=args.proposal_id or f"LITE-{args.verify_hitl_gate}",
            hitl_url=args.hitl_url,
            profile=args.profile,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(
                f"[{res['gate_stage']}] proposal={res['proposal_id']} status={res['status']} "
                f"verified={res['verified']} sha256={res['payload_sha256']}"
            )
            if not res["verified"]:
                print(f"  Detail: {res.get('reason') or 'Gate is not approved for current artifact hash'}", file=sys.stderr)
        raise SystemExit(0 if res["verified"] else 1)

    init_res = None
    if args.init:
        init_res = scaffold_workspace(repo_root, skill_dir)
        if args.phase is None:
            if args.json:
                print(json.dumps(init_res, indent=2))
            else:
                print(f"=== {init_res['action']} ===")
                print(f"Repository Root:  {init_res['repo_root']}")
                print(f"Source Templates: {init_res['source_templates']}")
                print(f"Created Files ({len(init_res['created_files'])}):")
                for f in init_res["created_files"]:
                    print(f"  + {f}")
                if init_res["skipped_existing_files"]:
                    print(f"Skipped Existing Files ({len(init_res['skipped_existing_files'])}):")
                    for f in init_res["skipped_existing_files"]:
                        print(f"  = {f}")
            return
        elif not args.json:
            print(f"=== {init_res['action']} ===")
            print(f"Repository Root:  {init_res['repo_root']}")
            print(f"Created {len(init_res['created_files'])} files, skipped {len(init_res['skipped_existing_files'])} existing files.\n")

    target_phase = args.phase or "all"
    results: List[Dict[str, Any]] = []
    if target_phase in ("inception", "all"):
        results.append(validate_inception(repo_root))
    if target_phase in ("execution", "all"):
        results.append(
            validate_execution(
                repo_root,
                require_test_evidence=args.require_test_evidence,
                run_tests=args.run_tests,
            )
        )
    if target_phase in ("operation", "all"):
        results.append(validate_operation(repo_root, run_tests=args.run_tests))

    passing_statuses = {"READY_FOR_GATE_1_REVIEW", "PASSED", "READY"}
    all_passed = all(r.get("status") in passing_statuses for r in results)

    if args.json:
        payload: Dict[str, Any] = {"repo_root": str(repo_root), "all_passed": all_passed, "validations": results}
        if init_res is not None:
            payload["initialization"] = init_res
        print(json.dumps(payload, indent=2))
        if (args.strict or args.run_tests or args.require_test_evidence) and not all_passed:
            raise SystemExit(1)
        return

    print(f"=== AI-SDLC Gate Validation Report ({repo_root}) ===")
    for res in results:
        print(f"\n[{res['phase']}] -> Status: {res['status']}")
        print("  Checks:")
        for k, v in res["checks"].items():
            print(f"    - {k}: {v}")
        print("  Gate Requirements & Reminders:")
        for rem in res["gate_reminders"]:
            print(f"    * {rem}")
    if (args.strict or args.run_tests or args.require_test_evidence) and not all_passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
