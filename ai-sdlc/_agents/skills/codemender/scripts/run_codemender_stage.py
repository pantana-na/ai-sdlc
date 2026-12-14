#!/usr/bin/env python3
"""
CodeMender Stage Orchestrator & Report Generator (`run_codemender_stage.py`).
Hardened helper utility for the CodeMender Gemini Skill:
  - Strictly uses `subprocess.run(..., shell=False)` with list arguments (zero shell injection)
  - Validates `finding_id` (`^[a-zA-Z0-9_-]{4,64}$`) and verifies `target_path` exists on disk
  - Fails closed (`exit 1`) when `cm` CLI is missing or returns non-zero (never fabricates "0 findings")

Usage:
  python3 run_codemender_stage.py preflight [--project PROJECT_ID]
  python3 run_codemender_stage.py find <target_path> [--project PROJECT_ID] [--docs-dir DOCS_DIR] [--context TEXT]
  python3 run_codemender_stage.py verify <finding_id> [--project PROJECT_ID] [--docs-dir DOCS_DIR]
  python3 run_codemender_stage.py fix <finding_id> [--project PROJECT_ID] [--docs-dir DOCS_DIR]
  python3 run_codemender_stage.py summary [--docs-dir DOCS_DIR]
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

_FINDING_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,64}$")
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,62}$")


def validate_finding_id(finding_id: str) -> str:
    """Strictly validate finding_id to prevent flag/argument injection."""
    clean = (finding_id or "").strip()
    if not _FINDING_ID_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid finding_id {finding_id!r}: must match ^[a-zA-Z0-9_-]{{4,64}}$"
        )
    return clean


def validate_project_id(project_id: str | None) -> str | None:
    if project_id is None or not str(project_id).strip():
        return None
    clean = str(project_id).strip()
    if not _PROJECT_ID_RE.fullmatch(clean):
        raise ValueError(f"Invalid GCP project_id {project_id!r}")
    return clean


def validate_target_path(target_path: str) -> str:
    """Validate that `target_path` is a real local path and never a shell metacharacter payload."""
    clean = (target_path or "").strip()
    if not clean or clean.startswith("-"):
        raise ValueError(f"Invalid target_path {target_path!r}: cannot be empty or start with '-'")
    if re.search(r"[;&|`$<>()\n\r]", clean):
        raise ValueError(f"Rejected unsafe characters in target_path {target_path!r}")
    p = Path(clean)
    if not p.exists():
        raise FileNotFoundError(f"Target path does not exist: {clean}")
    return str(p)


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, cwd: str | None = None, timeout: int = 300) -> tuple[int, str, str]:
    """Execute command as an argv list strictly with `shell=False`."""
    if not isinstance(cmd, list) or not cmd or not all(isinstance(part, str) for part in cmd):
        raise TypeError("run_cmd requires a non-empty list[str] argv (shell=True is prohibited)")

    resolved_bin = shutil.which(cmd[0])
    if resolved_bin is None:
        return 127, "", f"Executable not found on PATH: {cmd[0]}"

    full_env = os.environ.copy()
    if env:
        full_env.update(env)

    try:
        proc = subprocess.run(  # noqa: S603 - resolved binary with shell=False
            [resolved_bin, *cmd[1:]],
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=full_env,
            cwd=cwd,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        return -1, "", f"Command timed out after {timeout}s: {exc}"


def check_preflight(project_id: str | None = None) -> dict[str, Any]:
    """Perform preflight checks for CodeMender."""
    proj_validated = validate_project_id(project_id)
    results: dict[str, Any] = {
        "cm_cli": False,
        "cm_version": None,
        "gcloud_cli": False,
        "active_account": None,
        "adc_token": False,
        "project_id": None,
        "git_repo": False,
        "errors": [],
    }

    cm_path = shutil.which("cm")
    if cm_path:
        results["cm_cli"] = True
        code, out, _ = run_cmd(["cm", "--version"])
        if code == 0:
            results["cm_version"] = out.strip()
    else:
        results["errors"].append("CodeMender CLI ('cm') is not installed or not in PATH.")

    if shutil.which("gcloud"):
        results["gcloud_cli"] = True
        code, out, _ = run_cmd(["gcloud", "config", "get-value", "account"])
        if code == 0 and out.strip():
            results["active_account"] = out.strip()
        else:
            results["errors"].append("No active gcloud account found. Run: gcloud config set account <email>")
    else:
        results["errors"].append("gcloud CLI is not installed or not in PATH.")

    code, _, _ = run_cmd(["gcloud", "auth", "application-default", "print-access-token"])
    if code == 0:
        results["adc_token"] = True
    else:
        results["errors"].append("Application Default Credentials (ADC) not configured. Run: gcloud auth application-default login")

    proj = proj_validated or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("CLOUDSDK_CORE_PROJECT")
    if not proj and results["gcloud_cli"]:
        code, out, _ = run_cmd(["gcloud", "config", "get-value", "project"])
        if code == 0 and out.strip():
            proj = out.strip()
    results["project_id"] = proj
    if not proj:
        results["errors"].append("Target Google Cloud Project ID is not specified.")

    code, _, _ = run_cmd(["git", "rev-parse", "--is-inside-work-tree"])
    if code == 0:
        results["git_repo"] = True
    else:
        results["errors"].append("Current directory is not a Git repository. CodeMender requires Git for state management.")

    return results


def get_state_db_findings() -> list[dict[str, Any]]:
    """Extract findings directly from ~/.codemender/state.db if available."""
    db_path = Path.home() / ".codemender" / "state.db"
    findings: list[dict[str, Any]] = []
    if not db_path.exists():
        return findings

    try:
        conn = sqlite3.connect(str(db_path))
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = [row[0] for row in cursor.fetchall()]

        if "findings" in tables:
            cursor.execute("SELECT id, severity, title, file_path, status, details FROM findings ORDER BY severity DESC;")
            for row in cursor.fetchall():
                findings.append(
                    {
                        "id": row[0],
                        "severity": row[1],
                        "title": row[2],
                        "file": row[3],
                        "status": row[4],
                        "details": row[5] if len(row) > 5 else "",
                    }
                )
        conn.close()
    except Exception as exc:
        print(f"[WARN] Error reading state.db: {exc}", file=sys.stderr)

    return findings


def extract_session_id_from_output(output: str) -> str | None:
    """Extract the CodeMender session ID from verbose CLI output."""
    for pat in (
        r"(?:session|operation|request)=([A-Za-z0-9_-]{16,})",
        r"Session ID:\s*([A-Za-z0-9_-]{16,})",
    ):
        m = re.search(pat, output)
        if m:
            return m.group(1)
    return None


def get_cm_report_findings(session_id: str | None = None) -> list[dict[str, Any]]:
    """Fetch structured findings via `cm report --format json`, optionally scoped to `session_id`."""
    if shutil.which("cm") is None:
        return []
    code, stdout, _ = run_cmd(["cm", "report", "--format", "json"], timeout=60)
    if code != 0 or not stdout.strip():
        return []
    try:
        start = stdout.index("[")
        raw_items = json.loads(stdout[start:])
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(raw_items, list):
        return []

    findings: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        if session_id and str(item.get("SessionID") or "") != session_id:
            continue
        fid = str(item.get("FindingID") or "").strip()
        if not fid:
            continue
        file_path = str(item.get("FilePath") or "Unknown")
        start_line = item.get("StartLine")
        end_line = item.get("EndLine")
        loc = f"{file_path}:{start_line}-{end_line}" if start_line and end_line else file_path
        findings.append(
            {
                "id": fid[:8],
                "full_id": fid,
                "severity": str(item.get("Severity") or "UNKNOWN").upper(),
                "status": str(item.get("Status") or "OPEN").upper(),
                "file": loc,
                "title": f"{item.get('VulnID', '')}: {item.get('Title', 'Untitled')}".lstrip(": "),
            }
        )
    return findings


def parse_findings_from_text(output_text: str) -> list[dict[str, Any]]:
    """Fallback parser strictly matching CodeMender's `Saved new finding:` lines (ignores debug tool-call noise)."""
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    saved_re = re.compile(
        r"Saved new finding:\s+([a-f0-9-]{8,36})\s+[—-]+\s+(.+?)\s+\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]",
        re.IGNORECASE,
    )
    for line in output_text.splitlines():
        m = saved_re.search(line)
        if not m:
            continue
        fid = m.group(1)[:8]
        if fid in seen_ids:
            continue
        seen_ids.add(fid)
        findings.append(
            {
                "id": fid,
                "full_id": m.group(1),
                "severity": m.group(3).upper(),
                "status": "OPEN",
                "file": "See cm report",
                "title": m.group(2).strip(),
            }
        )
    return findings


def write_report(filepath: Path | str, content: str) -> None:
    """Write report to file and ensure parent directories exist."""
    p = Path(filepath)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    print(f"Report written: {p.resolve()}")


def execute_find(
    target_path: str,
    project_id: str | None,
    docs_dir: str,
    context: str | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    """Execute CodeMender scan fail-closed and generate docs/codemender-01-vulnerability-scan-report.md."""
    safe_target = validate_target_path(target_path)
    safe_project = validate_project_id(project_id)
    env: dict[str, str] = {}
    if safe_project:
        env["GOOGLE_CLOUD_PROJECT"] = safe_project
        env["CLOUDSDK_CORE_PROJECT"] = safe_project

    if shutil.which("cm") is None:
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        fail_report = f"""# CodeMender Stage 1: Vulnerability Discovery & Scan Report

- **Timestamp:** {now_str}
- **Target Path:** `{safe_target}`
- **Stage:** Phase 1 — Discovery (`cm find`)
- **Status:** FAILED (exit 127)
- **Scanner Exit Code:** `127`

> [!CAUTION]
> **Scan Failed (Fail-Closed):** CodeMender CLI (`cm`) is not installed or not on `PATH`.
> Zero findings were NOT verified. Install `cm` and re-run before Phase 3 release.
"""
        write_report(Path(docs_dir) / "codemender-01-vulnerability-scan-report.md", fail_report)
        raise RuntimeError(
            "CodeMender CLI ('cm') is not installed or not on PATH. "
            "Refusing to emit a passing 0-findings report (fail-closed)."
        )

    argv = ["cm", "find", safe_target, "-y", "--bypass-warning", "--verbose"]
    if context and context.strip():
        argv.extend(["-c", context.strip()])

    code, stdout, stderr = run_cmd(argv, env=env, timeout=1200)
    full_output = (stdout + "\n" + stderr).strip()
    session_id = extract_session_id_from_output(full_output)
    findings: list[dict[str, Any]] = []
    if code == 0:
        findings = get_cm_report_findings(session_id=session_id)
        if not findings:
            findings = parse_findings_from_text(full_output)
        if not findings:
            findings = get_state_db_findings()

    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    status_label = "COMPLETED" if code == 0 else f"FAILED (exit {code})"
    report = f"""# CodeMender Security Vulnerability Scan Report

> **Execution Date:** {now_str}  
> **Target Path:** `{safe_target}`  
> **Status:** {status_label}  
> **Scanner Exit Code:** `{code}`  
> **Total Vulnerabilities Discovered:** `{len(findings)}`

---

## 1. Executive Summary

{"CodeMender completed static and agentic deep security scanning across the target codebase." if code == 0 else "CodeMender scanner execution FAILED — do NOT treat this report as a clean security pass."}

---

## 2. Discovered Vulnerabilities Table

| Finding ID | Severity | Status | File Location | Description / Title | Recommended Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
"""

    if code != 0:
        report += f"| — | **ERROR** | FAILED | — | Scanner exited with code {code}; inspect raw logs below | Fix scanner error & re-run |\n"
    elif findings:
        for f in findings:
            fid = f.get("id", "unknown")
            sev = f.get("severity", "MEDIUM")
            st_val = f.get("status", "OPEN")
            fpath = f.get("file", "unknown")
            title = f.get("title", "Security Finding")
            report += f"| `{fid}` | **{sev}** | {st_val} | `{fpath}` | {title} | Run `cm verify {fid}` |\n"
    else:
        report += "| — | — | CLEAN | — | No security vulnerabilities identified in the scanned scope | None |\n"

    report += f"""
---

## 3. Raw Scanner Execution Logs

<details>
<summary>Click to view raw scanner output</summary>

```text
{full_output[-3000:] if len(full_output) > 3000 else full_output}
```

</details>
"""
    report_file = Path(docs_dir) / "codemender-01-vulnerability-scan-report.md"
    write_report(report_file, report)
    return code, findings, str(report_file)


def execute_verify(finding_id: str, project_id: str | None, docs_dir: str) -> tuple[int, bool, str]:
    """Execute CodeMender verification fail-closed and generate docs/codemender-02-verification-report.md."""
    safe_fid = validate_finding_id(finding_id)
    safe_project = validate_project_id(project_id)
    env: dict[str, str] = {}
    if safe_project:
        env["GOOGLE_CLOUD_PROJECT"] = safe_project
        env["CLOUDSDK_CORE_PROJECT"] = safe_project

    if shutil.which("cm") is None:
        raise RuntimeError("CodeMender CLI ('cm') is not installed or not on PATH (fail-closed).")

    code, stdout, stderr = run_cmd(["cm", "verify", safe_fid, "-y", "--bypass-warning", "--verbose"], env=env, timeout=600)
    full_output = (stdout + "\n" + stderr).strip()
    is_confirmed = code == 0 and ("CONFIRMED" in full_output or "verified" in full_output.lower())
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    report = f"""# CodeMender Exploit Verification & Triage Report

> **Execution Date:** {now_str}  
> **Finding ID:** `{safe_fid}`  
> **Status:** {'COMPLETED' if code == 0 else f'FAILED (exit {code})'}  
> **Verification Status:** {'CONFIRMED EXPLOITABLE' if is_confirmed else 'UNVERIFIED / FAILED'}

---

## 1. Exploit Proof-of-Concept (PoC) Evidence

```text
{full_output[-2500:] if len(full_output) > 2500 else full_output}
```
"""
    report_file = Path(docs_dir) / f"codemender-02-verification-{safe_fid}-report.md"
    write_report(report_file, report)
    canonical_file = Path(docs_dir) / "codemender-02-verification-report.md"
    write_report(canonical_file, report)
    return code, is_confirmed, str(report_file)


def execute_fix(finding_id: str, project_id: str | None, docs_dir: str) -> tuple[int, str]:
    """Execute CodeMender fix fail-closed and generate docs/codemender-03-remediation-report.md."""
    safe_fid = validate_finding_id(finding_id)
    safe_project = validate_project_id(project_id)
    env: dict[str, str] = {}
    if safe_project:
        env["GOOGLE_CLOUD_PROJECT"] = safe_project
        env["CLOUDSDK_CORE_PROJECT"] = safe_project

    if shutil.which("cm") is None:
        raise RuntimeError("CodeMender CLI ('cm') is not installed or not on PATH (fail-closed).")

    code, stdout, stderr = run_cmd(["cm", "fix", safe_fid, "-y", "--bypass-warning", "--verbose"], env=env, timeout=600)
    full_output = (stdout + "\n" + stderr).strip()
    _, git_diff, _ = run_cmd(["git", "diff"])
    _, git_status, _ = run_cmd(["git", "status", "--short"])

    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    report = f"""# CodeMender Automated Remediation & Patch Report

> **Execution Date:** {now_str}  
> **Remediated Finding ID:** `{safe_fid}`  
> **Status:** {'COMPLETED' if code == 0 else f'FAILED (exit {code})'}

---

## 1. Code Patch Diff (`git diff`)

```diff
{git_diff.strip() if git_diff.strip() else '# No uncommitted diff detected.'}
```

## 2. Modified Workspace Status

```text
{git_status.strip() if git_status.strip() else 'Working tree clean.'}
```

## 3. Raw Fix Agent Logs

```text
{full_output[-3000:] if len(full_output) > 3000 else full_output}
```
"""
    report_file = Path(docs_dir) / f"codemender-03-remediation-{safe_fid}-report.md"
    write_report(report_file, report)
    canonical_file = Path(docs_dir) / "codemender-03-remediation-report.md"
    write_report(canonical_file, report)
    return code, str(report_file)


def execute_summary(docs_dir: str, project_id: str | None = None) -> str:
    """Generate consolidated docs/codemender-security-audit-summary.md."""
    docs_path = Path(docs_dir)
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    findings = get_state_db_findings()
    scan_reports = sorted(p.name for p in docs_path.glob("codemender-01-*.md")) if docs_path.exists() else []
    verify_reports = sorted(p.name for p in docs_path.glob("codemender-02-*.md")) if docs_path.exists() else []
    fix_reports = sorted(p.name for p in docs_path.glob("codemender-03-*.md")) if docs_path.exists() else []

    report = f"""# CodeMender Consolidated Security Audit Summary

> **Execution Date:** {now_str}  
> **Discovered Findings in State DB:** `{len(findings)}`

---

## 1. Executive Security Posture

- **Discovery Reports (`Phase 1`):** {', '.join(f'[`{r}`](./{r})' for r in scan_reports) or 'None'}
- **Verification Reports (`Phase 2`):** {', '.join(f'[`{r}`](./{r})' for r in verify_reports) or 'None'}
- **Remediation Reports (`Phase 3`):** {', '.join(f'[`{r}`](./{r})' for r in fix_reports) or 'None'}
"""
    summary_file = docs_path / "codemender-security-audit-summary.md"
    write_report(summary_file, report)
    return str(summary_file)


def main() -> int:
    parser = argparse.ArgumentParser(description="CodeMender Skill Stage Orchestrator (Fail-Closed)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_pref = subparsers.add_parser("preflight", help="Check CodeMender prerequisites")
    p_pref.add_argument("--project", default=None, help="GCP Project ID")

    p_find = subparsers.add_parser("find", help="Run CodeMender vulnerability scan")
    p_find.add_argument("target", help="Target path to scan (file or directory)")
    p_find.add_argument("--project", default=None, help="GCP Project ID")
    p_find.add_argument("--docs-dir", default="docs", help="Directory to save report")
    p_find.add_argument("--context", "-c", default=None, help="Optional security steering context")

    p_ver = subparsers.add_parser("verify", help="Verify specific finding")
    p_ver.add_argument("finding_id", help="Finding ID to verify")
    p_ver.add_argument("--project", default=None, help="GCP Project ID")
    p_ver.add_argument("--docs-dir", default="docs", help="Directory to save report")

    p_fix = subparsers.add_parser("fix", help="Generate patch for finding")
    p_fix.add_argument("finding_id", help="Finding ID to remediate")
    p_fix.add_argument("--project", default=None, help="GCP Project ID")
    p_fix.add_argument("--docs-dir", default="docs", help="Directory to save report")

    p_sum = subparsers.add_parser("summary", help="Generate consolidated security audit summary")
    p_sum.add_argument("--project", default=None, help="GCP Project ID")
    p_sum.add_argument("--docs-dir", default="docs", help="Directory to save report")

    args = parser.parse_args()

    try:
        if args.command == "preflight":
            res = check_preflight(args.project)
            print(json.dumps(res, indent=2))
            return 0 if not res["errors"] else 1

        if args.command == "find":
            code, findings, rfile = execute_find(args.target, args.project, args.docs_dir, context=args.context)
            if code != 0:
                print(f"[FAIL] CodeMender scan failed (exit {code}). Report: {rfile}", file=sys.stderr)
                return code if code > 0 else 1
            print(f"SUCCESS: Found {len(findings)} findings. Report: {rfile}")
            return 0

        if args.command == "verify":
            code, confirmed, rfile = execute_verify(args.finding_id, args.project, args.docs_dir)
            if code != 0:
                print(f"[FAIL] CodeMender verify failed (exit {code}). Report: {rfile}", file=sys.stderr)
                return code if code > 0 else 1
            print(f"SUCCESS: Verified {args.finding_id} (Confirmed: {confirmed}). Report: {rfile}")
            return 0

        if args.command == "fix":
            code, rfile = execute_fix(args.finding_id, args.project, args.docs_dir)
            if code != 0:
                print(f"[FAIL] CodeMender fix failed (exit {code}). Report: {rfile}", file=sys.stderr)
                return code if code > 0 else 1
            print(f"SUCCESS: Remediated {args.finding_id}. Report: {rfile}")
            return 0

        if args.command == "summary":
            rfile = execute_summary(args.docs_dir, args.project)
            print(f"SUCCESS: Generated summary report. Report: {rfile}")
            return 0
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
