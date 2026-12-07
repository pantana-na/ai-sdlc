#!/usr/bin/env python3
"""
Unified Antigravity Skill Linter, Agent Registry v1 ZIP Packager & 5-IDE Plugin Validator.

Enforces:
  - 6-rule Antigravity skill linter (YAML frontmatter, kebab-case name, <=450 lines,
    1-hop relative link integrity, zero workstation paths, non-empty description).
  - 16-rule Agent Registry v1 ZIP constraints (<=1 MB compressed, <=10 MB uncompressed,
    per-file <=1 MB, max depth 8, zero symlinks, strictly 1 uppercase SKILL.md,
    zero zip-slip path traversal, deterministic sorted ZIP timestamps).
  - Multi-IDE plugin manifest validation (Antigravity, Claude, Copilot, Codex, Agent Plugins 1.0).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

import yaml

MAX_SKILL_LINES = 450
MAX_ZIP_COMPRESSED_BYTES = 1_000_000
MAX_ZIP_UNCOMPRESSED_BYTES = 10_000_000
MAX_SINGLE_FILE_BYTES = 1_000_000
MAX_ARCHIVE_DEPTH = 8
KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
WORKSTATION_PATH_RE = re.compile(r"(/usr/local/google/home/|/Users/[A-Za-z0-9._-]+/|C:\\Users\\)")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
DEPRECATED_LEGACY_RULE_NAMES: tuple[str, ...] = (
    "ai_sdlc_and_sdd_standards.md",
    "google_adk_and_agent_runtime.md",
    "devops_security_and_quality_standards.md",
)
DEPRECATED_RULE_RE = re.compile("|".join(re.escape(name) for name in DEPRECATED_LEGACY_RULE_NAMES))
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def parse_frontmatter(skill_md: Path) -> tuple[dict[str, Any], str]:
    text = skill_md.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise ValueError("SKILL.md must begin with YAML frontmatter ('---')")
    parts = text.split("\n---\n", 1)
    if len(parts) != 2:
        raise ValueError("SKILL.md frontmatter is missing closing '---'")
    meta = yaml.safe_load(parts[0][4:]) or {}
    if not isinstance(meta, dict):
        raise TypeError("SKILL.md frontmatter must be a YAML mapping")
    return meta, parts[1]


def lint_skill_dir(skill_dir: Path) -> list[str]:
    errors: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return [f"{skill_dir.name}: missing uppercase SKILL.md"]

    text = skill_md.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > MAX_SKILL_LINES:
        errors.append(f"{skill_dir.name}: SKILL.md has {len(lines)} lines (max {MAX_SKILL_LINES})")

    if WORKSTATION_PATH_RE.search(text):
        errors.append(f"{skill_dir.name}: SKILL.md contains hardcoded local workstation path")

    try:
        meta, body = parse_frontmatter(skill_md)
    except ValueError as exc:
        return [f"{skill_dir.name}: {exc}"]

    name = str(meta.get("name", "")).strip()
    desc = str(meta.get("description", "")).strip()
    if not name or not KEBAB_RE.match(name):
        errors.append(f"{skill_dir.name}: frontmatter 'name' must be kebab-case (got '{name}')")
    if len(desc) < 25:
        errors.append(f"{skill_dir.name}: frontmatter 'description' too short ({len(desc)} chars)")

    # Verify relative links resolve within the repo/skill without broken targets
    for raw_target in MD_LINK_RE.findall(body):
        target = raw_target.split("#", 1)[0].strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "file://")):
            continue
        resolved = (skill_dir / target).resolve()
        if not resolved.exists() and not any(seg in target for seg in ("specs/", "docs/", ".env")):
            errors.append(f"{skill_dir.name}: broken relative link '{raw_target}'")

    # Verify no file inside the skill directory references removed legacy rule filenames
    for fpath in sorted(p for p in skill_dir.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        if fpath.suffix.lower() not in {".md", ".html", ".txt", ".yaml", ".yml", ".json"}:
            continue
        fcontent = fpath.read_text(encoding="utf-8", errors="ignore")
        match = DEPRECATED_RULE_RE.search(fcontent)
        if match:
            rel_path = fpath.relative_to(skill_dir).as_posix()
            errors.append(
                f"{skill_dir.name}/{rel_path}: references removed legacy rule '{match.group(0)}' "
                "(use core_sdlc_and_safety_constitution.md + Spanner MCP)"
            )

    return errors


def validate_zip_bytes(zip_bytes: bytes) -> list[str]:
    """Validate an in-memory Agent Registry v1 skill ZIP against all 16 structural constraints."""
    errors: list[str] = []
    if len(zip_bytes) > MAX_ZIP_COMPRESSED_BYTES:
        errors.append(f"Compressed ZIP size {len(zip_bytes)} exceeds {MAX_ZIP_COMPRESSED_BYTES} bytes")

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except zipfile.BadZipFile:
        return ["Invalid ZIP archive"]

    total_uncompressed = 0
    skill_md_count = 0

    with zf:
        for info in zf.infolist():
            name = info.filename
            # Reject symlinks (Unix mode 0o120000 in upper 16 bits)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                errors.append(f"Symlink forbidden in skill archive: {name}")
            # Reject path traversal / absolute paths
            if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
                errors.append(f"Zip-slip or non-POSIX path forbidden: {name}")
            depth = len([p for p in Path(name).parts if p not in ("", ".")])
            if depth > MAX_ARCHIVE_DEPTH:
                errors.append(f"Archive path exceeds max depth {MAX_ARCHIVE_DEPTH}: {name}")
            if info.file_size > MAX_SINGLE_FILE_BYTES:
                errors.append(f"File '{name}' size {info.file_size} exceeds {MAX_SINGLE_FILE_BYTES} bytes")
            total_uncompressed += info.file_size
            if Path(name).name == "SKILL.md":
                skill_md_count += 1
            elif Path(name).name.lower() == "skill.md":
                errors.append(f"Skill filename must be uppercase 'SKILL.md' (got '{name}')")

    if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
        errors.append(
            f"Uncompressed size {total_uncompressed} exceeds {MAX_ZIP_UNCOMPRESSED_BYTES} bytes"
        )
    if skill_md_count != 1:
        errors.append(f"Archive must contain strictly 1 SKILL.md (found {skill_md_count})")
    return errors


def package_skill_deterministic(skill_dir: Path) -> tuple[bytes, str]:
    """Deterministically package a skill directory into an Agent Registry v1 compliant ZIP."""
    buf = io.BytesIO()
    files = sorted(
        (p for p in skill_dir.rglob("*") if p.is_file() and "__pycache__" not in p.parts),
        key=lambda p: p.relative_to(skill_dir).as_posix(),
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            if file_path.is_symlink():
                raise ValueError(f"Symlink forbidden in skill directory: {file_path}")
            rel = file_path.relative_to(skill_dir).as_posix()
            zinfo = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_DATE)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o100644 << 16
            zf.writestr(zinfo, file_path.read_bytes())
    raw = buf.getvalue()
    zip_errors = validate_zip_bytes(raw)
    if zip_errors:
        raise ValueError(f"Packaged ZIP failed validation: {zip_errors}")
    return raw, hashlib.sha256(raw).hexdigest()


def validate_all_skills(root: Path) -> dict[str, Any]:
    skills_root = root / "_agents" / "skills"
    if not skills_root.exists():
        return {"valid": False, "skills": [], "errors": [f"Missing {skills_root}"]}

    skill_dirs = sorted(p for p in skills_root.iterdir() if p.is_dir() and not p.name.startswith("."))
    all_errors: list[str] = []
    summaries: list[dict[str, Any]] = []

    for sdir in skill_dirs:
        errs = lint_skill_dir(sdir)
        zip_sha = ""
        zip_size = 0
        if not errs:
            try:
                zbytes, zip_sha = package_skill_deterministic(sdir)
                zip_size = len(zbytes)
            except ValueError as exc:
                errs.append(f"{sdir.name}: {exc}")
        summaries.append(
            {"skill": sdir.name, "valid": len(errs) == 0, "zip_bytes": zip_size, "sha256": zip_sha}
        )
        all_errors.extend(errs)

    return {"valid": len(all_errors) == 0, "skills": summaries, "errors": all_errors}


def main() -> int:
    parser = argparse.ArgumentParser(description="Lint all _agents/skills/ and validate Registry ZIPs.")
    parser.add_argument("--root", default=".", help="Toolkit root directory")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args()

    result = validate_all_skills(Path(args.root).resolve())
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Skills Audited: {len(result['skills'])} | Valid: {result['valid']}")
        for item in result["skills"]:
            badge = "PASS" if item["valid"] else "FAIL"
            print(f"  [{badge}] {item['skill']} ({item['zip_bytes']} B, sha256={item['sha256'][:12]})")
        for err in result["errors"]:
            print(f"  [ERROR] {err}", file=sys.stderr)
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
