#!/usr/bin/env python3
"""
Pre-Bootstrap Customer Seed Validator (`validate_seed.py`).

Validates `config/customer_seed/` prior to Terraform/Spanner bootstrap:
  1. Verifies `seed_manifest.yaml` schema and supported regulatory overlays.
  2. Verifies PK uniqueness and FK referential integrity (`services.owner_id -> owners`, `apis.service_id -> services`).
  3. Blocks accidental secret/credential patterns (`AKIA*`, `AIza*`, `ghp_*`, `PRIVATE KEY`) across all seed files.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

try:
    from scripts.config_schema import SUPPORTED_OVERLAYS
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.config_schema import SUPPORTED_OVERLAYS

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GCP API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{30,}")),
    ("Private Key PEM", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]


def scan_for_secrets(seed_dir: Path) -> list[str]:
    findings: list[str] = []
    for path in sorted(seed_dir.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(f"Potential secret ({label}) detected in {path.relative_to(seed_dir)}")
    return findings


def validate_seed_directory(seed_dir: Path, environment: str = "nonprod") -> dict[str, Any]:
    errors: list[str] = []
    manifest_path = seed_dir / "seed_manifest.yaml"
    if not manifest_path.exists():
        return {"valid": False, "errors": [f"Missing required manifest: {manifest_path}"]}

    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["seed_manifest.yaml must be a YAML mapping"]}

    if environment == "prod" and manifest.get("seed_demo") is True:
        errors.append("seed_demo=true is strictly prohibited in prod environment")

    overlays = manifest.get("compliance_overlays") or []
    if not isinstance(overlays, list):
        errors.append("compliance_overlays must be a list")
    else:
        for ov in overlays:
            ov_norm = str(ov).strip().lower()
            if ov_norm not in SUPPORTED_OVERLAYS:
                errors.append(f"Unsupported compliance overlay '{ov}'")
            else:
                ov_file = seed_dir / "overlays" / f"{ov_norm}.yaml"
                if not ov_file.exists():
                    errors.append(f"Overlay file missing: {ov_file.relative_to(seed_dir)}")

    # Validate overlay YAML files and check req_id uniqueness
    seen_req_ids: set[str] = set()
    overlays_dir = seed_dir / "overlays"
    if overlays_dir.exists():
        for ov_file in sorted(overlays_dir.glob("*.yaml")):
            data = yaml.safe_load(ov_file.read_text(encoding="utf-8")) or {}
            for req in data.get("requirements", []) or []:
                rid = req.get("req_id")
                if not rid:
                    errors.append(f"Missing req_id in {ov_file.name}")
                elif rid in seen_req_ids:
                    errors.append(f"Duplicate req_id '{rid}' across overlays")
                else:
                    seen_req_ids.add(rid)

    # Validate optional org_catalog FK integrity
    org_dir = seed_dir / str(manifest.get("org_catalog_dir", "org_catalog"))
    owner_ids: set[str] = set()
    service_ids: set[str] = set()

    if org_dir.exists():
        owners_file = org_dir / "owners.yaml"
        if owners_file.exists():
            owners_doc = yaml.safe_load(owners_file.read_text(encoding="utf-8")) or {}
            for owner in owners_doc.get("owners", []) or []:
                oid = owner.get("owner_id")
                if not oid:
                    errors.append("owners.yaml entry missing owner_id")
                elif oid in owner_ids:
                    errors.append(f"Duplicate owner_id '{oid}' in owners.yaml")
                else:
                    owner_ids.add(oid)

        services_file = org_dir / "services.yaml"
        if services_file.exists():
            services_doc = yaml.safe_load(services_file.read_text(encoding="utf-8")) or {}
            for svc in services_doc.get("services", []) or []:
                sid = svc.get("service_id")
                oid = svc.get("owner_id")
                if not sid:
                    errors.append("services.yaml entry missing service_id")
                elif sid in service_ids:
                    errors.append(f"Duplicate service_id '{sid}' in services.yaml")
                else:
                    service_ids.add(sid)
                if oid and owner_ids and oid not in owner_ids:
                    errors.append(f"services.yaml service '{sid}' references unknown owner_id '{oid}'")

        apis_file = org_dir / "apis.yaml"
        if apis_file.exists():
            apis_doc = yaml.safe_load(apis_file.read_text(encoding="utf-8")) or {}
            seen_apis: set[str] = set()
            for api in apis_doc.get("apis", []) or []:
                aid = api.get("api_id")
                sid = api.get("service_id")
                if not aid:
                    errors.append("apis.yaml entry missing api_id")
                elif aid in seen_apis:
                    errors.append(f"Duplicate api_id '{aid}' in apis.yaml")
                else:
                    seen_apis.add(aid)
                if sid and service_ids and sid not in service_ids:
                    errors.append(f"apis.yaml api '{aid}' references unknown service_id '{sid}'")

    errors.extend(scan_for_secrets(seed_dir))

    return {
        "valid": len(errors) == 0,
        "seed_dir": str(seed_dir),
        "environment": environment,
        "overlay_req_count": len(seen_req_ids),
        "owner_count": len(owner_ids),
        "service_count": len(service_ids),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate customer_seed directory prior to bootstrap.")
    parser.add_argument("--seed-dir", default="config/customer_seed", help="Path to customer_seed directory")
    parser.add_argument("--env", default="nonprod", choices=["nonprod", "prod"])
    args = parser.parse_args()

    result = validate_seed_directory(Path(args.seed_dir).resolve(), environment=args.env)
    if result["valid"]:
        print(
            f"[OK] customer_seed valid ({result['overlay_req_count']} overlay reqs, "
            f"{result['owner_count']} owners, {result['service_count']} services)"
        )
        return 0
    print("[FAIL] customer_seed validation failed:", file=sys.stderr)
    for err in result["errors"]:
        print(f"  - {err}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
