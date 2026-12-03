#!/usr/bin/env python3
"""
Cloud KMS P-256 Skill Packager, Signer & GCS Publisher (`scripts/sign_and_publish_skills.py`).

Executed during Cloud Build (`ci/cloudbuild.toolkit.yaml`):
  1. Packages all 10 skills under `_agents/skills/` into deterministic ZIPs
  2. Computes the non-circular canonical SHA-256 digest (`compute_canonical_zip_digest`)
  3. Signs each digest with Cloud KMS (`EC_SIGN_P256_SHA256`, `ai-sdlc-skill-p256-<env>`)
  4. Verifies every signature locally against the KMS public key PEM (fail-closed!)
  5. Publishes `skills/<slug>.zip`, `skills/<slug>.zip.sig`, `public_key.pem`, and `catalog.json`
     to `gs://<SKILLS_GCS_BUCKET>` so `GET /v1/catalog`, `GET /v1/skills/{name}.zip`, and
     `wire-ide.sh --from-hub` operate with live cryptographic verification!
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

TOOLKIT_ROOT = Path(__file__).resolve().parents[1]
if str(TOOLKIT_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLKIT_ROOT))

from distribution.kms_signer import compute_canonical_zip_digest, verify_zip_signature  # noqa: E402
from scripts.validate_skills_and_plugins import package_skill_deterministic  # noqa: E402


def _resolve_enabled_key_version(kms_client: Any, project: str, location: str, keyring: str, key_name: str, requested_version: str) -> str:
    """Resolve the requested key version if ENABLED, else fall back to the latest ENABLED version."""
    from google.api_core import exceptions as gcp_exc
    from google.cloud import kms

    key_path = kms_client.crypto_key_path(project, location, keyring, key_name)
    try:
        enabled_versions = [
            v.name
            for v in kms_client.list_crypto_key_versions(request={"parent": key_path})
            if v.state == kms.CryptoKeyVersion.CryptoKeyVersionState.ENABLED
        ]
    except gcp_exc.PermissionDenied:
        # Least-privilege signerVerifier SAs can call get_public_key/asymmetric_sign without list permission
        fallback_ver = requested_version if (requested_version and requested_version != "auto") else "1"
        return str(kms_client.crypto_key_version_path(project, location, keyring, key_name, fallback_ver))

    if not enabled_versions:
        raise RuntimeError(
            f"No ENABLED CryptoKeyVersion found for {key_path}; "
            "run `gcloud kms keys versions create` or `restore`/`enable` an existing version."
        )
    if requested_version and requested_version != "auto":
        desired = kms_client.crypto_key_version_path(project, location, keyring, key_name, requested_version)
        if desired in enabled_versions:
            return desired
    # Pick highest numeric version id among ENABLED versions
    enabled_versions.sort(key=lambda p: int(p.rsplit("/", 1)[-1]) if p.rsplit("/", 1)[-1].isdigit() else 0)
    return enabled_versions[-1]


def sign_and_publish_all(
    toolkit_root: Path,
    project: str,
    location: str,
    keyring: str,
    key_name: str,
    bucket_name: str,
    key_version: str = "auto",
) -> dict[str, object]:
    """Package, KMS-sign, verify, and upload all toolkit skills to GCS."""
    from google.cloud import kms, storage

    kms_client = kms.KeyManagementServiceClient()
    version_path = _resolve_enabled_key_version(kms_client, project, location, keyring, key_name, key_version)

    pub_resp = kms_client.get_public_key(request={"name": version_path})
    pub_pem = pub_resp.pem.encode("utf-8")

    storage_client = storage.Client(project=project)
    bucket = storage_client.bucket(bucket_name)

    # Upload public key PEM first so clients can fetch it cleanly
    bucket.blob("public_key.pem").upload_from_string(pub_pem, content_type="application/x-pem-file")

    skills_dir = toolkit_root / "_agents" / "skills"
    published_slugs: list[str] = []
    skill_metadata: dict[str, dict[str, str]] = {}

    for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir() and not p.name.startswith(".")):
        slug = f"private-{skill_dir.name.replace('_', '-')}"
        zip_bytes, _ = package_skill_deterministic(skill_dir)
        digest = compute_canonical_zip_digest(zip_bytes)

        sign_resp = kms_client.asymmetric_sign(
            request={"name": version_path, "digest": {"sha256": digest}}
        )
        sig_b64 = base64.b64encode(sign_resp.signature).decode("ascii")

        # Fail-closed self-verification before publishing
        if not verify_zip_signature(zip_bytes, sig_b64, pub_pem):
            raise RuntimeError(f"Self-verification FAILED for KMS-signed skill '{slug}'!")

        bucket.blob(f"skills/{slug}.zip").upload_from_string(zip_bytes, content_type="application/zip")
        bucket.blob(f"skills/{slug}.zip.sig").upload_from_string(sig_b64, content_type="text/plain")
        published_slugs.append(slug)
        skill_metadata[slug] = {
            "sha256": hashlib.sha256(zip_bytes).hexdigest(),
            "kms_signature": sig_b64,
            "kms_key_version": version_path,
        }

    catalog = {
        "published_at": int(time.time()),
        "require_kms_signature": True,
        "kms_key_id": version_path,
        "skills": published_slugs,
        "metadata": skill_metadata,
    }
    bucket.blob("catalog.json").upload_from_string(
        json.dumps(catalog, indent=2, sort_keys=True) + "\n",
        content_type="application/json",
    )
    return catalog


def main() -> int:
    parser = argparse.ArgumentParser(description="Package, Cloud KMS P-256 sign, and publish skills to GCS.")
    parser.add_argument("--toolkit-root", default=".")
    parser.add_argument("--project", required=True)
    parser.add_argument("--location", default="asia-southeast1")
    parser.add_argument("--keyring", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--key-version", default="auto")
    args = parser.parse_args()

    catalog = sign_and_publish_all(
        toolkit_root=Path(args.toolkit_root).resolve(),
        project=args.project,
        location=args.location,
        keyring=args.keyring,
        key_name=args.key,
        bucket_name=args.bucket,
        key_version=args.key_version,
    )
    print(f"[OK] KMS-signed & published {len(catalog['skills'])} skills to gs://{args.bucket}/catalog.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
