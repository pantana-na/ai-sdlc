"""
Non-Circular ECDSA P-256 (`EC_SIGN_P256_SHA256`) Skill Archive Signer & Verifier.

Canonicalizes `SKILL.md` (stripping `kms_signature` & `kms_key_version` frontmatter keys)
plus all sorted archive entries under domain prefix `agent-registry-skill-v1\\0`, allowing
signatures to be embedded directly inside `SKILL.md` metadata without circular hashing.
"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
import zlib
from pathlib import Path

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

CANONICAL_PREFIX = b"agent-registry-skill-v1\x00"


def canonicalize_skill_md(raw_bytes: bytes) -> bytes:
    """Strip signature metadata keys from SKILL.md YAML frontmatter deterministically."""
    text = raw_bytes.decode("utf-8")
    if not text.startswith("---\n") or "\n---\n" not in text:
        return raw_bytes
    header, body = text.split("\n---\n", 1)
    meta = yaml.safe_load(header[4:]) or {}
    if isinstance(meta, dict):
        meta.pop("kms_signature", None)
        meta.pop("kms_key_version", None)
        md_map = meta.get("metadata")
        if isinstance(md_map, dict):
            md_map.pop("kms_signature", None)
            md_map.pop("kms_key_version", None)
    canonical_yaml = yaml.safe_dump(meta, sort_keys=True)
    return f"---\n{canonical_yaml}---\n{body}".encode()


def compute_canonical_zip_digest(zip_bytes: bytes) -> bytes:
    """Compute SHA-256 digest of a skill ZIP excluding embedded signature fields."""
    hasher = hashlib.sha256()
    hasher.update(CANONICAL_PREFIX)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for name in sorted(zf.namelist()):
            data = zf.read(name)
            if Path(name).name == "SKILL.md":
                data = canonicalize_skill_md(data)
            hasher.update(name.encode("utf-8") + b"\x00")
            hasher.update(len(data).to_bytes(8, "big"))
            hasher.update(data)
    return hasher.digest()


def generate_ephemeral_p256_keypair() -> tuple[bytes, bytes]:
    """Generate a PEM-encoded ECDSA P-256 keypair (used for local dev/tests; prod uses Cloud KMS)."""
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def sign_zip_bytes(zip_bytes: bytes, private_key_pem: bytes) -> str:
    """Sign canonical ZIP payload with ECDSA P-256 SHA-256 and return base64 signature."""
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise TypeError("Expected an EllipticCurvePrivateKey (ECDSA P-256)")
    digest = compute_canonical_zip_digest(zip_bytes)
    sig = priv.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return base64.b64encode(sig).decode("ascii")


def verify_zip_signature(zip_bytes: bytes, signature_b64: str, public_key_pem: bytes) -> bool:
    """Verify base64 ECDSA P-256 signature against canonical ZIP payload (Cloud KMS prehashed SHA-256)."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            return False
        digest = compute_canonical_zip_digest(zip_bytes)
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        pub.verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except (InvalidSignature, ValueError, TypeError, zipfile.BadZipFile, zlib.error):
        return False
