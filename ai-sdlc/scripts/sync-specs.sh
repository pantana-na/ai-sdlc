#!/usr/bin/env bash
# ==============================================================================
# Lightweight Multi-Repo `specs/` Sync Helper (`scripts/sync-specs.sh`)
#
# Posts `specs/{discovery,baseline,features,plan}/*.md` to Unified MCP Middleware
# `POST /v1/specs/sync` using a Zero-Trust Google OIDC ID token.
# Zero Spanner IAM or Spanner SDK required in customer application repos!
#
# Usage:
#   ./scripts/sync-specs.sh --repo org/order-service [--specs-dir specs] \
#     [--middleware-url https://<middleware>] [--commit-sha <SHA>] [--branch main] [--no-embeddings]
# ==============================================================================
set -euo pipefail

REPO_SLUG=""
SPECS_DIR="specs"
MW_URL="${AI_SDLC_MIDDLEWARE_URL:-}"
COMMIT_SHA="${COMMIT_SHA:-}"
BRANCH_NAME="${BRANCH_NAME:-main}"
LIFECYCLE_STATUS="ACTIVE"
GEN_EMBEDDINGS="true"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO_SLUG="$2"; shift 2 ;;
    --specs-dir) SPECS_DIR="$2"; shift 2 ;;
    --middleware-url) MW_URL="$2"; shift 2 ;;
    --commit-sha) COMMIT_SHA="$2"; shift 2 ;;
    --branch) BRANCH_NAME="$2"; shift 2 ;;
    --lifecycle-status) LIFECYCLE_STATUS="$2"; shift 2 ;;
    --no-embeddings) GEN_EMBEDDINGS="false"; shift ;;
    -h|--help)
      echo "Usage: $0 --repo org/app [--specs-dir specs] [--middleware-url URL] [--commit-sha SHA] [--branch main] [--no-embeddings]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${REPO_SLUG}" ]]; then
  REMOTE_URL="$(git config --get remote.origin.url 2>/dev/null || true)"
  if [[ -n "${REMOTE_URL}" ]]; then
    REPO_SLUG="$(python3 -c 'import re,sys; m=re.search(r"[:/]([^/:]+/[^/.]+?)(?:\.git)?$", sys.argv[1]); print(m.group(1) if m else "")' "${REMOTE_URL}")"
  fi
fi
if [[ -z "${REPO_SLUG}" ]]; then
  REPO_SLUG="$(basename "$(pwd)")"
fi
if [[ -z "${COMMIT_SHA}" ]]; then
  COMMIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo 'local')"
fi

MW_URL="${MW_URL%/mcp}"
MW_URL="${MW_URL%/}"
if [[ -z "${MW_URL}" ]]; then
  echo "[FAIL] Missing --middleware-url (or AI_SDLC_MIDDLEWARE_URL)." >&2
  exit 1
fi
if [[ ! -d "${SPECS_DIR}" ]]; then
  echo "[INFO] No '${SPECS_DIR}' directory found; skipping specs sync."
  exit 0
fi

ID_TOKEN="$(gcloud auth print-identity-token --audiences="${MW_URL}" 2>/dev/null || gcloud auth print-identity-token)"
if [[ -z "${ID_TOKEN}" ]]; then
  echo "[FAIL] Failed to mint Google OIDC identity token for ${MW_URL}" >&2
  exit 1
fi

python3 - "${SPECS_DIR}" "${REPO_SLUG}" "${COMMIT_SHA}" "${BRANCH_NAME}" "${LIFECYCLE_STATUS}" "${GEN_EMBEDDINGS}" "${MW_URL}" "${ID_TOKEN}" <<'PY'
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

specs_dir = pathlib.Path(sys.argv[1])
repo = sys.argv[2]
commit_sha = sys.argv[3]
branch = sys.argv[4]
lifecycle = sys.argv[5]
gen_emb = sys.argv[6].lower() == "true"
mw_url = sys.argv[7]
id_token = sys.argv[8]

files = []
for md in sorted(specs_dir.rglob("*.md")):
    rel = md.relative_to(specs_dir).as_posix()
    parts = rel.split("/")
    if md.name.lower() == "readme.md" or "templates" in [p.lower() for p in parts[:-1]]:
        continue
    if len(parts) >= 2 and parts[0].lower() in {"discovery", "baseline", "features", "plan"}:
        files.append({"path": f"specs/{rel}", "content": md.read_text(encoding="utf-8")})
    elif md.name.upper().startswith("SPEC-"):
        files.append({"path": f"specs/{rel}", "content": md.read_text(encoding="utf-8")})

if not files:
    print(f"[INFO] No Markdown specs under {specs_dir}/{{discovery,baseline,features,plan}}/ to sync.")
    raise SystemExit(0)

payload = {
    "repo": repo,
    "commit_sha": commit_sha,
    "branch": branch,
    "lifecycle_status": lifecycle,
    "generate_embeddings": gen_emb,
    "files": files,
}
req = urllib.request.Request(
    f"{mw_url}/v1/specs/sync",
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "X-Serverless-Authorization": f"Bearer {id_token}",
        "Authorization": f"Bearer {os.environ.get('HUB_AUTH_TOKEN') or 'gcloud-oidc-verified-session'}",
        "Content-Type": "application/json",
    },
    method="POST",
)
try:
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        print(f"[OK] Synced {len(files)} spec(s) for '{repo}' -> {mw_url}/v1/specs/sync:")
        print(json.dumps(body, indent=2, sort_keys=True))
except urllib.error.HTTPError as exc:
    detail = exc.read().decode("utf-8", errors="ignore")
    print(f"[FAIL] POST {mw_url}/v1/specs/sync returned HTTP {exc.code}: {detail}", file=sys.stderr)
    raise SystemExit(1)
PY
