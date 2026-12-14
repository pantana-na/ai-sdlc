#!/usr/bin/env bash
# ==============================================================================
# Lightweight Multi-Repo / Multi-Branch `specs/` Sync Helper (`scripts/sync-specs.sh`)
#
# Posts `specs/{discovery,baseline,features,plan}/*.md` (and optionally `docs/`
# architecture & CodeMender reports via `--include-docs`) to Unified MCP Middleware
# `POST /v1/specs/sync` using a Zero-Trust Google OIDC ID token.
# Zero Spanner IAM or Spanner SDK required in customer application repos!
#
# Auto-detects current Git branch (`git rev-parse --abbrev-ref HEAD`) and commit
# SHA (`git rev-parse --short HEAD`). Non-default branches automatically isolate
# under `<repo>@<branch>` with `lifecycle_status=PROPOSED` (never clobbering main).
#
# Usage:
#   ./scripts/sync-specs.sh --repo org/order-service [--specs-dir specs] \
#     [--middleware-url https://<middleware>] [--branch <BRANCH>] [--commit-sha <SHA>] \
#     [--merged-branch <OLD_FEAT_BRANCH>] [--include-docs] [--no-embeddings]
# ==============================================================================
set -euo pipefail

REPO_SLUG=""
SPECS_DIR="specs"
DOCS_DIR="docs"
MW_URL="${AI_SDLC_MIDDLEWARE_URL:-}"
COMMIT_SHA="${COMMIT_SHA:-}"
BRANCH_NAME="${BRANCH_NAME:-}"
MERGED_BRANCH=""
LIFECYCLE_STATUS="ACTIVE"
GEN_EMBEDDINGS="true"
INCLUDE_DOCS="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO_SLUG="$2"; shift 2 ;;
    --specs-dir) SPECS_DIR="$2"; shift 2 ;;
    --docs-dir) DOCS_DIR="$2"; shift 2 ;;
    --middleware-url) MW_URL="$2"; shift 2 ;;
    --commit-sha) COMMIT_SHA="$2"; shift 2 ;;
    --branch) BRANCH_NAME="$2"; shift 2 ;;
    --merged-branch) MERGED_BRANCH="$2"; shift 2 ;;
    --lifecycle-status) LIFECYCLE_STATUS="$2"; shift 2 ;;
    --include-docs) INCLUDE_DOCS="true"; shift ;;
    --no-embeddings) GEN_EMBEDDINGS="false"; shift ;;
    -h|--help)
      echo "Usage: $0 --repo org/app [--specs-dir specs] [--docs-dir docs] [--middleware-url URL] [--branch BRANCH] [--commit-sha SHA] [--merged-branch FEAT_BRANCH] [--include-docs] [--no-embeddings]"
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
if [[ -z "${BRANCH_NAME}" ]]; then
  DETECTED_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
  if [[ -n "${DETECTED_BRANCH}" && "${DETECTED_BRANCH}" != "HEAD" ]]; then
    BRANCH_NAME="${DETECTED_BRANCH}"
  else
    BRANCH_NAME="main"
  fi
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
if [[ ! -d "${SPECS_DIR}" && "${INCLUDE_DOCS}" != "true" ]]; then
  echo "[INFO] No '${SPECS_DIR}' directory found; skipping specs sync."
  exit 0
fi

ID_TOKEN="$(gcloud auth print-identity-token --audiences="${MW_URL}" 2>/dev/null || gcloud auth print-identity-token)"
if [[ -z "${ID_TOKEN}" ]]; then
  echo "[FAIL] Failed to mint Google OIDC identity token for ${MW_URL}" >&2
  exit 1
fi

python3 - "${SPECS_DIR}" "${DOCS_DIR}" "${REPO_SLUG}" "${COMMIT_SHA}" "${BRANCH_NAME}" "${MERGED_BRANCH}" "${LIFECYCLE_STATUS}" "${GEN_EMBEDDINGS}" "${INCLUDE_DOCS}" "${MW_URL}" "${ID_TOKEN}" <<'PY'
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

specs_dir = pathlib.Path(sys.argv[1])
docs_dir = pathlib.Path(sys.argv[2])
repo = sys.argv[3]
commit_sha = sys.argv[4]
branch = sys.argv[5]
merged_branch = sys.argv[6]
lifecycle = sys.argv[7]
gen_emb = sys.argv[8].lower() == "true"
include_docs = sys.argv[9].lower() == "true"
mw_url = sys.argv[10]
id_token = sys.argv[11]

files = []
if specs_dir.is_dir():
    for md in sorted(specs_dir.rglob("*.md")):
        rel = md.relative_to(specs_dir).as_posix()
        parts = rel.split("/")
        if md.name.lower() == "readme.md" or "templates" in [p.lower() for p in parts[:-1]]:
            continue
        if len(parts) >= 2 and parts[0].lower() in {"discovery", "baseline", "features", "plan"}:
            files.append({"path": f"specs/{rel}", "content": md.read_text(encoding="utf-8")})
        elif md.name.upper().startswith("SPEC-"):
            files.append({"path": f"specs/{rel}", "content": md.read_text(encoding="utf-8")})

if include_docs and docs_dir.is_dir():
    for md in sorted(docs_dir.glob("*.md")):
        lname = md.name.lower()
        if lname == "readme.md":
            continue
        if "architecture" in lname or lname.startswith("codemender-") or ("waf" in lname and "saif" in lname):
            files.append({"path": f"docs/{md.name}", "content": md.read_text(encoding="utf-8")})

if not files:
    print(f"[INFO] No Markdown specs/docs found to sync for '{repo}' (branch={branch}).")
    raise SystemExit(0)

payload = {
    "repo": repo,
    "commit_sha": commit_sha,
    "branch": branch,
    "merged_branch": merged_branch,
    "include_docs": include_docs,
    "lifecycle_status": lifecycle,
    "generate_embeddings": gen_emb,
    "files": files,
}
headers = {
    "X-Serverless-Authorization": f"Bearer {id_token}",
    "X-AI-SDLC-OIDC-Token": id_token,
    "Content-Type": "application/json",
}
if os.environ.get("HUB_AUTH_TOKEN"):
    headers["Authorization"] = f"Bearer {os.environ['HUB_AUTH_TOKEN']}"
req = urllib.request.Request(
    f"{mw_url}/v1/specs/sync",
    data=json.dumps(payload).encode("utf-8"),
    headers=headers,
    method="POST",
)
try:
    with urllib.request.urlopen(req, timeout=120) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        print(f"[OK] Synced {len(files)} file(s) for '{repo}' (branch={branch}, sha={commit_sha}) -> {mw_url}/v1/specs/sync:")
        print(json.dumps(body, indent=2, sort_keys=True))
except urllib.error.HTTPError as exc:
    detail = exc.read().decode("utf-8", errors="ignore")
    print(f"[FAIL] POST {mw_url}/v1/specs/sync returned HTTP {exc.code}: {detail}", file=sys.stderr)
    raise SystemExit(1)
PY
