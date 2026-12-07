#!/usr/bin/env bash
# ==============================================================================
# 1-Command Customer IDE Wiring & Lifecycle Script (`scripts/wire-ide.sh`)
#
# Supports:
#   --scope repo|user        Repo-local team templates OR global workstation install
#   --target-dir <DIR>       Required for --scope repo (optional for --scope user)
#   --ide all|antigravity|claude|copilot|codex
#   --env nonprod|prod       Auto-discover live Cloud Run URL from ide-wiring.json + gcloud
#   --mcp-url <URL>          Explicit Unified MCP Gateway URL override
#   --lite                   IDE-only offline Tier-0 mode (rules, 10 skills, AGENTS.md & hooks; zero cloud MCP/gcloud)
#   --use-proxy              Wire to local `gcloud run services proxy` (http://127.0.0.1:8080/mcp)
#   --proxy-port <PORT>      Local proxy port (default: 8080)
#   --from-hub               Pull & Cloud KMS P-256 verify skill ZIPs from live hub
#   --kms-public-key <PEM>   Cloud KMS ECDSA P-256 public key PEM for --from-hub
#   --verify                 Verify gcloud auth + live /health + MCP tools/list after wiring
#   --upgrade                Re-hydrate and cleanly prune retired managed skills
#   --uninstall              Reversibly remove only toolkit-managed files, hooks & MCP keys
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SCOPE="repo"
IDE_TARGET="all"
TARGET_DIR=""
ENV_NAME="nonprod"
MCP_URL=""
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scope) SCOPE="$2"; shift 2 ;;
    --ide) IDE_TARGET="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    --env) ENV_NAME="$2"; shift 2 ;;
    --mcp-url) MCP_URL="$2"; shift 2 ;;
    --proxy-port) EXTRA_ARGS+=("--proxy-port" "$2"); shift 2 ;;
    --transport) EXTRA_ARGS+=("--transport" "$2"); shift 2 ;;
    --kms-public-key) EXTRA_ARGS+=("--kms-public-key" "$2"); shift 2 ;;
    --lite|--use-proxy|--from-hub|--verify|--upgrade|--uninstall) EXTRA_ARGS+=("$1"); shift ;;
    -h|--help)
      echo "Usage: $0 [--scope repo|user] [--target-dir DIR] [--ide all|antigravity|claude|copilot|codex] [--lite | --env nonprod|prod | --mcp-url URL | --use-proxy] [--from-hub --kms-public-key PEM] [--verify] [--upgrade] [--uninstall]"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "${SCOPE}" == "repo" && -z "${TARGET_DIR}" ]]; then
  echo "Usage: $0 --target-dir /path/to/customer-repo [--scope repo|user] [--ide all|antigravity|claude|copilot|codex] [--env nonprod|prod] [--mcp-url URL] [--verify] [--upgrade] [--uninstall]" >&2
  exit 1
fi

PYTHON_BIN="${TOOLKIT_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

CMD=(
  "${PYTHON_BIN}" "${TOOLKIT_ROOT}/distribution/hub_sync.py"
  --toolkit-root "${TOOLKIT_ROOT}"
  --scope "${SCOPE}"
  --ide "${IDE_TARGET}"
  --env "${ENV_NAME}"
)

if [[ -n "${TARGET_DIR}" ]]; then
  CMD+=(--target-dir "${TARGET_DIR}")
fi
if [[ -n "${MCP_URL}" ]]; then
  CMD+=(--mcp-url "${MCP_URL}")
fi
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
  CMD+=("${EXTRA_ARGS[@]}")
fi

PYTHONPATH="${TOOLKIT_ROOT}${PYTHONPATH:+:${PYTHONPATH}}" exec "${CMD[@]}"
