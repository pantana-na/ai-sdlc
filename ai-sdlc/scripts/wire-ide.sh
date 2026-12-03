#!/usr/bin/env bash
# 1-Command Customer IDE Wiring Script (`scripts/wire-ide.sh`)
# Hydrates Lean Core Rules, 10 Consolidated Skills, Fail-Closed PreToolUse Hooks,
# and the single Unified MCP Endpoint (`/mcp`) across Antigravity, Claude Code,
# VS Code/Copilot, and OpenAI Codex without overwriting user settings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

IDE_TARGET="all"
TARGET_DIR=""
MCP_URL="${AI_SDLC_MCP_URL:-https://ai-sdlc-mcp-middleware.run.app/mcp}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ide) IDE_TARGET="$2"; shift 2 ;;
    --target-dir) TARGET_DIR="$2"; shift 2 ;;
    --mcp-url) MCP_URL="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${TARGET_DIR}" ]]; then
  echo "Usage: $0 --target-dir /path/to/customer-repo [--ide all|antigravity|claude|copilot|codex] [--mcp-url https://.../mcp]" >&2
  exit 1
fi

PYTHON_BIN="${TOOLKIT_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

exec "${PYTHON_BIN}" "${TOOLKIT_ROOT}/distribution/hub_sync.py" \
  --toolkit-root "${TOOLKIT_ROOT}" \
  --target-dir "${TARGET_DIR}" \
  --ide "${IDE_TARGET}" \
  --mcp-url "${MCP_URL}"
