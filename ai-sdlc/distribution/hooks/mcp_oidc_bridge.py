#!/usr/bin/env python3
"""
Zero-Dependency MCP Stdio-to-HTTP OIDC Bridge (`distribution/hooks/mcp_oidc_bridge.py`).

Eliminates the need for developers to keep a manual `gcloud run services proxy` terminal open:
  - Runs as a native Stdio MCP server (`command: "python3"`) inside Antigravity, Claude Code,
    VS Code/Copilot, and OpenAI Codex.
  - Reads JSON-RPC 2.0 MCP messages on stdin and forwards them to the Zero-Trust Cloud Run
    Unified MCP Gateway (`/mcp`) over HTTPS.
  - Automatically mints & caches `gcloud auth print-identity-token` (45-min TTL with automatic
    refresh on HTTP 401/403), sending `X-Serverless-Authorization: Bearer <OIDC>` +
    `Authorization: Bearer <OIDC-bound session>` so both Cloud Run IAM and FastAPI verify cleanly.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

TOKEN_TTL_SEC = 45 * 60


class OidcTokenCache:
    """In-memory Google OIDC identity token cache with automatic refresh."""

    def __init__(self, ttl_sec: int = TOKEN_TTL_SEC) -> None:
        self.ttl_sec = ttl_sec
        self._token: str = ""
        self._fetched_at: float = 0.0

    def get_token(self, force_refresh: bool = False) -> str:
        now = time.monotonic()
        if not force_refresh and self._token and (now - self._fetched_at) < self.ttl_sec:
            return self._token
        gcloud = shutil.which("gcloud")
        if not gcloud:
            raise RuntimeError("`gcloud` CLI not found on PATH; run Google Cloud SDK install.")
        res = subprocess.run(  # noqa: S603 - resolved absolute gcloud binary, shell=False
            [gcloud, "auth", "print-identity-token"],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        if res.returncode != 0 or not res.stdout.strip():
            raise RuntimeError(
                f"Failed to mint Google OIDC token ({res.stderr.strip()}). Run `gcloud auth login`."
            )
        self._token = res.stdout.strip()
        self._fetched_at = now
        return self._token


def _is_local_url(url: str) -> bool:
    lower = url.lower()
    return lower.startswith("http://127.0.0.1") or lower.startswith("http://localhost")


def forward_jsonrpc(
    mcp_url: str,
    payload: dict[str, Any],
    token_cache: OidcTokenCache,
) -> dict[str, Any] | None:
    """Forward a single JSON-RPC 2.0 MCP message to Cloud Run `/mcp` with OIDC auth."""
    method = str(payload.get("method", ""))
    # MCP notifications (no `id`, e.g. `notifications/initialized`) require no response frame
    if "id" not in payload or method.startswith("notifications/"):
        return None

    if not mcp_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ValueError(f"Refusing non-HTTPS remote MCP URL: {mcp_url}")

    body = json.dumps(payload).encode("utf-8")
    is_local = _is_local_url(mcp_url)

    for attempt in range(2):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if is_local:
            headers["Authorization"] = "Bearer local-proxy-session-token"
        else:
            token = token_cache.get_token(force_refresh=(attempt == 1))
            headers["X-Serverless-Authorization"] = f"Bearer {token}"
            headers["X-AI-SDLC-OIDC-Token"] = token
            if os.getenv("HUB_AUTH_TOKEN", "").strip():
                headers["Authorization"] = f"Bearer {os.getenv('HUB_AUTH_TOKEN', '').strip()}"

        req = urllib.request.Request(mcp_url, data=body, headers=headers, method="POST")  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:  # noqa: S310
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403) and not is_local and attempt == 0:
                continue
            err_body = exc.read().decode("utf-8", "replace")
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {
                    "code": -32000,
                    "message": f"Remote MCP HTTP {exc.code}: {err_body[:300]}",
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32001, "message": f"Bridge transport error: {exc}"},
            }
    return None


def serve_stdio(mcp_url: str, token_cache: OidcTokenCache | None = None) -> int:
    """Run Stdio JSON-RPC loop (line-delimited JSON per MCP stdio transport)."""
    cache = token_cache or OidcTokenCache()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = forward_jsonrpc(mcp_url, msg, cache)
        if resp is not None:
            try:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
            except BrokenPipeError:
                return 0
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP Stdio-to-HTTP OIDC Bridge for Zero-Trust Cloud Run.")
    parser.add_argument(
        "--mcp-url",
        default=os.getenv("AI_SDLC_MCP_URL", ""),
        help="Target Unified MCP Gateway URL (https://.../mcp or http://127.0.0.1:8080/mcp)",
    )
    args = parser.parse_args()
    if not args.mcp_url:
        sys.stderr.write("[ERROR] --mcp-url or AI_SDLC_MCP_URL is required\n")
        return 1
    return serve_stdio(args.mcp_url)


if __name__ == "__main__":
    raise SystemExit(main())
