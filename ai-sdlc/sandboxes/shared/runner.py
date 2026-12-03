#!/usr/bin/env python3
"""
Air-Gapped gVisor BYOC Sandbox Runner (`sandboxes/shared/runner.py`).

Shared zero-dependency stdlib HTTP server used by both `coding-sandbox` (`agy`,
`pytest`, `hypothesis`, `ruff`) and `security-sandbox` (`cm find/verify/fix`):
  - Strict `cwd` workspace confinement (blocks path traversal outside WORKSPACE_ROOT)
  - Strict `ALLOWED_EXEC_ENV_KEYS` allowlist (strips all cloud credentials/tokens)
  - OS process-group `SIGTERM`/`SIGKILL` enforcement on timeout
  - Exposes `GET /health` and `POST /exec`
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(os.getenv("SANDBOX_WORKSPACE", "/workspace")).resolve()
MAX_TIMEOUT_SEC = int(os.getenv("SANDBOX_EXEC_TIMEOUT_SEC", "300"))
ALLOWED_EXEC_ENV_KEYS = frozenset(
    {"PATH", "HOME", "LANG", "LC_ALL", "TERM", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV"}
)


def resolve_confined_cwd(requested_cwd: str | None, root: Path = WORKSPACE_ROOT) -> Path:
    """Resolve `requested_cwd` strictly inside `root`, rejecting any traversal escape."""
    base = root.resolve()
    if not requested_cwd:
        return base
    candidate = (base / requested_cwd).resolve() if not Path(requested_cwd).is_absolute() else Path(requested_cwd).resolve()
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Sandbox cwd escape rejected: '{requested_cwd}' outside '{base}'") from exc
    return candidate


def filter_sandbox_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Allow only safe non-credential environment variables inside the sandbox."""
    src = env if env is not None else dict(os.environ)
    return {k: v for k, v in src.items() if k in ALLOWED_EXEC_ENV_KEYS}


def execute_in_sandbox(
    command: list[str],
    cwd: str | None = None,
    timeout_sec: int = 60,
    root: Path = WORKSPACE_ROOT,
) -> dict[str, Any]:
    if not command or not isinstance(command, list):
        raise ValueError("command must be a non-empty list of argv tokens")
    confined = resolve_confined_cwd(cwd, root=root)
    bounded_timeout = max(1, min(timeout_sec, MAX_TIMEOUT_SEC))
    proc = subprocess.Popen(  # noqa: S603 - shell=False argv list inside air-gapped gVisor sandbox with confined cwd & filtered env
        command,
        cwd=str(confined),
        env=filter_sandbox_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=bounded_timeout)
        return {
            "exit_code": proc.returncode,
            "timed_out": False,
            "stdout": stdout[:65536],
            "stderr": stderr[:65536],
        }
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        return {
            "exit_code": 124,
            "timed_out": True,
            "stdout": (stdout or "")[:65536],
            "stderr": ((stderr or "") + "\n[SANDBOX_TIMEOUT_SIGKILL]")[:65536],
        }


class SandboxHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path in ("/health", "/healthz"):
            self._send_json(200, {"status": "ok", "workspace": str(WORKSPACE_ROOT)})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/exec":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        try:
            result = execute_in_sandbox(
                command=body.get("command", []),
                cwd=body.get("cwd"),
                timeout_sec=int(body.get("timeout_sec", 60)),
            )
            self._send_json(200, result)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})


def main() -> None:
    port = int(os.getenv("PORT", "8888"))
    server = HTTPServer(("0.0.0.0", port), SandboxHandler)  # noqa: S104 - container listener inside isolated gVisor sandbox
    server.serve_forever()


if __name__ == "__main__":
    main()
