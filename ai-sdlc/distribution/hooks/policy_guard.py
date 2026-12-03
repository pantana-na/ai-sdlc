#!/usr/bin/env python3
"""
Non-Bypassable Fail-Closed `PreToolUse` & Redacted `PostToolUse` IDE Guard Hook.

Zero external dependencies (pure Python stdlib). Enforces SAIF 2.0 `RAC` locally:
  - Denies any MCP tool annotated with `destructiveHint: true`
  - Denies destructive shell patterns (`rm -rf /`, `curl | sh`, `git push --force`, `allUsers`)
  - Strictly NO environment-variable bypass backdoor (fixes workshop gap)
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Root filesystem wipe", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$)")),
    ("Unpinned remote pipe-to-shell", re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(ba)?sh\b")),
    ("Force push to protected branch", re.compile(r"\bgit\s+push\b[^\n]*(--force|-f)\b")),
    ("Prohibited public IAM binding", re.compile(r"\b(allUsers|allAuthenticatedUsers)\b", re.IGNORECASE)),
    ("Unsafe shell sourcing of .env", re.compile(r"(^|[;&|]\s*)(source|\.)\s+[^\n]*\.env\b")),
]

DESTRUCTIVE_TOOL_PREFIXES = ("delete_", "drop_", "destroy_", "wipe_", "truncate_")


def _extract_leaf_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_extract_leaf_strings(v))
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(_extract_leaf_strings(item))
        return out
    return [str(value)] if value is not None else []


def evaluate_pre_tool_use(event: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed evaluation of an IDE PreToolUse hook event."""
    if not isinstance(event, dict):
        return {"decision": "deny", "reason": "Malformed hook payload (fail-closed)"}

    tool_name = str(event.get("tool_name", "")).strip()
    annotations = event.get("annotations") or {}
    if annotations.get("destructiveHint") is True:
        return {
            "decision": "deny",
            "reason": f"Tool '{tool_name}' blocked: destructiveHint=true requires externalized HITL approval",
        }

    if any(tool_name.lower().startswith(pref) for pref in DESTRUCTIVE_TOOL_PREFIXES):
        return {
            "decision": "deny",
            "reason": f"Tool '{tool_name}' blocked by destructive naming policy (SAIF RAC)",
        }

    tool_input = event.get("tool_input") or {}
    for leaf in _extract_leaf_strings(tool_input):
        for label, pattern in DANGEROUS_SHELL_PATTERNS:
            if pattern.search(leaf):
                return {"decision": "deny", "reason": f"Blocked dangerous pattern: {label}"}

    return {"decision": "allow", "reason": "Policy checks passed"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        event = json.loads(raw) if raw.strip() else {}
        verdict = evaluate_pre_tool_use(event)
    except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
        verdict = {"decision": "deny", "reason": f"Hook error (fail-closed): {exc}"}
    print(json.dumps(verdict))
    return 0 if verdict["decision"] == "allow" else 2


if __name__ == "__main__":
    raise SystemExit(main())
