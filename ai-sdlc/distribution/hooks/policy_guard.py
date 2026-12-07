#!/usr/bin/env python3
"""
Non-Bypassable Fail-Closed `PreToolUse` IDE Guard Hook (`distribution/hooks/policy_guard.py`).

Zero external dependencies (pure Python stdlib). Supports BOTH:
  - Antigravity camelCase stdin: `{"toolCall": {"id", "name", "args"}, "hookEventName": "PreToolUse"}`
  - Claude Code / generic snake_case stdin: `{"tool_name": "...", "tool_input": {...}, "annotations": {...}}`

Enforces SAIF 2.0 `RAC` locally:
  - Denies any MCP tool annotated with `destructiveHint: true`
  - Denies destructive tool prefixes (`delete_`, `drop_`, `destroy_`, `wipe_`, `truncate_`)
  - Denies destructive shell patterns (`rm -rf /`, `curl | sh`, `git push --force`, `allUsers`, `source .env`)
  - Strictly NO environment-variable bypass backdoor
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
    ("Agent HITL self-approval CLI invocation (SAIF RAC)", re.compile(r"\bhitl-approve\.sh\b", re.IGNORECASE)),
    ("Agent HITL self-approval API call (SAIF RAC)", re.compile(r"/v1/hitl/approve\b", re.IGNORECASE)),
    ("Agent HITL self-approval UI bypass (SAIF RAC)", re.compile(r"/ui/approve/", re.IGNORECASE)),
]

SELF_APPROVAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Agent HITL self-approval CLI invocation (SAIF RAC)", re.compile(r"\bhitl-approve\.sh\b", re.IGNORECASE)),
    ("Agent HITL self-approval API call (SAIF RAC)", re.compile(r"/v1/hitl/approve\b", re.IGNORECASE)),
    ("Agent HITL self-approval UI bypass (SAIF RAC)", re.compile(r"/ui/approve/", re.IGNORECASE)),
]

BROWSER_OR_HTTP_TOOLS = frozenset(
    {
        "browser",
        "invoke_subagent",
        "open_url",
        "read_url_content",
        "fetch",
        "http_request",
        "curl",
    }
)

DESTRUCTIVE_TOOL_PREFIXES = ("delete_", "drop_", "destroy_", "wipe_", "truncate_")

SHELL_AND_EXEC_TOOLS = frozenset(
    {
        "run_command",
        "run_shell",
        "bash",
        "sh",
        "shell",
        "terminal",
        "exec",
        "execute_command",
        "send_input",
    }
)

FILE_MUTATION_TOOLS = frozenset(
    {
        "write_file",
        "write_to_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "create_file",
        "patch_file",
    }
)

DOC_PROSE_EXTENSIONS = frozenset({".md", ".mdx", ".txt", ".rst", ".adoc"})


def _extract_target_path(tool_input: Any) -> str:
    if not isinstance(tool_input, dict):
        return ""
    for key in ("Path", "path", "TargetFile", "target_file", "file_path", "filename"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _should_scan_shell_patterns(tool_name: str, tool_input: Any) -> bool:
    """Scope shell/IaC regex checks to command runners and non-doc file mutations."""
    lname = tool_name.lower()
    if lname in SHELL_AND_EXEC_TOOLS or any(tok in lname for tok in ("shell", "bash", "exec", "command", "terminal")):
        return True
    if lname in FILE_MUTATION_TOOLS:
        target = _extract_target_path(tool_input).lower()
        if target and any(target.endswith(ext) for ext in DOC_PROSE_EXTENSIONS):
            return False
        return True
    return False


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


def _extract_tool_fields(event: dict[str, Any]) -> tuple[str, Any, dict[str, Any], bool]:
    """Normalize Antigravity (`toolCall`) and Claude/generic (`tool_name`) hook payloads."""
    tool_call = event.get("toolCall")
    if isinstance(tool_call, dict):
        name = str(tool_call.get("name", "")).strip()
        args = tool_call.get("args") or {}
        annotations = tool_call.get("annotations") or event.get("annotations") or {}
        return name, args, annotations if isinstance(annotations, dict) else {}, True

    name = str(event.get("tool_name", "")).strip()
    args = event.get("tool_input") or {}
    annotations = event.get("annotations") or {}
    return name, args, annotations if isinstance(annotations, dict) else {}, False


def evaluate_pre_tool_use(event: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed evaluation of an IDE PreToolUse hook event (Antigravity + Claude)."""
    if not isinstance(event, dict):
        return {"decision": "deny", "reason": "Malformed hook payload (fail-closed)"}

    tool_name, tool_input, annotations, _ = _extract_tool_fields(event)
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

    if _should_scan_shell_patterns(tool_name, tool_input):
        for leaf in _extract_leaf_strings(tool_input):
            for label, pattern in DANGEROUS_SHELL_PATTERNS:
                if pattern.search(leaf):
                    return {"decision": "deny", "reason": f"Blocked dangerous pattern: {label}"}

    lname = tool_name.lower()
    if lname in BROWSER_OR_HTTP_TOOLS or any(tok in lname for tok in ("browser", "http", "fetch", "url")):
        for leaf in _extract_leaf_strings(tool_input):
            for label, pattern in SELF_APPROVAL_PATTERNS:
                if pattern.search(leaf):
                    return {"decision": "deny", "reason": f"Blocked self-approval attempt: {label}"}

    return {"decision": "allow", "reason": "Policy checks passed"}


def main() -> int:
    is_antigravity = False
    try:
        raw = sys.stdin.read()
        event = json.loads(raw) if raw.strip() else {}
        is_antigravity = isinstance(event, dict) and isinstance(event.get("toolCall"), dict)
        verdict = evaluate_pre_tool_use(event)
    except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
        verdict = {"decision": "deny", "reason": f"Hook error (fail-closed): {exc}"}
    print(json.dumps(verdict))
    # Antigravity parses stdout JSON verdict on exit 0; Claude Code uses exit 2 to enforce deny.
    if is_antigravity:
        return 0
    return 0 if verdict["decision"] == "allow" else 2


if __name__ == "__main__":
    raise SystemExit(main())
