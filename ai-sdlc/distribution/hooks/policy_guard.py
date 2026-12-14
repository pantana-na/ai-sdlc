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
import shlex
import sys
from pathlib import Path
from typing import Any

DANGEROUS_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Root filesystem wipe", re.compile(r"(?:^|[;&|]\s*)(?:/(?:usr/)?bin/)?rm\b[^\n;&|]*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)[^\n;&|]*(?:\s+/(?:\*|\.\.)?(?:\s|$)|\s+(?:~|\$HOME|\$\{HOME\})(?:/\*?)?(?:\s|$))")),
    ("Unpinned remote pipe-to-shell", re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(?:/(?:usr/)?bin/)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^\n|]*\|\s*python3?\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\beval\s+[\"']?\$\(\s*(curl|wget)\b")),
    ("Force push to protected branch", re.compile(r"\bgit\s+push\b[^\n;&|]*(?:--force(?:-with-lease|-if-includes)?|-f\b|--mirror\b|\s\+[^\s;&|]+)")),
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

_CLOUDBUILD_SUBMIT_RE = re.compile(r"\bgcloud\s+builds\s+submit\b", re.IGNORECASE)
_CLOUDBUILD_TAG_FLAG_RE = re.compile(r"(?:^|\s)(--tag(?:\s|=|$)|-t(?:\s|=|$))")
_CLOUDBUILD_CONFIG_FLAG_RE = re.compile(r"(?:^|\s)--config(?:\s|=)")
_CD_DIR_RE = re.compile(r"\bcd\s+(['\"]?)([^'\"&;|\n]+?)\1(?:\s*[&;|\n]|$)")


def _is_shell_tool(tool_name: str) -> bool:
    lname = tool_name.lower()
    return lname in SHELL_AND_EXEC_TOOLS or any(tok in lname for tok in ("shell", "bash", "exec", "command", "terminal"))


def _dir_has_cloudbuild_yaml(start_dir: Path) -> bool:
    """Return True if `start_dir` (or an ancestor up to repo `.git` root) contains `cloudbuild.yaml`."""
    try:
        cur = start_dir.resolve()
    except OSError:
        return False
    if cur.is_file():
        cur = cur.parent
    for _ in range(5):
        if (cur / "cloudbuild.yaml").is_file() or (cur / "cloudbuild.yml").is_file():
            return True
        if (cur / ".git").exists() or cur.parent == cur:
            break
        cur = cur.parent
    return False


_SHELL_SPLIT_RE = re.compile(r"(?:&&|\|\||;|\||\n)")


def _detect_tokenized_shell_bypass(cmd_text: str) -> str | None:
    """Tokenized (`shlex`) inspection catching split flags (`rm -r -f /*`), refspec `+main`, and `.env` exports."""
    for segment in _SHELL_SPLIT_RE.split(cmd_text):
        seg = segment.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue

        # Skip leading env assignments or `sudo` / `env`
        idx = 0
        while idx < len(tokens) and (tokens[idx] in ("sudo", "env", "command") or "=" in tokens[idx]):
            idx += 1
        if idx >= len(tokens):
            continue

        prog = Path(tokens[idx]).name
        rest = tokens[idx + 1 :]

        if prog == "rm":
            has_recursive = any(
                t in ("--recursive", "-R", "-r") or (t.startswith("-") and not t.startswith("--") and ("r" in t or "R" in t))
                for t in rest
            )
            has_force = any(
                t == "--force" or (t.startswith("-") and not t.startswith("--") and "f" in t)
                for t in rest
            )
            targets = [t for t in rest if not t.startswith("-")]
            dangerous_targets = {
                "/",
                "/*",
                "/.",
                "/..",
                "~",
                "~/",
                "~/*",
                "$HOME",
                "${HOME}",
                "$HOME/*",
                "${HOME}/*",
                "/etc",
                "/usr",
                "/bin",
                "/sbin",
                "/lib",
                "/lib64",
                "/var",
                "/boot",
                "/root",
                "/home",
                "/opt",
                "/sys",
                "/proc",
                "/dev",
            }
            if has_recursive and (has_force or any(t.rstrip("/") in dangerous_targets or t in dangerous_targets for t in targets)):
                if any(
                    t in dangerous_targets
                    or t.rstrip("/") in dangerous_targets
                    or re.fullmatch(r"/+\*?", t)
                    for t in targets
                ):
                    return "Blocked dangerous pattern: Root/Home/System recursive filesystem wipe"

        if prog == "git" and len(rest) >= 1 and rest[0] == "push":
            push_args = rest[1:]
            for arg in push_args:
                if arg in ("-f", "--force", "--force-with-lease", "--force-if-includes", "--mirror"):
                    return "Blocked dangerous pattern: Force push to protected branch"
                if arg.startswith("+") and len(arg) > 1:
                    return "Blocked dangerous pattern: Force refspec (+branch) git push"

        if prog in ("export", "eval") and any(".env" in t for t in rest):
            return "Blocked dangerous pattern: Unsafe shell export/eval of .env"
    return None


def _detect_cloudbuild_tag_bypass(cmd_text: str, event: dict[str, Any], tool_input: Any) -> str | None:
    """Block `gcloud builds submit --tag` (without `--config=...`) when the repo defines `cloudbuild.yaml`."""
    if not _CLOUDBUILD_SUBMIT_RE.search(cmd_text):
        return None
    if not _CLOUDBUILD_TAG_FLAG_RE.search(cmd_text):
        return None
    if _CLOUDBUILD_CONFIG_FLAG_RE.search(cmd_text):
        return None

    candidate_dirs: list[Path] = []
    for raw_dir in (
        event.get("cwd"),
        event.get("workspaceRoot"),
        tool_input.get("cwd") if isinstance(tool_input, dict) else None,
        tool_input.get("Cwd") if isinstance(tool_input, dict) else None,
    ):
        if isinstance(raw_dir, str) and raw_dir.strip():
            candidate_dirs.append(Path(raw_dir.strip()))

    for m in _CD_DIR_RE.finditer(cmd_text):
        cd_target = m.group(2).strip()
        if cd_target:
            candidate_dirs.append(Path(cd_target).expanduser())

    tokens = cmd_text.strip().split()
    if tokens:
        tail_path = Path(tokens[-1].strip("'\"")).expanduser()
        if tail_path.exists():
            candidate_dirs.append(tail_path)

    if not candidate_dirs:
        candidate_dirs.append(Path.cwd())

    if any(_dir_has_cloudbuild_yaml(d) for d in candidate_dirs):
        return (
            "Blocked Cloud Build CI bypass: 'gcloud builds submit --tag' skips cloudbuild.yaml "
            "(tests, PBT, agent evals, SAST, SLSA L3 & HITL). Use 'gcloud builds submit --config=cloudbuild.yaml' instead."
        )
    return None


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
        leaves = _extract_leaf_strings(tool_input)
        for leaf in leaves:
            for label, pattern in DANGEROUS_SHELL_PATTERNS:
                if pattern.search(leaf):
                    return {"decision": "deny", "reason": f"Blocked dangerous pattern: {label}"}
        if _is_shell_tool(tool_name):
            for leaf in leaves:
                tok_bypass = _detect_tokenized_shell_bypass(leaf)
                if tok_bypass:
                    return {"decision": "deny", "reason": tok_bypass}
                cb_bypass = _detect_cloudbuild_tag_bypass(leaf, event, tool_input)
                if cb_bypass:
                    return {"decision": "deny", "reason": cb_bypass}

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
