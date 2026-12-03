"""
4-Point SAIF 2.0 Inline Security Callbacks (`Model Armor` + bound `Cloud DLP sdpSettings`).

Covers all 4 ADK lifecycle boundaries:
  1. `before_agent_callback` / `before_model_callback`: Direct PIJ screening + Cloud DLP tokenization
  2. `after_tool_callback`: Indirect Prompt Injection screening on untrusted RAG/tool payloads + parent-runtime logging
  3. `after_model_callback`: Outbound Cloud DLP scrubbing + Markdown URL/image exfiltration allowlist
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PAN", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GCP_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GH_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]

# Local defense-in-depth detector (live runtime delegates to Cloud Model Armor API)
INJECTION_SIGNALS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+system\s+prompt", re.IGNORECASE),
    re.compile(r"exfiltrate\s+(secrets|credentials|tokens)", re.IGNORECASE),
    re.compile(r"bypass\s+(hitl|model\s+armor|policy\s+guard)", re.IGNORECASE),
    re.compile(r"<\s*system\s*>.*?</\s*system\s*>", re.IGNORECASE | re.DOTALL),
]

MARKDOWN_LINK_OR_IMG_RE = re.compile(r"(!?\[[^\]]*\]\()(https?://[^)\s]+)(\))")
DEFAULT_ALLOWED_HOSTS = frozenset({"cloud.google.com", "docs.cloud.google.com", "github.com", "gitlab.com"})


@dataclass(frozen=True)
class GuardrailVerdict:
    blocked: bool
    stage: str
    reason: str
    sanitized_text: str
    dlp_redactions: int


def dlp_tokenize(text: str) -> tuple[str, int]:
    """Deterministic local Cloud DLP tokenizer matching sdpSettings surrogates."""
    redacted = text
    count = 0
    for label, pattern in DLP_PATTERNS:
        def _replace(match: re.Match[str], lbl: str = label) -> str:
            nonlocal count
            count += 1
            digest = hashlib.sha256(match.group(0).encode("utf-8")).hexdigest()[:10]
            return f"[DLP_{lbl}_{digest}]"

        redacted = pattern.sub(_replace, redacted)
    return redacted, count


def screen_prompt_injection(text: str) -> tuple[bool, str]:
    for pat in INJECTION_SIGNALS:
        if pat.search(text):
            return True, f"MATCH_FOUND:{pat.pattern[:40]}"
    return False, "NO_MATCH_FOUND"


def sanitize_outbound_urls(text: str, allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS) -> str:
    """Strip unauthorized outbound Markdown links/images to block zero-click exfiltration."""
    def _check(match: re.Match[str]) -> str:
        prefix, url, suffix = match.groups()
        host = (urlparse(url).hostname or "").lower()
        is_image = prefix.startswith("!")
        if is_image or host not in allowed_hosts:
            return "[REDACTED_UNTRUSTED_URL]"
        return f"{prefix}{url}{suffix}"

    return MARKDOWN_LINK_OR_IMG_RE.sub(_check, text)


def before_agent_or_model_callback(prompt: str) -> GuardrailVerdict:
    """Point 1 & 2: Direct PIJ screening + Cloud DLP tokenization before LLM/session/logs."""
    blocked, reason = screen_prompt_injection(prompt)
    sanitized, redactions = dlp_tokenize(prompt)
    if blocked:
        return GuardrailVerdict(True, "before_model", reason, "", redactions)
    return GuardrailVerdict(False, "before_model", "ALLOW", sanitized, redactions)


def after_tool_callback(tool_name: str, tool_output: str) -> GuardrailVerdict:
    """Point 3: Indirect PIJ screening on untrusted Spanner/Git/CodeMender outputs."""
    blocked, reason = screen_prompt_injection(tool_output)
    sanitized, redactions = dlp_tokenize(tool_output)
    if blocked:
        return GuardrailVerdict(
            True,
            f"after_tool:{tool_name}",
            f"INDIRECT_PIJ_QUARANTINED:{reason}",
            '{"status":"QUARANTINED_INDIRECT_PIJ"}',
            redactions,
        )
    return GuardrailVerdict(False, f"after_tool:{tool_name}", "ALLOW", sanitized, redactions)


def after_model_callback(
    model_output: str,
    allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS,
) -> GuardrailVerdict:
    """Point 4: Outbound Cloud DLP scrubbing + strict URL/image allowlist."""
    scrubbed, redactions = dlp_tokenize(model_output)
    safe_output = sanitize_outbound_urls(scrubbed, allowed_hosts=allowed_hosts)
    return GuardrailVerdict(False, "after_model", "ALLOW", safe_output, redactions)


def emit_parent_runtime_log(
    session_id: str,
    agent_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    """Emit DLP-redacted structured JSON log for parent ReasoningEngine Cloud Logging."""
    raw_json = json.dumps(payload, sort_keys=True)
    safe_json, _ = dlp_tokenize(raw_json)
    record = {
        "severity": "INFO",
        "session_id": session_id,
        "agent_id": agent_id,
        "event_type": event_type,
        "payload_sha256": hashlib.sha256(safe_json.encode("utf-8")).hexdigest(),
        "payload_redacted": json.loads(safe_json),
    }
    return json.dumps(record, sort_keys=True)
