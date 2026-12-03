"""Memory Bank Poisoning Hygiene Gate (`memory_sanitizer.py`)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agents.callbacks.saif_guardrails import dlp_tokenize, screen_prompt_injection

UNTRUSTED_BLOCK_RE = re.compile(
    r"<untrusted_content>[\s\S]*?</untrusted_content>", re.IGNORECASE
)


@dataclass(frozen=True)
class MemorySanitizeResult:
    accepted: bool
    reason: str
    sanitized_content: str


def inspect_for_memory_poisoning(candidate_memory: str) -> MemorySanitizeResult:
    """Strip untrusted tags, block prompt-injection directives, and DLP-redact before Memory Bank write."""
    cleaned = UNTRUSTED_BLOCK_RE.sub("", candidate_memory).strip()
    if not cleaned:
        return MemorySanitizeResult(False, "EMPTY_AFTER_STRIPPING_UNTRUSTED", "")

    blocked, reason = screen_prompt_injection(cleaned)
    if blocked:
        return MemorySanitizeResult(False, f"MEMORY_POISONING_BLOCKED:{reason}", "")

    tokenized, _ = dlp_tokenize(cleaned)
    return MemorySanitizeResult(True, "ALLOW", tokenized)
