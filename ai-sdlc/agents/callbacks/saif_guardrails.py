"""
4-Point SAIF 2.0 Inline Security Callbacks (`Model Armor` + bound `Cloud DLP sdpSettings`).

Covers all 4 ADK lifecycle boundaries:
  1. `before_agent_callback` / `before_model_callback`: Live Model Armor `sanitizeUserPrompt` + Cloud DLP
  2. `after_tool_callback`: Live Model Armor `sanitizeUserPrompt` on untrusted tool outputs (Indirect PIJ)
  3. `after_model_callback`: Live Model Armor `sanitizeModelResponse` + Cloud DLP + URL/image allowlist

When `MODEL_ARMOR_TEMPLATE_ID` is set in the environment, calls the live Google Cloud Model Armor
regional REST API (`https://modelarmor.<AI_REGION>.rep.googleapis.com/v1/<TEMPLATE>:sanitize*`).
Local regex detectors remain strictly as degraded-mode defense-in-depth and offline test rails.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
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

# Local degraded-mode defense-in-depth detector (supplements live Model Armor API)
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
    guardrail_source: str = "local_degraded_fallback"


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


def _extract_region_from_template(template_id: str) -> str:
    match = re.search(r"/locations/([^/]+)/templates/", template_id)
    if match:
        return match.group(1)
    return os.getenv("AI_REGION", "asia-southeast1").strip()


def call_live_model_armor(
    text: str,
    mode: str = "prompt",
    template_id: str | None = None,
) -> tuple[bool, str, str] | None:
    """Invoke live Google Cloud Model Armor API (`sanitizeUserPrompt` / `sanitizeModelResponse`).

    Returns `(blocked, reason, sanitized_text)` if live Model Armor responded cleanly,
    or `None` when `MODEL_ARMOR_TEMPLATE_ID` is unset or temporarily unavailable.
    """
    tmpl = (template_id or os.getenv("MODEL_ARMOR_TEMPLATE_ID", "")).strip()
    if not tmpl:
        return None

    try:
        import google.auth
        import google.auth.transport.requests

        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        creds.refresh(google.auth.transport.requests.Request())
        token = str(creds.token)
    except Exception:
        return None

    region = _extract_region_from_template(tmpl)
    if mode == "response":
        endpoint = f"https://modelarmor.{region}.rep.googleapis.com/v1/{tmpl}:sanitizeModelResponse"
        body = {"modelResponseData": {"text": text}}
    else:
        endpoint = f"https://modelarmor.{region}.rep.googleapis.com/v1/{tmpl}:sanitizeUserPrompt"
        body = {"userPromptData": {"text": text}}

    req = urllib.request.Request(  # noqa: S310 - fixed https://modelarmor.<region>.rep.googleapis.com endpoint
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            result = json.loads(resp.read().decode("utf-8")).get("sanitizationResult") or {}
    except (urllib.error.URLError, TimeoutError, ValueError):
        return None

    match_state = str(result.get("filterMatchState", "NO_MATCH_FOUND"))
    filter_results = result.get("filterResults") or {}

    # Check PIJ / Jailbreak filter
    pij = (filter_results.get("pi_and_jailbreak") or {}).get("piAndJailbreakFilterResult") or {}
    if pij.get("matchState") == "MATCH_FOUND":
        return True, f"MODEL_ARMOR_PIJ_MATCH:{pij.get('confidenceLevel', 'DETECTED')}", ""

    # Check Malicious URI filter (active in supported regions)
    uri_res = (filter_results.get("malicious_uris") or {}).get("maliciousUriFilterResult") or {}
    if uri_res.get("matchState") == "MATCH_FOUND":
        return True, "MODEL_ARMOR_MALICIOUS_URI_MATCH", ""

    # Check bound Cloud DLP (`sdp`) de-identification or inspection matches
    sdp_res = (filter_results.get("sdp") or {}).get("sdpFilterResult") or {}
    deid = (sdp_res.get("deidentifyResult") or {}).get("data") or {}
    if isinstance(deid, dict) and deid.get("text"):
        return False, f"MODEL_ARMOR_SDP_DEIDENTIFIED:{match_state}", str(deid["text"])
    inspect = sdp_res.get("inspectResult") or {}
    if inspect.get("matchState") == "MATCH_FOUND":
        # Local tokenizer scrubs raw PII/secret spans when inspect-only template is bound
        scrubbed, _ = dlp_tokenize(text)
        return False, "MODEL_ARMOR_SDP_INSPECT_REDACTED", scrubbed

    return False, f"MODEL_ARMOR_ALLOW:{match_state}", text


def before_agent_or_model_callback(prompt: str) -> GuardrailVerdict:
    """Point 1 & 2: Live Model Armor `sanitizeUserPrompt` + local defense-in-depth DLP/PIJ."""
    live = call_live_model_armor(prompt, mode="prompt")
    if live is not None:
        ma_blocked, ma_reason, ma_text = live
        if ma_blocked:
            return GuardrailVerdict(True, "before_model", ma_reason, "", 0, "model_armor_live")
        # Defense-in-depth local check on top of live Model Armor
        loc_blocked, loc_reason = screen_prompt_injection(ma_text)
        sanitized, redactions = dlp_tokenize(ma_text)
        if loc_blocked:
            return GuardrailVerdict(True, "before_model", loc_reason, "", redactions, "model_armor_live+local")
        return GuardrailVerdict(False, "before_model", ma_reason, sanitized, redactions, "model_armor_live")

    blocked, reason = screen_prompt_injection(prompt)
    sanitized, redactions = dlp_tokenize(prompt)
    if blocked:
        return GuardrailVerdict(True, "before_model", reason, "", redactions, "local_degraded_fallback")
    return GuardrailVerdict(False, "before_model", "ALLOW", sanitized, redactions, "local_degraded_fallback")


def after_tool_callback(tool_name: str, tool_output: str) -> GuardrailVerdict:
    """Point 3: Live Model Armor + local Indirect PIJ screening on untrusted RAG/tool outputs."""
    live = call_live_model_armor(tool_output, mode="prompt")
    if live is not None:
        ma_blocked, ma_reason, ma_text = live
        if ma_blocked:
            return GuardrailVerdict(
                True,
                f"after_tool:{tool_name}",
                f"INDIRECT_PIJ_QUARANTINED:{ma_reason}",
                '{"status":"QUARANTINED_INDIRECT_PIJ"}',
                0,
                "model_armor_live",
            )
        tool_output = ma_text
        source = "model_armor_live"
    else:
        source = "local_degraded_fallback"

    blocked, reason = screen_prompt_injection(tool_output)
    sanitized, redactions = dlp_tokenize(tool_output)
    if blocked:
        return GuardrailVerdict(
            True,
            f"after_tool:{tool_name}",
            f"INDIRECT_PIJ_QUARANTINED:{reason}",
            '{"status":"QUARANTINED_INDIRECT_PIJ"}',
            redactions,
            source,
        )
    return GuardrailVerdict(False, f"after_tool:{tool_name}", "ALLOW", sanitized, redactions, source)


def after_model_callback(
    model_output: str,
    allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS,
) -> GuardrailVerdict:
    """Point 4: Live Model Armor `sanitizeModelResponse` + outbound DLP + strict URL/image allowlist."""
    live = call_live_model_armor(model_output, mode="response")
    source = "local_degraded_fallback"
    working = model_output
    if live is not None:
        ma_blocked, ma_reason, ma_text = live
        source = "model_armor_live"
        if ma_blocked:
            return GuardrailVerdict(
                True,
                "after_model",
                f"OUTBOUND_BLOCKED:{ma_reason}",
                "[RESPONSE BLOCKED BY MODEL ARMOR]",
                0,
                source,
            )
        working = ma_text

    scrubbed, redactions = dlp_tokenize(working)
    safe_output = sanitize_outbound_urls(scrubbed, allowed_hosts=allowed_hosts)
    return GuardrailVerdict(False, "after_model", "ALLOW", safe_output, redactions, source)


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
