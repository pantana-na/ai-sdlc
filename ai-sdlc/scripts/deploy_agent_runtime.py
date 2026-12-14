#!/usr/bin/env python3
"""
Vertex AI Agent Engine (`agent_runtime`) Deployment & Registration Script (`scripts/deploy_agent_runtime.py`).

Deploys the hardened ADK 2.0 container image (`agent-runtime@sha256:...`) to
Gemini Enterprise Agent Platform / Vertex AI Agent Engine (`reasoningEngines` API) in `AI_REGION`
using the dedicated `ai-sdlc-agent-<env>` service account, wiring `MODEL_ARMOR_TEMPLATE_ID`,
`SPANNER_*`, `HITL_GATE_URL`, and Gemini 4 model env vars.

Updates an existing ReasoningEngine with matching `displayName` idempotently (or creates one)
and writes the deployed resource name to stdout / optional `--out-file`.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _get_access_token() -> str:
    import google.auth
    import google.auth.transport.requests

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    creds.refresh(google.auth.transport.requests.Request())
    return str(creds.token)


def _api_request(
    method: str, url: str, token: str, payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS Vertex AI endpoint: {url}")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(  # noqa: S310 - fixed https://<region>-aiplatform.googleapis.com endpoint
        url,
        data=data,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"Vertex AI API {method} {url} failed (HTTP {exc.code}): {body}") from exc


class _AgentEngineLroError(RuntimeError):
    """Structured error raised when a Vertex AI Agent Engine LRO finishes with an error."""

    def __init__(self, error: dict[str, Any], metadata: dict[str, Any] | None = None) -> None:
        self.code = int(error.get("code") or 0)
        self.error = error
        self.metadata = metadata or {}
        logs_url = self.metadata.get("logsUrl") or self.metadata.get("logs_url") or ""
        suffix = f" | logs_url={logs_url}" if logs_url else ""
        super().__init__(f"Agent Engine LRO failed: {error}{suffix}")


def _wait_lro(region: str, op_name: str, token: str, timeout_sec: int = 600) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    url = f"https://{region}-aiplatform.googleapis.com/v1beta1/{op_name}"
    while time.monotonic() < deadline:
        res = _api_request("GET", url, token)
        if res.get("done"):
            if "error" in res:
                raise _AgentEngineLroError(res["error"], res.get("metadata"))
            return res
        time.sleep(10)
    raise TimeoutError(f"Timed out waiting for Agent Engine LRO: {op_name}")


def deploy_agent_engine(
    project: str,
    region: str,
    display_name: str,
    image_uri: str,
    service_account: str,
    env_vars: dict[str, str],
    max_attempts: int = 3,
    retry_delay_sec: int = 45,
) -> str:
    """Create or update a container-backed Vertex AI Agent Engine (`agent_runtime`).

    Retries boundedly on LRO `code=13` (INTERNAL), which commonly occurs on a brand-new
    GCP project's very first `CreateReasoningEngine` call while GCP lazily materializes
    `service-<PROJECT_NUM>@gcp-sa-aiplatform-re.iam.gserviceaccount.com` and propagates
    `roles/aiplatform.reasoningEngineServiceAgent` + Artifact Registry / actAs IAM.
    """
    base = f"https://{region}-aiplatform.googleapis.com/v1beta1/projects/{project}/locations/{region}"

    # Agent Runtime reserves GOOGLE_CLOUD_PROJECT (injected automatically by platform)
    filtered_env = [
        {"name": k, "value": v}
        for k, v in sorted(env_vars.items())
        if k != "GOOGLE_CLOUD_PROJECT" and v != ""
    ]

    spec_body: dict[str, Any] = {
        "displayName": display_name,
        "description": "Redeployable Enterprise AI-SDLC ADK 2.0 Multi-Agent Runtime (All Gemini 4)",
        "spec": {
            "serviceAccount": service_account,
            "agentFramework": "google-adk",
            "deploymentSpec": {
                "env": filtered_env,
                "minInstances": 1,
                "maxInstances": 3,
                "containerConcurrency": 8,
                "resourceLimits": {"cpu": "2", "memory": "4Gi"},
            },
            "containerSpec": {
                "imageUri": image_uri,
            },
        },
    }

    for attempt in range(1, max(1, max_attempts) + 1):
        token = _get_access_token()
        # Re-check if a ReasoningEngine with this displayName already exists on each attempt
        listed = _api_request("GET", f"{base}/reasoningEngines", token)
        existing_name: str | None = None
        for eng in listed.get("reasoningEngines") or []:
            if eng.get("displayName") == display_name:
                existing_name = str(eng["name"])
                break

        try:
            if existing_name:
                op = _api_request(
                    "PATCH",
                    (
                        f"https://{region}-aiplatform.googleapis.com/v1beta1/{existing_name}"
                        "?updateMask=spec.container_spec,spec.deployment_spec,spec.agent_framework"
                    ),
                    token,
                    spec_body,
                )
                done = _wait_lro(region, str(op["name"]), token)
                return str((done.get("response") or {}).get("name") or existing_name)

            op = _api_request("POST", f"{base}/reasoningEngines", token, spec_body)
            done = _wait_lro(region, str(op["name"]), token)
            resource_name = str((done.get("response") or {}).get("name") or "")
            if not resource_name:
                resource_name = str(op["name"]).partition("/operations/")[0]
            return resource_name
        except _AgentEngineLroError as exc:
            if exc.code == 13 and attempt < max_attempts:
                print(
                    f"[WARN] Agent Engine LRO attempt {attempt}/{max_attempts} failed with code=13 "
                    f"(often brand-new project service-agent IAM propagation); retrying in {retry_delay_sec}s...",
                    file=sys.stderr,
                )
                time.sleep(retry_delay_sec)
                continue
            raise
    raise RuntimeError("Unreachable: Agent Engine deployment exhausted retry attempts")


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy ADK 2.0 container to Vertex AI agent_runtime.")
    parser.add_argument("--project", required=True)
    parser.add_argument("--region", default="asia-southeast1")
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--image-uri", required=True)
    parser.add_argument("--service-account", required=True)
    parser.add_argument(
        "--manifest",
        default="",
        help="Optional agents-cli-manifest.yaml whose env: map seeds runtime environment variables",
    )
    parser.add_argument("--env", action="append", default=[], help="KEY=VALUE env var (repeatable, overrides manifest)")
    parser.add_argument("--out-file", default="", help="Optional path to write deployed resource name")
    args = parser.parse_args()

    env_map: dict[str, str] = {
        "GOOGLE_GENAI_USE_VERTEXAI": "TRUE",
        "GOOGLE_CLOUD_LOCATION": "global",
        "GOOGLE_CLOUD_AGENT_ENGINE_ENABLE_TELEMETRY": "true",
    }
    if args.manifest:
        manifest_path = Path(args.manifest)
        if manifest_path.exists():
            import yaml

            doc = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
            for k, v in (doc.get("env") or {}).items():
                key = str(k).strip()
                if key and key != "GOOGLE_CLOUD_PROJECT" and v is not None and str(v) != "":
                    env_map[key] = str(v)
    for pair in args.env:
        if "=" in pair:
            k, v = pair.split("=", 1)
            env_map[k.strip()] = v.strip()

    resource_name = deploy_agent_engine(
        project=args.project,
        region=args.region,
        display_name=args.display_name,
        image_uri=args.image_uri,
        service_account=args.service_account,
        env_vars=env_map,
    )
    if args.out_file:
        Path(args.out_file).write_text(resource_name + "\n", encoding="utf-8")
    print(f"[OK] Deployed ADK 2.0 agent_runtime: {resource_name}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
