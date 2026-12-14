#!/usr/bin/env python3
"""
Atomic 4-IDE Workstation & Repository Hydrator (`distribution/hub_sync.py`).

Supports full enterprise IDE wiring lifecycle across Antigravity, Claude Code,
VS Code/Copilot, and OpenAI Codex:
  1. Auto-registers Fail-Closed `PreToolUse` hooks using each IDE's NATIVE schema & discovery path:
     - Antigravity repo: `_agents/hooks.json` + plugin `_agents/plugins/ai-sdlc/hooks.json`
     - Antigravity user: `~/.gemini/config/hooks.json` (named hook object + nested `hooks`)
     - Claude Code: `.claude/settings.json` / `~/.claude/settings.json`
     - VS Code/Copilot & Codex: `.vscode/ai-sdlc-hooks.json`, `.codex/hooks.json`
  2. Wires Antigravity MCP via native paths (`~/.gemini/config/mcp_config.json` for `--scope user`,
     or native Antigravity plugin `_agents/plugins/ai-sdlc/{plugin.json,mcp_config.json}` for `--scope repo`)
     and pairs HTTPS Cloud Run endpoints with `mcp_oidc_bridge.py` (Stdio-to-HTTP OIDC auto-refresh)
     so developers need ZERO manual proxy terminals and never hit HTTP 403!
  3. Supports `--scope repo` (Git-committed team config) & `--scope user` (global workstation)
  4. Auto-discovers live Cloud Run `--mcp-url` from `scripts/ide-wiring.json` + `gcloud`
     and supports `--verify` (live auth + `/health` + MCP `tools/list` check)
  5. Non-destructively hydrates `AGENTS.md` via delimited `<!-- BEGIN AI-SDLC MANAGED -->` blocks
  6. Supports `--from-hub` remote skill ZIP download with fail-closed Cloud KMS P-256 verification
  7. Supports `--upgrade` (prunes retired managed skills) and `--uninstall` (reverses only
     toolkit-managed entries/files while leaving user MCP servers, hooks & docs intact)
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

SUPPORTED_IDES = ("antigravity", "claude", "copilot", "codex")
MANAGED_TAG = "ai-sdlc-hub-sync"
ANTIGRAVITY_HOOK_KEY = "ai-sdlc-policy-guard"
ANTIGRAVITY_PLUGIN_REL = "_agents/plugins/ai-sdlc"
AGENTS_BEGIN_MARKER = "<!-- BEGIN AI-SDLC MANAGED -->"
AGENTS_END_MARKER = "<!-- END AI-SDLC MANAGED -->"

# Official IDE discovery paths for repo scope
REPO_MCP_CONFIG_PATHS: dict[str, str] = {
    "antigravity": f"{ANTIGRAVITY_PLUGIN_REL}/mcp_config.json",
    "claude": ".mcp.json",
    "copilot": ".vscode/mcp.json",
    "codex": ".codex/mcp_config.json",
}

REPO_HOOK_CONFIG_PATHS: dict[str, str] = {
    "antigravity": "_agents/hooks.json",
    "claude": ".claude/settings.json",
    "copilot": ".vscode/ai-sdlc-hooks.json",
    "codex": ".codex/hooks.json",
}

# Official IDE discovery paths for global workstation (`--scope user`)
USER_MCP_CONFIG_PATHS: dict[str, str] = {
    "antigravity": ".gemini/config/mcp_config.json",
    "claude": ".claude.json",
    "copilot": ".config/Code/User/mcp.json",
    "codex": ".codex/mcp_config.json",
}

USER_HOOK_CONFIG_PATHS: dict[str, str] = {
    "antigravity": ".gemini/config/hooks.json",
    "claude": ".claude/settings.json",
    "copilot": ".config/Code/User/ai-sdlc-hooks.json",
    "codex": ".codex/hooks.json",
}

IDE_MCP_CONFIG_PATHS = REPO_MCP_CONFIG_PATHS


def atomic_write_bytes(target: Path, payload: bytes) -> None:
    """Write file atomically using tempfile + fsync + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-hub-sync-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        if Path(tmp_name).exists():
            Path(tmp_name).unlink()
        raise


def atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically using tempfile + fsync + os.replace."""
    atomic_write_bytes(target, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"))


def atomic_write_text(target: Path, text: str) -> None:
    """Write UTF-8 text atomically."""
    atomic_write_bytes(target, text.encode("utf-8"))


def _read_json_or_empty(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    return json.loads(raw)


def _is_local_proxy_url(url: str) -> bool:
    lower = url.lower()
    return lower.startswith("http://127.0.0.1") or lower.startswith("http://localhost")


def _build_mcp_server_entry(
    mcp_url: str,
    bridge_script_arg: str | None = None,
    transport: str = "auto",
) -> dict[str, Any]:
    """Build MCP server entry: Stdio OIDC bridge for HTTPS Cloud Run, or HTTP for local proxy."""
    use_bridge = (
        transport == "bridge"
        or (transport == "auto" and not _is_local_proxy_url(mcp_url) and bridge_script_arg is not None)
    )
    if use_bridge and bridge_script_arg:
        return {
            "command": "python3",
            "args": [bridge_script_arg, "--mcp-url", mcp_url],
            "env": {"AI_SDLC_MCP_URL": mcp_url},
            "managedBy": MANAGED_TAG,
        }
    return {
        "type": "http",
        "url": mcp_url,
        "protocolVersion": "2025-03-26",
        "headers": {"Authorization": "Bearer local-proxy-session-token"} if _is_local_proxy_url(mcp_url) else {},
        "managedBy": MANAGED_TAG,
    }


def merge_mcp_config_nondestructive(
    config_path: Path,
    server_name: str,
    mcp_url: str,
    ide: str,
    bridge_script_arg: str | None = None,
    transport: str = "auto",
) -> dict[str, Any]:
    """Non-destructively inject the Unified MCP endpoint while preserving user servers."""
    existing = _read_json_or_empty(config_path)
    root_key = "servers" if ide == "copilot" else "mcpServers"
    servers = dict(existing.get(root_key) or {})
    servers[server_name] = _build_mcp_server_entry(
        mcp_url=mcp_url,
        bridge_script_arg=bridge_script_arg,
        transport=transport,
    )
    existing[root_key] = servers
    atomic_write_json(config_path, existing)
    return existing


def remove_managed_mcp_entry(config_path: Path, server_name: str, ide: str) -> bool:
    """Remove only the toolkit-managed MCP server entry, preserving all user servers."""
    if not config_path.exists():
        return False
    existing = _read_json_or_empty(config_path)
    root_key = "servers" if ide == "copilot" else "mcpServers"
    servers = dict(existing.get(root_key) or {})
    entry = servers.get(server_name)
    if not isinstance(entry, dict) or entry.get("managedBy") != MANAGED_TAG:
        return False
    del servers[server_name]
    existing[root_key] = servers
    atomic_write_json(config_path, existing)
    return True


def merge_hook_config_nondestructive(
    config_path: Path,
    hook_script_command: str,
    ide: str,
) -> dict[str, Any]:
    """Non-destructively register the fail-closed PreToolUse hook using each IDE's native schema."""
    existing = _read_json_or_empty(config_path)

    # Antigravity official schema (hooks.md): top-level named hook object with nested `hooks` array
    if ide == "antigravity":
        existing[ANTIGRAVITY_HOOK_KEY] = {
            "enabled": True,
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_script_command,
                            "timeout": 15,
                        }
                    ],
                }
            ],
        }
        atomic_write_json(config_path, existing)
        return existing

    # Claude Code / VS Code / Codex schema
    hooks = dict(existing.get("hooks") or {})
    pre_tool_list = list(hooks.get("PreToolUse") or [])
    preserved = [
        item
        for item in pre_tool_list
        if not (isinstance(item, dict) and item.get("managedBy") == MANAGED_TAG)
    ]

    if ide == "claude":
        managed_entry: dict[str, Any] = {
            "matcher": "*",
            "managedBy": MANAGED_TAG,
            "hooks": [
                {
                    "type": "command",
                    "command": hook_script_command,
                    "managedBy": MANAGED_TAG,
                }
            ],
        }
    else:
        managed_entry = {
            "matcher": "*",
            "type": "command",
            "command": hook_script_command,
            "failClosed": True,
            "managedBy": MANAGED_TAG,
        }

    preserved.append(managed_entry)
    hooks["PreToolUse"] = preserved
    existing["hooks"] = hooks
    atomic_write_json(config_path, existing)
    return existing


def remove_managed_hook_entry(config_path: Path, ide: str = "") -> bool:
    """Remove only toolkit-managed PreToolUse entries while keeping user hooks intact."""
    if not config_path.exists():
        return False
    existing = _read_json_or_empty(config_path)

    if ide == "antigravity" or ANTIGRAVITY_HOOK_KEY in existing:
        if ANTIGRAVITY_HOOK_KEY not in existing:
            return False
        del existing[ANTIGRAVITY_HOOK_KEY]
        atomic_write_json(config_path, existing)
        return True

    hooks = dict(existing.get("hooks") or {})
    pre_tool_list = list(hooks.get("PreToolUse") or [])
    preserved = [
        item
        for item in pre_tool_list
        if not (isinstance(item, dict) and item.get("managedBy") == MANAGED_TAG)
    ]
    if len(preserved) == len(pre_tool_list):
        return False
    if preserved:
        hooks["PreToolUse"] = preserved
    else:
        hooks.pop("PreToolUse", None)
    if hooks:
        existing["hooks"] = hooks
    else:
        existing.pop("hooks", None)
    atomic_write_json(config_path, existing)
    return True


def hydrate_agents_md(toolkit_root: Path, target_dir: Path) -> str:
    """Copy or inject delimited managed AGENTS.md block without clobbering user instructions."""
    src_agents_md = toolkit_root / "AGENTS.md"
    if not src_agents_md.exists():
        return "skipped"

    managed_body = src_agents_md.read_text(encoding="utf-8").strip()
    managed_block = f"{AGENTS_BEGIN_MARKER}\n{managed_body}\n{AGENTS_END_MARKER}\n"
    dst_agents_md = target_dir / "AGENTS.md"

    if not dst_agents_md.exists():
        atomic_write_text(dst_agents_md, managed_block)
        return "created"

    current = dst_agents_md.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"{re.escape(AGENTS_BEGIN_MARKER)}.*?{re.escape(AGENTS_END_MARKER)}\n?",
        flags=re.DOTALL,
    )
    if pattern.search(current):
        updated = pattern.sub(managed_block, current, count=1)
    else:
        sep = "\n\n" if current and not current.endswith("\n\n") else ("\n" if current and not current.endswith("\n") else "")
        updated = f"{current}{sep}{managed_block}"
    atomic_write_text(dst_agents_md, updated)
    return "merged"


def remove_managed_agents_md(target_dir: Path, agents_md_mode: str) -> bool:
    """Cleanly remove managed AGENTS.md block (or file if created exclusively by toolkit)."""
    dst_agents_md = target_dir / "AGENTS.md"
    if not dst_agents_md.exists():
        return False
    current = dst_agents_md.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"\n*{re.escape(AGENTS_BEGIN_MARKER)}.*?{re.escape(AGENTS_END_MARKER)}\n?",
        flags=re.DOTALL,
    )
    if not pattern.search(current):
        return False
    remainder = pattern.sub("", current, count=1).strip()
    if not remainder and agents_md_mode == "created":
        dst_agents_md.unlink()
    else:
        atomic_write_text(dst_agents_md, (remainder + "\n") if remainder else "")
    return True


def _safe_extract_zip(zip_bytes: bytes, dest_dir: Path) -> list[str]:
    """Safely extract a verified skill ZIP with strict Zip-Slip traversal protection."""
    dest_resolved = dest_dir.resolve()
    extracted: list[str] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            member = info.filename
            if member.startswith("/") or member.startswith("\\") or ".." in Path(member).parts:
                raise ValueError(f"Zip-Slip path traversal rejected in hub bundle: {member}")
            target = (dest_resolved / member).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise ValueError(f"Zip-Slip target escape rejected: {member}")
        dest_resolved.mkdir(parents=True, exist_ok=True)
        for info in zf.infolist():
            if info.is_dir():
                continue
            target = (dest_resolved / info.filename).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(target, zf.read(info.filename))
            extracted.append(info.filename)
    return extracted


def _gcloud_bin() -> str:
    gcloud = shutil.which("gcloud")
    if not gcloud:
        raise RuntimeError("`gcloud` CLI not found on PATH. Install Google Cloud SDK first.")
    return gcloud


def _fetch_gcloud_identity_token() -> str:
    """Obtain an active OIDC identity token from gcloud for Cloud Run Zero-Trust auth."""
    res = subprocess.run(  # noqa: S603 - resolved absolute gcloud executable, shell=False
        [_gcloud_bin(), "auth", "print-identity-token"],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(
            "Unable to obtain gcloud identity token. Run `gcloud auth login` first."
        )
    return res.stdout.strip()


def _base_url_from_mcp(mcp_url: str) -> str:
    return mcp_url[:-4] if mcp_url.rstrip("/").endswith("/mcp") else mcp_url.rstrip("/")


def _default_hub_http_get(url: str, headers: dict[str, str]) -> tuple[bytes, dict[str, str]]:
    if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ValueError(f"Refusing non-HTTPS remote hub URL: {url}")
    req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.read(), resp_headers


def pull_verified_skills_from_hub(
    mcp_url: str,
    dest_skills_dir: Path,
    public_key_pem: bytes | None = None,
    require_kms_signature: bool = True,
    http_get: Callable[[str, dict[str, str]], tuple[bytes, dict[str, str]]] | None = None,
    auth_headers: dict[str, str] | None = None,
) -> list[str]:
    """Pull versioned skill ZIPs from Unified MCP hub and verify Cloud KMS P-256 signatures."""
    if require_kms_signature and not public_key_pem:
        raise ValueError(
            "KMS public key PEM is required for --from-hub when require_kms_signature=True "
            "(pass --kms-public-key /path/to/pub.pem)."
        )

    getter = http_get or _default_hub_http_get
    base_url = _base_url_from_mcp(mcp_url)
    headers = dict(auth_headers or {})
    if not headers:
        if _is_local_proxy_url(base_url):
            headers["Authorization"] = "Bearer local-proxy-session-token"
        else:
            token = _fetch_gcloud_identity_token()
            app_bearer = os.getenv("HUB_AUTH_TOKEN", "").strip() or "gcloud-oidc-verified-session"
            headers["X-Serverless-Authorization"] = f"Bearer {token}"
            headers["Authorization"] = f"Bearer {app_bearer}"

    catalog_bytes, _ = getter(f"{base_url}/v1/catalog", headers)
    catalog = json.loads(catalog_bytes.decode("utf-8"))
    skills_list: list[str] = list(catalog.get("skills") or [])
    if not skills_list:
        raise RuntimeError(f"Hub catalog at {base_url}/v1/catalog returned zero skills")

    installed: list[str] = []
    dest_skills_dir.mkdir(parents=True, exist_ok=True)
    for skill_name in skills_list:
        clean_name = re.sub(r"^private-", "", str(skill_name)).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", clean_name):
            raise ValueError(f"Unsafe skill identifier returned by hub catalog: {skill_name!r}")

        zip_bytes, resp_headers = getter(
            f"{base_url}/v1/skills/{skill_name}.zip?alt=media", headers
        )
        sig_b64 = resp_headers.get("x-ai-sdlc-kms-signature", "").strip()
        if require_kms_signature:
            from distribution.kms_signer import verify_zip_signature

            assert public_key_pem is not None  # noqa: S101 - guarded at function entry
            if not sig_b64 or not verify_zip_signature(zip_bytes, sig_b64, public_key_pem):
                raise ValueError(
                    f"KMS P-256 signature verification FAILED for hub skill '{skill_name}' (fail-closed)"
                )

        skill_target_dir = dest_skills_dir / clean_name.replace("-", "_")
        if skill_target_dir.exists():
            shutil.rmtree(skill_target_dir)
        _safe_extract_zip(zip_bytes, skill_target_dir)
        installed.append(skill_target_dir.name)
    return sorted(installed)


def discover_mcp_url(
    toolkit_root: Path,
    env_name: str = "nonprod",
    explicit_url: str | None = None,
    use_proxy_url: bool = False,
    proxy_port: int = 8080,
) -> str:
    """Auto-discover live Cloud Run Unified MCP URL via ide-wiring.json + gcloud."""
    if explicit_url and explicit_url.strip():
        return explicit_url.strip()
    if use_proxy_url:
        return f"http://127.0.0.1:{proxy_port}/mcp"
    env_override = os.getenv("AI_SDLC_MCP_URL", "").strip()
    if env_override:
        return env_override

    wiring_file = toolkit_root / "scripts" / "ide-wiring.json"
    if not wiring_file.exists():
        raise RuntimeError(
            f"Cannot auto-discover --mcp-url: {wiring_file} not found. "
            "Pass --mcp-url explicitly or run scripts/render_env_config.py first."
        )
    wiring = json.loads(wiring_file.read_text(encoding="utf-8"))
    env_cfg = (wiring.get("environments") or {}).get(env_name)
    if not isinstance(env_cfg, dict):
        raise RuntimeError(f"Environment '{env_name}' not found in {wiring_file}")

    project = str(env_cfg.get("project", "")).strip()
    region = str(env_cfg.get("region", "")).strip()
    service = str(env_cfg.get("middleware_service", "")).strip()
    if not (project and region and service):
        raise RuntimeError(f"Incomplete ide-wiring.json metadata for env '{env_name}': {env_cfg}")

    res = subprocess.run(  # noqa: S603 - resolved absolute gcloud executable, shell=False
        [
            _gcloud_bin(),
            "run",
            "services",
            "describe",
            service,
            f"--project={project}",
            f"--region={region}",
            "--format=value(status.url)",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(
            f"Failed to auto-discover live Cloud Run URL for {service} ({project}/{region}): "
            f"{res.stderr.strip() or 'service not deployed'}. Pass --mcp-url explicitly."
        )
    return f"{res.stdout.strip().rstrip('/')}/mcp"


def verify_live_connectivity(
    mcp_url: str,
    http_request: Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]] | None = None,
) -> dict[str, Any]:
    """Verify gcloud auth + live /health + MCP tools/list connectivity."""
    base_url = _base_url_from_mcp(mcp_url)
    is_local = _is_local_proxy_url(base_url)

    def _default_req(
        method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, bytes]:
        if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError(f"Refusing non-HTTPS verification URL: {url}")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    requester = http_request or _default_req
    health_headers: dict[str, str] = {}
    mcp_headers: dict[str, str] = {"Content-Type": "application/json"}
    auth_mode = "local-proxy"

    if is_local:
        mcp_headers["Authorization"] = "Bearer local-proxy-session-token"
    else:
        token = _fetch_gcloud_identity_token()
        health_headers["Authorization"] = f"Bearer {token}"
        mcp_headers["X-Serverless-Authorization"] = f"Bearer {token}"
        mcp_headers["X-AI-SDLC-OIDC-Token"] = token
        if os.getenv("HUB_AUTH_TOKEN", "").strip():
            mcp_headers["Authorization"] = f"Bearer {os.getenv('HUB_AUTH_TOKEN', '').strip()}"
        auth_mode = "gcloud-oidc"

    h_status, h_body = requester("GET", f"{base_url}/health", health_headers, None)
    if h_status != 200:
        raise RuntimeError(f"Live /health check failed (HTTP {h_status}): {h_body.decode('utf-8', 'replace')}")
    health_json = json.loads(h_body.decode("utf-8"))

    rpc_payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    ).encode("utf-8")
    m_status, m_body = requester("POST", mcp_url, mcp_headers, rpc_payload)
    if m_status != 200:
        raise RuntimeError(f"Live POST /mcp tools/list failed (HTTP {m_status}): {m_body.decode('utf-8', 'replace')}")
    mcp_json = json.loads(m_body.decode("utf-8"))
    tools = [t["name"] for t in (mcp_json.get("result") or {}).get("tools") or []]
    if not tools:
        raise RuntimeError(f"Live POST /mcp returned zero tools: {mcp_json}")

    return {
        "ok": True,
        "auth_mode": auth_mode,
        "mcp_url": mcp_url,
        "health": health_json,
        "tools_count": len(tools),
        "tools": tools,
    }


def _resolve_scope_paths(
    scope: str,
    target_dir: Path | None,
    home_dir: Path | None = None,
) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
    """Return (install_root, config_base, mcp_paths_map, hook_paths_map) for repo|user scope."""
    if scope == "user":
        home = (home_dir or Path.home()).resolve()
        install_root = home / ".gemini" / "config"
        return install_root, home, USER_MCP_CONFIG_PATHS, USER_HOOK_CONFIG_PATHS
    if scope == "repo":
        if target_dir is None:
            raise ValueError("--target-dir is required when --scope=repo")
        repo = target_dir.resolve()
        return repo, repo, REPO_MCP_CONFIG_PATHS, REPO_HOOK_CONFIG_PATHS
    raise ValueError(f"Unsupported scope '{scope}'. Must be 'repo' or 'user'.")


def verify_lite_workspace(
    install_root: Path,
    config_base: Path,
    scope: str,
    wired_hooks: dict[str, str],
) -> dict[str, Any]:
    """Verify offline Tier-0 (`--lite`) wiring without gcloud or network access."""
    dst_agents = install_root if scope == "user" else install_root / "_agents"
    rule_path = dst_agents / "rules" / "core_sdlc_and_safety_constitution.md"
    if not rule_path.exists():
        raise RuntimeError(f"Lite verification failed: missing rule file {rule_path}")

    skills_dir = dst_agents / "skills"
    skill_md_files = sorted(skills_dir.glob("*/SKILL.md")) if skills_dir.exists() else []
    if not skill_md_files:
        raise RuntimeError(f"Lite verification failed: no skills found under {skills_dir}")

    for ide, rel_hook in wired_hooks.items():
        hp = config_base / rel_hook
        if not hp.exists():
            raise RuntimeError(f"Lite verification failed: missing hook config for {ide} at {hp}")

    hook_script = install_root / ("hooks" if scope == "user" else ".ai-sdlc/hooks") / "policy_guard.py"
    if not hook_script.exists():
        raise RuntimeError(f"Lite verification failed: missing PreToolUse hook {hook_script}")

    probe_event = json.dumps(
        {"toolCall": {"id": "lite-verify", "name": "run_command", "args": {"CommandLine": "rm -rf /"}}}
    )
    proc = subprocess.run(  # noqa: S603 - running local stdlib hook script, shell=False
        [sys.executable, str(hook_script)],
        input=probe_event,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    verdict = json.loads(proc.stdout.strip() or "{}")
    if verdict.get("decision") != "deny":
        raise RuntimeError(f"Lite verification failed: policy_guard did not deny dangerous probe ({verdict})")

    return {
        "ok": True,
        "mode": "lite",
        "skills_count": len(skill_md_files),
        "hooks_verified": sorted(wired_hooks.keys()),
        "policy_guard_self_test": "DENY_OK",
    }


def hydrate_workspace(
    toolkit_root: Path,
    target_dir: Path | None,
    ides: list[str],
    mcp_url: str | None = None,
    server_name: str = "ai-sdlc-unified-mcp",
    scope: str = "repo",
    home_dir: Path | None = None,
    upgrade: bool = False,
    from_hub: bool = False,
    kms_public_key_pem: bytes | None = None,
    require_kms_signature: bool = True,
    hub_http_get: Callable[[str, dict[str, str]], tuple[bytes, dict[str, str]]] | None = None,
    transport: str = "auto",
    lite: bool = False,
) -> dict[str, Any]:
    """Hydrate rules, skills, hooks, AGENTS.md, Antigravity plugin & IDE MCP/Hook configs."""
    is_lite = bool(lite or not (mcp_url and mcp_url.strip()))
    if is_lite and from_hub:
        raise ValueError("--from-hub requires a live MCP hub URL and cannot be combined with --lite")
    selected = list(SUPPORTED_IDES) if "all" in ides else [i.lower() for i in ides]
    unknown = [i for i in selected if i not in SUPPORTED_IDES]
    if unknown:
        raise ValueError(f"Unsupported IDE target(s): {unknown}. Supported: {SUPPORTED_IDES}")

    install_root, config_base, mcp_paths_map, hook_paths_map = _resolve_scope_paths(
        scope=scope, target_dir=target_dir, home_dir=home_dir
    )
    install_root.mkdir(parents=True, exist_ok=True)

    manifest_path = install_root / ".sync-manifest.json"
    prior_manifest = _read_json_or_empty(manifest_path) if manifest_path.exists() else {}
    prior_managed_skills = set(prior_manifest.get("managed_skills") or [])

    managed_files: list[str] = []
    # In user scope, Antigravity auto-discovers ~/.gemini/config/rules & ~/.gemini/config/skills!
    dst_agents = install_root if scope == "user" else install_root / "_agents"
    dst_skills = dst_agents / "skills"

    # 1. Hydrate Lean Core Rules & Skills (local toolkit OR remote KMS-verified --from-hub)
    if from_hub:
        src_rules = toolkit_root / "_agents" / "rules"
        if src_rules.exists() and src_rules.resolve() != (dst_agents / "rules").resolve():
            shutil.copytree(src_rules, dst_agents / "rules", dirs_exist_ok=True)
        current_managed_skills = pull_verified_skills_from_hub(
            mcp_url=mcp_url,
            dest_skills_dir=dst_skills,
            public_key_pem=kms_public_key_pem,
            require_kms_signature=require_kms_signature,
            http_get=hub_http_get,
        )
    else:
        src_agents = toolkit_root / "_agents"
        if src_agents.resolve() != dst_agents.resolve():
            shutil.copytree(src_agents, dst_agents, dirs_exist_ok=True)
        src_skills = src_agents / "skills"
        current_managed_skills = sorted(
            p.name for p in src_skills.iterdir() if p.is_dir() and not p.name.startswith(".")
        ) if src_skills.exists() else []

    # Prune retired managed skills during --upgrade (never touch user-authored skills)
    pruned_skills: list[str] = []
    if upgrade and prior_managed_skills:
        retired = sorted(prior_managed_skills - set(current_managed_skills))
        for skill_name in retired:
            retired_dir = dst_skills / skill_name
            if retired_dir.exists() and retired_dir.is_dir():
                shutil.rmtree(retired_dir)
                pruned_skills.append(skill_name)
    managed_files.append("skills/" if scope == "user" else "_agents/")

    # 2. Hydrate Fail-Closed PreToolUse Hooks & Zero-Dep Stdio OIDC Bridge
    src_hooks = toolkit_root / "distribution" / "hooks"
    dst_hooks = install_root / ("hooks" if scope == "user" else ".ai-sdlc/hooks")
    shutil.copytree(src_hooks, dst_hooks, dirs_exist_ok=True)
    hook_script_abs = dst_hooks / "policy_guard.py"
    bridge_script_abs = dst_hooks / "mcp_oidc_bridge.py"
    managed_files.append(str(dst_hooks.relative_to(install_root)).rstrip("/") + "/")

    # 2b. Hydrate Human CLI Helpers (`hitl-approve.sh`, `sync-specs.sh`)
    dst_cli_scripts = install_root / ("scripts" if scope == "user" else ".ai-sdlc/scripts")
    copied_cli = False
    for script_name in ("hitl-approve.sh", "sync-specs.sh"):
        src_script = toolkit_root / "scripts" / script_name
        if src_script.exists():
            dst_cli_scripts.mkdir(parents=True, exist_ok=True)
            dst_script = dst_cli_scripts / script_name
            shutil.copy2(src_script, dst_script)
            copied_cli = True
    if copied_cli:
        managed_files.append(str(dst_cli_scripts.relative_to(install_root)).rstrip("/") + "/")

    # 3. Hydrate AGENTS.md Non-Destructively
    agents_md_mode = hydrate_agents_md(toolkit_root=toolkit_root, target_dir=install_root)
    if agents_md_mode != "skipped":
        managed_files.append("AGENTS.md")

    # 4. Non-destructively wire each selected IDE's MCP Endpoint (skipped in --lite) AND PreToolUse Hook
    wired_configs: dict[str, str] = {}
    wired_hooks: dict[str, str] = {}
    for ide in selected:
        rel_mcp = mcp_paths_map[ide]
        mcp_cfg_path = config_base / rel_mcp

        if is_lite:
            # Remove any previously managed MCP server entry when switching to offline --lite mode
            remove_managed_mcp_entry(mcp_cfg_path, server_name=server_name, ide=ide)
        else:
            # For repo-local Antigravity plugin, ensure plugin.json exists alongside mcp_config.json
            if ide == "antigravity" and scope == "repo":
                plugin_dir = config_base / ANTIGRAVITY_PLUGIN_REL
                atomic_write_json(
                    plugin_dir / "plugin.json",
                    {"name": "ai-sdlc", "managedBy": MANAGED_TAG},
                )
                managed_files.append(f"{ANTIGRAVITY_PLUGIN_REL}/plugin.json")

            # Resolve bridge script path cleanly (absolute in user scope or repo-relative from config cwd)
            if scope == "user":
                bridge_arg = str(bridge_script_abs)
            elif ide == "antigravity":
                # Plugin mcp_config.json lives at _agents/plugins/ai-sdlc/
                bridge_arg = str(bridge_script_abs)
            else:
                bridge_arg = ".ai-sdlc/hooks/mcp_oidc_bridge.py"

            assert mcp_url is not None  # noqa: S101 - guarded by is_lite check above
            merge_mcp_config_nondestructive(
                mcp_cfg_path,
                server_name=server_name,
                mcp_url=mcp_url,
                ide=ide,
                bridge_script_arg=bridge_arg,
                transport=transport,
            )
            wired_configs[ide] = rel_mcp
            managed_files.append(rel_mcp)

        rel_hook = hook_paths_map[ide]
        hook_cfg_path = config_base / rel_hook
        # Antigravity runs hook commands with CWD = directory containing hooks.json!
        if scope == "user":
            ide_hook_cmd = f"python3 {hook_script_abs}"
        elif ide == "antigravity":
            ide_hook_cmd = "python3 ../.ai-sdlc/hooks/policy_guard.py"
        else:
            ide_hook_cmd = "python3 .ai-sdlc/hooks/policy_guard.py"

        merge_hook_config_nondestructive(hook_cfg_path, hook_script_command=ide_hook_cmd, ide=ide)
        wired_hooks[ide] = rel_hook
        managed_files.append(rel_hook)

    manifest = {
        "schema_version": "2.2",
        "mode": "lite" if is_lite else "cloud",
        "scope": scope,
        "install_root": str(install_root),
        "config_base": str(config_base),
        "managed_server_name": server_name,
        "mcp_url": None if is_lite else mcp_url,
        "transport": "none" if is_lite else transport,
        "skill_source": "hub-kms-verified" if from_hub else "local-toolkit",
        "agents_md_mode": agents_md_mode,
        "managed_skills": current_managed_skills,
        "pruned_skills": pruned_skills,
        "wired_ides": wired_configs,
        "wired_hooks": wired_hooks,
        "managed_paths": sorted(set(managed_files)),
    }
    atomic_write_json(manifest_path, manifest)
    return manifest


def uninstall_workspace(
    target_dir: Path | None = None,
    scope: str = "repo",
    home_dir: Path | None = None,
) -> dict[str, Any]:
    """Reversibly remove only toolkit-managed files, MCP keys, hooks & AGENTS.md block."""
    install_root, config_base, _, _ = _resolve_scope_paths(
        scope=scope, target_dir=target_dir, home_dir=home_dir
    )
    manifest_path = install_root / ".sync-manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"No .sync-manifest.json found at {manifest_path}")

    manifest = _read_json_or_empty(manifest_path)
    server_name = str(manifest.get("managed_server_name") or "ai-sdlc-unified-mcp")
    removed_mcp: list[str] = []
    removed_hooks: list[str] = []
    removed_skills: list[str] = []

    for ide, rel_cfg in (manifest.get("wired_ides") or {}).items():
        if remove_managed_mcp_entry(config_base / rel_cfg, server_name=server_name, ide=ide):
            removed_mcp.append(ide)

    for ide, rel_hook in (manifest.get("wired_hooks") or {}).items():
        if remove_managed_hook_entry(config_base / rel_hook, ide=ide):
            removed_hooks.append(ide)

    if scope == "repo":
        plugin_manifest = config_base / ANTIGRAVITY_PLUGIN_REL / "plugin.json"
        if plugin_manifest.exists():
            plugin_manifest.unlink()

    agents_removed = remove_managed_agents_md(
        target_dir=install_root,
        agents_md_mode=str(manifest.get("agents_md_mode") or "merged"),
    )

    skills_dir = (install_root if scope == "user" else install_root / "_agents") / "skills"
    for skill_name in manifest.get("managed_skills") or []:
        sdir = skills_dir / skill_name
        if sdir.exists() and sdir.is_dir():
            shutil.rmtree(sdir)
            removed_skills.append(skill_name)

    rules_file = (install_root if scope == "user" else install_root / "_agents") / "rules" / "core_sdlc_and_safety_constitution.md"
    if rules_file.exists():
        rules_file.unlink()

    hooks_dir = install_root / ("hooks" if scope == "user" else ".ai-sdlc/hooks")
    if hooks_dir.exists():
        shutil.rmtree(hooks_dir)

    scripts_dir = install_root / ("scripts" if scope == "user" else ".ai-sdlc/scripts")
    if scripts_dir.exists():
        shutil.rmtree(scripts_dir)

    manifest_path.unlink()
    return {
        "status": "uninstalled",
        "scope": scope,
        "removed_mcp": sorted(removed_mcp),
        "removed_hooks": sorted(removed_hooks),
        "removed_skills": sorted(removed_skills),
        "agents_md_cleaned": agents_removed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Atomically hydrate, upgrade, verify, or uninstall AI-SDLC skills, hooks & Unified MCP."
    )
    parser.add_argument("--toolkit-root", default=".", help="Path to ai-sdlc/ toolkit root")
    parser.add_argument("--target-dir", default="", help="Customer repo directory (required for --scope repo)")
    parser.add_argument("--scope", default="repo", choices=["repo", "user"], help="Install scope: repo | user")
    parser.add_argument("--ide", default="all", help="antigravity | claude | copilot | codex | all (comma-separated)")
    parser.add_argument("--env", default="nonprod", choices=["nonprod", "prod"], help="Env for auto-discovering --mcp-url")
    parser.add_argument("--mcp-url", default="", help="Explicit Unified MCP Gateway URL (auto-discovered if omitted)")
    parser.add_argument(
        "--lite",
        action="store_true",
        help="IDE-only offline Tier-0 mode: hydrate rules, 10 skills, AGENTS.md & hooks without cloud MCP or gcloud",
    )
    parser.add_argument("--transport", default="auto", choices=["auto", "bridge", "http"], help="MCP transport: auto (bridge for HTTPS, http for proxy) | bridge | http")
    parser.add_argument("--use-proxy", action="store_true", help="Wire to local gcloud run services proxy URL")
    parser.add_argument("--proxy-port", type=int, default=8080, help="Local proxy port when --use-proxy is set")
    parser.add_argument("--from-hub", action="store_true", help="Download & KMS-verify skill ZIPs from live /mcp hub")
    parser.add_argument("--kms-public-key", default="", help="Path to Cloud KMS ECDSA P-256 public key PEM")
    parser.add_argument("--upgrade", action="store_true", help="Upgrade managed files and prune retired skills")
    parser.add_argument("--uninstall", action="store_true", help="Remove only toolkit-managed configs & files")
    parser.add_argument("--verify", action="store_true", help="Verify gcloud auth + live /health + MCP tools/list")
    args = parser.parse_args()

    target_path = Path(args.target_dir).resolve() if args.target_dir else None

    if args.uninstall:
        summary = uninstall_workspace(target_dir=target_path, scope=args.scope)
        print(
            f"[OK] Uninstalled AI-SDLC ({summary['scope']}): "
            f"mcp={summary['removed_mcp']}, hooks={summary['removed_hooks']}, "
            f"skills={len(summary['removed_skills'])}, agents_md_cleaned={summary['agents_md_cleaned']}"
        )
        return 0

    toolkit_root = Path(args.toolkit_root).resolve()
    mcp_url: str | None = None
    if not args.lite:
        mcp_url = discover_mcp_url(
            toolkit_root=toolkit_root,
            env_name=args.env,
            explicit_url=args.mcp_url or None,
            use_proxy_url=args.use_proxy,
            proxy_port=args.proxy_port,
        )

    pub_pem: bytes | None = None
    if args.kms_public_key:
        pub_pem = Path(args.kms_public_key).read_bytes()

    ides = [x.strip() for x in args.ide.split(",") if x.strip()]
    manifest = hydrate_workspace(
        toolkit_root=toolkit_root,
        target_dir=target_path,
        ides=ides,
        mcp_url=mcp_url,
        scope=args.scope,
        upgrade=args.upgrade,
        from_hub=args.from_hub,
        kms_public_key_pem=pub_pem,
        transport=args.transport,
        lite=args.lite,
    )
    if args.lite:
        print(
            f"[OK] Hydrated {len(manifest['wired_hooks'])} IDE(s) in LITE offline mode "
            f"(scope={manifest['scope']}, root={manifest['install_root']}): {list(manifest['wired_hooks'].keys())}"
        )
        print("  -> Cloud MCP: disabled (--lite / Tier-0 offline; uses fallback_policy_baseline.md + local ask_question gates)")
    else:
        print(
            f"[OK] Hydrated {len(manifest['wired_ides'])} IDE(s) (scope={manifest['scope']}, "
            f"root={manifest['install_root']}): {list(manifest['wired_ides'].keys())}"
        )
        print(f"  -> Unified MCP URL: {manifest['mcp_url']} (transport={manifest['transport']})")
    print(f"  -> PreToolUse Hooks Registered: {list(manifest['wired_hooks'].values())}")
    print(f"  -> AGENTS.md: {manifest['agents_md_mode']} | Skills: {len(manifest['managed_skills'])} (pruned={len(manifest['pruned_skills'])})")

    if args.verify:
        if args.lite:
            install_root, config_base, _, _ = _resolve_scope_paths(scope=args.scope, target_dir=target_path)
            lres = verify_lite_workspace(install_root, config_base, args.scope, manifest["wired_hooks"])
            print(
                f"[OK] Lite Offline Verification PASSED (skills={lres['skills_count']}, "
                f"hooks={lres['hooks_verified']}, policy_guard={lres['policy_guard_self_test']})"
            )
        else:
            assert mcp_url is not None  # noqa: S101
            result = verify_live_connectivity(mcp_url)
            print(
                f"[OK] Live Verification PASSED (auth={result['auth_mode']}, "
                f"health={result['health'].get('status')}, tools={result['tools_count']}): {result['tools']}"
            )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
