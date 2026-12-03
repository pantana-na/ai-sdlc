#!/usr/bin/env python3
"""
Atomic 4-IDE Workstation Hydrator (`distribution/hub_sync.py`).

Wires any customer repository or workstation to the Redeployable AI-SDLC Toolkit:
  - Copies Lean Core Static Rules, 10 Consolidated Skills, and Fail-Closed PreToolUse Hooks
  - Atomically merges (`NamedTemporaryFile` + `fsync` + `os.replace`) the single Unified MCP
    Gateway URL (`/mcp`) into Antigravity, Claude Code, VS Code/Copilot, and OpenAI Codex
    configs WITHOUT overwriting user-authored MCP servers
  - Tracks managed keys in `.sync-manifest.json`
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

SUPPORTED_IDES = ("antigravity", "claude", "copilot", "codex")

IDE_MCP_CONFIG_PATHS: dict[str, str] = {
    "antigravity": ".antigravity/mcp_config.json",
    "claude": ".mcp.json",
    "copilot": ".vscode/mcp.json",
    "codex": ".codex/mcp_config.json",
}


def atomic_write_json(target: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically using tempfile + fsync + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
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


def merge_mcp_config_nondestructive(
    config_path: Path,
    server_name: str,
    mcp_url: str,
    ide: str,
) -> dict[str, Any]:
    """Non-destructively inject the Unified MCP endpoint while preserving user servers."""
    existing: dict[str, Any] = {}
    if config_path.exists():
        existing = json.loads(config_path.read_text(encoding="utf-8"))

    root_key = "servers" if ide == "copilot" else "mcpServers"
    servers = dict(existing.get(root_key) or {})
    servers[server_name] = {
        "type": "http",
        "url": mcp_url,
        "protocolVersion": "2025-03-26",
        "auth": "iap-oidc",
        "managedBy": "ai-sdlc-hub-sync",
    }
    existing[root_key] = servers
    atomic_write_json(config_path, existing)
    return existing


def hydrate_workspace(
    toolkit_root: Path,
    target_dir: Path,
    ides: list[str],
    mcp_url: str,
    server_name: str = "ai-sdlc-unified-mcp",
) -> dict[str, Any]:
    """Hydrate rules, skills, hooks, and IDE MCP configs into `target_dir`."""
    selected = list(SUPPORTED_IDES) if "all" in ides else [i.lower() for i in ides]
    unknown = [i for i in selected if i not in SUPPORTED_IDES]
    if unknown:
        raise ValueError(f"Unsupported IDE target(s): {unknown}. Supported: {SUPPORTED_IDES}")

    target_dir.mkdir(parents=True, exist_ok=True)
    managed_files: list[str] = []

    # 1. Hydrate Lean Core Rules & 10 Consolidated Skills
    src_agents = toolkit_root / "_agents"
    dst_agents = target_dir / "_agents"
    if src_agents.resolve() != dst_agents.resolve():
        shutil.copytree(src_agents, dst_agents, dirs_exist_ok=True)
    managed_files.append("_agents/")

    # 2. Hydrate Fail-Closed PreToolUse Hooks
    src_hooks = toolkit_root / "distribution" / "hooks"
    dst_hooks = target_dir / ".ai-sdlc" / "hooks"
    shutil.copytree(src_hooks, dst_hooks, dirs_exist_ok=True)
    managed_files.append(".ai-sdlc/hooks/")

    # 3. Non-destructively wire each selected IDE to the single Unified MCP endpoint
    wired_configs: dict[str, str] = {}
    for ide in selected:
        rel_cfg = IDE_MCP_CONFIG_PATHS[ide]
        cfg_path = target_dir / rel_cfg
        merge_mcp_config_nondestructive(cfg_path, server_name=server_name, mcp_url=mcp_url, ide=ide)
        wired_configs[ide] = rel_cfg
        managed_files.append(rel_cfg)

    manifest = {
        "schema_version": "1.0",
        "managed_server_name": server_name,
        "mcp_url": mcp_url,
        "wired_ides": wired_configs,
        "managed_paths": sorted(set(managed_files)),
    }
    atomic_write_json(target_dir / ".sync-manifest.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Atomically hydrate AI-SDLC skills, hooks & Unified MCP into customer IDEs.")
    parser.add_argument("--toolkit-root", default=".", help="Path to ai-sdlc/ toolkit root")
    parser.add_argument("--target-dir", required=True, help="Customer workspace directory to wire")
    parser.add_argument("--ide", default="all", help="antigravity | claude | copilot | codex | all (comma-separated)")
    parser.add_argument("--mcp-url", default="https://ai-sdlc-mcp-middleware.run.app/mcp", help="Unified MCP Gateway URL")
    args = parser.parse_args()

    ides = [x.strip() for x in args.ide.split(",") if x.strip()]
    manifest = hydrate_workspace(
        toolkit_root=Path(args.toolkit_root).resolve(),
        target_dir=Path(args.target_dir).resolve(),
        ides=ides,
        mcp_url=args.mcp_url,
    )
    print(f"[OK] Hydrated {len(manifest['wired_ides'])} IDE(s) in {args.target_dir}: {list(manifest['wired_ides'].keys())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
