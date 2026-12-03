#!/usr/bin/env python3
"""
Per-Persona MCP Toolbox Slicer & Security Linter (`render_persona_tools.py`).

Slices master `tools.yaml` into isolated persona YAML files (`impact-analyst`,
`sdd-curator`, `security-auditor`) and enforces strict SAIF 2.0 invariants:
  - Zero `spanner-execute-sql` arbitrary SQL tools
  - Zero `templateParameters` (SQL injection vector)
  - Zero `apiKey` static auth secrets
  - Anchored `^...$` regexes on every `allowedValues` entry
  - Write tools (`readOnly: false`) MUST bind `@caller_email` via `authServices`
    AND MUST protect `ACCEPTED`/`SUPERSEDED` records in SQL
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import yaml


def lint_master_tools(doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    tools = doc.get("tools") or {}
    if not isinstance(tools, dict) or not tools:
        return ["Master tools.yaml defines no tools"]

    for name, cfg in tools.items():
        kind = str(cfg.get("kind", ""))
        if kind == "spanner-execute-sql":
            errors.append(f"Tool '{name}' uses forbidden raw SQL kind 'spanner-execute-sql'")
        if cfg.get("templateParameters"):
            errors.append(f"Tool '{name}' uses forbidden 'templateParameters'")
        if "apiKey" in str(cfg):
            errors.append(f"Tool '{name}' references forbidden static 'apiKey'")

        for param in cfg.get("parameters") or []:
            for pattern in param.get("allowedValues") or []:
                if not (str(pattern).startswith("^") and str(pattern).endswith("$")):
                    errors.append(
                        f"Tool '{name}' param '{param.get('name')}' has unanchored allowedValues regex '{pattern}'"
                    )

        if cfg.get("readOnly") is False:
            params = cfg.get("parameters") or []
            bound_caller = any(
                p.get("name") == "caller_email" and bool(p.get("authServices"))
                for p in params
            )
            if not bound_caller:
                errors.append(
                    f"Mutating tool '{name}' must bind 'caller_email' server-side via authServices"
                )
            stmt = str(cfg.get("statement", ""))
            if "ACCEPTED" not in stmt or "SUPERSEDED" not in stmt:
                errors.append(
                    f"Mutating tool '{name}' must guard against overwriting ACCEPTED/SUPERSEDED records"
                )

    return errors


def slice_persona_configs(master_path: Path, out_dir: Path) -> dict[str, Path]:
    doc = yaml.safe_load(master_path.read_text(encoding="utf-8")) or {}
    errors = lint_master_tools(doc)
    if errors:
        raise ValueError(f"Master tools.yaml failed security lint: {errors}")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    all_tools = doc["tools"]

    for persona, tool_names in (doc.get("toolsets") or {}).items():
        sliced_tools = {t: all_tools[t] for t in tool_names}
        persona_doc = {
            "authServices": doc.get("authServices", {}),
            "sources": doc.get("sources", {}),
            "tools": sliced_tools,
            "toolsets": {persona: list(tool_names)},
        }
        out_path = out_dir / f"tools.{persona}.yaml"
        out_path.write_text(yaml.safe_dump(persona_doc, sort_keys=False), encoding="utf-8")
        written[persona] = out_path

    return written


def main() -> int:
    parser = argparse.ArgumentParser(description="Lint and slice per-persona MCP Toolbox configs.")
    parser.add_argument("--master", default="services/mcp_toolbox/tools.yaml")
    parser.add_argument("--out-dir", default="services/mcp_toolbox/personas")
    args = parser.parse_args()

    written = slice_persona_configs(Path(args.master).resolve(), Path(args.out_dir).resolve())
    print(f"[OK] Rendered {len(written)} sliced persona configs:")
    for persona, path in written.items():
        print(f"  -> {persona}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
