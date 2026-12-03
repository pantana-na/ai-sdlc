---
name: agent-registry-and-marketplace
description: >-
  Governs packaging, signing, publishing, and distributing agent skills, rules, hooks,
  and Unified MCP configs via Google Cloud Agent Registry v1 (GA), Cloud KMS EC_SIGN_P256_SHA256
  signing, Cloud Run Polyglot Middleware, and 1-command atomic hub_sync across Antigravity,
  Claude Code, VS Code/Copilot, and OpenAI Codex. Use when packaging plugins, publishing
  to Agent Registry v1, or wiring customer IDEs. Don't use for application database modeling.
---

# Agent Registry `v1` & Polyglot Multi-IDE Marketplace Skill

## Core Architecture (Dual-Role SoT + Decompose-on-Ingest / Re-Assemble-on-Egress)
1. **Dual-Role Source of Truth:** Git is the **Authoring SoT** (PR review, schema validation); **Google Cloud Agent Registry `v1` (GA)** is the **Runtime Catalog SoT** (immutable `SkillRevision`, `ENABLED_BLOCKING` Org Policy security scanning, atomic rollback via `defaultRevision`, instant `STATE_DISABLED` kill-switch).
2. **Non-Circular Cloud KMS Artifact Signing:** Canonicalize `SKILL.md` (stripping `kms_signature`/`kms_key_version`) + sorted archive bytes (`agent-registry-skill-v1\0`), sign with Cloud KMS `EC_SIGN_P256_SHA256`, and embed signature metadata into `SKILL.md` YAML frontmatter. Enforce `REQUIRE_KMS_SIGNATURE=true` in both Non-Prod and Prod.
3. **Hardened Unified MCP-Only Facade (`/mcp`) & Polyglot Middleware:**
   - Exposes all 4 `agent_runtime` agents, Spanner GraphRAG, and verified Agent Registry skills behind **one IAP-authenticated Cloud Run endpoint** (Pattern 1B default / Pattern 1A toggle; zero `allUsers`, mandatory `x-goog-iap-jwt-assertion` verification).
   - Enforces 4 verification gates (`STATE_ACTIVE`, `findings == 0`, constant-time `sha256Hash`, ECDSA P-256 signature), handles `?alt=media` 302 cross-origin header stripping cleanly, and uses a **bounded TTL + single-flight cache** (never hammering Registry per request).
   - Exposes dual health endpoints: `/health` + `/api/health` (external GFE smoke) and `/healthz` (internal Cloud Run probe).
4. **1-Command Atomic 4-IDE Wiring (`scripts/wire-ide.sh` / `hub_sync`):** Pre-validates ZIPs in memory (zip-slip, symlinks, depth `<= 8`, `<= 1 MB` compressed), writes via `NamedTemporaryFile` + `fsync` + `os.replace`, tracks ownership in `.sync-manifest.json` without clobbering user configs, and installs **non-bypassable fail-closed `PreToolUse` hooks** (`distribution/hooks/policy_guard.py`).

## References
- [Polyglot Packaging, KMS Signing & IAP Governance Reference](./references/polyglot_and_kms_governance.md)
- [Skill Maintenance Manifest](./references/maintenance.md)
