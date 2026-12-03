# Polyglot Packaging, Cloud KMS Signing & Governance Reference

## 1. Agent Registry `v1` Hard Constraints
- Standalone `agentskills.io` ZIPs only: compressed `<= 1 MB`, uncompressed `<= 10 MB`, per-file `<= 1 MB`, max depth `8`, zero symlinks, strictly one uppercase `SKILL.md`, `private-` ID prefix.
- Standalone skills reside in `global` (or `us`/`eu` when enabling native `SkillEncryptionSpec` CMEK at rest); regional `Services` (`McpServer`, `Agent`) reside in `GCP_REGION` (`asia-southeast1` default).
- `?alt=media` downloads: preserve `Authorization` on same-origin `/download/...` redirects; strip `Authorization` and all `x-goog-*` headers on cross-origin signed GCS URLs (prevents HTTP 403).

## 2. Defense-in-Depth Runtime Controls
- **Org Policy Custom Constraint:** Enforces `scanningConfig.policy == "ENABLED_BLOCKING"` (forbidding `DISABLED`).
- **Fail-Closed `PreToolUse` Hook (`distribution/hooks/policy_guard.py`):** Zero-dependency stdlib guard denying `destructiveHint == true` MCP tools and dangerous shell patterns (no environment-variable bypass permitted in production).
- **Optional Server-Side IAP v2 UAP (US/EU GA):** CEL rules on `iap.googleapis.com/resources.egressViaIAP` blocking `destructive_hint == true`.
