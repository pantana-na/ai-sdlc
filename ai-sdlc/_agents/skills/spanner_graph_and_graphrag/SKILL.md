---
name: spanner-graph-and-graphrag
description: >-
  Models, queries, secures, and synchronizes the industry-agnostic Cloud Spanner Enterprise
  SDLC Governing Knowledge Graph (SdlcGraph) combining ISO GQL multi-hop blast-radius
  traversals, ScaNN 768d vector + FTS Reciprocal Rank Fusion (RRF) GraphRAG, FGAC views,
  and per-persona sliced MCP Toolbox with OIDC parameter binding. Use for Greenfield policy
  lookup, Brownfield blast-radius discovery, or Spanner GraphRAG workloads. Don't use for
  pricing estimates (delegate unit rates to gcp-cost-estimator).
---

# Cloud Spanner Enterprise SDLC Knowledge Graph & GraphRAG Skill

## Core Architecture & Non-Negotiable Invariants (`INV-01`–`INV-09`)
1. **Industry-Agnostic Governing Schema (`spanner/ddl/01_sdlc_graph.sql`):**
   - **8 Node Tables:** `Owners`, `Services`, `Apis`, `Adrs`, `Requirements` (`WAF-*`, `SAIF-*`, `GOV-*`, regulatory overlays, `ORG-*`), `Specs`, `SecurityFindings`, and `DocumentChunks` (`TOKENLIST` FTS + `ARRAY<FLOAT32>(vector_length=>768)` ScaNN vector index + Locality Group `sdlc_cold_archive` 30d SSD$\rightarrow$HDD spill + 90d TTL).
   - **Zero Demo Data in Prod:** Bootstraps cleanly with baseline WAF/SAIF/Rules + Git-tracked `config/customer_seed/`; `--seed-demo` is strictly Non-Prod only.
2. **Graph & Hybrid RRF Query Rules:**
   - Use cycle-safe ISO GQL `MATCH TRAIL` for multi-hop upstream blast-radius traversal.
   - Isolate ScaNN ANN `APPROX_COSINE_DISTANCE` inside a single-table CTE (`INV-08`) and compute server-side RRF (`k=60`) via `UNNEST(ARRAY(...)) WITH OFFSET` (working around Spanner's lack of `ROW_NUMBER()`).
   - Standalone dual-FK tables (`ServiceDependsOnService`, `AdrSupersedesAdr`) prevent Spanner's interleaved-cascade self-FK constraint (`INV-06`); all bridge views declare `SQL SECURITY INVOKER` (`INV-05`).
3. **Dual-Layer Security & Dual-Path Write Authority:**
   - **Per-Persona Sliced MCP Toolbox (`services/mcp_toolbox/render_persona_tools.py`):** Generates 3 isolated persona YAMLs (`impact-analyst`, `sdd-curator`, `security-auditor`) with per-secret IAM, zero `spanner-execute-sql`, zero `templateParameters`, anchored `^...$` `allowedValues`, and **server-side OIDC `@caller_email` binding** (invisible to LLM).
   - **Dual-Path Writes:** Cloud Build upserts `specs/`, `customer_seed/`, and CodeMender findings on merge; Agent 2 writes `PROPOSED`-only ADRs/specs behind HITL + `X-Idempotency-Key` (`WHERE lifecycle_status NOT IN ('ACCEPTED', 'SUPERSEDED')`).
4. **Pricing Boundary:** Capacity/PU/storage formulas belong here, while **all dollar pricing must be queried live via [`gcp-cost-estimator`](../gcp_cost_estimator/SKILL.md)** (zero hardcoded static pricing constants).

## References
- [Spanner Invariants (`INV-01`..`INV-09`), GQL & MCP Security Reference](./references/spanner_invariants_and_gql.md)
- [Skill Maintenance Manifest](./references/maintenance.md)
