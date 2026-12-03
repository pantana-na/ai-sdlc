# Cloud Spanner Enterprise Invariants (`INV-01`..`INV-09`) & Security Reference

## Structural Invariants
- **`INV-01`:** GoogleSQL (`GOOGLE_STANDARD_SQL`) + Cloud Spanner Enterprise Edition (required for Property Graph, FTS, ScaNN, Locality Groups).
- **`INV-02`:** Unique element aliases across all `NODE TABLES` and `EDGE TABLES` in `CREATE PROPERTY GRAPH SdlcGraph`.
- **`INV-03`:** Exact PK arity and SQL type match in `SOURCE KEY` / `DESTINATION KEY REFERENCES`.
- **`INV-04`:** Graph-wide property type uniqueness across every node and edge table.
- **`INV-05`:** Explicit `SQL SECURITY INVOKER` on all bridge views + explicit `KEY (...)` on view-backed edges.
- **`INV-06`:** Never combine `INTERLEAVE IN PARENT T ON DELETE CASCADE` with a self-referential cascading FK on `T` (use standalone dual-FK edge tables).
- **`INV-07`:** Batch post-load backfill DDL statements in groups of `<= 10` LROs per batch.
- **`INV-08`:** `ARRAY<FLOAT32>(vector_length=>768)` (`gemini-embedding-001` regional `asia-southeast1`) queried inside a single-table ANN CTE before joining graph results.
- **`INV-09`:** `ROW DELETION POLICY` TTL (90d) + `sdlc_cold_archive` Locality Group (`ssd_to_hdd_spill_timespan = '30d'`).

## MCP Toolbox & FGAC Security Checklist
- Pin MCP Toolbox container by SHA-256 digest (never `:latest`); mount per-persona secret via per-secret IAM (`gcloud secrets add-iam-policy-binding`), never project-level `secretAccessor`.
- Bind Cloud DLP `sdpSettings` actively to the Model Armor template protecting agents that read `DocumentChunks`.
