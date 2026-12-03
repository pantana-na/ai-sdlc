# Customer Custom Policies (`config/customer_seed/custom_policies/`)

Place your organization's internal security, architecture, and engineering policy Markdown (`.md`) or YAML (`.yaml`) files in this directory before running `./scripts/deploy.sh` (or commit them via PR for automatic Cloud Build sync into Cloud Spanner `SdlcGraph`).

- Every `.md` file is chunked, embedded via `gemini-embedding-001`, and indexed in Spanner `DocumentChunks` for GraphRAG retrieval.
- Every `.yaml` file matching the `requirements` schema is upserted as first-class `Requirements` nodes (`ORG-*`).
- **Never commit secrets, API keys, or production PII here** — `scripts/validate_seed.py` blocks secret patterns prior to bootstrap.
