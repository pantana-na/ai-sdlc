# Customer Organization Catalog (`config/customer_seed/org_catalog/`)

Optional pre-bootstrap inventory for existing teams (`owners.yaml`), services (`services.yaml`), APIs (`apis.yaml`), and ADRs (`adrs.yaml`).

- Leave empty for a pure **Greenfield** bootstrap (entities will populate automatically as teams merge SDDs through Cloud Build).
- Populate prior to bootstrap for **Brownfield** or multi-service enterprise onboarding so Phase 1 blast-radius queries work on Day 1.
