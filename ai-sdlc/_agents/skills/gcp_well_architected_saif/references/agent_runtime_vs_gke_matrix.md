# Architecture Decision Matrix: Gemini Enterprise Agent Runtime vs. GKE Agent Sandbox

Use this matrix during **Phase 1 Inception** and **SDD §7 (ADR-04)** whenever evaluating compute placement for AI agents and code-execution sandboxes.

| Dimension | Gemini Enterprise `agent_runtime` *(Default)* | GKE Agent Sandbox / Substrate (`v1.0.6`) *(ADR Escape Hatch)* |
| :--- | :--- | :--- |
| **Operational Model** | Fully managed serverless (`agents-cli deploy` / `google_vertex_ai_reasoning_engine`); zero cluster ops | Customer-managed GKE Autopilot/Standard + `SandboxTemplate` / `SandboxWarmPool` CRDs |
| **Regional Availability (APAC)** | Available in **Singapore (`asia-southeast1`)**; NOT yet hosted in Bangkok (`asia-southeast3`) | Available in **any GKE region** including **Bangkok (`asia-southeast3`)** for strict single-country residency |
| **Throughput & Quota Caps** | Hard platform limits: `90 QPM`, `300` session appends/min, `950` revisions/agent | Horizontally scales with GKE node pools & `SandboxWarmPool` replicas (`>90 QPM`) |
| **Sandbox Isolation** | Managed gVisor BYOC containers (zero IAM/ADC/metadata) | Self-hosted gVisor `RuntimeClass` + `FQDNNetworkPolicy` + ValidatingAdmissionPolicy (VAP) in dedicated workload namespace (never `agent-sandbox-system` in prod) |
| **Networking & Egress** | Standard Cloud NAT or PSC-I | Native VPC subnet peering, custom Private Service Connect, strict L7 FQDN egress filtering |
| **When to Choose** | **Default for 90% of workloads** — fast onboarding, low ops overhead, co-located in `asia-southeast1` / `us-central1` / `europe-west1` | **ADR-approved exception ONLY** when triggered by: (1) hard single-country compute residency law where `agent_runtime` is unavailable, (2) sustained `>90 QPM`, or (3) custom kernel/VPC-native sandboxing |
