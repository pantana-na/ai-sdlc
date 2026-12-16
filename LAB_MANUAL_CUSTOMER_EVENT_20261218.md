# Customer Event Hands-On Lab Manual (18 Dec 2026)

> **Event-Specific Guide:** This lab manual is prepared specifically for the **18 Dec 2026 Customer Event** workshop environment (`ai-sdlc-demo-517710`). For general platform architecture and self-deployment documentation, see [`README.md`](./README.md).

In this hands-on lab, you will:

1. Authenticate `gcloud` and **wire Google Antigravity globally (`--scope user`)** to the live **18 Dec 2026 Customer Event AI-SDLC Platform**.
2. Build and deploy a **Greenfield Hybrid AI Application** from **Phase 0 → Phase 3**, using short natural prompts with **`/ai-sdlc`** so the AI agent drives the architecture, specifications, guardrails, tests, and CI/CD details.
3. Add a **new feature** to your deployed application by **restarting at Phase 1** with live Cloud Spanner Blast-Radius Analysis.
4. Cleanly **unwire Antigravity** and restore your workstation when finished.

---

## Event Environment Reference Card (18 Dec 2026)

| Parameter | Value |
| :--- | :--- |
| **GCP Project ID** | `ai-sdlc-demo-517710` *(Project Number: `788596703522`)* |
| **GCP Region / AI Region** | `asia-southeast1` (Singapore) |
| **Environment / Profile** | `nonprod` / `standard` |
| **Authorized Attendee Group** | `ai-sdlc-demo@pantana.altostrat.com` |
| **Unified MCP Gateway URL** | `https://ai-sdlc-mcp-middleware-nonprod-s67m77fo7a-as.a.run.app/mcp` |
| **HITL Policy Gate API URL** | `https://ai-sdlc-hitl-gate-nonprod-s67m77fo7a-as.a.run.app` |
| **HITL Approval UI (1-Click SSO)** | `https://ai-sdlc-hitl-gate-nonprod-ui-s67m77fo7a-as.a.run.app` |
| **Artifact Registry Repo** | `asia-southeast1-docker.pkg.dev/ai-sdlc-demo-517710/ai-sdlc-toolkit` |
| **Toolkit Git Repository** | `https://github.com/pantana-na/ai-sdlc.git` |

> **Unique Attendee ID (Important!):**  
> Because all attendees share project `ai-sdlc-demo-517710`, choose a short unique lowercase handle (e.g., `alice`, `s01`) for `<STUDENT_ID>` and use **`svc-<STUDENT_ID>-runbook-ai`** as your Cloud Run service name so your deployment and Spanner Knowledge Graph nodes never collide with other attendees.

---

## Prerequisites

Verify your laptop has:

- **Google Antigravity** installed and signed in.
- A **Google account** that is a member of **`ai-sdlc-demo@pantana.altostrat.com`**.
- **`git`**, **`python3` (`>= 3.11`)**, and **Google Cloud SDK (`gcloud`)**.
- A **GitHub** (or GitLab) account where you can create a personal lab repository.

```bash
git --version && python3 --version && gcloud --version | head -n 3
```

---

## Part 1: Authenticate `gcloud` & Wire Antigravity Globally

### Step 1.1 — Authenticate `gcloud` with Your Event Account

Antigravity's OIDC bridge (`mcp_oidc_bridge.py`) automatically mints short-lived Google OIDC tokens from your active `gcloud` login—no static API keys or manual proxy terminals are required.

```bash
# 1. Sign in with your account in ai-sdlc-demo@pantana.altostrat.com
gcloud auth login

# 2. Set Application Default Credentials for local Gemini / evaluation runs
gcloud auth application-default login
gcloud auth application-default set-quota-project ai-sdlc-demo-517710

# 3. Set active project and default Cloud Run region
gcloud config set project ai-sdlc-demo-517710
gcloud config set run/region asia-southeast1

# 4. Quick sanity check (should show your lab email, project, and a JWT prefix "eyJ...")
gcloud config list --format="text(core.account,core.project,run.region)"
gcloud auth print-identity-token | cut -c1-30
```

---

### Step 1.2 — Clone the Toolkit & Wire Antigravity in Global Mode (`--scope user`)

Wiring in **global mode** installs the Lean Core Rule, all 10 skills, fail-closed `PreToolUse` hooks, human CLI helpers, and the Unified MCP Gateway once under `~/.gemini/config/` so **every repo** you open in Antigravity automatically has AI-SDLC enabled.

```bash
mkdir -p ~/lab && cd ~/lab
git clone https://github.com/pantana-na/ai-sdlc.git
cd ai-sdlc/ai-sdlc

./scripts/wire-ide.sh \
  --scope user \
  --ide antigravity \
  --mcp-url "https://ai-sdlc-mcp-middleware-nonprod-s67m77fo7a-as.a.run.app/mcp" \
  --verify
```

> **Expected Output:**
> ```text
> [OK] Hydrated 1 IDE(s) (scope=user, root=/home/<you>/.gemini/config): ['antigravity']
>   -> Unified MCP URL: https://ai-sdlc-mcp-middleware-nonprod-s67m77fo7a-as.a.run.app/mcp (transport=auto)
>   -> PreToolUse Hooks Registered: ['.gemini/config/hooks.json']
>   -> AGENTS.md: created | Skills: 10 (pruned=0)
> [OK] Live Verification PASSED (auth=gcloud-oidc, health=ok, tools=10): [...]
> ```

---

### Step 1.3 — Reload Antigravity & Verify Live Platform Connection

1. **Restart or reload your Antigravity window** so `~/.gemini/config/mcp_config.json`, `~/.gemini/config/hooks.json`, rules, and all 10 skills load cleanly.
2. Open a chat in Antigravity and verify live connectivity to the Cloud Spanner Governing Policy Store:

   > **Prompt:**  
   > `/ai-sdlc Check our connection to the AI-SDLC platform and summarize the active governing policies from Cloud Spanner.`

   Confirm Antigravity calls `query_governing_policies` and returns the **12 baseline WAF, SAIF, and governance policies**.

---

## Part 2: Greenfield App Development (Phase 0 → Phase 3)

You will build an internal **AI Incident Triage & Runbook Assistant (`runbook-ai`)**—an app where engineers submit an incident description, sensitive data is redacted, Gemini classifies severity (`P1`–`P4`), and grounded runbook steps are returned.

> **How This Lab Works:** You only write **short, natural prompts** using **`/ai-sdlc`**. Let the AI agent drive the conversation, ask clarifying questions, and handle the technical specifications, tests, guardrails, and Cloud Build details. You step in only for **design choices**, **1-click HITL Gate approvals**, and **GitHub PR merges**.

---

### Phase 0: Day-0 Repo & Workspace Initialization

1. **Create a new GitHub repository** named `runbook-ai` and **initialize it with a `README.md`** (so `main` exists from Day 0).
2. **Clone it locally and open `~/lab/runbook-ai` in Antigravity:**

   ```bash
   cd ~/lab
   git clone https://github.com/<YOUR_GITHUB_USER>/runbook-ai.git
   ```

3. **Start Phase 0 in Antigravity chat:**

   > **Prompt:**  
   > `/ai-sdlc Let's start Phase 0 to initialize this new greenfield repo for our project (service name svc-<STUDENT_ID>-runbook-ai). Please cut a feature branch, scaffold the AI-SDLC workspace, and confirm our platform connection.`

   **What Antigravity handles automatically:** verifies `main`, cuts a `feat/*` branch, scaffolds slim `specs/` & `docs/` (`--repo-root . --init`), copies the canonical `cloudbuild.yaml`, configures `.gitignore`/`.gcloudignore`, and checks the KMS-signed skill catalog.

---

### Phase 1: Inception (Design, Policies & `GATE_1_INCEPTION`)

1. **Start Phase 1 in Antigravity chat:**

   > **Prompt:**  
   > `/ai-sdlc Let's start Phase 1 (Inception). I want to build an internal AI Incident Triage & Runbook Assistant that lets engineers submit an incident, redacts sensitive data, classifies severity, and recommends runbook steps. We will deploy to GCP project ai-sdlc-demo-517710 in asia-southeast1 (service svc-<STUDENT_ID>-runbook-ai). Please guide me through the design, include /architecture-diagram and /gcp-well-architected-saif, and open Gate 1 when ready.`

2. **Collaborate with the AI:**
   - Answer Antigravity's clarifying questions (e.g., Hybrid AI workload, Pattern 1B Zero-Trust Cloud Run, non-prod scale-to-zero).
   - Review the architecture diagram and WAF/SAIF review generated under `docs/`.

3. **Approve `GATE_1_INCEPTION` (Human Action):**
   - Antigravity opens `GATE_1_INCEPTION` and gives you a **1-Click Approval UI link** (`https://ai-sdlc-hitl-gate-nonprod-ui-s67m77fo7a-as.a.run.app/ui/approve/<PROPOSAL_ID>`).
   - Open it in Chrome, sign in with your `ai-sdlc-demo@pantana.altostrat.com` Google account, review the artifact SHA-256, and click **Approve & Sign Gate**.

> **Anti-Self-Approval Guardrail:** Agents are blocked from approving their own gates—`/mcp` never exposes an approve tool, and the local `policy_guard.py` hook denies any agent attempt to call the approval script or endpoint.

<details>
<summary>Optional: CLI alternative for human HITL approval (run in your own terminal, never by the agent)</summary>

```bash
~/.gemini/config/scripts/hitl-approve.sh <PROPOSAL_ID> \
  --hitl-url "https://ai-sdlc-hitl-gate-nonprod-s67m77fo7a-as.a.run.app" \
  --reason "Approved by reviewer"
```
</details>

---

### Phase 2: Spec-Driven Execution (`GATE_2A_PRE_CODE` → Build → `GATE_2_OPERATION`)

1. **Draft the Feature Specification & Open Gate 2A:**

   > **Prompt:**  
   > `/ai-sdlc I approved Gate 1 (<PROPOSAL_ID>). Please verify it and move to Phase 2 to author our feature specification and ADRs, then open Gate 2A before we write code.`

   - Review the generated 10-section SDD under `specs/features/`.
   - **Approve `GATE_2A_PRE_CODE`** (and any `ADR-*` proposal—approving an ADR automatically promotes it to `ACCEPTED` in Cloud Spanner!) in the 1-Click Web Approval UI.

2. **Build Step-by-Step with Tests & AI Evaluations:**

   > **Prompt:**  
   > `/ai-sdlc I approved Gate 2A (<PROPOSAL_ID>). Please verify it and implement the application step-by-step with unit tests, property-based tests, and AI evaluations.`

   - Watch Antigravity build the app, container, unit tests, Hypothesis PBT, and DLP-safe evals.
   - *(If any test fails, Antigravity automatically invokes **Rule 13 4-Step RCA** and asks you to choose a sustainable architectural fix instead of quick-patching.)*

3. **Run Mechanical Test Evidence & Open Gate 2:**

   > **Prompt:**  
   > `/ai-sdlc Please run our Phase 2 mechanical test and evaluation checks, update the progress report, and open Gate 2 so we can move to Phase 3.`

   - **Approve `GATE_2_OPERATION`** in the 1-Click Web Approval UI and **save `<GATE2_PROPOSAL_ID>`** for Phase 3 deployment.

---

### Phase 3: Operation (Security Gates, PR Merge & Live Deployment)

1. **Prepare CI/CD, Run Security/Operation Gates & Push PR Branch:**

   > **Prompt:**  
   > `/ai-sdlc I approved Gate 2 (<GATE2_PROPOSAL_ID>). Please start Phase 3: configure our Cloud Build pipeline for project ai-sdlc-demo-517710 (region asia-southeast1, Artifact Registry ai-sdlc-toolkit, service svc-<STUDENT_ID>-runbook-ai), run the security and operation gates, and push our feature branch for PR review.`

2. **Review & Merge the Pull Request (Human Action):**
   - Open the GitHub PR link provided by Antigravity, review the changes, and **merge your feature branch into `main`**.

3. **Deploy via Cloud Build & Verify Live Service:**

   > **Prompt:**  
   > `/ai-sdlc I merged the PR into main. Please pull main, deploy via Cloud Build using our approved Gate 2 proposal (<GATE2_PROPOSAL_ID>), and verify the live Cloud Run health check.`

   **What happens during deployment:** Cloud Build runs lint, unit + PBT tests, AI evals, SAST, CVE scan, cryptographic HITL SHA-256 verification, Zero-Trust Cloud Run deployment (`--no-allow-unauthenticated`), live smoke test with auto-rollback, and **Speed-1 Spanner Graph Sync (`POST /v1/specs/sync`)** indexing your service and APIs into Cloud Spanner!

---

## Part 3: Iteration 2 — Adding a New Feature (Restarting at Phase 1)

Now your v1 service is live and indexed inside Cloud Spanner `SdlcGraph`. When adding a new feature, you **restart cleanly at Phase 1**—and this time the AI queries your live service topology for **blast-radius analysis**.

1. **Restart at Phase 1 (Inception + Spanner Blast Radius):**

   > **Prompt:**  
   > `/ai-sdlc Let's restart at Phase 1 to add a new feature to our deployed app: an incident severity escalation endpoint with duplicate-request protection and an audit summary. Please check blast radius on svc-<STUDENT_ID>-runbook-ai in Spanner, cut a new feature branch, update our design docs, and open Gate 1.`

   - Notice how Antigravity calls `analyze_blast_radius` against Cloud Spanner and discovers the v1 service & APIs you published in Part 2!
   - Answer any clarifying questions and **approve v2 `GATE_1_INCEPTION`** in Chrome.

2. **Phase 2 — v2 Feature Spec & Gate 2A:**

   > **Prompt:**  
   > `/ai-sdlc I approved v2 Gate 1 (<PROPOSAL_ID>). Please draft the v2 feature spec and open Gate 2A.`

   - **Approve v2 `GATE_2A_PRE_CODE`** in Chrome.

3. **Phase 2 — Build v2, Regression Tests & Gate 2:**

   > **Prompt:**  
   > `/ai-sdlc I approved v2 Gate 2A (<PROPOSAL_ID>). Please implement the escalation feature, add unit, property-based, and eval tests without breaking v1, run Phase 2 verification, and open Gate 2.`

   - **Approve v2 `GATE_2_OPERATION`** in Chrome and save **`<V2_GATE2_PROPOSAL_ID>`**.

4. **Phase 3 — Pre-Merge Gate & Push PR Branch:**

   > **Prompt:**  
   > `/ai-sdlc I approved v2 Gate 2 (<V2_GATE2_PROPOSAL_ID>). Please run our Phase 3 security and operation gates and push the v2 feature branch for PR review.`

   - **Review & merge the v2 Pull Request into `main`** on GitHub.

5. **Phase 3 — Redeploy v2 & Verify Updated Spanner Topology:**

   > **Prompt:**  
   > `/ai-sdlc I merged the v2 PR into main. Please pull main, redeploy via Cloud Build using Gate 2 proposal <V2_GATE2_PROPOSAL_ID>, and confirm our new escalation endpoint appears in Spanner blast radius.`

---

## Part 4: Unwiring Antigravity & Post-Lab Cleanup

When you finish the lab, cleanly remove all AI-SDLC global configurations without affecting any of your personal MCP servers, skills, hooks, or custom `AGENTS.md` instructions:

### Step 4.1 — Uninstall Global AI-SDLC Wiring

```bash
cd ~/lab/ai-sdlc/ai-sdlc
./scripts/wire-ide.sh --scope user --uninstall
```

> **Expected Output:**
> ```text
> [OK] Uninstalled AI-SDLC (user): mcp=['antigravity'], hooks=['antigravity'], skills=10, agents_md_cleaned=True
> ```

### Step 4.2 — Verify Clean Removal & Reload Antigravity

```bash
# Confirm toolkit-managed entries were removed while your personal configs remain intact
ls -la ~/.gemini/config/
cat ~/.gemini/config/mcp_config.json
cat ~/.gemini/config/hooks.json
```

**Restart or reload Antigravity** so the `ai-sdlc-unified-mcp` server and `PreToolUse` hook unload cleanly.

### Step 4.3 — Optional Post-Event Cleanup

```bash
# Restore your usual gcloud account & project
gcloud config set project <YOUR_USUAL_PROJECT>
gcloud config set account <YOUR_USUAL_ACCOUNT>

# Remove local cloned lab folders when no longer needed
rm -rf ~/lab/ai-sdlc ~/lab/runbook-ai
```

---

## Troubleshooting Quick Reference

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| **`HTTP 403` on `--verify` or MCP calls** | Active `gcloud` account is not in `ai-sdlc-demo@pantana.altostrat.com`, or token expired | Check `gcloud config get-value account`, run `gcloud auth login` with your event account, and retry. |
| **HITL Web UI returns `403` (Google IAP)** | Signed into Chrome with a different Google account | Open the approval URL in a Chrome profile signed into your `ai-sdlc-demo@pantana.altostrat.com` account. |
| **HITL Web UI returns `403` CSRF error** | The 15-minute Anti-CSRF token on an open tab expired | Reload the `/ui/approve/<PROPOSAL_ID>` page and click **Approve** again. |
| **Antigravity doesn't see `/ai-sdlc` or MCP tools** | Antigravity hasn't reloaded `~/.gemini/config/` yet | Restart/reload Antigravity after running `wire-ide.sh`. |
| **`policy_guard.py` blocks a command** | Fail-closed guardrail blocked a forbidden shortcut (`gcloud builds submit --tag`, `allUsers`, force push to `main`, or agent self-approval) | Follow the governed path (`--config=cloudbuild.yaml`, PR branches, and human approval in Chrome). |
