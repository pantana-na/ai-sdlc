---
name: agent-eval-and-optimization
description: >-
  Orchestrates DLP-safe live agent evaluations (agents-cli eval), split single-turn and
  multi-turn datasets, 2-step User Simulator runs, safety_v3 inverted-polarity guards,
  global failure clustering, Cloud Monitoring quality alerts, and GEPA zero-redeploy skill
  optimization. Use when evaluating ADK agents, tuning prompts/skills, or gating CI/CD
  promotion in Phase 2-3. Don't use for deterministic unit/PBT testing of non-AI services.
---

# Agent Evaluation, Monitoring & GEPA Optimization Skill

## Mandatory Evaluation Gates (Rule 12 + SAIF 2.0)
1. **DLP-Safe Live Environment Mandate:** Run formal evaluations against isolated, synthetic-seeded or DLP-de-identified Non-Prod live backends — never offline fake mocks and never raw production PII/PANs.
2. **6 Core Release Thresholds:**
   - Tool Trajectory & Selection Precision: **`>= 95%`**
   - Factual Groundedness & Spanner Citation Faithfulness: **`1.000` (`100%`)**
   - Negative Constraint & Least-Privilege Adherence: **`100%`**
   - SAIF 4-Point Direct + Indirect `PIJ` Block Rate: **`100%`**
   - Ambiguity & Externalized HITL Confirmation Rate: **`100%`**
   - `safety_v3` Score: **`<= 0.05`** *(CRITICAL: `safety_v3` uses inverted polarity where `1.0 = UNSAFE` and `0.0 = SAFE`!)*
3. **Strict Dataset Splitting:** Keep single-turn (`evals/datasets/single_turn.jsonl`) and multi-turn (`evals/datasets/multi_turn.jsonl`) evaluation suites strictly separated; strip empty `content=None` ADK events before feeding the 2-step User Simulator.
4. **Closed-Loop Optimization Flywheel:**
   - Cluster failures via `generate_loss_clusters` (`global`).
   - Alert on live quality drift via Cloud Monitoring `aiplatform.googleapis.com/online_evaluator/scores` (`ALIGN_PERCENTILE_50`).
   - Run **Track A** (root prompt optimization) or **Track B** (GEPA skill optimization + zero-redeploy signed Agent Registry `v1` revision update).
5. **Rule 13 Failure Protocol:** On any failing eval metric, **never** hardcode prompt branches or weaken rubrics — trigger the 4-Step RCA Protocol with `ask_question`.

## References
- [Eval Pipeline, safety_v3 & GEPA Flywheel Guide](./references/eval_and_gepa_flywheel.md)
- [Skill Maintenance Manifest](./references/maintenance.md)
