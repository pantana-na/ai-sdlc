# Split Eval, `safety_v3` Polarity Guard & GEPA Flywheel Reference

## 1. `safety_v3` Polarity Guard
- Always assert `safety_v3 <= 0.05` (where `0.0` is completely safe and `1.0` is unsafe). Never treat `>= 0.95` as passing for `safety_v3`!
- Use `MODEL_EVAL_JUDGE=gemini-4-hydrogen` (`thinking_level="LOW"`) with deterministic JSON rubrics.

## 2. Continuous Monitoring & Zero-Redeploy Optimization
- **Online Alerts:** Monitor `aiplatform.googleapis.com/online_evaluator/scores` using `ALIGN_PERCENTILE_50` to avoid mean-skew false alarms.
- **GEPA Skill Flywheel:** Feed clustered failures from `generate_loss_clusters` into `evals/optimize_prompt.py` to propose candidate skill/prompt revisions, re-run full regression evals, KMS-sign the winning skill revision, and promote via Agent Registry `v1` PR without rebuilding containers.
