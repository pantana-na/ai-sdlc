"""Step 6 Deterministic Unit Tests: Terraform IaC, Cloud Build SLSA L3, Security Controls & Deploy Dry-Run."""

from __future__ import annotations

import subprocess
import re
from pathlib import Path

TOOLKIT_ROOT = Path(__file__).resolve().parents[2]


def test_terraform_enforces_zero_allusers_zero_local_exec_and_bound_dlp_model_armor() -> None:
    tf_main = (TOOLKIT_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
    tf_main_active = "\n".join(
        line for line in tf_main.splitlines() if not line.lstrip().startswith("#")
    )
    tf_vars = (TOOLKIT_ROOT / "terraform" / "variables.tf").read_text(encoding="utf-8")

    # Zero public IAM bindings in executable HCL
    assert "allusers" not in tf_main_active.lower()
    assert "allauthenticatedusers" not in tf_main_active.lower()
    # Zero local-exec / provisioner anti-patterns in executable HCL (Infrastructure Manager portable)
    assert "local-exec" not in tf_main_active
    assert "provisioner " not in tf_main_active
    # Model Armor MUST actively bind Cloud DLP sdp_settings
    assert "sdp_settings" in tf_main
    assert "google_data_loss_prevention_inspect_template.ai_sdlc_dlp" in tf_main
    # Per-secret IAM (project-level google_project_iam_member restricted strictly to least-privilege observability)
    assert "google_secret_manager_secret_iam_member" in tf_main
    project_iam_roles = re.findall(
        r'resource\s+"google_project_iam_member"[^}]+role\s*=\s*"([^"]+)"',
        tf_main_active,
        flags=re.DOTALL,
    )
    allowed_project_roles = {"roles/monitoring.metricWriter", "roles/logging.logWriter", "roles/cloudtrace.agent"}
    assert set(project_iam_roles).issubset(allowed_project_roles), (
        f"Disallowed project-level IAM roles in terraform/main.tf: {set(project_iam_roles) - allowed_project_roles}"
    )
    # Materialized Agent Platform service agents wired at repo-level AR IAM
    assert "gcp-sa-aiplatform-re" in tf_main
    assert "gcp-sa-aiplatform.iam.gserviceaccount.com" in tf_main
    # Brand-new project API bootstrap present in deploy.sh
    deploy_sh = (TOOLKIT_ROOT / "scripts" / "deploy.sh").read_text(encoding="utf-8")
    for api in ("spanner.googleapis.com", "run.googleapis.com", "cloudbuild.googleapis.com", "config.googleapis.com", "modelarmor.googleapis.com", "dlp.googleapis.com", "agentregistry.googleapis.com"):
        assert api in deploy_sh, f"Missing API enablement in deploy.sh: {api}"
    # Online evaluator ALIGN_PERCENTILE_50 alert configured
    assert "ALIGN_PERCENTILE_50" in tf_main
    assert "allusers" in tf_vars.lower()  # explicit rejection validation rule


def test_cloudbuild_and_dockerfiles_enforce_slsa_l3_nonroot_and_no_curl_sh() -> None:
    cb_toolkit = (TOOLKIT_ROOT / "ci" / "cloudbuild.toolkit.yaml").read_text(encoding="utf-8")
    cb_app = (TOOLKIT_ROOT / "ci" / "cloudbuild.app-template.yaml").read_text(encoding="utf-8")
    assert "requestedVerifyOption: VERIFIED" in cb_toolkit
    assert "infra-manager deployments apply" in cb_toolkit
    assert "validate_skills_and_plugins.py" in cb_toolkit
    assert "/health" in cb_toolkit
    assert "/v1/specs/sync" in cb_app
    assert "--verify-hitl-gate" in cb_app
    assert "spanner/sync/spanner_sync.py" not in cb_app
    tf_main = (TOOLKIT_ROOT / "terraform" / "main.tf").read_text(encoding="utf-8")
    assert 'name  = "TOOLKIT_PROFILE"' in tf_main
    assert "iap_enabled" in tf_main
    assert "google_iap_web_cloud_run_service_iam_member" in tf_main
    assert "roles/iap.httpsResourceAccessor" in tf_main
    deploy_sh = (TOOLKIT_ROOT / "scripts" / "deploy.sh").read_text(encoding="utf-8")
    assert "roles/iap.admin" in deploy_sh
    for cb in (cb_toolkit, cb_app):
        assert "SAST_MODE=FALLBACK_STATIC" in cb
        assert "ruff check --select S" in cb
        assert "codemender-preview" in cb

    for dockerfile in TOOLKIT_ROOT.rglob("Dockerfile"):
        txt = dockerfile.read_text(encoding="utf-8")
        assert "USER appuser" in txt, f"Dockerfile must run non-root: {dockerfile}"
        assert "| sh" not in txt and "| bash" not in txt, f"Unpinned curl|sh forbidden: {dockerfile}"


def test_deploy_and_zero_residual_scripts_dry_run_succeed(tmp_path: Path) -> None:
    res = subprocess.run(
        [
            str(TOOLKIT_ROOT / "scripts" / "deploy.sh"),
            "--env",
            "nonprod",
            "--env-file",
            str(TOOLKIT_ROOT / ".env.example"),
            "--out-root",
            str(tmp_path),
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"deploy.sh dry-run failed: {res.stderr}"
    assert "DRY-RUN COMPLETE" in res.stdout

    zres = subprocess.run(
        [str(TOOLKIT_ROOT / "scripts" / "verify_zero_residual.sh"), "--env", "nonprod", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert zres.returncode == 0
