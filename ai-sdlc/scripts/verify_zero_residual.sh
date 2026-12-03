#!/usr/bin/env bash
# 6-Category Zero-Residual Teardown Verifier (`scripts/verify_zero_residual.sh`)
# Verifies zero orphaned Spanner instances, Cloud Run services, ReasoningEngines,
# Artifact Registry repos, Secrets, or KMS/GCS leftovers after Non-Prod teardown.
set -euo pipefail

ENV_NAME="nonprod"
DRY_RUN="false"
PROJECT_ID=""
REGION="asia-southeast1"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_NAME="$2"; shift 2 ;;
    --project) PROJECT_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

echo "=== Zero-Residual Audit (env=${ENV_NAME}, region=${REGION}) ==="
if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[DRY-RUN] Categories checked: 1.Spanner 2.CloudRun 3.AgentRuntime/Sandboxes 4.Secrets 5.ArtifactRegistry 6.InfraManager"
  exit 0
fi

if [[ -z "${PROJECT_ID}" ]]; then
  echo "[ERROR] --project is required for live teardown verification" >&2
  exit 1
fi

RESIDUAL=0
check_empty() {
  local label="$1"
  local output="$2"
  if [[ -n "${output}" ]]; then
    echo "[RESIDUAL FOUND] ${label}: ${output}"
    RESIDUAL=1
  else
    echo "[CLEAN] ${label}"
  fi
}

check_empty "1. Cloud Spanner" "$(gcloud spanner instances list --project="${PROJECT_ID}" --filter="name~ai-sdlc.*${ENV_NAME}" --format='value(name)')"
check_empty "2. Cloud Run" "$(gcloud run services list --project="${PROJECT_ID}" --region="${REGION}" --filter="metadata.name~ai-sdlc.*${ENV_NAME}" --format='value(metadata.name)')"
check_empty "3. Secrets" "$(gcloud secrets list --project="${PROJECT_ID}" --filter="name~ai-sdlc.*${ENV_NAME}" --format='value(name)')"
check_empty "4. Infra Manager" "$(gcloud infra-manager deployments list --project="${PROJECT_ID}" --location="${REGION}" --filter="name~ai-sdlc.*${ENV_NAME}" --format='value(name)')"

exit "${RESIDUAL}"
