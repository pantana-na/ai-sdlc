#!/usr/bin/env bash
# ==============================================================================
# Redeployable AI-SDLC Toolkit Deployment & Brand-New Project Bootstrap Script
# (`scripts/deploy.sh`)
#
# Automates end-to-end deployment into any brand-new or existing GCP project:
#   1. Validates & compiles centralized `.env` (`render_env_config.py`)
#   2. Validates `config/customer_seed/` (`validate_seed.py`)
#   3. Lints all 10 skills & renders 3 sliced persona MCP configs
#   4. Bootstraps brand-new GCP project:
#        - Enables all 23 required GCP Services & APIs
#        - Materializes Google-managed service identities (IAP, Vertex AI, Agent Registry)
#        - Creates regional Artifact Registry repository idempotently
#        - Provisions Infrastructure Manager runner SA + least-privilege deployment IAM
#   5. Submits Google Cloud Build (`ci/cloudbuild.toolkit.yaml`) with SLSA L3
#   6. Optionally deploys ADK 2.0 agents (`agents-cli deploy --deployment-target agent_runtime`)
#      and prints exact 1-command IDE wiring instructions (`wire-ide.sh`).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ENV_NAME="nonprod"
ENV_FILE="${TOOLKIT_ROOT}/.env"
OUT_ROOT="${TOOLKIT_ROOT}"
DRY_RUN="false"
SKIP_BOOTSTRAP="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env) ENV_NAME="$2"; shift 2 ;;
    --env-file) ENV_FILE="$2"; shift 2 ;;
    --out-root) OUT_ROOT="$2"; shift 2 ;;
    --dry-run) DRY_RUN="true"; shift ;;
    --skip-bootstrap) SKIP_BOOTSTRAP="true"; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "${ENV_NAME}" != "nonprod" && "${ENV_NAME}" != "prod" ]]; then
  echo "[ERROR] --env must be 'nonprod' or 'prod'" >&2
  exit 1
fi

PYTHON_BIN="${TOOLKIT_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

REQUIRED_APIS=(
  cloudresourcemanager.googleapis.com
  serviceusage.googleapis.com
  iam.googleapis.com
  iamcredentials.googleapis.com
  cloudbuild.googleapis.com
  artifactregistry.googleapis.com
  containeranalysis.googleapis.com
  run.googleapis.com
  spanner.googleapis.com
  secretmanager.googleapis.com
  cloudkms.googleapis.com
  aiplatform.googleapis.com
  modelarmor.googleapis.com
  dlp.googleapis.com
  agentregistry.googleapis.com
  config.googleapis.com
  iap.googleapis.com
  compute.googleapis.com
  logging.googleapis.com
  monitoring.googleapis.com
  cloudtrace.googleapis.com
  storage.googleapis.com
  cloudbilling.googleapis.com
)

echo "[1/5] Validating & compiling centralized configuration (${ENV_FILE})..."
"${PYTHON_BIN}" "${TOOLKIT_ROOT}/scripts/render_env_config.py" --env "${ENV_FILE}" --root "${OUT_ROOT}"

echo "[2/5] Validating customer_seed overlays & secret hygiene..."
"${PYTHON_BIN}" "${TOOLKIT_ROOT}/scripts/validate_seed.py" --seed-dir "${TOOLKIT_ROOT}/config/customer_seed" --env "${ENV_NAME}"

echo "[3/5] Linting all 10 skills & slicing per-persona MCP Toolbox configs..."
"${PYTHON_BIN}" "${TOOLKIT_ROOT}/scripts/validate_skills_and_plugins.py" --root "${TOOLKIT_ROOT}"
"${PYTHON_BIN}" "${TOOLKIT_ROOT}/services/mcp_toolbox/render_persona_tools.py" \
  --master "${TOOLKIT_ROOT}/services/mcp_toolbox/tools.yaml" \
  --out-dir "${OUT_ROOT}/services/mcp_toolbox/personas"

SUBS_FILE="${OUT_ROOT}/ci/substitutions.${ENV_NAME}.json"
PROJECT_ID="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${SUBS_FILE}'))['_GCP_PROJECT'])")"
GCP_REGION="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${SUBS_FILE}'))['_GCP_REGION'])")"
AI_REGION="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${SUBS_FILE}'))['_AI_REGION'])")"
AR_REPO="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${SUBS_FILE}'))['_ARTIFACT_REGISTRY_REPO'])")"
MW_SVC="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${SUBS_FILE}'))['_MIDDLEWARE_SERVICE'])")"
BUILD_TAG="$(git -C "${TOOLKIT_ROOT}" rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M)"
SUBS_CSV="$("${PYTHON_BIN}" -c "import json; d=json.load(open('${SUBS_FILE}')); d['_BUILD_TAG']='${BUILD_TAG}'; print(','.join(f'{k}={v}' for k,v in sorted(d.items())))")"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[4/5] DRY-RUN: Would enable ${#REQUIRED_APIS[@]} GCP APIs, materialize service identities, create AR repo '${AR_REPO}', and provision Infra Manager SA on '${PROJECT_ID}'."
  echo "[5/5] DRY-RUN COMPLETE."
  echo "Would execute: gcloud builds submit ${TOOLKIT_ROOT} --project=${PROJECT_ID} --region=${GCP_REGION} --config=${TOOLKIT_ROOT}/ci/cloudbuild.toolkit.yaml --substitutions=${SUBS_CSV}"
  exit 0
fi

# Atomically merge & apply project IAM bindings in a single get-iam-policy + set-iam-policy
# round-trip with bounded backoff on HTTP 429 / ETag concurrency conflicts (avoids 36+ sequential
# add-iam-policy-binding calls exhausting Cloud Resource Manager read quotas).
apply_project_iam_bindings() {
  local project_id="$1"
  shift
  local pairs=("$@")
  if [[ ${#pairs[@]} -eq 0 ]]; then
    return 0
  fi

  local tmp_in tmp_out attempt=1 max_attempts=5 sleep_sec=2
  tmp_in="$(mktemp)"
  tmp_out="$(mktemp)"
  trap 'rm -f "${tmp_in}" "${tmp_out}"' RETURN

  while (( attempt <= max_attempts )); do
    if ! gcloud projects get-iam-policy "${project_id}" --format=json > "${tmp_in}"; then
      if (( attempt == max_attempts )); then
        echo "[ERROR] Failed to read IAM policy for ${project_id} after ${max_attempts} attempts" >&2
        return 1
      fi
      echo "[WARN] get-iam-policy transient failure (attempt ${attempt}/${max_attempts}); retrying in ${sleep_sec}s..." >&2
      sleep "${sleep_sec}"
      sleep_sec=$(( sleep_sec * 2 ))
      attempt=$(( attempt + 1 ))
      continue
    fi

    local changed
    changed="$("${PYTHON_BIN}" - "${tmp_in}" "${tmp_out}" "${pairs[@]}" <<'PY'
import json, pathlib, sys

in_path, out_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
pairs = [item.split("|", 1) for item in sys.argv[3:]]
policy = json.loads(in_path.read_text(encoding="utf-8"))
bindings = policy.setdefault("bindings", [])
changed = False

for member, role in pairs:
    target = next(
        (b for b in bindings if b.get("role") == role and not b.get("condition")),
        None,
    )
    if target is None:
        bindings.append({"role": role, "members": [member]})
        changed = True
    elif member not in target.get("members", []):
        target.setdefault("members", []).append(member)
        changed = True

out_path.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
print("true" if changed else "false")
PY
)"

    if [[ "${changed}" != "true" ]]; then
      echo "  [OK] Project IAM policy already converged (${#pairs[@]} bindings verified)."
      return 0
    fi

    if gcloud projects set-iam-policy "${project_id}" "${tmp_out}" --quiet >/dev/null; then
      echo "  [OK] Applied batched project IAM policy (${#pairs[@]} bindings)."
      return 0
    fi

    if (( attempt == max_attempts )); then
      echo "[ERROR] Failed to apply batched IAM policy for ${project_id} after ${max_attempts} attempts" >&2
      return 1
    fi
    echo "[WARN] set-iam-policy transient/ETag conflict (attempt ${attempt}/${max_attempts}); retrying in ${sleep_sec}s..." >&2
    sleep "${sleep_sec}"
    sleep_sec=$(( sleep_sec * 2 ))
    attempt=$(( attempt + 1 ))
  done
}

if [[ "${SKIP_BOOTSTRAP}" != "true" ]]; then
  echo "[4/5] Bootstrapping GCP project '${PROJECT_ID}' (enabling ${#REQUIRED_APIS[@]} APIs in <=15 batches, service identities, AR repo & IAM)..."
  # GCP Service Usage API enforces a maximum batch size of 20 services per enable call.
  batch_size=15
  for ((i=0; i<${#REQUIRED_APIS[@]}; i+=batch_size)); do
    gcloud services enable "${REQUIRED_APIS[@]:i:batch_size}" --project="${PROJECT_ID}"
  done

  # Bill subsequent API quota (especially cloudresourcemanager) to the target project
  # instead of the globally shared gcloud CLI OAuth client project (32555940559).
  export CLOUDSDK_BILLING_QUOTA_PROJECT="${PROJECT_ID}"

  for svc_id in iap.googleapis.com aiplatform.googleapis.com agentregistry.googleapis.com; do
    gcloud beta services identity create --service="${svc_id}" --project="${PROJECT_ID}" >/dev/null 2>&1 || true
  done

  if ! gcloud artifacts repositories describe "${AR_REPO}" --location="${GCP_REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud artifacts repositories create "${AR_REPO}" \
      --project="${PROJECT_ID}" \
      --location="${GCP_REGION}" \
      --repository-format=docker \
      --description="AI-SDLC Toolkit Immutable Containers"
  fi

  # Cloud KMS KeyRings and CryptoKeys are non-deletable in GCP; bootstrap idempotently
  # so Terraform delete-and-redeploy cycles never collide with 409 AlreadyExists.
  KMS_KEYRING="ai-sdlc-keyring-${ENV_NAME}"
  KMS_SIGN_KEY="ai-sdlc-skill-p256-${ENV_NAME}"
  if ! gcloud kms keyrings describe "${KMS_KEYRING}" --location="${GCP_REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud kms keyrings create "${KMS_KEYRING}" --location="${GCP_REGION}" --project="${PROJECT_ID}"
  fi
  if ! gcloud kms keys describe "${KMS_SIGN_KEY}" --keyring="${KMS_KEYRING}" --location="${GCP_REGION}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud kms keys create "${KMS_SIGN_KEY}" \
      --project="${PROJECT_ID}" \
      --location="${GCP_REGION}" \
      --keyring="${KMS_KEYRING}" \
      --purpose="asymmetric-signing" \
      --default-algorithm="ec-sign-p256-sha256"
  fi
  # Ensure at least one ENABLED P-256 key version exists (handles prior Terraform destroy leaving v1 DESTROY_SCHEDULED)
  ENABLED_KMS_VER="$(gcloud kms keys versions list \
    --project="${PROJECT_ID}" --location="${GCP_REGION}" --keyring="${KMS_KEYRING}" --key="${KMS_SIGN_KEY}" \
    --filter="state=ENABLED" --format="value(name)" 2>/dev/null | head -n 1 || true)"
  if [[ -z "${ENABLED_KMS_VER}" ]]; then
    gcloud kms keys versions create \
      --project="${PROJECT_ID}" --location="${GCP_REGION}" --keyring="${KMS_KEYRING}" --key="${KMS_SIGN_KEY}" \
      --primary >/dev/null 2>&1 || \
    gcloud kms keys versions create \
      --project="${PROJECT_ID}" --location="${GCP_REGION}" --keyring="${KMS_KEYRING}" --key="${KMS_SIGN_KEY}" >/dev/null
  fi

  INFRA_SA="ai-sdlc-infra-mgr@${PROJECT_ID}.iam.gserviceaccount.com"
  if ! gcloud iam service-accounts describe "${INFRA_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam service-accounts create "ai-sdlc-infra-mgr" \
      --project="${PROJECT_ID}" \
      --display-name="AI-SDLC Infrastructure Manager Runner"
  fi

  # Bootstrap Middleware SA idempotently so project-level Vertex AI IAM survives teardown/redeploy
  MW_SA="ai-sdlc-mw-${ENV_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
  if ! gcloud iam service-accounts describe "${MW_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam service-accounts create "ai-sdlc-mw-${ENV_NAME}" \
      --project="${PROJECT_ID}" \
      --display-name="AI-SDLC Unified MCP Middleware (${ENV_NAME})"
  fi

  # Bootstrap Agent Runtime SA idempotently so Vertex AI / Model Armor roles exist before deploy
  AGENT_SA="ai-sdlc-agent-${ENV_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
  if ! gcloud iam service-accounts describe "${AGENT_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam service-accounts create "ai-sdlc-agent-${ENV_NAME}" \
      --project="${PROJECT_ID}" \
      --display-name="AI-SDLC ADK 2.0 Agent Runtime (${ENV_NAME})"
  fi

  # Bootstrap Secret Manager secrets with initial version 1 BEFORE Cloud Run mounts them
  HITL_SECRET_BASE="$("${PYTHON_BIN}" -c "import json; print(json.load(open('${OUT_ROOT}/terraform/env/${ENV_NAME}.tfvars.json')).get('secret_name_hitl_hmac', 'ai-sdlc-hitl-signing-key'))")"
  HITL_SECRET="${HITL_SECRET_BASE}-${ENV_NAME}"
  if ! gcloud secrets describe "${HITL_SECRET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud secrets create "${HITL_SECRET}" \
      --project="${PROJECT_ID}" \
      --replication-policy="user-managed" \
      --locations="${GCP_REGION}"
  fi
  if ! gcloud secrets versions describe 1 --secret="${HITL_SECRET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
    "${PYTHON_BIN}" -c "import secrets; print(secrets.token_hex(32), end='')" \
      | gcloud secrets versions add "${HITL_SECRET}" --project="${PROJECT_ID}" --data-file=- >/dev/null
  fi

  for persona in impact-analyst sdd-curator security-auditor; do
    P_SECRET="ai-sdlc-tools-${persona}-${ENV_NAME}"
    if ! gcloud secrets describe "${P_SECRET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud secrets create "${P_SECRET}" \
        --project="${PROJECT_ID}" \
        --replication-policy="user-managed" \
        --locations="${GCP_REGION}"
    fi
    if ! gcloud secrets versions describe 1 --secret="${P_SECRET}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud secrets versions add "${P_SECRET}" \
        --project="${PROJECT_ID}" \
        --data-file="${OUT_ROOT}/services/mcp_toolbox/personas/tools.${persona}.yaml" >/dev/null
    fi
  done

  PROJECT_NUM="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
  CB_SA="${PROJECT_NUM}-compute@developer.gserviceaccount.com"
  for bucket in \
    "gs://${PROJECT_NUM}-${GCP_REGION}-cloudbuild-logs" \
    "gs://${PROJECT_ID}_infra_manager_staging"; do
    if ! gcloud storage buckets describe "${bucket}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
      gcloud storage buckets create "${bucket}" \
        --project="${PROJECT_ID}" \
        --location="${GCP_REGION}" \
        --uniform-bucket-level-access
    fi
    gcloud storage buckets add-iam-policy-binding "${bucket}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${CB_SA}" \
      --role="roles/storage.admin" >/dev/null
    gcloud storage buckets add-iam-policy-binding "${bucket}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${INFRA_SA}" \
      --role="roles/storage.admin" >/dev/null
  done

  IAM_BINDINGS=()
  for mw_role in \
    roles/aiplatform.user \
    roles/modelarmor.user \
    roles/dlp.user \
    roles/monitoring.metricWriter; do
    IAM_BINDINGS+=("serviceAccount:${MW_SA}|${mw_role}")
  done
  for ag_role in \
    roles/aiplatform.user \
    roles/modelarmor.user \
    roles/dlp.user \
    roles/logging.logWriter \
    roles/monitoring.metricWriter \
    roles/cloudtrace.agent; do
    IAM_BINDINGS+=("serviceAccount:${AGENT_SA}|${ag_role}")
  done
  for role in \
    roles/config.agent \
    roles/artifactregistry.admin \
    roles/run.admin \
    roles/iap.admin \
    roles/spanner.admin \
    roles/secretmanager.admin \
    roles/cloudkms.admin \
    roles/iam.serviceAccountAdmin \
    roles/iam.serviceAccountUser \
    roles/resourcemanager.projectIamAdmin \
    roles/dlp.admin \
    roles/modelarmor.admin \
    roles/monitoring.alertPolicyEditor \
    roles/compute.securityAdmin \
    roles/storage.admin \
    roles/logging.logWriter; do
    IAM_BINDINGS+=("serviceAccount:${INFRA_SA}|${role}")
  done
  for cb_role in \
    roles/config.admin \
    roles/artifactregistry.writer \
    roles/spanner.databaseAdmin \
    roles/spanner.databaseUser \
    roles/secretmanager.secretVersionAdder \
    roles/cloudkms.signerVerifier \
    roles/aiplatform.admin \
    roles/run.admin \
    roles/storage.objectAdmin \
    roles/logging.logWriter; do
    IAM_BINDINGS+=("serviceAccount:${CB_SA}|${cb_role}")
  done
  apply_project_iam_bindings "${PROJECT_ID}" "${IAM_BINDINGS[@]}"

  gcloud iam service-accounts add-iam-policy-binding "${INFRA_SA}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${CB_SA}" \
    --role="roles/iam.serviceAccountUser" >/dev/null
  # Allow Cloud Build SA to mint OIDC ID tokens for itself via iamcredentials:generateIdToken
  # when running Step 6 Zero-Trust Cloud Run smoke checks.
  gcloud iam service-accounts add-iam-policy-binding "${CB_SA}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${CB_SA}" \
    --role="roles/iam.serviceAccountTokenCreator" >/dev/null
fi

export CLOUDSDK_BILLING_QUOTA_PROJECT="${PROJECT_ID}"

echo "[5/5] Submitting Google Cloud Build deployment (${ENV_NAME} -> ${PROJECT_ID} / ${GCP_REGION})..."
gcloud builds submit "${TOOLKIT_ROOT}" \
  --project="${PROJECT_ID}" \
  --region="${GCP_REGION}" \
  --config="${TOOLKIT_ROOT}/ci/cloudbuild.toolkit.yaml" \
  --substitutions="${SUBS_CSV}"

# Ensure Unified MCP Middleware SA can invoke Vertex AI Agent Engine (:query)
MW_SA="ai-sdlc-mw-${ENV_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
if gcloud iam service-accounts describe "${MW_SA}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  apply_project_iam_bindings "${PROJECT_ID}" \
    "serviceAccount:${MW_SA}|roles/aiplatform.user" \
    "serviceAccount:${MW_SA}|roles/modelarmor.user" \
    "serviceAccount:${MW_SA}|roles/dlp.user" \
    "serviceAccount:${MW_SA}|roles/monitoring.metricWriter" || true
fi

MW_URL="$(gcloud run services describe "${MW_SVC}" --project="${PROJECT_ID}" --region="${GCP_REGION}" --format='value(status.url)' 2>/dev/null || true)"
if [[ -n "${MW_URL}" ]]; then
  echo ""
  echo "================================================================================"
  echo "AI-SDLC TOOLKIT DEPLOYED (${ENV_NAME} @ ${PROJECT_ID} / ${GCP_REGION})"
  echo "  Unified MCP URL: ${MW_URL}/mcp"
  echo "  Next Step — Wire Developer IDE:"
  echo "    ./scripts/wire-ide.sh --ide all --target-dir /path/to/repo --mcp-url ${MW_URL}/mcp"
  echo "================================================================================"
fi
