#!/usr/bin/env bash
# ==============================================================================
# 1-Line Human HITL Gate Approval Helper (`scripts/hitl-approve.sh`)
#
# STRICTLY FOR HUMAN USE OUTSIDE LLM CONTEXT (blocked in policy_guard.py!).
# Fetches the proposal digest from `hitl_policy_gate`, displays the gate summary,
# and submits a signed HMAC-SHA256 approval using the human's gcloud OIDC identity.
#
# Usage:
#   ./scripts/hitl-approve.sh <PROPOSAL_ID> [--reason "..."] [--hitl-url URL] [--env nonprod|prod] [--ttl 3600]
# ==============================================================================
set -euo pipefail

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  echo "Usage: $0 <PROPOSAL_ID> [--reason \"...\"] [--hitl-url URL] [--env nonprod|prod] [--ttl 3600]"
  exit 0
fi

PROPOSAL_ID="$1"
shift

REASON="Approved by human reviewer via hitl-approve.sh"
HITL_URL="${AI_SDLC_HITL_URL:-}"
ENV_NAME="${AI_SDLC_ENV:-nonprod}"
TTL_SECONDS="3600"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reason) REASON="$2"; shift 2 ;;
    --hitl-url) HITL_URL="$2"; shift 2 ;;
    --env) ENV_NAME="$2"; shift 2 ;;
    --ttl) TTL_SECONDS="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Auto-discover HITL Policy Gate URL from ide-wiring.json or gcloud if not provided
if [[ -z "${HITL_URL}" ]]; then
  for candidate in "${SCRIPT_DIR}/ide-wiring.json" "${PWD}/scripts/ide-wiring.json"; do
    if [[ -f "${candidate}" ]]; then
      HITL_URL="$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(d.get('hitl_gate_url',''))" "${candidate}" 2>/dev/null || true)"
      if [[ -z "${HITL_URL}" ]]; then
        W_PROJ="$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print((d.get('environments') or {}).get(sys.argv[2], {}).get('project',''))" "${candidate}" "${ENV_NAME}" 2>/dev/null || true)"
        W_REG="$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print((d.get('environments') or {}).get(sys.argv[2], {}).get('region','asia-southeast1'))" "${candidate}" "${ENV_NAME}" 2>/dev/null || true)"
        if [[ -n "${W_PROJ}" ]]; then
          HITL_URL="$(gcloud run services describe "ai-sdlc-hitl-gate-${ENV_NAME}" \
            --project="${W_PROJ}" --region="${W_REG}" \
            --format='value(status.url)' 2>/dev/null || true)"
        fi
      fi
      [[ -n "${HITL_URL}" ]] && break
    fi
  done
fi

if [[ -z "${HITL_URL}" ]]; then
  GCP_PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
  GCP_REGION="${GCP_REGION:-asia-southeast1}"
  if [[ -n "${GCP_PROJECT}" ]]; then
    HITL_URL="$(gcloud run services describe "ai-sdlc-hitl-gate-${ENV_NAME}" \
      --project="${GCP_PROJECT}" --region="${GCP_REGION}" \
      --format='value(status.url)' 2>/dev/null || true)"
  fi
fi

if [[ -z "${HITL_URL}" ]]; then
  echo "[FAIL] Could not discover HITL_GATE_URL. Pass --hitl-url https://<hitl-gate-url> or export AI_SDLC_HITL_URL." >&2
  exit 1
fi
HITL_URL="${HITL_URL%/}"

APPROVER_EMAIL="$(gcloud config get-value account 2>/dev/null | tr -d '\r\n' || true)"
if [[ -z "${APPROVER_EMAIL}" || "${APPROVER_EMAIL}" != *"@"* ]]; then
  echo "[FAIL] No authenticated gcloud user account found. Run: gcloud auth login" >&2
  exit 1
fi

ID_TOKEN="$(gcloud auth print-identity-token --audiences="${HITL_URL}" 2>/dev/null || gcloud auth print-identity-token)"
if [[ -z "${ID_TOKEN}" ]]; then
  echo "[FAIL] Failed to mint Google OIDC identity token." >&2
  exit 1
fi

echo "[1/2] Fetching HITL gate proposal '${PROPOSAL_ID}' from ${HITL_URL} ..."
STATUS_JSON="$(curl -fsS -H "Authorization: Bearer ${ID_TOKEN}" "${HITL_URL}/v1/hitl/status/${PROPOSAL_ID}")"

PAYLOAD_SHA256="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("payload_sha256") or "")' "${STATUS_JSON}")"
GATE_STAGE="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("gate_stage") or "ADR_PROPOSAL")' "${STATUS_JSON}")"
PROPOSER="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("proposer_email") or "n/a")' "${STATUS_JSON}")"
CUR_STATUS="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("status") or "UNKNOWN")' "${STATUS_JSON}")"

if [[ -z "${PAYLOAD_SHA256}" ]]; then
  echo "[FAIL] Proposal '${PROPOSAL_ID}' has no payload_sha256 in HITL gate." >&2
  exit 1
fi

echo "  Gate Stage:     ${GATE_STAGE}"
echo "  Current Status: ${CUR_STATUS}"
echo "  Proposer:       ${PROPOSER}"
echo "  Approver:       ${APPROVER_EMAIL}"
echo "  Payload SHA256: ${PAYLOAD_SHA256}"

IDEM_KEY="cli-${PROPOSAL_ID}-${PAYLOAD_SHA256:0:12}-$(date +%s)"
REQ_BODY="$(python3 -c 'import json,sys; print(json.dumps({"proposal_id": sys.argv[1], "payload_sha256": sys.argv[2], "ttl_seconds": int(sys.argv[3]), "reason": sys.argv[4]}))' \
  "${PROPOSAL_ID}" "${PAYLOAD_SHA256}" "${TTL_SECONDS}" "${REASON}")"

echo "[2/2] Submitting signed human approval to ${HITL_URL}/v1/hitl/approve ..."
AUTH_HDR=()
if [[ -n "${HUB_AUTH_TOKEN:-}" ]]; then
  AUTH_HDR=(-H "Authorization: Bearer ${HUB_AUTH_TOKEN}")
fi
RESP_JSON="$(curl -fsS -X POST "${HITL_URL}/v1/hitl/approve" \
  -H "X-Serverless-Authorization: Bearer ${ID_TOKEN}" \
  -H "X-AI-SDLC-OIDC-Token: ${ID_TOKEN}" \
  "${AUTH_HDR[@]}" \
  -H "X-Authenticated-Email: ${APPROVER_EMAIL}" \
  -H "X-Idempotency-Key: ${IDEM_KEY}" \
  -H "Content-Type: application/json" \
  -d "${REQ_BODY}")"

echo "[OK] Gate '${PROPOSAL_ID}' APPROVED and persisted in Cloud Spanner:"
echo "${RESP_JSON}" | python3 -m json.tool
