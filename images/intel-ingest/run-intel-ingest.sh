#!/usr/bin/env bash
# images/intel-ingest/run-intel-ingest.sh
# Ingests offline intelligence documents into JSONL chunks.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh

: "${INTEL_INPUT:=/intel}"
: "${INTEL_DATASET:=local}"
: "${INTEL_VERSION:=unknown}"
: "${ARTIFACTS_DIR:=/artifacts}"

RESULTS_DIR="${ARTIFACTS_DIR}/results/intel-ingest"
RAW_DIR="${RESULTS_DIR}/raw"
mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"

START_TIME=$(date +%s)
STATUS=success
EXIT_CODE=0

python3 /usr/local/lib/spt/intel-ingest.py \
    --input "${INTEL_INPUT}" \
    --dataset "${INTEL_DATASET}" \
    --version "${INTEL_VERSION}" \
    --chunks-out "${RAW_DIR}/chunks.jsonl" \
    --manifest-out "${RAW_DIR}/ingest-manifest.json" \
    2>&1 | tee "${ARTIFACTS_DIR}/logs/intel-ingest.log" \
    || { EXIT_CODE=$?; STATUS=failure; log_warn "intel ingestion failed"; }

# A prior receipt may still be present after a rejected retry.
COUNT=0
if ((EXIT_CODE == 0)); then
    COUNT=$(jq -er '.chunk_count' "${RAW_DIR}/ingest-manifest.json")
fi

jq -n --arg target "${INTEL_INPUT}" --arg status "${STATUS}" '{
  schema_version: "1.0.0", tool: "intel-ingest", target: $target, status: $status,
  summary: {total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0}, findings: []
}' > "${RESULTS_DIR}/tool-result.json"

END_TIME=$(date +%s)
DURATION=$(( END_TIME - START_TIME ))

emit-job-report \
    --tool intel-ingest \
    --status "${STATUS}" \
    --results-file "${RESULTS_DIR}/tool-result.json" \
    --extra "duration_seconds=${DURATION}" \
    --extra "exit_code=${EXIT_CODE}" \
    --extra "chunk_count=${COUNT}" \
    --extra-string "dataset=${INTEL_DATASET}" \
    --extra-string "dataset_version=${INTEL_VERSION}"

exit "${EXIT_CODE}"
