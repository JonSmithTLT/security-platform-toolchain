#!/usr/bin/env bash
set -euo pipefail
source /usr/local/lib/spt/logging.sh

: "${RAG_INPUT:=/artifacts/results/intel-ingest/raw/chunks.jsonl}"
: "${ARTIFACTS_DIR:=/artifacts}"

RESULTS_DIR="${ARTIFACTS_DIR}/results/rag-indexer"
RAW_DIR="${RESULTS_DIR}/raw"
mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"

START_TIME=$(date +%s)
STATUS=success
EXIT_CODE=0

python3 /usr/local/lib/spt/rag-indexer.py \
    --input "${RAG_INPUT}" \
    --sqlite-out "${RAW_DIR}/rag-index.sqlite" \
    --manifest-out "${RAW_DIR}/rag-index-manifest.json" \
    2>&1 | tee "${ARTIFACTS_DIR}/logs/rag-indexer.log" \
    || { EXIT_CODE=$?; STATUS=failure; log_warn "rag index creation failed"; }

# A prior receipt may still be present after a rejected retry.
COUNT=0
if ((EXIT_CODE == 0)); then
    COUNT=$(jq -er '.document_count' "${RAW_DIR}/rag-index-manifest.json")
fi

jq -n --arg target "${RAG_INPUT}" --arg status "${STATUS}" '{
  schema_version: "1.0.0", tool: "rag-indexer", target: $target, status: $status,
  summary: {total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0}, findings: []
}' > "${RESULTS_DIR}/tool-result.json"

END_TIME=$(date +%s)
DURATION=$(( END_TIME - START_TIME ))

emit-job-report \
    --tool rag-indexer \
    --status "${STATUS}" \
    --results-file "${RESULTS_DIR}/tool-result.json" \
    --extra "duration_seconds=${DURATION}" \
    --extra "exit_code=${EXIT_CODE}" \
    --extra "document_count=${COUNT}"

exit "${EXIT_CODE}"
