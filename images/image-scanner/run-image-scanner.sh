#!/usr/bin/env bash
# images/image-scanner/run-image-scanner.sh
# Runs Grype against a filesystem path, SBOM, or image reference.
# Exit codes: 0 scanned (with or without findings), 20 did not scan.

set -euo pipefail
source /usr/local/lib/spt/logging.sh

: "${IMAGE_SCAN_TARGET:=/workspace}"
: "${ARTIFACTS_DIR:=/artifacts}"
: "${GRYPE_DB_AUTO_UPDATE:=false}"
: "${GRYPE_CHECK_FOR_APP_UPDATE:=false}"

export GRYPE_DB_AUTO_UPDATE
export GRYPE_CHECK_FOR_APP_UPDATE

readonly EXIT_NOT_SCANNED=20
# Grype exits 2 when a GRYPE_FAIL_ON_SEVERITY threshold is met, and 1 on errors.
readonly GRYPE_ABOVE_THRESHOLD=2

RESULTS_DIR="${ARTIFACTS_DIR}/results/image-scanner"
RAW_DIR="${RESULTS_DIR}/raw"
LOG_FILE="${ARTIFACTS_DIR}/logs/image-scanner.log"
mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"

START_TIME=$(date +%s)
STATUS=success
RAW_OUT="${RAW_DIR}/grype.json"
RESULT="${RESULTS_DIR}/tool-result.json"
FINDING_COUNT=""
REASON=""
# Never leave results from an earlier run in place.
rm -f -- "${RAW_OUT}" "${RESULT}" "${ARTIFACTS_DIR}/job-report.json"

log_info "Running Grype"
log_info "  Target : ${IMAGE_SCAN_TARGET}"
log_info "  Offline: GRYPE_DB_AUTO_UPDATE=${GRYPE_DB_AUTO_UPDATE}, GRYPE_CHECK_FOR_APP_UPDATE=${GRYPE_CHECK_FOR_APP_UPDATE}"

set +e
grype "${IMAGE_SCAN_TARGET}" \
    -o json \
    --file "${RAW_OUT}" \
    2>&1 | tee "${LOG_FILE}"
GRYPE_RC=${PIPESTATUS[0]}
set -e

# Grype creates its report file before it fails, so check the file as well.
if (( GRYPE_RC != 0 && GRYPE_RC != GRYPE_ABOVE_THRESHOLD )); then
    REASON="grype failed with exit code ${GRYPE_RC}"
elif [[ ! -s "${RAW_OUT}" ]]; then
    REASON="grype wrote no report"
elif ! FINDING_COUNT=$(jq -e 'if (.matches | type) == "array" then .matches | length else error("no matches list") end' \
        "${RAW_OUT}" 2>/dev/null) || [[ ! "${FINDING_COUNT}" =~ ^[0-9]+$ ]]; then
    FINDING_COUNT=""
    REASON="grype wrote an unreadable report"
elif (( GRYPE_RC == GRYPE_ABOVE_THRESHOLD )); then
    if (( FINDING_COUNT == 0 )); then
        REASON="grype exit code ${GRYPE_RC} disagrees with its report of 0 matches"
        FINDING_COUNT=""
    else
        STATUS=failure
        log_warn "grype found vulnerabilities at or above its fail-on threshold"
    fi
fi

DURATION=$(( $(date +%s) - START_TIME ))

if [[ -n "${REASON}" ]]; then
    # Add Grype's own first error, with its indented cause lines, kept short.
    # Without an ERROR line, use the last line of output. The full output is in the log.
    DETAIL=$(awk '
        found && /^[[:space:]]/ { text = text " " $0; next }
        found { exit }
        /^\[[0-9]+\][[:space:]]+ERROR[[:space:]]/ {
            sub(/^\[[0-9]+\][[:space:]]+ERROR[[:space:]]+/, ""); text = $0; found = 1; next
        }
        NF { last = $0 }
        END { print (found ? text : last) }' "${LOG_FILE}" 2>/dev/null \
        | tr -d '[:cntrl:]' | tr -s ' ' || true)
    DETAIL=$(jq -rn --arg text "${DETAIL}" '$text[0:300]' 2>/dev/null || true)
    REASON+="${DETAIL:+: ${DETAIL}} (see logs/image-scanner.log)"
    log_error "Did not scan: ${REASON}"
    set +e
    # An empty or unreadable report is not a result: never count it as zero matches.
    rm -f -- "${RAW_OUT}"
    jq -n --arg target "${IMAGE_SCAN_TARGET}" --arg reason "${REASON}" \
        '{schema_version: "1.0.0", tool: "image-scanner", target: $target,
          status: "error", reason: $reason, findings: []}' > "${RESULT}"
    if ! emit-job-report \
        --tool image-scanner \
        --status error \
        --results-file "${RESULT}" \
        --extra "duration_seconds=${DURATION}" \
        --extra "exit_code=${EXIT_NOT_SCANNED}" \
        --extra-string "reason=${REASON}"; then
        log_error "Could not write the job report"
    fi
    exit "${EXIT_NOT_SCANNED}"
fi

jq -n --arg target "${IMAGE_SCAN_TARGET}" --argjson count "${FINDING_COUNT}" \
    '{schema_version: "1.0.0", tool: "image-scanner", target: $target,
      summary: {total: $count, critical: 0, high: $count, medium: 0, low: 0, info: 0},
      findings: []}' > "${RESULT}"

emit-job-report \
    --tool image-scanner \
    --status "${STATUS}" \
    --results-file "${RESULT}" \
    --extra "duration_seconds=${DURATION}" \
    --extra "finding_count=${FINDING_COUNT}"
