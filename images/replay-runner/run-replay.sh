#!/usr/bin/env bash
# images/replay-runner/run-replay.sh
# Replays crash / PoC inputs against a target binary, captures crash details.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh

: "${REPLAY_TARGET:?REPLAY_TARGET must be set to the target binary path}"
: "${CRASH_DIR:=/workspace/crashes}"
: "${ARTIFACTS_DIR:=/artifacts}"
: "${REPLAY_TIMEOUT:=30}"
: "${REPLAY_USE_VALGRIND:=0}"

RESULTS_DIR="${ARTIFACTS_DIR}/results/replay-runner"
EVIDENCE_DIR="${RESULTS_DIR}/evidence"
RAW_DIR="${RESULTS_DIR}/raw"
NORM_DIR="${RESULTS_DIR}/normalized"
REPORT_DIR="${RESULTS_DIR}/reports"
mkdir -p "${EVIDENCE_DIR}" "${RAW_DIR}" "${NORM_DIR}" "${REPORT_DIR}" "${ARTIFACTS_DIR}/logs"

START_TIME=$(date +%s)
CRASHES_REPRODUCED=0
CRASHES_TOTAL=0
CRASH_LOG="$(mktemp)"
trap 'rm -f "${CRASH_LOG}"' EXIT

log_info "Starting replay runner"
log_info "  Target      : ${REPLAY_TARGET}"
log_info "  Crash dir   : ${CRASH_DIR}"
log_info "  Timeout/run : ${REPLAY_TIMEOUT}s"

REPLAY_RESULTS="${RAW_DIR}/replay-results.json"
echo "[]" > "${REPLAY_RESULTS}"
REPLAY_NORMALIZED="${NORM_DIR}/replay-result.json"
# The status that stays if this script stops early.
echo '{"schema_version":"1.0.0","status":"environment_error","results":[]}' > "${REPLAY_NORMALIZED}"

while read -r crash; do
    CRASHES_TOTAL=$(( CRASHES_TOTAL + 1 ))
    CRASH_NAME="$(basename "${crash}")"
    log_info "Replaying ${CRASH_NAME}"

    CMD=("${REPLAY_TARGET}" "${crash}")
    if [[ "${REPLAY_USE_VALGRIND}" == "1" ]]; then
        CMD=(valgrind --error-exitcode=99 --track-origins=yes "${REPLAY_TARGET}" "${crash}")
    fi

    EXIT_CODE=0
    OUTPUT=""
    OUTPUT=$(timeout "${REPLAY_TIMEOUT}" "${CMD[@]}" 2>&1) || EXIT_CODE=$?

    REPRODUCED=false
    # Signals 6 (SIGABRT), 11 (SIGSEGV), 4 (SIGILL) indicate a crash
    if (( EXIT_CODE > 128 )) || [[ "${OUTPUT}" == *"SIGSEGV"* ]] || \
       [[ "${OUTPUT}" == *"heap-buffer-overflow"* ]]; then
        REPRODUCED=true
        CRASHES_REPRODUCED=$(( CRASHES_REPRODUCED + 1 ))
        cp "${crash}" "${EVIDENCE_DIR}/${CRASH_NAME}"
        log_warn "  REPRODUCED (exit=${EXIT_CODE})"
    else
        log_info "  Not reproduced (exit=${EXIT_CODE})"
    fi

    # Append to results JSON
    jq --arg name "${CRASH_NAME}" \
       --arg reproduced "${REPRODUCED}" \
       --arg exit_code "${EXIT_CODE}" \
       --arg output "${OUTPUT}" \
       '. += [{"crash": $name, "reproduced": ($reproduced == "true"), "exit_code": ($exit_code | tonumber), "output": $output}]' \
       "${REPLAY_RESULTS}" > "${REPLAY_RESULTS}.tmp" && \
    mv "${REPLAY_RESULTS}.tmp" "${REPLAY_RESULTS}"

    INPUT_HASH=$(sha256sum "${crash}" | awk '{print $1}')
    BINARY_HASH=$(sha256sum "${REPLAY_TARGET}" 2>/dev/null | awk '{print $1}')
    RESULT_STATUS="fixed"
    CRASH='{"crash_key": null}'
    if [[ "${REPRODUCED}" == "true" ]]; then
        RESULT_STATUS="still_repro"
        # docs/tasks/crash-key.md says what the key means. This image has no option for a baseline to compare it with.
        printf '%s\n' "${OUTPUT}" > "${CRASH_LOG}"
        CRASH=$(python3 /usr/local/lib/spt/crash_report.py "${CRASH_LOG}" --exit-code="${EXIT_CODE}" \
            --binary="$(readlink -f -- "${REPLAY_TARGET}")" | jq -c '{crash_key, reports_omitted: .events_omitted,
                reports: [.events[] | select(.same_place_as == null) | {line, tool, crash_type, kind, fatal,
                    occurrences, top_frame, source_location, crash_key}]}') || CRASH=""
        if [[ -z "${CRASH}" ]]; then
            log_warn "  The output could not be read, so there is no crash key"
            CRASH='{"crash_key": null}'
        fi
    fi
    jq --arg input "${crash}" \
       --arg input_hash "${INPUT_HASH}" \
       --arg binary_hash "${BINARY_HASH}" \
       --arg command "${CMD[*]}" \
       --arg exit_code "${EXIT_CODE}" \
       --arg status "${RESULT_STATUS}" \
       --argjson crash "${CRASH}" \
       '.results += [{"input": $input, "input_sha256": $input_hash, "binary_sha256": $binary_hash, "command": $command, "exit_code": ($exit_code | tonumber), "timeout": false, "stdout": "", "stderr": "", "comparison": "no_baseline", "matched_prior_crash": false, "signature_changed": false, "status": $status} + $crash]' \
       "${REPLAY_NORMALIZED}" > "${REPLAY_NORMALIZED}.tmp" && \
    mv "${REPLAY_NORMALIZED}.tmp" "${REPLAY_NORMALIZED}"
done < <(find "${CRASH_DIR}" -type f | sort)

log_info "Reproduced ${CRASHES_REPRODUCED}/${CRASHES_TOTAL} crashes"

STATUS=success
[[ "${CRASHES_REPRODUCED}" -gt 0 ]] && STATUS=failure
REPLAY_STATUS="fixed"
[[ "${CRASHES_REPRODUCED}" -gt 0 ]] && REPLAY_STATUS="still_repro"
jq --arg status "${REPLAY_STATUS}" '.status = $status' "${REPLAY_NORMALIZED}" > "${REPLAY_NORMALIZED}.tmp" && mv "${REPLAY_NORMALIZED}.tmp" "${REPLAY_NORMALIZED}"

cat > "${REPORT_DIR}/replay-summary.md" <<EOF
# Replay Summary

- Status: ${REPLAY_STATUS}
- Total inputs: ${CRASHES_TOTAL}
- Reproduced: ${CRASHES_REPRODUCED}
EOF

cat > "${RESULTS_DIR}/tool-result.json" <<JSON
{"schema_version":"1.0.0","tool":"replay-runner","target":"${REPLAY_TARGET}","summary":{"total":${CRASHES_REPRODUCED},"critical":0,"high":${CRASHES_REPRODUCED},"medium":0,"low":0,"info":0},"findings":[]}
JSON

END_TIME=$(date +%s)
DURATION=$(( END_TIME - START_TIME ))

emit-job-report \
    --tool replay-runner \
    --status "${STATUS}" \
    --results-file "${RESULTS_DIR}/tool-result.json" \
    --extra "duration_seconds=${DURATION}" \
    --extra "crashes_total=${CRASHES_TOTAL}" \
    --extra "crashes_reproduced=${CRASHES_REPRODUCED}"

log_info "Replay runner finished (${STATUS}) in ${DURATION}s"
