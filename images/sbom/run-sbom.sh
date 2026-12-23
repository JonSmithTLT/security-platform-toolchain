#!/usr/bin/env bash
# images/sbom/run-sbom.sh
# Generates an SBOM using Syft in the requested format.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh

: "${TARGET_REPO:=/workspace}"
: "${SBOM_FORMAT:=cyclonedx-json}"
: "${ARTIFACTS_DIR:=/artifacts}"

SBOM_DIR="${ARTIFACTS_DIR}/sbom"
RESULTS_DIR="${ARTIFACTS_DIR}/results/sbom"
RAW_DIR="${RESULTS_DIR}/raw"
mkdir -p "${SBOM_DIR}" "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"

# Derive a sensible file extension
case "${SBOM_FORMAT}" in
    cyclonedx-json) EXT=cyclonedx.json ;;
    cyclonedx-xml)  EXT=cyclonedx.xml  ;;
    spdx-json)      EXT=spdx.json      ;;
    spdx-tag-value) EXT=spdx.tv        ;;
    *)              EXT="${SBOM_FORMAT}";;
esac

SBOM_FILE="${SBOM_DIR}/sbom.${EXT}"
START_TIME=$(date +%s)
LOG_FILE="${ARTIFACTS_DIR}/logs/sbom.log"
RESULT="${RESULTS_DIR}/tool-result.json"
# Never leave results from an earlier run in place.
rm -f -- "${SBOM_FILE}" "${RAW_DIR}/${SBOM_FILE##*/}" "${RESULT}" "${LOG_FILE}" "${ARTIFACTS_DIR}/job-report.json"

log_info "Generating SBOM"
log_info "  Target : ${TARGET_REPO}"
log_info "  Format : ${SBOM_FORMAT}"
log_info "  Output : ${SBOM_FILE}"

# Exit 0 when Syft wrote the list, and 20 when it did not, as for the other scanners.
STATUS=success
EXIT_CODE=0
REASON=""
set +e
syft "${TARGET_REPO}" --output "${SBOM_FORMAT}=${SBOM_FILE}" 2>&1 | tee "${LOG_FILE}"
SYFT_RC=${PIPESTATUS[0]}
set -e
if (( SYFT_RC != 0 )); then
    REASON="syft failed with exit code ${SYFT_RC} (see logs/sbom.log)"
elif [[ ! -s "${SBOM_FILE}" ]]; then
    REASON="syft wrote no list (see logs/sbom.log)"
fi

COMPONENTS=()
if [[ -z "${REASON}" && "${SBOM_FORMAT}" == cyclonedx-json ]]; then
    COMPONENT_COUNT=$(jq '.components // [] | length' "${SBOM_FILE}" 2>/dev/null || true)
    if [[ "${COMPONENT_COUNT}" =~ ^[0-9]+$ ]]; then
        log_info "Components: ${COMPONENT_COUNT}"
        COMPONENTS=(--extra "component_count=${COMPONENT_COUNT}")
    else
        REASON="syft wrote an unreadable list"
    fi
fi

if [[ -n "${REASON}" ]]; then
    STATUS=error
    EXIT_CODE=20
    log_error "${REASON}"
    rm -f -- "${SBOM_FILE}"
else
    cp -- "${SBOM_FILE}" "${RAW_DIR}/${SBOM_FILE##*/}"
fi

jq -n --arg target "${TARGET_REPO}" --arg reason "${REASON}" '
    {schema_version: "1.0.0", tool: "sbom", target: $target,
     summary: {total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0}, findings: []}
    + (if $reason == "" then {} else {status: "error", reason: $reason} end)' > "${RESULT}"

DURATION=$(( $(date +%s) - START_TIME ))
emit-job-report \
    --tool sbom \
    --status "${STATUS}" \
    --results-file "${RESULT}" \
    --extra "duration_seconds=${DURATION}" \
    --extra "exit_code=${EXIT_CODE}" \
    ${COMPONENTS[@]+"${COMPONENTS[@]}"} \
    ${REASON:+--extra-string "reason=${REASON}"} \
    --extra "sbom_format=${SBOM_FORMAT}"

log_info "SBOM generation finished (${STATUS}) in ${DURATION}s"
exit "${EXIT_CODE}"
