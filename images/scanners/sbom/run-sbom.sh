#!/usr/bin/env bash
# images/scanners/sbom/run-sbom.sh
# Generates an SBOM using Syft in the requested format.
# Exit codes: 0 wrote the list, 20 did not.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh
spt_screen "$@"
spt_stoppable "$@"

: "${TARGET_REPO:=/workspace}"
: "${SBOM_FORMAT:=cyclonedx-json}"
: "${ARTIFACTS_DIR:=/artifacts}"

SBOM_DIR="${ARTIFACTS_DIR}/sbom"
RESULTS_DIR="${ARTIFACTS_DIR}/results/sbom"
RAW_DIR="${RESULTS_DIR}/raw"
LOG_FILE="${ARTIFACTS_DIR}/logs/sbom.log"
RESULT="${RESULTS_DIR}/tool-result.json"
START_TIME=$(date +%s)
ERROR_CODE=NOT_SCANNED
ENDING=""

# Derive a sensible file extension
case "${SBOM_FORMAT}" in
    cyclonedx-json) EXT=cyclonedx.json ;;
    cyclonedx-xml)  EXT=cyclonedx.xml  ;;
    spdx-json)      EXT=spdx.json      ;;
    spdx-tag-value) EXT=spdx.tv        ;;
    *)              EXT="${SBOM_FORMAT}";;
esac
SBOM_FILE="${SBOM_DIR}/sbom.${EXT}"

# report STATUS EXIT_CODE REASON [JOB_REPORT_OPTION...]
report() {
    local status=$1 code=$2 reason=$3
    shift 3
    jq -n --arg target "${TARGET_REPO}" --arg reason "${reason}" '
        {schema_version: "1.0.0", tool: "sbom", target: $target,
         summary: {total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0}, findings: []}
        + (if $reason == "" then {} else {status: "error", reason: $reason} end)' > "${RESULT}" || return
    SPT_REPORT=""
    emit-job-report \
        --tool sbom \
        --status "${status}" \
        --results-file "${RESULT}" \
        --extra "duration_seconds=$(( $(date +%s) - START_TIME ))" \
        --extra "exit_code=${code}" \
        --extra-string "sbom_format=${SBOM_FORMAT}" \
        "$@" || return
    SPT_REPORT=written
}

not_scanned() {
    log_error "No list: $1"
    set +e
    rm -f -- "${SBOM_DIR}"/sbom.* "${RAW_DIR}"/sbom.*
    report error 20 "$1" --error "${ERROR_CODE}" "$1" || log_error "Could not write the job report"
    [[ -z "${ENDING}" ]] || spt_answer sbom 20
    exit 20
}

# An unexpected stop means there is no list to trust: exit 20.
on_exit() {
    local rc=$?
    # First: a signal here must not start this again. A reader of standard error that went away must not end it.
    trap "" HUP INT TERM PIPE
    trap - EXIT
    set +e
    ENDING=1
    if (( rc != 0 && rc != 20 )); then
        [[ "${SPT_ENDED}" != "was stopped" ]] || ERROR_CODE=STOPPED
        not_scanned "the wrapper ${SPT_ENDED} with exit code ${rc}"
    fi
    spt_answer sbom "${rc}"
    exit "${rc}"
}
trap on_exit EXIT

if ! mkdir -p "${SBOM_DIR}" "${RAW_DIR}" "${ARTIFACTS_DIR}/logs" \
    || ! can_write "${ARTIFACTS_DIR}" "${ARTIFACTS_DIR}/logs" "${SBOM_DIR}" "${RESULTS_DIR}" "${RAW_DIR}"; then
    trap - EXIT
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    spt_answer sbom 20
    exit 20
fi
# Never leave a list from an earlier run in place, in any format.
rm -f -- "${SBOM_DIR}"/sbom.* "${RAW_DIR}"/sbom.* "${RESULT}" "${LOG_FILE}" "${ARTIFACTS_DIR}/job-report.json"
# A mistyped option must not look like a clean scan.
if (( $# )); then
    ERROR_CODE=INVALID_ARGUMENTS
    not_scanned "unknown word after the command: $(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40) (it takes settings with -e, such as -e NAME=value)"
fi

log_info "Generating SBOM"
log_about "Syft, offline"
log_step "List the packages"
log_info "  Target : ${TARGET_REPO}"
log_info "  Format : ${SBOM_FORMAT}"
log_info "  Output : ${SBOM_FILE}"

# A folder that is empty, or that this user cannot read in full, would look like a
# complete list: Syft only warns about it.
FOLDER="${TARGET_REPO#dir:}"
if [[ -d "${FOLDER}" ]]; then
    # find does not follow a link given as its start, and reads a name like -x as an option.
    FOLDER=$(realpath -- "${FOLDER}")
    if [[ ! -r "${FOLDER}" || ! -x "${FOLDER}" ]]; then
        not_scanned "target folder is not readable: ${FOLDER} (run with --user as its owner)"
    elif [[ -z "$(find "${FOLDER}" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
        not_scanned "target folder is empty: ${FOLDER} (is anything mounted there?)"
    fi
    UNREADABLE=$({ find "${FOLDER}" \( -type d \( ! -readable -o ! -executable \) -o -type f ! -readable \) \
        -printf . 2> /dev/null || true; } | wc -c)
    if (( UNREADABLE > 0 )); then
        not_scanned "${UNREADABLE} files or folders in ${FOLDER} are not readable (run with --user as their owner)"
    fi
fi

# Syft names its steps in the log. The screen gets them now and then, in plain words.
syft_step() {
    if grep -q ' task completed ' "${LOG_FILE}"; then
        printf 'step 2 of 2: listing the packages, %s searches done' "$(grep -c ' task completed ' "${LOG_FILE}")"
    else
        printf 'step 1 of 2: reading the target'
    fi
}

set +e
log_watch_start syft_step
syft "${TARGET_REPO}" --output "${SBOM_FORMAT}=${SBOM_FILE}" -v 2>&1 | tee "${LOG_FILE}" | sed -u '/^\[[0-9]*\] *INFO /d' >&2
SYFT_RC=${PIPESTATUS[0]}
log_watch_stop
log_step_note ""
log_tool_said "${LOG_FILE}"
set -e
if (( SYFT_RC != 0 )); then
    not_scanned "syft failed with exit code ${SYFT_RC} (see logs/sbom.log)"
elif [[ ! -s "${SBOM_FILE}" ]]; then
    not_scanned "syft wrote no list (see logs/sbom.log)"
fi

COMPONENTS=()
if [[ "${SBOM_FORMAT}" == cyclonedx-json ]]; then
    COUNT=$(jq '.components // [] | length' "${SBOM_FILE}" 2>/dev/null || true)
    [[ "${COUNT}" =~ ^[0-9]+$ ]] || not_scanned "syft wrote an unreadable list"
    log_info "Components: ${COUNT}"
    COMPONENTS=(--extra "component_count=${COUNT}")
fi
cp -- "${SBOM_FILE}" "${RAW_DIR}/${SBOM_FILE##*/}"
log_step_end
mapfile -t GAPS < <(gaps_of syft "${LOG_FILE}")
report success 0 "" "${COMPONENTS[@]}" "${GAPS[@]}"
log_info "SBOM written"
