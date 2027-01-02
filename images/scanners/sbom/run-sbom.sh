#!/usr/bin/env bash
# images/scanners/sbom/run-sbom.sh
# Generates an SBOM using Syft in the requested format.
# Exit codes: 0 wrote the list, 20 did not, 30 wrote a list that lacks what it could not read.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh
[[ " $* " != *" --help "* && " $* " != *" -h "* ]] || exec python3 -I /usr/local/lib/spt/scan_help.py run-sbom
# shellcheck source=images/scanners/not-scanned.sh
source /usr/local/lib/spt/not-scanned.sh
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
NOT_SCANNED_ROWS="${RESULTS_DIR}/.rows.jsonl"
DETAILS="${RESULTS_DIR}/.syft.json"
FILES="${RESULTS_DIR}/.files.json"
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
    rm -f -- "${NOT_SCANNED_ROWS}" "${DETAILS}" "${FILES}"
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
    collect_gaps "${RESULTS_DIR}"
    report error 20 "$1" --error "${ERROR_CODE}" "$1" "${GAP_ARGS[@]}" || log_error "Could not write the job report"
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
    if (( rc != 0 && rc != 20 && rc != EXIT_INCOMPLETE )); then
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
rm -f -- "${SBOM_DIR}"/sbom.* "${RAW_DIR}"/sbom.* "${RESULT}" "${LOG_FILE}" "${ARTIFACTS_DIR}/job-report.json" \
    "${RESULTS_DIR}/not-scanned.jsonl" "${NOT_SCANNED_ROWS}" "${DETAILS}" "${FILES}"
: > "${NOT_SCANNED_ROWS}"
# A mistyped option must not look like a clean scan.
if (( $# )); then
    ERROR_CODE=INVALID_ARGUMENTS
    not_scanned "$(python3 -I /usr/local/lib/spt/scan_help.py run-sbom --unknown "$(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40)")"
fi

log_info "Generating SBOM"
log_about "Syft, offline"
log_step "List the packages"
log_info "  Target : ${TARGET_REPO}"
log_info "  Format : ${SBOM_FORMAT}"
log_info "  Output : ${SBOM_FILE}"

# An empty folder would look like a complete list. What this user cannot read is named: Syft goes on without it.
FOLDER="${TARGET_REPO#dir:}"
if [[ -d "${FOLDER}" ]]; then
    # find does not follow a link given as its start, and reads a name like -x as an option.
    FOLDER=$(realpath -- "${FOLDER}")
    if [[ ! -r "${FOLDER}" || ! -x "${FOLDER}" ]]; then
        not_scanned "target folder is not readable: ${FOLDER} (run with --user as its owner)"
    elif [[ -z "$(find "${FOLDER}" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
        not_scanned "target folder is empty: ${FOLDER} (is anything mounted there?)"
    fi
    leave_out "${FOLDER}" syft
    unread paths "${FOLDER}" "${NOT_SCANNED_ROWS}" || not_scanned "cannot look for files that are not readable in ${FOLDER}"
    ! nothing_readable "${FOLDER}" || not_scanned "nothing in ${FOLDER} can be read (run with --user as its owner)"
elif [[ -n "${SCAN_EXCLUDE_FILE:-}" && "${SCAN_EXCLUDE_FILE}" != none ]]; then
    not_scanned "SCAN_EXCLUDE_FILE works for a folder only, not for an image"
fi

# Syft names its steps in the log. The screen gets them now and then, in plain words.
syft_step() {
    if grep -q ' task completed ' "${LOG_FILE}"; then
        printf 'step 2 of 2: listing the packages, %s searches done' "$(grep -c ' task completed ' "${LOG_FILE}")"
    else
        printf 'step 1 of 2: reading the target'
    fi
}

# Only Syft's own format says which files it did not understand.
SCANNED_TARGET=$(unread image "${TARGET_REPO}")
OUTPUTS=(--output "${SBOM_FORMAT}=${SBOM_FILE}")
if [[ "${SBOM_FORMAT}" == syft-json || "${SBOM_FORMAT}" == json ]]; then DETAILS_FROM="${SBOM_FILE}"; else DETAILS_FROM="${DETAILS}"; OUTPUTS+=(--output "syft-json=${DETAILS}"); fi
set +e
log_watch_start syft_step
syft "${SCANNED_TARGET}" "${OUTPUTS[@]}" "${EXCLUDE_ARGS[@]}" -v 2>&1 | tee "${LOG_FILE}" | sed -u '/^\[[0-9]*\] *INFO /d' >&2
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
# All files, to see which archives it did not open. Not in the run above, because some formats would then list every file.
# What it says goes to the log only if it fails: a warning would count twice.
all_files() {
    local said
    said=$(SYFT_FILE_METADATA_SELECTION=all SYFT_FILE_METADATA_DIGESTS="" SYFT_SELECT_CATALOGERS="" syft "${SCANNED_TARGET}" --output "syft-json=${FILES}" \
        --override-default-catalogers file-metadata-cataloger "${EXCLUDE_ARGS[@]}" 2>&1) || { tail -n 20 <<< "${said}" >> "${LOG_FILE}"; return 1; }
}
files_step() { printf 'looking for archives that were not opened'; }
log_watch_start files_step
if ! unread syft "${LOG_FILE}" "${DETAILS_FROM}" "${FOLDER}" "${NOT_SCANNED_ROWS}" || ! all_files \
    || ! unread unopened "${FILES}" "${DETAILS_FROM}" "${FOLDER}" "${NOT_SCANNED_ROWS}" || ! collect_gaps "${RESULTS_DIR}"; then
    not_scanned "cannot tell what syft did not read (see logs/sbom.log)"
fi
log_watch_stop
log_step_note ""
log_step_end
mapfile -t TOLD < <(gaps_of syft "${LOG_FILE}")
if (( INCOMPLETE )); then
    report failure "${EXIT_INCOMPLETE}" "" "${TOLD[@]}" "${GAP_ARGS[@]}" "${COMPONENTS[@]}"
    log_info "SBOM written, without the files named above"
    exit "${EXIT_INCOMPLETE}"
fi
report success 0 "" "${COMPONENTS[@]}" "${TOLD[@]}" "${GAP_ARGS[@]}"
log_info "SBOM written"
