#!/usr/bin/env bash
# images/scanners/text/run-text.sh
# Writes every text in the source code of a folder to text.txt, and with its place and use to text.json.
# Exit codes: 0 wrote both, 20 did not, 30 wrote both without what it could not read.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh
# shellcheck source=images/scanners/not-scanned.sh
source /usr/local/lib/spt/not-scanned.sh
spt_stoppable "$@"

: "${TARGET_REPO:=/workspace}"
: "${ARTIFACTS_DIR:=/artifacts}"
: "${TEXT_PYTHON:=python3}"  # The one that has the parsers

RESULTS_DIR="${ARTIFACTS_DIR}/results/text"
LOG_FILE="${ARTIFACTS_DIR}/logs/text.log"
START_TIME=$(date +%s)
ERROR_CODE=NOT_SCANNED
ENDING=""
WORK=""

say() {
    "log_$1" "$2"
    printf '%s [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${1^^}" "$2" >> "${LOG_FILE}" || true
}

# report STATUS EXIT_CODE MESSAGE [JOB_REPORT_OPTION...]. spt_answer reads SPT_REPORT
# shellcheck disable=SC2034
report() {
    local status=$1 code=$2 message=$3
    shift 3
    SPT_REPORT=""
    emit-job-report \
        --tool text \
        --status "${status}" \
        --extra "duration_seconds=$(( $(date +%s) - START_TIME ))" \
        --extra "exit_code=${code}" \
        --extra-string "message=${message}" \
        "$@" || return
    SPT_REPORT=written
}

remove_texts() {
    rm -f -- "${ARTIFACTS_DIR}"/text.txt "${ARTIFACTS_DIR}"/text.json "${ARTIFACTS_DIR}"/.text.txt.new "${ARTIFACTS_DIR}"/.text.json.new
}

not_scanned() {
    say error "No text: $1"
    set +e
    remove_texts
    [[ -z "${NOT_SCANNED_ROWS}" ]] || collect_gaps "${RESULTS_DIR}"
    report error 20 "$1" --error "${ERROR_CODE}" "$1" "${GAP_ARGS[@]}" || log_error "Could not write the job report"
    [[ -z "${ENDING}" ]] || spt_answer text 20
    exit 20
}

# An unexpected stop means there is no text to trust: exit 20.
on_exit() {
    local rc=$?
    # First: a signal here must not start this again. A reader of standard error that went away must not end it.
    trap "" HUP INT TERM PIPE
    trap - EXIT
    set +e
    ENDING=1
    if (( rc != 0 && rc != 20 && rc != EXIT_INCOMPLETE )); then
        [[ "${SPT_ENDED}" != "was stopped" ]] || ERROR_CODE=STOPPED
        (not_scanned "the wrapper ${SPT_ENDED} with exit code ${rc}")
        rc=20
    else
        spt_answer text "${rc}"
    fi
    [[ -z "${WORK}" ]] || rm -rf -- "${WORK}"
    exit "${rc}"
}
trap on_exit EXIT

if ! mkdir -p "${RESULTS_DIR}" "${ARTIFACTS_DIR}/logs" || ! can_write "${ARTIFACTS_DIR}" "${ARTIFACTS_DIR}/logs" "${RESULTS_DIR}"; then
    trap - EXIT
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    spt_answer text 20
    exit 20
fi
# Never leave the texts of an earlier run in place.
remove_texts
rm -f -- "${RESULTS_DIR}/not-scanned.jsonl" "${LOG_FILE}" "${ARTIFACTS_DIR}/job-report.json"
# A mistyped option must not look like a run without gaps.
if (( $# )); then
    ERROR_CODE=INVALID_ARGUMENTS
    not_scanned "unknown word after the command: $(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40) (it takes settings with -e, such as -e NAME=value)"
fi
WORK=$(mktemp -d 2> /dev/null) || not_scanned "cannot create a temporary folder in ${TMPDIR:-/tmp} (with --read-only, mount a tmpfs at /tmp)"
NOT_SCANNED_ROWS="${WORK}/rows.jsonl"
: > "${NOT_SCANNED_ROWS}"

say info "Collecting the text in the source code of ${TARGET_REPO}"
[[ -d "${TARGET_REPO}" ]] || not_scanned "there is no folder ${TARGET_REPO}"
FOLDER=$(realpath -- "${TARGET_REPO}")
if [[ ! -r "${FOLDER}" || ! -x "${FOLDER}" ]]; then
    not_scanned "target folder is not readable: ${FOLDER} (run with --user as its owner)"
elif [[ -z "$(find "${FOLDER}" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    not_scanned "target folder is empty: ${FOLDER} (is anything mounted there?)"
elif nothing_readable "${FOLDER}"; then
    not_scanned "nothing in ${FOLDER} can be read (run with --user as its owner)"
fi

text_step() { cat "${WORK}/progress" 2> /dev/null || printf 'looking for the files'; }
log_watch_start text_step
# -I: do not import from the project, which can be the current folder.
NUMBERS=$("${TEXT_PYTHON}" -I /usr/local/lib/spt/collect_text.py "${FOLDER}" "${ARTIFACTS_DIR}" "${NOT_SCANNED_ROWS}" "${WORK}" 2> "${WORK}/said") \
    || { cat "${WORK}/said" >> "${LOG_FILE}"; not_scanned "$(tail -n 1 "${WORK}/said" | sed 's/^spt_settings.SettingsError: //' | cut -c 1-300)"; }
log_watch_stop
read -r TEXTS MARKED READ <<< "${NUMBERS}"
collect_gaps "${RESULTS_DIR}" || not_scanned "cannot write what was not read to ${RESULTS_DIR}"

MESSAGE="${TEXTS} texts in ${READ} files" CODE=0 STATUS=success
(( ! MARKED )) || MESSAGE+=", ${MARKED} with a word of the list"
(( ! INCOMPLETE )) || CODE=${EXIT_INCOMPLETE} STATUS=failure
report "${STATUS}" "${CODE}" "${MESSAGE}" --extra "text_count=${TEXTS}" --extra "marked_count=${MARKED}" --extra "file_count=${READ}" "${GAP_ARGS[@]}"
say info "${MESSAGE}: ${ARTIFACTS_DIR}/text.txt and text.json"
exit "${CODE}"
