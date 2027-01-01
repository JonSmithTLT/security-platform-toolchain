#!/usr/bin/env bash
# images/scanners/image-scanner/run-image-scanner.sh
# Runs Grype against a filesystem path, SBOM, or image reference.
# Exit codes: 0 scanned with no matches, 10 scanned with matches, 20 did not
# scan, 30 scanned with no matches, but not everything could be read. Every
# match counts, whatever its severity and whether it has a fix.
#
# Before the scan it reads the database's build date. It warns when the
# database is older than IMAGE_SCAN_DB_WARN_DAYS (default 35) and does not scan
# when it is older than IMAGE_SCAN_DB_MAX_AGE_DAYS (default 90).

set -euo pipefail
source /usr/local/lib/spt/logging.sh
[[ " $* " != *" --help "* && " $* " != *" -h "* ]] || exec python3 -I /usr/local/lib/spt/scan_help.py run-image-scanner
# shellcheck source=images/scanners/not-scanned.sh
source /usr/local/lib/spt/not-scanned.sh
spt_screen "$@"
spt_stoppable "$@"

: "${IMAGE_SCAN_TARGET:=/workspace}"
: "${ARTIFACTS_DIR:=/artifacts}"
: "${GRYPE_DB_AUTO_UPDATE:=false}"
: "${GRYPE_CHECK_FOR_APP_UPDATE:=false}"
: "${IMAGE_SCAN_DB_WARN_DAYS:=35}"
: "${IMAGE_SCAN_DB_MAX_AGE_DAYS:=90}"

export GRYPE_DB_AUTO_UPDATE
export GRYPE_CHECK_FOR_APP_UPDATE

readonly EXIT_CLEAN=0 EXIT_FINDINGS=10 EXIT_NOT_SCANNED=20
# Grype exits 2 when a GRYPE_FAIL_ON_SEVERITY threshold is met, and 1 on errors.
# The threshold does not change this wrapper's exit code: any match gives 10.
readonly GRYPE_ABOVE_THRESHOLD=2
readonly GUIDE="docs/tasks/vulnerability-check.md"

RESULTS_DIR="${ARTIFACTS_DIR}/results/image-scanner"
RAW_DIR="${RESULTS_DIR}/raw"
LOG_FILE="${ARTIFACTS_DIR}/logs/image-scanner.log"
START_TIME=$(date +%s)
RAW_OUT="${RAW_DIR}/grype.json"
DB_STATUS_OUT="${RAW_DIR}/grype-db-status.json"
RESULT="${RESULTS_DIR}/tool-result.json"
NOT_SCANNED_ROWS="${RESULTS_DIR}/.rows.jsonl"
SYFT_WORK="${RESULTS_DIR}/.syft"
FINDING_COUNT=""
REASON=""
ERROR_CODE=NOT_SCANNED
ENDING=""
WARNING=""
# The database as the tool result shows it, and the same facts as job report fields.
DATABASE='null'
DB_FIELDS=()

# Write the reports for a run that did not scan, then exit 20.
not_scanned() {
    REASON=$1
    log_error "Did not scan: ${REASON}"
    set +e
    # An empty or unreadable report is not a result: never count it as zero matches.
    rm -f -- "${RAW_OUT}"
    jq -n --arg target "${IMAGE_SCAN_TARGET}" --arg reason "${REASON}" --argjson database "${DATABASE}" \
        '{schema_version: "1.0.0", tool: "image-scanner", target: $target,
          status: "error", reason: $reason, findings: []}
         + (if $database == null then {} else {database: $database} end)' > "${RESULT}"
    collect_gaps "${RESULTS_DIR}"
    rm -rf -- "${NOT_SCANNED_ROWS}" "${SYFT_WORK}"
    SPT_REPORT=""
    if emit-job-report \
        --tool image-scanner \
        --status error \
        --results-file "${RESULT}" \
        --extra "duration_seconds=$(( $(date +%s) - START_TIME ))" \
        --extra "exit_code=${EXIT_NOT_SCANNED}" \
        --error "${ERROR_CODE}" "${REASON}" \
        "${DB_FIELDS[@]}" "${GAP_ARGS[@]}"; then
        SPT_REPORT=written
    else
        log_error "Could not write the job report"
    fi
    [[ -z "${ENDING}" ]] || spt_answer image-scanner "${EXIT_NOT_SCANNED}"
    exit "${EXIT_NOT_SCANNED}"
}

# An unexpected stop means the scan cannot be trusted: exit 20, never 0 or 10.
on_exit() {
    local rc=$?
    # First: a signal here must not start this again. A reader of standard error that went away must not end it.
    trap "" HUP INT TERM PIPE
    trap - EXIT
    set +e
    ENDING=1
    if (( rc != EXIT_CLEAN && rc != EXIT_FINDINGS && rc != EXIT_NOT_SCANNED && rc != EXIT_INCOMPLETE )); then
        [[ "${SPT_ENDED}" != "was stopped" ]] || ERROR_CODE=STOPPED
        not_scanned "the wrapper ${SPT_ENDED} with exit code ${rc} (see logs/image-scanner.log)"
    fi
    spt_answer image-scanner "${rc}"
    exit "${rc}"
}
trap on_exit EXIT

if ! mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs" \
    || ! can_write "${ARTIFACTS_DIR}" "${ARTIFACTS_DIR}/logs" "${RESULTS_DIR}" "${RAW_DIR}"; then
    trap - EXIT
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    spt_answer image-scanner "${EXIT_NOT_SCANNED}"
    exit "${EXIT_NOT_SCANNED}"
fi
# Never leave results from an earlier run in place.
rm -f -- "${RAW_OUT}" "${DB_STATUS_OUT}" "${RESULT}" "${LOG_FILE}" "${ARTIFACTS_DIR}/job-report.json" \
    "${RESULTS_DIR}/not-scanned.jsonl" "${NOT_SCANNED_ROWS}"
rm -rf -- "${SYFT_WORK}"
: > "${NOT_SCANNED_ROWS}"
: > "${LOG_FILE}"
# A mistyped option must not look like a clean scan.
if (( $# )); then
    ERROR_CODE=INVALID_ARGUMENTS
    not_scanned "$(python3 -I /usr/local/lib/spt/scan_help.py run-image-scanner --unknown "$(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40)")"
fi

day_limit() {
    local name=$1 value=$2
    if [[ ! "${value}" =~ ^[0-9]{1,5}$ ]]; then
        not_scanned "${name} must be a whole number of days from 0 to 99999, not '${value}'"
    fi
}
day_limit IMAGE_SCAN_DB_WARN_DAYS "${IMAGE_SCAN_DB_WARN_DAYS}"
day_limit IMAGE_SCAN_DB_MAX_AGE_DAYS "${IMAGE_SCAN_DB_MAX_AGE_DAYS}"
WARN_DAYS=$(( 10#${IMAGE_SCAN_DB_WARN_DAYS} ))
MAX_DAYS=$(( 10#${IMAGE_SCAN_DB_MAX_AGE_DAYS} ))

log_info "Running Grype"
log_about "Grype, offline"
log_plan "Check the vulnerability data" "Read and compare the packages"
log_info "  Target : ${IMAGE_SCAN_TARGET}"
log_info "  Offline: GRYPE_DB_AUTO_UPDATE=${GRYPE_DB_AUTO_UPDATE}, GRYPE_CHECK_FOR_APP_UPDATE=${GRYPE_CHECK_FOR_APP_UPDATE}"

# An empty folder would look like a clean result. What this user cannot read is named: Grype goes on without it.
FOLDER="${IMAGE_SCAN_TARGET#dir:}"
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

# ── The database: identity and age ──────────────────────────────────────────
log_step "Check the vulnerability data"
# Grype prints the status, with the build date, even when it rejects the
# database. Turn its own age check off here, so that SPT's limits decide.
set +e
GRYPE_DB_VALIDATE_AGE=false grype db status -o json > "${DB_STATUS_OUT}" 2>> "${LOG_FILE}"
DB_STATUS_RC=$?
set -e
# jq -e accepts an empty file, so check for one first.
if [[ ! -s "${DB_STATUS_OUT}" ]] || ! jq -e 'type == "object"' "${DB_STATUS_OUT}" > /dev/null 2>&1; then
    rm -f -- "${DB_STATUS_OUT}"
    not_scanned "grype could not report its database status (exit code ${DB_STATUS_RC}, see logs/image-scanner.log)"
fi
DB_ERROR=$(jq -r '.error // "" | tostring' "${DB_STATUS_OUT}" | tr -d '[:cntrl:]')
DB_ERROR=$(jq -rn --arg text "${DB_ERROR}" '$text[0:300]')
DB_BUILT=$(jq -r '.built // "" | tostring' "${DB_STATUS_OUT}")
# A missing database reports no date, or the zero date 0001-01-01.
if [[ ! "${DB_BUILT}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$ ]] \
    || [[ "${DB_BUILT}" == 0001-* ]] || ! BUILT_EPOCH=$(date -u -d "${DB_BUILT}" +%s 2> /dev/null); then
    not_scanned "the vulnerability database is missing or its build date cannot be read${DB_ERROR:+: ${DB_ERROR}}. Import a database as ${GUIDE} describes"
fi

NOW=$(date -u +%s)
AGE_SECONDS=$(( NOW - BUILT_EPOCH ))
# The import record next to the database holds the checksum Grype recorded at
# import. It is reported as recorded, not checked again here.
DB_PATH=$(jq -r '.path // "" | tostring' "${DB_STATUS_OUT}")
IMPORT_RECORD="$(dirname -- "${DB_PATH:-.}")/import.json"
DB_CHECKSUM=$(jq -r '.digest // "" | tostring' "${IMPORT_RECORD}" 2> /dev/null || true)
DB_SOURCE=$(jq -r '.from // "" | tostring' "${DB_STATUS_OUT}")
DB_SCHEMA=$(jq -r '.schemaVersion // "" | tostring' "${DB_STATUS_OUT}")
# The archive checksum is known from import-grype-db's copy of the bundle
# manifest, when its build date is the database's, or from Grype's download address.
DB_ARCHIVE_SHA256=""
DB_MANIFEST="${GRYPE_DB_CACHE_DIR:-}/grype-db-manifest.json"
if [[ -n "${GRYPE_DB_CACHE_DIR:-}" && -f "${DB_MANIFEST}" ]]; then
    MANIFEST_BUILT=$(jq -r '.built // "" | tostring' "${DB_MANIFEST}" 2> /dev/null || true)
    if [[ -n "${MANIFEST_BUILT}" ]] \
        && [[ "$(date -u -d "${MANIFEST_BUILT}" +%s 2> /dev/null || true)" == "${BUILT_EPOCH}" ]]; then
        DB_ARCHIVE_SHA256=$(jq -r '.archive_sha256 // "" | tostring' "${DB_MANIFEST}" 2> /dev/null || true)
    fi
fi
if [[ -z "${DB_ARCHIVE_SHA256}" && "${DB_SOURCE}" =~ checksum=sha256(:|%3[Aa])([0-9a-f]{64}) ]]; then
    DB_ARCHIVE_SHA256=${BASH_REMATCH[2]}
fi
[[ "${DB_ARCHIVE_SHA256}" =~ ^[0-9a-f]{64}$ ]] || DB_ARCHIVE_SHA256=""

# A date more than a day ahead means a wrong clock here or a wrong database.
if (( AGE_SECONDS < -86400 )); then
    FRESHNESS=future
    AGE_DAYS=0
else
    (( AGE_SECONDS >= 0 )) || AGE_SECONDS=0
    AGE_DAYS=$(( AGE_SECONDS / 86400 ))
    if (( AGE_SECONDS > MAX_DAYS * 86400 )); then
        FRESHNESS=too_old
    elif (( AGE_SECONDS > WARN_DAYS * 86400 )); then
        FRESHNESS=warn
    else
        FRESHNESS=ok
    fi
fi

DATABASE=$(jq -n \
    --arg built "${DB_BUILT}" --argjson age "${AGE_DAYS}" --arg schema "${DB_SCHEMA}" \
    --arg checksum "${DB_CHECKSUM}" --arg archive "${DB_ARCHIVE_SHA256}" --arg source "${DB_SOURCE}" \
    --arg freshness "${FRESHNESS}" --argjson warn "${WARN_DAYS}" --argjson max "${MAX_DAYS}" \
    '{built: $built, age_days: $age, schema_version: $schema, checksum: $checksum,
      archive_sha256: $archive, source: $source, freshness: $freshness,
      warn_after_days: $warn, max_age_days: $max}
     | with_entries(select(.value != ""))')
DB_FIELDS=(
    --extra-string "grype_db_built=${DB_BUILT}"
    --extra "grype_db_age_days=${AGE_DAYS}"
    --extra-string "grype_db_freshness=${FRESHNESS}"
)
[[ -z "${DB_SCHEMA}" ]] || DB_FIELDS+=(--extra-string "grype_db_schema=${DB_SCHEMA}")
[[ -z "${DB_CHECKSUM}" ]] || DB_FIELDS+=(--extra-string "grype_db_checksum=${DB_CHECKSUM}")
[[ -z "${DB_ARCHIVE_SHA256}" ]] || DB_FIELDS+=(--extra-string "grype_db_archive_sha256=${DB_ARCHIVE_SHA256}")

log_info "  Database: built ${DB_BUILT}, ${AGE_DAYS} days ago, schema ${DB_SCHEMA:-unknown}"
log_step_note "from ${DB_BUILT:0:10}, ${AGE_DAYS} days old"
if [[ "$(jq -r '.valid' "${DB_STATUS_OUT}")" != true ]]; then
    not_scanned "the vulnerability database is not valid${DB_ERROR:+: ${DB_ERROR}}"
fi
if [[ "${FRESHNESS}" == future ]]; then
    not_scanned "the vulnerability database build date ${DB_BUILT} is in the future. Check the clock of this machine"
fi
if [[ "${FRESHNESS}" == too_old ]]; then
    not_scanned "the vulnerability database was built ${DB_BUILT}, more than ${MAX_DAYS} days ago, which is over the limit. Request a new database and import it as ${GUIDE} describes, or set IMAGE_SCAN_DB_MAX_AGE_DAYS to accept this one"
fi
if [[ "${FRESHNESS}" == warn ]]; then
    WARNING="the vulnerability database was built ${DB_BUILT}, more than ${WARN_DAYS} days ago. Request a new database now. The scanner stops using it after ${MAX_DAYS} days"
    DB_FIELDS+=(--gap DATA_OLD "${WARNING}" "")
    log_warn "${WARNING}"
fi

# Grype must accept every database that SPT accepts. It has no unit for days.
export GRYPE_DB_VALIDATE_AGE=true
export GRYPE_DB_MAX_ALLOWED_BUILT_AGE="$(( MAX_DAYS * 24 + 24 ))h"

# ── The scan ─────────────────────────────────────────────────────────────────
# Grype names its steps in the log. The screen gets them now and then, in plain words.
grype_step() {
    local packages
    packages=$(sed -nE 's/.* gathered packages packages=([0-9]+).*/\1/p' "${LOG_FILE}" | tail -n 1)
    if [[ -n "${packages}" ]]; then
        printf 'step 4 of 4: comparing %s packages with the database' "${packages}"
    elif grep -q ' task completed ' "${LOG_FILE}"; then
        printf 'step 3 of 4: listing the packages, %s searches done' "$(grep -c ' task completed ' "${LOG_FILE}")"
    elif grep -q ' loaded DB ' "${LOG_FILE}"; then
        printf 'step 2 of 4: reading the target'
    else
        printf 'step 1 of 4: opening the database'
    fi
}

log_step "Read and compare the packages"
SCANNED_TARGET=$(unread image "${IMAGE_SCAN_TARGET}")
set +e
log_watch_start grype_step
grype "${SCANNED_TARGET}" \
    -v \
    -o json \
    "${EXCLUDE_ARGS[@]}" \
    --file "${RAW_OUT}" \
    2>&1 | tee -a "${LOG_FILE}" | sed -u '/^\[[0-9]*\] *INFO /d' >&2
GRYPE_RC=${PIPESTATUS[0]}
log_watch_stop
set -e
PACKAGES=$(sed -nE 's/.* gathered packages packages=([0-9]+).*/\1/p' "${LOG_FILE}" | tail -n 1)
log_step_note "${PACKAGES:+${PACKAGES} packages}"

# Grype creates its report file before it fails, so check the file as well.
if (( GRYPE_RC != 0 && GRYPE_RC != GRYPE_ABOVE_THRESHOLD )); then
    REASON="grype failed with exit code ${GRYPE_RC}"
elif [[ ! -s "${RAW_OUT}" ]]; then
    REASON="grype wrote no report"
# jq 1.6 ignores NUL bytes at the end of a report.
elif [[ "$(tr -dc '\0' < "${RAW_OUT}" | wc -c)" -ne 0 ]] || ! FINDING_COUNT=$(jq -e 'if (.matches | type) == "array" then .matches | length else error("no matches list") end' \
        "${RAW_OUT}" 2>/dev/null) || [[ ! "${FINDING_COUNT}" =~ ^[0-9]+$ ]]; then
    FINDING_COUNT=""
    REASON="grype wrote an unreadable report"
elif (( GRYPE_RC == GRYPE_ABOVE_THRESHOLD && FINDING_COUNT == 0 )); then
    REASON="grype exit code ${GRYPE_RC} disagrees with its report of 0 matches"
    FINDING_COUNT=""
fi

if [[ -n "${REASON}" ]]; then
    # Add Grype's own first error, with its indented cause lines, kept short.
    # Without an ERROR line, use the last line of output. The full output is in the log.
    DETAIL=$(awk '
        found && /^[[:space:]]/ { text = text " " $0; next }
        found { exit }
        /^\[[0-9]+\][[:space:]]+ERROR[[:space:]]/ {
            sub(/^\[[0-9]+\][[:space:]]+ERROR[[:space:]]+/, ""); text = $0; found = 1; next
        }
        /^\[[0-9]+\][[:space:]]+INFO[[:space:]]/ { next }
        NF { last = $0 }
        END { print (found ? text : last) }' "${LOG_FILE}" 2>/dev/null \
        | tr -d '[:cntrl:]' | tr -s ' ' || true)
    DETAIL=$(jq -rn --arg text "${DETAIL}" '$text[0:300]' 2>/dev/null || true)
    [[ -z "${WARNING}" ]] || printf 'WARN %s\n' "${WARNING}" >> "${LOG_FILE}"
    not_scanned "${REASON}${DETAIL:+: ${DETAIL}} (see logs/image-scanner.log)"
fi

# ── The result: counts by Grype's own severity, and how many have a fix ─────
if ! SEVERITIES=$(jq -e '
    def level: (.vulnerability.severity // "" | tostring | ascii_downcase)
        | if IN("critical", "high", "medium", "low", "negligible") then . else "unknown" end;
    def counts: reduce .[] as $m ({critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0};
        .[$m | level] += 1);
    [.matches[]] as $all
    | {by_severity: ($all | counts),
       fixable: ([$all[] | select((.vulnerability.fix.state // "") == "fixed")] | counts)}' "${RAW_OUT}" 2> /dev/null) \
    || ! FIXABLE_COUNT=$(jq -e '.fixable | add' <<< "${SEVERITIES}" 2> /dev/null); then
    [[ -z "${WARNING}" ]] || printf 'WARN %s\n' "${WARNING}" >> "${LOG_FILE}"
    not_scanned "grype wrote an unreadable report: its matches have no readable severity (see logs/image-scanner.log)"
fi

# Grype finds the packages with Syft, but does not say which files Syft could not read or understand, such as a damaged .jar.
# So ask Syft. A .syft.yaml in the target must not hide a file here. An SBOM has no files.
unread_packages() (
    [[ ! "${IMAGE_SCAN_TARGET}" =~ ^(sbom|purl|cpe|pkg): ]] || exit 0
    # Syft must read what Grype read, so it gets the settings of Grype that say what that is, and no others.
    for name in "${!SYFT_@}"; do [[ "${name}" == SYFT_WORK ]] || unset -v "${name}"; done
    for name in "${!GRYPE_REGISTRY_@}" "${!GRYPE_PLATFORM@}" "${!GRYPE_FROM@}" "${!GRYPE_EXCLUDE@}"; do
        export "SYFT_${name#GRYPE_}=${!name}"
    done
    [[ -z "${GRYPE_SEARCH_SCOPE:-}" ]] || export SYFT_SCOPE="${GRYPE_SEARCH_SCOPE}"
    [[ -z "${GRYPE_SEARCH_INDEXED_ARCHIVES:-}" ]] || export SYFT_PACKAGE_SEARCH_INDEXED_ARCHIVES="${GRYPE_SEARCH_INDEXED_ARCHIVES}"
    [[ -z "${GRYPE_SEARCH_UNINDEXED_ARCHIVES:-}" ]] || export SYFT_PACKAGE_SEARCH_UNINDEXED_ARCHIVES="${GRYPE_SEARCH_UNINDEXED_ARCHIVES}"
    [[ -z "${GRYPE_DEFAULT_IMAGE_PULL_SOURCE:-}" ]] || export SYFT_SOURCE_IMAGE_DEFAULT_PULL_SOURCE="${GRYPE_DEFAULT_IMAGE_PULL_SOURCE}"
    # All files, to see which archives it did not open.
    export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_FILE_METADATA_SELECTION=all SYFT_FILE_METADATA_DIGESTS=""
    mkdir "${SYFT_WORK}" && printf '{}\n' > "${SYFT_WORK}/config.yaml" || exit 1
    syft "${SCANNED_TARGET}" --config "${SYFT_WORK}/config.yaml" --output "syft-json=${SYFT_WORK}/files.json" "${EXCLUDE_ARGS[@]}" \
        > "${SYFT_WORK}/log" 2>&1 || exit 1
    unread syft "${SYFT_WORK}/log" "${SYFT_WORK}/files.json" "${FOLDER}" "${NOT_SCANNED_ROWS}" || exit 1
    unread unopened "${SYFT_WORK}/files.json" "${SYFT_WORK}/files.json" "${FOLDER}" "${NOT_SCANNED_ROWS}"
)
syft_step() { printf 'looking for package files that could not be read'; }
SYFT_FAILED=""
log_watch_start syft_step
if ! unread_packages; then
    SYFT_FAILED=1
    printf '{"code": "FILE_NOT_READ", "path": "", "why": "Syft could not say which package files it did not understand"}\n' >> "${NOT_SCANNED_ROWS}"
fi
log_watch_stop
log_step_note "${PACKAGES:+${PACKAGES} packages}"

log_step_end
log_tool_said "${LOG_FILE}"
mapfile -t TOLD < <(gaps_of grype "${LOG_FILE}")
# After that, because these are no words of Grype.
[[ -z "${SYFT_FAILED}" ]] || { echo 'Syft, asked which files it did not understand:'; tail -n 20 "${SYFT_WORK}/log" 2> /dev/null || true; } >> "${LOG_FILE}"
jq -n --arg target "${IMAGE_SCAN_TARGET}" --argjson count "${FINDING_COUNT}" \
    --argjson severities "${SEVERITIES}" --argjson database "${DATABASE}" \
    '$severities.by_severity as $s
     | {schema_version: "1.0.0", tool: "image-scanner", target: $target,
        summary: {total: $count, critical: $s.critical, high: $s.high, medium: $s.medium,
                  low: $s.low, info: ($s.negligible + $s.unknown)},
        severity_counts: $s,
        fixable: ($severities.fixable + {total: ($severities.fixable | add)}),
        database: $database,
        findings: []}' > "${RESULT}"

log_info "Matches: ${FINDING_COUNT}, of which ${FIXABLE_COUNT} have a fix"
if [[ -n "${WARNING}" ]]; then
    printf 'WARN %s\n' "${WARNING}" >> "${LOG_FILE}"
    log_warn "${WARNING}"
fi

collect_gaps "${RESULTS_DIR}" || not_scanned "cannot name what was not scanned"
rm -rf -- "${NOT_SCANNED_ROWS}" "${SYFT_WORK}"
# Every match counts, whatever its severity and whether it has a fix.
if (( FINDING_COUNT > 0 )); then
    STATUS=failure
    CODE=${EXIT_FINDINGS}
elif (( INCOMPLETE )); then
    STATUS=failure
    CODE=${EXIT_INCOMPLETE}
else
    STATUS=success
    CODE=${EXIT_CLEAN}
fi
if ! emit-job-report \
    --tool image-scanner \
    --status "${STATUS}" \
    --results-file "${RESULT}" \
    --extra "duration_seconds=$(( $(date +%s) - START_TIME ))" \
    --extra "exit_code=${CODE}" \
    --extra "finding_count=${FINDING_COUNT}" \
    --extra "fixable_count=${FIXABLE_COUNT}" \
    "${TOLD[@]}" "${DB_FIELDS[@]}" "${GAP_ARGS[@]}"; then
    log_error "Could not write the job report"
    exit "${EXIT_NOT_SCANNED}"
fi
SPT_REPORT=written
log_info "Image scanning finished: status ${STATUS}, exit code ${CODE}"
exit "${CODE}"
