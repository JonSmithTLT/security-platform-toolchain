#!/usr/bin/env bash
# images/scanners/osv-scanner/run-osv-scanner.sh
# Scans a folder's lockfiles with OSV Scanner, offline only, against the OSV
# database mounted at OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY.
# Exit codes: 0 clean, 10 vulnerabilities found, 20 did not scan or error, 30
# nothing found, but not everything could be read.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh
[[ " $* " != *" --help "* && " $* " != *" -h "* ]] || exec python3 -I /usr/local/lib/spt/scan_help.py run-osv-scanner
# shellcheck source=images/scanners/not-scanned.sh
source /usr/local/lib/spt/not-scanned.sh
spt_screen "$@"
spt_stoppable "$@"

: "${TARGET_REPO:=/workspace}"
: "${OSV_OFFLINE:=1}"
: "${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY:=/osv-db}"
: "${ARTIFACTS_DIR:=/artifacts}"
# Optional, comma-separated: extra lockfiles as [parser:]path, read from the
# target folder (for example requirements.txt:requirements/app.lock), and
# folders to skip, passed to osv-scanner's --x-exclude.
: "${OSV_LOCKFILES:=}"
: "${OSV_EXCLUDE:=}"

readonly EXIT_CLEAN=0 EXIT_FINDINGS=10 EXIT_NOT_SCANNED=20
# osv-scanner's own codes: 0 clean, 1 vulnerabilities, 128 no package sources.
readonly OSV_CLEAN=0 OSV_FOUND=1 OSV_ERROR=127 OSV_NO_SOURCES=128

# The wrapper works from /, so make relative paths absolute first.
[[ "${TARGET_REPO}" == /* ]] || TARGET_REPO="${PWD}/${TARGET_REPO}"
[[ "${ARTIFACTS_DIR}" == /* ]] || ARTIFACTS_DIR="${PWD}/${ARTIFACTS_DIR}"
[[ "${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY}" == /* ]] \
    || OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${PWD}/${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY}"
DB_DIR="${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY}"
RESULTS_DIR="${ARTIFACTS_DIR}/results/osv-scanner"
RAW_DIR="${RESULTS_DIR}/raw"
RAW_OUT="${RAW_DIR}/osv-scanner.json"
TOOL_RESULT="${RESULTS_DIR}/tool-result.json"
LOG_FILE="${ARTIFACTS_DIR}/logs/osv-scanner.log"
START_TIME=$(date +%s)
WORK=""
LOG_READY=0

REASONS=()
ERROR_CODE=NOT_SCANNED
CACHE_DIR=""
DB_LAYOUT=""
DB_ECOSYSTEMS=""
DB_ECOSYSTEM_COUNT=""
DB_FETCHED_AT=""
TARGET=""
LOCK_ARGS=()
LOCKS=()
LOCK_COUNT=""
EXCLUDE_ARGS=()
EXCLUDES=""
OSV_RC=""
OSV_VERSION=""
PACKAGES=""
NOT_COMPARED=0
GO_MODS=()
AFFECTED=""
VULNS=""

say() {
    local level="$1"
    shift
    "log_${level}" "$*"
    if (( LOG_READY )); then
        printf '%s [%s] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "${level^^}" "$*" >> "${LOG_FILE}" || true
    fi
}

not_scanned() {
    REASONS+=("$*")
    say error "$*"
}

join_reasons() {
    local joined="" reason
    for reason in "${REASONS[@]}"; do
        joined+="${joined:+; }${reason}"
    done
    printf '%s' "${joined}"
}

# Keep values from the environment, the database or the scanner short and printable.
clean_text() {
    local text="${1//[^A-Za-z0-9_.,:;()+@*\/ -]/?}"
    printf '%s' "${text:0:${2:-80}}"
}

write_job_report() {
    local status="$1" code="$2"
    local args=(
        --tool osv-scanner
        --status "${status}"
        --extra "duration_seconds=$(( $(date +%s) - START_TIME ))"
        --extra "exit_code=${code}"
        --extra "offline=true"
        --extra-string "offline_db_cache=${DB_DIR}"
    )
    [[ -n "${OSV_RC}" ]] && args+=(--extra "osv_scanner_exit_code=${OSV_RC}")
    [[ -n "${OSV_VERSION}" ]] && args+=(--extra-string "osv_scanner_version=${OSV_VERSION}")
    [[ -n "${DB_LAYOUT}" ]] && args+=(--extra-string "db_layout=${DB_LAYOUT}")
    [[ -n "${DB_ECOSYSTEM_COUNT}" ]] && args+=(--extra "db_ecosystem_count=${DB_ECOSYSTEM_COUNT}")
    [[ -n "${DB_ECOSYSTEMS}" ]] && args+=(--extra-string "db_ecosystems=${DB_ECOSYSTEMS}")
    [[ -n "${DB_FETCHED_AT}" ]] && args+=(--extra-string "db_fetched_at=${DB_FETCHED_AT}")
    [[ -n "${LOCK_COUNT}" ]] && args+=(--extra "extra_lockfile_count=${LOCK_COUNT}")
    [[ -n "${EXCLUDES}" ]] && args+=(--extra-string "excluded=${EXCLUDES}")
    [[ -n "${PACKAGES}" ]] && args+=(--extra "package_count=${PACKAGES}" --extra "not_compared_count=${NOT_COMPARED}")
    [[ -n "${AFFECTED}" ]] && args+=(--extra "affected_package_count=${AFFECTED}")
    [[ -n "${VULNS}" ]] && args+=(--extra "vulnerability_count=${VULNS}")
    [[ -f "${TOOL_RESULT}" ]] && args+=(--results-file "${TOOL_RESULT}")
    (( NOT_COMPARED )) && args+=(--gap PACKAGES_NOT_COMPARED
        "Packages that were found but not compared: without a version or a package manager that the database knows, local, or the Go version in a go.mod" "${NOT_COMPARED}")
    [[ -n "${EXCLUDES}" ]] && args+=(--gap FOLDERS_LEFT_OUT "Not scanned, because OSV_EXCLUDE left it out: ${EXCLUDES}" "")
    args+=("${GAP_ARGS[@]}")
    if (( ${#REASONS[@]} )); then args+=(--error "${ERROR_CODE}" "$(join_reasons)"); fi
    emit-job-report "${args[@]}" || return
    SPT_REPORT=written
}

finish() {
    local status code
    collect_gaps "${RESULTS_DIR}" || not_scanned "cannot name what was not scanned"
    if (( ${#REASONS[@]} )); then
        status=error
        code=${EXIT_NOT_SCANNED}
        # A result from an incomplete scan must not look like a clean one.
        rm -f -- "${TOOL_RESULT}"
    elif (( VULNS > 0 )); then
        status=failure
        code=${EXIT_FINDINGS}
    elif (( INCOMPLETE )); then
        status=failure
        code=${EXIT_INCOMPLETE}
    else
        status=success
        code=${EXIT_CLEAN}
    fi
    if ! write_job_report "${status}" "${code}"; then
        say error "Could not write the job report"
        exit "${EXIT_NOT_SCANNED}"
    fi
    say info "OSV scanning finished: status ${status}, exit code ${code}"
    exit "${code}"
}

# An unexpected stop means the scan cannot be trusted: exit 20, never 0 or 10.
on_exit() {
    local rc=$?
    # First: a signal here must not start this again. A reader of standard error that went away must not end it.
    trap "" HUP INT TERM PIPE
    trap - EXIT
    set +e
    [[ -n "${WORK}" ]] && rm -rf -- "${WORK}"
    if (( rc != EXIT_CLEAN && rc != EXIT_FINDINGS && rc != EXIT_NOT_SCANNED && rc != EXIT_INCOMPLETE )); then
        rc=${EXIT_NOT_SCANNED}
        # Also if a finished scan has written its report: something went wrong after that.
        REASONS+=("the wrapper ${SPT_ENDED}")
        [[ "${SPT_ENDED}" != "was stopped" ]] || ERROR_CODE=STOPPED
        log_error "Did not scan: the wrapper ${SPT_ENDED}"
        rm -f -- "${TOOL_RESULT}"
        SPT_REPORT=""
        write_job_report error "${rc}" 2>/dev/null
    fi
    spt_answer osv-scanner "${rc}"
    exit "${rc}"
}
trap on_exit EXIT
# Work from / so that an unreadable working folder cannot upset find or the scanner.
cd /

if ! mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs" \
    || ! can_write "${ARTIFACTS_DIR}" "${ARTIFACTS_DIR}/logs" "${RESULTS_DIR}" "${RAW_DIR}"; then
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    exit "${EXIT_NOT_SCANNED}"
fi
: > "${LOG_FILE}"
LOG_READY=1
log_about "OSV-Scanner, offline"
# Never leave results from an earlier run in place.
rm -f -- "${RAW_OUT}" "${TOOL_RESULT}" "${RESULTS_DIR}/not-scanned.jsonl" "${ARTIFACTS_DIR}/job-report.json"
if ! WORK=$(mktemp -d 2>/dev/null); then
    WORK=""
    not_scanned "cannot create a temporary folder in ${TMPDIR:-/tmp} (with --read-only, mount a tmpfs at /tmp)"
    finish
fi
NOT_SCANNED_ROWS="${WORK}/rows.jsonl"
: > "${NOT_SCANNED_ROWS}"
# A mistyped option must not look like a clean scan.
if (( $# )); then
    ERROR_CODE=INVALID_ARGUMENTS
    not_scanned "$(python3 -I /usr/local/lib/spt/scan_help.py run-osv-scanner --unknown "$(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40)")"
    finish
fi

# ── Mode ───────────────────────────────────────────────────────────────────
case "${OSV_OFFLINE,,}" in
    1|true|yes) ;;
    *) not_scanned "OSV_OFFLINE=$(clean_text "${OSV_OFFLINE}" 40) is not supported: this image scans offline only" ;;
esac

# ── Target ─────────────────────────────────────────────────────────────────
if [[ ! -e "${TARGET_REPO}" ]]; then
    not_scanned "target folder not found: ${TARGET_REPO}"
elif [[ ! -d "${TARGET_REPO}" ]]; then
    not_scanned "target is not a folder: ${TARGET_REPO}"
elif [[ ! -r "${TARGET_REPO}" || ! -x "${TARGET_REPO}" ]]; then
    not_scanned "target folder is not readable: ${TARGET_REPO}"
elif [[ -z "$(find "${TARGET_REPO}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
    if command -v mountpoint >/dev/null && ! mountpoint -q "${TARGET_REPO}"; then
        not_scanned "nothing is mounted at ${TARGET_REPO}"
    else
        not_scanned "target folder is empty: ${TARGET_REPO}"
    fi
else
    TARGET=$(cd "${TARGET_REPO}" && pwd -P)
    # OSV Scanner skips a folder it cannot list and says nothing, so name them here.
    # This includes folders that OSV_EXCLUDE would skip.
    leave_out "${TARGET}" osv
    unread paths "${TARGET}" "${NOT_SCANNED_ROWS}" folders || not_scanned "could not list every folder in ${TARGET_REPO}"
    ! nothing_readable "${TARGET}" || not_scanned "nothing in ${TARGET_REPO} can be read (run with --user as its owner)"
fi

# ── Extra lockfiles and exclusions ─────────────────────────────────────────
trim() {
    local text="$1"
    text="${text#"${text%%[![:space:]]*}"}"
    printf '%s' "${text%"${text##*[![:space:]]}"}"
}

if [[ -n "${TARGET}" && -n "${OSV_LOCKFILES//[[:space:],]/}" ]]; then
    IFS=',' read -r -a ENTRIES <<< "${OSV_LOCKFILES}"
    LOCK_COUNT=0
    for ENTRY in "${ENTRIES[@]}"; do
        ENTRY=$(trim "${ENTRY}")
        [[ -n "${ENTRY}" ]] || continue
        PARSER=""
        LOCK="${ENTRY}"
        if [[ "${ENTRY}" == *:* ]]; then
            PARSER="${ENTRY%%:*}"
            LOCK="${ENTRY#*:}"
        fi
        SHOWN=$(clean_text "${ENTRY}" 200)
        [[ "${LOCK}" == /* ]] || LOCK="${TARGET}/${LOCK}"
        if [[ "${ENTRY}" == *:* && -z "${PARSER}" ]]; then
            not_scanned "OSV_LOCKFILES entry has no parser before ':': ${SHOWN}"
        elif ! REAL=$(realpath -e -- "${LOCK}" 2>/dev/null); then
            not_scanned "OSV_LOCKFILES entry not found: ${SHOWN}"
        elif [[ "${REAL}" != "${TARGET}/"* ]]; then
            not_scanned "OSV_LOCKFILES entry is outside ${TARGET_REPO}: ${SHOWN}"
        elif [[ ! -f "${REAL}" ]]; then
            not_scanned "OSV_LOCKFILES entry is not a file: ${SHOWN}"
        elif [[ -n "${SPT_EXCLUDES}" ]] && unread names "${REAL#"${TARGET}/"}"; then
            not_scanned "${SPT_EXCLUDES} leaves out an entry of OSV_LOCKFILES: ${SHOWN}"
        elif [[ ! -r "${REAL}" ]]; then
            not_scanned "OSV_LOCKFILES entry is not readable: ${SHOWN}"
        else
            LOCK_ARGS+=(--lockfile "${PARSER:+${PARSER}:}${REAL}")
            LOCKS+=("${REAL}")
            LOCK_COUNT=$(( LOCK_COUNT + 1 ))
            [[ "${PARSER}" != go.mod ]] || GO_MODS+=("${REAL}")
        fi
    done
fi

if [[ -n "${OSV_EXCLUDE//[[:space:],]/}" ]]; then
    IFS=',' read -r -a PATTERNS <<< "${OSV_EXCLUDE}"
    for PATTERN in "${PATTERNS[@]}"; do
        PATTERN=$(trim "${PATTERN}")
        [[ -n "${PATTERN}" ]] || continue
        EXCLUDE_ARGS+=(--x-exclude "${PATTERN}")
        EXCLUDES+="${EXCLUDES:+,}${PATTERN}"
    done
    EXCLUDES=$(clean_text "${EXCLUDES}" 400)
fi

# ── Database ───────────────────────────────────────────────────────────────
# OSV Scanner 2.8 reads <cache>/osv-scalibr/<ecosystem>/all.zip. The SPT data
# bundle fetcher writes the older osv-scanner/<ecosystem>/all.zip layout, so
# that layout is offered to the scanner through a link in a temporary folder.
list_ecosystems() {
    { find "$1" -mindepth 2 -maxdepth 2 -name all.zip -type f -size +0 -printf '%h\n' 2>/dev/null || true; } \
        | sed 's#.*/##' | sort
}

    log_plan "Check the vulnerability data" "Read and compare the lockfiles"
    log_step "Check the vulnerability data"
if [[ ! -e "${DB_DIR}" ]]; then
    not_scanned "no OSV database at ${DB_DIR}: mount one read-only (see data-bundles/README.md)"
elif [[ ! -d "${DB_DIR}" ]]; then
    not_scanned "the OSV database path is not a folder: ${DB_DIR}"
elif [[ ! -r "${DB_DIR}" || ! -x "${DB_DIR}" ]]; then
    not_scanned "the OSV database folder is not readable: ${DB_DIR}"
else
    for LAYOUT in osv-scalibr osv-scanner; do
        if [[ -d "${DB_DIR}/${LAYOUT}" ]] && ECOSYSTEMS=$(list_ecosystems "${DB_DIR}/${LAYOUT}") \
                && [[ -n "${ECOSYSTEMS}" ]]; then
            DB_LAYOUT=${LAYOUT}
            DB_ECOSYSTEM_COUNT=$(wc -l <<< "${ECOSYSTEMS}")
            DB_ECOSYSTEMS=$(clean_text "$(paste -sd, - <<< "${ECOSYSTEMS}")" 2000)
            break
        fi
    done
    if [[ -z "${DB_LAYOUT}" ]]; then
        not_scanned "the OSV database at ${DB_DIR} is empty: expected osv-scalibr/<ecosystem>/all.zip or osv-scanner/<ecosystem>/all.zip"
    else
        if [[ "${DB_LAYOUT}" == osv-scalibr ]]; then
            CACHE_DIR="${DB_DIR}"
        else
            CACHE_DIR="${WORK}/db"
            mkdir -p "${CACHE_DIR}"
            ln -s "${DB_DIR}/osv-scanner" "${CACHE_DIR}/osv-scalibr"
        fi
        if [[ -f "${DB_DIR}/metadata.json" ]]; then
            DB_FETCHED_AT=$(jq -r '.fetched_at // empty | strings' "${DB_DIR}/metadata.json" 2>/dev/null | head -n 1 || true)
            DB_FETCHED_AT=$(clean_text "${DB_FETCHED_AT}" 40)
        fi
        log_step_note "${DB_ECOSYSTEM_COUNT} ecosystems${DB_FETCHED_AT:+, from ${DB_FETCHED_AT:0:10}}"
        say info "OSV database: ${DB_DIR}, layout ${DB_LAYOUT}, ${DB_ECOSYSTEM_COUNT} ecosystems, fetched ${DB_FETCHED_AT:-at an unknown date}"
    fi
fi

# OSV Scanner counts the Go version that a go.mod names as a package. It leaves it
# out of the comparison, and says nothing about that.
go_versions() {
    local file name named count=0
    while IFS= read -r file; do
        named=0
        for name in "${GO_MODS[@]}"; do
            [[ "${file}" != "${name}" ]] || named=1
        done
        if [[ "${file}" == */go.mod || "${named}" == 1 ]] \
            && grep -qE '^[[:space:]]*(go|toolchain)[[:space:]]' -- "${file}" 2>/dev/null; then
            count=$(( count + 1 ))
        fi
    done < <(sed -nE 's/^Scanned (.*) file and found [0-9]+ packages?$/\1/p' "${WORK}/osv.log")
    printf '%s' "${count}"
}

# ── Scan ───────────────────────────────────────────────────────────────────
if (( ${#REASONS[@]} == 0 )); then
    if ! command -v osv-scanner >/dev/null; then
        not_scanned "osv-scanner is not installed"
        finish
    fi
    OSV_VERSION=$(osv-scanner --version 2>/dev/null | sed -n 's/^osv-scanner version: //p' | head -n 1 || true)
    OSV_VERSION=$(clean_text "${OSV_VERSION}" 40)
    # The image's own empty policy, so osv-scanner.toml files in the target
    # cannot hide vulnerabilities. For the same reason, --no-ignore scans files
    # that a .gitignore in the target ignores.
    : > "${WORK}/osv-scanner.toml"
    say info "Running osv-scanner ${OSV_VERSION} offline on ${TARGET}"
    # Run from the target: OSV Scanner reads OSV_EXCLUDE folder names from its
    # working folder.
    osv_step() {
        [[ -n "${SPT_STEPS:-}" ]] || printf 'reading the lockfiles and comparing their packages with the database, '
        printf '%s files read' \
            "$(grep -ac '^Scanned .* file and found ' "${WORK}/osv.log")"
    }
    osv_scan() {  # REPORT [option]
        # A failed cd gives 126, which is not one of OSV Scanner's codes.
        cd -- "${TARGET}" || exit 126
        OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="${CACHE_DIR}" exec osv-scanner scan source \
            --recursive \
            --offline \
            --no-ignore \
            --config "${WORK}/osv-scanner.toml" \
            --format json \
            --output-file "$1" \
            "${@:2}" \
            "${LOCK_ARGS[@]}" \
            "${EXCLUDE_ARGS[@]}" \
            "${TARGET}"
    }
    log_step "Read and compare the lockfiles"
    set +e
    log_watch_start osv_step
    (osv_scan "${RAW_OUT}") 2>&1 | tee -a "${LOG_FILE}" "${WORK}/osv.log" >&2
    OSV_RC=${PIPESTATUS[0]}
    log_watch_stop
    set -e

    if (( OSV_RC == OSV_NO_SOURCES )); then
        unread osv "${WORK}/osv.log" "${TARGET}" "${NOT_SCANNED_ROWS}" || true  # They can be why.
        not_scanned "osv-scanner found no package sources in ${TARGET_REPO} (it reads lockfiles and some manifests; for C/C++ only conan.lock)"
    else
        # Also a lockfile that it can't read, if it finds nothing in the others. That is a gap, see below.
        if (( OSV_RC != OSV_CLEAN && OSV_RC != OSV_FOUND )) \
            && { (( OSV_RC != OSV_ERROR )) || ! grep -aqE '^Error running [^ ]+ extractor: ' "${WORK}/osv.log"; }; then
            not_scanned "osv-scanner failed with exit code ${OSV_RC}"
        fi
        # It reports the rest if it does not know what an entry of OSV_LOCKFILES is. So each needs a line: read, or not readable.
        for LOCK in "${LOCKS[@]}"; do
            if ! grep -aqF -e "Scanned ${LOCK} file and found " -e " extractor: ${LOCK#/}: " -e $'\t'"${LOCK#/}: " "${WORK}/osv.log"; then
                not_scanned "osv-scanner did not read an entry of OSV_LOCKFILES: $(clean_text "${LOCK#"${TARGET}/"}" 200) (if it does not know the name, put the parser before it, as in requirements.txt:app.lock)"
            fi
        done
        # osv-scanner can exit 0 or 1 although an ecosystem's database did not load.
        MISSING=$(sed -nE 's/^could not load db for (.+) ecosystem:.*/\1/p' "${WORK}/osv.log" | sort -u | paste -sd, -)
        if [[ -n "${MISSING}" ]]; then
            not_scanned "the OSV database has no usable data for: $(clean_text "${MISSING}" 200); those packages were not checked"
        fi
        # It skips a folder that it cannot open, such as one whose name is not UTF-8, and a lockfile that it cannot
        # read, and exits 0 or 1.
        unread osv "${WORK}/osv.log" "${TARGET}" "${NOT_SCANNED_ROWS}" || not_scanned "cannot tell what osv-scanner did not read"
        OTHER=$(grep -aE '^Error running ' "${WORK}/osv.log" \
            | grep -avE '^Error running (vulnmatch/osvlocal enricher: could not load db for |[^ ]+ extractor: )' | head -n 1 || true)
        if [[ -n "${OTHER}" ]]; then
            not_scanned "osv-scanner reported an error: $(clean_text "${OTHER}" 200)"
        fi
        if [[ ! -s "${RAW_OUT}" ]]; then
            not_scanned "osv-scanner wrote no report"
        # jq 1.6 accepts a file that holds only white space, and prints nothing. It also ignores NUL bytes at the end.
        elif [[ "$(tr -dc '\0' < "${RAW_OUT}" | wc -c)" -ne 0 ]] || ! COUNTS=$(jq -er '
                if (.results | type) != "array" then error("no results list") else
                [.results[] | (.packages // [])[]] as $p
                | "\([$p[] | select((.groups // []) | length > 0)] | length) \([$p[] | (.groups // [])[]] | length)"
                end' "${RAW_OUT}" 2>/dev/null) || [[ ! "${COUNTS}" =~ ^[0-9]+\ [0-9]+$ ]]; then
            not_scanned "osv-scanner wrote an unreadable report"
        else
            read -r AFFECTED VULNS <<< "${COUNTS}"
            ALL_VULNS=${VULNS}
            # It names each database that it compares with, so without one it compared nothing.
            COMPARED=1
            grep -aq '^Loaded .* local db from ' "${WORK}/osv.log" || COMPARED=0
            if [[ -n "${SPT_EXCLUDES}" ]]; then
                KEPT=$(unread lockfiles "${TARGET}" "${RAW_OUT}" "${WORK}/osv.log") || not_scanned "cannot leave out the lockfiles that ${SPT_EXCLUDES} names"
                read -r AFFECTED VULNS <<< "${KEPT:-0 0}"
            fi
            # The report lists affected packages only; the log says how many were read,
            # and how many of those were left out of the comparison.
            PACKAGES=$(sed -nE 's/^Scanned .* file and found ([0-9]+) packages?$/\1/p' "${WORK}/osv.log" \
                | awk '{ total += $1; seen = 1 } END { if (seen) print total }')
            READ=${PACKAGES:-0}
            if (( READ > 0 )); then
                GO=$(go_versions)
                NOT_COMPARED=$(( $(sed -nE 's/^Filtered ([0-9]+) .*package\/s from the scan\.$/\1/p' "${WORK}/osv.log" \
                    | awk '{ total += $1 } END { print total + 0 }') + GO ))
                # That number does not say which file they are from, and it can be one that the list leaves out. If it matters,
                # ask for each package.
                if [[ -n "${SPT_EXCLUDES}" ]] && (( NOT_COMPARED >= READ && GO < READ )); then
                    (osv_scan "${WORK}/all.json" --all-packages) > /dev/null 2>&1 || true
                    KEPT=$(unread compared "${TARGET}" "${WORK}/all.json") || { KEPT=0; not_scanned "cannot tell which packages osv-scanner compared"; }
                    NOT_COMPARED=$(( READ - KEPT ))
                fi
                if (( NOT_COMPARED > READ || ! COMPARED )); then NOT_COMPARED=${READ}; fi
                PACKAGES=$(( READ - NOT_COMPARED ))
            fi
            log_step_note "$(grep -ac '^Scanned .* file and found ' "${WORK}/osv.log") files, ${PACKAGES:-0} packages"
            say info "Packages checked: ${PACKAGES:-unknown}, not compared: ${NOT_COMPARED}, affected: ${AFFECTED}, vulnerabilities: ${VULNS}"
            if (( ${#REASONS[@]} == 0 )); then
                if [[ -z "${PACKAGES}" ]]; then
                    not_scanned "osv-scanner did not report how many packages it read"
                elif (( READ > 0 && PACKAGES == 0 )); then
                    not_scanned "none of the packages that osv-scanner found in ${TARGET_REPO} can be compared with the database (${READ} found): they have no version, no package manager that it knows, are local, or are the Go version in a go.mod"
                elif (( PACKAGES == 0 )); then
                    not_scanned "osv-scanner found no packages to check in ${TARGET_REPO}"
                # OSV_ERROR is a lockfile that it can't read, see above. With one from OSV_LOCKFILES it can have found something too.
                elif (( OSV_RC != OSV_ERROR && (OSV_RC == OSV_FOUND) != (ALL_VULNS > 0) )); then
                    not_scanned "osv-scanner exit code ${OSV_RC} disagrees with its report of ${ALL_VULNS} vulnerabilities"
                fi
            fi
        fi
    fi
fi

log_step_end

# ── Tool result ────────────────────────────────────────────────────────────
# One finding per lockfile, package and vulnerability; the aliases of a
# vulnerability make one finding. A vulnerability without a CVSS score is "medium", with
# severity_known false.
if (( ${#REASONS[@]} == 0 )); then
    if ! jq --arg target "${TARGET}" --arg version "${OSV_VERSION}" '
        def level:
            (try tonumber catch null) as $s
            | if $s == null then "unknown" elif $s >= 9 then "critical" elif $s >= 7 then "high"
              elif $s >= 4 then "medium" elif $s > 0 then "low" else "info" end;
        def relative: if startswith($target + "/") then .[($target | length) + 1:] else . end;
        [ .results[]
          | (.source // {}) as $source
          | (($source.path // "") | relative) as $file
          | (.packages // [])[]
          | .package as $pkg
          | (.vulnerabilities // []) as $vulns
          | (.groups // [])[]
          | . as $group
          | ($group.ids[0] // "unknown") as $id
          | (($group.max_severity // "") | level) as $level
          | (($vulns | map(select(.id == $id)) | first) // {}) as $vuln
          | ([($group.aliases // [])[] | strings | select(startswith("CVE-"))] | first) as $cve
          | {
              id: "osv-scanner:\($file):\($pkg.ecosystem // "")/\($pkg.name // "")@\($pkg.version // ""):\($id)",
              title: "\($pkg.name // "") \($pkg.version // ""): \($vuln.summary // $id)",
              severity: (if $level == "unknown" then "medium" else $level end),
              severity_known: ($level != "unknown"),
              rule_id: $id,
              message: ($vuln.summary // $vuln.details // ""),
              raw: {package: $pkg, source: $source, group: $group}
            }
          + (if $cve then {cve: $cve} else {} end)
          + (if $file != "" then {location: {file: $file}} else {} end)
        ] as $findings
        | {
            schema_version: "1.0.0",
            tool: "osv-scanner",
            tool_version: $version,
            target: $target,
            summary: {
              total: ($findings | length),
              critical: ([$findings[] | select(.severity == "critical")] | length),
              high: ([$findings[] | select(.severity == "high")] | length),
              medium: ([$findings[] | select(.severity == "medium")] | length),
              low: ([$findings[] | select(.severity == "low")] | length),
              info: ([$findings[] | select(.severity == "info")] | length)
            },
            findings: $findings
          }' "${RAW_OUT}" > "${WORK}/tool-result.json" 2>/dev/null; then
        not_scanned "could not build tool-result.json from the osv-scanner report"
    elif ! mv -f -- "${WORK}/tool-result.json" "${TOOL_RESULT}"; then
        not_scanned "could not write ${TOOL_RESULT}"
    elif (( VULNS > 0 )); then
        (
            SPT_STEPS=  # The screen has its own list.
            say warn "Vulnerabilities found: ${VULNS} in ${AFFECTED} packages:"
            jq -r '.findings[0:200][] | "  \(.raw.package.name) \(.raw.package.version) \(.rule_id) \(.severity)"
                    + (if .location then " (\(.location.file))" else "" end)' \
                "${TOOL_RESULT}" | while IFS= read -r line; do say warn "${line}"; done
        )
    fi
fi

finish
