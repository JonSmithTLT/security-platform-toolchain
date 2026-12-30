#!/usr/bin/env bash
# images/scanners/not-scanned.sh
# For the scan commands, which source it after logging.sh. What a scan could not look at does not stop it: the rest is
# scanned, and the report names what is missing. Exit code 30 says so when nothing else is found.

# shellcheck disable=SC2034  # the commands use these
readonly EXIT_INCOMPLETE=30
NOT_SCANNED_ROWS=""
GAPS='[]'
GAP_ARGS=()
INCOMPLETE=0  # whether something is missing, other than what the user left out and the kinds of files that no scan opens
EXCLUDE_ARGS=()

# The rows of not_scanned.py. -I: do not import from the scanned folder, which can be the current one.
unread() {
    python3 -I /usr/local/lib/spt/not_scanned.py "$@"
}

# The user's list of what to leave out: a path or pattern in each line. Everything that it leaves out is in the result.
readonly EXCLUDES_NAME=.spt-scan-exclude
export SPT_EXCLUDES="" SPT_EXCLUDES_FOR=""

# leave_out TARGET KIND: find the list, name what it leaves out, and fill EXCLUDE_ARGS for syft or osv. Calls not_scanned if
# that can't be done. SCAN_EXCLUDE_FILE names another list, or none.
leave_out() {
    local said rc=0 found
    SPT_EXCLUDES_FOR="$2"
    if [[ "${SCAN_EXCLUDE_FILE:-}" == none ]]; then
        [[ ! -e "$1/${EXCLUDES_NAME}" ]] || log_info "SCAN_EXCLUDE_FILE is none, so ${EXCLUDES_NAME} is not used"
        return 0
    elif [[ -n "${SCAN_EXCLUDE_FILE:-}" ]]; then
        SPT_EXCLUDES="${SCAN_EXCLUDE_FILE}"
    elif [[ -e "$1/${EXCLUDES_NAME}" || -L "$1/${EXCLUDES_NAME}" ]]; then
        SPT_EXCLUDES="$1/${EXCLUDES_NAME}"
        if [[ -L "${SPT_EXCLUDES}" ]]; then
            not_scanned "${EXCLUDES_NAME} is a link. Make it a file, or set SCAN_EXCLUDE_FILE"
            return 0
        fi
    else
        return 0
    fi
    if [[ ! -f "${SPT_EXCLUDES}" || ! -r "${SPT_EXCLUDES}" ]]; then
        not_scanned "the list of what to leave out is not a file that can be read: ${SPT_EXCLUDES}"
        return 0
    elif ! found=$(unread patterns 2>&1); then
        not_scanned "$(tail -n 1 <<< "${found}" | sed 's/^[A-Za-z]*Error: //' | cut -c 1-300)"
        return 0
    fi
    said=$(unread excluded "$1" "${NOT_SCANNED_ROWS}" 2>&1) || rc=$?
    if (( rc == 3 )); then
        not_scanned "${SPT_EXCLUDES} leaves out everything in $1"
    elif (( rc )); then
        not_scanned "cannot tell what ${SPT_EXCLUDES} leaves out in $1"
    elif [[ -n "${said}" ]]; then
        while IFS= read -r found; do log_warn "${found}"; done <<< "${said}"
    fi
    [[ "$2" != gitleaks ]] || return 0
    while IFS= read -r found; do
        if [[ "$2" == osv ]]; then EXCLUDE_ARGS+=(--x-exclude "${found}"); else EXCLUDE_ARGS+=(--exclude "${found}"); fi
    done < <(unread patterns)
}

# Whether a folder has something, but no file in it can be read.
nothing_readable() {
    [[ -z "$(find "$1" -type f -readable -print -quit 2> /dev/null)" && -n "$(find "$1" ! -type l ! -readable -print -quit 2> /dev/null)" ]]
}

# collect_gaps RESULTS_DIR: write not-scanned.jsonl there, fill GAPS and GAP_ARGS, and warn. Returns 1 if that fails.
collect_gaps() {
    local list="$1/not-scanned.jsonl" line level=info words
    [[ -s "${NOT_SCANNED_ROWS}" ]] || return 0
    rm -f -- "${list}"
    GAPS=$(unread report "${NOT_SCANNED_ROWS}" "${list}") && [[ "${GAPS}" == \[* ]] || { GAPS='[]'; return 1; }
    [[ "${GAPS}" != '[]' ]] || return 0
    GAP_ARGS=(--gaps "${GAPS}" --extra "not_scanned_count=$(wc -l < "${list}")")
    # A healthy archive that this scan never opens is named, but it is not a fault that someone could repair.
    ! jq -e 'any(.[]; .code | IN("LEFT_OUT", "NOT_OPENED") | not)' <<< "${GAPS}" > /dev/null || INCOMPLETE=1
    ! jq -e 'any(.[]; .code != "LEFT_OUT")' <<< "${GAPS}" > /dev/null || level=warn
    if (( INCOMPLETE )); then words="Not everything was scanned. The rest was."
    elif [[ "${level}" == warn ]]; then words="Some archives were not opened, because this scan does not read their kind."
    else words="Your list left something out."; fi
    words+=" ${list} names all"
    local SPT_STEPS=  # The screen has its own list.
    # Also into the log, where a command has its own function for that.
    if declare -F say > /dev/null; then words_of() { say "$@"; }; else words_of() { "log_$1" "$2"; }; fi
    words_of "${level}" "${words} $(wc -l < "${list}"):"
    while IFS= read -r line; do words_of "${level}" "  ${line}"; done < <(jq -rn 'limit(20; inputs)
        | "\(.path)\(if .commit then " (commit \(.commit))" else "" end): \(.why)" | gsub("[[:cntrl:]]"; "?")' "${list}")
}
