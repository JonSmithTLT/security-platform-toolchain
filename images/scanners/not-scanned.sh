#!/usr/bin/env bash
# images/scanners/not-scanned.sh
# For the scan commands, which source it after logging.sh. What a scan could not look at does not stop it: the rest is
# scanned, and the report names what is missing. Exit code 30 says so when nothing else is found.

# shellcheck disable=SC2034  # the commands use these
readonly EXIT_INCOMPLETE=30
NOT_SCANNED_ROWS=""
GAPS='[]'
GAP_ARGS=()

# The rows of not_scanned.py. -I: do not import from the scanned folder, which can be the current one.
unread() {
    python3 -I /usr/local/lib/spt/not_scanned.py "$@"
}

# Whether a folder has something, but no file in it can be read.
nothing_readable() {
    [[ -z "$(find "$1" -type f -readable -print -quit 2> /dev/null)" && -n "$(find "$1" ! -type l ! -readable -print -quit 2> /dev/null)" ]]
}

# collect_gaps RESULTS_DIR: write not-scanned.jsonl there, fill GAPS and GAP_ARGS, and warn. Returns 1 if that fails.
collect_gaps() {
    local list="$1/not-scanned.jsonl" line warn=log_warn
    [[ -s "${NOT_SCANNED_ROWS}" ]] || return 0
    rm -f -- "${list}"
    GAPS=$(unread report "${NOT_SCANNED_ROWS}" "${list}") && [[ "${GAPS}" == \[* ]] || { GAPS='[]'; return 1; }
    [[ "${GAPS}" != '[]' ]] || return 0
    GAP_ARGS=(--gaps "${GAPS}" --extra "not_scanned_count=$(wc -l < "${list}")")
    local SPT_STEPS=  # The screen has its own list.
    ! declare -F say > /dev/null || warn="say warn"  # Also into the log, where a command has its own function for that.
    ${warn} "Not everything could be scanned. The rest was. ${list} names all $(wc -l < "${list}") that are missing:"
    while IFS= read -r line; do ${warn} "  ${line}"; done < <(jq -rn 'limit(20; inputs)
        | "\(.path)\(if .commit then " (commit \(.commit))" else "" end): \(.why)" | gsub("[[:cntrl:]]"; "?")' "${list}")
}

# The gaps as one sentence.
gaps_text() {
    jq -r 'map("\(.message) (\(.count))") | "not everything was scanned: " + join("; ")' <<< "${GAPS}"
}
