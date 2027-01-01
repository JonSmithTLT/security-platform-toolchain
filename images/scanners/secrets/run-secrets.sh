#!/usr/bin/env bash
# images/scanners/secrets/run-secrets.sh
# Scans a folder with gitleaks, and its git history when .git exists.
# Exit codes: 0 clean, 10 findings, 20 did not scan or error, 30 nothing found, but not everything could be scanned.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh
[[ " $* " != *" --help "* && " $* " != *" -h "* ]] || exec python3 -I /usr/local/lib/spt/scan_help.py run-secrets
# shellcheck source=images/scanners/not-scanned.sh
source /usr/local/lib/spt/not-scanned.sh
spt_screen "$@"
spt_stoppable "$@"

: "${TARGET_REPO:=/workspace}"
: "${ARTIFACTS_DIR:=/artifacts}"
: "${SECRETS_TOOLS:=gitleaks}"
: "${SECRETS_CONFIG:=/usr/local/share/spt/secrets/gitleaks.toml}"
: "${SECRETS_MAX_ARCHIVE_DEPTH:=4}"

readonly EXIT_CLEAN=0 EXIT_FINDINGS=10 EXIT_NOT_SCANNED=20
# gitleaks itself exits 1 on errors, so give its findings a different code.
readonly GITLEAKS_FINDINGS=42

RESULTS_DIR="${ARTIFACTS_DIR}/results/secrets"
RAW_DIR="${RESULTS_DIR}/raw"
LOG_FILE="${ARTIFACTS_DIR}/logs/secrets.log"
REPORT="${RAW_DIR}/gitleaks.json"
START_TIME=$(date +%s)
WORK=""
LOG_READY=0

REQUESTED=()
UNKNOWN=()
REASONS=()
ERROR_CODE=NOT_SCANNED
declare -A STATE=()
DIR_STATE=skipped
GIT_STATE=skipped
DIR_COUNT=""
GIT_COUNT=""
FINDINGS=""
IGNORE_FILE=""
DIR_BYTES=""
GIT_BYTES=""
IGNORE_ENTRIES=0
GITLEAKS_VERSION=""
CONFIG_SHA256=""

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

write_job_report() {
    local status="$1" code="$2" engine requested
    requested=$(IFS=,; printf '%s' "${REQUESTED[*]}")
    local args=(
        --tool secrets
        --status "${status}"
        --extra "duration_seconds=$(( $(date +%s) - START_TIME ))"
        --extra "exit_code=${code}"
        --extra-string "tools_requested=${requested}"
        --extra-string "gitleaks_dir_state=${DIR_STATE}"
        --extra-string "gitleaks_git_state=${GIT_STATE}"
        --extra-string "gitleaks_config=${SECRETS_CONFIG}"
    )
    for engine in "${!STATE[@]}"; do
        args+=(--extra-string "${engine}_state=${STATE[${engine}]}")
    done
    [[ -n "${FINDINGS}" ]] && args+=(--extra "finding_count=${FINDINGS}")
    [[ -n "${DIR_COUNT}" ]] && args+=(--extra "gitleaks_dir_findings=${DIR_COUNT}")
    [[ -n "${GIT_COUNT}" ]] && args+=(--extra "gitleaks_git_findings=${GIT_COUNT}")
    if [[ "${GAPS}" != '[]' ]]; then
        args+=("${GAP_ARGS[@]}"
            --extra "unreadable_paths=$(jq '[.[] | select(.code == "NOT_READABLE").count] | add // 0' <<< "${GAPS}")"
            --extra "unchecked_archives=$(jq '[.[] | select(.code == "ARCHIVE_NOT_CHECKED").count] | add // 0' <<< "${GAPS}")")
    fi
    [[ -n "${DIR_BYTES}" ]] && args+=(--extra "gitleaks_dir_bytes=${DIR_BYTES}")
    [[ -n "${GIT_BYTES}" ]] && args+=(--extra "gitleaks_git_bytes=${GIT_BYTES}")
    [[ -n "${GIT_SHALLOW:-}" ]] && args+=(--extra "gitleaks_git_shallow=true")
    [[ -n "${GITLEAKS_VERSION}" ]] && args+=(--extra-string "gitleaks_version=${GITLEAKS_VERSION}")
    [[ -n "${CONFIG_SHA256}" ]] && args+=(--extra-string "gitleaks_config_sha256=${CONFIG_SHA256}")
    if [[ -n "${IGNORE_FILE}" ]]; then
        args+=(--extra-string "source_gitleaksignore=${IGNORE_FILE}")
        args+=(--extra "source_gitleaksignore_entries=${IGNORE_ENTRIES}")
    fi
    (( IGNORE_ENTRIES )) && args+=(--gap FINDINGS_IGNORED
        "Entries in the .gitleaksignore of the target. Gitleaks leaves out the findings that they name" "${IGNORE_ENTRIES}")
    [[ "${SECRETS_MAX_ARCHIVE_DEPTH}" =~ ^0+$ ]] && args+=(--gap ARCHIVES_NOT_OPENED
        "SECRETS_MAX_ARCHIVE_DEPTH is 0, so files inside archives were not read" "")
    [[ -n "${GIT_SHALLOW:-}" ]] && args+=(--gap HISTORY_SHALLOW
        "The checkout is shallow (git clone --depth), so only a part of its history was scanned" "")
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
    elif (( FINDINGS > 0 )); then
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
    say info "Secret scanning finished: status ${status}, exit code ${code}"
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
        rm -f -- "${REPORT}"
        SPT_REPORT=""
        write_job_report error "${rc}" 2>/dev/null
    fi
    spt_answer secrets "${rc}"
    exit "${rc}"
}
trap on_exit EXIT

if ! mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs" \
    || ! can_write "${ARTIFACTS_DIR}" "${ARTIFACTS_DIR}/logs" "${RESULTS_DIR}" "${RAW_DIR}"; then
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    exit "${EXIT_NOT_SCANNED}"
fi
LOG_READY=1
log_about "Gitleaks, offline. It never shows or saves a secret's value"
# Never leave results from an earlier run in place. Older images also wrote
# trufflehog.jsonl, and the result normalizer would still convert it.
rm -f -- "${REPORT}" "${RAW_DIR}/trufflehog.jsonl" "${RESULTS_DIR}/not-scanned.jsonl" "${ARTIFACTS_DIR}/job-report.json"
# Keep the work files out of ARTIFACTS_DIR: the per-mode reports are not yet cleaned.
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
    not_scanned "$(python3 -I /usr/local/lib/spt/scan_help.py run-secrets --unknown "$(printf '%s' "${1//[^A-Za-z0-9_.=-]/?}" | cut -c 1-40)")"
    finish
fi

# ── Tools ──────────────────────────────────────────────────────────────────
IFS=',' read -ra ITEMS <<< "${SECRETS_TOOLS}"
for ITEM in "${ITEMS[@]}"; do
    ITEM="${ITEM//[[:space:]]/}"
    ITEM="${ITEM,,}"
    [[ -n "${ITEM}" ]] || continue
    case "${ITEM}" in
        gitleaks)
            [[ " ${REQUESTED[*]} " == *" ${ITEM} "* ]] || REQUESTED+=("${ITEM}")
            STATE[${ITEM}]=skipped
            ;;
        *)
            ITEM="${ITEM//[^a-z0-9_.-]/?}"
            UNKNOWN+=("${ITEM:0:40}")
            ;;
    esac
done
if (( ${#UNKNOWN[@]} )); then
    not_scanned "unknown tool in SECRETS_TOOLS: ${UNKNOWN[*]} (use gitleaks)"
elif (( ${#REQUESTED[@]} == 0 )); then
    not_scanned "SECRETS_TOOLS selects no tool (use gitleaks)"
fi

# ── Target ─────────────────────────────────────────────────────────────────
if (( ${#REASONS[@]} == 0 )); then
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
    fi
fi

# ── gitleaks ───────────────────────────────────────────────────────────────
# archive_names.py finds the files that gitleaks takes for archives by their names, such as main.browser.ts, and the
# archives that it does not read to the end. Copies of the first are scanned under other names. The second are named.
# The policy, with one more rule if the user leaves out files.
POLICY="${SECRETS_CONFIG}"
RENAMES=""
add_excludes() {
    leave_out "${TARGET}" gitleaks
    [[ -n "${SPT_EXCLUDES}" ]] && (( ${#REASONS[@]} == 0 )) || return 0
    POLICY="${WORK}/policy.toml"
    # gitleaks does not take the old form of a rule beside the new one.
    { sed -E 's/^[[:space:]]*\[[[:space:]]*allowlist[[:space:]]*\]/[[allowlists]]/' "${SECRETS_CONFIG}" && unread patterns; } > "${POLICY}" \
        || not_scanned "cannot add ${SPT_EXCLUDES} to the policy"
    # Git shows no content for a file that only moved. It could come from a folder that is left out.
    RENAMES=" --no-renames"
}

# check_archives MODE [COMMAND...]: MODE is files or history, and COMMAND runs it with other settings.
COPIES=0
check_archives() {
    local mode="$1" place="${WORK}/$1"
    shift
    # -I: do not import from the scanned folder, which can be the current one.
    "$@" python3 -I /usr/local/lib/spt/archive_names.py "${mode}" "${TARGET}" "${place}" "${SECRETS_MAX_ARCHIVE_DEPTH}" || return 1
    [[ "${mode}" != files ]] || COPIES=$(wc -l < "${place}/copied.jsonl")
    cat "${place}/left.jsonl" >> "${NOT_SCANNED_ROWS}" || return 1
    name_archives "${place}"
}

# name_archives PLACE: add what archive_names.py wrote there to the rows.
name_archives() {
    local place="$1"
    [[ -s "${place}/archives.jsonl" ]] || return 0
    # Leave out the archives, and the files in them, that the policy skips. gitleaks does not open those.
    python3 -I /usr/local/lib/spt/archive_names.py kept "${place}" "${SECRETS_CONFIG}" >> "${NOT_SCANNED_ROWS}"
}

# Add the findings in the copies to those of the folder, under the files' own names.
scan_copies() {
    local ignore=/dev/null
    if [[ -f "${TARGET}/.gitleaksignore" ]]; then ignore="${TARGET}/.gitleaksignore"; fi
    run_gitleaks plain "${WORK}/plain.json" || return 1
    # gitleaks trims the lines of the ignore file, and reads \ as /.
    jq -s --slurpfile copied "${WORK}/files/copied.jsonl" --rawfile ignore "${ignore}" '
        def place: [.File, .RuleID, .StartLine, .StartColumn];
        ($ignore | split("\n") | map(gsub("^\\s+|\\s+$"; "") | gsub("\\\\"; "/"))) as $ignored
        | (.[0] | map({key: (place | tojson), value: true}) | from_entries) as $known
        | .[0] + (.[1] | map($copied[.File | split("/")[0] | tonumber] as $of
                             | .File = $of.name + .File[($of.copy | length):]
                             | .Fingerprint = "\(.File):\(.RuleID):\(.StartLine)"
                             | select($known[place | tojson] | not)
                             | select(.Fingerprint | IN($ignored[]) | not)))' \
        "${WORK}/dir.json" "${WORK}/plain.json" > "${WORK}/both.json" || return 1
    mv -- "${WORK}/both.json" "${WORK}/dir.json" && DIR_COUNT=$(jq length "${WORK}/dir.json") || return 1
    DIR_BYTES=$(( DIR_BYTES + MODE_BYTES ))
}

# A checkout has many settings that hide a part of its history: attributes, replaced commits, colors, and more to come. So
# search it from an empty repository of our own, which has only its objects and its newest commits.
HISTORY_ENV=()
prepare_history() {
    local own="${WORK}/history.git" objects shallow url
    objects=$(cd "${TARGET}" && realpath -e -- "$("${GIT_ENV[@]}" git rev-parse --git-path objects)") || return 1
    shallow=$(cd "${TARGET}" && realpath -- "$("${GIT_ENV[@]}" git rev-parse --git-path shallow)") || return 1
    "${GIT_ENV[@]}" git init -q --bare --template= \
        --object-format="$(cd "${TARGET}" && "${GIT_ENV[@]}" git rev-parse --show-object-format)" "${own}" || return 1
    "${GIT_ENV[@]}" git --git-dir="${own}" config core.commitGraph false || return 1
    # Each commit that --all starts with, also those of other worktrees.
    (cd "${TARGET}" && "${GIT_ENV[@]}" git rev-list --all --no-walk) \
        | awk '{ printf "%s refs/heads/%09d\n", $1, NR }' > "${own}/packed-refs" || return 1
    if [[ -s "${shallow}" ]]; then
        cp -- "${shallow}" "${own}/shallow" || return 1
        GIT_SHALLOW=true
        say warn "The checkout is shallow (git clone --depth), so only the part of the history that it has is scanned"
    fi
    # For the links to the findings. A checkout without a remote has none.
    if url=$(cd "${TARGET}" && "${GIT_ENV[@]}" git ls-remote --quiet --get-url 2> /dev/null); then
        "${GIT_ENV[@]}" git --git-dir="${own}" config remote.origin.url "${url}" || return 1
    fi
    HISTORY_ENV=("${GIT_ENV[@]}" "GIT_DIR=${own}" "GIT_OBJECT_DIRECTORY=${objects}")
}

# Only for the screen, so that a person knows how much a long search has to read.
COMMITS=""
count_commits() {
    [[ -z "${SPT_STEPS:-}" ]] || COMMITS=$(cd "${TARGET}" && "${HISTORY_ENV[@]}" git rev-list --all --no-merges --count 2> /dev/null) || COMMITS=""
}

plan_steps() {
    local steps=("Search the files")
    (( COPIES == 0 )) || steps+=("Search files named like archives")
    [[ ! -e "${TARGET}/.git" ]] || steps+=("Search the git history")
    log_plan "${steps[@]}"
}

# Run one gitleaks mode from inside the target, so reported paths are relative.
# Sets MODE_COUNT on success; records a reason and returns 1 otherwise.
run_gitleaks() {
    local mode="$1" out="$2" rc known=files copies=() prefix=() from="${TARGET}" config="${POLICY}"
    shift 2
    [[ "${mode}" == plain ]] && from="${WORK}/files/plain"
    # Copies have other paths. No file that is left out has one.
    [[ "${mode}" == plain ]] && config="${SECRETS_CONFIG}"
    [[ "${mode}" == plain ]] && copies=("${WORK}/files/copied.jsonl")
    [[ "${mode}" == git ]] && known=history && prefix=("${HISTORY_ENV[@]}")
    MODE_COUNT=""
    MODE_BYTES=""
    rm -f -- "${out}" "${WORK}/${mode}.log"
    say info "Running gitleaks ${mode}"
    case "${mode}" in
        dir) log_step "Search the files" ;;
        plain) log_step "Search files named like archives" ;;
    esac
    gitleaks_step() {
        # The screen has the name of the step beside this. Gitleaks doesn't say how far it is.
        if [[ -n "${SPT_STEPS:-}" ]]; then
            printf '%s' "${COMMITS:+${COMMITS} commits to search}"
        elif [[ "${mode}" == git ]]; then
            printf 'searching every commit of the git history'
        else
            printf 'searching the files'
        fi
    }
    set +e
    log_watch_start gitleaks_step
    (
        cd "${from}" || exit 1
        "${prefix[@]}" gitleaks "${mode/plain/dir}" \
            --config "${config}" \
            --redact=100 \
            --no-banner \
            --no-color \
            --ignore-gitleaks-allow \
            --max-archive-depth "${SECRETS_MAX_ARCHIVE_DEPTH}" \
            --report-format json \
            --report-path "${out}" \
            --exit-code "${GITLEAKS_FINDINGS}" \
            "$@" .
    ) 2>&1 | tee -a "${LOG_FILE}" "${WORK}/${mode}.log" >&2
    rc=${PIPESTATUS[0]}
    log_watch_stop
    set -e
    if (( rc != 0 && rc != GITLEAKS_FINDINGS )); then
        not_scanned "gitleaks ${mode} failed with exit code ${rc}"
        return 1
    fi
    # gitleaks exits 0 when git fails part way, so read its error lines too. Those about one file are gaps.
    : > "${WORK}/${mode}.rows"
    if ! unread gitleaks "${WORK}/${mode}.log" "${WORK}/${mode}.rows" "${WORK}/${known}/known.txt" "${copies[@]}"; then
        cat "${WORK}/${mode}.rows" >> "${NOT_SCANNED_ROWS}"
        not_scanned "gitleaks ${mode} reported an error (see logs/secrets.log)"
        return 1
    elif [[ "${mode}" != git ]]; then
        cat "${WORK}/${mode}.rows" >> "${NOT_SCANNED_ROWS}"
    elif ! python3 -I /usr/local/lib/spt/archive_names.py rows "${WORK}/git.rows" "${WORK}/rows" 0 || ! name_archives "${WORK}/rows"; then
        not_scanned "cannot tell which archives in the git history the policy skips"
        return 1
    fi
    if [[ ! -s "${out}" ]]; then
        not_scanned "gitleaks ${mode} wrote no report"
        return 1
    fi
    # jq 1.6 accepts a file that holds only white space, and prints nothing. It also ignores NUL bytes at the end.
    if [[ "$(tr -dc '\0' < "${out}" | wc -c)" -ne 0 ]] \
        || ! MODE_COUNT=$(jq -e 'if type == "array" then length else error("not a list") end' "${out}" 2>/dev/null) \
        || [[ ! "${MODE_COUNT}" =~ ^[0-9]+$ ]]; then
        MODE_COUNT=""
        not_scanned "gitleaks ${mode} wrote an unreadable report"
        return 1
    fi
    if (( (rc == 0) != (MODE_COUNT == 0) )); then
        not_scanned "gitleaks ${mode} exit code ${rc} disagrees with its report of ${MODE_COUNT} findings"
        MODE_COUNT=""
        return 1
    fi
    # The byte count tells a real scan from one that read nothing.
    MODE_BYTES=$(sed -nE 's/.*[[:space:]]INF[[:space:]]+scanned ~([0-9]+) bytes.*/\1/p' "${WORK}/${mode}.log" | tail -n 1)
    if [[ -z "${MODE_BYTES}" ]]; then
        not_scanned "gitleaks ${mode} did not report how much it scanned"
        MODE_COUNT=""
        return 1
    fi
    log_step_note "${COMMITS:+${COMMITS} commits, }$(numfmt --to=si --format=%.1f "${MODE_BYTES}" 2> /dev/null | sed -E 's/\.0$//; s/[A-Z]?$/ &B/')"
    say info "  gitleaks ${mode} findings: ${MODE_COUNT}, bytes scanned: ${MODE_BYTES}"
}

if (( ${#REASONS[@]} == 0 )) && [[ -n "${STATE[gitleaks]:-}" ]]; then
    TARGET=$(cd "${TARGET_REPO}" && pwd -P)
    if ! command -v gitleaks >/dev/null; then
        not_scanned "gitleaks is not installed"
    elif [[ ! -f "${SECRETS_CONFIG}" || ! -r "${SECRETS_CONFIG}" ]]; then
        not_scanned "gitleaks config not readable: ${SECRETS_CONFIG}"
    elif [[ ! "${SECRETS_MAX_ARCHIVE_DEPTH}" =~ ^[0-9]{1,2}$ ]]; then
        not_scanned "SECRETS_MAX_ARCHIVE_DEPTH must be a number from 0 to 99"
    fi
    if (( ${#REASONS[@]} )); then
        STATE[gitleaks]=error
    else
        GITLEAKS_VERSION=$(gitleaks version 2>/dev/null | head -n 1 || true)
        CONFIG_SHA256=$(sha256sum "${SECRETS_CONFIG}" | cut -d ' ' -f 1)
        say info "gitleaks ${GITLEAKS_VERSION}, config ${SECRETS_CONFIG} (sha256 ${CONFIG_SHA256})"
        if [[ -f "${TARGET}/.gitleaksignore" ]]; then
            IGNORE_FILE=.gitleaksignore
            IGNORE_ENTRIES=$(grep -cvE '^[[:space:]]*(#|$)' "${TARGET}/.gitleaksignore" || true)
            say warn "The target has a .gitleaksignore with ${IGNORE_ENTRIES} entries." \
                "gitleaks still applies it, so the findings it lists are not reported. Review it."
        fi

        STATE[gitleaks]=ran
        DIR_STATE=error
        add_excludes
        LIST_IS_WRONG=${#REASONS[@]}
        if (( LIST_IS_WRONG )); then
            STATE[gitleaks]=error
        elif ! check_archives files; then
            not_scanned "cannot check the files that are named like archives"
            STATE[gitleaks]=error
        elif ! unread paths "${TARGET}" "${NOT_SCANNED_ROWS}"; then
            not_scanned "cannot look for files that are not readable"
            STATE[gitleaks]=error
        elif plan_steps; run_gitleaks dir "${WORK}/dir.json"; then
            DIR_STATE=ran
            DIR_COUNT=${MODE_COUNT}
            DIR_BYTES=${MODE_BYTES}
            if (( COPIES )); then
                say info "Reading ${COPIES} files that are named like archives"
                if ! scan_copies; then
                    not_scanned "the scan of the files that are named like archives failed"
                    STATE[gitleaks]=error
                fi
            fi
        else
            STATE[gitleaks]=error
        fi

        if (( LIST_IS_WRONG )); then
            :  # Said already. The history can't be scanned without the list either.
        elif [[ -n "${SPT_EXCLUDES}" ]] && unread names .git; then
            say info "${SPT_EXCLUDES} leaves out .git, so git history is not scanned"
        elif [[ -e "${TARGET}/.git" ]]; then
            log_step "Search the git history"
            # Command-scope settings override the checkout's own config, so it cannot
            # run a signature program. --log-opts below also turns off text filters.
            # The ceiling stops git from using a repository above the target.
            GIT_ENV=(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY
                "GIT_CEILING_DIRECTORIES=$(dirname "${TARGET}")" "GIT_CONFIG_GLOBAL=${WORK}/gitconfig"
                GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1
                GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=log.showSignature GIT_CONFIG_VALUE_0=false
                GIT_CONFIG_KEY_1=core.fsmonitor GIT_CONFIG_VALUE_1=false)
            # A .gitattributes in the target can keep files out of the history that git shows. Read none.
            if NO_TREE=$(git hash-object -t tree /dev/null 2>/dev/null); then GIT_ENV+=("GIT_ATTR_SOURCE=${NO_TREE}"); fi
            GIT_STATE=error
            # Trust this checkout only, whoever owns it. HOME may not be writable.
            # Run from / so that a broken .git in the target cannot stop git config.
            if ! GIT_OUT=$("${GIT_ENV[@]}" git -C / config --file "${WORK}/gitconfig" \
                    safe.directory "${TARGET}" 2>&1); then
                not_scanned "git could not write its settings for the scan: ${GIT_OUT%%$'\n'*}"
                STATE[gitleaks]=error
            elif ! GIT_OUT=$(cd "${TARGET}" && "${GIT_ENV[@]}" git rev-parse --show-toplevel 2>&1); then
                not_scanned "git cannot read the checkout: ${GIT_OUT%%$'\n'*}"
                STATE[gitleaks]=error
            elif [[ "${GIT_OUT}" != "${TARGET}" ]]; then
                not_scanned "git found a checkout at ${GIT_OUT}, not at the target"
                STATE[gitleaks]=error
            elif ! HEADS=$(cd "${TARGET}" && "${GIT_ENV[@]}" git rev-list --all --max-count=1 2>&1); then
                not_scanned "git cannot list commits: ${HEADS%%$'\n'*}"
                STATE[gitleaks]=error
            elif [[ -z "${HEADS}" ]]; then
                say info "The checkout has no commits, so there is no history to scan"
                log_step_note "no commits"
                GIT_STATE=skipped
            elif ! prepare_history; then
                not_scanned "cannot prepare the scan of the git history"
                STATE[gitleaks]=error
            elif ! check_archives history "${HISTORY_ENV[@]}"; then
                not_scanned "cannot check the archives in the git history"
                STATE[gitleaks]=error
            elif count_commits; run_gitleaks git "${WORK}/git.json" \
                    --log-opts="--full-history --all --diff-filter=uxdb --no-textconv --no-ext-diff --no-show-signature${RENAMES}"; then
                GIT_STATE=ran
                GIT_COUNT=${MODE_COUNT}
                GIT_BYTES=${MODE_BYTES}
            else
                STATE[gitleaks]=error
            fi
        else
            say info "No .git in the target, so git history is not scanned"
        fi

        log_step_end

        # Symbolic links, empty files and empty folders give gitleaks nothing to read.
        if [[ "${DIR_STATE}" == ran ]] && (( DIR_BYTES == 0 )) && [[ "${GIT_STATE}" != ran || "${GIT_BYTES}" == 0 ]]; then
            if [[ -s "${NOT_SCANNED_ROWS}" ]]; then
                not_scanned "gitleaks could read nothing in ${TARGET_REPO}. results/secrets/not-scanned.jsonl says why"
            else
                not_scanned "gitleaks found nothing to scan in ${TARGET_REPO} (0 bytes; symbolic links are not followed)"
            fi
            STATE[gitleaks]=error
        fi

        # One list for consumers. History findings carry a Commit value.
        # --redact does not cover commit messages, so blank them, with author and email.
        parts=()
        [[ "${DIR_STATE}" == ran ]] && parts+=("${WORK}/dir.json")
        [[ "${GIT_STATE}" == ran ]] && parts+=("${WORK}/git.json")
        if (( ${#parts[@]} )); then
            jq -s 'add | map(.Message = "" | .Author = "" | .Email = "")' "${parts[@]}" > "${REPORT}"
            FINDINGS=$(jq 'length' "${REPORT}")
            if (( FINDINGS > 0 )); then
                (
                    SPT_STEPS=  # The screen has its own list.
                    say warn "Secrets found: ${FINDINGS}. Values are redacted. Locations:"
                    jq -r '.[0:200][] | "  \(.File):\(.StartLine) \(.RuleID)" + (if (.Commit // "") != "" then " commit \(.Commit[0:12])" else "" end)' \
                        "${REPORT}" | while IFS= read -r line; do say warn "${line}"; done
                )
            fi
        fi
    fi
fi

finish
