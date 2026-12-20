#!/usr/bin/env bash
# images/secrets/run-secrets.sh
# Scans a folder with gitleaks, and its git history when .git exists.
# Exit codes: 0 clean, 10 findings, 20 did not scan or error.

set -euo pipefail
# shellcheck source=/usr/local/lib/spt/logging.sh
source /usr/local/lib/spt/logging.sh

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
REPORTED=0

REQUESTED=()
UNKNOWN=()
REASONS=()
declare -A STATE=()
DIR_STATE=skipped
GIT_STATE=skipped
DIR_COUNT=""
GIT_COUNT=""
FINDINGS=""
IGNORE_FILE=""
UNREADABLE=""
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
    [[ -n "${UNREADABLE}" ]] && args+=(--extra "unreadable_paths=${UNREADABLE}")
    [[ -n "${DIR_BYTES}" ]] && args+=(--extra "gitleaks_dir_bytes=${DIR_BYTES}")
    [[ -n "${GIT_BYTES}" ]] && args+=(--extra "gitleaks_git_bytes=${GIT_BYTES}")
    [[ -n "${GITLEAKS_VERSION}" ]] && args+=(--extra-string "gitleaks_version=${GITLEAKS_VERSION}")
    [[ -n "${CONFIG_SHA256}" ]] && args+=(--extra-string "gitleaks_config_sha256=${CONFIG_SHA256}")
    if [[ -n "${IGNORE_FILE}" ]]; then
        args+=(--extra-string "source_gitleaksignore=${IGNORE_FILE}")
        args+=(--extra "source_gitleaksignore_entries=${IGNORE_ENTRIES}")
    fi
    (( ${#REASONS[@]} )) && args+=(--extra-string "reason=$(join_reasons)")
    REPORTED=1
    emit-job-report "${args[@]}"
}

finish() {
    local status code
    if (( ${#REASONS[@]} )); then
        status=error
        code=${EXIT_NOT_SCANNED}
    elif (( FINDINGS > 0 )); then
        status=failure
        code=${EXIT_FINDINGS}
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
    trap - EXIT
    set +e
    [[ -n "${WORK}" ]] && rm -rf -- "${WORK}"
    if (( rc != EXIT_CLEAN && rc != EXIT_FINDINGS && rc != EXIT_NOT_SCANNED )); then
        rc=${EXIT_NOT_SCANNED}
        if (( ! REPORTED )); then
            REASONS+=("the wrapper stopped unexpectedly")
            log_error "The wrapper stopped unexpectedly"
            write_job_report error "${rc}" >/dev/null 2>&1
        fi
    fi
    exit "${rc}"
}
trap on_exit EXIT

if ! mkdir -p "${RAW_DIR}" "${ARTIFACTS_DIR}/logs"; then
    log_error "Cannot write to ARTIFACTS_DIR=${ARTIFACTS_DIR}"
    REPORTED=1
    exit "${EXIT_NOT_SCANNED}"
fi
LOG_READY=1
# Never leave results from an earlier run in place.
rm -f -- "${REPORT}" "${RAW_DIR}/trufflehog.jsonl"
# Keep the work files out of ARTIFACTS_DIR: the per-mode reports are not yet cleaned.
if ! WORK=$(mktemp -d 2>/dev/null); then
    WORK=""
    not_scanned "cannot create a temporary folder in ${TMPDIR:-/tmp} (with --read-only, mount a tmpfs at /tmp)"
    finish
fi

# ── Tools ──────────────────────────────────────────────────────────────────
IFS=',' read -ra ITEMS <<< "${SECRETS_TOOLS}"
for ITEM in "${ITEMS[@]}"; do
    ITEM="${ITEM//[[:space:]]/}"
    ITEM="${ITEM,,}"
    [[ -n "${ITEM}" ]] || continue
    case "${ITEM}" in
        gitleaks|trufflehog)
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
# Run one gitleaks mode from inside the target, so reported paths are relative.
# Sets MODE_COUNT on success; records a reason and returns 1 otherwise.
run_gitleaks() {
    local mode="$1" out="$2" rc prefix=()
    shift 2
    [[ "${mode}" == git ]] && prefix=("${GIT_ENV[@]}")
    MODE_COUNT=""
    MODE_BYTES=""
    rm -f -- "${out}" "${WORK}/${mode}.log"
    say info "Running gitleaks ${mode}"
    set +e
    (
        cd "${TARGET}" || exit 1
        "${prefix[@]}" gitleaks "${mode}" \
            --config "${SECRETS_CONFIG}" \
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
    set -e
    if (( rc != 0 && rc != GITLEAKS_FINDINGS )); then
        not_scanned "gitleaks ${mode} failed with exit code ${rc}"
        return 1
    fi
    # gitleaks exits 0 when git fails part way, so read its error lines too.
    if grep -qE '(^|[[:space:]])ERR([[:space:]]|$)' "${WORK}/${mode}.log"; then
        not_scanned "gitleaks ${mode} reported an error (see logs/secrets.log)"
        return 1
    fi
    if [[ ! -s "${out}" ]]; then
        not_scanned "gitleaks ${mode} wrote no report"
        return 1
    fi
    if ! MODE_COUNT=$(jq -e 'if type == "array" then length else error("not a list") end' "${out}" 2>/dev/null); then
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
        if run_gitleaks dir "${WORK}/dir.json"; then
            DIR_STATE=ran
            DIR_COUNT=${MODE_COUNT}
            DIR_BYTES=${MODE_BYTES}
            # gitleaks skips files and folders it cannot read and still exits 0.
            # Count them ourselves, and from its warnings in case it skips others.
            find "${TARGET}" -path "${TARGET}/.git" -prune -o \
                \( -type d \( ! -readable -o ! -executable \) -o -type f ! -readable \) -print \
                > "${WORK}/unreadable.txt" 2>/dev/null || true
            found=$(wc -l < "${WORK}/unreadable.txt")
            warned=$(grep -cE '[[:space:]]WRN[[:space:]]+skipping (file|directory|symlink: could not)' "${WORK}/dir.log" || true)
            UNREADABLE=$(( found > warned ? found : warned ))
            if (( UNREADABLE > 0 )); then
                not_scanned "gitleaks could not read ${UNREADABLE} files or folders (run with --user as their owner; see logs/secrets.log)"
                STATE[gitleaks]=error
                head -n 50 "${WORK}/unreadable.txt" | while IFS= read -r path; do say warn "  not read: ${path#"${TARGET}"/}"; done
            fi
        else
            STATE[gitleaks]=error
        fi

        if [[ -e "${TARGET}/.git" ]]; then
            # Command-scope settings override the checkout's own config, so it cannot
            # run a signature program. --log-opts below also turns off text filters.
            # The ceiling stops git from using a repository above the target.
            GIT_ENV=(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY
                "GIT_CEILING_DIRECTORIES=$(dirname "${TARGET}")" "GIT_CONFIG_GLOBAL=${WORK}/gitconfig"
                GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
                GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=log.showSignature GIT_CONFIG_VALUE_0=false
                GIT_CONFIG_KEY_1=core.fsmonitor GIT_CONFIG_VALUE_1=false)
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
                GIT_STATE=skipped
            elif run_gitleaks git "${WORK}/git.json" \
                    --log-opts="--full-history --all --diff-filter=tuxdb --no-textconv --no-ext-diff --no-show-signature"; then
                GIT_STATE=ran
                GIT_COUNT=${MODE_COUNT}
                GIT_BYTES=${MODE_BYTES}
            else
                STATE[gitleaks]=error
            fi
        else
            say info "No .git in the target, so git history is not scanned"
        fi

        # Symbolic links, empty files and empty folders give gitleaks nothing to read.
        if [[ "${DIR_STATE}" == ran ]] && (( DIR_BYTES == 0 )) && [[ "${GIT_STATE}" != ran || "${GIT_BYTES}" == 0 ]]; then
            not_scanned "gitleaks found nothing to scan in ${TARGET_REPO} (0 bytes; symbolic links are not followed)"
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
                say warn "Secrets found: ${FINDINGS}. Values are redacted. Locations:"
                jq -r '.[0:200][] | "  \(.File):\(.StartLine) \(.RuleID)" + (if (.Commit // "") != "" then " commit \(.Commit[0:12])" else "" end)' \
                    "${REPORT}" | while IFS= read -r line; do say warn "${line}"; done
            fi
        fi
    fi
fi

# ── TruffleHog ─────────────────────────────────────────────────────────────
# Kept in the image but never run: it is not qualified for offline use, and
# its output would put secret values in the console and logs.
if [[ -n "${STATE[trufflehog]:-}" ]]; then
    STATE[trufflehog]=not-qualified
    not_scanned "trufflehog is not qualified in this image and did not run (use gitleaks)"
fi

finish
