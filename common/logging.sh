#!/usr/bin/env bash
# common/logging.sh
# Structured log helpers for security-platform-toolchain images.
# Source this file; do not execute it directly.
#
#   source /usr/local/lib/spt/logging.sh
#
# Environment variables:
#   LOG_LEVEL  — minimum severity to emit (debug|info|warn|error). Default: info.
#   NO_COLOR   — set to any non-empty value to suppress ANSI color codes.

# ── Severity levels (numeric for comparison) ──────────────────────────────
declare -A _SPT_LEVELS=([debug]=0 [info]=1 [warn]=2 [error]=3)

_spt_level_value() {
    local lvl="${1,,}"   # to lower-case
    echo "${_SPT_LEVELS[$lvl]:-1}"
}

_spt_current_level() {
    _spt_level_value "${LOG_LEVEL:-info}"
}

# ── ANSI colour helpers ────────────────────────────────────────────────────
if [[ -z "${NO_COLOR:-}" ]] && [[ -t 2 ]]; then
    _C_RESET=$'\033[0m'
    _C_GRAY=$'\033[0;90m'
    _C_CYAN=$'\033[0;36m'
    _C_YELLOW=$'\033[0;33m'
    _C_RED=$'\033[0;31m'
else
    _C_RESET=''
    _C_GRAY=''
    _C_CYAN=''
    _C_YELLOW=''
    _C_RED=''
fi

# ── Core emit function ─────────────────────────────────────────────────────
_spt_emit() {
    local level="$1"; shift
    local color="$1"; shift
    local message="$*"

    if (( $(_spt_level_value "$level") < $(_spt_current_level) )); then
        return 0
    fi

    local ts
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    local label
    label="$(printf '%-5s' "${level^^}")"

    # Write to stderr so it does not pollute stdout tool output
    printf "${color}%s [%s] %s${_C_RESET}\n" \
        "${_C_GRAY}${ts}${_C_RESET}" \
        "${color}${label}" \
        "${message}" >&2
}

# ── Public API ─────────────────────────────────────────────────────────────
log_debug() { _spt_emit debug "${_C_GRAY}"   "$@"; }
log_info()  { _spt_emit info  "${_C_CYAN}"   "$@"; }
log_warn()  { _spt_emit warn  "${_C_YELLOW}" "$@"; }
log_error() { _spt_emit error "${_C_RED}"    "$@"; }

# ── Progress of a tool that says nothing while it works ───────────────────
# log_watch_start FUNCTION starts lines on stderr that say how long the tool has been at work, and what FUNCTION
# prints: the step it is at, and how far it is. They come after 10 seconds, then every 10, and after the first
# minute every 30. log_watch_stop ends them. They also end when this script does.
_SPT_WATCH=""
log_watch_start() {
    local step="$1" script=$$
    log_watch_stop
    (
        set +eu +o pipefail
        started=${SECONDS} next=10 me=${BASHPID}
        # Its parent, and not kill -0: whoever reads this output to the end may not have collected the script yet.
        while sleep 1 && grep -q "^PPid:[[:space:]]*${script}\$" "/proc/${me}/status"; do
            passed=$(( SECONDS - started ))
            if [[ -n "${SPT_STEPS:-}" ]]; then
                log_step_note "$("${step}" 2> /dev/null)"
                continue
            fi
            (( passed >= next )) || continue
            next=$(( passed + (passed < 60 ? 10 : 30) ))
            log_info "  $(( passed / 60 )):$(printf '%02d' $(( passed % 60 )))  $("${step}" 2> /dev/null)"
        done
    ) &
    _SPT_WATCH=$!
}

log_watch_stop() {
    [[ -n "${_SPT_WATCH}" ]] || return 0
    kill "${_SPT_WATCH}" 2> /dev/null || true
    wait "${_SPT_WATCH}" 2> /dev/null || true
    _SPT_WATCH=""
}

# ── The screen for a person ───────────────────────────────────────────────
# With spt_screen "$@" before spt_stoppable, a script that a person starts in a terminal gets the screen of the program
# scan_screen.py beside this file, when the image has one. That program runs the script again without a terminal, and
# gives it a pipe, SPT_STEPS, for these: log_about TEXT says what works on it, log_step NAME starts a step, and
# log_step_note TEXT says how far it is, or what came of it. Without the screen they do nothing.
# LOG_LEVEL=debug gives the plain lines in a terminal too.
_SPT_SCREEN="${BASH_SOURCE[0]%/*}/scan_screen.py"
spt_screen() {
    [[ -t 1 && -t 2 && -z "${SPT_STEPS:-}" && "${TERM:-dumb}" != dumb && "${LOG_LEVEL:-info}" != debug ]] || return 0
    [[ -r "${_SPT_SCREEN}" ]] || return 0
    exec python3 -I "${_SPT_SCREEN}" bash "$0" "$@"
}

_spt_tell() {
    [[ -n "${SPT_STEPS:-}" ]] || return 0
    local text="${2//[$'\n\t']/ }"
    printf '%s\t%s\n' "$1" "${text}" 2> /dev/null >&"${SPT_STEPS}" || true
}
log_about()     { _spt_tell about "$*"; }
log_step()      { _spt_tell step "$*"; }
log_step_note() { _spt_tell note "$*"; }

# ── Ctrl+C and docker stop ────────────────────────────────────────────────
# Bash waits for the tool that it runs before it acts on a signal, and tools treat Ctrl+C differently. So a scan went on
# to its end and gave its normal exit code. With spt_stoppable "$@" as its first call, a script runs itself again in a
# process group of its own. A signal ends all of that group, and then the EXIT trap of the script says what it must.
# SPT_ENDED tells that trap why.
SPT_ENDED="stopped unexpectedly"
spt_stoppable() {
    if [[ -n "${_SPT_CHILD:-}" ]]; then
        unset _SPT_CHILD
        trap 'trap "" HUP INT TERM; SPT_ENDED="was stopped"; log_error "Stopped before the end, with Ctrl+C or docker stop"; exit 143' HUP INT TERM
        return 0
    fi
    local child code signaled
    _SPT_CHILD=1 setsid bash "$0" "$@" <&0 &
    child=$!
    trap 'signaled=1; kill -TERM -- "-${child}" 2> /dev/null || kill -TERM "${child}" 2> /dev/null || true' HUP INT TERM
    while :; do
        signaled=0 code=0
        wait "${child}" || code=$?
        # A signal ends the wait too, but not the script.
        (( signaled )) || exit "${code}"
    done
}

# Convenience: log and exit with error
log_fatal() {
    log_error "$@"
    exit 1
}
