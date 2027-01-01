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
    case "$level" in warn|error) _spt_tell "$level" "${message}" ;; esac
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
        # The sleep must not hold the output open: it outlives log_watch_stop by up to a second.
        while sleep 1 > /dev/null 2>&1 && grep -q "^PPid:[[:space:]]*${script}\$" "/proc/${me}/status"; do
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
    # Not SIGTERM: a loop that has only just started can still have the traps of this script, and would miss it.
    kill -KILL "${_SPT_WATCH}" 2> /dev/null || true
    wait "${_SPT_WATCH}" 2> /dev/null || true
    _SPT_WATCH=""
}

# ── The screen for a person ───────────────────────────────────────────────
# With spt_screen "$@" before spt_stoppable, a script that a person starts in a terminal gets the screen of the program
# scan_screen.py beside this file, when the image has one. That program runs the script again without a terminal, and
# gives it a pipe, SPT_STEPS, for these. Without the screen they do nothing:
#   log_about TEXT        what works on it. The first message also says that the script can be stopped with a report.
#   log_plan NAME...      the steps to come
#   log_step NAME         a step starts, and the one before has ended
#   log_step_note TEXT    how far it is, or what came of it
#   log_step_end          the last step has ended well, and an error from here on is not about it
#   log_tool_said FILE    what the log of Grype or Syft has besides INFO lines, such as a distribution without support
# log_warn and log_error reach the screen by themselves, unless SPT_STEPS is empty for that call.
# LOG_LEVEL=debug gives the plain lines in a terminal too.
_SPT_SCREEN="${BASH_SOURCE[0]%/*}/scan_screen.py"
spt_screen() {
    [[ -t 1 && -t 2 && -z "${SPT_STEPS:-}" && "${TERM:-dumb}" != dumb && "${LOG_LEVEL:-info}" != [Dd][Ee][Bb][Uu][Gg] ]] || return 0
    [[ -r "${_SPT_SCREEN}" ]] || return 0
    # Python takes a moment to start. A stop before it is ready is ignored there and kept here, and sent until it is heard.
    local child code signaled
    trap "" HUP INT TERM
    python3 -I -S "${_SPT_SCREEN}" bash "$0" "$@" <&0 &
    child=$!
    trap 'signaled=1' HUP INT TERM
    while :; do
        signaled=0 code=0
        wait "${child}" || code=$?
        (( signaled )) || exit "${code}"
        ( for _ in {1..15}; do kill -TERM "${child}" 2> /dev/null || exit 0; sleep 0.2; done ) &
    done
}

_spt_tell() {
    [[ -n "${SPT_STEPS:-}" ]] || return 0
    local text="${2//[$'\n\t']/ }"
    { printf '%s\t%s\n' "$1" "${text}" >&"${SPT_STEPS}"; } 2> /dev/null || true
}
log_about()     { _spt_tell about "$*"; }
log_plan()      { local IFS=$'\x1f'; _spt_tell plan "$*"; }
log_step()      { _spt_tell step "$*"; }
log_step_note() { _spt_tell note "$*"; }
log_step_end()  { _spt_tell end ""; }
# What Grype and Syft say of themselves in a log, without their steps. Syft says for every folder that it has no name.
_tool_said() {
    sed -E '/^\[[0-9]+\] *INFO /d; /WARN no explicit name and version provided/d; s/^\[[0-9]+\] *//; /^[[:space:]]*$/d; 1000q' -- "$1"
}
log_tool_said() {
    [[ -n "${SPT_STEPS:-}" ]] || return 0
    _tool_said "$1" | while IFS= read -r line; do _spt_tell tool "${line}"; done || true
}

# What Grype or Syft may have left out, as options of emit-job-report, one in each line: its own warnings, and settings that
# it takes from the folder that it runs in, which is the target in this image. gaps_of NAME LOG
gaps_of() {
    local name="$1" said count settings
    # What it could not read is in not-scanned.jsonl. Nothing is missing without a cache folder, as with --read-only, or if GRYPE_FAIL_ON_SEVERITY is reached.
    said=$(_tool_said "$2" | sed '/WARN unable to access path=/d; /WARN unable to get filesystem cache /d; /ERROR discovered vulnerabilities at or above the severity threshold/d' | tr -d '\000-\010\013-\037') || true
    if [[ -n "${said}" ]]; then
        count=$(wc -l <<< "${said}")
        said=$(head -n 3 <<< "${said}" | cut -c 1-300 | paste -sd ';' | sed 's/;/; /g')
        printf '%s\n' --gap TOOL_WARNED "${name^} warned, so its result may lack something: ${said}" "${count}"
    fi
    # The first names are enough: a folder can have more than fit in one argument.
    settings=$({ compgen -G ".${name}.*" || true; compgen -G ".${name}/config.*" || true; } | head -n 3 | tr '[:cntrl:]' ' ') || true
    if [[ -n "${settings}" ]]; then
        printf '%s\n' --gap SETTINGS_IN_TARGET "${name^} may take settings from ${settings% } in $(pwd). They can leave out packages and findings" ""
    fi
}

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
        # Standard error whose reader went away. Without this, bash dies in the middle of the EXIT trap.
        trap 'exit 141' PIPE
        return 0
    fi
    local child="" code signaled=0
    # Before the script starts: a signal in between would end only this shell.
    trap 'signaled=1; _spt_end "${child}"' HUP INT TERM
    _SPT_CHILD=1 setsid bash "$0" "$@" <&0 &
    child=$!
    if (( signaled )); then _spt_end "${child}"; fi
    while :; do
        signaled=0 code=0
        wait "${child}" || code=$?
        # A signal ends the wait too, but not the script.
        (( signaled )) || exit "${code}"
    done
}

# End a process group. A program that is just starting can miss the signal, so it comes again every second until the group
# is gone. The script itself ignores it by then.
_spt_end() {
    [[ -n "$1" ]] || return 0
    kill -TERM -- "-$1" 2> /dev/null || kill -TERM "$1" 2> /dev/null || true
    (
        trap - HUP INT TERM
        while sleep 1 && kill -TERM -- "-$1"; do :; done
    ) > /dev/null 2>&1 &
}

# The last thing that a script does: print its job-report.json as one line for the program that started it. Only here, so
# that a scan which is stopped while it writes its report gives one answer. SPT_REPORT=written says that this run wrote it.
SPT_REPORT=""
spt_answer() {
    local tool="$1" code="$2"
    [[ -z "${SPT_STEPS:-}" && ! -t 1 ]] || return 0
    [[ "${SPT_REPORT}" == written ]] && jq -ce . "${ARTIFACTS_DIR}/job-report.json" 2> /dev/null && return 0
    emit-job-report --only-print --tool "${tool}" --status error --extra "exit_code=${code}" \
        --error REPORT_NOT_WRITTEN "The job report could not be written to ${ARTIFACTS_DIR}. Standard error says more" || true
}

# Whether every one of these folders can be written. mkdir -p is content with a folder of another user.
can_write() {
    local folder
    for folder in "$@"; do [[ -w "${folder}" ]] || return 1; done
}

# Convenience: log and exit with error
log_fatal() {
    log_error "$@"
    exit 1
}
