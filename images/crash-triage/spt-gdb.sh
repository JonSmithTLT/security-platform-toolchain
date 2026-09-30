#!/usr/bin/env bash
set -euo pipefail

ui="${GDB_UI:-none}"
if [[ "${1:-}" == "--ui" ]]; then
    ui="${2:-}"
    shift 2
fi

: "${XDG_CACHE_HOME:=/tmp/spt-gdb-cache}"
: "${DEBUGINFOD_URLS:=}"
: "${TERM:=xterm}"
export XDG_CACHE_HOME DEBUGINFOD_URLS TERM
mkdir -p "${XDG_CACHE_HOME}"

case "${ui}" in
    none|"")
        exec gdb-multiarch "$@"
        ;;
    gef)
        exec gdb-multiarch -iex "source /opt/gef.py" "$@"
        ;;
    pwndbg)
        exec /opt/pwndbg/bin/pwndbg "$@"
        ;;
    *)
        printf 'unsupported GDB_UI: %s\n' "${ui}" >&2
        printf 'expected one of: none, gef, pwndbg\n' >&2
        exit 2
        ;;
esac
