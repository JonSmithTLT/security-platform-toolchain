# shellcheck shell=bash
# Prints what the shell passes on. A value prints as {}.
exec 3>&1
value='{}'
say() { printf '%s\x1e' "$1" >&3; }
say_to_file() { say "$1"; printf %s "$value"; }
say_input() { cat >&3; printf '\x1e' >&3; }
