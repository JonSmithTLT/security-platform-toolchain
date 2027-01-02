#!/usr/bin/env bash
# Every form of a string in the shell. This "comment" has none.
# shellcheck disable=SC1011,SC2006,SC2050,SC2154  # Forms that a script can have, good or not
source "${RUN}/say.sh"
name="an assignment"
say "$name"
say "plain"
say 'single, $no value'
say "a \"quoted\" word, a back\\slash, \n stays"
say $'first line\nsecond line, a\ttab, it\'s'
say $"translated"
say "over
two lines"
say "Hello $value, ${value} and $(printf '%s' "$value")"
say "from $(say_to_file "the depot")."
say "a"'b'c
say "$value"/file
say --depot="north side"
say "${unset:-"a default"}"
: "${name%$' assignment'}"
[[ "x1" =~ ^"x"[0-9]$ ]] && say "matched"
say ""
say "  "
say "$value"
say "goes on \
after a backslash"
say_input <<EOF
usage: $value [--depot NAME]
  "quotes" stay, \$this too

EOF
say_input <<'EOF'
no $value here
EOF
say_input <<-EOF
	tabs go
	EOF
case $name in "an assignment") say "in a case" ;; esac
list=("first item" 'second item')
say "${list[1]}"
say "$(cat <<< "a here string")"
say "from `say_to_file "backticks"`."
: "$1" "$((1 + 1))" "number $((1 + 1))"
f() { local inner="in a function"; say "$inner"; }
f
echo plain words without quotes > /dev/null
