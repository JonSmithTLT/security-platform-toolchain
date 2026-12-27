#!/usr/bin/env bash
# For the qualify scripts, which read it with ".".

# see NAME EXPECTED_EXIT TEXT... -- DOCKER_ARGUMENT... COMMAND: run it in a terminal, as a person does. The screen must
# have these texts, in this order.
see() {
    local name=$1 expected=$2 texts=() shown rest text rc=0
    shift 2
    while [[ $1 != -- ]]; do texts+=("$1"); shift; done
    shift
    shown=$(docker run --rm -t --pull=never --network=none --user "$(id -u):$(id -g)" --read-only --tmpfs /tmp \
        --cap-drop=ALL --security-opt=no-new-privileges "$@") || rc=$?
    # Without the colors, and with one space between words.
    shown=$(sed -E 's/\x1b\[[0-9;?]*[A-Za-z]//g; s/\r//g; s/ +/ /g' <<< "$shown")
    # A long path can put a sentence on two lines.
    rest=$(tr -s '\n ' ' ' <<< "$shown")
    for text in "${texts[@]}"; do
        [[ $rest == *"$text"* ]] || { printf 'FAIL %s: "%s" is not on the screen, or not in this order:\n%s\n' "$name" "$text" "$shown" >&2; exit 1; }
        rest=${rest#*"$text"}
    done
    [[ $rc == "$expected" ]] || { printf 'FAIL %s: expected exit %s, got %s:\n%s\n' "$name" "$expected" "$rc" "$shown" >&2; exit 1; }
    echo "PASS $name: exit $rc, and a terminal shows the result"
}

# facts NAME EXIT DATA_SCHEMA ANSWER REPORT: what a scan told a program on standard output (ANSWER) must be one line, the
# same as its job-report.json (REPORT), and say what the exit code says. Prints its facts for the checks: its data, its
# `gaps`, and as `reason` the message of its error.
facts() {
    if [[ $(wc -l < "$4") != 1 ]] || ! jq -e -s --argjson rc "$2" --arg schema "$3" '
            .[0] as $told | select($told == .[1]) | $told
            | select(.schema == "spt.answer/1" and .data_schema == $schema and .next == null and .data.job.exit_code == $rc
                and (.error == null) == ($rc != 20)
                and .status == (if $rc == 20 then "error" elif .gaps == [] then "ok" else "partial" end))
            | .data + {gaps: .gaps, reason: .error.message}' "$4" "$5"; then
        printf 'FAIL %s: these are not the same answer, or not one for exit %s:\n%s\n%s\n' "$1" "$2" "$(< "$4")" "$(< "$5")" >&2
        return 1
    fi
}
