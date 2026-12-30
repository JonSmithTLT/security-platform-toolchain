#!/usr/bin/env bash
# Export a program with a very large global struct, and compare every field and every use with the known answers.
# Usage: qualify-reader-globals.sh IMAGE
set -euo pipefail
umask 077
image=${1:?Give the reader image}
root=$(cd "$(dirname "$0")/../.." && pwd)
fixture="$root/tests/fixtures/global-struct"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/out"
python3.12 "$fixture/build.py" "$work/programs" > "$work/build.log" || { cat "$work/build.log" >&2; exit 1; }
python3.12 "$fixture/oracle.py" "$work/programs" > "$work/oracle.log"

export_one() {
    docker run --rm --pull=never --read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges \
        --tmpfs '/tmp:rw,exec,nosuid,nodev,size=1g' --user "$(id -u):$(id -g)" \
        -v "$work/programs:/programs:ro,z" -v "$work/out:/out:rw,z" "$image" \
        export-verbose "/programs/$1" --output "/out/$1" > "$work/$1.json" 2> "$work/$1.log"
}
score() {
    cat "$work/out/$1/records/"*.jsonl "$work/out/$1/derived/"*.jsonl > "$work/$1.jsonl"
    python3.12 "$fixture/score.py" "$work/programs/oracle-$2.json" "$work/$1.jsonl" "${@:3}" > "$work/$1.score"
}
# State behind a global pointer, with and without symbols. In the stripped one Ghidra itself leaves main out.
gcc -g -O2 -fno-inline -fno-ipa-cp -fno-ipa-sra -fno-optimize-sibling-calls \
    "$root/tests/fixtures/global-access/behind.c" -o "$work/programs/behind"
strip -o "$work/programs/behind-stripped" "$work/programs/behind"
objcopy -O binary -j .rodata "$work/programs/behind-stripped" "$work/rodata"
# Memory that a function fills before or after it saves the address in a global.
gcc -g -O2 -fno-inline -fno-ipa-cp -fno-ipa-sra -fno-ipa-ra -fno-optimize-sibling-calls \
    "$root/tests/fixtures/global-access/saved.c" -o "$work/programs/saved"
# Functions that only read a field in a loop, and one that puts an old value back. Also as one compiler made them.
gcc -g -O2 -fno-inline "$root/tests/fixtures/global-access/writes.c" -o "$work/programs/writes"
gcc -no-pie "$root/tests/fixtures/global-access/writes.s" -o "$work/programs/writes-made"
# Bit fields in unions, which Ghidra can't read a pointer to.
gcc -g -O2 -fno-inline -fno-ipa-cp -fno-ipa-sra "$root/tests/fixtures/global-access/unions.c" -o "$work/programs/unions"
# Uses that are easy to get wrong, in a 32-bit program.
gcc -m32 -g -O2 -ffreestanding -nostdlib -no-pie -fno-pic -Wl,-e,start,--unresolved-symbols=ignore-all \
    "$root/tests/fixtures/global-access/traps.c" -o "$work/programs/traps-32"
# Functions that only a table has, with nothing between them.
{
    for number in {1..20}; do echo "static int call$number(int with) { return with * $number; }"; done
    echo "static int (*const calls[])(int) = {$(printf 'call%s, ' {1..20})};"
    # This one ends with a jump to another function through a pointer.
    echo 'static int (*volatile chosen)(int) = call1;'
    echo 'int through(int with) { return chosen(with); }'
    echo 'int main(int count, char **words) { (void)words; return calls[count % 20](count) + through(count); }'
} > "$work/calls.c"
gcc -O0 -foptimize-sibling-calls "$work/calls.c" -o "$work/calls"
strip -o "$work/programs/calls" "$work/calls"
declare -A running
# Strings and arrays that have a symbol and no type.
gcc -O1 -fno-inline -fno-builtin -ffreestanding -nostdlib -static -no-pie \
    "$root/tests/fixtures/global-access/compiled.c" -o "$work/programs/plain"
for name in gsfix-o0 gsfix-o2 gsfix-o2.sym plain behind behind-stripped saved writes writes-made unions traps-32 calls; do
    export_one "$name" &
    running[$name]=$!
done
for name in "${!running[@]}"; do
    wait "${running[$name]}" || { echo "The export of $name failed" >&2; cat "$work/$name.json" "$work/$name.log" >&2; exit 1; }
    jq -e '.error == null and .data.errors == 0 and .data.derived_errors == 0' "$work/$name.json" > /dev/null
done

# main and gs_fill hand the address of a field to puts and memset. The answers list only what the source shows.
expect='.truncation.ok and .layout.coverage == 1 and .layout.path_accuracy == 1 and .layout.unexpected_rows == 0
    and .values.accuracy == 1 and .accesses.dark == [] and .accesses.pinned == [] and .accesses.recall.value == 1
    and .accesses.data_references.missing == [] and ([.accesses.phantom[].function] - ["main", "gs_fill"]) == []'
for variant in o0 o2; do
    score "gsfix-$variant" "$variant"
    jq -e "$expect" "$work/gsfix-$variant.score" > /dev/null || { cat "$work/gsfix-$variant.score" >&2; exit 1; }
    jq -r --arg name "gsfix-$variant" '"\($name): \(.layout.covered) fields, \(.accesses.recall.hit) of \(.accesses.recall.total) uses"' \
        "$work/gsfix-$variant.score"
done
score gsfix-o2.sym o2 --untyped
jq -e .perfect "$work/gsfix-o2.sym.score" > /dev/null || { cat "$work/gsfix-o2.sym.score" >&2; exit 1; }
# Without types, the offsets are the same, also through a pointer.
jq -es '[.[] | select(.function_name == "gs_apply" and .global_name == "g_cfg" and .access_kind != "addr") | .offset]
    | contains([104, 108, 3606])' "$work/out/gsfix-o2.sym/derived/global_access-00001.jsonl" > /dev/null
jq -es '[.[] | select(.name == "digits") | .rows[]? | [.length, .views[0].value.text]] == [[17, "0123456789abcdef"]]' \
    "$work/out/plain/records/"global_fields-*.jsonl > /dev/null
echo "gsfix-o2.sym: every global has its length and its bytes without debug information"

uses() {
    jq -r "select($2) | .function | ltrimstr(\"function:\")" "$work/out/$1/derived/pointer_access-00001.jsonl" | sort -u
}
port='.way == [] and .offset <= 4 and .offset + .width > 4 and .pointer.address == $at'
at=$(jq -r 'select(.name == "station->port") | .pointer.address' "$work/out/behind/derived/pointer_access-00001.jsonl" | head -n 1)
[[ $(jq -r 'select(.name == "station->port") | .function_name' "$work/out/behind/derived/pointer_access-00001.jsonl" \
    | sort -u | paste -sd ' ') == "by_name reset set_name two_at_once" ]]
[[ $(uses behind '.name == "station->port"') == "$(uses behind-stripped "${port/\$at/\"$at\"}")" ]]
main=$(nm "$work/programs/behind" | awk '$3 == "main" {print $1}')
# Ghidra puts a program without a fixed address at 0x100000.
main=$(printf %08x $((0x$main + 0x100000)))
jq -es --arg main "$main" '[.[] | select(.tags | index("found-by-reader")) | .address] | index($main) != null' \
    "$work/out/behind-stripped/records/"function-*.jsonl > /dev/null
[[ $(jq -r 'select(.block == ".rodata") | .bytes_hex' "$work/out/behind-stripped/records/"memory-*.jsonl | tr -d '\n') \
    == "$(od -An -v -tx1 "$work/rodata" | tr -d ' \n')" ]]
echo "behind-stripped: main, the uses of a field behind a pointer and the bytes of the constants are there"
jq -es '[.[] | select(.access_kind == "write" and .possible) | "\(.function_name) \(.name)"]
    | contains(["defaults settings->port", "limit_to settings->limit", "main settings->name", "after made->count",
        "before_and_after state->mode", "push state->entries->value", "adopt state->settings->port"])
    and (any(. == "one_of_two made->count") | not)' \
    "$work/out/saved/derived/pointer_access-00001.jsonl" > /dev/null
echo "saved: new memory, an argument and a struct in main have the name of the pointer"
# writes-made is from before unlinks.
for name in writes writes-made; do
    jq -es --arg name "$name" '(if $name == "writes" then [["unlinks", 16, false], ["unlinks", 24, false]] else [] end) as $more
        | [.[] | select(.global_name == "g" and (.access_kind | IN("write", "rmw")))
        | [.function_name, (if .offset >= 32 then "name" else .offset end), .possible]] | unique
        == ([["names", "name", false], ["restores", 0, false], ["writes_back", 8, false], ["writes_in_a_loop", 0, false]] + $more | sort)' \
        "$work/out/$name/derived/global_access-00001.jsonl" > /dev/null
    jq -es --arg name "$name" '[.[] | select(.global_name == "g" and (.access_kind | IN("read", "rmw"))) | [.function_name, .offset, .possible]] | unique
        == ([["only_reads", 8, false], ["only_reads", 16, false], ["restores", 0, false], ["restores", 16, false], ["writes_back", 8, false]]
            + if $name == "writes" then [["unlinks", 16, false]] else [] end | sort)' \
        "$work/out/$name/derived/global_access-00001.jsonl" > /dev/null
done
echo "writes: only the functions that write or read a field are listed as doing it"
jq -es '[.[] | select(.offset < 0 and (.others | not)) | [.function_name, .offset, .possible]] | sort
    == [["one_before", -4, false], ["set_flag", -4, false]]' \
    "$work/out/traps-32/derived/pointer_access-00001.jsonl" > /dev/null
jq -es '[.[] | select(.name == "exits") | .cyclomatic_complexity] == [4]' \
    "$work/out/traps-32/records/"function-*.jsonl > /dev/null
jq -es '[.[] | select(.decompiled.way == "whole_union_fields") | {(.name): [.memory.status, (.memory.accesses | map([.kind, .offset]) | unique)]}] | add
    | .pick == ["complete", [["read", 0]]] and .set[0] == "complete" and (.set[1] | index([["write", 0]]) != null)
    and .nested == ["complete", [["read", 0], ["read", 4], ["read", 12], ["read", 13], ["write", 8], ["write", 16]]]
    and .by_global[0] == "complete" and (.by_global[1] | length) == 3 and .none == null' \
    "$work/out/unions/records/"function-*.jsonl > /dev/null
echo "unions: functions that use bit fields of a union have all of their reads and writes"
nm "$work/calls" | awk '$3 ~ /^(call[0-9]+|main|through)$/ {print $1}' | while read -r at; do printf '%08x\n' $((0x$at + 0x100000)); done \
    | sort > "$work/wanted"
[[ $(wc -l < "$work/wanted") == 22 ]]
jq -r .address "$work/out/calls/records/"function-*.jsonl | sort > "$work/found"
[[ -z $(comm -23 "$work/wanted" "$work/found") ]]
echo "traps-32 and calls: places before a pointer, exits and packed functions are right"
