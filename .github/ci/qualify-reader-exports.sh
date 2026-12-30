# shellcheck shell=bash
# shellcheck disable=SC2154
# The checks of whole exports: cores, blank and slow functions, little room, and filling gaps.
# qualify-reader.sh reads this file in, after it has loaded the image and made one good export.

# The linker of Rocky 8 puts constants into the segment of the code, so .rodata can be executed there. That must not change
# which text goes to which call, what reads a table, or how much of the code is in functions.
cat > "$work/lamp.c" <<'C'
#include <stdio.h>
static const unsigned char marks[256] = {['a'] = 1, ['e'] = 2, ['i'] = 3};
__attribute__((noinline)) void warn(const char *text) { fputs(text, stderr); }
__attribute__((noinline)) int count(const char *s) { int n = 0; while (*s) n += marks[(unsigned char)*s++]; return n; }
int main(int c, char **v) {
    if (c > 3) warn("too many lamps\n"); else if (c == 2) warn("the lamp is broken\n");
    printf("%d lamps\n", count(v[0]));
    return 0;
}
C
for layout in noseparate-code separate-code; do
    cc -g -O1 -U_FORTIFY_SOURCE -no-pie -Wl,-z,"$layout" -o "$work/input/lamp" "$work/lamp.c"
    if ! "${verbose_run[@]}" "$image" export-verbose /sample/lamp --output "/artifacts/$layout" > "$work/lamp.json" 2> "$work/lamp.err"; then
        verbose_failed lamp "$layout"
    fi
    diff <(sqlite_ask "$layout" "SELECT rtrim(message, char(10)), function, handed_to FROM messages" | LC_ALL=C sort) - <<'TEXT'
%d lamps|main|printf
the lamp is broken|main|warn
too many lamps|main|warn
TEXT
    jq -es 'map(select(.function_name == "count" and .global_name == "marks") | .access_kind) == ["read"]' \
        "$work/verbose/$layout/derived"/global_access-*.jsonl
    jq -r '[.function_name, .access_kind, (.global_name // "" | sub("_[0-9a-f]{8}$"; ""))] | @tsv' "$work/verbose/$layout/derived"/global_access-*.jsonl \
        | LC_ALL=C sort > "$work/$layout.uses"   # An address in a name differs.
    jq -e '.data.check.percent_of_code == 100 and ([.gaps[].code] | index("LOOSE_CODE") | not)' "$work/lamp.json"
done
jq -e '[.program.memory_blocks[] | select(.name == ".rodata") | .execute] == [true]' "$work/verbose/noseparate-code/manifest.json"
diff "$work/noseparate-code.uses" "$work/separate-code.uses"
# A larger program, because each step of the analysis of a small one can end between two looks at it. The progress names
# Ghidra's own steps, with a percentage where Ghidra has one. The analysis is cut, and the export still ends well.
cp /bin/bash "$work/input/larger"
if ! "${verbose_run[@]}" "$image" export-verbose /sample/larger --kinds memory --output /artifacts/larger --no-sqlite \
    --heartbeat-seconds 1 --analysis-seconds 15 > "$work/larger.json" 2> "$work/larger.err"; then
    verbose_failed larger larger
fi
grep '^{' "$work/larger.err" | jq -es '[.[].data.progress | select(. != null and .name == "analyze")]
    | any(.[]; .detail != null and .step_seconds >= 0 and .part_limit_seconds == 15)
    and any(.[]; .percent != null and .percent <= 100) and any(.[]; .functions_found > 0)'
jq -e '.data.state == "complete" and .data.analysis_timed_out' "$work/larger.json"
# analyze says the same while it works, and its result says why the analysis is not whole.
mkdir -m 700 "$work/larger-out"
"${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/larger-out:/artifacts:rw,Z" "$image" analyze /sample/larger \
    --output /artifacts --timeout 15 > "$work/larger-analyze.json" 2> "$work/larger-analyze.err"
grep '^{' "$work/larger-analyze.err" | jq -es '[.[].data.progress] | all(.[]; .part == 1 and .parts == 1 and .part_limit_seconds == 15)'
jq -e '.status == "partial" and .gaps[0].code == "ANALYSIS_CUT"
    and (.data.program | .analysis_timed_out and .analysis_cut_by == "time" and .function_count > 0)' "$work/larger-analyze.json"
# The export must not depend on the number of cores. This program has a few hundred functions.
cp /bin/ls "$work/input/several"
for cores in 1 4; do
    "${verbose_run[@]}" "$image" export-verbose /sample/several --cores "$cores" --output "/artifacts/cores-$cores" \
        > "$work/cores-$cores.json" 2> "$work/cores-$cores.err" &
done
wait
for cores in 1 4; do
    jq -e '.data.state == "complete" and .data.errors == 0 and .data.counts.function.total > 100' "$work/cores-$cores.json" \
        || verbose_failed "cores-$cores" "cores-$cores"
done
[[ $(jq .options.cores "$work/verbose/cores-1/manifest.json") == 1 && $(jq .options.cores "$work/verbose/cores-4/manifest.json") -gt 1 ]]
diff -r "$work/verbose/cores-1/records" "$work/verbose/cores-4/records"
diff -r "$work/verbose/cores-1/derived" "$work/verbose/cores-4/derived"
# Ghidra takes nearly all of `hidden` for code that never runs, and calls the blank rest a success. The export must bring
# the code back by itself. `broken` has bytes that are no instruction. No way helps there, so the export must say it.
{
    echo 'const int enabled = 0; int g[8]; __attribute__((noinline)) void use(int a) { g[a & 7] ^= a; }'
    echo '__attribute__((noinline)) int hidden(int x) { if (*(volatile const int *)&enabled) {'
    for n in $(seq 40); do echo "g[$((n % 8))] += x * $((n + 2)); use(g[$((n % 8))]);"; done
    echo '} return 0; }'
    echo '__attribute__((noinline)) int broken(int x) { g[1] = x; if (x > 3) { __asm__(".byte 0x06,0x07,0x0e"); } return g[2]; }'
    # As `hidden`, but the code starts with instructions that do nothing, so Ghidra names the address behind them. In
    # `shifted` Ghidra removes only a part of what an instruction does. Nothing is missing there, so it is not listed.
    echo '__asm__(".text\n.type marked,@function\nmarked: xor %eax,%eax\n test %eax,%eax\n jnz 1f\n movl $7,(%rdi)\n ret\n"'
    echo '"1: endbr64\n nop\n"'
    for n in $(seq 12); do echo "\"movl \$$n,$((n * 4))(%rdi)\\n\""; done
    echo '"ret\n.size marked,.-marked\n.type shifted,@function\nshifted: movdqu (%rdi),%xmm0\n pslldq $4,%xmm0\n movdqu %xmm0,(%rdi)\n"'
    echo '"xor %eax,%eax\n test %eax,%eax\n cmovne %edi,%eax\n"'
    for n in $(seq 4 15); do echo "\"movl \$$n,$((n * 4))(%rdi)\\n\""; done
    echo '"ret\n.size shifted,.-shifted\n"); void marked(int *); void shifted(int *);'
    # A name as GCC makes them. The C has split_part_0 for it, so main's call of it is not missing.
    echo '__attribute__((noinline)) int split(int) __asm__("split.part.0"); int split(int x) { g[3] += x; return g[4]; }'
    echo 'int main(int c, char **v) {'
    echo '    int a[16] = {c}; marked(a); shifted(a); return hidden(c) + broken(c) + split(c) + a[c & 15]; }'
} > "$work/blank.c"
cc -O1 -o "$work/input/blank" "$work/blank.c"
if ! "${verbose_run[@]}" "$image" export-verbose /sample/blank --output /artifacts/blank > "$work/blank.json" 2> "$work/blank.err"; then
    verbose_failed blank blank
fi
jq -es 'map(select(.name == "hidden") | .decompiled) | length == 1 and .[0].way == "keep_unreachable"
    and (.[0].c | [scan("use\\(")] | length == 40)' "$work/verbose/blank/records/function-00001.jsonl"
jq -es 'map(select(.name == "marked") | .decompiled) | length == 1 and .[0].way == "keep_unreachable"
    and (.[0].c | contains("= 0xc;"))' "$work/verbose/blank/records/function-00001.jsonl"
jq -es 'map(select(.name == "shifted") | .decompiled) | length == 1 and (.[0].c | contains("Removing unreachable block"))
    and (.[0] | has("tried") | not)' "$work/verbose/blank/records/function-00001.jsonl"
jq -e '.untrusted_c | map([.name, .grade, .reasons]) | sort == [["broken", "partial", ["bad_instructions"]],
    ["hidden", "partial", ["kept_code"]], ["marked", "partial", ["kept_code"]]]' "$work/verbose/blank/manifest.json"
jq -e '.data.unusable_c == 0 and .data.partial_c == 3' "$work/blank.json"
# The same when `hidden` is the first and only function of a run. It must get its own time limit.
if ! "${verbose_run[@]}" "$image" export-verbose /sample/blank --output /artifacts/late --function-seconds 2 --stall-function hidden \
    > "$work/late.json" 2> /dev/null; then
    verbose_failed late late
fi
jq -e '.data.timeouts == 1' "$work/late.json"
"${verbose_run[@]}" "$image" export-verbose --output /artifacts/late --fill-gaps > "$work/late-filled.json" 2> /dev/null \
    || verbose_failed late-filled late
diff -r "$work/verbose/blank/records" "$work/verbose/late/records"
# The same in one run, which tries the slow function again by itself. The stall holds it only the first time.
"${verbose_run[@]}" "$image" export-verbose /sample/blank --output /artifacts/retried --function-seconds 4 --stall-function hidden \
    --retry-slow > "$work/retried.json" 2> "$work/retried.err" || verbose_failed retried retried
jq -e '.data | .timeouts == 0 and .retry_error == null and .fill_gaps == null' "$work/retried.json"
jq -e '.runs[-1].gaps | .items >= 1 and .filled == .items and .limit_seconds == 20' "$work/verbose/retried/manifest.json"
# The check that stays is the one from after the retry.
jq -e --slurpfile kept "$work/verbose/retried/check.json" '.data.check | .state == "done" and .functions.timed_out == 0
    and .headline == $kept[0].headline' "$work/retried.json"
jq -es 'map(select(.data.phase == "finished")) | length == 1' <(grep '^{' "$work/retried.err")
diff -r "$work/verbose/blank/records" "$work/verbose/retried/records"
# The same with a /tmp that is too small, so that Ghidra's temporary files go beside the export. None may stay there.
small_tmp=("${verbose_run[@]/size=[0-9]*[mg]/size=64m}")
"${small_tmp[@]}" "$image" export-verbose /sample/blank --output "/artifacts/small tmp" > "$work/small.json" 2> /dev/null \
    || verbose_failed small "small tmp"
diff -r "$work/verbose/blank/records" "$work/verbose/small tmp/records"
[[ -z $(find "$work/verbose" -maxdepth 1 -name 'spt-scratch-*') ]]
# A disk without room for the finished analysis. The export says so and waits. Then the file that fills the disk goes away.
small=$(docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=size=40m,mode=1777)
waiting=spt-verbose-room-$$
docker run -d --name "$waiting" --user "$operator" --network none --read-only --cap-drop ALL --tmpfs /tmp:rw,exec,size=1g \
    "${mount[@]}" -v "$small:/artifacts" --entrypoint /bin/sh "$image" -c \
    'head -c 36M /dev/zero > /artifacts/filler && exec /opt/reader/bin/python -m commands.ghidra_reader export-verbose \
     /sample/larger --kinds memory --analysis-seconds 15 --heartbeat-seconds 1 --output /artifacts/x' > /dev/null
room=0
for _ in $(seq 1 240); do
    docker logs "$waiting" > "$work/room.json" 2> "$work/room.err"
    if grep -q '"name":"room"' "$work/room.err"; then room=1; break; fi
    [[ $(docker inspect -f '{{.State.Running}}' "$waiting") == true ]] || break
    sleep 1
done
docker exec "$waiting" rm /artifacts/filler || true
code=$(timeout 300 docker wait "$waiting") || code=late
docker logs "$waiting" > "$work/room.json" 2> "$work/room.err"
docker rm -f "$waiting" > /dev/null
docker volume rm "$small" > /dev/null
if [[ $room != 1 || $code != 0 ]]; then tail -n 5 "$work/room.err" "$work/room.json" >&2; exit 1; fi
jq -e '.data.state == "complete" and .data.errors == 0' "$work/room.json"
if ! "${verbose_run[@]}" "${verbose[@]}" --output /artifacts/slow --function-seconds 2 --stall-function main \
    > "$work/verbose-slow.json" 2> /dev/null; then
    verbose_failed verbose-slow slow
fi
jq -e '.status == "partial" and .data.timeouts == 1 and .data.counts.function.timed_out == 1' \
    "$work/verbose-slow.json"
jq -e '[.timeouts[] | [.name, .stage]] == [["main", "stall"]]' "$work/verbose/slow/manifest.json"
# The same export as its SQLite file and the saved analysis alone. The check says what it says of the JSON, and filling works.
mkdir -m 700 "$work/verbose/file"
cp -a "$work/verbose/slow/export.sqlite" "$work/verbose/slow/export.sqlite.sha256" "$work/verbose/slow/project" "$work/verbose/file/"
(cd "$work/verbose/file" && sha256sum --strict --quiet -c export.sqlite.sha256)
for form in slow file; do
    "${verbose_run[@]}" "$image" check-export "/artifacts/$form" > "$work/check-$form.json" 2> /dev/null || true
done
snapshot=$(sha256sum < "$work/verbose/slow/manifest.json" | cut -d' ' -f1)
jq -e --arg snapshot "$snapshot" '.data.source | .form == "json" and .snapshot == $snapshot and .other == null' "$work/check-slow.json"
jq -e --arg snapshot "$snapshot" '.data.source | .form == "sqlite" and .snapshot == $snapshot and .other == null' "$work/check-file.json"
diff <(jq -S '.data | del(.source, .folder, .next)' "$work/check-slow.json") <(jq -S '.data | del(.source, .folder, .next)' "$work/check-file.json")
if ! "${verbose_run[@]}" "$image" export-verbose --output /artifacts/file --fill-gaps > "$work/file-filled.json" 2> /dev/null; then
    verbose_failed file-filled file
fi
jq -e '.data.timeouts == 0 and .data.sqlite.state == "done"' "$work/file-filled.json"
sqlite_same file
diff -r "$work/verbose/functions/records" "$work/verbose/file/records"
# Only that function again. The other records may not change, and the export must be the one without a gap.
[[ -f $work/verbose/slow/project/spt-verbose.gpr ]]
if ! "${verbose_run[@]}" "$image" export-verbose --output /artifacts/slow --fill-gaps > "$work/verbose-filled.json" 2> /dev/null; then
    verbose_failed verbose-filled slow
fi
jq -e '.data.timeouts == 0 and .data.fill_gaps == null' "$work/verbose-filled.json"
jq -e '.runs[-1].gaps == {items: 1, filled: 1, timed_out: 0, out_of_memory: 0, limit_seconds: 120}' "$work/verbose/slow/manifest.json"
[[ ! -e $work/verbose/slow/project && ! -e $work/verbose/slow/gaps ]]
# The SQLite file has what was filled, and that it was missing before.
sqlite_same slow
[[ $(sqlite_ask slow "SELECT (SELECT count(*) FROM gap), (SELECT group_concat(new_name || ' ' || what) FROM change)") == "0|main changed" ]]
diff -r "$work/verbose/functions/records" "$work/verbose/slow/records"
