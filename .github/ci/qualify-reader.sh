#!/usr/bin/env bash
# Disposable Linux x86-64 Docker host. The hosted receiver has an independent daemon.
set -euo pipefail
command -v python3.12 > /dev/null || { echo "Install python3.12 first." >&2; exit 1; }
umask 077
root=$PWD
phase=${1:-local}
case "$phase" in
    local)
        work=$(mktemp -d)
        trap 'rm -rf -- "$work"' EXIT
        ;;
    send|receive) work="${RUNNER_TEMP:?}/spt-reader" ;;
    *) exit 2 ;;
esac

if [[ $phase != receive ]]; then
    if [[ $phase == send ]]; then mkdir -m 0700 "$work"; fi
    echo "Checking the selected profile and acquiring its pinned inputs"
    python3.12 -m commands.ghidra_reader.profile plan > "$work/plan.json"
    base=$(jq -er .image "$work/plan.json")
    docker pull "$base" >/dev/null
    base_tag="localhost/spt-tools-base:qualify"
    docker build --pull=false -f images/tools-base/Dockerfile -t "$base_tag" . >/dev/null
    python3.12 -m commands.ghidra_reader.profile fetch "$work/assets" > "$work/fetch.json"
    python3.12 -m commands.ghidra_reader.profile check "$work/assets" > "$work/checked.json"
    echo "Building with networking disabled for build steps"
    python3.12 -m commands.ghidra_reader.build --engine docker --base-image "$base_tag" "$work/assets" > "$work/reader.json"
    tag=$(jq -er .tag "$work/reader.json")
    docker image inspect --format '{{.Id}}' "$tag" > "$work/actual-id"
    docker run --rm --pull=never --read-only --network=none --user "$(id -u):$(id -g)" \
        --tmpfs '/tmp:rw,exec,nosuid,nodev,size=512m' "$tag" doctor > "$work/sent-doctor.json"
    docker image save --output "$work/image.tar" "$tag"
    python3.12 "$root/scripts/image_config_id.py" < "$work/image.tar" > "$work/config-id"
    if [[ $phase == send ]]; then exit 0; fi
else
    [[ $(docker context show) == spt-reader-receiver ]]
    images=$(docker image ls --all --quiet)
    [[ -z $images ]]
fi

cd "$work"
# The image must be the same one after it travelled as a file, although an engine can give it another ID.
tag=$(jq -er .tag reader.json)
docker image load --input image.tar
rm -- image.tar
docker image save "$tag" | python3.12 "$root/scripts/image_config_id.py" | cmp - config-id
image=$(docker image inspect --format '{{.Id}}' "$tag")
printf '%s\n' "$image" > loaded-id
cp "$root"/examples/ghidra-reader/{settings.c,temperature.c} "$root/tests/containers/local_session.py" "$work"

echo "Testing host ownership and reuse across two containers"
python3.12 -B -E -s "$root/scripts/check_runtime_mounts.py" --engine docker --mode host \
    --parent "$work" "$image"

runner=(docker run --rm --pull=never --read-only --network=none
    --cap-drop=ALL --security-opt=no-new-privileges --tmpfs '/tmp:rw,exec,nosuid,nodev,size=512m')
operator="$(id -u):$(id -g)"
"${runner[@]}" --user "$operator" "$image" doctor > "$work/doctor.json"
"${runner[@]}" --user "$operator" "$image" version > "$work/version.json"
jq -es '.[0].status == "ok" and .[0].data_schema == "spt.reader-version/1" and .[0].data == .[1]
    and .[1].diagnostics.default == false and .[1].diagnostics.report == "spt.capture-diagnostic/1"
    and .[1].recovery.default == false and .[1].contracts.functions.continue_with == "next"' \
    "$work/version.json" "$root/commands/ghidra_reader/compatibility.json"

echo "Checking that an unknown user has the Java name with which earlier versions made their projects"
"${runner[@]}" --user 4242:4242 --entrypoint /opt/jdk/bin/java "$image" -XshowSettings:properties -version 2>&1 | grep -E '^ *user\.name = \?$'

echo "Checking a private diagnostic from the installed image without server settings"
mkdir -m 700 "$work/check"
rc=0
"${runner[@]}" --user "$operator" -v "$work/check:/artifacts:rw,Z" "$image" export \
    --repository Weather --path /Indoor --revision 1 --output /artifacts/reading \
    --checkpoint /artifacts/pages --diagnostics /artifacts/attempt.json \
    > "$work/failure.json" 2> "$work/progress.jsonl" || rc=$?
[[ $rc == 1 && ! -e "$work/check/reading" && $(stat -c %a "$work/check/attempt.json") == 600 ]]
jq -es 'length == 1 and .[0].schema == "spt.answer/1" and .[0].status == "error" and .[0].data == null and .[0].error.code == "CONFIG_INVALID"' "$work/failure.json"
jq -es '.[0].schema == "spt.capture-diagnostic/1" and .[0].build_sha256 == .[1].data.build_sha256
    and .[0].publication == "not_attempted" and .[0].events[0].kind == "configuration_invalid"
    and .[0].asked_again == 0 and .[0].cut_lists == 0' \
    "$work/check/attempt.json" "$work/doctor.json"

mkdir "$work/input"
# The checks of the local project compare addresses with nm, which counts from 0 only in such a program.
cc -g -O0 -fPIE -pie -o "$work/input/temperature" "$work/temperature.c"
mount=(-v "$work/input:/sample:ro,Z")

# The runner's UID may equal the image default. A working runtime under
# a different numeric UID must still fail to read the private input.
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
"${runner[@]}" --user "$other:$other" "$image" doctor > "$work/other.json"
"${runner[@]}" --user "$other:$other" "${mount[@]}" --entrypoint /bin/sh "$image" \
    -c 'test -d /sample && test ! -r /sample/temperature'
"${runner[@]}" --user "$operator" "${mount[@]}" "$image" describe /sample/temperature > "$work/result.json"

echo "Checking local batch analyze, allowlisted run-script and server-write guardrails"
mkdir -m 700 "$work/analyze" "$work/scripted" "$work/escape" "$work/scripts" "$work/project"
cat > "$work/scripts/BenignProbe.java" <<'JAVA'
//@category SPT
import ghidra.app.script.GhidraScript;
public class BenignProbe extends GhidraScript {
    @Override
    protected void run() throws Exception {
        println("spt-benign-probe:" + currentProgram.getName());
    }
}
JAVA
probe_sha=$(sha256sum "$work/scripts/BenignProbe.java" | awk '{print $1}')
"${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/analyze:/artifacts:rw,Z" \
    "$image" analyze /sample/temperature --output /artifacts > "$work/analyze.json"
jq -e '.status == "ok" and .data.export_mode == "analyze" and .data.program.analysis == "enabled"
    and .data.program.analysis_timed_out == false' \
    "$work/analyze.json"
for artifact in raw/analyzeHeadless.log normalized/ghidra-export.json reports/ghidra-export-summary.md \
    tool-result.json job-report.json artifact-manifest.json; do
    test -s "$work/analyze/$artifact"
done

if ! "${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/scripted:/artifacts:rw,Z" \
    "$image" run-script /sample/temperature --output /artifacts \
    --script-dir /scripts --post-script BenignProbe.java > "$work/scripted.json"; then
    cat "$work/scripted.json" >&2 || true
    tail -n 80 "$work/scripted/raw/analyzeHeadless.log" >&2 || true
    exit 1
fi
jq -e --arg sha "$probe_sha" \
    '.status == "ok" and .data.export_mode == "run-script" and .data.post_script == "BenignProbe.java" and .data.script_sha256 == $sha' \
    "$work/scripted.json"
grep -q 'spt-benign-probe:temperature' "$work/scripted/raw/analyzeHeadless.log"
sed 's/BenignProbe/Fails/; s/println(.*/throw new IllegalStateException("on purpose");/' \
    "$work/scripts/BenignProbe.java" > "$work/scripts/Fails.java"
mkdir -m 700 "$work/fails"
rc=0
"${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/fails:/artifacts:rw,Z" "$image" run-script /sample/temperature --output /artifacts \
    --script-dir /scripts --post-script Fails.java > "$work/fails.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "BATCH_FAILED" and (.error.message | contains("script failed") and contains("kept-project"))' "$work/fails.json"
# The guide's command: the other script on the kept program, without a new analysis.
"${runner[@]}" --user "$operator" -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/fails:/artifacts:rw,Z" --entrypoint /opt/ghidra/support/analyzeHeadless "$image" \
    /artifacts/kept-project spt-local -process temperature -noanalysis -readOnly \
    -scriptPath /scripts -postScript BenignProbe.java > "$work/again.log" 2>&1 || { tail -n 40 "$work/again.log" >&2; exit 1; }
grep -q 'spt-benign-probe:temperature' "$work/again.log"

# Not the folders of the host: a container can't know them when Docker keeps its files on another disk, as here.
echo "Checking what a person sees in a terminal"
. "$root/.github/ci/see.sh"
mkdir -m 700 "$work/seen"
seen=("${mount[@]}" -v "$work/scripts:/scripts:ro,Z" -v "$work/seen:/artifacts:rw,Z" --tmpfs '/tmp:rw,exec,nosuid,nodev,size=512m' "$image")
functions=$(jq .data.program.function_count "$work/analyze.json")
see analyze 0 "GHIDRA ANALYSIS" "Read the file" "Analyze the program" ANALYZED "$functions functions" "for the processor x86" Results \
    -- "${seen[@]}" analyze /sample/temperature --output /artifacts
see script 0 "GHIDRA SCRIPT" "Run BenignProbe.java" "SCRIPT RAN" "What the script printed" "spt-benign-probe:temperature" \
    -- "${seen[@]}" run-script /sample/temperature --output /artifacts --script-dir /scripts --post-script BenignProbe.java
see script-fails 1 "Run Fails.java" "SCRIPT FAILED" "IllegalStateException: on purpose" "at Fails.run(Fails.java:" \
    -- "${seen[@]}" run-script /sample/temperature --output /artifacts --script-dir /scripts --post-script Fails.java
see export 0 "GHIDRA EXPORT" "Write the records" "Check the records" EXPORTED records Functions Results /x \
    -- "${seen[@]}" export-verbose /sample/temperature --kinds functions --output /artifacts/x
see export-exists 1 "EXPORT NOT FINISHED" TARGET_EXISTS "already exists" \
    -- "${seen[@]}" export-verbose /sample/temperature --kinds functions --output /artifacts/x

echo "Checking the experimental verbose export, its per-function time limit, and kill and resume"
mkdir -m 700 "$work/verbose"
verbose_run=("${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/verbose:/artifacts:rw,Z")
verbose=("$image" export-verbose /sample/temperature --kinds functions)
verbose_failed() {
    cat "$work/$1.json" >&2 || true
    tail -n 80 "$work/verbose/$2/logs/analyzeHeadless.log" >&2 || true
    exit 1
}
if ! "${verbose_run[@]}" "${verbose[@]}" --output /artifacts/functions --heartbeat-seconds 1 \
    > "$work/verbose.json" 2> "$work/verbose.err"; then
    verbose_failed verbose functions
fi
grep '^{' "$work/verbose.err" | jq -es '[.[].data.progress | select(. != null)]
    | (map(.part) | unique) == [1, 2, 3] and any(.[]; .name == "check" and .percent == 100) and all(.[]; .text | length > 0)'
jq -e '.error == null and .data.state == "complete" and .data.errors == 0
    and .data.decompile_errors == 0 and .data.counts.function.total > 0
    and .data.counts.function.complete == .data.counts.function.total' "$work/verbose.json"
[[ $(stat -c %a "$work/verbose/functions/records") == 700
    && $(stat -c %a "$work/verbose/functions/records/function-00001.jsonl") == 600
    && $(stat -c %a "$work/verbose/functions/export.sqlite") == 600
    && ! -e "$work/verbose/functions/project" ]]
# The SQLite file gives the same export back, and answers from its tables as the records do.
jq -e '.data.sqlite == {state: "done", file: "export.sqlite", message: null, old_file: false, moved: null}' "$work/verbose.json"
sqlite_same() {
    rm -rf "$work/back"
    PYTHONPATH=$root python3.12 -B -m commands.ghidra_sqlite json "$work/verbose/$1/export.sqlite" "$work/back"
    cmp "$work/back/manifest.json" "$work/verbose/$1/manifest.json"
    diff -r "$work/back/records" "$work/verbose/$1/records"
}
sqlite_ask() {
    python3.12 -c 'import sqlite3, sys
for row in sqlite3.connect(sys.argv[1]).execute(sys.argv[2]): print(*row, sep="|")' "$work/verbose/$1/export.sqlite" "$2"
}
sqlite_same functions
diff <(sqlite_ask functions "SELECT DISTINCT caller, callee FROM calls" | LC_ALL=C sort) \
    <(jq -r '.name as $caller | .callees[] | "\($caller)|\(.name)"' "$work/verbose/functions/records"/function-*.jsonl | LC_ALL=C sort -u)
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

echo "Checking that check-export names the functions that Ghidra misread without an error, and no other"
gcc -O2 -w -o "$work/input/misread" "$root/tests/containers/misread.c"
if ! "${verbose_run[@]}" "$image" export-verbose /sample/misread --output /artifacts/misread > "$work/verbose-misread.json" 2> /dev/null; then
    verbose_failed verbose-misread misread
fi
jq -e '.data.errors == 0 and .data.timeouts == 0 and .data.decompile_errors == 0' "$work/verbose-misread.json"
"${verbose_run[@]}" "$image" check-export /artifacts/misread --program /sample/misread > "$work/check-misread.json" 2> "$work/check-misread.txt"
jq -e '.status == "partial" and .data.verdict == "gaps" and .data.damage.count == 0
    and ([.data.code.largest_with_problems[].name] | sort) == ["bad_at_end", "bad_at_start", "cut_by_name", "lost_jump", "patched_off"]' \
    "$work/check-misread.json"
grep -q 'HAS GAPS' "$work/check-misread.txt"
# The export says it by itself too, in its result and in check.json. Without --program both checks see the same.
"${verbose_run[@]}" "$image" check-export /artifacts/misread > "$work/check-alone.json" 2> /dev/null
jq -e --slurpfile alone "$work/check-alone.json" --slurpfile kept "$work/verbose/misread/check.json" \
    '(.data.check | .state == "done" and .verdict == "gaps" and .headline == $alone[0].data.headline and .report == "check.json"
     and .functions.unusable == $alone[0].data.code.by_grade.unusable.functions and ($kept[0] | del(.findings)) == $alone[0].data)
    and (.gaps == $alone[0].gaps) and ([.gaps[].message] == [$kept[0].findings[].text])' "$work/verbose-misread.json"

echo "Checking that check-export tells what runs after an exception from a function that was cut"
g++ -O1 -o "$work/input/caught" "$root/tests/containers/caught.cc"
if ! "${verbose_run[@]}" "$image" export-verbose /sample/caught --output /artifacts/caught > "$work/verbose-caught.json" 2> /dev/null; then
    verbose_failed verbose-caught caught
fi
"${verbose_run[@]}" "$image" check-export /artifacts/caught > "$work/check-caught.json" 2> /dev/null
jq -e '.error == null and .data.code.by_grade.good.functions == .data.code.functions
    and ([.data.code.found_by_table.after_exceptions.first[].name] | contains(["catches", "check", "cleans"]))' "$work/check-caught.json"

echo "Checking that functions that Ghidra ends at a switch are exported whole"
unlisted=(-fno-asynchronous-unwind-tables -fno-unwind-tables)
gcc -O2 -w -fstack-protector-strong -o "$work/switches.symbols" "$root/tests/containers/switches.c"
gcc -O2 -w -fstack-protector-strong "${unlisted[@]}" -o "$work/unlisted.symbols" "$root/tests/containers/switches.c"
for name in switches unlisted; do
    strip -o "$work/input/$name" "$work/$name.symbols"
    nm -S "$work/$name.symbols" > "$work/$name.nm"
    if ! "${verbose_run[@]}" "$image" export-verbose "/sample/$name" --output "/artifacts/$name" > "$work/verbose-$name.json" 2> /dev/null; then
        verbose_failed "verbose-$name" "$name"
    fi
    # Each must end where the symbols say, and have the texts of its cases. Ghidra puts a program without a base at 0x100000.
    # by_function must not have more than its own code.
    python3.12 - "$name" "$work/$name.nm" "$work/verbose/$name/records/function-00001.jsonl" <<'PY'
import json, sys
texts = {"by_number": 4, "by_byte": 4, "in_a_loop": 4, "with_default": 4, "two_in_a_row": 8}
known = {row[3]: (0x100000 + int(row[0], 16), int(row[1], 16)) for row in map(str.split, open(sys.argv[2])) if len(row) == 4}
found = {int(row["entry"], 16): row for row in map(json.loads, open(sys.argv[3])) if not row["is_external"]}
for name, (start, size) in known.items():
    if name in texts and sys.argv[1] == "switches" or name == "by_function":
        row = found[start]
        end = max(int(part["end"], 16) for part in row["body"]) + 1
        if end - start != size or len(row["strings"]) != texts.get(name, 0) or ("switch-repaired" in row["tags"]) != (name in texts):
            raise SystemExit(f"{name}: {end - start} of {size} bytes, {len(row['strings'])} texts, tags {row['tags']}")
PY
done

echo "Checking that the C has every case of a switch whose number GCC reads twice"
gcc -O2 -w -o "$work/read_twice.symbols" "$root/tests/containers/read_twice.c"
strip -o "$work/input/read_twice" "$work/read_twice.symbols"
nm "$work/read_twice.symbols" > "$work/read_twice.nm"
if ! "${verbose_run[@]}" "$image" export-verbose /sample/read_twice --output /artifacts/read_twice > "$work/verbose-read-twice.json" 2> /dev/null; then
    verbose_failed verbose-read-twice read_twice
fi
python3.12 "$root/tests/containers/check_read_twice.py" "$work/read_twice.nm" "$work/verbose/read_twice/records/function-00001.jsonl"

# Kill once during the analysis, which keeps nothing. Then stop there, which keeps what Ghidra has. The next run goes on with it,
# and is killed while main is held after some checkpointed records. The last one must give the same records as the clean export
# and must not analyze again.
verbose_kill() {
    docker kill "$killed" > /dev/null
    docker wait "$killed" > /dev/null 2>&1 || true
}
verbose_wait() {
    for _ in $(seq 1 600); do
        if "$@" > /dev/null 2>&1; then return 0; fi
        sleep 0.5
    done
    echo "Timed out waiting for: $*" >&2
    verbose_kill || true
    tail -n 80 "$work/verbose/killed/logs/analyzeHeadless.log" >&2 || true
    exit 1
}
killed=$("${verbose_run[@]}" -d "${verbose[@]}" --output /artifacts/killed)
# Ghidra creates the project as it starts and saves the program only after analysis.
verbose_wait test -f "$work/verbose/killed/project/spt-verbose.gpr"
verbose_kill
jq -e '.state == "analysis" and .parts == [] and .analysis == null' "$work/verbose/killed/checkpoint.json"
touch "$work/killed-once"
killed=$("${verbose_run[@]}" -d "${verbose[@]}" --output /artifacts/killed --resume)
# The project of the killed run goes away first.
verbose_wait test "$work/verbose/killed/project/spt-verbose.gpr" -nt "$work/killed-once"
docker stop -t 120 "$killed" > /dev/null
docker wait "$killed" > /dev/null 2>&1 || true
jq -e '.data.phase == "stopped" and .status == "error" and .error.code == "STOPPED"' "$work/verbose/killed/heartbeat.json"
jq -e '.state == "analyzed" and .parts == [] and .analysis.cut_by == "stop"' "$work/verbose/killed/checkpoint.json"
killed=$("${verbose_run[@]}" -d "${verbose[@]}" --output /artifacts/killed --resume \
    --checkpoint-every 1 --stall-function main)
verbose_wait jq -e '.current.name == "main"' "$work/verbose/killed/.progress.json"
verbose_kill
jq -e '.state == "running" and .done.function > 0 and .analysis.seconds >= 0
    and (.parts | length) == 1' "$work/verbose/killed/checkpoint.json"
test -f "$work/verbose/killed/project/spt-verbose.gpr"
if ! "${verbose_run[@]}" "${verbose[@]}" --output /artifacts/killed --resume \
    > "$work/verbose-resumed.json" 2> /dev/null; then
    verbose_failed verbose-resumed killed
fi
jq -e '.error == null and .data.runs == 4 and .data.timeouts == 0' "$work/verbose-resumed.json"
jq -e '[.runs[].analysis | if . then .cut_by else "none" end] == ["none", "stop", null, "none"]' "$work/verbose/killed/manifest.json"
cmp <(cat "$work"/verbose/functions/records/function-*.jsonl) <(cat "$work"/verbose/killed/records/function-*.jsonl)

echo "Checking the research tools on a local project against nm, objdump and the verbose export"
mkdir -m 700 "$work/local" "$work/local-out"
"${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/local:/project:rw,Z" \
    -v "$work/local-out:/artifacts:rw,Z" "$image" analyze /sample/temperature --output /artifacts \
    --project-dir /project --project-name sample > "$work/local-made.json"
jq -e '.status == "ok" and .data.program.analysis_timed_out == false' "$work/local-made.json"
project_state() (
    cd "$work/local"
    find . -printf '%P %y %m %s %T@\n' | LC_ALL=C sort
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
)
project_state > "$work/local.before"
nm "$work/input/temperature" > "$work/nm.txt"
objdump -h "$work/input/temperature" > "$work/sections.txt"
objdump -d --no-show-raw-insn "$work/input/temperature" > "$work/code.txt"
# A frame inside fahrenheit, and one in main after its call of fahrenheit, as a crash trace has them.
inside=$(awk '$3 == "fahrenheit" {print $1}' "$work/nm.txt")
after=$(awk '/call.*<fahrenheit>/ {getline; sub(":", "", $1); print $1}' "$work/code.txt")
calls=$(jq -nc --arg inside "$(printf '0x%x' $((16#$inside + 4)))" --arg after "0x$after" '[
    ["browse", {path: "/"}],
    ["open_program", {program_path: "/temperature"}],
    ["program_info", {program_id: "HANDLE", detail: "full"}],
    ["find_function", {program_ids: ["HANDLE"]}],
    ["at_address", {frames: [{module: "temperature", offset: $inside}, {module: "temperature", offset: $after}],
                    modules: [{name: "temperature", program_id: "HANDLE"}]}]]')
if ! "${runner[@]}" --user "$operator" -v "$work/local:/project:ro,Z" \
    -v "$work/local_session.py:/run/local_session.py:ro,Z" --entrypoint /opt/reader/bin/python \
    "$image" /run/local_session.py "$calls" > "$work/local-replies.json"; then
    cat "$work/local-replies.json" >&2 || true
    exit 1
fi
project_state | diff "$work/local.before" -
python3.12 -I - "$work" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])


def require(condition, label):
    if not condition:
        raise SystemExit(f"Local project check failed for {label}")


replies = [{"tool": reply["tool"], **reply["answer"]} for reply in json.loads((work / "local-replies.json").read_bytes())]
# The program takes printf from the C library, which is not open.
failed = [(reply["tool"], reply["gaps"], reply["error"]) for reply in replies
          if reply["status"] not in ("ok", "partial") or {gap["code"] for gap in reply["gaps"]} - {"LIBRARY_NOT_OPEN"}]
require(not failed, f"status: {failed}")
replies = {reply["tool"]: reply for reply in replies}
require([row["path"] for row in replies["browse"]["data"]["rows"]] == ["/temperature"], "browse")
source, project = replies["open_program"]["data"]["source"], work / "local"
files = sorted(path for part in ("sample.gpr", "sample.rep/**/*") for path in project.glob(part)
               if path.is_file() and path != project / "sample.rep/projectState")
lines = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(project)}\n" for path in files]
require(source == {
    "project": "sample", "program_path": "/temperature",
    "project_sha256": hashlib.sha256("".join(lines).encode()).hexdigest(),
    "binary_sha256": hashlib.sha256((work / "input/temperature").read_bytes()).hexdigest(),
}, "source")
require(replies["open_program"]["data"]["rows"][0]["analyzed"] is True, "analysis")
info, found, trace = (replies[tool]["data"] for tool in ("program_info", "find_function", "at_address"))
require(all([{key: one[key] for key in source} for one in answer["programs"]] == [source] for answer in (info, found, trace)), "sources")

base = int(info["rows"][0]["image_base"], 16)
loaded = {row["name"]: (int(row["start"], 16) - base, row["size"]) for row in info["rows"][0]["segments"]}
sections = [line.split() for line in (work / "sections.txt").read_text().splitlines() if line.split()[:1]]
sections = {row[1]: (int(row[3], 16), int(row[2], 16)) for row in sections if row[0].isdigit()}
sections = {name: place for name, place in sections.items() if place[0] and place[1]}
require(".text" in sections.keys() & loaded.keys()
        and all(loaded[name] == place for name, place in sections.items() if name in loaded), "segments")

symbols = [line.split() for line in (work / "nm.txt").read_text().splitlines()]
symbols = {row[2]: int(row[0], 16) for row in symbols if len(row) == 3}
rows = [row for row in found["rows"] if not row.get("is_external") and not row.get("is_thunk")]
require({"_start", "fahrenheit", "main"} <= {row["name"] for row in rows}, "function names")
# Ghidra can also find a function that has no symbol.
require(all(row["id"] == f"function:{base + symbols[row['name']]:08x}" for row in rows if row["name"] in symbols),
        "function addresses")
records = [json.loads(line) for part in sorted((work / "verbose/functions/records").glob("function-*.jsonl"))
           for line in part.read_text().splitlines()]
# The export also has Ghidra's placeholder for each import. It has no instruction, and find_function does not list it.
functions = [row for row in records if row["is_external"] or row["instruction_count"]]
counts = info["rows"][0]
require((len(records), len(functions)) == (counts["function_count"], counts["listed_function_count"])
        and replies["find_function"]["next"] is None
        and sorted((row["id"], row["name"]) for row in found["rows"])
        == sorted((row["id"], row["name"]) for row in functions), "function ids")

frames = [(row["name"], row["kind"], int(row["address"], 16) - base) for row in trace["rows"]]
calls = [line.split(":")[0].strip() for line in (work / "code.txt").read_text().splitlines()
         if "call" in line and line.endswith("<fahrenheit>")]
require(frames[0] == ("fahrenheit", "fault", symbols["fahrenheit"] + 4) and frames[1][:2] == ("main", "return")
        and [f"{int(trace['rows'][1]['call']['address'], 16) - base:x}"] == calls, "trace")
print(f"Verified {len(functions)} function ids, {len(sections)} sections and two frames of a local project")
PY

echo "Exporting a local project that a script marked up, without changing it"
cp -R "$work/local" "$work/marked"
cat > "$work/scripts/MarkUp.java" <<'JAVA'
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
public class MarkUp extends GhidraScript {
    @Override
    protected void run() throws Exception {
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            if (function.getName().equals("fahrenheit")) {
                function.setName("named_by_an_agent", SourceType.AI);
            } else if (function.getName().equals("main")) {
                function.setName("named_by_a_person", SourceType.USER_DEFINED);
                function.setComment("The conversion is checked here.");
            }
        }
        // A second program, so that a path is needed.
        state.getProject().getProjectData().getFile("/temperature")
                .copyTo(state.getProject().getProjectData().getRootFolder().createFolder("other"), monitor);
    }
}
JAVA
"${runner[@]}" --user "$operator" -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/marked:/project:rw,Z" --entrypoint /opt/ghidra/support/analyzeHeadless "$image" \
    /project sample -process temperature -noanalysis -scriptPath /scripts -postScript MarkUp.java > "$work/marked.log" 2>&1 \
    && grep -q 'Save succeeded' "$work/marked.log" || { tail -n 40 "$work/marked.log" >&2; exit 1; }
find "$work/marked" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$work/marked.before"
rc=0
"${verbose_run[@]}" -v "$work/marked:/project:ro,Z" "$image" export-verbose --local-project /project \
    --output /artifacts/marked > "$work/marked-refused.json" 2> /dev/null || rc=$?
[[ $rc == 1 && ! -e "$work/verbose/marked" ]]
jq -e '.error | .code == "INVALID_ARGUMENTS" and (.message | endswith("it has /other/temperature, /temperature"))' \
    "$work/marked-refused.json"
if ! "${verbose_run[@]}" -v "$work/marked:/project:ro,Z" "$image" export-verbose --local-project /project \
    --path /temperature --output /artifacts/marked > "$work/verbose-marked.json" 2> /dev/null; then
    verbose_failed verbose-marked marked
fi
find "$work/marked" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | diff "$work/marked.before" -
jq -e --arg sha "$(sha256sum "$work/input/temperature" | cut -d " " -f 1)" '.project.name == "sample"
    and .project.program_path == "/temperature" and .source == null and .identity.analysis == "saved" and .program.sha256 == $sha' \
    "$work/verbose/marked/manifest.json"
names() { jq -r '[.id, .name, .name_source, .comments.function // ""] | join("|")' "$work/verbose/$1/records"/function-*.jsonl; }
marks=$({ diff <(names functions) <(names marked) || true; } | sed -n 's/^\([<>]\) [^|]*|/\1/p' | LC_ALL=C sort)
[[ $marks == "<fahrenheit|IMPORTED|
<main|IMPORTED|
>named_by_a_person|USER_DEFINED|The conversion is checked here.
>named_by_an_agent|AI|" ]] || { echo "Other names or sources than those that were set: $marks" >&2; exit 1; }

echo "Exporting and analyzing the same program from a packed file"
cat > "$work/scripts/Pack.java" <<'JAVA'
import ghidra.app.script.GhidraScript;
import java.io.File;
public class Pack extends GhidraScript {
    @Override
    protected void run() throws Exception {
        currentProgram.getDomainFile().packFile(new File("/packed/Temperature 1.gzf"), monitor);
        // As a program that was not imported from a file. The name of this file has a character that Ghidra's names can't have.
        currentProgram.setExecutableSHA256("unknown");
        end(true);
        currentProgram.getDomainFile().save(monitor);
        currentProgram.getDomainFile().packFile(new File("/packed/no:digest.gzf"), monitor);
    }
}
JAVA
mkdir -m 700 "$work/packed"
"${runner[@]}" --user "$operator" -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/marked:/project:rw,Z" -v "$work/packed:/packed:rw,Z" --entrypoint /opt/ghidra/support/analyzeHeadless "$image" \
    /project sample -process temperature -noanalysis -scriptPath /scripts -postScript Pack.java > "$work/packed.log" 2>&1
[[ -s "$work/packed/no:digest.gzf" ]] || { tail -n 40 "$work/packed.log" >&2; exit 1; }
if ! "${verbose_run[@]}" -v "$work/packed:/packed:ro,Z" "$image" export-verbose "/packed/Temperature 1.gzf" \
    --output /artifacts/packed > "$work/verbose-packed.json" 2> /dev/null; then
    verbose_failed verbose-packed packed
fi
jq -e --arg sha "$(sha256sum "$work/input/temperature" | cut -d " " -f 1)" \
    --arg file "$(sha256sum "$work/packed/Temperature 1.gzf" | cut -d " " -f 1)" '.program.sha256 == $sha
    and .project == {name: "Temperature 1.gzf", program_path: "/Temperature 1", sha256: $file}' "$work/verbose/packed/manifest.json"
diff <(cat "$work/verbose/marked/records"/*.jsonl) <(cat "$work/verbose/packed/records"/*.jsonl)
"${verbose_run[@]}" -v "$work/packed:/packed:ro,Z" "$image" describe "/packed/Temperature 1.gzf" > "$work/described-packed.json"
jq -e --arg sha "$(sha256sum "$work/input/temperature" | cut -d " " -f 1)" '.data | .name == "temperature" and .sha256 == $sha
    and .packed.name == "Temperature 1.gzf"' "$work/described-packed.json"
"${verbose_run[@]}" -v "$work/packed:/packed:ro,Z" "$image" describe "/packed/no:digest.gzf" > "$work/described-packed.json"
jq -e '.data | .name == "temperature" and .sha256 == null and .packed.name == "no:digest.gzf"' "$work/described-packed.json"
if ! "${verbose_run[@]}" -v "$work/packed:/packed:ro,Z" "$image" export-verbose "/packed/no:digest.gzf" \
    --output /artifacts/no-digest > "$work/verbose-no-digest.json" 2> /dev/null; then
    verbose_failed verbose-no-digest no-digest
fi
jq -e '.program.sha256 == null and .project.name == "no:digest.gzf"' "$work/verbose/no-digest/manifest.json"

echo "Checking the tools that trace functions, data and fields against the source of a second program"
mkdir "$work/settings"
mkdir -m 700 "$work/settings/project" "$work/settings/out"
cc -g -O0 -fPIE -pie -o "$work/settings/settings" "$work/settings.c"
"${runner[@]}" --user "$operator" -v "$work/settings/settings:/sample/settings:ro,Z" \
    -v "$work/settings/project:/project:rw,Z" -v "$work/settings/out:/artifacts:rw,Z" \
    "$image" analyze /sample/settings --output /artifacts --project-dir /project \
    --project-name sample > "$work/settings/made.json"
jq -e '.status == "ok" and .data.program.analysis_timed_out == false' "$work/settings/made.json"
nm "$work/settings/settings" > "$work/settings/nm.txt"

echo "Checking that the server's search for the users of a type gives one result at a time"
# Ghidra's own search is second, and shows that the check can find two at once.
cp -R "$work/settings/project" "$work/settings/finder"
cp "$root/tests/containers/CheckTypeFinder.java" "$work"
"${runner[@]}" --user "$operator" -v "$work/settings/finder:/project:rw,Z" \
    -v "$work/CheckTypeFinder.java:/run/CheckTypeFinder.java:ro,Z" --entrypoint /opt/reader/bin/python "$image" -c '
import os
from commands.ghidra_reader import runtime
java = str(runtime.JDK / "bin/java")
os.execv(java, [java, "-XX:ActiveProcessorCount=2", "-Djava.awt.headless=true", "-Duser.home=/tmp", "-cp", runtime.classpath(),
                "/run/CheckTypeFinder.java", "/project", "sample", "/settings", "/DWARF/settings.c/endpoint", "timeout_ms"])
' > "$work/settings/finder.log" 2>&1 || { cat "$work/settings/finder.log" >&2; exit 1; }
sed -n "s/^RESULT //p" "$work/settings/finder.log" | diff - <(
    users=clear_backup,main,raise_backup,read_backup,read_primary
    echo "SptDataTypeReferenceFinder one-at-a-time $users"
    echo "DecompilerDataTypeReferenceFinder together $users") || { cat "$work/settings/finder.log" >&2; exit 1; }

# 61937 is not in the program: the log line has it in the place of the %u.
calls=$(jq -nc '[
    ["open_program", {program_path: "/settings"}],
    ["read_function", {program_id: "HANDLE", functions: ["main"]}],
    ["calls", {program_id: "HANDLE", function: "report", direction: "callers", max_depth: 1}],
    ["references", {program_id: "HANDLE", target: "active"}],
    ["find_string", {program_ids: ["HANDLE"], mode: "line", query: "settings: backup rejected with code 61937"}],
    ["find_global", {program_ids: ["HANDLE"], type: "settings"}],
    ["find_field", {program_ids: ["HANDLE"], query: "timeout_ms"}],
    ["find_type", {program_ids: ["HANDLE"], value: "7421"}],
    ["find_number", {program_id: "HANDLE", value: "60437"}],
    ["read_data", {program_id: "HANDLE", target: "settings"}],
    ["field_accesses", {program_id: "HANDLE", field: "job.owner"}],
    ["field_accesses", {program_id: "HANDLE", field: "settings.backup.timeout_ms"}]]')
if ! "${runner[@]}" --user "$operator" -v "$work/settings/project:/project:ro,Z" \
    -v "$work/local_session.py:/run/local_session.py:ro,Z" --entrypoint /opt/reader/bin/python \
    "$image" /run/local_session.py "$calls" > "$work/settings/replies.json"; then
    cat "$work/settings/replies.json" >&2 || true
    exit 1
fi
python3.12 -I - "$work/settings" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
replies = [{"tool": reply["tool"], **reply["answer"]} for reply in json.loads((work / "replies.json").read_bytes())]
# Some of these tools always say what their method cannot see, so an answer can be partial.
failed = [(reply["tool"], reply["gaps"], reply["error"]) for reply in replies if reply["status"] not in ("ok", "partial")]
if failed:
    raise SystemExit(f"Tracing check failed for status: {failed}")
# Nothing says what malloc returned, so the function is only named.
first = next(reply["data"]["rows"] for reply in replies if reply["tool"] == "field_accesses")
if [(row["function"], row["kind"], row["possible"], row["sites"]) for row in first] != [("new_job", "unknown", True, [])]:
    raise SystemExit(f"Tracing check failed for a field in new memory: {first}")
found, more = ({reply["tool"]: reply[key] for reply in replies} for key in ("data", "next"))
symbols = [line.split() for line in (work / "nm.txt").read_text().splitlines()]
symbols = {row[2]: int(row[0], 16) for row in symbols if len(row) == 3}


def rows(tool, *keys):
    return [tuple(row.get(key) for key in keys) for row in found[tool]["rows"]]


def require(tool, seen, wanted):
    if seen != wanted or more[tool]:
        raise SystemExit(f"Tracing check failed for {tool}: {seen} is not {wanted}. {json.dumps(found[tool])}")


called = {"raise_backup", "store", "report", "read_backup", "read_primary", "clear_backup"}
main, = found["read_function"]["rows"]
require("read_function", {row["name"] for row in main["callees"]}, called)
require("read_function", {name for name in called if f"{name}(" in main["c"]["text"]}, called)
require("calls", rows("calls", "caller", "callee", "kind"), [("main", "report", "call")])
require("references", rows("references", "function", "kind"), [("clear_backup", "read")])
require("find_string", [(row["text"].strip(), [user["name"] for user in row["users"]])
                        for row in found["find_string"]["rows"]],
        [("settings: backup rejected with code %u", ["report"])])
require("find_global", rows("find_global", "name", "size"), [("settings", 52)])
(place,), = rows("find_global", "id")
base = int(place.partition(":")[2], 16) - symbols["settings"]
require("find_field", [(path, int(address, 16) - base - symbols["settings"], elements)
                       for path, address, elements in rows("find_field", "path", "address", "elements")],
        [("settings.primary.timeout_ms", 8, None), ("settings.backup.timeout_ms", 16, None),
         ("settings.peers[].timeout_ms", 24, 4)])
require("find_type", [(row["name"], [member["name"] for member in row["members"]])
                      for row in found["find_type"]["rows"]], [("mode", ["MODE_BUSY"])])
require("find_number", rows("find_number", "function", "kind", "encoding"), [("main", "immediate", "value")])
wanted = {"mode": "7421", "primary.port": "8443", "primary.timeout_ms": "1500", "backup.port": "9443",
          "backup.timeout_ms": "91234"}
for number in range(4):
    wanted |= {f"peers[{number}].port": str(1001 + number), f"peers[{number}].timeout_ms": str(11 + number)}
require("read_data", {path.partition(".")[2]: value.split()[0] for path, value in rows("read_data", "path", "value")},
        wanted)
places = {"clear_backup": ("write", "global-alias"), "main": ("addr", "direct"), "raise_backup": ("rmw", "join"),
          "read_backup": ("read", "direct"), "store": ("write", "join")}
require("field_accesses", sorted(rows("field_accesses", "function", "function_id", "kind", "method")),
        [(name, f"function:{base + symbols[name]:08x}", *how) for name, how in sorted(places.items())])
# The pointer in `active` can change at run time, so this one is not sure.
require("field_accesses", [name for name, possible in rows("field_accesses", "function", "possible") if possible],
        ["clear_backup"])
print(f"Verified {len(replies) - 1} tools against settings.c")
PY

rc=0
"${runner[@]}" --user "$operator" -e GHIDRA_SERVER_HOST=shared.invalid \
    -v "$work/local:/project:ro,Z" "$image" mcp --local-project /project \
    > /dev/null 2> "$work/local-guard.json" < /dev/null || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "SERVER_WRITE_FORBIDDEN"' "$work/local-guard.json"

rc=0
"${runner[@]}" --user "$operator" "${mount[@]}" -v "$work/scripts:/scripts:ro,Z" \
    -v "$work/escape:/artifacts:rw,Z" \
    "$image" run-script /sample/temperature --output /artifacts \
    --script-dir /scripts --post-script ../escape.java > "$work/escape.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.status == "error" and .error.code == "BATCH_FAILED"' "$work/escape.json"

rc=0
"${runner[@]}" --user "$operator" -v "$work/project:/project:rw,Z" \
    "$image" headless --project-dir /project --bind 0.0.0.0 \
    > /dev/null 2> "$work/headless-bind.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "LOCAL_ENDPOINT_ONLY"' "$work/headless-bind.json"

rc=0
"${runner[@]}" --user "$operator" -e GHIDRA_SERVER_HOST=shared.invalid \
    -v "$work/project:/project:rw,Z" "$image" headless --project-dir /project \
    > /dev/null 2> "$work/headless-guard.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "SERVER_WRITE_FORBIDDEN"' "$work/headless-guard.json"

rc=0
"${runner[@]}" --user "$operator" -e GHIDRA_SERVER_HOST=shared.invalid \
    "$image" bridge > /dev/null 2> "$work/bridge-guard.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "SERVER_WRITE_FORBIDDEN"' "$work/bridge-guard.json"

rc=0
"${runner[@]}" --user "$operator" \
    "$image" bridge --url http://10.0.0.1:8089 > /dev/null 2> "$work/bridge-loopback.json" || rc=$?
[[ $rc == 1 ]]
jq -e '.error.code == "LOCAL_ENDPOINT_ONLY"' "$work/bridge-loopback.json"

python3.12 -I - "$work" "$other" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

work = Path(sys.argv[1])


def read(name):
    return json.loads((work / (name + ".json")).read_bytes())


def require(condition, label):
    if not condition:
        raise SystemExit(f"Reader check failed for {label}")


reader = read("reader")
doctor = read("doctor")
result = read("result")
actual_id = (work / "actual-id").read_text().strip().removeprefix("sha256:")
require(reader["image_id"].removeprefix("sha256:") == actual_id, "image ID")
require(doctor["status"] == "ok" and result["status"] == "ok", "doctor and sample status")
identity = doctor["data"]
require(doctor == read("sent-doctor"), "transferred doctor")
for stage in ("plan", "fetch", "checked", "reader"):
    require(read(stage)["profile_sha256"] == identity["profile_sha256"], f"{stage} profile")
require(reader["tag"].endswith(":" + identity["build_sha256"][:24]), "build fingerprint")
require((identity["uid"], identity["gid"]) == (os.getuid(), os.getgid()), "operator identity")
alternate = read("other")
require(alternate["status"] == "ok", "alternate numeric user")
require((alternate["data"]["uid"], alternate["data"]["gid"]) == (int(sys.argv[2]),) * 2, "alternate IDs")
sample = result["data"]
require(sample["name"] == "temperature" and sample["processor"] == "x86", "sample name and processor")
require(sample["analysis"] == "disabled", "import mode")
require(sample["sha256"] == hashlib.sha256((work / "input/temperature").read_bytes()).hexdigest(), "sample digest")
print("Verified the sender ID, transferred image configuration, release profile, build fingerprint, runtime identity and local import")
PY
echo "Reading every answer that was kept with the one reader"
python3.12 -I "$root/tests/one_reader.py" "$work"
