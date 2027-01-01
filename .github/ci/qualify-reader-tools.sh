# shellcheck shell=bash
# shellcheck disable=SC2154
# The checks of the other commands, of check-export, of an export that is killed, and of the tools for agents.
# qualify-reader.sh reads this file in, after it has loaded the image and made one good export.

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
see analyze 0 "GHIDRA ANALYSIS" "Load the program into Ghidra" "Analyze the program" ANALYZED "$functions functions" "for the processor x86" Results \
    -- "${seen[@]}" analyze /sample/temperature --output /artifacts
see script 0 "GHIDRA SCRIPT" "Run BenignProbe.java" "SCRIPT RAN" "What the script printed" "spt-benign-probe:temperature" \
    -- "${seen[@]}" run-script /sample/temperature --output /artifacts --script-dir /scripts --post-script BenignProbe.java
see script-fails 1 "Run Fails.java" "SCRIPT FAILED" "IllegalStateException: on purpose" "at Fails.run(Fails.java:" \
    -- "${seen[@]}" run-script /sample/temperature --output /artifacts --script-dir /scripts --post-script Fails.java
see export 0 "GHIDRA EXPORT" "Decompile the functions" "Check the saved files for damage" EXPORTED records Functions Results /x \
    -- "${seen[@]}" export-verbose /sample/temperature --kinds functions --output /artifacts/x
see export-exists 1 "EXPORT NOT FINISHED" TARGET_EXISTS "already exists" \
    -- "${seen[@]}" export-verbose /sample/temperature --kinds functions --output /artifacts/x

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

echo "Checking that an export that was killed goes on, and ends as a whole one"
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
    cd "$work/local" || exit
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
# What the program file says of itself comes from the copy that Ghidra keeps of it, and is the same as from the file.
for form in functions marked packed; do jq -S .program.facts "$work/verbose/$form/manifest.json" > "$work/facts-$form"; done
diff "$work/facts-functions" "$work/facts-marked"
diff "$work/facts-functions" "$work/facts-packed"
jq -e '.languages.names == ["C"] and .stripped == false and (.debug_info | .in_file and .used and (.elsewhere | not))' "$work/facts-packed"
# Debug info that the build keeps in files of its own. Ghidra takes nothing of it, and the export says that.
(cd "$work" && cc -g -gsplit-dwarf -O0 -o input/split temperature.c)
if ! "${verbose_run[@]}" "$image" export-verbose /sample/split --kinds functions --output /artifacts/split > "$work/verbose-split.json" 2> /dev/null; then
    verbose_failed verbose-split split
fi
jq -e '.program.facts.debug_info | .in_file and .elsewhere and .used == false' "$work/verbose/split/manifest.json"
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
