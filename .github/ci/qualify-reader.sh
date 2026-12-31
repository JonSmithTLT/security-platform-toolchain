#!/usr/bin/env bash
# Disposable Linux x86-64 Docker host. The hosted receiver has an independent daemon.
set -euo pipefail
command -v python3.12 > /dev/null || { echo "Install python3.12 first." >&2; exit 1; }
umask 077
root=$PWD
phase=${1:-local}
# What the receiver checks: exports, tools, all of it, or only that the image arrives whole.
part=${2:-all}
case "$part" in all|exports|tools|load) ;; *) exit 2 ;; esac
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
if [[ $part == load ]]; then exit 0; fi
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

echo "Making one verbose export, and comparing its SQLite file with its records"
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

# GitHub runs these two on machines of their own, at the same time.
if [[ $part != tools ]]; then . "$root/.github/ci/qualify-reader-exports.sh"; fi
if [[ $part != exports ]]; then . "$root/.github/ci/qualify-reader-tools.sh"; fi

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
