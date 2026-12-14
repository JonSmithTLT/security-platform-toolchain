#!/usr/bin/env bash
# Run on a disposable Linux Docker runner with a local daemon and CPython 3.11.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

echo "Checking the selected profile and acquiring its pinned inputs"
python3.11 -m commands.ghidra_reader.profile plan > "$work/plan.json"
base=$(python3.11 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image"])' "$work/plan.json")
docker pull "$base" >/dev/null
python3.11 -m commands.ghidra_reader.profile fetch "$work/assets" > "$work/fetch.json"
python3.11 -m commands.ghidra_reader.profile check "$work/assets" > "$work/checked.json"
echo "Building with networking disabled for build steps"
python3.11 -m commands.ghidra_reader.build --engine docker "$work/assets" > "$work/reader.json"
image=$(python3.11 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag"])' "$work/reader.json")
docker image inspect --format '{{.Id}}' "$image" > "$work/actual-id"

echo "Testing host ownership and reuse across two containers"
python3.11 scripts/check_runtime_mounts.py --engine docker --mode host --parent "$work" "$image"

runner=(docker run --rm --pull=never --read-only --network=none
    --cap-drop=ALL --security-opt=no-new-privileges --tmpfs '/tmp:rw,exec,nosuid,nodev,size=512m')
operator="$(id -u):$(id -g)"
"${runner[@]}" --user "$operator" "$image" doctor > "$work/doctor.json"
mkdir "$work/input"
cc -g -O0 -o "$work/input/temperature" examples/ghidra-reader/temperature.c
mount=(-v "$work/input:/sample:ro,Z")

# The runner's UID may equal the image default. A working runtime under
# a different numeric UID must still fail to read the private input.
other=12345
if [[ $(id -u) == "$other" ]]; then other=12346; fi
"${runner[@]}" --user "$other:$other" "$image" doctor > "$work/other.json"
"${runner[@]}" --user "$other:$other" "${mount[@]}" --entrypoint /bin/sh "$image" \
    -c 'test -d /sample && test ! -r /sample/temperature'
"${runner[@]}" --user "$operator" "${mount[@]}" "$image" describe /sample/temperature > "$work/result.json"

python3.11 -I - "$work" "$other" <<'PY'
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
identity = doctor["result"]
for stage in ("plan", "fetch", "checked", "reader"):
    require(read(stage)["profile_sha256"] == identity["profile_sha256"], f"{stage} profile")
require(reader["tag"].endswith(":" + identity["build_sha256"][:24]), "build fingerprint")
require((identity["uid"], identity["gid"]) == (os.getuid(), os.getgid()), "operator identity")
alternate = read("other")
require(alternate["status"] == "ok", "alternate numeric user")
require((alternate["result"]["uid"], alternate["result"]["gid"]) == (int(sys.argv[2]),) * 2, "alternate IDs")
sample = result["result"]
require(sample["name"] == "temperature" and sample["processor"] == "x86", "sample name and processor")
require(sample["analysis"] == "disabled", "import mode")
require(sample["sha256"] == hashlib.sha256((work / "input/temperature").read_bytes()).hexdigest(), "sample digest")
print("Verified the image ID, release profile, build fingerprint, runtime identity and local import")
PY
