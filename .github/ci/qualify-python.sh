#!/usr/bin/env bash
# Run on a disposable, single-writer Docker host as the receiving user.
set -euo pipefail
umask 077
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-wheels.XXXXXXXX")
echo "Qualification files: $work"
tag=${work##*/}
export OFFLINE_TAG="${tag,,}" OFFLINE_ENGINE=docker
export OFFLINE_BASE="localhost/spt-input:$OFFLINE_TAG" OFFLINE_PYTHON=docker.io/library/python:3.12-slim

# Connected preparation. Keep the old wheelhouse and any checkout data out of these contexts.
mkdir "$work/base"
cp -R common schemas "$work/base/"
docker build --pull --platform=linux/amd64 -f images/base/Dockerfile -t "$OFFLINE_BASE" "$work/base"
docker pull --platform=linux/amd64 "$OFFLINE_PYTHON"
OFFLINE_BASE_ID=$(docker image inspect --format '{{.Id}}' "$OFFLINE_BASE")
OFFLINE_PYTHON_ID=$(docker image inspect --format '{{.Id}}' "$OFFLINE_PYTHON")
export OFFLINE_BASE_ID OFFLINE_PYTHON_ID
python3.12 -I -m venv "$work/verifier"
export VERIFY_PY="$work/verifier/bin/python"
grep '^packaging==' .github/ci/requirements.txt > "$work/packaging.txt"
"$VERIFY_PY" -I -m pip --isolated --disable-pip-version-check --no-cache-dir install \
    --require-hashes --only-binary=:all: --no-deps -r "$work/packaging.txt"
"$VERIFY_PY" -I -B scripts/fetch_wheel_inputs.py "$work/inputs" --select runtime \
    | tee "$work/inputs.json"
"$VERIFY_PY" -I -B scripts/wheel_delivery.py --source "$work/inputs" \
    --delivery "$work/send" --select runtime | tee "$work/delivery.json"

# Exercise the same preview and apply steps as a recipient. Use the checkout's trusted launcher.
catalog=$(jq -er '.result.sha256' "$work/delivery.json")
WHEEL_PROFILE_SHA256=$(jq -er '.result.profiles.runtime.manifest_sha256' "$work/inputs.json")
export WHEEL_PROFILE_SHA256
cmp scripts/spt "$work/send/spt"
setup=(python3.12 -I -B scripts/spt init "$work/send" --root "$work/installed"
       --sha256 "$catalog" --select runtime-wheels --json)
"${setup[@]}" | tee "$work/preview.json"
plan=$(jq -er '.result.plan_sha256' "$work/preview.json")
"${setup[@]}" --apply "$plan" | tee "$work/installed.json"
python3.12 -I -B scripts/spt status --root "$work/installed" --json | tee "$work/verified.json"
pack=$(jq -er '.result.active["runtime-wheels"].path' "$work/verified.json")
export WHEEL_PROFILE="$pack/profile"
cmp requirements/py312/core-python.lock "$pack/requirements/py312/core-python.lock"

# Reject a wrong parent before tagging anything. A generic engine failure cannot satisfy the control.
if OFFLINE_PYTHON_ID="$OFFLINE_BASE_ID" make -s python-runtime-offline > "$work/rejected.json"; then
    echo "Unexpected acceptance of the wrong CPython image" >&2
    exit 1
fi
jq -e 'if .error.code == "IMAGE_ID" and .error.completed == {} then true
       else error(.error.message // "Wrong rejection stage") end' "$work/rejected.json"
make -s python-runtime-offline | tee "$work/build.json"
python3.12 -I -B scripts/qualify_python_runtime.py --engine docker --build-receipt "$work/build.json" \
    --profile-sha256 "$WHEEL_PROFILE_SHA256" --output "$work/checked" --defer-symbolic \
    | jq -c '{status,stage,error,symbolic,checks:(.checks | keys)}'
