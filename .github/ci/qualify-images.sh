#!/usr/bin/env bash
# Run from the repository root on a disposable Linux Docker host.
set -euo pipefail
umask 077
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-check.XXXXXXXX")
echo "Qualification files: $work"
tag=${work##*/}
base="spt-base:$tag"
wheel="spt-wheel:$tag"
runtime="spt-runtime:$tag"

# Download just the pinned core inputs. Keep this context separate from
# the user's data-bundles and do not update the distribution wheelhouse.
stage="$work/stage"
wheels="$stage/data-bundles/sources/python-wheels/py311"
mkdir -p "$wheels/core-python" "$wheels/locks" "$stage/requirements/py311"
cp requirements/py311/core-python.lock "$wheels/locks/"
cp requirements/py311/core-python.lock "$stage/requirements/py311/"
python3.11 -m pip download --disable-pip-version-check --only-binary=:all: --no-deps \
    -r requirements/py311/core-python.lock --dest "$wheels/core-python"

# COPY retains host modes. Prove the non-root runtime can read the shared
# scripts and schemas even when the builder used owner-only input files.
parent_context="$work/base"
for file in common/{entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py,spt-stub-tool.sh} \
            schemas/*.schema.json images/base/Dockerfile; do
    install -D -m 0600 "$file" "$parent_context/$file"
done
docker build --pull -f "$parent_context/images/base/Dockerfile" -t "$base" "$parent_context"
# The report writer must refuse an invalid report. Without jsonschema it only warns.
docker run --rm --pull=never --network=none -e ARTIFACTS_DIR=/tmp/check "$base" /bin/bash -ec '
    test "$(id -u)" -ne 0
    test -r /usr/local/lib/spt/logging.sh
    for path in /usr/local/bin/{entrypoint.sh,emit-job-report,emit-artifact-manifest,spt-stub-tool}; do
        test -r "$path" && test -x "$path" || exit 1
    done
    for path in /usr/local/share/spt/schemas/*.schema.json; do test -r "$path"; done
    emit-job-report --tool sample --job-id base
    rm /tmp/check/job-report.json
    if emit-job-report --tool sample --job-id base --extra status=finished; then exit 1; fi
    test ! -e /tmp/check/job-report.json
'
[[ $(stat -c %a "$parent_context/common/entrypoint.sh") == 600 ]]
docker build --network=none -f "$PWD/images/python-wheelhouse-py311/Dockerfile" -t "$wheel" "$stage"
docker build --network=none --build-arg BASE_IMAGE="$base" --build-arg WHEELHOUSE_IMAGE="$wheel" \
    -f images/python-runtime/Dockerfile -t "$runtime" .

# Reload both parents from an archive, then use python-runtime as the file jobs' host, with
# no source checkout mounted. validate must accept a valid report and reject an invalid one.
images=("$base" "$runtime")
expected=$(docker image inspect --format '{{.Id}}' "${images[@]}")
docker image save --output "$work/images.tar" "${images[@]}"
docker image rm --no-prune "${images[@]}"
docker image load --input "$work/images.tar"
restored=$(docker image inspect --format '{{.Id}}' "${images[@]}")
[[ $restored == "$expected" ]]
echo "Restored base and python-runtime $restored"
rm -- "$work/images.tar"
docker run --rm --pull=never --network=none "$runtime" /bin/bash -ec '
    test "$(id -u)" -ne 0
    python3 -I -c "import sys, jsonschema, sqlite3; assert sys.version_info[:2] == (3, 11)"
    test -x /usr/bin/git
'
python3.11 scripts/qualify_file_jobs.py --engine docker --output "$work/file-jobs" "$runtime"
