#!/usr/bin/env bash
# Build the scanners image from this tree, then check each of its commands offline. The build and the Grype database
# need internet access. The checks do not. Run from the repository root as a non-root user on a disposable Linux
# x86-64 Docker host with Git, curl and jq, and about 10 GB free.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user, as the image is run in practice.' >&2; exit 2; }
for command in docker git jq curl; do
    command -v "$command" > /dev/null || { echo "$command is required" >&2; exit 2; }
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-scanners.XXXXXXXX")
tag=${work##*/}
tag=${tag,,}
base="spt-tools-base:$tag"
export SCANNERS_IMAGE="spt-scanners:$tag"
cleanup() {
    rm -rf -- "$work"
    docker image rm "$SCANNERS_IMAGE" "$base" > /dev/null 2>&1 || true
}
trap cleanup EXIT

# Stage only the files the two Dockerfiles copy, with owner-only modes.
stage="$work/stage"
for file in common/{entrypoint.sh,logging.sh,emit-job-report.py,emit-artifact-manifest.py} \
            common/terminal_ui.py common/result_screen.py commands/replay_command.py \
            schemas/*.schema.json images/tools-base/{Dockerfile,requirements.txt} \
            images/scanners/{,secrets/,osv-scanner/,image-scanner/,sbom/}*.* images/scanners/Dockerfile; do
    install -D -m 0600 "$file" "$stage/$file"
done
docker build --pull -f "$stage/images/tools-base/Dockerfile" -t "$base" "$stage"
docker build --build-arg BASE_IMAGE="$base" -f "$stage/images/scanners/Dockerfile" -t "$SCANNERS_IMAGE" "$stage"
rm -rf -- "$stage"

# Without a command the image scans nothing, and must say so.
status=0
message=$(docker run --rm --pull=never --network=none "$SCANNERS_IMAGE" 2>&1) || status=$?
[[ $status == 20 && $message == *run-secrets*run-osv-scanner*run-image-scanner*run-sbom* ]] \
    || { echo "FAIL: the image without a command gave exit $status: $message" >&2; exit 1; }
echo 'PASS image: no command gives exit 20 and names the checks'

# Ctrl+C ends a scan, also one whose tool ignores it, and the scan says so. The slow tool is a stand-in.
mkdir -p "$work/stop/target" "$work/stop/out"
echo sample > "$work/stop/target/file"
printf '#!/bin/bash\n[[ $1 != version ]] || exit 0\ntrap "" INT\necho working\nexec sleep 100\n' > "$work/stop/slow"
chmod 0755 "$work/stop/slow"
for scan in run-secrets:gitleaks run-sbom:syft; do
    for signal in INT TERM; do
        rm -rf -- "$work/stop/out/"*
        name="spt-stop-${tag##*.}-${scan%:*}-${signal,,}"
        docker run -d --pull=never --network=none --name "$name" --user "$(id -u):$(id -g)" \
            -v "$work/stop/slow:/usr/local/bin/${scan#*:}:ro" -v "$work/stop/target:/workspace:ro" \
            -v "$work/stop/out:/artifacts" "$SCANNERS_IMAGE" "${scan%:*}" > /dev/null
        for (( try = 0; try < 60; try++ )); do
            [[ $(docker logs "$name" 2>&1) != *$'\nworking'* ]] || break
            sleep 0.5
        done
        docker kill -s "$signal" "$name" > /dev/null
        status=$(timeout 20 docker wait "$name") || status="none, it went on"
        docker rm -f "$name" > /dev/null
        [[ $status == 20 && $(jq -r '.status + ": " + .reason' "$work/stop/out/job-report.json") == "error: the wrapper was stopped"* ]] \
            || { echo "FAIL: ${scan%:*} after $signal gave exit $status" >&2; exit 1; }
    done
    echo "PASS ${scan%:*}: Ctrl+C and docker stop end it with exit 20 and a report"
done

# see NAME EXPECTED_EXIT TEXT... -- DOCKER_ARGUMENT... COMMAND: run it in a terminal, as a person does. The screen must
# have these texts, in this order. The scripts below use it, each with a result that it knows.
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
export -f see

bash .github/ci/qualify-secrets.sh
bash .github/ci/qualify-osv-scanner.sh
bash .github/ci/qualify-sbom.sh
bash .github/ci/qualify-image-scanner.sh

# The image pages use the public names. Run their first command as it is written.
names=registry.internal/security-platform
docker tag "$SCANNERS_IMAGE" "$names/spt-scanners:latest"
docker tag "$base" "$names/spt-tools-base:latest"
python3 scripts/check_docs.py --run scanners
python3 scripts/check_docs.py --run tools-base
echo "All scanner checks passed"
