#!/usr/bin/env bash
# Check the scanners image's run-sbom and its exit codes offline: 0 wrote the
# package list, 20 did not. Run by .github/ci/qualify-scanners.sh from the
# repository root as a non-root user on a disposable Linux x86-64 Docker host
# with jq.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user, as the image is run in practice.' >&2; exit 2; }
for command in docker jq; do
    command -v "$command" > /dev/null || { echo "$command is required" >&2; exit 2; }
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-sbom.XXXXXXXX")
image=${SCANNERS_IMAGE:?Run .github/ci/qualify-scanners.sh, which builds the image and sets this.}
trap 'rm -rf -- "$work"' EXIT
fail() {
    echo "FAIL: $*" >&2
    exit 1
}

pin=$(sed -nE 's/^ARG SYFT_VERSION=([0-9.]+)$/\1/p' images/scanners/Dockerfile)
[[ -n $pin ]] || fail "no SYFT_VERSION in images/scanners/Dockerfile"
version=$(docker run --rm --pull=never --network=none "$image" syft version) \
    || fail "syft version does not run in the image"
grep -qxE "Version:[[:space:]]+$pin" <<< "$version" || fail "the image's Syft is not $pin: $version"

mkdir "$work/target"
printf 'requests==2.31.0\n' > "$work/target/requirements.txt"

# run CASE EXPECTED_EXIT JOB_REPORT_FILTER [DOCKER OPTION...]
run() {
    local name=$1 expected=$2 filter=$3 out="$work/out/$1" rc=0
    shift 3
    mkdir -p "$out"
    docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
        -e JOB_ID="sbom-ci-$name" "$@" -v "$work/target:/workspace:ro" -v "$out:/artifacts" \
        "$image" run-sbom > "$work/out/$name.answer" 2> "$work/out/$name.console" || rc=$?
    [[ -s $out/job-report.json ]] || fail "$name: exit $rc and no job-report.json"
    facts "$name" "$rc" spt.package-list/1 "$work/out/$name.answer" "$out/job-report.json" > "$work/out/$name.facts" \
        || fail "$name: exit $rc"
    if [[ $rc != "$expected" ]] || ! jq -e --arg job "sbom-ci-$name" \
            '.job.tool == "sbom" and .job.id == $job and ('"$filter"')' "$work/out/$name.facts" > /dev/null; then
        tail -n 40 -- "$work/out/$name.console" >&2
        cat -- "$out/job-report.json" >&2 || true
        fail "$name: expected exit $expected with a matching job report, got exit $rc"
    fi
    echo "PASS $name: exit $rc"
}

run cyclonedx 0 '.component_count >= 1 and .gaps == []'
jq -e '[.components[] | select(.name == "requests" and .version == "2.31.0")] | length == 1' \
    "$work/out/cyclonedx/sbom/sbom.cyclonedx.json" > /dev/null || fail "cyclonedx: requests 2.31.0 is not in the list"
mkdir "$work/out/screen"
see screen 0 'PACKAGE LIST' 'LISTED' 'Python' 'Results' -- \
    -v "$work/target:/workspace:ro" -v "$work/out/screen:/artifacts" "$image" run-sbom
run syft-table 0 'has("component_count") | not' -e SBOM_FORMAT=syft-table
grep -qE '^requests +2\.31\.0 +python' "$work/out/syft-table/sbom/sbom.syft-table" \
    || fail "syft-table: requests 2.31.0 is not in the table"
# Syft reads its settings from the target.
printf 'exclude: ["**/requirements.txt"]\n' > "$work/target/.syft.yaml"
run left-out 0 '.component_count == 0 and [.gaps[].code] == ["SETTINGS_IN_TARGET"]'
rm "$work/target/.syft.yaml"
run empty 20 '.reason | test("target folder is empty")' -e TARGET_REPO=/mnt
# Offline, an image name cannot be read. The job must say so and leave no list.
run no-such-target 20 '.reason | test("^syft failed")' -e TARGET_REPO=registry.invalid/none:1
[[ -z $(find "$work/out/no-such-target/sbom" -type f) ]] || fail "no-such-target: a failed run left a list"
python3.12 -I tests/one_reader.py "$work/out"
echo "All sbom checks passed"
