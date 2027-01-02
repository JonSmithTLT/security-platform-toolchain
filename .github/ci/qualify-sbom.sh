#!/usr/bin/env bash
# Check the scanners image's run-sbom and its exit codes offline: 0 wrote the
# package list, 30 wrote it without what it could not read, 20 did not. Run by .github/ci/qualify-scanners.sh from the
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
trap 'chmod -R u+rwX -- "$work" 2> /dev/null || true; rm -rf -- "$work"' EXIT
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
# A folder that nobody can open and a damaged package do not stop the list.
unreadable="$work/unreadable"
mkdir -p "$unreadable/locked"
cp "$work/target/requirements.txt" "$unreadable/"
printf 'not a package' > "$unreadable/broken.jar"
chmod 000 "$unreadable/locked"
run unreadable 30 '.component_count >= 1 and .not_scanned_count == 2' -v "$unreadable:/mnt:ro" -e TARGET_REPO=/mnt
diff <(printf '%s\n' 'NOT_READABLE locked' 'PACKAGES_NOT_READ broken.jar') \
    <(jq -r '"\(.code) \(.path)"' "$work/out/unreadable/results/sbom/not-scanned.jsonl") \
    || fail "unreadable: the list of what was not read is wrong"
jq -e 'any(.components[]; .name == "requests" and .version == "2.31.0")' \
    "$work/out/unreadable/sbom/sbom.cyclonedx.json" > /dev/null || fail "unreadable: requests 2.31.0 is not in the list"
printf 'locked/\n*.jar\n' > "$unreadable/.spt-scan-exclude"
run left-out-by-list 0 '.component_count >= 1 and .not_scanned_count == 2 and [.gaps[].code] == ["LEFT_OUT"]' \
    -v "$unreadable:/mnt:ro" -e TARGET_REPO=/mnt
printf 'requirements.txt\nlocked\nbroken.jar\n' > "$unreadable/.spt-scan-exclude"
run nothing-left 20 '.reason | test("leaves out everything")' -v "$unreadable:/mnt:ro" -e TARGET_REPO=/mnt
# Syft does not open the first. In the second it looks for the .jar only.
unopened="$work/unopened"
mkdir "$unopened"
cp "$work/target/requirements.txt" "$unopened/"
python3 -I - "$unopened" << 'PY'
import io, sys, zipfile
jar = io.BytesIO()
with zipfile.ZipFile(jar, "w") as archive:
    archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: sample-lib\nImplementation-Version: 1.0\n")
for name, inside, data in (("tool.whl", "tool.py", b""), ("jars.zip", "sample-lib.jar", jar.getvalue())):
    with zipfile.ZipFile(f"{sys.argv[1]}/{name}", "w") as archive:
        archive.writestr(inside, data)
PY
for format in cyclonedx-json syft-json; do
    run "unopened-$format" 0 '[.gaps[] | select(.code == "NOT_OPENED") | .at] == [["jars.zip", "tool.whl"]]' \
        -v "$unopened:/mnt:ro" -e TARGET_REPO=/mnt -e "SBOM_FORMAT=$format" -e SYFT_SELECT_CATALOGERS=-file
done
jq -e 'any(.components[]; .name == "sample-lib") and all(.components[]; .name != "/tool.whl")' \
    "$work/out/unopened-cyclonedx-json/sbom/sbom.cyclonedx.json" > /dev/null || fail "unopened: the list is wrong"
# What lies in an archive is named too. Syft says nothing of it.
inside="$work/inside"
mkdir "$inside"
python3 -I tests/containers/archives_inside.py "$inside"
run inside 30 '[.gaps[] | [.code, .count]] == [["PACKAGES_NOT_READ", 1], ["NOT_OPENED", 4]]' -v "$inside:/mnt:ro" -e TARGET_REPO=/mnt
diff <(printf '%s\n' 'NOT_OPENED disk.iso' 'NOT_OPENED tools.zip' 'NOT_OPENED tools.zip!disk.iso' 'NOT_OPENED tools.zip!tool.whl' 'PACKAGES_NOT_READ tools.zip!lib/bad.jar') \
    <(jq -r '"\(.code) \(.path)"' "$work/out/inside/results/sbom/not-scanned.jsonl" | LC_ALL=C sort) || fail "inside: the list of what was not read is wrong"
# Syft opens a single archive as if it were a folder.
run inside-alone 30 '[.gaps[] | [.code, .count]] == [["PACKAGES_NOT_READ", 1], ["NOT_OPENED", 2]]' -v "$inside:/mnt:ro" -e TARGET_REPO=/mnt/tools.zip
# Docker 29 compresses only the layers that were built on the machine.
mkdir "$work/mixed"
python3 -I tests/containers/mixed_image.py "$work/mixed/image.tar"
run mixed-layers 0 '.gaps == []' -v "$work/mixed:/mnt:ro" -e TARGET_REPO=docker-archive:/mnt/image.tar
jq -e '[.components[] | select(.type == "library") | "\(.name) \(.version)"] | sort == ["requests 2.31.0", "urllib3 1.26.0"]' "$work/out/mixed-layers/sbom/sbom.cyclonedx.json" > /dev/null \
    || fail "mixed-layers: the list does not have both packages"
run empty 20 '.reason | test("target folder is empty")' -e TARGET_REPO=/mnt
# Offline, an image name cannot be read. The job must say so and leave no list.
run no-such-target 20 '.reason | test("^syft failed")' -e TARGET_REPO=registry.invalid/none:1
[[ -z $(find "$work/out/no-such-target/sbom" -type f) ]] || fail "no-such-target: a failed run left a list"
python3.12 -I tests/one_reader.py "$work/out"
echo "All sbom checks passed"
