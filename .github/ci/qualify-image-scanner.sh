#!/usr/bin/env bash
# Check the scanners image's run-image-scanner and its exit codes offline:
# 0 clean, 10 findings, 30 not everything scanned, 20 did not scan. It first fetches the current Grype
# database, as a site does each month, which needs internet access. The runs do
# not. Run from the repository root as a non-root user on a disposable Linux
# x86-64 Docker host with curl, python3 and jq, and about 5 GB free.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user, as the image is run in practice.' >&2; exit 2; }
for command in docker jq; do
    command -v "$command" > /dev/null || { echo "$command is required" >&2; exit 2; }
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-image-scanner.XXXXXXXX")
image=${SCANNERS_IMAGE:?Run .github/ci/qualify-scanners.sh, which builds the image and sets this.}
saved_image="spt-image-scanner-saved:$$"
cleanup() {
    docker image rm "$saved_image" > /dev/null 2>&1 || true
    chmod -R u+rwX -- "$work" 2> /dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
echo "Work folder: $work"

# A failure in a case prints the end of its console and log, as the trap then
# removes them.
current=
show() {
    local file
    for file in "$work/out/$1.console" "$work/out/$1/logs/image-scanner.log"; do
        [[ -f $file ]] || continue
        echo "── $file (last 40 lines)" >&2
        tail -n 40 -- "$file" >&2
    done
}
fail() {
    [[ -z $current ]] || show "$current"
    echo "FAIL: $*" >&2
    exit 1
}

# ── Image ──────────────────────────────────────────────────────────────────
pin=$(sed -nE 's/^ARG GRYPE_VERSION=([0-9.]+)$/\1/p' images/scanners/Dockerfile)
[[ -n $pin ]] || fail "no GRYPE_VERSION in images/scanners/Dockerfile"
version=$(docker run --rm --pull=never --network=none --entrypoint grype "$image" version) \
    || fail "grype version does not run in the image"
grep -qxE "Version:[[:space:]]+$pin" <<< "$version" || fail "the image's Grype is not $pin: $version"
echo "PASS image: Grype $pin"

# ── Database ───────────────────────────────────────────────────────────────
bash data-bundles/fetch/fetch-grype-db.sh "$work/sources"
db="$work/db"
mkdir "$db"
# In a terminal, which runs the same import and shows its steps.
see import 0 'VULNERABILITY DATA' 'Import it' 'Try it with Grype' \
    "VULNERABILITY DATA IS READY from $(jq -r '.built[:10]' "$work/sources/grype-db/grype-db-manifest.json")" "Mount $db at /grype-db" -- \
    -v "$work/sources/grype-db:/in:ro" -v "$db:/grype-db" "$image" import-grype-db /in
echo "PASS database: fetched and imported"

# ── Fixtures ───────────────────────────────────────────────────────────────
# A folder with no package records, and one with a pinned Python package that
# has published advisories with fixes.
clean="$work/clean"
mkdir -p "$clean/src"
printf '# Sample\n\nA small project with no package lists.\n' > "$clean/README.md"
printf 'int main(void) { return 0; }\n' > "$clean/src/main.c"
findings="$work/findings"
mkdir "$findings"
printf 'requests==2.31.0\n' > "$findings/requirements.txt"

good_jar() {
    python3 -I - "$1" << 'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as jar:
    jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: sample-lib\nImplementation-Version: 1.0\n")
PY
}

# ── Runs ───────────────────────────────────────────────────────────────────
# run CASE EXPECTED_EXIT TARGET JQ_FILTER [ENV...]. The filter reads the facts of the answer.
run() {
    local name=$1 expected=$2 target=$3 filter=$4 out="$work/out/$1" rc=0 env=() setting
    shift 4
    current=$name
    mkdir -p "$out"
    for setting in "$@"; do
        env+=(-e "$setting")
    done
    docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
        -e JOB_ID="image-scanner-ci-$name" "${env[@]}" -v "$target:/workspace:ro" -v "$db:/grype-db:ro" -v "$out:/artifacts" "$image" run-image-scanner \
        > "$work/out/$name.answer" 2> "$work/out/$name.console" || rc=$?
    [[ -s $out/job-report.json ]] || fail "$name: exit $rc and no job-report.json"
    local report="$work/out/$name.facts"
    facts "$name" "$rc" spt.vulnerability-scan/1 "$work/out/$name.answer" "$out/job-report.json" > "$report" || fail "$name: exit $rc"
    if [[ $rc != "$expected" ]] || ! jq -e --arg job "image-scanner-ci-$name" --argjson rc "$rc" '
            .job.tool == "image-scanner" and .job.id == $job
            and has("finding_count") == ($rc != 20)
            and .results.tool == "image-scanner"
        ' "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: expected exit $expected with a matching job report, got exit $rc"
    fi
    if ! jq -e "$filter" "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: the job report does not match: $filter"
    fi
    local raw="$out/results/image-scanner/raw/grype.json"
    if [[ $rc == 20 ]]; then
        [[ ! -e $raw ]] || fail "$name: a run that did not scan left raw/grype.json"
        jq -e '.status == "error" and .reason != ""' "$out/results/image-scanner/tool-result.json" > /dev/null \
            || fail "$name: tool-result.json does not say error with a reason"
    else
        jq -e '.matches | type == "array"' "$raw" > /dev/null || fail "$name: raw/grype.json is not a Grype report"
    fi
    echo "PASS $name: exit $rc, $(jq -r '(.reason // "scanned")
        + (if has("finding_count") then ", \(.finding_count) matches, \(.fixable_count) with a fix" else "" end)
        + (if .grype_db_built then ", database built \(.grype_db_built) (\(.grype_db_freshness))" else "" end)
        ' "$report")"
}

# The imported database: its build date, a fresh result, its schema and the archive checksum.
database='(.grype_db_built | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) and .grype_db_freshness == "ok"
    and .grype_db_age_days <= 35 and (.grype_db_schema | test("^v?[0-9]+\\."))
    and (.grype_db_archive_sha256 | test("^[0-9a-f]{64}$"))
    and .results.database.built == .grype_db_built and .results.database.max_age_days == 90'

run clean 0 "$clean" "$database"' and .finding_count == 0 and .fixable_count == 0
    and .results.summary.total == 0 and .results.fixable.total == 0 and .gaps == []'
[[ $(jq '.matches | length' "$work/out/clean/results/image-scanner/raw/grype.json") == 0 ]] \
    || fail "clean: the raw report has matches"

run findings 10 "$findings" "$database"' and .finding_count >= 1 and .fixable_count >= 1
    and .results.summary.total == .finding_count and .results.fixable.total == .fixable_count
    and ([.results.severity_counts[]] | add) == .finding_count'
jq -e 'any(.matches[]; .artifact.name == "requests" and .artifact.version == "2.31.0"
        and .vulnerability.fix.state == "fixed")' \
    "$work/out/findings/results/image-scanner/raw/grype.json" > /dev/null \
    || fail "findings: the raw report has no fixable match for requests 2.31.0"
echo "PASS findings: requests 2.31.0 is in the matches, with a fix"

# What Grype cannot know or is told to leave out is in gaps: a distribution without support, and an ignore rule in the target.
left_out="$work/left-out"
mkdir -p "$left_out/etc" "$left_out/var/lib/dpkg"
printf 'ID=debian\nVERSION_ID="8"\nPRETTY_NAME="Debian 8"\n' > "$left_out/etc/os-release"
printf 'Package: sample\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: Sample\n\n' > "$left_out/var/lib/dpkg/status"
cp "$findings/requirements.txt" "$left_out/"
printf 'ignore: [{package: {name: requests}}]\n' > "$left_out/.grype.yaml"
run left-out 0 "$left_out" '.finding_count == 0 and ([.gaps[].code] == ["TOOL_WARNED", "SETTINGS_IN_TARGET"])
    and (.gaps[0].message | test("EOL")) and (.gaps[1].message | test("[.]grype[.]yaml"))'

count=$(jq .finding_count "$work/out/findings.facts")
mkdir "$work/out/screen"
see screen 10 'IMAGE SCANNER' 'Read and compare the packages 1 package' "$count KNOWN VULNERABILIT" 'Fix now' \
    'Update requests 2.31.0 to 2.' -- \
    -v "$findings:/workspace:ro" -v "$db:/grype-db:ro" -v "$work/out/screen:/artifacts" "$image" run-image-scanner

# An image that docker save wrote, as it is checked on a machine without a network. Its one package is in a layer.
saved="$work/saved"
package="$saved/context/usr/lib/python3.12/site-packages/requests-2.31.0.dist-info"
mkdir -p "$package"
printf 'Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n' > "$package/METADATA"
printf 'FROM scratch\nCOPY usr /usr\n' > "$saved/context/Dockerfile"
docker build --quiet --tag "$saved_image" "$saved/context" > /dev/null
mkdir "$saved/target"
docker save --output "$saved/target/image.tar" "$saved_image"
run saved-image 10 "$saved/target" "$database"' and .finding_count >= 1 and .fixable_count >= 1' \
    IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar
jq -e '.source.type == "image" and all(.matches[]; .artifact.name == "requests" and .artifact.version == "2.31.0")' \
    "$work/out/saved-image/results/image-scanner/raw/grype.json" > /dev/null \
    || fail "saved-image: the matches are not those of requests 2.31.0 in the image"
# The same, with a .jar in it that is cut off.
printf 'PK\3\4 cut' > "$saved/context/usr/lib/cut.jar"
docker build --quiet --tag "$saved_image" "$saved/context" > /dev/null
docker save --output "$saved/target/image.tar" "$saved_image"
run saved-image-cut-jar 10 "$saved/target" '.not_scanned_count == 1 and [.gaps[].code] == ["PACKAGES_NOT_READ"]' \
    IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar
# The next layer has a good one in its place. Only a scan of all layers sees the damaged one.
printf 'FROM scratch\nCOPY usr /usr\nCOPY new /usr/lib\n' > "$saved/context/Dockerfile"
mkdir "$saved/context/new"
good_jar "$saved/context/new/cut.jar"
docker build --quiet --tag "$saved_image" "$saved/context" > /dev/null
docker save --output "$saved/target/image.tar" "$saved_image"
run saved-image-good-jar 10 "$saved/target" '.gaps == []' IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar
run saved-image-all-layers 10 "$saved/target" 'any(.gaps[]; .code == "PACKAGES_NOT_READ")' \
    IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar GRYPE_SEARCH_SCOPE=all-layers
# Docker 29 compresses only the layers that were built on the machine.
mkdir "$saved/mixed"
python3 -I tests/containers/mixed_image.py "$saved/mixed/image.tar"
run mixed-layers 10 "$saved/mixed" '.gaps == [] and .results.target == "docker-archive:/workspace/image.tar"' IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar
jq -e '[.matches[].artifact | "\(.name) \(.version)"] | unique == ["requests 2.31.0", "urllib3 1.26.0"]' "$work/out/mixed-layers/results/image-scanner/raw/grype.json" > /dev/null \
    || fail "mixed-layers: the matches are not those of both layers"
head -c 2048 "$saved/target/image.tar" > "$saved/cut.tar"
mv "$saved/cut.tar" "$saved/target/image.tar"
run cut-image 20 "$saved/target" '(.reason | test("^grype failed")) and (has("finding_count") | not)' \
    IMAGE_SCAN_TARGET=docker-archive:/workspace/image.tar

# A zero warning limit makes the database old enough to warn, but it still scans.
run warn 10 "$findings" '.grype_db_freshness == "warn" and .gaps[0].code == "DATA_OLD" and (.gaps[0].message | test("more than 0 days ago"))
    and .finding_count >= 1 and .results.database.warn_after_days == 0' \
    IMAGE_SCAN_DB_WARN_DAYS=0

# A package file that is cut off is not clean, although Grype itself says nothing about it. A good one is.
mkdir -p "$work/jars/lib"
good_jar "$work/jars/lib/good.jar"
run good-jar 0 "$work/jars" '.finding_count == 0 and .gaps == []'
head -c 100 "$work/jars/lib/good.jar" > "$work/jars/lib/cut.jar"
printf 'exclude: ["**/*.jar"]\n' > "$work/jars/.syft.yaml"
run cut-jar 30 "$work/jars" '.finding_count == 0 and .not_scanned_count == 1 and any(.gaps[]; .code == "PACKAGES_NOT_READ")'
jq -se 'map([.code, .path]) == [["PACKAGES_NOT_READ", "lib/cut.jar"]]' \
    "$work/out/cut-jar/results/image-scanner/not-scanned.jsonl" > /dev/null || fail "cut-jar: the file is not named"

# Files that Grype does not open are named. That alone does not change the exit code.
mkdir -p "$work/unopened/lib"
cp "$clean/src/main.c" "$work/unopened/"
python3 -I - "$work/unopened/lib" << 'PY'
import sys, tarfile, zipfile
with zipfile.ZipFile(f"{sys.argv[1]}/requests-2.31.0-py3-none-any.whl", "w") as wheel:
    wheel.writestr("requests-2.31.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
with tarfile.open(f"{sys.argv[1]}/lib.tar.gz", "w:gz") as archive:
    archive.add(f"{sys.argv[1]}/requests-2.31.0-py3-none-any.whl", "a.whl")
PY
run unopened 0 "$work/unopened" '.finding_count == 0 and [.gaps[] | [.code, .count]] == [["NOT_OPENED", 2]]'
jq -se 'map(.path) == ["lib/lib.tar.gz", "lib/requests-2.31.0-py3-none-any.whl"]' \
    "$work/out/unopened/results/image-scanner/not-scanned.jsonl" > /dev/null || fail "unopened: the files are not named"
cp "$work/jars/lib/cut.jar" "$work/unopened/lib/"
run unopened-and-cut 30 "$work/unopened" '[.gaps[] | [.code, .count]] == [["PACKAGES_NOT_READ", 1], ["NOT_OPENED", 2]]'
rm "$work/unopened/lib/cut.jar"
printf 'lib/*.whl\nlib/*.tar.gz\n' > "$work/unopened/.spt-scan-exclude"
run unopened-left-out 0 "$work/unopened" '[.gaps[].code] == ["LEFT_OUT"]'

# What lies in an archive is named too. Syft says nothing of it.
mkdir "$work/inside"
python3 -I tests/containers/archives_inside.py "$work/inside"
run inside 30 "$work/inside" '[.gaps[] | [.code, .count]] == [["PACKAGES_NOT_READ", 1], ["NOT_OPENED", 4]]'
diff <(printf '%s\n' 'NOT_OPENED disk.iso' 'NOT_OPENED tools.zip' 'NOT_OPENED tools.zip!disk.iso' 'NOT_OPENED tools.zip!tool.whl' 'PACKAGES_NOT_READ tools.zip!lib/bad.jar') \
    <(jq -r '"\(.code) \(.path)"' "$work/out/inside/results/image-scanner/not-scanned.jsonl" | LC_ALL=C sort) || fail "inside: the list of what was not read is wrong"

# A folder that nobody can open does not stop the scan, and does not make it clean.
for case in clean findings; do
    cp -R "${!case}" "$work/locked-$case"
    mkdir "$work/locked-$case/locked"
    chmod 000 "$work/locked-$case/locked"
    [[ $case == clean ]] && expected=30 || expected=10
    run "locked-$case" "$expected" "$work/locked-$case" '.not_scanned_count == 1'
    jq -se 'map([.code, .path]) == [["NOT_READABLE", "locked"]]' \
        "$work/out/locked-$case/results/image-scanner/not-scanned.jsonl" > /dev/null || fail "locked-$case: the folder is not named"
done

printf 'int main(void) { return 0; }\n' > "$work/locked-findings/main.c"
printf 'locked\n**/requirements.txt\n' > "$work/locked-findings/.spt-scan-exclude"
run left-out 0 "$work/locked-findings" '.finding_count == 0 and .not_scanned_count >= 2 and [.gaps[].code] == ["LEFT_OUT"]'

run missing-target 20 "$clean" '(.reason | test("^grype failed")) and .grype_db_freshness == "ok"' \
    IMAGE_SCAN_TARGET=/workspace/does-not-exist
run too-old 20 "$findings" '.grype_db_freshness == "too_old" and (.grype_db_built | length > 0)
    and (.reason | test("more than 0 days ago, which is over the limit"))
    and .results.database.max_age_days == 0' \
    IMAGE_SCAN_DB_MAX_AGE_DAYS=0
run bad-limit 20 "$findings" '(.reason | test("IMAGE_SCAN_DB_MAX_AGE_DAYS must be a whole number"))
    and (has("grype_db_built") | not)' \
    IMAGE_SCAN_DB_MAX_AGE_DAYS=ninety
run no-database 20 "$findings" '(.reason | test("database is missing")) and (has("grype_db_built") | not)' \
    GRYPE_DB_CACHE_DIR=/workspace
python3.12 -I tests/one_reader.py "$work/out"
echo "All image-scanner checks passed"
