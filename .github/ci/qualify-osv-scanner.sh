#!/usr/bin/env bash
# Check the scanners image's run-osv-scanner and its exit codes offline:
# 0 clean, 10 findings, 30 not everything scanned, 20 did not scan. The OSV data is a one-advisory fixture
# made here, in the layout fetch-osv-db.sh writes. Run from the
# repository root as a non-root user on a disposable Linux x86-64 Docker host
# with jq.
set -euo pipefail
umask 077
(( EUID != 0 )) || { echo 'Run as a non-root user, as the image is run in practice.' >&2; exit 2; }
for command in docker jq; do
    command -v "$command" > /dev/null || { echo "$command is required" >&2; exit 2; }
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/spt-osv-scanner.XXXXXXXX")
image=${SCANNERS_IMAGE:?Run .github/ci/qualify-scanners.sh, which builds the image and sets this.}
cleanup() {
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
    for file in "$work/out/$1.console" "$work/out/$1/logs/osv-scanner.log"; do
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
pin=$(sed -nE 's/^ARG OSV_SCANNER_VERSION=([0-9.]+)$/\1/p' images/scanners/Dockerfile)
[[ -n $pin ]] || fail "no OSV_SCANNER_VERSION in images/scanners/Dockerfile"

# ── OSV data ───────────────────────────────────────────────────────────────
# One made-up PyPI advisory: requests before 2.32.0, CVSS 7.5 (high). The zip
# goes where data-bundles/fetch/fetch-osv-db.sh puts it, with its metadata.json.
fixture="$work/fixture"
db="$work/db"
fetched_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
mkdir -p "$fixture" "$db/osv-scanner/PyPI"
cat > "$fixture/SPT-CI-0001.json" << 'JSON'
{"schema_version": "1.6.0", "id": "SPT-CI-0001", "modified": "2026-01-01T00:00:00Z",
 "published": "2026-01-01T00:00:00Z",
 "summary": "Qualification fixture advisory for requests",
 "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
 "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"},
               "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]}
JSON
docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" --entrypoint python3 \
    -v "$fixture:/fixture:ro" -v "$db/osv-scanner/PyPI:/zip" "$image" -c '
import zipfile
with zipfile.ZipFile("/zip/all.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.write("/fixture/SPT-CI-0001.json", "SPT-CI-0001.json")'
[[ -s $db/osv-scanner/PyPI/all.zip ]] || fail "the OSV fixture zip was not written"
printf '{\n  "source": "osv",\n  "source_url": "fixture",\n  "fetched_at": "%s"\n}\n' "$fetched_at" \
    > "$db/metadata.json"
# The same zip in the layout OSV Scanner 2.8 reads directly.
scalibr="$work/db-scalibr"
mkdir -p "$scalibr/osv-scalibr/PyPI"
cp -- "$db/osv-scanner/PyPI/all.zip" "$scalibr/osv-scalibr/PyPI/all.zip"

# ── Targets ────────────────────────────────────────────────────────────────
clean="$work/clean"
findings="$work/findings"
npm="$work/npm"
conan="$work/conan"
empty="$work/empty"
generic="$work/generic"
some="$work/some"
go="$work/go"
skipped="$work/skipped"
mkdir -p "$clean" "$findings" "$npm" "$conan" "$empty" "$generic" "$some" "$go" "$skipped/"$'d\xff'
# A package of no package manager, as in OpenSSL's own SBOM, and a Go project without dependencies:
# OSV Scanner finds one package in each, compares none and exits 0.
printf '%s\n' '{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [' \
    '{"type": "library", "name": "openssl", "version": "3.5.0", "purl": "pkg:generic/openssl@3.5.0"}]}' > "$generic/sbom.cdx.json"
printf 'module example.com/sample\n\ngo 1.22\n' > "$go/go.mod"
cp -- "$generic/sbom.cdx.json" "$go/go.mod" "$some/"
printf 'requests==2.32.4\n' > "$some/requirements.txt"
printf 'requests==2.32.4\n' > "$clean/requirements.txt"
printf 'requests==2.31.0\n' > "$findings/requirements.txt"
# OSV Scanner skips a folder whose name is not UTF-8, and exits 0.
cp -- "$clean/requirements.txt" "$skipped/"
cp -- "$findings/requirements.txt" "$skipped/"$'d\xff/'
# A folder that nobody can open, and a lockfile that is none, beside a finding.
unreadable="$work/unreadable"
mkdir -p "$unreadable/locked" "$unreadable/broken"
cp -- "$findings/requirements.txt" "$unreadable/"
printf '{ not JSON' > "$unreadable/broken/package-lock.json"
chmod 000 "$unreadable/locked"
# An npm lockfile, which the PyPI-only data cannot check.
cat > "$npm/package-lock.json" << 'JSON'
{"name": "sample", "version": "1.0.0", "lockfileVersion": 3, "requires": true,
 "packages": {"": {"name": "sample", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
              "node_modules/left-pad": {"version": "1.3.0"}}}
JSON
# OSV Scanner reads conan.lock, not conanfile.txt, so this folder has no package source.
printf '[requires]\nzlib/1.2.11\n' > "$conan/conanfile.txt"

# ── Runs ───────────────────────────────────────────────────────────────────
# run CASE EXPECTED_EXIT TARGET DATABASE JQ_FILTER. TARGET or DATABASE "-" mounts nothing. settings has more options for docker.
settings=()
run() {
    local name=$1 expected=$2 target=$3 data=$4 filter=$5 out="$work/out/$1" rc=0 mounts=()
    current=$name
    mkdir -p "$out"
    [[ $target == - ]] || mounts+=(-v "$target:/workspace:ro")
    [[ $data == - ]] || mounts+=(-v "$data:/osv-db:ro")
    # GODEBUG makes Go print every host lookup. An offline scan makes none.
    docker run --rm --pull=never --network=none --user "$(id -u):$(id -g)" \
        --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
        -e JOB_ID="osv-scanner-ci-$name" -e GODEBUG=netdns=go+2 "${mounts[@]}" "${settings[@]}" -v "$out:/artifacts" "$image" run-osv-scanner \
        > "$work/out/$name.answer" 2> "$work/out/$name.console" || rc=$?
    [[ -s $out/job-report.json ]] || fail "$name: exit $rc and no job-report.json"
    local report="$work/out/$name.facts"
    facts "$name" "$rc" spt.lockfile-scan/1 "$work/out/$name.answer" "$out/job-report.json" > "$report" || fail "$name: exit $rc"
    if [[ $rc != "$expected" ]] || ! jq -e --arg job "osv-scanner-ci-$name" '
            .job.tool == "osv-scanner" and .job.id == $job and .offline == true
        ' "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: expected exit $expected with a matching job report, got exit $rc"
    fi
    if ! jq -e "$filter" "$report" > /dev/null; then
        jq . "$report" >&2
        fail "$name: the job report does not match: $filter"
    fi
    local result="$out/results/osv-scanner/tool-result.json"
    if [[ $rc == 20 ]]; then
        [[ ! -e $result ]] || fail "$name: a run that did not scan left tool-result.json"
    else
        jq -e '.tool == "osv-scanner"' "$result" > /dev/null || fail "$name: no readable tool-result.json"
    fi
    if grep -l hostLookupOrder "$work/out/$name.console" "$out/logs/osv-scanner.log" 2> /dev/null; then
        fail "$name: osv-scanner looked up a host name in the files listed above"
    fi
    echo "PASS $name: exit $rc, $(jq -r '(.reason // "scanned")
        + (if has("package_count") then ", \(.package_count) packages, \(.vulnerability_count) vulnerabilities"
           else "" end)
        + (if .db_layout then ", data in the \(.db_layout) layout" else "" end)
        ' "$report")"
}

scanned='.osv_scanner_version == "'"$pin"'" and .db_ecosystems == "PyPI" and .db_ecosystem_count == 1
    and .package_count == 1'
fetcher='.db_layout == "osv-scanner" and .db_fetched_at == "'"$fetched_at"'"'

run clean 0 "$clean" "$db" "$scanned and $fetcher"' and .osv_scanner_exit_code == 0
    and .affected_package_count == 0 and .vulnerability_count == 0
    and .results.summary.total == 0 and .results.findings == []'

found="$scanned"' and .osv_scanner_exit_code == 1 and .affected_package_count == 1
    and .vulnerability_count == 1 and .results.summary == {"total": 1, "critical": 0, "high": 1,
        "medium": 0, "low": 0, "info": 0}
    and (.results.findings | length == 1 and (.[0] | .rule_id == "SPT-CI-0001"
        and .severity == "high" and .severity_known == true and .location.file == "requirements.txt"
        and .raw.package.name == "requests" and .raw.package.version == "2.31.0"
        and .id == "osv-scanner:requirements.txt:PyPI/requests@2.31.0:SPT-CI-0001"))'
run findings 10 "$findings" "$db" "$found and $fetcher"
run findings-scalibr 10 "$findings" "$scalibr" "$found"' and .db_layout == "osv-scalibr"
    and (has("db_fetched_at") | not)'

mkdir "$work/out/screen"
see screen 10 'LOCKFILE SCANNER' 'Read and compare the lockfiles 1 file' '1 KNOWN VULNERABILITY a fix exists for all' 'High 1 1' \
    'Update requests 2.31.0 to 2.32.0 fixes the only one' -- \
    -v "$findings:/workspace:ro" -v "$db:/osv-db:ro" -v "$work/out/screen:/artifacts" "$image" run-osv-scanner

run some-not-compared 0 "$some" "$db" '.package_count == 1 and .not_compared_count == 2 and .vulnerability_count == 0
    and [.gaps[] | {code, count}] == [{"code": "PACKAGES_NOT_COMPARED", "count": 2}]'
none='.osv_scanner_exit_code == 0 and .package_count == 0 and .not_compared_count == 1
    and (.reason | test("^none of the packages .* can be compared with the database \\(1 found\\)"))'
run generic-not-compared 20 "$generic" "$db" "$none"
run go-version-not-compared 20 "$go" "$db" "$none"
run skipped-folder 30 "$skipped" "$db" '.osv_scanner_exit_code == 0 and .vulnerability_count == 0 and .not_scanned_count == 1'
# missing CASE TOOL LINE...: the list of what was not scanned has exactly these, as "code path".
missing() {
    local list="$work/out/$1/results/$2/not-scanned.jsonl" name=$1
    shift 2
    diff <(printf '%s\n' "$@" | sort) <(jq -r '"\(.code) \(.path)"' "$list" | sort) || fail "$name: the list of what was not scanned is wrong"
    echo "PASS $name: names what it did not scan"
}
run unreadable 10 "$unreadable" "$db" '.vulnerability_count == 1 and .not_scanned_count == 2'
missing unreadable osv-scanner 'NOT_READABLE locked' 'PACKAGES_NOT_READ broken/package-lock.json'
# The list names a folder that nobody can open, a broken file and one with a vulnerability.
mkdir "$unreadable/fine"
cp "$clean/requirements.txt" "$unreadable/fine/"
printf 'locked\n*/package-lock.json\nrequirements.txt\n' > "$unreadable/.spt-scan-exclude"
run left-out 0 "$unreadable" "$db" '.vulnerability_count == 0 and .package_count == 1 and [.gaps[] | select(.code == "LEFT_OUT").at[]]
    == ["broken/package-lock.json", "locked", "requirements.txt"]'
# With no vulnerability at all, OSV Scanner calls a broken file an error of its own (127).
quiet="$work/quiet"
mkdir -p "$quiet/fine" "$quiet/old"
cp "$clean/requirements.txt" "$quiet/fine/"
cp "$unreadable/broken/package-lock.json" "$quiet/"
cp "$unreadable/broken/package-lock.json" "$quiet/old/"
run broken-only 30 "$quiet" "$db" '.osv_scanner_exit_code == 127 and .package_count == 1 and .not_scanned_count == 2'
missing broken-only osv-scanner 'PACKAGES_NOT_READ package-lock.json' 'PACKAGES_NOT_READ old/package-lock.json'
printf '**/package-lock.json\n' > "$quiet/.spt-scan-exclude"
run broken-left-out 0 "$quiet" "$db" '.package_count == 1 and [.gaps[].code] == ["LEFT_OUT"] and .not_scanned_count == 2'
# A broken file that OSV_LOCKFILES names, beside a good one that it names too. OSV Scanner gives 127, also with a finding.
listed="$work/listed"
mkdir "$listed"
cp "$clean/requirements.txt" "$listed/"
cp "$unreadable/broken/package-lock.json" "$listed/broken.lock"
cp "$clean/requirements.txt" "$listed/app.lock"
settings=(-e "OSV_LOCKFILES=package-lock.json:broken.lock,requirements.txt:app.lock")
run listed-broken 30 "$listed" "$db" '.osv_scanner_exit_code == 127 and .package_count == 2 and .vulnerability_count == 0'
missing listed-broken osv-scanner 'PACKAGES_NOT_READ broken.lock'
cp "$findings/requirements.txt" "$listed/app.lock"
run listed-broken-findings 10 "$listed" "$db" '.osv_scanner_exit_code == 127 and .package_count == 2 and .vulnerability_count == 1
    and .results.findings[0].location.file == "app.lock"'
missing listed-broken-findings osv-scanner 'PACKAGES_NOT_READ broken.lock'
# OSV Scanner does not know what app.lock is without its parser, and reports the rest. The broken file must not hide that,
# also when the list leaves it out.
settings=(-e OSV_LOCKFILES=app.lock)
cp "$unreadable/broken/package-lock.json" "$listed/"
unknown='.reason | test("did not read an entry of OSV_LOCKFILES: app.lock ")'
run listed-unknown 20 "$listed" "$db" "$unknown"
printf 'package-lock.json\n' > "$listed/.spt-scan-exclude"
run listed-unknown-left-out 20 "$listed" "$db" "$unknown"
settings=()
# What is left can't be compared, although what was left out could.
cp "$generic/"* "$quiet/fine/" && rm "$quiet/fine/requirements.txt"
cp "$clean/requirements.txt" "$quiet/old/"
printf '**/package-lock.json\nold/requirements.txt\n' > "$quiet/.spt-scan-exclude"
run left-out-the-rest-not-compared 20 "$quiet" "$db" '.reason | test("^none of the packages .* can be compared")'
mkdir "$work/out/screen-none"
see screen-none 20 'DID NOT SCAN there is no result' 'can be compared with the database' -- \
    -v "$generic:/workspace:ro" -v "$db:/osv-db:ro" -v "$work/out/screen-none:/artifacts" "$image" run-osv-scanner

run npm-not-covered 20 "$npm" "$db" '.reason | test("no usable data for: npm")'
run no-package-source 20 "$conan" "$db" '.osv_scanner_exit_code == 128
    and (.reason | test("found no package sources"))'
run no-database 20 "$findings" - '(.reason | test("^no OSV database at /osv-db"))
    and (has("osv_scanner_exit_code") | not)'
run empty-database 20 "$findings" "$empty" '(.reason | test("is empty: expected osv-scalibr"))
    and (has("osv_scanner_exit_code") | not)'
run nothing-mounted 20 - "$db" '(.reason | test("nothing is mounted at /workspace"))
    and (has("osv_scanner_exit_code") | not)'
python3.12 -I tests/one_reader.py "$work/out"
echo "All osv-scanner checks passed"
