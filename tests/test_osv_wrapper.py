"""Run the osv-scanner wrapper with a stand-in scanner, without a container daemon."""

import json
import os
import re
import runpy
import shutil
import sys
from pathlib import Path

import jobs
import pytest

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq"),
    reason="uses the Linux image's bash and jq interface",
)

# Records its arguments and the database it was given, then behaves as told.
FAKE_OSV = r"""#!/bin/bash
if [ "$1" = --version ]; then echo "osv-scanner version: 2.8.1"; exit 0; fi
cache=$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY
config=""; out=""; prev=""
for arg in "$@"; do
    [ "$prev" = --config ] && config=$arg
    [ "$prev" = --output-file ] && out=$arg
    [ "$prev" = --lockfile ] && [ -z "${FAKE_UNKNOWN:-}" ] && echo "Scanned ${arg#*:} file and found 0 packages"
    prev=$arg
done
target=$arg
zips=$(cd "$cache/osv-scalibr" 2>/dev/null && ls -d */all.zip 2>/dev/null | tr '\n' ' ')
printf '%s|%s|%s|%s|%s|%s\n' "$*" "$cache" "$zips" "$(wc -c < "$config")" "$(cat "$config")" "$PWD" >> "$FAKE_LOG"
echo "Scanning dir $target"
case "${FAKE_PACKAGES:-1}" in
    none) ;;
    1) echo "Scanned $target/requirements.txt file and found 1 package" ;;
    *) echo "Scanned $target/requirements.txt file and found $FAKE_PACKAGES packages" ;;
esac
[ -z "${FAKE_FILTERED:-}" ] || echo "Filtered $FAKE_FILTERED local/unscannable package/s from the scan."
[ -n "${FAKE_NOT_LOADED:-}" ] || echo "Loaded PyPI local db from $cache/osv-scalibr/PyPI/all.zip"
[ -z "${FAKE_STDERR:-}" ] || printf '%b\n' "$FAKE_STDERR" >&2
[ "$FAKE_REPORT" = none ] || printf '%s' "$FAKE_REPORT" | sed "s#@TARGET@#$target#g" > "$out"
[ -z "${FAKE_NULS:-}" ] || printf '\000\000' >> "$out"
exit "${FAKE_RC:-0}"
"""

CLEAN = '{"results":[]}'
VULN = json.dumps({"results": [{
    "source": {"path": "@TARGET@/requirements.txt", "type": "lockfile"},
    "packages": [{
        "package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
        "groups": [
            {"ids": ["SPT-TEST-0001"], "aliases": ["CVE-2099-0001", "SPT-TEST-0001"], "max_severity": "9.8"},
            {"ids": ["SPT-TEST-0002"], "aliases": ["SPT-TEST-0002"], "max_severity": ""},
        ],
        "vulnerabilities": [
            {"id": "SPT-TEST-0001", "aliases": ["CVE-2099-0001"], "summary": "First test advisory"},
            {"id": "SPT-TEST-0002", "summary": "Second test advisory"},
        ],
    }],
}]})


@pytest.fixture
def scan(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "osv-scanner").write_text(FAKE_OSV, encoding="utf-8")
    (fake / "osv-scanner").chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    db = tmp_path / "osv-db"
    (db / "osv-scalibr/PyPI").mkdir(parents=True)
    (db / "osv-scalibr/PyPI/all.zip").write_bytes(b"zip")
    out = tmp_path / "out"
    calls = tmp_path / "calls.log"
    path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath))

    def run(raw=False, **env):
        settings = {
            "PATH": path, "TARGET_REPO": str(target), "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(db),
            "FAKE_LOG": str(calls), "FAKE_RC": "0", "FAKE_REPORT": CLEAN,
        }
        settings.update(env)
        proc = installed("run-osv-scanner", out, "osv-test", check=False, **settings)
        if raw:
            return proc
        job = jobs.scanned(proc, out / "job-report.json")
        assert job["exit_code"] == proc.returncode, proc.stderr
        lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return proc, job, lines

    run.target, run.db, run.out = target, db, out
    return run


@pytest.mark.parametrize("env", [{"FAKE_REPORT": "\n"}, {"FAKE_NULS": "1"}])
def test_a_damaged_report_is_not_clean_with_rocky_jq(rocky_jq, scan, env):
    proc, job, _ = scan(**env)
    assert proc.returncode == 20 and "unreadable report" in job["reason"]


def tool_result(scan):
    return smoke.read(scan.out / "results/osv-scanner/tool-result.json")


def test_clean_scan_is_offline_with_the_image_policy(scan):
    proc, job, calls = scan()
    assert proc.returncode == 0
    smoke.expect(job, status="success", tool="osv-scanner", osv_scanner_exit_code=0, package_count=1, not_compared_count=0,
                 affected_package_count=0, vulnerability_count=0, offline=True, db_layout="osv-scalibr",
                 db_ecosystem_count=1, db_ecosystems="PyPI", osv_scanner_version="2.8.1",
                 offline_db_cache=str(scan.db))
    assert "reason" not in job and "db_fetched_at" not in job
    assert "extra_lockfile_count" not in job and "excluded" not in job
    (call,) = calls
    args, cache, zips, config_size, _, cwd = call.split("|")
    assert args.startswith("scan source --recursive --offline --no-ignore --config ")
    assert "--format json --output-file " in args and "--offline-vulnerabilities" not in args
    assert "--lockfile" not in args and "--x-exclude" not in args
    assert args.endswith(" " + str(scan.target.resolve())) and cwd == str(scan.target.resolve())
    # The database is read in place; the target's osv-scanner.toml is replaced by an empty one.
    assert cache == str(scan.db) and zips == "PyPI/all.zip " and config_size == "0"
    result = tool_result(scan)
    smoke.expect(result, tool="osv-scanner", tool_version="2.8.1", findings=[])
    assert result["summary"]["total"] == 0 and job["results"] == result


def test_findings_exit_10_with_one_finding_per_vulnerability(scan):
    proc, job, _ = scan(FAKE_RC="1", FAKE_REPORT=VULN)
    assert proc.returncode == 10
    smoke.expect(job, status="failure", package_count=1, affected_package_count=1, vulnerability_count=2)
    result = tool_result(scan)
    assert job["results"] == result
    assert result["summary"] == {"total": 2, "critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    first, second = result["findings"]
    smoke.expect(first, id="osv-scanner:requirements.txt:PyPI/requests@2.19.0:SPT-TEST-0001", rule_id="SPT-TEST-0001",
                 severity="critical", severity_known=True, cve="CVE-2099-0001",
                 title="requests 2.19.0: First test advisory", location={"file": "requirements.txt"})
    smoke.expect(second, rule_id="SPT-TEST-0002", severity="medium", severity_known=False)
    assert "cve" not in second
    log = (scan.out / "logs/osv-scanner.log").read_text(encoding="utf-8")
    assert "requests 2.19.0 SPT-TEST-0001 critical (requirements.txt)" in log


def test_extra_lockfiles_and_exclusions_are_passed_to_the_scanner(scan):
    (scan.target / "requirements").mkdir()
    (scan.target / "requirements/app.lock").write_text("requests==2.19.0\n", encoding="utf-8")
    (scan.target / "sub").mkdir()
    (scan.target / "sub/other.lock").write_text("requests==2.19.0\n", encoding="utf-8")
    proc, job, calls = scan(OSV_LOCKFILES=" requirements.txt:requirements/app.lock, ,sub/other.lock,",
                            OSV_EXCLUDE="examples, g:**/fixtures")
    assert proc.returncode == 0, proc.stderr
    smoke.expect(job, status="success", extra_lockfile_count=2, excluded="examples,g:**/fixtures")
    assert jobs.lacks(job) == [("FOLDERS_LEFT_OUT", None)] and "examples,g:**/fixtures" in job["gaps"][0]["message"]
    (call,) = calls
    target = str(scan.target.resolve())
    assert call.split("|")[0].endswith(
        f" --lockfile requirements.txt:{target}/requirements/app.lock --lockfile {target}/sub/other.lock"
        f" --x-exclude examples --x-exclude g:**/fixtures {target}")


@pytest.mark.parametrize("entry,reason", [
    ("missing.lock", "entry not found: missing.lock"),
    ("requirements.txt:../outside.lock", "entry is outside"),
    ("sub", "entry is not a file: sub"),
    (":requirements.txt", "has no parser before ':'"),
])
def test_bad_extra_lockfiles_stop_before_scanning(scan, entry, reason):
    (scan.target / "sub").mkdir()
    (scan.target.parent / "outside.lock").write_text("requests==2.19.0\n", encoding="utf-8")
    proc, job, calls = scan(OSV_LOCKFILES=f"requirements.txt,{entry}")
    assert proc.returncode == 20 and calls == []
    smoke.expect(job, status="error")
    assert reason in job["reason"]


@pytest.mark.parametrize("env", [{}, {"FAKE_RC": "1", "FAKE_REPORT": VULN}])
def test_an_extra_lockfile_that_was_not_read_is_not_passed_over(scan, env):
    """OSV Scanner reads the rest if it does not know the name of one, and a file of the tree can explain its 127."""
    (scan.target / "app.lock").write_text("requests==2.19.0\n", encoding="utf-8")
    (scan.target / "app.lock.old").write_text("requests==2.19.0\n", encoding="utf-8")
    where = str(scan.target.resolve())
    log = (f"Scanned {where}/app.lock.old file and found 0 packages\n"
           f"Error running javascript/packagelockjson extractor: {where[1:]}/package-lock.json: could not extract: bad\n"
           f'could not determine extractor suitable to this file: "{where}/app.lock"')
    for code in {env.get("FAKE_RC", "0"), "127"}:
        proc, job, _ = scan(**{**env, "FAKE_RC": code}, OSV_LOCKFILES="app.lock", FAKE_UNKNOWN="1", FAKE_STDERR=log)
        assert proc.returncode == 20, proc.stderr
        assert "did not read an entry of OSV_LOCKFILES: app.lock (" in job["reason"]


TWO_FILES = json.dumps({"results": [{
    "source": {"path": f"@TARGET@/{name}/requirements.txt", "type": "lockfile"},
    "packages": [{
        "package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
        "groups": [{"ids": ["SPT-TEST-0001"], "aliases": ["SPT-TEST-0001"], "max_severity": "7.5"}],
        "vulnerabilities": [{"id": "SPT-TEST-0001", "summary": "First test advisory"}],
    }],
} for name in ("a", "b")]})


def test_the_same_package_in_two_lockfiles_gives_two_findings(scan):
    proc, job, _ = scan(FAKE_RC="1", FAKE_REPORT=TWO_FILES)
    assert proc.returncode == 10
    smoke.expect(job, affected_package_count=2, vulnerability_count=2)
    ids = [finding["id"] for finding in tool_result(scan)["findings"]]
    assert ids == ["osv-scanner:a/requirements.txt:PyPI/requests@2.19.0:SPT-TEST-0001",
                   "osv-scanner:b/requirements.txt:PyPI/requests@2.19.0:SPT-TEST-0001"]


def test_the_result_normalizer_keeps_the_image_findings(scan):
    proc, _, _ = scan(FAKE_RC="1", FAKE_REPORT=VULN)
    assert proc.returncode == 10
    normalizers = runpy.run_path(str(ROOT / "commands/file_jobs/workers/result-normalizers.py"))
    tool, normalized = normalizers["normalize_osv"](scan.out / "results/osv-scanner/raw/osv-scanner.json")
    image = tool_result(scan)
    assert tool == "osv-scanner" and normalized["summary"] == image["summary"]
    assert [f["rule_id"] for f in normalized["findings"]] == [f["rule_id"] for f in image["findings"]]
    assert [f["severity"] for f in normalized["findings"]] == [f["severity"] for f in image["findings"]]
    assert {f["location"]["file"] for f in normalized["findings"]} == {str(scan.target.resolve() / "requirements.txt")}


def test_the_data_bundle_layout_is_read_through_a_link(scan):
    shutil.rmtree(scan.db / "osv-scalibr")
    (scan.db / "osv-scalibr").mkdir()  # an empty new layout does not hide the old one
    (scan.db / "osv-scanner/PyPI").mkdir(parents=True)
    (scan.db / "osv-scanner/PyPI/all.zip").write_bytes(b"zip")
    (scan.db / "osv-scanner/npm").mkdir()
    (scan.db / "osv-scanner/npm/all.zip").write_bytes(b"zip")
    (scan.db / "metadata.json").write_text('{"fetched_at": "2026-12-19T10:00:00Z"}', encoding="utf-8")
    proc, job, calls = scan()
    assert proc.returncode == 0
    smoke.expect(job, db_layout="osv-scanner", db_ecosystem_count=2, db_ecosystems="PyPI,npm",
                 db_fetched_at="2026-12-19T10:00:00Z")
    (call,) = calls
    _, cache, zips, _, _, _ = call.split("|")
    assert cache != str(scan.db) and zips == "PyPI/all.zip npm/all.zip "


NPM_MISSING = ("could not load db for npm ecosystem: unable to fetch OSV database: no offline version\n"
               "Error running vulnmatch/osvlocal enricher: could not load db for npm ecosystem: no offline version")


@pytest.mark.parametrize("env,reason", [
    ({"FAKE_RC": "128", "FAKE_REPORT": "none", "FAKE_PACKAGES": "none"}, "found no package sources"),
    ({"FAKE_RC": "127"}, "failed with exit code 127"),
    ({"FAKE_RC": "1", "FAKE_REPORT": VULN, "FAKE_STDERR": NPM_MISSING}, "no usable data for: npm"),
    ({"FAKE_RC": "127", "FAKE_STDERR": NPM_MISSING}, "no usable data for: npm"),
    ({"FAKE_STDERR": "Error running some/other enricher: bad"}, "reported an error: Error running some/other enricher"),
    ({"FAKE_REPORT": "none"}, "wrote no report"),
    ({"FAKE_REPORT": "{}"}, "unreadable report"),
    ({"FAKE_REPORT": "not json"}, "unreadable report"),
    ({"FAKE_RC": "1"}, "disagrees"),
    ({"FAKE_REPORT": VULN}, "disagrees"),
    ({"FAKE_PACKAGES": "none"}, "did not report how many packages"),
    ({"FAKE_PACKAGES": "0"}, "no packages to check"),
    ({"FAKE_FILTERED": "1", "FAKE_NOT_LOADED": "1"}, "can be compared with the database (1 found)"),
    ({"FAKE_FILTERED": "3"}, "can be compared with the database (1 found)"),
    ({"FAKE_FILTERED": "1"}, "can be compared with the database (1 found)"),
    ({"FAKE_PACKAGES": "3", "FAKE_NOT_LOADED": "1"}, "can be compared with the database (3 found)"),
])
def test_scanner_problems_are_not_a_clean_result(scan, env, reason):
    proc, job, calls = scan(**env)
    assert proc.returncode == 20 and len(calls) == 1
    smoke.expect(job, status="error")
    assert reason in job["reason"]
    assert "results" not in job and not (scan.out / "results/osv-scanner/tool-result.json").exists()


def missing(scan):
    lines = (scan.out / "results/osv-scanner/not-scanned.jsonl").read_text(encoding="utf-8").splitlines()
    return [(row["code"], row["path"], row["why"]) for row in map(json.loads, lines)]


@pytest.mark.parametrize("line,expected", [
    ("Error running python/requirements extractor: {}/a/requirements.txt: Open({}/a/requirements.txt): open {}/a/requirements.txt: permission denied",
     ("NOT_READABLE", "a/requirements.txt", "this user cannot read")),
    ("Error running go/gomod extractor: {}/go.mod: could not extract: {}/go.mod:1: unknown directive: mod",
     ("PACKAGES_NOT_READ", "go.mod", "could not read or understand it")),
    # A name can look like another message.
    ("Error running javascript/packagelockjson extractor: {}/could not load db for/package-lock.json: bad",
     ("PACKAGES_NOT_READ", "could not load db for/package-lock.json", "could not read or understand it")),
    ("fserr (non-permission error): open {}/x\ufffd: invalid argument", ("FILE_NOT_READ", "x\ufffd", "invalid argument")),
])
def test_a_file_that_cannot_be_read_is_named_and_does_not_stop_the_scan(scan, line, expected):
    line = line.replace("{}", str(scan.target).lstrip("/"))
    proc, job, _ = scan(FAKE_STDERR=line)
    assert proc.returncode == 30, proc.stderr
    smoke.expect(job, status="failure", exit_code=30, vulnerability_count=0)
    ((code, path, why),) = missing(scan)
    assert (code, path) == expected[:2] and why.endswith(expected[2])
    assert [(gap["code"], gap["count"], gap["at"]) for gap in job["gaps"]] == [(code, 1, [path])]
    # With a vulnerability in the rest, that is what the exit code says.
    proc, job, _ = scan(FAKE_STDERR=line, FAKE_RC="1", FAKE_REPORT=VULN)
    assert proc.returncode == 10 and len(job["gaps"]) == 1 and "reason" not in job
    # If OSV_LOCKFILES names the file, OSV Scanner ends with 127 whatever it finds in the rest.
    proc, job, _ = scan(FAKE_STDERR=line + "\nextraction failed on specified lockfile", FAKE_RC="127", FAKE_REPORT=VULN)
    assert proc.returncode == (10 if "extractor" in line else 20), proc.stderr
    assert len(job["gaps"]) == 1 and ("reason" in job) == (proc.returncode == 20)


@pytest.mark.parametrize("change,reason", [
    ("missing", "no OSV database at"),
    ("file", "not a folder"),
    ("empty", "is empty: expected osv-scalibr"),
    ("zero-bytes", "is empty: expected osv-scalibr"),
    ("other", "is empty: expected osv-scalibr"),
])
def test_database_problems_stop_before_scanning(scan, change, reason):
    shutil.rmtree(scan.db)
    if change == "file":
        scan.db.write_text("x", encoding="utf-8")
    elif change == "empty":
        scan.db.mkdir()
    elif change == "zero-bytes":
        (scan.db / "osv-scalibr/PyPI").mkdir(parents=True)
        (scan.db / "osv-scalibr/PyPI/all.zip").write_bytes(b"")
    elif change == "other":
        (scan.db / "PyPI").mkdir(parents=True)
        (scan.db / "PyPI/all.zip").write_bytes(b"zip")
    proc, job, calls = scan()
    assert proc.returncode == 20 and calls == []
    smoke.expect(job, status="error")
    assert reason in job["reason"] and "db_layout" not in job


@pytest.mark.parametrize("change,reason", [
    ("missing", "target folder not found"),
    ("empty", "nothing is mounted at|target folder is empty"),
    ("file", "not a folder"),
])
def test_target_problems_stop_before_scanning(scan, change, reason):
    for path in scan.target.iterdir():
        path.unlink()
    if change == "missing":
        scan.target.rmdir()
    elif change == "file":
        scan.target.rmdir()
        scan.target.write_text("x", encoding="utf-8")
    raw = scan.out / "results/osv-scanner/raw/osv-scanner.json"
    raw.parent.mkdir(parents=True)
    raw.write_text(CLEAN, encoding="utf-8")
    (scan.out / "results/osv-scanner/tool-result.json").write_text("{}", encoding="utf-8")
    proc, job, calls = scan()
    assert proc.returncode == 20 and calls == []
    assert not raw.exists() and not (scan.out / "results/osv-scanner/tool-result.json").exists()
    assert re.search(reason, job["reason"]) and "vulnerability_count" not in job


def test_packages_that_were_not_compared_are_not_counted_as_checked(scan):
    proc, job, _ = scan(FAKE_PACKAGES="5", FAKE_FILTERED="2")
    assert proc.returncode == 0
    smoke.expect(job, status="success", package_count=3, not_compared_count=2)
    assert jobs.lacks(job) == [("PACKAGES_NOT_COMPARED", 2)]
    assert "Packages checked: 3, not compared: 2" in proc.stderr


def test_the_go_version_of_a_go_mod_is_not_a_checked_package(scan):
    """OSV Scanner counts it, leaves it out and doesn't say so."""
    (scan.target / "go.mod").write_text("module x\n\ngo 1.22\n", encoding="utf-8")
    (scan.target / "old").mkdir()
    (scan.target / "old/go.mod").write_text("module y\n", encoding="utf-8")
    (scan.target / "app.mod").write_text("module z\n\ntoolchain go1.22.1\n", encoding="utf-8")
    (scan.target / "cargo.mod").write_text("go 1.22\n", encoding="utf-8")
    log = "".join(f"Scanned {scan.target.resolve()}/{name} file and found 2 packages\\n"
                  for name in ("go.mod", "old/go.mod", "app.mod", "cargo.mod"))
    proc, job, _ = scan(FAKE_STDERR=log, FAKE_UNKNOWN="1", OSV_LOCKFILES="go.mod:app.mod,requirements.txt:cargo.mod")
    assert proc.returncode == 0
    smoke.expect(job, package_count=7, not_compared_count=2)


def test_relative_paths_are_read_from_the_working_folder(scan, tmp_path):
    proc, job, calls = scan(TARGET_REPO="target", OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="osv-db")
    assert proc.returncode == 0 and job["offline_db_cache"] == str(tmp_path / "osv-db")
    (call,) = calls
    assert call.split("|")[0].endswith(" " + str(scan.target.resolve()))


@pytest.mark.parametrize("value", ["0", "false", "online"])
def test_online_mode_is_refused(scan, value):
    proc, job, calls = scan(OSV_OFFLINE=value)
    assert proc.returncode == 20 and calls == []
    assert "this image scans offline only" in job["reason"]


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs a folder the test user cannot read")
def test_unreadable_target_is_not_a_clean_result(scan):
    scan.target.chmod(0)
    try:
        proc, job, calls = scan()
    finally:
        scan.target.chmod(0o700)
    assert proc.returncode == 20 and calls == []
    assert "target folder is not readable" in job["reason"]


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs a file the test user cannot read")
def test_unreadable_extra_lockfile_is_not_a_clean_result(scan):
    (scan.target / "app.lock").write_text("requests==2.19.0\n", encoding="utf-8")
    (scan.target / "app.lock").chmod(0)
    proc, job, calls = scan(OSV_LOCKFILES="requirements.txt:app.lock")
    assert proc.returncode == 20 and calls == []
    assert "entry is not readable: requirements.txt:app.lock" in job["reason"]


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs a folder the test user cannot list")
@pytest.mark.parametrize("mode", [0o300, 0o600, 0])
def test_a_folder_that_cannot_be_listed_is_not_a_clean_result(scan, mode):
    # OSV Scanner skips such a folder without an error, even when it can be entered.
    sub = scan.target / "examples/sub"
    sub.mkdir(parents=True)
    (sub / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    sub.chmod(mode)
    try:
        proc, job, calls = scan(OSV_EXCLUDE="examples")
    finally:
        sub.chmod(0o700)
    assert proc.returncode == 30 and len(calls) == 1
    assert [(gap["code"], gap.get("at")) for gap in job["gaps"]] == [("NOT_READABLE", ["examples/sub"]), ("FOLDERS_LEFT_OUT", None)]


def test_image_pins_a_checked_release():
    dockerfile = (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8")
    version = re.search(r"^ARG OSV_SCANNER_VERSION=(\S+)$", dockerfile, re.M)[1]
    assert re.search(r"^ARG OSV_SCANNER_SHA256=[0-9a-f]{64}$", dockerfile, re.M)
    assert "sha256sum --check --strict" in dockerfile and not re.search(r"\| *(ba)?sh\b", dockerfile)
    assert tuple(int(part) for part in version.split(".")) >= (2, 8, 0)


def test_a_report_that_cannot_be_written_is_told_to_the_program(scan, tmp_path):
    jobs.unwritable_report(tmp_path)
    jobs.not_written(scan(raw=True), scan.out, "osv-scanner")


def test_a_stop_while_the_report_is_written_leaves_no_clean_report(scan, tmp_path):
    # The stand-in writes the real report and then stops the wrapper, once.
    emit, first = tmp_path / "fake-bin/emit-job-report", tmp_path / "first"
    emit.write_text(f"""#!/bin/bash
"{tmp_path}/runtime/emit-job-report" "$@" || exit 1
[[ -e "{first}" ]] || {{ touch "{first}"; kill -TERM $PPID; }}
""", encoding="utf-8")
    emit.chmod(0o700)
    proc, job, _ = scan()
    assert first.exists() and proc.returncode == 20
    smoke.expect(job, status="error", reason="the wrapper was stopped")
    assert not list((scan.out / "results").rglob("tool-result.json"))
