"""Run the image-scanner wrapper with a stand-in Grype, without a container daemon."""

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq"),
    reason="uses the Linux image's bash and jq interface",
)

# Answers "db status -o json" with FAKE_DB_STATUS ("none" prints nothing) and
# FAKE_DB_RC. For a scan, it writes FAKE_REPORT to the --file report: an empty
# FAKE_REPORT leaves a 0-byte file, as Grype does before it fails, and "none"
# leaves no file. Every call is logged with Grype's age settings.
FAKE_GRYPE = r"""#!/bin/sh
printf '%s|%s|%s\n' "${GRYPE_DB_VALIDATE_AGE:-}" "${GRYPE_DB_MAX_ALLOWED_BUILT_AGE:-}" "$*" >> "$FAKE_LOG"
if [ "$1 $2" = "db status" ]; then
    [ "$FAKE_DB_STATUS" = none ] || printf '%s\n' "$FAKE_DB_STATUS"
    [ -z "${FAKE_DB_STDERR:-}" ] || printf '%s\n' "$FAKE_DB_STDERR" >&2
    exit "${FAKE_DB_RC:-0}"
fi
out=""; prev=""
for arg in "$@"; do [ "$prev" = --file ] && out=$arg; prev=$arg; done
[ "$FAKE_REPORT" = none ] || printf '%s' "$FAKE_REPORT" > "$out"
[ -z "${FAKE_NULS:-}" ] || printf '\000\000' >> "$out"
[ -z "${FAKE_STDERR:-}" ] || printf '%s\n' "$FAKE_STDERR" >&2
exit "${FAKE_RC:-0}"
"""
# The line Grype 0.124.0 printed in the image when its database was too old.
DB_TOO_OLD = ("[0002] ERROR failed to load vulnerability db: the vulnerability database was built "
              "16 hours ago (max allowed age is 1 second)")
DIGEST = "xxh64:31d98b27c9394067"
ARCHIVE_SHA = "62f8dda9990be848d4a7898a1211bda0ec619322c5354802ef4ee1108de4f1a4"


def built(days_ago, hours=0):
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_ago, hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def report(count, severity="Low", fixed=False):
    fix = {"versions": ["1.2.12"], "state": "fixed"} if fixed else {"versions": [], "state": "not-fixed"}
    matches = [{"vulnerability": {"id": f"CVE-2024-{n:04d}", "severity": severity, "fix": fix},
                "artifact": {"name": "zlib", "version": "1.2.11"}} for n in range(count)]
    return json.dumps({"matches": matches, "source": {"type": "directory"}})

# syft TARGET --config FILE --output syft-json=FILE [--exclude PATTERN]
FAKE_SYFT = r"""#!/bin/sh
printf 'syft|%s|%s|%s\n' "$(cat "$3")" "$(env | sed -n 's/^SYFT_//p' | grep -v '^WORK=' | sort | tr '\n' ' ')" "$*" >> "$FAKE_LOG"
[ -z "${FAKE_SYFT_RC:-}" ] || echo "syft fell over"
printf '%s' "${FAKE_FILES:-{\}}" > "${5#*=}"
exit "${FAKE_SYFT_RC:-0}"
"""


@pytest.fixture
def scan(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "grype").write_text(FAKE_GRYPE, encoding="utf-8")
    (fake / "grype").chmod(0o700)
    (fake / "syft").write_text(FAKE_SYFT, encoding="utf-8")
    (fake / "syft").chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    (target / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    out = tmp_path / "out"
    calls = tmp_path / "calls.log"
    db = tmp_path / "db"
    (db / "6").mkdir(parents=True)
    (db / "6/import.json").write_text(json.dumps({"digest": DIGEST, "source": "manual import"}), encoding="utf-8")
    path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath))
    tool_schema = Draft7Validator(json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8")))

    def status(days_ago=1, **fields):
        value = {"schemaVersion": "v6.1.11", "from": "manual import", "built": built(days_ago),
                 "path": str(db / "6/vulnerability.db"), "valid": True}
        value.update(fields)
        return json.dumps({k: v for k, v in value.items() if v is not None})

    def run(raw=False, cwd=tmp_path, **env):
        settings = {"PATH": path, "IMAGE_SCAN_TARGET": str(target), "FAKE_LOG": str(calls),
                    "GRYPE_DB_CACHE_DIR": str(db), "FAKE_RC": "0", "FAKE_REPORT": report(0),
                    "FAKE_DB_STATUS": status()}
        settings.update(env)
        proc = installed("run-image-scanner", out, "image-scanner-test", cwd=cwd, check=False, **settings)
        if raw:
            return proc
        # Every report file must be valid JSON, whatever happened.
        for path_ in out.rglob("*.json"):
            json.loads(path_.read_text(encoding="utf-8"))
        job = jobs.scanned(proc, out / "job-report.json")
        result = smoke.read(out / "results/image-scanner/tool-result.json")
        tool_schema.validate(result)
        assert job["results"] == result
        lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        run.syft = [line for line in lines if line.startswith("syft|")]
        lines = [line for line in lines if line not in run.syft]
        assert not (out / "results/image-scanner/.syft").exists()
        return proc, job, result, lines

    run.target, run.out, run.db, run.status, run.path = target, out, db, status, path
    return run


def old_data(job):
    """What the gap about an old database says."""
    return next(gap["message"] for gap in job["gaps"] if gap["code"] == "DATA_OLD")


def log(scan):
    return (scan.out / "logs/image-scanner.log").read_text(encoding="utf-8")


def test_what_grype_leaves_out_is_a_gap(scan):
    """Grype says so of a distribution without support, and takes .grype.yaml from the folder that it runs in."""
    said = '1 packages from EOL distro "sample 8" - vulnerability data may be incomplete or outdated'
    _, job, _, _ = scan(FAKE_STDERR=said)
    assert jobs.lacks(job) == [("TOOL_WARNED", 1)] and said in job["gaps"][0]["message"]
    assert scan(cwd=scan.target)[1]["gaps"] == []
    (scan.target / ".grype.yaml").write_text("ignore: [{package: {name: requests}}]\n", encoding="utf-8")
    (scan.target / ".grype").mkdir()
    (scan.target / ".grype/config.yaml").write_text("", encoding="utf-8")
    proc, job, _, _ = scan(cwd=scan.target)
    assert proc.returncode == 0 and jobs.lacks(job) == [("SETTINGS_IN_TARGET", None)]
    assert f"from .grype.yaml .grype/config.yaml in {scan.target}." in job["gaps"][0]["message"]


def test_a_threshold_of_grype_leaves_nothing_out(scan):
    said = "[0001] ERROR discovered vulnerabilities at or above the severity threshold"
    proc, job, _, _ = scan(FAKE_RC="2", FAKE_REPORT=report(2, "High"), FAKE_STDERR=said)
    assert proc.returncode == 10 and job["gaps"] == []


def test_the_steps_of_grype_go_to_the_log_and_its_warnings_to_the_screen(scan):
    said = ("[0003]  INFO loaded DB status=valid\n[0017]  INFO gathered packages packages=445\n"
            "[0018]  WARN something odd")
    proc, job, _, _ = scan(FAKE_STDERR=said)
    assert jobs.lacks(job) == [("TOOL_WARNED", 1)] and "WARN something odd" in job["gaps"][0]["message"]
    assert proc.returncode == 0 and "WARN something odd" in proc.stderr and "INFO loaded DB" not in proc.stdout + proc.stderr
    assert said in log(scan)
    # A step is no reason for a failure.
    _, job, _, _ = scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR="killed\n[0018]  INFO gathered packages packages=445")
    assert "killed" in job["reason"] and "INFO" not in job["reason"]


def counts(**values):
    base = {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0}
    base.update(values)
    return base


@pytest.mark.parametrize("count,code,status", [(0, 0, "success"), (3, 10, "failure")])
def test_completed_scan(scan, count, code, status):
    proc, job, result, calls = scan(FAKE_REPORT=report(count))
    assert proc.returncode == code, proc.stderr
    smoke.expect(job, status=status, tool="image-scanner", exit_code=code, finding_count=count, fixable_count=0)
    assert "reason" not in job and "warning" not in job
    assert f"Image scanning finished: status {status}, exit code {code}" in proc.stderr
    assert result["summary"] == {"total": count, "critical": 0, "high": 0, "medium": 0, "low": count, "info": 0}
    assert result["severity_counts"] == counts(low=count)
    assert result["fixable"] == {**counts(), "total": 0}
    assert result["findings"] == []
    assert len(smoke.read(scan.out / "results/image-scanner/raw/grype.json")["matches"]) == count
    # The status is read with Grype's own age check off, and the scan runs with
    # Grype's limit one day past SPT's 90 days.
    status_call, scan_call = calls
    assert status_call == "false||db status -o json"
    assert scan_call == f"true|2184h|{scan.target} -v -o json --file {scan.out}/results/image-scanner/raw/grype.json"


def test_severities_come_from_grype_and_fixable_rows_are_counted(scan):
    matches = (json.loads(report(2, "Critical", fixed=True))["matches"]
               + json.loads(report(1, "High", fixed=True))["matches"]
               + json.loads(report(3, "High"))["matches"]
               + json.loads(report(1, "Medium"))["matches"]
               + json.loads(report(2, "Negligible", fixed=True))["matches"]
               + json.loads(report(1, "Unknown"))["matches"]
               + [{"vulnerability": {"id": "CVE-2024-9999"}}])
    proc, job, result, _ = scan(FAKE_REPORT=json.dumps({"matches": matches}))
    assert proc.returncode == 10, proc.stderr
    smoke.expect(job, status="failure", exit_code=10, finding_count=11, fixable_count=5)
    assert result["summary"] == {"total": 11, "critical": 2, "high": 4, "medium": 1, "low": 0, "info": 4}
    assert result["severity_counts"] == counts(critical=2, high=4, medium=1, negligible=2, unknown=2)
    assert result["fixable"] == {**counts(critical=2, high=1, negligible=2), "total": 5}
    assert "Matches: 11, of which 5 have a fix" in proc.stderr


@pytest.mark.parametrize("severity,fixed", [
    ("Negligible", False), ("Unknown", False), ("Low", False), ("Critical", True), (None, False),
])
def test_any_match_gives_10(scan, severity, fixed):
    # Every severity counts, with or without a fix, and also with no severity at all.
    found = json.loads(report(1, severity, fixed=fixed))
    if severity is None:
        del found["matches"][0]["vulnerability"]["severity"]
    proc, job, result, _ = scan(FAKE_REPORT=json.dumps(found))
    assert proc.returncode == 10, proc.stderr
    smoke.expect(job, status="failure", exit_code=10, finding_count=1, fixable_count=int(fixed))
    assert result["summary"]["total"] == 1


@pytest.mark.parametrize("count,code,status", [(2, 10, "failure"), (0, 0, "success")])
def test_a_fail_on_threshold_does_not_change_the_result(scan, count, code, status):
    # Grype exits 2 over a GRYPE_FAIL_ON_SEVERITY threshold and 0 under it. Any match gives 10.
    grype_rc = "2" if count else "0"
    proc, job, result, _ = scan(FAKE_RC=grype_rc, FAKE_REPORT=report(count, "High", fixed=True),
                                FAKE_STDERR="[0001] ERROR discovered vulnerabilities at or above the severity threshold",
                                GRYPE_FAIL_ON_SEVERITY="high")
    assert proc.returncode == code, proc.stderr
    smoke.expect(job, status=status, exit_code=code, finding_count=count, fixable_count=count)
    assert "reason" not in job
    assert result["summary"]["high"] == count
    # Under the threshold, matches still give 10.
    proc, job, _, _ = scan(FAKE_REPORT=report(1, "Low"), GRYPE_FAIL_ON_SEVERITY="high")
    assert proc.returncode == 10 and job["status"] == "failure"


def test_every_report_names_the_database(scan):
    when = built(3)
    proc, job, result, _ = scan(FAKE_DB_STATUS=scan.status(built=when))
    assert proc.returncode == 0, proc.stderr
    smoke.expect(job, grype_db_built=when, grype_db_age_days=3, grype_db_freshness="ok",
                 grype_db_schema="v6.1.11", grype_db_checksum=DIGEST)
    assert "grype_db_archive_sha256" not in job
    assert result["database"] == {
        "built": when, "age_days": 3, "schema_version": "v6.1.11", "checksum": DIGEST,
        "source": "manual import", "freshness": "ok", "warn_after_days": 35, "max_age_days": 90,
    }
    assert json.loads((scan.out / "results/image-scanner/raw/grype-db-status.json").read_text())["built"] == when


def test_the_archive_checksum_comes_from_the_imported_manifest(scan):
    when = built(2)
    manifest = scan.db / "grype-db-manifest.json"
    manifest.write_text(json.dumps({"built": when, "archive_sha256": ARCHIVE_SHA}), encoding="utf-8")
    _, job, result, _ = scan(FAKE_DB_STATUS=scan.status(built=when))
    smoke.expect(job, grype_db_archive_sha256=ARCHIVE_SHA)
    assert result["database"]["archive_sha256"] == ARCHIVE_SHA

    # A manifest left from another import is not this database's.
    manifest.write_text(json.dumps({"built": built(40), "archive_sha256": ARCHIVE_SHA}), encoding="utf-8")
    _, job, result, _ = scan(FAKE_DB_STATUS=scan.status(built=when))
    assert "grype_db_archive_sha256" not in job and "archive_sha256" not in result["database"]


def test_the_archive_checksum_comes_from_grypes_download_address(scan):
    source = ("https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.11_2026-12-20T00:17:58Z_1797747511.tar.zst"
              f"?checksum=sha256%3A{ARCHIVE_SHA}")
    _, job, _, _ = scan(FAKE_DB_STATUS=scan.status(**{"from": source}))
    smoke.expect(job, grype_db_archive_sha256=ARCHIVE_SHA)


def test_a_database_over_35_days_warns_and_still_scans(scan):
    proc, job, result, _ = scan(FAKE_DB_STATUS=scan.status(36), FAKE_REPORT=report(1))
    assert proc.returncode == 10, proc.stderr
    smoke.expect(job, status="failure", exit_code=10, finding_count=1, grype_db_age_days=36,
                 grype_db_freshness="warn")
    assert "more than 35 days ago. Request a new database now" in old_data(job)
    assert "after 90 days" in old_data(job)
    assert result["database"]["freshness"] == "warn"
    assert old_data(job) in proc.stderr and old_data(job) in log(scan)


def test_a_database_over_90_days_is_not_used(scan):
    when = built(91)
    proc, job, result, calls = scan(FAKE_DB_STATUS=scan.status(built=when))
    assert proc.returncode == 20, proc.stderr
    smoke.expect(job, status="error", exit_code=20, grype_db_built=when, grype_db_age_days=91,
                 grype_db_freshness="too_old", grype_db_checksum=DIGEST)
    assert job["reason"].startswith(f"the vulnerability database was built {when}, more than 90 days ago, "
                                    "which is over the limit. Request a new database")
    assert "IMAGE_SCAN_DB_MAX_AGE_DAYS" in job["reason"]
    smoke.expect(result, status="error", reason=job["reason"], findings=[])
    assert result["database"]["freshness"] == "too_old"
    assert "finding_count" not in job and "summary" not in result
    assert len(calls) == 1, "Grype must not scan with a database over the limit"


def test_limits_are_whole_days(scan):
    # 35 days and 23 hours is over 35 days: it warns. Just under 90 days still scans.
    _, job, _, _ = scan(FAKE_DB_STATUS=scan.status(built=built(35, hours=23)))
    smoke.expect(job, status="success", grype_db_age_days=35, grype_db_freshness="warn")
    _, job, _, _ = scan(FAKE_DB_STATUS=scan.status(built=built(89, hours=23)))
    smoke.expect(job, status="success", grype_db_age_days=89, grype_db_freshness="warn")
    assert "more than 35 days ago" in old_data(job)
    _, job, _, _ = scan(FAKE_DB_STATUS=scan.status(built=built(34, hours=23)))
    smoke.expect(job, status="success", grype_db_freshness="ok")


@pytest.mark.parametrize("env,code,freshness,grype_limit", [
    ({"IMAGE_SCAN_DB_MAX_AGE_DAYS": "120"}, 0, "warn", "2904h"),
    ({"IMAGE_SCAN_DB_WARN_DAYS": "100", "IMAGE_SCAN_DB_MAX_AGE_DAYS": "120"}, 0, "ok", "2904h"),
    ({"IMAGE_SCAN_DB_MAX_AGE_DAYS": "30"}, 20, "too_old", None),
    ({"IMAGE_SCAN_DB_WARN_DAYS": "0", "IMAGE_SCAN_DB_MAX_AGE_DAYS": "0100"}, 0, "warn", "2424h"),
])
def test_both_limits_can_be_overridden(scan, env, code, freshness, grype_limit):
    proc, job, result, calls = scan(FAKE_DB_STATUS=scan.status(91), **env)
    assert proc.returncode == code, proc.stderr
    smoke.expect(job, grype_db_freshness=freshness)
    assert result["database"]["max_age_days"] == int(env["IMAGE_SCAN_DB_MAX_AGE_DAYS"])
    if grype_limit:
        assert calls[-1].startswith(f"true|{grype_limit}|")


def test_callers_cannot_switch_grypes_age_check_off(scan):
    _, _, _, calls = scan(GRYPE_DB_VALIDATE_AGE="false", GRYPE_DB_MAX_ALLOWED_BUILT_AGE="1s")
    assert calls[-1].startswith("true|2184h|")
    proc, job, _, _ = scan(FAKE_DB_STATUS=scan.status(91), GRYPE_DB_VALIDATE_AGE="false")
    assert proc.returncode == 20 and job["grype_db_freshness"] == "too_old"


@pytest.mark.parametrize("name,value", [
    ("IMAGE_SCAN_DB_WARN_DAYS", "35d"),
    ("IMAGE_SCAN_DB_MAX_AGE_DAYS", "-1"),
    ("IMAGE_SCAN_DB_MAX_AGE_DAYS", "9 0"),
    ("IMAGE_SCAN_DB_MAX_AGE_DAYS", "100000"),
])
def test_a_bad_limit_is_did_not_scan(scan, name, value):
    proc, job, result, calls = scan(**{name: value})
    assert proc.returncode == 20, proc.stderr
    smoke.expect(job, status="error", exit_code=20)
    assert job["reason"] == f"{name} must be a whole number of days from 0 to 99999, not '{value}'"
    assert "database" not in result and calls == []


@pytest.mark.parametrize("status,reason", [
    # What Grype 0.124.0 printed with no database.
    ('{"schemaVersion": "", "path": "/db/6/vulnerability.db", "valid": false, "error": "database does not exist"}',
     "the vulnerability database is missing or its build date cannot be read: database does not exist"),
    ('{"schemaVersion": "", "built": "0001-01-01T00:00:00Z", "valid": false}',
     "the vulnerability database is missing or its build date cannot be read"),
    ('{"schemaVersion": "v6.1.11", "built": "yesterday", "valid": true}',
     "the vulnerability database is missing or its build date cannot be read"),
    ('{"schemaVersion": "v6.1.11", "built": "2026-13-45T00:00:00Z", "valid": true}',
     "the vulnerability database is missing or its build date cannot be read"),
    ('{"schemaVersion": "v6.1.11", "built": null, "valid": true}',
     "the vulnerability database is missing or its build date cannot be read"),
    ("none", "grype could not report its database status"),
    ("not json", "grype could not report its database status"),
    ('["a list"]', "grype could not report its database status"),
])
def test_an_unknown_database_date_is_did_not_scan(scan, status, reason):
    proc, job, result, calls = scan(FAKE_DB_STATUS=status, FAKE_DB_RC="1")
    assert proc.returncode == 20, proc.stderr
    smoke.expect(job, status="error", exit_code=20)
    assert job["reason"].startswith(reason)
    assert "grype_db_built" not in job and "database" not in result
    assert len(calls) == 1, "Grype must not scan without a known database date"


def test_an_invalid_database_is_did_not_scan(scan):
    when = built(4)
    proc, job, result, calls = scan(FAKE_DB_STATUS=scan.status(built=when, valid=False, error="checksum mismatch"))
    assert proc.returncode == 20
    assert job["reason"] == "the vulnerability database is not valid: checksum mismatch"
    # The date was readable, so the report still names the database.
    smoke.expect(job, grype_db_built=when, grype_db_age_days=4, grype_db_checksum=DIGEST)
    assert result["database"]["built"] == when
    assert len(calls) == 1


def test_a_build_date_in_the_future_is_did_not_scan(scan):
    proc, job, result, _ = scan(FAKE_DB_STATUS=scan.status(-3))
    assert proc.returncode == 20
    assert "is in the future. Check the clock" in job["reason"]
    smoke.expect(job, grype_db_freshness="future")
    # A few hours ahead is clock skew, not a fault.
    proc, job, _, _ = scan(FAKE_DB_STATUS=scan.status(0, built=built(0, hours=-5)))
    assert proc.returncode == 0 and job["grype_db_age_days"] == 0


@pytest.mark.parametrize("env,reason", [
    ({"FAKE_RC": "1", "FAKE_REPORT": "", "FAKE_STDERR": DB_TOO_OLD},
     "grype failed with exit code 1: failed to load vulnerability db: the vulnerability database was built"
     " 16 hours ago (max allowed age is 1 second) (see logs/image-scanner.log)"),
    ({"FAKE_RC": "1", "FAKE_REPORT": report(2)}, "grype failed with exit code 1"),
    ({"FAKE_REPORT": ""}, "grype wrote no report"),
    ({"FAKE_REPORT": "none"}, "grype wrote no report"),
    ({"FAKE_REPORT": '{"matches": [{"vulnerability": '}, "grype wrote an unreadable report"),
    ({"FAKE_REPORT": "{}"}, "grype wrote an unreadable report"),
    ({"FAKE_REPORT": '{"matches": {}}'}, "grype wrote an unreadable report"),
    ({"FAKE_REPORT": '{"matches": ["x"]}'}, "grype wrote an unreadable report"),
    ({"FAKE_REPORT": '{"matches": [{"vulnerability": "x"}]}'}, "grype wrote an unreadable report"),
    ({"FAKE_RC": "2", "FAKE_REPORT": report(0)}, "disagrees with its report of 0 matches"),
])
def test_grype_problems_are_did_not_scan(scan, env, reason):
    proc, job, result, _ = scan(**env)
    assert proc.returncode == 20, proc.stderr
    smoke.expect(job, status="error", exit_code=20, grype_db_freshness="ok")
    assert reason in job["reason"] and job["reason"].endswith("(see logs/image-scanner.log)")
    assert "finding_count" not in job and "summary" not in result
    smoke.expect(result, status="error", reason=job["reason"], findings=[])
    assert result["database"]["checksum"] == DIGEST
    # An empty or unreadable report is not left behind to be read as a result.
    assert not (scan.out / "results/image-scanner/raw/grype.json").exists()


@pytest.mark.parametrize("env", [{"FAKE_REPORT": "\n"}, {"FAKE_NULS": "1"}])
def test_a_damaged_report_is_not_clean_with_rocky_jq(rocky_jq, scan, env):
    proc, job, _, _ = scan(**env)
    assert proc.returncode == 20 and "unreadable report" in job["reason"]


def test_grype_causes_are_kept_and_the_reason_stays_short(scan):
    causes = "[0003] ERROR failed to catalog: errors occurred attempting to resolve '/nope':\n" \
             "  - snap: not found\n  - directory: no such file or directory\n[0004]  INFO later line"
    _, job, _, _ = scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR=causes)
    assert ("resolve '/nope': - snap: not found - directory: no such file or directory "
            "(see logs/image-scanner.log)") in job["reason"]
    assert "later line" not in job["reason"]

    proc, job, _, _ = scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR="[0002] ERROR " + "x" * 5000)
    assert proc.returncode == 20
    assert len(job["reason"]) < 400 and "x" * 300 in job["reason"]
    assert "x" * 5000 in log(scan)


def test_without_an_error_line_the_last_output_line_is_the_detail(scan):
    # A warning about the database's age is not taken for Grype's last words.
    _, job, _, _ = scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR="first\nsegmentation fault\n\n",
                        FAKE_DB_STATUS=scan.status(40))
    assert job["reason"] == "grype failed with exit code 1: segmentation fault (see logs/image-scanner.log)"
    assert "Request a new database now" in old_data(job)


def test_the_log_starts_fresh(scan):
    scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR="[0002] ERROR an old failure")
    _, job, _, _ = scan(FAKE_DB_STATUS=scan.status(95))
    assert "old failure" not in log(scan) and job["grype_db_freshness"] == "too_old"


@pytest.mark.parametrize("env,status", [
    ({"FAKE_REPORT": report(0)}, "success"),
    ({"FAKE_REPORT": report(3)}, "failure"),
    ({"FAKE_RC": "1", "FAKE_REPORT": "", "FAKE_STDERR": DB_TOO_OLD}, "error"),
    ({"FAKE_DB_STATUS": "none", "FAKE_DB_RC": "1"}, "error"),
])
def test_job_validation_reads_every_outcome(scan, installed, tmp_path, env, status):
    scan(**env)
    installed("emit-artifact-manifest", scan.out, "image-scanner-test")

    def validate(out, *options):
        return subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "scripts/file_jobs.py", "validate", "--input", scan.out,
             "--artifacts", tmp_path / out, "--expect-job-id", "image-scanner-test",
             "--expect-tool", "image-scanner", *options],
            cwd=tmp_path, capture_output=True, text=True, timeout=20, env={**os.environ, "JOB_ID": "review"},
        )

    proc = validate("checked", "--expect-status", status)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    # Neither findings nor a did-not-scan job pass as a clean scan.
    assert validate("as-success").returncode == (0 if status == "success" else 1)


def test_the_image_sets_grypes_limit_to_the_scanner_limit():
    # Grype run directly in the image must accept what run-image-scanner accepts.
    dockerfile = (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8")
    wrapper = (ROOT / "images/scanners/image-scanner/run-image-scanner.sh").read_text(encoding="utf-8")
    days = re.findall(r"\bIMAGE_SCAN_DB_MAX_AGE_DAYS=([0-9]+)\b", dockerfile)
    hours = re.findall(r"\bGRYPE_DB_MAX_ALLOWED_BUILT_AGE=([0-9]+)h\b", dockerfile)
    assert len(days) == 1 and len(hours) == 1
    assert int(hours[0]) == int(days[0]) * 24
    assert re.search(r'^: "\$\{IMAGE_SCAN_DB_MAX_AGE_DAYS:=' + days[0] + r'\}"$', wrapper, re.M)


def test_the_image_installs_every_command():
    dockerfile = (ROOT / "images/scanners/Dockerfile").read_text(encoding="utf-8").replace("\\\n", " ")
    usage = (ROOT / "images/scanners/scan_help.py").read_text(encoding="utf-8")
    for folder, command in (("secrets/", "run-secrets"), ("osv-scanner/", "run-osv-scanner"), ("sbom/", "run-sbom"),
                            ("image-scanner/", "run-image-scanner"), ("image-scanner/", "import-grype-db"),
                            ("", "list-scanners")):
        assert re.search(rf"^COPY images/scanners/{folder}{command}\.sh /usr/local/bin/{command}$", dockerfile, re.M)
        assert re.search(rf"^RUN .*chmod 0755 [^&]*\b{command}\b", dockerfile, re.M)
        assert command == "list-scanners" or f'    "{command}": {{' in usage


def test_results_from_an_earlier_run_are_not_reused(scan):
    raw = scan.out / "results/image-scanner/raw/grype.json"
    raw.parent.mkdir(parents=True)
    raw.write_text(report(5), encoding="utf-8")
    (raw.parent / "grype-db-status.json").write_text(scan.status(), encoding="utf-8")
    proc, job, _, _ = scan(FAKE_REPORT="none")
    assert proc.returncode == 20 and "grype wrote no report" in job["reason"]
    assert not raw.exists()
    proc, job, _, _ = scan(FAKE_DB_STATUS="none")
    assert proc.returncode == 20 and not (raw.parent / "grype-db-status.json").exists()


def test_a_link_to_a_folder_is_scanned(scan, tmp_path):
    (tmp_path / "current").symlink_to("target")
    for prefix in ("", "dir:"):
        assert scan(IMAGE_SCAN_TARGET=f"{prefix}{tmp_path / 'current'}")[0].returncode == 0


def test_an_empty_folder_is_not_a_clean_scan(scan, tmp_path):
    (tmp_path / "empty").mkdir()
    proc, job, _, calls = scan(IMAGE_SCAN_TARGET=str(tmp_path / "empty"))
    assert proc.returncode == 20 and "target folder is empty" in job["reason"]
    assert calls == []


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs paths the test user cannot read")
@pytest.mark.parametrize("prefix", ["", "dir:"])
def test_an_unreadable_folder_is_not_a_clean_scan(scan, prefix):
    private = scan.target / "private"
    private.mkdir(mode=0)
    proc, job, _, calls = scan(IMAGE_SCAN_TARGET=f"{prefix}{scan.target}")
    private.chmod(0o700)
    assert proc.returncode == 30 and "reason" not in job and calls
    assert (job["status"], job["finding_count"]) == ("failure", 0)
    assert [(gap["code"], gap["count"], gap["at"]) for gap in job["gaps"]] == [("NOT_READABLE", 1, ["private"])]
    assert (scan.out / "results/image-scanner/not-scanned.jsonl").is_file()
    assert not list((scan.out / "results/image-scanner").glob(".*"))


def test_an_unexpected_stop_is_did_not_scan(scan, installed, tmp_path):
    # The artifacts folder cannot be made: the wrapper gives 20, never 0, 1 or 10.
    blocked = tmp_path / "blocked"
    blocked.write_text("", encoding="utf-8")
    proc = installed("run-image-scanner", blocked / "out", "image-scanner-test", check=False,
                     PATH=scan.path, IMAGE_SCAN_TARGET=str(scan.target), FAKE_LOG=str(tmp_path / "calls.log"),
                     FAKE_REPORT=report(2), FAKE_DB_STATUS=scan.status())
    assert proc.returncode == 20, proc.stderr
    assert f"Cannot write to ARTIFACTS_DIR={blocked / 'out'}" in proc.stderr
    assert not (tmp_path / "calls.log").exists(), "Grype must not run"


def test_a_report_that_cannot_be_written_is_told_to_the_program(scan, tmp_path):
    jobs.unwritable_report(tmp_path)
    jobs.not_written(scan(raw=True), scan.out, "image-scanner")


def test_a_package_file_that_nobody_understood_is_not_clean(scan):
    files = json.dumps({"files": [
        {"location": {"path": "/lib/cut.jar"}, "unknowns": ["java-archive-cataloger: unable to read files from java archive: zip: not a valid zip file"]},
        {"location": {"path": "/prog"}, "unknowns": ["unknowns-labeler: no package identified in executable file"]},
        {"location": {"path": "/good.jar"}}]})
    for count, code in ((0, 30), (1, 10)):
        proc, job, _, _ = scan(FAKE_FILES=files, FAKE_REPORT=report(count), GRYPE_PLATFORM="linux/arm64", GRYPE_SEARCH_SCOPE="all-layers",
                               GRYPE_FROM="docker", GRYPE_DEFAULT_IMAGE_PULL_SOURCE="podman", SYFT_EXCLUDE="**/*.jar")
        assert proc.returncode == code and jobs.lacks(job) == [("PACKAGES_NOT_READ", 1)]
        rows = (scan.out / "results/image-scanner/not-scanned.jsonl").read_text(encoding="utf-8").splitlines()
        assert [json.loads(row)["path"] for row in rows] == ["lib/cut.jar"]
        # What Grype reads, and no settings of the target or for Syft alone.
        settings = "CHECK_FOR_APP_UPDATE=false FILE_METADATA_DIGESTS= FILE_METADATA_SELECTION=all FROM=docker PLATFORM=linux/arm64 SCOPE=all-layers SOURCE_IMAGE_DEFAULT_PULL_SOURCE=podman "
        assert len(scan.syft) == 1 and scan.syft[0].startswith(f"syft|{{}}|{settings}|{scan.target} --config ")


def test_an_archive_that_grype_does_not_open_is_named(scan):
    files = [{"location": {"path": "/lib/tool.whl"}, "metadata": {"type": "RegularFile"}}]
    proc, job, _, _ = scan(FAKE_FILES=json.dumps({"files": files}))
    assert proc.returncode == 0 and [(gap["code"], gap["at"]) for gap in job["gaps"]] == [("NOT_OPENED", ["lib/tool.whl"])]
    # It does not hide a damaged file, which still counts.
    files.append({"location": {"path": "/lib/cut.jar"}, "unknowns": ["java-archive-cataloger: unable to read files from java archive: zip: not a valid zip file"]})
    proc, job, _, _ = scan(FAKE_FILES=json.dumps({"files": files}))
    assert proc.returncode == 30 and jobs.lacks(job) == [("PACKAGES_NOT_READ", 1), ("NOT_OPENED", 1)]


@pytest.mark.parametrize("env", [{"FAKE_SYFT_RC": "1"}, {"FAKE_FILES": "not JSON"}])
def test_a_scan_that_cannot_tell_what_was_not_understood_is_not_clean(scan, env):
    proc, job, _, _ = scan(**env)
    assert proc.returncode == 30 and jobs.lacks(job) == [("FILE_NOT_READ", 1)]
    assert ("syft fell over" in log(scan)) == ("FAKE_SYFT_RC" in env)


def test_an_sbom_has_no_files_to_ask_about(scan):
    proc, job, _, _ = scan(IMAGE_SCAN_TARGET="sbom:/some/sbom.json")
    assert proc.returncode == 0 and jobs.lacks(job) == [] and scan.syft == []
