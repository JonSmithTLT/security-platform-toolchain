"""Run the image-scanner wrapper with a stand-in Grype, without a container daemon."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq"),
    reason="uses the Linux image's bash and jq interface",
)

# Grype creates the --file report before it fails, so an empty FAKE_REPORT
# leaves a 0-byte file. "none" leaves no file.
FAKE_GRYPE = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_LOG"
out=""; prev=""
for arg in "$@"; do [ "$prev" = --file ] && out=$arg; prev=$arg; done
[ "$FAKE_REPORT" = none ] || printf '%s' "$FAKE_REPORT" > "$out"
[ -z "${FAKE_STDERR:-}" ] || printf '%s\n' "$FAKE_STDERR" >&2
exit "${FAKE_RC:-0}"
"""
# The line Grype 0.124.0 printed in the image when its database was too old.
DB_TOO_OLD = ("[0002] ERROR failed to load vulnerability db: the vulnerability database was built "
              "16 hours ago (max allowed age is 1 second)")


def report(count):
    matches = [{"vulnerability": {"id": f"CVE-2024-{n:04d}", "severity": "Low"},
                "artifact": {"name": "zlib", "version": "1.2.11"}} for n in range(count)]
    return json.dumps({"matches": matches, "source": {"type": "directory"}})


@pytest.fixture
def scan(tmp_path, installed):
    fake = tmp_path / "fake-bin"
    fake.mkdir()
    (fake / "grype").write_text(FAKE_GRYPE, encoding="utf-8")
    (fake / "grype").chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    out = tmp_path / "out"
    calls = tmp_path / "calls.log"
    path = os.pathsep.join((str(fake), str(tmp_path / "runtime"), str(Path(sys.executable).parent), os.defpath))
    tool_schema = Draft7Validator(json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8")))

    def run(**env):
        settings = {"PATH": path, "IMAGE_SCAN_TARGET": str(target), "FAKE_LOG": str(calls),
                    "FAKE_RC": "0", "FAKE_REPORT": report(0)}
        settings.update(env)
        proc = installed("run-image-scanner", out, "image-scanner-test", check=False, **settings)
        # Every report file must be valid JSON, whatever happened.
        for path_ in out.rglob("*.json"):
            json.loads(path_.read_text(encoding="utf-8"))
        job = smoke.read(out / "job-report.json")
        result = smoke.read(out / "results/image-scanner/tool-result.json")
        tool_schema.validate(result)
        assert job["results"] == result
        lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
        calls.unlink(missing_ok=True)
        return proc, job, result, lines

    run.target, run.out = target, out
    return run


def scanned(target, count):
    """The tool result the wrapper wrote before this change, for a completed scan."""
    return {
        "schema_version": "1.0.0", "tool": "image-scanner", "target": str(target),
        "summary": {"total": count, "critical": 0, "high": count, "medium": 0, "low": 0, "info": 0},
        "findings": [],
    }


@pytest.mark.parametrize("count", [0, 3])
def test_completed_scan_is_unchanged(scan, count):
    proc, job, result, calls = scan(FAKE_REPORT=report(count))
    assert proc.returncode == 0, proc.stderr
    smoke.expect(job, status="success", tool="image-scanner", finding_count=count)
    assert "exit_code" not in job and "reason" not in job
    assert result == scanned(scan.target, count)
    assert len(smoke.read(scan.out / "results/image-scanner/raw/grype.json")["matches"]) == count
    (call,) = calls
    assert call == f"{scan.target} -o json --file {scan.out}/results/image-scanner/raw/grype.json"


def test_fail_on_threshold_is_a_failure_and_exits_0(scan):
    proc, job, result, _ = scan(FAKE_RC="2", FAKE_REPORT=report(2),
                                FAKE_STDERR="[0001] ERROR discovered vulnerabilities at or above the severity threshold")
    assert proc.returncode == 0, proc.stderr
    smoke.expect(job, status="failure", finding_count=2)
    assert "exit_code" not in job and "reason" not in job
    assert result == scanned(scan.target, 2)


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
    ({"FAKE_RC": "2", "FAKE_REPORT": report(0)}, "disagrees with its report of 0 matches"),
])
def test_grype_problems_are_did_not_scan(scan, env, reason):
    proc, job, result, _ = scan(**env)
    assert proc.returncode == 20, proc.stderr
    smoke.expect(job, status="error", exit_code=20)
    assert reason in job["reason"] and job["reason"].endswith("(see logs/image-scanner.log)")
    assert "finding_count" not in job and "summary" not in result
    smoke.expect(result, status="error", reason=job["reason"], findings=[])
    # An empty or unreadable report is not left behind to be read as a result.
    assert not (scan.out / "results/image-scanner/raw/grype.json").exists()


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
    assert "x" * 5000 in (scan.out / "logs/image-scanner.log").read_text(encoding="utf-8")


def test_without_an_error_line_the_last_output_line_is_the_detail(scan):
    _, job, _, _ = scan(FAKE_RC="1", FAKE_REPORT="", FAKE_STDERR="first\nsegmentation fault\n\n")
    assert job["reason"] == "grype failed with exit code 1: segmentation fault (see logs/image-scanner.log)"


@pytest.mark.parametrize("env,status", [
    ({"FAKE_REPORT": report(3)}, "success"),
    ({"FAKE_RC": "1", "FAKE_REPORT": "", "FAKE_STDERR": DB_TOO_OLD}, "error"),
])
def test_job_validation_reads_both_outcomes(scan, installed, tmp_path, env, status):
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
    # A did-not-scan job never passes as a scan.
    assert validate("as-success").returncode == (0 if status == "success" else 1)


def test_results_from_an_earlier_run_are_not_reused(scan):
    raw = scan.out / "results/image-scanner/raw/grype.json"
    raw.parent.mkdir(parents=True)
    raw.write_text(report(5), encoding="utf-8")
    proc, job, _, _ = scan(FAKE_REPORT="none")
    assert proc.returncode == 20 and "grype wrote no report" in job["reason"]
    assert not raw.exists()
