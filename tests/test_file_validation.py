"""Check the file validator against real receipts and deliberately inconsistent jobs."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import jobs
import pytest

from commands.file_jobs.validate import SMOKE
from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path("results/schema-validator")
SUMMARY = RESULTS / "raw/validation-summary.json"
EXPECTED = ("--expect-job-id", "job-03", "--expect-tool", "sample")


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(source, out, *options, job_id="review", code=0, cwd=None):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", ROOT / "scripts/file_jobs.py", "validate",
         "--input", source, "--artifacts", out, *options],
        cwd=cwd or out.parent, capture_output=True, text=True, timeout=20,
        env={**os.environ, "JOB_ID": job_id},
    )
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    report = jobs.file_job(proc.stdout, out, code)
    assert not code or "validation-summary.json" in report["message"]
    smoke.check_manifest(out, job_id)
    smoke.expect(report, job_id=job_id, tool="schema-validator", exit_code=code,
                 status="failure" if code else "success")
    assert report["results"] == smoke.read(out / RESULTS / "tool-result.json")
    summary = smoke.read(out / SUMMARY)
    smoke.expect(report, validated_count=len(summary["validations"]), skipped_count=len(summary["skipped"]),
                 error_count=len(report["results"]["findings"]), mode=summary["mode"])
    for key in ("validated_count", "skipped_count", "error_count", "receipt_checked"):
        assert summary[key] == report[key]
    if summary["verified_manifest_sha256"]:
        for key, value in summary["expectations"].items():
            assert report[f"producer_{key}"] == summary[f"producer_{key}"] == value
    assert bool(summary["error_count"]) == bool(code)
    # In a whole job the manifest covers what no schema does.
    skipped = [("FILES_NOT_CHECKED", summary["skipped_count"])] if summary["skipped"] and summary["mode"] == "schemas" else []
    assert jobs.lacks(report) == skipped
    return summary


def producer(root, job_id="job-03", tool="sample", *, primary=True, **fields):
    (root / "logs").mkdir(parents=True)
    (root / "results" / tool).mkdir(parents=True)
    report = dict(schema_version="1.0.0", job_id=job_id, tool=tool, timestamp="2026-01-01T00:00:00Z",
                  status="success", exit_code=0)
    if primary:
        result = dict(schema_version="1.0.0", tool=tool, findings=[])
        report["results"] = result
        write(root / "results" / tool / "tool-result.json", result)
    write(root / "job-report.json", {**report, **fields})


def test_smoke_fixtures_stay_in_sync():
    driver = (ROOT / "tests/containers/functional-smoke/run-functional-smoke.sh").read_text(encoding="utf-8")
    assert set(SMOKE) == set(re.findall(r"^assert_contract (\S+) ", driver, re.MULTILINE))


def compare(root, source, job_id):
    """Produce the smoke fixture with the diff file job, as the functional smoke does."""
    subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/file_jobs.py", "diff", "--input", source,
                    "--artifacts", root], env={**os.environ, "JOB_ID": job_id},
                   capture_output=True, timeout=20, check=True)


def test_same_files_as_worker_and_same_smoke_receipt(tmp_path):
    root, old, new = tmp_path / "incoming job", tmp_path / "worker.json", tmp_path / "files"
    source = tmp_path / "source"
    source.mkdir()
    for name in ("app.py", "requirements.txt"):
        (source / name).write_text("example\n", encoding="utf-8")
    job_id = "functional-diff-impact"
    compare(root, source, job_id)
    before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    # The retired image ran this worker with these arguments.
    subprocess.run([sys.executable, ROOT / "commands/file_jobs/workers/schema-validator.py", "--target", ".",
                    "--schemas-dir", ROOT / "schemas", "--summary-out", old,
                    "--tool-result-out", tmp_path / "worker-result.json"], cwd=root, timeout=20, check=True)
    summary = validate(".", new, "--smoke", "diff-impact", cwd=root, job_id=job_id + "-validator")
    assert summary["validations"] == smoke.read(old)["validations"]
    assert summary["skipped"] == ["results/diff-impact/raw/impact.json"]
    smoke.check_validation(root, new, job_id + "-validator", "diff-impact")
    assert before == {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
    (source / "app.py").unlink()
    shutil.rmtree(root)
    compare(root, source, job_id)
    bad = validate(root, tmp_path / "wrong case", "--smoke", "diff-impact", code=1)
    assert "missing fixture inputs" in bad["contract_errors"][0]


def test_single_report_shape_and_whole_job_have_different_verdicts(tmp_path):
    example = ROOT / "examples/validate-job-report"
    # The valid report describes a failed producer.
    shape = tmp_path / "shape"
    assert validate(example / "valid/job-report.json", shape, job_id="shape")["mode"] == "schemas"
    bad = validate(example / "invalid/job-report.json", tmp_path / "bad", code=1)
    assert "status" in bad["validations"][0]["errors"][0]
    sha = digest(shape / "manifest.json")
    options = ("--expect-job-id", "shape", "--expect-tool", "schema-validator", "--manifest-sha256", sha)
    whole = validate(shape, tmp_path / "checked", *options)
    assert whole["mode"] == "job" and whole["verified_manifest_sha256"] == sha
    assert whole["receipt_checked"] is True
    assert whole["validated_count"] == 3 and whole["skipped_count"] == 1


def test_schema_directory_tracks_partial_coverage_and_invalid_files(tmp_path):
    root = tmp_path / "partial"
    write(root / "results/demo/normalized/replay-result.json", {"status": "not a private field"})
    write(root / "results/demo/raw/replay-result.json", {})
    (root / "manifest.json").write_text("{", encoding="utf-8")
    summary = validate(root, tmp_path / "failed", "--mode", "schemas", code=1)
    assert summary["skipped"] == ["results/demo/raw/replay-result.json"]
    assert [v["schema"] for v in summary["validations"]] == [
        "artifact-manifest.schema.json", "replay-result.schema.json"]
    assert summary["error_count"] == 2 and all(not v["valid"] for v in summary["validations"])
    assert "not a private field" not in json.dumps(summary)
    assert "Invalid JSON" in summary["validations"][0]["errors"][0]


def test_empty_unknown_and_linked_inputs_never_pass(tmp_path):
    root = tmp_path / "incoming"
    root.mkdir()
    assert validate(root, tmp_path / "empty", "--mode", "schemas", code=1)["validated_count"] == 0
    write(root / "unknown.json", {})
    unknown = validate(root / "unknown.json", tmp_path / "unknown", code=1)
    assert unknown["skipped_count"] == 1 and "No supported" in unknown["contract_errors"][0]
    (root / "results").symlink_to(tmp_path, target_is_directory=True)
    assert "links" in validate(root, tmp_path / "link", *EXPECTED, code=1)["contract_errors"][0]


@pytest.mark.parametrize("options,reason", [
    ((), "--expect-job-id"),
    ((*EXPECTED, "--mode", "schemas"), "Job expectations"),
    ((*EXPECTED, "--smoke", "diff-impact"), "--smoke alone"),
    ((*EXPECTED, "--manifest-sha256", "0" * 64), "SHA-256"),
    (("--expect-job-id", "job-04", "--expect-tool", "sample"), "job_id"),
    (("--expect-job-id", "job-03", "--expect-tool", "wrong"), "wrong/tool-result"),
    ((*EXPECTED, "--expect-status", "failure"), "status"),
])
def test_job_requires_consistent_external_expectations(tmp_path, installed, options, reason):
    root = tmp_path / "incoming"
    producer(root)
    installed("emit-artifact-manifest", root, "job-03")
    summary = validate(root, tmp_path / "failed", *options, code=1)
    assert reason in summary["contract_errors"][0]


@pytest.mark.parametrize("fault,reason", [
    ("missing", "sample/tool-result"), ("inline", "Inline results"), ("exit", "exit_code"),
    ("extra", "inventory"), ("hash", "sha256"), ("duplicate", "duplicate"),
    ("identity", "job_id"), ("tool", "tool=sample"), ("type", "Inline results"),
])
def test_schema_valid_disagreements_still_fail(tmp_path, installed, fault, reason):
    root = tmp_path / "incoming"
    producer(root, primary=fault != "missing", exit_code=int(fault == "exit"))
    result = root / "results/sample/tool-result.json"
    if fault == "inline":
        write(result, {**smoke.read(result), "target": "different"})
    if fault == "type":
        path = root / "job-report.json"
        report = smoke.read(path)
        report["results"]["flag"] = True
        write(path, report)
        write(result, {**smoke.read(result), "flag": 1})
    if fault == "tool":
        write(result, {**smoke.read(result), "tool": "different"})
    log = root / "logs/sample.log"
    log.write_bytes(b"one")
    installed("emit-artifact-manifest", root, "other" if fault == "identity" else "job-03")
    if fault == "hash":
        log.write_bytes(b"two")
    if fault == "extra":
        (root / "extra").write_bytes(b"extra")
    if fault == "duplicate":
        manifest = smoke.read(root / "manifest.json")
        manifest["artifacts"].append(manifest["artifacts"][0])
        write(root / "manifest.json", manifest)
    summary = validate(root, tmp_path / "failed", *EXPECTED, code=1)
    assert reason in summary["contract_errors"][0] and all(v["valid"] for v in summary["validations"])


def test_expected_failure_is_explicit(tmp_path, installed):
    root = tmp_path / "incoming"
    producer(root, status="failure", exit_code=1)
    installed("emit-artifact-manifest", root, "job-03")
    validate(root, tmp_path / "unexpected", *EXPECTED, code=1)
    accepted = validate(root, tmp_path / "expected", *EXPECTED, "--expect-status", "failure")
    assert accepted["producer_status"] == "failure" and accepted["receipt_checked"] is False


@pytest.mark.parametrize("name", ["secrets", "osv-scanner", "normalizers", "re-lightweight"])
def test_fixture_specific_coverage(tmp_path, installed, name):
    root = tmp_path / "incoming"
    job_id = f"functional-{name}"
    if name == "secrets":
        producer(root, job_id, name, primary=False, status="failure", finding_count=1, exit_code=10,
                 gitleaks_state="ran", gitleaks_dir_state="ran")
        evidence = root / "results/secrets/raw/gitleaks.json"
        write(evidence, [{"File": "secrets.txt", "Secret": "REDACTED"}])
        wrong = [{"File": "other.txt", "Secret": "REDACTED"}]
    elif name == "osv-scanner":
        osv_producer(root, 10)
        evidence = root / "results/osv-scanner/raw/osv-scanner.json"
        wrong = {"results": [{"packages": [{"groups": [{"ids": ["OTHER-0001"]}]}]}]}
    elif name == "normalizers":
        producer(root, job_id, "result-normalizers")
        evidence = root / "results/semgrep/tool-result.json"
        write(evidence, dict(schema_version="1.0.0", tool="semgrep", findings=[]))
        wrong = {**smoke.read(evidence), "tool": "unrelated"}
    else:
        producer(root, job_id, name)
        evidence = root / "job-report.json"
        wrong = {**smoke.read(evidence), "status": "failure"}
    installed("emit-artifact-manifest", root, job_id)
    validate(root, tmp_path / "ok", "--smoke", name)
    smoke.check_validation(root, tmp_path / "ok", "review", name)
    write(evidence, wrong)
    installed("emit-artifact-manifest", root, job_id)
    bad = validate(root, tmp_path / "bad", "--smoke", name, code=1)
    assert bad["contract_errors"]


@pytest.mark.parametrize("code,valid", [(10, True), (0, False), (20, False), (1, False)])
def test_secrets_smoke_needs_the_findings_exit_code(tmp_path, installed, code, valid):
    root = tmp_path / "incoming"
    job_id = "functional-secrets"
    producer(root, job_id, "secrets", primary=False, status="failure", finding_count=1, exit_code=code,
             gitleaks_state="ran", gitleaks_dir_state="ran")
    write(root / "results/secrets/raw/gitleaks.json", [{"File": "secrets.txt", "Secret": "REDACTED"}])
    installed("emit-artifact-manifest", root, job_id)
    summary = validate(root, tmp_path / "out", "--smoke", "secrets", code=0 if valid else 1)
    assert bool(summary["contract_errors"]) is not valid


def osv_producer(root, code):
    finding = dict(id="osv-scanner:requirements.txt:PyPI/requests@2.31.0:SPT-SMOKE-0001", title="requests 2.31.0",
                   severity="high", rule_id="SPT-SMOKE-0001", location={"file": "requirements.txt"})
    result = dict(schema_version="1.0.0", tool="osv-scanner", findings=[finding])
    producer(root, "functional-osv-scanner", "osv-scanner", primary=False, status="failure", exit_code=code,
             osv_scanner_exit_code=1, package_count=1, affected_package_count=1, vulnerability_count=1,
             db_layout="osv-scanner", db_ecosystems="PyPI", results=result)
    write(root / "results/osv-scanner/tool-result.json", result)
    write(root / "results/osv-scanner/raw/osv-scanner.json",
          {"results": [{"packages": [{"groups": [{"ids": ["SPT-SMOKE-0001"]}]}]}]})


@pytest.mark.parametrize("code,valid", [(10, True), (0, False), (20, False), (1, False)])
def test_osv_smoke_needs_the_findings_exit_code(tmp_path, installed, code, valid):
    root = tmp_path / "incoming"
    osv_producer(root, code)
    installed("emit-artifact-manifest", root, "functional-osv-scanner")
    summary = validate(root, tmp_path / "out", "--smoke", "osv-scanner", code=0 if valid else 1)
    assert bool(summary["contract_errors"]) is not valid


def scanner_producer(root, code, status="failure", version="2.31.0"):
    result = dict(schema_version="1.0.0", tool="image-scanner", findings=[],
                  summary=dict(total=1, critical=0, high=0, medium=1, low=0, info=0))
    producer(root, "functional-image-scanner", "image-scanner", primary=False, status=status, exit_code=code,
             finding_count=1, fixable_count=1, grype_db_freshness="ok", results=result)
    write(root / "results/image-scanner/tool-result.json", result)
    write(root / "results/image-scanner/raw/grype.json",
          {"matches": [{"artifact": {"name": "requests", "version": version},
                        "vulnerability": {"id": "GHSA-9wx4-h78v-vm56", "severity": "Medium"}}]})


@pytest.mark.parametrize("code,status,version,valid", [
    (10, "failure", "2.31.0", True),
    (0, "failure", "2.31.0", False),
    (0, "success", "2.31.0", False),
    (20, "failure", "2.31.0", False),
    (10, "failure", "2.32.4", False),
])
def test_image_scanner_smoke_needs_the_findings_exit_code(tmp_path, installed, code, status, version, valid):
    root = tmp_path / "incoming"
    scanner_producer(root, code, status, version)
    installed("emit-artifact-manifest", root, "functional-image-scanner")
    summary = validate(root, tmp_path / "out", "--smoke", "image-scanner", code=0 if valid else 1)
    assert bool(summary["contract_errors"]) is not valid


def answered(root, status="success", code=0, result_status=None, **fields):
    """A finished build with its report as the one form of every SPT answer."""
    from commands import job_answers

    producer(root, tool="native-ci")
    result = root / "results/native-ci/tool-result.json"
    write(result, {**smoke.read(result), "status": result_status or status})
    write(root / "job-report.json", job_answers.of(dict(
        job_id="job-03", tool="native-ci", stage="test", timestamp="2026-01-01T00:00:00Z", status=status, exit_code=code,
        metadata={"mode": "preset"}, **fields)))
    subprocess.run([sys.executable, ROOT / "common/emit-artifact-manifest.py", "--artifacts-dir", root, "--job-id", "job-03"],
                   check=True, capture_output=True, timeout=20)


@pytest.mark.parametrize("status, code, more", [
    ("success", 0, {}), ("failure", 8, {"error_code": "TESTS_FAILED"}), ("error", 1, {"error_code": "NO_TESTS_RAN"})])
def test_a_job_with_the_one_form_of_answer(tmp_path, status, code, more):
    root = tmp_path / "job"
    answered(root, status, code, **more)
    expect = ("--expect-job-id", "job-03", "--expect-tool", "native-ci", "--expect-status")
    summary = validate(root, tmp_path / "right", *expect, status)
    assert {row["path"]: row["schema"] for row in summary["validations"]}["job-report.json"] == "answers/spt.answer.1.json"
    for number, other in enumerate({"success", "failure", "error"} - {status}):
        assert validate(root, tmp_path / f"wrong-{number}", *expect, other, code=1)["contract_errors"]


def test_an_error_of_another_tool_without_a_code_stays_an_error(tmp_path, installed):
    """emit-job-report --status error writes JOB_FAILED, and the tool-result.json of such a tool need not say more."""
    root = tmp_path / "job"
    producer(root)
    subprocess.run([sys.executable, ROOT / "common/emit-job-report.py", "--schema", ROOT / "schemas/job-report.schema.json",
                    "--output", root / "job-report.json", "--job-id", "job-03", "--tool", "sample", "--status", "error"],
                   check=True, capture_output=True, timeout=20)
    installed("emit-artifact-manifest", root, "job-03")
    validate(root, tmp_path / "right", *EXPECTED, "--expect-status", "error")
    validate(root, tmp_path / "wrong", *EXPECTED, "--expect-status", "failure", code=1)


@pytest.mark.parametrize("change", [
    lambda told: told["data"].pop("job"), lambda told: told["data"]["job"].update(exit_code="0"), lambda told: told.pop("gaps"),
    lambda told: told.update(data_schema="spt.no-such-job/1"), lambda told: told.update(data_schema="../job-report")])
def test_an_answer_that_is_not_right_is_refused(tmp_path, change):
    root = tmp_path / "job"
    answered(root)
    told = smoke.read(root / "job-report.json")
    change(told)
    write(root / "job-report.json", told)
    summary = validate(root, tmp_path / "out", "--expect-job-id", "job-03", "--expect-tool", "native-ci", code=1)
    assert [row["valid"] for row in summary["validations"] if row["path"] == "job-report.json"] == [False]


@pytest.mark.parametrize("change, reason", [
    (lambda told: told.update(status="running"), "Invalid field"), (lambda told: told.update(status="empty"), "ended"),
    (lambda told: told.update(status="unknown"), "Invalid field"), (lambda told: told.update(next="more"), "Invalid field"),
    (lambda told: told.update(data_schema="spt.fuzzing/1"), "Invalid field"),
    (lambda told: told.update(data_schema="spt.coverage/1"), "Invalid field"),
    (lambda told: told["data"].update(results={"tool": "native-ci"}), "Inline results"),
    (lambda told: told["data"].update(artifact_manifest={}), "Inline manifest")])
def test_an_answer_that_contradicts_the_job_is_refused(tmp_path, change, reason):
    root = tmp_path / "job"
    answered(root)
    told = smoke.read(root / "job-report.json")
    change(told)
    write(root / "job-report.json", told)
    subprocess.run([sys.executable, ROOT / "common/emit-artifact-manifest.py", "--artifacts-dir", root, "--job-id", "job-03"],
                   check=True, capture_output=True, timeout=20)
    summary = validate(root, tmp_path / "out", "--expect-job-id", "job-03", "--expect-tool", "native-ci", code=1)
    assert reason in json.dumps(summary)


def test_only_an_error_of_a_job_that_worked_is_its_failure(tmp_path):
    root = tmp_path / "job"
    answered(root, "error", 1, "failure", error_code="PREPARATION_FAILED")
    summary = validate(root, tmp_path / "out", "--expect-job-id", "job-03", "--expect-tool", "native-ci", "--expect-status", "failure", code=1)
    assert summary["contract_errors"]
