"""Run the shipped report programs on small files, without a container daemon."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import check_smoke_job as smoke


ROOT = Path(__file__).resolve().parents[1]
RUN = subprocess.run


def file_job(job_id, *arguments):
    """Produce a fixture with the file job the functional smoke runs."""
    return RUN([sys.executable, "-I", "-B", ROOT / "scripts/file_jobs.py", *arguments],
               env={**os.environ, "JOB_ID": job_id}, capture_output=True, text=True, timeout=20)


@pytest.fixture
def compare(tmp_path, installed, monkeypatch):
    root = tmp_path / "job artifacts" / "diff-impact"
    validation = root.parent / "validation/diff-impact"
    job_id = "functional-diff-impact"
    source = tmp_path / "source"
    source.mkdir()
    for name in ("app.py", "requirements.txt"):
        (source / name).write_text("example\n", encoding="utf-8")

    def validator(argv, *, check):
        # Simulate only the engine boundary. Run the real validate job below.
        assert check and argv[:3] == ["docker", "run", "--rm"] and "--pull=never" in argv
        assert argv[argv.index("--network") + 1] == "none"
        assert argv[argv.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
        assert [argv[i+1] for i, value in enumerate(argv) if value == "-v"] == [
            f"{ROOT}:{ROOT}:ro", f"{root}:{root}:ro", f"{validation.parent}:{validation.parent}:rw",
        ]
        assert argv[argv.index("-e") + 1] == f"JOB_ID={job_id}-validator"
        command = argv[argv.index("test-runtime") + 1:]
        assert command[:5] == ["python3", "-I", "-B", f"{ROOT}/scripts/file_jobs.py", "validate"]
        return RUN([sys.executable, *command[1:]], env={**os.environ, "JOB_ID": f"{job_id}-validator"},
                   check=True, capture_output=True, timeout=20)

    monkeypatch.setattr(smoke.subprocess, "run", validator)

    def produce(folder="source", **edits):
        # A folder that is not there is a failed job. Its report must still stop the smoke.
        file_job(job_id, "diff", "--input", str(tmp_path / folder), "--artifacts", str(root))
        report = root / "job-report.json"
        if edits:
            told = smoke.read(report)
            told["data"]["job"].update({key: value for key, value in edits.items() if key != "status"})
            if edits.get("status") == "error":
                told["error"] = {"code": "INTERNAL_ERROR", "message": "A fault in the job", "retry": "no"}
                told["data"]["job"]["exit_code"] = 1
            told["status"] = edits.get("status", told["status"])
            report.write_text(json.dumps(told), encoding="utf-8")
            installed("emit-artifact-manifest", root, job_id)
        return root, validation

    return produce


def refused(root, validation, reason, again):
    """The validate job refuses the evidence. The separate check must refuse it too."""
    with pytest.raises(subprocess.CalledProcessError) as exc:
        smoke.check("diff-impact", root, validation, "test-runtime")
    assert exc.value.returncode == 1
    assert reason in json.loads(exc.value.stdout)["error"]["message"]
    assert smoke.read(validation / "job-report.json")["error"]["code"] == "JOB_FAILED"
    with pytest.raises((ValueError, OSError), match=again):
        smoke.check_job("diff-impact", root, validation)


@pytest.mark.parametrize("folder,expected", [("source", "success"), ("absent", "failure")])
def test_validation_preserves_producer_and_verdict(compare, folder, expected):
    root, validation = compare(folder)
    status = {"success": "ok", "failure": "error"}[expected]
    originals = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert smoke.read(root / "job-report.json")["status"] == status
    if expected == "success":
        smoke.check("diff-impact", root, validation, "test-runtime")
        assert smoke.read(validation / "job-report.json")["status"] == "ok"
    else:
        refused(root, validation, "status=success", "status=success")
    assert originals == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(subprocess.CalledProcessError) as exc:
        smoke.check("diff-impact", root, validation, "test-runtime")
    assert exc.value.returncode == 2 and b"NEW_DIRECTORY" in exc.value.stdout


@pytest.mark.parametrize("edits,reason,again", [
    ({"status": "finished"}, "Invalid field at $.status", "status=success"),
    ({"status": "error"}, "status=success", "status=success"),
    ({"id": "unrelated"}, "job_id=functional-diff-impact", "job_id=functional-diff-impact"),
    ({"tool": "schema-validator"}, "tool=diff-impact", "tool=diff-impact"),
    ({"exit_code": 23}, "status=success", "status=success"),
])
def test_invalid_or_failed_report_stops_smoke(compare, edits, reason, again):
    root, validation = compare(**edits)
    refused(root, validation, reason, again)


def test_a_right_status_with_a_wrong_exit_code_stops_the_smoke(tmp_path):
    """run-secrets exits 10 on findings. Another code beside findings is not the fixture's result."""
    report = tmp_path / "job-report.json"
    for code in (10, 23):
        report.write_text(json.dumps({"schema": "spt.answer/1", "error": None, "data": {"job": {
            "id": "functional-secrets", "tool": "secrets", "exit_code": code}}}), encoding="utf-8")
        if code == 10:
            smoke.check_report(report, "functional-secrets", "secrets", "failure", exit_code=10)
        else:
            with pytest.raises(ValueError, match="expected exit_code=10"):
                smoke.check_report(report, "functional-secrets", "secrets", "failure", exit_code=10)


def test_a_job_that_missed_the_fixture_is_not_a_pass(compare, tmp_path):
    (tmp_path / "source/app.py").unlink()
    root, validation = compare()
    assert smoke.read(root / "job-report.json")["status"] == "ok"
    refused(root, validation, "missing fixture inputs", "missing fixture inputs")


@pytest.mark.parametrize("rebuild_manifest", [False, True])
def test_missing_tool_result_cannot_shrink_required_coverage(compare, installed, rebuild_manifest):
    root, validation = compare()
    (root / "results/diff-impact/tool-result.json").unlink()
    if rebuild_manifest:
        installed("emit-artifact-manifest", root, "functional-diff-impact")
    refused(root, validation, "Missing required evidence: results/diff-impact/tool-result.json",
            "status=success" if rebuild_manifest else "inventory mismatch")
    # A validator that passes the remaining files still falls short of the required count.
    partial, job_id = root.parent / "partial", "functional-diff-impact-validator"
    proc = file_job(job_id, "validate", "--mode", "schemas", "--input", str(root), "--artifacts", str(partial))
    assert proc.returncode == 0, proc.stdout
    with pytest.raises(ValueError, match="validated_count"):
        smoke.check_validation(root, partial, job_id, "diff-impact")


def test_changed_raw_result_is_rejected_even_if_the_check_still_passes(compare):
    root, validation = compare()
    path = root / "results/diff-impact/raw/impact.json"
    # Preserve the counts, result and file length while changing a metadata field.
    raw = path.read_bytes()
    changed = raw.replace(b'"target"', b'"tarnet"')
    assert changed != raw
    path.write_bytes(changed)
    refused(root, validation, "sha256", "sha256")


@pytest.mark.parametrize("empty", [False, True])
def test_missing_report_and_empty_validation_cannot_pass(compare, empty):
    root, validation = compare()
    if empty:
        root.rename(root.with_name("unused"))
        root.mkdir()
        refused(root, validation, "No supported SPT JSON files", "manifest.json")
    else:
        (root / "job-report.json").unlink()
        refused(root, validation, "Missing required evidence: job-report.json", "inventory mismatch")


def test_failed_validator_command_cannot_pass(tmp_path, monkeypatch):
    def failure(argv, *, check):
        assert check
        raise subprocess.CalledProcessError(23, argv)

    monkeypatch.setattr(smoke.subprocess, "run", failure)
    producer = tmp_path / "producer"
    producer.mkdir()
    with pytest.raises(subprocess.CalledProcessError) as exc:
        smoke.check("fixture", producer, tmp_path / "out", "test-runtime")
    assert exc.value.returncode == 23
    with pytest.raises(ValueError, match="overlaps"):
        smoke.check("fixture", producer, producer / "out", "test-runtime")


def test_a_wrong_verdict_from_the_validator_still_stops_the_smoke(compare, monkeypatch):
    root, validation = compare(status="error")

    def accepts(argv, *, check):
        # This mode checks the schemas only, so it passes a job that reports an error.
        proc = file_job("functional-diff-impact-validator", "validate", "--mode", "schemas",
                        "--input", str(root), "--artifacts", str(validation))
        assert proc.returncode == 0, proc.stdout

    monkeypatch.setattr(smoke.subprocess, "run", accepts)
    with pytest.raises(ValueError, match="status=success"):
        smoke.check("diff-impact", root, validation, "test-runtime")


def test_incomplete_checks_and_changed_report_are_rejected(compare):
    root, validation = compare()
    smoke.check("diff-impact", root, validation, "test-runtime")
    path = validation / "results/schema-validator/raw/validation-summary.json"
    summary = smoke.read(path)
    summary["validations"][-1] = summary["validations"][0]
    path.write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate validation"):
        smoke.check_validation(root, validation, "functional-diff-impact-validator", "diff-impact")
    report = root / "job-report.json"
    report.write_bytes(report.read_bytes().replace(b'"ok"', b'"no"'))
    with pytest.raises(ValueError, match="sha256"):
        smoke.check_manifest(root, "functional-diff-impact")


def test_expected_failures_need_their_own_evidence(tmp_path):
    hits = tmp_path / "results/secrets/raw/gitleaks.json"
    hits.parent.mkdir(parents=True)
    hits.write_text('[{"File":"secrets.txt","Secret":"REDACTED"}]', encoding="utf-8")
    secrets = {"finding_count": 1, "exit_code": 10, "gitleaks_state": "ran", "gitleaks_dir_state": "ran"}
    smoke.check_fixture("secrets", tmp_path, secrets)
    for changed in ({"exit_code": 0}, {"exit_code": 20}, {"gitleaks_state": "error"}, {"finding_count": 2}):
        with pytest.raises(ValueError, match="expected"):
            smoke.check_fixture("secrets", tmp_path, {**secrets, **changed})
    hits.write_text('[{"File":"secrets.txt","Secret":"plain"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="unredacted"):
        smoke.check_fixture("secrets", tmp_path, secrets)
    hits.write_text('[{"File":"unrelated.txt","Secret":"REDACTED"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="synthetic file"):
        smoke.check_fixture("secrets", tmp_path, secrets)

    raw = tmp_path / "results/osv-scanner/raw/osv-scanner.json"
    raw.parent.mkdir(parents=True)
    group = {"ids": ["SPT-SMOKE-0001"], "aliases": ["SPT-SMOKE-0001"], "max_severity": "7.5"}
    raw.write_text(json.dumps({"results": [{"packages": [{"groups": [group]}]}]}), encoding="utf-8")
    finding = {"rule_id": "SPT-SMOKE-0001", "severity": "high", "location": {"file": "requirements.txt"}}
    (raw.parent.parent / "tool-result.json").write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    osv = {"exit_code": 10, "osv_scanner_exit_code": 1, "package_count": 1, "affected_package_count": 1,
           "vulnerability_count": 1, "db_layout": "osv-scanner", "db_ecosystems": "PyPI"}
    smoke.check_fixture("osv-scanner", tmp_path, osv)
    for changed in ({"exit_code": 0}, {"exit_code": 20}, {"vulnerability_count": 2}, {"db_layout": "osv-scalibr"}):
        with pytest.raises(ValueError, match="expected"):
            smoke.check_fixture("osv-scanner", tmp_path, {**osv, **changed})
    group["ids"] = ["OTHER-0001"]
    raw.write_text(json.dumps({"results": [{"packages": [{"groups": [group]}]}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="fixture advisory"):
        smoke.check_fixture("osv-scanner", tmp_path, osv)
    assert smoke.expected_exit_code("osv-scanner") == 10 and "osv-scanner" in smoke.EXPECTED_FAILURES

    grype = tmp_path / "results/image-scanner/raw/grype.json"
    grype.parent.mkdir(parents=True)
    match = {"artifact": {"name": "requests", "version": "2.31.0"}, "vulnerability": {"id": "GHSA-9wx4-h78v-vm56"}}
    grype.write_text(json.dumps({"matches": [match]}), encoding="utf-8")
    (grype.parent.parent / "tool-result.json").write_text(json.dumps({"summary": {"total": 1}}), encoding="utf-8")
    scanner = {"exit_code": 10, "finding_count": 1, "grype_db_freshness": "ok"}
    smoke.check_fixture("image-scanner", tmp_path, scanner)
    smoke.check_fixture("image-scanner", tmp_path, {**scanner, "grype_db_freshness": "warn"})
    for changed in ({"exit_code": 0}, {"exit_code": 20}, {"finding_count": 2}):
        with pytest.raises(ValueError, match="expected"):
            smoke.check_fixture("image-scanner", tmp_path, {**scanner, **changed})
    with pytest.raises(ValueError, match="usable database"):
        smoke.check_fixture("image-scanner", tmp_path, {**scanner, "grype_db_freshness": "too_old"})
    match["artifact"]["version"] = "2.32.4"
    grype.write_text(json.dumps({"matches": [match]}), encoding="utf-8")
    with pytest.raises(ValueError, match="requests 2.31.0"):
        smoke.check_fixture("image-scanner", tmp_path, scanner)
    assert smoke.expected_exit_code("image-scanner") == 10 and "image-scanner" in smoke.EXPECTED_FAILURES


def test_normalizer_preserves_original_results(tmp_path):
    producer = tmp_path / "semgrep"
    shutil.copytree(ROOT / "tests/fixtures/normalizers/semgrep", producer)
    old = producer / "tool-result.json"
    old.write_text("original", encoding="utf-8")
    out = tmp_path / "normalizers"
    normalized = out / "results/semgrep/tool-result.json"
    proc = file_job("functional-normalizers", "convert", "--input", str(producer / "raw/semgrep.json"),
                    "--artifacts", str(out))
    assert proc.returncode == 0, proc.stdout
    assert old.read_text(encoding="utf-8") == "original"
    assert smoke.read(normalized)["findings"]
    smoke.check_report(out / "job-report.json", "functional-normalizers", "result-normalizers", "success")


def test_driver_checks_every_finalized_job_and_propagates_command_failures():
    script = (ROOT / "tests/containers/functional-smoke/run-functional-smoke.sh").read_text(encoding="utf-8")
    jobs = re.findall(r"^finalize_artifacts (\S+) (.+)$", script, re.MULTILINE)
    # File jobs write their own manifest into "${OUT_DIR}/<name>".
    files = [(name, f'"${{OUT_DIR}}/{name}"') for name in re.findall(r"^file_job (\S+) ", script, re.MULTILINE)]
    checked = re.findall(r"^assert_contract (\S+) (.+)$", script, re.MULTILINE)
    assert jobs and files and not {n for n, _ in jobs} & {n for n, _ in files}
    assert sorted(jobs + files) == sorted(checked)
    for name, _ in jobs:
        assert f"JOB_ID=functional-{name} " in script
    assert '-e JOB_ID="functional-${name}"' in script and 'chmod -R a+rwX "${OUT_DIR}/${name}"' in script
    # Cleanup has a separate best-effort ownership repair. Producer commands must stop on error.
    commands = script.replace("\\\n", " ").splitlines()
    assert not any("||" in line for line in commands if line.startswith("docker run "))
    assert 'file_job normalizers convert --input "${ROOT_DIR}/tests/fixtures/normalizers/semgrep/raw/semgrep.json"' in script
    # The default checker runs the validate file job in the Python runtime image.
    assert re.search(r'scripts/check_smoke_job\.py" "\$\{name\}" "\$\{dir\}" \\\n.*"\$\(image search\)"', script)
    # The fixtures hold findings, so each scanner must give the findings code 10.
    for status in ("secrets_status", "osv_status", "scanner_status"):
        assert f'if [[ "${{{status}}}" != 10 ]]; then' in script
