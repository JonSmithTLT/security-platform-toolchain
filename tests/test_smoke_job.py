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
def evaluate(tmp_path, installed, monkeypatch):
    root = tmp_path / "job artifacts" / "eval-runner"
    validation = root.parent / "validation/eval-runner"
    job_id = "functional-eval-runner"
    text = root.parent / "intel/advisory.md"
    text.parent.mkdir(parents=True)
    text.write_text("example passage", encoding="utf-8")
    cases = tmp_path / "cases.jsonl"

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

    def produce(phrase="example", **edits):
        if phrase is not None:
            case = {"name": "advisory mentions CWE", "file": str(text), "contains": phrase}
            cases.write_text(json.dumps(case) + "\n", encoding="utf-8")
        # A failed evaluation exits 1. Its report must still stop the smoke.
        file_job(job_id, "eval", "--cases", str(cases), "--artifacts", str(root))
        report = root / "job-report.json"
        if edits:
            report.write_text(json.dumps({**smoke.read(report), **edits}), encoding="utf-8")
            installed("emit-artifact-manifest", root, job_id)
        return root, validation

    return produce


def refused(root, validation, reason, again):
    """The validate job refuses the evidence. The separate check must refuse it too."""
    with pytest.raises(subprocess.CalledProcessError) as exc:
        smoke.check("eval-runner", root, validation, "test-runtime")
    assert exc.value.returncode == 1
    assert reason in json.loads(exc.value.stdout)["error"]["message"]
    assert smoke.read(validation / "job-report.json")["status"] == "failure"
    with pytest.raises((ValueError, OSError), match=again):
        smoke.check_job("eval-runner", root, validation)


@pytest.mark.parametrize("phrase,expected", [("example", "success"), ("absent", "failure")])
def test_validation_preserves_producer_and_verdict(evaluate, phrase, expected):
    root, validation = evaluate(phrase)
    originals = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert smoke.read(root / "job-report.json")["status"] == expected
    if expected == "success":
        smoke.check("eval-runner", root, validation, "test-runtime")
        assert smoke.read(validation / "job-report.json")["status"] == "success"
    else:
        refused(root, validation, "status=success", "status=success")
    assert originals == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(subprocess.CalledProcessError) as exc:
        smoke.check("eval-runner", root, validation, "test-runtime")
    assert exc.value.returncode == 2 and b"NEW_DIRECTORY" in exc.value.stdout


@pytest.mark.parametrize("edits,reason,again", [
    ({"status": "finished"}, "Invalid field at $.status", "status=success"),
    ({"status": "error"}, "status=success", "status=success"),
    ({"job_id": "unrelated"}, "job_id=functional-eval-runner", "job_id=functional-eval-runner"),
    ({"tool": "schema-validator"}, "tool=eval-runner", "tool=eval-runner"),
    ({"exit_code": 23}, "exit_code=0", "exit_code=0"),
])
def test_invalid_or_failed_report_stops_smoke(evaluate, edits, reason, again):
    root, validation = evaluate(**edits)
    refused(root, validation, reason, again)


def test_no_evaluation_is_not_a_pass(evaluate):
    # A missing case file is a failed job, not a zero-case pass.
    root, validation = evaluate(None)
    assert smoke.read(root / "job-report.json")["case_count"] == 0
    refused(root, validation, "status=success", "status=success")


@pytest.mark.parametrize("rebuild_manifest", [False, True])
def test_missing_tool_result_cannot_shrink_required_coverage(evaluate, installed, rebuild_manifest):
    root, validation = evaluate()
    (root / "results/eval-runner/tool-result.json").unlink()
    if rebuild_manifest:
        installed("emit-artifact-manifest", root, "functional-eval-runner")
    refused(root, validation, "Missing required evidence: results/eval-runner/tool-result.json",
            "status=success" if rebuild_manifest else "inventory mismatch")
    # A validator that passes the remaining files still falls short of the required count.
    partial, job_id = root.parent / "partial", "functional-eval-runner-validator"
    proc = file_job(job_id, "validate", "--mode", "schemas", "--input", str(root), "--artifacts", str(partial))
    assert proc.returncode == 0, proc.stdout
    with pytest.raises(ValueError, match="validated_count"):
        smoke.check_validation(root, partial, job_id, "eval-runner")


def test_changed_raw_evaluation_is_rejected_even_if_the_case_still_passes(evaluate):
    root, validation = evaluate()
    path = root / "results/eval-runner/raw/eval-results.json"
    # Preserve the counts, result and file length while changing a metadata field.
    raw = path.read_bytes()
    changed = raw.replace(b"generated_at", b"generated_on")
    assert changed != raw
    path.write_bytes(changed)
    refused(root, validation, "sha256", "sha256")


@pytest.mark.parametrize("empty", [False, True])
def test_missing_report_and_empty_validation_cannot_pass(evaluate, empty):
    root, validation = evaluate()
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


def test_a_wrong_verdict_from_the_validator_still_stops_the_smoke(evaluate, monkeypatch):
    root, validation = evaluate(status="error")

    def accepts(argv, *, check):
        # This mode checks the schemas only, so it passes a job that reports an error.
        proc = file_job("functional-eval-runner-validator", "validate", "--mode", "schemas",
                        "--input", str(root), "--artifacts", str(validation))
        assert proc.returncode == 0, proc.stdout

    monkeypatch.setattr(smoke.subprocess, "run", accepts)
    with pytest.raises(ValueError, match="status=success"):
        smoke.check("eval-runner", root, validation, "test-runtime")


def test_incomplete_checks_and_changed_report_are_rejected(evaluate):
    root, validation = evaluate()
    smoke.check("eval-runner", root, validation, "test-runtime")
    path = validation / "results/schema-validator/raw/validation-summary.json"
    summary = smoke.read(path)
    summary["validations"][-1] = summary["validations"][0]
    path.write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate validation"):
        smoke.check_validation(root, validation, "functional-eval-runner-validator", "eval-runner")
    report = root / "job-report.json"
    report.write_bytes(report.read_bytes().replace(b"success", b"failure"))
    with pytest.raises(ValueError, match="sha256"):
        smoke.check_manifest(root, "functional-eval-runner")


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

    result = tmp_path / "results/replay-runner/normalized/replay-result.json"
    result.parent.mkdir(parents=True)
    report = {"crashes_total": 1, "crashes_reproduced": 1}
    row = {"input": "/crashes/crash-1", "status": "still_repro", "timeout": False, "exit_code": 134}
    result.write_text(json.dumps({"status": "still_repro", "results": [row]}), encoding="utf-8")
    smoke.check_fixture("replay-runner", tmp_path, report)
    row["exit_code"] = 124
    result.write_text(json.dumps({"status": "still_repro", "results": [row]}), encoding="utf-8")
    with pytest.raises(ValueError, match="exit_code=134"):
        smoke.check_fixture("replay-runner", tmp_path, report)

    crashes = tmp_path / "results/fuzzing/normalized/crashes.json"
    saved = tmp_path / "results/fuzzing/evidence/crashes/crash-1"
    crashes.parent.mkdir(parents=True)
    saved.parent.mkdir(parents=True)
    crash = {"path": "/artifacts/results/fuzzing/evidence/crashes/crash-1", "engine": "libfuzzer", "kind": "crash"}
    crashes.write_text(json.dumps({"crashes": [crash]}), encoding="utf-8")
    saved.write_bytes(b"CRSH\n")
    fuzz = {"engine": "libfuzzer", "crash_count": 1, "hang_count": 0}
    smoke.check_fixture("fuzz-libfuzzer", tmp_path, fuzz)
    # A harness that does not start also fails the job, but it saves no crash.
    with pytest.raises(ValueError, match="crash_count=1"):
        smoke.check_fixture("fuzz-libfuzzer", tmp_path, {**fuzz, "crash_count": 0})
    saved.write_bytes(b"other")
    with pytest.raises(ValueError, match="planted crash"):
        smoke.check_fixture("fuzz-libfuzzer", tmp_path, fuzz)
    assert smoke.expected_exit_code("fuzz-libfuzzer") == 0 and "fuzz-libfuzzer" in smoke.EXPECTED_FAILURES


def test_yara_needs_a_match_from_each_rule_file(tmp_path):
    result = tmp_path / "results/yara/tool-result.json"
    result.parent.mkdir(parents=True)
    findings = [{"rule_id": "DemoSecretString"}, {"rule_id": "DemoPrivateKey"}]
    result.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    smoke.check_fixture("yara", tmp_path, {"finding_count": 2})
    result.write_text(json.dumps({"findings": findings[:1]}), encoding="utf-8")
    with pytest.raises(ValueError, match="one of the rule files"):
        smoke.check_fixture("yara", tmp_path, {"finding_count": 1})


def test_triage_starts_with_empty_output(tmp_path, installed):
    log = tmp_path / "sample.log"
    log.write_text("ERROR: AddressSanitizer: example\n  #0 sample /workspace/demo.c:42:3\n",
                   encoding="utf-8")
    out = tmp_path / "blank"
    out.mkdir()
    installed("run-crash-triage", out, "fixture", CRASH_LOG=str(log),
              CRASH_BINARY=str(tmp_path / "absent"), CRASH_INPUT=str(tmp_path / "absent"))
    assert (out / "logs/crash-triage.log").is_file()
    assert smoke.read(out / "job-report.json")["status"] == "success"
    result = smoke.read(out / "results/crash-triage/normalized/crash-triage.json")
    assert result["source_location"] == "/workspace/demo.c:42:3"


def test_normalizer_preserves_original_results(tmp_path):
    producer = tmp_path / "semgrep"
    shutil.copytree(ROOT / "examples/normalizer-fixtures/semgrep", producer)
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
    script = (ROOT / "examples/functional-smoke/run-functional-smoke.sh").read_text(encoding="utf-8")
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
    assert 'file_job normalizers convert --input "${OUT_DIR}/semgrep/results/semgrep/raw/semgrep.json"' in script
    # The default checker runs the validate file job in the Python runtime image.
    assert re.search(r'scripts/check_smoke_job\.py" "\$\{name\}" "\$\{dir\}" \\\n.*"\$\(image python-runtime\)"', script)
    # The fixtures hold findings, so each scanner must give the findings code 10.
    for status in ("secrets_status", "osv_status", "scanner_status"):
        assert f'if [[ "${{{status}}}" != 10 ]]; then' in script
