"""Check the qualification's own evidence checks and mounts, without an image engine."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from containers import qualify_file_jobs as proof


ROOT = Path(__file__).resolve().parents[1]
RESULT = "results/schema-validator/tool-result.json"
SUMMARY = "results/schema-validator/raw/validation-summary.json"


def validate(code, work, name):
    """Run the staged copy of the validate job, as the qualification does in the image."""
    source, out = proof.SAMPLES / name / "job-report.json", work / name
    proc = subprocess.run([sys.executable, "-I", "-B", code / "scripts/file_jobs.py", "validate",
                           "--input", source, "--artifacts", out], capture_output=True, timeout=20)
    assert proc.returncode == int(name == "invalid"), proc.stdout
    return out, str(source)


@pytest.fixture
def staged(tmp_path):
    proof.stage(tmp_path / "code")
    return tmp_path / "code"


def test_valid_and_invalid_reports_need_matching_evidence(tmp_path, staged):
    good, target = validate(staged, tmp_path, "valid")
    proof.check_validation(good, target, False)
    out, target = validate(staged, tmp_path, "invalid")
    proof.check_validation(out, target, True)
    for folder, bad in ((good, True), (out, False)):
        with pytest.raises((KeyError, ValueError)):
            proof.check_validation(folder, target, bad)

    report, result, summary = (json.loads((out / name).read_bytes()) for name in ("job-report.json", RESULT, SUMMARY))
    finding, = result["findings"]
    row, = summary["validations"]
    for wrong in ({"tool": "schema-validator"}, dict(result, findings=[]), dict(result, target="/other"),
                  dict(result, summary=dict(result["summary"], total=0)),
                  dict(result, findings=[dict(finding, message="Invalid field.")])):
        (out / RESULT).write_text(json.dumps(wrong))
        (out / "job-report.json").write_text(json.dumps(dict(report, data=dict(report["data"], results=wrong))))
        with pytest.raises((KeyError, ValueError)):
            proof.check_validation(out, target, True)
    (out / RESULT).write_text(json.dumps(result))
    for wrong in ({"validated_count": 0}, {"results": {}}):
        (out / "job-report.json").write_text(json.dumps(dict(report, data=dict(report["data"], **wrong))))
        with pytest.raises(ValueError):
            proof.check_validation(out, target, True)
    (out / "job-report.json").write_text(json.dumps(report))
    for wrong in (dict(summary, validations=[]), dict(summary, validations=[dict(row, valid=True)]),
                  dict(summary, validations=[dict(row, schema="tool-result.schema.json")]),
                  dict(summary, contract_errors=["other"])):
        (out / SUMMARY).write_text(json.dumps(wrong))
        with pytest.raises(ValueError):
            proof.check_validation(out, target, True)
    (out / SUMMARY).write_text(json.dumps(summary))
    proof.check_validation(out, target, True)


def test_every_proof_runs(tmp_path, monkeypatch):
    names = ["convert", "diff", "validate", "helpers", "inventory"]
    seen = []
    for name in names:
        monkeypatch.setattr(proof, name, lambda run, work, name=name: seen.append(name))
    monkeypatch.setattr(sys, "argv", ["qualify", "--engine", "docker", "--output", str(tmp_path / "out"), "image"])
    # The program refuses to run as root, and a cloud agent often is root.
    monkeypatch.setattr(proof.os, "getuid", lambda: 1000)
    proof.main()
    assert seen == names


def test_validate_and_helpers_each_need_an_accepted_and_a_refused_report(tmp_path, monkeypatch):
    seen = []

    class Image:
        def job(self, job_id, *args, fail=False):
            seen.append((job_id, fail))
            return dict(mode="job", validated_count=3, error_count=int(fail)), tmp_path

        def start(self, job_id, *command, code=0, **env):
            seen.append((job_id, bool(code)))
            out = tmp_path / job_id
            if not code:
                result = {"schema_version": "1.0.0", "tool": "sample", "findings": []}
                (out / "job-report.json").write_text(json.dumps(
                    dict(schema="spt.answer/1", data_schema="spt.job/1", status="ok",
                         data=dict(job=dict(id=job_id, tool="sample", exit_code=0), results=result))))
                (out / "manifest.json").write_text(json.dumps({"artifacts": [
                    {"path": "job-report.json"}, {"path": "results/sample/tool-result.json"}]}))
            return subprocess.CompletedProcess(command, code, b"", b"'finished' is not one of")

    monkeypatch.setattr(proof, "check_validation", lambda out, target, bad: seen.append((target, bad)))
    proof.validate(Image(), tmp_path)
    proof.helpers(Image(), tmp_path)
    assert seen == [
        ("report-valid", False), ("/work/reports/valid/job-report.json", False),
        ("report-invalid", True), ("/work/reports/invalid/job-report.json", True),
        ("whole", False), ("whole-bad", True), ("helpers", False), ("helpers-bad", True),
    ]


@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_jobs_run_offline_as_the_caller_and_need_their_own_report(tmp_path, monkeypatch, engine):
    seen = []

    def run(argv, **kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, code, b'{"status": "ok"}', b"diagnostic")

    monkeypatch.setattr(subprocess, "run", run)
    code = 0
    runner = proof.Runner(engine, "image", tmp_path / "code", tmp_path / "work")
    assert runner("one", "list") == {"status": "ok"}
    runner.start("two", "/bin/true", ARTIFACTS_DIR="/work/two")
    for argv in seen:
        assert argv[:2] == [engine, "run"]
        assert {"--pull=never", "--network=none", "--read-only", "--cap-drop=ALL"} <= set(argv)
        if engine == "podman":
            assert "--userns=keep-id" in argv
        else:
            assert argv[argv.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
        assert f"{tmp_path}/code:/spt:ro,Z" in argv and f"{tmp_path}/work:/work:rw,Z" in argv
    assert seen[0][-6:] == ["image", "python3", "-I", "-B", "/spt/scripts/file_jobs.py", "list"]
    assert seen[1][-2:] == ["image", "/bin/true"]
    assert "JOB_ID=one" in seen[0] and {"JOB_ID=two", "ARTIFACTS_DIR=/work/two"} <= set(seen[1])
    code = 3
    with pytest.raises(ValueError, match="expected exit 0, got 3: diagnostic"):
        runner("one", "list")
    # A zero exit without the job's own report is not a pass.
    code = 0
    (tmp_path / "work").mkdir()
    with pytest.raises(ValueError, match="missing file"):
        runner.job("one", "one", "schema-validator", "validate")
