"""Exercise the real opt-in consumers with local, synthetic evidence."""

import json
from pathlib import Path
from types import SimpleNamespace
import re
import subprocess
import sys


from commands.file_jobs import validate
from scripts import check_smoke_job as smoke, file_jobs
from test_component_setup import bash
from test_file_validation import SUMMARY, digest, producer


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/file_jobs.py"
COMMAND = [sys.executable, "-I", "-B", RUNNER]
DRIVER = ROOT / "tests/containers/functional-smoke/run-functional-smoke.sh"


def test_optional_smoke_driver_uses_actual_host_validator(tmp_path, installed):
    # Extract the reviewed functions. Never invoke the driver's Docker setup or cleanup.
    text = DRIVER.read_text(encoding="utf-8")
    functions = [re.search(rf"^{name}\(\) \{{.*?^\}}", text, re.M | re.S)[0]
                 for name in ("assert_file", "assert_contract")]
    driver = "\n".join(["set -euo pipefail", *functions, 'assert_contract re-lightweight "$producer"'])
    root = tmp_path / "source"
    job_id = "functional-re-lightweight"
    producer(root, job_id, "re-lightweight")
    installed("emit-artifact-manifest", root, job_id)
    variables = dict(ROOT_DIR=ROOT, producer=root, SPT_FILE_VALIDATOR_PYTHON=sys.executable)
    bash(tmp_path, driver, OUT_DIR=tmp_path / "success", **variables)
    validated = tmp_path / "success/validation/re-lightweight"
    smoke.check_validation(root, validated, job_id + "-validator", "re-lightweight")
    report = root / "job-report.json"
    report.write_bytes(report.read_bytes().replace(b"2026-01", b"2026-02"))
    bash(tmp_path, driver, failure=True, OUT_DIR=tmp_path / "failed", **variables)
    bad = smoke.read(tmp_path / "failed/validation/re-lightweight" / SUMMARY)
    assert "job-report.json" in bad["contract_errors"][0] and "sha256" in bad["contract_errors"][0]


def test_smoke_preserves_independent_schema_coverage(tmp_path, installed):
    root = tmp_path / "source"
    producer(root, "functional-re-lightweight", "re-lightweight")
    normalized = root / "results/re-lightweight/normalized"
    normalized.mkdir()
    (normalized / "spt-export.json").write_text("{}", encoding="utf-8")
    installed("emit-artifact-manifest", root, "functional-re-lightweight")
    out = tmp_path / "out"
    proc = subprocess.run([*COMMAND, "validate", "--smoke", "re-lightweight", "--input", root,
                           "--artifacts", out], capture_output=True, timeout=15)
    assert proc.returncode == 1
    assert "spt-export.json" in smoke.read(out / SUMMARY)["contract_errors"][0]


def test_change_during_validation_does_not_confirm_a_receipt(tmp_path, installed, monkeypatch):
    root, out = tmp_path / "in", tmp_path / "out"
    producer(root)
    installed("emit-artifact-manifest", root, "job-03")
    original = validate._check_job

    def change(*args):
        verified = original(*args)
        (root / "manifest.json").write_bytes(b"{}")
        return verified

    monkeypatch.setattr(validate, "_check_job", change)
    args = SimpleNamespace(input=root, mode="job", smoke=None, expect_job_id="job-03",
                           expect_tool="sample", expect_status=None, artifacts=out,
                           manifest_sha256=digest(root / "manifest.json"))
    job = file_jobs.Job("schema-validator", ROOT)
    job.prepare(args, ROOT / "schemas", [])
    code, _ = validate.execute(args, job)
    detail = smoke.read(out / SUMMARY)
    assert code and not detail["receipt_checked"] and not detail["verified_manifest_sha256"]
    assert "changed" in detail["contract_errors"][0]


def test_inputs_cannot_be_output_parents_or_children(tmp_path):
    source = tmp_path / "input.txt"
    source.write_text("spt-sample\n", encoding="utf-8")
    for out, path in [(tmp_path / "out", tmp_path / "out/in"), (tmp_path / "in/out", tmp_path / "in")]:
        proc = subprocess.run([*COMMAND, "verify", "--input", source, "--artifacts", out, "--inventory", path,
                               "--inventory-sha256", "0" * 64], text=True, capture_output=True, timeout=10)
        assert proc.returncode == 2 and json.loads(proc.stdout)["error"]["code"] == "OVERLAP"
        assert not out.exists() and not path.exists()
