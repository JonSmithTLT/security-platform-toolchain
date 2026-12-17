"""Exercise the real opt-in consumers with local, synthetic evidence."""

import json
from pathlib import Path
from types import SimpleNamespace
import re
import shutil
import subprocess
import sys

import pytest

from commands.file_jobs import validate
from scripts import candidate_data, check_smoke_job as smoke, file_jobs
from test_file_validation import SUMMARY, digest, producer
from test_research_delivery import bash
from test_source_component import blocks


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/file_jobs.py"
COMMAND = [sys.executable, "-I", "-B", RUNNER]
DRIVER = ROOT / "examples/functional-smoke/run-functional-smoke.sh"
PIPELINE = ROOT / "examples/file-jobs/dependency-triage.sh"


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


def test_evidence_walkthrough_requires_an_independent_hash(tmp_path):
    send, receive = blocks(ROOT / "examples/pipelines/README.md")
    evidence, out = tmp_path / "artifacts", tmp_path / "sender"
    shutil.copytree(ROOT / "examples/validate-job-report/valid", evidence)
    start = 'jobs=("$py" -I -B "$runner")\n'
    env = dict(py=sys.executable, runner=RUNNER)
    digest_line = bash(tmp_path, start + send, out=out, evidence=evidence, **env)[-1]
    inventory = out / "inventory/results/re-lightweight/raw/inventory.jsonl"
    assert digest_line == digest(inventory)
    inputs = dict(received=tmp_path / "moved", inventory=inventory, approved=digest_line)
    shutil.copytree(evidence, inputs["received"])
    bash(tmp_path, start + receive, review=tmp_path / "review", **inputs, **env)
    # A failed request must not fall through to a prior successful report.
    bash(tmp_path, start + receive, failure=True, review=tmp_path / "review", **inputs, **env)
    (inputs["received"] / "unplanned.txt").touch()
    bash(tmp_path, start + receive, failure=True, review=tmp_path / "rejected", **inputs, **env)


def test_lookup_pipeline_preserves_empty_and_failed_outcomes(tmp_path):
    snapshot = tmp_path / "data"
    approved = candidate_data.fixture(snapshot)
    source = tmp_path / "names.txt"

    def run(name, package, sha=approved):
        source.write_text(package + "\n", encoding="utf-8")
        return subprocess.run(["bash", PIPELINE, tmp_path / name, source, snapshot, sha, "7", *COMMAND],
                              text=True, capture_output=True, timeout=25)

    for kind, package, count in [("candidates", "spt-sample", 1), ("no_matches", "spt-absent", 0)]:
        proc = run(kind, package)
        assert proc.returncode == 0, proc
        summary = json.loads(proc.stdout)
        out = tmp_path / kind
        assert summary == smoke.read(out / "summary.json")
        assert summary["lookup_status"] == kind and summary["candidate_count"] == count
        assert summary["snapshot"]["data_sha256"] == approved and not summary["version_evaluated"]
        assert summary["inventory_sha256"] == digest(Path(summary["inventory"]))
        assert summary["manifest_sha256"] == digest(out / "evidence/01-dependency-review/manifest.json")
        assert smoke.read(out / "verify/job-report.json")["verified"]
    failed = run("failed", "spt-sample", "0" * 64)
    assert failed.returncode and "DATA_MISMATCH" in failed.stderr and not failed.stdout
    assert not (tmp_path / "failed/summary.json").exists()
    assert run("failed", "spt-sample").returncode


@pytest.mark.parametrize("role", ["candidates", "verify"])
def test_new_inputs_cannot_be_output_parents_or_children(tmp_path, role):
    source = tmp_path / "input.txt"
    source.write_text("spt-sample\n", encoding="utf-8")
    for out, path in [(tmp_path / "out", tmp_path / "out/in"), (tmp_path / "in/out", tmp_path / "in")]:
        extras = (["--data", path, "--data-sha256", "0" * 64, "--max-age-days", "1"]
                  if role == "candidates" else ["--inventory", path, "--inventory-sha256", "0" * 64])
        proc = subprocess.run([*COMMAND, role, "--input", source, "--artifacts", out, *extras],
                              text=True, capture_output=True, timeout=10)
        assert proc.returncode == 2 and json.loads(proc.stdout)["error"]["code"] == "OVERLAP"
        assert not out.exists() and not path.exists()
