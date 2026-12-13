"""Exercise both offline readers with synthetic index entries and no installs."""

import json
import os
import runpy
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import jsonschema
import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples/cve-index-smoke/bom.json"
EXPECTED = {"django": "2.2.0", "requests": "2.19.1", "urllib3": "1.24.1"}
RANGE = [{"type": "ECOSYSTEM", "events": [{"introduced": "99.0"}]}]


@pytest.fixture
def index(tmp_path):
    db = tmp_path / "example.sqlite"
    init_db = runpy.run_path(str(ROOT / "scripts/build-cve-index.py"))["init_db"]
    with closing(sqlite3.connect(db)) as conn:
        init_db(conn)
        for name in [*EXPECTED, "unrelated"]:
            # The synthetic range excludes every sample version. Readers still
            # return name matches, so they must identify each as a candidate.
            conn.execute(
                "INSERT INTO packages VALUES (?, ?, ?, ?, ?)",
                ("PyPI", name, f"synthetic-{name}", "fixture", json.dumps(RANGE)),
            )
        conn.commit()
    return db


def check_candidates(rows):
    assert len(rows) == len(EXPECTED)
    assert {x["package"]["name"]: x["package"]["version"] for x in rows} == EXPECTED
    for row in rows:
        assert row["package"]["ecosystem"] == "PyPI"
        assert row["cve"] == f"synthetic-{row['package']['name']}"
        assert row["match_status"] == "candidate"
        assert row["match_basis"] == "package_name"
        assert row["version_evaluated"] is False
        assert row["affected_range"] == RANGE


def test_cyclonedx_example():
    sample = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert sample["bomFormat"] == "CycloneDX"
    assert sample["specVersion"] == "1.6"
    assert len(sample["components"]) == len(EXPECTED)
    for part in sample["components"]:
        name = part["name"]
        assert part["type"] == "library"
        assert part["version"] == EXPECTED[name]
        assert part["purl"] == f"pkg:pypi/{name}@{EXPECTED[name]}"
    assert not FIXTURE.with_name("requirements.txt").exists()
    pipeline = (ROOT / "examples/pipelines/dependency-triage.yaml").read_text(encoding="utf-8")
    assert f"DEPENDENCY_INPUT: /workspace/{FIXTURE.name}" in pipeline


def test_smoke_reports_candidates(tmp_path, index):
    subprocess.run(
        ["make", "cve-index-smoke", f"CVE_INDEX_OUT={index}", f"CVE_INDEX_SMOKE_OUT={tmp_path}"],
        cwd=ROOT, check=True, timeout=15,
    )
    output = json.loads((tmp_path / "enrichment-candidate.json").read_text(encoding="utf-8"))
    assert ROOT / output["fixture"] == FIXTURE
    check_candidates(output["enrichment_candidates"])
    report = (tmp_path / "cve-index-smoke.md").read_text(encoding="utf-8")
    assert "Candidates match package names only" in report
    assert "Version ranges have not been evaluated" in report


def test_dependency_review_reports_candidates(tmp_path, index):
    # Resolve the image's two installed helpers from source for this Linux test.
    script = (ROOT / "images/dependency-review/run-dependency-review.sh").read_text(encoding="utf-8")
    script = script.replace("source /usr/local/lib/spt/logging.sh", "source common/logging.sh")
    emit = tmp_path / "emit-job-report"
    emit.write_bytes((ROOT / "common/emit-job-report.py").read_bytes())
    emit.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{Path(sys.executable).parent}:{os.environ['PATH']}",
        "SPT_SCHEMA": str(ROOT / "schemas/job-report.schema.json"),
        "ARTIFACTS_DIR": str(tmp_path),
        "CVE_INDEX_DB": str(index),
        "TARGET_REPO": str(FIXTURE.parent),
        "DEPENDENCY_INPUT": "",
        "JOB_ID": "candidate-test",
    }
    subprocess.run(
        ["bash", "-s"], input=script, text=True, cwd=ROOT, env=env, check=True, timeout=15,
    )
    out = tmp_path / "results/dependency-review"
    raw = json.loads((out / "raw/enrichment-candidates.json").read_text(encoding="utf-8"))
    assert Path(raw["dependency_input"]) == FIXTURE
    check_candidates(raw["candidates"])
    report = json.loads((out / "tool-result.json").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft7Validator(schema).validate(report)
    assert [row["raw"] for row in report["findings"]] == raw["candidates"]
    for row in report["findings"]:
        assert row["title"].startswith("Candidate")
        assert "Version ranges have not been evaluated" in row["message"]


def test_text_input_remains_supported(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("example==1.2.3\n", encoding="utf-8")
    parse = runpy.run_path(str(ROOT / "scripts/cve-index-smoke.py"))["parse_fixture"]
    assert parse(path) == [{"ecosystem": "PyPI", "name": "example", "version": "1.2.3"}]
