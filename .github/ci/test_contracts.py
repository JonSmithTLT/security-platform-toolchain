"""Small repository contracts. No image pulls, registry credentials or live services."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_image_inventory_matches_build_inputs():
    # Read the declaration without executing Makefile targets or local overrides.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    declarations = re.findall(r"^IMAGES[ \t]*:=[ \t]*(.+)$", makefile, re.MULTILINE)
    assert len(declarations) == 1
    names = declarations[0].split()
    assert names and len(names) == len(set(names))
    images = {p.parent.name for p in (ROOT / "images").glob("*/Dockerfile") if p.is_file()}
    assert set(names) == images


def test_schemas_are_valid_and_have_distinct_ids():
    schemas = list(SCHEMAS.glob("*.schema.json"))
    assert {"job-report.schema.json", "tool-result.schema.json", "artifact-manifest.schema.json"} <= {
        path.name for path in schemas
    }
    ids = set()
    for path in schemas:
        schema = read_json(path)
        assert schema["$schema"] == "http://json-schema.org/draft-07/schema#", path.name
        Draft7Validator.check_schema(schema)
        assert schema["$id"] and schema["$id"] not in ids, path.name
        ids.add(schema["$id"])


@pytest.mark.parametrize("status", ["success", "failure", "error"])
def test_report_preserves_job_and_status(tmp_path, status):
    output = tmp_path / "report.json"
    schema = SCHEMAS / "job-report.schema.json"
    subprocess.run(
        [sys.executable, str(ROOT / "common/emit-job-report.py"),
         "--schema", str(schema), "--output", str(output), "--job-id", "ci-report",
         "--tool", "fixture", "--status", status],
        check=True, capture_output=True, timeout=20,
    )
    report = read_json(output)
    Draft7Validator(read_json(schema)).validate(report)
    assert (report["job_id"], report["status"], report["tool"]) == ("ci-report", status, "fixture")


def test_rejects_empty_job_id(tmp_path):
    output = tmp_path / "invalid.json"
    result = subprocess.run(
        [sys.executable, str(ROOT / "common/emit-job-report.py"),
         "--schema", str(SCHEMAS / "job-report.schema.json"), "--output", str(output),
         "--job-id", "", "--tool", "fixture", "--status", "success"],
        check=False, capture_output=True, timeout=20,
    )
    assert result.returncode != 0 and not output.exists()


def test_normalizer_fixtures_and_sarif():
    fixtures = ROOT / "examples/normalizer-fixtures"
    expected = {p.name for p in fixtures.iterdir() if p.is_dir()}
    assert {"gitleaks", "osv", "semgrep", "trufflehog"} <= expected
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/test-normalizer-fixtures.py")],
        cwd=ROOT, check=True, capture_output=True, text=True, timeout=30,
    )
    passed = [line.removeprefix("PASS ") for line in result.stdout.splitlines()
              if line.startswith("PASS ")]
    assert sorted(passed) == sorted(expected)


def test_frontend_lock_matches_manifest():
    root = ROOT / "requirements/frontend"
    package = read_json(root / "package.json")
    lock = read_json(root / "package-lock.json")["packages"][""]
    assert package["dependencies"]
    for key in ("name", "version", "dependencies", "devDependencies",
                "peerDependencies", "optionalDependencies"):
        assert package.get(key) == lock.get(key), key
