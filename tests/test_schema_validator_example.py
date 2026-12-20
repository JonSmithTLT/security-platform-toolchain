"""Exercise the published examples through the offline Python validator."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run_validator(tmp_path, report):
    summary_path = tmp_path / "validation-summary.json"
    result_path = tmp_path / "tool-result.json"

    proc = subprocess.run(
        [
            sys.executable, str(ROOT / "images/schema-validator/schema-validator.py"),
            "--target", str(report),
            "--schemas-dir", str(SCHEMAS),
            "--summary-out", str(summary_path),
            "--tool-result-out", str(result_path),
        ],
        cwd=tmp_path, capture_output=True, text=True, timeout=15, check=False,
    )
    return proc, load(summary_path), load(result_path)


def test_unrecognized_filename_checks_nothing(tmp_path):
    report = tmp_path / "other.json"
    report.write_text("{}", encoding="utf-8")
    proc, summary, _ = run_validator(tmp_path, report)
    assert proc.returncode == 0
    assert summary["validated_count"] == summary["error_count"] == 0
    assert summary["validations"] == []


@pytest.mark.parametrize(
    "example,source_status,expected_errors",
    [("accept", "failure", 0), ("reject", "finished", 1)],
)
def test_validate_job_report(tmp_path, example, source_status, expected_errors):
    task = load(ROOT / "catalog/capabilities/validate-job-report.json")
    report = ROOT / task["examples"][example]
    assert load(report)["status"] == source_status

    proc, summary, result = run_validator(tmp_path, report)
    assert proc.returncode == (1 if expected_errors else 0), proc.stderr
    assert summary["validated_count"] == 1
    assert summary["error_count"] == expected_errors
    validation, = summary["validations"]
    assert validation["path"] == str(report)
    assert validation["schema"] == "job-report.schema.json"
    assert validation["valid"] is (expected_errors == 0)
    assert len(validation["errors"]) == expected_errors

    Draft7Validator(load(SCHEMAS / "tool-result.schema.json")).validate(result)
    assert result["tool"] == "schema-validator"
    assert result["target"] == str(report)
    assert result["summary"]["total"] == len(result["findings"]) == expected_errors
    if expected_errors:
        finding = result["findings"][0]
        assert finding["rule_id"] == validation["schema"]
        assert finding["location"]["file"] == str(report)
        assert finding["message"] == validation["errors"][0]
        assert source_status in finding["message"]
