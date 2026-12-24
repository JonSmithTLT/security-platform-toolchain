"""Check actual file assertions, negative outcomes, and evidence counts."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from commands.file_jobs import evaluate
from scripts.check_smoke_job import check_manifest


ROOT = Path(__file__).resolve().parents[1]
JOBS = ROOT / "scripts/file_jobs.py"
RESULTS = Path("results/eval-runner/raw/eval-results.json")


def read(path):
    return json.loads(path.read_bytes())


def run(cases, out, *, code):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", JOBS, "eval", f"--cases={cases}", "--artifacts", out],
        cwd=out.parent, capture_output=True, text=True, timeout=20,
    )
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    reply = json.loads(proc.stdout)
    assert reply["status"] == ("error" if code else "ok")
    if code:
        assert reply["result"] is None and reply["error"]["code"] == "JOB_FAILED"
    else:
        assert reply["error"] is None
    info = reply["error" if code else "result"]
    assert info["report"] == str(out / "job-report.json")
    report = read(out / "job-report.json")
    check_manifest(out, report["job_id"])
    assert report["status"] == ("failure" if code else "success")
    assert report["tool"] == "eval-runner" and report["exit_code"] == code
    assert report["results"] == read(out / "results/eval-runner/tool-result.json")
    assert report["case_count"] == report["pass_count"] + report["fail_count"]
    return report


@pytest.mark.parametrize("second,expected", [("sample", True), ("missing", False)])
def test_file_assertion_verdict_and_rows_match_the_worker(tmp_path, second, expected):
    target = tmp_path / "example text.txt"
    target.write_text("one sample\n", encoding="utf-8")
    items = [{"name": "relative", "file": target.name, "contains": "one"},
             {"file": str(target), "contains": second}]
    cases = tmp_path / "cases.jsonl"
    cases.write_text("\n".join(map(json.dumps, items)) + "\n", encoding="utf-8")
    old, new = tmp_path / "worker.json", tmp_path / "files"
    worker = subprocess.run(
        [sys.executable, "-I", "-B", ROOT / "commands/file_jobs/workers/eval-runner.py", "--cases", cases,
         "--results-out", old], cwd=tmp_path, capture_output=True, timeout=20,
    )
    report = run(cases, new, code=int(not expected))
    assert worker.returncode == report["exit_code"]
    assert report["status"] == ("success" if expected else "failure")
    high = int(not expected)
    assert report["results"]["summary"] == dict(total=high, critical=0, high=high, medium=0, low=0, info=0)
    assert report["case_count"] == 2 and report["pass_count"] == 1 + expected
    assert report["fail_count"] == high
    previous, current = read(old), read(new / RESULTS)
    previous.pop("generated_at")
    current.pop("generated_at")
    assert current == previous
    assert [row["passed"] for row in current["results"]] == [True, expected]


@pytest.mark.parametrize("data", [
    None, "", "  \n", "bad", "null", "{}", '{"file":"x","contains":""}',
    '{"file":"x","contains":false}', '{"file":"x","contains":"ok"}\n{',
])
def test_no_cases_or_invalid_case_file_is_not_a_pass(tmp_path, data):
    cases = tmp_path / "cases.jsonl"
    if data is not None:
        cases.write_text(data, encoding="utf-8")
    out = tmp_path / "failed"
    report = run(cases, out, code=1)
    assert report["case_count"] == 0
    assert not (out / RESULTS).exists()


def test_missing_target_is_a_failed_assertion_with_its_own_result(tmp_path):
    cases = tmp_path / '-sample "quoted".jsonl'
    cases.write_text('{"name":"text","file":"missing","contains":"example"}\n', encoding="utf-8")
    out = tmp_path / "failed"
    report = run(cases.name, out, code=1)
    assert report["fail_count"] == report["case_count"] == 1
    assert read(out / RESULTS)["results"] == [{"name": "text", "file": "missing", "passed": False}]


def test_mismatched_rows_counts_and_worker_exit_are_rejected():
    expected = [("sample", "notes.txt")]
    row = {"name": "sample", "file": "notes.txt", "passed": True}
    valid = {"case_count": 1, "pass_count": 1, "fail_count": 0, "results": [row]}
    for changed in ({"case_count": True}, {"pass_count": 2}, {"fail_count": 1}, {"results": []},
                    {"results": [dict(row, passed=1)]}, {"results": [dict(row, file="different")]}):
        with pytest.raises(ValueError):
            evaluate._counts({**valid, **changed}, expected, 0)
    with pytest.raises(ValueError):
        evaluate._counts(valid, expected, 1)
