"""Exercise the file delivery against saved synthetic reports and the worker it reuses."""

import json
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.check_smoke_job import check_manifest


ROOT = Path(__file__).resolve().parents[1]
JOBS = ROOT / "scripts/file_jobs.py"
FIXTURES = ROOT / "examples/normalizer-fixtures"
RESULT = Path("results/result-normalizers")
SUMMARY = RESULT / "raw/normalization-summary.json"
SARIF = RESULT / "normalized/result-normalizers.sarif"
SAMPLE = '{"runs":[{"tool":{"driver":{"name":"Example"}},"results":[{"ruleId":"sample"}]}]}'


def read(path):
    return json.loads(path.read_bytes())


def contents(root):
    return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def convert(source, out, fmt="auto", *, code=0):
    run = subprocess.run(
        [sys.executable, "-I", "-B", JOBS, "convert", "--input", source,
         "--format", fmt, "--artifacts", out],
        cwd=out.parent, capture_output=True, text=True, timeout=20,
    )
    assert run.returncode == code, (run.stdout, run.stderr)
    reply = json.loads(run.stdout)
    assert reply["status"] == ("error" if code else "ok")
    if code:
        assert reply["result"] is None and reply["error"]["code"] == "JOB_FAILED"
    else:
        assert reply["error"] is None
    info = reply["error" if code else "result"]
    assert info["report"] == str(out / "job-report.json")
    report = read(out / "job-report.json")
    check_manifest(out, report["job_id"])
    assert report["tool"] == "result-normalizers"
    assert report["status"] == ("failure" if code else "success")
    assert report["exit_code"] == code
    assert report["results"] == read(out / RESULT / "tool-result.json")
    summary = read(out / SUMMARY)
    for field in ("normalized_count", "finding_count", "error_count"):
        assert summary[field] == report[field]
    assert len(summary["normalized"]) == summary["normalized_count"]
    assert len(summary["errors"]) == summary["error_count"]
    assert len(read(out / SARIF)["runs"][0]["results"]) == summary["finding_count"]
    return summary


def test_batch_converts_golden_reports_and_retains_every_input(tmp_path):
    source = tmp_path / "incoming results"
    shutil.copytree(FIXTURES, source)
    (source / "semgrep/tool-result.json").write_text("original", encoding="utf-8")
    additional = {
        "examples/raw/report.sarif": SAMPLE,
        "check/raw/sanitizer.log": "ERROR: ExampleSanitizer example",
        "memory/raw/valgrind.xml": "<valgrindoutput><error><kind>Example</kind></error></valgrindoutput>",
        "memory/raw/valgrind.txt": "Invalid read in saved example",
        "archive/raw/afl-out/local/crashes/id_01": "fixture",
    }
    for name, content in additional.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    before = contents(source)
    out = tmp_path / "converted"
    summary = convert(source, out)
    assert contents(source) == before
    assert summary["normalized_count"] == summary["finding_count"] == 10
    assert summary["errors"] == []
    assert len({row["output"] for row in summary["normalized"]}) == 10
    assert {row["input"] for row in summary["normalized"]} == {
        row["raw_source"] for row in read(out / RESULT / "tool-result.json")["findings"]
    }
    for item in summary["normalized"]:
        path = Path(item["output"])
        assert path.is_relative_to(out / "results") and path.name == "tool-result.json"
        assert read(path)["target"] == item["input"]
        assert read(path)["summary"]["total"] == item["findings"] == 1
    compare = runpy.run_path(str(ROOT / "scripts/test-normalizer-fixtures.py"))["assert_subset"]
    for fixture in FIXTURES.iterdir():
        compare(read(fixture / "expected.json"), read(out / "results" / fixture.name / "tool-result.json"))


def test_codeql_key_matches_the_worker(tmp_path):
    source = tmp_path / "sample/raw/input.json"
    source.parent.mkdir(parents=True)
    source.write_text(SAMPLE, encoding="utf-8")
    old, new = tmp_path / "worker", tmp_path / "files"
    per_tool = Path("results/sample/tool-result.json")
    # Call the worker with the arguments the retired image wrapper passed.
    (old / SUMMARY).parent.mkdir(parents=True)
    subprocess.run(
        [sys.executable, "-I", "-B", ROOT / "commands/file_jobs/workers/result-normalizers.py",
         "--input", source, "--format", "codeql", "--summary-out", old / SUMMARY,
         "--aggregate-out", old / RESULT / "tool-result.json", "--output", old / per_tool,
         "--sarif-out", old / SARIF],
        cwd=tmp_path, check=True, capture_output=True, timeout=20,
    )
    summary = convert(source, new, "codeql")
    for path in (per_tool, RESULT / "tool-result.json", SARIF):
        assert read(old / path) == read(new / path)
    baseline = read(old / SUMMARY)
    for field in ("normalized_count", "finding_count", "error_count", "input"):
        assert summary[field] == baseline[field]


def test_scanner_package_groups_keep_provenance_without_requiring_a_cve(tmp_path):
    source = tmp_path / "osv-scanner.json"
    package = {"package": {"name": "example"}, "vulnerabilities": [{"id": "EXAMPLE"}]}
    data = {"results": [{"packages": [package]}, {"packages": []}]}
    source.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "job"
    item, = convert(source, out)["normalized"]
    result = read(Path(item["output"]))
    finding, = result["findings"]
    assert result["target"] == str(source) and item["findings"] == 1
    assert "cve" not in finding and finding["raw"]["vulnerability"] == {"id": "EXAMPLE"}
    assert "location" not in finding and "source" not in finding["raw"]
    assert read(source) == data


def test_same_advisory_in_two_manifests_keeps_both_sources(tmp_path):
    source = tmp_path / "osv.json"
    package = {"package": {"name": "demo"}, "vulnerabilities": [{"id": "SAMPLE"}]}
    origins = [{"type": "lockfile", "path": f"{name}/demo.lock"} for name in ("first", "second")]
    groups = [{"source": origin, "packages": [package]} for origin in origins]
    source.write_text(json.dumps({"results": groups}), encoding="utf-8")
    out = tmp_path / "job"
    item, = convert(source, out)["normalized"]
    for output in (Path(item["output"]), out / RESULT / "tool-result.json"):
        findings = read(output)["findings"]
        assert [f["raw"]["source"] for f in findings] == origins
        assert [f["location"]["file"] for f in findings] == [row["path"] for row in origins]
    assert all(f["raw_source"] == str(source) for f in findings)


CRASH = """==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1
    #0 0x1 in read_msg /src/app/msg.c:%d:3
    #1 0x2 in load /src/app/msg.c:40
"""
OVERFLOW = "/src/app/msg.c:7:2: runtime error: signed integer overflow: 1 + 2147483647 cannot be represented in type 'int'\n"


def test_two_logs_of_one_crash_are_one_finding_in_the_batch(tmp_path):
    batch = tmp_path / "reports"
    # The line of the bug moved between the two builds. The last log is of another bug.
    logs = {"first": OVERFLOW + CRASH % 12, "second": CRASH % 14, "third": CRASH.replace("read_msg", "drop") % 20}
    for name, text in logs.items():
        path = batch / name / "raw/sanitizer.log"
        path.parent.mkdir(parents=True)
        path.write_text(text, encoding="utf-8")
    out = tmp_path / "job"
    summary = convert(batch, out)
    assert summary["finding_count"] == 3 and [row["findings"] for row in summary["normalized"]] == [2, 1, 1]
    findings = read(out / RESULT / "tool-result.json")["findings"]
    crash = findings[0]
    first, second = (str(batch / name / "raw/sanitizer.log") for name in ("first", "second"))
    assert (crash["rule_id"], crash["occurrences"], crash["severity"]) == ("crash-use-after-free", 2, "high")
    assert (crash["raw_source"], crash["raw_sources"]) == (first, [first, second])
    assert crash["location"] == {"file": "/src/app/msg.c", "line_start": 12, "col_start": 3}
    assert len(crash["partial_fingerprints"]["sptCrashKey/v1"]) == 64
    assert [finding["raw_source"] for finding in findings[1:]] == [first, str(batch / "third/raw/sanitizer.log")]
    assert findings[1]["rule_id"] == "crash-integer-overflow" and "raw_sources" not in findings[1]
    assert read(out / SARIF)["runs"][0]["results"][0]["occurrenceCount"] == 2
    # The worker alone joins them too.
    batch.rename(tmp_path / "raw")
    subprocess.run(
        [sys.executable, "-I", "-B", ROOT / "commands/file_jobs/workers/result-normalizers.py", "--input", tmp_path / "raw",
         "--summary-out", tmp_path / "summary.json", "--aggregate-out", tmp_path / "aggregate.json"],
        cwd=tmp_path, check=True, capture_output=True, timeout=20,
    )
    assert [finding["occurrences"] for finding in read(tmp_path / "aggregate.json")["findings"]] == [2, 1, 1]


def test_a_null_byte_in_the_output_of_the_program_hides_no_report(tmp_path):
    source = tmp_path / "sanitizer.log"
    source.write_text("input: \0\n" + CRASH % 12, encoding="utf-8")
    assert convert(source, tmp_path / "job")["finding_count"] == 1


@pytest.mark.parametrize("line, rule, severity", [
    ("WARNING: ThreadSanitizer: data race (pid=1)", "crash-data-race", "medium"),
    ("==1==WARNING: MemorySanitizer: use-of-uninitialized-value", "crash-uninitialized", "high"),
    (OVERFLOW, "crash-integer-overflow", "medium"),
    ("==1==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 7 byte(s) in 1 object(s) allocated from:\n"
     "    #0 0x1 in malloc\n    #1 0x2 in keep /src/app/msg.c:3", "crash-memory-leak", None),
])
def test_each_kind_of_sanitizer_report_is_a_finding(tmp_path, line, rule, severity):
    source = tmp_path / "sanitizer.log"
    source.write_text(f"start\n{line}\nend\n", encoding="utf-8")
    out = tmp_path / "job"
    assert convert(source, out)["finding_count"] == 1
    finding, = read(out / RESULT / "tool-result.json")["findings"]
    assert finding["rule_id"] == rule and finding["severity"] == (severity or finding["severity"])


def test_gitleaks_supports_empty_list_and_lowercase_rule(tmp_path):
    source = tmp_path / "gitleaks.json"
    source.write_text("[]", encoding="utf-8")
    assert convert(source, tmp_path / "clean")["finding_count"] == 0
    source.write_text('[{"rule":"example"}]', encoding="utf-8")
    assert convert(source, tmp_path / "one")["finding_count"] == 1


def test_different_sarif_producers_require_separate_reports(tmp_path):
    source = tmp_path / "batch.sarif"
    data = json.loads(SAMPLE)
    data["runs"].extend(json.loads(SAMPLE)["runs"])
    source.write_text(json.dumps(data), encoding="utf-8")
    assert convert(source, tmp_path / "same")["finding_count"] == 2
    data["runs"][1]["tool"]["driver"]["name"] = "Other"
    source.write_text(json.dumps(data), encoding="utf-8")
    failed = convert(source, tmp_path / "mixed", code=1)
    assert "separate report per producer" in failed["errors"][0]["error"]


def test_directory_cannot_force_one_format_on_other_reports(tmp_path):
    source = tmp_path / "incoming"
    shutil.copytree(FIXTURES / "semgrep", source / "semgrep")
    failed = convert(source, tmp_path / "job", "valgrind-text", code=1)
    assert failed["normalized_count"] == 0 and "--format auto" in failed["errors"][0]["error"]


@pytest.mark.parametrize("name,body,fmt", [
    ("report.json", "{}", "auto"),
    ("semgrep.json", '{"results":[]}', "unsupported"),
    ("semgrep.json", "{}", "auto"),
    ("semgrep.json", '{"results":[{}]}', "auto"),
    ("semgrep.json", '{"results":[{"check_id":"  "}]}', "auto"),
    ("osv.json", '{"results":[{"packages":[{}]}]}', "auto"),
    ("osv.json", '{"results":[{"vulnerabilities":[{}]}]}', "auto"),
    ("gitleaks.json", "{}", "auto"),
    ("gitleaks.json", "[{}]", "auto"),
    ("gitleaks.json", '[{"error":"failed"}]', "auto"),
    ("gitleaks.json", '[{"RuleID":"  "}]', "auto"),
    ("trufflehog.jsonl", "not JSON", "auto"),
    ("trufflehog.jsonl", "{}", "auto"),
    ("trufflehog.jsonl", '{"DetectorName":"sample"}\n{"level":"info","msg":"finished"}', "auto"),
    ("valgrind.xml", "<unrelated/>", "auto"),
    ("sanitizer.txt", " ", "auto"),
])
def test_unsupported_or_malformed_cannot_report_success(tmp_path, name, body, fmt):
    source = tmp_path / name
    source.write_text(body, encoding="utf-8")
    summary = convert(source, tmp_path / "failed", fmt, code=1)
    assert summary["normalized_count"] == 0 and summary["error_count"] == 1
    assert summary["errors"][0]["input"] == str(source)


@pytest.mark.parametrize("name", ["sanitizer.log", "valgrind.txt"])
def test_unreadable_text_is_not_an_empty_success(tmp_path, name):
    report = tmp_path / name
    original = b"saved text\n\xff\n"
    report.write_bytes(original)
    summary = convert(report, tmp_path / "failed", code=1)
    assert summary["normalized_count"] == 0 and summary["error_count"] == 1
    assert "utf-8" in summary["errors"][0]["error"].lower()
    assert report.read_bytes() == original


def test_empty_selection_and_incomplete_batch_differ_from_a_clean_report(tmp_path):
    source = tmp_path / "batch"
    source.mkdir()
    convert(source, tmp_path / "empty", code=1)
    raw = source / "sample/raw"
    raw.mkdir(parents=True)
    clean = raw / "semgrep.json"
    clean.write_text('{"results":[]}', encoding="utf-8")
    checked = convert(clean, tmp_path / "clean")
    assert checked["normalized_count"] == 1 and checked["finding_count"] == 0
    bad = raw / "broken.sarif"
    bad.write_text("{", encoding="utf-8")
    batch = convert(source, tmp_path / "incomplete", code=1)
    assert batch["normalized_count"] == batch["error_count"] == 1
    assert batch["errors"][0]["input"] == str(bad)


def test_empty_jsonl_has_zero_records(tmp_path):
    source = tmp_path / "trufflehog.jsonl"
    source.touch()
    summary = convert(source, tmp_path / "job")
    assert summary["normalized_count"] == 1 and summary["finding_count"] == 0
    assert not summary["errors"]


def test_same_finding_id_can_recur_within_and_across_inputs(tmp_path):
    batch = tmp_path / "reports"
    sample = {"check_id": "example", "path": "example.txt"}
    sources = []
    for name in ("first", "second"):
        path = batch / name / "raw/semgrep.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"results": [sample, sample]}), encoding="utf-8")
        sources.extend([str(path), str(path)])
    out = tmp_path / "job"
    assert convert(batch, out)["finding_count"] == 4
    findings = read(out / RESULT / "tool-result.json")["findings"]
    assert [f["raw_source"] for f in findings] == sources
    assert len({f["id"] for f in findings}) == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="The directory must be unreadable to the test user")
def test_unreadable_branch_cannot_disappear_from_batch(tmp_path):
    batch = tmp_path / "reports"
    shutil.copytree(FIXTURES / "semgrep", batch / "first")
    shutil.copytree(FIXTURES / "semgrep", batch / "second")
    denied = batch / "second/raw"
    denied.chmod(0)
    try:
        summary = convert(batch, tmp_path / "failed", code=1)
    finally:
        denied.chmod(0o700)
    assert summary["normalized_count"] == 0 and str(denied) in summary["errors"][0]["error"]


def test_skipped_symlink_in_selected_branch_fails_batch(tmp_path):
    batch = tmp_path / "reports"
    shutil.copytree(FIXTURES / "semgrep", batch / "first")
    run = batch / "second/raw/afl-out/local"
    run.mkdir(parents=True)
    (run / "crashes").symlink_to(tmp_path / "missing")
    summary = convert(batch, tmp_path / "failed", code=1)
    assert summary["normalized_count"] == 0 and "symbolic link" in summary["errors"][0]["error"]


def test_both_producer_and_prior_job_are_protected_on_retry(tmp_path):
    source = tmp_path / "incoming"
    shutil.copytree(FIXTURES / "semgrep", source / "semgrep")
    out = tmp_path / "prior"
    convert(source, out)
    before = contents(tmp_path)
    for target, expected in ((out, "NEW_DIRECTORY"), (source / "inside", "OVERLAP")):
        failed = subprocess.run(
            [sys.executable, "-I", "-B", JOBS, "convert", "--input", source, "--artifacts", target],
            capture_output=True, text=True, timeout=20,
        )
        assert failed.returncode != 0 and json.loads(failed.stdout)["error"]["code"] == expected
        assert contents(tmp_path) == before
