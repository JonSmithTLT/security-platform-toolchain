"""Test what the native crash jobs report: findings and runtime errors."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import qa_native  # noqa: E402
from test_crash_report import LOGS, REPORTS, _under_gdb  # noqa: E402
from test_qa_protocol_findings import SARIF_SUBSET  # noqa: E402
from test_qa_tools import FAKE_AFL_RESUME, _exe, _fake_libfuzzer, _load_schema  # noqa: E402

KEY = "sptCrashKey/v1"


def _check(schema: str, data: dict) -> dict:
    Draft7Validator(_load_schema(schema)).validate(data)
    return data


@pytest.fixture
def job(tmp_path, monkeypatch):
    """Run a qa-native job with tmp_path as the workspace: (exit code, its folder, tool-result.json)."""

    def run(name: str, *args: str) -> tuple[int, Path, dict]:
        out = tmp_path / name
        out.mkdir()
        monkeypatch.setenv("JOB_ID", name)
        code = qa_native.main([*args, "--workspace", str(tmp_path), "--artifacts-dir", str(out)])
        _check("job-report.schema.json", json.loads((out / "job-report.json").read_text(encoding="utf-8")))
        (path,) = out.glob("results/*/tool-result.json")
        result = _check("tool-result.schema.json", json.loads(path.read_text(encoding="utf-8")))
        assert result["summary"]["total"] == len(result["findings"])
        for sarif in path.parent.glob("normalized/*.sarif"):
            assert sarif.name == f"{result['tool']}.sarif"
            data = json.loads(sarif.read_text(encoding="utf-8"))
            Draft7Validator(SARIF_SUBSET).validate(data)
            assert [row["ruleId"] for row in data["runs"][0]["results"]] == [f["rule_id"] for f in result["findings"]]
        return code, out, result

    return run


def _normalized(out: Path, name: str) -> dict:
    (path,) = out.glob(f"results/*/normalized/{name}")
    return json.loads(path.read_text(encoding="utf-8"))


def _fuzzer(tmp_path: Path, tag: str, log: bytes, *, extra: str = "") -> str:
    """A libFuzzer target that prints a log."""
    (tmp_path / f"{tag}.txt").write_bytes(log)
    return _fake_libfuzzer(tmp_path, tag, extra=f'cat "{tmp_path}/{tag}.txt" >&2\n{extra}').name


def _cases(tmp_path: Path, *names: str) -> None:
    """A replay target that prints its input, a crash log, and ends with a signal; and one input for each log."""
    _exe(tmp_path / "app", '#!/bin/sh\ncat "$1" >&2\ncase "$1" in *fine*) exit 0;; esac\nkill -ABRT $$\n')
    (tmp_path / "cases").mkdir()
    for name in names:
        (tmp_path / "cases" / name.replace("/", "-")).write_bytes(LOGS[name])


# ---------------------------------------------------------------------------
# A campaign
# ---------------------------------------------------------------------------


def test_a_campaign_reports_errors_that_did_not_stop_it(tmp_path, job):
    # More output follows than the 64 KiB at the end of the log, and two errors are of one place in the program.
    errors = LOGS["clang-ubsan/o"] + LOGS["clang-ubsan/s"]
    target = _fuzzer(tmp_path, "U", errors + b"#8 pulse corp: 1/1b\n" * 8192)
    code, out, result = job("fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (code, campaign["stop_reason"], campaign["crash_count"], campaign["runtime_error_count"]) == (0, "completed", 0, 2)
    assert [error["kind"] for error in campaign["runtime_errors"]] == ["integer-overflow", "bad-shift"]
    assert campaign["runtime_errors"][0]["crash_key"] == REPORTS["clang-ubsan/o"]["crash_key"]
    assert [(f["rule_id"], f["severity"]) for f in result["findings"]] == [
        ("crash-integer-overflow", "medium"), ("crash-bad-shift", "medium")]
    assert "; runtime errors that did not stop it: 2" in json.loads((out / "job-report.json").read_text(encoding="utf-8"))["message"]
    assert "Runtime errors that did not stop the campaign: 2\n" in (
        out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")


def test_a_campaign_lists_so_many_errors_and_counts_them_all(tmp_path, job):
    line = b"/src/app/a.c:%d:2: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'\n"
    target = _fuzzer(tmp_path, "U", b"".join(line % number for number in range(1, 301)))
    _code, out, result = job("fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (campaign["runtime_error_count"], len(campaign["runtime_errors"])) == (300, 50)
    assert sum(finding["occurrences"] for finding in result["findings"]) == 300


def test_a_campaign_reports_its_crash_and_the_errors_before_it(tmp_path, job):
    log = LOGS["clang-ubsan/o"] + LOGS["fuzz/HOF"]
    target = _fuzzer(tmp_path, "H", log, extra='printf HOF > "${prefix}crash-abc"; exit 77')
    code, out, result = job("fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (code, campaign["stop_reason"], campaign["crash_count"], campaign["runtime_error_count"]) == (0, "crash_found", 1, 1)
    crash, error = result["findings"]
    (entry,) = _check("crashes.schema.json", _normalized(out, "crashes.json"))["crashes"]
    assert entry["crash_key"] == REPORTS["fuzz/HOF"]["crash_key"]
    assert crash["partial_fingerprints"] == {KEY: entry["crash_key"]["value"]} and crash["severity"] == "high"
    assert f"The input is evidence/crashes/{Path(entry['path']).name}." in crash["message"]
    assert (error["rule_id"], error["severity"]) == ("crash-integer-overflow", "medium")


@pytest.mark.parametrize("log, extra, errors, rules", [
    # UBSan's report about the line of the crash is a part of the crash.
    ("gcc-replay/DIV", 'printf A > "${prefix}crash-abc"; exit 77', 0, ["crash-arithmetic"]),
    # The log has a harmless error only, and no report about the saved input.
    ("clang-ubsan/o", 'printf A > "${prefix}crash-abc"; exit 77', 1, ["libfuzzer-crash", "crash-integer-overflow"]),
])
def test_a_campaign_tells_the_crash_from_the_other_errors(tmp_path, job, log, extra, errors, rules):
    target = _fuzzer(tmp_path, "C", LOGS[log], extra=extra)
    _code, out, result = job(
        "fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    assert _normalized(out, "fuzz-campaign.json")["runtime_error_count"] == errors
    assert [finding["rule_id"] for finding in result["findings"]] == rules
    (entry,) = _normalized(out, "crashes.json")["crashes"]
    assert (entry["crash_key"] is None) == (errors == 1)


def test_a_campaign_counts_the_errors_in_the_part_of_its_log_that_is_not_read(tmp_path, monkeypatch, job):
    monkeypatch.setattr(crash_report, "HEAD_BYTES", 4096)
    monkeypatch.setattr(crash_report, "TAIL_BYTES", 4096)
    noise = b"noise\n" * 2048
    target = _fuzzer(tmp_path, "L", noise + LOGS["clang-ubsan/o"] + noise)
    _code, out, _result = job(
        "fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _normalized(out, "fuzz-campaign.json")
    assert (campaign["runtime_error_count"], campaign["runtime_errors"]) == (1, [])


def test_an_afl_campaign_has_a_finding_for_each_saved_input_and_no_count_of_errors(tmp_path, monkeypatch, job):
    hang = 'printf HANG > "$d/hangs/id:000000,src:000000"\nexit 0\n'
    (tmp_path / "bin").mkdir()
    _exe(tmp_path / "bin/afl-fuzz", FAKE_AFL_RESUME.replace("exit 0\n", hang))
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n").name
    _code, out, result = job("fuzz-1", "fuzz", "--engine", "afl", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (campaign["runtime_error_count"], campaign["runtime_errors"]) == (None, [])
    crashes = _check("crashes.schema.json", _normalized(out, "crashes.json"))["crashes"]
    assert [entry["crash_key"] for entry in crashes] == [None, None]
    assert [(f["rule_id"], f["severity"]) for f in result["findings"]] == [("afl-crash", "high"), ("afl-hang", "medium")]
    assert [f["id"].rsplit("-", 1)[1] for f in result["findings"]] == [entry["sha256"][:16] for entry in crashes]
    assert all("partial_fingerprints" not in finding for finding in result["findings"])


def test_a_job_that_cannot_write_its_findings_does_not_start_the_engine(tmp_path, monkeypatch, job):
    target = _fuzzer(tmp_path, "X", b"", extra=f'touch "{tmp_path}/started"')
    monkeypatch.setattr(qa_native, "SARIF_WRITER", tmp_path / "absent.py")
    code, out, _result = job("fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    assert code == 1 and not (tmp_path / "started").exists() and not list(out.rglob("*.sarif"))
    assert json.loads((out / "job-report.json").read_text(encoding="utf-8"))["error_code"] == "SARIF_WRITER_MISSING"


# ---------------------------------------------------------------------------
# A saved log
# ---------------------------------------------------------------------------


def test_triage_gives_a_finding_for_each_report(tmp_path, job):
    (tmp_path / "crash.txt").write_bytes(LOGS["gcc-ubsan/gd"])
    code, out, result = job("triage-1", "triage-log", "--log", "crash.txt")
    assert code == 0 and [f["rule_id"] for f in result["findings"]] == ["crash-abort", "crash-arithmetic"]
    assert result["findings"][0]["partial_fingerprints"][KEY] == _normalized(out, "crash-triage.json")["crash_key"]["value"]
    assert len(list(out.glob("results/crash-triage/normalized/crash-triage.sarif"))) == 1


@pytest.mark.parametrize("log, rules", [
    ("gcc-ubsan-only/o", ["crash-abort", "crash-integer-overflow"]),  # a harmless error, and then abort()
    ("gcc-replay/ABR", ["crash-abort"]),  # the log explains the signal
])
def test_triage_reports_a_crash_that_the_log_does_not_explain(tmp_path, monkeypatch, job, log, rules):
    _cases(tmp_path, log)
    _under_gdb(monkeypatch, "names-gdb/need-name")
    (tmp_path / "crash.txt").write_bytes(LOGS[log])
    _code, _out, result = job(
        "triage-1", "triage-log", "--log", "crash.txt", "--binary", "app", "--input", f"cases/{log.replace('/', '-')}")
    assert [finding["rule_id"] for finding in result["findings"]] == rules
    assert ("gdb stopped it in " in result["findings"][0]["message"]) == (len(rules) == 2)


def test_a_log_that_was_not_understood_gives_no_sarif(tmp_path, job):
    # An empty SARIF file would say that nothing is wrong.
    (tmp_path / "crash.txt").write_text("the program printed nothing of use\n", encoding="utf-8")
    code, out, result = job("triage-1", "triage-log", "--log", "crash.txt")
    assert code == 0 and result["findings"] == [] and not list(out.rglob("*.sarif"))


# ---------------------------------------------------------------------------
# A replay
# ---------------------------------------------------------------------------


def test_a_replay_without_cases_leaves_no_empty_sarif(tmp_path, job):
    _cases(tmp_path)
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    assert code == 2 and result["status"] == "error" and not list(out.rglob("*.sarif"))


def test_two_inputs_of_one_bug_are_one_finding(tmp_path, job):
    _cases(tmp_path, "gcc-replay/HOF", "fuzz/HOF")
    _code, _out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    (finding,) = result["findings"]
    assert (finding["occurrences"], finding["raw_sources"]) == (2, ["fuzz-HOF", "gcc-replay-HOF"])
