"""Test the findings of the native crash jobs."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_native  # noqa: E402
from test_crash_report import LOGS, _under_gdb  # noqa: E402
from test_qa_protocol_findings import SARIF_SUBSET  # noqa: E402
from test_qa_tools import _exe, _fake_libfuzzer, _load_schema  # noqa: E402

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
