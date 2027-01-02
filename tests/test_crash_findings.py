"""Test what the native crash jobs report: findings, runtime errors, and crashes compared with an earlier job."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import jobs
import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import qa_native  # noqa: E402
import qa_tools  # noqa: E402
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
        jobs.told(out / "job-report.json")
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
    code, out, result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (code, campaign["stop_reason"], campaign["crash_count"], campaign["runtime_error_count"]) == (0, "completed", 0, 2)
    assert [error["kind"] for error in campaign["runtime_errors"]] == ["integer-overflow", "bad-shift"]
    assert campaign["runtime_errors"][0]["crash_key"] == REPORTS["clang-ubsan/o"]["crash_key"]
    assert [(f["rule_id"], f["severity"]) for f in result["findings"]] == [
        ("crash-integer-overflow", "medium"), ("crash-bad-shift", "medium")]
    assert "; runtime errors that did not stop it: 2" in jobs.report(out / "job-report.json")["message"]
    assert "Runtime errors that did not stop the campaign: 2\n" in (
        out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")


def test_a_campaign_lists_so_many_errors_and_counts_them_all(tmp_path, job):
    line = b"/src/app/a.c:%d:2: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'\n"
    target = _fuzzer(tmp_path, "U", b"".join(line % number for number in range(1, 301)))
    _code, out, result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (campaign["runtime_error_count"], len(campaign["runtime_errors"])) == (300, 50)
    assert sum(finding["occurrences"] for finding in result["findings"]) == 300


def test_a_campaign_reports_its_crash_and_the_errors_before_it(tmp_path, job):
    log = LOGS["clang-ubsan/o"] + LOGS["fuzz/HOF"]
    target = _fuzzer(tmp_path, "H", log, extra='printf HOF > "${prefix}crash-abc"; exit 77')
    code, out, result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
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
        "fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    assert _normalized(out, "fuzz-campaign.json")["runtime_error_count"] == errors
    assert [finding["rule_id"] for finding in result["findings"]] == rules
    (entry,) = _normalized(out, "crashes.json")["crashes"]
    assert (entry["crash_key"] is None) == (errors == 1)


def _fuzz(job, target: str) -> tuple[dict, dict, dict]:
    """fuzz-campaign.json, tool-result.json and job-report.json of a campaign."""
    code, out, result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    assert code == 0
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert len(list(out.glob("results/fuzzing/normalized/fuzzing.sarif"))) == 1
    return campaign, result, jobs.report(out / "job-report.json")


def test_a_campaign_lists_the_errors_between_the_ends_of_a_very_long_log(tmp_path, monkeypatch, job):
    monkeypatch.setattr(crash_report, "HEAD_BYTES", 4096)
    monkeypatch.setattr(crash_report, "TAIL_BYTES", 4096)
    noise = b"noise\n" * 2048
    target = _fuzzer(tmp_path, "L", noise + LOGS["clang-ubsan/o"] * 3 + noise)
    campaign, result, report = _fuzz(job, target)
    assert (campaign["runtime_error_count"], campaign["runtime_error_count_is_minimum"]) == (1, False)
    (error,) = campaign["runtime_errors"]
    assert error["crash_key"] == REPORTS["clang-ubsan/o"]["crash_key"]
    lines = (tmp_path / "fuzz-1/results/fuzzing/raw/libfuzzer-read.log").read_bytes().split(b"\n")
    assert b"runtime error: signed integer overflow" in lines[error["line"] - 1]
    assert f"See line {error['line']} of raw/libfuzzer-read.log." in result["findings"][0]["message"]
    assert len(campaign["limitations"]) == 1 and "Crash log truncated" in campaign["limitations"][0]
    assert report["message"].endswith("did not stop it: 1")


def test_a_campaign_says_when_there_can_be_more_errors(tmp_path, monkeypatch, job):
    for name, value in {"HEAD_BYTES": 4096, "TAIL_BYTES": 4096, "SEARCH_SECONDS": -1}.items():
        monkeypatch.setattr(crash_report, name, value)
    noise = b"noise\n" * 2048
    campaign, _result, report = _fuzz(job, _fuzzer(tmp_path, "M", LOGS["clang-ubsan/o"] + noise + LOGS["clang-ubsan/s"] + noise))
    assert (campaign["runtime_error_count"], campaign["runtime_error_count_is_minimum"]) == (1, True)
    assert "there can be more errors" in campaign["limitations"][0] and report["message"].endswith("did not stop it: at least 1")
    assert "did not stop the campaign: at least 1\n" in (
        tmp_path / "fuzz-1/results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")


def test_a_stopped_campaign_searches_its_log_for_a_short_time_only(tmp_path, monkeypatch, job):
    stopped = []
    read_report = crash_report.read_report
    monkeypatch.setattr(crash_report, "read_report", lambda path, **kwargs: (
        stopped.append(kwargs["cancelled"]()), read_report(path, **kwargs))[1])
    _fuzz(job, _fuzzer(tmp_path, "S", b""))
    target = _fuzzer(tmp_path, "T", b"", extra=f"kill -TERM {os.getpid()}; sleep 5")
    _code, out, _result = job(
        "fuzz-2", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "20", "--allow-default-seed")
    assert _normalized(out, "fuzz-campaign.json")["cancelled"] and stopped == [False, True]


def test_a_campaign_counts_an_error_that_is_reported_again_and_again_once(tmp_path, job):
    # A target that forks: each process reports the first error. One also reports another.
    target = _fuzzer(tmp_path, "F", LOGS["clang-ubsan/o"] * 260 + LOGS["clang-ubsan/s"] + LOGS["clang-ubsan/o"] * 40)
    campaign, result, _report = _fuzz(job, target)
    assert campaign["runtime_error_count"] == 2
    assert [(error["kind"], error["occurrences"]) for error in campaign["runtime_errors"]] == [("integer-overflow", 300), ("bad-shift", 1)]
    assert [(finding["rule_id"], finding["occurrences"]) for finding in result["findings"]] == [
        ("crash-integer-overflow", 300), ("crash-bad-shift", 1)]


def test_a_campaign_does_not_count_lines_that_only_look_like_errors(tmp_path, job):
    log = b"==9==WARNING: AddressSanitizer failed to allocate 0x10000000000 bytes\nscript.lua:3: runtime error: unexpected symbol\n"
    campaign, result, _report = _fuzz(job, _fuzzer(tmp_path, "W", log * 5))
    assert (campaign["runtime_error_count"], campaign["runtime_errors"], result["findings"]) == (0, [], [])


@pytest.mark.parametrize("extra, rules", [
    ("", ["engine-log-not-read"]),
    ('printf A > "${prefix}crash-abc"; exit 77', ["libfuzzer-crash", "engine-log-not-read"]),
])
def test_a_campaign_whose_log_cannot_be_read_keeps_its_other_results(tmp_path, monkeypatch, job, extra, rules):
    monkeypatch.setattr(crash_report, "parse_log", lambda *_args, **_kwargs: {}["fault"])
    campaign, result, report = _fuzz(job, _fuzzer(tmp_path, "N", LOGS["clang-ubsan/o"], extra=extra))
    assert (campaign["runtime_error_count"], campaign["runtime_errors"], campaign["crash_count"]) == (None, [], len(rules) - 1)
    assert "libfuzzer.log could not be read: KeyError" in campaign["limitations"][0]
    assert campaign["runtime_error_count_is_minimum"] is False
    assert report["status"] == "success"
    assert sorted((finding["rule_id"], finding["severity"]) for finding in result["findings"]) == sorted(
        (rule, "medium" if rule == "engine-log-not-read" else "high") for rule in rules)
    assert "did not stop the campaign: not known, libfuzzer.log could not be read" in (
        tmp_path / "fuzz-1/results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")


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


@pytest.mark.parametrize(("given", "limit", "said"), [
    ((), 1, "1 second"), (("--input-timeout", "0.5"), 0.5, "0.5 seconds"), (("--engine-arg=-Z", "--engine-env", "AFL_HANG_TMOUT=300"), 0.3, "0.3 seconds")])
def test_a_campaign_with_only_hangs_says_how_long_it_waited(tmp_path, monkeypatch, job, given, limit, said):
    (tmp_path / "bin").mkdir()
    _exe(tmp_path / "bin/afl-fuzz", re.sub(r"printf NEWCRASH .*", 'printf HANG > "$d/hangs/id:000000,src:000000"', FAKE_AFL_RESUME))
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:/usr/bin:/bin")
    monkeypatch.setenv("SPT_REPLAY", "spt run replay fuzz 1")
    target = _exe(tmp_path / "afl_target", "#!/bin/sh\nexit 0\n").name
    _code, out, result = job("fuzz-1", "fuzz", "--engine", "afl", "--target", target, "--timeout", "5", "--allow-default-seed", *given)
    (finding,) = result["findings"]
    assert finding["input_time"] == {"allowed_seconds": limit} and f"did not finish in {said}: " in finding["message"]
    assert _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))["engine_options"]["allowed_seconds"] == limit
    assert f"says which still take longer than {said}, and where the program is then:" in (out / "results/fuzzing/reports/fuzz-summary.md").read_text()


@pytest.mark.parametrize(("given", "limit", "said", "replay"), [
    ((), 1200, "1200 seconds", "says where the program is when their time is over"),   # A replay does not wait for libFuzzer's own 20 minutes.
    (("--input-timeout", "0.5"), 1, "1 second", "says which still take longer than 1 second, and where the program is then"),
])
def test_a_libfuzzer_campaign_with_only_hangs_says_how_long_it_waited(tmp_path, monkeypatch, job, given, limit, said, replay):
    monkeypatch.setenv("SPT_REPLAY", "spt run replay fuzz 1")
    target = _fuzzer(tmp_path, "T", b"", extra='echo slow > "${prefix}timeout-abc"')
    _code, out, result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed", *given)
    (finding,) = result["findings"]
    assert finding["input_time"] == {"allowed_seconds": limit} and f"did not finish in {said}: " in finding["message"]
    assert f"runs them again, and {replay}:" in (out / "results/fuzzing/reports/fuzz-summary.md").read_text()


def test_the_bugs_of_a_campaign_are_not_all_if_some_crashes_have_no_report():
    report = crash_report.parse_log(LOGS["clang-ubsan/s"]) | {"log": "hang-that-crashes-0.log", "readable": True, "limitation": ""}
    known = crash_report.log_findings(report, "0", log="raw/hang-that-crashes-0.log")
    saved = [{"path": f"/out/evidence/crashes/{number}", "sha256": f"{number:064x}", "kind": "crash", "engine_report": None, "run_again": None}
             for number in range(3)]
    unknown = qa_tools._fuzz_findings("afl", saved, None)
    assert [item["rule_id"] for item in unknown] == ["afl-crash"] * 3
    table = qa_tools._bug_table([*known, *unknown])
    assert "## Different bugs: 1, maybe more" in table and any("Not listed here: 3 of the saved crashes," in line for line in table)
    # libFuzzer: the log of a process that crashed can end before its report.
    unknown_too = qa_tools._fuzz_findings("libfuzzer", saved[:1], None)
    assert "Not listed here: 1 of the saved crashes," in "\n".join(qa_tools._bug_table([*known, *unknown_too]))
    assert "## Different bugs: 1" in qa_tools._bug_table(known) and "Not listed" not in "\n".join(qa_tools._bug_table(known))
    assert qa_tools._bug_table(unknown) == []  # the summary counts them as saved inputs


@pytest.mark.parametrize(("limit", "views", "says", "time"), [
    (1.0, {"engine_report": None, "run_again": None}, "in 1 second: evidence/hangs/slow. It is not known whether it ends later.", {"allowed_seconds": 1}),
    (0.5, {"run_again": "hang", "took_seconds": 3.1}, "in 0.5 seconds: evidence/hangs/slow. When SPT ran it again, it ended after 3.1 seconds.",
     {"allowed_seconds": 0.5, "took_seconds": 3.1}),
    (1.0, {"run_again": "hang", "waited_seconds": 5.0}, "in 1 second: evidence/hangs/slow. When SPT ran it again, it had not ended after 5 seconds.",
     {"allowed_seconds": 1, "waited_seconds": 5}),
    (1.0, {"run_again": "ended", "took_seconds": 0.4}, "in 1 second: evidence/hangs/slow.", {"allowed_seconds": 1, "took_seconds": 0.4}),
    (1.0, {"run_again": "not_run"}, "in 1 second: evidence/hangs/slow. It is not known whether it ends later.", {"allowed_seconds": 1}),
])
def test_a_saved_hang_says_how_long_the_fuzzer_waited(limit, views, says, time):
    saved = [{"path": "/out/evidence/hangs/slow", "sha256": f"{1:064x}", "kind": "hang", "engine_report": {"kind": "hang", "process": "default", "build": "target"}, **views}]
    (finding,) = qa_tools._fuzz_findings("afl", saved, None, allowed_seconds=limit)
    assert finding["message"].startswith(f"AFL++ saved an input that did not finish {says} No log says where.") and finding["input_time"] == time
    assert ("the target itself ended in time" in finding["message"]) == (views["run_again"] == "ended")


def test_a_job_that_cannot_write_its_findings_does_not_start_the_engine(tmp_path, monkeypatch, job):
    target = _fuzzer(tmp_path, "X", b"", extra=f'touch "{tmp_path}/started"')
    monkeypatch.setattr(qa_native, "SARIF_WRITER", tmp_path / "absent.py")
    code, out, _result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    assert code == 1 and not (tmp_path / "started").exists() and not list(out.rglob("*.sarif"))
    assert jobs.report(out / "job-report.json")["error_code"] == "SARIF_WRITER_MISSING"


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
    assert (" gdb stopped it in need." in result["findings"][0]["message"]) == (len(rules) == 2)


def test_a_fault_in_the_program_does_not_cost_a_job_its_report(tmp_path, monkeypatch, job):
    (tmp_path / "crash.txt").write_bytes(LOGS["fuzz/HOF"])
    monkeypatch.setattr(crash_report, "parse_log", lambda *_args, **_kwargs: {}["fault"])
    code, out, _result = job("triage-1", "triage-log", "--log", "crash.txt")
    report = jobs.report(out / "job-report.json")
    assert (code, report["status"], report["error_code"], report["message"]) == (1, "error", "INTERNAL_ERROR", "KeyError: 'fault'")
    assert "Traceback" in "".join(path.read_text(encoding="utf-8") for path in out.glob("logs/*")) and not list(out.rglob("*.sarif"))


def test_a_log_that_was_not_understood_gives_no_sarif(tmp_path, job):
    # An empty SARIF file would say that nothing is wrong.
    (tmp_path / "crash.txt").write_text("the program printed nothing of use\n", encoding="utf-8")
    code, out, result = job("triage-1", "triage-log", "--log", "crash.txt")
    assert code == 0 and result["findings"] == [] and not list(out.rglob("*.sarif"))


# ---------------------------------------------------------------------------
# A replay, and an earlier job to compare it with
# ---------------------------------------------------------------------------


def _baseline(tmp_path: Path, keys: dict[str, str | None]) -> None:
    """A crashes.json that has, for the case with one log, the crash key of another log."""
    (tmp_path / "crashes.json").write_text(json.dumps({"schema_version": "1.0.0", "crashes": [
        {"id": case, "path": case, "sha256": qa_tools.hash_regular_file(tmp_path / "cases" / case.replace("/", "-")),
         "crash_key": name and REPORTS[name]["crash_key"]}
        for case, name in keys.items()
    ]}), encoding="utf-8")


def test_a_replay_compares_each_crash_with_the_earlier_one(tmp_path, job):
    _cases(tmp_path, "gcc-replay/DFR", "gcc-replay/HOF", "gcc-replay/NUL", "gcc-replay/UAF", "gcc-replay/ABR", "valgrind/visit3")
    (tmp_path / "cases/fine").write_bytes(b"fine\n")
    _baseline(tmp_path, {
        "gcc-replay/HOF": "fuzz/HOF",  # the same bug in another build
        "gcc-replay/UAF": "fuzz/HOF",  # another bug
        "gcc-replay/NUL": None,  # a crash without a key
        "valgrind/visit3": "gcc-fixed/visit3",  # Valgrind does not say what is wrong with the access
    })
    data = json.loads((tmp_path / "crashes.json").read_text(encoding="utf-8"))
    data["crashes"].append({"id": "f", "path": "f", "sha256": qa_tools.hash_regular_file(tmp_path / "cases/fine"),
                            "crash_key": REPORTS["fuzz/HOF"]["crash_key"]})
    (tmp_path / "crashes.json").write_text(json.dumps(data), encoding="utf-8")
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases", "--baseline", "crashes.json")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    rows = {row["input"]: row for row in replay["results"]}
    assert {name: row["comparison"] for name, row in rows.items()} == {
        "gcc-replay-HOF": "same", "gcc-replay-UAF": "changed", "gcc-replay-NUL": "not_comparable",
        "valgrind-visit3": "not_comparable", "fine": "not_reproduced", "gcc-replay-ABR": "no_baseline",
        "gcc-replay-DFR": "no_baseline",
    }
    assert [name for name, row in rows.items() if row["matched_prior_crash"]] == ["gcc-replay-HOF"]
    assert [name for name, row in rows.items() if row["signature_changed"]] == ["gcc-replay-UAF"]
    assert rows["gcc-replay-UAF"]["comparison_reason"].startswith("it was out-of-bounds in spt_heap_overflow")
    assert "no proof that the bug is fixed" in rows["fine"]["comparison_reason"]
    # The old words keep their meaning, and so does the exit code.
    assert code == 1 and {row["status"] for name, row in rows.items() if name != "fine"} == {"still_repro"}
    assert rows["fine"]["status"] == "not_reproduced"
    assert replay["comparison_counts"] == {
        "same": 1, "changed": 1, "not_comparable": 2, "not_reproduced": 1, "no_baseline": 2}
    assert (replay["baseline"]["file"], replay["baseline"]["input_count"]) == ("crashes.json", 5)
    assert len(result["findings"]) == 6
    report = jobs.report(out / "job-report.json")
    assert "against the baseline: 1 same, 1 changed" in report["message"]
    assert report["replay"]["comparison_counts"] == replay["comparison_counts"]


def test_a_replay_compares_only_what_ended_in_a_crash(tmp_path, job):
    # One input is in the baseline twice. One run does not end, and one ends without a report.
    _cases(tmp_path, "gcc-replay/HOF")
    _exe(tmp_path / "app", '#!/bin/sh\ncat "$1"\ncase "$1" in *slow) sleep 9;; *quiet) echo "Segmentation fault"; exit 1;; esac\nkill -ABRT $$\n')
    for name in ("slow", "quiet"):
        (tmp_path / "cases" / name).write_bytes(name.encode())
    rows = [("gcc-replay-HOF", "fuzz/UAF"), ("gcc-replay-HOF", "fuzz/HOF"), ("slow", "fuzz/HOF"), ("quiet", "fuzz/HOF")]
    (tmp_path / "crashes.json").write_text(json.dumps({"crashes": [
        {"sha256": qa_tools.hash_regular_file(tmp_path / "cases" / case), "crash_key": REPORTS[name]["crash_key"]}
        for case, name in rows
    ]}), encoding="utf-8")
    _code, out, result = job(
        "replay-1", "replay", "--target", "app", "--cases", "cases", "--timeout", "2", "--baseline", "crashes.json")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    found = {row["input"]: (row["status"], row["comparison"], row["comparison_reason"]) for row in replay["results"]}
    # The log is on standard output here.
    assert found["gcc-replay-HOF"] == ("still_repro", "same", "")
    assert found["slow"] == ("environment_error", "not_comparable", "the run gave nothing to compare: timeout")
    assert found["quiet"][:2] == ("still_repro", "not_comparable")
    assert [finding["rule_id"] for finding in result["findings"]] == ["crash-out-of-bounds", "crash-unknown", "replay-timeout"]
    assert "The run on quiet counts as a crash" in result["findings"][1]["message"]


def _keeps_going(tmp_path: Path, monkeypatch, *, recovers: bool = True) -> None:
    """A program with AddressSanitizer: it goes on after an error if it is told to and its build can."""
    monkeypatch.setattr(qa_tools, "has_asan", lambda binary: True)
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", tmp_path / "none")
    _cases(tmp_path)
    for name in ("one", "two"):
        (tmp_path / "cases" / name).write_bytes(name.encode())
    _exe(tmp_path / "app", """#!/bin/bash
says() {
    echo "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x28" >&2; echo "$3 of size 1 at 0x28 thread T0" >&2
    echo "    #0 0x2 in $1 /src/p.c:$2" >&2; echo "    #1 0x5 in run /src/p.c:9" >&2
    echo "0x28 is located 0 bytes to the right of 8-byte region [0x20,0x28)" >&2; echo "SUMMARY: AddressSanitizer: heap-buffer-overflow" >&2
    case "$ASAN_OPTIONS" in RECOVERS*halt_on_error=0*) ;; *) echo "==1==ABORTING" >&2; exit 134;; esac
}
says peek 5 READ
case "$1" in *one) says poke 6 WRITE;; esac
exit 0
""".replace("RECOVERS", "" if recovers else "never"))


def test_a_replay_that_keeps_going_shows_the_write_after_the_read(tmp_path, job, monkeypatch, capsys):
    _keeps_going(tmp_path, monkeypatch)
    code, out, result = job("on", "replay", "--target", "app", "--cases", "cases", "--keep-going")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    rows = {row["input"]: row for row in replay["results"]}
    assert code == 1 and [report["access"] for report in rows["one"]["reports"]] == ["read", "write"]
    # The input is still known by its first error.
    assert rows["one"]["crash_key"] == rows["two"]["crash_key"] == rows["one"]["reports"][0]["crash_key"]
    assert [report["after_another_error"] for report in rows["one"]["reports"]] == [False, True]
    went_on = replay["past_first_error"]
    assert (went_on["input_count"], went_on["went_on_count"], went_on["ended_at_first_count"]) == (2, 1, 0)
    read, write = sorted(result["findings"], key=lambda item: item["raw"]["access"])
    assert read["raw"]["also_writes"] and read["occurrences"] == 2 and write["raw"]["probably_follows"]["why"] == "same_block"
    said = capsys.readouterr().err
    assert "probably follows from another" in said and "1 of 2" in said
    # Without the option, the same program ends at its first error, and nothing speaks of later ones.
    code, out, _result = job("off", "replay", "--target", "app", "--cases", "cases")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    assert replay["past_first_error"] is None and [len(row["reports"]) for row in replay["results"]] == [1, 1]


def test_a_build_that_cannot_keep_going_is_named(tmp_path, job, monkeypatch, capsys):
    _keeps_going(tmp_path, monkeypatch, recovers=False)
    _code, out, _result = job("on", "replay", "--target", "app", "--cases", "cases", "--keep-going")
    went_on = _normalized(out, "replay-result.json")["past_first_error"]
    assert (went_on["went_on_count"], went_on["ended_at_first_count"]) == (0, 2)
    assert "Build the program with -fsanitize-recover=address." in capsys.readouterr().err


def test_only_a_target_with_address_sanitizer_can_keep_going(tmp_path, job):
    _cases(tmp_path, "gcc-replay/HOF")
    code, out, _result = job("on", "replay", "--target", "app", "--cases", "cases", "--keep-going")
    assert code == 1 and jobs.report(out / "job-report.json")["error_code"] == "KEEP_GOING_NOT_POSSIBLE"


def test_the_summary_says_where_an_input_hangs(tmp_path, job, monkeypatch, capsys):
    """AddressSanitizer answers SIGABRT with the stack. A program that does not answer is killed."""
    monkeypatch.setattr(qa_tools, "has_asan", lambda binary: True)
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", tmp_path / "none")
    monkeypatch.setattr(qa_tools, "HANG_REPORT_SECONDS", 1)
    _cases(tmp_path)
    for name in ("a1", "a2", "b", "crashed", "deaf"):
        (tmp_path / "cases" / name).write_bytes(name.encode())
    _exe(tmp_path / "app", """#!/bin/bash
says() {
    echo "==1==ERROR: AddressSanitizer: ${3:-ABRT} on unknown address 0x1 (pc 0x2 bp 0x3 sp 0x4 T0)" >&2
    echo "    #0 0x2 in $1 /src/p.c:$2:1" >&2; echo "    #1 0x5 in run /src/p.c:9:1" >&2; [ -n "$3" ] || exit 134
}
case "$1" in *a1) trap 'says loop_a 5' ABRT;; *a2) trap 'says loop_a 6' ABRT;; *b) trap 'says wait_b 7' ABRT;; *crashed) trap '' ABRT; says bug 8 SEGV;; *) trap '' ABRT;; esac
while :; do sleep 0.1; done
""")
    _code, out, result = job("hangs", "replay", "--target", "app", "--cases", "cases", "--timeout", "1")
    assert [(f["rule_id"], f["severity"], f.get("location", {}).get("line_start")) for f in result["findings"]] == [
        ("crash-bad-access", "high", 8), *(("replay-timeout", "medium", line) for line in (5, 6, 7, None))]
    assert "It was in loop_a < run at p.c:5 then." in result["findings"][1]["message"] and "It was in" not in result["findings"][4]["message"]
    # It had crashed before its time was up, and only did not end.
    assert result["findings"][0]["message"].endswith("The input is crashed. The program did not end within 1 second.")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    assert (replay["timeout_count"], replay["reproduced_count"]) == (4, 1)
    row = next(row for row in replay["results"] if row["input"] == "crashed")
    assert (row["status"], row["timeout"], row["crash_key"]["value"] is not None) == ("still_repro", True, True)
    said = capsys.readouterr().err
    assert re.search(r"^\| 2 +\| p.c:5 +\| loop_a < run +\| raw/case-0001.stderr.log +\|$", said, re.MULTILINE)
    assert re.search(r"^\| 1 +\| p.c:7 +\| wait_b < run ", said, re.MULTILINE)


def test_a_slow_input_says_how_long_it_took_and_where(tmp_path, job, monkeypatch, capsys):
    """It ends, but later than the fuzzer allows. Then the run is done again, and stopped after that time, so that it says where it is."""
    monkeypatch.setattr(qa_tools, "has_asan", lambda binary: True)
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", tmp_path / "none")
    _cases(tmp_path)
    (tmp_path / "cases/hang-1-late").write_bytes(b"late")
    _exe(tmp_path / "app", """#!/bin/bash
trap 'printf "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 bp 0x3 sp 0x4 T0)\\n    #0 0x2 in adds_up /src/p.c:5:1\\n" >&2; exit 134' ABRT
for one in {1..14}; do sleep 0.1; done
""")
    code, out, result = job("late", "replay", "--target", "app", "--cases", "cases", "--slow-after", "1")
    replay, report = _check("replay-result.schema.json", _normalized(out, "replay-result.json")), jobs.report(out / "job-report.json")
    (finding,), took = result["findings"], replay["results"][0]["took_seconds"]
    assert code == 2 and report["message"] == "None of the inputs ran to its end in time" and (replay["timeout_count"], took >= 1.4) == (1, True)
    assert (finding["rule_id"], finding["location"]["line_start"]) == ("replay-timeout", 5)
    assert f"did not finish in 1 second. It was in adds_up at p.c:5 then. With more time it ended after {took:g} seconds." in finding["message"]
    assert re.search(r"^\| 1 +\| p.c:5 +\| adds_up ", capsys.readouterr().err, re.MULTILINE)


def test_a_crash_counts_if_the_program_does_not_end_after_it(tmp_path, job, monkeypatch):
    monkeypatch.setattr(qa_tools, "has_asan", lambda binary: True)
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", tmp_path / "none")
    monkeypatch.setattr(qa_tools, "HANG_REPORT_SECONDS", 1)
    _cases(tmp_path)
    for name in ("aborted", "both", "echoes", "huge", "loops", "started"):
        (tmp_path / "cases" / name).write_bytes(name.encode())
    _exe(tmp_path / "app", """#!/bin/bash
says() { printf '==1==ERROR: AddressSanitizer: %s on unknown address 0x1 (pc 0x2 bp 0x3 sp 0x4 T0)\\n    #0 0x2 in %s /src/p.c:%s:1\\n' "$@"; }
trap 'says ABRT waits 9 >&2; exit 134' ABRT
case "$1" in
    *aborted) says ABRT gives_up 5 >&2;;
    *both) echo "/src/p.c:3:1: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'" >&2; says SEGV bug 8 >&2;;
    *huge) printf '==1==SPT: huge allocation of 1600000000 bytes, the limit is 1073741824 bytes\\n    #0 0x1 in ask /src/p.c:6:1\\n' >&2;;
    *loops) echo "/src/p.c:4:1: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'" >&2
        trap 'says ABRT waits 7 | sed "s,/src/p.c:7:1,(/lib64/libubsan.so.1+0x5)," >&2; exit 134' ABRT;;
    *echoes) says SEGV of_another_run 4;;
    *started) trap 'echo AddressSanitizer:DEADLYSIGNAL >&2; exit 134' ABRT;;
esac
while :; do sleep 0.1; done
""")
    _code, out, result = job("ends", "replay", "--target", "app", "--cases", "cases", "--timeout", "1")
    said = {(f["rule_id"], f.get("location", {}).get("line_start")): f["message"] for f in result["findings"]}
    # What the output of a run repeats, and the answer to the signal at the time limit, are no crash.
    assert set(said) == {("crash-abort", 5), ("crash-bad-access", 8), ("crash-integer-overflow", 3), ("crash-integer-overflow", 4), ("crash-huge-allocation", 6), ("replay-timeout", 9), ("replay-timeout", None)}
    assert said["crash-integer-overflow", 4].endswith("The run on the input loops did not finish in 1 second after that.")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    row = next(row for row in replay["results"] if row["input"] == "loops")
    assert (row["status"], row["crash_key"], [report["kind"] for report in row["reports"]]) == ("environment_error", None, ["integer-overflow"])
    assert result["summary"]["high"] == 3  # an error that the program survived does not become the reason of its end
    assert [place for place, text in said.items() if "The program did not end within 1 second." in text] == [
        ("crash-abort", 5), ("crash-bad-access", 8), ("crash-huge-allocation", 6)]
    assert "raw/case-0001.stderr.log" in said["crash-abort", 5]


@pytest.mark.parametrize("option", ["--baseline", "--valgrind"])
def test_an_input_that_now_hangs_is_reported_in_each_mode(tmp_path, job, monkeypatch, option):
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"one")
    _exe(tmp_path / "app", """#!/bin/bash
echo "/src/p.c:4:1: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'" >&2
exec sleep 30
""")
    if option == "--valgrind":
        (tmp_path / "bin").mkdir()
        _exe(tmp_path / "bin/valgrind", '#!/bin/bash\nwhile [[ $1 == -* ]]; do shift; done\nexec "$@"\n')
        monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    else:
        _baseline(tmp_path, {"one": "fuzz/HOF"})
    given = [option, "crashes.json"] if option == "--baseline" else [option]
    _code, out, result = job("now-hangs", "replay", "--target", "app", "--cases", "cases", "--timeout", "1", *given)
    (row,) = _normalized(out, "replay-result.json")["results"]
    # An error that the program survived is not the crash of the earlier job, and not another one either.
    assert (row["status"], row["comparison"]) == ("environment_error", "not_comparable" if option == "--baseline" else "no_baseline")
    assert "replay-timeout" in {finding["rule_id"] for finding in result["findings"]}


def test_an_abort_in_a_very_long_log_is_not_lost(tmp_path, job, monkeypatch):
    # Its line has another number in the parts of the log that are read.
    monkeypatch.setattr(crash_report, "HEAD_BYTES", 4000)
    monkeypatch.setattr(crash_report, "TAIL_BYTES", 2000)
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"one")
    _exe(tmp_path / "app", """#!/bin/bash
echo "/src/p.c:3:1: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'" >&2
for n in {1..2000}; do echo "line $n" >&2; done
printf '==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 bp 0x3 sp 0x4 T0)\\n    #0 0x2 in gives_up /src/p.c:5:1\\n' >&2
while :; do sleep 0.1; done
""")
    _code, _out, result = job("long", "replay", "--target", "app", "--cases", "cases", "--timeout", "2")
    assert [(f["rule_id"], f["location"]["line_start"], "did not end within" in f["message"]) for f in result["findings"]] == [
        ("crash-abort", 5, True), ("crash-integer-overflow", 3, False)]


def test_an_input_that_did_not_run_to_its_end_is_a_finding(tmp_path, job):
    _cases(tmp_path)
    for name in ("a", "b"):
        (tmp_path / "cases" / name).write_bytes(name.encode())
    (tmp_path / "cases/fine").write_bytes(b"fine")
    _exe(tmp_path / "app", '#!/bin/sh\ncase "$1" in *fine) exit 0;; esac\nexec sleep 9\n')
    code, out, result = job("slow", "replay", "--target", "app", "--cases", "cases", "--timeout", "1")
    first, second = result["findings"]
    assert code != 0 and first["id"] != second["id"]
    (sarif,) = out.glob("results/replay-runner/normalized/replay-runner.sarif")
    assert len(json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]) == 2
    assert {(f["rule_id"], f["severity"]) for f in result["findings"]} == {("replay-timeout", "medium")}
    assert "raw/case-0001.stderr.log" in first["message"] and (
        tmp_path / "slow/results/replay-runner/raw/case-0001.stderr.log").exists()
    _exe(tmp_path / "app", "#!/absent/interpreter\n")
    code, _out, result = job("broken", "replay", "--target", "app", "--cases", "cases")
    assert code != 0 and [f["rule_id"] for f in result["findings"]] == ["replay-not-run"] * 3


def test_a_hang_in_the_baseline_is_no_crash_to_compare_with(tmp_path, job):
    _cases(tmp_path)
    (tmp_path / "cases/slow").write_bytes(b"slow")
    _exe(tmp_path / "app", "#!/bin/sh\nexec sleep 9\n")
    (tmp_path / "crashes.json").write_text(json.dumps({"crashes": [
        {"id": "h", "path": "h", "kind": "hang", "crash_key": None, "sha256": qa_tools.hash_regular_file(tmp_path / "cases/slow")},
    ]}), encoding="utf-8")
    _code, out, _result = job(
        "first", "replay", "--target", "app", "--cases", "cases", "--timeout", "1", "--baseline", "crashes.json")
    (path,) = out.glob("results/*/normalized/replay-result.json")
    _code, again, _result = job("second", "replay", "--target", "app", "--cases", "cases", "--timeout", "1",
                                "--baseline", str(path.relative_to(tmp_path)))
    for folder in (out, again):
        (row,) = _normalized(folder, "replay-result.json")["results"]
        assert (row["status"], row["comparison"]) == ("environment_error", "no_baseline")


def test_a_replay_whose_log_has_an_empty_frame_line_ends_with_a_report(tmp_path, job):
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"/src/app/a.c:3:4: runtime error: division by zero\n#0 \n")
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    (row,) = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))["results"]
    assert (code, row["status"], [report["kind"] for report in row["reports"]]) == (1, "still_repro", ["arithmetic"])
    assert "crash-arithmetic" in [finding["rule_id"] for finding in result["findings"]]


def test_a_replayed_log_that_cannot_be_read_costs_no_other_case(tmp_path, monkeypatch, job):
    _cases(tmp_path, "gcc-replay/HOF", "gcc-replay/UAF")
    parse_log = crash_report.parse_log
    monkeypatch.setattr(crash_report, "parse_log", lambda raw, **kwargs: parse_log(raw, **kwargs) if raw == LOGS["gcc-replay/UAF"] else {}["fault"])
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    rows = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))["results"]
    assert code == 1 and [row["status"] for row in rows] == ["still_repro", "still_repro"]
    assert [bool(row["crash_key"]["value"]) for row in rows] == [False, True]
    assert [finding["severity"] for finding in result["findings"]] == ["high", "high"]
    assert "WARNING: gcc-replay-HOF: case-0001.stderr.log could not be read" in "".join(
        path.read_text(encoding="utf-8") for path in out.glob("logs/*"))


def test_a_replayed_log_that_cannot_be_read_is_not_replaced_by_the_other_one(tmp_path, monkeypatch, job):
    _cases(tmp_path, "gcc-replay/UAF")
    _exe(tmp_path / "app", '#!/bin/sh\ncat "$1"\necho other >&2\nkill -ABRT $$\n')
    parse_log = crash_report.parse_log
    monkeypatch.setattr(crash_report, "parse_log", lambda raw, **kwargs: {}["fault"] if raw == b"other\n" else parse_log(raw, **kwargs))
    _code, out, _result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert (row["status"], row["reports"]) == ("still_repro", []) and "could not be read" in row["crash_key"]["reason"]


def test_a_word_of_a_crash_in_the_output_of_a_clean_run_is_a_weak_finding(tmp_path, job):
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"Segmentation fault\n")
    for code, severity in ((0, "medium"), (1, "high")):
        _exe(tmp_path / "app", f'#!/bin/sh\ncat "$1"\nexit {code}\n')
        _code, _out, result = job(f"replay-{code}", "replay", "--target", "app", "--cases", "cases")
        assert [(finding["rule_id"], finding["severity"]) for finding in result["findings"]] == [("crash-unknown", severity)]


def test_a_replay_with_more_errors_than_are_listed_is_not_compared(tmp_path, monkeypatch, job):
    monkeypatch.setattr(crash_report, "MAX_EVENTS", 1)
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"".join((UBSAN_ERROR % (line, f"f{line}", line)).encode() for line in (1, 2)))
    _exe(tmp_path / "app", '#!/bin/sh\ncat "$1" >&2\n')
    _code, out, _result = job("first", "replay", "--target", "app", "--cases", "cases")
    (path,) = out.glob("results/*/normalized/replay-result.json")
    _code, out, _result = job("second", "replay", "--target", "app", "--cases", "cases", "--baseline", str(path.relative_to(tmp_path)))
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert (len(row["reports"]), row["reports_omitted"], row["comparison"]) == (1, 1, "not_comparable")


UBSAN_ERROR = "/src/app/a.c:%d:4: runtime error: signed integer overflow: 1 + 2 cannot be represented in type 'int'\n    #0 0x1 in %s /src/app/a.c:%d:4\n\n"


@pytest.mark.parametrize("before, now, comparison, why", [
    # No report ends these runs. The first error is in every run.
    ("start read", "start read", "same", ""),
    ("start read", "start write", "changed", "it was integer-overflow in read and is now integer-overflow in write"),
    ("start read", "start", "changed", "gone: integer-overflow in read"),
    ("start", "start read", "changed", "new: integer-overflow in read"),
])
@pytest.mark.parametrize("source", ["replay", "triage-log"])
def test_a_replay_that_no_report_ended_compares_all_its_errors(tmp_path, monkeypatch, job, source, before, now, comparison, why):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", ())
    _cases(tmp_path)
    (tmp_path / "cases/one").write_bytes(b"one")

    def build(names: str) -> bytes:
        log = "".join(UBSAN_ERROR % (line, name, line) for line, name in enumerate(names.split(), 1)).encode()
        (tmp_path / "log.txt").write_bytes(log)
        _exe(tmp_path / "app", f'#!/bin/sh\ncat "{tmp_path}/log.txt" >&2\n')
        return log

    build(before)
    if source == "replay":
        job("first", "replay", "--target", "app", "--cases", "cases")
    else:
        job("first", "triage-log", "--log", "log.txt", "--binary", "app", "--input", "cases/one")
    (path,) = [path for name in ("replay-result.json", "crash-triage.json") for path in (tmp_path / "first").glob(f"results/*/normalized/{name}")]
    build(now)
    _code, out, _result = job("second", "replay", "--target", "app", "--cases", "cases", "--baseline", str(path.relative_to(tmp_path)))
    (row,) = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))["results"]
    assert (row["comparison"], row["matched_prior_crash"]) == (comparison, comparison == "same") and why in row["comparison_reason"]


def test_an_input_that_did_not_crash_before_has_no_baseline(tmp_path, job):
    _cases(tmp_path, "gcc-replay/HOF")
    good = (tmp_path / "app").read_text(encoding="utf-8")
    _exe(tmp_path / "app", "#!/bin/sh\nexit 0\n")
    code, out, _result = job("first", "replay", "--target", "app", "--cases", "cases")
    assert code == 0
    _exe(tmp_path / "app", good)
    (path,) = out.glob("results/*/normalized/replay-result.json")
    _code, out, _result = job(
        "second", "replay", "--target", "app", "--cases", "cases", "--baseline", str(path.relative_to(tmp_path)))
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert (row["status"], row["comparison"]) == ("still_repro", "no_baseline")


def _change(tmp_path: Path, job, *options: str, control: str = "") -> tuple[int, dict, dict, str]:
    """Replay on a program after a change, against a baseline of four bugs. The program refuses files with "refuse"."""
    _cases(tmp_path, "gcc-replay/HOF", "fuzz/HOF", "gcc-replay/UAF", "gcc-replay/DFR", "gcc-replay/ABR")
    names = {"one-a": "gcc-replay/HOF", "one-b": "fuzz/HOF", "two": "gcc-replay/UAF", "three": "gcc-replay/DFR", "four": "gcc-replay/ABR"}
    folder = tmp_path / "cases"
    for name, log in names.items():
        (folder / log.replace("/", "-")).rename(folder / name)
        (folder / name).write_bytes(LOGS[log] + name.encode())
    (tmp_path / "crashes.json").write_text(json.dumps({"schema_version": "1.0.0", "crashes": [
        {"id": name, "path": name, "sha256": qa_tools.hash_regular_file(folder / name), "crash_key": REPORTS[log]["crash_key"]}
        for name, log in names.items()
    ]}), encoding="utf-8")
    # one stops, two crashes as before, three crashes as another bug, and four crashes only in its second run.
    (tmp_path / "other.txt").write_bytes(LOGS["gcc-replay/UAF"])
    _exe(tmp_path / "app", f"""#!/bin/sh
case "${{1##*/}}" in
one*|good) exit 0;; refuse) exit 3;; stuck) kill -SEGV $$;;
three) cat {tmp_path}/other.txt >&2;;
four) [ -e {tmp_path}/again ] || {{ touch {tmp_path}/again; exit 0; }}; cat "$1" >&2;;
*) cat "$1" >&2;;
esac
kill -ABRT $$
""")
    if control:
        (tmp_path / control).write_bytes(b"good\n")
        options = (*options, "--control", control)
    code, out, _result = job("replay-1", "replay", "--target", "app", "--cases", "cases", "--baseline", "crashes.json", *options)
    report = jobs.report(out / "job-report.json")
    paths = list(out.glob("results/*/normalized/replay-result.json"))
    summary = out / "results/replay-runner/reports/replay-summary.md"
    return code, report, _check("replay-result.schema.json", json.loads(paths[0].read_text(encoding="utf-8"))) if paths else {}, (
        summary.read_text(encoding="utf-8") if summary.is_file() else "")


def test_a_replay_says_what_a_change_did_to_each_bug(tmp_path, job):
    code, report, replay, summary = _change(tmp_path, job, control="good")
    check = replay["fix_check"]
    assert code == 1 and report["replay"]["fix_check"] == check
    bugs = {bug["name"].split(" in ")[0]: bug for bug in check["bugs"]}
    counts = ("input_count", "no_longer_crash", "still_crash", "crash_elsewhere", "unclear", "not_run")
    assert {name: (bug["verdict"], *(bug[count] for count in counts)) for name, bug in bugs.items()} == {
        "out-of-bounds": ("stopped", 2, 2, 0, 0, 0, 0),
        "use-after-free": ("still", 1, 0, 1, 0, 0, 0),
        "bad-free": ("elsewhere", 1, 0, 0, 1, 0, 0),
        "abort": ("still", 1, 0, 1, 0, 0, 0),
    }
    assert [bug["number"] for bug in check["bugs"]] == [1, 2, 3, 4] and check["bugs"][0]["name"].startswith("out-of-bounds")
    assert bugs["bad-free"]["elsewhere"] == [{"name": bugs["use-after-free"]["name"], "input_count": 1}]
    # An input that stopped was run three times, and one that crashes only sometimes is no fix.
    assert {row["input"]: row["runs"] for row in replay["results"]} == {"four": 2, "one-a": 3, "one-b": 3, "three": 1, "two": 1}
    assert check["unsteady_inputs"] == ["four"] and check["control"] == "good" and check["probably_one_cause"] == []
    assert "Bug 1 no longer crashes with these inputs. Bugs" in summary and "| no longer crashes " in summary
    assert "Crash in some runs and not in others: 1 inputs, such as four." in summary and "--control" not in summary
    assert "Bug 1 no longer crashes with these inputs." in report["message"]


DIFF = "--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a();\n+b();\n"


def test_a_replay_says_whether_the_changed_lines_ran(tmp_path, job, monkeypatch):
    (tmp_path / "fix.diff").write_text(DIFF, encoding="utf-8")
    asked = []

    def run(_target, case, change, exit_code, **_given):
        asked.append((case.name, exit_code, change["lines"][0]["line"]))
        answer = {"one-a": "ran", "two": "did_not_run", "three": "did_not_run", "four": "not_known"}.get(case.name, "did_not_run")
        return {"answer": answer, "why": "no reason" if answer == "not_known" else "", "ran": ["/src/x.c:1"] if answer == "ran" else [], "in_build": ["x.c"]}

    monkeypatch.setattr(qa_tools, "find_gdb", lambda: "gdb")
    monkeypatch.setattr(qa_tools, "_watch_run", run)
    _code, _report, replay, summary = _change(tmp_path, job, "--change", "fix.diff", control="good")
    check = replay["fix_check"]
    assert {bug["name"].split(" in ")[0]: bug["changed_lines"]["answer"] for bug in check["bugs"]} == {
        "out-of-bounds": "ran_with_some", "use-after-free": "did_not_run", "bad-free": "did_not_run", "abort": "not_known"}
    assert sorted(asked) == [("four", None, 1), ("one-a", 0, 1), ("one-b", 0, 1), ("three", None, 1), ("two", None, 1)]
    assert (check["change"]["file"], check["change"]["line_count"], check["change"]["files_not_in_build"]) == ("fix.diff", 1, [])
    assert sum("so the change is in another place than the crash" in text for text in check["warnings"]) == 1
    assert "| ran with some inputs " in summary and "Changed lines, not known: no reason." in summary

    # A bug that stopped without the change.
    monkeypatch.setattr(qa_tools, "_watch_run", lambda *_a, **_k: {"answer": "did_not_run", "why": "", "ran": [], "in_build": ["x.c"]})
    for limit, second in ((5, "did_not_run"), (4, "not_known")):
        monkeypatch.setattr(qa_tools, "MAX_CHANGE_INPUTS", limit)
        (tmp_path / "again").unlink()
        code, out, _result = job(f"limit-{limit}", "replay", "--target", "app", "--cases", "cases", "--baseline", "crashes.json", "--change", "fix.diff")
        (path,) = out.glob("results/*/normalized/replay-result.json")
        check = json.loads(path.read_text(encoding="utf-8"))["fix_check"]
        warned = any(text.startswith("Bug 1 no longer crashes, but the changed lines did not run with its inputs.") for text in check["warnings"])
        assert (code, warned) == (1, limit == 5)
        # Each bug has its turn before one gets a second input.
        assert [[item["answer"] for item in bug["changed_lines"]["inputs"]] for bug in check["bugs"]] == [["did_not_run", second], *[["did_not_run"]] * 3]


def test_ctrl_c_while_the_changed_lines_are_watched_is_no_finished_job(tmp_path, job, monkeypatch):
    (tmp_path / "fix.diff").write_text(DIFF, encoding="utf-8")

    def run(*_a, **_k):
        raise qa_tools.RunStopped

    monkeypatch.setattr(qa_tools, "find_gdb", lambda: "gdb")
    monkeypatch.setattr(qa_tools, "_watch_run", run)
    code, report, replay, summary = _change(tmp_path, job, "--change", "fix.diff", control="good")
    assert (code, report["cancelled"], replay["cancelled"], replay["not_run_count"]) == (1, True, True, 0)
    assert "before it was known whether the changed lines ran" in summary


@pytest.mark.parametrize("text, options, code", [
    ("no diff", ["--baseline", "crashes.json"], "CHANGE_NOT_READABLE"), (DIFF, [], "CHANGE_NOT_POSSIBLE"),
    (DIFF, ["--baseline", "crashes.json", "--valgrind"], "CHANGE_NOT_POSSIBLE"),
])
def test_a_change_that_cannot_be_watched_is_refused(tmp_path, job, text, options, code):
    (tmp_path / "fix.diff").write_text(text, encoding="utf-8")
    _cases(tmp_path, "gcc-replay/HOF")
    _exe(tmp_path / "app", "#!/bin/sh\nexit 0\n")
    (tmp_path / "crashes.json").write_text(json.dumps({"schema_version": "1.0.0", "crashes": []}), encoding="utf-8")
    _code, out, _result = job("refused", "replay", "--target", "app", "--cases", "cases", "--change", "fix.diff", *options)
    assert jobs.report(out / "job-report.json")["error_code"] == code


def test_a_program_that_refuses_the_good_input_proves_nothing(tmp_path, job):
    code, report, replay, _summary = _change(tmp_path, job, control="refuse")
    assert (code, report["error_code"], replay) == (1, "CONTROL_FAILED", {}) and "ended with exit code 3 on refuse" in report["message"]


def test_a_good_input_that_crashes_ends_the_replay(tmp_path, job):
    code, report, replay, _summary = _change(tmp_path, job, control="stuck")
    assert (code, report["error_code"], replay) == (1, "CONTROL_FAILED", {}) and "crashed on stuck" in report["message"]


def test_a_missing_good_input_ends_the_replay(tmp_path, job):
    code, report, replay, _summary = _change(tmp_path, job, "--control", "nothing")
    assert (code, report["error_code"], replay) == (1, "CONTROL_MISSING", {})


def test_without_a_good_input_the_summary_warns(tmp_path, job):
    _code, _report, replay, summary = _change(tmp_path, job)
    assert replay["fix_check"]["control"] is None and "Give --control FILE." in summary


def _run(input_sha: str, comparison: str, *, code: int = 0, key: dict | None = None) -> dict:
    status = "not_reproduced" if comparison == "not_reproduced" else "still_repro"
    return {"input": input_sha, "input_sha256": input_sha, "comparison": comparison, "status": status, "exit_code": code,
            "runs": 1, "crash_key": key, "reports": []}


def _old(name: str) -> list[dict]:
    return [{"crash_key": {"kind": "out-of-bounds", "value": name, "stacks": [[name]]}}]


def test_bugs_that_stop_together_are_probably_one_cause():
    earlier = {"a": _old("load"), "b": _old("show"), "c": _old("save"), "d": _old("send"), "e": _old("send")}
    check = qa_tools.fix_check(
        earlier, [*(_run(name, "not_reproduced", code=1) for name in "abd"), _run("c", "not_comparable")], None)
    # "send" has the most inputs. One of them was not replayed, which its row says.
    assert [(bug["number"], bug["crash_key"], bug["verdict"], bug["not_run"]) for bug in check["bugs"]] == [
        (1, "send", "stopped", 1), (2, "load", "stopped", 0), (3, "save", "unclear", 0), (4, "show", "stopped", 0)]
    assert check["probably_one_cause"] == [2, 4]
    assert "every input that no longer crashes ended with exit code 1" in check["warnings"][0]
    assert qa_tools.fix_answer(check) == (
        "Bugs 2 and 4 no longer crash with these inputs. Bug 1 no longer crashes with the inputs that were replayed, which are not all. Bug 3 is not clear.")


def test_a_bug_that_moved_with_some_inputs_has_not_stopped():
    other = _old("show")[0]["crash_key"]
    check = qa_tools.fix_check({name: _old("load") for name in "abc"} | {"d": _old("save")},
                               [_run("a", "not_reproduced"), _run("b", "changed", key=other), _run("c", "changed", key=other), _run("d", "not_reproduced")], None)
    assert [(bug["verdict"], bug["no_longer_crash"], bug["crash_elsewhere"]) for bug in check["bugs"]] == [("elsewhere", 1, 2), ("stopped", 1, 0)]
    assert check["probably_one_cause"] == []
    assert qa_tools.fix_answer(check) == (
        "Bug 2 no longer crashes with these inputs. Bug 1 crashes in another place now with some inputs, and no longer with others.")


@pytest.mark.parametrize("order", [1, -1])
def test_of_two_files_with_one_content_the_worst_counts(order):
    runs = [_run("a", "not_reproduced"), _run("a", "same", key=_old("load")[0]["crash_key"])]
    (bug,) = qa_tools.fix_check({"a": _old("load")}, runs[::order], None)["bugs"]
    assert (bug["verdict"], bug["still_crash"], bug["no_longer_crash"]) == ("still", 1, 0)


def test_a_baseline_without_a_crash_says_so():
    check = qa_tools.fix_check({}, [], "good")
    assert qa_tools.fix_answer(check) == "The baseline has no crash to compare with." and not any(line.startswith("|") for line in qa_tools._fix_section(check))


def test_ctrl_c_during_the_good_input_does_not_blame_it(tmp_path):
    def waiting() -> None:
        raise qa_tools.RunStopped

    with pytest.raises(qa_tools.RunStopped):
        qa_tools._check_control(["/bin/sh", "-c", "kill -INT $$"], tmp_path / "good", cwd=tmp_path, env={}, timeout=5, raw_dir=tmp_path, waiting=waiting)


@pytest.mark.parametrize("said, went_on, ended", [
    ({}, 0, 1), ({"after_another_error": True}, 1, 0), ({"also_writes": True}, 1, 0), ({"occurrences": 2}, 0, 0),
])
def test_what_counts_as_past_the_first_error(said, went_on, ended):
    report = {"after_another_error": False, "also_writes": False, "occurrences": 1, "kind": "out-of-bounds"} | said
    told = qa_tools._past_first_error([{"reports": [report], "stderr": "==7==ABORTING\n"}])
    assert (told["went_on_count"], told["ended_at_first_count"]) == (went_on, ended if not went_on else told["ended_at_first_count"])


def test_an_old_error_that_is_still_among_the_reports_is_not_gone():
    old, other = _old("load")[0]["crash_key"], _old("show")[0]["crash_key"]
    now = {**_run("a", "changed", key=other), "reports": [{"crash_key": other}, {"crash_key": old}]}
    (bug,) = qa_tools.fix_check({"a": _old("load")}, [now], None)["bugs"]
    assert (bug["verdict"], bug["still_crash"], bug["elsewhere"]) == ("still", 1, [])


@pytest.mark.parametrize(("numbers", "text"), [([1], "1"), ([1, 2], "1 and 2"), ([3, 4, 5, 6], "3 to 6"), ([1, 3, 4, 5, 9], "1, 3 to 5 and 9")])
def test_numbers_of_bugs_are_short(numbers, text):
    assert qa_tools._numbers(numbers) == text


def test_a_replay_without_cases_leaves_no_empty_sarif(tmp_path, job):
    _cases(tmp_path)
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    assert code == 2 and result["status"] == "error" and not list(out.rglob("*.sarif"))


def test_a_replay_without_a_baseline_compares_nothing(tmp_path, job):
    _cases(tmp_path, "gcc-replay/HOF", "gcc-replay/total")
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    replay = _check("replay-result.schema.json", _normalized(out, "replay-result.json"))
    assert code == 1 and replay["baseline"] is None
    assert {(row["comparison"], row["matched_prior_crash"], row["signature_changed"]) for row in replay["results"]} == {
        ("no_baseline", False, False)}
    assert replay["results"][0]["crash_key"] == REPORTS["gcc-replay/HOF"]["crash_key"]
    assert "baseline" not in (
        out / "results/replay-runner/reports/replay-summary.md").read_text(encoding="utf-8")


def test_two_inputs_of_one_bug_are_one_finding(tmp_path, job):
    _cases(tmp_path, "gcc-replay/HOF", "fuzz/HOF")
    _code, _out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    (finding,) = result["findings"]
    assert (finding["occurrences"], finding["raw_sources"]) == (2, ["fuzz-HOF", "gcc-replay-HOF"])


@pytest.mark.parametrize("kind", ["crashes.json", "replay-result.json", "crash-triage.json"])
def test_each_job_leaves_a_baseline_for_the_next(tmp_path, monkeypatch, job, kind):
    monkeypatch.setattr(qa_tools, "GDB_CANDIDATES", ())
    _cases(tmp_path, "gcc-replay/HOF")
    log = LOGS["gcc-replay/HOF"]
    if kind == "crashes.json":
        target = _fuzzer(tmp_path, "H", log, extra=f'cat "{tmp_path}/H.txt" > "${{prefix}}crash-abc"; exit 77')
        job("first", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "5", "--allow-default-seed")
    elif kind == "replay-result.json":
        job("first", "replay", "--target", "app", "--cases", "cases")
    else:
        (tmp_path / "crash.txt").write_bytes(log)
        job("first", "triage-log", "--log", "crash.txt", "--binary", "app", "--input", "cases/gcc-replay-HOF")
    (path,) = (tmp_path / "first").glob(f"results/*/normalized/{kind}")
    _code, out, _result = job(
        "second", "replay", "--target", "app", "--cases", "cases", "--baseline", str(path.relative_to(tmp_path)))
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert (row["comparison"], row["matched_prior_crash"]) == ("same", True)


@pytest.mark.parametrize("content, code", [
    (None, "BASELINE_MISSING"),
    ("not JSON", "BASELINE_INVALID"),
    ("[]", "BASELINE_INVALID"),
    ("{}", "BASELINE_INVALID"),
    ('{"crashes": [{"id": "a", "path": "a", "sha256": "short"}]}', "BASELINE_INVALID"),
    # A triage job without an input cannot name the crash.
    ('{"input_sha256": "", "crash_key": null}', "BASELINE_INVALID"),
    ('{"results": [{"input_sha256": "%s", "status": "still_repro", "reports": [{"fatal": true}]}]}' % ("0" * 64), "BASELINE_INVALID"),
    ('{"input_sha256": "%s", "events": 5}' % ("0" * 64), "BASELINE_INVALID"),
])
def test_an_unreadable_baseline_stops_the_replay(tmp_path, job, content, code):
    _cases(tmp_path, "gcc-replay/HOF")
    if content is not None:
        (tmp_path / "old.json").write_text(content, encoding="utf-8")
    exit_code, out, _result = job("replay-1", "replay", "--target", "app", "--cases", "cases", "--baseline", "old.json")
    report = jobs.report(out / "job-report.json")
    assert (exit_code, report["status"], report["error_code"]) == (1, "error", code)
    assert not list(out.rglob("*.sarif")) and not list(out.glob("results/*/raw/*.log"))


def test_a_harmless_report_does_not_name_a_replayed_crash(tmp_path, monkeypatch, job):
    # UBSan prints an error and the program goes on. Then another bug calls abort().
    _cases(tmp_path, "gcc-ubsan-only/o")
    _under_gdb(monkeypatch, "names-gdb/need-name")
    _baseline(tmp_path, {"gcc-ubsan-only/o": "gcc-ubsan-only/o"})
    _code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases", "--baseline", "crashes.json")
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert row["crash_key"]["value"] is None and row["comparison"] == "not_comparable"
    assert [(f["rule_id"], f["severity"]) for f in result["findings"]] == [("crash-abort", "high"), ("crash-integer-overflow", "medium")]
    assert "SIGABRT" in result["findings"][0]["message"] and "partial_fingerprints" not in result["findings"][0]
    assert result["findings"][0]["message"].endswith(" gdb stopped it in need.")


def test_ubsan_that_stops_a_replayed_program_names_the_crash(tmp_path, monkeypatch, job):
    _cases(tmp_path, "gcc-ubsan-only/o")
    _under_gdb(monkeypatch, "gdb-stop/total")
    _baseline(tmp_path, {"gcc-ubsan-only/o": "gcc-ubsan-only/o"})
    _code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases", "--baseline", "crashes.json")
    (row,) = _normalized(out, "replay-result.json")["results"]
    assert row["comparison"] == "same"
    (finding,) = result["findings"]
    assert (finding["rule_id"], finding["severity"]) == ("crash-integer-overflow", "high")
