"""Test what qa-native tells the person who runs it, and the limit on one memory request of a target."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import qa_tools  # noqa: E402
from test_crash_findings import _cases, _fuzzer, _normalized, job  # noqa: E402, F401 - a fixture
from test_crash_report import LOGS  # noqa: E402
from test_qa_tools import _exe  # noqa: E402

LIMIT_SOURCE = ROOT / "images/fuzzing/malloc-limit.c"


# ---------------------------------------------------------------------------
# While a job runs
# ---------------------------------------------------------------------------


def test_progress_is_frequent_at_first_and_then_rare(capsys):
    progress = qa_tools.Progress()
    progress.start("Fuzzing", 7200)
    beats = qa_tools.HeartbeatWriter(None, {}, progress=progress)
    assert beats.active
    for elapsed in range(0, 7201, 5):
        beats.emit(state="running", elapsed_seconds=float(elapsed), exec_count=elapsed * 1000, crash_count=1, hang_count=0)
    beats.emit(state="completed", elapsed_seconds=9999.0)
    first, *lines = capsys.readouterr().err.splitlines()
    assert first == "Fuzzing" and lines[0] == "  0:05 of 2:00:00  5,000 runs, 1 crash, 0 hangs"
    times = [line.split()[0] for line in lines]
    assert times[:14] == [*(f"0:{second:02d}" for second in range(5, 60, 5)), "1:00", "1:30", "2:00"]
    assert times[-3:] == ["1:50:00", "1:55:00", "2:00:00"] and len(times) < 150


def test_progress_goes_on_when_the_heartbeat_file_or_the_reader_fails(tmp_path, monkeypatch, capsys):
    progress = qa_tools.Progress()
    beats = qa_tools.HeartbeatWriter(tmp_path, {}, progress=progress)  # a directory cannot be written
    beats.emit(state="running", elapsed_seconds=5.0, exec_count=0)
    beats.emit(state="running", elapsed_seconds=10.0, exec_count=7)
    assert beats.error and capsys.readouterr().err == "  0:05  starting up\n  0:10  7 runs\n"
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr(sys, "stderr", closed)
    progress.line(99.0, "nobody reads this")


def test_a_campaign_says_what_it_does_and_ends_with_its_summary(tmp_path, job, monkeypatch, capsys):  # noqa: F811
    target = _fuzzer(tmp_path, "T", LOGS["fuzz/HOF"], extra='printf A > "${prefix}crash-abc"; exit 77')
    words = ["fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "90", "--allow-default-seed"]
    code, out, _result = job("fuzz-1", *words)
    said = capsys.readouterr()
    assert code == 0 and said.err.startswith(f"Fuzzing {target} with libFuzzer for 1:30. Ctrl+C ends it early")
    summary = (out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")
    # A program that reads stdout gets the report there, as always. The summary comes last, on stderr.
    assert json.loads(said.out) == json.loads((out / "job-report.json").read_text(encoding="utf-8"))
    assert said.err.endswith("\n" + summary + "\n") and "{" not in summary
    assert "## Different bugs: 1" in summary and "| campaign_bugs.h:48 | spt_heap_overflow < " in summary
    assert "raw/libfuzzer.log" in summary and "evidence/crashes" in summary and "evidence/hangs" not in summary
    assert "not known" not in summary and "Stopped early" not in summary
    # On a terminal there is only the summary.
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    code, out, _result = job("fuzz-2", *words)
    assert capsys.readouterr().out == (out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8") + "\n"


def test_a_stopped_campaign_says_who_stopped_it(tmp_path, job, capsys):  # noqa: F811
    target = _fuzzer(tmp_path, "T", b"", extra=f'printf A > "${{prefix}}crash-abc"; kill -INT {os.getpid()}; sleep 5')
    code, out, _result = job(
        "fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", target, "--timeout", "60", "--allow-default-seed")
    said = capsys.readouterr()
    assert code == 0 and _normalized(out, "fuzz-campaign.json")["stop_reason"] == "crash_found"
    assert "- **Stopped early:** by Ctrl+C or a stop signal, after " in said.err and " of 60 s\n" in said.err


def test_a_failed_job_says_why_and_where_its_log_is(tmp_path, job, capsys):  # noqa: F811
    code, _out, _result = job("fuzz-1", "fuzz", "--engine", "libfuzzer", "--target", "missing", "--allow-default-seed")
    said = capsys.readouterr().err
    assert code == 1 and "\nThe job failed. TARGET_MISSING: " in said and "logs/fuzzing.log" in said


# ---------------------------------------------------------------------------
# A replay
# ---------------------------------------------------------------------------


def test_a_replay_lists_the_different_bugs_with_the_most_frequent_first(tmp_path, job, capsys):  # noqa: F811
    _cases(tmp_path, "gcc-replay/total", "gcc-replay/HOF", "fuzz/HOF")
    (tmp_path / "cases/fine").write_bytes(b"")
    code, _out, _result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    said = capsys.readouterr()
    assert code == 1 and said.err.startswith("Replaying 4 inputs on app, each for at most 15 s.")
    assert "- Crashed again: 3\n- Did not crash this time: 1 (this is no proof" in said.err
    rows = [line for line in said.err.splitlines() if line.startswith("| ")]
    assert [row.split("|")[1].strip() for row in rows] == ["Times", "-----", "2", "1"]
    assert len({len(row) for row in rows}) == 1
    assert "Did not finish" not in said.err and "baseline" not in said.err
    assert said.err.endswith("Its exit code is 1, because an input still crashes the target.\n")


def test_rows_with_one_place_can_be_one_bug():
    def finding(caller: str) -> dict:
        log = LOGS["gcc-replay/HOF"].replace(b" in spt_campaign_one_input ", b" in %s " % caller.encode())
        return crash_report.log_findings(crash_report.parse_log(log), caller)[0]

    note = "Rows with the same place can be one bug that is reached through different callers."
    assert note in qa_tools._bug_table([finding("load"), finding("save")])
    assert note not in qa_tools._bug_table([finding("load"), finding("load")])
    assert qa_tools.markdown_table(("A",), [("x|y",)]) == ["| A    |", "| ---- |", "| x\\|y |"]


def test_a_stopped_replay_keeps_what_it_has_and_is_no_success(tmp_path, job, capsys):  # noqa: F811
    _exe(tmp_path / "app", f"#!/bin/sh\nkill -TERM {os.getpid()}\n")
    (tmp_path / "cases").mkdir()
    for name in "abc":
        (tmp_path / "cases" / name).write_text(name, encoding="utf-8")
    code, out, _result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    replay, said = _normalized(out, "replay-result.json"), capsys.readouterr().err
    assert (code, replay["cancelled"], replay["case_count"], replay["status"]) == (1, True, 1, "not_reproduced")
    assert "after 1 of 3 inputs" in said and "because not every input ran to its end" in said


def test_a_replay_that_was_stopped_reports_no_crash_of_its_own_and_no_clean_result(tmp_path, job):  # noqa: F811
    # Ctrl+C in a terminal goes to the target too.
    _exe(tmp_path / "app", f"#!/bin/sh\nkill -INT {os.getpid()}\nsleep 0.2\ntrap - INT\nkill -INT $$\n")
    (tmp_path / "cases").mkdir()
    for name in "ab":
        (tmp_path / "cases" / name).write_text(name, encoding="utf-8")
    code, out, result = job("replay-1", "replay", "--target", "app", "--cases", "cases")
    replay = _normalized(out, "replay-result.json")
    assert (code, replay["cancelled"], replay["case_count"], result["findings"]) == (2, True, 0, [])  # 2: no input ran to its end
    assert not list(out.rglob("*.sarif"))


def test_the_message_of_a_stopped_job_cannot_break_it(monkeypatch):
    reader, writer = os.pipe()
    os.close(reader)
    kept = os.dup(2)
    os.dup2(writer, 2)
    try:
        qa_tools.say_stopping()
    finally:
        os.dup2(kept, 2)
        os.close(kept)
        os.close(writer)


def test_a_log_that_nobody_understands_ends_with_words_and_no_traceback(tmp_path, job, capsys):  # noqa: F811
    (tmp_path / "empty.log").write_bytes(b"")
    code, _out, _result = job("triage-1", "triage-log", "--log", "empty.log")
    said = capsys.readouterr().err
    assert code == 1 and "The job did all its work. Its exit code is 1: triage" in said


def test_crashes_without_a_report_are_not_counted_as_different_bugs():
    findings = [qa_tools._signal_finding(name, "SIGSEGV", []) for name in "abc"]
    (_, line) = qa_tools._bug_table(findings)
    assert line.startswith("Crashes without a report that says where: 3. ")


def test_a_log_cannot_send_commands_to_the_terminal(tmp_path, capsys):
    (tmp_path / "summary.md").write_text("a\x1b]0;x\x07b\n\tc\u009bd\n", encoding="utf-8")
    qa_tools.print_result({"status": "success"}, tmp_path / "summary.md", "")
    assert capsys.readouterr().err == "a?]0;x?b\n\tc?d\n\n"
    assert qa_tools.markdown_table(("A",), [("x\x1b\ny",)])[-1] == "| x? y |"


def test_the_progress_of_a_second_part_starts_at_once(capsys):
    progress = qa_tools.Progress()
    progress.line(600.0, "checking")
    progress.line(5.0, "fuzzing")
    assert capsys.readouterr().err == "  10:00  checking\n  0:05  fuzzing\n"


# ---------------------------------------------------------------------------
# Huge memory requests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line, asked", [
    ("==1==SPT: huge allocation of 17179869180 bytes, the limit is 1073741824 bytes", 17179869180),
    ("==1==WARNING: AddressSanitizer failed to allocate 0x3fffffffc bytes\n"
     "==1==AddressSanitizer's allocator is terminating the process instead of returning 0", 17179869180),
    ("==1==AddressSanitizer's allocator is terminating the process instead of returning 0", None),
    ("==1==ERROR: AddressSanitizer: requested allocation size 0x3fffffffc (0x400000ffc after adjustments for alignment, "
     "red zones etc.) exceeds maximum supported size of 0x10000000000 (thread T0)", 17179869180),
    ("==1==ERROR: AddressSanitizer: out of memory: allocator is trying to allocate 0x3fffffffc bytes", 17179869180),
    ("==1== ERROR: libFuzzer: out-of-memory (malloc(17179869180))", 17179869180),
])
def test_a_huge_memory_request_is_one_finding_whoever_refused_it(line, asked):
    log = f"{line}\n    #0 0x1 in __interceptor_malloc (/lib64/libasan.so.5+0x1)\n    #1 0x2 in grow /in/a.c:4\n    #2 0x3 in load /in/a.c:6\n"
    report = crash_report.parse_log(log.encode())
    (event,), (finding,) = report["events"], crash_report.log_findings(report, "input")
    assert (event["kind"], event["requested_bytes"], event["fatal"]) == ("huge-allocation", asked, True)
    assert report["crash_key"]["stacks"] == [["grow", "load"]]
    assert (finding["title"], finding["rule_id"], finding["severity"], finding["cwe"]) == (
        "Huge memory request", "crash-huge-allocation", "high", ["CWE-789"])
    assert ("16.0 GiB (17179869180 bytes) of memory at once in grow, load at /in/a.c:4" in finding["message"]) == bool(asked)


@pytest.mark.parametrize("line, kind, asked", [
    # Memory that ran out in small pieces is another problem than one huge request.
    ("==1==ERROR: AddressSanitizer: out of memory: allocator is trying to allocate 0x20 bytes", "out-of-memory", None),
    ("==1==WARNING: AddressSanitizer failed to allocate 0x1000 bytes\n"
     "==1==AddressSanitizer's allocator is terminating the process instead of returning 0", "out-of-memory", None),
    # A target can print anything.
    ("==1==ERROR: AddressSanitizer: malloc(0123)", None, None),
    ("==1==ERROR: AddressSanitizer: requested allocation size " + "9" * 5000, "huge-allocation", None),
    ("==1==ERROR: AddressSanitizer: requested allocation size 0123", "huge-allocation", 123),
])
def test_other_words_about_memory(line, kind, asked):
    (event,) = crash_report.parse_log(f"{line}\n    #0 0x2 in grow /in/a.c:4\n".encode())["events"]
    assert kind in (None, event["kind"]) and event["requested_bytes"] == asked


def test_the_limit_is_set_only_for_a_target_that_can_have_it(tmp_path, monkeypatch):
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", tmp_path / "limit.so")
    target = tmp_path / "target"
    target.write_bytes(b"\x7fELF....__asan_init\0")
    assert qa_tools.allocation_limit_env(target, 1024) == {}  # no library: a run outside the image
    (tmp_path / "limit.so").write_bytes(b"")
    assert qa_tools.allocation_limit_env(target, 1024) == {
        "LD_PRELOAD": str(tmp_path / "limit.so"), "SPT_MAX_ALLOCATION_BYTES": "1073741824"}
    assert qa_tools.allocation_limit_env(target, 0) == {}
    for other in (b"", b"\x7fELF", b"#!/bin/sh\n# __asan_init\n"):
        target.write_bytes(other)
        assert qa_tools.allocation_limit_env(target, 1024) == {}
    with pytest.raises(qa_tools.QAToolError, match="must be between 0 and"):
        qa_tools.check_max_allocation(-1)


PROGRAM = """\
#include <cstdio>
#include <cstdlib>
#include <cstring>
static void *grow(const char *how, size_t size) {
    if (!strcmp(how, "calloc")) return calloc(size / 8, 8);
    if (!strcmp(how, "realloc")) return realloc(malloc(8), size);
    if (!strcmp(how, "new")) return operator new(size);
    if (!strcmp(how, "array")) return new char[size];
    return malloc(size);
}
int main(int argc, char **argv) {
    char how[16] = {0}; unsigned long long megabytes = 0;
    FILE *input = fopen(argv[argc - 1], "r");
    if (!input || fscanf(input, "%15s %llu", how, &megabytes) != 2) return 2;
    void *memory = grow(how, megabytes << 20);
    printf("%s\\n", memory ? "done" : "null");
    return 0;
}
"""


@pytest.mark.parametrize("compiler", ["g++", "clang++"])
def test_a_request_over_the_limit_ends_the_program_with_a_report(tmp_path, monkeypatch, job, compiler):  # noqa: F811
    if not shutil.which("gcc") or not shutil.which(compiler):
        pytest.skip(f"{compiler} is not installed")
    library = tmp_path / "spt-malloc-limit.so"  # the reader of the logs knows this name
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-s", "-o", library, LIMIT_SOURCE, "-ldl"], check=True)
    (tmp_path / "app.cc").write_text(PROGRAM, encoding="utf-8")
    built = subprocess.run([compiler, "-g", "-O0", "-fsanitize=address", "-o", tmp_path / "app", tmp_path / "app.cc"], check=False)
    if built.returncode:
        pytest.skip(f"{compiler} has no AddressSanitizer here")
    monkeypatch.setattr(qa_tools, "MALLOC_LIMIT_LIBRARY", library)
    (tmp_path / "cases").mkdir()
    ways = ("malloc", "calloc", "realloc", "new", "array")
    for way in ways:
        (tmp_path / "cases" / f"{way}-over").write_text(f"{way} 65", encoding="utf-8")
        (tmp_path / "cases" / f"{way}-under").write_text(f"{way} 63", encoding="utf-8")
    words = ("replay", "--target", "app", "--cases", "cases")
    code, out, result = job("replay-1", *words, "--max-allocation-mb", "64")
    replay = _normalized(out, "replay-result.json")
    assert code == 1 and replay["max_allocation_mb"] == 64
    for row in replay["results"]:
        assert row["status"] == ("still_repro" if row["input"].endswith("over") else "not_reproduced"), row
        if row["status"] == "still_repro":
            (report,) = row["reports"]
            assert (report["kind"], report["requested_bytes"]) == ("huge-allocation", 65 << 20), row["stderr"]
            assert row["crash_key"]["stacks"] == [["grow"]], row["stderr"]
    (finding,) = result["findings"]
    assert finding["occurrences"] == len(ways) and finding["location"]["file"].endswith("app.cc")
    code, out, _result = job("replay-2", *words, "--max-allocation-mb", "0")
    assert (code, _normalized(out, "replay-result.json")["max_allocation_mb"]) == (0, None)


def test_the_image_has_the_library_where_qa_native_looks_for_it():
    recipe = (ROOT / "images/fuzzing/Dockerfile.rocky8").read_text(encoding="utf-8")
    place = qa_tools.MALLOC_LIMIT_LIBRARY.relative_to(ROOT).as_posix()
    assert f"-o /opt/spt/{place} " in recipe and "images/fuzzing/malloc-limit.c" in recipe
