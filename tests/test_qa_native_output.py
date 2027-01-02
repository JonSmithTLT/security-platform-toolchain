"""Test what qa-native tells the person who runs it, and the limit on one memory request of a target."""

from __future__ import annotations

import io
import json
import os
import pty
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import jobs
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import crash_report  # noqa: E402
import fuzz_package  # noqa: E402
import qa_tools  # noqa: E402
from test_crash_findings import _cases, _check, _fuzzer, _normalized, job  # noqa: E402, F401 - a fixture
from test_crash_report import LOGS  # noqa: E402
from test_qa_tools import _exe  # noqa: E402

LIMIT_SOURCE = ROOT / "images/qa-native/malloc-limit.c"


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
    first, header, *lines = capsys.readouterr().err.splitlines()
    assert first == "Fuzzing"
    assert header == "  Time                       Runs   Runs/s  Crashes  Hangs    Edges   Inputs    New input"
    assert lines[0] == "  0:05 of 2:00:00           5,000        -        1      0        -        -            -"
    # The header comes again after 20 lines, so that it stays in sight.
    assert [number for number, line in enumerate(lines) if line == header][:2] == [20, 41]
    times = [line.split()[0] for line in lines if line != header]
    assert times[:14] == [*(f"0:{second:02d}" for second in range(5, 60, 5)), "1:00", "1:30", "2:00"]
    assert times[-3:] == ["1:50:00", "1:55:00", "2:00:00"] and len(times) < 150


def test_progress_goes_on_when_the_heartbeat_file_or_the_reader_fails(tmp_path, monkeypatch, capsys):
    progress = qa_tools.Progress()
    beats = qa_tools.HeartbeatWriter(tmp_path, {}, progress=progress)  # a directory cannot be written
    beats.emit(state="running", elapsed_seconds=5.0, exec_count=0)
    beats.emit(state="running", elapsed_seconds=10.0, exec_count=7)
    header, row = capsys.readouterr().err.removeprefix("  0:05  starting, and trying the seeds\n").splitlines()
    assert beats.error and header.split()[:2] == ["Time", "Runs"] and row.split()[:2] == ["0:10", "7"]
    closed = io.StringIO()
    closed.close()
    monkeypatch.setattr(sys, "stderr", closed)
    progress.line(99.0, "nobody reads this")


def test_a_campaign_says_what_it_does_and_ends_with_its_summary(tmp_path, job, monkeypatch, capsys):  # noqa: F811
    target = _fuzzer(tmp_path, "T", LOGS["fuzz/HOF"], extra='printf A > "${prefix}crash-abc"; exit 77')
    words = ["fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "90", "--allow-default-seed"]
    code, out, _result = job("fuzz-1", *words)
    said = capsys.readouterr()
    assert code == 0 and said.err.startswith(f"No dashboard: this job has no terminal. Start it in a terminal window.\nFuzzing {target} with libFuzzer for 1:30. Ctrl+C ends it early")
    summary = (out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")
    # A program that reads stdout gets the report there, as always. The summary comes last, on stderr.
    assert jobs.told(said.out) == jobs.told(out / "job-report.json")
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
        "fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "60", "--allow-default-seed")
    said = capsys.readouterr()
    assert code == 0 and _normalized(out, "fuzz-campaign.json")["stop_reason"] == "crash_found"
    assert "- **Stopped early:** by Ctrl+C or a stop signal, after " in said.err and " of 60 s\n" in said.err


def test_a_failed_job_says_why_and_where_its_log_is(tmp_path, job, capsys):  # noqa: F811
    code, _out, _result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", "missing", "--allow-default-seed")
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
    assert code == 1 and said.err.startswith("No drawn result: this job has no terminal. Start it in a terminal window.\nReplaying 4 inputs on app, each for at most 15 s.")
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
    qa_tools.print_result({"job_id": "a", "tool": "fuzzing", "stage": "fuzz", "timestamp": "", "exit_code": 0, "status": "success"}, tmp_path / "summary.md", "")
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
    recipe = (ROOT / "images/qa-native/Dockerfile").read_text(encoding="utf-8")
    place = qa_tools.MALLOC_LIMIT_LIBRARY.relative_to(ROOT).as_posix()
    assert f"-o /opt/spt/{place} " in recipe and "images/qa-native/malloc-limit.c" in recipe


# ---------------------------------------------------------------------------
# What the engines say of their work
# ---------------------------------------------------------------------------

# From a real campaign of 40 seconds on LibTIFF 4.0.3, without the lines that nothing reads.
AFL_STATS = """start_time        : 1798160958
last_update       : 1798160998
run_time          : 39
cycles_done       : 0
execs_done        : 9762
execs_per_sec     : 244.73
execs_ps_last_min : 0.00
corpus_count      : 199
corpus_found      : 191
pending_total     : 199
stability         : 100.00%
bitmap_cvg        : 2.76%
total_tmout       : 232
last_find         : 1798160991
edges_found       : 1811
total_edges       : 65536
afl_banner        : /workspace/fuzz-package/bin/tiffinfo: 7
"""


def test_the_numbers_of_afl_are_read_from_its_own_file(tmp_path):
    stats = tmp_path / "fuzzer_stats"
    assert qa_tools._afl_details(stats) == {}
    stats.write_text(AFL_STATS, encoding="utf-8")
    known = {"execs_per_second": 244.7, "edges_found": 1811, "corpus_count": 199, "corpus_waiting": 199, "rounds_done": 0,
             "timeout_count": 232, "stability_percent": 100.0, "seconds_since_new_input": 7}
    assert qa_tools._afl_details(stats) == known
    # After a minute AFL++ knows the speed of the last one, which says more than the average.
    stats.write_text(AFL_STATS.replace("last_min : 0.00", "last_min : 310.55"), encoding="utf-8")
    assert qa_tools._afl_details(stats)["execs_per_second"] == 310.6
    # In its first second the average is far too high, and before the first find last_find is only the start.
    early = AFL_STATS.replace("run_time          : 39", "run_time          : 0").replace("found      : 191", "found      : 0")
    stats.write_text(early, encoding="utf-8")
    assert not {"execs_per_second", "seconds_since_new_input"} & set(qa_tools._afl_details(stats))
    stats.write_text("corpus_count      : many\nedges_found\n", encoding="utf-8")
    assert qa_tools._afl_details(stats) == {}


def test_the_numbers_of_libfuzzer_are_read_from_its_log():
    log = ("INFO: Seed: 1\n#2\tINITED cov: 3 ft: 4 corp: 1/1b exec/s: 0 rss: 30Mb\n"
           "#1024\tNEW    cov: 12 ft: 13 corp: 5/10b lim: 4 exec/s: 512 rss: 30Mb L: 2/3 MS: 1 ChangeBit-\n")
    assert qa_tools._libfuzzer_details(log) == {"edges_found": 12, "corpus_count": 5, "execs_per_second": 512}
    assert qa_tools._libfuzzer_details(log + "stat::average_exec_per_sec:     480\n")["execs_per_second"] == 480
    assert qa_tools._libfuzzer_details("nothing yet") == {}


def test_the_size_of_the_program_comes_from_the_engine_if_it_knows_it(tmp_path):
    stats = tmp_path / "fuzzer_stats"
    stats.write_text(AFL_STATS.replace("total_edges       : 65536", "total_edges       : 1835"), encoding="utf-8")
    assert qa_tools._afl_details(stats)["edges_total"] == 1835
    for text in ("1 modules   (1666 inline 8-bit counters): 1666 [0x5a, 0x5b), ", "2 modules   (1666 inline 8-bit counters): 1600 [0x5a, 0x5b), 66 [1, 2), "):
        assert qa_tools._libfuzzer_details(f"INFO: Seed: 1\nINFO: Loaded {text}\nINFO: Loaded 1 PC tables (9 PCs): 9 [1,2), \n") == {"edges_total": 1666}
    # GCC's plugin leaves no number, so its stores are counted. The C library has the same ones, but not the map.
    built, other, shorter = tmp_path / "built", tmp_path / "libc.so.6", tmp_path / "empty"
    stores = b"\x64\xc7\x04\x25" + b"\x64\x41\xc7\x00" + b"\x64\x89\x0a" + b"\x64\x89\x04\x25" + b"\x64\x8b\x12"

    def program(mark):
        """A file with one section of code, and the same bytes again where no code is."""
        code = stores * 10
        header = b"\x7fELF".ljust(40, b"\0") + struct.pack("<Q", 64) + bytes(10) + struct.pack("<HHH", 64, 1, 0)
        section = struct.pack("<IIQQQQ", 0, 1, 4, 0, 128, len(code)).ljust(64, b"\0")
        return header + section + code + mark + code

    built.write_bytes(program(b"__afl_area_ptr\0"))
    other.write_bytes(program(b""))
    shorter.write_bytes(b"")
    assert fuzz_package.gcc_block_count([built, other, shorter, tmp_path / "missing"]) == 30


@pytest.mark.parametrize("found, total, runs, seconds, few", [
    (8, 1514, 1_000_000, 60, True),
    (50, 1514, 1_000_000, 60, True), (51, 20_000, 1_000_000, 60, False),  # it got into the program
    (11, 11, 1_000_000, 60, False), (2, 16, 1_000_000, 60, False), (8, 160, 1_000_000, 60, False),  # a small program
    (8, 1514, 9_999, 60, False), (8, 1514, 1_000_000, 9, False),  # it can still be on its way
    (8, 1514, 1_000, 300, True), (8, 1514, 999, 3000, False)])  # a slow program
def test_a_campaign_that_gets_nowhere_is_told_from_a_small_program(found, total, runs, seconds, few):
    assert qa_tools.with_few_edges({"edges_found": found, "edges_total": total}, runs, seconds)["few_edges"] is few


def test_a_campaign_of_unknown_size_is_not_judged():
    for known in ({"edges_found": 8}, {"edges_total": 1514}, {}):
        assert qa_tools.with_few_edges(known, 1_000_000, 60) == known
    # A crash at the first checks also stops the way, and it is told anyway.
    assert not qa_tools.with_few_edges({"edges_found": 8, "edges_total": 1514}, 1_000_000, 60, crashed=True)["few_edges"]
    # At its end, a short one is judged too.
    assert qa_tools.with_few_edges({"edges_found": 8, "edges_total": 1514}, 1_000_000, 5, last=True)["few_edges"]


def test_a_program_that_the_fuzzer_cannot_see_is_named_even_after_a_crash(capsys):
    blind = qa_tools.with_few_edges({"edges_found": 1, "edges_total": 0}, 1_000, 1, crashed=True)
    assert blind["few_edges"] is True
    text = qa_tools.few_edges_text(blind, 1_033_023)
    assert text.startswith("The fuzzer runs blind: 1,033,023 runs") and "/usr/bin/gcc" in text and "--corpus" not in text
    table = qa_tools.Progress()
    for elapsed in (5.0, 10.0):
        table.show({**blind, "state": "running", "exec_count": 5_000, "elapsed_seconds": elapsed})
    assert capsys.readouterr().err.count("runs blind") == 1
    assert qa_tools._engine_lines({"edges_found": 1, "edges_total": 0}, 1) == ["- Edges reached (branches of the program's code): 1"]


def test_the_lines_say_once_that_a_campaign_gets_nowhere(capsys):
    table = qa_tools.Progress()
    fields = {"state": "running", "exec_count": 1_000_000, "edges_found": 8, "edges_total": 1514}
    for elapsed, few in ((5.0, False), (10.0, True), (15.0, True)):
        table.show({**fields, "elapsed_seconds": elapsed, "few_edges": few})
    told = [line for line in capsys.readouterr().err.splitlines() if "almost nowhere" in line]
    assert len(told) == 1 and "1,000,000 runs reached 8 edges" in told[0] and "about 1,514" in told[0] and "--corpus" in told[0]
    # A crash also ends the warning, and doesn't mean that it got further.
    table.show({**fields, "elapsed_seconds": 20.0, "few_edges": False, "crash_count": 1})
    assert "further" not in capsys.readouterr().err
    for elapsed, found in ((25.0, 728), (30.0, 728), (35.0, 8), (40.0, 728)):  # a process that starts again counts from the start
        table.show({**fields, "elapsed_seconds": elapsed, "few_edges": found == 8, "edges_found": found})
    said = capsys.readouterr().err
    assert said.count("got further: it has reached 728 edges") == 1 and "almost nowhere" not in said


def test_a_job_that_gets_nowhere_says_so_in_every_result(tmp_path, job):  # noqa: F811
    log = ("INFO: Loaded 1 modules   (1666 inline 8-bit counters): 1666 [0x5a, 0x5b), \n"
           "#50000\tDONE   cov: 9 ft: 9 corp: 1/1b lim: 4 exec/s: 25000 rss: 30Mb\nDone 50000 runs in 2 second(s)\n")
    target = _fuzzer(tmp_path, "T", log.encode(), extra="exit 0")
    _code, out, _result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "90", "--allow-default-seed")
    report = json.loads((out / "job-report.json").read_text(encoding="utf-8"))
    assert any(gap["code"] == "LIMITATION" and "almost nowhere" in gap["message"] for gap in report["gaps"])
    assert jobs.beat(out / "heartbeat.json")["few_edges"] is True
    summary = (out / "results/fuzzing/reports/fuzz-summary.md").read_text(encoding="utf-8")
    assert "almost nowhere" in summary and "9 of about 1,666" in summary
    campaign = _check("fuzz-campaign.schema.json", _normalized(out, "fuzz-campaign.json"))
    assert (campaign["engine_details"]["edges_found"], campaign["engine_details"]["edges_total"]) == (9, 1666)
    assert any("almost nowhere" in text for text in campaign["limitations"])


def test_the_table_shows_what_the_engine_knows(capsys):
    beats = qa_tools.HeartbeatWriter(None, {}, progress=qa_tools.Progress())
    beats.emit(state="running", elapsed_seconds=5.0, exec_count=1234567, crash_count=3, hang_count=0, execs_per_second=244.7,
               edges_found=1811, corpus_count=199, seconds_since_new_input=65)
    header, row = capsys.readouterr().err.splitlines()
    assert dict(zip(header.replace("New input", "New").split(), row.split())) == {
        "Time": "0:05", "Runs": "1,234,567", "Runs/s": "245", "Crashes": "3", "Hangs": "0", "Edges": "1,811",
        "Inputs": "199", "New": "1:05"}
    assert len(header) == len(row) and row.endswith("1:05 ago")


def test_the_table_of_a_protocol_shows_the_message_field(capsys):
    beats = qa_tools.HeartbeatWriter(None, {}, progress=qa_tools.Progress())
    fields = {"state": "running", "test_case_count": 480, "failure_count": 2, "cases_per_second": 4.25}
    beats.emit(elapsed_seconds=5.0, changing=["publish.message.topic", "publish.message.id"], **fields)
    header, row = capsys.readouterr().err.splitlines()
    # Whether a target died is known only with a target container.
    assert header.split() == ["Time", "Cases", "Cases/s", "Failing", "Changing", "now"]
    assert row.split() == ["0:05", "480", "4.2", "2", "publish.message.topic", "and", "1", "more"]
    beats = qa_tools.HeartbeatWriter(None, {}, progress=qa_tools.Progress())
    beats.emit(elapsed_seconds=5.0, target_deaths=1, changing=["a.\x1b[2Jb"], **fields)
    header, row = capsys.readouterr().err.splitlines()
    assert "Target died" in header and row.split()[4] == "1" and "\x1b" not in row


# ---------------------------------------------------------------------------
# heartbeat.json, for a program that watches the job
# ---------------------------------------------------------------------------


def test_the_heartbeat_file_holds_the_last_state_while_the_job_runs(tmp_path, job, monkeypatch):  # noqa: F811
    target = _fuzzer(tmp_path, "T", LOGS["fuzz/HOF"], extra='sleep 3; printf A > "${prefix}crash-abc"; exit 77')
    seen, real = [], qa_tools.write_json_atomic

    def write(path, data):
        real(path, data)
        if path.name == "heartbeat.json":
            seen.append(jobs.beat(path))

    monkeypatch.setattr(qa_tools, "write_json_atomic", write)
    _code, out, _result = job("fuzz-1", "fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", target, "--timeout", "90", "--allow-default-seed")
    assert [beat["finished"] for beat in seen] == [False] * (len(seen) - 1) + [True] and len(seen) >= 3
    assert [seen[0]["state"], seen[-2]["state"], seen[-1]["state"]] == ["starting", "running", "crash_found"]
    assert seen[-1] == jobs.beat(out / "heartbeat.json")
    assert (seen[-1]["job_id"], seen[-1]["tool"], seen[-1]["planned_seconds"], seen[-1]["crash_count"]) == ("fuzz-1", "fuzzing", 90, 1)


@pytest.mark.parametrize("words, state, code", [
    (["replay", "--target", "app", "--cases", "cases"], "completed", None),
    (["replay", "--target", "missing", "--cases", "cases"], "error", "TARGET_MISSING"),
    (["fuzz", "--cores", "1", "--engine", "libfuzzer", "--target", "missing", "--allow-default-seed"], "error", "TARGET_MISSING"),
    (["fuzz", "--cores", "1", "--target", "missing", "--allow-default-seed"], "error", "TARGET_MISSING"),
])
def test_every_job_ends_its_heartbeat_file(tmp_path, job, words, state, code):  # noqa: F811
    _cases(tmp_path, "fuzz/HOF")
    _code, out, _result = job("job-1", *words)
    last = jobs.beat(out / "heartbeat.json")
    assert last["finished"] is True and last["state"] == state and last.get("error_code") == code


def test_a_slow_input_of_a_replay_does_not_look_hung(tmp_path, capsys, job):  # noqa: F811
    _exe(tmp_path / "slow", "#!/bin/sh\nsleep 7\n")
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases/one").write_bytes(b"x")
    job("replay-1", "replay", "--target", "slow", "--cases", "cases")
    assert "\n  0:05  0 of 1 inputs, 0 crashed again\n" in capsys.readouterr().err


def test_work_without_counts_stays_fresh(tmp_path, monkeypatch):
    beats = qa_tools.HeartbeatWriter(None, {}, latest=tmp_path / "heartbeat.json")
    beats.emit(state="starting", elapsed_seconds=0.0)
    with pytest.raises(ValueError), beats.alive():
        time.sleep(5.5)
        last = jobs.beat(tmp_path / "heartbeat.json")
        assert last["state"] == "running" and last["finished"] is False and last["elapsed_seconds"] >= 5
        raise ValueError
    beats.emit(state="error", elapsed_seconds=6.0)
    time.sleep(0.2)
    assert jobs.beat(tmp_path / "heartbeat.json")["state"] == "error"


def test_lines_that_a_job_asked_for_under_the_same_name_are_kept(tmp_path):
    path = tmp_path / "heartbeat.json"
    beats = qa_tools.HeartbeatWriter(path, {}, latest=path)
    for state in ("starting", "running", "completed"):
        beats.emit(state=state, elapsed_seconds=1.0)
    assert [beat["state"] for beat in jobs.beats(path)] == ["starting", "running", "completed"]


def test_a_folder_that_nobody_can_read_does_not_cost_a_replay_its_report(tmp_path, job):  # noqa: F811
    closed = tmp_path / "replay-1/results/closed"
    _exe(tmp_path / "closes", f"#!/bin/sh\nmkdir -p '{closed}'\nchmod 0 '{closed}'\n")
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases/one").write_bytes(b"x")
    try:
        code, out, _result = job("replay-1", "replay", "--target", "closes", "--cases", "cases")
    finally:
        closed.chmod(0o700)
    told = jobs.told(out / "job-report.json")
    assert (code, told["error"], told["data"]["job"]["exit_code"]) == (0, None, 0)
    assert "job-report.json" in {row["path"] for row in json.loads((out / "manifest.json").read_bytes())["artifacts"]}


def test_a_person_sees_what_the_list_of_files_lacks(tmp_path):
    """In a terminal the result is drawn, and nothing of what the job says on the way may get lost."""
    out = tmp_path / "out"
    (tmp_path / "cases").mkdir()
    (tmp_path / "cases/one").write_bytes(b"x")
    out.mkdir()
    _exe(tmp_path / "links", f"#!/bin/sh\nmkdir -p '{out}/results/more'\nln -s /nowhere '{out}/results/more/link'\n")
    ours, theirs = pty.openpty()
    replay = subprocess.Popen([sys.executable, str(ROOT / "commands/qa_native.py"), "replay", "--target", "links", "--cases", "cases",
                               "--workspace", str(tmp_path), "--artifacts-dir", str(out)], stdin=subprocess.DEVNULL, stdout=theirs, stderr=theirs,
                              env={**os.environ, "TERM": "xterm-256color", "PYTHONIOENCODING": "utf-8", "JOB_ID": "replay-1"})
    os.close(theirs)
    data = b""
    try:
        while part := os.read(ours, 65536):
            data += part
    except OSError:  # The terminal has closed.
        pass
    os.close(ours)
    assert replay.wait(20) == 0
    shown = data.decode()
    assert "\x1b[" in shown and "INFO" not in shown  # it was drawn
    assert shown.count('[WARN] Not in the manifest, because it is a link: "results/more/link"') == 1
