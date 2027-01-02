"""What a person in a terminal sees of a replay and of the result of a fuzzing job, compared with the files of the job."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import jobs
import pytest

if sys.platform != "linux":
    pytest.skip("the images run on Linux", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "commands"), str(ROOT / "common")]

import qa_result  # noqa: E402
import qa_tools  # noqa: E402
import result_screen  # noqa: E402
import terminal_ui as ui  # noqa: E402
from test_terminal_ui import in_terminal  # noqa: E402

ASAN = """=================================================================
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018 at pc 0x0000004a246d bp 0x7ffc sp 0x7ffb
WRITE of size 9 at 0x602000000018 thread T0
    #0 0x4a246c in __asan_memcpy (/w/packet+0x4a246c)
    #1 0x4e7a01 in read_name /w/src/packet.c:6:5
    #2 0x4e7b02 in parse_packet /w/src/packet.c:41:23
SUMMARY: AddressSanitizer: heap-buffer-overflow /w/src/packet.c:6:5 in read_name
"""
TARGET = f"""#!/bin/sh
case "${{1##*/}}" in
*crash*) cat >&2 <<'END'
{ASAN}END
kill -ABRT $$;;
*slow*) sleep 30;;
esac
"""


def plain(text):
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07", "", text).replace("\r", "")


def replay(tmp_path, names, *, columns=100, stop=False, **environment):
    """(what the terminal shows, the report) of a real job."""
    work, out = tmp_path / "work", tmp_path / "out"
    (work / "cases").mkdir(parents=True)
    out.mkdir()
    (work / "target").write_text(TARGET)
    (work / "target").chmod(0o755)
    for name in names:
        (work / "cases" / name).write_text(name)
    script = f"""
import os, signal, sys, threading
sys.path[:0] = {[str(ROOT / "commands"), str(ROOT / "common")]!r}
import qa_native
{"threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGINT)).start()" if stop else ""}
sys.exit(qa_native.main(sys.argv[1:]))"""
    shown, same = in_terminal(script, "replay", "--target", "target", "--cases", "cases", "--timeout", "20" if stop else "2", "--workspace", str(work),
                              "--artifacts-dir", str(out), columns=columns, JOB_ID="job", TMPDIR=str(tmp_path), **environment)
    assert same and "Traceback" not in shown and "\x1b[?25h" in shown
    return shown, jobs.report(out / "job-report.json")


def test_a_replay_shows_its_steps_and_then_what_crashed(tmp_path):
    shown, report = replay(tmp_path, ["crash-1", "crash-2", "slow", "fine-1", "fine-2", "fine-3"])
    assert report["replay"]["reproduced_count"] == 2 and report["replay"]["timeout_count"] == 1 and report["exit_code"] == 1
    while_it_ran, _, result = plain(shown).partition("OF 6 INPUTS CRASHED")
    assert "CRASH REPLAY" in while_it_ran and "5 of 6 inputs" in while_it_ran and "83 %" in while_it_ran and "Now slow" in while_it_ran
    assert re.search(r"! Did not finish in time\n    slow\n", re.sub(" +\n", "\n", plain(shown)))
    assert while_it_ran.endswith(" 2 ") and "1 different bug, after" in result
    assert re.search(r"2 crashed .* 1 did not finish in time .* 3 did not crash", result)
    assert re.search(r"Heap buffer overflow +packet.c:6  2 times\n +read_name < parse_packet  ·  raw/case-000\d.stderr.log", result)
    # Neither the text for a program nor that of the summary is there too.
    assert "# Replay Summary" not in shown and '"schema_version"' not in shown and "[INFO]" not in shown
    assert f"{tmp_path}/out/results/replay-runner" in result and "Exit     1, because an input still crashes the target" in result


def test_a_replay_without_a_crash_promises_nothing(tmp_path):
    shown, _ = replay(tmp_path, ["fine-1", "fine-2"], columns=60)
    assert "NO INPUT CRASHED" in plain(shown) and "is no proof that" in plain(shown) and "\x1b[31" not in shown
    assert all(ui.cells(line) <= 60 or str(tmp_path) in line for line in plain(shown.rpartition("\x1b[J")[2]).splitlines())


def test_a_stopped_replay_says_how_far_it_came(tmp_path):
    shown, report = replay(tmp_path, [*(f"fine-{number}" for number in range(3)), "slow", "slower"], stop=True)
    result = plain(shown).rpartition("STOPPED")
    assert report["cancelled"] and result[1] and "3 inputs without a crash" in result[2]
    assert "Stopped early: by Ctrl+C or a stop signal, after 3 of 5 inputs" in result[2]


def test_the_text_stays_for_a_terminal_that_draws_nothing(tmp_path):
    (tmp_path / "work/cases").mkdir(parents=True)
    (tmp_path / "out").mkdir()
    (tmp_path / "work/target").write_text(TARGET)
    (tmp_path / "work/target").chmod(0o755)
    (tmp_path / "work/cases/fine").write_text("x")
    shown, _ = in_terminal(f"import sys; sys.path[:0] = {[str(ROOT / 'commands')]!r}; import qa_native; sys.exit(qa_native.main(sys.argv[1:]))",
                           "replay", "--target", "target", "--cases", "cases", "--workspace", str(tmp_path / "work"),
                           "--artifacts-dir", str(tmp_path / "out"), JOB_ID="job", TERM="dumb")
    assert "Replaying 1 input on target, each for at most" in shown and "# Replay Summary" in shown and "\x1b[" not in shown


@pytest.fixture
def result(tmp_path, monkeypatch, capsys):
    """A function that draws the result of a job of which only the report, the summary and the findings are there."""
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setattr(ui, "styled", lambda _stream=None: True)
    monkeypatch.setattr(ui, "rich", lambda _stream=None: True)

    def draw(summary, findings=(), log="logs/job.log", **report):
        results = tmp_path / "out/results/fuzzing"
        (results / "reports").mkdir(parents=True, exist_ok=True)
        (results / "tool-result.json").write_text(json.dumps({"findings": list(findings)}))
        (results / "reports/summary.md").write_text(summary)
        qa_result.show({"status": "success", "exit_code": 0, "duration_seconds": 12} | report, results / "reports/summary.md", log)
        return capsys.readouterr().err
    return draw


def crash(name, kind="heap-buffer-overflow", **more):
    return {"rule_id": "crash-out-of-bounds", "title": "Program error: out-of-bounds", "severity": "high", "message": "", "occurrences": 1,
            "location": {"file": f"/w/{name}.c", "line_start": 7}, "logical_locations": [{"fully_qualified_name": name}],
            "evidence": {"file": f"raw/{name}.log"}, "raw": {"crash_type": kind}} | more


CAMPAIGN = {"crash_count": 3, "hang_count": 0, "exec_count": 604781, "duration_seconds": 21.05}
COMMAND = "docker run --rm -t " + " ".join(f"-v /a/long/folder/{number}:/folder/{number}:ro" for number in range(9))


def test_a_campaign_ends_with_its_bugs_and_the_whole_command(result):
    shown = plain(result(f"""# Fuzz Summary

- Target: app
- Stop reason: crash_found
- Duration: 21.05s
- Executions: 604,781 (28,000 per second)
- Crashes: 3
- Hangs: 0
- **Memory ran out:** the system ended 2 programs
- Seeds in/out: 4/24
- Something new: that has no short name yet

## Different bugs: 2

| Times | Problem |
| ----- | ------- |

## Replay the crashes

This runs each crash again:

```bash
{COMMAND}
```
""", [crash("read_name", occurrences=2), crash("run", "SEGV", rule_id="crash-bad-access")], campaign=CAMPAIGN))
    assert re.search(r"2 DIFFERENT BUGS FOUND +604,781 runs in 21 s", shown)
    assert re.search(r"✗ Heap buffer overflow +read_name.c:7  2 times\n    read_name  ·  raw/read_name.log\n  ✗ Bad access +run.c:7\n", shown)
    assert "! Memory ran out: the system ended 2 programs" in shown and "Runs     604,781 (28,000 per second)" in shown
    assert "Inputs   4 at the start, 24 at the end" in shown and "Something new: that has no short name yet" in shown
    assert "Hangs" not in shown and "Ended" not in shown and "| Times" not in shown
    assert f"\n{COMMAND}\n" in shown and shown.index("Results") < shown.index(COMMAND)


@pytest.mark.parametrize("rule", ["afl-crash", "libfuzzer-crash"])
def test_a_campaign_with_crashes_of_unknown_cause_does_not_count_its_bugs(result, rule):
    # AFL++ says only that an input crashes. Two known bugs are not all that three crashes can be.
    unknown = crash("a", rule_id=rule, title="AFL++ saved an input that crashes the target")
    shown = plain(result("""# Fuzz Summary

- Target: app

## Different bugs: 2, maybe more

Not listed here: 1 of the saved crashes, because no log says why they crash. Replay the crashes to see all of them.
""", [crash("read_name"), crash("run", "SEGV", rule_id="crash-bad-access"), unknown], campaign=CAMPAIGN))
    assert " 3 CRASHES FOUND " in shown and "DIFFERENT BUG" not in shown and "run.c:7" in shown
    assert "Not listed here: 1 of the saved crashes" in " ".join(shown.split())


@pytest.mark.parametrize("report, band", [
    ({"campaign": CAMPAIGN | {"crash_count": 1}}, "1 CRASH FOUND"),
    ({"campaign": CAMPAIGN | {"crash_count": 0, "hang_count": 2}}, "2 INPUTS DID NOT FINISH IN TIME"),
    ({"campaign": CAMPAIGN | {"crash_count": 0}}, "NO CRASH FOUND"),
    ({"campaign": CAMPAIGN | {"crash_count": 0, "exec_count": 0}}, "NOTHING RAN"),
    ({"campaign": CAMPAIGN, "status": "error", "exit_code": 1, "message": "engine \x1b[31mgone"}, "NO RESULT"),
])
def test_the_band_of_a_campaign(result, report, band):
    shown = result("# Fuzz Summary\n\n- Target: app\n", **report)
    assert f" {band} " in plain(shown) and "\x1b[31mgone" not in shown
    assert ("Log " in plain(shown)) == (band == "NO RESULT")


def test_the_band_of_a_campaign_fits_what_is_listed_below_it(result):
    campaign = CAMPAIGN | {"crash_count": 0}
    rejected = {"id": "campaign-input-crash-1", "rule_id": "campaign-input-crash", "severity": "high", "message": "It crashes.", "raw": {},
                "title": "An input of the earlier campaign crashes with this target"}
    for finding, band, color in ((rejected, "1 PROBLEM FOUND", 31), (rejected | {"severity": "medium"}, "NO CRASH, BUT 1 PROBLEM", 33)):
        shown = result("# Fuzz Summary\n", [finding], campaign=campaign | {"hang_count": 0})
        line = next(line for line in shown.splitlines() if band in line)
        assert str(color) in line and "earlier campaign crashes" in plain(shown)


def test_a_continued_campaign_counts_its_own_runs(result):
    shown = plain(result("# Fuzz Summary\n\n- Executions: 25,890\n", campaign=CAMPAIGN | {"crash_count": 0}))
    assert "25,890 runs in 21 s" in shown and "604,781" not in shown


def test_a_crash_without_a_report_says_so(result):
    finding = {"id": "1", "rule_id": "crash-unknown", "title": "Program error: unknown", "severity": "high", "message": "It ended.", "raw": {}}
    assert "✗ Crash without a report" in plain(result("# Fuzz Summary\n", [finding], campaign=CAMPAIGN))


def test_a_protocol_campaign_and_its_replay(result):
    finding = {"id": "failure-1", "rule_id": "protocol-check", "title": "Protocol check failed: internal error reply", "severity": "high",
               "message": "5 cases failed the check. Message set, changed field set.String3. This is a lead, not a confirmed bug.",
               "message_path": "set", "fields": ["set.String3"], "occurrences": 5,
               "logical_locations": [{"fully_qualified_name": "set"}, {"fully_qualified_name": "set:set.String3"}]}
    shown = plain(result("# Protocol Fuzzing Summary\n\n- Campaign script: app.py (sha256 0123)\n- Stop reason: disk\n", [finding],
                         campaign={"test_case_count": 1966}))
    assert re.search(r"1 FINDING +1,966 cases, after 12 s", shown) and "internal error reply   5 times" in shown and "set < set" not in shown
    assert "    5 cases failed the check. Message set, changed field set.String3.\n" in shown
    assert "Script   app.py\n" in shown and "Ended    disk\n" in shown
    table = "\n".join(qa_tools.markdown_table(("Result", "Came back", "Problem"), [("reproduced", "3 of 3", "It died"), ("not run", "not tried", "a|b")]))
    shown = plain(result(f"# Protocol Replay Summary\n\n- Findings of job: one\n\n## Findings replayed: 2\n\n{table}\n", [finding],
                         replay={"verdicts": {"reproduced": 1, "flaky": 0, "not_run": 1}}))
    assert "1 OF 2 FINDINGS CAME BACK" in shown and "reproduced  3 of 3  It died" in shown and "not run  not tried  a|b" in shown


SIGNAL = {"id": "crash-signal-1", "rule_id": "crash-bad-access", "title": "Program error: bad-access", "severity": "high", "occurrences": 1,
          "message": "The run on in ended with SIGSEGV.", "raw_source": "in"}
GONE = {"id": "target-unreachable", "rule_id": "protocol-target-unreachable", "title": "The target stopped accepting connections", "severity": "high",
        "occurrences": 1, "message": "The last case was case-0012."}


def test_no_finding_is_only_counted(result):
    """Not each has a report of a sanitizer or a message of a protocol."""
    shown = plain(result("# Protocol Fuzzing Summary\n\n## Findings: 1\n", [GONE], campaign={"test_case_count": 12}, target_unreachable=True))
    assert "THE TARGET STOPPED ANSWERING" in shown and "1 finding, 12 cases" in shown
    assert "✗ The target stopped accepting connections" in shown and "The last case was case-0012." in shown
    shown = plain(result("# Crash Triage\n\n- Signal: none\n", [SIGNAL], triage={"reproduction": {"status": "reproduced"}}))
    assert re.search(r"BAD ACCESS +reproduced", shown) and "ended with SIGSEGV" in shown and "Signal " not in shown
    late = {"rule_id": "replay-not-run", "title": "A replayed input could not be run", "severity": "medium", "message": "Exec format error: "}
    counts = {"case_count": 5, "reproduced_count": 0, "timeout_count": 0, "environment_error_count": 5, "not_reproduced_count": 0}
    shown = plain(result("# Replay Summary\n", [late | {"id": str(number)} for number in range(5)], replay=counts, status="error", exit_code=2))
    assert "5 INPUTS DID NOT RUN" in shown and re.search(r"! Could not be run +5 times\n +Exec format error", shown)


def test_a_slow_input_says_when_it_ended(result):
    counts = {"case_count": 2, "reproduced_count": 0, "timeout_count": 2, "environment_error_count": 2, "not_reproduced_count": 0}
    slow = {"rule_id": "replay-timeout", "title": "A replayed input did not finish in time", "severity": "medium", "message": "", "raw_source": "one"}
    for times, said in ([{}, {}], ""), ([{"waited_seconds": 15}, {}], ""), ([{"took_seconds": 1.4}, {"took_seconds": 3.1}], "one, one  ·  With more time it ended after 3.1 seconds"):
        rows = [slow | {"id": str(number), **({"input_time": {"allowed_seconds": 1, **time}} if time else {})} for number, time in enumerate(times)]   # An older SPT wrote none.
        shown = plain(result("# Replay Summary\n", rows, replay=counts, status="error", error_code="NO_INPUT_RAN", exit_code=2))
        assert re.search(r"! Did not finish in time +2 times\n +one, one", shown) and "2 INPUTS DID NOT FINISH IN TIME" in shown
        assert ("more time" in shown) == bool(said) and said in shown


def test_a_replay_that_broke_off_is_no_success(result, tmp_path, monkeypatch, capsys):
    counts = {"case_count": 3, "reproduced_count": 0, "timeout_count": 0, "environment_error_count": 0, "not_reproduced_count": 3}
    broken = {"status": "error", "exit_code": 1, "message": "[Errno 28] No space left on device"}
    shown = plain(result("# Replay Summary\n", replay=counts, **broken))
    assert "NO RESULT" in shown and "No space left" in shown and "NO INPUT CRASHED" not in shown
    shown = plain(result("# Replay Summary\n", [SIGNAL], replay=counts | {"reproduced_count": 1, "not_reproduced_count": 2}, **broken))
    assert "1 OF 3 INPUTS CRASHED" in shown and "No space left" in shown
    shown = plain(result("# Replay Summary\n", replay=counts, cancelled=True, **broken))
    assert "NO RESULT" in shown and "No space left" in shown and "STOPPED" not in shown and "before an input" not in shown
    # The step itself, when no one said that the last input had run.
    for ended, mark in ((True, "✓"), (False, "✗")):
        progress = qa_result.ReplayProgress()
        progress.replaying("app", 3, 2)
        progress.replayed(1.0, 2, 3, 0, 0, "third")
        if ended:
            progress.replay_ended(3, 3)
        progress.close()
        result_screen.SCREEN.finish()
        assert f"{mark} Run the inputs" in plain(capsys.readouterr().err)


@pytest.mark.parametrize("kind, campaign", [("Fuzz", CAMPAIGN | {"crash_count": 0}), ("Protocol Fuzzing", {"test_case_count": 12})])
def test_a_campaign_that_was_stopped_early_is_not_green(result, monkeypatch, kind, campaign):
    bands = []
    monkeypatch.setattr(qa_result, "band", lambda role, *_: bands.append(role))
    for line in ("- **Stopped early:** by Ctrl+C or a stop signal, after 12 of 600 s", "- Stopped by Ctrl+C or a stop signal, after 0:12"):
        result(f"# {kind} Summary\n\n- Target: app\n{line}\n", campaign=campaign, cancelled=True)
    assert bands == ["warn", "good"]
    # The engine or SPT ended it.
    for more in ({"ended_early": True}, {"recording": {"campaign_stopped": True}}, {"ended_early": False, "recording": {"campaign_stopped": False}}):
        result(f"# {kind} Summary\n\n- Target: app\n", campaign=campaign | more)
    assert bands[2:] == ["warn", "warn", "good"]


def test_an_error_does_not_hide_what_was_found_before(result):
    shown = plain(result("", [SIGNAL], status="error", exit_code=1, message="it broke"))
    assert "ENDED WITH AN ERROR" in shown and "it broke" in shown and "Bad access" in shown and "NO RESULT" not in shown


def test_the_bar_fits_and_needs_no_colors(monkeypatch, capsys):
    monkeypatch.setattr(ui, "rich", lambda _stream=None: True)
    monkeypatch.setenv("COLUMNS", "40")
    monkeypatch.setattr(qa_result, "paint", lambda text, *_: text)
    qa_result.shares(((7, "bad", "crashed"), (2, "warn", "did not finish"), (0, "warn", "did not run"), (9, "good", "did not crash")))
    bar, *words, last = capsys.readouterr().err.splitlines()
    assert re.fullmatch("  █+▓+▒+", bar) and [word.strip()[2:] for word in words] == ["7 crashed", "2 did not finish", "9 did not crash"]
    assert last == "" and all(ui.cells(line) <= 38 for line in (bar, *words))


def test_a_closed_stdout_does_not_cost_the_job(tmp_path):
    (tmp_path / "cases").mkdir()
    (tmp_path / "out").mkdir()
    (tmp_path / "target").write_text(TARGET)
    (tmp_path / "target").chmod(0o755)
    (tmp_path / "cases/fine").write_text("x")
    run = subprocess.run(["sh", "-c", 'exec "$@" >&-', "sh", sys.executable, str(ROOT / "commands/qa_native.py"), "replay", "--target", "target",
                    "--cases", "cases", "--workspace", str(tmp_path), "--artifacts-dir", str(tmp_path / "out")],
                   env={**os.environ, "JOB_ID": "job"}, capture_output=True, timeout=60)
    assert run.returncode == 0 and "# Replay Summary" in run.stderr.decode()
    assert jobs.report(tmp_path / "out/job-report.json")["replay"]["not_reproduced_count"] == 1


def test_what_a_signal_handler_said_is_waited_for():
    terminal = result_screen.Terminal()
    terminal.thread = object()
    terminal.ask("Stopping")
    assert terminal.busy()


@pytest.mark.parametrize("fault", [ValueError, ZeroDivisionError, RecursionError])
def test_a_result_that_cannot_be_drawn_is_still_said(tmp_path, monkeypatch, capsys, fault):
    def broken(*_, **__):
        raise fault
    monkeypatch.setattr(qa_result, "show", broken)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(qa_result, "wanted", lambda: True)
    (tmp_path / "summary.md").write_text("# Fuzz Summary\n\n- Target: app\n")
    qa_tools.print_result({"status": "success"}, tmp_path / "summary.md", "")
    said = capsys.readouterr()
    assert "could not show the result" in said.err and "- Target: app" in said.out


def test_each_line_of_a_summary_has_a_place():
    """A line that nobody thought of is shown whole. These are the ones that the jobs write today."""
    names = set()
    for name in ("qa_tools.py", "qa_protocol.py", "qa_protocol_replay.py"):
        names |= set(re.findall(r'f?"- ([A-Z][^:{}"*]+?)(?: \([^"]*?\))?: ', (ROOT / "commands" / name).read_text(encoding="utf-8")))
    known = [name for name in names if not any(name.startswith(start) for start in qa_result.FACTS)]
    assert len(names) > 30 and set(known) <= {"Status", "Total inputs", "Of these, from job"}, known


def test_a_crash_that_afl_took_for_a_hang_says_both():
    finding = {"id": "x", "rule_id": "crash-huge-allocation", "title": "Huge memory request", "severity": "high", "message": "m", "occurrences": 1,
               "evidence": {"file": "raw/a.log"}, "raw": {"requested_bytes": 1610612736, "engine_report": {"kind": "hang", "process": "core-02", "build": "plain"}}}
    assert qa_result.problem(finding).more[-2:] == ["It asked for 1,610,612,736 bytes", "AFL++ saved it as a hang in the plain build"]
