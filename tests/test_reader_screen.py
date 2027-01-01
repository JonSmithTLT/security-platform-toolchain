"""What a person sees of analyze, run-script and export-verbose in a terminal."""

import json
import os
import re
import signal
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import facts, screen, verbose_export  # isort: skip
import result_screen
import terminal_ui as ui

ERROR = "ERROR REPORT SCRIPT ERROR:  (HeadlessAnalyzer) java.lang.IllegalStateException: on purpose\n\tat Probe.run(Probe.java:3)\n"


@pytest.fixture
def made(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(verbose_export.runtime, "build_id", lambda: "b" * 64)
    # Without the thread, only what a test asks for is drawn.
    monkeypatch.setattr(threading.Thread, "start", lambda _self: None)
    monkeypatch.setattr(threading.Thread, "join", lambda _self: None)
    monkeypatch.setattr(result_screen.atexit, "register", lambda _function: None)
    (tmp_path / "raw").mkdir()

    def make(task="analyze", log="", **options):
        (tmp_path / "raw/analyzeHeadless.log").write_text(log, encoding="utf-8")
        args = {"task": task, "file": Path("/sample/app"), "path": None, "revision": None, "heap_mb": 4096, "no_analysis": False,
                "output": tmp_path, "timeout_seconds": 0, "analysis_seconds": 0, "total_seconds": 0, "post_script": "Probe.java",
                "project_dir": None, "project_name": "spt", "kinds": "all", "no_sqlite": False} | options
        found = screen.GhidraScreen(SimpleNamespace(**args))
        found.start()
        return found

    make.read = lambda: re.sub(r"[ ]+", " ", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\].*?\x07", "", capsys.readouterr().err))
    before = [(number, signal.getsignal(number)) for number in (signal.SIGINT, signal.SIGTERM)]
    yield make
    for number, handler in before:
        signal.signal(number, handler)


WRITTEN = {"state": "done", "file": "export.sqlite", "message": None, "old_file": False, "moved": None}
CHECKED = {"state": "done", "verdict": "nothing_found", "headline": "No gap found in what this check can see.", "findings": [], "worst": [],
           "functions": {"good": 9, "partial": 0, "unusable": 0, "none": 0, "timed_out": 0, "error": 0}, "report": "check.json"}


def beat(phase, name, progress=None, **more):
    step = {"name": name, "detail": None, "done": None, "total": None, "percent": None, "functions_found": None, "step_seconds": 0, "text": ""}
    return {"phase": phase, "progress": progress, "step": step | more}


def program(**more):
    return {"program": {"name": "app", "processor": "x86", "function_count": 12, "analysis": "enabled", "analysis_cut_by": None} | more,
            "project_state": "fresh_headless_analysis", "post_script": "Probe.java"}


def test_the_whole_analysis_is_told_with_its_basis(made):
    shown = made("export-verbose")
    before = {"export": "old", "program": "app", "same_name": True, "seconds": 4000, "seconds_left": 2400}
    whole = {"steps_ran": 16, "steps_waiting": 20, "slowest": [{"name": "Stack", "seconds": 130}, {"name": "Strings", "seconds": 2}],
             "estimate": before}
    shown.show(beat("analysis", "analyze", detail="Stack", analysis=whole))
    assert shown.progress.below[1:4] == [
        "16 steps done, 20 to go. Ghidra can still add some", "Slowest so far: Stack 2:10",
        "An earlier export of this name took 1:06:40 for this step. By that, about 40 minutes left"]
    late = {**before, "same_name": False, "program": "other", "seconds_left": None}
    shown.show(beat("analysis", "analyze", detail="Stack", stopping=True, analysis={**whole, "estimate": late}))
    assert shown.progress.below[3].startswith("An export of other, of about the same size, took") and "nobody knows" in shown.progress.below[3]
    assert shown.progress.below[4].startswith("Stopping:") and "again ends it at once" in shown.progress.below[5]
    # A full disk keeps Ghidra from saving, and only a person can make room.
    shown.show(beat("analysis", "room", stopping=True))
    assert shown.progress.below[-2].startswith("Stopping: Ghidra waits for room") and "again ends it at once" in shown.progress.below[-1]
    for name in ("save", "again"):
        shown.show(beat("analysis", name))
        assert shown.progress.below[-1].startswith("Ctrl+C is safe now")


def test_the_steps_of_an_export(made):
    shown = made("export-verbose")
    assert shown.progress.plan[:3] == ["Load the program into Ghidra", "Analyze the program", "Save Ghidra's analysis"]
    shown.show(beat("analysis", "analyze", detail="Stack\x1b[31m", percent=25, done=5, total=20, functions_found=1234, step_seconds=70))
    # The count of one part would look like that of the whole analysis.
    assert shown.progress.text == "1,234 functions"
    assert shown.progress.below[0].startswith("Stack") and shown.progress.below[0].endswith(", 25 % of this part, for 1:10")
    assert shown.progress.below[1:] == ["No time limit", "Ctrl+C saves what is done, and --resume goes on with it"] and "\x1b" not in shown.progress.below[0]
    shown.show(beat("analysis", "room", detail="3 GiB", text="the disk is too full"))
    assert (shown.progress.name, shown.progress.text) == ("Analyze the program", "waiting for room on the disk")
    assert shown.progress.below[0] == "The disk is too full"
    totals = {"totals": {"function": 5000, "string": 10}}
    shown.show(beat("export", "list"))
    shown.show(beat("export", "records", totals, detail="string", done=3, total=10))
    assert (shown.progress.name, shown.progress.text) == ("Save memory, types, strings, globals", "3 of 10 strings")
    shown.show(beat("export", "records", totals, detail="function", done=1200, total=5000))
    assert (shown.progress.name, shown.progress.text) == ("Decompile the functions", "1,200 of 5,000")
    assert shown.progress.below == ["Ctrl+C is safe now: the same command with --resume goes on from here"]
    shown.show(beat("checking", "check", done=10, total=5010))
    text = made.read()
    # Each has its own count, and not that of the last look.
    for line in ("Count what to export 5,010 items", "Save memory, types, strings, globals 10 records", "Decompile the functions 5,000 functions"):
        assert line in text
    # Between two looks a small program has gone through several steps.
    assert [name for name in dict.fromkeys(shown.names.values()) if re.search(rf"[✓+] {name}", text)] == [
        "Analyze the program", "Save Ghidra's analysis", "Add what the analysis missed", "Open the saved analysis", "Count what to export",
        "Save memory, types, strings, globals", "Decompile the functions"]


def test_what_the_export_adds_is_one_step_that_can_be_stopped(made):
    shown = made("export-verbose")
    shown.show(beat("analysis", "save"))
    for name, more, text in (("duplicate", {}, ""), ("added", {}, ""), ("switches", {"done": 81, "total": 153}, "81 of 153 functions"),
                             ("analyze", {"detail": "Stack"}, "analyzing it"), ("save", {}, "saving it")):
        shown.show(beat("analysis", name, **more))
        assert (shown.progress.name, shown.progress.text) == ("Add what the analysis missed", text)
        assert shown.progress.below[-1].startswith("Ctrl+C is safe now")
    shown.show(beat("export", "open"))
    assert shown.progress.name == "Open the saved analysis" and "--timeout" not in "".join(shown.progress.below)
    assert "failed" not in made.read() and shown.progress.plan[0] == "Count what to export"
    shown = made("export-verbose")
    shown.show(beat("analysis", "switches", done=1, total=2))
    shown.missed("switches")
    shown.show(beat("export", "open"))
    assert re.search(r"Add what the analysis missed failed", made.read())


def test_a_run_that_goes_on_shows_only_its_own_steps(made):
    shown = made("export-verbose", kinds="functions")
    shown.show(beat("export", "open"))
    assert shown.progress.plan == ["Count what to export", "Decompile the functions", "Check the saved files for damage", "Look for missing or bad code", "Write the SQLite file"] and "Analyze" not in made.read()


def test_a_second_analysis_has_its_own_name(made):
    shown = made()
    for name in ("import", "analyze", "script", "analyze", "script"):
        shown.show(beat("analysis", name))
    assert re.findall(r"[✓+] (.*?) \d", made.read()) == [
        "Load the program into Ghidra", "Analyze the program", "Add missed functions", "Analyze what was added"]


def test_time_limits_are_told(made):
    shown = made(timeout_seconds=7200)
    shown.show(beat("analysis", "analyze"))
    assert shown.progress.below == [f"After {verbose_export.span(7200)} (--timeout) it goes on with what it has", "Ctrl+C loses this work"]
    shown = made("export-verbose", total_seconds=7200)
    shown.show(beat("export", "open"))
    assert shown.progress.below[2] == f"It stops by itself after {verbose_export.span(7200)} (--timeout)"
    # The limit is only for the analysis, and it ends nothing else.
    for step, options in (("script", {}), ("import", {"no_analysis": True})):
        shown = made(timeout_seconds=7200, **options)
        shown.show(beat("analysis", step))
        assert shown.progress.below == ["Ctrl+C loses this work"]


def test_the_result_of_an_analysis(made):
    made().succeeded(program())
    shown = made.read()
    assert "ANALYZED 12 functions" in shown and "for the processor x86" in shown and "GHIDRA ANALYSIS" in shown
    made(no_analysis=True).succeeded(program(analysis="disabled"))
    assert "READ, NOT ANALYZED" in made.read()
    for cut_by, option in (("memory", "--heap-mb"), ("time", "--timeout")):
        made(timeout_seconds=60).succeeded(program(analysis_cut_by=cut_by))
        shown = made.read()
        assert "ANALYSIS CUT SHORT" in shown and option in shown and " ANALYZED" not in shown


def test_what_a_script_printed(made):
    log = "INFO  Other.java> no (GhidraScript)  \n" + "".join(f"INFO  Probe.java> line {n}\x1b[2J (GhidraScript)  \n" for n in range(10))
    made("run-script", log).succeeded(program())
    shown = made.read()
    assert "SCRIPT RAN" in shown and "Run Probe.java" in shown and "the last 8 lines" in shown
    assert "line 9" in shown and "line 2" in shown and "line 1\n" not in shown and " no" not in shown.partition("printed")[2]
    # print and println with several lines have no name of the script, and System.out has nothing of Ghidra.
    log = ("INFO  Early.java> no (GhidraScript)  \nINFO  SCRIPT: /tmp/x/Probe.java (HeadlessAnalyzer)  \nINFO  a part (GhidraScript)  \n"
           "INFO  Probe.java> first\nsecond) (GhidraScript)  \nINFO  of the loader\nno (AutoAnalysisManager)  \n   from Java   itself\n"
           "INFO  REPORT: Import succeeded (HeadlessAnalyzer)  \nno\n")
    made("run-script", log).succeeded(program())
    printed = made.read().partition("What the script printed")[2]
    assert re.findall(r"^ [│|] (.*)$", printed, re.MULTILINE) == ["a part", "first", "second)", "from Java itself"]
    # A line of spaces, as a script for a table can print, takes no time.
    before = time.monotonic()
    made("run-script", "INFO  SCRIPT: /tmp/x/Probe.java (HeadlessAnalyzer)\nINFO  Probe.java> " + " " * 3_000_000 + "x (GhidraScript)\n").succeeded(program())
    assert time.monotonic() - before < 5 and "SCRIPT RAN" in made.read()
    made("run-script").succeeded(program())
    assert re.search(r"What the script printed\n . nothing\n", made.read())


@pytest.mark.parametrize("log, lines", [
    (ERROR, ["java.lang.IllegalStateException: on purpose", "at Probe.run(Probe.java:3)"]),
    ("Probe.java:3: error: missing ;\n" * 2 + ERROR, ["Probe.java:3: error: missing ;"]),
    ("", [])])
def test_why_a_script_failed(made, log, lines):
    shown = made("run-script", log)
    shown.show(beat("analysis", "import"))
    shown.failed({"code": "BATCH_FAILED", "message": "a Ghidra script failed; see the log"})
    text = made.read()
    assert "SCRIPT FAILED" in text and "A Ghidra script failed; see the log." in text and "raw/analyzeHeadless.log" in text
    assert re.findall(r"^ [│|] (.*)$", text, re.MULTILINE) == lines
    assert bool(re.search(r"[✗x] Run Probe.java", text)) == bool(lines)


def test_a_stop_is_not_a_failure(made):
    for code, message, band in (("STOPPED", "stopped by a signal", "STOPPED"), ("TIME_LIMIT", "late", "TIME LIMIT REACHED"),
                                ("BATCH_FAILED", "Ghidra analysis interrupted", "STOPPED")):
        made("export-verbose").failed({"code": code, "message": message})
        shown = made.read()
        assert f"\n {band} " in shown and "NOT FINISHED" not in shown


def test_an_export_with_gaps_is_not_green(made, tmp_path):
    counts = {"function": {"total": 9, "complete": 7, "timed_out": 1, "error": 1}, "string": {"total": 0, "complete": 0, "timed_out": 0, "error": 0}}
    manifest = {"derived": [], "derived_errors": [{"kind": "global_access"}], "timeouts": [{"name": "slow", "id": "1", "kind": "function"}],
                "errors": [{"name": None, "id": "function:2", "kind": "function"}], "analysis": {"cut_by": "time"}, "identity": {"analysis_seconds": 60}, "decompile_errors": [], "untrusted_c": [], "runs": [{}]}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    result = {"output": str(tmp_path), "counts": counts, "timeouts": 1, "errors": 1, "decompile_errors": 2, "analysis_timed_out": True, "fill_gaps": None, "retry_error": None, "unusable_c": 0, "partial_c": 0, "unchecked_c": 0, "check": CHECKED, "sqlite": WRITTEN}
    made("export-verbose").succeeded(result)
    shown = made.read()
    assert "EXPORTED, WITH GAPS 9 records" in shown and "2 without a result" in shown
    for text in ("ran out of time: slow", "failed: function:2", "2 functions have no decompiled C", "--analysis-timeout", "uses of global fields"):
        assert text in shown
    assert "Fill the gaps" not in shown and "Another try" not in shown
    (tmp_path / "project").mkdir()
    made("export-verbose").succeeded(result)
    assert "Another try would not help" in made.read()
    (tmp_path / "manifest.json").unlink()
    made("export-verbose").succeeded(result)
    assert "could not show the result" in made.read()


FILL = ["export-verbose", "--output", "/artifacts/a folder", "--fill-gaps", "--function-timeout", "25m", "--heap-mb", "12288"]


def export(**more):
    return {"counts": {"function": {"total": 9, "complete": 9, "timed_out": 0, "error": 0}}, "timeouts": 0, "errors": 0, "decompile_errors": 0,
            "analysis_timed_out": False, "fill_gaps": None, "retry_error": None, "unusable_c": 0, "partial_c": 0, "unchecked_c": 0, "check": CHECKED, "sqlite": WRITTEN} | more


def test_the_command_that_fills_the_gaps_stays_whole(made, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "44")
    manifest = {"derived": [], "derived_errors": [], "timeouts": [], "errors": [], "decompile_errors": [{"id": "1", "name": "f"}], "untrusted_c": [], "runs": [{}]}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    shown = made("export-verbose")
    capsys.readouterr()
    shown.succeeded(export(output=str(tmp_path), decompile_errors=1, fill_gaps=FILL))
    text = made.read()
    # Without its C a function has a gap too.
    assert "WITH GAPS" in text and "Fill the gaps" in text
    assert "\nexport-verbose --output '/artifacts/a folder' --fill-gaps --function-timeout 25m --heap-mb 12288\n" in text
    assert text.index("Results") < text.index("Fill the gaps") and "project/" in text


def test_a_run_that_fills_gaps_has_its_own_steps_and_result(made, tmp_path, monkeypatch):
    again = {"items": 12, "filled": 9, "timed_out": 2, "out_of_memory": 1, "limit_seconds": 60}
    manifest = {"program": {"file_name": "big\x1b[31m.so"}, "identity": {"analysis": "enabled", "kinds": ["function", "string"]}, "derived": [],
                "derived_errors": [], "timeouts": [{"name": f"f{n}", "id": str(n), "kind": "function"} for n in range(7)], "errors": [], "decompile_errors": [], "untrusted_c": [], "runs": [{}, {"gaps": again}]}
    monkeypatch.setattr(screen.gaps, "_read", lambda path: json.loads(path.read_text()))
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    before = manifest | {"timeouts": [{"name": f"f{n}", "id": str(n), "kind": "function"} for n in range(17)], "runs": [{}]}
    (tmp_path / "manifest.json").write_text(json.dumps(before))
    shown = made("export-verbose", file=None, fill_gaps=True)
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    assert shown.progress.plan[0] == "Open the saved analysis" and not any(name.endswith("globals") for name in shown.progress.plan)
    shown.show(beat("export", "records", {"totals": {"function": 12}}, detail="function", done=1, total=12))
    assert shown.progress.below[-1] == "Ctrl+C is safe now: the same command goes on from here"
    shown.succeeded(export(output=str(tmp_path), timeouts=7, fill_gaps=FILL))
    text = made.read()
    # The folder that the end speaks of stands below it, and nobody here knows which one the search server reads.
    assert "if the folder below is inside" in " ".join(text.split()) and "spt-exports" not in text
    assert text.index("Agents can ask") < text.rindex(str(tmp_path)[:20])
    assert "only what is missing" in text and "big" in text and "Analyze the program" not in text
    assert "10 OF 17 GAPS FILLED" in text and "5 items were not tried, because" in text and "Decompile the functions 12" not in text
    assert "Of 12 items that were tried, 9 came out better. 2 ran out of time and 1 ran out of memory" in " ".join(text.split()) and "f4 and 2 more" in text
    (tmp_path / "manifest.json").write_text(json.dumps(manifest | {"timeouts": [], "runs": [{"gaps": again | {"filled": 12}}]}))
    made("export-verbose", file=None, fill_gaps=True).succeeded(export(output=str(tmp_path)))
    assert "GAPS FILLED 9 records" in made.read()
    manifest["identity"]["kinds"] = ["memory", "data_type", "string", "global", "function"]
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    assert made("export-verbose", file=None, fill_gaps=True).progress.plan[-3] == "Work out who uses what they point to"
    made("export-verbose", file=None, fill_gaps=True).failed({"code": "ALREADY_COMPLETE", "message": "this export has no gaps to fill"})
    text = made.read()
    assert "NOTHING TO FILL" in text and "NOT FILLED" not in text
    made("export-verbose").failed({"code": "ALREADY_COMPLETE", "message": "this export is already complete"})
    text = made.read()
    assert "ALREADY COMPLETE" in text and "NOT FINISHED" not in text
    assert made("export-verbose", kinds="functions, globals").progress.plan[-3] == "Work out who uses what they point to"
    # What refuses the run says why, and not this screen.
    (tmp_path / "manifest.json").unlink()
    made("export-verbose", file=None, fill_gaps=True).failed({"code": "INVALID_CHECKPOINT", "message": "no manifest"})
    text = made.read()
    assert "GAPS NOT FILLED" in text and "No manifest." in text


def test_c_that_cannot_be_used_is_never_a_plain_success(made, tmp_path, monkeypatch):
    poor = [{"id": str(n), "name": f"f{n}\x1b[31m", "grade": "unusable", "reasons": ["blank", "new_reason"], "lost": 1.0} for n in range(7)]
    manifest = {"derived": [], "derived_errors": [], "timeouts": [], "errors": [], "decompile_errors": [], "runs": [{}], "untrusted_c": poor}

    def shown(**more):
        (tmp_path / "manifest.json").write_text(json.dumps(manifest | {"untrusted_c": more.pop("untrusted", poor)}))
        made("export-verbose").succeeded(export(output=str(tmp_path), **more))
        text = made.read()
        assert "could not show" not in text
        return text
    (tmp_path / "project").mkdir()
    # With the check, its count and names stand there: it finds more than one record can show.
    counts = CHECKED["functions"] | {"unusable": 2, "partial": 1}
    lost = [{"name": "cut\x1b[31m", "grade": "unusable", "reasons": ["cut_short"], "missing_bytes": 596, "missing_from": "00101eb9"}]
    text = shown(untrusted=[], check=CHECKED | {"verdict": "gaps", "functions": counts, "worst": lost})
    assert "EXPORTED, SOME C IS UNUSABLE 9 records" in text and "2 without usable C" in text and "596 bytes from 00101eb9" in " ".join(text.split())
    assert "\x1b[31m" not in text and "spt-verbose.gpr" in text
    monkeypatch.setitem(CHECKED, "state", "failed")
    text = shown(unusable_c=7)
    assert "EXPORTED, SOME C IS UNUSABLE 9 records" in text and "7 without usable C" in text and "WITH GAPS" not in text
    assert "The C of 7 functions is blank" in text and "f4" in text and "f5" not in text and "And 2 more." in text and "\x1b[31m" not in text
    assert "the C is blank, but the function has code; new_reason." in text and "spt-verbose.gpr" in text and "Another try would not" not in text
    # More time can help this one, so it is a gap too.
    text = shown(unusable_c=1, untrusted=[poor[0] | {"limit_seconds": 1}], fill_gaps=FILL)
    assert "EXPORTED, WITH GAPS" in text and "1 without usable C" in text and "Fill the gaps" in text
    text = shown(partial_c=3, untrusted=[poor[0] | {"grade": "partial"}])
    assert "EXPORTED 9 records" in text and "The C of 3 functions leaves something out" in text and "untrusted_c" in text
    text = shown(unchecked_c=1, untrusted=[poor[0] | {"grade": "unknown"}])
    assert "The C of 1 function could not be checked" in text


def test_retry_slow_has_steps_and_a_line_of_its_own(made, tmp_path):
    counts = {"function": {"total": 9, "complete": 8, "timed_out": 1, "error": 0}}
    manifest = {"derived": [], "derived_errors": [], "timeouts": [{"name": "f", "id": "1", "kind": "function"}], "errors": [], "decompile_errors": [],
                "untrusted_c": [], "runs": [{}, {"gaps": {"items": 3, "filled": 2, "timed_out": 1, "out_of_memory": 0, "limit_seconds": 600.0}}]}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    totals = {"totals": {"function": 9}}
    shown = made("export-verbose")
    shown.show(beat("export", "records", totals, detail="function", done=9, total=9))
    shown.show(beat("checking", "pointer_access"))
    shown.pending = True
    shown.show(beat("checking", "verdict"))
    assert shown.progress.below == ["The export is complete. Ctrl+C skips this check, the SQLite file and --retry-slow"]
    shown.pending = False
    shown.retry(3, 600.0)
    assert shown.progress.plan == ["Open the saved analysis", "Try 3 slow items again", "Check the saved files for damage again",
                                   "Work out who uses each global again", "Work out who uses what they point to again",
                                   "Look for missing or bad code again", "Write the SQLite file again"]
    shown.show(beat("export", "open"))
    shown.show(beat("export", "list", detail="function"))
    shown.show(beat("export", "records", totals, detail="function", done=1, total=3))
    assert shown.progress.name == "Try 3 slow items again" and shown.progress.below[0] == "Each gets up to 10 minutes (--retry-slow)"
    assert "the export is complete without this" in shown.progress.below[1]
    shown.show(beat("checking", "check", done=1, total=9))
    assert shown.progress.name == "Check the saved files for damage again"
    assert shown.progress.below == ["Ctrl+C is safe now: --fill-gaps goes on from here"]
    shown.show(beat("checking", "verdict"))
    assert shown.progress.name == "Look for missing or bad code again" and shown.progress.below == ["The export is complete. Ctrl+C skips this check and the SQLite file"]
    shown.succeeded(export(output=str(tmp_path), counts=counts, timeouts=1, fill_gaps=FILL))
    text = " ".join(made.read().split())
    assert "EXPORTED, WITH GAPS 9 records" in text and "could not show" not in text and "Fill the gaps" in text
    assert "3 items ran out of time and got 10 minutes each. 2 came out better, 1 ran out of time again." in text
    shown = made("export-verbose")
    shown.retry(3, 600.0)
    shown.show(beat("export", "open"))
    shown.retry_failed()
    assert shown.progress.name == "Open the saved analysis"
    shown.succeeded(export(output=str(tmp_path), counts=counts, timeouts=1, retry_error={"code": "EXPORT_FAILED", "message": "Ghidra did not finish"}))
    text = " ".join(made.read().split())
    assert "Open the saved analysis failed" in text and "slow item" not in text.rpartition("Open the saved analysis failed")[2]
    assert "The other try of --retry-slow did not end: Ghidra did not finish." in text and "came out better" not in text


def test_a_retry_that_fails_before_its_first_step_blames_no_step_that_was_good(made, tmp_path):
    shown = made("export-verbose")
    shown.show(beat("checking", "pointer_access"))
    shown.retry(3, 600.0)
    shown.retry_failed()
    assert shown.progress.name == "Open the saved analysis" and shown.progress.wrong
    assert "Work out who uses what they point to failed" not in made.read()


def test_a_gap_that_another_try_left_as_poor_is_not_filled(made, tmp_path, monkeypatch):
    monkeypatch.setattr(screen.gaps, "_read", lambda path: json.loads(path.read_text()))
    poor = {"id": "1", "name": "f", "grade": "unusable", "reasons": ["blank"], "lost": 1.0}
    manifest = {"program": {"file_name": "app"}, "identity": {"analysis": "enabled", "kinds": ["function"]}, "derived": [], "derived_errors": [],
                "timeouts": [], "errors": [], "decompile_errors": [], "runs": [{"gaps": {"items": 2, "filled": 1, "timed_out": 0, "out_of_memory": 0}}]}
    late = {"timeouts": [{"id": "2", "name": "g", "kind": "function"}]}

    def filled(before, after, **more):
        (tmp_path / "manifest.json").write_text(json.dumps(manifest | {"untrusted_c": []} | before))
        shown = made("export-verbose", file=None, fill_gaps=True)
        (tmp_path / "manifest.json").write_text(json.dumps(manifest | {"untrusted_c": after}))
        shown.succeeded(export(output=str(tmp_path), **more))
        return made.read()
    # It had all the time it needed now, so it is no longer a gap, but its C is as poor as before.
    for grade, reason, more in (("unusable", "blank", {"unusable_c": 1}), ("partial", "no_memory_uses", {"partial_c": 1})):
        item = poor | {"grade": grade, "reasons": [reason]}
        assert "1 OF 2 GAPS FILLED" in filled(late | {"untrusted_c": [item | {"limit_seconds": 60}]}, [item], **more)
        assert "0 OF 1 GAP FILLED" in filled({"untrusted_c": [item | {"limit_seconds": 60}]}, [item], **more)
    # Nobody knows whether this one is better. The next one has C now, which it did not have.
    assert "0 OF 1 GAP FILLED" in filled(late, [poor | {"id": "2", "grade": "unknown"}], unchecked_c=1)
    assert " GAPS FILLED" in filled(late, [poor | {"id": "2", "grade": "partial", "reasons": ["no_memory_uses"]}], partial_c=1)
    text = filled(late, [])
    assert " GAPS FILLED 9 records" in text and " OF " not in text


@pytest.mark.parametrize("kept,says", [({"untrusted_c": []}, None), ({"untrusted_c": [{"grade": "partial", "reasons": []}]}, None),
                                       ({"untrusted_c": [{"grade": "unusable"}]}, "The C of 1 function is blank"),
                                       ({"untrusted_c": [{"grade": "unknown", "reasons": []}]}, "It is not known"), ({}, "It is not known"),
                                       ({"untrusted_c": [], "decompile_errors": [{"id": "1"}]}, "1 item is still a gap"),
                                       ({"untrusted_c": [], "analysis": {"timed_out": True}}, "analysis was cut"),
                                       ({"untrusted_c": [], "derived_errors": [{"kind": "global_access"}]}, "Missing: uses of global fields"),
                                       ({"untrusted_c": [], "derived_errors": [{"kind": "found_by_reader"}]}, "Missing: the functions that Ghidra leaves out"),
                                       ({"untrusted_c": [], "derived_errors": None}, "manifest.json is damaged"),
                                       (None, "manifest.json is damaged It is not known"),
                                       ({"untrusted_c": [], "errors": [{"kind": "string", "id": "1"}], "derived_errors": None}, "1 item is still a gap manifest.json is damaged")])
def test_a_complete_export_still_says_which_c_is_poor(made, tmp_path, monkeypatch, kept, says):
    bands = []
    monkeypatch.setattr(screen, "band", lambda role, *_: bands.append(role))
    (tmp_path / "manifest.json").write_text('{"timeouts": [' if kept is None else json.dumps(
        {"timeouts": [], "errors": [], "decompile_errors": [], "derived_errors": [], "analysis": {"timed_out": False}} | kept))
    (tmp_path / "check.json").write_text(json.dumps(CHECKED))
    made("export-verbose").failed({"code": "ALREADY_COMPLETE", "message": "this export is already complete"})
    text = made.read()
    assert bands == ["warn" if says else "good"]
    every = ("manifest.json is damaged", "The C of 1 function is blank", "It is not known", "is still a gap", "analysis was cut", "Missing: uses of global fields", "Missing: the functions that Ghidra leaves out")
    assert [words for words in every if words in text] == [words for words in every if says and words in says]


@pytest.mark.parametrize("verdict, role, says", [("nothing_found", "good", "EXPORTED 9"), ("doubts", "warn", "EXPORTED, WITH DOUBTS"), ("gaps", "warn", "EXPORTED, WITH GAPS"),
                                                 ("damaged", "bad", "EXPORTED, BUT DAMAGED"), (None, "warn", "EXPORTED, NOT CHECKED")])
def test_the_end_of_an_export_has_the_verdict_of_the_check(made, tmp_path, monkeypatch, verdict, role, says):
    manifest = {"program": {"file_name": "app"}, "derived": [], "derived_errors": [], "timeouts": [], "errors": [], "decompile_errors": [], "untrusted_c": [], "runs": [{}],
                "analysis": {"timed_out": False}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    bands, band = [], screen.band
    monkeypatch.setattr(screen, "band", lambda *what: bands.append(what[0]) or band(*what))
    level = verdict if verdict in ("damaged", "gaps", "doubts") else "doubts"
    check = CHECKED | {"verdict": verdict, "headline": "The headline.", "findings": [{"level": level, "code": "x", "count": 1, "text": "A finding."}]}
    made("export-verbose").succeeded(export(output=str(tmp_path), check=check))
    text = made.read()
    assert bands == [role] and says in text and "The headline." in text and "A finding." in text
    # Whoever starts the same command again reads the same.
    (tmp_path / "check.json").write_text(json.dumps(check))
    made("export-verbose").failed({"code": "ALREADY_COMPLETE", "message": "this export is already complete"})
    assert "The headline." in made.read() and bands[1] == ("good" if verdict == "nothing_found" else "warn")
    (tmp_path / "check.json").write_text("[]")
    made("export-verbose").failed({"code": "ALREADY_COMPLETE", "message": "this export is already complete"})
    assert "Nobody knows yet" in made.read() and bands[2] == "warn"
    # The message of the real command has it already.
    made("export-verbose").failed({"code": "ALREADY_COMPLETE", "message": "this export is already complete. " + screen.verbose_export.last_headline(tmp_path)})
    text = made.read()
    assert text.count("Nobody knows yet") == 1 and "on it.." not in text


@pytest.mark.parametrize("verdict, says", [("nothing_found", "GAPS FILLED 9"), ("doubts", "GAPS FILLED 9"), ("gaps", "GAPS FILLED, OTHERS ARE LEFT 9"),
                                           (None, "GAPS FILLED, NOT CHECKED 9")])
def test_filled_gaps_do_not_hide_what_the_check_finds(made, tmp_path, verdict, says):
    run = {"gaps": {"items": 1, "filled": 1, "timed_out": 0, "out_of_memory": 0, "limit_seconds": 120}}
    (tmp_path / "manifest.json").write_text(json.dumps({
        "derived": [], "derived_errors": [], "timeouts": [], "errors": [], "decompile_errors": [], "untrusted_c": [], "runs": [run]}))
    check = CHECKED | {"verdict": verdict, "state": "done" if verdict else "stopped"}
    made("export-verbose", file=None, fill_gaps=True).succeeded(export(output=str(tmp_path), check=check))
    assert says in made.read()
    # An analysis that was cut has gaps of its own, and hides none of this.
    made("export-verbose", file=None, fill_gaps=True).succeeded(export(output=str(tmp_path), check=check, analysis_timed_out=True))
    assert says.replace("GAPS", "1 OF 1 GAP") in made.read()


def test_a_file_with_the_name_interrupted_is_not_a_stop(made):
    made().failed({"code": "BATCH_FAILED", "message": "the project already has a program interrupted.bin"})
    assert "ANALYSIS FAILED" in made.read()
    made().failed({"code": "BATCH_FAILED", "message": "Ghidra analysis interrupted"})
    assert "STOPPED" in made.read()


def test_only_a_terminal_that_can_draw_gets_it(monkeypatch):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    monkeypatch.setenv("TERM", "dumb")
    assert not screen.wanted()
    monkeypatch.setenv("TERM", "xterm")
    assert screen.wanted()
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert not screen.wanted()


def test_only_what_ghidra_saves_is_a_step(made, tmp_path):
    shown = made()
    # Ghidra's script says "save" also when nothing is saved.
    for step in ("analyze", "save", "script"):
        shown.show(beat("analysis", step))
    shown.close(True)
    assert "Save Ghidra's analysis" not in made.read()
    assert "Save Ghidra's analysis" in made(project_dir=tmp_path).progress.plan


def test_a_step_that_failed_is_not_green(made, tmp_path):
    shown = made("export-verbose")
    for phase, name in (("export", "open"), ("export", "list"), ("checking", "global_access")):
        shown.show(beat(phase, name))
    shown.missed("global_access")
    shown.missed("pointer_access")
    shown.close(True)
    text = made.read()
    assert re.search(r"[✗x] Open the saved analysis failed to look for functions", text)
    for name in ("Work out who uses each global", "Work out who uses what they point to"):
        assert re.search(rf"[✗x] {name} failed", text)
    assert re.search(r"[✓+] Count what to export", text)
    (tmp_path / "logs").mkdir()
    (tmp_path / verbose_export.FOUND).write_text("3")
    shown = made("export-verbose")
    shown.show(beat("export", "open"))
    shown.show(beat("export", "list"))
    assert re.search(r"[✓+] Open the saved analysis \d", made.read())


def test_a_stopped_step_is_yellow(made):
    shown = made()
    shown.show(beat("analysis", "analyze"))
    shown.failed({"code": "STOPPED", "message": "stopped by a signal"})
    text = made.read()
    assert "! Analyze the program" in text and not re.search("[✗x] ", text)


def test_a_stop_between_two_launches_gives_the_terminal_back(made):
    shown = made()
    with pytest.raises(KeyboardInterrupt):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(1)
    shown.failed({"code": "STOPPED", "message": "stopped by a signal"})
    assert "STOPPED" in made.read()


def test_wide_characters_fit(made, monkeypatch):
    for text, room, wanted in (("分析程序", 8, "分析程序"), ("分析程序", 7, "分析程…"), ("分析程序", 6, "分析…"), ("e\u0301a", 2, "e\u0301a"), ("abc", 2, "a…")):
        monkeypatch.setattr(ui, "rich", lambda _stream=None: True)
        assert ui.cut(text, room) == wanted and ui.cells(wanted) <= room
    assert result_screen.fit("分析", 6, 1) == "分析  "


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_stop_while_the_screen_starts_or_after_the_run(made, monkeypatch, number):
    """At the start the command knows its screen already, and after the run the result is shown whole."""
    heading, band = ui.heading, screen.band

    def stopped(real):
        def draw(*args, **more):
            # To this thread. With os.kill, a thread that another test left behind can take it, and then nothing holds it back.
            signal.raise_signal(number)
            real(*args, **more)
        return draw
    args = made().args
    made.read()
    monkeypatch.setattr(verbose_export, "SCREEN", None)
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    monkeypatch.setattr(screen, "wanted", lambda: True)
    monkeypatch.setattr(ui, "heading", stopped(heading))
    with pytest.raises(KeyboardInterrupt):
        verbose_export.screen(args)
    verbose_export.SCREEN.failed({"code": "STOPPED", "message": "stopped by a signal"})
    assert "GHIDRA ANALYSIS" in made.read()
    monkeypatch.setattr(ui, "heading", heading)
    monkeypatch.setattr(screen, "band", stopped(band))
    made().succeeded(program())
    shown = made.read()
    assert "ANALYZED 12 functions" in shown and "Results" in shown


def test_a_number_is_whole_or_not_there(made, monkeypatch):
    monkeypatch.setenv("COLUMNS", "40")
    monkeypatch.setattr(result_screen, "width", lambda: 39)
    for text, wanted in (("4,015 records", " 4,015 "), ("1,234,567 records", None), ("waiting for room", "wai")):
        progress = result_screen.Progress()
        progress.begin("Write")
        progress.text = text
        line = progress.line("spin", "accent")
        assert wanted in line if wanted else not re.search(r"1,2", line)
    tests = "1,204 passed, 3 failed, 12 skipped"
    for room, wanted in ((34, tests), (29, "1,204 passed, 3 failed, 12 s…"), (16, "1,204 passed, 3…"), (5, "1,204"), (4, "")):
        assert result_screen.whole_numbers(tests, room) == wanted
    assert result_screen.whole_numbers("99 of 1,204 files", 10) == "99 of…"
    assert result_screen.whole_numbers("coverage 71.05 % done", 14) == "coverage…"
    assert [result_screen.whole_numbers("71.0 % of it", room) for room in range(5)] == ["", "", "", "", "71.0"]


def test_details_hang_below_their_step_and_a_count_has_its_share(made, monkeypatch):
    shown = made("export-verbose")
    shown.add("It uses 4 of 8 CPU cores (--cores).")
    totals = {"totals": {"function": 1213}, "timed_out_this_run": 3, "errors_this_run": 0, "untrusted_c": {"unusable": 2}}
    shown.show(beat("export", "records", totals, detail="function", done=455, total=1213, text=""))
    monkeypatch.setattr(ui, "size_known", lambda _stream=None: True)
    monkeypatch.setattr(ui, "rich", lambda _stream=None: True)
    made.read()
    shown.progress.draw()
    step, first, last, following, *_ = made.read().strip("\r\n").splitlines()
    assert " 37 % 455 of 1,213" in step
    assert first == " ├─ So far: 3 ran out of time, 2 without usable C" and last.startswith(" └─ Ctrl+C is safe now") and following == " · Check the saved files for damage"
    for text, share in (("1,212 of 1,213 files", " 99 %"), ("1,213 of 1,213 files", " 100 %"), ("9 of about 9 files", " 99 %"), ("12 of about 9 files", " 99 %")):
        shown.progress.text = text
        assert share in re.sub(" +", " ", shown.progress.line("spin", "accent"))


def test_a_narrow_terminal_has_the_count_and_its_share(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    for columns, text, wanted, bar in ((99, "455 of 1,213 functions", " 37 % 455 of 1,213 functions ", True), (79, "455 of 1,213 functions", " 37 % 455 of 1,213 functions ", False),
                                       (79, "10,700 of 10,790 records", " 99 % 10,700 of 10,790 reco… ", False),
                                       (92, "1,234,567 of 12,345,678 records", " 9 % 1,234,567 of 12,345,678 records ", False),
                                       (49, "455 of 1,213 functions", " 455 of… ", False)):
        monkeypatch.setattr(result_screen, "width", lambda columns=columns: columns)
        monkeypatch.setattr(ui, "rich", lambda _stream=None: True)
        progress = result_screen.Progress()
        progress.begin("Write")
        progress.text = text
        line = re.sub(r"\x1b\[[0-9;]*m", "", progress.line("spin", "accent"))
        assert ui.cells(line) <= columns and wanted in re.sub(" +", " ", line) and ("─" in line) is bar


def test_a_share_never_takes_the_place_of_its_count(monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(ui, "rich", lambda _stream=None: True)
    for text in ("455 of 1,213 functions", "1,234,567 of 2,345,678 records", "9 of about 9 files", "5 of 7"):
        for age in (0, 36000):
            for columns in range(32, 121):
                monkeypatch.setattr(result_screen, "width", lambda columns=columns: columns)
                progress = result_screen.Progress()
                progress.begin("Decompile the functions")
                progress.text, progress.started = text, progress.started - age
                line = re.sub(r"\x1b\[[0-9;]*m", "", progress.line("spin", "accent"))
                assert ui.cells(line) < columns
                assert "%" not in line or result_screen.AMOUNT.search(text)[0] in line, (columns, line)
                assert not age or "  10:00:00" in line


def test_without_colors_the_bar_ends_where_the_work_is(monkeypatch):
    monkeypatch.setattr(ui, "rich", lambda _stream=None: False)
    monkeypatch.setattr(result_screen, "width", lambda: 100)
    progress = result_screen.Progress()
    progress.begin("Decompile the functions")
    progress.text = "50 of 100 files"
    line = progress.line("spin", "accent")
    assert line.count(ui.sign("line")) == 7 and " 50 %" in line


def test_the_sqlite_file_is_a_step_with_a_count_and_the_end_says_what_came_of_it(made, tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"derived": [], "derived_errors": [], "errors": [], "timeouts": [], "decompile_errors": [],
                                                        "untrusted_c": [], "runs": [{}]}))
    shown = made("export-verbose")
    shown.show(beat("checking", "sqlite", detail="reading the records", done=1200, total=5000))
    assert (shown.progress.name, shown.progress.text) == ("Write the SQLite file", "1,200 of 5,000 records")
    assert shown.progress.below == ["Reading the records", "The export is complete. Ctrl+C skips the SQLite file"]
    counts = {"function": {"total": 9, "timed_out": 0, "error": 0}}
    for made_, says in ((WRITTEN, "export.sqlite has all of the export in one file"),
                        ({"state": "failed", "file": None, "message": "The disk is full.", "old_file": True, "moved": None},
                         "export.sqlite was not written: The disk is full. The export is complete without it. The export.sqlite that is there is older"),
                        ({"state": "stopped", "file": None, "message": None, "old_file": False, "moved": None}, "export.sqlite was not written: you stopped it.")):
        made("export-verbose").succeeded(export(output=str(tmp_path), counts=counts, sqlite=made_))
        assert says in " ".join(made.read().split())
    shown = made("export-verbose", no_sqlite=True)
    assert "Write the SQLite file" not in shown.progress.plan
    shown.show(beat("checking", "verdict"))
    assert shown.progress.below == ["The export is complete. Ctrl+C skips this check"]


SLOW = {"id": "function:1", "name": "parse_all", "elapsed_ms": 34_000, "limit_ms": 120_000, "doing": "decompile", "tries": 1, "try": "first",
        "try_elapsed_ms": 33_000, "try_limit_ms": 119_000, "bytes": 101_923}


def test_a_slow_function_says_what_is_done_for_it(made):
    shown = made("export-verbose")
    totals, safe = {"totals": {"function": 425}}, "Ctrl+C is safe now: the same command with --resume goes on from here"

    def below(*slow, saved=424):
        shown.show(beat("export", "records", totals, detail="function", done=424, total=425, saved=saved, slow=[SLOW | item for item in slow]))
        return shown.progress.below

    ends = "SPT gives up on a function at 2:00 (--function-timeout), and goes on"
    first = "parse_all (99.5 KiB) for 0:34: Ghidra decompiles it"
    assert below({}, saved=159) == [first, ends, "159 are saved. The rest is saved right after the slow one, to keep the order", safe]
    assert shown.progress.text == "424 of 425"
    assert below({"tries": 2, "try": "no_types"}) == [first, "Try 2, without types, because there was no C", ends, safe]
    assert below({"doing": "memory"}) == ["parse_all (99.5 KiB) for 0:34: SPT looks for the memory that it uses", ends, safe]
    assert below({}, {"name": "b"}, {"name": "c"}, {"name": "d"}) == [first, "b (99.5 KiB) for 0:34: Ghidra decompiles it", "2 more take long", ends, safe]
    assert below({"elapsed_ms": 121_000, "tries": 2}) == ["parse_all (99.5 KiB) for 2:01: Its time is over, and SPT ends the work on it", ends, safe]
    assert below() == [safe]


def test_opening_a_saved_program_adds_its_missed_functions(made):
    for options in ({"path": "/app", "revision": 3, "file": None}, {"local_project": "/p.gpr", "path": "/app", "file": None}):
        plan = made("export-verbose", **options).progress.plan
        assert "Open it and add missed functions" in plan and "Open the saved analysis" not in plan
    # The same after a repair that failed: then this step adds them.
    shown = made("export-verbose")
    shown.show(beat("analysis", "switches", done=1, total=2, text=verbose_export.steps.STEPS["switches"].text + ": 1 of 2 functions (50%)"))
    assert shown.progress.below[0] == "Asking Ghidra's decompiler about switches that the analysis did not follow"
    shown.missed("switches")
    shown.show(beat("export", "open"))
    assert shown.progress.name == "Open it and add missed functions"
    # A step that only opens the program says so, and that it looks again.
    shown = made("export-verbose")
    shown.show(beat("export", "open"))
    assert shown.progress.below[0] == "SPT also looks once more for functions that the analysis missed"
    shown = made("export-verbose", no_analysis=True)
    shown.show(beat("export", "open"))
    assert shown.progress.name == "Open the program" and "looks" not in "".join(shown.progress.below)


def test_the_kinds_decide_which_steps_come(made):
    both = {"Save memory, types, strings, globals", "Decompile the functions"}
    for kinds, wanted in (("all", both), ("functions", {"Decompile the functions"}), ("strings,types", {"Save memory, types, strings, globals"}), ("functions,strings", both)):
        assert both & set(made("export-verbose", kinds=kinds).progress.plan) == wanted
    # A run that goes on in the functions doesn't say that it saves something else.
    shown = made("export-verbose")
    shown.show(beat("export", "records", {"totals": {"string": 9, "function": 5}, "done": {"string": 9, "function": 2}}))
    assert shown.progress.name == "Decompile the functions"


def test_no_name_of_a_step_is_cut(made):
    """At 80 columns, which is the least that people have."""
    shown = made("export-verbose")
    for name in shown.names.values():
        assert len(name) + 2 <= max(shown.progress.column, 38) <= 40


FACTS = facts.nothing(98_248) | {
    "format": "ELF", "kind": "program", "machine": "x86-64", "stripped": False, "named_functions": 252, "compilers": ["GCC 13.3.0"], "build_id": "ab" * 20,
    "languages": {"names": ["C++", "C"], "source_files": {"C++": 13, "C": 7}, "likely": []},
    "debug_info": {"in_file": True, "versions": [5], "elsewhere": False, "separate": None}}


def test_the_facts_and_the_versions_stand_above_the_steps(made, monkeypatch):
    monkeypatch.setattr(verbose_export.runtime, "spt_version", lambda: "2.1.2")
    shown = made("export-verbose")
    shown.facts(FACTS)
    shown.show(beat("analysis", "import"))
    text = made.read()
    for line in ("Program x86-64 program 95.9 KiB", "Language C++ and C 13 C++ and 7 C source files with debug info", "Debug info DWARF 5 in the file",
                 "Names not stripped 252 functions have one", "Compiler GCC 13.3.0", f"Build ID {'ab' * 20}", "up to 4,096 MiB of memory"):
        assert line in text
    assert re.search(r"Exported by SPT 2\.1\.2 with Ghidra \d", text)
    # What a file says can't draw on the terminal, and a long text stays in its line.
    shown = made("export-verbose")
    shown.facts(FACTS | {"version": "evil\x1b[2J" + "x" * 300, "compilers": ["GCC 1.1"] * 30})
    text = made.read()
    assert "\\u{1b}[2J" in text and max(map(len, text.splitlines())) <= 100


def test_a_saved_program_says_its_facts_once_it_is_open(made):
    shown = made("export-verbose", local_project="/p.gpr", path="/app", file=None)
    shown.facts(None)
    assert "Exported by" in (text := made.read()) and "Language" not in text
    shown.show(beat("export", "open"))
    shown.facts(FACTS)
    text = made.read()
    assert "Language C++ and C" in text and "Exported by" not in text
    assert shown.progress.name == "Open it and add missed functions"


def test_debug_info_that_ghidra_did_not_use_gives_a_warning(made, tmp_path):
    totals = {"totals": {"function": 9}}
    warning = "Ghidra took nothing from the debug info, so names and types are its guesses"
    for used, options, facts_, warns in ((False, {}, FACTS, True), (True, {}, FACTS, False), (None, {}, FACTS, False), (False, {"no_analysis": True}, FACTS, False),
                                         (False, {}, FACTS | {"debug_info": FACTS["debug_info"] | {"in_file": False}}, False), (False, {}, None, False)):
        shown = made("export-verbose", **options)
        shown.show(beat("export", "records", totals | {"debug_info_used": used}, detail="function", done=1, total=9) | {"facts": facts_})
        assert (warning in shown.progress.below) is warns
    manifest = {"program": {"file_name": "app", "facts": FACTS}, "identity": {"analysis": "enabled"}}

    def note(**debug):
        return verbose_export.debug_info_note({**manifest, "program": {"facts": FACTS | {"debug_info": FACTS["debug_info"] | debug}}})
    assert note(used=True) == ("Ghidra used the debug info of the program.", False)
    assert note(used=False, elsewhere=True)[1] and "split DWARF" in note(used=False, elsewhere=True)[0]
    assert note(used=False)[1] and note(used=None) == note(in_file=False, used=False) == ("", False)
    assert verbose_export.debug_info_note({"program": {}, "identity": {"analysis": "enabled"}}) == ("", False)
