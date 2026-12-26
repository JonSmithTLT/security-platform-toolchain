"""The answers of the reader's commands that do one job. An answer must never say more than the job got."""

import json
import logging
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import answers
import pytest
from commands.ghidra_reader import __main__ as cli
from commands.ghidra_reader import batch, check_page, export_check, job_answers, local_batch, service, try_out, verbose_export


HEADLINE = "This export has gaps."


@pytest.fixture(autouse=True)
def logging_as_before():
    """`serve` turns off all logging, for the whole process."""
    before = logging.root.manager.disable
    yield
    logging.disable(before)


def result(state="done", findings=(), functions=None, **more):
    check = {"state": state, "verdict": None, "headline": HEADLINE, "percent_of_code": None, "functions": functions,
             "findings": list(findings), "worst": [], "report": None}
    return {"state": "complete", "output": "/out/x", "manifest_sha256": "a" * 64, "counts": {}, "timeouts": 0, "errors": 0,
            "decompile_errors": 0, "unusable_c": 0, "partial_c": 0, "unchecked_c": 0, "derived_errors": 0, "analysis_timed_out": False,
            "fill_gaps": None, "retry_error": None, "parts": 1, "runs": 1, "format": verbose_export.FORMAT, "check": check,
            "sqlite": {"state": "done", "file": "export.sqlite", "message": None, "old_file": False, "moved": None}, **more}


def codes(answer):
    return [(gap["code"], gap.get("count")) for gap in answers.check(answer)["gaps"]]


def test_an_export_is_ok_only_if_the_check_found_nothing():
    whole = job_answers.done("export-verbose", result())
    assert codes(whole) == [] and whole["status"] == "ok" and whole["data"]["check"]["headline"] == HEADLINE
    found = {"level": "gaps", "code": "functions_unusable", "count": 3, "text": "3 functions with blank C."}
    told = job_answers.done("export-verbose", result(findings=[found], functions={"unusable": 3}, unusable_c=2))
    assert codes(told) == [("FUNCTIONS_UNUSABLE", 3)] and told["status"] == "partial" and "findings" not in told["data"]["check"]
    assert told["gaps"][0] == {"code": "FUNCTIONS_UNUSABLE", "message": "3 functions with blank C.", "count": 3, "level": "gaps"}


@pytest.mark.parametrize("state", ["failed", "stopped"])
def test_without_the_check_the_answer_says_so_and_keeps_what_the_records_show(state):
    assert codes(job_answers.done("export-verbose", result(state))) == [("EXPORT_NOT_CHECKED", None)]
    told = job_answers.done("export-verbose", result(state, timeouts=2, errors=1, decompile_errors=4, unusable_c=5, partial_c=6, unchecked_c=7,
                                                     derived_errors=1, analysis_timed_out=True))
    assert codes(told) == [("EXPORT_NOT_CHECKED", None), ("FUNCTIONS_UNUSABLE", 5), ("C_NOT_CHECKED", 7), ("RECORDS_TIMED_OUT", 2),
                           ("RECORDS_FAILED", 1), ("FUNCTIONS_NONE", 4), ("FUNCTIONS_PARTIAL", 6), ("PARTS_FAILED", 1), ("ANALYSIS_CUT", 1)]


def test_the_higher_count_of_functions_without_usable_c_stays():
    found = {"level": "gaps", "code": "functions_unusable", "count": 1, "text": "1 function with blank C."}
    assert codes(job_answers.done("export-verbose", result(findings=[found], functions={"unusable": 1}, unusable_c=4))) == [
        ("FUNCTIONS_UNUSABLE", 4)]
    assert codes(job_answers.done("export-verbose", result(unusable_c=4))) == [("FUNCTIONS_UNUSABLE", 4)]


def test_another_try_that_did_not_end_is_a_gap():
    told = job_answers.done("export-verbose", result(retry_error={"code": "TIME_LIMIT", "message": "--timeout (1 hour) was over"}))
    assert codes(told) == [("RETRY_NOT_DONE", None)] and "--timeout (1 hour) was over" in told["gaps"][0]["message"]


def test_every_finding_of_the_check_can_be_a_gap():
    """Its codes have small letters in check.json, and capitals in an answer."""
    assert [gap["code"] for gap in job_answers.findings(
        [{"level": "doubts", "code": code, "count": 1, "text": "x"} for code in ("data_type_failed", *export_check.BROKEN)])] == [
        "DATA_TYPE_FAILED", *map(str.upper, export_check.BROKEN)]


@pytest.mark.parametrize("cut,says", [("time", "the time ran out"), ("memory", "almost no memory left")])
def test_an_analysis_that_was_cut_short_is_not_ok(cut, says):
    program = {"name": "x", "sha256": "a" * 64, "processor": "x86", "function_count": 3, "analysis": "enabled",
               "analysis_timed_out": True, "analysis_cut_by": cut}
    done = {"program": program, "export_mode": "analyze", "project_state": "temporary", "post_script": None, "script_sha256": None,
            "output_files": {"log": "raw/analyzeHeadless.log"}, "repair": {"state": "done", "open_jumps": 3, "repaired": 3, "not_looked_at": 0, "still_open": 0}}
    told = job_answers.done("analyze", done)
    assert codes(told) == [("ANALYSIS_CUT", None)] and says in told["gaps"][0]["message"]
    whole = {**done, "program": {**program, "analysis_timed_out": False, "analysis_cut_by": None}}
    assert answers.check(job_answers.done("run-script", whole))["status"] == "ok"
    assert codes(job_answers.done("analyze", {**whole, "repair": {"state": "failed", "open_jumps": None, "repaired": None, "not_looked_at": None, "still_open": None}})) == [("NOT_REPAIRED", None)]
    assert codes(job_answers.done("analyze", {**whole, "repair": {"state": "done", "open_jumps": 9, "repaired": 7, "not_looked_at": 2, "still_open": 4}})) == [
        ("SWITCHES_NOT_LOOKED_AT", 2), ("SWITCHES_STILL_OPEN", 4)]
    bare = {**whole, "repair": None, "program": {**program, "analysis": "disabled", "analysis_timed_out": False, "analysis_cut_by": None}}
    assert codes(job_answers.done("analyze", bare)) == [("NOT_ANALYZED", None)]


def run(monkeypatch, capsys, *words, terminal=False):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: terminal)
    monkeypatch.setattr(sys, "argv", ["reader", *words])
    try:
        code = cli.main()
    except SystemExit as exc:
        code = exc.code
    return code, capsys.readouterr()


@pytest.mark.parametrize("words", [["export-verbose", "/x"], ["export-verbose", "/x", "--output", "/o", "--no-such"], ["check-export"],
                                   ["analyze"], ["no-such-command"], []])
def test_wrong_options_give_a_program_an_answer(monkeypatch, capsys, words):
    code, told = run(monkeypatch, capsys, *words)
    assert code == 2 and "usage:" in told.err and told.out.count("\n") == 1
    answer = answers.check(json.loads(told.out))
    assert (answer["status"], answer["error"]["code"], answer["error"]["retry"]) == ("error", "INVALID_ARGUMENTS", "no")
    code, told = run(monkeypatch, capsys, *words, terminal=True)
    assert code == 2 and "usage:" in told.err and not told.out


@pytest.mark.parametrize("command", ["mcp", "headless", "bridge", "serve"])
def test_a_server_never_prints_an_answer_where_its_protocol_goes(monkeypatch, capsys, command):
    code, told = run(monkeypatch, capsys, command, "--no-such-option")
    assert code == 2 and not told.out and "usage:" in told.err


def test_an_error_has_the_same_form_for_every_command(monkeypatch, capsys):
    def fail(*_):
        raise batch.BatchError("Ghidra did not start")

    monkeypatch.setattr(batch, "describe", fail)
    monkeypatch.setattr(local_batch, "execute", fail)
    for words, code, form in ((["describe", "/x"], "IMPORT_FAILED", "spt.program-description/1"),
                              (["analyze", "/x", "--output", "/o"], "BATCH_FAILED", "spt.program-analysis/1")):
        status, told = run(monkeypatch, capsys, *words)
        answer = answers.check(json.loads(told.out))
        assert status == 1 and answer["data_schema"] == form and answer["error"] == {"code": code, "message": "Ghidra did not start", "retry": "no"}


def test_a_folder_that_is_in_use_can_be_tried_again():
    assert job_answers.failed("export-verbose", "EXPORT_BUSY", "another run is using it")["error"]["retry"] == "same"
    told = answers.check(job_answers.failed("export", "CHECKPOINT_BUSY"))
    assert told["error"] == {"code": "CHECKPOINT_BUSY", "message": "Another run uses this checkpoint.", "retry": "same"}
    assert all(job_answers.failed("export", code)["error"]["message"] != "The reader failed." for code in (
        "INVALID_CHECKPOINT", "CAPTURE_TIMEOUT", "OUTPUT_UNWRITABLE", "INVALID_DESTINATION", "PASSWORD_EXPOSED", "CONFIG_INVALID"))


@pytest.mark.parametrize("words", [["analyze", "/x", "--output", "/o"], ["export-verbose", "/x", "--output", "/o"]])
def test_a_job_that_is_refused_gives_its_answer_on_standard_output(monkeypatch, capsys, words):
    monkeypatch.setenv("GHIDRA_SERVER_HOST", "shared.invalid")
    code, told = run(monkeypatch, capsys, *words)
    assert code == 1 and answers.check(json.loads(told.out))["error"]["code"] == "SERVER_WRITE_FORBIDDEN"
    # An MCP client reads the standard output of these.
    for server in (["mcp", "--local-project", "/x"], ["headless", "--project-dir", "/x"]):
        code, told = run(monkeypatch, capsys, *server)
        assert code == 1 and not told.out and answers.check(json.loads(told.err))["error"]["code"] == "SERVER_WRITE_FORBIDDEN"


def test_ctrl_c_during_an_analysis_is_a_stop(monkeypatch, capsys):
    monkeypatch.setattr(local_batch, "_run_headless", lambda **_: (_ for _ in ()).throw(
        verbose_export.ExportError("STOPPED", "Ghidra analysis interrupted")))
    code, told = run(monkeypatch, capsys, "analyze", "/x", "--output", "/y")
    assert code == 1 and answers.check(json.loads(told.out))["error"]["code"] == "STOPPED"


@pytest.mark.parametrize("fault", [ValueError, KeyboardInterrupt])
def test_a_page_that_cannot_be_drawn_gives_no_second_answer(monkeypatch, capsys, fault):
    def page(_report):
        raise fault

    monkeypatch.setattr(check_page, "execute", lambda _args: {"findings": [], "verdict": "nothing_found"})
    monkeypatch.setattr(check_page, "page", page)
    code, told = run(monkeypatch, capsys, "check-export", "/x")
    assert code == 0 and told.out.count("\n") == 1 and json.loads(told.out)["status"] == "ok"


def test_check_export_runs_with_python_alone(tmp_path):
    done = subprocess.run([sys.executable, "-S", "-m", "commands.ghidra_reader.check_page", str(tmp_path)], capture_output=True, text=True,
                          cwd=Path(__file__).resolve().parents[1], timeout=60)
    assert done.returncode == 1 and answers.check(json.loads(done.stdout))["error"]["code"] == "EXPORT_UNKNOWN"


def test_a_failed_job_is_not_told_to_run_the_same_command(monkeypatch, capsys, tmp_path):
    """Its output can be there already, and no server starts it again."""
    for code in ("CONNECTION_FAILED", "SESSION_FAILED", "TIMEOUT"):
        error = job_answers.failed("export", code)["error"]
        assert error["retry"] == "no" and "by itself" not in error["message"]
    code, told = run(monkeypatch, capsys, "verify-export", "/artifacts/none", "--manifest-sha256", "0" * 64)
    assert code == 1 and answers.check(json.loads(told.out))["error"]["code"] in ("EXPORT_UNREADABLE", "INVALID_DESTINATION")


def test_a_server_that_fails_leaves_standard_output_alone(capsys):
    for task in ("mcp", "serve"):
        service.report_failure(task, "CONFIG_INVALID")
        told = capsys.readouterr()
        assert not told.out and answers.check(json.loads(told.err))["error"]["code"] == "CONFIG_INVALID"


def test_the_trial_of_another_ghidra_takes_an_export_with_gaps(monkeypatch):
    found = {"level": "doubts", "code": "functions_partial", "count": 1, "text": "x"}
    said = [job_answers.done("export-verbose", result(findings=[found])), job_answers.failed("describe", "IMPORT_FAILED", "no; see the log")]
    monkeypatch.setattr(try_out.subprocess, "run", lambda *_, **__: SimpleNamespace(stdout=json.dumps(said.pop(0))))
    assert try_out.reader("export-verbose")["state"] == "complete"
    with pytest.raises(try_out.Wrong, match="^no"):
        try_out.reader("describe")


def test_counts_that_nobody_expects_do_not_end_an_export(tmp_path, capfd):
    watch = verbose_export.Watch(tmp_path)
    for strange in ('{"done": NaN}', '{"kind": "function", "done": {"function": 1e999}, "totals": {"function": 1}}', "[1]"):
        (tmp_path / ".progress.json").write_text(strange)
        watch.beat("export")
        assert answers.check(json.loads((tmp_path / "heartbeat.json").read_bytes()))["status"] == "running"
