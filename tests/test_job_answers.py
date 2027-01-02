"""What the jobs for fuzzing, replay, builds and tests tell a program: the gaps, the errors and why nothing was started."""

import json
import os
import subprocess
import sys
from pathlib import Path

import answers
import jobs
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))
import job_answers  # noqa: E402
import native_ci  # noqa: E402
import qa_native  # noqa: E402
import qa_protocol  # noqa: E402
import qa_protocol_target  # noqa: E402

REPORT = {"schema_version": "1.0.0", "job_id": "job-1", "tool": "fuzzing", "stage": "fuzz", "timestamp": "2026-01-01T00:00:00Z", "status": "success",
          "exit_code": 0, "duration_seconds": 7, "message": "done", "metadata": {"uid": "1"}}


def _codes(gaps):
    return {gap["code"]: gap.get("count") for gap in gaps}


def test_a_report_comes_back_from_its_answer():
    told = answers.check(job_answers.of({**REPORT, "cancelled": False}))
    assert (told["status"], told["data_schema"], told["data"]["job"]["state"]) == ("ok", "spt.fuzzing/1", "finished")
    back = job_answers.report_of(told)
    assert {name: back[name] for name in REPORT if name != "schema_version"} == {name: REPORT[name] for name in REPORT if name != "schema_version"}
    assert job_answers.report_of(REPORT) is REPORT  # of an older SPT
    for broken in ({**told, "data": None}, {**told, "data": {}}, {**told, "data": {"job": {}}}):
        with pytest.raises(ValueError, match="no report of a job"):
            job_answers.report_of(broken)


def test_what_was_found_is_no_error_and_what_failed_is_one():
    # A replay whose inputs still crash the target ends with 1 and did all its work.
    told = answers.check(job_answers.of({**REPORT, "tool": "replay-runner", "stage": "replay", "status": "failure", "exit_code": 1}))
    assert (told["status"], told["error"], told["data"]["job"]["exit_code"]) == ("ok", None, 1)
    told = answers.check(job_answers.of({**REPORT, "tool": "native-ci", "stage": "test", "metadata": {"mode": "preset"}, "status": "failure", "exit_code": 8,
                                         "error_code": "TESTS_FAILED", "tests": {"executed": 2, "passed": 1, "failed": 1, "skipped": 0}}))
    assert (told["status"], told["error"]["code"], told["data"]["tests"]["failed"]) == ("error", "TESTS_FAILED", 1)
    told = answers.check(job_answers.of({**REPORT, "status": "error", "exit_code": 1, "message": ""}))
    assert told["error"]["code"] == "JOB_FAILED" and told["error"]["message"]


@pytest.mark.parametrize("state, status, code", [
    ("starting", "running", None), ("checking_seeds", "running", None), ("running", "running", None), ("completed", "ok", None),
    ("cancelled", "ok", None), ("crash_found", "ok", None), ("hang_found", "ok", None), ("crash_unsaved", "error", "CRASH_NOT_SAVED"),
    ("engine_error(exit=1)", "error", "FUZZER_FAILED"), ("error", "error", "JOB_FAILED")])
def test_every_state_of_a_heartbeat(state, status, code):
    told = answers.check(job_answers.beat({"timestamp": "", "state": state, "elapsed_seconds": 5.0, "planned_seconds": 20}))
    assert (told["status"], (told["error"] or {}).get("code"), told["data"]["state"]) == (status, code, state)
    assert told["data"]["progress"] == ({"running": {"text": "At work", "done": 5, "total": 20, "percent": 25}}.get(state) if status == "ok" or code or state == "running"
                                        else {"text": job_answers.STEPS[state], "done": None, "total": None, "percent": None})


@pytest.mark.parametrize("fields, done, total", [
    ({"planned_seconds": 0}, None, None), ({"planned_seconds": 10}, 5, 10), ({"planned_seconds": 4}, 4, 4),
    ({"planned_runs": 100, "exec_count": 30, "planned_seconds": 10}, 30, 100), ({"inputs_done": 1, "inputs_total": 3}, 1, 3),
    ({"planned_seconds": 10, "saving": True}, None, None)])
def test_how_far_a_job_is(fields, done, total):
    progress = answers.check(job_answers.beat({"timestamp": "", "state": "running", "elapsed_seconds": 5.5, **fields}))["data"]["progress"]
    assert (progress["done"], progress["total"]) == (done, total)


def test_the_gaps_of_a_campaign():
    campaign = {"cancelled": False, "planned_seconds": 60, "ended_early": False, "engine_seconds": 5.0, "limitations": []}
    assert job_answers.fuzzing_gaps(campaign) == []
    assert _codes(job_answers.fuzzing_gaps({**campaign, "cancelled": True})) == {"STOPPED_EARLY": None}
    # Without a limit it runs until somebody stops it.
    assert job_answers.fuzzing_gaps({**campaign, "cancelled": True, "planned_seconds": 0}) == []
    gaps = job_answers.fuzzing_gaps({**campaign, "ended_early": True, "limitations": ["The process second was killed"]})
    assert _codes(gaps) == {"ENGINE_ENDED_EARLY": None, "LIMITATION": None} and gaps[1]["message"] == "The process second was killed"
    assert _codes(job_answers.fuzzing_gaps({**campaign, "crashes_without_cause": 3})) == {"CRASHES_NOT_EXPLAINED": 3}
    assert job_answers.fuzzing_gaps({**campaign, "crashes_without_cause": 0}) == []


def test_the_gaps_of_a_replay():
    replay = {"environment_error_count": 0, "timeout_count": 0, "not_run_count": 0}
    assert job_answers.replay_gaps(replay) == []
    # An input that was too slow counts as one that did not run too.
    assert _codes(job_answers.replay_gaps({"environment_error_count": 5, "timeout_count": 2, "not_run_count": 4})) == {
        "INPUTS_NOT_RUN": 4, "INPUTS_TIMED_OUT": 2, "INPUTS_FAILED_TO_RUN": 3}
    for cancelled, said in ((True, "The job was asked to end before these inputs ran"), (False, "These inputs were not tried, because others before them did not finish in time. To try all, leave out --max-timeouts")):
        assert job_answers.replay_gaps({**replay, "not_run_count": 4, "cancelled": cancelled}) == [{"code": "INPUTS_NOT_RUN", "message": said, "count": 4}]
    for limit, option in ((None, "--timeout"), (1, "--slow-after")):
        (told,) = job_answers.replay_gaps({**replay, "environment_error_count": 2, "timeout_count": 2, "slow_after_seconds": limit})
        assert told["message"] == f"These inputs did not finish in time. For more time, set {option}"
    bugs = [{"changed_lines": answer and {"answer": answer}} for answer in ("ran", "not_known", "did_not_run", "not_known", None)]
    assert _codes(job_answers.replay_gaps({**replay, "fix_check": {"bugs": bugs}})) == {"CHANGED_LINES_NOT_KNOWN": 2}


def test_the_gaps_of_a_triage():
    triage = {"parse_status": "parsed", "reproduction": {"status": "not_attempted", "detail": ""}, "debugger": {"status": "not_attempted", "detail": ""}, "limitations": []}
    assert job_answers.triage_gaps(triage) == []  # nobody asked for a run
    assert _codes(job_answers.triage_gaps({**triage, "parse_status": "unrecognized", "reproduction": {"status": "timeout", "detail": ""},
                                           "limitations": ["one"]})) == {"LOG_NOT_UNDERSTOOD": None, "INPUT_NOT_RUN": None, "LIMITATION": None}


def _protocol(**changed):
    recording = {"stopped": "", "campaign_stopped": False, "records_lost": 0, **changed.pop("recording", {})}
    return {"recording": recording, "cancelled": False, "planned_seconds": 60, "max_cases": 0, "target_unreachable": False,
            "failed_checks_beyond_finding_limit": 0, "finding_limit": 200, "unreported_dropped": {"jobs": 0, "failing_cases": 0},
            "pcap_status": "disabled", **changed}


@pytest.mark.parametrize("changed, codes", [
    ({}, {}), ({"cancelled": True}, {"STOPPED_EARLY": None}), ({"cancelled": True, "planned_seconds": 0}, {}),
    ({"cancelled": True, "planned_seconds": 0, "max_cases": 9}, {"STOPPED_EARLY": None}),
    ({"target_unreachable": True, "cases_skipped": 3}, {"TARGET_UNREACHABLE": None, "CASES_SKIPPED": 3}),
    ({"failed_checks_beyond_finding_limit": 4, "unreported_dropped": {"jobs": 2, "failing_cases": 30}}, {"FINDINGS_NOT_LISTED": 4, "EARLIER_JOBS_LOST": 2}),
    ({"recording": {"stopped": "limit", "records_lost": 5, "copy_cut_reason": "no_space"}}, {"RECORDS_STOPPED": None, "RECORDS_LOST": 5, "RECORDS_NOT_COPIED": None}),
    ({"state_checks": {"active": False}}, {"STATE_CHECKS_OFF": None}),
    ({"state_checks": {"active": True, "messages_untried": 6, "checks": {
        "one": {"asked": 9, "given_up": "it did not answer", "bad_starts": 2}, "two": {"asked": 9, "given_up": "", "bad_starts": 0}}}},
     {"STATE_CHECK_GIVEN_UP": None, "STATE_CHECK_NOT_ASKED": 2, "MESSAGES_NOT_TRIED": 6}),
    ({"target_memory": {"not_compared": 7}}, {"MEMORY_NOT_COMPARED": 7}),
])
def test_the_gaps_of_a_protocol_campaign(changed, codes):
    assert _codes(job_answers.protocol_gaps(_protocol(**changed))) == codes


def test_a_packet_capture_is_missing_only_if_it_was_asked_for():
    assert job_answers.protocol_gaps(_protocol(pcap_status="capture_error")) == []
    assert _codes(job_answers.protocol_gaps(_protocol(pcap_status="capture_error"), pcap_wanted=True)) == {"NO_PACKET_CAPTURE": None}
    assert job_answers.protocol_gaps(_protocol(pcap_status="captured"), pcap_wanted=True) == []


def test_the_gaps_of_a_target_and_of_a_protocol_replay():
    assert job_answers.container_gaps({"stop": "confirmed"}, "") == []
    assert _codes(job_answers.container_gaps({"logs_not_kept": 2, "memory": {"starts_unread": 1}}, "no space")) == {
        "TARGET_FILES_INCOMPLETE": None, "TARGET_LOGS_NOT_KEPT": 2, "TARGET_MEMORY_NOT_READ": 1}
    replay = {"stop_reason": "completed", "budget_reached": False, "verdicts": {"reproduced": 1, "not_run": 0, "not_replayable": 0}}
    assert job_answers.protocol_replay_gaps(replay) == []
    assert _codes(job_answers.protocol_replay_gaps({"stop_reason": "cancelled", "budget_reached": True, "verdicts": {"not_run": 2, "not_replayable": 1}})) == {
        "STOPPED_EARLY": None, "TIME_IS_UP": None, "FINDINGS_NOT_RUN": 2, "FINDINGS_NOT_REPLAYABLE": 1}


def test_what_the_target_did_unseen_is_a_gap():
    source = {"starts_unread": 0, "unread": "", "gaps": 0}
    signals = {"sources": {"log": source}, "threads": {"starts_read": 1, "starts_unread": 3, "unread": job_answers.ENDED_FIRST}}
    memory = {"starts_read": 1, "starts_unread": 3, "unread": job_answers.ENDED_FIRST}
    assert job_answers.container_gaps({"stop": "confirmed", "signals": signals, "memory": memory}, "") == []
    # A slow Docker is no short start. And if every start was too short, nothing was watched at all.
    for change in ({"unread": job_answers.NOT_YET}, {"starts_read": 0}):
        told = {"stop": "confirmed", "memory": {**memory, **change}, "signals": {"threads": {**signals["threads"], **change}}}
        assert _codes(job_answers.container_gaps(told, "")) == {"TARGET_MEMORY_NOT_READ": 3, "TARGET_THREADS_NOT_READ": 3}
    signals = {"sources": {"log": {"starts_unread": 4, "unread": "docker logs failed", "gaps": 2}}, "threads": {"starts_unread": 1, "unread": "no such file"}}
    assert _codes(job_answers.container_gaps({"stop": "not_confirmed", "error": "OSError: x", "signals": signals}, "")) == {
        "TARGET_LOG_NOT_READ": 4, "TARGET_LOG_INTERRUPTED": 2, "TARGET_THREADS_NOT_READ": 1, "TARGET_STOP_NOT_CONFIRMED": None, "TARGET_STATE_NOT_READ": None}


@pytest.mark.parametrize("status, code", [("success", "INTERNAL_ERROR"), ("error", "FIRST")])
def test_a_fault_at_the_end_of_a_job_is_told_and_keeps_the_first_error(status, code, capfd):
    def fault():
        raise RuntimeError("a fault")

    report = {"status": status, "exit_code": int(status == "error"), "message": "the first", **({"error_code": "FIRST"} if status == "error" else {})}
    job_answers.still(report, "its end was not read", fault)
    assert (report["status"], report["exit_code"], report["error_code"]) == ("error", 1, code)
    assert "its end was not read (RuntimeError: a fault)" in report["message"] and ("the first" in report["message"]) == (status == "error")


def test_the_gaps_of_a_build():
    whole = {"tests": {"skipped": 0}, "analysis": {"cppcheck": "ran", "clang_tidy": "ran"}, "coverage": {"sources_not_found": 0}}
    assert job_answers.native_gaps(whole) == job_answers.native_gaps({}) == []
    gaps = job_answers.native_gaps({
        "tests": {"skipped": 2}, "coverage": {"sources_not_found": 1, "folders_not_read": 3, "objects_never_run": 4},
        "analysis": {"cppcheck": "ran", "clang_tidy": "timeout", "cppcheck_files_without_flags": 5,
                     "cppcheck_not_in_full": [{"file": "b.c"}, {"file": "a.c"}, {"file": "a.c"}, {"file": ""}]}})
    assert _codes(gaps) == {"TESTS_SKIPPED": 2, "CPPCHECK_GAVE_UP": 3, "CLANG_TIDY_NOT_FINISHED": None, "COMPILE_FLAGS_UNKNOWN": 5,
                            "SOURCES_NOT_FOUND": 1, "FOLDERS_NOT_READ": 3, "OBJECTS_NEVER_RUN": 4}
    assert gaps[1]["at"] == ["a file that it does not name", "a.c", "b.c"]


COMMANDS = {"qa-native": (qa_native.main, ["replay", "--target", "a", "--cases", "b"]), "qa-protocol": (qa_protocol.main, ["run", "--builtin-benign"]),
            "native-ci": (native_ci.main, ["debug"])}


@pytest.mark.parametrize("name", [*COMMANDS, "target"])
def test_a_wrong_option_gives_a_program_an_answer(monkeypatch, capsys, name):
    monkeypatch.setenv("JOB_ID", "job-1")
    main, words = COMMANDS.get(name, (qa_protocol_target.main, ["cleanup"]))
    with pytest.raises(SystemExit) as ended:
        main([*words, "--no-such-option"])
    said = capsys.readouterr()
    told = jobs.told(said.out)
    assert ended.value.code == 2 and told["error"]["code"] == "INVALID_ARGUMENTS" and "--no-such-option" in told["error"]["message"]
    assert "usage: " in said.err and "--no-such-option" in said.err and said.out.count("\n") == 1


@pytest.mark.parametrize("name", COMMANDS)
def test_a_person_gets_no_line_for_a_program(monkeypatch, capsys, name):
    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    main, words = COMMANDS[name]
    with pytest.raises(SystemExit):
        main([*words, "--no-such-option"])
    said = capsys.readouterr()
    assert said.out == "" and "--no-such-option" in said.err


@pytest.mark.parametrize("name", COMMANDS)
def test_a_job_with_the_files_of_others_in_its_output_folder_gives_an_answer(tmp_path, monkeypatch, capsys, name):
    monkeypatch.setenv("JOB_ID", "job-1")
    (tmp_path / "old").touch()
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(native_ci.os, "geteuid", lambda: 1000)
    main, words = COMMANDS[name]
    assert main(words) == 1
    said = capsys.readouterr()
    told = jobs.told(said.out)
    assert (told["error"]["code"], told["data_schema"]) == ("JOB_NOT_STARTED", None) and "no SPT job made: old" in told["error"]["message"]
    assert "no SPT job made: old" in said.err and [path.name for path in tmp_path.iterdir()] == ["old"]


def test_settings_that_are_not_right_give_an_answer(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("JOB_ID", "job-1")
    (tmp_path / "spt.toml").write_text("[protocol-target]\ntarget-stop-seconds = 'soon'\n", encoding="utf-8")
    with pytest.raises(SystemExit) as ended:
        qa_protocol_target.main(["run", "--fuzzer-image", "x", "--artifacts-dir", str(tmp_path / "out"), "--settings", str(tmp_path / "spt.toml"), "--", "docker", "run", "x"])
    told = jobs.told(capsys.readouterr().out)
    assert ended.value.code == 2 and told["error"]["code"] == "INVALID_SETTINGS" and "nothing was started" in told["error"]["message"]


def test_the_promised_forms_name_each_job():
    named = {path.name.removesuffix(".1.json") for path in (ROOT / "schemas/answers").glob("spt.*.json")}
    assert {name.removesuffix("/1") for name in (*job_answers.SCHEMAS.values(), job_answers.PROGRESS, job_answers.DOCTOR)} <= named
    for name in job_answers.SCHEMAS.values():
        assert json.loads((ROOT / f"schemas/answers/{name.replace('/', '.')}.json").read_text())["required"][0] == "job"


@pytest.mark.parametrize("where", ["closed pipe", "/dev/full"])
@pytest.mark.parametrize("words, code", [(["replay", "--no-such-option"], 2), (["replay", "--target", "a", "--cases", "b"], 1)])
def test_a_reader_that_is_gone_changes_no_exit_code(tmp_path, where, words, code):
    (tmp_path / "old").touch()  # so the second job is refused
    if where == "/dev/full":
        write = os.open(where, os.O_WRONLY)
    else:
        read, write = os.pipe()
        os.close(read)
    done = subprocess.run([sys.executable, str(ROOT / "commands/qa_native.py"), *words], stdout=write, stderr=subprocess.PIPE, text=True,
                          env={**os.environ, "JOB_ID": "job-1", "ARTIFACTS_DIR": str(tmp_path)}, timeout=60, check=False)
    os.close(write)
    assert done.returncode == code and "Traceback" not in done.stderr and "Exception ignored" not in done.stderr


def test_a_job_that_began_and_cannot_leave_its_report_says_so(capsys):
    job_answers.say_refused(OSError(), began=True)
    told = jobs.told(capsys.readouterr().out)
    assert (told["error"]["code"], told["error"]["message"]) == ("REPORT_NOT_WRITTEN", "OSError")


def test_a_fault_in_a_build_still_leaves_a_report(tmp_path, monkeypatch, capfd):
    def fault(*_words, **_more):
        raise RuntimeError("a fault")

    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setenv("ARTIFACTS_DIR", str(tmp_path))
    monkeypatch.setattr(native_ci.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(native_ci, "execute", fault)
    assert native_ci.main(["debug"]) == 1
    told = jobs.told(capfd.readouterr().out)
    assert told["error"]["code"] == "INTERNAL_ERROR", told["error"]
    assert told == jobs.told(tmp_path / "job-report.json")


def test_a_replay_that_was_stopped_first_is_no_replay_without_inputs(tmp_path, monkeypatch, capsys):
    out, cases = tmp_path / "out", tmp_path / "cases"
    out.mkdir()
    cases.mkdir()
    (cases / "a").write_text("a")
    target = tmp_path / "target"
    target.write_text("#!/bin/sh\n")
    target.chmod(0o755)
    real = qa_native.qa_tools.replay_cases

    def stopped(*words, **more):
        more["cancel_event"].set()
        return real(*words, **more)

    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setenv("ARTIFACTS_DIR", str(out))
    monkeypatch.setattr(qa_native.qa_tools, "replay_cases", stopped)
    assert qa_native.main(["replay", "--target", str(target), "--cases", str(cases)]) == 2
    told = jobs.told(capsys.readouterr().out)
    assert told["error"]["code"] == "STOPPED" and _codes(told["gaps"]) == {"INPUTS_NOT_RUN": 1}


@pytest.mark.parametrize("command", ["run", "replay"])
def test_a_fault_in_a_protocol_job_still_leaves_a_report(tmp_path, monkeypatch, capfd, command):
    def fault(*_words):
        raise RuntimeError("a fault")

    out, target = tmp_path / "out", tmp_path / "target"
    out.mkdir()
    target.mkdir()
    (tmp_path / "campaign.py").write_text("x = 1\n")
    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setattr(qa_protocol, "_sarif_writer", fault)
    monkeypatch.setattr(qa_protocol.qa_protocol_replay, "validate", lambda _args: None)
    words = {"run": ["--campaign", str(tmp_path / "campaign.py"), "--workspace", str(tmp_path)],
             "replay": ["--from-job", str(tmp_path), "--target-container", str(target), "--port", "9000", "--protocol", "line"]}[command]
    assert qa_protocol.main([command, *words, "--artifacts-dir", str(out)]) == 1
    told = jobs.told(capfd.readouterr().out)
    assert told["error"]["code"] == "INTERNAL_ERROR" and told == jobs.told(out / "job-report.json")
    assert jobs.told(out / "heartbeat.json")["error"]["code"] == "INTERNAL_ERROR"


def test_the_last_heartbeat_tells_of_a_fault_after_the_campaign(tmp_path, monkeypatch, capfd):
    def ran(*_words, **more):
        beats = qa_native.qa_tools.HeartbeatWriter(more["heartbeat_file"], {"job_id": "job-1", "tool": "fuzzing"}, latest=more["latest_file"])
        beats.emit(state="completed", elapsed_seconds=1.0)
        return {"stop_reason": "completed", "limitations": [], "crash_count": 0, "hang_count": 0, "exec_count": 1, "engine": "afl",
                "duration_seconds": 1, "planned_seconds": 5, "cancelled": False, "target": "target", "runtime_error_count": 0}, "success"

    def fault(*_words):
        raise RuntimeError("a fault")

    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "target").write_text("x")
    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setenv("ARTIFACTS_DIR", str(out))
    monkeypatch.setattr(qa_native.qa_tools, "run_fuzz_native", ran)
    monkeypatch.setattr(qa_native, "_add_findings", fault)
    assert qa_native.main(["fuzz", "--engine", "afl", "--target", str(tmp_path / "target"), "--heartbeat-file", str(tmp_path / "beats.jsonl")]) == 1
    told = jobs.told(capfd.readouterr().out)["error"]
    assert told["code"] == "INTERNAL_ERROR" and "a fault" in told["message"]
    for last in (out / "heartbeat.json", (tmp_path / "beats.jsonl").read_text().splitlines()[-1]):
        last = jobs.told(last)
        assert last["error"]["code"] == "INTERNAL_ERROR" and "a fault" in last["error"]["message"]
        assert (last["data"]["exec_count"], last["data"]["crash_count"], last["data"]["engine"]) == (1, 0, "afl")  # not lost


def test_the_last_heartbeat_of_a_crash_log_that_says_nothing_is_an_error(tmp_path, monkeypatch, capfd):
    out, log = tmp_path / "out", tmp_path / "crash.log"
    out.mkdir()
    log.write_text("")
    monkeypatch.setenv("JOB_ID", "job-1")
    monkeypatch.setenv("ARTIFACTS_DIR", str(out))
    assert qa_native.main(["triage-log", "--log", str(log)]) == 1
    told, last = jobs.told(capfd.readouterr().out), jobs.told(out / "heartbeat.json")
    assert told["error"]["code"] == last["error"]["code"] == "LOG_MALFORMED"
