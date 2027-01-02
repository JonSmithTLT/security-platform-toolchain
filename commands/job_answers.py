"""Give the jobs for fuzzing, replay, builds, tests and scans the one form of every SPT answer, see commands/answer.py.

A job keeps its own `report` while it works: `status` (success, failure, error), `exit_code`, `message` and its facts. Only
where it is written to job-report.json and printed, here it becomes an answer. A person's screen reads the report itself.

What a job could not do becomes a gap here, from the same records that the summary for a person is made of.
"""

import contextlib
import json
import math
import os
import sys
import traceback
from collections.abc import Callable, Iterable
from typing import Any, NoReturn, TextIO

try:
    import answer
    import command_help
except ImportError:
    from commands import answer, command_help


# From the tool and the stage that a job gives itself.
SCHEMAS = {
    "fuzzing": "spt.fuzzing/1", "crash-triage": "spt.crash-triage/1", "replay-runner": "spt.crash-replay/1",
    "corpus-tools": "spt.corpus-files/1", "protocol-fuzzing": "spt.protocol-fuzzing/1", "protocol-replay": "spt.protocol-replay/1",
    "preset": "spt.native-build/1", "analyze-source": "spt.source-analysis/1", "collect-coverage": "spt.coverage/1",
    "package-fixture": "spt.fuzz-fixture/1",
    "secrets": "spt.secret-scan/1", "osv-scanner": "spt.lockfile-scan/1", "image-scanner": "spt.vulnerability-scan/1",
    "sbom": "spt.package-list/1", "text": "spt.text-check/1", "all-checks": "spt.repository-checks/1",
    **dict.fromkeys(("result-normalizers", "diff-impact", "schema-validator", "re-lightweight"), "spt.file-job/1"),
}
OTHER_JOB = "spt.job/1"  # a job with no more than the facts of every job, or with a tool that SPT does not know
PROGRESS = "spt.job-progress/1"
DOCTOR = "spt.installed-tools/1"
# These are in the `job` of an answer, under these names, or in its status, error and gaps.
OWN = {"schema_version", "job_id", "tool", "stage", "timestamp", "duration_seconds", "exit_code", "status", "message", "error_code", "gaps"}
RUNNING_STATES = ("starting", "checking_seeds", "running")
# How a job can end that did its work. Any other last state is an error.
GOOD_ENDS = ("completed", "cancelled", "crash_found", "hang_found")
STEPS = {"starting": "The job starts", "checking_seeds": "Checking the inputs that it starts with", "running": "At work"}
# What a job without a code of its own ends with. The message says more.
FAILED, NOT_STARTED, NOT_WRITTEN = "JOB_FAILED", "JOB_NOT_STARTED", "REPORT_NOT_WRITTEN"

ENDED_FIRST = "the target ended first"
NOT_YET = "it was not read yet"

gap = answer.gap


def data_schema(report: dict[str, Any]) -> str:
    mode = report["metadata"]["mode"] if report["tool"] == "native-ci" else report["stage"]
    return SCHEMAS.get(mode) or SCHEMAS.get(report["tool"], OTHER_JOB)


def of(report: dict[str, Any]) -> dict[str, Any]:
    """The answer of a job that has ended. What it found, such as a crash, is no error and no gap.

    `failure` is an error if the report has an `error_code`, such as failed tests. Without one the job did all its work, and
    only its exit code tells a script about what it found."""
    job = {"id": report["job_id"], "tool": report["tool"], "stage": report["stage"], "state": "finished",
           "started_at": report["timestamp"], "seconds": report.get("duration_seconds", 0), "exit_code": report["exit_code"],
           "message": report.get("message", "")}
    data = {"job": job, **{key: value for key, value in report.items() if key not in OWN}}
    schema, gaps = data_schema(report), report.get("gaps", ())
    if report["status"] == "error" or report.get("error_code"):
        return answer.failed(schema, code(report.get("error_code")), job["message"] or "The job failed. Its log says more.", data=data, gaps=gaps)
    return answer.found(schema, data, gaps=gaps)


def code(text: str | None) -> str:
    return text.upper().replace("-", "_") if text else FAILED


class Parser(answer.Parser):
    """Mistakes in the options are told on standard error as always. A program that reads standard output gets an answer too."""

    def error(self, message: str) -> NoReturn:
        if self._reading or not for_a_program():
            command_help.Parser.error(self, message)
        super().error(message)

    def refused(self, code: str, message: str) -> None:
        if for_a_program():
            try:
                super().refused(code, message)
                sys.stdout.flush()
            except (OSError, ValueError):
                _no_reader()


def for_a_program() -> bool:
    return sys.stdout is not None and not sys.stdout.isatty()


def _no_reader() -> None:
    """Nobody reads standard output, or its disk is full. Without this, Python fails again at its end, with another exit code."""
    with contextlib.suppress(OSError, ValueError):
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def say_refused(error: Exception, *, began: bool = False) -> None:
    """Tell a program why a job did not start, or could not leave a report. A person reads it on standard error."""
    if not for_a_program():
        return
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        return  # the answer of the job itself could not be written, so another one cannot either
    error_code = getattr(error, "code", None)
    told = answer.failed(None, error_code if isinstance(error_code, str) else NOT_WRITTEN if began else NOT_STARTED,
                         str(error) or type(error).__name__)
    try:
        print(json.dumps(told), flush=True)
    except (OSError, ValueError):
        _no_reader()


def report_of(told: dict[str, Any]) -> dict[str, Any]:
    """The facts of the job whose job-report.json this is, also of one from before these answers. ValueError if it is none."""
    if told.get("schema") != answer.SCHEMA:
        return told
    try:
        job, error = told["data"]["job"], told["error"]
        return {**{key: value for key, value in told["data"].items() if key != "job"}, "job_id": job["id"], "tool": job["tool"],
                "stage": job["stage"], "timestamp": job["started_at"], "duration_seconds": job["seconds"],
                "exit_code": job["exit_code"], "message": job["message"], "gaps": told["gaps"],
                "status": "error" if error else "success" if job["exit_code"] == 0 else "failure",
                **({"error_code": error["code"]} if error else {})}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"no report of a job: {type(exc).__name__}: {exc}") from exc


def beat(fields: dict[str, Any]) -> dict[str, Any]:
    """A heartbeat of a job. `state` says how it ended, or that it goes on, and the other fields are its numbers."""
    state = fields["state"]
    data = {key: value for key, value in fields.items() if key not in ("finished", "error_code", "message")}
    if data.get("planned_seconds", 0) < 0:  # a job that was refused for this time limit
        del data["planned_seconds"]
    if state in RUNNING_STATES:
        return answer.running(PROGRESS, data, *_step(fields))
    data["progress"] = None
    if state in GOOD_ENDS:
        return answer.found(PROGRESS, data)
    return answer.failed(PROGRESS, code(fields.get("error_code") or fuzzer_failed(state)),
                         fields.get("message") or f"The job failed ({state}). Its log says more.", data=data)


def _step(fields: dict[str, Any]) -> tuple[str, int | None, int | None]:
    """What the job does now, and how far it is, by what it counts or else by its time. Work without an end has no total."""
    # AFL++ counts the runs of the earlier jobs too, and a limit is for this job alone.
    fields = {**fields, "exec_count": fields.get("job_exec_count", fields.get("exec_count"))}
    text = "Saving the results" if fields.get("saving") else STEPS[fields["state"]]
    if fields.get("saving") or fields["state"] != "running":
        return text, None, None
    for done, total in (("inputs_done", "inputs_total"), ("findings_done", "findings_total"), ("exec_count", "planned_runs"),
                        ("test_case_count", "planned_cases"), ("elapsed_seconds", "planned_seconds")):
        if fields.get(total) and isinstance(fields.get(done), (int, float)) and math.isfinite(fields[done]):
            return text, min(int(fields[done]), int(fields[total])), int(fields[total])
    return text, None, None


def fields_of(told: Any) -> dict[str, Any]:
    """The numbers of a heartbeat that another process wrote, as they were before beat(). ValueError if it is none.

    An image of 1.0 wrote them without the form around them."""
    if isinstance(told, dict) and isinstance(told.get("state"), str):
        return {key: value for key, value in told.items() if key != "finished"}
    if not isinstance(told, dict) or not isinstance(told.get("data"), dict):
        raise ValueError("no heartbeat of a job")
    error = told["error"] if isinstance(told.get("error"), dict) else {}
    return {**{key: value for key, value in told["data"].items() if key != "progress"},
            **({"error_code": error.get("code", ""), "message": error.get("message", "")} if error else {})}


def fuzzer_failed(state: str) -> str:
    """The code of a campaign whose engine did not end as it should."""
    return "CRASH_NOT_SAVED" if state == "crash_unsaved" else "" if state == "error" else "FUZZER_FAILED"


def fuzzing_gaps(campaign: dict[str, Any]) -> list[dict[str, Any]]:
    """What a fuzzing campaign with AFL++ or libFuzzer did not do, from its fuzz-campaign.json."""
    gaps = _stopped(campaign, campaign.get("planned_seconds") or campaign.get("planned_runs"))
    if campaign.get("ended_early"):
        gaps.append(gap("ENGINE_ENDED_EARLY", f"The engine stopped by itself after {campaign['engine_seconds']} s. logs/fuzzing.log says why"))
    _count(gaps, campaign.get("crashes_without_cause"), "CRASHES_NOT_EXPLAINED",
           "Saved crashes without a report of their cause. They can be other bugs than those that have one. Replay them to see")
    return gaps + limitations(campaign["limitations"])


def limitations(texts: Iterable[str]) -> list[dict[str, Any]]:
    return [gap("LIMITATION", text) for text in texts]


def _stopped(record: dict[str, Any], planned: Any) -> list[dict[str, Any]]:
    """A job that was to run until somebody stops it lacks nothing when that happens."""
    return [gap("STOPPED_EARLY", "The job was asked to end before its work was done")] if record.get("cancelled") and planned else []


def triage_gaps(triage: dict[str, Any]) -> list[dict[str, Any]]:
    gaps, ran, debugger = [], triage["reproduction"], triage["debugger"]
    if triage["parse_status"] != "parsed":
        gaps.append(gap("LOG_NOT_UNDERSTOOD", f"The crash log is {triage['parse_status']}: it has no report that SPT knows"))
    if ran["status"] in ("execution_error", "timeout"):
        gaps.append(gap("INPUT_NOT_RUN", f"The input did not run to its end: {ran['detail'] or ran['status']}"))
    if debugger["status"] in ("execution_error", "timeout"):
        gaps.append(gap("DEBUGGER_FAILED", f"gdb gave no stack: {debugger['detail'] or debugger['status']}"))
    return gaps + limitations(triage["limitations"])


def replay_gaps(replay: dict[str, Any]) -> list[dict[str, Any]]:
    """The inputs that a replay cannot say anything about."""
    gaps, slow = [], replay.get("timeout_count", 0)
    if left := replay.get("not_run_count"):
        gaps.append(gap("INPUTS_NOT_RUN", "The job was asked to end before these inputs ran" if replay.get("cancelled") else
                        "These inputs were not tried, because others before them did not finish in time. To try all, leave out --max-timeouts", count=left))
    if slow:
        gaps.append(gap("INPUTS_TIMED_OUT", f"These inputs did not finish in time. For more time, set {'--slow-after' if replay.get('slow_after_seconds') else '--timeout'}", count=slow))
    if (broken := replay["environment_error_count"] - slow) > 0:
        gaps.append(gap("INPUTS_FAILED_TO_RUN", "These inputs could not be run. The log says why", count=broken))
    if cut := replay.get("output_cut_count"):
        gaps.append(gap("OUTPUT_SHORTENED", "The middle of what the target printed for these inputs is not kept. For more, set --max-output-mb", count=cut))
    bugs = (replay.get("fix_check") or {}).get("bugs", [])
    if unknown := sum((bug["changed_lines"] or {}).get("answer") == "not_known" for bug in bugs):
        gaps.append(gap("CHANGED_LINES_NOT_KNOWN", "Whether the changed lines ran is not known for these bugs. replay.fix_check says why", count=unknown))
    return gaps


def protocol_gaps(campaign: dict[str, Any], *, pcap_wanted: bool = False) -> list[dict[str, Any]]:
    """What a protocol fuzzing campaign did not do or could not save, from its protocol-campaign.json."""
    recording, checks, memory = campaign["recording"], campaign.get("state_checks"), campaign.get("target_memory")
    gaps = _stopped(campaign, campaign["planned_seconds"] or campaign["max_cases"])
    if campaign["target_unreachable"]:
        gaps.append(gap("TARGET_UNREACHABLE", "The target accepted no connection any more at the end"))
    _count(gaps, campaign.get("cases_skipped"), "CASES_SKIPPED", "These cases did not run, because a value in them kept hanging the target")
    _count(gaps, campaign["failed_checks_beyond_finding_limit"], "FINDINGS_NOT_LISTED",
           f"More failed checks than the {campaign['finding_limit']} findings that a job lists")
    _count(gaps, campaign["unreported_dropped"]["jobs"], "EARLIER_JOBS_LOST",
           f"Earlier jobs whose results no job reports, with {campaign['unreported_dropped']['failing_cases']} failing cases")
    if recording["stopped"]:
        gaps.append(gap("RECORDS_STOPPED", "There was no more room for traffic records: " + (
            "the limit is reached" if recording["stopped"] == "limit" else "the disk is nearly full")
            + ("" if not recording["campaign_stopped"] else ". The campaign stopped with them")))
    _count(gaps, recording["records_lost"], "RECORDS_LOST", "Traffic records that could not be written")
    if recording.get("copy_cut_reason") in ("no_space", "copy_failed"):
        gaps.append(gap("RECORDS_NOT_COPIED", "Some traffic records of failing cases are not in the artifacts"))
    if pcap_wanted and campaign["pcap_status"] != "captured":
        gaps.append(gap("NO_PACKET_CAPTURE", f"There is no packet capture: {campaign['pcap_status']}"))
    if checks is not None and not checks["active"]:
        gaps.append(gap("STATE_CHECKS_OFF", "The script's state checks were not asked: they need a target in its own container"))
    elif checks is not None:
        for name, item in checks["checks"].items():
            if item["given_up"]:
                gaps.append(gap("STATE_CHECK_GIVEN_UP", f"This state check was given up after {item['asked']} times, because {item['given_up']}", at=[name]))
            if item["bad_starts"]:
                gaps.append(gap("STATE_CHECK_NOT_ASKED", "So many new targets gave no usable answer to this state check", count=item["bad_starts"], at=[name]))
        _count(gaps, checks["messages_untried"], "MESSAGES_NOT_TRIED",
               "Messages of the campaign that were not tried before the first case. If one of them changes an answer, a finding of a state check can be wrong")
    if memory is not None:
        _count(gaps, memory["not_compared"], "MEMORY_NOT_COMPARED", "Times that the target's memory grew and SPT could not compare it with a normal run")
    return gaps


def still(report: dict[str, Any], what: str, work: Callable[[], None], log: TextIO | None = None) -> None:
    """Do the work that is left after a job has its result. A fault in it is an error, but must not cost the job its report."""
    try:
        work()
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc(file=log)
        said = f"{what} ({type(exc).__name__}: {exc})"
        if report["status"] == "error":  # the first error stays
            report["message"] = f"{report.get('message', '')}; {said}"
        else:
            report.update(status="error", exit_code=1, error_code=getattr(exc, "code", None) or "INTERNAL_ERROR", message=said)


def container_gaps(container: dict[str, Any], problem: str | None) -> list[dict[str, Any]]:
    """What is missing of the target's container: `problem` is why its files are not complete."""
    gaps: list[dict[str, Any]] = []
    if problem:
        gaps.append(gap("TARGET_FILES_INCOMPLETE", f"raw/target/ is not complete ({problem})"))
    _count(gaps, container.get("logs_not_kept"), "TARGET_LOGS_NOT_KEPT", "Starts of the target whose output was not kept")
    memory = container.get("memory") or {}
    # A short start has nothing to read, neither memory nor threads. But if no start had, nothing was watched.
    if memory.get("unread") != ENDED_FIRST or not memory["starts_read"]:
        _count(gaps, memory.get("starts_unread"), "TARGET_MEMORY_NOT_READ", f"Starts of the target whose memory could not be read: {memory.get('unread')}")
    signals = container.get("signals") or {}
    for name, source in (signals.get("sources") or {}).items():
        if source["starts_unread"]:
            gaps.append(gap("TARGET_LOG_NOT_READ", f"Starts of the target whose log could not be read: {source['unread']}", count=source["starts_unread"], at=[name]))
        if source["gaps"]:
            gaps.append(gap("TARGET_LOG_INTERRUPTED", "Times that a part of the target's log was missed", count=source["gaps"], at=[name]))
    threads = signals.get("threads") or {}
    if threads.get("starts_unread") and (threads["unread"] != ENDED_FIRST or not threads["starts_read"]):
        gaps.append(gap("TARGET_THREADS_NOT_READ", f"Starts of the target whose threads could not be watched: {threads['unread']}", count=threads["starts_unread"]))
    if container.get("stop") == "not_confirmed":
        gaps.append(gap("TARGET_STOP_NOT_CONFIRMED", "Nobody confirmed that the target ended, so its last output can be missing"))
    if container.get("error"):
        gaps.append(gap("TARGET_STATE_NOT_READ", f"What the host command knows of the target cannot be read: {container['error']}"))
    return gaps


def protocol_replay_gaps(replay: dict[str, Any]) -> list[dict[str, Any]]:
    """What a replay of the findings of a protocol job did not try, from its protocol-replay.json."""
    gaps = _stopped({"cancelled": replay["stop_reason"] == "cancelled"}, True)
    if replay["budget_reached"]:
        gaps.append(gap("TIME_IS_UP", "The time of the job was up before its work was done. For more, set --timeout"))
    _count(gaps, replay["verdicts"].get("not_run"), "FINDINGS_NOT_RUN", "Findings that were not replayed")
    _count(gaps, replay["verdicts"].get("not_replayable"), "FINDINGS_NOT_REPLAYABLE", "Findings that cannot be replayed. The result says why for each")
    return gaps


def native_gaps(report: dict[str, Any]) -> list[dict[str, Any]]:
    """What a build, its tests, the analysis and the coverage did not check."""
    gaps: list[dict[str, Any]] = []
    tests, analysis, coverage = (report.get(name) or {} for name in ("tests", "analysis", "coverage"))
    _count(gaps, tests.get("skipped"), "TESTS_SKIPPED", "Tests that the project skipped")
    if analysis:
        for name, code_of, text in (
            ("cppcheck_not_in_full", "CPPCHECK_GAVE_UP", "cppcheck gave up in these files"),
            ("clang_tidy_not_in_full", "CLANG_TIDY_NOT_READ", "clang-tidy could not read these files outside compile_commands.json"),
            ("clang_tidy_failed", "CLANG_TIDY_FAILED", "clang-tidy failed in these files"),
        ):
            if files := sorted({item["file"] or "a file that it does not name" for item in analysis.get(name, ())}):
                gaps.append(gap(code_of, text, count=len(files), at=files))
        for name, code_of in (("cppcheck", "CPPCHECK_NOT_FINISHED"), ("clang_tidy", "CLANG_TIDY_NOT_FINISHED")):
            if analysis.get(name, "ran") != "ran":
                gaps.append(gap(code_of, f"{name.replace('_', '-')} did not check everything: {analysis[name]}"))
        _count(gaps, analysis.get("cppcheck_files_without_flags"), "COMPILE_FLAGS_UNKNOWN",
               "Files that cppcheck read without their compile flags, and so with less certainty")
    for name, code_of, text in (
        ("sources_not_found", "SOURCES_NOT_FOUND", "Sources in the coverage data that are not in the project"),
        ("folders_not_read", "FOLDERS_NOT_READ", "Folders that could not be read, so their coverage is missing"),
        ("objects_never_run", "OBJECTS_NEVER_RUN", "Object files that no test ran. Their lines are not in the coverage"),
    ):
        _count(gaps, coverage.get(name), code_of, text)
    return gaps


def _count(gaps: list[dict[str, Any]], count: int | None, code_of: str, text: str) -> None:
    if count:
        gaps.append(gap(code_of, text, count=count))
