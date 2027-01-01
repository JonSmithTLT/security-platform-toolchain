"""Give the commands of this image that do one job the one form of every SPT answer, see commands/answer.py.

What a person sees comes from the same results, but not through here. Nothing here can make an export fail: it only reads
what the job says about itself.
"""

import argparse
import sys

from commands import answer  # Only the standard library here: check_page.py runs without the image too.


SCHEMAS = {
    "version": "spt.reader-version/1", "doctor": "spt.reader-doctor/1", "describe": "spt.program-description/1",
    "analyze": "spt.program-analysis/1", "run-script": "spt.program-analysis/1", "export-verbose": "spt.program-export/1",
    "check-export": "spt.export-check/1", "export": "spt.function-export/1", "verify-export": "spt.function-export/1",
    "store-login": "spt.stored-login/1",
}
PROGRESS = "spt.program-progress/1"
# The commands whose standard output belongs to another protocol, or that go on for weeks. Their errors go to standard error.
SERVERS = ("mcp", "headless", "bridge", "serve")
# Another run has the folder, or another program export.sqlite, so the same command works when that has ended. After any other failure of a job its output can
# be there already, so the same command would be refused.
BUSY = {"EXPORT_BUSY", "CHECKPOINT_BUSY"}
# What the short codes of `export` and `verify-export` mean. Nothing starts such a job again by itself. docs/tasks/ghidra-recovery.md says more about each.
MESSAGES = {
    "INVALID_ARGUMENTS": "An option is wrong or does not fit the others. See --help.",
    "INVALID_DESTINATION": "The output needs a full path in an existing folder, and no two outputs can have the same one.",
    "INVALID_EXPORT": "The export is not valid, is larger than this format takes, or does not have the checksum that was given.",
    "INVALID_CHECKPOINT": "The checkpoint is damaged, or its checksum is not the one that was given.",
    "CHECKPOINT_MISMATCH": "The checkpoint is of another program, revision, server or reader.",
    "CHECKPOINT_BUSY": "Another run uses this checkpoint.",
    "TARGET_EXISTS": "The output exists already. Give a new name.",
    "OUTPUT_UNWRITABLE": "The output cannot be written. Check the permissions and the free space.",
    "CAPTURE_TIMEOUT": "The time limit was over. Go on from the checkpoint, or allow more time.",
    "TIMEOUT": "Ghidra did not answer in time, so the work was given up.",
    "CANCELLED": "The command was stopped.",
    "SESSION_FAILED": "The session with Ghidra failed.",
    "SESSION_ENDED": "The session with Ghidra has ended.",
    "CONNECTION_FAILED": "The Ghidra Server cannot be reached. Check its host, its ports and the network.",
    "BACKEND_FAILED": "Ghidra did not start. Check the memory and the free space.",
    "UPSTREAM_FAILED": "Ghidra reported a failure.",
    "INCONSISTENT_RESULT": "The answer of Ghidra failed a check, so there is no export.",
    "EXPORT_UNREADABLE": "The export cannot be read. Check the name and the permissions.",
}


class Parser(answer.Parser):
    """A person at a terminal gets the usage alone, and an MCP client no line that is not of its protocol."""

    def error(self, message):
        if self._quiet():
            argparse.ArgumentParser.error(self, message)
        super().error(message)

    def refused(self, code, message):
        if not self._quiet():
            super().refused(code, message)

    @staticmethod
    def _quiet() -> bool:
        return sys.stdout.isatty() or sys.argv[1:2] and sys.argv[1] in SERVERS


def _gap(code, message, *, level=None, count=None):
    return {**answer.gap(code, message, count=count), **({"level": level} if level else {})}


def _code(text: str) -> str:
    return text.upper().replace("-", "_")


def findings(found: list) -> list[dict]:
    """What check-export found, the worst first, as gaps."""
    return [_gap(_code(item["code"]), item["text"], level=item["level"], count=item["count"]) for item in found]


def _recorded(result: dict) -> list[dict]:
    """What the records alone say is missing. Where the check ran to its end it has said the same, and more."""
    done = result["check"]["state"] == "done"
    counts = [
        ("FUNCTIONS_UNUSABLE", result["unusable_c"], "Functions with C that is blank or leaves out most of the code."),
        ("C_NOT_CHECKED", result["unchecked_c"], "Functions whose C could not be checked, because the check itself failed for them."),
    ]
    if not done:
        counts += [
            ("RECORDS_TIMED_OUT", result["timeouts"], "Records without content, because the time ran out."),
            ("RECORDS_FAILED", result["errors"], "Records without content, because the export of them failed."),
            ("FUNCTIONS_NONE", result["decompile_errors"], "Functions without any C. Their instructions are in the export."),
            ("FUNCTIONS_PARTIAL", result["partial_c"], "Functions with C that leaves something out or can be wrong in a place."),
            ("PARTS_FAILED", result["derived_errors"], "Parts of the export that were not made, because of an error."),
            ("ANALYSIS_CUT", int(result["analysis_timed_out"]), "Ghidra's analysis was cut short, so anything can be missing."),
        ]
    return [_gap(code, message, level="gaps", count=count) for code, count, message in counts if count]


def exported(result: dict) -> dict:
    """The end of export-verbose. Its status is `ok` only if the check ran and found nothing."""
    check = {key: value for key, value in result["check"].items() if key != "findings"}
    gaps = findings(result["check"]["findings"])
    for more in _recorded(result):
        # The records can have more functions without usable C than the check saw. The higher count is the safe one.
        known = next((item for item in gaps if item["code"] == more["code"]), None)
        if known is None:
            gaps.append(more)
        elif known["count"] < more["count"]:
            gaps[gaps.index(known)] = more
    if check["state"] != "done":
        gaps.insert(0, _gap("EXPORT_NOT_CHECKED", check["headline"], level="gaps"))
    if result["retry_error"]:
        gaps.append(_gap("RETRY_NOT_DONE", f"The other try of --retry-slow did not end: {result['retry_error']['message']}.", level="gaps"))
    file = result["sqlite"]
    if file["state"] in ("failed", "stopped") or file["old_file"]:  # --no-sqlite alone is no gap
        why = file["message"] or {"stopped": "that step was stopped", "off": "--no-sqlite left it out"}.get(file["state"], "that step failed")
        old = " The export.sqlite that is there is older than the export." if file["old_file"] else ""
        gaps.append(_gap("SQLITE_NOT_WRITTEN", f"The SQLite file was not written: {why.rstrip('.')}. The export is complete without it.{old}"))
    elif file["state"] == "done" and file["message"]:
        gaps.append(_gap("HISTORY_UNPROVEN", file["message"], level="doubts"))
    return answer.found(SCHEMAS["export-verbose"], {**result, "check": check}, gaps=gaps)


def checked(report: dict) -> dict:
    """The answer of check-export. It has the same gaps as the answer of the export itself."""
    data = {key: value for key, value in report.items() if key != "findings"}
    return answer.found(SCHEMAS["check-export"], data, gaps=findings(report["findings"]))


def done(task: str, result) -> dict:
    """The answer of a command that came to its end."""
    if task == "export-verbose":
        return exported(result)
    if task == "check-export":
        return checked(result)
    return answer.found(SCHEMAS[task], result, gaps=unanalyzed(result) if task in ("analyze", "run-script") else ())


def unanalyzed(result: dict) -> list[dict]:
    """What the analysis of analyze and run-script left out. An export has the same codes, but judges each function by its C and not by its jumps."""
    program, repair, gaps = result["program"], result["repair"], []
    if program["analysis"] == "disabled":
        return [answer.gap("NOT_ANALYZED", "Ghidra did not analyze this program, so most of it is missing.")]
    if program["analysis_timed_out"]:
        cut = "Java had almost no memory left" if program["analysis_cut_by"] == "memory" else "the time ran out"
        gaps.append(answer.gap("ANALYSIS_CUT", f"Ghidra's analysis was cut short, because {cut}. So functions and types can be missing."))
    if repair["state"] != "done":
        gaps.append(answer.gap("NOT_REPAIRED", "The step after Ghidra's analysis failed, so functions can end at a switch."))
    else:
        if late := repair["not_looked_at"]:
            gaps.append(answer.gap("SWITCHES_NOT_LOOKED_AT", "Functions with a jump that Ghidra could not follow got no answer, or none in "
                                   "time, so code can be missing there.", count=late))
        if left := repair["still_open"]:
            gaps.append(answer.gap("SWITCHES_STILL_OPEN", "Functions still have a jump that Ghidra could not follow. If it is a switch, "
                                   "code is missing there. It can also be a call through a table, which is fine.", count=left))
    return gaps


def failed(task: str, code: str, message: str | None = None) -> dict:
    """The answer of a command that did not come to its end."""
    code = _code(code)
    if not (message := message or MESSAGES.get(code)):
        from . import answers

        message = answers.words(code)
    return answer.failed(SCHEMAS.get(task), code, message, retry=answer.SAME if code in BUSY else answer.NO)


def heartbeat(beat: dict, *, result: dict | None = None, error=None) -> dict:
    """What a run says of itself while it goes on, and once more at its end. `beat` is from verbose_export.Watch."""
    step = beat["step"]
    data = {key: beat[key] for key in ("phase", "updated", "run_started", "elapsed_seconds")}
    # What the program file says about itself. Of a saved program it is known once Ghidra has opened it.
    data["facts"] = beat.get("facts")
    data["records"] = beat["progress"] if isinstance(beat["progress"], dict) else None
    if error is not None:
        return answer.failed(PROGRESS, error.code, error.message, retry=answer.NO, data={**data, "progress": None})
    if result is not None:
        return answer.found(PROGRESS, {**data, "progress": None}, gaps=exported(result)["gaps"])
    step = step or {"text": beat["phase"], "done": None, "total": None}
    told = answer.running(PROGRESS, data, step["text"], step["done"], step["total"])
    told["data"]["progress"] = {**step, **told["data"]["progress"]}
    return told
