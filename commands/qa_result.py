"""What a person in a terminal sees of a fuzzing, replay or triage job: how far a replay is, and the result of each job.

Without a terminal nothing here runs. The result is that of the summary and the findings, which are files of the job.
"""

from __future__ import annotations

import json
import re
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "common") not in sys.path:
    sys.path.append(str(ROOT / "common"))

import qa_tools  # noqa: E402
import terminal_ui as ui  # noqa: E402
from result_screen import (  # noqa: E402
    ROWS, Live, band, cut, fact, fit, host_path, many, note, out, paint, rest, sign, title, took, width,
)

# The names for the facts of a summary, as its lines start. None: the outcome or the bar above says it already.
FACTS = {
    "Target": "Target", "Engine": "Engine", "Duration": None, "CPU cores": "Cores", "Executions": "Runs", "Hangs": "Hangs",
    "Crashes": None, "Stop reason": "Ended", "Left out as repeats": "Repeats", "Earlier jobs of this campaign": "Earlier",
    "Seeds in/out": "Inputs", "Edges reached": "Edges", "Full rounds through the inputs": "Rounds", "Stability": "Stable",
    "Last new input": "New find", "Runtime errors that did not stop the campaign": "Errors",
    "Inputs": None, "Crashed again": None, "Did not crash this time": None, "Did not finish in": None, "Could not be run": None,
    "Compared with the baseline": "Baseline",
    "Parse status": None, "Sanitizer": "Tool", "Crash type": None, "Signal": "Signal", "Top frame": "Place", "Stack hash": None,
    "Dedup hash": None, "Crash key": "Key", "Reports in the log": "Reports", "Reproduction": "Rerun", "Debugger": "gdb",
    "Debugger top frame": None, "Confidence": "Trust",
    "Mode": None, "Bytes before": "Before", "Bytes after": "After", "Input files": None, "Output files": None, "Unique hashes": None, "Duplicate count": "Copies", "Inputs immutable": None,
    "Protocol": "Protocol", "Campaign script": "Script", "Resumed": "Resumed", "Test cases": "Cases", "Failing cases": "Failing",
    "Findings": None, "Target container": "Server", "Cases skipped, because a value in them kept hanging the target": "Skipped",
    "Traffic records": "Traffic", "Packet capture": "Capture",
    "Findings of job": "Job", "Same target image": "Image", "Same target options": "Options",
}
# How a campaign can end that the outcome or a note says already.
SAID_OF_BUGS = ("Crashes without a report", "Rows with the same place", "Each one is a lead")  # what the tables of a summary note
SAID = ("crash_found", "hang_found", "cancelled", "completed", "timeout_reached")


def wanted() -> bool:
    """Whether a person looks at this job in a terminal that can draw it."""
    return sys.stderr is not None and sys.stdout.isatty() and ui.styled(sys.stderr)


class ReplayProgress(Live, qa_tools.Progress):
    """The inputs of a replay as a step that changes in place."""

    def __init__(self) -> None:
        qa_tools.Progress.__init__(self)
        Live.__init__(self, "Crash Replay")

    def replaying(self, target: str, total: int, limit: float) -> None:
        self.about = f"{target}  {sign('dot')}  {many(total, 'input')}, each for at most {took(limit)}"
        self.start_screen()
        qa_tools.dashboard = self
        with self.lock:
            self.progress.begin("Run the inputs")

    def replayed(self, elapsed: float, done: int, total: int, crashed: int, hung: int, now: str) -> None:
        with self.lock:
            self.progress.text = f"{done:,} of {total:,} inputs"
            found = [f"{crashed:,} crashed again" if crashed else "", f"{hung:,} did not finish" if hung else ""]
            stopping = self.progress.stopped
            self.progress.below = list(filter(None, (
                ", ".join(filter(None, found)), "" if stopping else f"Now {qa_tools.shown_text(now)}",
                "Stopping, and saving the results" if stopping else "Ctrl+C ends it early and keeps the results")))
            if done == total:
                self.progress.text = many(total, "input")

    def start_screen(self) -> None:
        Live.start(self)

    def start(self, text: str = "", planned: float | None = None) -> None:
        qa_tools.say(text)

    def stopping(self) -> None:
        """For a signal handler, so it only sets a flag."""
        self.progress.stopped = True

    def tell(self, text: str) -> None:
        with self.lock:
            out(("\r\x1b[J" if self.progress.drawn else "") + text)

    def close(self, good: bool = True) -> None:
        if qa_tools.dashboard is self:
            qa_tools.dashboard = None
            Live.close(self, good)
            self.leave()


# The result

def named(raw: dict[str, Any], kind: str) -> str:
    """The name of a problem: that of the sanitizer in words, or of its kind when that is only a signal."""
    exact = str(raw.get("crash_type") or "")
    words = exact.replace("-", " ") if re.fullmatch(r"[a-z]+(-[a-z]+)+", exact) and exact != "deadly-signal" else kind.replace("-", " ")
    words = {"arithmetic": "arithmetic error"}.get(words, words)
    return words[:1].upper() + words[1:]


def bugs(findings: list[dict[str, Any]]) -> list[tuple[str, str, str, list[str]]]:
    """(role, problem, how often, what else to know) of each different problem, the worst first."""
    found, hangs = [], {}
    for item in findings:
        place, names = qa_tools._stack_text(item)
        log = (item.get("evidence") or {}).get("file", "")
        if item["rule_id"] == "replay-timeout":
            hangs.setdefault(names, []).append((place, log, str(item.get("raw_source") or "")))
        elif "message_path" in item or "fields" in item:
            # It names the message and the field. The end is for whoever reads one finding alone.
            found.append((item, "", [item["message"].partition(" This is a lead")[0]]))
        elif isinstance(item.get("raw"), dict):
            asked = item["raw"].get("requested_bytes")
            found.append((item, place, [names, log] + ([f"It asked for {asked:,} bytes"] if asked is not None else [])))
    found.sort(key=lambda one: (one[0]["severity"] != "high", -one[0].get("occurrences", 1)))
    rows = [("bad", named(item["raw"], item["rule_id"].removeprefix("crash-")) if isinstance(item.get("raw"), dict) and place + "".join(more[:1])
             and item["rule_id"].startswith("crash-") else item["title"], place, item.get("occurrences", 1), more) for item, place, more in found]
    rows += [("warn", "Did not finish", items[0][0], len(items),
              [names, items[0][1]] if names else [", ".join(name for _, _, name in items[:3]) + (" and others" if len(items) > 3 else "")])
             for names, items in sorted(hangs.items(), key=lambda hang: -len(hang[1]))]
    return [(role, name, place, [many(count, "time") if count > 1 else "", *more]) for role, name, place, count, more in rows]


def show_bugs(findings: list[dict[str, Any]]) -> None:
    rows = bugs(findings)
    if rows:
        title("What went wrong")
    first = min(max((ui.cells(name) for _, name, _, _ in rows[:ROWS]), default=0) + 3, width() // 2 if any(row[2] for row in rows) else width() - 16)
    for role, name, place, (often, *more) in rows[:ROWS]:
        name, more = qa_tools.shown_text(name), [qa_tools.shown_text(text) for text in more if text]
        beside = "  ".join(filter(None, (qa_tools.shown_text(place), often)))
        out(f"  {paint(sign('bad' if role == 'bad' else 'warn'), role)} {paint(fit(name, first, 2), 'bold')}{cut(beside, max(width() - first - 5, 1))}")
        if len(more) > 1 and ui.cells("     ".join(more[:2])) < width() - 6:  # the functions and the log
            more[:2] = [f"  {sign('dot')}  ".join(more[:2])]
        for text in more:
            lines = textwrap.wrap(ui.cut(text, 2000), max(width() - 6, 20))
            for line in [*lines[:1], *([cut(" ".join(lines[1:]), width() - 6)] if lines[1:] else [])]:
                out(f"    {paint(line, 'dim')}")
    if rows:
        rest(len(rows) - ROWS, "problems, in tool-result.json")
        out()


def shares(parts: Sequence[tuple[int, str, str]]) -> None:
    """How many inputs ended in which way, as one bar and in words."""
    parts, block = [part for part in parts if part[0]], "█" if ui.rich(sys.stderr) else "#"
    total, room = sum(count for count, _, _ in parts), min(60, width() - 6)
    if not total:
        return
    # Each kind has at least one cell. The largest gives up what that takes.
    cells = [max(1, count * room // total) for count, _, _ in parts]
    cells[cells.index(max(cells))] += room - sum(cells)
    out("  " + "".join(paint(block * size, role) for size, (_, role, _) in zip(cells, parts)))
    out("  " + "   ".join(f"{paint(block, role)} {count:,} {text}" for count, role, text in parts))
    out()


def outcome(report: dict[str, Any], summary: str, findings: list[dict[str, Any]]) -> None:
    """The band with what came out."""
    seconds = report.get("duration_seconds") or 0
    after, kind = f"after {took(seconds)}" if seconds >= 1 else "in less than a second", summary.partition("\n")[0].removeprefix("# ")
    replay, campaign = report.get("replay") or {}, report.get("campaign") or {}
    different = len([row for row in bugs(findings) if row[0] == "bad"])
    several = many(different, "different bug") if different else ""
    if kind == "Replay Summary" and replay.get("case_count"):
        crashed, total, late = replay["reproduced_count"], replay["case_count"], replay["timeout_count"]
        failed = replay["environment_error_count"] - late
        if crashed:
            band("bad", f"{crashed:,} OF {many(total, 'INPUT', 'INPUTS')} CRASHED", ", ".join(filter(None, (several, after))))
        elif late or failed:
            band("warn", f"{many(late, 'INPUT', 'INPUTS')} DID NOT FINISH" if late else f"{many(failed, 'INPUT', 'INPUTS')} DID NOT RUN", after)
        elif report.get("cancelled"):
            band("warn", "STOPPED", f"{many(total, 'input')} without a crash")
        else:
            band("good", "NO INPUT CRASHED", f"{many(total, 'input')}, {after}")
        shares(((crashed, "bad", "crashed"), (late, "warn", "did not finish"), (failed, "warn", "did not run"),
                (replay["not_reproduced_count"], "good", "did not crash")))
        if replay["not_reproduced_count"]:
            note("dim", "An input that did not crash this time is no proof that its bug is fixed.")
            out()
    elif report["status"] == "error":
        band("warn" if report.get("cancelled") else "bad", "STOPPED" if report.get("cancelled") else "NO RESULT", after)
        code = f"{report['error_code']}: " if report.get("error_code") else ""
        note("bad", qa_tools.shown_text(f"{code}{report.get('message', '')}"))
        out()
    elif kind == "Fuzz Summary":
        crashes, hangs = campaign["crash_count"], campaign["hang_count"]
        ran = f"{many(campaign['exec_count'], 'run')} in {took(campaign['duration_seconds'])}"
        if crashes:
            band("bad", f"{many(different, 'DIFFERENT BUG', 'DIFFERENT BUGS')} FOUND" if different else f"{many(crashes, 'CRASH', 'CRASHES')} FOUND", ran)
        elif hangs:
            band("warn", f"{many(hangs, 'INPUT', 'INPUTS')} DID NOT FINISH", ran)
        else:
            band("good", "NO CRASH FOUND", ran)
    elif kind == "Crash Triage":
        if different:
            band("bad", bugs(findings)[0][1].upper(), "reproduced" if report["triage"]["reproduction"]["status"] == "reproduced" else "")
        else:
            band("warn", "NO CRASH FOUND IN THE LOG")
    elif kind == "Corpus Summary":
        made = report["fixtures"]
        band("good", f"{many(made['output_file_count'], 'INPUT', 'INPUTS')} KEPT", f"of {made['input_file_count']:,}, {after}")
    elif kind == "Protocol Fuzzing Summary":
        cases = many(campaign.get("test_case_count", 0), "case")
        if findings:
            band("bad", f"{many(len(findings), 'FINDING', 'FINDINGS')}", f"{cases}, {after}")
        else:
            band("warn" if report.get("target_unreachable") else "good",
                 "THE TARGET STOPPED ANSWERING" if report.get("target_unreachable") else "NO FAILURE FOUND", f"{cases}, {after}")
    elif kind == "Protocol Replay Summary":
        verdicts = replay["verdicts"]
        came, total = verdicts.get("reproduced", 0) + verdicts.get("flaky", 0), sum(verdicts.values())
        band("bad" if came else "good" if verdicts.get("not_reproduced", 0) == total else "warn",
             f"{came:,} OF {many(total, 'FINDING', 'FINDINGS')} CAME BACK", after)
    else:
        band("good" if report["status"] == "success" else "bad", "DONE" if report["status"] == "success" else "FAILED", after)


def sections(summary: str) -> list[tuple[str, list[str]]]:
    """(title, lines) of each part of a summary. The first is the list of its facts."""
    parts: list[tuple[str, list[str]]] = []
    for line in summary.splitlines():
        if heading := re.match(r"#{1,2} (.+)", line):
            parts.append((heading[1], []))
        elif parts:
            parts[-1][1].append(line)
    return parts


def show_facts(lines: Sequence[str], explained: bool) -> None:
    """explained says whether the problems above it have their place."""
    facts, noted = [], False
    for line in lines:
        text = line.removeprefix("- ").strip()
        if not text:
            continue
        name, _, value = text.partition(": ")
        known = next((label for start, label in FACTS.items() if re.match(re.escape(start) + r"(?: \(| \d|$)", name)), "")
        if text.startswith("**"):
            note("warn", text.replace("**", ""))
            noted = True
        elif known == "Inputs" and (counts := re.fullmatch(r"([\d,]+)/([\d,]+)", value)):
            facts.append((known, f"{counts[1]} at the start, {counts[2]} at the end"))
        elif known == "Ended" and value in SAID or value in ("none", "0") or known == "Place" and explained:
            continue
        elif known == "Runs" and " (" not in value:
            continue  # the band has it
        elif known in ("Image", "Options") and value in ("yes", "no"):
            facts.append((known, "the same as before" if value == "yes" else "not the same as before"))
        elif known in ("Before", "After"):
            facts.append((known, f"{int(value):,} bytes"))
        elif known:
            facts.append((known, value.partition(" (sha256 ")[0]))
        elif known == "":
            note("warn" if text.startswith("Stopped") else "dim", text)
            noted = True
    if noted:
        out()
    for name, value in facts:
        fact(name, value)
    if facts:
        out()


def command(name: str, about: str, words: str) -> None:
    """A command to copy. Its lines start at the edge and stay whole."""
    title(name)
    note("dim", about)
    out()
    for line in words.splitlines():
        out(ui.cut(line, 20_000))


def show_section(name: str, lines: list[str]) -> None:
    """A part of a summary that has no form of its own here."""
    if name == "Replay the crashes":
        about, _, words = "\n".join(lines).partition("```bash\n")
        words, _, after = words.partition("\n```")
        command(name, about.strip(), words)
        if after.strip():
            note("warn", after.strip())
        return
    title(name)
    rows = [[cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line)[1:-1]] for line in lines if line.startswith("|")]
    for row in rows[2:2 + ROWS]:
        role = {"reproduced": "bad", "not reproduced": "good"}.get(row[0], "warn")
        out(f"  {paint(sign('point'), role)} {paint(row[0], 'bold')}  " + cut("  ".join(filter(None, row[1:])), max(width() - len(row[0]) - 8, 1)))
    rest(len(rows) - 2 - ROWS, "rows, in the summary")
    for line in lines:
        if line and not line.startswith("|"):
            note("dim", line)


def show(report: dict[str, Any], summary: Path, log: str, *, on_host: bool = False) -> None:
    """The result of a job, when all of its files are written. on_host: these are no paths of a container."""
    text = qa_tools.shown_text(summary.read_text(encoding="utf-8")) if summary.is_file() else ""
    results = summary.parents[1]
    findings = json.loads((results / "tool-result.json").read_text(encoding="utf-8")).get("findings") or []
    outcome(report, text, findings)
    parts = sections(text)
    show_bugs(findings)
    shown = [line for _, lines in parts[1:] for line in lines if line.startswith(SAID_OF_BUGS)]
    for line in shown:
        note("dim", line)
    if shown:
        out()
    commands = [part for part in parts[1:] if part[0].startswith("Replay ")]
    for name, lines in parts[1:]:
        if not name.startswith(("Files, in ", "Different bugs", "Findings: ", "Where they were", "Replay ")):
            show_section(name, lines)
            out()
    shown = parts[0][1] if parts else []
    if parts and parts[0][0] == "Replay Summary":
        shown = [line for line in shown if not line.startswith("- Target")]  # the start says it
    show_facts([line for line in shown if line], bool(bugs(findings)))
    output = results.parents[1]
    folder = str(output) if on_host else host_path(output)
    fact("Results", f"{folder or output}/{results.relative_to(output)}", "accent")
    if log and report["status"] == "error":
        fact("Log", f"{folder or output}/{log}", "accent")
    if not folder:
        fact("", f"{output} is the folder that you mounted there")
    if report["exit_code"]:
        fact("Exit", f"{report['exit_code']}" + (f", because {report['failure_means']}" if report.get("failure_means") else ""))
    out()
    for name, lines in commands:
        show_section(name, lines)
        out()
