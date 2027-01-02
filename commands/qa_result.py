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
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "common") not in sys.path:
    sys.path.append(str(ROOT / "common"))

import qa_tools  # noqa: E402
import terminal_ui as ui  # noqa: E402
from result_screen import (  # noqa: E402
    ROWS, Live, band, cut, fact, fit, host_path, many, note, out, paint, rest, sign, title, took, width,
)
from spt_settings import seconds_text  # noqa: E402

# The names for the facts of a summary, as its lines start. None: the outcome or the bar above says it already.
FACTS = {
    "Target": "Target", "Engine": "Engine", "Duration": None, "CPU cores": "Cores", "Executions": "Runs", "Hangs": "Hangs",
    "Crashes": None, "Stop reason": "Ended", "Left out as repeats": "Repeats", "Earlier jobs of this campaign": "Earlier",
    "Seeds in/out": "Inputs", "Edges reached": "Edges", "Full rounds through the inputs": "Rounds", "Stability": "Stable",
    "Last new input": "New find", "Runtime errors that did not stop the campaign": "Errors",
    "Inputs": None, "Crashed again": None, "Did not crash this time": None, "Did not finish in": None, "Could not be run": None, "Not tried": "Skipped",
    "Output shortened": "Output", "Compared with the baseline": "Baseline",
    "Parse status": None, "Sanitizer": "Tool", "Crash type": None, "Signal": "Signal", "Top frame": "Place", "Stack hash": None,
    "Dedup hash": None, "Crash key": "Key", "Reports in the log": "Reports", "Reproduction": "Rerun", "Debugger": "gdb",
    "Debugger top frame": None, "Confidence": "Trust",
    "Mode": None, "Bytes before": "Before", "Bytes after": "After", "Input files": None, "Output files": None, "Unique hashes": None, "Duplicate count": "Copies", "Inputs immutable": None,
    "Protocol": "Protocol", "Campaign script": "Script", "Resumed": "Resumed", "Test cases": "Cases", "Failing cases": "Failing",
    "Findings": None, "Target container": "Server", "Cases skipped, because a value in them kept hanging the target": "Skipped",
    "Traffic records": "Traffic", "Packet capture": "Capture",
    "Findings of job": "Job", "Same target image": "Image", "Same target options": "Options",
}
# The results of a comparison with an earlier job, in words.
COMPARED = {"same": "the same", "changed": "changed", "not_comparable": "that can't be compared", "not_reproduced": "that did not crash now",
            "no_baseline": "not in it"}
# How a campaign can end that the outcome or a note says already.
SAID_OF_BUGS = ("Not listed here", "Crashes without a report", "Rows with the same place", "Each one is a lead")  # what the tables of a summary note
SAID = ("crash_found", "hang_found", "cancelled", "completed", "timeout_reached")


def wanted() -> bool:
    """Whether a person looks at this job in a terminal that can draw it."""
    return sys.stderr is not None and sys.stdout.isatty() and ui.styled(sys.stderr)


class ReplayProgress(Live, qa_tools.Progress):
    """The inputs of a replay as a step that changes in place."""

    def __init__(self) -> None:
        qa_tools.Progress.__init__(self)
        Live.__init__(self, "Crash Replay")
        self.done = False

    def replaying(self, target: str, total: int, limit: float) -> None:
        self.about = f"{target}  {sign('dot')}  {many(total, 'input')}, each for at most {took(limit)}"
        self.start_screen()
        qa_tools.dashboard = self
        with self.lock:
            self.progress.begin("Run the inputs")

    def replayed(self, elapsed: float, done: int, total: int, crashed: int, hung: int, now: str) -> None:
        with self.lock:
            self.progress.text = f"{done:,} of {total:,} inputs"
            found = [f"{crashed:,} crashed again" if crashed else "", f"{hung:,} did not finish in time" if hung else ""]
            below = list(filter(None, (", ".join(filter(None, found)), f"Now {qa_tools.shown_text(now)}",
                                       "Ctrl+C ends it early and keeps the results")))
            if not self.progress.stopped:
                self.progress.below = below

    def replay_ended(self, done: int, total: int) -> None:
        with self.lock:
            self.done = True
            self.progress.text = f"{done:,} of {total:,} inputs" if done < total else many(total, "input")

    def start_screen(self) -> None:
        Live.start(self)

    def start(self, text: str = "", planned: float | None = None) -> None:
        qa_tools.say(text)

    def stopping(self) -> None:
        """For a signal handler, so it takes no lock."""
        self.progress.stopped = True
        self.progress.below = ["Stopping, and saving the results"]

    def tell(self, text: str) -> None:
        with self.lock:
            out(("\r\x1b[J" if self.progress.drawn else "") + text)

    def close(self, good: bool = True) -> None:
        if qa_tools.dashboard is self:
            qa_tools.dashboard = None
            Live.close(self, good and self.done)
            self.leave()


# The result

def named(raw: dict[str, Any], kind: str) -> str:
    """The name of a problem: that of the sanitizer in words, or of its kind when that is only a signal."""
    exact = str(raw.get("crash_type") or "")
    words = exact.replace("-", " ") if re.fullmatch(r"[a-z]+(-[a-z]+)+", exact) and exact != "deadly-signal" else kind.replace("-", " ")
    words = {"arithmetic": "arithmetic error"}.get(words, words)
    return words[:1].upper() + words[1:]


class Problem(NamedTuple):
    role: str
    name: str
    place: str
    count: int
    more: list[str]
    known: bool  # whether a report says what and where it is, so that it counts as one bug


def problem(item: dict[str, Any]) -> Problem:
    """One finding, as the screen shows it."""
    place, names = qa_tools._stack_text(item)
    if "fields" in item or "message_path" in item:
        names = ""  # a part of a protocol message is no function, and the message of the finding says it
    role = "bad" if item["severity"] in ("critical", "high") else "warn"
    name, count, log = item["title"], item.get("occurrences", 1), (item.get("evidence") or {}).get("file", "")
    if item["rule_id"].startswith("crash-") and name.startswith("Program error: "):
        name = named(item.get("raw") or {}, item["rule_id"].removeprefix("crash-"))
        if name == "Unknown":
            name = "Crash without a report"
    # The end of a message is for whoever reads one finding alone.
    message = item["message"].partition(" This is a lead")[0]
    if not isinstance(item.get("raw"), dict):
        return Problem(role, name, place, count, [names, message] if names else [message], False)
    asked = item["raw"].get("requested_bytes")
    more = [names, log] + ([f"It asked for {asked:,} bytes"] if asked is not None else [])
    if (engine := item["raw"].get("engine_report") or {}).get("kind") == "hang":
        more.append("AFL++ saved it as a hang" + (f" in the {engine['build']} build" if engine["build"] not in ("", "target") else ""))
    return Problem(role, name, place, count, more, True)


def problems(findings: list[dict[str, Any]]) -> list[Problem]:
    """Each different problem, the worst first. The crashes that AFL++ saved are not listed: it does not say what they are."""
    found: list[Problem] = []
    hangs: dict[str, list[dict[str, Any]]] = {}
    not_run: list[dict[str, Any]] = []
    for item in findings:
        if item["rule_id"] == "replay-timeout":
            hangs.setdefault(qa_tools._stack_text(item)[1], []).append(item)
        elif item["rule_id"] == "replay-not-run":
            not_run.append(item)
        elif not item["rule_id"].startswith("afl-"):
            found.append(problem(item))
    found.sort(key=lambda one: (one.role != "bad", -one.count))
    for names, items in sorted(hangs.items(), key=lambda hang: -len(hang[1])):
        inputs = ", ".join(str(item.get("raw_source") or "") for item in items[:3]) + (" and others" if len(items) > 3 else "")
        late = max((item.get("input_time") or {}).get("took_seconds", 0) for item in items)
        found.append(Problem("warn", "Did not finish in time", qa_tools._stack_text(items[0])[0], len(items),
                             [*([names, items[0]["evidence"]["file"]] if names else [inputs]),
                              f"With more time it ended after {seconds_text(late)}" if late else ""], False))
    if not_run:
        found.append(Problem("warn", "Could not be run", "", len(not_run), [not_run[0]["message"]], False))
    return found


def show_problems(rows: list[Problem]) -> None:
    if not rows:
        return
    title("What went wrong")
    first = min(max(ui.cells(row.name) for row in rows[:ROWS]) + 3, width() // 2 if any(row.place for row in rows) else width() - 16)
    for role, name, place, count, more, _ in rows[:ROWS]:
        name, place, more = qa_tools.shown_text(name), qa_tools.shown_text(place), [qa_tools.shown_text(text) for text in more if text]
        often, room = many(count, "time") if count > 1 else "", max(width() - first - 5, 1)
        if ui.cells(f"{place}  {often}") > room:
            place, more = "", [place, *more]
        out(f"  {paint(sign('bad' if role == 'bad' else 'warn'), role)} {paint(fit(name, first, 2), 'bold')}{cut('  '.join(filter(None, (place, often))), room)}")
        if len(more) == 2 and ui.cells("     ".join(more)) < width() - 6:  # the functions and the log
            more = [f"  {sign('dot')}  ".join(more)]
        for text in more:
            lines = textwrap.wrap(ui.cut(text, 2000), max(width() - 6, 20))
            for line in [*lines[:2], *([cut(" ".join(lines[2:]), width() - 6)] if lines[2:] else [])]:
                out(f"    {paint(line, 'dim')}")
    rest(len(rows) - ROWS, "problems, in tool-result.json")
    out()


def shares(parts: Sequence[tuple[int, str, str]]) -> None:
    """How many inputs ended in which way, as one bar and in words."""
    parts, block = [part for part in parts if part[0]], "█" if ui.rich(sys.stderr) else "#"
    total, room = sum(count for count, _, _ in parts), min(60, width() - 6)
    if not total:
        return
    # Without colors, the kinds have different letters.
    blocks = [block] * len(parts) if paint(block, "bad") != block else ("█▓▒░" if ui.rich(sys.stderr) else "#=+.")
    # Each kind has at least one cell. The largest gives up what that takes.
    cells = [max(1, count * room // total) for count, _, _ in parts]
    cells[cells.index(max(cells))] += room - sum(cells)
    out("  " + "".join(paint(one * size, role) for one, size, (_, role, _) in zip(blocks, cells, parts)))
    words = [f"{count:,} {text}" for count, _, text in parts]
    gap = "   " if sum(ui.cells(text) + 5 for text in words) < width() else "\n  "
    out("  " + gap.join(f"{paint(one, role)} {text}" for one, (_, role, _), text in zip(blocks, parts, words)))
    out()


def outcome(report: dict[str, Any], kind: str, findings: list[dict[str, Any]], rows: list[Problem], runs: int | None = None, early: bool = False) -> None:
    """The band with what came out. runs are those of this job alone, where the summary says them. early: someone
    stopped a campaign before its time was over."""
    def said(role: str, text: str, beside: str = "") -> None:
        band(role, text, beside)
        if len(text) + len(beside) + 4 > width() - 4 and beside:  # the band has no room for it
            note("dim", beside)
            out()

    seconds = report.get("duration_seconds") or 0
    after = f"after {took(seconds)}" if seconds >= 1 else "in less than a second"
    replay, campaign, stopped = report.get("replay") or {}, report.get("campaign") or {}, bool(report.get("cancelled"))
    different = len([row for row in rows if row.known])
    # An error after the inputs had run, such as a full disk. With 2, some inputs did not run, which the counts say.
    broke = report["status"] == "error" and report["exit_code"] == 1
    code = f"{report['error_code']}: " if report.get("error_code") else ""
    early = early or bool(campaign.get("ended_early") or (campaign.get("recording") or {}).get("campaign_stopped"))
    why = qa_tools.shown_text(f"{code}{report.get('message', '')}")
    if kind == "Replay Summary" and replay.get("case_count") and (replay["reproduced_count"] or not broke):
        crashed, total, late = replay["reproduced_count"], replay["case_count"], replay["timeout_count"]
        failed = replay["environment_error_count"] - late
        if crashed:
            said("bad", f"{crashed:,} OF {many(total, 'INPUT', 'INPUTS')} CRASHED",
                 ", ".join(filter(None, (many(different, "different bug") if different else "", after))))
        elif late or failed:
            said("warn", f"{many(late, 'INPUT', 'INPUTS')} DID NOT FINISH IN TIME" if late else f"{many(failed, 'INPUT', 'INPUTS')} DID NOT RUN", after)
        elif stopped:
            said("warn", "STOPPED", f"{many(total, 'input')} without a crash")
        else:
            said("good", "NO INPUT CRASHED", f"{many(total, 'input')}, {after}")
        shares(((crashed, "bad", "crashed"), (late, "warn", "did not finish in time"), (failed, "warn", "did not run"),
                (replay["not_reproduced_count"], "good", "did not crash")))
        if replay["not_reproduced_count"]:
            note("dim", "An input that did not crash this time is no proof that its bug is fixed.")
            out()
        if broke:
            note("bad", why)
            out()
    elif report["status"] == "error":
        # Inputs had run, so this is no stop before the first one, but what came after it.
        stopped = stopped and not replay.get("case_count")
        # What was found before the error counts too.
        said("warn" if stopped else "bad", "STOPPED" if stopped else "ENDED WITH AN ERROR" if findings else "NO RESULT", after)
        if stopped and kind == "Replay Summary":
            note("warn", "It was stopped before an input had run to its end.")
        else:
            note("warn" if stopped else "bad", why)
        out()
    elif kind == "Fuzz Summary":
        crashes, hangs = campaign["crash_count"], campaign["hang_count"]
        runs = campaign["exec_count"] if runs is None else runs
        ran = f"{many(runs, 'run')} in {took(campaign['duration_seconds'])}"
        bad = len([row for row in rows if row.role == "bad"])
        if crashes:
            # With a crash of unknown cause, the bugs that are known are not all.
            known = different and not any(item["rule_id"] in qa_tools.UNEXPLAINED_CRASHES for item in findings)
            said("bad", f"{many(different, 'DIFFERENT BUG', 'DIFFERENT BUGS')} FOUND" if known else f"{many(crashes, 'CRASH', 'CRASHES')} FOUND", ran)
        elif bad:
            said("bad", f"{many(bad, 'PROBLEM', 'PROBLEMS')} FOUND", ran)
        elif hangs:
            said("warn", f"{many(hangs, 'INPUT', 'INPUTS')} DID NOT FINISH IN TIME", ran)
        else:
            said("good" if runs and not rows and not early else "warn", "NOTHING RAN" if not runs
                 else f"NO CRASH, BUT {many(len(rows), 'PROBLEM', 'PROBLEMS')}" if rows else "NO CRASH FOUND", ran)
    elif kind == "Crash Triage":
        again = "reproduced" if report["triage"]["reproduction"]["status"] == "reproduced" else ""
        if rows:
            said("bad", qa_tools.shown_text(rows[0].name).upper(), again)
        else:
            said("warn", "NO CRASH FOUND IN THE LOG", again)
    elif kind == "Corpus Summary":
        made = report["fixtures"]
        said("good", f"{many(made['output_file_count'], 'INPUT', 'INPUTS')} KEPT", f"of {made['input_file_count']:,}, {after}")
    elif kind == "Protocol Fuzzing Summary":
        count = campaign.get("test_case_count", 0)
        ran = f"{many(count, 'case')}, {after}"
        if report.get("target_unreachable"):
            said("bad", "THE TARGET STOPPED ANSWERING", f"{many(len(findings), 'finding')}, {ran}")
        elif findings:
            said("bad", many(len(findings), "FINDING", "FINDINGS"), ran)
        else:
            said("good" if count and not early else "warn", "NO FAILURE FOUND" if count else "NO CASE RAN", ran)
    elif kind == "Protocol Replay Summary":
        verdicts = replay["verdicts"]
        came, total = verdicts.get("reproduced", 0) + verdicts.get("flaky", 0), sum(verdicts.values())
        if total:
            said("bad" if came else "good" if verdicts.get("not_reproduced", 0) == total else "warn",
                 f"{came:,} OF {many(total, 'FINDING', 'FINDINGS')} CAME BACK", after)
        else:
            said("warn", "STOPPED" if stopped else "NOTHING WAS REPLAYED", after)
    else:
        said("good" if report["status"] == "success" else "bad", "DONE" if report["status"] == "success" else "FAILED", after)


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
        elif known == "Ended" and value in SAID or (known, value) in (("Hangs", "0"), ("Signal", "none")) or known == "Place" and explained:
            continue
        elif known == "Runs" and " (" not in value:
            continue  # the band has it
        elif known == "Baseline":
            facts.append((known, re.sub(r"\b(?:" + "|".join(COMPARED) + r")\b", lambda word: COMPARED[word[0]], value)))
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
    if name in ("Replay the crashes", "Replay the hangs"):
        about, _, words = "\n".join(lines).partition("```bash\n")
        words, _, after = words.partition("\n```")
        command(name, about.strip(), words)
        if after.strip():
            note("warn", after.strip())
        return
    title(name)
    rows = [[cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", line)[1:-1]] for line in lines if line.startswith("|")]
    for row in rows[2:2 + ROWS]:
        role = {"reproduced": "bad", "still crashes": "bad", "not reproduced": "good", "no longer crashes": "good"}.get(row[0], "warn")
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
    parts, rows = sections(text), problems(findings)
    runs = re.search(r"^- Executions: ([\d,]+)", text, re.MULTILINE)
    outcome(report, parts[0][0] if parts else "", findings, rows, int(runs[1].replace(",", "")) if runs else None,
            "\n- **Stopped early:**" in text)
    show_problems(rows)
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
    show_facts([line for line in shown if line], bool(rows))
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
