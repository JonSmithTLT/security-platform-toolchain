"""What analyze, run-script and export-verbose show a person in a terminal: the steps of Ghidra while it works, and the result.

Without a terminal nothing here runs. verbose_export.Watch says how far the run is, in the form of a heartbeat.
"""

import contextlib
import json
import re
import signal
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in ("common", "commands"):
    if str(ROOT / folder) not in sys.path:
        sys.path.append(str(ROOT / folder))

import terminal_ui as ui  # noqa: E402
from result_screen import SCREEN, Live, band, cut, fact, held, host_path, many, note, out, paint, sign, title, took, width  # noqa: E402

from . import batch, earlier, facts, gaps, local_batch, trust, verbose_export  # noqa: E402
from . import steps as table  # noqa: E402

NAMES = {"analyze": "Ghidra Analysis", "run-script": "Ghidra Script", "export-verbose": "Ghidra Export"}
# The names for a person, by the step of a heartbeat. The others belong to the step before them.
STEPS = {key: step.screen for key, step in table.STEPS.items() if step.screen}
EXPORT = ("open", "list", "records", "records:function", "check", "global_access", "pointer_access", "verdict", "sqlite")
# How many slow functions have a line of their own.
SLOW = 2
# What the end of an export says if nothing else is wrong, by the verdict of the check.
VERDICTS = {"damaged": "EXPORTED, BUT DAMAGED", "unfinished": "EXPORTED, WITH GAPS", "gaps": "EXPORTED, WITH GAPS", "doubts": "EXPORTED, WITH DOUBTS",
            "nothing_found": "EXPORTED", None: "EXPORTED, NOT CHECKED"}
LOGS = {"analyze": "raw", "run-script": "raw", "export-verbose": "logs"}
LEVELS = ("INFO  ", "WARN  ", "ERROR ", "DEBUG ")  # A message in the log of Ghidra starts with one and ends with (ItsClass).
LAST_BYTES = 4 * 1024 * 1024
FAILED = {"analyze": "ANALYSIS FAILED", "run-script": "SCRIPT FAILED", "export-verbose": "EXPORT NOT FINISHED"}


def wanted() -> bool:
    """Whether a person looks at this command in a terminal that can draw it."""
    return sys.stdout.isatty() and ui.styled(sys.stderr)


NO_WHOLE = {"steps_ran": 0, "steps_waiting": 0, "slowest": [], "estimate": None}


class GhidraScreen(Live):
    """The steps of one run. show() gets each heartbeat."""

    SECONDS = 1  # between two looks at the progress

    def __init__(self, args):
        self.args, self.task = args, args.task
        # With --fill-gaps the export itself says what was read, and how.
        self.fills, kept = getattr(args, "fill_gaps", False), {}
        if self.fills:
            kept = _manifest(args.output)
        self.gaps = set(gaps.listed(kept)) if kept else set()
        self.partial = {item["id"] for item in kept.get("untrusted_c", ()) if item["grade"] == trust.PARTIAL}
        self.analyzed = kept["identity"]["analysis"] != "disabled" if kept else not args.no_analysis
        project = getattr(args, "local_project", None)
        server = self.task == "export-verbose" and args.path and not project
        self.what = verbose_export.shown(kept["program"]["file_name"] if kept else args.path or "the program" if server or project
                                         else args.file.name if args.file else "the program")
        about = f"{self.what}{f', revision {args.revision}' if args.revision else ''}, from the Ghidra Server" if server else self.what
        if self.fills:
            about = f"{self.what}, only what is missing"
        self.memory = f"up to {args.heap_mb or local_batch.default_heap_mb():,} MiB of memory"
        super().__init__(NAMES[self.task], about if self.task == "export-verbose" else f"{about}  {sign('dot')}  {self.memory}")
        packed = self.task == "export-verbose" and args.file and batch.is_packed(args.file)
        steps = ["connect", "copy"] if server else ["take", "copy"] if project else ["unpack"] if packed else ["import", *(() if args.no_analysis else ("analyze", "script", "save"))]
        if self.fills:
            steps = []
        if self.task == "export-verbose":
            # The export looks for these functions itself.
            steps = [step for step in steps if step != "script"] + (["switches"] if "save" in steps else []) + list(EXPORT)
            kinds = [kind.strip() for kind in args.kinds.split(",")]
            if kept:  # The records have the singular.
                kinds = [f"{kind}s" for kind in kept["identity"]["kinds"]]
            if "all" not in kinds and not {"functions", "globals"} <= set(kinds):
                steps = [step for step in steps if not step.endswith("_access")]
            if args.no_sqlite:
                steps.remove("sqlite")
            if kept:  # Only these are exported again.
                kinds = [f"{kind}s" for kind, _ in self.gaps]
            if "all" not in kinds and "functions" not in kinds:
                steps.remove("records:function")
            if set(kinds) == {"functions"}:
                steps.remove("records")
        self.names = dict(STEPS)
        if self.task != "export-verbose" and not args.project_dir:
            # Ghidra's script says this step anyway, but nothing is saved.
            steps = [step for step in steps if step != "save"]
            del self.names["save"]
        if self.task == "run-script":
            self.names["script"] = f"Run {verbose_export.shown(args.post_script)}"
            # The script ends before Ghidra saves a project.
            steps = [step for step in steps if step not in ("script", "save")] + ["script"]
        if not self.analyzed:
            self.names["open"] = "Open the program"
        elif self.task == "export-verbose" and (server or project or packed):
            # Nothing has looked for its missed functions yet.
            self.names["open"] = table.OPEN_AND_ADD
        self.step, self.functions, self.whole, self.adds = "", None, "", False
        self.known = False  # whether the versions stand there
        self.pending = False  # whether --retry-slow follows
        self.retries, self.each = 0, ""  # how many items --retry-slow tries, and for how long
        self._plan(self.names[step] for step in steps)
        self.had = set(self.progress.plan)

    @staticmethod
    def add(text: str) -> None:
        """What else to know about the run, before its first step."""
        for line in textwrap.wrap(text, width() - 3):
            out(f"  {paint(cut(line, width() - 3), 'dim')}")

    def facts(self, told: dict | None) -> None:
        """What the program file says about itself, and who exports it. None: it is a saved program, and Ghidra has to open it first."""
        with self.lock:
            if self.progress.drawn:
                # The step at work is drawn again below this.
                out("\r\x1b[J", end="")
                self.progress.drawn = False
            rows = []
            if told:
                size = "" if told["size"] is None else table.size(told["size"])
                rows = [("Program", facts.about(told), size, False), *facts.lines(told)]
            if not self.known:
                rows.append(("Filled by" if self.fills else "Exported by", verbose_export.exported_by(), self.memory, False))
            self.known = True
            for name, text, more, warns in rows:
                text = cut(verbose_export.shown_text(text), width() - 16)
                more = cut(verbose_export.shown_text(more), max(width() - 18 - len(text), 0)) if width() - 18 - len(text) > 12 else ""
                out(f"  {paint(f'{name:<13}', 'accent')}{paint(text, 'warn') if warns else text}" + (f"  {paint(more, 'dim')}" if more else ""))
            if not self.step:
                out()

    def _plan(self, names) -> None:
        self.progress.plan = list(dict.fromkeys(names))
        self.progress.column = max(self.progress.column, *(len(name) + 2 for name in self.progress.plan))

    def fill(self, what: str) -> None:
        """What a run with --fill-gaps exports."""
        self.add(f"Exports {what}")

    def retry(self, count: int, seconds: float) -> None:
        """The steps of --retry-slow, after all others."""
        with self.lock:
            self.retries = count
            slow = f"Try {many(count, 'slow item')} again"
            self.each = f"Each gets up to {verbose_export.span(int(seconds))} (--retry-slow)"
            self.names |= {"open": STEPS["open"], "list": slow, "records": slow, "records:function": slow}
            last = [step for step in EXPORT[EXPORT.index("check"):] if self.names[step] in self.had]
            self.names |= {step: f"{self.names[step]} again" for step in last}
            self._plan([self.names["open"], slow, *(self.names[step] for step in last)])

    def retry_failed(self) -> None:
        """The rest of these steps does not come."""
        with self.lock:
            if self.step not in (self.names["open"], self.names["records"], *(self.names[step] for step in EXPORT)):
                self._begin(self.names["open"])
            self.progress.plan = []
            self.progress.wrong, self.whole = True, "failed"

    def show(self, beat: dict) -> None:
        phase, step = beat["phase"], beat["step"]
        if phase not in verbose_export.PARTS or step is None:
            return
        with self.lock:
            name = step["name"]
            row = self._row(step, beat["progress"])
            # Ghidra analyzes and saves what was added too, on the same line.
            self.adds = phase == "analysis" and (self.adds or name in ("duplicate", "added", "switches"))
            if self.adds and self.names["switches"] != self.step:
                self._begin(self.names["switches"])
            if name == "analyze" and self.step == self.names["script"]:
                # Functions that were missed bring new code, which Ghidra analyzes too.
                self.names["analyze"] = "Analyze what was added"
            if not self.adds and row in self.names and self.names[row] != self.step:
                if name == "records" and self.step == self.names["list"] and not self.retries:
                    self.whole = many(sum(beat["progress"]["totals"].values()), "item")
                self._begin(self.names[row])
            self.functions = step["functions_found"] or self.functions
            self.progress.text = self._text(step)
            if name == "records" and isinstance(beat["progress"], dict):
                # With --fill-gaps a time limit can end the step early, and the run goes on with what it has.
                totals = beat["progress"]["totals"]
                self.whole = "" if self.fills or self.retries else many(totals.get("function", 0), "function") if row == "records:function" else \
                    many(sum(count for kind, count in totals.items() if kind != "function"), "record")
            elif step["total"] and name in ("take", "copy", "check"):
                self.whole = f"{step['total']:,} {verbose_export.UNITS.get(name, 'records')}"
            # Not a list comprehension with an `if`: in Python 3.13 a stop inside of one would leave the lock taken.
            whole = step.get("analysis") if not self.adds else None
            self.progress.below = list(filter(None, (self._detail(step), *self._slow(step), self._unused(beat), self._bad(beat["progress"]), *self._whole(whole or NO_WHOLE),
                                                    *self._stop(phase, name, bool(step.get("stopping"))))))

    @staticmethod
    def _row(step: dict, progress) -> str:
        """The row of the table for this step."""
        if step["name"] == "records" and step["detail"] is None and isinstance(progress, dict):
            # Before the first item nobody says its kind. Functions come last.
            left = {kind for kind, count in progress["totals"].items() if progress["done"].get(kind, 0) < count}
            return "records:function" if left == {"function"} else "records"
        return table.key(step["name"], step["detail"])

    def _slow(self, step: dict) -> list[str]:
        """The functions that take long, and why the count of the saved ones stands still."""
        slow = step.get("slow") or []
        lines = []
        for item in slow[:SLOW]:
            lines.append(verbose_export.slow_work(item))
            if item["tries"] > 1 and (way := table.way(item)) and item["elapsed_ms"] < item["limit_ms"]:
                lines.append(way[:1].upper() + way[1:])
        if len(slow) > SLOW:
            lines.append(f"{len(slow) - SLOW:,} more take long")
        if slow:
            limit = verbose_export.clock(slow[0]["limit_ms"] / 1000)
            lines.append(f"SPT gives up on a function at {limit} (--function-timeout), and goes on")
        if slow and step["saved"] < step["done"]:
            lines.append(f"{step['saved']:,} are saved. The rest is saved right after the slow one, to keep the order")
        return lines

    def _unused(self, beat: dict) -> str:
        """A warning, once the program is open, if Ghidra took nothing from its debug info."""
        debug = (beat.get("facts") or {}).get("debug_info") or {}
        used = beat["progress"].get("debug_info_used") if isinstance(beat["progress"], dict) else None
        return "Ghidra took nothing from the debug info, so names and types are its guesses" if self.analyzed and debug.get("in_file") and used is False else ""

    @staticmethod
    def _bad(progress) -> str:
        """What went wrong so far in this run."""
        if not isinstance(progress, dict):
            return ""
        found = [(progress.get("timed_out_this_run"), "ran out of time"), (progress.get("errors_this_run"), "failed"),
                 ((progress.get("untrusted_c") or {}).get("unusable"), "without usable C")]
        return "So far: " + ", ".join(f"{count:,} {what}" for count, what in found if count) if any(count for count, _ in found) else ""

    def _begin(self, name: str) -> None:
        plan = self.progress.plan
        # What came between was over before the next look. A run that goes on with --resume starts further down.
        between = plan[:plan.index(name)] if self.step and name in plan else []
        if self.task == "export-verbose" and self.step == self.names["open"] and self.analyzed \
                and not verbose_export._functions_added(self.args.output):
            self.whole, self.progress.wrong = "failed to look for functions", True
        for self.step in [*between, name]:
            # The last count that was seen is older than the end of the step.
            self.progress.text, self.whole = self.whole, ""
            self.progress.begin(self.step)

    def _text(self, step: dict) -> str:
        done, total, name = step["done"], step["total"], step["name"]
        if name == "room":
            return "waiting for room on the disk"
        if self.adds and name != "switches":
            return {"analyze": "analyzing it", "save": "saving it"}.get(name, "")
        if name == "analyze":
            return many(self.functions, "function") if self.functions else ""
        if total is None:
            return self.whole if name in ("close", "records") else ""
        if name == "records" and step["detail"] == "function":
            return f"{done:,} of {total:,}"
        what = {**verbose_export.UNITS, "check": "records", "records": verbose_export.NAMES.get(step["detail"], ""), "list": ""}.get(name, "functions")
        return f"{done:,} of {total:,} {what}".rstrip()

    def _detail(self, step: dict) -> str:
        """What the step is at, for the line below it."""
        name, detail = step["name"], step["detail"]
        if name == "script" and self.task == "run-script" and not self.args.no_analysis:
            return "SPT looks for missed functions first, then your script runs"
        if name == "analyze" and detail:
            # Ghidra decides on the way which of these follow, so nobody knows how far the whole analysis is.
            share = "" if step["percent"] is None else f", {step['percent']} % of this part"
            return f"{table.analysis(verbose_export.shown(detail))}{share}" + (f", for {took(step['step_seconds'])}" if step["step_seconds"] >= 60 else "")
        if name == "sqlite":
            return (detail or "")[:1].upper() + (detail or "")[1:]
        if name == "room" or name in ("duplicate", "added", "switches"):
            text = step["text"].partition(": ")[0] if name != "room" else step["text"]
            return text[:1].upper() + text[1:]
        if name == "open" and self.analyzed and self.names["open"] == STEPS["open"]:
            return "SPT also looks once more for functions that the analysis missed"
        return ""

    def _whole(self, whole: dict) -> list[str]:
        """What is known of the whole analysis, and of the time that it can still take."""
        lines, before = [], whole["estimate"]
        if whole["steps_waiting"]:
            lines.append(f"{many(whole['steps_ran'], 'step')} done, {whole['steps_waiting']} to go. Ghidra can still add some")
        if slowest := [f"{verbose_export.shown(item['name'])} {took(item['seconds'])}" for item in whole["slowest"][:2] if item["seconds"] >= 5]:
            lines.append("Slowest so far: " + ", ".join(slowest))
        if before:
            which = "An earlier export of this name" if before["same_name"] else f"An export of {verbose_export.shown(before['program'])}, of about the same size,"
            rest = before["seconds_left"]
            lines.append(f"{which} took {took(before['seconds'])} for this step. "
                         + ("This one takes longer, so nobody knows how long" if rest is None else f"By that, {earlier.about(rest)} left"))
        return lines

    def _stop(self, phase: str, step: str, stopping: bool = False) -> list[str]:
        """What Ctrl+C does now, and when the run ends by itself."""
        args, export = self.args, self.task == "export-verbose"
        if step in ("verdict", "sqlite"):
            rest = ["this check"] * (step == "verdict") + ["the SQLite file"] * (not args.no_sqlite) + ["--retry-slow"] * self.pending
            return ["The export is complete. Ctrl+C skips " + " and ".join(filter(None, (", ".join(rest[:-1]), rest[-1])))]
        if phase in ("export", "checking"):
            limit = args.total_seconds if phase == "export" else 0
            if self.retries:
                if phase == "checking":
                    # For a moment the manifest is not there.
                    return ["Ctrl+C is safe now: --fill-gaps goes on from here"]
                return [self.each,
                        "Ctrl+C is safe now: the export is complete without this, and --fill-gaps can go on with it",
                        f"It stops by itself when the {verbose_export.span(limit)} of --timeout are over" if limit else ""]
            return [f"Ctrl+C is safe now: the same command{'' if self.fills else ' with --resume'} goes on from here",
                    f"It stops by itself after {verbose_export.span(limit)} (--timeout)" if limit else ""]
        limit = args.analysis_seconds if export else args.timeout_seconds
        if self.adds:
            return ["Ctrl+C is safe now: the same command with --resume starts this step again"]
        if step == "take":
            return ["Ctrl+C stops the copy. The project stays as it is"]
        if phase == "copy":
            return ["Ctrl+C stops the copy. With --resume it starts again"]
        if stopping:
            return ["Stopping: Ghidra waits for room on the disk, and then saves what it has" if step == "room" else
                    "Stopping: Ghidra ends its step and saves what it has",
                    "Ctrl+C again ends it at once, and loses what is not saved"]
        if step == "again":
            return ["Ctrl+C is safe now: the stopped analysis stays as it is, and --resume starts this copy again"]
        if export and not args.no_analysis and step in ("save", "room"):
            return ["Ctrl+C is safe now: Ghidra saves this first, and --resume goes on from here"]
        if args.no_analysis or step not in ("import", "analyze"):
            return ["Ctrl+C loses this work"]
        end = f"After {verbose_export.span(limit)} ({'--analysis-timeout' if export else '--timeout'}) it goes on with what it has" if limit else "No time limit"
        if not export:
            return [end, "Ctrl+C loses this work"]
        return [end, "Ctrl+C saves what is done, and --resume goes on with it"]

    def missed(self, step: str) -> None:
        """This step failed, and the run goes on without what it makes."""
        with self.lock:
            if self.names[step] != self.step:
                self._begin(self.names[step])
            self.progress.text, self.progress.wrong, self.whole = "failed", True, "failed"
            if step == "switches" and self.names["open"] in self.progress.plan:
                # The next step adds these functions instead.
                self.progress.plan[self.progress.plan.index(self.names["open"])] = table.OPEN_AND_ADD
                self.had.add(table.OPEN_AND_ADD)
                self.names["open"] = table.OPEN_AND_ADD

    def start(self, place: str = "") -> None:
        # Ghidra's launches have a handler of their own. Between them a stop must give the terminal back too.
        with held():
            signal.signal(signal.SIGTERM, self._interrupt)
            super().start(place)

    @staticmethod
    def _interrupt(*_: object) -> None:
        raise KeyboardInterrupt

    def leave(self) -> None:
        super().leave()
        SCREEN.finish()

    # The end

    def _places(self, log: bool) -> None:
        output = Path(self.args.output)
        with contextlib.suppress(OSError, ValueError):
            output = Path(host_path(output.absolute()) or output)
        if log:
            fact("Log", f"{output}/{LOGS[self.task]}/analyzeHeadless.log", "accent")
        fact("Results", str(output), "accent")
        out()

    def failed(self, error: dict) -> None:
        """The run ended without a result."""
        self._ended()
        why = []
        if self.task == "run-script" and self.step:
            with contextlib.suppress(OSError):
                why = script_error(self.args.output / "raw/analyzeHeadless.log", self.args.post_script)
            with self.lock:
                if why and self.step != self.names["script"]:
                    self._begin(self.names["script"])
        stopped = error["code"] in ("STOPPED", "TIME_LIMIT") or error["message"] == "Ghidra analysis interrupted"
        self.progress.stopped = stopped
        self.leave()
        if error["code"] == "ALREADY_COMPLETE":
            # Not _manifest(): an export of another Ghidra version is complete too.
            listed, missing, short, steps, notes, read, kept, check = None, 0, False, (), (), False, None, {}
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
                kept = json.loads((Path(self.args.output) / "manifest.json").read_bytes())
                missing, listed = len(gaps.listed(kept)), kept.get("untrusted_c")
                short = kept["analysis"]["timed_out"]
                steps = [verbose_export.NAMES.get(item["kind"], "the functions that Ghidra leaves out") for item in kept["derived_errors"]]
                notes = verbose_export.repair_notes(kept)
                said = verbose_export._read_json(Path(self.args.output) / verbose_export.REPORT)
                check = said if isinstance(said, dict) else {}
                read = True
            poor = sum(item["grade"] == trust.UNUSABLE for item in listed or ())
            known = listed is not None and not any(item["grade"] == "unknown" for item in listed)
            sure = read and known and not (poor or missing or short or steps or notes) and check.get("verdict") == "nothing_found"
            band("good" if sure else "warn", "NOTHING TO FILL" if self.fills else "ALREADY COMPLETE")
            text = verbose_export.shown_text(error["message"])
            note("dim" if sure else "warn", text[:1].upper() + text[1:] + ("" if text.endswith(".") else "."))
            if missing:
                note("warn", f"{many(missing, 'item is', 'items are')} still a gap: without a result, or with a poor one.")
            if short:
                note("warn", "Ghidra's analysis was cut, so functions and types can be missing.")
            for text in notes:
                note("warn", text)
            if (said := verbose_export.last_headline(Path(self.args.output))) not in error["message"]:
                note("good" if check.get("verdict") == "nothing_found" else "warn", verbose_export.shown_text(said))
            for step in steps:
                note("warn", f"Missing: {step}, because that step failed.")
            if poor:
                note("warn", f"The C of {many(poor, 'function')} is blank or leaves out most of the code. untrusted_c in manifest.json names them.")
            if not read and (known or not isinstance(kept, dict)):
                note("warn", "manifest.json is damaged, so it is not known what else is missing.")
            if not known:
                note("warn", "It is not known whether the C of all functions can be used. Some of it can be blank or leave out code.")
            out()
            return
        band("warn" if stopped else "bad", ("TIME LIMIT REACHED" if error["code"] == "TIME_LIMIT" else "STOPPED") if stopped else "GAPS NOT FILLED" if self.fills else FAILED[self.task],
             error["code"] if error["code"] not in ("STOPPED", "TIME_LIMIT", "BATCH_FAILED") else "")
        text = verbose_export.shown_text(error["message"])
        note("warn" if stopped else "bad", text[:1].upper() + text[1:] + ("" if text.endswith(".") else "."))
        out()
        for line in why:
            out(f"  {paint(bar(), 'bad')} {cut(line, width() - 5)}")
        if why:
            out()
        # A run that never started has no files.
        if self.step:
            self._places(log=not stopped)

    @staticmethod
    def _ended() -> None:
        """The files are there and the exit code is known, so a stop from here on changes nothing."""
        with held():
            for number in (signal.SIGINT, signal.SIGTERM):
                signal.signal(number, signal.SIG_IGN)

    def succeeded(self, result: dict) -> None:
        self._ended()
        with self.lock:
            if self.progress.plan:
                self._begin(self.progress.plan[-1])
            self.progress.text = self.whole
        self.close(True)
        self.leave()
        try:
            (self._export if self.task == "export-verbose" else self._batch)(result)
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as error:
            out(f"This screen could not show the result ({type(error).__name__}). The files have all of it.")
        self._places(log=False)
        if result.get("fill_gaps"):
            self._refill(result)

    @staticmethod
    def _refill(result: dict) -> None:
        """The command that exports only what is missing. Its lines start at the edge and stay whole, so that it can be copied."""
        lines, advice = gaps.command(Path(result["output"]), result["fill_gaps"])
        title("Fill the gaps")
        note("dim", "This tries only what is missing again, with higher limits, and puts it into this export. The analysis is not repeated.")
        out()
        for line in lines:
            out(paint(verbose_export.escape(line), "accent"))
        out()
        note("dim", advice)
        note("dim", "For this the analyzed program stays in project/. Delete that folder if you don't want it.")
        out()

    def _batch(self, result: dict) -> None:
        program = result["program"]
        cut_by, count = program["analysis_cut_by"], program["function_count"]
        done = "SCRIPT RAN" if self.task == "run-script" else "READ, NOT ANALYZED" if program["analysis"] == "disabled" else "ANALYZED"
        band("warn" if cut_by else "good", "ANALYSIS CUT SHORT" if cut_by else done, many(count, "function"))
        fact("Program", f"{verbose_export.shown(program['name'])}, for the processor {program['processor']}")
        if cut_by == "memory":
            fact("Note", "Java had almost no memory left, so functions can be missing. For all of them, run it again with a higher --heap-mb.")
        elif cut_by:
            fact("Note", f"Ghidra stopped after {verbose_export.span(self.args.timeout_seconds)}, so functions can be missing. "
                         "For all of them, run it again with a higher --timeout.")
        if result["project_state"] == "persistent_local_project":
            fact("Project", f"{self.args.project_name}, in {host_path(self.args.project_dir.absolute()) or self.args.project_dir}")
        if self.task == "run-script":
            said = printed(self.args.output / "raw/analyzeHeadless.log", result["post_script"])
            out()
            title("What the script printed", f"the last {len(said)} lines" if len(said) == 8 else "")
            for line in said or ["nothing"]:
                out(f"  {paint(bar(), 'accent')} {cut(line, width() - 5)}")
            out()
            fact("Log", f"{host_path(Path(self.args.output).absolute()) or self.args.output}/raw/analyzeHeadless.log", "accent")

    def _export(self, result: dict) -> None:
        manifest = json.loads((Path(result["output"]) / "manifest.json").read_bytes())
        counts, names = result["counts"], verbose_export.NAMES
        lacks = result["timeouts"] + result["errors"] + result["decompile_errors"] + len(manifest["derived_errors"])
        again = manifest["runs"][-1].get("gaps") if self.fills else None
        check = result["check"]
        # Only the check knows all of them, so its count and names stand here, and not those of the export.
        checked = verbose_export.counted(result)
        total = sum(count["total"] for count in counts.values())
        left, unusable = len(gaps.listed(manifest)), verbose_export.unusable(result)
        notes = verbose_export.repair_notes(manifest)
        debug, _ = verbose_export.debug_info_note(manifest)
        whole = not (lacks or left or result["analysis_timed_out"] or notes)
        if again:
            # Not again["filled"]: that also counts a function that has everything but its C now, which is still a gap. And C that
            # is as poor as before is no longer listed when it had all the time it needed.
            poor = {("function", item["id"]) for item in manifest["untrusted_c"]
                    if item["grade"] in (trust.UNUSABLE, "unknown") or item["id"] in self.partial and gaps._poor(item)}
            before = len(self.gaps) or again["items"]
            filled = len(self.gaps - set(gaps.listed(manifest)) - poor) if self.gaps else min(again["filled"], before)
            whole = whole and filled == before
            text = "GAPS FILLED" if whole else f"{filled:,} OF {many(before, 'GAP', 'GAPS')} FILLED"
        else:
            text = "EXPORTED, WITH GAPS" if not whole else "EXPORTED, SOME C IS UNUSABLE" if unusable else VERDICTS[check["verdict"]]
        if check["verdict"] == "damaged":
            text = VERDICTS["damaged"]
        elif again and check["verdict"] is None:
            text += ", NOT CHECKED"
        elif again and filled == before and (unusable or check["verdict"] in ("gaps", "unfinished")):
            # The ones that the export itself had listed. The check knows of others.
            text += ", OTHERS ARE LEFT"
        band("bad" if check["verdict"] == "damaged" else "good" if whole and not unusable and not result["unchecked_c"]
             and check["verdict"] == "nothing_found" else "warn", text, many(total, "record"))
        rows = [(names[kind], count["total"], count["timed_out"] + count["error"])
                for kind in reversed(verbose_export.ORDER) if (count := counts.get(kind))]
        rows += [(names[part["kind"]], part["records"], 0) for part in manifest["derived"]]
        most = max((count for _, count, _ in rows), default=0) or 1
        first = max(len(name) for name, _, _ in rows) + 2
        room = max(min(40, width() - first - 40), 0)
        block = "█" if ui.rich(sys.stderr) else "#"
        for name, count, missing in rows:
            lack = [f"{missing:,} without a result"] if missing else []
            if unusable and name == names["function"]:
                lack.append(f"{unusable:,} without usable C")
            name = name[:1].upper() + name[1:]
            share = block * (max(1, round(count / most * room)) if count and room else 0)
            out(f"  {name:<{first}}{count:>11,}  {paint(f'{share:<{room}}', 'accent')}"
                + (paint("  " + ", ".join(lack), "warn") if lack else ""))
        out()
        fact("Check", check["headline"])
        for item in check["findings"]:
            note("bad" if item["level"] in ("damaged", "gaps") else "warn", item["text"])
        if worst := verbose_export.worst(check):
            fact("Worst", "Functions to look at first:")
            for text in worst:
                note("warn", text)
        for key, text in (("timeouts", "ran out of time"), ("errors", "failed")):
            if items := manifest[key]:
                fact("Missing", f"{many(len(items), 'record')} {text}: " + ", ".join(verbose_export.shown(item["name"] or item["id"]) for item in items[:5])
                     + (f" and {len(items) - 5:,} more" if len(items) > 5 else "") + ".")
        if self.retries:
            again = None  # That is of the retry now, and not of a run with --fill-gaps.
            if not result["retry_error"]:
                last = manifest["runs"][-1]["gaps"]
                fact("Retry", f"{many(self.retries, 'item')} ran out of time and got {verbose_export.span(int(last['limit_seconds']))} each. "
                              f"{last['filled']:,} came out better" + (f", {last['timed_out']:,} ran out of time again" if last["timed_out"] else "") + ".")
        if result["retry_error"]:
            fact("Note", f"The other try of --retry-slow did not end: {verbose_export.shown_text(result['retry_error']['message'])}.")
        if again and before > again["items"]:
            fact("Note", f"{many(before - again['items'], 'item was', 'items were')} not tried, because the run came to its --timeout first.")
        if again and again["filled"] < again["items"]:
            late = [f"{again[key]:,} ran out of {what}" for key, what in (("timed_out", "time"), ("out_of_memory", "memory")) if again[key]]
            fact("Note", f"Of {many(again['items'], 'item')} that were tried, {again['filled']:,} came out better" + (f". {' and '.join(late)}" if late else "") + ".")
        if result["decompile_errors"]:
            fact("Note", f"{many(result['decompile_errors'], 'function has', 'functions have')} no decompiled C. Their instructions are in the export.")
        if unusable and not checked:
            # Ghidra calls these a success, so nothing else tells about them.
            fact("Unusable", f"The C of {many(unusable, 'function')} is blank or leaves out most of the code. The instructions are in the export.")
            worst = [item for item in manifest["untrusted_c"] if item["grade"] == trust.UNUSABLE]
            for item in worst[:5]:
                why = "; ".join(trust.REASONS.get(reason, reason) for reason in item["reasons"])
                note("warn", f"{verbose_export.shown(item['name'])}: {why}.")
            if len(worst) > 5:
                note("dim", f"And {len(worst) - 5:,} more.")
        if result["partial_c"] and not checked:
            fact("Doubtful", f"The C of {many(result['partial_c'], 'function')} leaves something out or can be wrong in places.")
        if result["unchecked_c"]:
            fact("Unknown", f"The C of {many(result['unchecked_c'], 'function')} could not be checked, because the check itself failed.")
        if manifest["untrusted_c"] and not checked:
            fact("List", "untrusted_c in manifest.json names all of these functions, with the reasons.")
        if result["analysis_timed_out"]:
            memory = manifest["analysis"].get("cut_by") == "memory"
            stopped = manifest["analysis"].get("cut_by") == "stop"
            why = "because Java had almost no memory left" if memory else "because you stopped it, and exported as it was" if stopped else f"after {verbose_export.span(manifest['identity']['analysis_seconds'])}"
            fact("Note", f"Ghidra's analysis was cut {why}, so functions and types can be missing. "
                         f"For all of it, start a new export{'' if stopped else ' with a higher ' + ('--heap-mb' if memory else '--analysis-timeout')}.")
        for text in filter(None, [debug, *notes]):
            fact("Note", text)
        if why := verbose_export.why_kept(result):
            fact("Note", why)
        for item in manifest["derived_errors"]:
            fact("Missing", f"{names.get(item['kind'], 'the functions that Ghidra leaves out')}, because that step failed.")
        fact("Files", "manifest.json has these numbers and the checksums. The records are JSON lines, in the folder records.")
        if check["report"]:
            fact("More", f"{check['report']} has the whole answer of the check, and check-export shows it function by function.")
        if text := verbose_export.sqlite_note(result):
            fact("SQLite" if result["sqlite"]["state"] == "done" else "Note", text)
        # The container knows neither whether there is a search server nor which folder it reads.
        fact("Next", "Agents can ask about it if the folder below is inside the exports folder of your SPT search server.")


def _manifest(output: Path) -> dict:
    """The manifest of a finished export, or {} where it cannot be read: then the run itself says why."""
    for path in (output / gaps.FOLDER / "manifest.json", output / "manifest.json"):  # the first while a stopped run moved the files
        with contextlib.suppress(verbose_export.ExportError, OSError):
            return gaps._read(path)
    return {}


def bar() -> str:
    return "│" if ui.rich(sys.stderr) else "|"


def last_lines(log: Path) -> list[str]:
    """The end of Ghidra's log."""
    with log.open("rb") as stream:
        stream.seek(max(0, stream.seek(0, 2) - LAST_BYTES))
        return stream.read().decode("utf-8", "replace").splitlines()


def printed(log: Path, script: str) -> list[str]:
    """The last lines that the script printed: with println, print or printf, and what it wrote to System.out itself."""
    lines = last_lines(log)
    # Ghidra names the script before it runs. In a log of many megabytes that is further up, and all of the rest counts.
    first = next((number for number, line in enumerate(lines) if line.startswith("INFO  SCRIPT: ")
                  and line.rstrip().endswith(f"/{script} (HeadlessAnalyzer)")), -1)
    said, message = [], []
    for line in lines[first + 1:]:
        if not message and not line.startswith(LEVELS):
            said.append(line)
            continue
        message.append(line)
        text, _, source = line.rstrip().rpartition(" (")
        if not source.endswith(")") or not source[:-1].isidentifier():
            continue  # It goes on in the next line.
        if source == "HeadlessAnalyzer)":
            message = []
            break
        if source == "GhidraScript)":
            message[-1] = text
            message[0] = message[0][6:].removeprefix(f"{script}> ")
            said += message
        message = []
    return [line[:2000].rstrip() for line in said + message if line.strip()][-8:]


def script_error(log: Path, script: str) -> list[str]:
    """The errors of the Java compiler, or what the script threw and the line in it."""
    lines, start = [line[:2000] for line in last_lines(log)], local_batch.SCRIPT_ERROR.decode()
    compiler = re.compile(re.escape(script) + r":\d+: error: ")
    if errors := list(dict.fromkeys(line for line in lines if compiler.match(line))):
        return errors[:8]
    for number, line in enumerate(lines):
        if line.startswith(start):
            place = next((text.strip() for text in lines[number + 1:number + 40] if f"({script}:" in text), "")
            return [text for text in (line.removeprefix(start).replace("(HeadlessAnalyzer)", "").strip(), place) if text]
    return []
