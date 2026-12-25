"""What a person sees of a job in native-rocky8: its steps while it works, then the result and what to fix.

native_ci.py uses it when its output is a terminal. Everything it shows also is in the files of the job.
"""

from __future__ import annotations

import collections
import contextlib
import json
import re
import signal
import sys
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "common") not in sys.path:
    sys.path.append(str(ROOT / "common"))

import native_tools  # noqa: E402
import terminal_ui as ui  # noqa: E402
from result_screen import (  # noqa: E402
    ROWS, SCREEN, Progress, band, cut, fact, host_path, many, note, out, paint, rest, sign, title, took, width,
)

DRAW_SECONDS = 0.1
LAST_BYTES = 4 * 1024 * 1024  # of a log. An error further up has thousands of lines after it.
LONGEST = 2000  # characters of a line. No error is longer, and searching a line can take far longer than reading it.
NAMES = {"preset": "Build and Test", "analyze-source": "Code Analysis", "collect-coverage": "Code Coverage",
         "package-fixture": "Fixture Package"}
# What did not come out of a step that ended without a result.
MISSING = {"prepare": "DID NOT START", "configure": "NOT CONFIGURED", "build": "NOT BUILT", "test": "NO TEST RESULT",
           "coverage": "NO COVERAGE", "analysis": "ANALYSIS NOT COMPLETE", "fixture": "NO PACKAGE"}
SEVERITIES = {"high": "bad", "medium": "warn", "low": "dim", "info": "dim"}

# The copy of the project that is built. Its name is another one in each job.
SCRATCH = re.compile(r"/tmp/native-[A-Za-z0-9_]{8}/src\b(/?)")
# GCC and Clang: file:line:column: error: text
COMPILER = re.compile(r"^(?P<file>[^\s:][^:\n]*):(?P<line>\d+)(?::\d+)?: (?:fatal )?error: (?P<text>.+)$", re.MULTILINE)
# GNU ld and lld, for a symbol that no file has
LINKER = re.compile(r"^(?:(?P<file>[^\s:][^:\n]*):(?:(?P<line>\d+)(?::\([^)\n]*\))?|\([^)\n]*\)): |ld\.lld: error: )(?P<text>(?:undefined reference to|undefined symbol:|"
                    r"multiple definition of|duplicate symbol:) .+)$", re.MULTILINE)
CMAKE = re.compile(r"^CMake Error(?: at (?P<at>[^\n]+?:\d+)(?: \([^\n]*\))?)?:[ \t]*(?P<first>[^\n]*)\n(?P<text>(?:(?:[ \t][^\n]*)?\n)*)", re.MULTILINE)
# The lines of a failed test that say why, when it has many: those that a check, a sanitizer or a crash prints, and then
# words that a line without a problem can have too.
TELLING = (
    re.compile(r"(?:ERROR|WARNING|SUMMARY): \w+Sanitizer|runtime error:|[Aa]ssert\w*\b.*\bfailed|(?<!\[  )\bFAILED\b(?! TEST)|: (?:error|Failure)\b"
               r"|Segmentation fault|terminate called|what\(\):"),
    re.compile(r"[Aa]ssert|\b(?:[Ee]xpected|[Aa]ctual|[Ff]ailed|[Ee]rror)\b"),
)
CUT = "test output was removed since it exceeds the threshold"  # CTest, for a test that prints very much
TIDY = re.compile(r"^.+?:\d+:\d+: +(?:warning|error): .*\[([\w.,-]+)\]$", re.MULTILINE)


def wanted() -> bool:
    """Whether a person looks at this job."""
    return sys.stdout.isatty() and ui.styled(sys.stderr)


class Screen(native_tools.Steps):
    """The steps of a job as lines that change in place."""

    def __init__(self, mode: str, about: str) -> None:
        super().__init__()
        self.progress = Progress()
        self.window = ui.window(NAMES[mode], SCREEN)
        self.name, self.about = NAMES[mode], about
        self.told = self.open = False

    def plan(self, *names: str) -> None:
        with self.lock:
            self.progress.plan = list(names)

    def begin(self, text: str, output: Path | None = None, name: str = "") -> None:
        with self.lock:
            self._look()  # The step before ends with its last count.
            self.output, self.offset, self.count = output, 0, ""
            if output is not None and output.is_file():
                self.offset = output.stat().st_size
            self.told = False
            self.progress.begin(name or text)

    def came_of(self, text: str, good: bool = True) -> None:
        with self.lock:
            self.progress.text, self.told = text, True
            if not good:
                self.progress.wrong = self.progress.failed = True

    def _look(self) -> None:
        if not self.told:
            with contextlib.suppress(OSError):
                self.progress.text = self._count()

    def _watch(self) -> None:
        turn = 0
        while not self.ended.wait(DRAW_SECONDS):
            with self.lock:
                if turn % 5 == 0:
                    self._look()
                self.progress.draw()
            turn += 1

    def __enter__(self) -> Screen:
        return self

    def start(self) -> None:
        """Draw from now on. It is not part of __enter__, so that a stop during it still ends with a report."""
        # A signal waits until all of it is there: half a screen can't be closed.
        before = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
        try:
            self._open()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)

    def _open(self) -> None:
        self.open = True
        SCREEN.start()
        with contextlib.suppress(OSError):
            self.window.__enter__()
        on = host_path("/workspace")
        with contextlib.suppress(OSError):
            ui.heading(self.name.upper() + (f"  {on}" if on else ""), stream=SCREEN)
        if self.about:
            out("  " + paint(cut(self.about, width() - 3), "dim"))
        out("\x1b[?25l", end="")
        thread = threading.Thread(target=self._watch, daemon=True)
        with contextlib.suppress(RuntimeError):  # Without room for a thread, the steps come when they end.
            thread.start()
            self.thread = thread

    def close(self, good: bool) -> None:
        """The last step has ended."""
        self.ended.set()
        if self.thread is not None:
            self.thread.join()
            self.thread = None
        with self.lock:
            self._look()
            # A step that has said what came of it has ended, so what went wrong was after it.
            self.progress.end(good or self.told)

    def __exit__(self, *_: object) -> None:
        self.close(False)
        if not self.open:
            return
        out("\x1b[?25h", end="")
        with contextlib.suppress(OSError):
            self.window.__exit__(None, None, None)


# What the files of a job say

def in_project(text: str) -> str:
    """The paths of the project instead of those in its copy."""
    return SCRATCH.sub(lambda match: "" if match[1] else "the project", text)


def lines_of(text: str) -> str:
    """The text with only the start of a very long line."""
    return "".join(line if len(line) <= LONGEST else line[:LONGEST] + "\n" for line in text.splitlines(keepends=True))


def percent(part: int, whole: int) -> str:
    """With one digit after the point, and 100 only for all of it."""
    tenths = 1000 * part // whole
    return f"{tenths // 10}.{tenths % 10}"


def step_log(output: Path, step: str) -> str:
    """What the tools of this step printed, with the paths of the project."""
    with (output / "logs/native-ci.log").open("rb") as stream:
        size = stream.seek(0, 2)
        stream.seek(max(0, size - LAST_BYTES))
        text = stream.read().decode("utf-8", "replace")
    return in_project(lines_of(text).rpartition(f"--- {step} ---\n")[2])


def build_errors(text: str) -> list[tuple[str, str]]:
    """(place, message) of each error of a compiler or linker, each once and in the order of the log."""
    found = sorted([*COMPILER.finditer(text), *LINKER.finditer(text)], key=lambda match: match.start())
    return list(dict.fromkeys(
        (f"{match['file']}:{match['line']}" if match["line"] else match["file"] or "", match["text"]) for match in found))


def cmake_errors(text: str) -> list[tuple[str, list[str]]]:
    """(place, lines) of each error of CMake."""
    found = []
    for match in CMAKE.finditer(text):
        lines = [line.strip() for line in [match["first"], *match["text"].splitlines()]]
        found.append((match["at"] or "", [line for line in lines if line]))
    return found


def telling(lines: list[str]) -> list[str]:
    """The six lines that say most about why a test failed."""
    if len(lines) <= 6:
        return lines
    for pattern in TELLING:
        if found := [number for number, line in enumerate(lines) if pattern.search(line)]:
            # What a check expected and got often stands below it.
            below = range(found[0], min(found[0] + 5, len(lines))) if pattern is TELLING[0] else ()
            return list(dict.fromkeys(lines[number] for number in [*below, *found]))[:6]
    return lines[-6:]


def failed_tests(output: Path) -> list[tuple[str, list[str]]]:
    """(name, the lines that say the most) of each failed test."""
    found = []
    for test in ET.parse(output / "results/native-ci/raw/ctest.xml").getroot().iter("testcase"):
        if test.get("status") != "fail" and test.find("failure") is None and test.find("error") is None:
            continue
        lines = [line.strip() for line in in_project(lines_of(test.findtext("system-out") or "")).splitlines() if line.strip()]
        reason = (test.find("failure").get("message") or "").strip() if test.find("failure") is not None else ""
        shown = telling(lines) or [reason or "It printed nothing."]
        if any(CUT in line for line in lines):
            shown = [*(line for line in shown[:5] if CUT not in line), "This is not all that it printed. The log has the end."]
        found.append((test.get("name", ""), shown))
    return found


# The parts of the result

def listed(rows: list[tuple[str, str]], what: str) -> None:
    """Places in the code, with what is wrong there."""
    first = min(max((len(place) for place, _ in rows[:ROWS]), default=0), width() // 2) + 2
    for place, text in rows[:ROWS]:
        out(f"  {paint(sign('point'), 'bad')} {paint(f'{cut(place, first - 2):<{first}}', 'bold')}{cut(text, width() - first - 5)}")
    rest(len(rows) - ROWS, what)
    out()


def last_lines(text: str) -> None:
    """The end of the log of a step, without the message of the job itself."""
    for line in [line for line in text.splitlines() if line.strip()][-7:-1]:
        note("dim", cut(line, width() - 5))
    out()


def share_bar(share: float, room: int) -> str:
    block, line = ("█", "░") if ui.rich(sys.stderr) else ("#", ".")
    full = min(int(share * room), room)
    return paint(block * full, "accent") + paint(line * (room - full), "dim")


def show_tests(output: Path) -> None:
    failed = failed_tests(output)
    for name, lines in failed[:ROWS]:
        title(name)
        for line in lines:
            out(f"  {paint('│' if ui.rich(sys.stderr) else '|', 'bad')} {cut(line, width() - 5)}")
        out()
    if len(failed) > ROWS:
        rest(len(failed) - ROWS, "tests that failed")
        out()


def show_analysis(checked: dict, findings: list[dict], output: Path, explained: bool) -> None:
    """explained says whether the outcome already has the reason why a tool did not run."""
    counts = collections.Counter(finding["severity"] for finding in findings)
    if findings:
        title("Code analysis", "cppcheck")
        for severity, role in SEVERITIES.items():
            if counts[severity]:
                block = ("█" if ui.rich(sys.stderr) else "#") * max(1, round(counts[severity] / max(counts.values()) * min(34, width() - 30)))
                out(f"  {paint(f'{severity.capitalize():<10}', role)}{counts[severity]:>7,}   {paint(block, role)}")
        out()
        ordered = sorted(findings, key=lambda finding: list(SEVERITIES).index(finding["severity"]))
        listed([(f"{finding['location']['file']}:{finding['location']['line_start']}" if finding.get("location") else "", finding["message"])
                for finding in ordered], "findings")
    tidy = output / "results/native-ci/raw/clang-tidy.txt"
    if checked["clang_tidy_diagnostics"] and tidy.is_file():
        text = lines_of(tidy.read_text(encoding="utf-8", errors="replace"))
        kinds = collections.Counter(kinds.split(",")[0] for kinds in TIDY.findall(text))
        most = ", ".join(f"{kind} ({count:,})" for kind, count in kinds.most_common(3))
        fact("Also", many(checked["clang_tidy_diagnostics"], "warning") + " of clang-tidy"
             + (f", {'most of them' if len(kinds) > 3 else 'all of them'} {most}." if most else "."))
        unread = [in_project(path).removeprefix("/workspace/") for path in re.findall(r"^Error while processing (.+?)\.$", text, re.MULTILINE)]
        if unread:
            fact("Note", f"clang-tidy could not read {many(len(unread), 'file')} as the compiler does: {', '.join(unread[:3])}"
                         + (f" and {len(unread) - 3:,} more" if len(unread) > 3 else "") + ".")
    if checked["cppcheck_files_without_flags"] and checked["compile_commands"] == "present" and checked["cppcheck"] == "ran":
        fact("Note", f"cppcheck read {many(checked['cppcheck_files_without_flags'], 'file')} without compile flags, and so with less certainty.")
    if gaps := native_tools.not_in_full(checked):
        fact("Note", gaps + ".")
    if not explained and checked["clang_tidy"].startswith("skipped") and checked["clang_tidy"] not in ("skipped_no_sources", "skipped_stopped"):
        fact("Note", "clang-tidy did not run, because it needs a compile_commands.json that names the files of this project.")


def show_coverage(cov: dict, output: Path) -> None:
    share = cov["lines_hit"] / cov["lines_total"]
    title("Coverage", f"{cov['lines_hit']:,} of {cov['lines_total']:,} lines ran, in {many(cov['files'], 'file')}")
    out(f"  {paint(f"{percent(cov['lines_hit'], cov['lines_total']):>5} %", 'bold')}  {share_bar(share, min(50, width() - 14))}")
    out()
    files = json.loads((output / "results/native-ci/raw/coverage.json").read_text(encoding="utf-8"))["files"]
    least = sorted((file for file in files if file["lines_missed"]), key=lambda file: (-file["lines_missed"], file["path"]))
    if least:
        title("Most lines that never ran")
        first = min(max(len(file["path"]) for file in least[:5]), width() // 2) + 2
        for file in least[:5]:
            its = file["lines_hit"] / file["lines_total"]
            out(f"  {cut(file['path'], first - 2):<{first}}{file['lines_missed']:>7,} of {file['lines_total']:<7,} {share_bar(its, 14)} {100 * file['lines_hit'] // file['lines_total']:>3} %")
        rest(len(least) - 5, "files with such lines")
        out()
    for count, one, more in (
            (cov["objects_never_run"], "file was compiled for coverage and never ran, so it is", "files were compiled for coverage and never ran, so they are"),
            (cov["sources_not_found"], "source file was not found, so it is", "source files were not found, so they are"),
            (cov["folders_not_read"], "folder could not be read, so it is", "folders could not be read, so they are")):
        if count:
            fact("Note", f"{many(count, one, more)} not in these numbers.")


def failure(report: dict, output: Path) -> None:
    """A step whose tool said no."""
    stage, tests = report["stage"], report.get("tests")
    if stage == "test" and tests and not tests["failed"]:
        band("bad", "CTEST FAILED", f"{tests['passed']:,} passed, {tests['skipped']:,} did not run")
        last_lines(step_log(output, stage))
        return
    if stage == "test" and tests:
        band("bad", f"{tests['failed']:,} OF {many(tests['executed'], 'TEST', 'TESTS')} FAILED",
             f"{tests['skipped']:,} more did not run" if tests["skipped"] else "built without errors")
        show_tests(output)
        return
    text = step_log(output, stage)
    if stage == "configure":
        band("bad", "CMAKE FAILED", "nothing was built")
        errors = cmake_errors(text)
        for place, lines in errors[:3]:
            title(place or "CMake")
            for line in lines[:8]:
                out(f"  {paint('│' if ui.rich(sys.stderr) else '|', 'bad')} {cut(line, width() - 5)}")
            out()
        rest(len(errors) - 3, "errors in the log")
        if known := re.search(r"^Available configure presets:\n\n((?: +\".*\n)+)", text, re.MULTILINE):
            fact("Presets", ", ".join(re.findall(r'^ +"(.+?)"', known[1], re.MULTILINE)))
    else:
        errors = build_errors(text) if stage == "build" else []
        places = {place.rpartition(":")[0] or place for place, _ in errors}
        band("bad", f"{stage.upper()} FAILED", f"{many(len(errors), 'error')} in {many(len(places), 'file')}" if errors else "")
        if errors:
            listed(errors, "errors in the log")
    if not errors:
        last_lines(text)


def result(report: dict, details: dict, output: Path) -> None:
    status, mode, tests = report["status"], report["metadata"]["mode"], report.get("tests")
    after = f"after {took(report['duration_seconds'])}"
    passed = f"{many(tests['passed'], 'test')} passed" if tests and tests["executed"] else ""
    checked, findings = report.get("analysis"), details.get("findings") or []
    if status == "failure":
        failure(report, output)
    elif status == "error":
        stopped = report["exit_code"] in (130, 143)
        band("warn" if stopped else "bad", "STOPPED" if stopped else
             "WRONG NUMBER OF TESTS" if report["stage"] == "test" and tests and tests["executed"] else MISSING.get(report["stage"], "NO RESULT"), passed or after)
        note("warn" if stopped else "bad", report["message"])
        out()
        if not stopped and report["stage"] == "test" and tests and not tests["executed"]:
            last_lines(step_log(output, "test"))
    elif mode == "preset":
        beside = f"{tests['skipped']:,} skipped, {after}" if tests["skipped"] else after
        band("good", "THE TEST PASSED" if tests["passed"] == 1 else f"ALL {tests['passed']:,} TESTS PASSED", beside)
    elif mode == "analyze-source":
        count = len(findings) + checked["clang_tidy_diagnostics"]
        role = "bad" if any(finding["severity"] == "high" for finding in findings) else "warn" if count or checked["completeness"] != "complete" else "good"
        band(role, "NOTHING TO CHECK" if not checked["sources_total"] else many(count, "FINDING", "FINDINGS") if count else "NO FINDINGS",
             f"{many(checked['sources_total'], 'file')} checked" + ("" if checked["clang_tidy"] == "ran" else " by cppcheck only"))
    elif mode == "collect-coverage":
        cov = report["coverage"]
        band("good", f"{percent(cov['lines_hit'], cov['lines_total'])} % OF THE LINES RAN", many(cov["files"], "file"))
    else:
        made = report["fixture"]
        band("good", "FIXTURE PACKED", "built and run once" if made["status"] == "smoked" else "built, not run")
        fact("Program", f"{made['harness']}, from the template {made['template']}"
                        + (f", with the sanitizers {', '.join(made['sanitizers'])}" if made["sanitizers"] else ""))
        package = output / "results/native-ci" / made["package"]
        fact("Package", host_path(package) or str(package), "accent")
    if report.get("coverage"):
        show_coverage(report["coverage"], output)
    if checked:
        show_analysis(checked, findings, output, status == "error")
    if len(report.get("object_compilers") or {}) > 1:
        fact("Note", "Several compilers made this program: " + ", ".join(
            f"{name} ({many(count, 'file')})" for name, count in report["object_compilers"].items()) + ".")


def show(report: dict, details: dict, output: Path, plain: str) -> None:
    """The result, when the files of the job are written. plain is the summary for when it can't be drawn."""
    SCREEN.finish()
    try:
        result(report, details, output)
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, ZeroDivisionError, ET.ParseError) as error:
        out(cut(f"This screen could not show the result ({type(error).__name__}). The job itself says:", 200))
        for line in plain.splitlines():
            out(cut(line, 2000))
    folder = host_path(output)
    if report["status"] != "success":
        fact("Log", f"{folder or output}/logs/native-ci.log", "accent")
    fact("Results", folder or f"{output}, in the folder that you mounted there", "accent")
    out()
