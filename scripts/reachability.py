#!/usr/bin/env -S python3.12 -I -B
"""Ask whether a saved crash can be reached in your real program: `spt reachability`.

A fuzzer finds a crash in a library through a harness. The question that is left is whether a stranger's input can
reach that code through a program that really uses the library. This answers it in two layers:

  1. A shortlist, from the source. If you give the project repository, it lists the paths from `main` to the crashing
     function, without a build, using the same tracer as `spt` search. It can only call a path *possible*, because it
     cannot see through the function pointers that pick, for example, a file reader at run time.
  2. The proof, by running it. It gives the saved crash file to your real program, the way your program reads input,
     and watches with a sanitizer. If your program crashes, that crash is compared with the original one, because an
     input can also hit another bug on its way. Only a match is `reached`.

"Did not fire" is never "safe": the verdict is `no_path_found`, and what was tried is reported. If the crashing code
is not even built into your program, the verdict is `not_in_build`. docs/tasks/reachability.md is the guide.
"""

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "commands")]
import answer  # noqa: E402
import crash_report  # noqa: E402
import terminal_ui as ui  # noqa: E402

SCHEMA = "spt.reachability/2"
GUIDE = "docs/tasks/reachability.md"
# The verdicts. Other programs decide by these words, so a word never gets another meaning.
#   reached: the program crashed as in the original report. different_crash: it crashed, and not in that way.
#   crash_unconfirmed: it crashed, and nobody can tell whether it is the original crash.
REACHED, DIFFERENT, UNCONFIRMED = "reached", "different_crash", "crash_unconfirmed"
NO_PATH, NOT_IN_BUILD = "no_path_found", "not_in_build"
VERDICTS = (REACHED, DIFFERENT, UNCONFIRMED, NO_PATH, NOT_IN_BUILD)
# How two crashes compare, the most useful answer first.
SAME, NOT_COMPARABLE, OTHER = RESULTS = ("same", "not_comparable", "different")
PLACEHOLDER = "{input}"
DIR_PLACEHOLDER = "{dir}"
# The allocator limit so that a huge request is a caught error, not a kill by the kernel out of memory.
DEFAULT_MAX_ALLOCATION_MB = 1024
MALLOC_LIMIT_SOURCE = ROOT / "images/qa-native/malloc-limit.c"
DEFAULT_TIMEOUT = "30"
MAX_RESULT_BYTES = 256 << 20
MAX_REASON = 1000
MAX_TRACE_SECONDS = 180
MAX_FRAMES = 64
MAX_TRIED = 20
# The tracer, run without touching the user's environment on top of SPT's own modules.
TRACE_CMD = (sys.executable, "-B", "-E", "-s", "-m", "commands.source_trace")


class Problem(Exception):
    """A message for a person, with a code for a program."""

    def __init__(self, code, message, *, retry=answer.NO):
        super().__init__(message)
        self.code = code
        self.retry = retry


def clean(text):
    """Text of a program or a repository with no characters that act on a terminal or hide what a line says."""
    return "".join(
        one if one in "\t" or unicodedata.category(one) not in ("Cc", "Cf", "Cs", "Zl", "Zp") else "\ufffd"
        for one in text
    )


def file_sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def seconds(value):
    """A time such as 30, 90s, 2m or 1h as a number of seconds."""
    match = re.fullmatch(r"(\d+)([smh]?)", value.strip())
    if not match:
        raise Problem("INVALID_ARGUMENTS", f"{value!r} is not a time such as 30, 90s, 2m or 1h.")
    return int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]


# The crash inputs


def saved_inputs(cases):
    """The crash files to try, from a file or a folder. A folder is read in a steady order."""
    if cases.is_file():
        return [cases]
    if cases.is_dir():
        files = sorted(path for path in cases.rglob("*") if path.is_file() and not path.name.startswith("."))
        if not files:
            raise Problem("NO_CASES", f"{cases} holds no crash inputs.")
        return files
    raise Problem("NO_CASES", f"{cases} is not a crash input file or a folder of them.")


# Running the user's program


def symbolizer():
    """The path of llvm-symbolizer, so that a sanitizer can name functions and lines."""
    for name in ("llvm-symbolizer", "llvm-symbolizer-18", "llvm-symbolizer-17", "llvm-symbolizer-16"):
        path = _which(name)
        if path:
            return path
    return ""


def _which(name):
    return shutil.which(name) or ""   # It passes over folders that the user may not enter.


def run_recipe(recipe, input_path, work, env, timeout, log_path, recipe_cwd):
    """Run the user's program once on one input. Return (exit_code, timed_out, raw_output_bytes).

    The recipe runs in recipe_cwd (the directory the user launched spt from), so a relative program such as
    `./myplayer` resolves as it would in the user's own shell. {input} and {dir} are absolute paths into the
    scratch folder, usable from any working directory.
    """
    work = work.resolve()
    staged = work / "input"
    staged.write_bytes(input_path.read_bytes())
    # Quote the substituted paths so a scratch folder with a space or a shell metacharacter is safe. The quoting
    # concatenates cleanly with suffixes the recipe adds, e.g. {dir}/clip.mov -> '/scratch dir'/clip.mov.
    replacements = {PLACEHOLDER: shlex.quote(str(staged)), DIR_PLACEHOLDER: shlex.quote(str(work))}
    command = recipe
    for token, value in replacements.items():
        command = command.replace(token, value)
    timed_out = False
    with open(log_path, "wb") as stream:
        try:
            child = subprocess.Popen(["/bin/sh", "-c", command], stdin=subprocess.DEVNULL, stdout=stream,
                                     stderr=subprocess.STDOUT, start_new_session=True, cwd=str(recipe_cwd), env=env)
        except OSError as exc:
            raise Problem("RUN_RECIPE", f"The run recipe could not be started: {exc.strerror}.") from None
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            for signum in (signal.SIGTERM, signal.SIGKILL):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signum)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    code = child.wait(5)
                    break
            else:
                code = -1
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            raise
    return code, timed_out, log_path.read_bytes()


def fired(report):
    """Whether a parsed log shows the program's own code failed (not just that the program exited)."""
    if report.get("parse_status") != "parsed":
        return False
    # A real sanitizer report, a fatal signal, or a counted event. "unknown" means nothing matched.
    return bool(report.get("main_event") is not None or report.get("signal") or report.get("crash_type"))


def crash_lines(report, event):
    """The lines of the stack where an event happened. A report can go on with others, such as who freed the memory."""
    lines = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    end = next((number for number, line in enumerate(lines) if number and crash_report.FRAME_ZERO_RE.match(line)), len(lines))
    return lines[:end]


def stack_frames(lines):
    """A stack as {function, file, line}, the failure first."""
    frames = []
    for line in lines[:MAX_FRAMES]:
        frame = crash_report.read_frame(line)
        if not frame.name and not frame.place:
            continue
        file_name, line_number = crash_report._source_line(frame.place) if frame.place else ("", "")
        frames.append({"function": frame.name or None, "file": file_name or None,
                       "line": int(line_number) if line_number else None})
    return frames


# Memory and sanitizer wrappers that sit above the real code where the bug is, so they are skipped when naming it.
_WRAPPERS = re.compile(
    r"^(__interceptor_|__asan|__ubsan|__sanitizer|operator[ _]|_Znwm|_Znam)"
    r"|^(malloc|calloc|realloc|free|posix_memalign|aligned_alloc|memalign|valloc|reallocarray)$"
    r"|^[A-Za-z][A-Za-z0-9]*_(m|c|re)alloc(z)?(_array)?$"
    r"|^[A-Za-z][A-Za-z0-9]*_(memdup|fast_realloc)$"
    # Signal-delivery and abort frames sit above the code that failed, so they are not the reached function either.
    r"|^(abort|raise|gsignal|__assert_fail|__assert_fail_base|__assert_perror_fail|__libc_message"
    r"|__pthread_kill|__pthread_kill_implementation|pthread_kill|__GI_abort|__GI_raise|__chk_fail"
    r"|__fortify_fail|__stack_chk_fail)$")


def reached_function(functions):
    """The function where the crash happened: the first of the program's own that is not a memory wrapper."""
    names = [name for name in functions if name != "?"]
    return next((name for name in names if not _WRAPPERS.search(name)), names[0] if names else None)


# The original crash, and whether the program's crash is the same


@dataclass(frozen=True)
class Stack:
    """The program's own part of one stack: (function, "file.c:12" or "") for each frame, the innermost first."""

    steps: tuple = ()
    columns: tuple = ()  # of each frame, or "". Clang's reports have them, those of GCC do not
    entry: tuple = ()  # the same for main() or the fuzzing function. Empty if the stack does not go down to it
    outside: int = 0  # how many of the last steps are in the very file of main(): the harness's or the program's own

    @property
    def functions(self):
        return [name for name, _ in self.steps or self.whole]

    @property
    def whole(self):
        return (*self.steps, self.entry) if self.entry else self.steps

    def calls(self, frames):
        """The first frames of the whole stack with their columns."""
        return tuple((*frame, column) for frame, column in zip(frames, self.columns, strict=False))

    @property
    def way(self):
        """The frames that another program must have too: without those of the harness or the program itself, which are
        in the file of its main()."""
        return self.steps[: len(self.steps) - self.outside]


@dataclass(frozen=True)
class Crash:
    """What one report says about a crash, for comparing it with another."""

    key: dict  # as crash_report gives it
    stack: Stack
    before: Stack | None = None  # who freed the memory, if it was used or freed again after that
    how: tuple = ()  # (the tool, its words for the crash)
    access: str = ""  # READ or WRITE
    sides: dict = field(default_factory=dict)  # as _sides gives them
    null: bool | None = None  # whether an address that is no memory was near 0
    asked: int | None = None  # bytes, for a huge memory request
    cycle: frozenset = frozenset()  # the calls that come back, if the stack ran out, with columns
    lines: list = field(default_factory=list)

    @property
    def function(self):
        return self.stack.whole[0][0] if self.stack.whole else None

    @property
    def place(self):
        return self.stack.whole[0][1] if self.stack.whole else ""

    @property
    def text(self):
        """For a person: "out-of-bounds in read_msg (msg.c:40)"."""
        where = f" in {self.function}" if self.function else ""
        return clean(f"{self.key['kind']}{where}{f' ({self.place})' if self.place else ''}")[:300]


_ACCESS = re.compile(r"^(READ|WRITE) of size |caused by a (READ|WRITE) memory access")
# "is located 4 bytes after global variable 'title'", "is located 0 bytes to the right of 8-byte region", and for a local
# variable "[32, 40) 'title' (line 12) <== Memory access at offset 40 overflows this variable".
_SIDE = re.compile(r"is located \d+ bytes (?:to the )?(before|after|inside|left|right)\b(?: of)?(?: global variable '([^']*)')?")
_SIDE_LOCAL = re.compile(r"'([^']*)'(?: \(line \d+\))? <== Memory access at offset \d+ (?:is |partially )?(underflows|inside|overflows) ")
_SIDES = {"left": "before", "underflows": "before", "right": "after", "overflows": "after"}
_NO_MEMORY = re.compile(r"(?:SEGV|BUS) on unknown address(?: 0x([0-9a-f]{1,16}))?")
_FREED = ("use-after-free", "bad-free")


def _stack_of(lines, kind):
    """The Stack of some lines. Empty if the first frame of the program has no name."""
    # Where glibc has debug information, the way into abort() can look like functions of the program. Every failed
    # assert() has the same ones.
    own = [frame for frame in crash_report._program_frames(lines, kind)
           if frame.name not in crash_report._ABORT_NAMES | crash_report._LIBC_INNER_NAMES
           and not frame.name.startswith("__pthread_kill")]

    def step(frame):
        return frame.name or "?", ":".join(filter(None, crash_report._source_line(frame.place)))
    if not own or not own[0].name:
        return Stack()
    every = [crash_report.read_frame(line) for line in lines]
    last = len(every) - 1 - every[::-1].index(own[-1])
    after = next((frame for frame in every[last + 1:] if not crash_report._is_runtime(frame)), None)
    if own[-1].name in crash_report._ENTRY_NAMES:  # it failed there
        own, after = [], own[-1]
    if after and after.name not in crash_report._ENTRY_NAMES:
        after = None
    columns = (re.search(r":\d+:(\d+)$", frame.place) for frame in (*own, *filter(None, [after])))
    # With its folder: a library can have a file of the same name.
    files = [re.sub(r"(:\d+)+$", "", frame.place) for frame in own]
    home = re.sub(r"(:\d+)+$", "", after.place) if after and step(after)[1] else None
    outside = next((number for number, name in enumerate(reversed(files)) if name != home), len(files))
    return Stack(tuple(map(step, own)), tuple(column[1] if column else "" for column in columns), step(after) if after else (), outside)


def _log_lines(text):
    """The lines of a log as crash_report counts them. One can hold several lines of a terminal, such as "10%\\r20%\\r"."""
    return crash_report.COLOR_RE.sub("", text).split("\n")


def _sides(parts):
    """On which side of which memory the failure was, by the name of the variable or "" for memory of the heap.

    A report lists all variables that are near. Which one it lists first depends on where the compiler put them.
    """
    sides = {}
    for part in parts:
        if found := _SIDE.search(part):
            name, side = found[2] or "", found[1]
        elif found := _SIDE_LOCAL.search(part):
            name, side = found[1], found[2]
        else:
            continue
        sides.setdefault(name, _SIDES.get(side, side))
    return sides


def crash_of(report, event, log):
    """The Crash that an event of a parsed log describes. log is what _log_lines gives."""
    everything = report["frames"][event["frame_start"]: event["frame_start"] + event["frame_count"]]
    lines = crash_lines(report, event)
    first, after = event["line"] - 1, min((one["line"] - 1 for one in report["events"] if one["line"] > event["line"]), default=None)
    parts = [part for line in log[first:after] for part in line.splitlines()]
    second = everything[len(lines):]
    end = next((number for number, line in enumerate(second) if number and crash_report.FRAME_ZERO_RE.match(line)), len(second))
    kind = event["kind"]
    stack = _stack_of(lines, kind)
    repeated = Counter(stack.calls(stack.steps))
    address = next(filter(None, map(_NO_MEMORY.search, "".join(log[first: first + 1]).splitlines())), None)
    access = next((found[1] or found[2] for found in map(_ACCESS.search, parts) if found), "")
    # Memory of a function that has returned has a second stack too, but nobody freed it.
    freed = kind in _FREED and second and not event["crash_type"].startswith("stack-use-after")
    return Crash(event["crash_key"], stack, _stack_of(second[:end], kind) if freed else None,
                 (event["tool"], event["crash_type"]), access,
                 _sides(parts), int(address[1] or "f" * 16, 16) < 4096 if address else None, event["requested_bytes"],
                 frozenset(step for step, count in repeated.items() if count >= 3) if kind == "stack-exhaustion" else frozenset(), lines)


def reports_of(report):
    return [event for event in report.get("events", []) if event.get("same_place_as") is None]


def main_crash(raw):
    """(the crash that a log is about or None, why it can't be compared or "")."""
    raw = raw.replace(b"\0", b"?")
    report = crash_report.parse_log(raw)
    events = reports_of(report)
    main = next((event for event in events if event["index"] == report["main_event"]), None)
    if main is None:
        return None, "the original log has no crash report that SPT can read"
    crash = crash_of(report, main, _log_lines(raw.decode("utf-8", "replace")))
    # A sanitizer can report a harmless error and go on, and the program then crashes without a report.
    if not main["fatal"]:
        return crash, "the original log does not say that this error ended the program, so the crash can be another one"
    if any(event is not main and (event["fatal"] or event["tool"] != "ubsan") for event in events) or report["events_omitted"]:
        return crash, "the original log has several crashes, and does not say which one is meant"
    return crash, ""


class Original:
    """The report of the first crash: its log, or the replay-result.json of a replay, which has the log of each input.

    A replay names its inputs by their SHA-256. A log does not, so it can only be about one input.
    """

    def __init__(self, path, inputs):
        self.name = clean(path.name)
        self._log, self._rows = None, {}
        if not path.is_file():
            raise Problem("NO_ORIGINAL", f"The original report {path} is not there, or it is no file.")
        try:
            data = self._result(path)
            self.sha256 = file_sha256(path)
            if data is None:
                self._log = main_crash(crash_report.read_log(path)[0])
        except OSError as exc:
            raise Problem("NO_ORIGINAL", f"The original report {path} can't be read: {exc.strerror}.") from None
        if data is None:
            if self._log[0] is None:
                raise Problem("ORIGINAL_INVALID", f"{path} is no replay-result.json, and as a log it has no crash report that SPT can read.")
            if inputs > 1:
                raise Problem("ORIGINAL_INVALID", f"{self.name} is the log of one crash, and there are {inputs} inputs. Give one "
                              "input, or the replay-result.json of a replay of all of them.")
            return
        for row in data["results"]:
            if not isinstance(row, dict) or row.get("status") != "still_repro" or not isinstance(row.get("input_sha256"), str):
                continue
            logs = [row[name].encode("utf-8", "replace") for name in ("stderr", "stdout") if isinstance(row.get(name), str)]
            found = [crash for crash in map(main_crash, logs) if crash[0]]
            self._rows[row["input_sha256"]] = found[0] if found else (None, f"{self.name} has no crash report for this input that SPT can read")

    def _result(self, path):
        """The data of a replay-result.json, or None for a log."""
        if path.stat().st_size > MAX_RESULT_BYTES:
            return None
        raw = path.read_bytes()
        if raw.lstrip()[:1] != b"{":
            return None
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            return None  # a log can start with a brace too
        if isinstance(data.get("results"), list):
            return data
        if "crashes" in data or "events" in data:
            raise Problem("ORIGINAL_INVALID", f"{self.name} does not have the stacks of the crashes. Give the replay-result.json of a "
                          "replay of these inputs, or the log of one crash.")
        return None

    def crash(self, sha256):
        """(Crash or None, why it can't be compared or "") for one input."""
        return self._log or self._rows.get(sha256) or (None, f"{self.name} has no crash of this input")


# These often end in helpers that the whole program uses, such as a wrapper of malloc() or a function that prints and aborts.
_HELPED = frozenset({crash_report.HUGE_ALLOCATION, "abort"})


def _starts_with(steps, way):
    """Whether steps start with the whole of way: each function at its line and, if both have one, its column.

    A compiler can leave out a function whose last act is a call. But a log can't show that, and a function that only one
    side has can be the one with the mistake, so any gap leaves it open.
    """
    return len(steps) >= len(way) and all(
        place and (name, place) == other[:2] and (column == other[2] or not column or not other[2])
        for (name, place, column), other in zip(way, steps, strict=False))


def _came_the_same_way(before, after, helped):
    """Whether the program's stack has the harness's whole way through the library, or is the same as the harness's to its start.

    One function alone can be a helper that the harness calls by itself. Then only a program that calls it from the file of
    its main() came the same way, and with a wrapper of malloc() or a free not even that.
    """
    if not before.entry:
        return False
    steps, whole = after.calls(after.whole), before.calls(before.whole)
    enough = len(before.way) >= 2 or (before.way and not helped and after.entry and len(after.way) == 1)
    return bool(enough and _starts_with(steps, before.calls(before.way))) or _starts_with(steps, whole)


def _same_cycle(before, after):
    """Whether two endless recursions go through the same calls, with the columns if both reports have them."""
    if not before or not all(place for _, place, _ in before):
        return False
    if not all(column for _, _, column in before | after):
        before, after = ({call[:2] for call in cycle} for cycle in (before, after))
    return before == after


def _share(before, after):
    """Whether the function that failed on one stack can be on the other: by its name, or by its line.

    GCC and Clang name lambdas and some members of C++ in other ways: with their class, or without.
    """
    def names(stack):
        return [name.rsplit("::", 1)[-1] for name in stack.functions]

    def places(stack):
        return [place for _, place in stack.steps or stack.whole if place]
    return (names(before)[0] in names(after) or names(after)[0] in names(before)
            or before.whole[0][1] in places(after) or after.whole[0][1] in places(before))


def _difference(before, after):
    """For a person: where the program's way to the failure leaves that of the harness."""
    def text(step):
        return clean(f"{step[0]} ({step[1]})" if step[1] else step[0])[:200]
    steps, harness = after.whole, before.whole
    number = next((number for number, (one, other) in enumerate(zip(before.way, steps, strict=False)) if one != other), None)
    if number is None and len(before.way) == 1 and after.entry and len(after.way) == 1:
        return "both call it directly. With such a failure it can be a helper that fails for two reasons. Compare the two stacks"
    if number is None and len(before.way) == 1 and len(steps) > 1:
        return (f"the harness calls it by itself, and the program through {text(steps[1])}. If that is a part of the library, "
                "the mistake can be there")
    if number is None:
        return "the program came there in another way than the harness. Compare the two stacks"
    # A compiler can leave out a function whose last act is a call.
    if steps[number][1] and steps[number][1] == harness[number][1]:
        return (f"it is {text(steps[number])} on the program's stack and {text(harness[number])} on the harness's. GCC and Clang name "
                "some functions in other ways. Build both with the same compiler")
    left_out = harness[number] in steps[number: number + 3] or steps[number] in harness[number: number + 3]
    return (f"the program came there in another way: through {text(steps[number])}, and the harness through {text(harness[number])}"
            + (". An optimizing compiler can also have left out a call. To rule that out, build both with "
               "-fno-optimize-sibling-calls, and with -fno-partial-inlining if it is GCC" if left_out else ""))


def compare(original, seen):
    """(result, why) for the original crash and one that the program had on the same input.

    "Same" needs proof: the whole way from the harness's call down to the failure, with its lines, is on the program's stack,
    and nothing else in the reports speaks against it. A crash key is too little for that. It has no lines and three functions,
    and those can be helpers. "Different" needs two whole stacks that have nothing to do with each other.
    """
    kind, now = original.key["kind"], seen.key["kind"]
    kinds = f"it was {original.text}, and is now {seen.text}"
    for crash, where in ((original, "the original report"), (seen, "the program's report")):
        if not crash.stack.whole:
            return NOT_COMPARABLE, f"{where} does not name the function that failed"
    before, after = original.stack, seen.stack
    if original.cycle or seen.cycle:  # which function ran last is chance then
        if kind == now and _same_cycle(original.cycle, seen.cycle):
            return SAME, "the same functions call each other without an end, from the same lines"
        shared = set(before.functions) & set(after.functions) or _share(before, after)
    else:
        shared = _share(before, after)
    if not shared:
        if not (before.entry and after.entry):
            return NOT_COMPARABLE, f"one stack does not go down to where the program starts, so a part is missing: {kinds}"
        if "?" in before.functions + after.functions:
            return NOT_COMPARABLE, f"a function on one of the stacks has no name: {kinds}"
        if not all(place for _, place in (*before.whole, *after.whole)):
            return NOT_COMPARABLE, f"a stack has no line numbers, and can hide functions that are part of others. Build both with -g: {kinds}"
        return OTHER, kinds
    if kind != now:
        return NOT_COMPARABLE, f"the functions fit, but the kind of failure does not: {kinds}"
    if original.cycle or seen.cycle:
        return NOT_COMPARABLE, f"both ran out of stack, but not through the same calls: {kinds}"
    if len(original.key["stacks"]) > 1 or len(seen.key["stacks"]) > 1:
        return NOT_COMPARABLE, f"such a failure has two places, and SPT compares only one: {kinds}"
    # SPT's own limit and AddressSanitizer have other words for a huge request, whose size is compared instead.
    if original.how[0] == seen.how[0] and original.how[1] != seen.how[1] and kind != crash_report.HUGE_ALLOCATION:
        return NOT_COMPARABLE, f"the functions fit, but one report says {clean(original.how[1])} and the other {clean(seen.how[1])}"
    alike = original.how == seen.how  # then a report that lacks something the other says is one that SPT can't read
    if original.access != seen.access and (alike or (original.access and seen.access)):
        return NOT_COMPARABLE, (f"the functions fit, but one was a {original.access} and the other a {seen.access}" if original.access and seen.access
                                else "the functions fit, but only one report says whether it was a READ or a WRITE")
    near = [name for name in original.sides if name in seen.sides]
    if near and all(original.sides[name] != seen.sides[name] for name in near):
        return NOT_COMPARABLE, (f"the functions fit, but one was {original.sides[near[0]]} {clean(near[0])[:100] or 'the memory'} and the other "
                                f"{seen.sides[near[0]]} it" + (". Another compiler can also have put the variables in another order" if near[0] else ""))
    if original.null != seen.null and (alike or None not in (original.null, seen.null)):
        return NOT_COMPARABLE, "the functions fit, but only one used an address near 0"
    if None not in (original.asked, seen.asked) and original.asked != seen.asked:
        return NOT_COMPARABLE, f"the functions fit, but one asked for {original.asked:,} bytes and the other for {seen.asked:,}"
    top = before.functions[0]
    if top == after.functions[0] and original.place and seen.place and original.place != seen.place:
        return NOT_COMPARABLE, (f"the same kind of failure in {clean(top)}, but at {clean(original.place)} before and {clean(seen.place)} "
                                "now. That is another mistake in this function, or another version of its source")
    if not before.entry:
        return NOT_COMPARABLE, "the original stack can't be followed down to where the harness starts"
    if not all(place for _, place in (*before.way, *after.whole[: len(before.way)])):
        return NOT_COMPARABLE, "the functions fit, but a stack has no line numbers. Build the harness and the program with -g"
    if before.columns[0] and after.columns[0] and before.columns[0] != after.columns[0] and top == after.functions[0]:
        return NOT_COMPARABLE, f"the same kind of failure in {clean(top)}, but at another place in the line {clean(original.place)}"
    helped = kind in _HELPED
    if not _came_the_same_way(before, after, helped):
        return NOT_COMPARABLE, f"the same kind of failure in {clean(top)}, but {_difference(before, after)}"
    if (original.before is None) != (seen.before is None):
        return NOT_COMPARABLE, "only one report says who freed the memory"
    if original.before is None and kind in _FREED and ("heap-use-after-free" in original.how[1] or "double-free" in original.how[1]):
        return NOT_COMPARABLE, "the reports do not say who freed the memory"
    if original.before is not None and not _came_the_same_way(original.before, seen.before, True):
        return NOT_COMPARABLE, "the same use of freed memory, but the reports do not show that the same call freed it"
    return SAME, f"the same kind of failure in {clean(top)} at {clean(original.place)}, and the same way there through the library"


def _cut_short(report, text):
    """Whether the program's stack of a memory request, or of a free, stops early.

    AddressSanitizer reads these stacks in a fast way, which loses callers in a program built without frame pointers. The
    slow way costs time at every request, so it is for a second run only.
    """
    log = _log_lines(text)
    crashes = [crash_of(report, event, log) for event in reports_of(report)]
    return any((crash.key["kind"] == crash_report.HUGE_ALLOCATION and not crash.stack.entry)
               or (crash.before is not None and not crash.before.entry) for crash in crashes)


def match(original, why, report, text):
    """(the event of the program's report that says most, its Crash, result, reason)."""
    events = reports_of(report)
    if not events:
        return None, None, NOT_COMPARABLE, "the program's log has a signal but no report with a stack"
    main = next((event for event in events if event["index"] == report["main_event"]), events[0])
    log = _log_lines(text)
    if original is None or why:
        return main, crash_of(report, main, log), NOT_COMPARABLE, why
    tried = []
    # The main report first, so that it is the one shown if several say the same.
    for event in sorted(events, key=lambda event: event is not main):
        crash = crash_of(report, event, log)
        tried.append((event, crash, *compare(original, crash)))
    best = min(tried, key=lambda one: RESULTS.index(one[2]))
    if best[2] == OTHER and report["events_omitted"]:
        return *best[:2], NOT_COMPARABLE, "the program reported more errors than SPT lists"
    return best


# The static shortlist, from the source


def trace_paths(repo, repository, commit, function, work):
    """Ask the source tracer for the paths from main to a function. (paths, gaps). Never fails the whole run."""
    command = [*TRACE_CMD, "--repo", str(repo), "--repository", repository, "--function", function]
    if commit:
        command += ["--commit", commit]
    env = {key: value for key, value in os.environ.items()}
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=MAX_TRACE_SECONDS,
                              cwd=ROOT, env=env)
    except subprocess.TimeoutExpired:
        return [], [answer.gap("TRACE_SLOW", f"The source trace of {function} did not finish in {MAX_TRACE_SECONDS}s.")]
    except OSError as exc:
        return [], [answer.gap("TRACE_FAILED", f"The source trace could not run: {exc}.")]
    try:
        result = json.loads(done.stdout)
    except ValueError:
        tail = clean(done.stderr.strip()[-300:] or done.stdout.strip()[-300:])
        return [], [answer.gap("TRACE_FAILED", f"The source trace gave no answer: {tail}")]
    try:
        body = result.get("data") if isinstance(result, dict) and "data" in result else result
        raw_paths = (body or {}).get("paths", []) if isinstance(body, dict) else []
        paths = []
        for raw in raw_paths:
            if not isinstance(raw, dict):
                continue
            chain = []
            for step in raw.get("steps", raw.get("chain", [])):
                if not isinstance(step, dict):
                    continue
                chain.append({
                    "function": step.get("function") or step.get("name"),
                    "file": step.get("file") or step.get("path"),
                    "call_site": step.get("line") or step.get("call_site"),
                    "through_pointer": step.get("through") or step.get("through_pointer"),
                })
            if chain:
                paths.append({"chain": chain, "proven": False})
        gaps = []
        for raw_gap in (body or {}).get("gaps", []) if isinstance(body, dict) else []:
            if not isinstance(raw_gap, dict):
                continue
            code = str(raw_gap.get("code", "TRACE_GAP")).upper().replace("-", "_")
            gaps.append(answer.gap(re.sub(r"[^A-Z0-9_]", "_", code) or "TRACE_GAP",
                                   raw_gap.get("message", "The trace could not follow part of the code.")))
    except (AttributeError, TypeError):
        return [], [answer.gap("TRACE_FAILED", "The source trace gave an answer in an unexpected shape.")]
    return paths, gaps


def proven_path(frames):
    """The path the replay really took, innermost first, as a proven chain."""
    chain = [{"function": frame["function"], "file": frame["file"], "call_site": frame["line"],
              "through_pointer": None} for frame in frames if frame["function"]]
    return {"chain": chain, "proven": True} if chain else None


# The symbol check for not_in_build


# nm and ldd output is parsed below, so run them in the C locale for stable, English messages.
def _tool_env():
    return {**os.environ, "LC_ALL": "C", "LANG": "C"}


def _defined_symbols(path):
    """The symbols defined in one object file, from nm (ordinary and dynamic tables). None if neither can be read.

    A versioned name such as `foo@@LIB_1.0` (seen in a dynamic table, e.g. a stripped library) is recorded as `foo`.
    """
    names, readable = set(), False
    for extra in ([], ["-D"]):
        try:
            done = subprocess.run(["nm", "--defined-only", *extra, str(path)],
                                  capture_output=True, text=True, timeout=120, env=_tool_env())
        except (OSError, subprocess.TimeoutExpired):
            continue
        if done.returncode == 0 and done.stdout.strip():
            readable = True
            names.update(line.split()[-1].split("@")[0] for line in done.stdout.splitlines() if line.strip())
    return names if readable else None


def _shared_libraries(program):
    """The resolved shared-library paths a program loads. Returns (paths, status) with status ok/static/error."""
    try:
        done = subprocess.run(["ldd", str(program)], capture_output=True, text=True, timeout=60, env=_tool_env())
    except (OSError, subprocess.TimeoutExpired):
        return [], "error"
    text = (done.stdout or "") + (done.stderr or "")
    if "not a dynamic executable" in text or "statically linked" in text:
        return [], "static"
    if done.returncode != 0:
        return [], "error"
    # A library ldd could not resolve (it runs in this tool's environment, not the program's) means the symbol could be
    # in a dependency we never read, so we must not conclude "not built in".
    if "not found" in text:
        return [], "error"
    paths = []
    for line in done.stdout.splitlines():
        token = line.split("=>", 1)[1] if "=>" in line else line
        token = token.strip().split(" (")[0].strip()
        if token.startswith("/") and Path(token).is_file():
            paths.append(token)
    return paths, "ok"


def _loads_plugins(program):
    """Whether the executable can load code at run time (imports dlopen/dlmopen). Then 'not built in' cannot be claimed.

    dlsym alone is not a signal: a sanitizer runtime imports it. True on any read failure, so the caller stays cautious.
    """
    try:
        done = subprocess.run(["nm", "-D", "--undefined-only", str(program)],
                              capture_output=True, text=True, timeout=120, env=_tool_env())
    except (OSError, subprocess.TimeoutExpired):
        return True
    if done.returncode != 0:
        return True
    for line in done.stdout.splitlines():
        if not line.strip():
            continue
        name = line.split()[-1].split("@")[0]
        if name in ("dlopen", "dlmopen"):
            return True
    return False


def has_symbol(program, symbol):
    """Whether a global symbol is defined in a program or a shared library it links. None if it cannot be told.

    Give a symbol that is present only when the code in question is linked in, such as a table entry that registers a
    feature. A function's own name is not reliable: a static or inlined function has no symbol even when it is built in.
    The code may live in a shared library the program loads, so the program's own table alone is not enough: this also
    reads the linked libraries, and returns None (an open question) rather than guess "not built" when it cannot be
    sure -- a library it cannot read, one ldd cannot resolve, or a program that can load code at run time (dlopen).
    """
    if not program or not Path(program).is_file():
        return None
    exe = _defined_symbols(program)
    if exe is None:
        return None  # no symbol table to read, so the build cannot be checked this way
    if symbol in exe:
        return True
    libs, status = _shared_libraries(program)
    if status == "static":
        return False  # no shared libraries, so absence in the program itself is a sound "not built in"
    if status == "error" or not libs:
        return None  # dynamically linked but the libraries cannot be enumerated: cannot be sure it is absent
    unreadable = False
    for lib in libs:
        syms = _defined_symbols(lib)
        if syms is None:
            unreadable = True
            continue
        if symbol in syms:
            return True
    if unreadable:
        return None
    # The symbol is in neither the program nor any library it links at load time, but a program that can load code at
    # run time (dlopen) may still bring it in: an open question, not a sound "not built in".
    if _loads_plugins(program):
        return None
    return False


# One finding


def crashed(input_path, report, text, original, why, symbol):
    """The verdict and the block for an input that made the program crash."""
    event, crash, result, reason = match(original, why, report, text)
    verdict = {SAME: REACHED, OTHER: DIFFERENT, NOT_COMPARABLE: UNCONFIRMED}[result]
    lines = crash.lines if crash else []
    frames = stack_frames(lines)
    reason = reason[:MAX_REASON]
    gap = None
    if verdict == DIFFERENT:
        gap = answer.gap("DIFFERENT_CRASH",
                         f"{input_path.name}: the program crashed, but not as in the original report: {reason}. This says "
                         "nothing about the original bug, which may come later in the same run. Look at this crash by itself.",
                         at=[input_path.name])
    elif verdict == UNCONFIRMED:
        gap = answer.gap("CRASH_NOT_COMPARED",
                         f"{input_path.name}: the program crashed, but it is not known whether this is the original "
                         f"crash: {reason}.", at=[input_path.name])
    return verdict, {
        "verdict": verdict,
        "comparison": {"result": result, "reason": reason},
        "consumer_stack": frames,
        "library_function": reached_function(crash.stack.functions if crash else ()),
        "stated_function": symbol,
        "paths": [path for path in (proven_path(frames),) if path] if verdict == REACHED else [],
        "reader_coverage": None,
        "tried": [],
    }, gap, event


def missed(input_path, timed_out, exit_code, program, symbol, built_symbol, tried):
    """The verdict and the block for an input after which no crash report could be read."""
    note = list(tried)
    if timed_out:
        note.append("the program did not finish in the time limit, and printed no sanitizer report")
    # 127 = command not found, 126 = found but not executable: the recipe never started the program.
    launch_failed = not timed_out and exit_code in (126, 127)
    if launch_failed:
        note.append(f"the run recipe exited {exit_code} (command not found or not executable), so the program may "
                    "not have started; check the recipe and that any relative path resolves from your directory")
    # The shell reports a signal death as 128+signum (139 = SIGSEGV, 134 = SIGABRT); 99 is the sanitizer exit code.
    # The program crashed or aborted, but no sanitizer report could be read, so the crash cannot be placed. This is
    # NOT a clean miss: most often the program is not built with a sanitizer.
    crashed_no_report = not timed_out and not launch_failed and (exit_code == 99 or exit_code < 0 or exit_code >= 128)
    if crashed_no_report:
        note.append(f"the program exited {exit_code} (a crash or abort) but printed no sanitizer report that could be "
                    "read; build it with a sanitizer (AddressSanitizer) and -g so the crash can be placed")
    present = has_symbol(program, built_symbol) if built_symbol else None
    if present is False and not crashed_no_report and not launch_failed:
        verdict = NOT_IN_BUILD
        note.append(f"the symbol {built_symbol} is not in {Path(program).name} or the libraries it links, so the "
                    "code is not built in")
        note.append("this covers code linked at load time; a program that loads code at run time (a plugin, via "
                    "dlopen) could still bring it in, which a sanitizer build hides from a static check -- the "
                    "replay is the proof")
    else:
        verdict = NO_PATH
        if built_symbol and present is None:
            note.append(f"could not read the symbol table of {Path(program).name if program else 'the program'} to "
                        f"check whether {built_symbol} is built in")
    gap = None
    if verdict == NO_PATH and launch_failed:
        gap = answer.gap("RECIPE_FAILED",
                         f"{input_path.name}: the run recipe did not start the program (exit {exit_code}), so this "
                         "is not evidence either way. Fix the recipe and run again.",
                         at=[input_path.name])
    elif verdict == NO_PATH and crashed_no_report:
        gap = answer.gap("CRASH_NO_REPORT",
                         f"{input_path.name}: the program crashed or aborted (exit {exit_code}) but printed no "
                         "sanitizer report, so the crash could not be placed. This is not 'no path found'; build the "
                         "program with a sanitizer and run again.",
                         at=[input_path.name])
    elif verdict == NO_PATH and timed_out:
        gap = answer.gap("TIMED_OUT",
                         f"{input_path.name}: the program did not finish in the time limit and printed no report. "
                         "This is an open question, possibly a hang inside the reached code, not a clean miss.",
                         at=[input_path.name])
    elif verdict == NO_PATH:
        gap = answer.gap("NO_PATH_FOUND",
                         f"{input_path.name}: the input did not reach the crash through this program. "
                         "This is not proof that it is safe; a different program, build or configuration may reach it.",
                         at=[input_path.name])
    elif verdict == NOT_IN_BUILD:
        # not_in_build covers load-time-linked code only; a report or a site must not turn it into a plain
        # "not affected" without this caveat.
        gap = answer.gap("RUNTIME_LOAD_NOT_COVERED",
                         f"{input_path.name}: 'not in the build' covers the program and the libraries it links at "
                         "load time. A program that loads code at run time (a plugin, via dlopen) could still bring "
                         "the reader in, which a sanitizer build hides from a static check. The replay is the proof.",
                         at=[input_path.name])
    return verdict, {
        "verdict": verdict,
        "comparison": None,
        "consumer_stack": [],
        "library_function": None,
        "stated_function": symbol,
        "paths": [],
        "reader_coverage": None,
        "tried": note[:MAX_TRIED],
    }, gap


# The limit for one memory request


# Built into the library too: a file that shows that it was loaded into a program with AddressSanitizer. A recipe can clear the
# environment, and the loader leaves out a library that does not fit, so having asked for it says nothing.
LIMIT_MARK = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>
__attribute__((constructor)) static void mark(void) {
    const char *path = getenv("SPT_LIMIT_MARK");
    if (path != NULL && dlsym(RTLD_DEFAULT, "__asan_init") != NULL) {
        syscall(SYS_close, (int)syscall(SYS_openat, AT_FDCWD, path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600));
    }
}
"""
# AddressSanitizer of GCC ends the program with this if the library is in front of it and the recipe has its own ASAN_OPTIONS.
NOT_FIRST = b"ASan runtime does not come first in initial library list"


def allocation_limit(program, recipe, max_mb, folder):
    """What makes a program stop at a huge memory request: (its environment, why there is no limit or "").

    AddressSanitizer has a limit of its own, but not that of GCC 8, which passes the request on to the system. The input then
    looks like a good one. For such a program the library that qa-native uses is built here, and loaded into it.
    """
    if not max_mb:
        return {}, "--max-allocation-mb 0 takes it away"
    if program is None:
        return {}, "without --program, SPT does not know whether its AddressSanitizer has a limit"
    try:
        files = [Path(path).read_bytes() for path in (program, *_shared_libraries(program)[0])]
    except OSError as exc:
        return {}, f"{clean(program.name)} can't be read: {exc.strerror}"
    if not any(b"__asan_init" in data for data in files):
        return {}, f"{clean(program.name)} has no AddressSanitizer that SPT can find"
    if any(b"\0max_allocation_size_mb\0" in data for data in files):
        return {}, "the recipe sets ASAN_OPTIONS itself, which can take the limit away" if "ASAN_OPTIONS" in recipe else ""
    old = "its AddressSanitizer is too old to have a limit, and "
    if folder is None:
        return {}, f"{old}there is no folder for temporary files to build one in. TMPDIR can name one"
    # crash_report.py knows this name. LD_PRELOAD splits at spaces and colons.
    library, source, mark = folder / "spt-malloc-limit.so", folder / "mark.c", folder / "loaded"
    if re.search(r"[\s:]", str(library)):
        return {}, f"{old}the folder for temporary files has a space or a colon in its name"
    compiler = next(filter(None, map(_which, ("cc", "gcc", "clang"))), "")
    if not compiler or not MALLOC_LIMIT_SOURCE.is_file():
        return {}, f"{old}there is no C compiler to build one"
    try:
        source.write_text(LIMIT_MARK, encoding="utf-8")
        done = subprocess.run([compiler, "-O2", "-shared", "-fPIC", "-s", "-o", str(library), str(MALLOC_LIMIT_SOURCE), str(source), "-ldl"],
                              capture_output=True, text=True, timeout=120, env=_tool_env())
    except (OSError, subprocess.TimeoutExpired):
        done = None
    if done is None or done.returncode:
        return {}, f"{old}the library for one could not be built"
    before = os.environ.get("LD_PRELOAD")
    return {"LD_PRELOAD": f"{library}:{before}" if before else str(library), "SPT_MAX_ALLOCATION_BYTES": str(max_mb << 20),
            "SPT_LIMIT_MARK": str(mark)}, ""


# The whole run


def check(args):
    try:
        scratch = tempfile.TemporaryDirectory(prefix="spt-", ignore_cleanup_errors=True)
    except OSError:  # a container can be read-only but for the output folder
        return _check(args, None)
    with scratch as folder:
        return _check(args, Path(folder))


def _check(args, scratch):
    inputs = saved_inputs(args.cases)
    source = Original(args.original, len(inputs)) if args.original else None
    output = args.output
    try:
        (output / "logs").mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Problem("OUTPUT", f"The output folder {output} can't be made: {exc.strerror}.") from None

    sym = symbolizer()
    env = {key: value for key, value in os.environ.items()}
    asan = (f"max_allocation_size_mb={args.max_allocation_mb}:allocator_may_return_null=0:detect_leaks=0:"
            "abort_on_error=1:handle_abort=1:exitcode=99")
    limit, no_limit = allocation_limit(args.program, args.run, args.max_allocation_mb, scratch)
    env.update(UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1",
               ASAN_SYMBOLIZER_PATH=sym, LLVM_SYMBOLIZER_PATH=sym)
    timeout = seconds(args.timeout)

    program = str(args.program) if args.program else ""
    binary = crash_report.binary_identity(args.program) if args.program else {}
    recipe_cwd = Path.cwd()

    # The static shortlist is the same for every input: the crashing function's paths from main.
    static_paths, static_gaps = [], []
    if args.repo and args.function:
        static_paths, static_gaps = trace_paths(args.repo, args.repository or args.repo.name, args.commit,
                                                 args.function, output)
        if args.function:
            static_gaps.append(answer.gap(
                "INDIRECT_CALL",
                f"The hop into {args.function} is chosen through a function pointer at run time, so the source alone "
                "can only show that a way is possible. Only a run of the program with the input proves it.", at=[args.function]))

    findings, gaps, counts = [], list(static_gaps), dict.fromkeys(VERDICTS, 0)
    total = len(inputs)
    for number, input_path in enumerate(inputs, 1):
        if not args.json:
            ui.heading(clean(input_path.name), number, total)
        log_path = output / "logs" / f"{number:04d}.log"
        tried = [f"ran: {args.run}"]

        def run(log, env, prefix=f"case-{number:04d}-", input_path=input_path):
            """(exit code, whether the time was up, the output, its report). Each run has a new folder."""
            work = Path(tempfile.mkdtemp(prefix=prefix, dir=output))
            code, timed_out, raw = run_recipe(args.run, input_path, work, env, timeout, log, recipe_cwd)
            raw = raw.replace(b"\x00", b"?")
            return code, timed_out, raw, crash_report.parse_log(raw, binary=binary or None, stopped=False)

        def limited_run(log, options=asan, run=run):
            """What run() gives, and why there was no limit for a memory request or ""."""
            if not limit:
                return run(log, {**env, "ASAN_OPTIONS": options}), no_limit
            mark = Path(limit["SPT_LIMIT_MARK"])
            mark.unlink(missing_ok=True)
            # The library comes before AddressSanitizer's own.
            result = run(log, {**env, **limit, "ASAN_OPTIONS": f"{options}:verify_asan_link_order=0"})
            if NOT_FIRST in result[2]:
                return run(log, {**env, "ASAN_OPTIONS": options}), (
                    "its AddressSanitizer is too old to have a limit, and the recipe sets ASAN_OPTIONS itself. Add "
                    "verify_asan_link_order=0 to them, so that SPT can load a library with a limit")
            return result, "" if mark.exists() else "the library with the limit was not loaded into the program"

        (code, timed_out, raw, report), unlimited = limited_run(log_path)
        if source and _cut_short(report, raw.decode("utf-8", "replace")):
            again_log = output / "logs" / f"{number:04d}-whole-stack.log"
            again, why_not = limited_run(again_log, f"{asan}:fast_unwind_on_malloc=0")
            if fired(again[3]):
                (code, timed_out, raw, report), log_path, unlimited = again, again_log, why_not
        sha256 = file_sha256(input_path)
        original, why = source.crash(sha256) if source else (None, "no original report was given (--original)")
        event = None
        if fired(report):
            verdict, block, gap, event = crashed(input_path, report, raw.decode("utf-8", "replace"), original, why, args.symbol)
        else:
            verdict, block, gap = missed(input_path, timed_out, code, program, args.symbol, args.built_symbol, tried)
        counts[verdict] += 1
        if gap:
            gaps.append(gap)
        if verdict in (NO_PATH, DIFFERENT, UNCONFIRMED) and unlimited and original and original.key["kind"] == crash_report.HUGE_ALLOCATION:
            gaps.append(answer.gap("ALLOCATION_NOT_LIMITED", f"{input_path.name}: the original crash is a huge memory request, and the "
                                   f"program may have got the memory without a report: {unlimited}.", at=[input_path.name]))
        findings.append({
            "input": input_path.name,
            "input_sha256": sha256,
            "original": None if original is None else {
                "crash_key": original.key, "kind": original.key["kind"],
                "function": original.function, "file": original.place.rpartition(":")[0] or None,
                "line": int(original.place.rpartition(":")[2]) if original.place else None, "source": source.name},
            "crash_key": event["crash_key"] if event else None,
            "crash_type": (event["crash_type"] if event else report.get("crash_type")) or None if fired(report) else None,
            "exit_code": code,
            "timed_out": timed_out,
            "log": str(log_path.relative_to(output)),
            "reachability": block,
        })
        if not args.json:
            _say_one(input_path.name, verdict, block)

    data = {
        "program": binary or None,
        "original": {"file": source.name, "sha256": source.sha256} if source else None,
        "function": args.function,
        "counts": counts,
        "static_shortlist": static_paths,
        "findings": findings,
    }
    result = answer.found(SCHEMA, data, gaps=gaps, anything=bool(findings))
    return result, counts


# What a person sees


WORDS = {REACHED: "the same crash", DIFFERENT: "another crash", UNCONFIRMED: "a crash, not known whether it is the same",
         NO_PATH: "no path found", NOT_IN_BUILD: "not in the build"}
ROLE = {REACHED: "bad", DIFFERENT: "warn", UNCONFIRMED: "warn", NO_PATH: "warn", NOT_IN_BUILD: "dim"}


def _say_one(name, verdict, block):
    reason = f": {block['comparison']['reason']}" if block["comparison"] else ""
    ui.note(ROLE[verdict], f"{clean(name)}: {ui.paint(WORDS[verdict], ROLE[verdict])}{reason}")


def _summary(counts, compared):
    rows = [("The same crash (report it)", str(counts[REACHED])),
            ("Another crash (look at it by itself)", str(counts[DIFFERENT])),
            ("A crash, not known whether it is the same", str(counts[UNCONFIRMED])),
            ("No path found (open question, not safe)", str(counts[NO_PATH])),
            ("Not in the build", str(counts[NOT_IN_BUILD]))]
    ui.heading("Reachability")
    ui.box(rows)
    if counts[REACHED]:
        ui.note("bad", "The same crash means the same kind of failure at the same line, reached through the same calls of "
                "the library. That is a strong sign of one bug, not proof of one cause.")
    if counts[UNCONFIRMED] and not compared:
        ui.note("warn", "Nothing to compare with. Give the original crash log or a replay-result.json with --original, and SPT "
                "says whether your program hit the same crash.")
    if counts[NO_PATH]:
        ui.note("warn", "No path found means this program did not reach it. It is not a clean bill: another program, "
                "build or configuration may. Review it, do not close it.")


# The command line


def build_parser():
    parser = answer.Parser(prog="spt reachability", description="Ask whether a crash that the fuzzer found can also be reached in your real program.",
                           allow_abbrev=False, guide="docs/tasks/reachability.md",
                           calls=[("spt reachability --cases crashes --run './reader {input}'", "A program that reads a file"),
                                  ("spt reachability --cases crashes --run 'cp {input} {dir}/one.bin && ./reader {dir}/one.bin' --program reader",
                                   "One that looks into a folder, with its binary to see whether the code is in it at all")],
                           parts={"What it tries": ["--cases", "--run", "--program", "--timeout", "--max-allocation-mb"],
                                  "What it compares with": ["--original", "--symbol", "--built-symbol"],
                                  "The ways from main, from the source": ["--repo", "--repository", "--commit", "--function"],
                                  "The result": ["--output", "--json"]},
                           epilog="For a program that reads a socket, write a small driver that reads {input} and sends it.",
                           then="Give reachability.json to commands/finding_report.py build --reachability, for a report with the answer in it.")
    parser.add_argument("--cases", type=Path, required=True,
                        help="a crash input, or a folder of them, such as results/fuzzing/evidence/crashes")
    parser.add_argument("--run", required=True, metavar="RECIPE",
                        help="a shell command that feeds one input to your real program. {input} is the file, {dir} a scratch folder")
    parser.add_argument("--program", type=Path, metavar="FILE",
                        help="your program's binary, for its identity, to tell not_in_build from no_path_found, and to limit its "
                             "memory requests")
    parser.add_argument("--original", type=Path, metavar="FILE",
                        help="the report of the original crash, to see whether your program has the same one: its log, or the "
                             "replay-result.json of a replay. Without it no crash is `reached`")
    parser.add_argument("--symbol", metavar="NAME",
                        help="the crashing library function as you know it. It is only noted as stated_function")
    parser.add_argument("--built-symbol", metavar="NAME",
                        help="a global symbol present only when the code in question is linked in (e.g. a feature's "
                             "registration entry). If it is absent, the verdict is not_in_build. A function's own name "
                             "is not reliable: a static or inlined function has no symbol even when it is built in")
    parser.add_argument("--repo", type=Path, metavar="DIR",
                        help="the project's Git repository, to list the static paths from main (no build needed)")
    parser.add_argument("--repository", metavar="NAME", help="the name of that repository for the tracer (default: its folder name)")
    parser.add_argument("--commit", metavar="VERSION", help="the commit to trace (default: what is checked out)")
    parser.add_argument("--function", metavar="NAME",
                        help="the crashing function to trace from main (default: --symbol)")
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT, metavar="TIME",
                        help=f"time for one input, such as 30 or 2m (default: {DEFAULT_TIMEOUT} seconds)")
    parser.add_argument("--max-allocation-mb", type=int, default=DEFAULT_MAX_ALLOCATION_MB, metavar="MB",
                        help=f"the sanitizer's limit for one memory request (default: {DEFAULT_MAX_ALLOCATION_MB})")
    parser.add_argument("--output", type=Path, default=Path("reachability-out"), metavar="FOLDER",
                        help="where logs and evidence go (default: ./reachability-out)")
    parser.add_argument("--json", action="store_true", help="print the answer as JSON only, with no progress lines")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if PLACEHOLDER not in args.run and DIR_PLACEHOLDER not in args.run:
        print(json.dumps(answer.failed(SCHEMA, "RUN_RECIPE",
                                        f"The run recipe must use {PLACEHOLDER} (the input file) or {DIR_PLACEHOLDER}.")))
        return 2
    if args.function is None:
        args.function = args.symbol
    out = sys.stdout
    try:
        result, counts = check(args)
    except Problem as exc:
        print(json.dumps(answer.failed(SCHEMA, exc.code, clean(str(exc)), retry=exc.retry)), file=out)
        return 1
    except KeyboardInterrupt:
        print(json.dumps(answer.failed(SCHEMA, "STOPPED", "Stopped.", retry=answer.SAME)), file=out)
        return 130
    if args.json:
        print(json.dumps(result, ensure_ascii=False), file=out)
    else:
        _summary(counts, args.original is not None)
        (args.output / "reachability.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                                                        encoding="utf-8")
        ui.note("good", f"The full answer is in {args.output / 'reachability.json'}.")
    return 0 if result["status"] != answer.ERROR else 1


if __name__ == "__main__":
    sys.exit(main())
