"""The dashboard of a fuzzing campaign: the whole window of a terminal, for a person who looks at it now and then.

It only shows what the heartbeats of the campaign say. qa_tools.campaign_progress() picks it when stderr is a terminal
that can show it. Everything else gets the table of qa_tools.Progress. When the campaign ends, the terminal is as it was
before, and the summary follows there.
"""

from __future__ import annotations

import atexit
import contextlib
import itertools
import os
import sys
import termios
import threading
import time
import unicodedata
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "common") not in sys.path:
    sys.path.append(str(ROOT / "common"))

import qa_tools  # noqa: E402
import terminal_ui  # noqa: E402

DRAW_SECONDS = 0.25
NEW_SECONDS = 600  # a crash is new for this long, so that somebody who comes back sees it
STILL_SECONDS = 30  # without a new run or test case, something is wrong
SLOW_SHARE, SLOW_SECONDS = 0.05, 60  # with less than this part of a speed that it held for as long, something is wrong
DOWN_SECONDS = 10  # a target that is replaced is away for less
USUAL_SECONDS = 5  # between two heartbeats, at most
SILENT_SECONDS = 60  # without any news of the fuzzer
SIZE_SECONDS = 1.0  # until a new terminal of Docker has its size
PAUSE_SECONDS = 2  # without drawing
WHOLE_SECONDS = 600  # the window is drawn new this often, for a person who attached to it later
SAMPLES = 240  # of a graph. When it is full, each two become one, so that it always covers the whole run
MAX_EVENTS, MAX_FIELDS, MAX_WORKERS = 200, 100, 1024
WIDE = 72  # columns for two panels side by side

Span = tuple[str, str]  # a text and its roles in terminal_ui.COLORS, with spaces between them
Line = list[Span]
BARS = {True: "▁▂▃▄▅▆▇█", False: "_.-~=+*#"}
RAIL = {True: "━─", False: "=-"}
PIXEL = {True: "█", False: "#"}
# Each character of a big number, as five rows of points.
DIGITS = {
    "0": "### # # # # # # ###", "1": " #  ##   #   #  ###", "2": "###   # ### #   ###", "3": "###   #  ##   # ###",
    "4": "# # # # ###   #   #", "5": "### #   ###   # ###", "6": "### #   ### # # ###", "7": "###   #   #  #   # ",
    "8": "### # # ### # # ###", "9": "### # # ###   # ###", ".": "              #  ", "k": "#   # # ##  # # # #",
    "M": "# # ### ### # # # #", "G": "### #   # # # # ###", "-": "        ###        ",
}


def plain(text: Any) -> str:
    """Text of a target or a file name: one line, no control codes, and each character one column wide."""
    return "".join(
        "?" if unicodedata.east_asian_width(letter) in "WF" or unicodedata.category(letter)[0] == "M" or "\u1160" <= letter <= "\u11ff"
        or not letter.isprintable() else letter for letter in str(text)[:1000])


def in_front() -> bool:
    """Whether this job is in the foreground of the terminal on stderr. In the background, the terminal is the shell's."""
    try:
        return os.tcgetpgrp(sys.stderr.fileno()) == os.getpgrp()
    except (OSError, ValueError, AttributeError):
        return False


NO_SIZE = "this terminal has no size, as in a CI job. Start it in a terminal window."


def missing() -> str:
    """Why a person can see no dashboard here, and what to do about it, or "". It needs a terminal with control codes and a size,
    and this job in its foreground."""
    try:
        if not terminal_ui.styled(sys.stderr):
            return "TERM is not set, or dumb, so nothing can be drawn. With docker run, leave out -e TERM=dumb. Else set TERM=xterm-256color."
        if not in_front():
            return "this job runs in the background. Start it without & at the end."
        # "docker run -t" without a terminal of its own, as in a CI job, never gives this one a size.
        until = time.monotonic() + SIZE_SECONDS
        while not all(os.get_terminal_size(sys.stderr.fileno())):
            if time.monotonic() >= until:
                return NO_SIZE
            time.sleep(0.02)
        return ""
    except (OSError, ValueError, AttributeError):
        return NO_SIZE


def requested(size: Any) -> int:
    """The bytes that a program asked for, 0 if they are not known. It can ask for all that a 64-bit number holds."""
    return size if isinstance(size, int) and not isinstance(size, bool) and 0 < size < 1 << 64 else 0


def checked(fields: dict[str, Any]) -> dict[str, Any]:
    """A heartbeat without what is not of the right type. With a target in a container, it comes from a file."""
    kept: dict[str, Any] = {}
    for name, value in list(fields.items())[:MAX_FIELDS]:
        if (name in ("state", "target_state") and isinstance(value, str)) or (name in ("resumed", "saving", "few_edges") and isinstance(value, bool)):
            kept[name] = value
        elif name == "changing" and isinstance(value, list):
            kept[name] = [plain(field) for field in value[:MAX_FIELDS]]
        elif name == "workers" and isinstance(value, list):
            kept[name] = [{**checked(worker), "name": plain(worker.get("name", "?"))} for worker in value[:MAX_WORKERS] if isinstance(worker, dict)]
        elif name == "problems" and isinstance(value, list):
            kept[name] = [{**{key: plain(problem.get(key) or "") for key in ("check", "message", "field")}, "known": problem.get("known") is True}
                          for problem in value[:MAX_FIELDS] if isinstance(problem, dict)]
        elif name == "huge_requests" and isinstance(value, list):
            kept[name] = [{"requested_bytes": requested(asked.get("requested_bytes")), "saved_as": plain(asked.get("saved_as") or ""), "place": plain(asked.get("place") or ""),
                           "functions": [plain(function) for function in asked["functions"][:4]] if isinstance(asked.get("functions"), list) else []}
                          for asked in value[:MAX_FIELDS] if isinstance(asked, dict)]
        elif name == "huge_request_max_bytes":
            kept[name] = requested(value)
        elif name in ("state", "target_state", "resumed", "saving", "changing", "workers", "problems", "huge_requests"):
            continue
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value < 1e15:  # so no NaN
            kept[name] = value
    return kept


class History:
    """The readings of one number since the start, never more than SAMPLES of them."""

    def __init__(self) -> None:
        self.values: list[float] = []
        self.waiting: list[float] = []
        self.each = 1

    def add(self, value: float) -> None:
        self.waiting.append(value)
        if len(self.waiting) < self.each:
            return
        self.values.append(sum(self.waiting) / len(self.waiting))
        self.waiting = []
        if len(self.values) >= SAMPLES:
            self.values = [(first + second) / 2 for first, second in zip(self.values[::2], self.values[1::2])]
            self.each *= 2

    def bars(self, room: int, rows: int, shapes: str) -> list[str]:
        """The readings as columns, rows high. They come in from the left until they fill the room."""
        values = self.values
        if len(values) > room or self.each > 1:
            values = [values[place * len(values) // room] for place in range(room)] if values else []
        most, steps = max(values, default=0), len(shapes)
        heights = [max(round(value / most * rows * steps), 1) if most else 1 for value in values]
        lines = []
        for row in range(rows - 1, -1, -1):
            parts = [min(height - row * steps, steps) for height in heights]
            lines.append("".join(shapes[part - 1] if part > 0 else " " for part in parts))
        return lines


Cell = tuple[str, str]  # one character and its roles


def changes(old: list[list[Cell]], new: list[list[Cell]]) -> list[tuple[int, int, Line]]:
    """What to write where the window shows the old lines: the row, the column and the text, from the first to the last
    character of each line that is another one."""
    found = []
    for row, line in enumerate(new):
        before = old[row] if row < len(old) else []
        before = before + [(" ", "")] * (len(line) - len(before))
        line = line + [(" ", "")] * (len(before) - len(line))
        places = [place for place, (one, other) in enumerate(zip(before, line)) if one != other]
        if places:
            part = line[places[0]:places[-1] + 1]
            found.append((row, places[0], [("".join(letter for letter, _ in cells), role)
                                           for role, cells in itertools.groupby(part, key=lambda cell: cell[1])]))
    return found


def length(line: Line) -> int:
    return sum(len(text) for text, _ in line)


def fitted(line: Line, room: int) -> Line:
    """The line, cut or filled to exactly this many columns."""
    kept: Line = []
    for text, role in line:
        if room <= 0:
            break
        if len(text) > room:
            text = terminal_ui.cut(text, room, sys.stderr)
        kept.append((text, role))
        room -= len(text)
    return [*kept, (" " * room, "")] if room > 0 else kept


def short(value: float | None) -> str:
    """A number of at most four digits, to read from far away: 950, 12.3k, 4.56M."""
    if value is None:
        return "-"
    for limit, unit in ((1e9, "G"), (1e6, "M"), (1e4, "k")):
        if value >= limit:
            size = value / (1e3 if unit == "k" else limit)
            return f"{size:.{max(3 - len(str(int(size))), 0)}f}{unit}"
    return str(int(value))


def gib(size: float) -> str:
    return f"{size / (1 << 30):.1f} GiB" if size >= 1 << 30 else f"{size / (1 << 20):.0f} MiB"


def big(text: str) -> list[str]:
    """The text in letters that are five rows high."""
    pixel = PIXEL[terminal_ui.rich(sys.stderr)]
    rows = []
    for row in range(5):
        cells = [DIGITS[letter].ljust(19)[row * 4:row * 4 + 3] for letter in text]
        # The point needs one column only.
        cells = [cell[2] if letter == "." else cell for letter, cell in zip(text, cells)]
        rows.append("  ".join("".join(point * 2 for point in cell) for cell in cells).replace("#", pixel))
    return rows


def panel(title: str, lines: Sequence[Line], wide: int, last: str = "") -> list[Line]:
    """Lines in a box of this width, with a title in its upper edge and maybe a word at the end of it."""
    corner, flat = terminal_ui.sign("box", sys.stderr), terminal_ui.sign("line", sys.stderr)
    last = f" {last} " if last and len(title) + len(last) + 10 < wide else ""
    title = terminal_ui.cut(title, wide - len(last) - 6, sys.stderr)
    top: Line = [(corner[0] + flat, "dim"), (f" {title} ", "accent"), (flat * (wide - len(title) - len(last) - 6), "dim"),
                 (last, "dim"), (flat + corner[1], "dim")]
    side: Span = (corner[4], "dim")
    return [top, *([side, (" ", ""), *fitted(line, wide - 4), (" ", ""), side] for line in lines),
            [(corner[2] + flat * (wide - 2) + corner[3], "dim")]]


def beside(panels: Sequence[list[Line]]) -> list[Line]:
    """Panels of the same height, next to each other."""
    return [[span for number, line in enumerate(row) for span in ([(" ", "")] if number else []) + line] for row in zip(*panels)]


def shares(wide: int, parts: int) -> list[int]:
    """The widths of so many panels with one column between them."""
    room = wide - parts + 1
    return [room // parts + (place < room % parts) for place in range(parts)]


class Dashboard:
    """What the window shows. It knows the numbers and the time, but no terminal."""

    def __init__(self, title: str, engine: str, planned: float | None, protocol: bool, every: float = 0.0) -> None:
        self.title, self.engine, self.planned, self.protocol = plain(title), plain(engine), planned or None, protocol
        self.name = "Protocol Fuzzer" if protocol else "Fuzzer"  # also of the window or tab
        # The names of the two counts that matter most in a heartbeat.
        self.work, self.find = ("test_case_count", "failure_count") if protocol else ("exec_count", "crash_count")
        # A fuzzer that sends its numbers less often is not silent for that.
        self.slack = 3 * every if every > USUAL_SECONDS else 0.0
        # libFuzzer says its count of runs when it finds something, and else only each time that it has doubled.
        self.rarely = engine == "libFuzzer"
        self.fields: dict[str, Any] = {}
        self.at = time.monotonic()  # when the fields came
        self.turn = 0
        self.stopping = False
        self.saving = False  # the fuzzer has ended
        self.gone = False  # the target accepts no connection
        self.speeds, self.growth = History(), History()
        self.events: list[tuple[float, str, str]] = []  # when, a role, and a text
        self.seen: dict[str, float] = {}
        self.problems: set[tuple[str, ...]] = set()  # the different ones of a protocol, by their places
        self.huge: set[str] = set()  # the huge memory requests that it told
        self.told_few: bool | None = False  # whether it said that the campaign gets nowhere. None if it got further then
        self.found_at: float | None = None  # when the last find came
        self.new_at: float | None = None  # when the last one came that is not known to be an old problem
        self.worked_at = self.at  # when the last run or test case came
        self.paces: list[tuple[float, float]] = []  # the time and the speed of the readings of the last minute
        self.held, self.slow_at = 0.0, None  # type: float, float | None  # the highest speed that it held, and since when it is slow
        self.down_at: float | None = None  # since when the container of the target does not run

    # ---- the numbers ----

    def update(self, fields: dict[str, Any]) -> None:
        """Take a heartbeat. A number that it leaves out stays."""
        fields = checked(fields)
        now = time.monotonic()
        if fields.get(self.work) != self.fields.get(self.work) or not self.counted():
            self.worked_at = now
        if self.engine == "AFL++" and "execs_per_second" in fields:  # libFuzzer's own speed falls a lot as its inputs grow
            self._take_speed(fields["execs_per_second"], now)
        if fields.get("target_state", "running") == "running":
            self.down_at = None
        elif self.down_at is None or fields.get("target_starts") != self.fields.get("target_starts"):
            self.down_at = now  # each start that failed since is a new target
        self.fields, self.at = {**self.fields, **fields}, now
        if not self.counted():
            return
        if self.protocol:
            self._take_failures(fields, now)
        else:
            for name, role, one, many in (("crash_count", "bad", "crash", "crashes"), ("hang_count", "warn", "hang", "hangs")):
                new, count = self._more(name, fields)
                if new > 0:
                    self.tell(f"{new:,} new {one if new == 1 else many}" + (f" ({count:,} in total)" if count > new else ""), role)
                    if name == self.find:
                        self.found_at = self.new_at = now
            if fields.get("few_edges") and self.told_few is False:
                self.told_few = True
                self.tell("The fuzzer can't see the program's code. Compile it with AFL++'s compiler" if not fields.get("edges_total") else
                          "Few edges reached. Try valid inputs as seeds, or a build without its checksum", "warn")
            elif self.told_few and fields.get("edges_found", 0) > qa_tools.FEW_EDGES:
                self.told_few = None
                self.tell(f"The fuzzer got further: {fields['edges_found']:,} edges", "good")
            for asked in fields.get("huge_requests", ()):
                if (text := qa_tools.huge_request_text(asked)) not in self.huge:
                    self.huge.add(text)
                    self.tell(text, "bad")
        for name, history in (("cases_per_second" if self.protocol else "execs_per_second", self.speeds),
                              (self.find if self.protocol else "edges_found", self.growth)):
            if name in fields:
                history.add(fields[name])

    def _take_speed(self, speed: float, now: float) -> None:
        """Only a speed that it held for a minute is one to compare with. The first readings can be far too high."""
        self.paces.append((now, speed))
        while len(self.paces) > 2 and now - self.paces[1][0] >= SLOW_SECONDS:
            del self.paces[0]
        if now - self.paces[0][0] >= SLOW_SECONDS:
            self.held = max(self.held, min(pace for _, pace in self.paces))
        if speed >= self.held * SLOW_SHARE:
            self.slow_at = None
        elif self.slow_at is None:
            self.slow_at = now

    def _more(self, name: str, fields: dict[str, Any]) -> tuple[int, int]:
        """How much a count of this job grew, and what it is now."""
        count = int(fields.get(name, self.seen.get(name, 0)))
        new = count - int(self.seen.get(name, 0))
        self.seen[name] = count
        return new, count

    def _take_failures(self, fields: dict[str, Any], now: float) -> None:
        """Say which failures are of a new kind or place, as the summary will count them."""
        problems = again = 0
        for problem in fields.get("problems", ()):
            key = (problem["check"], problem["message"], problem["field"])
            if key not in self.problems:
                self.problems.add(key)
                place = problem["field"] or problem["message"]
                known = problem["known"]
                again, problems = again + known, problems + (not known)
                self.tell(f"{'Known from an earlier job' if known else 'New problem'}: {problem['check']}"
                          + (f", when {place} was changed" if place else ""), "warn" if known else "bad")
        new, count = self._more("failure_count", fields)
        if new > 0:
            self.found_at = now
            if not problems and not again:
                known = ", all of problems that it already found" if "problems" in fields else ""
                self.tell(f"{new:,} more failing case{'s' if new > 1 else ''}{known}", "warn" if known else "bad")
        if problems or (new > 0 and "problems" not in fields):
            self.new_at = now

    def tell(self, text: str, role: str = "") -> None:
        self.events = [*self.events, (self.elapsed(), role, plain(" ".join(text.split())))][-MAX_EVENTS:]

    def counted(self) -> bool:
        """Whether the engine has run anything yet."""
        return bool(self.fields.get(self.work))

    def since(self) -> float:
        return time.monotonic() - self.at

    def elapsed(self) -> float:
        elapsed = self.fields.get("elapsed_seconds", 0) + self.since()
        return min(elapsed, self.planned) if self.planned else elapsed

    def count(self, name: str) -> str:
        value = self.fields.get(name)
        return f"{int(value):,}" if value is not None else "-"

    def speed(self) -> str:
        workers = self.fields.get("workers", ())
        if workers and all(worker.get("state") == "ended" for worker in workers):
            return "0"  # the field has the last speed until one starts again
        value = self.fields.get("cases_per_second" if self.protocol else "execs_per_second")
        return qa_tools.rate_text(value) if value is not None else "-"

    def quiet(self) -> float | None:
        """How many seconds ago the last new input came, if the engine says it."""
        value = self.fields.get("seconds_since_new_input")
        return value + self.since() if value is not None else None

    def changing(self) -> str:
        return qa_tools.changing_text(self.fields.get("changing", ()))

    def finds(self) -> str:
        value = int(self.fields.get(self.find, 0))
        if "problem_count" in self.fields:
            value = int(self.fields["problem_count"])
        one, many = ("problem", "problems") if "problem_count" in self.fields else (
            "failing case", "failing cases") if self.protocol else ("crash", "crashes")
        return f"{value:,} {one if value == 1 else many} so far" if value else f"no {many} so far"

    def status(self) -> tuple[str, str, str]:
        """The role, the word that is read from far away, and what it means. What needs a person comes first."""
        now, clock = time.monotonic(), qa_tools.clock_text
        if self.stopping:
            return "warn", "STOPPING", "It saves the results"
        if self.saving or self.fields.get("saving"):
            return "good", "ENDED", "It saves the results"
        if self.planned and self.elapsed() >= self.planned:
            return "good", "TIME IS UP", "It saves the results"
        if self.fields.get("state") == "checking_seeds":
            return "accent", "STARTING", "It checks the inputs of the earlier campaign"
        if self.since() > max(SILENT_SECONDS, self.slack):
            return "warn", "NO NEWS", f"The fuzzer has said nothing for {clock(self.since())}"
        if self.gone:
            return "bad", "TARGET DOWN", "It accepts no connection"
        if self.down_at is not None and now - self.down_at > max(DOWN_SECONDS, self.slack):
            return "bad", "TARGET DOWN", f"For {clock(now - self.down_at)}"
        if not self.counted() and self.fields.get("resumes_at"):
            return "accent", "STARTING", f"It goes to case {self.count('resumes_at')}, where the campaign goes on. Now at {self.count('passed_over')}"
        if not self.counted():
            return "accent", "STARTING", "" if self.protocol else "It tries the seeds"
        ended = [worker["name"] for worker in self.fields.get("workers", ()) if worker.get("state") == "ended"]
        if ended and len(ended) == len(self.fields["workers"]):
            return "bad", "NO PROCESS RUNS", "SPT starts them again after a wait, or ends the campaign"
        if self.new_at is not None and now - self.new_at < NEW_SECONDS:
            return "bad", "NEW PROBLEM" if self.protocol else "NEW CRASH", f"{clock(now - self.new_at)} ago, {self.finds()}"
        if ended:
            return "warn", "PROCESS ENDED", f"{len(ended)} of {len(self.fields['workers'])}: {', '.join(ended)}. The others go on"
        if not self.rarely and now - self.worked_at > max(STILL_SECONDS, self.slack):
            return "warn", "STUCK", f"No new {'test case' if self.protocol else 'run'} for {clock(now - self.worked_at)}"
        if self.slow_at is not None and now - self.slow_at > max(SLOW_SECONDS, self.slack):
            return "warn", "VERY SLOW", f"{self.speed()} runs per second, less than {SLOW_SHARE:.0%} of the {qa_tools.rate_text(self.held)} that it held earlier"
        if self.fields.get("few_edges") and not self.fields.get("edges_total"):
            return "warn", "RUNS BLIND", "The code that runs was not compiled for the fuzzer. Use AFL++'s compiler for all of it"
        if self.fields.get("few_edges"):
            return "warn", "STUCK EARLY", (f"{self.count('edges_found')} of about {self.count('edges_total')} edges. "
                                           "The program may reject every input. Better seeds can help")
        quiet = self.quiet()
        if quiet is None and self.engine == "AFL++":  # it found none in this job, or only at once
            quiet = self.elapsed()
            if quiet > 600 and not self.fields.get("resumed"):
                return "warn", "NOTHING NEW", f"Nothing new for {clock(quiet)}. Does the target read its input?"
        if quiet is not None and self.elapsed() > 600 and quiet > self.elapsed() / 2:
            return "accent", "PLATEAU", f"Still trying. Nothing new for {clock(quiet)}, which is normal in a long run"
        return "good", "RUNNING", self.finds()

    # ---- its parts ----

    def band(self, wide: int, rows: int) -> list[Line]:
        role, word, text = self.status()
        shape = terminal_ui.sign("spin", sys.stderr)
        words = f"  {shape[self.turn % len(shape)]} {word}   "
        middle = fitted([(words, ""), (text, "")], wide)
        full: Line = [("".join(part for part, _ in middle), f"{role} bold reverse")]
        empty: Line = [(" " * wide, f"{role} reverse")]
        return [empty, full, empty] if rows == 3 else [full]

    def clock(self, wide: int) -> Line:
        text = f"  {qa_tools.clock_text(self.elapsed())}"
        if not self.planned:
            return [(text, "bold"), ("  so far. It runs until you stop it", "dim")]
        rail, share = RAIL[terminal_ui.rich(sys.stderr)], self.elapsed() / self.planned
        text += f" of {qa_tools.clock_text(self.planned)}  "
        room = max(wide - len(text) - 7, 0)
        return [(text, "bold"), (rail[0] * int(room * share), "accent"), (rail[1] * (room - int(room * share)), "dim"),
                (f" {int(share * 100):3d}%", "bold")]

    def tiles(self, wide: int) -> list[Line]:
        """The numbers that matter most, large."""
        chosen = [
            ("Problems", "problem_count", "bad") if "problem_count" in self.fields else ("Failing cases", "failure_count", "bad"),
            ("Test cases", "test_case_count", "")] if self.protocol else [
            ("Crashes", "crash_count", "bad"), ("Hangs", "hang_count", "warn"), ("Edges reached", "edges_found", "")]
        if "target_deaths" in self.fields:
            chosen.insert(1, ("Target died", "target_deaths", "bad"))
        panels = []
        for (title, name, role), room in zip(chosen, shares(wide, len(chosen))):
            value = self.fields.get(name)
            role = f"{role if value else ''} bold"
            panels.append(panel(title, [[(" " + row, role)] for row in big(short(value))], room))
        return beside(panels)

    def facts(self, with_tiles: bool) -> list[tuple[str, str, str]]:
        """A name, a value and its role. The first ones matter most."""
        quiet, clock = self.quiet(), qa_tools.clock_text
        last = f"{clock(time.monotonic() - self.found_at)} ago" if self.found_at is not None else "-"
        if self.protocol:
            planned = f" of {int(self.fields['planned_cases']):,}" if self.fields.get("planned_cases") else ""
            red = {name: "bad" if self.fields.get(name) else "" for name in ("failure_count", "problem_count", "target_deaths")}
            tile = "problem_count" if "problem_count" in self.fields else "failure_count"  # see tiles()
            chosen = [("Problems", "problem_count"), ("Failing cases", "failure_count"), ("Target died", "target_deaths")]
            return [*((title, self.count(name), red[name]) for title, name in chosen
                      if name in self.fields and not (with_tiles and name in (tile, "target_deaths"))),
                    *([("Test cases", self.count("test_case_count") + planned, "")] if planned or not with_tiles else []),
                    ("Cases per second", self.speed(), ""), ("Last failure", last, ""), ("Changing now", self.changing(), "accent")]
        waiting = f", {self.count('corpus_waiting')} not tried yet" if self.fields.get("corpus_waiting") else ""
        counts = [("Crashes", self.count("crash_count"), "bad" if self.fields.get("crash_count") else ""),
                  ("Hangs", self.count("hang_count"), "warn" if self.fields.get("hang_count") else ""),
                  ("Edges reached", self.count("edges_found"), "")]
        machine = []
        huge = []
        if self.fields.get("huge_request_count"):
            import crash_report

            most = self.fields.get("huge_request_max_bytes")
            huge = [("Huge requests", self.count("huge_request_count") + (f", up to {crash_report.size_text(most)} at once" if most else ""), "bad")]
        if "cpu_percent" in self.fields:
            # The field itself is a share of all cores that the job may use, also of those that it leaves free.
            workers = self.fields.get("workers", ())
            alive = [worker for worker in workers if worker.get("state") != "ended" and "cpu_percent" in worker] or workers
            used = sum(worker.get("cpu_percent", 0) for worker in alive) / max(len(alive), 1)
            of = f"{used:.0f}% of {len(alive)} core{'s' if len(alive) != 1 else ''}"
            machine.append(("CPU", of if workers else f"{self.fields['cpu_percent']:.0f}%", ""))
        if "machine_cpu_percent" in self.fields and self.fields.get("machine_cores"):
            # Also other programs, and what SPT does itself. On Windows, Linux is a virtual machine and can't see the rest.
            machine.append(("All of Linux", f"{self.fields['machine_cpu_percent']:.0f}% of {self.fields['machine_cores']:.0f} cores", ""))
        if "memory_bytes" in self.fields:
            limit = f" of {gib(self.fields['memory_limit_bytes'])}" if self.fields.get("memory_limit_bytes") else ""
            machine.append(("Memory", f"{gib(self.fields['memory_bytes'])}{limit}", ""))
        return [*([] if with_tiles else counts), *huge, ("Runs", ("at least " if self.rarely and self.counted() else "") + self.count("exec_count"), ""), ("Runs per second", self.speed(), ""),
                ("Last crash", last, ""), ("Last new input", f"{clock(quiet)} ago" if quiet is not None else "-", ""),
                ("Inputs kept", self.count("corpus_count") + waiting, ""), *machine]

    def processes(self, wide: int, rows: int) -> list[Line]:
        """The state of each fuzzing process, for a campaign that has several. Those that ended come first, then those that
        found a crash. More crashes change no place, so that the rows don't jump."""
        workers = sorted(self.fields.get("workers", ()), key=lambda worker: (worker.get("state") != "ended", not worker.get("crash_count")))
        names = [terminal_ui.cut(worker["name"], 10, sys.stderr) for worker in workers]
        speeds = [f"{qa_tools.rate_text(worker['execs_per_second'])}/s" if worker.get("state") == "running" and "execs_per_second" in worker
                  else worker.get("state") or "-" for worker in workers]
        named, fast = max(map(len, names), default=0) + 1, max(map(len, speeds), default=0)
        crashes = [int(worker.get("crash_count", 0)) for worker in workers]
        # With many processes only the number of crashes, and the title says what it is.
        words = True
        for words in (True, False):
            column = 2 + named + fast + 2 + (14 if words else 6)
            across = max((wide - 4) // column, 1)
            if len(workers) <= across * rows:
                break
        shown = len(workers) if len(workers) <= across * rows else across * rows - 1
        cells: list[Line] = []
        for worker, name, speed, count in list(zip(workers, names, speeds, crashes))[:shown]:
            state = worker.get("state")
            role = {"running": "good", "ended": "bad"}.get(state, "warn")
            found = short(count) + ((" crash" if count == 1 else " crashes") if words else "") if count else ""
            cells.append(fitted([(terminal_ui.sign("on", sys.stderr) + " ", role), (name.ljust(named), ""),
                                 (speed.rjust(fast) + "  ", "bold" if state == "running" else role), (found, "bad")], column))
        if shown < len(workers):
            more, hidden = f"  and {len(workers) - shown} more", sum(crashes[shown:])
            found = f", {hidden:,} crash{'' if hidden == 1 else 'es'}" if hidden else ""
            if len(more + found) > wide - 4 - column * (across - 1):  # it is the last cell of its row
                more, found = f"  +{len(workers) - shown}", found.replace(" crashes", " cr.").replace(" crash", " cr.")
            cells.append([(more, "dim"), (found, "bad")])
        lines = [[span for cell in cells[start:start + across] for span in cell] for start in range(0, len(cells), across)]
        runs = sum(worker.get("state") == "running" for worker in workers)
        return panel("Processes" if words or not any(crashes) else "Processes, their speed and crashes", lines, wide, f"{runs} of {len(workers)} run")

    def graphs(self, wide: int, rows: int) -> list[Line]:
        shapes = BARS[terminal_ui.rich(sys.stderr)]
        unit, grows = ("Cases", "Failing cases") if self.protocol else ("Runs", "Edges reached")
        panels = []
        for title, history, room in zip((f"{unit} per second", grows), (self.speeds, self.growth), shares(wide, 2)):
            most = max(history.values, default=0)
            role = "bad" if self.protocol and history is self.growth else "accent"
            bars = history.bars(room - 4, rows - 3, shapes)
            # The time below the bars: the start, and now at the last one.
            first, last = "0:00", qa_tools.clock_text(self.elapsed())
            axis = first + last.rjust(max(len(bars[0]) - len(first), len(last) + 2)) if bars[0] else ""
            panels.append(panel(title, [*([(bar, role)] for bar in bars), [(axis, "dim")]], room,
                                f"highest {qa_tools.rate_text(most) if history is self.speeds else f'{int(most):,}'}"))
        return beside(panels)

    def lines(self, columns: int, rows: int) -> list[Line]:
        """The window, never with more lines than it has. What does not fit is left out, the least important first."""
        self.turn += 1
        wide = max(columns - 1, 1)  # some terminals wrap after the last column
        two = columns >= WIDE
        rest = rows
        tall = two and rows >= 24
        # What it always has, then what fits. A blank line sets the parts apart if there is room.
        band = self.band(wide, 3 if tall else 1)
        clock = [fitted(self.clock(wide), wide)]
        rest -= len(band) + 1
        dot = terminal_ui.sign("dot", sys.stderr)
        name = f" SPT {dot} {self.name} {dot} {self.title}"
        head = [fitted([(terminal_ui.cut(name, wide - len(self.engine) - 2, sys.stderr).ljust(wide - len(self.engine) - 1), "bold"),
                        (self.engine, "dim")], wide)] if rest >= 6 else []
        rest -= len(head)
        foot = [fitted([(" Ctrl+C stops it and keeps the results", "dim")], wide)] if rest >= 5 else []
        rest -= len(foot)
        tiles = self.tiles(wide) if tall else []
        rest -= len(tiles)
        facts = self.facts(bool(tiles))
        if two:
            cells: list[list[Line]] = []
            for part, room in ((facts[::2], (wide - 7) // 2), (facts[1::2], wide - 7 - (wide - 7) // 2)):
                cells.append([fitted([(f"{title:<18}", "dim"), (value, f"{role} bold".strip())], room) for title, value, role in part])
            if len(cells[1]) < len(cells[0]):
                cells[1].append(fitted([], wide - 7 - (wide - 7) // 2))
            said = [[*first, ("   ", ""), *second] for first, second in zip(*cells)]
            numbers = panel("Numbers", said, wide) if rest >= len(said) + 2 else said[:max(rest, 0)]
        else:
            numbers = [fitted([(f" {title:<18}", "dim"), (value, f"{role} bold".strip())], wide) for title, value, role in facts][:max(rest, 0)]
        rest -= len(numbers)
        processes: list[Line] = []
        if two and len(self.fields.get("workers", ())) > 1 and rest >= 3:
            # As many rows as they need, if the smallest graphs and one event still fit.
            processes = self.processes(wide, max(rest // 3 - 2, rest - 2 - 9, 1))
            rest -= len(processes)
        events: list[Line] = []
        graphs: list[Line] = []
        if two and rest >= 6:
            # The graphs get the larger half, but no more than can be read well.
            high = min(max(rest * 3 // 5, 6), 14) if rest >= 9 else rest
            graphs = self.graphs(wide, high)
            rest -= high
        if rest >= 3 and wide >= 20:
            happened: list[Line] = [[(f"{qa_tools.clock_text(at):>9}  ", "dim"), (text, role)] for at, role, text in self.events[-(rest - 2):][::-1]]
            happened = happened or [[("Nothing yet. New finds appear here, the last one first.", "dim")]]
            events = panel("What happened", [*happened, *([[]] * (rest - 2 - len(happened)))], wide)
        lines = [*head, *band, *clock, *tiles, *numbers, *processes, *graphs, *events, *foot]
        return lines[:max(rows, 1)]


class LiveProgress(qa_tools.Progress):
    """Shows the heartbeats of a campaign as a dashboard. The lines of the job that come meanwhile are in it, and stay
    in the terminal afterwards."""

    live = True

    def __init__(self, every: float = 0.0) -> None:
        super().__init__()
        self.every = every  # how often heartbeats come, if that is more than a moment
        self.title, self.engine, self.protocol = "", "", False
        self.board: Dashboard | None = None
        self.lock = threading.RLock()  # of the terminal. A signal handler must not take it
        self.done = threading.Event()
        self.thread: threading.Thread | None = None
        self.size: tuple[int, int] = (0, 0)
        self.cells: list[list[Cell]] = []  # what the window shows
        self.whole_at = 0.0  # when all of it was last drawn
        self.kept: list[str] = []  # the lines that the terminal gets at the end
        self.keyboard: list[Any] | None = None  # how it was
        self.window: Any = None  # the name of the terminal's window, while the dashboard is there
        self.table = False  # whether it gave up, and the table goes on
        self.drawn_at = 0.0

    def about(self, title: str, engine: str, *, protocol: bool = False) -> None:
        self.title, self.engine, self.protocol = title, engine, protocol

    def show(self, fields: dict[str, Any]) -> None:
        if self.table:
            super().show(fields)
        elif self.done.is_set():
            return
        elif fields.get("state") not in qa_tools.RUNNING_STATES:
            self.close()
        elif self.board is None:
            if not self.title:
                return  # nothing is fuzzed yet
            if not in_front():  # it was sent to the background while it prepared
                self.table = True
                super().show(fields)
                return
            self.board = Dashboard(self.title, self.engine, self.planned, self.protocol, self.every)
            self.board.update(fields)
            self._begin()
        else:
            self.board.update(fields)

    def stopping(self) -> None:
        """For a signal handler, so it only sets a flag."""
        if self.board is not None:
            self.board.stopping = True

    def saving(self) -> None:
        if self.board is not None:
            self.board.saving = True

    def target_gone(self, gone: bool) -> None:
        if self.board is not None:
            self.board.gone = gone

    def tell(self, text: str) -> None:
        """A line of the job, while the dashboard hides the rest of the terminal."""
        assert self.board is not None
        self.kept.append(text)
        if self.board.counted():  # what it says before is how it starts, which is no news
            self.board.tell(text)

    def _begin(self) -> None:
        assert self.board is not None
        with contextlib.suppress(OSError, ValueError, termios.error):
            # What is typed would show up in the dashboard. Ctrl+C still works, but Ctrl+Z would leave the shell in here.
            terminal = sys.stderr.fileno()
            before, quiet = termios.tcgetattr(terminal), termios.tcgetattr(terminal)
            quiet[3] &= ~termios.ECHO
            quiet[6][termios.VSUSP] = b"\0"
            termios.tcsetattr(terminal, termios.TCSANOW, quiet)
            self.keyboard = before
        qa_tools.dashboard = self
        self.window = terminal_ui.window(self.board.name, qa_tools.screen or sys.stderr)
        with contextlib.suppress(OSError, ValueError):
            self.window.__enter__()
        atexit.register(self.close)
        self._write("\x1b[?1049h\x1b[?25l")  # the other screen of the terminal, without a cursor
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.done.is_set():
            with self.lock:
                if self.done.is_set():
                    return
                try:
                    if in_front():
                        self._draw()
                    else:
                        self.cells, self.size = [], (0, 0)  # the shell writes there now
                except Exception as exc:  # noqa: BLE001 - the campaign matters more than its picture
                    self.table = True
                    self.done.set()
                    self._leave()
                    qa_tools.say(f"The dashboard had to end ({type(exc).__name__}: {exc}). The campaign goes on, with a table.")
            self.done.wait(DRAW_SECONDS)

    def _write(self, text: str) -> None:
        """Whoever watched may be gone. That must not end the campaign."""
        with contextlib.suppress(OSError, ValueError):
            print(text, end="", file=qa_tools.screen or sys.stderr, flush=True)

    def _draw(self) -> None:
        assert self.board is not None
        if qa_tools.screen is not None and qa_tools.screen.busy():  # it is slow, or nobody reads it now
            if time.monotonic() - self.drawn_at > PAUSE_SECONDS:
                self.size = (0, 0)  # the job had a pause, so all of it is drawn as soon as it can be
            self.drawn_at = time.monotonic()
            return
        found = terminal_ui.size(sys.stderr)
        size = (found.columns, found.lines)
        cells = [[(letter, role) for text, role in line for letter in text] for line in self.board.lines(*size)]
        now, clear = time.monotonic(), ""
        # After a pause of the job, something else can have written here.
        if size != self.size or now - self.whole_at >= WHOLE_SECONDS or now - self.drawn_at > PAUSE_SECONDS:
            clear, self.cells, self.whole_at = "\x1b[2J", [], now
        # Only what is new: Docker keeps all that a container prints, and a campaign can take weeks.
        cells += [[]] * (len(self.cells) - len(cells))
        news = "".join(
            f"\x1b[{row + 1};{column + 1}H" + "".join(
                terminal_ui.paint(text, *role.split(), stream=sys.stderr) if role.split() else text for text, role in line)
            for row, column, line in changes(self.cells, cells))
        self.size, self.cells = size, cells
        if clear or news:  # all at once, where the terminal can do that
            self._write(f"\x1b[?2026h{clear}{news}\x1b[?2026l")
        self.drawn_at = time.monotonic()

    def close(self) -> None:
        """Give the terminal back as it was, with the lines that came meanwhile."""
        self.done.set()
        with self.lock:
            thread, self.thread = self.thread, None
            if thread is None:
                return
            self._leave()
        thread.join()
        atexit.unregister(self.close)

    def _leave(self) -> None:
        if qa_tools.dashboard is not self:
            return
        qa_tools.dashboard = None
        self._write("\x1b[?25h\x1b[?1049l")
        with contextlib.suppress(OSError, ValueError):
            self.window.__exit__(None, None, None)
        if self.keyboard is not None and in_front():  # from the background, this would stop the job
            with contextlib.suppress(OSError, ValueError, termios.error):
                termios.tcflush(sys.stderr.fileno(), termios.TCIFLUSH)
                termios.tcsetattr(sys.stderr.fileno(), termios.TCSANOW, self.keyboard)  # DRAIN would wait for a reader
        for text in self.kept:
            qa_tools.say(text)
