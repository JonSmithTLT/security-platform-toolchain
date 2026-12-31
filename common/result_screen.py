"""What the commands of the images show a person: steps that change in place, the outcome in a bar, facts, and paths of the host.

A command draws its own result with these, on stderr. terminal_ui.py has the colors and signs. replay_command.py must be
importable too: it finds what a folder is called on the host.
"""

import atexit
import contextlib
import os
import re
import select
import signal
import sys
import textwrap
import threading
import time
from pathlib import Path

import replay_command as mounts
import terminal_ui as ui

AMOUNT = re.compile(r"(\d[\d,]*) of (about )?(\d[\d,]*)\b")
ROWS = 8  # of one list. The files have all of it.


class Terminal:
    """stderr, for a command at work: between start() and finish() a write never waits, because a thread does the writing.

    A terminal that nobody reads, as on a computer that sleeps, takes no more text after a while. A write to it then waits
    until someone does, and the command would wait with it. Lines that stay are kept until they can be written. Of a line
    that changes in place, only the newest is.
    """

    def __init__(self):
        # A stop can raise an exception anywhere in the main thread. Python takes and gives back a plain lock in one piece, and
        # a Condition or an Event not, so `with` always has a lock itself.
        self.lock = threading.Lock()
        self.change = threading.Condition(self.lock)
        self.lines, self.newest, self.thread, self.ending = [], "", None, False
        self.asked = ""  # what a signal handler wants to say
        self.writing_now = False

    def __getattr__(self, name):
        # isatty, fileno and encoding, for terminal_ui
        return getattr(sys.stderr, name)

    def start(self):
        if self.thread is not None:  # The job has done it already.
            return
        try:
            place = sys.stderr.fileno()
        except (OSError, ValueError, AttributeError):  # the last one: there is no stderr
            return
        sys.stderr.flush()
        self.ending = False
        # The thread gives it back at its end.
        self.writing = threading.Lock()
        self.writing.acquire()
        thread = threading.Thread(target=self._write, args=(self.writing, place, sys.stderr.encoding or "utf-8", sys.stderr.errors or "replace"), daemon=True)
        try:
            thread.start()
        except RuntimeError:  # The container may have no more threads.
            return
        self.thread = thread
        # A command that ends in an unexpected way shows what is left too, and a traceback comes after it.
        atexit.register(self.finish)
        show = sys.excepthook

        def after(*error):
            self.finish()
            show(*error)
        sys.excepthook = after

    def finish(self):
        """Wait until all of it is written, and write without the thread from here on. The files of the job come before this."""
        if self.thread is not None:
            with self.lock:
                self.ending = True
                self.change.notify()
            # Not join(): after a stop during it, Python 3.12 takes the thread for ended.
            with self.writing:
                self.thread = None
            # What came after a stop during an earlier finish(), when the thread had already ended.
            left, self.lines, self.asked = "".join(self.lines) + self.asked, [], ""
            if left:
                with contextlib.suppress(OSError):
                    print(left, end="", file=sys.stderr, flush=True)

    def write(self, text):
        if not text:  # print(end="") writes this too, and to the thread it would look like the end
            return 0
        if self.thread is None:
            return sys.stderr.write(text)
        with self.lock:
            # What stays starts with going back over the line that changes, so an older one of those is not needed.
            self.newest = ""
            self.lines.append(text)
            self.change.notify()
        return len(text)

    def flush(self):
        if self.thread is None:
            sys.stderr.flush()

    def draw(self, text):
        """The line that changes in place."""
        if self.thread is None:
            print(text, end="", file=sys.stderr, flush=True)
            return
        with self.lock:
            self.newest = text
            self.change.notify()

    def ask(self, text):
        """write() for a signal handler, which must not take the lock: the code that it interrupts can have it."""
        if self.thread is None:
            with contextlib.suppress(OSError):
                os.write(2, text.encode())
        else:
            self.asked = text

    def busy(self):
        """Whether the terminal has not yet taken all of it. A picture that comes often can then wait."""
        return self.thread is not None and bool(self.lines or self.newest or self.asked or self.writing_now)

    def _write(self, writing, place, encoding, errors):
        try:
            self._write_all(place, encoding, errors)
        finally:
            writing.release()

    def _write_all(self, place, encoding, errors):
        gone = False
        while True:
            with self.lock:
                self.writing_now = False
                while not (self.lines or self.newest or self.asked or self.ending):
                    self.change.wait(1)  # A stop during notify() can lose it, so look again now and then.
                asked, self.asked = self.asked, ""
                text = "".join(self.lines) + asked + self.newest
                self.lines, self.newest, self.writing_now = [], "", True
                if not text:
                    return
            data = text.encode(encoding, errors)
            while data and not gone:
                try:
                    data = data[os.write(place, data):]
                except BlockingIOError:
                    select.select([], [place], [])
                except OSError:
                    gone = True  # Its window is closed. The command still ends as it should.


SCREEN = Terminal()


def out(text="", end="\n"):
    # Without a terminal to write to, as after its window is closed, the scan still ends as it should.
    with contextlib.suppress(OSError):
        print(text, end=end, file=SCREEN, flush=True)


def note(role, text):
    with contextlib.suppress(OSError):
        ui.note(role, ui.cut(text, 2000), stream=SCREEN)


def paint(text, *roles):
    return ui.paint(text, *roles, stream=sys.stderr)


def cut(text, room):
    return ui.cut(str(text), room, sys.stderr)


def fit(text, room, gap=0):
    """The text in a column of this many cells, with at least so many of them empty at its end."""
    text = cut(text, room - gap)
    return text + " " * (room - ui.cells(text))


def whole_numbers(text, room):
    """The text, shortened if it must be, without a part of a number at its end: that would be a wrong one."""
    text = cut(text[:4 * room + 200], 2000)
    if ui.cells(text) <= room:
        return text
    kept = cut(text, room)[:-1]
    if re.fullmatch(r"[\d.,]+", kept) and text[len(kept)] == " ":
        return kept
    if re.search(r"\d[.,]?$", kept) and re.match(r"[.,]?\d", text[len(kept):]):
        kept = kept.rstrip("0123456789.,")
    kept = kept.rstrip()
    if kept:
        return kept + sign("more")
    number = re.match(r"(\d+([.,]\d+)*)?", text)[0]
    return number if len(number) <= room else ""


def sign(name):
    return ui.sign(name, sys.stderr)


def width():
    return ui.width(sys.stderr)


def many(count, one, more=None):
    return f"{count:,} {one if count == 1 else more or one + 's'}"


def took(seconds):
    minutes, rest = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{rest:02d}"
    return f"{minutes}:{rest:02d}" if minutes else f"{rest} s"


# The pieces of a screen

def title(text, about=""):
    out(f"  {paint(cut(text, width() - 4), 'bold')}" + (f"  {paint(cut(about, width() - ui.cells(text) - 6), 'dim')}" if about else ""))


def band(role, text, beside=""):
    """The outcome, in a bar that can be seen from a distance."""
    room = width() - 4
    text = cut(f" {text} ", room)
    beside = f"{beside} " if beside and len(text) + len(beside) + 2 <= room else ""
    out()
    out("  " + paint(text + " " * (room - ui.cells(text) - ui.cells(beside)) + beside, role, "bold", "reverse"))
    out()


def fact(name, text, role=None):
    """A name and a sentence or a path. A path stays whole, so that it can be copied."""
    text = ui.cut(text, 4000)
    lines = [text] if role else textwrap.wrap(text, max(width() - 13, 20), break_long_words=False, break_on_hyphens=False)
    for number, line in enumerate(lines):
        label = f"{'' if number else name:<9}"
        out(f"  {paint(label, 'accent')}{paint(line, role) if role else line}")


def rest(count, what):
    if count > 0:
        what = re.sub(r"^(\w+)s\b", r"\1", what) if count == 1 else what
        out(f"    {paint(f'and {count:,} more {what}', 'dim')}")


def host_path(path):
    """This path on the host, or "" when the container can't know it."""
    try:
        found = mounts.read_mounts(mounts.MOUNTINFO.read_text(encoding="utf-8", errors="surrogateescape"))
    except OSError:
        return ""
    mount = mounts.mount_of(str(path), found)
    folder = mounts.host_folder(mount, found) if mount else ""
    return str(Path(folder) / Path(path).relative_to(mount.place)) if folder else ""


class Progress:
    """The steps of a command. The one at work is a line that changes in place; a finished one stays."""

    def __init__(self):
        self.name, self.text, self.started, self.turn, self.drawn = "", "", 0.0, 0, False
        self.next = 0.0  # when to say again how far it is, where a line can't change in place
        self.wrong, self.failed = False, False  # An error in this step, and an error at all.
        self.stopped = False  # Someone ended it, so the step at work did not fail.
        self.plan = []  # The steps to come, by the names that they will have.
        self.due = 0.0  # when to draw the step again
        self.below = []  # What else to know while the step works. It goes away with the step.
        self.column = 36  # for the names, two cells between them and the text included

    def begin(self, name):
        self.end()
        self.name, self.text, self.below = name, "", []
        self.started, self.next, self.due = time.monotonic(), 2.0, 0.0
        self.plan = self.plan[self.plan.index(name) + 1:] if name in self.plan else self.plan

    def line(self, mark, role, name_role=()):
        """One step: mark is "spin" for the one at work, or how it ended."""
        first = min(self.column, width() // 2)
        # Two cells before the time, also after ten hours.
        seconds = f"{'  ' + took(time.monotonic() - self.started):>8}"
        room = width() - first - 6 - len(seconds)
        found, text = AMOUNT.search(self.text) if mark == "spin" else None, self.text
        bar = ""
        # The count matters most, then its share, then the bar.
        # A text that goes on after the count needs one more cell, for the sign that it was cut.
        whole = found.end() + (found.end() < len(text)) if found else 0
        if found and room >= whole + 7:
            done, total = (int(number.replace(",", "")) for number in found.group(1, 3))
            if total:
                # Rounded down, so that 100 is all of it. What is only about the total never says that.
                percent, line = min(100 * done // total, 99 if found[2] else 100), sign("line")
                bar = paint(f"{percent:>3} %", "bold") + "  "
                room -= 7
                if room >= max(whole + 15, 33):
                    full = 14 * percent // 100
                    rest = line * (14 - full)
                    # Without colors, what is still to do would look like what is done.
                    rest = " " * len(rest) if paint(rest, "dim") == rest else paint(rest, "dim")
                    bar = paint(line * full, "accent") + rest + " " + bar
                    room -= 15
        text = whole_numbers(text, max(room, 1))
        shape = sign("spin")[self.turn % len(sign("spin"))] if mark == "spin" else sign(mark)
        name, text = fit(self.name, first, 2), fit(text, max(room, 1))
        return f"  {paint(shape, role)} {paint(name, *name_role) if name_role else name}{bar}{paint(f'{text}{seconds}', 'dim')}"

    def draw(self):
        if not self.name:
            return
        # `docker run -t` into a file or a program gives a terminal without a size. No one sees a line change there.
        # In a very narrow one the line would go on in the next, and not all of it would be drawn over.
        if not ui.size_known(sys.stderr) or width() < 30:
            passed = time.monotonic() - self.started
            if passed >= self.next:
                out(self.line("dim", "dim"))
                self.next = passed + (5 if passed < 60 else 30)
        elif time.monotonic() >= self.due:
            # Docker keeps all that a terminal gets in the log of the container. Ten times a second is 300 MB a day.
            age = time.monotonic() - self.started
            self.due = time.monotonic() + (0 if age < 60 else 1 if age < 3600 else 5)
            self.turn, self.drawn = self.turn + 1, True
            # What belongs to the step hangs below it. It is neither in the column nor in the color of the steps to come.
            coming = [f"    {paint(sign('last' if text is self.below[-1] else 'branch') + sign('line'), 'accent')} {cut(text, width() - 8)}"
                      for text in self.below]
            coming += [paint(f"  {sign('next')} {cut(name, width() - 5)}", "dim") for name in self.plan]
            if len(coming) + 2 > ui.size(sys.stderr).lines:
                coming = []
            # The cursor goes back up to the start of this step's line, so that the next one is drawn over all of it, also
            # after the window got narrower and lines wrapped.
            with contextlib.suppress(OSError):
                SCREEN.draw("\r\x1b[J" + "\n".join([self.line("spin", "accent", ("bold",)), *coming]) + (f"\x1b[{len(coming)}A" if coming else "") + "\r")

    def end(self, good=True):
        """good says whether the command went on or ended well. An error in this step or an earlier one says more."""
        if self.name:
            mark = "bad" if self.wrong or not good and not self.failed else "good"
            mark = "warn" if self.stopped and not self.wrong else mark
            out(("\r\x1b[J" if self.drawn else "") + self.line(mark, mark))
            self.name, self.drawn, self.wrong = "", False, False


@contextlib.contextmanager
def held():
    """A signal waits until the end of this."""
    before = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


class Live:
    """The screen of a command while it works: its name, what it works on, and its steps, drawn by a thread of its own."""

    DRAW_SECONDS = 0.1

    def __init__(self, name, about=""):
        self.name, self.about = name, about
        self.progress, self.window = Progress(), ui.window(name, SCREEN)
        self.lock, self.ended, self.thread, self.open = threading.Lock(), threading.Event(), None, False

    def look(self):
        """Find out how far the step is. It is called now and then, with the lock."""

    def start(self, place=""):
        # Half a screen can't be closed.
        with held():
            self.open = True
            SCREEN.start()
            with contextlib.suppress(OSError):
                self.window.__enter__()
            with contextlib.suppress(OSError):
                ui.heading(self.name.upper() + (f"  {place}" if place else ""), stream=SCREEN)
            if self.about:
                out("  " + paint(cut(self.about, width() - 3), "dim"))
            out("\x1b[?25l", end="")
            thread = threading.Thread(target=self._draw, daemon=True)
            with contextlib.suppress(RuntimeError):  # Without room for a thread, the steps come when they end.
                thread.start()
                self.thread = thread
            # Whatever ends the command, the terminal gets its cursor back.
            atexit.register(self.leave)

    def _draw(self):
        turn = 0
        while not self.ended.wait(self.DRAW_SECONDS):
            with self.lock:
                if turn % 5 == 0:
                    self.look()
                self.progress.draw()
            turn += 1

    def close(self, good):
        """The last step has ended."""
        self.ended.set()
        if self.thread is not None:
            self.thread.join()
            self.thread = None
        with self.lock:
            self.look()
            self.progress.end(good)

    def leave(self):
        """Give the terminal back."""
        self.close(False)
        if self.open:
            self.open = False
            out("\x1b[?25h", end="")
            with contextlib.suppress(OSError):
                self.window.__exit__(None, None, None)
