"""What the commands of the images show a person: steps that change in place, the outcome in a bar, facts, and paths of the host.

A command draws its own result with these, on stderr. terminal_ui.py has the colors and signs. replay_command.py must be
importable too: it finds what a folder is called on the host.
"""

import contextlib
import re
import signal
import sys
import textwrap
import threading
import time
from pathlib import Path

import replay_command as mounts
import terminal_ui as ui

AMOUNT = re.compile(r"([\d,]+) of (?:about )?([\d,]+)\b")
ROWS = 8  # of one list. The files have all of it.


def out(text="", end="\n"):
    # Without a terminal to write to, as after its window is closed, the scan still ends as it should.
    with contextlib.suppress(OSError):
        print(text, end=end, file=sys.stderr, flush=True)


def note(role, text):
    with contextlib.suppress(OSError):
        ui.note(role, ui.cut(text, 2000), stream=sys.stderr)


def paint(text, *roles):
    return ui.paint(text, *roles, stream=sys.stderr)


def cut(text, room):
    return ui.cut(str(text), room, sys.stderr)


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
    out(f"  {paint(cut(text, width() - 4), 'bold')}" + (f"  {paint(cut(about, width() - len(text) - 6), 'dim')}" if about else ""))


def band(role, text, beside=""):
    """The outcome, in a bar that can be seen from a distance."""
    room = width() - 4
    text = cut(f" {text} ", room)
    beside = f"{beside} " if beside and len(text) + len(beside) + 2 <= room else ""
    out()
    out("  " + paint(text + " " * (room - len(text) - len(beside)) + beside, role, "bold", "reverse"))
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
        self.plan = []  # The steps to come, by the names that they will have.
        self.below = []  # What else to know while the step works. It goes away with the step.

    def begin(self, name):
        self.end()
        self.name, self.text, self.below, self.started, self.next = name, "", [], time.monotonic(), 2.0
        self.plan = self.plan[self.plan.index(name) + 1:] if name in self.plan else self.plan

    def line(self, mark, role, name_role=()):
        """One step: mark is "spin" for the one at work, or how it ended."""
        first = min(36, width() // 2)
        seconds = took(time.monotonic() - self.started)
        room = width() - first - 14
        found, text = AMOUNT.search(self.text) if mark == "spin" else None, self.text
        bar = ""
        if found and room >= 40:
            done, total = (int(number.replace(",", "")) for number in found.groups())
            if total:
                share, line = min(done / total, 1), sign("line")
                bar = paint(line * round(share * 14), "accent") + paint(line * (14 - round(share * 14)), "dim") + " "
        room -= 15 if bar else 0
        shape = sign("spin")[self.turn % len(sign("spin"))] if mark == "spin" else sign(mark)
        name, text = f"{cut(self.name, first - 2):<{first}}", f"{cut(text, max(room, 1)):<{max(room, 1)}}"
        return f"  {paint(shape, role)} {paint(name, *name_role) if name_role else name}{bar}{paint(f'{text}{seconds:>8}', 'dim')}"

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
        else:
            self.turn, self.drawn = self.turn + 1, True
            coming = [paint(f"    {cut(text, width() - 5)}", "dim") for text in self.below]
            coming += [paint(f"  {sign('dot')} {cut(name, width() - 5)}", "dim") for name in self.plan]
            if len(coming) + 2 > ui.size(sys.stderr).lines:
                coming = []
            # The cursor goes back up to the line of this step, so that the next one is drawn over all of it.
            out("\r\x1b[J" + "\n".join([self.line("spin", "accent", ("bold",)), *coming]) + (f"\x1b[{len(coming)}A" if coming else ""), end="")

    def end(self, good=True):
        """good says whether the command went on or ended well. An error in this step or an earlier one says more."""
        if self.name:
            mark = "bad" if self.wrong or not good and not self.failed else "good"
            out(("\r\x1b[J" if self.drawn else "") + self.line(mark, mark))
            self.name, self.drawn, self.wrong = "", False, False


class Live:
    """The screen of a command while it works: its name, what it works on, and its steps, drawn by a thread of its own."""

    DRAW_SECONDS = 0.1

    def __init__(self, name, about=""):
        self.name, self.about = name, about
        self.progress, self.window = Progress(), ui.window(name, sys.stderr)
        self.lock, self.ended, self.thread, self.open = threading.Lock(), threading.Event(), None, False

    def look(self):
        """Find out how far the step is. It is called now and then, with the lock."""

    def start(self, place=""):
        # A signal waits until all of it is there: half a screen can't be closed.
        before = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGINT, signal.SIGTERM))
        try:
            self.open = True
            with contextlib.suppress(OSError):
                self.window.__enter__()
            with contextlib.suppress(OSError):
                ui.heading(self.name.upper() + (f"  {place}" if place else ""), stream=sys.stderr)
            if self.about:
                out("  " + paint(cut(self.about, width() - 3), "dim"))
            out("\x1b[?25l", end="")
            self.thread = threading.Thread(target=self._draw, daemon=True)
            self.thread.start()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, before)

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
