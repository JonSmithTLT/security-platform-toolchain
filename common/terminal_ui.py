"""How SPT looks to a person in a terminal: color, headings, a box, a list to pick from and a spinner.

The guided setup prints to stdout. A command in an image keeps stdout for programs, so it gives `stream=sys.stderr`.
It needs only Python itself. Output to a file, a pipe or a "dumb" terminal stays plain text without control codes.
NO_COLOR turns the colors off. A terminal without UTF-8, and the Linux console, get ASCII characters.
"""

import contextlib
import io
import os
import re
import select
import shutil
import stat
import sys
import termios
import textwrap
import threading
import time
import tty
import unicodedata

CODES = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Role: (code with 256 colors, code with 16 colors). They are readable on a dark and on a light background.
# accent: labels and structure. good: finished well. warn: look at this. bad: a finding or a failure, and nothing else.
# dim: what can be ignored. reverse goes with one of them, for a band that can be seen from a distance.
COLORS = {"accent": ("38;5;36", "36"), "good": ("32", "32"), "warn": ("33", "33"), "bad": ("31", "31"),
          "bold": ("1", "1"), "dim": ("2", "2"), "reverse": ("7", "7")}
LOGO = """\
███████╗██████╗ ████████╗
██╔════╝██╔══██╗╚══██╔══╝
███████╗██████╔╝   ██║
╚════██║██╔═══╝    ██║
███████║██║        ██║
╚══════╝╚═╝        ╚═╝""".splitlines()
SHADES = (43, 43, 37, 37, 31, 31)
UNICODE = {"good": "✓", "warn": "!", "bad": "✗", "dim": "•", "on": "●", "off": "○", "point": "›", "line": "─",
           "box": "╭╮╰╯│", "spin": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", "more": "…", "keys": "↑↓", "dot": "·", "next": "·", "branch": "├", "last": "└"}
ASCII = {"good": "+", "warn": "!", "bad": "x", "dim": "-", "on": "*", "off": ".", "point": ">", "line": "-",
         "box": "++++|", "spin": "|/-\\", "more": "~", "keys": "Arrows", "dot": "|", "next": ".", "branch": "|", "last": "`"}
WIDEST = 100


def styled(stream=None):
    """Whether this output is a terminal that understands control codes."""
    return (stream or sys.stdout).isatty() and os.environ.get("TERM", "dumb") != "dumb"


def rich(stream=None):
    return "utf" in ((stream or sys.stdout).encoding or "").lower() and os.environ.get("TERM") != "linux"


def sign(name, stream=None):
    return (UNICODE if rich(stream) else ASCII)[name]


def size(stream=None):
    if stream is not None:
        with contextlib.suppress(OSError, ValueError):
            found = os.get_terminal_size(stream.fileno())
            # Docker sets the size of a new terminal a moment after it starts. Until then it is 0.
            if found.columns and found.lines:
                return found
    return shutil.get_terminal_size()


def size_known(stream=None):
    with contextlib.suppress(OSError, ValueError):
        return os.get_terminal_size((stream or sys.stdout).fileno()).columns > 0
    return False


def width(stream=None):
    # The last column stays empty, because some terminals wrap there.
    return min(size(stream).columns - 1, WIDEST)


def paint(text, *roles, stream=None):
    if not styled(stream) or os.environ.get("NO_COLOR"):
        return text
    many = "256" in os.environ.get("TERM", "") or os.environ.get("COLORTERM")
    return f"\x1b[{';'.join(COLORS[role][0 if many else 1] for role in roles)}m{text}\x1b[0m"


def cells(text):
    """How much room this text takes. A Chinese character has two cells, and an accent of its own none."""
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.category(letter) in ("Mn", "Me") else 2 if unicodedata.east_asian_width(letter) in "WF" else 1 for letter in text)


def cut(text, room, stream=None):
    """One line of text, without control codes, that fits."""
    text = "".join(character for character in CODES.sub("", text) if character.isprintable())
    if cells(text) <= room:
        return text
    text = text[:max(room - 1, 0)]
    while cells(text) > max(room - 1, 0):
        text = text[:-1]
    return text + sign("more", stream)


@contextlib.contextmanager
def window(name, stream=None):
    """Name the window or tab of the terminal, such as "Image Scanner", and give back its own name at the end."""
    # A terminal without a size has no window: it is `docker run -t` into a file.
    named = styled(stream) and rich(stream) and size_known(stream)
    if named:
        print(f"\x1b[22;2t\x1b]2;SPT {sign('dot', stream)} {cut(name, 60, stream)}\x07", end="", flush=True, file=stream)
    try:
        yield
    finally:
        if named:
            with contextlib.suppress(OSError):
                print("\x1b[23;2t", end="", flush=True, file=stream)


def banner(name, title, text, stream=None):
    lines = [paint(name, "bold", "accent", stream=stream) + "  " + paint(title, "bold", stream=stream),
             *textwrap.wrap(text, max(width(stream) - 2, 20))]
    if rich(stream) and width(stream) >= 72:
        beside = ["", paint(title, "bold", stream=stream), "", *textwrap.wrap(text, width(stream) - 32), "", "", ""]
        lines = []
        for row, shade, words in zip(LOGO, SHADES, beside):
            color = paint(f"{row:<27}", "accent", stream=stream)
            lines.append(color.replace(COLORS["accent"][0], f"38;5;{shade}") + words)
    print("\n" + "\n".join(f"  {line}".rstrip() for line in lines), flush=True, file=stream)


def note(role, text, stream=None):
    """A sign and sentences. Indented lines are commands to copy, so they stay whole."""
    lines = []
    for line in text.splitlines():
        if line.startswith("    "):
            lines.append(paint(line[4:], "accent", stream=stream))
        else:
            lines += textwrap.wrap(line, max(width(stream) - 4, 20), break_long_words=False, break_on_hyphens=False)
    print(f"  {paint(sign(role, stream), role, stream=stream)} " + "\n    ".join(lines), flush=True, file=stream)


def heading(text, step=0, steps=0, stream=None):
    """A line across the terminal, with how far you are."""
    done = f" {sign('on', stream) * step}{sign('off', stream) * (steps - step)}" if step else ""
    text = cut(text, width(stream) - len(done) - 6, stream)
    line = sign("line", stream) * (width(stream) - cells(text) - len(done) - 4)
    print("\n" + paint(sign("line", stream) * 2, "accent", stream=stream), paint(text, "bold", stream=stream),
          paint(line, "dim", stream=stream) + paint(done, "accent", stream=stream), flush=True, file=stream)


def box(rows, stream=None):
    """Labels and their values in a frame. A list as a value gets a bullet for each entry, and a row without a label belongs
    to the one above it. An empty line sets the labels apart."""
    corner, label_room = sign("box", stream), max(len(label) for label, _ in rows) + 2
    room = width(stream) - 6 - label_room
    # In a narrow window the label is on a line of its own, and there is no frame.
    framed = room >= 24
    room = room if framed else max(width(stream) - 4, 10)
    bullet = f"{sign('dim', stream)} "

    def lines(value):
        # What continues is further in than what starts, so that the two do not look alike. But a path that just fits
        # stays whole.
        for text in [value] if isinstance(value, str) else [bullet + entry for entry in value]:
            longest = max(map(len, text.split()), default=0)
            yield from textwrap.wrap(text, room, subsequent_indent="" if room - 2 < longest <= room else "  ",
                                     break_on_hyphens=False) or [""]

    parts = [(label, [*lines(value)]) for label, value in rows]
    if not framed:
        for number, (label, shown) in enumerate(parts):
            if number and label:
                print(file=stream)
            if label:
                print(f"  {paint(label, 'accent', stream=stream)}", file=stream)
            print("\n".join(f"    {line}" for line in shown), flush=True, file=stream)
        return
    line, side = sign("line", stream) * (width(stream) - 4), paint(corner[4], "dim", stream=stream)
    print("  " + paint(corner[0] + line + corner[1], "dim", stream=stream), file=stream)
    for number, (label, shown) in enumerate(parts):
        if number and label:
            print(f"  {side} {'':<{label_room + room}} {side}", file=stream)
        for place, text in enumerate(shown):
            name = f"{'' if place else label:<{label_room}}"
            print(f"  {side} {paint(name, 'accent', stream=stream)}{text:<{room}} {side}", file=stream)
    print("  " + paint(corner[2] + line + corner[3], "dim", stream=stream), flush=True, file=stream)


def markdown(text):
    """The plain text of a page for a terminal: whole words on each line, and color for headings, code and names."""
    if not styled():
        return text
    lines = []
    for line in text.splitlines():
        if line.startswith("    "):
            lines.append(paint(line, "accent"))
            continue
        if line.startswith("#"):
            line = paint(line.lstrip("# "), "bold")
        else:
            # Never inside a word, so that a path can still be copied.
            indent = " " * (2 if line.startswith("- ") else len(line) - len(line.lstrip()))
            line = "\n".join(textwrap.wrap(line, max(width() - 2, 20), subsequent_indent=indent, break_long_words=False,
                                           break_on_hyphens=False))
        if paint("", "bold"):
            line = re.sub(r"`([^`]+)`", lambda found: paint(found[1], "accent"), line)
        lines.append(line)
    return "\n".join(lines)


def question(text, taken=2):
    """A question for input(), with the line breaks between words. `taken` is the room before its first line."""
    room, lines = max(width() - 2, 20), []
    for number, line in enumerate(text.split("\n")):
        end = line[len(line.rstrip()):]   # The space before the answer.
        indent = line[:len(line) - len(line.lstrip())]
        lines += ["\n".join(textwrap.wrap(line, room, initial_indent=" " * taken if not number else "", subsequent_indent=indent or "  ", break_long_words=False,
                                          break_on_hyphens=False))[0 if number else taken:] + end] if cells(line) > room - taken else [line]
    return "\n".join(lines)


# The list to pick from

@contextlib.contextmanager
def keys():
    """Read single keys, and give the terminal back as it was, whatever happens."""
    before = termios.tcgetattr(sys.stdin)
    try:
        tty.setcbreak(sys.stdin, termios.TCSADRAIN)
        # Ctrl+Z would leave the shell in the second screen.
        quiet = termios.tcgetattr(sys.stdin)
        quiet[6][termios.VSUSP] = b"\0"
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, quiet)
        print("\x1b[?25l", end="", flush=True)
        yield
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, before)
        print("\x1b[?25h", end="", flush=True)


def closed(*_):
    """The terminal is gone. Each word to it would be an error, which could stop a cleanup. Files and pipes stay."""
    nowhere = os.open(os.devnull, os.O_RDWR)
    for stream in range(3):
        with contextlib.suppress(OSError):
            if stat.S_ISCHR(os.fstat(stream).st_mode):
                os.dup2(nowhere, stream)
    os.close(nowhere)


def forget_typed():
    """Drop what was typed or pasted before a question, so that it cannot answer it unread."""
    if sys.stdin.isatty():
        termios.tcflush(sys.stdin, termios.TCIFLUSH)


def key():
    """The next key, or an empty text when the input has ended."""
    source = sys.stdin.fileno()
    pressed = os.read(source, 1)
    if pressed == b"\x1b":
        while select.select([source], [], [], 0.05)[0]:
            pressed += os.read(source, 1)
            if len(pressed) > 2 and pressed[-1:].isalpha() or pressed.endswith(b"~"):
                break
    return {b"\x1b[A": "up", b"\x1bOA": "up", b"\x1b[B": "down", b"\x1bOB": "down",
            b"\x1b[C": "right", b"\x1bOC": "right", b"\x1b[D": "left", b"\x1bOD": "left", b"\r": "enter", b"\n": "enter",
            b"\x04": ""}.get(pressed, pressed.decode("latin-1").lower())


def can_pick(count):
    """Whether a part of the list and the keys fit. Otherwise ask for numbers."""
    return count < 10 and styled() and sys.stdin.isatty() and size().lines >= 8 and size().columns >= 40


class Page(io.StringIO):
    """Takes what is printed for the terminal, so that it can be drawn there again."""
    encoding = property(lambda self: sys.__stdout__.encoding)

    def isatty(self):
        return True


@contextlib.contextmanager
def other_screen():
    """The second screen of the terminal. Lines in the first one wrap by themselves when the window gets narrower, so what is
    drawn over again would not be where it was. Without wrapping, a window that shrinks cuts the lines until the next draw."""
    print("\x1b[?1049h\x1b[?7l", end="", flush=True)
    try:
        yield
    finally:
        # An old Linux console has no second screen, so clear this one.
        print("\x1b[H\x1b[J\x1b[?7h\x1b[?1049l", end="", flush=True)


def pick(items, enter, above=lambda: None):
    """Pick from (title, note, detail) with the arrow keys or numbers. `enter` says what Enter does with none picked.
    `above` prints what is over the list. It is drawn again for each size of the window, as far as there is room.

    Many people expect Enter to pick the line that they moved to, so it does that first. After a pick it goes on, also when
    the pointer is still on a line that somebody unpicked. Return the picked places, or None to stop.
    """
    moved = False
    here, picked, notice, unknown, drawn = 0, set(), "", "", None
    # While numbers are typed, as in "1, 4": "number" right after one, "gap" after what separates it from the next.
    typing = ""
    note_room = max(len(note) for _, note, _ in items)

    def draw(last=False):
        nonlocal drawn
        drawn = size()
        room, rows, lines = width(), drawn.lines, []
        title_room = max(min(max(len(title) for title, _, _ in items), room - note_room - 11), 1)
        for number, (title, note, _) in enumerate(items):
            on, mark = number in picked, number == here
            lines.append(f"  {paint(sign('point') if mark else ' ', 'accent', 'bold')} "
                         f"{paint(sign('on' if on else 'off'), 'accent' if on else 'dim')} {number + 1} "
                         + paint(f"{cut(title, title_room):<{title_room}}", *(["bold"] if mark or on else []))
                         + "  " + paint(note, "good" if note == "ready" else "dim"))
        if unknown:
            does = "check first"
        elif moved and here not in picked:
            does = "pick this"
        else:
            does = "continue" if picked else "needs a pick" if enter == "continue" else enter
        hints = [(f"{sign('keys')} move", []), ("Space pick", ["accent", "bold"]), ("a all", []), (f"Enter {does}", ["bold"]),
                 ("q stop", [])]
        between = f" {sign('dot')} "
        # In a narrow window the keys take more than one line, because none may be missing.
        help_lines, used = [], room
        for hint, roles in hints:
            if used + len(between) + cells(hint) <= room - 2:
                help_lines[-1] += between
                used += len(between) + cells(hint)
            else:
                help_lines.append("  ")
                used = cells(hint)
            help_lines[-1] += paint(hint, *roles) if roles else hint
        if notice:
            help_lines = ["  " + paint(line, "warn") for line in textwrap.wrap(notice, max(room - 2, 1))]
        below = ["", "  " + paint(cut(items[here][2], room - 2), "dim"), *help_lines]
        if last:
            print("\n".join(lines + below), flush=True)
            return
        if len(lines) + len(below) > rows:
            below = help_lines
        # In a low window, the part of the list around the pointer.
        shown = max(rows - len(below), 1)
        first = min(max(here - shown // 2, 0), max(len(lines) - shown, 0))
        lines = lines[first:first + shown] + below
        page = Page()
        with contextlib.redirect_stdout(page):
            above()
        over = fitting(page.getvalue().splitlines(), lines, rows, room)
        print("\x1b[H" + "\n".join(f"{line}\x1b[K" for line in (over + lines)[-rows:]) + "\x1b[J", end="", flush=True)

    def pressed_key():
        """Wait for a key, and draw everything again when the window has another size."""
        while not select.select([sys.stdin], [], [], 0.1)[0]:
            if size() != drawn:
                draw()
        return key()

    def choose():
        nonlocal here, picked, notice, unknown, typing, moved
        while True:
            draw()
            pressed, notice = pressed_key(), ""
            if pressed in ("", "q"):
                return None
            if pressed == "enter":
                if unknown:
                    notice = f"Not understood: {unknown}  Check the list, then press Enter again."
                elif moved and here not in picked:
                    picked, moved = picked | {here}, False
                elif picked or enter != "continue":
                    return sorted(picked)
                else:
                    notice = "Pick at least one job with Space or its number."
                typing = unknown = ""
            elif pressed in ("up", "down", "k", "j"):
                here = (here + (1 if pressed in ("down", "j") else -1)) % len(items)
                typing, moved = "", True
            elif pressed == "a":
                picked = set() if len(picked) == len(items) and not typing else set(range(len(items)))
                typing, moved = typing and "gap", False
            elif pressed.isdecimal() and 1 <= int(pressed) <= len(items):
                here = int(pressed) - 1
                # A number alone picks or unpicks. One in a row of numbers never unpicks.
                picked = picked | {here} if typing == "gap" else picked ^ {here}
                typing, moved = "number", False
            elif typing and pressed in (" ", ",", ";", "\t"):
                typing = "gap"
            elif pressed == " ":
                picked, moved = picked ^ {here}, False
            elif pressed in ("\x7f", "\b"):
                # Backspace takes back the number that was just typed.
                picked -= {here} if typing else set()
            elif len(pressed) == 1 and pressed.isprintable():
                unknown += pressed
                typing = typing and "gap"

    try:
        with keys(), other_screen():
            return choose()
    finally:
        draw(last=True)


def fitting(over, lines, rows, room):
    """What is over a list, as far as there is room. A whole part goes, up to the next empty line, and not half of one."""
    gone = 0
    while over and len(over) + len(lines) > rows:
        over = over[next((number for number, line in enumerate(over) if number and not line), len(over)):]
        gone += 1
    if gone > 1 and len(lines) < rows:
        # The banner says nothing that anyone misses. The rest can name what is missing on this machine.
        over = [paint(cut("  There is more above. Make the window higher to see it.", room), "warn"), *over[1:]]
    return over


def choose(items, above=lambda: None, foot="q back", news=None):
    """Choose one of (key, title, note), and return its place, or None to go back. A text among the items is a heading.

    `above` prints what is over the list. It is drawn again for each size of the window, and when `news` returns another
    value. Where the keys or the list do not fit, this asks for the key and Enter."""
    places = [number for number, item in enumerate(items) if not isinstance(item, str)]
    by_key = {items[number][0].lower(): number for number in places}
    if not (styled() and sys.stdin.isatty() and size().lines >= 8 and size().columns >= 40):
        above()
        print()
        for item in items:
            print(item if isinstance(item, str) else f"  {item[0]}  {item[1]}{f'   {item[2]}' if item[2] else ''}")
        while True:
            try:
                typed = input("Your choice, or Enter to go back: ").strip().lower()
            except EOFError:
                return None
            if typed in ("", "q"):
                return None
            if typed in by_key:
                return by_key[typed]
            print(f"  Choose one of {', '.join(item[0] for item in items if not isinstance(item, str))}")
    here, drawn, told = places[0], None, None

    def draw():
        nonlocal drawn, told
        drawn, told = size(), news and news()
        room, rows, lines, at = width(), drawn.lines, [], 0
        title_room = max(min(max(len(items[number][1]) for number in places),
                             max(room - 10 - max(len(items[number][2]) for number in places), room // 2)), 1)
        for number, item in enumerate(items):
            if isinstance(item, str):
                lines += [""] * bool(lines) + [paint(cut(f"  {item}", room), "dim")]
                continue
            mark = number == here
            at = len(lines) if mark else at
            start = f"  {paint(sign('point') if mark else ' ', 'accent', 'bold')} {paint(item[0], 'accent')} "
            title = cut(item[1], room - 7) if not item[2] else f"{cut(item[1], title_room):<{title_room}}"
            left = room - 7 - len(title) - 2
            lines.append(start + paint(title, *(["bold"] if mark else []))
                         + (f"  {paint(cut(item[2], left), 'dim')}" if item[2] and left > 8 else ""))
        below = ["", paint(cut(f"  {sign('keys')} move {sign('dot')} Enter choose {sign('dot')} {foot}", room), "dim")]
        if len(lines) + len(below) > rows:
            # In a low window, the part of the list around the pointer.
            shown = max(rows - 1, 1)
            first = min(max(at - shown // 2, 0), max(len(lines) - shown, 0))
            lines, below = lines[first:first + shown], below[1:]
        page = Page()
        with contextlib.redirect_stdout(page):
            above()
        lines = [*([""] if page.getvalue().strip() else []), *lines, *below]
        lines = lines[-rows:]
        print("\x1b[H" + "\n".join(f"{line}\x1b[K" for line in (fitting(page.getvalue().splitlines(), lines, rows, room) + lines)[-rows:])
              + "\x1b[J", end="", flush=True)

    with keys(), other_screen():
        while True:
            draw()
            while not select.select([sys.stdin], [], [], 0.1)[0]:
                if size() != drawn or news and news() != told:
                    draw()
            pressed = key()
            if pressed in by_key:
                return by_key[pressed]
            if pressed in ("", "q", "\x1b", "left"):
                return None
            if pressed in ("enter", "right"):
                return here
            if pressed in ("up", "down", "k", "j"):
                step = 1 if pressed in ("down", "j") else -1
                here = places[(places.index(here) + step) % len(places)]


class Progress:
    """One line for work that runs: a spinner, the seconds and the last line that the work printed."""

    def __init__(self, name):
        self.name, self.started, self.text = name, time.monotonic(), ""
        self.ended, self.thread = threading.Event(), None

    def seconds(self):
        return f"{time.monotonic() - self.started:.0f} s"

    def __enter__(self):
        if styled():
            self.thread = threading.Thread(target=self.spin, daemon=True)
            self.thread.start()
        else:
            print(f"  {self.name:<24} running ...", end="", flush=True)
        return self

    def spin(self):
        turn, wide = 0, width()
        while not self.ended.is_set():
            shape = sign("spin")
            start = f"{self.name:<24} {self.seconds():>5}"
            # The cursor waits at the start. When the window gets narrower, the line wraps below it, and J clears all of it.
            clear, wide = "\x1b[K" if width() == wide else "\x1b[J", width()
            print(f"\r{clear}  {paint(shape[turn % len(shape)], 'accent')} {start}  "
                  + paint(cut(self.text, width() - len(start) - 6), "dim"), end="\r", flush=True)
            turn += 1
            self.ended.wait(0.1)

    def __exit__(self, *_):
        self.ended.set()
        if self.thread:
            self.thread.join()
            print("\r\x1b[J", end="", flush=True)

    def result(self, good, note=""):
        """Call this after the work, for the line that stays."""
        if styled():
            mark = paint(sign("good" if good else "bad"), "good" if good else "bad")
            print(f"  {mark} {self.name:<24} {self.seconds():>5}{f'  {note}' if note else ''}", flush=True)
        else:
            print(f" {'ok' if good else 'FAILED'}, {self.seconds()}{f'. {note}' if note else ''}", flush=True)
