"""How the guided setup looks in a terminal: color, headings, a box, a list to pick from and a spinner.

It needs only Python itself. Output to a file, a pipe or a "dumb" terminal stays plain text without control codes.
NO_COLOR turns the colors off. A terminal without UTF-8, and the Linux console, get ASCII characters.
"""

import contextlib
import os
import re
import select
import shutil
import sys
import termios
import textwrap
import threading
import time
import tty

CODES = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Role: (code with 256 colors, code with 16 colors). They are readable on a dark and on a light background.
COLORS = {"accent": ("38;5;36", "36"), "good": ("32", "32"), "warn": ("33", "33"), "bad": ("31", "31"),
          "bold": ("1", "1"), "dim": ("2", "2")}
LOGO = """\
███████╗██████╗ ████████╗
██╔════╝██╔══██╗╚══██╔══╝
███████╗██████╔╝   ██║
╚════██║██╔═══╝    ██║
███████║██║        ██║
╚══════╝╚═╝        ╚═╝""".splitlines()
SHADES = (43, 43, 37, 37, 31, 31)
UNICODE = {"good": "✓", "warn": "!", "bad": "✗", "dim": "•", "on": "●", "off": "○", "point": "›", "line": "─",
           "box": "╭╮╰╯│", "spin": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏", "more": "…", "keys": "↑↓", "dot": "·"}
ASCII = {"good": "+", "warn": "!", "bad": "x", "dim": "-", "on": "*", "off": ".", "point": ">", "line": "-",
         "box": "++++|", "spin": "|/-\\", "more": "~", "keys": "Up/Down", "dot": "|"}
WIDEST = 100


def styled(stream=None):
    """Whether this output is a terminal that understands control codes."""
    return (stream or sys.stdout).isatty() and os.environ.get("TERM", "dumb") != "dumb"


def rich():
    return "utf" in (sys.stdout.encoding or "").lower() and os.environ.get("TERM") != "linux"


def sign(name):
    return (UNICODE if rich() else ASCII)[name]


def size():
    return shutil.get_terminal_size()


def width():
    # The last column stays empty, because some terminals wrap there.
    return min(size().columns - 1, WIDEST)


def paint(text, *roles, stream=None):
    if not styled(stream) or os.environ.get("NO_COLOR"):
        return text
    many = "256" in os.environ.get("TERM", "") or os.environ.get("COLORTERM")
    return f"\x1b[{';'.join(COLORS[role][0 if many else 1] for role in roles)}m{text}\x1b[0m"


def cut(text, room):
    """One line of text, without control codes, that fits."""
    text = "".join(character for character in CODES.sub("", text) if character.isprintable())
    return text if len(text) <= room else text[:max(room - 1, 0)] + sign("more")


def banner(name, title, text):
    lines = [paint(name, "bold", "accent") + "  " + paint(title, "bold"), *textwrap.wrap(text, max(width() - 2, 20))]
    if rich() and width() >= 72:
        beside = ["", paint(title, "bold"), "", *textwrap.wrap(text, width() - 32), "", "", ""]
        lines = []
        for row, shade, words in zip(LOGO, SHADES, beside):
            color = paint(f"{row:<27}", "accent")
            lines.append(color.replace(COLORS["accent"][0], f"38;5;{shade}") + words)
    print("\n" + "\n".join(f"  {line}".rstrip() for line in lines), flush=True)


def note(role, text):
    """A sign and sentences. Indented lines are commands to copy, so they stay whole."""
    lines = []
    for line in text.splitlines():
        if line.startswith("    "):
            lines.append(paint(line[4:], "accent"))
        else:
            lines += textwrap.wrap(line, max(width() - 4, 20), break_long_words=False, break_on_hyphens=False)
    print(f"  {paint(sign(role), role)} " + "\n    ".join(lines), flush=True)


def heading(text, step=0, steps=0):
    """A line across the terminal, with how far you are."""
    done = f" {sign('on') * step}{sign('off') * (steps - step)}" if step else ""
    text = cut(text, width() - len(done) - 6)
    line = sign("line") * (width() - len(text) - len(done) - 4)
    print(f"\n{paint(sign('line') * 2, 'accent')} {paint(text, 'bold')} {paint(line, 'dim')}{paint(done, 'accent')}",
          flush=True)


def box(rows):
    """Labels and their values in a frame. Long values continue on the next line."""
    corner, label_room = sign("box"), max(len(label) for label, _ in rows) + 2
    room = width() - 6 - label_room
    if room < 24:
        for label, value in rows:
            print(f"  {paint(f'{label:<{label_room}}', 'accent')}{value}")
        return
    line, side = sign("line") * (width() - 4), paint(corner[4], "dim")
    print("  " + paint(corner[0] + line + corner[1], "dim"))
    for label, value in rows:
        for number, part in enumerate(textwrap.wrap(value, room, break_on_hyphens=False) or [""]):
            name = f"{'' if number else label:<{label_room}}"
            print(f"  {side} {paint(name, 'accent')}{part:<{room}} {side}")
    print("  " + paint(corner[2] + line + corner[3], "dim"), flush=True)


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


# The list to pick from

@contextlib.contextmanager
def keys():
    """Read single keys, and give the terminal back as it was, whatever happens."""
    before = termios.tcgetattr(sys.stdin)
    try:
        tty.setcbreak(sys.stdin, termios.TCSADRAIN)
        print("\x1b[?25l", end="", flush=True)
        yield
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, before)
        print("\x1b[?25h", end="", flush=True)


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
    return {b"\x1b[A": "up", b"\x1bOA": "up", b"\x1b[B": "down", b"\x1bOB": "down", b"\r": "enter", b"\n": "enter",
            b"\x04": ""}.get(pressed, pressed.decode("latin-1").lower())


def can_pick(count):
    """Whether the whole list and the line that explains the keys fit. Otherwise ask for numbers."""
    return count < 10 and styled() and sys.stdin.isatty() and size().lines >= count + 6 and size().columns >= 72


def pick(items, enter):
    """Pick from (title, note, detail) with the arrow keys or numbers. `enter` says what Enter does with none picked.

    Return the picked places, or None to stop.
    """
    here, picked, drawn, notice, unknown = 0, set(), 0, "", ""
    # While numbers are typed, as in "1, 4": "number" right after one, "gap" after what separates it from the next.
    typing = ""
    note_room = max(len(note) for _, note, _ in items)

    def draw():
        nonlocal drawn
        room, lines = width(), []
        title_room = min(max(len(title) for title, _, _ in items), room - note_room - 11)
        for number, (title, note, _) in enumerate(items):
            on, mark = number in picked, number == here
            lines.append(f"  {paint(sign('point') if mark else ' ', 'accent', 'bold')} "
                         f"{paint(sign('on' if on else 'off'), 'accent' if on else 'dim')} {number + 1} "
                         + paint(f"{cut(title, title_room):<{title_room}}", *(["bold"] if mark or on else []))
                         + "  " + paint(note, "good" if note == "ready" else "dim"))
        help_line = f" {sign('dot')} ".join((f"{sign('keys')} move", "Space pick", "a all", f"Enter {'continue' if picked else enter}",
                                             "q stop"))
        lines += ["", "  " + paint(cut(items[here][2], room - 2), "dim"),
                  "  " + (paint(cut(notice, room - 2), "warn") if notice else cut(help_line, room - 2))]
        back = f"\x1b[{drawn}A\r\x1b[J" if drawn else ""
        print(back + "\n".join(lines), flush=True)
        drawn = len(lines)

    with keys():
        while True:
            draw()
            pressed, notice = key(), ""
            if pressed in ("", "q"):
                return None
            if pressed == "enter":
                if unknown:
                    notice = f"Not understood: {unknown}  Check the list, then press Enter again."
                elif picked or enter != "continue":
                    return sorted(picked)
                else:
                    notice = "Pick at least one job with Space or its number."
                typing = unknown = ""
            elif pressed in ("up", "down", "k", "j"):
                here = (here + (1 if pressed in ("down", "j") else -1)) % len(items)
                typing = ""
            elif pressed == "a":
                picked = set() if len(picked) == len(items) and not typing else set(range(len(items)))
                typing = typing and "gap"
            elif pressed.isdecimal() and 1 <= int(pressed) <= len(items):
                here = int(pressed) - 1
                # A number alone picks or unpicks. One in a row of numbers never unpicks.
                picked = picked | {here} if typing == "gap" else picked ^ {here}
                typing = "number"
            elif typing and pressed in (" ", ",", ";", "\t"):
                typing = "gap"
            elif pressed == " ":
                picked ^= {here}
            elif pressed in ("\x7f", "\b"):
                # Backspace takes back the number that was just typed.
                picked -= {here} if typing else set()
            elif len(pressed) == 1 and pressed.isprintable():
                unknown += pressed
                typing = typing and "gap"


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
        turn = 0
        while not self.ended.is_set():
            shape = sign("spin")
            start = f"{self.name:<24} {self.seconds():>5}"
            print(f"\r\x1b[K  {paint(shape[turn % len(shape)], 'accent')} {start}  "
                  + paint(cut(self.text, width() - len(start) - 6), "dim"), end="", flush=True)
            turn += 1
            self.ended.wait(0.1)

    def __exit__(self, *_):
        self.ended.set()
        if self.thread:
            self.thread.join()
            print("\r\x1b[K", end="", flush=True)

    def result(self, good, note=""):
        """Call this after the work, for the line that stays."""
        if styled():
            mark = paint(sign("good" if good else "bad"), "good" if good else "bad")
            print(f"  {mark} {self.name:<24} {self.seconds():>5}{f'  {note}' if note else ''}", flush=True)
        else:
            print(f" {'ok' if good else 'FAILED'}, {self.seconds()}{f'. {note}' if note else ''}", flush=True)
