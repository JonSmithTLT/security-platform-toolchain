"""What the setup and the login of the servers say to the person who runs them.

In a terminal each message has a sign and a color. Everywhere else it stays the plain text."""

import contextlib
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "common"))
try:
    import terminal_ui as ui  # noqa: E402
except ImportError:
    ui = None  # Python on Windows itself has no termios.


def drawn(stream=None):
    return ui is not None and ui.styled(stream)


def say(text, role="dim", stream=None):
    if drawn(stream):
        ui.note(role, text, stream=stream)
    else:
        print(text, file=stream, flush=True)


def question(text):
    """A question for input(), which breaks its lines between words."""
    return ui.question(text, 0) if ui else text


# What Docker Compose prints for each part that it makes: "Container spt-mcp-1234-source-1 Waiting".
# Before version 5 it has two spaces before the state.
PART = re.compile(r"(?:Network|Volume|Container) (?:\S+-(source|search|ghidra)-\d+|\S+) +(\w+)")


def progress(name):
    """A line that shows its text while something runs, for a person only."""
    return ui.Progress(name) if drawn() else contextlib.nullcontext(SimpleNamespace(text="", result=lambda good: None))


def run(name, command, said=None, **options):
    """Run Docker Compose and return its exit code. In a terminal, one line shows its newest message. What it says
    about a failure stays, or goes into the list said for a caller that explains it."""
    if not drawn() and said is None:
        return subprocess.run(command, **options).returncode
    if not drawn():
        print(name, flush=True)
    line_of, told, waiting = progress(name), [], set()
    with line_of as shown, subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                            text=True, errors="replace", **options) as process:
        for line in process.stdout:
            line = ui.CODES.sub("", line).strip() if ui else line.strip()
            part = PART.fullmatch(line)
            if not part:
                told += [line] if line else []
            elif part[1] and part[2] in ("Waiting", "Healthy"):
                (waiting.add if part[2] == "Waiting" else waiting.discard)(f"spt-{part[1]}")
                line = f"waiting until {' and '.join(sorted(waiting))} can answer" if waiting else ""
            shown.text = line or shown.text
    shown.result(process.returncode == 0)
    if said is not None:
        said += told
    elif process.returncode:
        print("".join(f"    {line}\n" for line in told), end="", flush=True)
    return process.returncode
