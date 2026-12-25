"""What the setup and the login of the servers say to the person who runs them.

In a terminal each message has a sign and a color. Everywhere else it stays the plain text."""

import re
import subprocess
import sys
from pathlib import Path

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


# What Docker Compose prints for each part that it makes: "Container spt-mcp-1234-source-1 Waiting".
# Before version 5 it has two spaces before the state.
PART = re.compile(r"(?:Network|Volume|Container) (?:\S+-(source|search|ghidra)-\d+|\S+) +(\w+)")


def run(name, command, **options):
    """Run Docker Compose and return its exit code. In a terminal, one line shows its newest message. What it says
    about a failure stays."""
    if not drawn():
        return subprocess.run(command, **options).returncode
    progress, said, waiting = ui.Progress(name), [], set()
    with progress, subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", **options) as process:
        for line in process.stdout:
            line = ui.CODES.sub("", line).strip()
            part = PART.fullmatch(line)
            if not part:
                said += [line] if line else []
            elif part[1] and part[2] in ("Waiting", "Healthy"):
                (waiting.add if part[2] == "Waiting" else waiting.discard)(f"spt-{part[1]}")
                line = f"waiting until {' and '.join(sorted(waiting))} can answer" if waiting else ""
            progress.text = line or progress.text
    progress.result(process.returncode == 0)
    if process.returncode:
        print("".join(f"    {line}\n" for line in said), end="", flush=True)
    return process.returncode
