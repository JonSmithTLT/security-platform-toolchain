"""What a person sees of the setup of the servers. A program that reads the output still gets plain text."""

import os
import pty
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
import terminal_ui  # noqa: E402

START = "import sys; sys.path.insert(0, sys.argv[1]); import person, setup\n"
COMPOSE = """
echo ' Network spt-mcp-1_default Created' >&2
echo ' Container spt-mcp-1-source-1 Waiting' >&2
echo ' Container spt-mcp-1-search-1 Waiting' >&2
sleep 0.4
echo ' Container spt-mcp-1-source-1 Healthy' >&2
sleep 0.4
"""


def in_a_terminal(script, columns=100, term="xterm-256color"):
    main, side = pty.openpty()
    terminal_ui.termios.tcsetwinsize(side, (40, columns))
    process = subprocess.Popen([sys.executable, "-B", "-c", START + script, str(ROOT / "mcp-servers")], stdin=side, stdout=side, stderr=side,
                               env=os.environ | {"TERM": term, "LANG": "C.UTF-8", "PYTHONUTF8": "1"})
    os.close(side)
    said = b""
    while True:
        try:
            part = os.read(main, 65536)
        except OSError:  # Linux says so when the other side is closed
            break
        if not part:
            break
        said += part
    os.close(main)
    assert process.wait(timeout=30) == 0, said
    return said.decode().replace("\r\n", "\n")


def stays(said):
    """What is left on the screen when lines were written over."""
    return "\n".join(terminal_ui.CODES.sub("", re.split(r"\x1b\[[JK]", line)[-1]) for line in said.split("\n"))


@pytest.mark.parametrize("space", [" ", "  "])  # Compose 5, and older ones
def test_the_start_says_which_server_it_waits_for(space):
    compose = COMPOSE.replace("-1 ", f"-1{space}").replace("default ", f"default{space}")
    said = in_a_terminal(f"person.run('Starting', ['bash', '-c', {compose!r}])")
    first, then = said.index("waiting until spt-search and spt-source can answer"), said.index("waiting until spt-search can answer")
    assert first < then
    assert "✓ Starting" in stays(said) and "Container" not in stays(said) and "waiting" not in stays(said)


def test_a_failed_start_shows_what_docker_said_and_not_each_part():
    said = stays(in_a_terminal(f"person.run('Starting', ['bash', '-c', {COMPOSE + 'echo port 8801 is in use; exit 3'!r}])"))
    assert "✗ Starting" in said and "\n    port 8801 is in use\n" in said and "Container" not in said


@pytest.mark.parametrize("columns", [44, 100])
def test_the_end_keeps_addresses_and_the_next_command_whole(columns):
    command = "python3.12 /a/long/path/to/the/folder/of/this/checkout/mcp-servers/status.py --home /another/folder"
    said = stays(in_a_terminal("setup.show({'spt-source': 'http://127.0.0.1:8801/mcp', 'spt-ghidra': 'http://127.0.0.1:8802/mcp', "
                               f"'spt-search': 'http://127.0.0.1:8803/mcp'}}, {command!r})", columns))
    assert all(f"http://127.0.0.1:{port}/mcp" in said for port in (8801, 8802, 8803)) and f"    {command}\n" in said
    assert max(len(line) for line in said.splitlines() if command not in line) < columns


def test_a_program_gets_the_same_text_as_before():
    said = subprocess.run([sys.executable, "-B", "-c", START + "setup.show({'spt-source': 'http://127.0.0.1:1/mcp'}, 'look')\n"
                           "print(person.run('Starting', ['bash', '-c', 'echo Container a Waiting; exit 3']))", str(ROOT / "mcp-servers")],
                          capture_output=True, text=True, check=True)
    assert said.stdout == ("Running, and started again by Docker when needed:\n  spt-source  http://127.0.0.1:1/mcp\n"
                           "See what they are doing: look\nContainer a Waiting\n3\n")
