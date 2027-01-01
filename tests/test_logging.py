"""What common/logging.sh says while a silent tool works."""

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="runs Linux bash and reads /proc")
LOGGING = Path(__file__).resolve().parents[1] / "common/logging.sh"


def _script(body):
    return ["bash", "-c", f"set -euo pipefail; source '{LOGGING}'; step() {{ printf 'step 2 of 3'; }}\n{body}"]


def test_a_silent_tool_gets_lines_with_its_step_until_it_ends():
    run = subprocess.run(_script("log_watch_start step; sleep 22; log_watch_stop; echo done; sleep 9"),
                         capture_output=True, text=True, timeout=50)
    assert run.returncode == 0 and run.stdout == "done\n"
    lines = [line.split("] ", 1)[1] for line in run.stderr.splitlines()]
    assert len(lines) == 2 and re.fullmatch(r"  0:1[01]  step 2 of 3", lines[0])
    assert re.fullmatch(r"  0:2[012]  step 2 of 3", lines[1])


@pytest.mark.parametrize("end", ["exit 3", "kill -KILL $$"])
def test_the_lines_end_with_the_script(end):
    # subprocess reads the output to its end before it collects the script. A line writer left behind would hold it.
    started = time.monotonic()
    run = subprocess.run(_script(f"log_watch_start step; {end}"), capture_output=True, text=True, timeout=20)
    assert run.returncode in (3, -9) and time.monotonic() - started < 5
    assert run.stderr == ""


def test_a_quick_tool_gets_no_lines():
    # A moment between, as with any tool: a loop that is stopped while it is being started can miss the signal.
    run = subprocess.run(_script("log_watch_start step; sleep 0.2; log_watch_stop; log_watch_stop; echo done"),
                         capture_output=True, text=True, timeout=20)
    assert (run.returncode, run.stdout, run.stderr) == (0, "done\n", "")


def test_a_tool_that_ends_at_once_never_leaves_the_script_waiting():
    # The scanners trap signals. A loop that is stopped while it starts must end all the same, and hold no output open.
    run = subprocess.run(_script("trap 'exit 143' HUP INT TERM\nfor _ in {1..1500}; do log_watch_start step; log_watch_stop; done; echo done"),
                         capture_output=True, text=True, timeout=60)
    assert (run.returncode, run.stdout, run.stderr) == (0, "done\n", "")
    started = time.monotonic()
    subprocess.run(_script("log_watch_start step; sleep 0.1; log_watch_stop"), capture_output=True, timeout=20)
    assert time.monotonic() - started < 0.8


# A tool that ignores Ctrl+C, in a pipe, as in the scanners.
STOPPABLE = """#!/usr/bin/env bash
set -euo pipefail
source '{logging}'
spt_stoppable "$@"
on_exit() {{ local rc=$?; trap - EXIT; echo "exit $rc, the script $SPT_ENDED"; exit 20; }}
trap on_exit EXIT
(trap '' INT; echo "started with $*"; exec sleep {seconds}) | cat
{end}
"""


def _hear_ctrl_c():
    # Tests that a shell runs in the background ignore Ctrl+C, and so would every program that they start.
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def _stoppable(tmp_path, seconds, end="exit 10"):
    script = tmp_path / "scan.sh"
    script.write_text(STOPPABLE.format(logging=LOGGING, seconds=seconds, end=end), encoding="utf-8")
    return subprocess.Popen(["bash", str(script), "two words", ""], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            preexec_fn=_hear_ctrl_c)


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_tool_and_the_script_says_so(tmp_path, number):
    run = _stoppable(tmp_path, 60)
    assert run.stdout.readline() == "started with two words \n"
    started = time.monotonic()
    run.send_signal(number)
    out, error = run.communicate(timeout=20)
    assert run.returncode == 20 and time.monotonic() - started < 5
    assert out == "exit 143, the script was stopped\n"
    assert "Stopped before the end" in error


def test_a_program_that_misses_the_first_signal_gets_another(tmp_path):
    script = tmp_path / "scan.sh"
    script.write_text(f"""set -euo pipefail
source '{LOGGING}'
spt_stoppable "$@"
bash -c 'trap "trap - TERM" TERM; echo ready; for i in {{1..300}}; do sleep 0.1 || true; done'
""", encoding="utf-8")
    run = subprocess.Popen(["bash", str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                           preexec_fn=_hear_ctrl_c)
    assert run.stdout.readline() == "ready\n"
    started = time.monotonic()
    run.send_signal(signal.SIGINT)
    error = run.communicate(timeout=20)[1]
    assert run.returncode == 143 and "Stopped before the end" in error and time.monotonic() - started < 5


def test_without_a_signal_the_script_ends_as_before(tmp_path):
    run = _stoppable(tmp_path, 0, "trap - EXIT; exit 10")
    assert run.communicate(timeout=20) == ("started with two words \n", "") and run.returncode == 10


def test_a_terminal_gets_colors_and_no_escape_codes_as_text():
    master, slave = os.openpty()
    subprocess.run(_script("log_error 'it broke'"), stdin=slave, stdout=slave, stderr=slave, timeout=20, check=True,
                   env={"PATH": os.defpath})
    text = os.read(master, 4096)
    os.close(slave)
    os.close(master)
    assert b"\x1b[0;31m" in text and b"\\033" not in text and b"it broke" in text
