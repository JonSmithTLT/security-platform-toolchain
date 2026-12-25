"""What common/logging.sh says while a silent tool works."""

import re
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
    run = subprocess.run(_script("log_watch_start step; log_watch_stop; log_watch_stop; echo done"),
                         capture_output=True, text=True, timeout=20)
    assert (run.returncode, run.stdout, run.stderr) == (0, "done\n", "")


def test_a_terminal_gets_colors_and_never_their_codes_as_text():
    run = subprocess.run(["script", "-qec", subprocess.list2cmdline(["bash", "-c", f"source {LOGGING}; log_warn careful"]),
                          "/dev/null"], capture_output=True, text=True, timeout=20, env={"PATH": "/usr/bin:/bin"})
    assert "careful" in run.stdout and "\x1b[0;33m" in run.stdout
    assert "\\033" not in run.stdout
