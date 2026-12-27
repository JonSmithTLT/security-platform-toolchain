"""How the guided setup looks and reads keys, in a pseudo-terminal."""

import os
import re
import select
import struct
import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("the setup runs on Linux", allow_module_level=True)
import fcntl
import pty
import termios
import time

COMMON = Path(__file__).resolve().parents[1] / "common"
START = f"import sys; sys.path.insert(0, {str(COMMON)!r}); import terminal_ui as ui\n"
PICK = START + ("items = [(f'Job {n}', '1 GB', f'Uses image {n}') for n in range(1, 8)]\n"
                "print('can', ui.can_pick(7), flush=True)\n"
                "print('answer', ui.pick(items, sys.argv[1]), flush=True)\n")


def in_terminal(script, *arguments, typed=b"", after="q stop", columns=80, rows=30, resizes=(), **environment):
    """What a script shows in a terminal of this size, and whether the terminal is as it was afterwards. The window gets each
    size of `resizes`, (columns, rows), once the script waits, and then the keys are typed."""
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
    before = termios.tcgetattr(theirs)
    kept = {name: value for name, value in os.environ.items() if name not in ("NO_COLOR", "COLORTERM", "COLUMNS", "LINES")}
    process = subprocess.Popen([sys.executable, "-B", "-c", script, *arguments], stdin=theirs, stdout=theirs, stderr=theirs,
                               start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
                               env=kept | {"TERM": "xterm-256color", "PYTHONIOENCODING": "utf-8"} | environment)
    shown, resizes = b"", [*resizes]
    try:
        while select.select([ours], [], [], 0.2)[0] or process.poll() is None:
            if select.select([ours], [], [], 20)[0]:
                shown += os.read(ours, 65536)
            elif process.poll() is None:
                pytest.fail(f"The script waits after: {shown[-300:]!r}")
            if resizes and after.encode() in shown:
                until = time.monotonic() + 0.4
                while select.select([ours], [], [], max(until - time.monotonic(), 0))[0] and time.monotonic() < until:
                    shown += os.read(ours, 65536)
                columns, rows = resizes.pop(0)
                fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
            elif typed and after.encode() in shown:
                os.write(ours, typed)
                typed = b""
        same = termios.tcgetattr(theirs) == before
    finally:
        process.kill()
        process.wait()
        os.close(ours)
        os.close(theirs)
    return shown.decode(), same


@pytest.mark.parametrize("typed, enter, answer", [
    (b"\r", "open your workspace", "[]"),
    (b"\r2\r", "continue", "[1]"),  # Enter with nothing picked says so and waits.
    (b" \r", "continue", "[0]"),
    (b"\x1b[B\x1b[B \x1b[A \r", "continue", "[1, 2]"),
    (b"\x1bOA \r", "continue", "[6]"),  # Up from the first is the last. Some terminals send O.
    (b"1 2\r", "continue", "[0, 1]"),  # As in the list of numbers that a simple terminal asks for.
    (b"1,7\r", "continue", "[0, 6]"),
    (b"1, 4\r", "continue", "[0, 3]"),
    (b"1  4\r", "continue", "[0, 3]"),
    (b" 1 ,\t4 ; 6, \r", "continue", "[3, 5]"),  # The first Space picked job 1, and its number unpicked it.
    (b"1 4 1\r", "continue", "[0, 3]"),
    (b"14\r", "continue", "[0, 3]"),
    (b"1, 44\r", "continue", "[0]"),
    (b"1, 5\x7f4\r", "continue", "[0, 3]"),
    (b"1, \x1b[B \r", "continue", "[0, 1]"),
    (b"33\r5\r", "continue", "[4]"),
    (b"1 and 4\r\r", "continue", "[0, 1, 2, 3, 4, 5, 6]"),
    (b"a\r", "continue", "[0, 1, 2, 3, 4, 5, 6]"),
    (b"\x1b[3~4\r", "continue", "[3]"),  # Unknown special keys do nothing.
    (b"1q", "continue", "None"),
])
def test_keys_pick_jobs_and_the_terminal_is_given_back(typed, enter, answer):
    shown, same = in_terminal(PICK, enter, typed=typed)
    assert "can True" in shown and f"answer {answer}" in shown
    assert same and shown.count("\x1b[?25l") == shown.count("\x1b[?25h") == 1


@pytest.mark.parametrize("typed, enter, answer", [
    # Enter picks the line that somebody moved to, and the next one goes on.
    (b"1\x1b[B\r\r", "continue", "[0, 1]"), (b"\x1b[B\r\r", "open", "[1]"), (b"\x1b[B\x1b[A\r\r", "open", "[0]"),
    # On a picked line it goes on at once.
    (b"12\x1b[A\r", "continue", "[0, 1]"),
    # It adds nothing after a number, Space or a: the pointer only stands where the last pick was.
    (b"124\x7f\r", "continue", "[0, 1]"), (b"144\r", "continue", "[0]"), (b"1\x1b[B  \r", "continue", "[0]"),
    (b"\x1b[Baa\r", "open", "[]"), (b"\x1b[B11\r", "open", "[]"), (b"1j\r\r", "continue", "[0, 1]"),
    # Somebody who types numbers has not moved, so Enter with nothing picked adds nothing.
    (b"\r2\r", "continue", "[1]"), (b"\r", "open", "[]")])
def test_enter_picks_the_line_that_somebody_moved_to(typed, enter, answer):
    assert f"answer {answer}" in in_terminal(PICK, enter, typed=typed)[0]


def pages(shown):
    """What the list showed in the second screen, one text for each time that it was drawn."""
    inside = shown.partition("\x1b[?7l")[2].partition("\x1b[H\x1b[J")[0]
    return [re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", page) for page in inside.split("\x1b[H")[1:]]


def test_the_line_of_keys_says_what_enter_does_now():
    shown, _ = in_terminal(PICK, "open", typed=b"1\x1b[B\r\r", NO_COLOR="1")
    hints = [re.search(r"Enter ([a-z ]+?) ·", page)[1] for page in pages(shown)]
    assert hints == ["open", "continue", "pick this", "continue"]
    shown, _ = in_terminal(PICK, "continue", typed=b"x\r1\r", NO_COLOR="1")
    hints = [re.search(r"Enter ([a-z ]+?) ·", page)[1] for page in pages(shown) if "q stop" in page]
    assert hints == ["needs a pick", "check first", "continue"]


@pytest.mark.parametrize("columns, rows", [(40, 8), (45, 12), (60, 34), (100, 14), (100, 40)])
def test_the_list_is_drawn_again_for_a_window_of_another_size(columns, rows):
    script = PICK.replace("sys.argv[1])", "sys.argv[1], lambda: ui.banner('SPT', 'Toolchain', 'It checks. ' * 9))")
    shown, same = in_terminal(script, "continue", typed=b"\x1b[B\x1b[B\x1b[B\r\r", columns=80, rows=30,
                              resizes=[(50, 9), (columns, rows)], NO_COLOR="1")
    assert "answer [3]" in shown and same
    for page, (wide, high) in zip(pages(shown), [(80, 30), (50, 9), *[(columns, rows)] * 5]):
        lines = page.splitlines()
        # No line wraps or scrolls, so that nothing old stays. The pointer and all keys are always in view.
        assert len(lines) <= high and max(map(len, lines)) < wide
        assert sum("›" in line for line in lines) == 1 and "q stop" in page and "Enter" in page
        assert sum("Job" in line for line in lines) == min(7, high - (1 if wide > 60 else 2))
    assert "███" in pages(shown)[0] and "███" not in pages(shown)[1]
    assert ("███" in pages(shown)[-1]) is ((columns, rows) == (100, 40))
    # A size alone draws once, and what was picked stays in the first screen of the terminal.
    assert len(pages(shown)) == 7 and shown.partition("\x1b[?1049l")[2].count("Job") == 7


def test_a_line_that_wraps_when_the_window_gets_narrower_is_cleared():
    script = START + ("with ui.Progress('an-image') as progress:\n    progress.text = 'line of the work ' * 9\n"
                      "    __import__('time').sleep(1.5)\n")
    shown, _ = in_terminal(script, after="an-image", resizes=[(50, 30)], NO_COLOR="1")
    # The cursor waits at the start of the line, so that J clears it from there however it wrapped.
    frames = re.findall(r"\r(\x1b\[[KJ])([^\r\x1b]+)(?=\r)", shown)
    assert [clear for clear, _ in frames].count("\x1b[J") == 1
    assert max(len(text) for clear, text in frames) == 79 and len(frames[-1][1]) < 50
    assert len(re.findall(r"\r(?=\r\x1b\[[KJ]  \S)", shown)) >= 5


def test_what_is_out_of_view_above_the_list_is_said():
    above = "lambda: [ui.banner('SPT', 'Toolchain', 'It checks.'), ui.heading('THIS MACHINE'), ui.note('warn', 'jq'), ui.heading('What')]"
    script = PICK.replace("sys.argv[1])", f"sys.argv[1], {above})")
    shown, _ = in_terminal(script, "continue", typed=b"q", rows=40, resizes=[(80, 17), (80, 13), (80, 10)], NO_COLOR="1")
    # The banner goes first, and nobody has to hear that.
    assert [("There is more above" in page, "jq" in page) for page in pages(shown)] == [
        (False, True), (False, True), (True, False), (False, False)]


def test_a_window_that_is_far_too_small_does_not_end_the_list():
    shown, same = in_terminal(PICK, "continue", typed=b"\r2\r", resizes=[(12, 3), (3, 1), (80, 30)])
    assert "answer [1]" in shown and same


def test_ctrl_z_does_not_leave_the_shell_in_the_second_screen():
    # The key itself does nothing to a test's process, which has no shell to go back to. So ask the terminal.
    script = START + ("import termios\nwith ui.keys():\n    print('stops on', termios.tcgetattr(sys.stdin)[6][termios.VSUSP])\n"
                      "print('then on', termios.tcgetattr(sys.stdin)[6][termios.VSUSP])\n")
    shown, same = in_terminal(script)
    assert r"stops on b'\x00'" in shown and r"then on b'\x1a'" in shown and same


def test_the_terminal_wraps_lines_again_after_the_list():
    for typed in (b"q", b"\x03"):
        shown, _ = in_terminal(PICK, "continue", typed=typed)
        for on, off in (("\x1b[?1049h", "\x1b[?1049l"), ("\x1b[?7l", "\x1b[?7h")):
            assert shown.count(on) == shown.count(off) == 1 and shown.index(on) < shown.index(off)


@pytest.mark.parametrize("enter", ["continue", "open your workspace"])
@pytest.mark.parametrize("term", ["xterm", "linux"])
def test_the_line_of_keys_fits_in_the_narrowest_window_of_the_list(enter, term):
    shown, _ = in_terminal(PICK, enter, typed=b"q", after="Space pick", columns=72, TERM=term, NO_COLOR="1")
    assert "can True" in shown and "q stop" in shown


@pytest.mark.parametrize("typed, unknown, answer", [
    (b"1-4\r\r", "-", "[0, 3]"), (b"1, 9\r\r", "9", "[0]"), (b"1 x 4\r\r", "x", "[0, 3]"), (b"0\r2\r", "0", "[1]")])
def test_what_is_not_understood_is_said_before_going_on(typed, unknown, answer):
    shown, _ = in_terminal(PICK, "continue", typed=typed)
    assert f"Not understood: {unknown} " in shown and f"answer {answer}" in shown


def test_ctrl_c_in_the_list_stops_and_gives_the_terminal_back():
    shown, same = in_terminal(PICK, "continue", typed=b"\x03")
    assert "KeyboardInterrupt" in shown and "answer" not in shown
    assert same and shown.rindex("\x1b[?25h") > shown.rindex("\x1b[?25l")


@pytest.mark.parametrize("settings", [{"rows": 7}, {"columns": 39}, {"TERM": "dumb"}])
def test_a_terminal_that_cannot_show_the_list_asks_for_numbers(settings):
    shown, _ = in_terminal(START + "print('can', ui.can_pick(7))", **settings)
    assert "can False" in shown


ALL = START + """
ui.banner("SPT", "Security Platform Toolchain", "It checks this machine and asks what you want to do.")
ui.heading("SETUP REVIEW", 3, 5)
ui.box([("Jobs", ["Build and test", "Fuzz " * 30]), ("", "More"), ("Load", "an-image " * 30), ("Agents", "/a/long/folder" * 20)])
with ui.Progress("an-image") as progress:
    progress.text = "\\x1b[31mline\\x1b[2J of the work" * 20
    __import__("time").sleep(0.3)
progress.result(True)
print(ui.markdown("### Head\\n" + "word " * 60 + "`name`\\n    code"))
"""


@pytest.mark.parametrize("columns", [40, 60, 80, 200])
@pytest.mark.parametrize("term", ["xterm-256color", "xterm", "linux"])
def test_nothing_is_wider_than_the_terminal(columns, term):
    shown, _ = in_terminal(ALL, columns=columns, rows=40, TERM=term)
    # The work's own control codes never reach the terminal.
    assert "\x1b[2J" not in shown
    plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", shown).replace("\r", "\n")
    assert max(map(len, plain.splitlines())) < columns
    assert ("38;5" in shown) is (term == "xterm-256color")
    assert shown.isascii() is (term == "linux")


BOX = START + ("ui.box([('Jobs', ['Build', 'Fuzz ' * 20]), ('Load', 'image ' * 20), ('Server', 'Searches'), ('', 'http://localhost')])\n")


def rows_of(columns):
    shown, _ = in_terminal(BOX, columns=columns, NO_COLOR="1")
    return [line.strip().strip("│").rstrip() for line in shown.replace("\r", "").splitlines() if "─" not in line]


def test_a_new_row_a_list_and_a_line_that_continues_look_different():
    rows = rows_of(60)
    column = rows[0].index("•")
    assert rows[0].split() == ["Jobs", "•", "Build"] and rows[1][column:].startswith("• Fuzz")
    # What continues is further in, and an empty line comes before each label but not before a row without one.
    assert rows[2][:column + 2].strip() == "" and rows[2].strip().startswith("Fuzz")
    load, server = (next(n for n, line in enumerate(rows) if line.strip().startswith(name)) for name in ("Load", "Server"))
    assert rows[load - 1] == rows[server - 1] == "" and rows.count("") == 2
    assert rows[load + 1].index("image") == column + 2 and rows[server + 1].strip() == "http://localhost"


def test_a_path_that_just_fits_stays_whole():
    path = "/" + "p" * 41
    shown, _ = in_terminal(START + f"ui.box([('Agents', 'may read {path}')])", columns=57, NO_COLOR="1")
    assert path in shown
    # A longer one is cut anyway, so what follows is still further in than a new row.
    shown, _ = in_terminal(START + "ui.box([('Agents', '/' + 'p' * 60 + ' and more')])", columns=57, NO_COLOR="1")
    assert re.search(r"│ {11}p+ and more", shown)


def test_a_box_in_a_narrow_window_has_each_label_on_its_own_line():
    rows = rows_of(34)
    assert rows[:2] == ["Jobs", "• Build"] and "" in rows and "Server" in rows


def test_no_color_keeps_the_layout_without_colors():
    shown, _ = in_terminal(ALL, NO_COLOR="1")
    assert "╭" in shown and "`name`" in shown and not re.search(r"\x1b\[[0-9;]*m", shown)


def test_what_was_typed_before_a_question_is_forgotten():
    script = START + ("import time; print('type now', flush=True); time.sleep(1); ui.forget_typed()\n"
                      "import select; print('left', len(select.select([sys.stdin], [], [], 0)[0]))")
    assert "left 0" in in_terminal(script, typed=b"early\n\n", after="type now")[0]
    assert "left 1" in in_terminal(script.replace("ui.forget_typed()", ""), typed=b"early\n\n", after="type now")[0]


def test_output_to_a_file_has_no_control_codes():
    done = subprocess.run([sys.executable, "-B", "-c", START + "with ui.Progress('an-image') as p: pass\np.result(False, 'See log')\n"
                           "print(ui.paint('text', 'bad'), ui.markdown('`name`'))"], capture_output=True, text=True, check=True,
                          env=os.environ | {"TERM": "xterm-256color"})
    assert done.stdout == f"  {'an-image':<24} running ... FAILED, 0 s. See log\ntext `name`\n"


def test_a_command_to_copy_stays_whole_below_its_sentence():
    command = "sudo dnf install " + "a-package " * 12 + "last"
    shown, _ = in_terminal(START + f"ui.note('warn', 'word ' * 30 + 'To add it:\\n    {command}\\n' + 'after ' * 30)", NO_COLOR="1")
    lines = shown.replace("\r", "").splitlines()
    assert f"    {command}" in lines and shown.count("after") == 30 and max(len(line) for line in lines if command not in line) < 80
