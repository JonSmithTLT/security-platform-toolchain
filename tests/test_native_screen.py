"""What a person sees of a job in native-rocky8: the result from its files, and the steps in a terminal."""

import contextlib
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("the image runs on Linux", allow_module_level=True)
import fcntl
import pty
import termios

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "commands"))
import native_screen  # noqa: E402
import result_screen  # noqa: E402

COPY = "/tmp/native-ab_12xyz/src/"
RAW = "results/native-ci/raw/"
ANALYSIS = {"sources_total": 13, "clang_tidy": "ran", "clang_tidy_diagnostics": 0, "completeness": "complete",
            "cppcheck_files_without_flags": 0, "compile_commands": "present", "cppcheck": "ran"}
COVERAGE = {"lines_hit": 49, "lines_total": 69, "files": 2, "objects_never_run": 0, "sources_not_found": 0, "folders_not_read": 0}


@pytest.fixture
def show(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setenv("TERM", "xterm")

    def run(status, stage, message="", log="", files=(), mode="preset", details=None, **report):
        """The lines that a person sees of this job, with one space between words."""
        (tmp_path / "logs").mkdir(exist_ok=True)
        (tmp_path / "logs/native-ci.log").write_text(log, encoding="utf-8")
        (tmp_path / RAW).mkdir(parents=True, exist_ok=True)
        for name, text in dict(files).items():
            (tmp_path / RAW / name).write_text(text, encoding="utf-8")
        report = {"status": status, "stage": stage, "message": message, "duration_seconds": 65, "metadata": {"mode": mode},
                  "exit_code": 0 if status == "success" else 1} | report
        native_screen.show(report, details or {}, tmp_path, "the plain summary")
        shown = capsys.readouterr().err
        assert max(map(len, shown.replace(str(tmp_path), "").splitlines())) < 100
        return re.sub(r"[ ]+", " ", shown)

    return run


def counts(passed=0, failed=0, skipped=0):
    return {"passed": passed, "failed": failed, "skipped": skipped, "executed": passed + failed}


def junit(**outputs):
    return "<testsuite>" + "".join(f'<testcase name="{name}" status="fail"><failure message=""/><system-out>{text}</system-out></testcase>'
                                   for name, text in outputs.items()) + '<testcase name="fine" status="run"/></testsuite>'


def test_all_tests_passed(show):
    assert "ALL 1,200 TESTS PASSED 3 skipped, after 1:05" in show("success", "test", tests=counts(1200, 0, 3))
    shown = show("success", "test", tests=counts(1))
    assert "THE TEST PASSED after 1:05" in shown and "logs/" not in shown


def test_failed_tests_say_why(show):
    long = "\n".join([*(f"line {number}" for number in range(50)), f"{COPY}tests/run.c:20: expected 4, got 3", *["done"] * 9])
    shown = show("failure", "test", files={"ctest.xml": junit(copy=long, quiet="", short=f"{COPY}a.c:3: no")}, tests=counts(1, 3))
    assert "3 OF 4 TESTS FAILED built without errors" in shown and "logs/native-ci.log" in shown
    assert " copy\n │ tests/run.c:20: expected 4, got 3\n\n" in shown
    assert " quiet\n │ It printed nothing.\n" in shown and " short\n │ a.c:3: no\n" in shown and "fine" not in shown


def test_more_failed_tests_than_fit(show):
    shown = show("failure", "test", files={"ctest.xml": junit(**{f"t{number}": "x" for number in range(9)})}, tests=counts(1, 9))
    assert " t7\n" in shown and " t8\n" not in shown and "and 1 more test that failed" in shown


def test_errors_of_a_build(show):
    log = f"""--- build ---
{COPY}old.c:1:1: error: from before
--- build ---
[1/9] Building C object a.o
FAILED: a.o
{COPY}src/a.c:2:10: fatal error: cjson/cJSON.h: No such file or directory
{COPY}src/b.cpp:3:32: error: ‘struct s’ has no member named ‘b’
{COPY}src/b.cpp:3:32: error: ‘struct s’ has no member named ‘b’
{COPY}src/b.cpp:4:2: warning: not this one
{COPY}src/link.c:7: undefined reference to `gone'
x.o:(.data+0x8): undefined reference to `table'
ld.lld: error: undefined symbol: lost(int)
ninja: build stopped: subcommand failed.
build failed, see logs/native-ci.log
"""
    shown = show("failure", "build", log=log)
    assert "BUILD FAILED 5 errors in 5 files" in shown
    assert "› src/a.c:2 cjson/cJSON.h: No such file or directory\n" in shown
    assert shown.count("has no member") == 1 and "warning" not in shown and "from before" not in shown
    assert "› src/link.c:7 undefined reference to `gone'\n" in shown and "undefined symbol: lost(int)" in shown


def test_a_build_that_fails_in_another_way_shows_its_last_lines(show):
    shown = show("failure", "build", log="--- build ---\nninja: error: 'x.c', needed by 'x', missing\nbuild failed, see logs/native-ci.log\n")
    assert "BUILD FAILED" in shown and "• ninja: error: 'x.c', needed by 'x', missing\n" in shown and "see logs" not in shown


def test_reading_a_log_takes_no_time_that_someone_notices(show):
    started = time.monotonic()
    show("failure", "build", log="--- build ---\n" + "a:(b\n" * 600_000 + "x" * 900_000 + "\nlast\nbuild failed\n")
    show("failure", "configure", log="--- configure ---\n" + (" " * 500_000 + "\n") * 3 + "CMake Error: x\n" + " " * 500_000)
    show("failure", "build", log="--- build ---\n" + "a:1:1:" * 300_000)
    assert time.monotonic() - started < 10


def test_linkers_that_name_a_line_and_a_section(show):
    shown = show("failure", "build", log=f"--- build ---\n{COPY}vt.cpp:4:(.text+0x51): undefined reference to `vtable for A'\nx\n")
    assert "1 error in 1 file" in shown and "› vt.cpp:4 undefined reference to `vtable for A'" in shown


def test_the_line_that_says_why_comes_before_lines_that_look_like_it(show):
    text = "\n".join([*(f"expected handshake {number}: ok" for number in range(9)), "x.c:9: FAILED: want 3 got 4"])
    shown = show("failure", "test", files={"ctest.xml": junit(a=text)}, tests=counts(1, 1))
    assert " a\n │ x.c:9: FAILED: want 3 got 4\n\n" in shown
    text = "\n".join([*(f"[ RUN      ] {number}" for number in range(9)), "a.cc:12: Failure", "Expected equality of these values:", "  sum(1, 2)",
                      "    Which is: 4", "  3", "[  FAILED  ] Sum.Two (0 ms)", "[  PASSED  ] 8 tests.", " 1 FAILED TEST"])
    shown = show("failure", "test", files={"ctest.xml": junit(a=text)}, tests=counts(1, 1))
    assert " │ a.cc:12: Failure\n │ Expected equality of these values:\n │ sum(1, 2)\n │ Which is: 4\n │ 3\n\n" in shown
    text = "\n".join(["filler"] * 9 + ["[This part of the test output was removed since it exceeds the threshold of 1024 bytes.]"])
    shown = show("failure", "test", files={"ctest.xml": junit(a=text)}, tests=counts(1, 1))
    assert "This is not all that it printed. The log has the end." in shown


def test_tests_that_ctest_could_not_start(show):
    shown = show("failure", "test", log="--- test ---\nUnable to find executable: gone\nErrors while running CTest\ntest failed\n", tests=counts(1, 0, 1))
    assert "CTEST FAILED 1 passed, 1 did not run" in shown and "Unable to find executable: gone" in shown


    log = "--- test ---\nUnable to find executable: gone\nErrors while running CTest\ntest failed\n"
    assert "Unable to find executable: gone" in show("error", "test", "no tests executed", log=log, tests=counts(0, 0, 1))
    shown = show("failure", "test", files={"ctest.xml": junit(a="x")}, tests=counts(0, 1, 1))
    assert "1 OF 1 TEST FAILED 1 more did not run" in shown


def test_an_unexpected_number_of_tests(show):
    assert "WRONG NUMBER OF TESTS 12 tests passed" in show("error", "test", "expected 3 tests, ran 12", tests=counts(12))


def test_an_analysis_of_nothing_is_not_clean(show):
    shown = show("success", "analysis", mode="analyze-source", analysis=ANALYSIS | {"sources_total": 0, "clang_tidy": "skipped_no_sources",
                                                                          "clang_tidy_diagnostics": 0, "completeness": "partial"})
    assert "NOTHING TO CHECK 0 files checked" in shown and "NO FINDINGS" not in shown


def test_files_that_cppcheck_knows_less_about(show):
    shown = show("success", "analysis", mode="analyze-source", analysis=ANALYSIS | {
        "completeness": "partial", "cppcheck_files_without_flags": 2,
        "cppcheck_not_in_full": [{"file": "a.c", "line": 3, "rule_id": "syntaxError"}]})
    assert "cppcheck read 2 files without compile flags" in shown and "cppcheck gave up in 1 file: a.c." in shown
    shown = show("error", "analysis", "stopped", mode="analyze-source", analysis=ANALYSIS | {"cppcheck": "timeout", "cppcheck_files_without_flags": 2})
    assert "without compile flags" not in shown  # They may never have been read.


def test_a_file_that_clang_tidy_failed_in_is_there_once(show):
    failed = ANALYSIS | {"clang_tidy": "timeout", "clang_tidy_failed": [{"file": "a.c", "reason": "'x.h' file not found"}]}
    assert "clang-tidy failed in 1 file: a.c." in show("error", "analysis", "the time limit of 3 s stopped it", mode="analyze-source", analysis=failed)
    shown = show("error", "analysis", "clang-tidy failed with exit code 1 in 1 file: a.c", mode="analyze-source", analysis=failed)
    assert shown.count("1 file: a.c") == 1


def test_percent_never_rounds_up():
    assert [native_screen.percent(*of) for of in ((57, 100), (999, 1000), (9999, 10000), (3, 3), (0, 7))] == ["57.0", "99.9", "99.9", "100.0", "0.0"]


def test_errors_of_cmake(show):
    shown = show("failure", "configure", log="""--- configure ---
-- Detecting
CMake Error at sub/CMakeLists.txt:4 (find_package):
  By not providing it

  CMake did not find one.


-- Configuring incomplete, errors occurred!
configure failed, see logs/native-ci.log
""")
    assert "CMAKE FAILED nothing was built" in shown
    assert " sub/CMakeLists.txt:4\n │ By not providing it\n │ CMake did not find one.\n\n" in shown
    shown = show("failure", "configure", log=f"""--- configure ---
CMake Error: No such preset in {COPY[:-1]}: "nosuch"
Available configure presets:

  "debug"
  "asan" - With a name
configure failed, see logs/native-ci.log
""")
    assert ' CMake\n │ No such preset in the project: "nosuch"\n' in shown and "Presets debug, asan\n" in shown


def test_a_step_without_a_result_and_a_stop(show):
    shown = show("error", "coverage", "no .gcda files", tests=counts(2))
    assert "NO COVERAGE 2 tests passed" in shown and "✗ no .gcda files" in shown
    shown = show("error", "test", "the job was asked to end in the step test", exit_code=130)
    assert "STOPPED after 1:05" in shown and "! the job was asked to end in the step test" in shown


FINDINGS = [{"severity": "low", "message": "Slow", "location": {"file": "a.c", "line_start": 1}},
            {"severity": "high", "message": "Memory leak: n", "location": {"file": "src/session.c", "line_start": 5}},
            {"severity": "info", "message": "No place"}]


def test_findings_of_the_analysis(show):
    tidy = f"{COPY}a.c:1:2: warning: one [cert-err33-c]\n{COPY}a.c:2:2: warning: two [cert-err33-c,x-y]\n"
    shown = show("success", "analysis", mode="analyze-source", files={"clang-tidy.txt": tidy}, details={"findings": FINDINGS},
                 analysis=ANALYSIS | {"clang_tidy_diagnostics": 2, "clang_tidy_not_in_full": [{"file": "bad.c", "reason": "no"}]})
    assert "5 FINDINGS 13 files checked" in shown
    assert re.search(r"High 1 █+\n +Low 1 █+\n +Info 1 █+\n", shown)
    assert shown.index("src/session.c:5 Memory leak: n") < shown.index("a.c:1 Slow") < shown.index("No place")
    assert "Also 2 warnings of clang-tidy, all of them cert-err33-c (2)." in shown
    assert "clang-tidy could not read 1 file outside compile_commands.json: bad.c." in shown
    shown = show("success", "analysis", mode="analyze-source", analysis=ANALYSIS | {"clang_tidy": "skipped_missing_compile_commands"})
    assert "NO FINDINGS 13 files checked by cppcheck only" in shown and "clang-tidy did not run" in shown


def test_coverage(show):
    files = [{"path": "src/a.c", "lines_hit": 1, "lines_missed": 2, "lines_total": 3}, {"path": "b.c", "lines_hit": 48, "lines_missed": 18, "lines_total": 66},
             {"path": "all.c", "lines_hit": 9, "lines_missed": 0, "lines_total": 9}]
    shown = show("success", "coverage", mode="collect-coverage", files={"coverage.json": json.dumps({"files": files})},
                 coverage=COVERAGE | {"objects_never_run": 2})
    assert "71.0 % OF THE LINES RAN 2 files" in shown and "49 of 69 lines ran, in 2 files" in shown
    assert shown.index("b.c 18 of 66") < shown.index("src/a.c 2 of 3") and "all.c" not in shown
    assert "2 files were compiled for coverage and never ran, so they are not in these numbers." in shown


def test_a_result_that_cannot_be_drawn_says_the_plain_summary(show):
    shown = show("failure", "test", files={"ctest.xml": "<broken"}, tests=counts(1, 1))
    assert "This screen could not show the result (ParseError)" in shown and "the plain summary" in shown


STEPS = """import sys, time
sys.path[:0] = sys.argv[1:3]
import native_screen as s
assert s.wanted()
from pathlib import Path
log = Path(sys.argv[3]); log.write_text("[1/9] old\\n")
with s.Screen("preset", "Preset debug") as says:
    says.start()
    says.plan("Build", "Test", "Later")
    says.begin("Step 1 of 2", log, name="Build")
    with log.open("a") as stream: stream.write("[3/16] Building\\n")
    time.sleep(1)
    with log.open("a") as stream: stream.write("[16/16] Linking\\n")
    says.begin("Step 2 of 2", name="Test")
    # In short pieces: a signal in the moment before Python sleeps is only seen when the sleep ends.
    if sys.argv[4] == "stop":
        for _ in range(200): time.sleep(0.1)
    says.came_of("1 failed", good=False)
"""


@pytest.mark.parametrize("how", ["end", "stop"])
def test_steps_in_a_terminal(tmp_path, how):
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
    process = subprocess.Popen([sys.executable, "-c", STEPS, str(ROOT / "commands"), str(ROOT / "common"), str(tmp_path / "log"), how],
                               stdout=theirs, stderr=theirs, env=os.environ | {"TERM": "xterm-256color", "PYTHONIOENCODING": "utf-8"})
    os.close(theirs)
    data, end = b"", time.monotonic() + 15
    while time.monotonic() < end:
        if select.select([ours], [], [], 0.2)[0]:
            try:
                data += os.read(ours, 65536)
            except OSError:  # The terminal has closed.
                break
        if how == "stop" and "16 of 16".encode() in data:
            process.send_signal(signal.SIGINT)
            how = "stopped"
    process.wait(10)
    os.close(ours)
    shown = data.decode()
    assert "SPT · Build and Test\x07" in shown and shown.count("\x1b[?25l") == shown.count("\x1b[?25h") == 1
    plain = re.sub(r"[ ]+", " ", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", shown))
    assert "BUILD AND TEST" in plain and "Preset debug" in plain
    assert "3 of 16" in plain and "of 9" not in plain and "· Test\r\n · Later" in plain
    assert "✓ Build 16 of 16" in plain
    assert "✗ Test 1 failed" in plain if how == "end" else "✗ Test" in plain


def full_terminal():
    """A terminal that nobody reads, so full that it takes no more."""
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 100, 0, 0))
    os.set_blocking(theirs, False)
    for _ in range(5):  # The kernel moves it on a moment later, and then there is room again.
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(theirs, b".")
        time.sleep(0.05)
    os.set_blocking(theirs, True)
    return ours, theirs


def read_all(ours):
    data = b""
    with contextlib.suppress(OSError):  # The terminal has closed.
        while select.select([ours], [], [], 10)[0]:
            data += os.read(ours, 65536)
    return data.decode()


def test_a_terminal_that_nobody_reads_does_not_hold_up_the_job(tmp_path):
    ours, theirs = full_terminal()
    done = tmp_path / "done"
    steps = STEPS + "Path(sys.argv[5]).write_text('the report')\ns.SCREEN.finish()\ns.out('THE RESULT')\n"
    process = subprocess.Popen([sys.executable, "-c", steps, str(ROOT / "commands"), str(ROOT / "common"), str(tmp_path / "log"), "end", str(done)],
                               stdout=theirs, stderr=theirs, env=os.environ | {"TERM": "xterm-256color", "PYTHONIOENCODING": "utf-8"})
    os.close(theirs)
    try:
        end = time.monotonic() + 15
        while not done.is_file() and time.monotonic() < end:
            time.sleep(0.05)
        assert done.is_file() and process.poll() is None
        shown = read_all(ours)
        assert process.wait(10) == 0
    finally:
        process.kill()
        process.wait()
        os.close(ours)
    # Someone reads it again: the steps and the result are there, and the pictures in between are not.
    assert shown.index("BUILD AND TEST") < shown.index("16 of 16") < shown.index("1 failed") < shown.index("THE RESULT")
    assert shown.count("Preset debug") == 1 and "3 of 16" not in shown


def test_a_long_step_is_drawn_less_often(monkeypatch):
    clock, pictures = [1000.0], []
    monkeypatch.setattr(result_screen.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(result_screen.ui, "size_known", lambda stream=None: True)
    monkeypatch.setattr(result_screen.SCREEN, "draw", pictures.append, raising=False)
    monkeypatch.setattr(result_screen, "out", lambda *_, **__: None)
    progress = result_screen.Progress()
    progress.begin("Build")
    counts = []
    for until in (60, 3600, 7200):
        before = len(pictures)
        while clock[0] < 1000 + until:
            progress.draw()
            clock[0] += 0.1
        counts.append(len(pictures) - before)
    assert 590 <= counts[0] <= 610 and 3000 <= counts[1] <= 3600 and 650 <= counts[2] <= 730
    before = len(pictures)
    progress.begin("Test")
    progress.draw()
    assert len(pictures) == before + 1
    # A new step is lively again, however long the ones before it took.
    for _ in range(100):
        clock[0] += 0.1
        progress.draw()
    assert len(pictures) == before + 101


LINES = """import sys
sys.path[:0] = sys.argv[1:3]
import result_screen as r
r.SCREEN.start()
"""


def lines_of(code, **options):
    return subprocess.run([sys.executable, "-c", LINES + code, str(ROOT / "commands"), str(ROOT / "common")], capture_output=True, text=True,
                          timeout=60, check=False, env=os.environ | {"PYTHONIOENCODING": "utf-8"} | options)


def test_an_unexpected_error_comes_after_the_lines():
    run = lines_of("r.out('x' * 5_000_000)\nraise TypeError('odd')")
    lines = run.stderr.splitlines()
    assert run.returncode == 1 and lines[0] == "x" * 5_000_000
    assert lines[1].startswith("Traceback") and lines[-1] == "TypeError: odd"


def test_an_error_of_the_job_itself_comes_after_the_lines():
    code = """
import native_ci
def run(*_):
    r.out("x" * 5_000_000)
    raise ValueError("odd")
native_ci.run = run
sys.exit(native_ci.main(["debug"]))"""
    run = lines_of(code, JOB_ID="1")
    assert run.returncode == 1 and run.stderr == "x" * 5_000_000 + "\nnative-ci: odd\n"


def test_a_sign_that_the_terminal_does_not_know():
    assert lines_of('r.out("a line \\u00e9"); r.SCREEN.finish()', PYTHONIOENCODING="ascii:backslashreplace").stderr == "a line \\xe9\n"


def test_an_empty_line_does_not_end_the_writing():
    code = """
import time
r.SCREEN.write("a line\\n"); time.sleep(0.3)
r.SCREEN.write(""); time.sleep(0.3)
r.SCREEN.write("another\\n"); time.sleep(0.3)
print(r.SCREEN.thread.is_alive(), r.SCREEN.busy()); r.SCREEN.ask("the last"); r.SCREEN.finish()"""
    run = lines_of(code)
    assert run.stdout == "True False\n" and run.stderr == "a line\nanother\nthe last"


def test_a_command_without_stderr_still_works():
    run = subprocess.run(["bash", "-c", 'exec "$@" 2>&-', "-", sys.executable, "-c", LINES + "r.SCREEN.finish(); print('works')",
                          str(ROOT / "commands"), str(ROOT / "common")], capture_output=True, text=True, timeout=60, check=False)
    assert run.stdout == "works\n"


def test_without_room_for_a_thread_the_lines_still_come():
    code = """
r.SCREEN.finish()
def no(self): raise RuntimeError("can't start new thread")
r.threading.Thread.start = no
r.SCREEN.start(); r.out("a line"); r.SCREEN.finish()
import native_screen
with native_screen.Screen("preset", "Preset debug") as says:
    says.start(); says.begin("Step 1 of 1", name="Build"); says.came_of("9 of 9")
    says.close(True)
native_screen.SCREEN.finish()"""
    run = lines_of(code, TERM="xterm")
    assert run.returncode == 0 and run.stderr.startswith("a line\n") and re.search(r"Build +(\x1b\S+)?9 of 9", run.stderr), run.stderr


@pytest.mark.parametrize("during", ["r.SCREEN.write('x')", "r.SCREEN.write('x'); r.SCREEN.finish(); on = False; break"])
def test_a_stop_at_any_moment_leaves_the_lines_free(during):
    code = """
import random, signal, time
class Stop(Exception): pass
def stop(*_):
    # Once in each round: the timer of the round before can still go off in this one.
    global on
    if on:
        on = False
        raise Stop
signal.signal(signal.SIGALRM, stop)
stops, end = 0, time.monotonic() + 3
import faulthandler; faulthandler.dump_traceback_later(20, exit=True)
while time.monotonic() < end:
    # Python can run the handler a little after the signal, so also after the code that it was for.
    on = True
    try:
        signal.setitimer(signal.ITIMER_REAL, random.uniform(0.00002, 0.0004))
        while True: DURING
    except Stop: stops += 1
    on = False
    # The next call after a stop finds nothing broken by it.
    if stops % 20 == 0 or r.SCREEN.thread is None: r.SCREEN.finish(); r.SCREEN.start()
r.out("\\nthe end"); r.SCREEN.finish(); print(stops)""".replace("DURING", during)
    run = lines_of(code)
    assert run.returncode == 0 and run.stderr.endswith("\nthe end\n") and int(run.stdout) > 100


def test_a_stop_in_the_middle_of_waking_the_thread():
    """Python's notify() wakes it and then takes it off a list. A stop between the two loses the next one."""
    code = """
import faulthandler, threading, time
faulthandler.dump_traceback_later(20, exit=True)
class Stop(Exception): pass
class Waiters(type(r.SCREEN.change._waiters)):
    def remove(self, waiter): raise Stop
time.sleep(0.2)
r.SCREEN.change._waiters = Waiters(r.SCREEN.change._waiters)
try: r.SCREEN.write("a line\\n")
except Stop: print("stopped")
time.sleep(0.2)
r.SCREEN.change._waiters = type(r.SCREEN.change._waiters).__mro__[1](r.SCREEN.change._waiters)
r.SCREEN.finish()"""
    run = lines_of(code)
    assert (run.returncode, run.stdout, run.stderr) == (0, "stopped\n", "a line\n")


def test_a_line_after_a_stop_during_the_last_wait():
    """The thread has ended then, so the next finish() writes the line."""
    code = """
import time
with r.SCREEN.lock: r.SCREEN.ending = True; r.SCREEN.change.notify()
time.sleep(0.3)
r.out("late"); r.SCREEN.finish(); r.out("after")"""
    assert lines_of(code).stderr == "late\nafter\n"
