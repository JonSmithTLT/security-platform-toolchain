"""Offline tests for the signals of a target container that lives: lines of its log, and its thread count.

commands/qa_protocol_signals.py reads them on the host. commands/qa_protocol_findings.py decides what they mean.
"""

from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import time
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol  # noqa: E402
import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_handshake as handshake  # noqa: E402
import qa_protocol_signals as qps  # noqa: E402

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX files and processes")

DAY = "2026-12-22T10:"


def at(seconds):
    """A time of the test day, as the engine writes it."""
    return f"{DAY}{int(seconds) // 60:02d}:{int(seconds) % 60:02d}.{round(seconds % 1 * 1e9):09d}Z"


ZERO = qpf.seconds_of(at(0))


def plan(*texts, file=None, off=()):
    return qps.Plan(list(texts), file, list(off))


# --------------------------------------------------------------------------------------------------
# Which lines count, and for which name.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name, text", [(name, text) for name, group in qps.TEXTS for text in group])
def test_each_exact_text_has_its_name(name, text):
    line = b"srv: " + text + b" x"
    assert plan().can_match(line) and plan().name_of(line) == name
    # Upper and lower case count.
    assert plan().name_of(line.swapcase()) in ("", *qpf.WORD_NAMES)


@pytest.mark.parametrize("name, word", [(name, word) for name, group in qps.WORDS for word in group])
def test_a_bare_word_counts_only_as_a_whole_word_in_any_case(name, word):
    for line in (word, word.upper() + b": x", b"[" + word.title() + b"]", b"a_b " + word + b"."):
        assert plan().can_match(line) and plan().name_of(line) == name
    for line in (b"x" + word, word + b"x", b"run_" + word, word + b"_x", word + b"2"):
        assert plan().name_of(line) == ""


def test_the_word_names_are_those_of_the_findings():
    assert tuple(name for name, _ in qps.WORDS) == qpf.WORD_NAMES


def test_a_line_counts_once_for_the_exact_text_first():
    line = b"fatal: free(): invalid pointer, Assertion `x' failed, my own words"
    assert plan("mine=my own words").name_of(line) == "assertion-failed"
    assert plan("mine=my own words", off=["assertion-failed", "heap-corruption"]).name_of(line) == "mine"
    assert plan(off=["assertion-failed", "heap-corruption", "word-assert"]).name_of(line) == "word-fatal"


def test_an_ordinary_error_has_no_name():
    for line in (b"error: bad request", b"connection failed", b"run_fatal_x", b"\xff\xfe\x00", b""):
        assert plan().name_of(line) == "" and (line == b"run_fatal_x" or not plan().can_match(line))


@pytest.mark.parametrize("texts, file, off, said", [
    (["x"], None, [], "NAME=TEXT"), (["Big=text"], None, [], "NAME=TEXT"), (["a" * 33 + "=text"], None, [], "NAME=TEXT"),
    (["a--b=text"], None, [], "NAME=TEXT"), (["mine=abc"], None, [], "4 to 200 bytes"), (["mine=" + "x" * 201], None, [], "4 to 200 bytes"),
    (["mine=ab\ncd"], None, [], "one line"), (["word-fatal=text"], None, [], "used already"), (["threads=text"], None, [], "used already"),
    (["mine=text", "mine=more"], None, [], "used already"), ([f"n{n}=text" for n in range(21)], None, [], "at most 20"),
    ([], "log.txt", [], "absolute path"), ([], "/var/log/", [], "absolute path"), ([], None, ["nothing"], "unknown name nothing"),
    ([], "/x", ["log"], "leaves nothing"), (["mine=text"], None, ["log"], "leaves nothing"),
])
def test_wrong_options_are_named(texts, file, off, said):
    assert said in qps.options_error(texts, file, off)


def test_right_options_and_what_a_resume_must_have_the_same():
    assert qps.options_error(["mine=text=1", "b2=ünf"], "/var/log/a b.log", ["threads", "word-fatal"]) == ""
    different = [plan(), plan("mine=text"), plan("mine=other"), plan(file="/a"), plan(off=["threads"]), plan(off=["log"]), plan(off=["word-fatal"])]
    assert len({item.sha256 for item in different}) == len(different) and plan().sha256 == plan().sha256


# --------------------------------------------------------------------------------------------------
# From bytes to lines.
# --------------------------------------------------------------------------------------------------


class Marks(list):
    def __call__(self, source, name, since, until, before, line):
        self.append((name, since, until, before, line))


def test_a_text_across_two_chunks_is_found_once_with_its_own_time():
    data = b"".join(f"{at(n)} line {n}\n".encode() for n in range(5)) + f"{at(7)} got SIGNAL abort now\n{at(8)} after\n".encode()
    for cut in range(1, len(data)):
        marks = Marks()
        lines = qps._Lines(plan(), "output", True, marks)
        lines.feed(data[:cut])
        lines.feed(data[cut:])
        lines.end()
        (name, since, until, before, line), = marks
        assert (name, since, until, line) == ("word-abort", at(7), at(7), b"got SIGNAL abort now") and lines.last == at(8)
        assert b"line 4" in before


def test_a_last_line_without_a_newline_counts_and_the_clients_own_words_do_not():
    marks = Marks()
    lines = qps._Lines(plan(), "output", True, marks)
    lines.feed(b"error from daemon: fatal\n" + f"{at(1)} fatal".encode())
    assert marks == []
    lines.end()
    assert [mark[:2] for mark in marks] == [("word-fatal", at(1))]


def test_lines_that_were_read_before_are_skipped():
    marks = Marks()
    lines = qps._Lines(plan(), "output", True, marks)
    lines.feed(f"{at(1)} fatal a\n{at(2)} fatal b\n{at(3)} fatal c\n".encode(), skip_to=at(2))
    assert [mark[4] for mark in marks] == [b"fatal c"]


def test_an_endless_line_takes_no_more_than_its_limit():
    marks = Marks()
    lines = qps._Lines(plan(), "file", False, marks)
    lines.feed(b"fatal ", "a", "b")
    for _ in range(40):
        lines.feed(b"x" * qps.READ_BYTES, "a", "b")
        assert len(lines._open) <= qps.OPEN_LINE_BYTES
    lines.feed(b"\nfatal two\n", "c", "d")
    assert [(mark[0], len(mark[4])) for mark in marks] == [("word-fatal", qps.LINE_BYTES), ("word-fatal", 9)]


# --------------------------------------------------------------------------------------------------
# One start of a target, with a small program for docker.
# --------------------------------------------------------------------------------------------------


@pytest.fixture
def docker(tmp_path, monkeypatch):
    """docker.py(body): the program that stands in for docker. It has args, HOME and stamp(n)."""
    home = tmp_path / "docker"
    (home / "bin").mkdir(parents=True)

    def make(body):
        (home / "docker.py").write_text(
            f"import io, os, signal, sys, tarfile, time\nfrom pathlib import Path\nHOME = Path({str(home)!r})\nargs = sys.argv[1:]\n"
            f"def stamp(n):\n    return f'{DAY}{{n // 60:02d}}:{{n % 60:02d}}.{{0:09d}}Z'\n"
            "def ended():\n    return (HOME / 'ended').exists()\n"
            "def say(text):\n    sys.stdout.write(text)\n    sys.stdout.flush()\n" + body, encoding="utf-8")
        shim = home / "bin/docker"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{home}/docker.py" "$@"\n', encoding="utf-8")
        shim.chmod(0o700)

    monkeypatch.setenv("PATH", f"{home / 'bin'}:{os.environ['PATH']}")
    make.home = home
    return make


def until(ready):
    deadline = time.monotonic() + 20
    while not ready():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def whole_start(docker, signals, ready):
    signals.before_start()
    signals.started()
    until(ready)
    (docker.home / "ended").touch()
    signals.finish()
    return signals.facts(docker.home / "marked.txt")


def test_the_output_is_followed_to_its_last_line(docker, monkeypatch):
    docker("""
say("".join(f"{stamp(n)} fatal {n}\\n" for n in range(30)))
while not ended():
    time.sleep(0.01)
say(f"{stamp(40)} x: Assertion `n' failed.\\n")
""")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    found = whole_start(docker, signals, lambda: signals.counts.get("word-fatal") == 30)
    assert found["counts"] == {"word-fatal": 30, "assertion-failed": 1} and found["threads"] is None
    # The first ten and the last ten are kept, the ten between are counted.
    assert [mark["at"] for mark in found["marks"]] == [at(n) for n in (*range(10), *range(20, 30), 40)]
    assert found["sources"]["output"]["unread"] == "" and found["sources"]["output"]["gaps"] == []
    kept = (docker.home / "marked.txt").read_text(encoding="utf-8").splitlines()
    assert kept[found["marks"][-1]["line"] - 1] == "x: Assertion `n' failed." and kept[found["marks"][3]["line"] - 1] == "fatal 3"
    qpf.checked_signals({"start": 1, **found})


def test_a_broken_stream_goes_on_after_the_last_line_that_was_read(docker, monkeypatch):
    monkeypatch.setattr(qps, "AGAIN_SECONDS", 0.05)
    docker("""
runs = HOME / "runs"
number = int(runs.read_text()) if runs.exists() else 0
(HOME / "new").write_text(str(number + 1))
os.rename(HOME / "new", runs)  # the test reads it at any time
lines = [f"{stamp(n)} fatal {n}\\n" for n in range(6)]
since = args[args.index("--since") + 1] if "--since" in args else ""
new = [line for line in lines if line.split()[0] >= since]  # the engine repeats the line of that time
say("".join(new[:3]))
if number < 4:
    sys.exit("error during connect: the engine is away")
while not ended():
    time.sleep(0.01)
""")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    found = whole_start(docker, signals, lambda: signals.counts.get("word-fatal") == 6 and int((docker.home / "runs").read_text()) == 5)
    assert found["counts"] == {"word-fatal": 6} and found["sources"]["output"]["gaps"] == []


def test_a_stream_that_hangs_is_given_up_and_its_command_ends(docker, monkeypatch):
    monkeypatch.setattr(qps, "END_SECONDS", 0.3)
    docker("""
say(f"{stamp(1)} fatal\\n")
(HOME / "pid").write_text(str(os.getpid()))
time.sleep(600)  # as an engine does that misses the end of the container
""")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    found = whole_start(docker, signals, lambda: signals.counts.get("word-fatal") == 1)
    assert found["counts"] == {"word-fatal": 1} and "not read within" in found["sources"]["output"]["unread"]
    assert not any(thread.is_alive() for thread in signals._threads)
    with pytest.raises(ProcessLookupError):
        os.kill(int((docker.home / "pid").read_text()), 0)


def test_a_stream_that_is_away_is_not_asked_again_after_the_end(docker, monkeypatch):
    monkeypatch.setattr(qps, "AGAIN_SECONDS", 0.05)
    docker("""
with (HOME / "calls").open("a") as calls:
    calls.write("x")
sys.exit("Cannot connect to the Docker daemon")
""")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    signals.started()
    until(lambda: (docker.home / "calls").exists())
    signals.close()
    calls = (docker.home / "calls").read_text()
    time.sleep(0.3)
    assert (docker.home / "calls").read_text() == calls and not any(thread.is_alive() for thread in signals._threads)


def test_a_stream_that_stays_broken_is_a_gap(docker, monkeypatch):
    monkeypatch.setattr(qps, "AGAIN_SECONDS", 0.05)
    docker("""
if "--since" not in args:
    say(f"{stamp(5)} hello\\n")
sys.exit("error during connect")
""")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    source = whole_start(docker, signals, lambda: signals.sources["output"]["bytes"] > 60)["sources"]["output"]
    assert len(source["gaps"]) == 1 and source["gaps"][0][0] == at(5) and source["unread"] == ""


def test_a_log_driver_that_cannot_be_read_is_named(docker):
    docker("sys.exit('Error response from daemon: configured logging driver does not support reading')")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    found = whole_start(docker, signals, lambda: signals.sources["output"]["unread"])
    assert "does not support reading" in found["sources"]["output"]["unread"] and found["sources"]["output"]["gaps"] == []


def test_more_output_than_the_engine_surely_keeps_is_said(docker, monkeypatch):
    monkeypatch.setattr(qps, "FAST_BYTES", 1000)
    docker("say(f'{stamp(1)} ' + 'x' * 3000 + '\\n')")
    signals = qps.Signals(plan(off=["threads"]), "c", qps.KEPT_BYTES)
    found = whole_start(docker, signals, lambda: signals.sources["output"]["bytes"] > 3000)
    assert found["sources"]["output"]["fast_seconds"]


def test_past_the_limit_of_the_job_a_line_is_marked_but_not_kept(docker):
    docker("say(f'{stamp(1)} fatal a\\n{stamp(2)} fatal b\\n')")
    signals = qps.Signals(plan(off=["threads"]), "c", 100)
    found = whole_start(docker, signals, lambda: signals.counts.get("word-fatal") == 2)
    assert [bool(mark["line"]) for mark in found["marks"]] == [True, False] and 0 < signals.kept_bytes <= 100


FILE = """
if args[0] == "cp":
    source = HOME / "log.txt"
    if not source.exists():
        sys.exit("Error response from daemon: Could not find the file /log in container c")
    data = source.read_bytes()
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
        info = tarfile.TarInfo("log.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
"""


@pytest.fixture
def log_file(docker, monkeypatch):
    monkeypatch.setattr(qps, "FILE_SECONDS", 0.05)
    monkeypatch.setattr(qps, "FILE_SHARE", 0)
    docker(FILE)
    path = docker.home / "log.txt"
    signals = qps.Signals(plan(file="/log", off=["threads"]), "c", qps.KEPT_BYTES)

    def put(data):
        new = docker.home / "new"
        new.write_bytes(data)
        os.rename(new, path)

    signals.put = put
    return signals


def lines_of(signals, docker):
    found = signals.facts(docker.home / "marked.txt")
    kept = (docker.home / "marked.txt").read_text(encoding="utf-8").splitlines()
    return [kept[mark["line"] - 1] for mark in found["marks"]], found["sources"]["file"]


def test_a_file_is_read_as_it_grows_and_what_it_had_before_the_start_is_left_out(docker, log_file):
    log_file.put(b"fatal old\n")
    log_file.before_start()
    log_file.started()
    log_file.put(b"fatal old\nfatal one\nfat")
    until(lambda: log_file.counts.get("word-fatal") == 1)
    log_file.put(b"fatal old\nfatal one\nfatal two\n" + b"x" * 200000 + b"\nfatal three")
    until(lambda: log_file.counts.get("word-fatal") == 2)
    log_file.finish()
    lines, source = lines_of(log_file, docker)
    assert lines == ["fatal one", "fatal two", "fatal three"] and source["gaps"] == [] and source["unread"] == ""


@pytest.mark.parametrize("new", [b"fatal new\n", b"a completely new file that is longer than the old one was\n" * 9 + b"fatal new\n"])
def test_a_file_that_was_rotated_or_cut_is_read_anew_with_a_gap(docker, log_file, new):
    log_file.before_start()
    log_file.started()
    log_file.put(b"fatal one\n" + b"line\n" * 40)
    until(lambda: log_file.counts.get("word-fatal") == 1)
    until(lambda: log_file.sources["file"]["bytes"] == 210)
    log_file.put(new)
    until(lambda: log_file.counts.get("word-fatal") == 2)
    log_file.finish()
    lines, source = lines_of(log_file, docker)
    assert lines == ["fatal one", "fatal new"] and len(source["gaps"]) == 1


def test_an_open_line_of_the_old_file_is_not_joined_to_the_new_one(docker, log_file):
    log_file.before_start()
    log_file.started()
    log_file.put(b"ok\nfatal half of a li")
    until(lambda: log_file.sources["file"]["bytes"] == 21)
    log_file.put(b"fatal new\n")
    until(lambda: log_file.counts.get("word-fatal") == 2)
    log_file.finish()
    assert lines_of(log_file, docker)[0] == ["fatal half of a li", "fatal new"]


def test_the_file_is_read_just_before_a_stop(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 3600)
    log_file.before_start()
    log_file.started()
    log_file.put(b"fatal one\n")
    log_file.look()
    stop = qps.now()
    log_file.put(b"fatal one\nfatal two\n")
    log_file.finish()
    log_file.look()  # after the end it does nothing
    one, two = log_file.facts(docker.home / "marked.txt")["marks"]
    assert one["at"] <= stop <= two["at"]


def test_the_read_at_the_first_case_is_known_and_a_dead_reader_costs_no_time(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 3600)
    log_file.before_start()
    log_file.started()
    log_file.put(b"fatal one\n")
    time.sleep(0.005)  # times are in milliseconds
    log_file.ready()
    log_file.put(b"fatal one\nfatal two\nfatal end")
    log_file.look()
    log_file.put(b"fatal one\nfatal two\nfatal end\n")
    monkeypatch.setattr(log_file, "_read_file", lambda _lines: 1 / 0)
    began = time.monotonic()
    assert log_file.look() is False and log_file.look() is False and time.monotonic() - began < 2
    log_file.finish()
    found = log_file.facts(docker.home / "marked.txt")
    one, two = found["marks"]
    assert one["since"] < found["ready_at"] == two["since"] < two["at"]


def test_a_last_line_without_a_newline_has_the_time_when_it_was_read(docker, log_file):
    log_file.before_start()
    log_file.started()
    log_file.put(b"fatal")
    until(lambda: log_file.sources["file"]["bytes"] == 5)
    time.sleep(0.05)
    before_stop = qps.now()
    log_file.look()
    log_file.finish()
    (found,) = log_file.facts(docker.home / "marked.txt")["marks"]
    assert found["since"] <= found["at"] <= before_stop


def test_a_line_that_ends_with_the_next_one_keeps_its_time(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 3600)
    log_file.before_start()
    log_file.started()
    log_file.put(b"\nfatal at the start")
    time.sleep(0.005)  # times are in milliseconds
    log_file.ready()
    log_file.put(b"\nfatal at the start\nfatal by a case")
    log_file.look()
    log_file.finish()
    found = log_file.facts(docker.home / "marked.txt")
    one, two = found["marks"]
    assert one["since"] < found["ready_at"] == two["since"]


def test_a_line_whose_telling_part_comes_later_has_the_time_of_that_part(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 3600)
    log_file.before_start()
    log_file.started()
    log_file.put(b"waiting for clients... ")
    log_file.ready()
    log_file.put(b"waiting for clients... x: Assertion `p' failed.\n")
    log_file.look()
    log_file.finish()
    found = log_file.facts(docker.home / "marked.txt")
    assert [(item["name"], item["since"]) for item in found["marks"]] == [("assertion-failed", found["ready_at"])]


def test_a_slow_look_does_not_hide_a_stop(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 3600)
    monkeypatch.setattr(qps, "LOOK_SECONDS", 0.05)
    docker("time.sleep(0.5)\n" + FILE)
    log_file.started()
    log_file.put(b"fatal one\n")
    assert log_file.look() is False
    stop = qps.now()
    log_file.finish()
    (found,) = log_file.facts(docker.home / "marked.txt")["marks"]
    assert found["since"] <= stop < found["at"]


def test_a_start_is_read_more_often_at_first(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FILE_SECONDS", 3600)
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 0.05)
    log_file.before_start()
    log_file.started()
    for number in range(1, 4):
        log_file.put(b"fatal\n" * number)
        until(lambda number=number: log_file.counts.get("word-fatal") == number)
    log_file.finish()


def test_bare_words_leave_room_for_the_exact_texts(docker):
    docker("say(''.join(f'{stamp(n)} fatal {n}\\n' for n in range(9)) + f'{stamp(20)} free(): invalid pointer\\n')")
    signals = qps.Signals(plan(off=["threads"]), "c", 10_000, 100)
    found = whole_start(docker, signals, lambda: signals.counts.get("heap-corruption") == 1)
    assert [bool(item["line"]) for item in found["marks"]] == [True] + [False] * 8 + [True] and 0 < signals.word_bytes <= 100


def test_a_file_that_never_comes_is_named_and_is_no_error(docker, log_file):
    found = whole_start(docker, log_file, lambda: "Could not find" in log_file.sources["file"]["unread"])
    assert "Could not find the file" in found["sources"]["file"]["unread"] and found["counts"] == {}


def test_the_first_line_of_a_file_comes_after_the_last_look_that_found_no_file(docker, log_file, monkeypatch):
    monkeypatch.setattr(qps, "FIRST_FILE_SECONDS", 0.05)
    log_file.before_start()
    log_file.started()
    until(lambda: "Could not find" in log_file.sources["file"]["unread"])
    log_file.look()
    before = qps.now()
    log_file.look()
    log_file.put(b"fatal one\n")
    log_file.finish()
    (found,) = log_file.facts(docker.home / "marked.txt")["marks"]
    assert before <= found["since"] <= found["at"]


def test_a_directory_is_not_a_log(docker):
    docker("""
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
    info = tarfile.TarInfo("log")
    info.type = tarfile.DIRTYPE
    tar.addfile(info)
""")
    with pytest.raises(ValueError, match="not a regular file"):
        list(qps._TarBytes("c", "/log").read())


@pytest.mark.parametrize("text, place", [
    ("0::/docker/abc\n", "docker/abc/pids.current"),
    ("12:pids:/docker/abc\n4:cpu,cpuacct:/docker/abc\n0::/\n", "pids/docker/abc/pids.current"),
    ("0::/\n12:cpu,pids:/docker/abc\n", "pids/docker/abc/pids.current"),
    ("4:cpu:/docker/abc\n", ""),
])
def test_the_thread_count_is_found_in_both_versions_of_cgroups(tmp_path, text, place):
    (tmp_path / "proc/7").mkdir(parents=True)
    (tmp_path / "proc/7/cgroup").write_text(text, encoding="utf-8")
    if not place:
        with pytest.raises(ValueError, match="does not say"):
            qps.thread_file(7, tmp_path / "proc", tmp_path / "cgroup")
        return
    found = tmp_path / "cgroup" / place
    found.parent.mkdir(parents=True)
    found.write_text("3\n", encoding="utf-8")
    assert qps.thread_file(7, tmp_path / "proc", tmp_path / "cgroup") == found


def test_a_thread_for_each_connection_never_raises_a_minimum_and_a_long_life_is_merged():
    minima = qps.Minima()
    for step in range(5 * 3600 * 2):
        minima.add(9 if step % 7 else 2, step / 2)
    assert set(minima.low) == {2} and minima.high == 9
    assert minima.every == 80 and 170 <= len(minima.low) < qps.MAX_MINIMA


# --------------------------------------------------------------------------------------------------
# What the thread count means.
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("low, gone, growing", [
    ([10] * 60, None, None),
    ([10] * 9 + [9] * 20, {"steady": 10, "lowest": 9, "at": 90}, None),
    ([10] * 9 + [9] * 5, None, None),  # lower for less than a minute
    ([10] * 5 + [9] * 20, None, None),  # its steady count is 9
    ([10] * 9 + [9] * 6 + [10] * 6, None, None),  # it came back
    ([9] * 3 + [14] * 8 + [9] * 8, None, None),  # a pool that grew and shrinks
    ([3, 5, 10, 10, 10, 10, 10, 10, 7, 7, 3, 3, 2, 2], None, None),
    ([10, 10, 10, 10, 10, 10, 7, 7, 3, 3, 2, 2], {"steady": 10, "lowest": 2, "at": 60}, None),
    (list(range(2, 42)), None, {"steady": 2, "lowest": 32, "at": 0}),
    ([2, 6, 10], None, None),  # too short
    ([2] * 10 + [8] * 10 + [11] * 10 + [11] * 10, None, None),
    ([2] * 10 + [4] * 10 + [7] * 10 + [11] * 10, None, None),  # only 9 more
    ([214] * 10 + [279] * 30, None, None),
    ([], None, None),
])
def test_what_a_series_of_lowest_counts_says(low, gone, growing):
    assert (qpf.threads_gone(low, 10), qpf.threads_growing(low, 10)) == (gone, growing)


# --------------------------------------------------------------------------------------------------
# From marks to findings.
# --------------------------------------------------------------------------------------------------


def mark(name, seconds, since=None, *, line=1, source="output"):
    return {"name": name, "source": source, "since": at(seconds if since is None else since), "at": at(seconds), "line": line}


def signals_of(*marks, start=1, more=None, threads=None, ready=None):
    counts = dict(more or {})
    for item in marks:
        counts[item["name"]] = counts.get(item["name"], 0) + 1
    return qpf.checked_signals({"start": start, "counts": counts, "marks": list(marks), "sources": {}, "threads": threads,
                                "ready_at": at(ready) if ready is not None else ""})


def times(*starts):
    """Each start: (first second, last second, first case). Ten cases a second."""
    text = "".join(f"case {ZERO + second:.6f} {number} {case + 10 * (second - first)}\n"
                   for number, (first, last, case) in enumerate(starts, 1) for second in range(first, last + 1))
    return qpf.case_times(text)


def ended(why="target_died", second=None, *, by_itself=True, stop=None):
    return {"why": why, "by_itself": by_itself, "ended_at": at(second) if second is not None else "",
            "stop_at": at(stop) if stop is not None else "", "start_state": "clean"}


def judged(signals, when=None, ends=None, words=None, last=600):
    report = qpf.SignalReport(signals, when or times((10, 60, 1)), ends or {}, words or {}, last)
    findings = report.findings("kv")
    schema = json.loads((ROOT / "schemas/tool-result.schema.json").read_text(encoding="utf-8"))
    result = {"schema_version": "1.0.0", "tool": "protocol-fuzzing", "findings": findings}
    assert list(Draft7Validator(schema).iter_errors(result)) == []
    sarif = qa_protocol._sarif_writer()["tool_result_to_sarif"](result)["runs"][0]["results"]
    assert [item["message"]["text"] for item in sarif] == [item["message"] for item in findings]
    return report, findings


def test_an_exact_text_is_a_finding_with_the_cases_of_its_time():
    report, (finding,) = judged([signals_of(mark("lock-error", 30.5, line=7), mark("lock-error", 40))])
    assert (finding["rule_id"], finding["severity"], finding["confidence"], finding["occurrences"]) == (
        "target-log-lock-error", "medium", "medium", 2)
    # From at least a second before the line to the first case after it.
    assert finding["attribution"] == {"basis": "by_time", "first_case": 191, "last_case": 211, "start": 1, "cases_since_start": 211,
                                      "clean_start": "unknown", "exit_code": None}
    assert finding["target_log"] == {"name": "lock-error", "count": 2, "file": "raw/target/log-000001-marked.txt", "line": 7}
    assert "at 2026-12-22T10:00:30Z in start 1, while cases 191 to 211 ran. It is line 7 of raw/target/log-000001-marked.txt." in finding["message"]
    assert report.lines == {"lock-error": {"counted": 2}}


def test_a_line_of_a_file_has_the_cases_since_the_last_read():
    _report, (finding,) = judged([signals_of(mark("terminate", 34, 30, source="file"))])
    assert (finding["attribution"]["first_case"], finding["attribution"]["last_case"]) == (191, 251)
    assert "buffers" not in finding["message"]


def test_the_last_case_of_the_job_ends_a_line_after_all_times():
    _report, (finding,) = judged([signals_of(mark("terminate", 60.9))], last=517)
    assert finding["attribution"]["last_case"] == 517


@pytest.mark.parametrize("before, lines, found", [(0, 1, True), (0, 2, True), (0, 3, False), (1, 1, True), (2, 1, False), (900, 1, False)])
def test_a_bare_word_is_a_finding_only_while_the_campaign_has_two(before, lines, found):
    report, findings = judged([signals_of(*(mark("word-fatal", 20 + n) for n in range(lines)))], words={"word-fatal": before} if before else {})
    assert [item["severity"] for item in findings] == ["low"] * found
    assert report.lines == {"word-fatal": {"counted" if found else "routine": lines}} and report.words == {"word-fatal": before + lines}


def test_lines_that_were_only_counted_make_a_word_routine():
    report, findings = judged([signals_of(mark("word-fatal", 20), more={"word-fatal": 5})])
    assert findings == [] and report.lines == {"word-fatal": {"routine": 6}}


def test_lines_before_the_first_case_and_after_the_stop_are_no_finding():
    report, findings = judged([signals_of(mark("lock-error", 9.9), mark("terminate", 62), mark("word-fatal", 5)), signals_of(mark("lock-error", 70), start=2)],
                              ends={1: ended("session_ended", 63, by_itself=False, stop=61)})
    assert findings == [] and report.words == {}
    assert report.lines == {"lock-error": {"before_first_case": 2}, "terminate": {"after_stop": 1}, "word-fatal": {"before_first_case": 1}}


def an_end_finding(start=1, rule="target-died-sigabrt"):
    return {"rule_id": rule, "message": "The target died.", "attribution": {"start": start, "basis": "in_flight"}}


def test_a_crash_that_logs_its_assertion_is_one_finding():
    report, findings = judged([signals_of(mark("word-abort", 45, line=2), mark("assertion-failed", 55, line=4))],
                              ends={1: ended(second=60)})
    assert [item["rule_id"] for item in findings] == ["target-log-word-abort"]
    assert report.lines["assertion-failed"] == {"at_end": 1}
    end, other = an_end_finding(), an_end_finding(2)
    report.explain_ends("kv", [end, other])
    assert end["target_log_at_end"] == [{"name": "assertion-failed", "count": 1, "file": "raw/target/log-000001-marked.txt", "line": 4}]
    assert end["message"].endswith("the target's log had assertion-failed (raw/target/log-000001-marked.txt line 4).")
    assert "target_log_at_end" not in other


def test_a_crash_at_the_stop_explains_itself_and_a_routine_word_explains_nothing():
    report, _findings = judged([signals_of(mark("assertion-failed", 62), mark("word-fatal", 62), *(mark("word-fatal", 20 + n) for n in range(3)))],
                               ends={1: ended("session_ended", 62.5, stop=61)})
    end = an_end_finding()
    report.explain_ends("kv", [end])
    assert [item["name"] for item in end["target_log_at_end"]] == ["assertion-failed"]
    assert report.lines["word-fatal"] == {"routine": 3, "at_end": 1}


def test_a_line_of_a_file_at_the_first_case_or_at_the_stop_is_no_finding():
    # Written at some time between two reads, so maybe by a server that only starts or stops.
    report, findings = judged([signals_of(mark("lock-error", 12, 9, source="file"), mark("lock-error", 62, 60, source="file"),
                                          mark("terminate", 60.5, 58, source="file"))],
                              ends={1: ended("session_ended", 63, by_itself=False, stop=61)})
    assert report.lines == {"lock-error": {"before_first_case": 1, "after_stop": 1}, "terminate": {"counted": 1}}
    assert [item["rule_id"] for item in findings] == ["target-log-terminate"]


def test_with_a_read_just_before_the_first_case_its_lines_are_found():
    marks = [mark("lock-error", 9.8, 8, source="file"), mark("terminate", 9.9, 9.8, source="file"), mark("heap-corruption", 12, 9.8, source="file")]
    report, (finding,) = judged([signals_of(*marks, ready=9.8)])
    assert report.lines == {"lock-error": {"before_first_case": 1}, "terminate": {"before_first_case": 1}, "heap-corruption": {"counted": 1}}
    assert finding["rule_id"] == "target-log-heap-corruption" and finding["attribution"]["first_case"] == 1
    # A target that crashes on its first cases still says why.
    report, _none = judged([signals_of(mark("assertion-failed", 10.6, 9.8, source="file"), ready=9.8)], times((10, 10, 1)), {1: ended(second=10.4)})
    end = an_end_finding()
    assert report.explain_ends("kv", [end]) == [] and [item["name"] for item in end["target_log_at_end"]] == ["assertion-failed"]


def test_a_line_that_was_read_in_the_millisecond_of_the_stop_came_before_it():
    report, _found = judged([signals_of(mark("lock-error", 60, 58, source="file"), mark("lock-error", 60.01, 60, source="file"))],
                            ends={1: ended("session_ended", 63, by_itself=False, stop=60)})
    assert report.lines == {"lock-error": {"counted": 1, "after_stop": 1}}


def test_the_first_of_the_lines_too_many_to_keep_comes_before_the_last_kept_ones():
    marks = [mark("heap-corruption", second) for second in [5] * 10 + [55] * 10]
    _report, (finding,) = judged([signals_of(*marks, more={"heap-corruption": 10})])
    assert (finding["attribution"]["first_case"], finding["occurrences"]) == (1, 20)


@pytest.mark.parametrize("seconds, lines, found", [
    ([50.5] * 20, {"at_end": 30}, []),
    ([20] * 20, {"counted": 30}, ["target-log-heap-corruption"]),
    ([5] * 10 + [55] * 10, {"before_first_case": 10, "counted": 10, "at_end": 10}, ["target-log-heap-corruption"]),
])
def test_lines_too_many_to_keep_belong_where_the_kept_ones_around_them_do(seconds, lines, found):
    marks = [mark("heap-corruption", second) for second in seconds]
    report, findings = judged([signals_of(*marks, more={"heap-corruption": 10})], ends={1: ended(second=60)})
    assert report.lines == {"heap-corruption": lines} and [item["rule_id"] for item in findings] == found
    if len(lines) == 3:
        assert (findings[0]["attribution"]["first_case"], findings[0]["attribution"]["last_case"]) == (1, 461)
        assert "Its text was not kept" in findings[0]["message"] and findings[0]["occurrences"] == 10


def test_another_text_before_a_later_crash_of_the_same_kind_is_told_too():
    report, _none = judged([signals_of(mark("assertion-failed", 55)), signals_of(mark("heap-corruption", 85), mark("assertion-failed", 85), start=2)],
                           times((10, 60, 1), (70, 90, 600)), {1: ended(second=60), 2: ended(second=90)}, last=801)
    end = an_end_finding()
    (other,) = report.explain_ends("kv", [end])
    assert [item["name"] for item in end["target_log_at_end"]] == ["assertion-failed"]
    assert (other["rule_id"], other["occurrences"], other["attribution"]["start"]) == ("target-log-heap-corruption", 1, 2)
    assert "just before that start ended" in other["message"]


def test_what_a_target_said_since_its_last_answer_belongs_to_its_silence():
    when = times((10, 60, 1))
    when[1]["answer"] = ZERO + 30
    low = {"unread": "", "every": 10, "low": [6, 6, 6, 2], "high": 9}
    report, findings = judged([signals_of(mark("lock-error", 31), mark("terminate", 29), threads=low)], when,
                              {1: ended("not_answering", by_itself=False)})
    assert [item["rule_id"] for item in findings] == ["target-log-terminate"]
    end = an_end_finding(rule=qpf.NOT_ANSWERING_RULE)
    report.explain_ends("kv", [end])
    assert end["target_threads_at_end"] == {"steady": 6, "last": 2} and "lock-error" in end["message"]
    assert "up to 6 threads and processes in its quiet moments, and 2 at the end" in end["message"]


def test_threads_are_one_finding_for_each_job():
    low = {"unread": "", "every": 10, "low": [10] * 9 + [9] * 20, "high": 12}
    _report, (finding,) = judged([signals_of(threads=low), signals_of(start=2, threads=low)], times((10, 60, 1), (70, 90, 600)), last=900)
    assert (finding["rule_id"], finding["occurrences"], finding["severity"]) == ("target-threads-gone", 2, "medium")
    assert finding["target_threads"] == {"steady": 10, "lowest": 9, "at": 90}
    assert (finding["attribution"]["first_case"], finding["attribution"]["last_case"]) == (1, 501)
    grown = {"unread": "", "every": 10, "low": list(range(2, 42)), "high": 50}
    _report, (finding,) = judged([signals_of(threads=grown)])
    assert (finding["rule_id"], finding["confidence"]) == ("target-threads-growing", "low")


def test_the_fingerprint_is_the_same_in_each_job():
    one, two = (judged([signals_of(mark("lock-error", second))])[1][0] for second in (20, 50))
    assert one["partial_fingerprints"] == two["partial_fingerprints"] and one["message"] != two["message"]


@pytest.mark.parametrize("damage", [
    {"start": 0}, {"counts": {"Bad name": 1}}, {"counts": {"lock-error": 0}}, {"counts": None}, {"marks": None}, {"threads": {}},
    {"threads": {"unread": "", "every": 0, "low": [], "high": 0}}, {"threads": {"unread": "", "every": 10, "low": [-1], "high": 0}},
    {"marks": [mark("terminate", 1)]}, {"marks": [mark("lock-error", 1)] * 2}, {"marks": [{**mark("lock-error", 1), "at": "now"}]},
    {"marks": [{**mark("lock-error", 1), "source": "x"}]}, {"marks": [{**mark("lock-error", 1), "line": -1}]},
])
def test_malformed_signals_are_refused(damage):
    good = signals_of(mark("lock-error", 1))
    with pytest.raises(ValueError):
        qpf.checked_signals({**good, **damage})


def test_the_times_of_cases_may_end_in_a_cut_line_only():
    assert qpf.case_times("case 1.5 1 3\nanswer 2.5 1 4\ncase 3.") == {1: {"cases": [(1.5, 3)], "answer": 2.5}}
    for text in ("case 1.5 1\n", "x\ncase 1.5 1 3\n", "case -1.0 1 3\n", "end 1.5 1 3\n"):
        with pytest.raises(ValueError, match="malformed"):
            qpf.case_times(text)


@pytest.mark.parametrize("text, seconds", [("1970-01-01T00:00:01Z", 1.0), ("1970-01-01T00:00:01.250000000Z", 1.25), ("1970-01-01T00:01:00+00:00", 60.0)])
def test_the_times_of_the_engine_and_of_spt_are_read(text, seconds):
    assert qpf.seconds_of(text) == seconds
    for wrong in ("", None, "1970-01-01", "1970-01-01T00:00:01+01:00", "x" + text):
        with pytest.raises(ValueError):
            qpf.seconds_of(wrong)


def test_a_list_of_lines_leaves_out_a_cut_end_and_refuses_the_rest(tmp_path):
    path = tmp_path / "signals.jsonl"
    assert handshake.read_lines(path) == []
    path.write_text('{"a": 1}\n{"b": 2}\n{"c"', encoding="utf-8")
    assert handshake.read_lines(path) == [{"a": 1}, {"b": 2}]
    for text in ("[1]\n", "{\n"):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError):
            handshake.read_lines(path)
