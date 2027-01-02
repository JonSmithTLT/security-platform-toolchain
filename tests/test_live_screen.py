"""The dashboard of a fuzzing campaign: what it says, that it always fits, and that the terminal is given back."""

from __future__ import annotations

import fcntl
import json
import os
import re
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

import jobs
import pytest

if sys.platform != "linux":
    pytest.skip("the images run on Linux", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT / "commands", ROOT / "tests/containers"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import live_screen  # noqa: E402
import qa_tools  # noqa: E402
from qualify_qa import screen  # noqa: E402
from test_native_screen import full_terminal  # noqa: E402
from test_terminal_ui import in_terminal  # noqa: E402

AFL = {"state": "running", "elapsed_seconds": 100.0, "exec_count": 1234567, "execs_per_second": 9400.4, "crash_count": 0, "hang_count": 0,
       "edges_found": 1811, "corpus_count": 199, "corpus_waiting": 12, "seconds_since_new_input": 5}
BOOFUZZ = {"state": "running", "elapsed_seconds": 100.0, "test_case_count": 480, "cases_per_second": 4.25, "failure_count": 0,
           "target_deaths": 0, "target_state": "running", "changing": ["publish.message.topic", "publish.message.id"]}
WORKERS = [{"name": f"core{number}", "state": "running", "execs_per_second": 1000.0 + number, "crash_count": number % 3} for number in range(16)]


@pytest.fixture
def clock(monkeypatch):
    """A clock that only the test moves."""
    now = [1000.0]
    monkeypatch.setattr(live_screen.time, "monotonic", lambda: now[0])
    return now


def board(*beats, planned=None, title="app-fuzz", clock=None, every=1.0):
    protocol = "test_case_count" in beats[0]
    made = live_screen.Dashboard(title, "boofuzz 0.4.2" if protocol else "AFL++", planned, protocol)
    for beat in beats:
        made.update(beat)
        if clock is not None:
            clock[0] += every
    return made


def text(made, columns=130, rows=42):
    return "\n".join("".join(part for part, _ in line) for line in made.lines(columns, rows))


# ---------------------------------------------------------------------------
# What it says
# ---------------------------------------------------------------------------


def test_it_shows_the_numbers_of_the_heartbeat(clock):
    shown = text(board(AFL, planned=1000))
    for name, value in (("Runs", "1,234,567"), ("Runs per second", "9,400"), ("Last new input", "0:05 ago"), ("Last crash", "-"),
                        ("Inputs kept", "199, 12 not tried yet")):
        assert re.search(rf"{name} +{re.escape(value)}( |$)", shown), name
    assert "1:40 of 16:40" in shown and " 10%" in shown and "RUNNING   no crashes so far" in shown
    # The large numbers of the tiles have their exact value as text when there is no room for tiles.
    small = text(board({**AFL, "crash_count": 3}, planned=1000), 100, 20)
    assert re.search(r"Crashes +3 ", small) and re.search(r"Edges reached +1,811 ", small)
    shown = text(board(BOOFUZZ))
    assert re.search(r"Cases per second +4\.2 ", shown) and re.search(r"Changing now +publish\.message\.topic and 1 more ", shown)
    assert "It runs until you stop it" in shown


def test_a_field_that_is_not_known_is_no_zero(clock):
    libfuzzer = {name: AFL[name] for name in ("state", "elapsed_seconds", "exec_count", "crash_count", "hang_count")}
    shown = text(board(libfuzzer), 100, 20)
    assert re.search(r"Edges reached +- ", shown) and re.search(r"Last new input +- ", shown)
    assert "Target died" not in text(board({name: value for name, value in BOOFUZZ.items() if not name.startswith("target")}))


@pytest.mark.parametrize("value, shown", [
    (None, "-"), (0, "0"), (950, "950"), (9999, "9999"), (10_000, "10.0k"), (123_456, "123k"), (4_560_000, "4.56M"), (12_300_000_000, "12.3G")])
def test_a_large_number_is_short(value, shown):
    assert live_screen.short(value) == shown and len({len(row) for row in live_screen.big(shown)}) == 1


def test_the_band_says_what_matters_most(clock):
    def band(made):
        return made.status()[:2]

    assert band(board({"state": "starting", "test_case_count": 0})) == ("accent", "STARTING")
    assert band(board({"state": "checking_seeds", "exec_count": 0})) == ("accent", "STARTING")
    made = board(AFL)
    assert band(made) == ("good", "RUNNING")
    made.update({**AFL, "exec_count": 1300000, "crash_count": 2})
    assert band(made) == ("bad", "NEW CRASH") and made.status()[2] == "0:00 ago, 2 crashes so far"
    for step in range(1, 15):  # it stays for 10 minutes
        assert band(made) == ("bad", "NEW CRASH")
        clock[0] += 45
        made.update({**AFL, "exec_count": 1300000 + step, "crash_count": 2, "elapsed_seconds": 100.0 + step * 45})
    assert band(made) == ("good", "RUNNING")
    clock[0] += 31
    made.update({"state": "running", "exec_count": 1300014, "elapsed_seconds": 800.0})
    assert band(made) == ("warn", "STUCK")  # no new run
    clock[0] += 61
    assert band(made) == ("warn", "NO NEWS")
    made.stopping = True
    assert band(made) == ("warn", "STOPPING")
    assert band(board({**AFL, "elapsed_seconds": 7200.0, "seconds_since_new_input": 3700})) == ("accent", "PLATEAU")
    assert band(board({**AFL, "elapsed_seconds": 7200.0, "seconds_since_new_input": 3500})) == ("good", "RUNNING")
    assert band(board({**AFL, "elapsed_seconds": 60.0}, planned=60)) == ("good", "TIME IS UP")
    ended = [{**WORKERS[0], "state": "ended"}, *WORKERS[1:]]
    assert band(board({**AFL, "workers": ended})) == ("warn", "PROCESS ENDED")
    none = board({**AFL, "workers": [{**worker, "state": "ended"} for worker in WORKERS], "cpu_percent": 47})
    assert band(none) == ("bad", "NO PROCESS RUNS")
    assert re.search(r"CPU +0% of 16 cores", text(none)) and re.search(r"Runs per second +0 ", text(none))
    none.update({**AFL, "crash_count": AFL.get("crash_count", 0) + 1})
    assert band(none) == ("bad", "NO PROCESS RUNS")  # it matters more than the new crash
    many = board({**AFL, "workers": [{**worker, "crash_count": 130} for worker in WORKERS]})
    assert "130 crashes  " in text(many) and not re.search(r"130 crashes\S", text(many))
    never = {name: value for name, value in AFL.items() if name != "seconds_since_new_input"}
    assert band(board({**never, "elapsed_seconds": 7200.0})) == ("warn", "NOTHING NEW")  # the target may not read its input
    assert "Does the target read its input?" in text(board({**never, "elapsed_seconds": 7200.0}), 80, 24)
    assert band(board({**never, "elapsed_seconds": 7200.0, "resumed": True})) == ("accent", "PLATEAU")
    assert band(board({**never, "elapsed_seconds": 500.0})) == ("good", "RUNNING")


def test_a_campaign_that_gets_nowhere_says_what_to_try(clock):
    few = {**AFL, "edges_found": 8, "edges_total": 1514, "few_edges": True}
    made = board(AFL, few, few)
    assert made.status()[:2] == ("warn", "STUCK EARLY") and "8 of about 1,514 edges" in text(made) and "Better seeds can help" in text(made, 100, 24)
    assert [event[2] for event in made.events if "Few edges" in event[2]] == [made.events[-1][2]]
    assert board({**few, "elapsed_seconds": 7200.0, "seconds_since_new_input": 7000}).status()[:2] == ("warn", "STUCK EARLY")  # more than a plateau
    assert board({**few, "few_edges": False}).status()[:2] == ("good", "RUNNING")
    blind = board(AFL, {**few, "edges_found": 1, "edges_total": 0})
    assert blind.status()[:2] == ("warn", "RUNS BLIND") and "about 0" not in text(blind) and "can't see" in blind.events[-1][2]
    further = {**few, "few_edges": False, "edges_found": 728}
    assert [event[2] for event in board(few, further, few, further).events if "edges" in event[2]] == [
        "Few edges reached. Try valid inputs as seeds, or a build without its checksum", "The fuzzer got further: 728 edges"]


def test_a_plateau_is_no_warning_but_a_speed_of_almost_nothing_is(clock):
    late, runs = {**AFL, "elapsed_seconds": 7200.0, "seconds_since_new_input": 3700}, iter(range(2_000_000, 9_000_000, 10))
    made = board({**late, "execs_per_second": 500_000.0})  # a first reading like this counts for nothing

    def go_on(seconds, speed, made=made, every=10):
        for _ in range(seconds // every):
            clock[0] += every
            beat = {**late, "exec_count": next(runs), "execs_per_second": speed}
            made.update({name: value for name, value in beat.items() if value is not None})
        return made.status()
    assert go_on(80, 9400.0) == ("accent", "PLATEAU", "Still trying. Nothing new for 1:01:40, which is normal in a long run")
    assert go_on(80, 500.0)[1] == "PLATEAU"  # 5% of 9,400 is 470
    assert go_on(60, 3.0)[1] == "PLATEAU"
    assert go_on(80, None)[1] == "VERY SLOW"  # a heartbeat without the speed changes nothing
    assert go_on(10, 3.0) == ("warn", "VERY SLOW", "3.0 runs per second, less than 5% of the 9,400 that it held earlier")
    assert go_on(10, 9000.0)[1] == "PLATEAU"
    clock[0] += 300  # no news is another thing, and does not count as slow afterwards
    assert go_on(10, 3.0)[1] == "PLATEAU"
    # With news only every minute, three of them have to be slow.
    rare = live_screen.Dashboard("app", "AFL++", None, False, 60.0)
    assert go_on(180, 9400.0, rare, 60)[1] == "PLATEAU" and go_on(240, 3.0, rare, 60)[1] == "PLATEAU" and go_on(60, 3.0, rare, 60)[1] == "VERY SLOW"
    libfuzzer = live_screen.Dashboard("app", "libFuzzer", None, False)
    assert go_on(80, 400_000.0, libfuzzer)[1] == go_on(200, 3.0, libfuzzer)[1] == "PLATEAU"


def test_a_target_that_is_replaced_is_not_down(clock):
    made = board(BOOFUZZ)
    for seconds, word in ((5, "RUNNING"), (9, "RUNNING"), (2, "TARGET DOWN")):
        clock[0] += seconds
        made.update({**BOOFUZZ, "test_case_count": 480 + seconds, "target_state": "exited"})
        assert made.status()[1] == word
    made.update({**BOOFUZZ, "test_case_count": 500})
    assert made.status()[1] == "RUNNING"
    made.gone = True
    assert made.status()[:2] == ("bad", "TARGET DOWN")


def test_numbers_that_come_rarely_do_not_change_the_state(clock):
    made = live_screen.Dashboard("app", "boofuzz 0.4.2", None, True, every=30.0)
    for count in range(1, 6):
        made.update({**BOOFUZZ, "test_case_count": count})
        clock[0] += 89
        assert made.status()[1] == "RUNNING", count
    clock[0] += 5
    assert made.status()[1] == "NO NEWS"


def test_libfuzzer_that_does_not_say_its_runs_is_not_stuck(clock):
    made = live_screen.Dashboard("app", "libFuzzer", None, False)
    for second in range(4000):
        made.update({"state": "running", "elapsed_seconds": float(second), "exec_count": 65536, "crash_count": 0})
        clock[0] += 1
    assert made.status()[1] == "RUNNING" and re.search(r"Runs +at least 65,536 ", text(made))


def test_the_end_of_the_fuzzer_is_no_fault(clock):
    made = board(AFL)
    made.saving = True
    clock[0] += 500
    assert made.status() == ("good", "ENDED", "It saves the results")


def test_problems_of_the_job_before_are_not_new(clock):
    old = {"check": "no reply", "message": "", "field": "", "times": 1, "known": True}
    beat = {**BOOFUZZ, "resumed": True, "failure_count": 1, "problem_count": 1, "problems": [old]}
    made = board(beat)
    assert made.events[0][1:] == ("warn", "Known from an earlier job: no reply") and made.status()[1] == "RUNNING"
    made.update({**beat, "failure_count": 2, "problem_count": 2, "problems": [old, {**old, "check": "died", "known": False}]})
    assert made.events[-1][2] == "New problem: died" and made.status()[1] == "NEW PROBLEM"


def test_a_campaign_that_goes_on_says_how_far_it_is_to_its_case(clock):
    made = board({"state": "running", "test_case_count": 0, "passed_over": 2666001, "resumes_at": 3403425, "resumed": True})
    assert made.status() == ("accent", "STARTING", "It goes to case 3,403,425, where the campaign goes on. Now at 2,666,001")
    made.update({**BOOFUZZ, "test_case_count": 1})
    assert made.status()[1] == "RUNNING"


def test_a_heartbeat_can_say_that_the_job_saves(clock):
    assert board({**BOOFUZZ, "target_state": "exited", "saving": True}).status()[1] == "ENDED"


def test_each_new_target_gets_its_time(clock):
    made = board(BOOFUZZ)
    for start in range(1, 6):
        made.update({**BOOFUZZ, "test_case_count": 480 + start, "target_state": "exited", "target_starts": start})
        clock[0] += 5
        assert made.status()[1] == "RUNNING"
    rare = live_screen.Dashboard("app", "boofuzz", None, True, every=30.0)
    rare.update({**BOOFUZZ, "target_state": "exited", "target_starts": 1})
    clock[0] += 30
    assert rare.status()[1] == "RUNNING"


def test_new_finds_are_told_once_and_those_of_an_earlier_job_are_not_new(clock):
    made = board({**AFL, "crash_count": 2}, {**AFL, "crash_count": 2}, {**AFL, "crash_count": 3, "hang_count": 1}, clock=clock)
    assert [event[1:] for event in made.events] == [
        ("bad", "2 new crashes"), ("bad", "1 new crash (3 in total)"), ("warn", "1 new hang")]
    # The counts are those of this job, also of its processes.
    first = board({**AFL, "crash_count": 2, "resumed": True}, clock=clock)
    assert first.status()[1] == "NEW CRASH" and first.events[0][2] == "2 new crashes"


def test_a_huge_memory_request_is_told_once_with_its_size_and_place(clock, capsys):
    asked = [{"requested_bytes": 3 << 29, "place": "huge.c:8", "functions": ["ask", "main"], "saved_as": "hang"},
             {"requested_bytes": None, "place": "", "functions": [], "saved_as": "crash"}]
    beats = [{**AFL, "huge_request_count": 0, "huge_requests": []}, {**AFL, "crash_count": 1, "huge_request_count": 1, "huge_request_max_bytes": 3 << 29, "huge_requests": asked[:1]},
             {**AFL, "crash_count": 2, "huge_request_count": 2, "huge_request_max_bytes": 3 << 29, "huge_requests": asked}]
    told = ["An input is slow because of memory: it asks for 1.5 GiB at once in ask < main at huge.c:8", "An input asks for more memory at once than it can get"]
    assert "Huge requests" not in text(board(beats[0]))
    made = board(*beats, beats[-1], clock=clock)
    assert [event[2] for event in made.events if "asks for" in event[2]] == told
    assert re.search(r"Huge requests +2, up to 1\.5 GiB at once ", text(made))
    table = qa_tools.Progress()
    for beat in (*beats, beats[-1]):
        table.show(beat)
    lines = capsys.readouterr().err.splitlines()
    assert [line.split("  ")[-1] for line in lines if "asks for" in line] == told
    bad = board({**AFL, "huge_request_count": 1, "huge_requests": [5, {"requested_bytes": "x", "place": 3, "functions": [None, "a\x1b[2J"]}]})
    assert "\x1b" not in text(bad) and "asks for more memory" in text(bad)
    # Such as malloc(-1). It is the largest one, also when it is no longer among the last ones.
    most = board({**AFL, "huge_request_count": 30, "huge_request_max_bytes": 2**64 - 1, "huge_requests": [{**asked[0], "requested_bytes": 2**64 - 1}]})
    assert re.search(r"Huge requests +30, up to 16\.0 EiB at once ", text(most)) and "it asks for 16.0 EiB at once" in text(most)


def test_a_failure_of_a_known_problem_is_not_new(clock):
    died = {"check": "died: SIGABRT", "message": "publish", "field": "publish.topic", "times": 1}
    reply = {"check": "no reply", "message": "", "field": "", "times": 1}
    made = board(BOOFUZZ, {**BOOFUZZ, "failure_count": 1, "problem_count": 1, "problems": [died]}, clock=clock)
    assert made.status() == ("bad", "NEW PROBLEM", "0:01 ago, 1 problem so far")
    clock[0] += 600
    beat = {**BOOFUZZ, "test_case_count": 9000, "failure_count": 3, "problem_count": 1, "problems": [{**died, "times": 3}]}
    made.update(beat)
    assert made.status()[1] == "RUNNING" and re.search(r"Last failure +0:00 ago", text(made))
    made.update({**beat, "failure_count": 4, "problem_count": 2, "problems": [died, reply]})
    assert made.status() == ("bad", "NEW PROBLEM", "0:00 ago, 2 problems so far")
    assert [event[1:] for event in made.events] == [
        ("bad", "New problem: died: SIGABRT, when publish.topic was changed"),
        ("warn", "2 more failing cases, all of problems that it already found"), ("bad", "New problem: no reply")]
    assert re.search(r"Problems +2 .* Failing cases +4 ", text(made, 100, 20))


def test_the_time_is_below_the_graphs(clock):
    made = board(*({**AFL, "elapsed_seconds": float(second)} for second in range(1, 31)), clock=clock)
    axis = next(line for line in text(made).splitlines() if re.search(r"0:00 +0:31", line))
    assert axis.index("0:31") + 4 - axis.index("0:00") == 30  # one column for each reading
    for second in range(31, 2000):
        made.update({**AFL, "elapsed_seconds": float(second)})
        clock[0] += 1
    assert re.search(r"0:00 {40,}33:20 ", text(made))


def test_a_graph_covers_the_whole_run():
    history = live_screen.History()
    for value in range(1, 100_001):
        history.add(value)
    assert len(history.values) < live_screen.SAMPLES
    rows = history.bars(50, 4, "12345678")
    assert [len(row) for row in rows] == [50] * 4 and rows[0].endswith("8") and rows[0].startswith(" ") and rows[-1].endswith("8")
    assert live_screen.History().bars(50, 2, "12345678") == ["", ""]


# ---------------------------------------------------------------------------
# That it fits, and is safe
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("terminal", ["xterm-256color", "linux"])
@pytest.mark.parametrize("beat", [
    {"state": "starting"}, AFL, {**AFL, "workers": WORKERS, "cpu_percent": 93.4, "cores": 16, "memory_bytes": 3 << 30, "memory_limit_bytes": 8 << 30},
    {**AFL, **dict.fromkeys(("exec_count", "crash_count", "hang_count", "edges_found", "corpus_count", "corpus_waiting"), 987654321012)},
    {**BOOFUZZ, "changing": ["x" * 500], "planned_cases": 10 ** 12}, {**BOOFUZZ, "failure_count": 10 ** 12, "target_deaths": 10 ** 12},
])
def test_it_fits_in_every_window(monkeypatch, terminal, beat):
    monkeypatch.setenv("TERM", terminal)
    made = board(beat, planned=3600, title="名前" * 40)
    for _ in range(300):
        made.tell("something happened " * 20, "bad")
    for columns in (1, 5, 20, 39, 40, 71, 72, 73, 80, 100, 131, 250):
        for rows in (1, 2, 5, 6, 7, 10, 15, 20, 23, 24, 25, 30, 42, 90):
            lines = made.lines(columns, rows)
            assert 1 <= len(lines) <= rows and all(live_screen.length(line) <= max(columns - 1, 1) for line in lines), (columns, rows)
            assert len(lines) == rows or rows > 10 and columns < 72 or len(lines) >= min(rows, 5), (columns, rows, len(lines))


def test_the_processes_are_shown_and_the_ended_ones_come_first(clock):
    workers = [*({**worker, "cpu_percent": 95} for worker in WORKERS), {"name": "last", "state": "ended", "execs_per_second": 5.0}]
    shown = text(board({**AFL, "workers": workers, "cpu_percent": 93.4, "cores": 17, "memory_bytes": 3 << 30, "memory_limit_bytes": 8 << 30}))
    assert "16 of 17 run" in shown and re.search(r"last +ended", shown) and re.search(r"core2 +1,002/s  2 crashes", shown)
    assert shown.index("last ") < shown.index("core0 ")
    assert re.search(r"CPU +95% of 16 cores", shown) and re.search(r"Memory +3\.0 GiB of 8\.0 GiB", shown)
    # One that tries the seeds works too, and one that has no number yet is not counted.
    mixed = [{**WORKERS[0], "cpu_percent": 90}, {**WORKERS[1], "state": "starting", "cpu_percent": 70}, {**WORKERS[2], "state": "starting"}]
    assert re.search(r"CPU +80% of 2 cores", text(board({**AFL, "workers": mixed, "cpu_percent": 40})))
    # All 14 in the window of a normal screen, with a graph and an event. Only the numbers of the crashes have room.
    workers = [{**worker, "name": f"core-{number:02d}", "cpu_percent": 70, "crash_count": 40} for number, worker in enumerate(WORKERS[:14], 1)]
    made = board({**AFL, "workers": workers, "cpu_percent": 61.2, "machine_cpu_percent": 98.4, "machine_cores": 16, "memory_bytes": 670 << 20})
    shown = text(made, 131, 34)
    assert all(re.search(rf"core-{number:02d} +[\d,]+/s +40 ", shown) for number in range(1, 15)) and " more" not in shown
    assert "Processes, their speed and crashes" in shown and "What happened" in shown and "highest" in shown
    assert re.search(r"CPU +70% of 14 cores", shown) and re.search(r"All of Linux +98% of 16 cores", shown)
    many = text(board({**AFL, "workers": WORKERS * 8}))
    assert re.search(r"and \d+ more", many) and "128 of 128 run" in many


@pytest.mark.parametrize("count, columns, rows", [(16, 100, 24), (16, 80, 24), (16, 130, 30), (64, 100, 24), (64, 72, 24)])
def test_a_process_that_found_a_crash_is_on_the_screen(clock, count, columns, rows):
    workers = [{"name": f"core{number}", "state": "running", "execs_per_second": 1000.0, "crash_count": 0} for number in range(count)]
    made = board({**AFL, "workers": workers})
    before = text(made, columns, rows)
    if count == 64:
        assert re.search(r"and \d+ more +│|and \d+ more +\|", before)
    workers[-1]["crash_count"] = 2
    made.update({**AFL, "workers": workers, "crash_count": 2})
    shown = text(made, columns, rows)
    assert re.search(rf"core{count - 1} +1,000/s +2 ", shown), shown
    # More crashes of the same one move no row.
    workers[-1]["crash_count"] = 3
    made.update({**AFL, "workers": workers, "crash_count": 3})
    assert re.findall(r"core\d+", text(made, columns, rows)) == re.findall(r"core\d+", shown)


@pytest.mark.parametrize("columns", [72, 80, 100, 130])
def test_the_line_for_the_other_processes_says_what_they_found(clock, columns):
    workers = [{"name": f"core{number}", "state": "running", "execs_per_second": 1000.0, "crash_count": 1} for number in range(64)]
    made = board({**AFL, "workers": workers, "crash_count": 64})
    shown = text(made, columns, 24)
    found = re.search(r"(?:and |\+)(\d+)(?: more)?, (\d+) cr", shown)
    assert found, shown
    assert found[1] == found[2] and int(found[1]) + len(re.findall(r"core\d+ ", shown)) == 64


def test_text_of_a_target_cannot_control_the_terminal():
    assert live_screen.plain("a\u0e31\u0941\u20dd\ufe0f\u1161\u0301b") == "a??????b"  # they take no column of their own
    bad = "a\x1b[2J\x9b2J\r\n\u202e\x07b"
    made = board({**BOOFUZZ, "changing": [bad]}, title=bad)
    made.tell(bad)
    for size in ((130, 42), (60, 20), (30, 5)):
        assert all(character.isprintable() or character == "\n" for character in text(made, *size))


def test_a_heartbeat_with_wrong_types_is_no_trouble():
    beats = json.loads('[{"state": 5, "exec_count": "many", "test_case_count": 3, "failure_count": -1, "cases_per_second": 1e999, "changing": "x",'
                       ' "target_deaths": true, "workers": 7, "elapsed_seconds": null},'
                       ' {"state": "running", "test_case_count": 4, "elapsed_seconds": NaN, "changing": [null, {}], "workers": [1, {"name": {}, "state": []}]}]')
    made = board(*beats)
    assert made.fields["test_case_count"] == 4 and "failure_count" not in made.fields and "cases_per_second" not in made.fields
    assert text(made) and text(made, 30, 9)


# ---------------------------------------------------------------------------
# In a terminal
# ---------------------------------------------------------------------------

RUN = f'''
import json, os, signal, sys, time
sys.path.insert(0, {str(ROOT / "commands")!r})
import qa_tools
progress = qa_tools.campaign_progress()
print("live", progress.live, file=sys.stderr, flush=True)
from pathlib import Path
beats = qa_tools.HeartbeatWriter(Path(sys.argv[1]) / "all.jsonl", {{}}, progress=progress, latest=Path(sys.argv[1]) / "heartbeat.json")
every = beats.every(5.0)
print("every", every, file=sys.stderr)
progress.about("app-fuzz", "AFL++")
progress.start("Fuzzing app-fuzz", 60)
beats.emit(state="running", elapsed_seconds=0.0, exec_count=0)
'''


def last_screen(shown):
    return screen(shown.partition("\x1b[?1049l")[0])


def test_the_terminal_gets_the_dashboard_and_is_given_back(tmp_path):
    script = RUN + '''
for step in range(1, 4):
    time.sleep(0.4)
    beats.emit(state="running", elapsed_seconds=float(step), exec_count=step * 1000, crash_count=step // 3)
qa_tools.say("The target \\x1b[31m says something")
time.sleep(0.4)
beats.emit(state="crash_found", elapsed_seconds=4.0, exec_count=3000, crash_count=1)
qa_tools.say("The summary")
'''
    shown, same = in_terminal(script, str(tmp_path), columns=100, rows=30)
    before, _, rest = shown.partition("\x1b[?1049h")
    dashboard, _, after = rest.partition("\x1b[?1049l")
    assert "live True" in before and "every 1.0" in before and "Fuzzing app-fuzz" in before
    assert same and after.replace("\r", "").endswith("says something\nThe summary\n")
    assert shown.count("\x1b[?25l") == shown.count("\x1b[?25h") == 1
    assert before.endswith("\x1b[22;2t\x1b]2;SPT · Fuzzer\x07") and "\x1b[23;2t" in after  # the name of the window, and its old one
    final = last_screen(shown)
    assert "NEW CRASH" in final and "1 new crash " in final and re.search(r"Runs +3,000 ", final) and "The target ?[31m says" in final
    # The files are written as often as without it: at the start, not each second, and at the end.
    lines = jobs.beats(tmp_path / "all.jsonl")
    assert [line["state"] for line in lines] == ["running", "crash_found"]
    assert jobs.beat(tmp_path / "heartbeat.json")["finished"] is True


def test_only_changes_are_written_and_they_give_the_same_picture(clock):
    made, cells, shown = board(AFL, planned=9000), [], "\x1b[?1049h\x1b[2J"
    for step in range(600):
        made.update({**AFL, "elapsed_seconds": float(step), "exec_count": step * 9000, "execs_per_second": 9000 + step % 100, "crash_count": step // 200})
        lines = made.lines(130, 42 if step < 550 else 20)
        new = [[(letter, role) for part, role in line for letter in part] for line in lines]
        new += [[]] * (len(cells) - len(new))
        shown += "".join(f"\x1b[{row + 1};{column + 1}H" + "".join(part for part, _ in line) for row, column, line in live_screen.changes(cells, new))
        cells = new
        clock[0] += 1
        if step % 50 == 0 or step == 599:
            assert screen(shown).rstrip("\n") == "\n".join("".join(part for part, _ in line).rstrip() for line in lines).rstrip("\n")
    assert len(shown) < 600 * 700


def test_ctrl_c_is_said_at_once_and_typing_does_not_show(tmp_path):
    script = RUN + '''
stopped = []
signal.signal(signal.SIGINT, lambda *_: (stopped.append(1), qa_tools.say_stopping()))
print("\\x1b]0;ready\\x07", end="", file=sys.stderr, flush=True)
beats.emit(state="running", elapsed_seconds=1.0, exec_count=1000)
while not stopped:
    time.sleep(0.05)
time.sleep(0.6)
beats.emit(state="cancelled", elapsed_seconds=2.0)
'''
    shown, same = in_terminal(script, str(tmp_path), typed=b"typed words\n\x03", after="ready", columns=100, rows=30)
    assert same and "typed words" not in shown and "STOPPING" in last_screen(shown) and "Stopping, and" not in shown


@pytest.mark.parametrize("end", ["raise ValueError('a fault')", "sys.exit(3)"])
def test_the_terminal_is_given_back_after_a_fault(tmp_path, end):
    shown, same = in_terminal(RUN + f"time.sleep(0.4)\n{end}\n", str(tmp_path))
    assert same and shown.count("\x1b[?1049h") == shown.count("\x1b[?1049l") == 1 and shown.rindex("\x1b[?25h") > shown.rindex("\x1b[?25l")


@pytest.mark.parametrize("settings, colors", [({"NO_COLOR": "1"}, False), ({}, True)])
def test_no_color_is_respected(tmp_path, settings, colors):
    script = RUN + 'time.sleep(0.4)\nbeats.emit(state="completed")\n'
    shown, _ = in_terminal(script, str(tmp_path), **settings)
    assert "STARTING" in shown and bool(re.search(r"\x1b\[[0-9;]+m", shown)) is colors


def test_a_plain_terminal_gets_the_table(tmp_path):
    script = RUN + 'beats.emit(state="running", elapsed_seconds=5.0, exec_count=1000)\nbeats.emit(state="completed")\n'
    shown, _ = in_terminal(script, str(tmp_path), TERM="dumb")
    assert "live False" in shown and "every 5.0" in shown and "\x1b" not in shown and re.search(r"0:05 of 1:00 +1,000 ", shown)


def test_a_job_in_the_background_of_a_terminal_gets_the_table(tmp_path):
    script = RUN.replace("import qa_tools\n", "import qa_tools\nif os.fork():\n    os.wait()\n    os._exit(0)\nos.setpgid(0, 0)\n", 1)
    shown, _ = in_terminal(script, str(tmp_path))
    assert "live False" in shown and "\x1b" not in shown


def test_a_terminal_without_a_size_gets_the_table(tmp_path):
    # "docker run -t" in a script.
    shown, _ = in_terminal(RUN, str(tmp_path), columns=0, rows=0)
    assert "live False" in shown and "\x1b" not in shown


def test_a_job_sent_to_the_background_goes_on(tmp_path):
    script = RUN + '''
print("\\x1b]0;ready\\x07", end="", file=sys.stderr, flush=True)
time.sleep(1)
shell = os.fork()  # which gets the terminal
if not shell:
    time.sleep(60)
    os._exit(0)
os.setpgid(shell, shell)
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTTOU])
os.tcsetpgrp(2, shell)
signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTTOU])
time.sleep(0.5)
os.write(2, b"SHELL")
time.sleep(1)
beats.emit(state="completed", elapsed_seconds=2.0)
os.kill(shell, signal.SIGKILL)
os.write(2, b"END")
os._exit(0)
'''
    shown, _ = in_terminal(script, str(tmp_path), after="ready")
    assert "STARTING" in shown and shown.partition("SHELL")[2] == "\x1b[?25h\x1b[?1049l\x1b[23;2tEND"


def test_the_shell_gets_the_terminal_from_a_job_that_was_sent_to_the_background_early(tmp_path):
    script = RUN.replace('progress.about(', '''
shell = os.fork()
if not shell:
    time.sleep(60)
    os._exit(0)
os.setpgid(shell, shell)
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTTOU])
os.tcsetpgrp(2, shell)
progress.about(''', 1) + '''
beats.emit(state="running", elapsed_seconds=5.0, exec_count=1000)
beats.emit(state="completed", elapsed_seconds=6.0)
os.kill(shell, signal.SIGKILL)
'''
    shown, _ = in_terminal(script, str(tmp_path))
    assert "live True" in shown and "\x1b" not in shown and re.search(r"0:05 of 1:00 +1,000 ", shown)


def test_what_is_drawn_is_the_picture(monkeypatch, clock):
    """With colors, after a resize, and after a pause in which something else wrote there."""
    sent, size = [], [130, 42]
    made = live_screen.LiveProgress()
    made.board = board({**BOOFUZZ, "failure_count": 1})
    monkeypatch.setattr(made, "_write", sent.append)
    monkeypatch.setattr(live_screen.terminal_ui, "size", lambda *_: live_screen.os.terminal_size(size))
    monkeypatch.setattr(live_screen.terminal_ui, "paint", lambda text, *roles, stream=None: f"\x1b[1m{text}\x1b[0m")
    monkeypatch.setattr(type(made.board), "lines", lambda self, *_, real=live_screen.Dashboard.lines: self.__dict__.setdefault(
        "drawn", []).append(real(self, *_)) or self.drawn[-1])

    def right():
        want = "\n".join("".join(part for part, _ in line).rstrip() for line in made.board.drawn[-1])
        return screen("".join(sent)).rstrip("\n") == want.rstrip("\n")

    for step, new_size in enumerate([(130, 42)] * 5 + [(60, 20), (60, 20), (130, 42), (130, 42)]):
        size[:] = new_size
        made._draw()
        assert right() and ("\x1b[2J" in sent[-1]) == (step in (0, 5, 7)) and len(sent[-1]) < (700 if step not in (0, 5, 7) else 20000)
        clock[0] += 0.25
    sent.append("\x1b[9;9Hsomething else")
    assert not right()
    clock[0] += 3
    made._draw()
    assert right()
    made.board.new_at = clock[0]  # another color, and the same words elsewhere
    old, made.cells = made.cells, [[(letter, "") for letter, _ in line] for line in made.cells]
    made._draw()
    assert len(sent[-1]) > 2000 and old != []


def test_ctrl_z_does_not_stop_a_job_with_a_dashboard(tmp_path):
    # Only a job of a shell can be stopped.
    script = '''
import os, signal, sys
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
job = os.fork()
if job:
    os.setpgid(job, job)
    os.tcsetpgrp(0, job)
    _, status = os.waitpid(job, os.WUNTRACED)
    if os.WIFSTOPPED(status):
        os.kill(job, signal.SIGKILL)
    os.tcsetpgrp(0, os.getpgrp())
    print("stopped" if os.WIFSTOPPED(status) else "ended")
    sys.exit()
os.setpgid(0, 0)
''' + RUN + '''
print("\\x1b]0;ready\\x07", end="", file=sys.stderr, flush=True)
time.sleep(1.5)
beats.emit(state="completed", elapsed_seconds=2.0)
'''
    shown, same = in_terminal(script, str(tmp_path), typed=b"\x1a", after="ready")
    assert same and shown.endswith("ended\r\n")


@pytest.mark.parametrize("term", ["xterm-256color", "dumb"])
def test_a_terminal_that_nobody_reads_costs_no_results(tmp_path, term):
    """As on a computer that sleeps for hours: the campaign goes on, ends, and has its results in the files."""
    script = re.sub("print.*", "", RUN).replace("import qa_tools\n", "import qa_tools\nqa_tools.take_screen()\n") + '''
signal.signal(signal.SIGTERM, lambda *_: qa_tools.say_stopping())
began = time.monotonic()
for step in range(1, 40):
    beats.emit(state="running", elapsed_seconds=step * 300.0, exec_count=step * 1000)
    qa_tools.say(f"line {step} " + "x" * 200)
    time.sleep(0.05)
os.kill(os.getpid(), signal.SIGTERM)
# Pictures wait for the terminal, so they do not pile up in the memory.
waiting = sum(map(len, qa_tools.screen.lines))
beats.emit(state="cancelled", elapsed_seconds=12000.0)
progress.close()
(Path(sys.argv[1]) / "result.txt").write_text(f"{time.monotonic() - began < 10} {waiting < 20000}")
qa_tools.give_screen()
qa_tools.say("THE SUMMARY")
'''
    ours, theirs = full_terminal()
    process = subprocess.Popen([sys.executable, "-c", script, str(tmp_path)], stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True,
                               preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0), env=os.environ | {"TERM": term, "LC_ALL": "C.UTF-8"})
    os.close(theirs)
    try:
        end = time.monotonic() + 15
        while not (tmp_path / "result.txt").is_file() and process.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
        assert (tmp_path / "result.txt").read_text() == "True True"
        assert jobs.beat(tmp_path / "heartbeat.json")["finished"] is True
        time.sleep(0.3)
        assert process.poll() is None  # the rest waits for a reader
        shown = b""
        while select.select([ours], [], [], 10)[0]:
            try:
                shown += os.read(ours, 65536)
            except OSError:
                break
        assert process.wait(10) == 0
    finally:
        process.kill()
        process.wait()
        os.close(ours)
    after = shown.decode().rpartition("\x1b[?1049l")[2]
    assert after.index("line 1 ") < after.index("line 39 ") < after.index("THE SUMMARY")
    assert ("Stopping, and saving" in after) == (term == "dumb") and ("\x1b[?1049h" in shown.decode()) == (term != "dumb")


def test_a_fault_of_the_dashboard_leaves_the_table(tmp_path):
    script = RUN + '''
time.sleep(0.4)
qa_tools.dashboard.board.lines = None
time.sleep(0.6)
print("echo", bool(__import__("termios").tcgetattr(2)[3] & 8), file=sys.stderr)
beats.emit(state="running", elapsed_seconds=5.0, exec_count=1000)
beats.emit(state="completed", elapsed_seconds=6.0)
qa_tools.say("The summary")
'''
    shown, same = in_terminal(script, str(tmp_path))
    after = shown.partition("\x1b[?1049l")[2]
    assert same and "TypeError" in after and "echo True" in after and re.search(r"0:05 of 1:00 +1,000 ", after) and "The summary" in after


NO_DASHBOARD = """import os, signal, sys
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
sys.path.insert(0, sys.argv[1])
import qa_tools
job = os.fork() if sys.argv[2] == "behind" else 0
if job:
    os.waitpid(job, 0)
    sys.exit()
if sys.argv[2] == "behind":
    os.setpgid(0, 0)
assert type(qa_tools.campaign_progress()) is qa_tools.Progress and qa_tools.dashboard is None
print("the answer")
"""


@pytest.mark.parametrize("way, why", [
    ("pipe", "this job has no terminal. Start it in a terminal window."),
    ("spt run", "this job has no terminal. Start it in a terminal window, without a pipe and without --json."),
    ("file", "what this job says goes into a file. Leave out the > or 2> to see it here."),
    ("dumb", "TERM is not set, or dumb, so nothing can be drawn."), ("behind", "this job runs in the background. Start it without & at the end."),
    ("no size", "this terminal has no size")])
def test_a_job_without_its_dashboard_says_once_why(tmp_path, way, why):
    if Path("/.dockerenv").exists() and way == "pipe":
        why = "this job has no terminal. Add -it to docker run."
    line = [sys.executable, "-c", NO_DASHBOARD, str(ROOT / "commands"), way]
    if way in ("pipe", "spt run", "file"):
        with (tmp_path / "said").open("w+") as said:
            done = subprocess.run(line, stdout=subprocess.PIPE, stderr=said if way == "file" else subprocess.PIPE, text=True, timeout=30,
                                  env=os.environ | ({"SPT_RUN": "1"} if way == "spt run" else {}))
            assert done.returncode == 0 and done.stdout == "the answer\n"
            told = (tmp_path / "said").read_text() if way == "file" else done.stderr
        assert told == f"No dashboard: {why}\n"
        return
    ours, theirs = os.openpty()
    if way != "no size":
        fcntl.ioctl(theirs, termios.TIOCSWINSZ, b"\x28\0\x78\0\0\0\0\0")
    done = subprocess.run(line, stdin=theirs, stdout=subprocess.PIPE, stderr=theirs, text=True, timeout=30, start_new_session=True,
                          preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0), env=os.environ | {"TERM": "dumb" if way == "dumb" else "xterm"})
    os.close(theirs)
    told = os.read(ours, 4096).decode()
    os.close(ours)
    assert done.stdout == "the answer\n" and told.startswith(f"No dashboard: {why}") and told.count("\n") == 1


def test_a_replay_without_its_picture_says_why(capsys):
    assert type(qa_tools.replay_progress()) is qa_tools.Progress
    said = capsys.readouterr()
    assert said.out == "" and re.fullmatch(r"No drawn result: this job has no terminal\..*\n", said.err)


def test_that_the_job_saves_is_in_the_file_at_once(tmp_path, monkeypatch, capfd):
    progress = qa_tools.Progress()
    beats = qa_tools.HeartbeatWriter(None, {}, progress=progress, latest=tmp_path / "heartbeat.json")
    beats.every(5.0)
    monkeypatch.setattr(progress, "live", True, raising=False)
    beats.emit(state="running", elapsed_seconds=8.0, test_case_count=5)
    beats.emit(state="running", elapsed_seconds=9.0, test_case_count=6)
    assert jobs.beat(tmp_path / "heartbeat.json")["test_case_count"] == 5
    said = capfd.readouterr().err
    beats.emit(state="running", elapsed_seconds=90.0, test_case_count=7, saving=True)
    beat = jobs.beat(tmp_path / "heartbeat.json")
    assert beat["test_case_count"] == 7 and beat["saving"] is True and beat["finished"] is False
    assert said and capfd.readouterr().err == ""  # it is no line of the table
