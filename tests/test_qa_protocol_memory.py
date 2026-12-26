"""Offline tests for the memory watch of qa-protocol (commands/qa_protocol_memory.py).

The host's side reads one real process. For the fuzzer's side the readings are written by hand, with a clock that the test
moves, so each test says exactly what the memory did while which case ran.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "commands") not in sys.path:
    sys.path.insert(0, str(ROOT / "commands"))

import qa_protocol_findings as qpf  # noqa: E402
import qa_protocol_memory as qpm  # noqa: E402
import qa_protocol_replay as qprp  # noqa: E402
import qa_protocol_watch as qpw  # noqa: E402
import qa_tools  # noqa: E402
from test_qa_protocol_replay import world  # noqa: E402, F401
from test_qa_protocol_target import Client, Clock, Watched, clock, report  # noqa: E402, F401

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")

MIB = 1 << 10  # in KiB


def status(size=100, peak=None, used=10, used_peak=None, files=4, private=50, shared=0):
    """A /proc/PID/status, in MiB."""
    return (f"Name:\tsrv\nVmPeak:\t{(peak or size) * MIB} kB\nVmSize:\t{size * MIB} kB\nVmHWM:\t{(used_peak or used + files + shared) * MIB} kB\n"
            f"RssAnon:\t{used * MIB} kB\nRssFile:\t{files * MIB} kB\nRssShmem:\t{shared * MIB} kB\nVmData:\t{private * MIB} kB\nThreads:\t1\n").encode()


def totals(*looks, seconds=10):
    """What each look gives, in MiB. looks: {pid: status} each."""
    made = qpm.Totals()
    return [tuple(value >> 10 for value in made.add({pid: qpm.parse(data) for pid, data in look.items()}, number * seconds))
            for number, look in enumerate(looks)]


# --------------------------------------------------------------------------------------------------
# What counts as memory of the target.
# --------------------------------------------------------------------------------------------------


def test_a_process_that_is_ending_has_no_memory():
    assert qpm.parse(b"Name:\tsrv\nState:\tZ (zombie)\nThreads:\t1\n") is None


def test_memory_that_was_given_back_at_once_is_seen():
    _, now = totals({1: status()}, {1: status(peak=3100, used_peak=514)})
    assert now == (10, 510, 50, 3050)  # used, most used, reserved, most reserved


def test_mapped_files_and_address_space_without_access_do_not_count():
    _, now = totals({1: status()}, {1: status(size=5100, files=2004)})
    assert now == (10, 10, 50, 50)


def test_shared_memory_does_not_count():
    _, now = totals({1: status()}, {1: status(size=500, shared=400)})
    assert now == (10, 10, 50, 50)


def test_a_fork_does_not_count_what_it_inherited_but_what_it_takes_then():
    assert totals({1: status()}, {1: status(), 2: status()}, {1: status(), 2: status(size=2100, private=2050)})[1:] == [
        (10, 10, 50, 50), (10, 10, 2050, 2050)]


def test_a_worker_that_is_started_again_takes_its_memory_again_without_growth():
    boss, worker = status(), status(size=700, used=400, private=600)
    looks = totals({1: boss, 2: worker}, {1: boss}, {1: boss, 3: status()}, {1: boss, 3: worker}, {1: boss, 3: status(size=1100, used=800, private=1000)})
    assert looks[0] == looks[1] == looks[2] == looks[3] == (410, 410, 650, 650)
    assert looks[4][0] == 800 and looks[4][2] == 1000  # without the 10 and 50 MiB that the new one inherited


def test_a_server_with_a_process_for_each_connection_is_judged_by_each_of_them():
    looks = []
    for number, size in enumerate((500, 900, 1400, 1900), 2):
        looks += [{1: status()}, {1: status(), number: status(size=size, private=size)}]
    reserved = [now[2] for now in totals(*looks, seconds=0.1)]
    assert reserved == [50, 500, 50, 900, 50, 1400, 50, 1900]


def test_a_new_process_that_gave_the_memory_back_before_the_first_look_is_seen():
    assert totals({1: status()}, {1: status(), 2: status(peak=3100, used_peak=514)})[1] == (10, 510, 50, 3050)


def test_the_peaks_that_a_fork_has_from_a_large_parent_are_not_its_own():
    big = status(size=2100, used=2000, private=2050)
    assert totals({1: big}, {1: big, 2: status(peak=2100, used_peak=2004)})[1] == (2000, 2000, 2050, 2050)


def test_what_a_new_worker_needs_for_its_start_is_no_growth():
    boss, worker = status(), status(size=300, private=250)
    assert totals({1: boss, 2: worker}, {1: boss}, {1: boss, 3: status(size=300, private=250, peak=1800)})[2][3] < 400


def test_a_growth_that_was_seen_in_pieces_counts_as_one():
    whole = qpm.Jump(0, 5000 * MIB, 1.0, 2.0, 2.0, ())
    pieces = [qpm.Jump(0, 1250 * MIB, 1 + at, 1.25 + at, 1.25 + at, ()) for at in (0, 0.25, 0.5, 0.75)]
    limit = 1024 * MIB
    assert not any(whole.excused_by(piece, limit) for piece in pieces) and whole.excused_by(qpm.joined(pieces)[-1], limit)


def test_another_program_in_the_same_process_begins_anew():
    big, small = status(size=9000, private=8000, used=700), status(size=300, private=200, used=100)
    assert totals({1: status()}, {1: big}, {1: small})[2] == (0, 0, 0, 0)


def test_the_shadow_of_a_sanitizer_does_not_count():
    shadow = 20 << 20
    assert totals({1: status()}, {1: status(size=100 + shadow, private=50 + shadow)})[1] == (10, 10, 0, 0)
    first, now = totals({1: status(size=100 + shadow, private=50)}, {1: status(size=100 + shadow, peak=3100 + shadow, private=50)})
    assert now == (10, 10, 50, 3050)


CHILD = """
import mmap, sys
kept = []
for line in sys.stdin:
    word, size = line.split()
    area = mmap.mmap(-1, int(size) << 20, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    if word == "fill":
        for _ in range(int(size)):
            area.write(bytes(1 << 20))
        kept.append(area)
    else:
        area.close()
    print("done", flush=True)
"""


@pytest.fixture
def child(tmp_path):
    proc = subprocess.Popen([sys.executable, "-c", CHILD], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def tell(word, size):
        proc.stdin.write(f"{word} {size}\n")
        proc.stdin.flush()
        assert proc.stdout.readline() == "done\n"

    tell("reserve", 1)
    (tmp_path / "cgroup.procs").write_text(f"{proc.pid}\n")
    yield types.SimpleNamespace(tell=tell, pids=tmp_path / "cgroup.procs", proc=proc)
    proc.stdin.close()
    proc.wait()
    proc.stdout.close()


def test_a_real_process_is_read_all_the_time(tmp_path, child):
    place = tmp_path / "memory.bin"
    place.touch()
    sampler, watch = qpm.Sampler(place, 3), qpm.Watch(place, 256)
    sampler.begin(lambda: child.pids)
    try:
        deadline = time.monotonic() + 10
        watch.new_target(3)
        while not watch.known() and time.monotonic() < deadline:
            time.sleep(0.01)
        watch.ready()
        watch.sent((1, "small"))
        child.tell("reserve", 100)
        watch.answered()
        watch.fresh()
        assert watch.look() is None
        watch.sent((2, "huge"))
        child.tell("reserve", 2000)
        watch.answered()
        watch.fresh()
        jump = watch.look()
        assert 1900 * MIB < jump.reserved < 2100 * MIB and jump.used < 20 * MIB and (2, "huge") in jump.cases
        watch.sent((3, "full"))
        child.tell("fill", 80)
        watch.answered()
        watch.fresh()
        jump = watch.look()
        assert 60 * MIB < jump.used < 90 * MIB and jump.cases[-1] == (3, "full")
    finally:
        sampler.end()
    assert sampler.unread == "" and sampler.most_reserved > 1900 * MIB


@pytest.mark.parametrize("find, said", [(lambda: None, "ended first"), (lambda: Path("/proc/self/mem"), "Error")])
def test_memory_that_cannot_be_read_is_said_and_ends_nothing(tmp_path, find, said):
    (tmp_path / "memory.bin").touch()
    sampler = qpm.Sampler(tmp_path / "memory.bin", 1)
    sampler.begin(find)
    sampler._thread.join(5)
    sampler.end()
    assert said in sampler.unread and sampler.number == 0


def test_a_docker_that_answers_too_late_is_not_taken_for_a_short_start(tmp_path, monkeypatch):
    monkeypatch.setattr(qpm, "FRESH_SECONDS", 0.05)
    (tmp_path / "memory.bin").touch()
    late, sampler = threading.Event(), qpm.Sampler(tmp_path / "memory.bin", 1)
    sampler.begin(lambda: late.wait(10) and None)
    sampler.end()
    told = sampler.unread
    late.set()
    assert told == "it was not read yet"


# --------------------------------------------------------------------------------------------------
# Which case gets the blame.
# --------------------------------------------------------------------------------------------------


class Meter:
    """The host's side, played by hand: a new reading each time that the clock moves."""

    def __init__(self, path):
        path.touch()
        self.path, self.place = path, os.open(path, os.O_RDWR)
        self.number, self.start, self.born = 0, 1, Clock.now
        self.used = self.reserved = 10 * MIB
        self.most_used = self.most_reserved = 0
        self.silent = False
        self.alone = None  # what happens to a target of some age: (seconds, MiB)

    def restart(self):
        self.start, self.born, self.used, self.reserved = self.start + 1, Clock.now, 10 * MIB, 10 * MIB
        self.most_used = self.most_reserved = 0

    def read(self):
        if self.silent:
            return
        if self.alone is not None and Clock.now - self.born >= self.alone[0]:
            self.reserved = self.alone[1] * MIB
        self.number += 1
        qpm.write(self.place, qpm.Reading(self.number, self.start, self.born, Clock.now, Clock.now, self.used, max(self.used, self.most_used),
                                          self.reserved, max(self.reserved, self.most_reserved)))
        self.most_used = self.most_reserved = 0

    def tick(self, seconds=0.002):
        Clock.now += seconds
        self.read()

    def brief(self, mib):
        """Asked for and given back between two readings."""
        self.most_reserved = self.reserved + mib * MIB


@pytest.fixture
def meter(tmp_path, monkeypatch, clock):  # noqa: F811
    made = Meter(tmp_path / "memory.bin")
    monkeypatch.setattr(qpm, "time", types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=made.tick))
    monkeypatch.setattr(qpw, "time", types.SimpleNamespace(monotonic=lambda: Clock.now, sleep=made.tick))
    made.read()
    yield made
    os.close(made.place)


@pytest.fixture
def seen(meter):
    watch = qpm.Watch(meter.path, 1024)
    watch.new_target(1)
    watch.ready()
    return watch


def case(watch, meter, number, during=lambda: None, seconds=0.004):
    watch.sent((number, f"m{number}"))
    meter.tick(seconds / 2)
    during()
    meter.tick(seconds / 2)
    watch.answered()
    Clock.now += 0.0001


def test_a_jump_names_the_case_that_ran(meter, seen):
    for number in range(1, 5):
        case(seen, meter, number)
        assert seen.look() is None
    case(seen, meter, 5, lambda: meter.brief(3000))
    jump = seen.look()
    assert (jump.used, jump.reserved >> 10, jump.cases) == (0, 3000, ((5, "m5"),))
    case(seen, meter, 6)
    assert seen.look() is None


def test_a_target_that_goes_on_after_its_answer_is_not_blamed_on_the_next_case_alone(meter, seen):
    case(seen, meter, 7)
    meter.tick()
    meter.brief(3000)
    meter.tick()
    Clock.now += 0.001
    case(seen, meter, 8)
    assert seen.look().cases == ((7, "m7"), (8, "m8"))


def test_a_reading_that_comes_late_leaves_both_cases_as_suspects(meter, seen):
    case(seen, meter, 1)
    meter.tick()
    seen.sent((2, "m2"))
    meter.brief(3000)
    seen.answered()
    Clock.now += 0.001
    seen.sent((3, "m3"))  # sent before the next reading
    meter.tick()
    assert seen.look().cases == ((2, "m2"), (3, "m3"))


def test_used_memory_counts_from_a_quarter_of_the_limit_on(meter, seen):
    case(seen, meter, 1, lambda: setattr(meter, "used", meter.used + 250 * MIB))
    assert seen.look() is None
    for _ in range(100):
        meter.tick(0.01)
    case(seen, meter, 2, lambda: setattr(meter, "used", meter.used + 260 * MIB))
    jump = seen.look()
    assert jump.used == 260 * MIB and jump.cases == ((2, "m2"),)


def test_memory_that_fills_over_seconds_within_one_case_is_one_jump(meter, seen):
    def fill():
        for _ in range(50):
            meter.used += 10 * MIB
            meter.tick(0.1)

    case(seen, meter, 1)
    case(seen, meter, 2, fill)
    jump = seen.look()
    assert jump.used >= 490 * MIB and jump.cases == ((2, "m2"),)


def test_slow_growth_over_many_cases_is_none(meter, seen):
    for number in range(1, 200):
        case(seen, meter, number, lambda: setattr(meter, "used", meter.used + 8 * MIB), 0.05)
        assert seen.look() is None
    assert meter.used > 1500 * MIB


def test_the_first_case_waits_for_the_first_reading_but_not_for_ever(meter, seen, monkeypatch):
    tick = meter.tick
    meter.restart()
    seen.new_target(2)
    seen.ready()
    assert seen.known()
    case(seen, meter, 1, lambda: meter.brief(3000))
    assert seen.look().cases == ((1, "m1"),)
    meter.silent, waited = True, []
    monkeypatch.setattr(qpm.time, "sleep", lambda seconds: (waited.append(seconds), tick(seconds)))
    for start in range(3, 9):
        meter.restart()
        seen.new_target(start)
        seen.ready()
    assert sum(waited) == pytest.approx(qpm.MAX_UNREAD * qpm.FRESH_SECONDS, rel=0.05)
    meter.silent = False
    meter.restart()
    meter.read()
    seen.new_target(9)
    seen.ready()
    assert seen.known() and seen._unread == 0  # so the next one is waited for again


def test_the_same_request_with_each_case_does_not_add_up(meter, seen):
    for number in range(1, 100):
        case(seen, meter, number, lambda: meter.brief(900))
        assert seen.look() is None


def test_more_readings_than_the_file_keeps_are_no_error(meter, seen, monkeypatch):
    monkeypatch.setattr(qpm, "PLACES", 500)
    seen.sent((1, "m1"))
    for _ in range(qpm.PLACES + 100):
        meter.tick()
    meter.reserved += 2000 * MIB
    meter.tick()
    assert seen.look().cases == ((1, "m1"),)


def test_a_malformed_file_is_an_error(meter, seen):
    meter.silent = True
    os.pwrite(meter.place, b"\xff" * 20, 0)
    with pytest.raises(ValueError, match="malformed"):
        seen.look()


# --------------------------------------------------------------------------------------------------
# In a session.
# --------------------------------------------------------------------------------------------------


class Metered(Client):
    """The host command's side, with a target whose memory the test sets."""

    def __init__(self, meter, limit=1024, **settings):
        super().__init__(memory_mb=limit, **settings)
        self.meter = meter

    def memory(self, limit_mb, window=qpm.WINDOW_SECONDS):
        return qpm.Watch(self.meter.path, limit_mb, window)

    def start(self, why, port, *, cancelled=None):
        if cancelled is not None and cancelled():
            return None
        said = super().start(why, port)
        self.meter.restart()
        self.meter.tick(0.1)
        return said


@pytest.fixture
def job(tmp_path, meter):
    made = Watched(tmp_path, "a", Metered(meter), resume=False)
    made.watch.begin(iter(()), 0)
    made.watch.normal = lambda: iter([("kv", meter.tick)])
    made.meter = meter

    def fuzz(during=lambda: None, **more):
        def step():
            meter.tick()
            during()
            meter.tick()
        return Watched.fuzz(made, during=step, **more)

    made.fuzz = fuzz
    return made


def finding_of(tmp_path, job):
    counts, _ = job.end()
    (finding,) = report(tmp_path, counts)
    return finding


def test_a_jump_is_a_finding_with_its_message_and_the_target_is_replaced(tmp_path, job):
    job.fuzz()
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert job.ends() == [("by_memory", 2, 2, 1)] and job.client.asked == ["memory_jump"] and job.segments() == ["memory_jump", None]
    facts = job.watch.judge.facts
    assert (facts["jumps"], facts["by_itself"], facts["like_normal"], facts["not_compared"]) == (1, 0, 0, 0)
    finding = finding_of(tmp_path, job)
    assert (finding["rule_id"], finding["severity"], finding["confidence"], finding["cwe"], finding["fields"]) == (
        "target-huge-allocation", "high", "medium", ["CWE-789"], ["kv.key"])
    assert "asked for 3000 MiB more and used none of that" in finding["message"] and "did not do that within" in finding["message"]


def test_a_target_that_works_on_a_message_before_all_of_it_is_sent(job):
    job.fuzz()
    transmit = job.wire.send

    def slowly(data):
        job.meter.tick()
        job.meter.brief(3000)
        job.meter.tick()
        return transmit(data)

    job.wire.send = slowly
    job.fuzz()
    job.wire.send = transmit
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("by_memory", 2, 2)]


def test_an_answer_that_leads_to_the_next_message_is_not_one_to_the_last_case(job):
    job.fuzz()
    job.meter.tick()
    job.tracker.watch.memory._cases[-1][1] = done = Clock.now
    Clock.now += 1
    job.tracker.current_index = 2
    job.watch.answered()  # a login, before case 2 sends its own message
    assert job.watch.memory._cases[-1][1] == done


def test_a_new_target_that_ends_while_it_is_watched_compares_nothing(job):
    job.fuzz()
    for _ in range(100):
        job.meter.tick(0.1)
    restart = job.meter.restart

    def dies_soon():
        restart()
        job.meter.tick(0.1)
        job.meter.silent = True

    job.meter.restart = dies_soon
    job.watch.judge._calm = 0
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert job.watch.judge.facts["not_compared"] == 1 and job.watch.judge.calm < 10.5


def test_small_growth_without_traffic_does_not_excuse_a_much_larger_one(job):
    job.meter.alone = (2, 1200)
    Clock.now += 0.9
    job.fuzz()
    job.fuzz(lambda: job.meter.brief(50_000))
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("by_memory", 2, 2)] and job.watch.judge.facts["by_itself"] == 0


def test_a_target_that_jumped_says_nothing_of_calm(job, monkeypatch):
    monkeypatch.setattr(qpm, "FREE_FINDS", 0)
    job.watch.judge.spent(1000)
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    Clock.now += 300
    job.fuzz()
    assert job.watch.judge.calm < 5


def test_a_second_jump_is_found_on_the_new_target(job):
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("by_memory", 1, 1), ("by_memory", 2, 2)]


def test_a_target_whose_jump_was_not_compared_is_replaced_when_there_is_time(job, monkeypatch):
    monkeypatch.setattr(qpm, "FREE_FINDS", 0)
    job.watch.judge.spent(5)
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("by_memory", 1, 1)] and job.client.asked == [] and job.watch.judge.facts["not_compared"] == 1
    Clock.now += 60
    job.fuzz()
    job.fuzz()
    assert job.client.asked == ["memory_jump"] and len(job.ends()) == 1


def test_a_target_that_does_it_by_itself_gives_no_finding(tmp_path, job):
    job.meter.alone = (2, 3000)
    for _ in range(300):
        Clock.now += 0.02
        job.fuzz()
    assert job.ends() == [] and job.watch.judge.facts["by_itself"] >= 1 and job.client.asked == ["memory_jump"]


def test_a_target_that_grows_slowly_by_itself_gives_no_finding(job, monkeypatch):
    job.fuzz()
    grown = {}

    def grow():
        for _ in range(40):
            job.meter.used += 10 * MIB
            job.meter.tick(0.1)

    restart, sleep = job.meter.restart, qpw.time.sleep

    def again():
        restart()
        grown["on"] = True

    def slept(seconds):
        if grown.get("on"):
            job.meter.used += int(seconds * 100 * MIB)
        sleep(seconds)

    job.meter.restart = again
    monkeypatch.setattr(qpw.time, "sleep", slept)
    job.fuzz(grow)  # 400 MiB in 4 seconds, and so does a target without a case
    job.fuzz()
    assert job.ends() == [] and job.watch.judge.facts["by_itself"] == 1


def test_slow_growth_without_traffic_does_not_excuse_a_sudden_one():
    judge = qpm.Judge(1024)
    slow = qpm.Jump(400 * MIB, 0, 1.0, 5.0, 5.0, ())
    judge.grew_alone(slow)
    assert judge.own(slow) and not judge.own(slow._replace(since=4.99))
    assert judge.own(slow._replace(reserved=900 * MIB))  # below the limit, so it does not matter
    assert not judge.own(slow._replace(reserved=1100 * MIB))


@pytest.mark.parametrize("sends", [lambda: False, None])
def test_a_message_that_did_not_get_there_was_not_tried(job, sends):
    def silent():
        job.meter.silent = True
        Clock.now += 0.001

    job.watch.normal = lambda: iter([("kv", sends or silent)])
    job.session.fuzz_node = "mine"
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert job.watch.judge._tried == set() and job.session.fuzz_node == "mine" and len(job.ends()) == 1


def test_a_long_case_is_looked_through_quickly(meter, seen):
    seen.sent((1, "m1"))
    for _ in range(15_000):
        meter.tick()
    began = time.process_time()
    assert seen.look() is None and time.process_time() - began < 3


def test_the_campaign_goes_on_with_the_message_that_it_was_at(job):
    def through():
        for path in ("kv", "other"):
            job.session.fuzz_node = path
            yield path, job.meter.tick

    job.watch.normal, job.session.fuzz_node = through, "kv"
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    assert job.session.fuzz_node == "kv" and job.watch.judge._tried == {"kv", "other"}


def test_a_message_that_was_not_tried_unfuzzed_lowers_the_confidence(tmp_path, job):
    job.watch.normal = lambda: iter([("other", job.meter.tick)])
    job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    finding = finding_of(tmp_path, job)
    assert finding["confidence"] == "low" and "was not tried, so it may need as much" in finding["message"]


def test_what_a_good_message_needs_too_is_no_finding(job):
    meter_tick = job.meter.tick

    def good():
        job.meter.brief(2900)
        job.meter.tick()

    job.watch.normal = lambda: iter([("other", meter_tick), ("kv", good)])
    for _ in range(3):
        job.fuzz(lambda: job.meter.brief(3000))
    job.fuzz()
    facts = job.watch.judge.facts
    assert job.ends() == [] and (facts["like_normal"], facts["normal_reserved_mb"]) == (3, 2900) and job.client.asked == ["memory_jump"]
    job.fuzz(lambda: job.meter.brief(9000))  # far more than a good one needs
    job.fuzz()
    assert [end[:3] for end in job.ends()] == [("by_memory", 5, 5)]


def test_a_jump_before_the_end_of_the_target_is_a_finding_besides_the_crash(job):
    def dies():
        job.meter.brief(3000)
        job.meter.tick()
        job.meter.silent = True
        job.client.dies()

    job.fuzz()
    job.fuzz(dies)
    job.meter.silent = False
    job.fuzz()
    assert sorted(end[:3] for end in job.ends()) == [("by_memory", 2, 2), ("in_flight", 2, 2)]


def test_a_target_that_is_busy_with_its_memory_does_not_hang(tmp_path, meter):
    job = Watched(tmp_path, "a", Metered(meter, silence_seconds=30), resume=False)
    job.watch.begin(iter(()), 0)
    job.fuzz()
    meter.tick()

    def fill():
        meter.used += 600 * MIB
        meter.tick()

    job.fuzz(during=fill, reply=b"")
    Clock.now += 100
    job.fuzz(reply=b"")
    assert job.ends() == [("by_memory", 2, 2, 1)] and job.client.asked == ["memory_jump"]


def test_a_jump_of_the_last_case_is_counted_at_the_end(tmp_path, job):
    job.fuzz()
    job.fuzz()
    job.meter.brief(3000)
    job.stopping = True
    job.meter.tick()
    job.watch.finish(True)
    assert job.ends() == [("by_memory", 2, 2, 1)] and job.client.asked == []
    finding = finding_of(tmp_path, job)
    assert finding["confidence"] == "low" and "not compared with a new target" in finding["message"]


def test_a_target_that_does_not_start_only_for_the_comparison_is_no_error(job, monkeypatch):
    def fails(*args, **kwargs):
        raise qa_tools.QAToolError("TARGET_START_FAILED", "no")

    job.fuzz(lambda: job.meter.brief(3000))
    monkeypatch.setattr(job.client, "start", fails)
    job.watch.finish(False)
    assert job.ends() == [("by_memory", 1, 1, 1)] and job.watch.judge.facts["not_compared"] == 1
    assert job.tracker.ended_start == job.client.number  # so that its end is not blamed on the last case


def test_a_file_that_breaks_ends_the_watch_and_not_the_campaign(job, capsys):
    job.fuzz()
    os.pwrite(job.meter.place, b"\xff" * 20, 0)
    job.meter.silent = True
    job.fuzz()
    job.fuzz()
    assert job.watch.memory is None and "no longer watched" in capsys.readouterr().out


def test_without_a_limit_nothing_is_read(tmp_path, meter):
    job = Watched(tmp_path, "a", Metered(meter, limit=0), resume=False)
    assert job.watch.memory is None
    job.fuzz(during=lambda: meter.brief(9000))
    job.fuzz()
    assert job.ends() == []


def test_the_facts_of_a_session_are_checked():
    good = dict(qpm.Judge(1024).facts)
    assert qpm.checked_facts(good) == good and qpm.checked_facts(None) is None and qpm.notes(good) == []
    for bad in ([], {**good, "jumps": -1}, {**good, "jumps": True}, {**good, "more": 1}, {**good, "jumps": None}):
        with pytest.raises(ValueError):
            qpm.checked_facts(bad)
    assert "by itself" not in " ".join(qpm.notes({**good, "by_itself": 2})) and len(qpm.notes({**good, "by_itself": 1, "like_normal": 1})) == 2


# --------------------------------------------------------------------------------------------------
# Replay.
# --------------------------------------------------------------------------------------------------


@pytest.fixture
def replayed(world, tmp_path, monkeypatch):  # noqa: F811
    """Replays a job with a memory finding, against a server whose memory is played."""
    place, state = tmp_path / "memory.bin", {"on": True, "number": 0}
    place.touch()
    handle = os.open(place, os.O_RDWR)

    def read(client, reserved=0):
        state["number"] += 1
        now = time.monotonic()
        qpm.write(handle, qpm.Reading(state["number"], client.starts, now, now, time.monotonic(), 0, 0, 0, reserved * MIB))

    def go(act, *, limit=1024, own=1024, alone=0, unread=0, **options):
        def setup(client):
            state["client"], before = client, client.state
            begin = client.start

            def start(*args, **more):
                said = begin(*args, **more)
                state["on"] = client.starts != unread
                if state["on"]:
                    read(client)
                state["asked"] = 0
                return said

            def asked():
                said = before()
                said["container"]["settings"] = {"memory_mb": own}
                if client.starts and state["on"]:
                    state["asked"] = state.get("asked", 0) + 1
                    read(client, alone if state["asked"] == 3 else 0)
                return said

            client.state, client.start = asked, start
            client.memory = lambda limit_mb: qpm.Watch(place, limit_mb)

        def served(server, line):
            size = act(server, line)
            if state["on"]:
                read(state["client"], size or 0)

        monkeypatch.setattr(qprp.SourceJob, "memory_mb", lambda self: limit)
        monkeypatch.setattr(qpm, "FRESH_SECONDS", 0.02)
        return world.replay(served, setup=setup, **options)

    yield go
    os.close(handle)


def test_a_control_whose_memory_was_not_read_is_none(world, replayed):  # noqa: F811
    world.job.part((b"PING\n", b"OK\r\n"), (b"HUGE\n", b"OK\r\n"))
    _found(world, 2)
    (said,) = replayed(lambda server, line: 3000 if line == "HUGE" else 0, attempts=1, unread=2)
    assert said["verdict"] == "reproduced" and world.client.starts == 4  # an attempt, two controls and the one that names the case


def _found(world, case, first=None):  # noqa: F811
    world.job.finding(qpf.MEMORY_RULE, case, first=first, basis="by_memory")


def test_a_replay_brings_the_jump_back_and_names_its_case(world, replayed):  # noqa: F811
    world.job.part((b"PING\n", b"OK\r\n"), (b"PING\n", b"OK\r\n"), (b"HUGE\n", b"OK\r\n"), (b"PONG\n", b"OK\r\n"))
    _found(world, 4, first=2)
    (said,) = replayed(lambda server, line: 3000 if line == "HUGE" else 0)
    assert (said["verdict"], said["needs"], said["reproduced"], said["damaged_by"]["index"]) == ("reproduced", "case", 3, 3)
    assert said["attempts"][0]["memory_grew"][0]["reserved_mb"] == 3000
    text = qprp.confirmed({"title": "T", "rule_id": qpf.MEMORY_RULE, "severity": "high"}, said, "found")
    assert "the memory grew after case 3" in text["message"] and text["confidence"] == "high" and text["cwe"] == ["CWE-789"]


def test_a_replay_of_another_finding_says_that_the_memory_grew(world, replayed):  # noqa: F811
    world.job.part((b"PING\n", b"OK\r\n"), (b"HUGE\n", None)).finding("target-died-sigabrt", 2)
    (said,) = replayed(lambda server, line: 3000 if line == "HUGE" else 0, attempts=1)
    assert (said["verdict"], said["reason"]) == ("not_reproduced", "in 1 of 1 attempts the target's memory jumped: it asked for 3000 MiB more and used none of that")


def test_jumps_of_different_sizes_are_counted_as_one_thing(world, replayed):  # noqa: F811
    world.job.part((b"PING\n", b"OK\r\n"), (b"HUGE\n", None)).finding("target-died-sigabrt", 2)
    sizes = iter(range(3000, 4000))
    (said,) = replayed(lambda server, line: next(sizes) if line == "HUGE" else 0, attempts=3)
    # The first one of 3000 MiB is the look at the case alone.
    assert said["reason"] == "in 3 of 3 attempts the target's memory jumped: it asked for 3001 MiB more and used none of that (the first time)"


def test_a_jump_that_needs_an_earlier_message_needs_the_sequence(world, replayed):  # noqa: F811
    world.job.part((b"ARM\n", b"OK\r\n"), (b"FIRE\n", b"OK\r\n"))
    _found(world, 2)
    (said,) = replayed(lambda server, line: 3000 if line == "FIRE" and "ARM" in server.lines else 0, attempts=2)
    assert (said["verdict"], said["needs"], said["damaged_by"]["index"]) == ("reproduced", "sequence", 2)


def test_a_much_smaller_growth_without_traffic_does_not_reject_a_jump(world, replayed):  # noqa: F811
    world.job.part((b"HUGE\n", b"OK\r\n"))
    _found(world, 1)
    (said,) = replayed(lambda server, line: 50_000 if line == "HUGE" else 0, alone=1200, attempts=1)
    assert said["verdict"] == "reproduced"


def test_an_attempt_whose_memory_was_not_read_is_made_again(world, replayed):  # noqa: F811
    world.job.part((b"HUGE\n", b"OK\r\n"))
    _found(world, 1)
    (said,) = replayed(lambda server, line: 3000 if line == "HUGE" else 0, attempts=2, unread=2)
    assert (said["verdict"], said["reproduced"], said["of"]) == ("reproduced", 2, 2)


@pytest.mark.parametrize("size, alone, own, verdict", [
    (0, 0, 1024, "not_reproduced"), (900, 0, 1024, "not_reproduced"), (3000, 3000, 1024, "not_replayable"), (3000, 0, 0, "not_replayable")])
def test_what_does_not_confirm_a_jump(world, replayed, size, alone, own, verdict):  # noqa: F811
    world.job.part((b"PING\n", b"OK\r\n"), (b"HUGE\n", b"OK\r\n"))
    _found(world, 2)
    (said,) = replayed(lambda server, line: size if line == "HUGE" else 0, alone=alone, own=own, attempts=1)
    assert said["verdict"] == verdict, json.dumps(said)


def test_what_the_log_said_at_a_later_crash_is_not_told_of_the_jump():
    signals = types.SimpleNamespace(_at_end={1: {"asan": {"count": 1, "line": 3}}}, _routine=set(), _steady={}, _found={}, _finding=lambda *args, **more: {})
    end = {"start": 1, "basis": "by_memory"}
    jump, crash = {"rule_id": qpf.MEMORY_RULE, "attribution": end, "message": "m"}, {"rule_id": "target-died-sigabrt", "message": "m",
                                                                                    "attribution": {"start": 1, "basis": "in_flight"}}
    qpf.SignalReport.explain_ends(signals, "kv", [jump, crash])
    assert "target_log_at_end" not in jump and crash["target_log_at_end"][0]["name"] == "asan"
