"""The memory of a protocol target: does one message make it take a lot?

The host command reads the memory of the target's processes every few milliseconds (Sampler) and writes each reading to a
small file, over the oldest one. The fuzzer reads that file between two cases (Watch) and knows which cases ran while the
memory grew.
Nothing is asked of the target, and nothing in it has to change.

Two numbers count. "used" is memory that the target has written to. "reserved" is memory that it asked for, used or not.
Linux keeps the highest value of both for each process, so a request that was freed at once is seen too. A request that the
kernel refused leaves no trace there. Mapped files are no memory of the target's own and do not count, and neither does
address space without access rights, which some runtimes take in advance.
"""

from __future__ import annotations

import collections
import os
import re
import struct
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import job_answers

DEFAULT_MB = 1024
# Reserving memory costs a program little, and a new thread reserves up to 136 MiB. Used memory counts from this part on.
USED_SHARE = 4
# At most this part of one processor goes into the readings.
SAMPLE_SECONDS, MAX_SAMPLE_SECONDS, SAMPLE_SHARE = 0.002, 0.1, 20
MAX_PROCESSES = 200
# A process that lived this long is a worker, and the next one takes its place.
WORKER_SECONDS = 1.0
# No server asks for this much. AddressSanitizer and others reserve it when a program starts.
SHADOW_KIB = 1 << 30
# Number, start of the target, when that was, both times of the reading, then in KiB: used, most used, reserved, most reserved. And the number again: a
# record that is read while it is written has two different ones. The first place has a copy of the newest record.
RECORD = struct.Struct("<QQdddQQQQQ")
# Two minutes. A sparse file, so a short job uses little of its 5 MiB.
PLACES = 65536
# Memory that fills slowly counts as one growth when it happens within this time, or within one case.
WINDOW_SECONDS = 0.25
# The part of a growth that the cases to name have to explain.
MOST = 0.9
# How long a new target without traffic is watched, at most, and how much of the session's time that and the new targets may
# take after the first ones.
IDLE_SECONDS, FREE_FINDS, SHARE = 30.0, 3, 0.1
# A target that grows by itself does so at about the same age each time.
AGE_MARGIN_SECONDS = 1.0
# How long the campaign's own messages may take when SPT looks whether they need as much memory.
NORMAL_SECONDS, MAX_NORMAL = 10.0, 50
FRESH_SECONDS = 1.0
# After so many targets in a row that could not be read, the next ones do not wait for that.
MAX_UNREAD = 3
MAX_CASES = 10_000
_FIELDS = re.compile(rb"^(VmPeak|VmSize|VmHWM|VmData|RssAnon|RssFile|RssShmem):\s+([0-9]+) kB$", re.MULTILINE)


class Memory(NamedTuple):
    """What Linux says of one process, in KiB."""

    used: int  # now, without files
    used_peak: int  # with files and shared memory
    files: int  # and shared memory
    reserved: int  # now, private and writable
    reserved_peak: int  # all address space
    other: int  # address space that is not in reserved


def parse(status: bytes) -> Memory | None:
    """The memory in a /proc/PID/status, None for a process that is ending and has none."""
    found = {name: int(value) for name, value in _FIELDS.findall(status)}
    if len(found) < 7:
        return None
    return Memory(found[b"RssAnon"], found[b"VmHWM"], found[b"RssFile"] + found[b"RssShmem"], found[b"VmData"], found[b"VmPeak"],
                  max(0, found[b"VmSize"] - found[b"VmData"]))


class Totals:
    """The memory of all processes of the target, without what a new process has only inherited."""

    def __init__(self) -> None:
        self._known: dict[int, Memory] = {}
        # What does not count of each process: (used, reserved).
        self._inherited: dict[int, tuple[int, int]] = {}
        # What each process counts for at least: as much as the worker that it came after. A worker that is started again takes
        # its memory again, and that is no growth. A process that lived only for one connection is no such worker.
        self._floors: dict[int, tuple[int, int]] = {}
        self._since: dict[int, float] = {}  # when each was seen first
        self._ended: list[tuple[int, int]] = []

    def add(self, now: dict[int, Memory], at: float) -> tuple[int, int, int, int]:
        """at: the time. Returns used, the most that was used since the last call, reserved, the most that was reserved since then."""
        known, inherited = self._known, self._inherited
        # A new process begins as a copy of another one.
        parent = (max(memory.used for memory in known.values()), max(memory.reserved for memory in known.values())) if known else (0, 0)
        size = (max(memory.used + memory.files for memory in known.values()),
                max(memory.reserved + memory.other for memory in known.values())) if known else (0, 0)
        for pid in known.keys() - now.keys():
            floor, base = self._floors.pop(pid), inherited.pop(pid)
            if at - self._since.pop(pid) >= WORKER_SECONDS:
                floor = max(floor[0], known[pid].used - base[0]), max(floor[1], known[pid].reserved - base[1])
            if any(floor):
                self._ended.append(floor)
        self._ended.sort(key=sum)
        used = sum(item[0] for item in self._ended)
        reserved = sum(item[1] for item in self._ended)
        more_used = more_reserved = 0
        for pid, memory in now.items():
            before, fork = known.get(pid), False
            if before is not None and memory.reserved_peak < before.reserved_peak:  # it started another program
                inherited[pid], before = (memory.used, memory.reserved), None
            elif before is None:
                inherited[pid] = (min(memory.used, parent[0]), min(memory.reserved, parent[1]))
                fork = bool(known)
                self._since[pid] = at if known else float("-inf")
                self._floors[pid] = floor = self._ended.pop() if self._ended else (0, 0)
                used, reserved = used - floor[0], reserved - floor[1]
            if memory.reserved - (before.reserved if before is not None else inherited[pid][1]) >= SHADOW_KIB:
                inherited[pid] = (inherited[pid][0], memory.reserved)
            top_used, top_reserved = memory.used, memory.reserved
            if before is None:
                # The peaks of a fork begin with the size of its parent. A new worker can need more for its start than it keeps.
                if fork and not any(self._floors[pid]):
                    top_used += max(0, memory.used_peak - max(memory.used + memory.files, size[0]))
                    grown = memory.reserved_peak - max(memory.reserved + memory.other, size[1])
                    top_reserved += grown if SHADOW_KIB > grown > 0 else 0
            else:
                if memory.used_peak > before.used_peak:
                    top_used = max(top_used, memory.used_peak - max(memory.files, before.files))
                if SHADOW_KIB > memory.reserved_peak - before.reserved_peak > 0:
                    top_reserved = max(top_reserved, memory.reserved_peak - max(memory.other, before.other))
            floor = self._floors[pid]
            used += max(floor[0], memory.used - inherited[pid][0])
            reserved += max(floor[1], memory.reserved - inherited[pid][1])
            more_used = max(more_used, top_used - max(memory.used, inherited[pid][0] + floor[0]))
            more_reserved = max(more_reserved, top_reserved - max(memory.reserved, inherited[pid][1] + floor[1]))
        self._known = now
        return used, used + more_used, reserved, reserved + more_reserved


class Reading(NamedTuple):
    """One look at the target. Times are those of the monotonic clock, which all containers of a host share."""

    number: int
    start: int  # which start of the target
    born: float  # when the target was started
    began: float
    ended: float
    used: int
    most_used: int  # since the reading before
    reserved: int
    most_reserved: int


class Sampler:
    """The host's side, for one start of the target. The file exists already."""

    def __init__(self, path: Path, start: int, number: int = 0, proc: Path = Path("/proc")) -> None:
        self._path, self._start, self._proc = path, start, proc
        self.number = number  # of the last reading, over all starts
        self._born = time.monotonic()
        self.totals = Totals()
        self.most_used = self.most_reserved = 0
        # Why nothing could be read, or empty.
        self.unread = job_answers.NOT_YET
        self._over = threading.Event()
        self._thread: threading.Thread | None = None

    def begin(self, find: Callable[[], Path | None]) -> None:
        """find: gives the file with the IDs of the container's processes, None when it has ended."""
        self._thread = threading.Thread(target=self._run, args=(find,), daemon=True)
        self._thread.start()

    def end(self) -> None:
        self._over.set()
        if self._thread is not None:
            self._thread.join(FRESH_SECONDS)

    def _run(self, find: Callable[[], Path | None]) -> None:
        try:
            processes = find()
            if processes is None:
                self.unread = job_answers.ENDED_FIRST
                return
            with open(self._path, "r+b", buffering=0) as place:
                while not self._over.is_set():
                    began, worked = time.monotonic(), time.thread_time()  # on a busy host a look takes longer, but no more work
                    try:
                        pids = [int(pid) for pid in processes.read_bytes().split()[:MAX_PROCESSES]]
                    except (FileNotFoundError, ProcessLookupError):  # the container has ended
                        if self.unread == job_answers.NOT_YET:
                            self.unread = job_answers.ENDED_FIRST
                        return
                    except OSError as exc:
                        if self.number and not self.unread:
                            return  # cgroup v2 says so with ENODEV
                        raise exc
                    if self.look(pids, began, place.fileno()):
                        self.unread = ""
                    self._over.wait(max(SAMPLE_SECONDS, min(MAX_SAMPLE_SECONDS, SAMPLE_SHARE * (time.thread_time() - worked))))
        except Exception as exc:  # noqa: BLE001 - this is extra: it must not end a campaign
            self.unread = f"{type(exc).__name__}: {exc}"

    def look(self, pids: Iterable[int], began: float, place: int) -> bool:
        """Read these processes once and write what is known then. Whether there was anything to read."""
        now = {}
        for pid in pids:
            try:
                with open(self._proc / str(pid) / "status", "rb", buffering=0) as status:
                    memory = parse(status.read(8192) or b"")
            except (FileNotFoundError, ProcessLookupError):
                continue  # it ended just now
            if memory is not None:
                now[pid] = memory
        if not now:
            if self.unread:
                self.unread = "the container's list of processes had none with memory"
            return False
        used, most_used, reserved, most_reserved = self.totals.add(now, began)
        self.number += 1
        self.most_used, self.most_reserved = max(self.most_used, most_used), max(self.most_reserved, most_reserved)
        write(place, Reading(self.number, self._start, self._born, began, time.monotonic(), used, most_used, reserved, most_reserved))
        return True


def write(place: int, reading: Reading) -> None:
    data = RECORD.pack(*reading, reading.number)
    os.pwrite(place, data, RECORD.size * (1 + reading.number % PLACES))
    os.pwrite(place, data, 0)


def _unpack(data: bytes) -> Reading | None:
    if len(data) != RECORD.size:
        return None
    *values, again = RECORD.unpack(data)
    return Reading(*values) if values[0] == again else None


def newest(place: int) -> Reading | None:
    """The newest reading, None when there is none yet."""
    for _ in range(200):
        data = os.pread(place, RECORD.size, 0)
        if not data:
            return None
        reading = _unpack(data)
        if reading is not None:
            return reading
        time.sleep(0.0005)
    raise ValueError("the file with the target's memory is malformed")


def after(place: int, number: int, last: Reading) -> Iterator[Reading]:
    """The readings after this number, up to the last one, as far as they are not overwritten."""
    for wanted in range(max(number + 1, last.number - PLACES + 1), last.number):
        reading = _unpack(os.pread(place, RECORD.size, RECORD.size * (1 + wanted % PLACES)))
        if reading is not None and reading.number == wanted:
            yield reading
    yield last


class Jump(NamedTuple):
    """The memory of a target grew by more than the limit."""

    used: int  # by how much, in KiB
    reserved: int
    since: float  # it was still small then
    until: float
    age: float  # of the target then
    cases: tuple[tuple[int, str], ...]  # those that can be the cause

    @property
    def seconds(self) -> float:
        return max(0.0, self.until - self.since)

    def excused_by(self, other: Jump, limit: int) -> bool:
        """Whether a target that did the other one without any case does this one by itself too. Slow growth says nothing of a
        sudden one, and little of much. limit: in KiB."""
        return other.seconds <= max(WINDOW_SECONDS, 2 * self.seconds) and self.like(other.used, other.reserved, limit)

    def like(self, used: int, reserved: int, limit: int) -> bool:
        """Whether it is not much larger than this, in KiB. A number below the limit does not matter."""
        return ((self.used * USED_SHARE < limit or self.used < 2 * used + 1024)
                and (self.reserved < limit or self.reserved < 2 * reserved + 1024))


class Watch:
    """The fuzzer's side: which cases ran while the memory grew."""

    def __init__(self, path: Path, limit_mb: int, window: float = WINDOW_SECONDS) -> None:
        self.limit, self.window = limit_mb << 10, window
        self._place = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        self._start = self._number = 0
        self._unread = 0  # targets in a row
        self._seen: collections.deque[Reading] = collections.deque()
        # Of the last cases: when each was sent, when it had its last answer, and (index, name).
        self._cases: collections.deque[list[Any]] = collections.deque(maxlen=MAX_CASES)

    def new_target(self, start: int) -> None:
        self._start = start
        self._seen.clear()
        self._cases.clear()

    def ready(self, stop: Callable[[], bool] = lambda: False) -> None:
        """What the target took until now was its start. Waits for a reading: a jump before the first one would not be
        seen, and SPT can have sent requests of its own just now."""
        self._seen.clear()
        if self._unread < MAX_UNREAD:
            self.fresh(stop)
        self._unread = 0 if self.known() else self._unread + 1
        last = self._newest()
        if last is not None:
            self._number = last.number
            self._seen.append(last)

    def sent(self, case: tuple[int, str], at: float | None = None) -> None:
        """at: when sending began. The target can work on a message before all of it is sent."""
        self._cases.append([time.monotonic() if at is None else at, None, case])

    def answered(self) -> None:
        if self._cases:
            self._cases[-1][1] = time.monotonic()

    def age(self) -> float:
        """How old the target was at the last reading, 0 when there is none. The port can answer much later than its start."""
        last = self._newest()
        return last.ended - last.born if last is not None else 0.0

    def current(self) -> bool:
        """Whether it is still being read. If not, the target has ended."""
        last = self._newest()
        return last is not None and time.monotonic() - last.ended <= FRESH_SECONDS

    def known(self) -> bool:
        """Whether the memory of this target was read at least once."""
        return self._newest() is not None

    def _newest(self) -> Reading | None:
        try:
            reading = newest(self._place)
        except ValueError:
            return None  # look() says so
        return reading if reading is not None and reading.start == self._start else None

    def fresh(self, stop: Callable[[], bool] = lambda: False) -> bool:
        """Wait for a look at the target that began after now. Not for long: the target can have ended. Whether there was one."""
        now = time.monotonic()
        while not stop() and time.monotonic() < now + FRESH_SECONDS:
            reading = self._newest()
            if reading is not None and reading.began >= now:
                return True
            time.sleep(SAMPLE_SECONDS)
        return False

    def exceeds(self, used: int, reserved: int) -> bool:
        return used * USED_SHARE >= self.limit or reserved >= self.limit

    def grown(self) -> tuple[int, int]:
        """By how much the memory grew since ready() or the last call, in KiB: used and reserved."""
        last, before = self._newest(), self._seen[-1] if self._seen else None
        if last is None or before is None:
            return 0, 0
        readings = [item for item in after(self._place, self._number, last) if item.start == self._start]
        self.ready()
        return max(0, *(item.most_used - before.used for item in readings)), max(0, *(item.most_reserved - before.reserved for item in readings))

    def look(self) -> Jump | None:
        """Whether the memory jumped since the last call."""
        newest(self._place)  # ValueError when it is malformed
        last, seen = self._newest(), self._seen
        if last is None or last.number == self._number:
            return None
        readings = [item for item in after(self._place, self._number, last) if item.start == self._start]
        self._number = last.number
        # One case can take seconds, so all since it was sent counts.
        begun = self._cases[-1][0] if self._cases else float("inf")
        # The lowest values of all in seen, first the lowest one and then those that will be it when that is gone.
        used: collections.deque[Reading] = collections.deque()
        reserved: collections.deque[Reading] = collections.deque()

        def _keep(item: Reading) -> None:
            while used and used[-1].used >= item.used:
                used.pop()
            while reserved and reserved[-1].reserved >= item.reserved:
                reserved.pop()
            used.append(item)
            reserved.append(item)

        for item in seen:
            _keep(item)
        for position, now in enumerate(readings):
            while len(seen) > 1 and seen[1].ended <= min(now.began - self.window, begun):
                gone = seen.popleft()
                for lowest in (used, reserved):
                    if lowest[0] is gone:
                        lowest.popleft()
            if seen and self.exceeds(now.most_used - used[0].used, now.most_reserved - reserved[0].reserved):
                return self._jump(now, readings[position:])
            seen.append(now)
            _keep(now)
        while len(self._cases) > 1 and self._cases[1][0] < seen[0].began:
            self._cases.popleft()
        return None

    def _jump(self, now: Reading, rest: list[Reading]) -> Jump:
        seen = list(self._seen)
        low_used, low_reserved = min(item.used for item in seen), min(item.reserved for item in seen)
        used, reserved = now.most_used - low_used, now.most_reserved - low_reserved
        by_use, by_request = self.exceeds(used, 0), self.exceeds(0, reserved)
        # The newest reading before most of the growth: a case that had ended by then is not the cause.
        base = [item for item in seen if (not by_use or now.most_used - item.used >= MOST * used)
                and (not by_request or now.most_reserved - item.reserved >= MOST * reserved)] or seen[:1]
        begun = base[-1]
        # It can have gone on.
        used, reserved = max(item.most_used for item in rest) - low_used, max(item.most_reserved for item in rest) - low_reserved
        self._seen.clear()
        self._seen.append(rest[-1])
        return Jump(max(0, used), max(0, reserved), begun.began, now.ended, now.ended - now.born, tuple(self._between(begun.began, now.ended)))

    def _between(self, since: float, until: float) -> list[tuple[int, str]]:
        """The cases since then, up to the last one, whose records the finding refers to. The one before too, unless it had its
        answer by then and another one was sent before the memory had grown."""
        earlier = [item for item in self._cases if item[0] < since]
        alone = not any(since <= sent <= until for sent, _, _ in self._cases)
        found = [case for _, answered, case in earlier[-1:] if alone or answered is None or answered >= since]
        found += [case for sent, _, case in self._cases if since <= sent]
        return found


def joined(jumps: list[Jump]) -> list[Jump]:
    """These jumps of one target, and all of them as one: how one growth is cut depends on how often it was looked at."""
    if len(jumps) < 2:
        return jumps
    return [*jumps, jumps[-1]._replace(used=sum(item.used for item in jumps), reserved=sum(item.reserved for item in jumps), since=jumps[0].since)]


def megabytes(kib: int) -> str:
    return f"{kib / (1 << 20):.1f} GiB" if kib >= 10 << 20 else f"{kib >> 10} MiB"


def words(used: int, reserved: int) -> str:
    """By how much the memory grew, for a person."""
    if used >= reserved * MOST:
        return f"It used {megabytes(used)} more"
    return f"It asked for {megabytes(reserved)} more" + (f" and used {megabytes(used)} of that" if used >= 1024 else " and used none of that")


class Judge:
    """What a jump is worth, over all targets of a session: what a target does by itself, or for each good message, is none."""

    def __init__(self, limit_mb: int) -> None:
        self.facts: dict[str, Any] = {"limit_mb": limit_mb, "jumps": 0, "by_itself": 0, "like_normal": 0, "not_compared": 0,
                                      "normal_used_mb": None, "normal_reserved_mb": None}
        self._own: list[Jump] = []
        self._tried: set[str] = set()  # message paths
        self._calm = self._spent = 0.0
        self._began = time.monotonic()

    @property
    def alone(self) -> int:
        """How often a target without traffic had a jump."""
        return len(self._own)

    @property
    def calm(self) -> float:
        """How old a target got without a jump."""
        return self._calm

    def lived(self, age: float) -> None:
        """A target got this old without a jump, so its age alone is no cause of one."""
        self._calm = max(self._calm, age)

    def own(self, jump: Jump) -> bool:
        """Whether a target without traffic did about the same at about this age."""
        return any(abs(jump.age - own.age) <= max(AGE_MARGIN_SECONDS, own.age / 10) 
                   and jump.excused_by(own, self.facts["limit_mb"] << 10) for own in self._own)

    def untried(self, jump: Jump) -> set[str]:
        """The messages of these cases that were not sent with nothing in them fuzzed."""
        return {name.partition(":[")[0] for _, name in jump.cases} - self._tried

    def worth_a_target(self) -> bool:
        return self.facts["jumps"] < FREE_FINDS or self._spent <= SHARE * (time.monotonic() - self._began)

    def spent(self, seconds: float) -> None:
        self._spent += seconds

    def idle_seconds(self, age: float) -> float:
        """How long to watch a target without traffic."""
        return 0.0 if self._calm >= age + AGE_MARGIN_SECONDS else min(age + AGE_MARGIN_SECONDS, IDLE_SECONDS)

    def grew_alone(self, jump: Jump) -> None:
        self._own.append(jump)

    def is_normal(self, jump: Jump) -> bool:
        """Whether the campaign's own messages, unchanged, need about as much."""
        used, reserved = self.facts["normal_used_mb"], self.facts["normal_reserved_mb"]
        return used is not None and jump.like(used << 10, reserved << 10, self.facts["limit_mb"] << 10)

    def normal(self, paths: list[str], used: int, reserved: int) -> None:
        """What these messages needed at most."""
        if not paths:
            return
        self._tried.update(paths)
        self.facts.update(normal_used_mb=max(self.facts["normal_used_mb"] or 0, used >> 10),
                          normal_reserved_mb=max(self.facts["normal_reserved_mb"] or 0, reserved >> 10))


def checked_facts(value: Any) -> dict[str, Any] | None:
    """What a session says of its jumps, None when there is nothing. ValueError when it is malformed."""
    if value is None:
        return None
    counts, sizes = ("limit_mb", "jumps", "by_itself", "like_normal", "not_compared"), ("normal_used_mb", "normal_reserved_mb")
    if not isinstance(value, dict) or set(value) != {*counts, *sizes} or not all(
            (isinstance(value[name], int) and not isinstance(value[name], bool) and value[name] >= 0) or (name in sizes and value[name] is None)
            for name in value):
        raise ValueError("target_memory is malformed")
    return value


def notes(facts: dict[str, Any] | None) -> list[str]:
    """The same for a person."""
    if facts is None:
        return []
    said = []
    if facts["by_itself"]:
        said.append(f"target memory: {facts['by_itself']} times it grew by more than the limit without any case too, so this is no finding")
    if facts["like_normal"]:
        said.append(f"target memory: {facts['like_normal']} times it grew by more than the limit, but the campaign's own messages need as much "
                    f"when nothing in them is fuzzed ({facts['normal_used_mb']} MiB used, {facts['normal_reserved_mb']} MiB asked for), so this is no "
                    "finding. Raise --target-memory-mb for this target")
    return said
