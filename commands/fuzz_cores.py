"""Fuzz on several CPU cores: how many fit, one engine process for each, and one result from all of them.

One fuzzing process uses one core. So a campaign on 8 cores is 8 processes of AFL++ or libFuzzer that share each input
that reaches something new. Only the qa-native image has this file.
"""

from __future__ import annotations

import argparse
import array
import concurrent.futures
import contextlib
import errno
import fcntl
import hashlib
import math
import mmap
import os
import random
import shutil
import signal
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import qa_tools
import spt_settings
from cores import PROC, killed_for_memory, memory, usable_cpus  # noqa: F401 (qa_tools takes them from here)

MIB = 1 << 20

MAIN = "default"  # AFL++'s own name for a process that got none, so a campaign on one core can go on with more
# What a process needs beside the target: AFL++ keeps up to 50 MB of inputs in memory, and its tables.
ENGINE_BYTES = 100 * MIB
# AddressSanitizer keeps freed memory back, up to this much, in a target that runs many inputs in one process.
QUARANTINE_BYTES = 256 * MIB
SAMPLES = 5  # inputs that the target runs on to see how much memory it takes
THIN_LOG_BYTES = 4 * 1024 * 1024  # how much a log grows until its repeated lines are left out
SYNC_MINUTES = "1"  # how often AFL++ looks at what the others found. Its default of 20 is for campaigns of days
DISTINCT_SECONDS = 20.0  # how long the end of a job may take to compare crashes
SHOWMAP_MS = {"crash": 5000, "hang": 1000}
CORE_PATTERN = Path("/proc/sys/kernel/core_pattern")
CAUSE_SECONDS = 300.0  # how long the end of a job may take to find out why inputs crash
CAUSE_SECONDS_STOPPED = 5.0  # the same for a job that was told to stop


# --- How many cores ---


def runs_in_one_process(engine: str, binary: Path) -> bool:
    """Whether the target handles many inputs in one process, as libFuzzer and a harness of AFL++ do."""
    return engine == "libfuzzer" or _holds(binary, b"##SIG_AFL_PERSISTENT##")


def holds_quarantine(engine: str, binary: Path) -> bool:
    return runs_in_one_process(engine, binary) and _holds(binary, b"__asan_init")


def _holds(binary: Path, mark: bytes) -> bool:
    with binary.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size == 0:
            return False
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return data.find(mark) >= 0


def target_bytes(command: Callable[[str], list[str]], inputs: Sequence[Path], env: dict[str, str], work_dir: Path) -> int:
    """The most memory that the target took for a few of these inputs. Each gets at most a second."""
    work_dir.mkdir(parents=True, exist_ok=True)
    copy, most = work_dir / "input", 0
    by_size = sorted(inputs, key=lambda item: item.stat().st_size, reverse=True)
    for item in by_size[:SAMPLES]:
        shutil.copyfile(item, copy)  # the target can write to the file it gets
        with subprocess.Popen(command(str(copy)), cwd=work_dir, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True) as proc:
            deadline, usage = time.monotonic() + 1, None
            while True:
                pid, status, used = os.wait4(proc.pid, os.WNOHANG)
                if pid:
                    usage, proc.returncode = used, os.waitstatus_to_exitcode(status)
                    break
                if time.monotonic() >= deadline:
                    with contextlib.suppress(OSError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    _, status, usage = os.wait4(proc.pid, 0)
                    proc.returncode = os.waitstatus_to_exitcode(status)
                    break
                time.sleep(0.01)
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)  # what it left running
            most = max(most, usage.ru_maxrss * 1024)
    return most


@dataclass
class Plan:
    """How many processes a campaign gets, and why."""

    cores: int
    asked: str
    usable: int
    machine: int
    each_bytes: int
    free_bytes: int
    text: str
    short: str = ""  # what was asked for and is not there


def check_cores(cores: str) -> None:
    try:
        spt_settings.cores(cores)
    except argparse.ArgumentTypeError as exc:
        raise qa_tools.QAToolError("BAD_CORES", f"--cores: {exc}, not {cores!r}") from exc


def plan(asked: str, each_bytes: int, others_bytes: int | None = None) -> Plan:
    """How many cores to use. Never more than there are, and never more than fit in memory, but always one.

    "half" is half of a machine, which leaves it usable for other work. A container with a CPU limit was already given
    its share, so there it is all of that. others_bytes is what each process but the first needs, if it is not the same.
    """
    check_cores(asked)
    usable, machine = usable_cpus()
    limited = usable < machine
    wanted = usable if asked == "all" or (asked == "half" and limited) else max(1, usable // 2) if asked == "half" else int(asked)
    cores = min(wanted, usable)
    free = memory().get("free", 0)
    others = each_bytes if others_bytes is None else others_bytes
    fits = 0 if free < each_bytes else 1 + (free - each_bytes) // others if free and others else cores
    by_memory = fits < cores
    cores = max(1, min(cores, fits))
    of = f"{cores} of {usable} CPU core{'s' if usable != 1 else ''}" + (" that this container may use" if limited else "")
    needs = f"each needs about {size(each_bytes)}" if others == each_bytes else (
        f"the first needs about {size(each_bytes)} and each other one {size(others)}")
    lines, short = [f"It uses {of}, with one fuzzing process on each." if cores > 1 else f"It uses {of}."], ""
    if by_memory:
        short = (f"Memory for {fits or 'not even one'} fuzzing process{'es' if fits != 1 else ''}: {needs}"
                 f", and {size(free)} is free. {wanted} {'were' if wanted != 1 else 'was'} wanted.")
    elif wanted > usable:
        short = f"{wanted} cores were wanted, and this job may use {usable}."
    if short:
        lines.append(short)
    if not limited and cores > max(1, machine // 2):
        lines.append("If you also use this machine, --cores half keeps it usable.")
    elif not short and cores < usable:
        lines.append("--cores all uses them all, and --cores NUMBER as many as you say.")
    lines.append(f"Of memory, {needs}, and {size(free)} is free." if free and not by_memory else "")
    return Plan(cores, asked, usable, machine, each_bytes, free, " ".join(filter(None, lines)), short)


def size(count: int) -> str:
    return f"{count / (1 << 30):.1f} GB" if count >= 1 << 30 else f"{max(1, count // MIB)} MB"


# --- One job for each AFL++ process ---


def name_of(number: int) -> str:
    """The name of a process, which is also its folder. The first is the main one."""
    return MAIN if number == 0 else f"core-{number + 1:02d}"


SCHEDULES = ("fast", "explore", "coe", "lin", "quad", "exploit", "rare")


def build_for(number: int, variants: Iterable[str]) -> str:
    """Which build of the program a process runs: a name of fuzz_package.VARIANTS, or "" for the target itself.

    The first runs the target, usually with a sanitizer, on every input that any process keeps. The others are there for
    speed, so they take the plain build. The second, and with many cores the ninth, use the one with CMPLOG.
    """
    have = set(variants)
    if number in (1, 8) and "cmplog" in have:
        return "cmplog"
    return "plain" if number and "plain" in have else ""


def afl_job(number: int, build: str = "") -> tuple[str, list[str], dict[str, str]]:
    """What a process does that the others do not: a few words, options and environment of afl-fuzz.

    This follows "Using multiple cores" in AFL++'s fuzzing_in_depth.md: each process its own power schedule, about 60%
    without trimming, 40% exploring and 20% exploiting, 30% for text and 30% for binary input, and 10% that take the
    inputs in order. A process has the same job in each run of a campaign.
    """
    if number == 0:
        return "main: collects what all find", [], {}
    at = number - 1
    schedule = SCHEDULES[at % len(SCHEDULES)]
    words, options, env = [f"schedule {schedule}"], ["-p", schedule], {}
    if mode := ("explore", "", "exploit", "explore", "")[at % 5]:
        words.append({"explore": "looks for new code", "exploit": "digs where it has been"}[mode])
        options += ["-P", mode]
    if kind := ("", "binary", "ascii", "", "ascii", "binary", "", "binary", "ascii", "")[at % 10]:
        words.append(f"{'text' if kind == 'ascii' else kind} input")
        options += ["-a", kind]
    if at % 5 in (0, 2, 3):
        words.append("keeps inputs long")
        env["AFL_DISABLE_TRIM"] = "1"
    if at % 10 == 9:
        words.append("takes inputs in order")
        options.append("-Z")
    if build:
        words.insert(0, f"{build} build")
    if build == "cmplog":
        options += ["-c", "0", *(["-l", "2AT"] if number > 1 else [])]  # 0: the program that it fuzzes has it itself
    return ", ".join(words), options, env


# --- Running them ---


@dataclass
class Worker:
    """One engine process."""

    name: str
    job: str
    command: list[str]
    env: dict[str, str]
    cwd: Path
    log: Path
    build: str = ""  # which build of the program it runs
    proc: subprocess.Popen[bytes] | None = None
    began: float = 0.0
    seconds: float = 0.0
    exit_code: int | None = None
    killed: bool = False  # it did not end when it was asked to
    by_itself: bool = False  # it ended before anybody asked
    ends: list[str] = field(default_factory=list)  # how it ended, each time that it is to start again
    starts: int = 0
    retry_at: float | None = None  # when to start it again
    short_runs: int = 0  # in a row, for the wait
    quick_ends: int = 0  # in a row, for giving up
    goes_on: bool = False  # it ended as it should, for example with a crash of the target, and starts again at once
    planned_starts: int = 0  # how often it did that
    whole_command: list[str] = field(default_factory=list)  # libFuzzer: the command without what Corpus changes
    unready: int = 0  # libFuzzer: starts in a row that ended before it had run the inputs it began with
    failure: str = ""  # why it could not start
    log_size: int = 0  # after its log was last made shorter
    earlier_runs: int = 0  # of libFuzzer, which counts from 0 again after a new start
    cpu_seconds: float = 0.0
    cpu_read: float = 0.0  # when
    cpu_percent: float | None = None
    facts: dict[str, Any] = field(default_factory=dict)

    @property
    def mark(self) -> str:
        return f"{self.cwd}:{self.name}"

    @property
    def signal(self) -> str:
        return "" if self.exit_code is None else qa_tools.signal_name_from_exit(self.exit_code)

    @property
    def restarts(self) -> int:
        """How often it was started again after it ended when it should not."""
        return max(0, self.starts - 1 - self.planned_starts)

    @property
    def running(self) -> bool:
        return self.proc is not None and self.exit_code is None


MARK = "SPT_FUZZ_PROCESS"  # in the environment of a process, and so of all that it starts


def kill_left_over(marks: Iterable[str]) -> None:
    """End the programs that these processes started and left running. A target of AFL++ has a session of its own, so the
    process group does not have it, and when AFL++ is killed a target that handles many inputs waits for ever."""
    wanted = {f"{MARK}={mark}".encode() for mark in marks}
    for _ in range(5):
        found = []
        for item in PROC.iterdir():
            if item.name.isdigit() and int(item.name) != os.getpid():
                with contextlib.suppress(OSError):
                    if wanted.intersection((item / "environ").read_bytes().split(b"\0")):
                        found.append(int(item.name))
        for pid in found:
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
        if not found:
            return
        time.sleep(0.02)
        for pid in found:
            with contextlib.suppress(OSError):
                os.waitpid(pid, os.WNOHANG)  # as the first process of a container, the job inherits them


def _start(worker: Worker) -> None:
    worker.log.parent.mkdir(parents=True, exist_ok=True)
    if not worker.starts:
        worker.log.unlink(missing_ok=True)
    with worker.log.open("ab") as log:
        worker.proc = subprocess.Popen(worker.command, cwd=worker.cwd, env={**worker.env, MARK: worker.mark}, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    worker.starts += 1
    worker.planned_starts += worker.goes_on
    worker.goes_on = False
    worker.began, worker.retry_at, worker.by_itself, worker.failure = time.monotonic(), None, False, ""
    worker.exit_code, worker.cpu_seconds, worker.cpu_read = None, 0.0, 0.0


def _ended(worker: Worker) -> bool:
    """Note the end of a process, and end its process group."""
    if worker.running and worker.proc is not None and worker.proc.poll() is not None:
        worker.exit_code, worker.seconds = worker.proc.returncode, round(worker.seconds + time.monotonic() - worker.began, 3)
        with contextlib.suppress(OSError):
            os.killpg(worker.proc.pid, signal.SIGKILL)
        return True
    return False


def _try_to_start(worker: Worker) -> None:
    """The system can refuse a new process for a while, for example without memory. The others go on, so try later."""
    try:
        _start(worker)
    except OSError as exc:
        worker.failure, worker.by_itself = str(exc), True
        _start_later(worker)


def _start_later(worker: Worker) -> None:
    """At once after a long run. After short ones wait longer each time, up to ten minutes, but never give up."""
    ran = time.monotonic() - worker.began if worker.began and not worker.failure else 0.0
    worker.short_runs = 0 if ran >= LONG_RUN else worker.short_runs + 1
    wait = 0.0 if ran >= LONG_RUN else min(LONGEST_WAIT, 2.0 ** min(worker.short_runs, 20))
    worker.quick_ends = 0 if ran >= QUICK_END else worker.quick_ends + 1
    worker.retry_at = time.monotonic() + wait


LONG_RUN = 600.0
LONGEST_WAIT = 600.0
QUICK_END = 60.0
HOPELESS = 6  # quick ends in a row, after which a campaign ends if no process runs
AGAIN = "SPT: this process ended, and starts again"  # in its log


def _stop(workers: Sequence[Worker], grace_seconds: float, stop_signal: int) -> None:
    """Ask all to end at the same time, so that many take no longer than one. The signal goes to the engine alone: it
    ends its target itself, and a target that got the signal could be saved as a crash."""
    asked = [worker for worker in workers if worker.running and worker.proc is not None]
    for worker in asked:
        with contextlib.suppress(OSError):
            worker.proc.send_signal(stop_signal)
    deadline = time.monotonic() + grace_seconds
    while any(worker.running for worker in asked):
        for worker in asked:
            _ended(worker)
            if worker.running and time.monotonic() >= deadline:
                worker.killed = True
                with contextlib.suppress(OSError):
                    os.killpg(worker.proc.pid, signal.SIGKILL)
        time.sleep(0.02)
    kill_left_over(worker.mark for worker in workers if worker.proc is not None)


def _log_size(worker: Worker) -> int:
    try:
        return worker.log.stat().st_size
    except OSError:
        return 0  # not started yet


def run(
    workers: Sequence[Worker],
    *,
    timeout: float,
    cancel_event: threading.Event | None,
    heartbeat: Callable[[float], None] | None,
    heartbeat_interval: float,
    grace_seconds: float,
    stop_signal: int = signal.SIGTERM,
    main_ready: Callable[[], bool] = lambda: True,
    end_all: Callable[[Worker], bool] = lambda worker: False,
    start_again: Callable[[Worker], bool] = lambda worker: False,
    enough: Callable[[], bool] = lambda: False,
    thin_log: Callable[[Path], None] | None = None,
) -> tuple[bool, bool]:
    """Run the processes until the time is over, somebody asks them to end, or none is left. If one ends by itself, the
    others go on, unless end_all says otherwise, and it is started again if start_again says so. With goes_on, which
    end_all can set, it starts again at once. All end when enough() is true, which is asked once a second. thin_log
    leaves out what a log repeats, each time that it has grown by THIN_LOG_BYTES and has doubled. Of very long logs only the end is kept.

    The first starts alone, and the others when main_ready() is true. None starts if it is enough already. The time is measured
    on the monotonic clock. Returns (timed_out, cancelled).
    """
    if cancel_event is not None and cancel_event.is_set():
        return False, True
    if enough():
        return False, False
    started = time.monotonic()
    next_beat = started + heartbeat_interval
    timed_out = cancelled = found = False
    waiting = list(workers)
    log_bytes = max(2 * qa_tools.KEPT_LOG_BYTES, qa_tools.MAX_TARGET_LOG_BYTES // len(workers))
    next_trim = started
    try:
        while True:
            now = time.monotonic()
            first = workers[0]
            if waiting and (waiting[0] is first or main_ready() or not first.running or now - first.began > 10):
                worker = waiting.pop(0)
                if worker is first:
                    _start(worker)
                else:
                    _try_to_start(worker)
            ended = [worker for worker in workers if _ended(worker)]
            if ended:
                kill_left_over([worker.mark for worker in ended])
            for worker in ended:
                worker.by_itself = True
                if end_all(worker):
                    found = True
                elif worker.goes_on:
                    worker.short_runs = worker.quick_ends = 0
                    worker.retry_at = now
                elif start_again(worker):
                    worker.ends.append(worker.signal or f"exit code {worker.exit_code}")
                    with contextlib.suppress(OSError), worker.log.open("ab") as log:
                        log.write(f"\n{AGAIN}\n".encode())
                    _start_later(worker)
            for worker in workers:
                if worker.retry_at is not None and now >= worker.retry_at:
                    _try_to_start(worker)
            hope = any(worker.retry_at is not None and worker.quick_ends < HOPELESS for worker in workers)
            if not waiting and not hope and not any(worker.running for worker in workers):
                break
            if found:
                _stop(workers, grace_seconds, stop_signal)
                break
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _stop(workers, 5.0, stop_signal)
                break
            if now - started >= timeout:
                timed_out = True
                _stop(workers, grace_seconds, stop_signal)
                break
            if heartbeat is not None and now >= next_beat:
                try:
                    heartbeat(round(now - started, 2))
                except Exception:  # noqa: BLE001 - progress must never stop the campaign
                    heartbeat = None
                next_beat = time.monotonic() + heartbeat_interval
            if now >= next_trim:
                next_trim = now + 1
                found = found or enough()
                for worker in workers:
                    # A log with little to leave out is read again only after it has doubled, but always before it is cut.
                    if thin_log is not None and _log_size(worker) >= min(
                            log_bytes, worker.log_size + max(worker.log_size, THIN_LOG_BYTES)):
                        thin_log(worker.log)
                        worker.log_size = _log_size(worker)
                    qa_tools.trim_log(worker.log, log_bytes)
                    worker.log_size = min(worker.log_size, _log_size(worker))
            time.sleep(0.02 if waiting else 0.2)
    finally:
        _stop(workers, grace_seconds, stop_signal)
    return timed_out, cancelled


class Crashes:
    """The crashes that libFuzzer's processes find. A process ends with each, so its log up to there is about that one.

    Two are the same if their reports have the same crash key. Of those the first input stays in folder, and a few more in
    left-out. A hang has no key, so only the first few are kept.
    """

    KEPT = 10

    def __init__(self, folder: Path, logs: Path, read: Callable[[Path], dict[str, Any]],
                 add_errors: Callable[[dict[str, Any], dict[str, Any], bool], bool]) -> None:
        self.folder, self.logs, self.read, self.add_errors = folder, logs, read, add_errors
        self.found: list[dict[str, Any]] = []  # report, key, value, kind, input and log of each
        self.last: dict[str, dict[str, Any]] = {}  # the last one of each process
        self.repeats: dict[tuple[str, str], int] = {}
        self.duplicate_count = 0
        self.unkeyed = 0  # left out only because there were so many
        self.most_requested = 0  # bytes of the largest huge memory request, also of a crash that is left out as a repeat

    def take(self, worker: Worker, saved: Sequence[tuple[Path, str]]) -> None:
        """Note the crash that ended this process, with its log, and leave its folder and its log ready for the next one."""
        import crash_report

        log = self.logs / f"libfuzzer-crash-{len(self.found) + 1}.log"
        worker.log.rename(log)
        report = self.read(log)
        if self.found and report["log"] != log.name:  # of a very long log, a copy of the parts that were read. It is enough
            log.with_name(report["log"]).replace(log)
            report["log"] = log.name
        self.most_requested = max(self.most_requested, (crash_report.huge_request(report) or {}).get("requested_bytes") or 0)
        key = report["crash_key"] if any(event["fatal"] for event in report["events"]) else None
        value = key["value"] if key is not None else None
        item, kind = saved[0] if saved else (None, "crash")
        same = [other for other in self.found if other["kind"] == kind and (
            (value is not None and other["value"] == value)
            # The same bytes, unless both reports say what it was and differ.
            or (item is not None and item.name == other["name"] and None in (value, other["value"])))]
        if value is None and not same:
            same = [other for other in self.found if other["value"] is None and other["kind"] == kind]
            if len(same) < self.KEPT:
                same = []
            else:
                self.unkeyed += 1
        worker.facts[f"{kind}_count"] = worker.facts.get(f"{kind}_count", 0) + 1
        if not same:
            if self.found:
                self.add_errors(self.found[0]["report"], report, True)
            same = [{"report": report, "key": key, "value": value, "kind": kind, "input": None, "name": "", "log": log}]
            self.found += same
        else:  # its log stays only if it has the first report of another error
            log = log.rename(log.with_name(f"libfuzzer-{worker.name}-{worker.starts}.log"))
            report["log"] = log.name
            if not self.add_errors(self.found[0]["report"], report, False):
                log.unlink()
        self.last[worker.name] = same[0]
        if item is None:
            return
        if same[0]["input"] is None:  # the first of this crash, or the first whose input could be saved
            same[0].update(input=self.folder / item.name, name=item.name)
            item.rename(same[0]["input"])
            return
        self.duplicate_count += 1
        bucket = kind, value or ""
        self.repeats[bucket] = self.repeats.get(bucket, 0) + 1
        if self.repeats[bucket] <= self.KEPT:
            aside = self.folder / "left-out"
            aside.mkdir(exist_ok=True)
            item.rename(aside / item.name)
        else:
            item.unlink()

    def count(self, kind: str) -> int:
        return sum(1 for found in self.found if found["kind"] == kind and found["input"] is not None)


class Corpus:
    """The inputs that libFuzzer's processes share.

    A process starts with a run of all of them. If a bug is easy to reach, it ends soon after that, again and again, and
    with thousands of inputs little time is left to fuzz. So after a crash it goes on with a few of them that are drawn
    at random, in a folder of its own, as libFuzzer's -fork mode does. When it ends, its new inputs join the others if
    they reach something that no process reached before: libFuzzer writes the features of each input to a file.

    It takes all inputs again after ten times as long as they take to run. So a tenth of the time goes there, and the
    number of edges, which only such a start knows, is right.
    """

    MANY = 500  # fewer than this are run in a moment
    ROUND_SECONDS = 60  # as often as AFL++'s processes share theirs. A killed job loses the inputs of a round
    SHARE = 10

    def __init__(self, folder: Path, aside: Path) -> None:
        self.folder, self.aside = folder, aside
        self.crashing: set[str] = set()  # the hashes of inputs that were set aside
        self.known: set[int] = set()
        self.few_until: dict[str, float] = {}  # of each process, on the monotonic clock
        self.read: dict[str, set[str]] = {}  # the inputs of each process whose features are in known

    def prepare(self, worker: Worker) -> None:
        for name in ("features", "round"):
            (worker.cwd / name).mkdir()
        (worker.cwd / "all").symlink_to(self.folder.absolute())  # a list of inputs can't hold a path with a comma
        worker.command.insert(2, f"-features_dir={worker.cwd / 'features'}")
        worker.whole_command = list(worker.command)

    def part(self, worker: Worker) -> bool:
        return worker.command[1] != str(self.folder)

    def next_round(self, worker: Worker) -> bool:
        """Say with which inputs this process starts again, after collect(). False if it can't go on.

        If it ends again and again before it has run them all, it gets half as many each time, and at last none: a target
        that keeps some memory for each input runs out of it after many, and no single one is to blame.
        """
        now = time.monotonic()
        if not self.part(worker):
            took, speed = now - worker.began, worker.facts.get("execs_per_second", 0)
            if speed and not worker.unready:  # it fuzzed too, perhaps for hours
                took = min(took, sum(1 for _ in self.folder.iterdir()) / speed)
            self.few_until[worker.name] = now + self.SHARE * took
        left = int(self.few_until.get(worker.name, now) - now)
        names = [item.name for item in self.folder.iterdir()]
        count = max(100, math.isqrt(len(names))) if left > 0 and len(names) >= self.MANY else len(names)
        count = min(count, len(names) >> worker.unready)
        own, rest = _own_arguments(worker.command)
        runs = [arg for arg in own if arg.startswith("-runs=")]
        own, _ = _own_arguments(worker.whole_command)
        own = [*own[:2], *runs, *(arg for arg in own[2:] if not arg.startswith("-runs="))]
        if worker.unready and len(names) >> (worker.unready - 1) == 0:  # it had none the last time
            return False
        if count < len(names):
            # Whole paths, because a target can change its working directory before libFuzzer reads the list.
            few = [f"{worker.cwd.absolute()}/all/{name}" for name in random.sample(names, count) if "," not in name]
            listed = worker.cwd.absolute() / "round-inputs"
            listed.write_text(",".join(few), encoding="utf-8")
            own = [own[0], str(worker.cwd / "round"), *([f"-seed_inputs=@{listed}"] if few else []), "-reload=0",
                   f"-max_total_time={min(max(left, 10), self.ROUND_SECONDS)}",
                   *(arg for arg in own[2:] if not arg.startswith("-max_total_time="))]
        worker.command = [*own, *rest]
        return True

    def collect(self, worker: Worker, workers: Sequence[Worker]) -> None:
        """Take the new inputs of a round that ended."""
        for other in workers:
            if not self.part(other):  # its inputs are in the shared folder already
                self._learn(other)
        if self.part(worker):
            for item in sorted((worker.cwd / "round").iterdir(), key=lambda item: item.stat().st_size):
                features = self._features(worker.cwd / "features" / item.name)
                if features - self.known and not (self.folder / item.name).exists():
                    self.known |= features
                    shutil.copyfile(item, self.folder / item.name)
                item.unlink()
        for item in (worker.cwd / "features").iterdir():
            item.unlink()
        self.read.pop(worker.name, None)

    def _learn(self, worker: Worker) -> None:
        seen = self.read.setdefault(worker.name, set())
        for name in os.listdir(worker.cwd / "features"):
            if name not in seen:
                self.known |= self._features(worker.cwd / "features" / name)
                seen.add(name)

    @staticmethod
    def _features(file: Path) -> set[int]:
        try:
            data = file.read_bytes()
        except OSError:  # it was replaced by a smaller one
            return set()
        return set(array.array("I", data[:len(data) // 4 * 4]))

    def set_aside(self, saved: Path, *, longest: int, alone: Callable[[Path], bool]) -> bool:
        """Take the inputs with these bytes out of the folder, because they would end each new process before it fuzzes.

        longest is how much of an input libFuzzer reads. alone says whether this one crashes without those before it. False
        if it does not, or if it is none of the folder, now or before."""
        data = saved.read_bytes()
        name = hashlib.sha256(data).hexdigest()
        if name in self.crashing:
            return True
        same = []
        for item in list(self.folder.iterdir()) if data else []:
            with contextlib.suppress(OSError):  # another process can replace an input by a smaller one
                size = item.stat().st_size
                if size == len(data) or (size > len(data) >= longest):
                    with item.open("rb") as file:
                        if file.read(len(data)) == data:
                            same.append(item)
        if not same or not alone(saved):
            return False
        self.aside.mkdir(exist_ok=True)
        for item in same:
            with contextlib.suppress(OSError):
                item.replace(self.aside / item.name)
        self.crashing.add(name)
        return True


def set_runs(worker: Worker, runs: int) -> None:
    own, rest = _own_arguments(worker.command)
    worker.command = [*(f"-runs={runs}" if arg.startswith("-runs=") else arg for arg in own), *rest]


def _own_arguments(command: list[str]) -> tuple[list[str], list[str]]:
    """What libFuzzer reads, and what it leaves to the target."""
    at = command.index("-ignore_remaining_args=1") if "-ignore_remaining_args=1" in command else len(command)
    return command[:at], command[at:]


class Meter:
    """How much CPU time each process takes, together with the targets that it runs."""

    def __init__(self, usable: int) -> None:
        self.usable = usable
        self.tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        self.machine = self._machine()

    def _machine(self) -> tuple[int, int, int]:
        """The busy time and all the time of the machine's CPUs so far, in ticks, and how many there are. With a virtual
        machine, such as WSL, it is that of the virtual one."""
        try:
            lines = (PROC / "stat").read_text(encoding="utf-8", errors="replace").splitlines()
            ticks = [int(word) for word in lines[0].split()[1:9]]
        except (OSError, ValueError, IndexError):
            return 0, 0, 0
        # user, nice, system, idle, waiting for a disk, two kinds of interrupts, and what another virtual machine took
        return sum(ticks) - sum(ticks[3:5]) - sum(ticks[7:]), sum(ticks), sum(line[:3] == "cpu" and line[3:4].isdigit() for line in lines)

    def read(self, workers: Sequence[Worker]) -> dict[str, Any]:
        """The CPU and memory fields of a heartbeat, for the time since the last one."""
        children: dict[int, list[int]] = {}
        ticks: dict[int, int] = {}
        for item in PROC.iterdir():
            if not item.name.isdigit():
                continue
            with contextlib.suppress(OSError, ValueError, IndexError):
                # After the name, which can hold spaces and brackets: state, parent, ... and the times from field 14.
                words = (item / "stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()
                children.setdefault(int(words[1]), []).append(int(item.name))
                ticks[int(item.name)] = sum(int(word) for word in words[11:15])  # with children that ended
        now, whole = time.monotonic(), 0.0
        for worker in workers:
            worker.cpu_percent = None
            if not worker.running or worker.proc is None:
                continue
            tree, seen = [worker.proc.pid], 0
            while tree:
                pid = tree.pop()
                seen += ticks.get(pid, 0)
                tree += children.get(pid, [])
            used = seen / self.tick
            if (since := now - (worker.cpu_read or worker.began)) > 0:
                worker.cpu_percent = round(min(100.0, max(0.0, 100 * (used - worker.cpu_seconds) / since)), 1)
                whole += worker.cpu_percent
            worker.cpu_seconds, worker.cpu_read = used, now
        fields: dict[str, Any] = {}
        if any(worker.cpu_percent is not None for worker in workers):
            fields["cpu_percent"] = round(min(100.0, whole / self.usable), 1)
        before, self.machine = self.machine, self._machine()
        if before[1] and (passed := self.machine[1] - before[1]) > 0 and self.machine[2]:
            busy = 100 * (self.machine[0] - before[0]) / passed
            fields |= {"machine_cpu_percent": round(min(100.0, max(0.0, busy)), 1), "machine_cores": self.machine[2]}
        state = memory()
        if "used" in state:
            fields["memory_bytes"] = state["used"]
        if "limit" in state:
            fields["memory_limit_bytes"] = state["limit"]
        return fields


# --- One result from all of them ---


def _inputs(queue: Path, *, first: bool) -> list[str]:
    """The inputs that a process found itself. The others hold the same seeds as the first, and copies of what was shared."""
    try:
        names = [entry.name for entry in os.scandir(queue) if entry.name.startswith("id:")]
    except OSError:
        return []
    return [name for name in names if ",sync:" not in name and (first or ",orig:" not in name)]


def _edges_seen(maps: list[bytes]) -> int:
    """How many edges any of these maps has. AFL++ keeps a byte for each edge, which is 255 until an input reaches it."""
    longest = max(map(len, maps))
    unseen = int.from_bytes(b"\xff" * longest, "little")
    for one in maps:
        unseen &= int.from_bytes(one.ljust(longest, b"\xff"), "little")
    return longest - unseen.to_bytes(longest, "little").count(0xFF)


class AflNumbers:
    """The state of an AFL++ campaign on one or more cores, from the files that each process writes."""

    def __init__(self, out: Path, workers: Sequence[Worker], findings: Callable[[], dict[str, int]] = dict) -> None:
        """findings counts the crashes and hangs of this job. AFL++'s own counts go on from those of the earlier ones."""
        self.out, self.workers, self.findings = out, workers, findings
        self.before = {worker.name: qa_tools._file_identity(self.stats_file(worker.name)) for worker in workers}
        self.before |= {folder.name: qa_tools._file_identity(self.stats_file(folder.name)) for folder in folders(out)}
        # AFL++ goes on from the counts of the earlier jobs.
        self.earlier = {worker.name: qa_tools._parse_afl_stats(self.stats_file(worker.name)) for worker in workers
                        if self.before[worker.name] is not None and not self.stats_file(worker.name).is_symlink()}
        # When each process started last, and the time and count of runs that its speed is measured from.
        self.starts: dict[str, tuple[int, int, int]] = {}
        self.corpus = 0
        self.grew: float | None = None
        self.next_count = 0.0

    def stats_file(self, name: str) -> Path:
        return self.out / name / "fuzzer_stats"

    def is_new(self, name: str) -> bool:
        """Whether this job wrote the numbers. An earlier one leaves its own behind."""
        found = qa_tools._file_identity(self.stats_file(name))
        return found is not None and found != self.before.get(name) and not self.stats_file(name).is_symlink()

    def _of_this_job(self, name: str, key: str, value: int) -> int:
        """A count of AFL++ without what the earlier jobs counted. A process that began anew counts from 0."""
        earlier = self.earlier.get(name, {}).get(key, 0)
        return value - earlier if value >= earlier else value

    def job_runs(self) -> int:
        """The runs of this job alone."""
        return sum(self._of_this_job(worker.name, "execs_done", worker.facts.get("exec_count", 0))
                   for worker in self.workers)

    def _speed_after_resume(self, name: str, stats: dict[str, int]) -> float | None:
        """AFL++ knows the speed of the last minute only after one. Until then it gives the mean of all jobs, or nearly 0
        while it tries its many kept inputs again. 0 is not known yet, None that AFL++'s own number is good."""
        if not {"start_time", "last_update", "execs_done"} <= stats.keys():
            return None
        start = stats["start_time"]
        if name not in self.starts:
            self.starts[name] = (start, start, self.earlier.get(name, {}).get("execs_done", 0))
        elif self.starts[name][0] != start:  # started again in this job, from a count that nobody saw
            self.starts[name] = (start, stats["last_update"], stats["execs_done"])
        _, began, runs = self.starts[name]
        seconds = stats["last_update"] - began
        if not runs or stats["execs_done"] < runs or seconds < 0 or stats["last_update"] - start > 60:  # below: it counts from 0
            return None
        return (stats["execs_done"] - runs) / seconds if seconds else 0

    def count_corpus(self, *, now: bool = False) -> int:
        began = time.monotonic()
        if now or began >= self.next_count:
            found = sum(len(_inputs(folder / "queue", first=folder.name == MAIN)) for folder in folders(self.out))
            if found > self.corpus and self.corpus:
                self.grew = began
            self.corpus = max(found, self.corpus)
            self.next_count = began + 50 * (time.monotonic() - began)  # with very many files this must stay cheap
        return self.corpus

    def read(self, *, last: bool = False) -> tuple[dict[str, int], dict[str, Any]]:
        """The counts of the whole campaign, and what else a heartbeat says of it. Each worker gets its own facts."""
        many = len(self.workers) > 1
        counts = {"exec_count": 0, "crash_count": 0, "hang_count": 0}
        speed, timeouts, own = 0.0, 0, {}
        for worker in self.workers:
            if not self.is_new(worker.name):
                continue
            stats = qa_tools._parse_afl_stats(self.stats_file(worker.name))
            own[worker.name] = details = qa_tools._afl_details(self.stats_file(worker.name))
            if (measured := self._speed_after_resume(worker.name, stats)) is not None:
                details["execs_per_second"] = round(measured, 1)
            if not details.get("execs_per_second", 1):
                del details["execs_per_second"]  # not known yet
            worker.facts = {
                "exec_count": stats.get("execs_done", 0), "crash_count": self._of_this_job(worker.name, "saved_crashes", stats.get("saved_crashes", 0)),
                "hang_count": self._of_this_job(worker.name, "saved_hangs", stats.get("saved_hangs", 0)),
                **{name: details[name] for name in ("execs_per_second", "corpus_count", "seconds_since_new_input") if name in details},
            }
            for name in counts:
                counts[name] += worker.facts[name]
            if worker.running or last:
                speed += details.get("execs_per_second", 0)
            timeouts += int(details.get("timeout_count", 0))
        if not own:
            return counts, {}
        # The main process knows the most: it takes what every other one finds.
        lead = next((worker.name for worker in self.workers if not worker.by_itself and worker.name in own), next(iter(own)))
        details = dict(own[lead])
        if many:
            details["timeout_count"] = timeouts
            if speed:
                details["execs_per_second"] = round(speed, 1)
            elif not last:
                details.pop("execs_per_second", None)  # of a process that has ended
                if not any(worker.running for worker in self.workers):
                    details["execs_per_second"] = 0
            # The edges of another build have other numbers, so they can't be put together. The build that got farthest counts.
            maps: dict[str, list[bytes]] = {}
            for worker in self.workers:
                if worker.name in own and (one := _read(self.out / worker.name / "fuzz_bitmap")):
                    maps.setdefault(worker.build, []).append(one)
            if maps:
                details["edges_found"] = max(map(_edges_seen, maps.values()))
            details["corpus_count"] = self.count_corpus(now=last)
            details.pop("seconds_since_new_input", None)  # AFL++ also counts an input that came from another process
            if self.grew is not None:
                details["seconds_since_new_input"] = int(time.monotonic() - self.grew)
        counts.update(self.findings())
        return counts, details


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""


def folders(out: Path) -> list[Path]:
    """The folders of all processes that ever took part in this campaign, the main one first."""
    if not out.is_dir():
        return []
    found = [item for item in out.iterdir() if not item.name.startswith(".") and item.is_dir() and not item.is_symlink()]
    return sorted(found, key=lambda item: (item.name != MAIN, item.name))


def copy_inputs(out: Path, destination: Path) -> int:
    """Copy each input that the campaign kept, once."""
    seen: set[str] = set()
    for folder in folders(out):
        first = folder.name == MAIN
        for name in sorted(_inputs(folder / "queue", first=first)):
            item = folder / "queue" / name
            if item.is_symlink() or not item.is_file():
                continue
            digest = qa_tools.hash_regular_file(item)
            if digest in seen and not first:
                continue
            seen.add(digest)
            shutil.copyfile(item, destination / qa_tools.safe_filename(name if first else f"{folder.name}-{name}"))
    return sum(1 for _ in destination.iterdir())


def bring_back_inputs(folder: Path) -> bool:
    """Undo the start of an AFL++ process that was killed while it moved its inputs. True if there was something to undo.

    To go on, AFL++ renames queue to _resume, links each input back into a new queue, and then deletes _resume. If it is
    killed on the way, the next one reads only _resume and deletes queue, although one of them can be incomplete. This puts
    all that either has into queue, one file at a time, so it can be killed and begun again too."""
    old, queue = folder / "_resume", folder / "queue"
    if old.is_symlink() or queue.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink in the campaign: {old if old.is_symlink() else queue}")
    if not old.is_dir():
        return False

    def stop(error: OSError) -> None:
        raise error

    lock = os.open(folder, os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # as AFL++ does, which can still run in another job
        except OSError as exc:
            if isinstance(exc, BlockingIOError):
                raise
            # AFL++ goes on too where files can't be locked.
        # It holds what AFL++ knew of each input, by its place in the queue, and that can change.
        (folder / "fastresume.bin").unlink(missing_ok=True)
        for place, _, names in os.walk(old, onerror=stop):
            target = queue / Path(place).relative_to(old)
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            for name in names:
                _bring_back(Path(place) / name, target / name)
        shutil.rmtree(old)
    finally:
        os.close(lock)
    return True


def _bring_back(item: Path, kept: Path) -> None:
    """Move an input to where it was, unless the same one is there."""
    if not os.path.lexists(kept):
        item.rename(kept)
        return
    if item.is_symlink() or kept.is_symlink():
        return  # not an input of AFL++
    if item.samefile(kept) or item.read_bytes() == kept.read_bytes():
        return
    # Without hard links AFL++ copies, and the kill can have cut the copy short. Which one is whole is not known for sure.
    number = 1
    while os.path.lexists(other := kept.with_name(f"{kept.name[:200]},other-{number}")):  # a name has at most 255 bytes
        number += 1
    item.rename(other)


def go_on_afl(worker: Worker, folder: Path, *, fuzzing_started: bool) -> bool:
    """Prepare an AFL++ process that ended by itself to go on with its own inputs. False if it never got to fuzz."""
    clear_main_mark(folder)
    if not fuzzing_started:
        return False
    try:
        bring_back_inputs(folder)
    except (OSError, qa_tools.QAToolError) as exc:
        worker.failure = f"its inputs in {folder / '_resume'} could not be brought back: {exc}"
        return False
    worker.command[worker.command.index("-i") + 1] = "-"
    worker.env["AFL_AUTORESUME"] = "1"
    return True


def clear_main_mark(folder: Path) -> None:
    """Remove the mark of a main process. One that was killed leaves it behind. The others would then go on to read only
    from that one, and none would take its place."""
    with contextlib.suppress(OSError):
        (folder / "is_main_node").unlink()


REPORTED = "reported"  # in the name of a folder with findings that an earlier job reported


SPARE = ".spt-spare"  # an input on its way to its name in the queue


LEFT_OUT = "left-out"  # the inputs that a copy of another one replaced in the queue, see Rest


def first_inputs(folder: Path) -> list[str]:
    """The names of the inputs that an AFL++ process began with."""
    return [item.name for item in qa_tools._afl_queue(folder) if ",orig:" in item.name]


class Rest:
    """The inputs that an AFL++ process began with and that no job has tried yet, and another AFL++ that tries them.

    AFL++ runs each of its inputs before it fuzzes. One that is stopped on the way writes fastresume.bin all the same, and with that
    file the next one runs none of them. Nobody would hear which of the others the target does not survive. Without the file it
    begins with the first again, and never gets further in the same time. So this one runs only those that are left, in a folder of
    its own, and ends before it fuzzes."""

    def __init__(self, worker: Worker, folder: Path, names: Collection[str], arguments: Sequence[str]) -> None:
        """worker is the process that is to fuzz, and arguments are what it has in common with this one."""
        self.worker, self.folder, home = worker, folder, worker.cwd / "first-inputs"
        queue, names = qa_tools._afl_queue(folder), set(names)
        self.inputs = [item for item in queue if item.name in names]
        self.left = len(self.inputs)
        # And one that was tried before, for take_over: most often the target survives it.
        self.inputs += [item for item in queue if item.name not in names][:1]
        for name in ("in", "tmp"):
            (home / name).mkdir(parents=True)
        for number, item in enumerate(self.inputs):
            shutil.copyfile(item, home / "in" / f"{number:06d}")  # with a name like its own ones AFL++ would go on with a campaign
        self.out = home / "out/default"
        self.tries = Worker(worker.name, "", [worker.command[0], "-i", str(home / "in"), "-o", str(home / "out"), "-E", "1", *arguments], {
            **{key: value for key, value in worker.env.items() if key != "AFL_AUTORESUME"},
            "AFL_TMPDIR": str(home / "tmp"), "AFL_CRASHING_SEEDS_AS_NEW_CRASH": "1", "AFL_FAST_CAL": "1",
        }, home, worker.log.with_name(f"{worker.log.stem}-first-inputs.log"))

    def over(self) -> bool:
        """Whether it has tried them all. If all crash in one way, AFL++ goes round without an input and does not end."""
        return self.tries.by_itself or (self.out / "fuzzer_stats").is_file()

    def crashes(self) -> dict[int, Path]:
        """What it saved, by the place in inputs. As always, AFL++ saves only the first of several that crash in the same way."""
        found = {int(item.name.rpartition(",orig:")[2]): item for item in (self.out / "crashes").glob("id:*,orig:*")}
        return {number: item for number, item in found.items() if number < self.left}

    def take_over(self) -> dict[str, str]:
        """Put the crashes and hangs to those of the campaign, and say what became of each input that was left, as _afl_tried does.

        AFL++ would change such an input too, and find the same once more. So a copy of one that the target survives takes its
        place in the queue, where the number of files must stay. The input itself is kept for a later build."""
        tried = {int(name.rpartition(",orig:")[2]): result for name, result in qa_tools._afl_tried([self.tries.log]).items()}
        good = next((self.inputs[number] for number, result in tried.items() if not result), None)
        saved, spare = self.crashes(), self.folder / SPARE
        for number, result in tried.items():
            if not result or number >= self.left:
                continue
            item = self.inputs[number]
            places = [self.folder / LEFT_OUT / item.name]
            if result == "timeout":
                places.append(self.folder / "hangs" / item.name)
            elif number in saved:
                places.append(self.folder / "crashes" / f"{saved[number].name.rpartition(',orig:')[0]},orig:{item.name.partition(',orig:')[2]}")
            for place in places:
                place.parent.mkdir(exist_ok=True)
                shutil.copyfile(item, place)
            if good is not None:
                spare.unlink(missing_ok=True)
                shutil.copyfile(good, spare)
                spare.replace(item)
        # AFL++ goes on with a time limit that it took from the inputs that it had tried. A slower one would never end in that.
        needs = self.stats().get("exec_timeout", 0)
        at = self.worker.command.index("--")
        if "-t" not in self.worker.command[:at] and needs > qa_tools._parse_afl_stats(self.folder / "fuzzer_stats").get("exec_timeout", 0):
            self.worker.command[at:at] = ["-t", str(needs)]
        return {self.inputs[number].name: result for number, result in tried.items() if number < self.left}

    def stats(self) -> dict[str, int]:
        return qa_tools._parse_afl_stats(self.out / "fuzzer_stats")


def _queue_files(folder: Path) -> Iterable[tuple[Path, os.stat_result]]:
    """The inputs in the queue of one process."""
    queue = folder / "queue"
    if queue.is_symlink() or not queue.is_dir():
        return
    for name in sorted(os.listdir(queue)):
        if name.startswith("id:"):
            info = os.lstat(queue / name)
            if stat.S_ISREG(info.st_mode) and info.st_size:
                yield queue / name, info


def share_inputs(out: Path, stop: Callable[[], bool] = lambda: False) -> int:
    """Store inputs once that several processes have, as one file with several names. Returns the bytes that this freed.

    Only between two jobs, so it holds the locks of all processes. AFL++ keeps the links when it goes on, and replaces a
    file that it shortens instead of writing into it (own_inputs is for the exceptions). It can be killed at any moment.
    Where a file system has no locks or no links, the copies stay."""
    freed = 0
    locks: list[int] = []
    spare: Path | None = None
    try:
        same: dict[tuple[int, ...], list[tuple[Path, int]]] = {}  # the names and the file of each, by what must be equal
        names: dict[tuple[int, int], int] = {}  # how many each file has
        for folder in folders(out):
            locks.append(os.open(folder, os.O_RDONLY))
            fcntl.flock(locks[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)  # as AFL++ does
            for item, info in _queue_files(folder):
                if stop():
                    return freed
                same.setdefault((info.st_dev, info.st_size, info.st_mode, info.st_uid, info.st_gid), []).append((item, info.st_ino))
                names[info.st_dev, info.st_ino] = info.st_nlink
        for (device, size, *_), items in same.items():
            if len({file for _, file in items}) < 2:
                continue
            digests: dict[int, bytes] = {}  # by file, so that one with several names is read once
            kept: dict[bytes, tuple[Path, int]] = {}
            for item, file in items:
                if stop():
                    return freed
                if file not in digests:
                    digests[file] = hashlib.sha256(item.read_bytes()).digest()
                source, first = kept.setdefault(digests[file], (item, file))
                if first == file:
                    continue
                spare = item.parent.parent / SPARE  # not in the queue, where AFL++ would read it after a kill
                spare.unlink(missing_ok=True)
                try:
                    os.link(source, spare)
                except OSError as exc:
                    if exc.errno != errno.EMLINK:
                        raise
                    kept[digests[file]] = item, file  # the first one has all the names it can have
                    continue
                spare.replace(item)
                names[device, file] -= 1
                if not names[device, file]:
                    freed += size
    except OSError:
        pass  # another job uses the campaign, or the file system can't do it: nothing is lost
    finally:
        if spare is not None:
            with contextlib.suppress(OSError):
                spare.unlink(missing_ok=True)
        for lock in locks:
            os.close(lock)
    return freed


def own_inputs(folder: Path) -> None:
    """Give a process its own copy of each input that it shares, for a job that can write into the files that are there."""
    lock = os.open(folder, os.O_RDONLY)
    spare = folder / SPARE
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise qa_tools.QAToolError("STATE_BUSY", f"Another job uses {folder}. Start this one when that has ended") from exc
        except OSError:
            pass  # AFL++ goes on too where files can't be locked
        for item, info in _queue_files(folder):
            if info.st_nlink > 1:
                spare.unlink(missing_ok=True)
                shutil.copy2(item, spare)
                spare.replace(item)
    finally:
        with contextlib.suppress(OSError):
            spare.unlink(missing_ok=True)
        os.close(lock)


def set_reported_aside(out: Path, *, current: bool) -> None:
    """Rename the folders with crashes and hangs whose findings were reported, so that no later job reports them again.

    AFL++ itself renames the folder in use each time that a process goes on, whether or not a job reported it. Without
    current, the folder in use stays: the job that filled it was killed."""
    for folder in folders(out):
        for sub in ("crashes", "hangs"):
            for item in [*([folder / sub] if current else []), *folder.glob(f"{sub}.*")]:
                if item.name.startswith(f"{sub}.{REPORTED}-") or item.is_symlink() or not item.is_dir():
                    continue
                stem, number = f"{sub}.{REPORTED}-{time.strftime('%Y%m%d-%H%M%S')}", 1
                while (folder / f"{stem}-{number}").exists():
                    number += 1
                item.rename(folder / f"{stem}-{number}")


def count_kinds(found: Iterable[tuple[Any, str]]) -> dict[str, int]:
    kinds = [kind for _, kind in found]
    return {"crash_count": kinds.count("crash"), "hang_count": kinds.count("hang")}


class Causes:
    """Why the inputs crash that AFL++ saved, which it does not say itself: each one runs once more on the target.

    That is also a check of the inputs that are left out. AFL++'s rule compares the code that they reach with that of
    all kept ones together, so one that crashes in a place of its own can be among them."""

    def __init__(self, run: Callable[[Path, str, Callable[[], None]], dict[str, Any] | None], forget: Callable[[str], None]) -> None:
        """run gives the report of an input with this hash, or None if it has none, and calls its last argument while it
        waits. forget removes the log of a report that is not needed."""
        self.run, self.forget = run, forget
        self.places: dict[str, str] = {}  # the crash key of each input that ran, by its hash. "" if it has none
        self.reports: dict[str, dict[str, Any]] = {}  # of the kept inputs, and of the first one at each place
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread: threading.Thread | None = None

    def _go_on(self) -> None:
        if self.stop.is_set():
            raise qa_tools.RunStopped

    def known(self, digest: str, kept: bool) -> bool:
        return digest in self.places and (not kept or not self.places[digest] or digest in self.reports)

    def look_at(self, item: Path, *, kept: bool) -> None:
        digest = qa_tools.hash_regular_file(item)
        if self.stop.is_set() or self.known(digest, kept):
            return
        try:
            report = self.run(item, digest, self._go_on)
        except (OSError, qa_tools.RunStopped):  # a full disk must not cost the finding
            self.forget(digest)
            return
        place = report["crash_key"]["value"] or "" if report is not None else ""
        with self.lock:
            needed = report is not None and (kept or place != "" and place not in self.places.values())
            self.places[digest] = place
            if needed:
                self.reports[digest] = report
        if not needed:
            self.forget(digest)

    def watch(self, found: Callable[[], Iterable[tuple[Path, str]]], kept: Callable[[str], bool | None]) -> None:
        """Do this while the campaign runs. kept says whether an input with this hash is kept, or None if that is not known
        yet. This has a thread of its own, so that a slow target holds up no comparison: that would make the counts wrong."""
        done: set[Path] = set()
        ran: set[str] = set()  # one that took too long waits for the end, also if other processes saved the same bytes

        def look() -> None:
            while not self.stop.wait(2):
                new = []
                with contextlib.suppress(OSError, qa_tools.QAToolError):  # AFL++ can still be writing one
                    for item, kind in found():
                        if kind == "crash" and item not in done:
                            digest = qa_tools.hash_regular_file(item)
                            if (keep := kept(digest)) is not None:
                                new.append((not keep, digest, item))
                for left_out, digest, item in sorted(new):  # the kept ones go first, because they matter most if a stop comes
                    if self.stop.is_set():
                        break
                    if digest not in ran:
                        with contextlib.suppress(OSError, qa_tools.QAToolError):
                            self.look_at(item, kept=not left_out)
                        ran.add(digest)
                    done.add(item)

        self.thread = threading.Thread(target=look, daemon=True)
        self.thread.start()

    def end_watch(self) -> None:
        """What runs now is stopped, and can run again at the end."""
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
        self.stop.clear()

    def look_at_rest(self, items: Sequence[tuple[Path, bool]], cores: int, stopped: Callable[[], bool], tick: Callable[[], None]) -> int:
        """Run what did not run yet, on all cores that the campaign had. Each input comes with whether it is kept. How
        many of those that are left out there was no time for."""
        rest = {}
        for item, kept in sorted(items, key=lambda entry: not entry[1]):  # the kept ones first
            digest = qa_tools.hash_regular_file(item)
            if not self.known(digest, kept):
                rest.setdefault(digest, (item, kept))
        deadline = time.monotonic() + (CAUSE_SECONDS_STOPPED if stopped() else CAUSE_SECONDS)
        with concurrent.futures.ThreadPoolExecutor(max(cores, 1)) as pool:
            waiting = {pool.submit(self.look_at, item, kept=kept) for item, kept in rest.values()}
            while waiting:
                waiting = concurrent.futures.wait(waiting, timeout=0.2).not_done
                if stopped():
                    deadline = min(deadline, time.monotonic() + CAUSE_SECONDS_STOPPED)
                if waiting and time.monotonic() > deadline:
                    self.stop.set()
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                tick()
        return sum(not kept and digest not in self.places for digest, (_, kept) in rest.items())

    def new_places(self, kept: Collection[str], places: Collection[str]) -> list[str]:
        """The hashes of the inputs that are left out although they crash in none of these places, nor where a kept input does."""
        taken = {*places, *(self.places.get(digest, "") for digest in kept), ""}
        found = []
        for digest in list(self.reports):
            if digest not in kept and self.places[digest] not in taken:
                taken.add(self.places[digest])
                found.append(digest)
        return found


def collects_core_dumps() -> bool:
    """Whether this host hands core dumps to a program. It then does so with a core limit of 0 too."""
    with contextlib.suppress(OSError):
        return CORE_PATTERN.read_bytes().startswith(b"|")
    return False


class Distinct:
    """Which crashes and hangs of several processes are different, by AFL++'s own rule.

    One AFL++ process saves a crash only if it reaches code that no crash before it reached. Processes do not tell each
    other about their crashes, so each saves its own set. This applies the rule to all of them together: it runs each
    saved input once more and looks at the code that it reaches. An input that does not crash this time is kept, unless
    the same bytes are there already.

    The runs here are those of the target itself, with its sanitizer and its memory limit. A faster build has neither, so
    a huge memory request can look like a hang there. A hang that crashes the target here is a crash.
    """

    def __init__(self, command: Callable[[str], list[str]], env: dict[str, str], work_dir: Path, allowed_seconds: float = 1.0,
                 explain: Callable[[Path, str], dict[str, Any] | None] | None = None) -> None:
        """allowed_seconds is how long AFL++ lets an input take. explain runs an input of this hash on the target once more and gives
        the report of the crash, if there is one."""
        self.command, self.env, self.work_dir, self.explain = command, env, work_dir, explain
        self.allowed_seconds = allowed_seconds
        self.limit_ms = {kind: max(limit, math.ceil(allowed_seconds * 1000)) for kind, limit in SHOWMAP_MS.items()}
        # Without AFL_ALLOW_CORES, as for root, a target that crashed is still there until its core dump is read.
        self.waits_for_dumps = "AFL_ALLOW_CORES" not in env and collects_core_dumps()
        self.edges: dict[str, set[int]] = {"crash": set(), "hang": set(), "hang that crashes": set()}
        # What each input is and whether to keep it, by its hash and the kind that AFL++ saved it as.
        self.verdicts: dict[tuple[str, str], tuple[str, bool]] = {}
        self.run_again: dict[tuple[str, str], str] = {}  # what the run here showed: crash, hang, ended, failed or not_run
        self.times: dict[str, dict[str, float]] = {}  # of the hangs, by their hash: took_seconds if the run here ended, else waited_seconds
        self.reports: dict[str, dict[str, Any]] = {}  # of the hangs that crash here, by their hash
        self.places: set[str] = set()  # their crash keys
        self.not_compared = 0
        self.hangs_not_run = 0
        self.lock = threading.Lock()
        self.ending = threading.Event()
        self.thread: threading.Thread | None = None
        work_dir.mkdir(parents=True, exist_ok=True)

    def counts(self) -> dict[str, int]:
        return count_kinds([("", kind) for kind, new in list(self.verdicts.values()) if new])

    def _run(self, item: Path, limit_ms: int) -> tuple[str, set[int] | None]:
        """Whether this input crashes or hangs now, or neither (""), and the edges that it reaches if they are known.
        "failed" if it could not be run."""
        copy, result = self.work_dir / "input", self.work_dir / "map"
        # Without -c, afl-showmap sets the core limit of the target to 0. The kernel then still hands a core dump to a
        # program that collects them, and a crash that waits for it looks like a hang.
        cores = ["-c"] if "AFL_ALLOW_CORES" in self.env else []
        shutil.copyfile(item, copy)
        result.unlink(missing_ok=True)
        try:
            done = subprocess.run(
                ["afl-showmap", "-q", *cores, "-m", "none", "-t", str(limit_ms), "-o", str(result), "--", *self.command(str(copy))],
                cwd=self.work_dir, env={**self.env, MARK: str(self.work_dir)}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=limit_ms / 1000 + 10, check=False, start_new_session=True,
            )
            # afl-showmap ends with 1 after a timeout and 2 after a crash. It also ends with 1 when it fails, without a map.
            ended = {2: "crash", 1: "hang"}.get(done.returncode, "")
            edges = {int(line.partition(":")[0]) for line in result.read_text(encoding="ascii").splitlines()} if result.exists() else set()
            return "failed" if done.returncode not in (0, 1, 2) or ended == "hang" and not edges else ended, edges or None
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if isinstance(exc, subprocess.TimeoutExpired):
                kill_left_over([str(self.work_dir)])
            return "failed", None

    def _explain(self, item: Path, digest: str) -> str:
        """Get the report of a hang that crashes here. Its crash key, or "" without one."""
        report = None
        with contextlib.suppress(OSError):  # a full disk must not cost the finding
            report = self.explain(item, digest) if self.explain is not None else None
        if report is None:
            return ""
        self.reports[digest] = report
        return report["crash_key"]["value"] or ""

    def look_at(self, item: Path, kind: str, *, compare: bool = True, hurry: bool = False) -> tuple[str, bool]:
        """What this input is, and whether to keep it. The answer for the same bytes stays the same.

        A hang gets at least five seconds here, because the sanitizer makes the target slower. With hurry it does not."""
        digest = qa_tools.hash_regular_file(item)
        key, other = (digest, kind), (digest, "hang" if kind == "crash" else "crash")
        with self.lock:
            if key in self.verdicts:
                return self.verdicts[key]
            if self.verdicts.get(other) == ("crash", True):  # a process saved it as a hang, and one as a crash
                self.verdicts[key], self.run_again[key] = ("crash", False), self.run_again[other]
                if kind == "hang" and compare and self.run_again[other] == "crash":
                    self.places.add(self._explain(item, digest))
                return self.verdicts[key]
            began = time.monotonic()
            hang_ms = self.limit_ms["hang"]
            limit_ms = self.limit_ms["crash"] if kind == "crash" else hang_ms if hurry else self.limit_ms["crash"]
            ended, reached = self._run(item, limit_ms) if compare else ("", None)
            seconds = time.monotonic() - began
            if kind == "hang" and compare and ended in ("", "hang"):
                self.times[digest] = {"waited_seconds": limit_ms / 1000} if ended else {"took_seconds": math.ceil(seconds * 10) / 10}
            if kind == "hang" and not ended and seconds >= self.allowed_seconds:
                ended = "hang"  # it ended, but too late
            place = ""
            if kind == "hang" and ended == "hang" and self.waits_for_dumps and not self.ending.is_set():
                # The report of a crash is written before its core dump. This takes too long for the end of a job,
                # which someone may have stopped.
                place = self._explain(item, digest)
                ended = "crash" if digest in self.reports else ended
            self.not_compared += not compare
            self.hangs_not_run += kind == "hang" and (not compare or ended == "failed" or ended == "hang" and limit_ms <= hang_ms)
            real = "crash" if ended == "crash" else kind
            # AFL++ compares only the ways. A huge request can take a part of the way of another crash, so one that was
            # taken for a hang is left out only for another one of its sort.
            edges = self.edges["hang that crashes" if real != kind else real]
            if ended != real:
                reached = None
            new = reached is None or not reached <= edges
            if real != kind and digest not in self.reports:
                place = self._explain(item, digest)
            if place:  # better than the way: two ways can lead to one place
                new = place not in self.places
                self.places.add(place)
            edges |= reached or set()
            self.verdicts[key], self.run_again[key] = (real, new), (ended or "ended") if compare else "not_run"
            return self.verdicts[key]

    def watch(self, found: Callable[[], Iterable[tuple[Path, str]]]) -> None:
        """Compare while the campaign runs, so that its count is right and little is left for the end."""
        done: set[Path] = set()

        def look() -> None:
            while not self.ending.wait(2):
                with contextlib.suppress(OSError, qa_tools.QAToolError):  # AFL++ can still be writing one
                    for item, kind in found():
                        if self.ending.is_set():
                            return
                        if item not in done and time.time() - item.stat().st_mtime > 1:
                            self.look_at(item, kind)
                            done.add(item)

        self.thread = threading.Thread(target=look, daemon=True)
        self.thread.start()

    def end_watch(self) -> None:
        self.ending.set()
        if self.thread is not None:
            self.thread.join()

    def split(self, items: Sequence[tuple[Path, str]]) -> tuple[list[tuple[Path, str]], int]:
        """The inputs to keep of these with what they are, the earliest first, and how many took the way of one of them."""
        began = time.monotonic()
        kept, seen = [], set()
        for item, kind in sorted(items, key=lambda entry: (entry[1], entry[0].stat().st_mtime_ns, str(entry[0]))):
            digest = qa_tools.hash_regular_file(item)
            taken = time.monotonic() - began
            real, new = self.look_at(item, kind, compare=taken < DISTINCT_SECONDS, hurry=taken > DISTINCT_SECONDS / 2)
            if new and (real, digest) not in seen:
                kept.append((item, real))
                seen.add((real, digest))
        return sorted(kept, key=lambda entry: entry[1]), len(items) - len(kept)


def worker_fields(workers: Sequence[Worker]) -> list[dict[str, Any]]:
    """The processes for a heartbeat. Without what is not known."""
    return [{
        "name": worker.name, "job": worker.job,
        "state": "ended" if worker.exit_code is not None else "running" if worker.facts.get("exec_count") else "starting",
        **{name: worker.facts[name] for name in ("execs_per_second", "crash_count", "corpus_count", "seconds_since_new_input")
           if name in worker.facts and (worker.running or name != "execs_per_second")},
        **({"cpu_percent": worker.cpu_percent} if worker.cpu_percent is not None else {}),
    } for worker in workers]


def worker_records(workers: Sequence[Worker], *, early: Callable[[Worker], bool]) -> list[dict[str, Any]]:
    """The processes for fuzz-campaign.json."""
    return [{
        "name": worker.name, "job": worker.job, "build": worker.build or "target", "exit_code": worker.exit_code, "signal": worker.signal,
        "seconds": worker.seconds, "ended_early": early(worker), "restart_count": worker.restarts,
        "exec_count": worker.facts.get("exec_count", 0), "crash_count": worker.facts.get("crash_count", 0),
        "hang_count": worker.facts.get("hang_count", 0), "log": f"raw/{worker.log.name}",
    } for worker in workers]
