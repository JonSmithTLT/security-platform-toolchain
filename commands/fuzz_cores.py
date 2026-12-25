"""Fuzz on several CPU cores: how many fit, one engine process for each, and one result from all of them.

One fuzzing process uses one core. So a campaign on 8 cores is 8 processes of AFL++ or libFuzzer that share each input
that reaches something new. Only the qa-native image has this file.
"""

from __future__ import annotations

import contextlib
import mmap
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import qa_tools

CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
MIB = 1 << 20

MAIN = "default"  # AFL++'s own name for a process that got none, so a campaign on one core can go on with more
MAX_CORES = 256
# What a process needs beside the target: AFL++ keeps up to 50 MB of inputs in memory, and its tables.
ENGINE_BYTES = 100 * MIB
# AddressSanitizer keeps freed memory back, up to this much, in a target that runs many inputs in one process.
QUARANTINE_BYTES = 256 * MIB
SAMPLES = 5  # inputs that the target runs on to see how much memory it takes
SYNC_MINUTES = "1"  # how often AFL++ looks at what the others found. Its default of 20 is for campaigns of days
DISTINCT_SECONDS = 20.0  # how long the end of a job may take to compare crashes
SHOWMAP_MS = {"crash": 5000, "hang": 1000}


# --- How many cores ---


def _cgroup_folders(controller: str) -> list[Path]:
    """The folders that can limit this process, for version 2 of cgroups and for version 1."""
    folders = [CGROUP, CGROUP / controller]
    with contextlib.suppress(OSError):
        for line in (PROC / "self/cgroup").read_text(encoding="utf-8").splitlines():
            _, names, path = line.split(":", 2)
            if names and controller not in names.split(","):
                continue
            base = CGROUP / controller if names else CGROUP
            parts = [part for part in path.split("/") if part and part != ".."]
            folders += [base.joinpath(*parts[:end]) for end in range(len(parts), 0, -1)]
    return folders


def _number(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return int(text) if re.fullmatch(r"-?[0-9]{1,20}", text) else None


def _cpu_limit() -> float | None:
    """The CPUs that --cpus of Docker leaves this container, or None without a limit."""
    limits = []
    for folder in _cgroup_folders("cpu"):
        with contextlib.suppress(OSError, ValueError):
            quota, period = (folder / "cpu.max").read_text(encoding="ascii").split()
            if quota != "max":
                limits.append(int(quota) / int(period))
        time_, period_ = _number(folder / "cpu.cfs_quota_us"), _number(folder / "cpu.cfs_period_us")
        if time_ is not None and time_ > 0 and period_:
            limits.append(time_ / period_)
    return min(limits, default=None)


def usable_cpus() -> tuple[int, int]:
    """The CPUs that this process may use, and those of the machine. They differ if the container has a limit."""
    machine = os.cpu_count() or 1
    usable = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else machine
    limit = _cpu_limit()
    if limit is not None:
        usable = min(usable, max(1, int(limit + 0.01)))
    return usable, max(machine, usable)


def _machine_memory() -> tuple[int, int]:
    """All memory of the machine, and what a new program can still get."""
    found = {}
    with contextlib.suppress(OSError):
        for line in (PROC / "meminfo").read_text(encoding="ascii").splitlines():
            name, _, value = line.partition(":")
            if name in ("MemTotal", "MemAvailable"):
                found[name] = int(value.split()[0]) * 1024
    return found.get("MemTotal", 0), found.get("MemAvailable", 0)


def memory() -> dict[str, int]:
    """used: what this container holds now. limit: what it may hold, if it has a limit. free: what is left for more."""
    total, free = _machine_memory()
    state: dict[str, int] = {}
    for folder in _cgroup_folders("memory"):
        for limit_name, used_name in (("memory.max", "memory.current"), ("memory.limit_in_bytes", "memory.usage_in_bytes")):
            used = _number(folder / used_name)
            if used is None:
                continue
            with contextlib.suppress(OSError, ValueError):
                stat = dict(line.split() for line in (folder / "memory.stat").read_text(encoding="ascii").splitlines())
                # The kernel drops what it keeps of files when a program needs the room.
                used = max(0, used - int(stat.get("total_inactive_file", stat.get("inactive_file", 0))))
            limit = _number(folder / limit_name)
            if limit is not None and 0 <= limit < total and limit < state.get("limit", total):
                state.update(limit=limit, used=used)
                free = min(free, max(0, limit - used))
            else:
                state.setdefault("used", used)
    if free or total:
        state["free"] = free
    return state


def killed_for_memory() -> int | None:
    """How many programs of this container the kernel ended because memory ran out."""
    for folder in _cgroup_folders("memory"):
        for name in ("memory.events", "memory.oom_control"):
            with contextlib.suppress(OSError, ValueError):
                found = re.search(r"^oom_kill ([0-9]+)$", (folder / name).read_text(encoding="ascii"), re.MULTILINE)
                if found:
                    return int(found[1])
    return None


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
    if cores not in ("half", "all") and not (re.fullmatch(r"[0-9]{1,3}", cores) and 1 <= int(cores) <= MAX_CORES):
        raise qa_tools.QAToolError("BAD_CORES", f"--cores must be half, all or a number from 1 to {MAX_CORES}, not {cores!r}")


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
    elif cores < usable:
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
    failure: str = ""  # why it could not start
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
    if not worker.ends:
        worker.log.unlink(missing_ok=True)
    with worker.log.open("ab") as log:
        worker.proc = subprocess.Popen(worker.command, cwd=worker.cwd, env={**worker.env, MARK: worker.mark}, stdin=subprocess.DEVNULL,
                                       stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    worker.starts += 1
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
AGAIN = "#0 SPT: this process ended by itself, and starts again"  # in its log. libFuzzer's lines start with the runs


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
) -> tuple[bool, bool]:
    """Run the processes until the time is over, somebody asks them to end, or none is left. If one ends by itself, the
    others go on, unless end_all says otherwise, and it is started again if start_again says so. Of very long logs only
    the end is kept.

    The first starts alone, and the others when main_ready() is true. The time is measured on the monotonic clock.
    Returns (timed_out, cancelled).
    """
    if cancel_event is not None and cancel_event.is_set():
        return False, True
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
                for worker in workers:
                    qa_tools.trim_log(worker.log, log_bytes)
            time.sleep(0.02 if waiting else 0.2)
    finally:
        _stop(workers, grace_seconds, stop_signal)
    return timed_out, cancelled


class Meter:
    """How much CPU time each process takes, together with the targets that it runs."""

    def __init__(self, usable: int) -> None:
        self.usable = usable
        self.tick = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100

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
        self.corpus = 0
        self.grew: float | None = None
        self.next_count = 0.0

    def stats_file(self, name: str) -> Path:
        return self.out / name / "fuzzer_stats"

    def is_new(self, name: str) -> bool:
        """Whether this job wrote the numbers. An earlier one leaves its own behind."""
        found = qa_tools._file_identity(self.stats_file(name))
        return found is not None and found != self.before.get(name) and not self.stats_file(name).is_symlink()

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
            worker.facts = {
                "exec_count": stats.get("execs_done", 0), "crash_count": stats.get("saved_crashes", 0),
                "hang_count": stats.get("saved_hangs", 0),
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


def go_on_afl(worker: Worker, folder: Path, *, fuzzing_started: bool) -> bool:
    """Prepare an AFL++ process that ended by itself to go on with its own inputs. False if it never got to fuzz."""
    clear_main_mark(folder)
    if not fuzzing_started:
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


class Distinct:
    """Which crashes and hangs of several processes are different, by AFL++'s own rule.

    One AFL++ process saves a crash only if it reaches code that no crash before it reached. Processes do not tell each
    other about their crashes, so each saves its own set. This applies the rule to all of them together: it runs each
    saved input once more and looks at the code that it reaches. An input that does not crash this time is kept, unless
    the same bytes are there already.
    """

    def __init__(self, command: Callable[[str], list[str]], env: dict[str, str], work_dir: Path) -> None:
        self.command, self.env, self.work_dir = command, env, work_dir
        self.edges: dict[str, set[int]] = {"crash": set(), "hang": set()}
        self.verdicts: dict[tuple[str, str], bool] = {}  # by the hash of an input and its kind
        self.not_compared = 0
        self.lock = threading.Lock()
        self.ending = threading.Event()
        self.thread: threading.Thread | None = None
        work_dir.mkdir(parents=True, exist_ok=True)

    def counts(self) -> dict[str, int]:
        return count_kinds([key for key, new in list(self.verdicts.items()) if new])

    def _reached(self, item: Path, kind: str) -> set[int] | None:
        """The edges that this input reaches, or None if it does not crash or hang this time."""
        copy, result = self.work_dir / "input", self.work_dir / "map"
        shutil.copyfile(item, copy)
        result.unlink(missing_ok=True)
        try:
            done = subprocess.run(
                ["afl-showmap", "-q", "-m", "none", "-t", str(SHOWMAP_MS[kind]), "-o", str(result), "--", *self.command(str(copy))],
                cwd=self.work_dir, env={**self.env, MARK: str(self.work_dir)}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=SHOWMAP_MS[kind] / 1000 + 10, check=False, start_new_session=True,
            )
            # afl-showmap ends with 1 after a timeout and 2 after a crash. It also ends with 1 when it fails, without a map.
            if done.returncode != {"crash": 2, "hang": 1}[kind]:
                return None
            return {int(line.partition(":")[0]) for line in result.read_text(encoding="ascii").splitlines()} or None
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if isinstance(exc, subprocess.TimeoutExpired):
                kill_left_over([str(self.work_dir)])
            return None

    def is_new(self, item: Path, kind: str, *, compare: bool = True) -> bool:
        """Whether to keep this input. The answer for the same bytes stays the same."""
        key = qa_tools.hash_regular_file(item), kind
        with self.lock:
            if key not in self.verdicts:
                reached = self._reached(item, kind) if compare else None
                self.not_compared += not compare
                self.verdicts[key] = reached is None or not reached <= self.edges[kind]
                self.edges[kind] |= reached or set()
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
                            self.is_new(item, kind)
                            done.add(item)

        self.thread = threading.Thread(target=look, daemon=True)
        self.thread.start()

    def end_watch(self) -> None:
        self.ending.set()
        if self.thread is not None:
            self.thread.join()

    def split(self, items: Sequence[tuple[Path, str]]) -> tuple[list[tuple[Path, str]], int]:
        """The inputs to keep of these, the earliest first, and how many took the way of one of them."""
        until = time.monotonic() + DISTINCT_SECONDS
        kept, seen = [], set()
        for item, kind in sorted(items, key=lambda entry: (entry[1], entry[0].stat().st_mtime_ns, str(entry[0]))):
            digest = qa_tools.hash_regular_file(item)
            if self.is_new(item, kind, compare=time.monotonic() < until) and (kind, digest) not in seen:
                kept.append((item, kind))
            seen.add((kind, digest))
        return kept, len(items) - len(kept)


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
        "seconds": worker.seconds, "ended_early": early(worker), "restart_count": max(0, worker.starts - 1),
        "exec_count": worker.facts.get("exec_count", 0), "crash_count": worker.facts.get("crash_count", 0),
        "hang_count": worker.facts.get("hang_count", 0), "log": f"raw/{worker.log.name}",
    } for worker in workers]
