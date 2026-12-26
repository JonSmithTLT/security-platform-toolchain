"""What a target container says while it lives, for commands/qa_protocol_target.py: lines of its log, and its thread count.

One Signals object watches one start of the target. It follows the container's output, reads a named log file, and
samples the number of threads. It only writes marks: which text came when. Which cases they belong to, and whether they
are a finding, is decided in the fuzzer's container, which knows when each case ran (qa_protocol_findings.py).

Bytes are compared, never regular expressions, so a target cannot make the search slow. No text of the log is in what
this module hands on, except in the file with the marked lines.
"""

from __future__ import annotations

import collections
import hashlib
import json
import re
import subprocess
import tarfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import job_answers
import qa_protocol_findings
import qa_protocol_handshake as handshake

# Exact texts of the C and C++ runtimes, and of servers that tell of a dead child. The first name that matches counts.
TEXTS: tuple[tuple[str, tuple[bytes, ...]], ...] = (
    ("assertion-failed", (b"Assertion `", b"Assertion failed")),
    ("heap-corruption", (
        b"double free or corruption", b"free(): invalid", b"free(): double free", b"malloc(): invalid", b"malloc(): corrupted",
        b"malloc(): memory corruption", b"corrupted size vs. prev_size", b"corrupted double-linked list", b"munmap_chunk(): invalid")),
    ("stack-smashing", (b"stack smashing detected",)),
    ("buffer-overflow", (b"buffer overflow detected",)),
    ("terminate", (b"terminate called", b"pure virtual method called")),
    ("lock-error", (b"Resource deadlock avoided",)),
    ("child-died", (b"exited on signal ", b" exit signal ", b"was terminated by signal ")),
)
# As a whole word, in any case. Healthy servers write these too: see qa_protocol_findings.ROUTINE_LINES.
WORDS: tuple[tuple[str, tuple[bytes, ...]], ...] = (
    ("word-assert", (b"assert", b"assertion")),
    ("word-abort", (b"abort", b"aborts", b"aborted", b"aborting")),
    ("word-corrupt", (b"corrupt", b"corrupts", b"corrupted", b"corruption")),
    ("word-deadlock", (b"deadlock", b"deadlocks", b"deadlocked")),
    ("word-fatal", (b"fatal", b"fatally")),
)
SOURCES = ("log", "threads")
NAMES = tuple(name for name, _ in (*TEXTS, *WORDS))
MAX_OWN_TEXTS, OWN_TEXT_BYTES = 20, (4, 200)
_LETTERS = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")

# Of each name and start: the first and the last lines are kept, the others are only counted.
FIRST_MARKS = LAST_MARKS = 10
LINE_BYTES, BEFORE_BYTES, OPEN_LINE_BYTES = 4000, 1000, 64 << 10
KEPT_BYTES = 4 << 20
# The part of this for bare words, which some servers log all the time.
WORD_BYTES = 1 << 20
# Faster than this, the engine can rotate a part of its log away before it was read.
FAST_BYTES = 20_000_000
READ_BYTES = 1 << 16
END_SECONDS, AGAIN_SECONDS, LOOK_SECONDS, CLOSE_SECONDS = 10.0, 1.0, 5.0, 1.0
FILE_SECONDS, FILE_SHARE, FILE_LIMIT, CHECK_BYTES = 2.0, 50, 60.0, 64
# A file does not say when a line was written, only between which two reads. So a start begins with quick ones: a line
# from before the first case is told from the others then.
FIRST_SECONDS, FIRST_FILE_SECONDS, FIRST_SHARE = 20.0, 0.5, 2
# How Docker says that the file is not there. Many programs make it with their first line.
NO_FILE = ("Could not find the file", "No such container:path")
SAMPLE_SECONDS, MAX_MINIMA = 0.5, 360
STAMP = re.compile(rb"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{9}Z) ")


def now() -> str:
    """The time in UTC, to the millisecond."""
    ns = time.time_ns()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ns // 10**9)) + f".{ns // 10**6 % 1000:03d}Z"


def options_error(texts: list[str], log_file: str | None, off: list[str]) -> str:
    """What is wrong with the options for signals, or an empty string."""
    names = []
    for item in texts:
        name, equals, text = item.partition("=")
        size = len(text.encode("utf-8", "surrogateescape"))
        if not equals or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or len(name) > 32:
            return "--target-log-text needs NAME=TEXT, with a name of at most 32 of a-z, 0-9 and single dashes"
        if name in (*NAMES, *SOURCES, handshake.HANG_SKIP) or name in names:
            return f"--target-log-text: the name {name} is used already"
        if not OWN_TEXT_BYTES[0] <= size <= OWN_TEXT_BYTES[1] or "\n" in text or "\r" in text:
            return f"--target-log-text {name}: the text must be one line of {OWN_TEXT_BYTES[0]} to {OWN_TEXT_BYTES[1]} bytes"
        names.append(name)
    if len(names) > MAX_OWN_TEXTS:
        return f"--target-log-text can be given at most {MAX_OWN_TEXTS} times"
    if log_file is not None and (not log_file.startswith("/") or log_file.endswith("/") or "\n" in log_file):
        return "--target-log-file needs the absolute path of a file in the container"
    unknown = sorted(set(off) - {*SOURCES, *NAMES, handshake.HANG_SKIP})
    if unknown:
        return f"--target-signal-off: unknown name {unknown[0]}; known are {', '.join((*SOURCES, handshake.HANG_SKIP, *NAMES))}"
    if "log" in off and (log_file is not None or names):
        return "--target-signal-off log leaves nothing to read for --target-log-file and --target-log-text"
    return ""


class Plan:
    """What to look for, the same for each start of the target."""

    def __init__(self, texts: list[str], log_file: str | None, off: list[str]) -> None:
        own = tuple((name, (text.encode("utf-8", "surrogateescape"),)) for name, _, text in (item.partition("=") for item in texts))
        self.exact = tuple(item for item in (*TEXTS, *own) if item[0] not in off)
        self.words = tuple(item for item in WORDS if item[0] not in off)
        self.log, self.threads, self.log_file = "log" not in off, "threads" not in off, log_file
        self._needles = tuple(text for _, group in self.exact for text in group)
        # The shortest form of each word is a part of all the others.
        self._stems = tuple(min(group, key=len) for _, group in self.words)
        # What a resume must have the same: another table would count other lines.
        self.sha256 = hashlib.sha256(json.dumps(
            [[[name, [text.hex() for text in group]] for name, group in (*self.exact, *self.words)], self.log, self.threads, log_file],
            sort_keys=True).encode()).hexdigest()

    def can_match(self, data: bytes) -> bool:
        """Whether a line of data can have a name. Most of a log is passed over with this."""
        if any(needle in data for needle in self._needles):
            return True
        lower = data.lower()
        return any(stem in lower for stem in self._stems)

    def name_of(self, line: bytes) -> str:
        """The one name that a line counts for, or an empty string."""
        for name, group in self.exact:
            if any(text in line for text in group):
                return name
        lower = line.lower()
        for name, group in self.words:
            if any(_whole_word(lower, word) for word in group):
                return name
        return ""


def _whole_word(line: bytes, word: bytes) -> bool:
    at = line.find(word)
    while at >= 0:
        end = at + len(word)
        if (not at or line[at - 1] not in _LETTERS) and (end == len(line) or line[end] not in _LETTERS):
            return True
        at = line.find(word, at + 1)
    return False


class _Lines:
    """Cuts one source into whole lines, finds the marked ones and keeps what stood before them."""

    def __init__(self, plan: Plan, source: str, stamped: bool, mark: Callable[[str, str, str, str, bytes, bytes], None]) -> None:
        self._plan, self._source, self._stamped, self._mark = plan, source, stamped, mark
        self._open, self._before = b"", b""
        self._open_since = self._open_at = ""
        self.last, self.last_line = "", b""

    def feed(self, data: bytes, since: str = "", at: str = "", skip_to: str = "") -> None:
        """Take the next bytes. since and at: when they were written, where the lines do not say it themselves.

        skip_to: lines up to this time were read before.
        """
        whole, newline, rest = data.rpartition(b"\n")
        if not newline:
            self._keep_open(data, since, at)
            return
        block = self._open + whole
        # What was open keeps its own time only if it said it all: the telling part can have come now.
        began = (self._open_since, self._open_at) if self._plan.name_of(self._open) else (since, at)
        self._open = b""
        self._keep_open(rest, since, at)
        if self._stamped or self._plan.can_match(block):
            self._take(block.split(b"\n"), since, at, skip_to, began)
        else:
            self._before = block[-BEFORE_BYTES:]

    def _keep_open(self, data: bytes, since: str, at: str) -> None:
        if data:
            self._open_since, self._open_at = since, at
        # What is past the limit is not searched.
        self._open += data[:max(0, OPEN_LINE_BYTES - len(self._open))]

    def _take(self, lines: list[bytes], since: str, at: str, skip_to: str, began: tuple[str, str] | None = None) -> None:
        """began: the times of the first line, when an earlier read had it. Some programs write the newline first."""
        if self._stamped:
            # The last time in the block, and lines only one by one when one of them can count.
            for line in reversed(lines):
                stamp = STAMP.match(line)
                if stamp is not None:
                    self.last = max(self.last, stamp[1].decode())
                    break
            self.last_line = lines[-1]
            if not self._plan.can_match(b"\n".join(lines)):
                self._before = b"\n".join(lines[-20:])[-BEFORE_BYTES:]
                return
        later = (since, at)
        for number, line in enumerate(lines):
            text = line
            since, at = began if began is not None and not number else later
            if self._stamped:
                stamp = STAMP.match(line)
                if stamp is None:
                    continue  # the Docker client's own words
                since = at = stamp[1].decode()
                if skip_to and at <= skip_to:
                    continue
                text = line[stamp.end():]
            name = self._plan.name_of(text)
            if name:
                self._mark(self._source, name, since, at, self._before[-BEFORE_BYTES:], text[:LINE_BYTES])
            self._before = (self._before + b"\n" + line)[-BEFORE_BYTES - LINE_BYTES:]

    def end(self, skip_to: str = "") -> None:
        """The source has ended: a last line without its newline counts too."""
        if self._open:
            last, self._open = self._open, b""
            self._take([last], self._open_since, self._open_at, skip_to)


def thread_file(pid: int, proc: Path = Path("/proc"), cgroups: Path = Path("/sys/fs/cgroup")) -> Path:
    """The file with the number of threads and processes of a container. ValueError or OSError when there is none."""
    for line in (proc / str(pid) / "cgroup").read_text(encoding="utf-8").splitlines():
        number, _, rest = line.partition(":")
        controllers, _, place = rest.partition(":")
        if number == "0" and not controllers:
            found = cgroups / place.lstrip("/") / "pids.current"
        elif "pids" in controllers.split(","):
            found = cgroups / "pids" / place.lstrip("/") / "pids.current"
        else:
            continue
        if found.is_file():
            return found
    raise ValueError("the host does not say how many threads the container has")


class Minima:
    """The lowest thread count of each interval. A thread for each connection comes and goes, and never raises it."""

    def __init__(self) -> None:
        self.every = qa_protocol_findings.THREAD_INTERVAL_SECONDS
        self.low: list[int] = []
        self.high = 0
        self._now: int | None = None
        self._until = 0.0

    def add(self, count: int, now: float) -> None:
        self.high = max(self.high, count)
        if self._now is not None and now >= self._until:
            self.low.append(self._now)
            self._now = None
            if len(self.low) >= MAX_MINIMA:
                self.low = [min(pair) for pair in zip(self.low[::2], self.low[1::2], strict=True)]
                self.every *= 2
        if self._now is None:
            self._until = now + self.every
        self._now = count if self._now is None else min(self._now, count)


class _TarBytes:
    """The one file in the stream of docker cp, or why it cannot be read."""

    def __init__(self, container: str, path: str) -> None:
        self._words = ["docker", "cp", "-L", f"{container}:{path}", "-"]

    def read(self) -> Iterator[bytes]:
        with subprocess.Popen(self._words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as proc:
            timer = threading.Timer(FILE_LIMIT, proc.kill)
            timer.start()
            try:
                assert proc.stdout is not None and proc.stderr is not None
                try:
                    with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                        entry = tar.next()
                        if entry is None or not entry.isreg():
                            raise ValueError("it is not a regular file")
                        body = tar.extractfile(entry)
                        assert body is not None
                        while chunk := body.read(READ_BYTES):
                            yield chunk
                except tarfile.TarError as exc:
                    said = proc.stderr.read(4096).decode("utf-8", "replace")
                    raise ValueError(qa_protocol_findings.plain_text(said, 300) or "docker cp did not give the file") from exc
            finally:
                timer.cancel()
                proc.kill()


class Signals:
    """Everything that is watched of one start of the target. Nothing here ever raises into the host command."""

    def __init__(self, plan: Plan, container: str, room: int, word_room: int | None = None) -> None:
        self.plan, self._container = plan, container
        self._room = room  # bytes that this job may still keep of marked lines
        self._word_room = room if word_room is None else word_room  # and how many of them for bare words
        self.kept_bytes = self.word_bytes = 0
        self._lock, self._over = threading.Lock(), threading.Event()
        # wake: read the log file now. looked: that was done.
        self._wake, self._looked = threading.Event(), threading.Event()
        self._threads: list[threading.Thread] = []
        # The command that follows the output now, and whether it may still be started again.
        self._follower: subprocess.Popen[bytes] | None = None
        self._closed = False
        self._file_thread: threading.Thread | None = None
        # The last read of the file before the first case. What came later can be the work of a case.
        self._ready_at, self._reads = "", 0
        self._first: dict[str, list[dict[str, Any]]] = {}
        self._last: dict[str, collections.deque[dict[str, Any]]] = {}
        self.counts: dict[str, int] = {}
        self.sources: dict[str, dict[str, Any]] = {}
        self.minima = Minima()
        self.threads_unread = ""
        self._offset, self._tail = 0, b""
        self._file_at = ""

    # ---- the life of a start ----

    def before_start(self) -> None:
        """The container is created and has not run: what its log file has now was not written by this start."""
        if self.plan.log and self.plan.log_file is not None:
            try:
                self._read_file(None)
            except (ValueError, OSError, subprocess.SubprocessError):
                pass  # most often it does not exist yet

    def started(self) -> None:
        self._file_at = now()
        if self.plan.log:
            self.sources["output"] = _source()
            self._go(self._follow)
            if self.plan.log_file is not None:
                self.sources["file"] = {**_source(), "unread": job_answers.NOT_YET}
                self._file_thread = self._go(self._watch_file)
        if self.plan.threads:
            self.threads_unread = job_answers.NOT_YET
            self._go(self._sample)

    def _go(self, work: Callable[[], None]) -> threading.Thread:
        def run() -> None:
            try:
                work()
            except Exception as exc:  # noqa: BLE001 - signals are extra: they must not end a campaign
                with self._lock:
                    source = {self._follow: "output", self._watch_file: "file"}.get(work)
                    said = f"{type(exc).__name__}: {qa_protocol_findings.plain_text(str(exc), 200)}"
                    if source is not None:
                        self.sources[source]["unread"] = said
                    else:
                        self.threads_unread = said

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self._threads.append(thread)
        return thread

    def look(self) -> bool:
        """Read the log file now, before SPT stops the target: what comes later is said to come after the stop.

        Returns whether that was done in time.
        """
        if self._file_thread is None or self._over.is_set():
            return False
        self._looked.clear()
        self._wake.set()
        deadline = time.monotonic() + LOOK_SECONDS
        while self._file_thread.is_alive() and time.monotonic() < deadline:
            if self._looked.wait(0.1):
                return True
        return False

    def ready(self) -> None:
        """The target is ready and has got no case yet: read the log file, so that what it said until now is known."""
        before = self._reads
        if self.look() and self._reads > before:  # else it could not be read
            self._ready_at = self._file_at

    def finish(self) -> None:
        """The container has ended and is not yet removed: read what is left."""
        self._over.set()
        self._wake.set()
        deadline = time.monotonic() + END_SECONDS
        for thread in self._threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        with self._lock:
            for source in self.sources.values():
                if source.pop("busy", False) and not source["unread"]:
                    source["unread"] = f"its end was not read within {END_SECONDS:g} s"
        self.close()

    def close(self) -> None:
        """Watch no more, whatever the container does. A docker logs that hangs would else stay until the job ends.

        A read of the log file that is going on ends within FILE_LIMIT.
        """
        self._over.set()
        self._wake.set()
        with self._lock:
            self._closed = True
            if self._follower is not None:
                self._follower.kill()
        for thread in self._threads:
            thread.join(CLOSE_SECONDS)

    # ---- marks ----

    def _mark(self, source: str, name: str, since: str, at: str, before: bytes, line: bytes) -> None:
        mark = {"name": name, "source": source, "since": since, "at": at, "_text": (before, line)}
        with self._lock:
            self.counts[name] = self.counts.get(name, 0) + 1
            first = self._first.setdefault(name, [])
            if len(first) < FIRST_MARKS:
                first.append(mark)
            else:
                self._last.setdefault(name, collections.deque(maxlen=LAST_MARKS)).append(mark)

    def facts(self, marked: Path) -> dict[str, Any]:
        """What is known of this start, once it is finished. Writes the marked lines to this file, if there are any."""
        with self._lock:
            marks = sorted((mark for group in (*self._first.values(), *self._last.values()) for mark in group), key=lambda mark: mark["at"])
            kept, number = bytearray(), 1
            for mark in marks:
                before, line = mark.pop("_text")
                whole = before.partition(b"\n")[2] if len(before) >= BEFORE_BYTES else before.lstrip(b"\n")
                lead = f"--- {mark['name']}, {mark['source']}, {mark['at']} ---\n".encode() + (whole + b"\n" if whole else b"")
                text = lead + line + b"\n"
                word = mark["name"] in qa_protocol_findings.WORD_NAMES
                if len(kept) + len(text) > self._room or (word and self.word_bytes + len(text) > self._word_room):
                    mark["line"] = 0
                    continue
                kept += text
                self.word_bytes += len(text) if word else 0
                mark["line"] = number + lead.count(b"\n")
                number += text.count(b"\n")
            if kept:
                try:
                    marked.write_bytes(kept)
                except OSError:
                    for mark in marks:
                        mark["line"] = 0
                    kept.clear()
            self.kept_bytes = len(kept)
            return {
                "counts": dict(self.counts), "marks": marks, "ready_at": self._ready_at, "sources": json.loads(json.dumps(self.sources)),
                "threads": {"unread": self.threads_unread, "every": self.minima.every, "low": list(self.minima.low), "high": self.minima.high}
                if self.plan.threads else None}

    # ---- the container's output ----

    def _follow(self) -> None:
        source = self.sources["output"]
        source["busy"] = True
        lines, broken, second, amount = _Lines(self.plan, "output", True, self._mark), "", 0, 0
        while True:
            over, skip_to, came = self._over.is_set(), lines.last, False
            with self._lock:
                if self._closed:
                    return
                self._follower = follower = subprocess.Popen(
                    ["docker", "logs", "-f", "-t", *(["--since", skip_to] if skip_to else []), self._container],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            with follower as proc:
                stop = threading.Timer(END_SECONDS, proc.kill) if over else None
                if stop is not None:
                    stop.start()
                assert proc.stdout is not None
                while chunk := proc.stdout.read1(READ_BYTES):
                    if int(time.time()) != second:
                        second, amount = int(time.time()), 0
                    amount += len(chunk)
                    source["bytes"] += len(chunk)
                    if amount > FAST_BYTES and source["fast_seconds"][-1:] != [second]:
                        source["fast_seconds"] = [*source["fast_seconds"][-99:], second]
                    lines.feed(chunk, skip_to=skip_to)
                    if broken and lines.last > skip_to:
                        broken = ""
                    came = came or bool(lines.last)
                lines.end(skip_to=skip_to)
                if stop is not None:
                    stop.cancel()
            if self._closed:
                return  # what is known of this start was taken already
            if proc.returncode:
                said = qa_protocol_findings.plain_text(lines.last_line.decode("utf-8", "replace"), 300) if not STAMP.match(lines.last_line) else ""
                if "does not support reading" in said:
                    source["unread"] = said
                    break
                broken = broken or now()
                source["unread"] = "" if came else said or "docker logs failed"
            else:
                broken = source["unread"] = ""
            if over:
                break
            # Most often the target has ended, and the host command says so soon. Else the engine was away.
            if self._over.wait(AGAIN_SECONDS) and not proc.returncode:
                break
        if broken:
            source["gaps"].append([lines.last or broken, now()])
        source["busy"] = False

    # ---- a log file in the container ----

    def _watch_file(self) -> None:
        source = self.sources["file"]
        source["busy"] = True
        lines, wait, read, first = _Lines(self.plan, "file", False, self._mark), FIRST_FILE_SECONDS, False, time.monotonic()
        while True:
            self._wake.wait(wait)
            asked = self._wake.is_set()
            if asked:
                self._wake.clear()
            over = self._over.is_set()
            if self._closed:
                return
            began, at = time.monotonic(), now()
            try:
                if not self._read_file(lines):
                    source["gaps"].append([self._file_at, at])
                    del source["gaps"][:-100]
                    lines.end()  # what was open belongs to the old file
                    self._read_file(lines)
                source["unread"], read, self._file_at, self._reads = "", True, at, self._reads + 1
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                if not read:
                    source["unread"] = qa_protocol_findings.plain_text(str(exc), 300)
                    if any(text in str(exc) for text in NO_FILE):
                        self._file_at, self._reads = at, self._reads + 1  # its first line comes later
            source["bytes"] = max(source["bytes"], self._offset)
            took = time.monotonic() - began
            wait = (max(FIRST_FILE_SECONDS, FIRST_SHARE * took) if began - first < FIRST_SECONDS
                    else max(FILE_SECONDS, FILE_SHARE * took))
            if asked:
                self._looked.set()
            if over:
                break
        lines.end()
        source["busy"] = False

    def _read_file(self, lines: _Lines | None) -> bool:
        """Hand on what is new in the file. False when it is not the file of the last read, or was cut: then read it anew."""
        check_from, seen, tail = self._offset - len(self._tail), 0, b""
        for chunk in _TarBytes(self._container, self.plan.log_file or "").read():
            start, seen = seen, seen + len(chunk)
            if start < self._offset:
                tail += chunk[max(0, check_from - start):self._offset - start]
                if seen < self._offset:
                    continue
                if tail != self._tail:
                    break
                chunk = chunk[self._offset - start:]
            if chunk:
                self._offset += len(chunk)
                self._tail = tail = (self._tail + chunk)[-CHECK_BYTES:]
                if lines is not None:
                    lines.feed(chunk, self._file_at, now())
        if seen < self._offset or tail != self._tail and self._offset:
            self._offset, self._tail = 0, b""
            return False
        return True

    # ---- threads ----

    def _sample(self) -> None:
        found = subprocess.run(["docker", "container", "inspect", "--format", "{{.State.Pid}}", self._container], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=30, start_new_session=True, check=False).stdout.strip()
        if not found.isdigit():
            self.threads_unread = "docker inspect failed"
            return
        if found == "0":
            self.threads_unread = job_answers.ENDED_FIRST
            return
        place = thread_file(int(found))
        self.threads_unread = ""
        while not self._over.wait(SAMPLE_SECONDS):
            try:
                count = int(place.read_text(encoding="ascii"))
            except (OSError, ValueError):
                return  # the container has ended
            if count:
                with self._lock:
                    self.minima.add(count, time.monotonic())


def _source() -> dict[str, Any]:
    return {"unread": "", "bytes": 0, "gaps": [], "fast_seconds": []}
