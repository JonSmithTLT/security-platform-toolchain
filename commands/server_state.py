"""What an always-running server is doing now, what it did, and how it is.

Every SPT server that Docker keeps running uses this module. A person, an agent and a site then see the same thing:
the step of each call, one log line for each finished call, and the health of the server.

Nothing here takes the arguments of a call, its answer, a token or a password, so none of them can reach a log line.
"""

import asyncio
import collections
import contextlib
import contextvars
import datetime
import errno
import hashlib
import itertools
import json
import logging
import os
import re
import socket
import ssl
import sys
import threading
import time
import traceback
from pathlib import Path

from commands import answer


LEVELS = {"debug": 0, "info": 1, "warn": 2, "error": 3}
FORMATS = ("text", "json")
CODE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")
# How often a waiting client hears about its call: at most, and at least while nothing changes.
TELL_SECONDS = 1
REPEAT_SECONDS = 10
# How long the health waits for what a server says about itself, and how long that answer is used again.
DETAIL_SECONDS = 5
KEEP_SECONDS = 1
# Refused requests come from anyone on this machine. One line in this time cannot push the other lines out of the log.
REFUSED_SECONDS = 60
# A health answer that came too late still says more than none, for this long.
LATE_SECONDS = 60
# A site asks these every few seconds while it waits for an import. Good answers would push the other lines out of the log.
POLLED = ("/v1/job", "/v1/status")
MAX_LINE = 2000

# The work that the running code belongs to. Threads that asyncio starts for a call have it too.
CURRENT = contextvars.ContextVar("CURRENT", default=None)
# The request that the running code answers.
REQUEST = contextvars.ContextVar("REQUEST", default=None)
# A short name for the client of this request, safe to log.
CLIENT = contextvars.ContextVar("CLIENT_LABEL", default="unknown")


def step(text, done=None, total=None, again=False):
    """Say what the running call does now, such as step("Reading C files", 1200, 4000).

    With `again` it counts by itself how often this call came to this step.

    Call it from anywhere, also in a thread. It goes to the client that waits, to the health and, with LOG_LEVEL=debug,
    to the log. Give no names, paths or contents. Outside of a server it does nothing.
    """
    work = CURRENT.get()
    if work is not None:
        if again:
            work.times[text] += 1
            done = work.times[text] if work.times[text] > 1 else None
        work.at(text, done, total)


def alive():
    """Say that the running call still works, although its step has not changed."""
    work = CURRENT.get()
    if work is not None:
        work.moved = time.monotonic()


# The log

def _level():
    return LEVELS.get(os.environ.get("LOG_LEVEL", "").strip().lower(), LEVELS["info"])


def logs(level):
    return LEVELS[level] >= _level()


def now():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def printable(text, limit=MAX_LINE):
    """One line without control characters, so that no text can end a log line and forge the next one."""
    text = "".join(letter if letter.isprintable() else f"\\u{{{ord(letter):x}}}" for letter in str(text)[:limit + 1])
    return text if len(text) <= limit else text[:limit] + "..."


_writing = threading.Lock()


def log(level, text, event="message", **fields):
    """Write one line to standard error: readable, or as JSON with LOG_FORMAT=json."""
    if not logs(level):
        return
    if os.environ.get("LOG_FORMAT", "").strip().lower() == "json":
        line = json.dumps({"time": now(), "level": level, "event": event, "message": printable(text), **fields})
    else:
        line = f"{now()} [{level.upper():<5}] {printable(text)}"
    with _writing, contextlib.suppress(OSError, ValueError):
        # One write, so that lines of several processes do not mix.
        sys.stderr.write(line + "\n")
        sys.stderr.flush()


def failure(exc):
    """Which kind of failure it was, and where in SPT's code. Its own text can hold paths and what somebody asked."""
    here = Path(__file__).parent
    places = [frame for frame in traceback.extract_tb(exc.__traceback__) if Path(frame.filename).is_relative_to(here)]
    what = type(exc).__name__
    # Some kinds, such as those of TLS, have numbers of their own.
    if isinstance(exc, OSError) and isinstance(exc.errno, int) and exc.errno in errno.errorcode and not isinstance(exc, (ssl.SSLError, socket.gaierror, socket.herror)):
        what += f" ({os.strerror(exc.errno)})"
    return what + (f" at {Path(places[-1].filename).name}:{places[-1].lineno}" if places else "")


class Libraries(logging.Handler):
    """What the libraries of a server log, without their text: it can repeat a request. Anybody on this machine can cause
    these messages, so each kind has one line in a while."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self._counts, self._since, self.total = collections.Counter(), {}, 0

    def emit(self, record):
        level = "error" if record.levelno >= logging.ERROR else "warn"
        exc = record.exc_info[1] if record.exc_info else record.msg if isinstance(record.msg, BaseException) else None
        kind = f", {failure(exc)}" if exc else ""
        # The names come from the code of the libraries, so there are few of them.
        key = level, record.name, type(exc).__name__
        self._counts[key] += 1
        self.total += 1
        moment = time.monotonic()
        if key in self._since and moment - self._since[key] < REFUSED_SECONDS:
            return
        self._since[key], count = moment, self._counts.pop(key)
        log(level, f"{count} message{'s' * (count != 1)} of a library since the last line like this: {record.name}{kind}. "
                   "Its text is left out, because it can repeat what somebody asked", "library", count=count, source=record.name)

    def install(self):
        """Take the place of every other way in which a library can write to the log."""
        root = logging.getLogger()
        root.handlers[:], root.level = [self], logging.WARNING


class Left(Exception):
    """The client went away before its call began."""


def client_label(agent, session=None):
    """A name for a client in the log: what it calls itself, and a part of a hash of its session.

    The session itself opens that client's programs, so it is not logged.
    """
    name = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}(?:/[A-Za-z0-9._-]{1,24})?", agent or "")
    label = name[0] if name else "unknown"
    return f"{label} {hashlib.sha256(session.encode()).hexdigest()[:6]}" if session else label


# Calls

def seconds_text(seconds):
    seconds = int(seconds)
    if seconds < 100:
        return f"{seconds} s"
    if seconds < 6000:
        return f"{seconds // 60} min {seconds % 60} s"
    return f"{seconds // 3600} h {seconds // 60 % 60} min"


class Work:
    """One piece of work and the step it is at. Any thread may move it on."""

    def __init__(self, tool, client="unknown"):
        self.tool, self.client = tool, client
        self.began = time.monotonic()
        self.runs = None
        self.times = collections.Counter()
        # One tuple, so that a reader in another thread never sees half of a change.
        self._now = ("Starting", None, None, self.began)
        # When anything last happened, and the work that this one waits for.
        self.moved, self._behind = self.began, None

    def behind(self, other):
        """Say that this work waits for another one. `other` is a function, because that one can change meanwhile."""
        self._behind = other

    def ahead(self):
        """The work that this one waits for now, or None."""
        other = self._behind and self._behind()
        return None if other is self else other

    def at(self, text, done=None, total=None):
        before = self._now
        self.moved = time.monotonic()
        self._now = (text, done, total, before[3] if before[0] == text else time.monotonic())
        if before[0] != text and logs("debug"):
            log("debug", f"{self.tool}: {text}", "step", tool=self.tool, client=self.client, step=text)

    def running(self):
        self._behind = None
        if self.runs is None:
            self.runs = self.moved = time.monotonic()

    def line(self):
        """The step in words, with how far it is and how long it takes already."""
        other = self.ahead()
        if other is not None:
            return f"Waiting for {other.tool}. It is at: {other.line()}"
        text, done, total, since = self._now
        if done is not None and total:
            text += f": {done:,} of {total:,} ({min(100, 100 * done // total)}%)"
        elif done is not None:
            text += f": {done:,}"
        seconds = time.monotonic() - since
        return f"{text}, {seconds_text(seconds)}" if seconds >= 5 else text

    def shown(self):
        text, done, total, since = self._now
        moment, other = time.monotonic(), self.ahead()
        if other is not None:
            text, done, total, since = f"Waiting for {other.tool}", None, None, self.began
        return {"tool": self.tool, "client": self.client, "state": "waiting" if self.runs is None else "running",
                "seconds": round(moment - self.began, 1), "step": text, "step_seconds": round(moment - since, 1),
                "done": done, "total": total}


class Request:
    """One call of a client. It shows its own work, or the work of another call that it waits for."""

    def __init__(self, number, work):
        self.number, self.work = number, work
        self.began = time.monotonic()


TOOL = "server_status"
HEALTH = "spt.server-health/2"
# Problems that say that nobody knows how the server is.
UNSURE = ("DETAILS_LATE", "DETAILS_FAILED")
DESCRIPTION = ("Say what this server does now: each running and waiting call with its step, and whether the server is well. "
               "Call it when a call was slow, timed out or failed. It answers at once, also while the server is busy.")


def tool(types):
    """The tool that every server offers besides its own."""
    return types.Tool(name=TOOL, description=DESCRIPTION, inputSchema={
        "type": "object", "additionalProperties": False, "properties": {}}, annotations=types.ToolAnnotations(
            readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))


def shown(health):
    """The answer that has this health. It is a good one also when the server is not well: look at data.state."""
    unsure = health["details_problem"]
    gaps = [answer.gap(unsure["code"], unsure["message"])] if unsure else []
    return answer.found(HEALTH, health, gaps=gaps)


async def told(types, state):
    """Answer that tool. It takes no turn and is not counted as a call."""
    health = state.for_agent(await state.health())
    reply = shown(health)
    text = json.dumps(reply, allow_nan=False, separators=(",", ":"))
    return types.CallToolResult(structuredContent=reply, content=[types.TextContent(type="text", text=text)])


def outcome(result):
    """Return the error code of an answer, or None if it is a good one."""
    if isinstance(result, tuple):   # A status and a reply of a plain HTTP path.
        status, result = result
        if status == 200:   # A question about an import that failed has a good answer.
            return None
    data = getattr(result, "structuredContent", result)
    if isinstance(data, dict):
        code = (data.get("error") or {}).get("code") if isinstance(data.get("error"), dict) else None
    else:
        data = None
        code = None
    if code is None and getattr(result, "isError", False) and (data is None or data.get("status") == "error"):
        text = result.content[0].text if result.content else ""
        code = text.partition(":")[0]
    if code is None:
        return None
    return code if isinstance(code, str) and CODE.fullmatch(code) else "FAILED"


class Look:
    """A look at folders, in a thread, because a drive that does not answer can hold it up for ever. One at a time."""

    def __init__(self, function):
        self._function, self._task = function, None
        # The last result, or the exception, and when that look ended.
        self.result, self.ended, self._began = None, None, None

    async def ask(self, wait, keep=0):
        """Wait at most this long for a new look, unless the last one is younger than `keep`. Return how long the
        look takes already, or 0 when it ended."""
        if self._task is None and (self.ended is None or time.monotonic() - self.ended >= keep):
            self._began = time.monotonic()
            self._task = asyncio.create_task(asyncio.to_thread(self._function))
            self._task.add_done_callback(self._note)
        if self._task is not None:
            await asyncio.wait({self._task}, timeout=wait)
            await asyncio.sleep(0)
        return 0 if self._task is None else time.monotonic() - self._began

    def waits(self, seconds):
        """Whether a look runs for longer than this."""
        return self._task is not None and time.monotonic() - self._began >= seconds

    def _note(self, task):
        self._task = None
        if not task.cancelled():
            failed = task.exception()
            if failed:
                log("error", f"Cannot look at the folders: {failure(failed)}", "failure")
            self.ended = time.monotonic()   # First, so that another thread never sees a result without it.
            self.result = failed or task.result()


class State:
    """What one server knows about itself.

    `details` is a coroutine function that returns what only this server knows: a dictionary with `state` (ready,
    starting or failing), `problem` (None, or a code and a message) and any more keys.
    """

    def __init__(self, server, version=None, details=None):
        self.server, self.version, self.details = server, version or source_version(), details
        self.healthy, self.libraries = lambda: True, Libraries()
        self.stopping = []      # functions to call when the server stops as it should
        # Changes the health to what one agent may see. The person who has the token file sees all of it.
        self.for_agent = lambda health: health
        self.began, self.started = time.monotonic(), now()
        self.requests = {}
        # Work without a client that waits for it, such as the start of Ghidra.
        self.others = set()
        self.numbers = itertools.count(1)
        self.good = self.failed = 0
        self.codes = collections.Counter()
        self.last_call = self.last_error = None
        self._told = None
        self._asking = None
        self._refused, self._refused_since, self.refusals = 0, None, 0

    @contextlib.contextmanager
    def working(self, tool, client="unknown"):
        """Work that no request waits for. The code inside can call step()."""
        work = Work(tool, client)
        token = CURRENT.set(work)
        self.others.add(work)
        try:
            yield work
        finally:
            self.others.discard(work)
            with contextlib.suppress(ValueError):   # It ends in another context.
                CURRENT.reset(token)

    async def answer(self, tool, function, tell=None):
        """Run `await function()`, which answers one call. Count it, log it, and tell its client the steps meanwhile."""
        work = Work(tool, CLIENT.get())
        request = Request(next(self.numbers), work)
        self.requests[request.number] = request
        CURRENT.set(work)
        REQUEST.set(request)
        telling = asyncio.create_task(self._tell(request, tell)) if tell else None
        code = "FAILED"
        try:
            result = await function()
            code = outcome(result)
            return result
        except (asyncio.CancelledError, Left):
            code = "CLIENT_LEFT"
            raise
        finally:
            if telling:
                telling.cancel()
            del self.requests[request.number]
            self._done(request, code)

    async def _tell(self, request, tell):
        said, when = None, 0
        while True:
            await asyncio.sleep(TELL_SECONDS)
            moment, line = time.monotonic(), request.work.line()
            now_, other = request.work._now, request.work.ahead()
            key = now_[:2], other and other._now[:2]
            if key != said or moment - when >= REPEAT_SECONDS:
                said, when = key, moment
                try:
                    # Progress must grow from message to message. Steps do not, so the seconds of the call do.
                    await tell(round(moment - request.began, 1), line)
                except Exception:   # The client has gone. Its call ends in its own way.
                    return

    def _done(self, request, code):
        work, seconds = request.work, time.monotonic() - request.began
        waited = min(seconds, max(0, (work.runs or time.monotonic()) - request.began))
        self.last_call = now()
        if code:
            self.failed += 1
            # The names come from the code of the servers, so there are few of them.
            self.codes[code] += 1
            self.last_error = {"time": self.last_call, "tool": work.tool, "code": code}
        else:
            self.good += 1
        log("warn" if code in ("FAILED", "SEARCH_FAILED", "SOURCE_READ_FAILED", "INCONSISTENT_RESULT")
            else "debug" if work.tool in POLLED and not code else "info",
            f"call {request.number} {work.tool} from {CLIENT.get()}: {code or 'ok'} in {seconds:.1f} s"
            + (f", {waited:.1f} s of it waiting" if waited >= 0.1 else ""),
            "call", call=request.number, tool=work.tool, client=CLIENT.get(), result="error" if code else "ok", code=code,
            seconds=round(seconds, 3), waited_seconds=round(waited, 3))

    def refused(self, status, reason):
        """Note a request that was no call, with its HTTP status or None. Without a token anyone here can send them, so they share their lines."""
        self.refusals += 1
        self._refused += 1
        moment = time.monotonic()
        if self._refused_since is None or moment - self._refused_since >= REFUSED_SECONDS:
            self._refused_since, count, self._refused = moment, self._refused, 0
            latest = reason if status is None else f"{status} {reason}"
            log("warn", f"{count} refused request{'s' * (count != 1)} since the last line like this. The latest: {latest}", "refusals", count=count, status=status)

    # Health

    def work_now(self):
        """All work, each once, the oldest first."""
        found = {id(work): work for work in [*list(self.others), *(request.work for request in list(self.requests.values()))]}
        return sorted(found.values(), key=lambda work: work.began)

    async def _detailed(self):
        """Ask the server about itself, once for all who ask at the same time."""
        if self.details is None:
            return {"state": "ready", "problem": None}
        if self._told and time.monotonic() - self._told[0] < KEEP_SECONDS:
            return self._told[1]
        if self._asking is None or self._asking.done():
            self._asking = asyncio.create_task(self.details())
            self._asking.add_done_callback(self._keep)
        try:
            result = await asyncio.wait_for(asyncio.shield(self._asking), DETAIL_SECONDS)
        except TimeoutError:
            if self._told and (age := time.monotonic() - self._told[0]) < LATE_SECONDS:
                return dict(self._told[1], seconds_old=round(age))
            return {"state": "failing", "problem": {"code": "DETAILS_LATE", "message": (
                f"The server could not say how it is within {DETAIL_SECONDS} seconds. It can be very busy.")}}
        except Exception as exc:
            log("warn", f"the server could not say how it is: {type(exc).__name__}", "health")
            return {"state": "failing", "problem": {"code": "DETAILS_FAILED", "message": (
                "The server could not say how it is. Its log has the kind of failure.")}}
        return result

    def _keep(self, task):
        """Keep what the server said about itself, also when it came too late for the one who asked."""
        if not task.cancelled() and not task.exception():
            self._told = time.monotonic(), task.result()

    async def health(self):
        """Everything about this server that a person or a site needs to see how it is."""
        more = dict(await self._detailed())
        state, problem = more.pop("state"), more.pop("problem")
        unsure = more.pop("details_problem", None) or (problem if (problem or {}).get("code") in UNSURE else None)
        if "seconds_old" in more:
            unsure = {"code": "DETAILS_OLD", "message": f"The server is busy, so its details are {more['seconds_old']} seconds old."}
        if not self.healthy():
            state, problem = "stuck", {"code": "STUCK", "message": (
                "Too many calls hang at once. Docker starts the server again within a minute.")}
        work = [one.shown() for one in self.work_now()]
        return {
            "server": self.server, "version": self.version,
            "image": os.environ.get("SPT_IMAGE") or None, "state": state,
            "problem": problem, "time": now(), "started": self.started,
            "uptime_seconds": int(time.monotonic() - self.began),
            "running": sum(one["state"] == "running" for one in work),
            "waiting": sum(one["state"] == "waiting" for one in work), "work": work,
            "calls": {"ok": self.good, "failed": self.failed, "codes": dict(sorted(self.codes.items())),
                      "refused_requests": self.refusals, "library_messages": self.libraries.total,
                      "last": self.last_call, "last_error": self.last_error},
            "resources": resources(), "details": more, "details_problem": unsure}


# The container

def source_version():
    """A short fingerprint of the programs in this image. Two servers with the same one run the same code."""
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        digest.update(path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:12]


def _number(*paths):
    for path in paths:
        try:
            value = int(Path(path).read_text())
        except (OSError, ValueError):
            continue
        return value if value < 1 << 60 else None   # Version 1 writes a huge number for "no limit".
    return None


def _reclaimable():
    """The part of the memory that only caches files. The kernel takes it back when somebody needs it."""
    for path, name in (("/sys/fs/cgroup/memory.stat", "inactive_file"),
                       ("/sys/fs/cgroup/memory/memory.stat", "total_inactive_file")):
        with contextlib.suppress(OSError, ValueError):
            for line in Path(path).read_text().splitlines():
                if line.split()[0] == name:
                    return int(line.split()[1])
    return 0


def _killed():
    """How many programs of this container the kernel ended since its start, because the memory ran out. None if nobody counts."""
    for path in ("/sys/fs/cgroup/memory.events", "/sys/fs/cgroup/memory/memory.oom_control"):
        with contextlib.suppress(OSError, ValueError):
            for line in Path(path).read_text().splitlines():
                if line.split()[:1] == ["oom_kill"]:
                    return int(line.split()[1])
    return None


def resources():
    """Memory of the whole container, and what this process holds open."""
    used = _number("/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes")
    limit = _number("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")
    files = None
    with contextlib.suppress(OSError):
        files = len(os.listdir("/proc/self/fd"))
    return {"memory_bytes": None if used is None else max(0, used - _reclaimable()), "memory_limit_bytes": limit, "killed_for_memory": _killed(),
            "open_files": files, "threads": threading.active_count()}
