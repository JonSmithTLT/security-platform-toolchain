"""One reader session that several agents use at the same time, for as long as the machine runs.

Each client keeps its own programs and never sees or closes those of another. Ghidra is started again when
a session ends, and the programs are opened again when a client asks about them.
"""

import asyncio
import contextlib
import contextvars
import hashlib
import hmac
import itertools
import json
import re
import secrets
import shutil
import sys
import tempfile
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from posixpath import basename
from urllib.parse import quote, quote_plus

from commands import mcp_http, server_state

from . import answers, config, cores, research, routes, runtime, service, transport
from .config import ReaderError, require
from .responses import MESSAGES, response
from .session import Reader


# The client of the current request. None stands for all clients that do not say who they are.
CLIENT = contextvars.ContextVar("CLIENT", default=None)
# The programs that Ghidra has open for all clients together, and the clients that the server remembers.
OPEN = 6
CLIENTS = 200
# The offered pages that it remembers for one client.
PAGES = 200
# How long a call waits for those before it, and how long for Ghidra to start.
WAIT_SECONDS = 45
START_SECONDS = 25
# A call that has made no step for longer than this never ends. Ghidra at work counts as a step.
STUCK_SECONDS = 600
# Work of Ghidra that no client has asked for in this time ends as soon as another call needs the turn. So Ghidra can
# work for hours on what somebody waits for, but a search that never ends does not block the others for good.
ABANDONED_SECONDS = 600
ABANDONED = ("Nobody asked for this call for 10 minutes while another call waited, so the work was ended. "
             "Make the call again, and repeat it until its answer comes.")
# A call that takes longer than this gets an answer that says what it is doing. It goes on, and the same call sent
# again waits for it. The setup lets Codex wait for 120 seconds. A client that gave up can do the same.
ANSWER_SECONDS = 100
# So one call can do more than for a client that starts a reader for itself and may wait for 60 seconds only.
EXTRA_SECONDS = 40
# How long an answer that nobody got is kept, if it took longer than SHORT_SECONDS to make, and how many of them.
KEEP_SECONDS = 300
SHORT_SECONDS = 20
KEEP = 50
# How often to check that the Ghidra Server is still there, while no call needs it.
IDLE_SECONDS = 60
# The waits before another start after a failure. Too many logins in a row can lock an account.
RETRY_SECONDS = (2, 10, 60, 300)
# After these errors the session may be lost. A new one can answer the same call.
LOST = {"UPSTREAM_FAILED", "INCONSISTENT_RESULT", "SESSION_ENDED"}
HEAP_MB = 3072
PORT = 8000
SHARED = (" This server keeps running and is shared, but only you use and close your programs. After STARTING or BUSY, "
          "wait some seconds and make the same call again. After STILL_WORKING, make the same call again at once: it goes on "
          "and answers when it is done, but it can be ended if you do not ask again for 10 minutes. server_status says what the server is doing. After REVISION_MISMATCH or PATH_NOT_FOUND, somebody saved a newer "
          "revision or moved the program, or the path is wrong: close it, and open it without a revision. After UNKNOWN_PROGRAM or CURSOR_STALE, open the program "
          "again or ask again without the cursor.")


class Client:
    """The programs of one client, by handle, and what it needs for the next page of an answer."""

    def __init__(self):
        self.programs = {}
        # For each next call: when its programs were opened, as Shared.times has it.
        self.pages = OrderedDict()


class Messages:
    """Ghidra's own messages, line by line in the log of the server, for LOG_LEVEL=debug.

    They can name programs, folders and accounts, so nobody gets them without asking. The password and the token of the
    bridge are taken out.
    """

    LONGEST = 65536

    def __init__(self, password):
        # Also as it stands in JSON and in an address.
        forms = {password, json.dumps(password)[1:-1], json.dumps(password, ensure_ascii=False)[1:-1], quote(password, safe=""), quote_plus(password)}
        self._hidden = re.compile("|".join([*map(re.escape, sorted(forms, key=len, reverse=True)), "[0-9a-f]{64}"]))

    async def pump(self, source, stream):
        # To the end, whatever happens: a pipe that nobody reads would block Ghidra.
        with contextlib.suppress(OSError, ValueError):
            rest = b""
            while chunk := await stream.read(self.LONGEST):
                *lines, rest = (rest + chunk).split(b"\n")
                rest = rest[:self.LONGEST]
                for line in lines:
                    self._write(source, line)
            self._write(source, rest)

    def _write(self, source, line):
        text = self._hidden.sub("[hidden]", line.decode("utf-8", "replace").strip())
        if text:
            server_state.log("debug", f"Ghidra says: {server_state.printable(text, 500)}", "ghidra", source=source)


class Going:
    """One call that runs or waits, and everybody who waits for its answer."""

    def __init__(self, work):
        self.work = work
        # Set when Ghidra begins with it. From then on it cannot be taken back.
        self.begun = asyncio.Event()
        # For each request that waits: the event that says that its client has gone, or None.
        self.waiters = {}
        # A client was told to ask for this answer again.
        self.promised = False
        # When a client last waited for it.
        self.asked = time.monotonic()
        # The server ended it, because nobody asked for it any more.
        self.given_up = False
        # A client that is still there got the answer.
        self.collected = False
        self.task = self.ended = None

    def abandoned(self):
        """True if no client waits for it, and none has for a while."""
        return (not any(gone is None or not gone.is_set() for gone in self.waiters.values())
                and time.monotonic() - self.asked > ABANDONED_SECONDS)

    def wanted(self):
        return self.promised or any(gone is None or not gone.is_set() for gone in self.waiters.values())


class Turns:
    """Lets one call run at a time. Clients take turns, and the calls of one client keep their order."""

    def __init__(self):
        self.taken = False
        self.waiting = OrderedDict()

    async def acquire(self, name):
        if not self.taken:
            self.taken = True
            return
        turn = asyncio.get_running_loop().create_future()
        self.waiting.setdefault(name, deque()).append(turn)
        try:
            await turn
        except asyncio.CancelledError:
            if not turn.cancelled():
                # It got its turn and was cancelled in the same moment.
                self.release()
            elif turn in self.waiting.get(name, ()):
                self.waiting[name].remove(turn)
                if not self.waiting[name]:
                    del self.waiting[name]
            raise

    def release(self):
        while self.waiting:
            name, calls = self.waiting.popitem(last=False)
            while calls:
                turn = calls.popleft()
                if not turn.done():
                    if calls:
                        self.waiting[name] = calls
                    turn.set_result(None)
                    return
        self.taken = False


class Shared:
    """Answers like a Reader, for many clients. `connect` gives a context manager with a new Reader."""

    local, research = False, True

    def __init__(self, connect, state=None):
        self.state = state or server_state.State("spt-ghidra", "test")
        self.state.details, self.state.for_agent = self.details, self.for_agent
        # The work of starting Ghidra, or None, and the call that has the turn.
        self.starting = self.current = None
        # The call of a client that has the turn, or None.
        self.runs = None
        self.sessions, self.retry, self.answered = 0, None, None
        self.going = {}
        self.connect = connect
        self.tools = Reader(None, None, research=True).tools
        self.reader = None
        # Why there is no reader.
        self.code = "STARTING"
        # Set while it is known whether Ghidra is there: it is ready, or the last start failed.
        self.known, self.ended = asyncio.Event(), asyncio.Event()
        self.clients = OrderedDict()
        # For each program in Ghidra: when it was opened, and when it was last used. Both count up.
        self.times = {}
        self.used = {}
        self.count = itertools.count()
        self.secret = secrets.token_bytes(32)
        self.turns = Turns()
        self.keeper = None

    def is_research(self, tool):
        return tool in research.TOOLS

    def healthy(self):
        """False if the server can never answer again."""
        return (self.keeper is None or not self.keeper.done()) and (
            self.current is None or time.monotonic() - self.current.moved < STUCK_SECONDS)

    async def details(self):
        """What the health of this server says besides what all servers say."""
        reader, code, moment = self.reader, self.code, time.monotonic()
        problem = None if reader or code == "STARTING" else {"code": code, "message": MESSAGES.get(
            code, "Ghidra cannot be used. This server tries again by itself.")}
        users = [set(client.programs) for client in self.clients.values()]
        return {
            "state": "ready" if reader else "failing" if problem else "starting", "problem": problem,
            "ghidra_server": {
                "signed_in": reader is not None,
                "last_answer_seconds_ago": None if self.answered is None else round(moment - self.answered, 1),
                "sessions": self.sessions,
                "next_try_seconds": None if self.retry is None else max(0, round(self.retry - moment, 1))},
            "clients": len(self.clients),
            "programs": [{"repository": program["repository"], "program_path": program["program_path"],
                          "revision": program["revision"], "clients": sum(handle in user for user in users)}
                         for handle, program in (reader.opened if reader else {}).items()]}

    def for_agent(self, health):
        """The same for one client: its own programs, and how many others are open."""
        details = health["details"]
        if "programs" not in details:   # The server could not say how it is.
            return health
        own = {(one["repository"], one["program_path"], one["revision"])
               for one in (self.clients[CLIENT.get()].programs.values() if CLIENT.get() in self.clients else ())}
        mine = [one for one in details["programs"] if (one["repository"], one["program_path"], one["revision"]) in own]
        return dict(health, details=dict(details, programs=mine, programs_of_others=len(details["programs"]) - len(mine)))

    # Ghidra

    async def keep(self):
        """Start Ghidra, and start it again whenever its session ends."""
        self.keeper, failures = asyncio.current_task(), 0
        while True:
            self.ended.clear()
            started = False
            try:
                with self.state.working("the start of Ghidra") as self.starting:
                    self.starting.running()
                    session = self.connect()
                    reader = await session.__aenter__()
                async with _entered(session, reader):
                    reader.limit, reader.handle, reader.outlives_revisions = OPEN, self._handle, True
                    reader.past.extra = EXTRA_SECONDS
                    started = True
                    self.reader, self.code, failures = reader, "STARTING", 0
                    self.sessions, self.answered = self.sessions + 1, time.monotonic()
                    self.known.set()
                    server_state.log("info", "Ghidra is ready.", "ghidra_ready")
                    await self._until_ended()
                    server_state.log("warn", "The session with the Ghidra Server was lost. A new one starts.", "ghidra_lost")
            except Exception as exc:
                if asyncio.current_task().cancelling():
                    # The server stops, and closing the session failed.
                    raise asyncio.CancelledError from None
                # A session that has ended can also fail to close. Only a start that fails is worth a word.
                if not started:
                    self.code = service.error_code(exc)
                    failures += 1
            finally:
                self._gone()
            if failures:
                seconds = RETRY_SECONDS[min(failures, len(RETRY_SECONDS)) - 1]
                if self.code == "LOGIN_REFUSED":
                    seconds = RETRY_SECONDS[-1]
                server_state.log("error", f"Cannot use the Ghidra Server: {self.code}. Next try in {seconds} seconds.",
                                 "ghidra_failed", code=self.code, next_try_seconds=seconds)
                # Until a start succeeds, every call gets the reason at once.
                self.known.set()
                self.retry = time.monotonic() + seconds
                await asyncio.sleep(seconds)
                self.retry = None

    async def _until_ended(self):
        """Wait until the session is lost. When no call reached the Ghidra Server for a while, look whether it is still there.

        Most calls are answered from the open copy and would not notice. So a server that went away shows in the health,
        and the next question does not pay for it.
        """
        while True:
            try:
                async with asyncio.timeout(IDLE_SECONDS):
                    await self.ended.wait()
                    return
            except TimeoutError:
                pass
            if time.monotonic() - self.answered < IDLE_SECONDS or self.reader is None:
                continue
            await self.turns.acquire(None)
            try:
                if (reader := self.reader) is None:
                    continue
                with self.state.working("a check of the Ghidra Server") as self.current:
                    self.current.running()
                    if await reader.alive():
                        self.answered = time.monotonic()
                    else:
                        reader.stopped = True
                        reader.upstream.kill()
                        self._gone()
                        self.ended.set()
            finally:
                self.current = None
                self.turns.release()

    def _gone(self):
        self.reader = None
        self.known.clear()
        self.used.clear()
        self.times.clear()

    async def _ready(self):
        """Wait for Ghidra, and return the reason if it is not there."""
        try:
            async with asyncio.timeout(START_SECONDS):
                await self.known.wait()
        except TimeoutError:
            return self.code
        return None if self.reader else self.code

    def _handle(self, selection):
        """Return the handle of a selection. It stays the same when the program is opened again."""
        text = json.dumps([selection[key] for key in ("repository", "program_path", "revision")])
        return hmac.new(self.secret, text.encode(), hashlib.sha256).hexdigest()[:32]

    # Calls

    async def dispatch(self, tool, arguments):
        """Answer one call. If its client goes away it leaves the queue. What already runs goes on,
        until nobody has asked for it in a while and another call waits."""
        if tool not in self.tools:
            raise ReaderError("UNKNOWN_TOOL")
        self._forget()
        key = CLIENT.get(), tool, json.dumps(arguments, sort_keys=True)
        # The same question of the same client again is the same call.
        if (going := self.going.get(key)) is None:
            going = self.going[key] = Going(server_state.Work(tool, server_state.CLIENT.get()))
            going.task = asyncio.create_task(self._queued(tool, arguments, going))
            going.task.add_done_callback(lambda task: self._finished(key, going))
        me, gone = object(), mcp_http.GONE.get()
        going.waiters[me] = gone
        if not going.task.done():
            self.state.others.add(going.work)
        if (request := server_state.REQUEST.get()) is not None:
            request.work = going.work
        try:
            await asyncio.wait({going.task}, timeout=ANSWER_SECONDS)
            if not going.task.done():
                going.promised = True
                return self._explain(self._failed(tool, "STILL_WORKING"), going.work)
            going.collected = going.collected or gone is None or not gone.is_set()
            return going.task.result()
        except asyncio.CancelledError:
            if len(going.waiters) == 1 and not going.promised and not going.begun.is_set():
                going.task.cancel()
                self.going.pop(key, None)
            raise
        finally:
            del going.waiters[me]
            going.asked = time.monotonic()
            self._settle(key, going)

    def _finished(self, key, going):
        self.state.others.discard(going.work)
        going.ended = time.monotonic()
        if not going.task.cancelled():
            going.task.exception()  # Mark it as seen when nobody waits.
        self._settle(key, going)

    def _settle(self, key, going):
        """Keep the answer of a finished call only if its client gave up on a long one and can come back for it."""
        if self.going.get(key) is not going or going.ended is None or going.waiters:
            return
        if (going.collected or going.task.cancelled() or going.task.exception()
                or not going.promised and going.ended - going.work.began < SHORT_SECONDS
                or (going.task.result()["error"] or {}).get("code") in ("BUSY", "STARTING")):
            del self.going[key]

    def _forget(self):
        """Drop the answers that nobody came back for."""
        kept = [(key, going) for key, going in self.going.items() if going.ended is not None and not going.waiters]
        for at, (key, going) in enumerate(kept):
            if at < len(kept) - KEEP or time.monotonic() - going.ended > KEEP_SECONDS:
                del self.going[key]

    def _failed(self, tool, code, **more):
        return (research.failure if self.is_research(tool) else response)(tool, error=code, session="open", **more)

    def _explain(self, result, work):
        """Say in a refusal what the server is doing meanwhile."""
        error = result["error"]
        error["message"] = f"{MESSAGES[error['code']]} {'It is at' if error['code'] == 'STILL_WORKING' else 'Now'}: {work.line()}."
        return result

    async def _queued(self, tool, arguments, going):
        """Wait for Ghidra and for a turn, and answer. A call whose session was lost is asked once more."""
        work = going.work
        server_state.CURRENT.set(work)
        for last in (False, True):
            end = time.monotonic() + WAIT_SECONDS
            while True:
                # Nobody waits for Ghidra with the turn in hand, so that each call hears why it is not there.
                if self.reader is None:
                    work.behind(lambda: self.starting)
                if code := await self._ready():
                    result = self._failed(tool, code)
                    return self._explain(result, self.starting) if code == "STARTING" and self.starting else result
                work.behind(lambda: self.current)
                # Now too, because a client can stop to wait before the time is up.
                self._end_abandoned()
                try:
                    async with asyncio.timeout(end - time.monotonic()):
                        await self.turns.acquire(CLIENT.get())
                except TimeoutError:
                    self._end_abandoned()
                    result = self._failed(tool, "BUSY")
                    return self._explain(result, self.current) if self.current else result
                if self.reader is not None:
                    break
                self.turns.release()
            going.begun.set()
            self.current, self.runs = work, going
            work.running()
            try:
                if not going.wanted():
                    # Nobody waits for the answer any more.
                    return self._failed(tool, "BUSY")
                result, lost = await self._run(self.reader, tool, arguments)
                if going.given_up and result["error"] is not None:
                    result = self._failed(tool, "TIMEOUT")
                    result["error"]["message"] = ABANDONED
                    return result
            finally:
                self.current = self.runs = None
                self.turns.release()
            if last or not lost or result["error"] is None or result["error"]["code"] not in LOST:
                return result

    def _end_abandoned(self):
        """End the work that nobody has asked for in a while. Ghidra cannot stop one search, so it starts again."""
        going = self.runs
        if going is not None and going.abandoned() and self.reader is not None and not going.given_up:
            going.given_up = True
            server_state.log("warn", f"No client has asked for {going.work.tool} for a while, and another call waits. "
                             "Ghidra starts again.", "abandoned", tool=going.work.tool)
            self.reader.stopped = True
            self.reader.upstream.kill()

    async def _run(self, reader, tool, arguments):
        """Return the answer, and whether the session was lost."""
        result = await self._answer(reader, tool, arguments)
        if result["error"] is not None and result["error"]["code"] in LOST and not reader.stopped:
            # The error can come from a server that is gone.
            reader.stopped = not await reader.alive()
            if not reader.stopped:
                self.answered = time.monotonic()
        if reader.stopped:
            # Such as after a restart of the Ghidra Server. The keeper starts a new session.
            reader.upstream.kill()
            if self.reader is reader:
                self._gone()
                self.ended.set()
            if result["error"] is not None:
                result["error"]["session"] = "open"
        return result, reader.stopped

    def _client(self):
        name = CLIENT.get()
        client = self.clients.setdefault(name, Client())
        self.clients.move_to_end(name)
        if len(self.clients) > CLIENTS:
            self.clients.popitem(last=False)
        return client

    async def _answer(self, reader, tool, arguments):
        client = self._client()
        try:
            if self.is_research(tool):
                research.validate(tool, arguments)
            else:
                routes.validate(tool, arguments)
            if tool in ("repositories", "browse"):
                result = await reader.dispatch(tool, arguments)
                if result["error"] is None:
                    self.answered = time.monotonic()
                return result
            if tool == "open_program":
                return await self._open(reader, client, arguments)
            if tool == "programs":
                return response(tool, list(client.programs.values()))
            asked = _programs(arguments)
            require(all(handle in client.programs for handle in asked), "UNKNOWN_PROGRAM")
            if tool == "close_program":
                return await self._close(reader, client, *asked)
            # A research tool also follows calls into the other programs of its client.
            others = [handle for handle in client.programs if handle not in asked] if self.is_research(tool) else []
            left_out = await self._bring(reader, client.programs, others + asked, others)
            reader.left_out = [basename(client.programs[handle]["program_path"]) for handle in left_out]
            times = [self.times[handle] for handle in asked]
            if "cursor" in arguments:
                # The next page comes from what the first call kept, and that goes with the program.
                require(client.pages.get(_page(tool, arguments), times) == times, "CURSOR_STALE")
            reader.scope = frozenset({*others, *asked} - {*left_out})
            result = await reader.dispatch(tool, arguments)
            following = result["records"][0].get("more", {}).get("next") if (
                self.is_research(tool) and result["records"]) else None
            if following:
                client.pages[_page(tool, following["arguments"])] = times
                if len(client.pages) > PAGES:
                    client.pages.popitem(last=False)
            return result
        except _Refused as exc:
            return self._failed(tool, exc.args[0]["code"], reason=exc.args[0].get("reason"))
        except ReaderError as exc:
            about = research.refusal(tool, arguments, exc) if self.is_research(tool) else {}
            return self._failed(tool, str(exc), **about)
        except Exception as exc:
            # A mistake in this module. The client still gets an answer that it can read.
            server_state.log("error", f"{tool} failed: {server_state.failure(exc)}", "failure", tool=tool)
            return self._failed(tool, "INCONSISTENT_RESULT", reason="validation_failed")

    async def _open(self, reader, client, selection):
        known = "revision" in selection
        if not known:
            selection = {**selection, "revision": (await self._done(reader.available(selection)))["revision"]}
        handle, path = self._handle(selection), selection["program_path"]
        # The revision that this client had is not the newest any more, so no question about it can be answered.
        old = [had for had, other in client.programs.items() if had != handle and not known
               and (other["repository"], other["program_path"]) == (selection["repository"], path)]
        others, oldest = [other for had, other in client.programs.items() if had != handle and had not in old], None
        if handle not in client.programs:
            if CLIENT.get() is None and len(others) >= research.PROGRAMS:
                # Nobody can say whose programs these are, so the oldest one makes room.
                oldest = others.pop(0)["program_id"]
            require(all(other["repository"] == selection["repository"] for other in others), "OTHER_REPOSITORY")
            require(all(basename(other["program_path"]).casefold() != basename(path).casefold() for other in others),
                    "DUPLICATE_NAME")
            require(len(others) < research.PROGRAMS, "PROGRAM_LIMIT")
        # Also when Ghidra still has it open for somebody.
        if known:
            await self._done(reader.available(selection))
        self.answered = time.monotonic()
        await self._bring(reader, {handle: selection}, [handle])
        for gone in (oldest, *old):
            client.programs.pop(gone, None)
        program = client.programs[handle] = reader.opened[handle]
        return response("open_program", [program], source=reader.place.source(program))

    async def _close(self, reader, client, handle):
        del client.programs[handle]
        # An answer that was kept for this client can name the handle.
        for key in [key for key, going in self.going.items() if key[0] == CLIENT.get() and going.task.done()]:
            del self.going[key]
        return response("close_program", [{"program_id": handle}])

    async def _bring(self, reader, selections, handles, optional=()):
        """Have Ghidra open these programs of one client. Others make room, and come back when they are needed.

        Return the optional ones that it cannot use, because a newer revision was saved or they are gone.
        """
        left_out = []
        full = reader.upstream.free() < research.MIN_FREE
        for handle in list(reader.opened):
            # A program that was open on a full disk gives whole answers only when it is opened again.
            if handle in reader.past.low and not full or full and handle not in handles:
                await self._shut(reader, handle)
        for handle in handles:
            selection = {key: selections[handle][key] for key in ("repository", "program_path", "revision")}
            if handle not in reader.opened or handle in optional:
                try:
                    await self._done(reader.available(selection))
                except _Refused as exc:
                    # The server can also answer with an error for a program that somebody deleted.
                    if handle not in optional or reader.stopped:
                        raise
                    left_out.append(handle)
                    continue
            if handle not in reader.opened:
                if reader.place.project not in (None, selection["repository"]):
                    await self._done(reader.leave())
                name = basename(selection["program_path"]).casefold()
                for other, program in list(reader.opened.items()):
                    if basename(program["program_path"]).casefold() == name:
                        await self._shut(reader, other)
                free = sorted((known for known in reader.opened if known not in handles), key=lambda one: self.used.get(one, 0))
                if len(reader.opened) >= OPEN:
                    await self._shut(reader, free[0])
                await self._done(reader.dispatch("open_program", selection))
                self.times[handle] = next(self.count)
            self.used[handle] = next(self.count)
        return left_out

    async def _shut(self, reader, handle):
        await self._done(reader.dispatch("close_program", {"program_id": handle}))

    async def _done(self, work):
        result = await work
        if result["status"] == "error":
            raise _Refused(result["error"])
        return result


@asynccontextmanager
async def _entered(session, reader):
    """Go on in a context manager that was entered already, and leave it as `async with` would."""
    try:
        yield reader
    except BaseException as exc:
        if not await session.__aexit__(type(exc), exc, exc.__traceback__):
            raise
    else:
        await session.__aexit__(None, None, None)


# The HTTP status of the errors that are not a wrong question.
HTTP = {**dict.fromkeys(("STARTING", "BUSY", "STILL_WORKING", "CONFIG_INVALID", "LOGIN_REFUSED", "CERTIFICATE_NOT_TRUSTED", "SERVER_NOT_FOUND",
                         "SERVER_VERSION_UNSUPPORTED", "CONNECTION_FAILED", "BACKEND_FAILED", "BRIDGE_INCOMPATIBLE", "PASSWORD_EXPOSED",
                         "SESSION_FAILED", "SESSION_ENDED", "UNEXPECTED_SESSION", "PROJECT_NOT_OPENED", "CLOSE_FAILED",
                         "DISCONNECT_FAILED"), 503),
        **dict.fromkeys(("UNKNOWN_PROGRAM", "REPOSITORY_NOT_FOUND", "PATH_NOT_FOUND", "REVISION_NOT_FOUND"), 404),
        **dict.fromkeys(("UPSTREAM_FAILED", "INCONSISTENT_RESULT", "UNSAFE_WORKING_COPY"), 500),
        **dict.fromkeys(("TIMEOUT", "BRIDGE_GAVE_UP"), 504)}


def http_paths(shared):
    """Every tool as an HTTP path too, for programs that do not speak MCP."""
    def path(tool):
        async def call(arguments):
            if type(arguments) is not dict:
                return answers.failed(tool, {"code": "INVALID_ARGUMENTS", "session": "open"})
            return answers.told(tool, arguments, await shared.dispatch(tool, arguments))
        return mcp_http.route(call, HTTP)
    return {f"/v1/{tool}": path(tool) for tool in shared.tools}


def _programs(arguments):
    """Return the handles that a call names, each once. at_address has them in its modules."""
    if "modules" in arguments:
        return list(dict.fromkeys(module["program_id"] for module in arguments["modules"]))
    return arguments["program_ids"] if "program_ids" in arguments else [arguments["program_id"]]


def _page(tool, arguments):
    return tool, json.dumps(arguments, sort_keys=True)


class _Refused(Exception):
    """A step before the call itself failed. It holds the error of that step."""


def arguments(commands):
    keep = commands.add_parser("serve", help="keep the mcp tools running over HTTP for several agents, as Compose starts it")
    keep.add_argument("--token-file", type=Path, default="/run/secrets/spt_mcp_token", help="file with the shared token")
    keep.add_argument("--port", type=int, default=PORT)
    keep.add_argument("--heap-mb", type=int, default=HEAP_MB, help="JVM max heap in MiB (512-32768), default %(default)s")
    cores.add_option(keep)
    keep.add_argument("--here", action="store_true", help="serve in this process, without the process that watches it")


def execute(home, args, argv):
    """Serve until a stop signal, in a process that another one watches."""
    require(512 <= args.heap_mb <= 32768 and 1 <= args.port <= 65535, "INVALID_ARGUMENTS")
    if not args.here:
        return mcp_http.supervise([sys.executable, "-B", "-m", "commands.ghidra_reader", *argv, "--here"], args.port)

    @asynccontextmanager
    async def connect():
        # Read each time, so that a corrected file needs no restart.
        settings = config.load()
        place = Path(tempfile.mkdtemp(prefix="session-", dir=home))
        try:
            log = Messages(settings.password) if server_state.logs("debug") else None
            async with transport.connected(settings, place, research=True, heap_mb=args.heap_mb, log=log,
                                           asked_cores=args.cores) as client:
                async with Reader(client, server=settings.id, research=True) as reader:
                    yield reader
        finally:
            shutil.rmtree(place, ignore_errors=True)

    state = server_state.State("spt-ghidra", f"{runtime.VERSION} {runtime.build_id()[:12]}")
    shared = Shared(connect, state)
    server = service.server(shared, service.INSTRUCTIONS + service.RESEARCH + SHARED, state)
    mcp_http.run(server, token_file=args.token_file, healthy=shared.healthy, port=args.port, routes=http_paths(shared),
                 background=shared.keep, client=CLIENT, state=state)
    return 0
