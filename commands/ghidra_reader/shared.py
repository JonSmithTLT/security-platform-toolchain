"""One reader session that several agents use at the same time, for as long as the machine runs.

Each client keeps its own programs and never sees or closes those of another. Ghidra is started again when
a session ends, and the programs are opened again when a client asks about them.
"""

import asyncio
import contextvars
import hashlib
import hmac
import itertools
import json
import logging
import secrets
import shutil
import sys
import tempfile
import time
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from posixpath import basename

from commands import mcp_http

from . import config, research, routes, service, transport
from .config import ReaderError, require
from .responses import response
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
# A call that takes longer than this never ends.
STUCK_SECONDS = 600
# The waits before another start after a failure. Too many logins in a row can lock an account.
RETRY_SECONDS = (2, 10, 60, 300)
# After these errors the session may be lost. A new one can answer the same call.
LOST = {"UPSTREAM_FAILED", "INCONSISTENT_RESULT", "SESSION_ENDED"}
HEAP_MB = 3072
PORT = 8000
SHARED = (" This server keeps running and is shared, but only you see and close your programs. After STARTING or BUSY, "
          "wait some seconds and make the same call again. After REVISION_MISMATCH or PATH_NOT_FOUND, somebody saved a newer "
          "revision or moved the program, or the path is wrong: close it, and open what browse shows. After UNKNOWN_PROGRAM or CURSOR_STALE, open the program "
          "again or ask again without the cursor.")


class Client:
    """The programs of one client, by handle, and what it needs for the next page of an answer."""

    def __init__(self):
        self.programs = {}
        # For each next call: when its programs were opened, as Shared.times has it.
        self.pages = OrderedDict()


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

    def __init__(self, connect):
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
        self.began = None
        self.work = set()
        self.keeper = None

    def is_research(self, tool):
        return tool in research.TOOLS

    def healthy(self):
        """False if the server can never answer again."""
        return (self.keeper is None or not self.keeper.done()) and (
            self.began is None or time.monotonic() - self.began < STUCK_SECONDS)

    # Ghidra

    async def keep(self):
        """Start Ghidra, and start it again whenever its session ends."""
        self.keeper, failures = asyncio.current_task(), 0
        while True:
            self.ended.clear()
            started = False
            try:
                async with self.connect() as reader:
                    reader.limit, reader.handle, reader.outlives_revisions = OPEN, self._handle, True
                    started = True
                    self.reader, self.code, failures = reader, "STARTING", 0
                    self.known.set()
                    print("Ghidra is ready.", file=sys.stderr, flush=True)
                    await self.ended.wait()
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
                print(f"Cannot use the Ghidra Server: {self.code}. Next try in {seconds} seconds.",
                      file=sys.stderr, flush=True)
                # Until a start succeeds, every call gets the reason at once.
                self.known.set()
                await asyncio.sleep(seconds)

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
        """Answer one call. If its client goes away it leaves the queue, but what already runs ends as usual."""
        if tool not in self.tools:
            raise ReaderError("UNKNOWN_TOOL")
        begun = asyncio.Event()
        task = asyncio.create_task(self._queued(tool, arguments, begun))
        self.work.add(task)
        task.add_done_callback(self.work.discard)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if not begun.is_set():
                task.cancel()
            raise

    def _failed(self, tool, code, **more):
        return (research.failure if self.is_research(tool) else response)(tool, error=code, session="open", **more)

    async def _queued(self, tool, arguments, begun):
        """Wait for Ghidra and for a turn, and answer. A call whose session was lost is asked once more."""
        for last in (False, True):
            end = time.monotonic() + WAIT_SECONDS
            while True:
                # Nobody waits for Ghidra with the turn in hand, so that each call hears why it is not there.
                if code := await self._ready():
                    return self._failed(tool, code)
                try:
                    async with asyncio.timeout(end - time.monotonic()):
                        await self.turns.acquire(CLIENT.get())
                except TimeoutError:
                    return self._failed(tool, "BUSY")
                if self.reader is not None:
                    break
                self.turns.release()
            begun.set()
            self.began = time.monotonic()
            try:
                gone = mcp_http.GONE.get()
                if gone is not None and gone.is_set():
                    # Nobody waits for the answer any more.
                    return self._failed(tool, "BUSY")
                result, lost = await self._run(self.reader, tool, arguments)
            finally:
                self.began = None
                self.turns.release()
            if last or not lost or result["error"] is None or result["error"]["code"] not in LOST:
                return result

    async def _run(self, reader, tool, arguments):
        """Return the answer, and whether the session was lost."""
        result = await self._answer(reader, tool, arguments)
        if result["error"] is not None and result["error"]["code"] in LOST and not reader.stopped:
            # The error can come from a server that is gone.
            reader.stopped = not await reader.alive()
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
                return await reader.dispatch(tool, arguments)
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
            print(f"{tool} failed: {type(exc).__name__}", file=sys.stderr, flush=True)
            return self._failed(tool, "INCONSISTENT_RESULT", reason="validation_failed")

    async def _open(self, reader, client, selection):
        handle, path = self._handle(selection), selection["program_path"]
        others, oldest = [other for known, other in client.programs.items() if known != handle], None
        if handle not in client.programs:
            if CLIENT.get() is None and len(others) >= research.PROGRAMS:
                # Nobody can say whose programs these are, so the oldest one makes room.
                oldest = others.pop(0)["program_id"]
            require(all(other["repository"] == selection["repository"] for other in others), "OTHER_REPOSITORY")
            require(all(basename(other["program_path"]).casefold() != basename(path).casefold() for other in others),
                    "DUPLICATE_NAME")
            require(len(others) < research.PROGRAMS, "PROGRAM_LIMIT")
        # Also when Ghidra still has it open for somebody.
        await self._done(reader.available(selection))
        await self._bring(reader, {handle: selection}, [handle])
        client.programs.pop(oldest, None)
        program = client.programs[handle] = reader.opened[handle]
        return response("open_program", [program], source=reader.place.source(program))

    async def _close(self, reader, client, handle):
        del client.programs[handle]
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
    keep.add_argument("--here", action="store_true", help="serve in this process, without the process that watches it")


def execute(home, args, argv):
    """Serve until a stop signal, in a process that another one watches."""
    require(512 <= args.heap_mb <= 32768 and 1 <= args.port <= 65535, "INVALID_ARGUMENT")
    if not args.here:
        return mcp_http.supervise([sys.executable, "-B", "-m", "commands.ghidra_reader", *argv, "--here"], args.port)

    @asynccontextmanager
    async def connect():
        # Read each time, so that a corrected file needs no restart.
        settings = config.load()
        place = Path(tempfile.mkdtemp(prefix="session-", dir=home))
        try:
            async with transport.connected(settings, place, research=True, heap_mb=args.heap_mb) as client:
                async with Reader(client, server=settings.id, research=True) as reader:
                    yield reader
        finally:
            shutil.rmtree(place, ignore_errors=True)

    # As in service.execute(). The server still says why it cannot listen on its port.
    logging.getLogger().addHandler(logging.NullHandler())
    shared = Shared(connect)
    server = service.server(shared, service.INSTRUCTIONS + service.RESEARCH + SHARED)
    mcp_http.run(server, token_file=args.token_file, healthy=shared.healthy, port=args.port,
                 background=shared.keep, client=CLIENT)
    return 0
