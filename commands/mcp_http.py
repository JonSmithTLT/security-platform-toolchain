"""Serve one MCP server over HTTP for as long as the machine runs.

Every SPT server that Docker keeps running uses this module, so they share one
address form, one token and one way to recover: a server that cannot answer
exits, and Docker's restart policy starts it again. server_state.py says what a
server does meanwhile, in its log, to a waiting client and at /v1/health.
"""

import asyncio
import contextlib
import contextvars
import hashlib
import hmac
import http.client
import json
import re
import secrets
import signal
import subprocess
import threading
import time
from pathlib import Path

from commands import server_state
from commands.answer import failed as refusal


PATH = "/mcp"
# Only good or not good, without the token, for Docker and the process that watches the server.
HEALTH = "/healthz"
# What server_state.State.health() says, with the token.
DETAILS = "/v1/health"
PROBE_SECONDS = 5
PROBE_FAILURES = 3
START_SECONDS = 60
STUCK = 70
# A call that said nothing for so long hangs. One that is over its time but still says what it does goes on.
QUIET_SECONDS = 15
MAX_BODY = 1 << 20


# Set for each HTTP request: an event that says its client has disconnected.
GONE = contextvars.ContextVar("GONE", default=None)
# Seconds that this request may still wait for its turn, if it had to wait before.
LEFT = contextvars.ContextVar("LEFT", default=None)
# Whether the answer to this request is a stream, so that it can carry progress messages.
STREAM = contextvars.ContextVar("STREAM", default=False)


class Busy(Exception):
    """The queue did not reach this call in time, or its client has gone."""


class GivenUp(Busy):
    """This call did not end in time, so nobody waits for it any more. The other calls go on.

    `moving` is true if it still works and only needs longer, and `again` if it is a question that hangs already."""

    def __init__(self, seconds, *, moving=False, again=False):
        super().__init__()
        self.seconds, self.moving, self.again = round(seconds), moving, again


class Restarting(Busy):
    """Too many calls hang, so this server ends soon and is started again. The question was not the reason."""


TELL = "If another agent gave you your task, stop and tell it this now."
# What a client hears when its call got no answer although nothing was wrong with it.
MESSAGES = {
    "QUESTION_GIVEN_UP": "This question did not end, so the server gave it up. The other questions go on. Do not send it again as it is, because it can hang "
                         f"again: ask for less. {TELL}",
    "STILL_WORKING": "The server still works on this and goes on without you. Send the same call again in a minute. server_status shows how far it is.",
    "SERVER_RESTARTING": "The server ends now and is started again, because too many questions hang. Yours was not the reason. Send it again in a "
                         "minute. If another agent gave you your task, tell it this in your report.",
}


def why(exc):
    """The error code for a Busy."""
    if isinstance(exc, GivenUp):
        return "STILL_WORKING" if exc.moving else "QUESTION_GIVEN_UP"
    return "SERVER_RESTARTING" if isinstance(exc, Restarting) else "SEARCH_BUSY"


def question(name, arguments):
    """A name for what is asked that does not tell it."""
    return hashlib.sha256(json.dumps([name, arguments], sort_keys=True).encode()).hexdigest()


class _Call:
    """One call that runs in a thread."""

    def __init__(self, question, work, answer):
        self.question, self.work, self.answer = question, work, answer
        self.began, self.timer, self.lost = time.monotonic(), None, False

    def quiet(self):
        """Whether nothing happened in it for a while. Only code that calls step() or alive() shows that it moves."""
        moved = self.began if self.work is None else max(self.began, self.work.moved)
        return time.monotonic() - moved >= QUIET_SECONDS


class Queue:
    """Run blocking calls in threads, a few at a time, in the order they arrive.

    A caller that is cancelled or disconnects leaves the queue. A thread cannot be cancelled. So a call that runs for
    longer than `limit` seconds is given up: its caller hears that, its slot goes to the next one, and the thread is left
    alone. Only when more than `spare` of these hang at the same time is the server not healthy any more. Then everybody
    who waits hears it at once, before the process that watches the server ends it.
    """

    def __init__(self, workers, wait, limit, spare=0):
        self._slots = asyncio.Semaphore(workers)
        self._wait, self._limit, self._spare = wait, limit, spare
        self._calls = set()
        self._workers = workers
        self._waiting = 0
        self._ending = asyncio.Event()
        self._again = None      # the next look, while there are calls that hang
        self.on_end = lambda hangs: None        # gets the calls that hang when this server has to end, and none when it can go on after all

    async def _turn(self, seconds):
        """Wait for a slot. Raise Busy after so many seconds, and Restarting when the server is about to end."""
        if not self._slots.locked():
            await self._slots.acquire()
            return
        turn, ending = asyncio.ensure_future(self._slots.acquire()), asyncio.ensure_future(self._ending.wait())
        got = False
        try:
            await asyncio.wait({turn, ending}, timeout=seconds, return_when=asyncio.FIRST_COMPLETED)
            got = turn.done() and not self._ending.is_set()
        finally:
            ending.cancel()
            if not got:
                if turn.done() and not turn.cancelled():
                    self._slots.release()       # It came too late for this caller.
                turn.cancel()
        if not got:
            raise Restarting if self._ending.is_set() else Busy

    def _not_again(self, question):
        for call in self._calls:
            if question is not None and call.lost and call.question == question:
                raise GivenUp(time.monotonic() - call.began, moving=not call.quiet(), again=True)

    async def run(self, function, *args, question=None):
        """Run function(*args) when it is its turn. `question` stands for what is asked: while one hangs, the same one is
        not started again."""
        work = server_state.CURRENT.get()
        if self._ending.is_set():
            raise Restarting
        self._not_again(question)
        if self._slots.locked():
            server_state.step(f"Waiting for its turn, because {self._workers} call{'s' * (self._workers != 1)} can run at a time and "
                              f"{self._waiting} wait{'s' * (self._waiting == 1)} before it")
        self._waiting += 1
        try:
            await self._turn(self._wait if LEFT.get() is None else min(self._wait, LEFT.get()))
        finally:
            self._waiting -= 1
        gone = GONE.get()
        if gone is not None and gone.is_set():
            self._slots.release()
            raise Busy
        try:
            self._not_again(question)       # The same one can have been given up while this one waited.
        except GivenUp:
            self._slots.release()
            raise
        if work is not None:
            work.running()
            work.at("Working on it")
        loop = asyncio.get_running_loop()
        call = _Call(question, work, loop.create_future())
        context = contextvars.copy_context()

        def work_on_it():
            result = failure = None
            try:
                result = context.run(function, *args)
            except BaseException as exc:
                failure = exc
            with contextlib.suppress(RuntimeError):     # The server has stopped meanwhile.
                loop.call_soon_threadsafe(self._ended, call, result, failure)

        self._calls.add(call)
        try:
            # A thread of its own, which does not hold up the end of the server. A pool would run out of threads that hang.
            threading.Thread(target=work_on_it, daemon=True).start()
        except RuntimeError:
            self._ended(call, None, None)
            raise
        call.timer = loop.call_later(self._limit, self._late, call)
        return await asyncio.shield(call.answer)

    def _ended(self, call, result, failure):
        self._calls.discard(call)
        if call.timer is not None:
            call.timer.cancel()
        if not call.lost:
            self._slots.release()
        if not call.answer.done():
            if failure is None:
                call.answer.set_result(result)
            else:
                call.answer.set_exception(failure)
                call.answer.exception()     # Mark it as seen when the caller has gone.
        self._look()

    def _late(self, call):
        """This call is over its time."""
        call.lost, seconds = True, time.monotonic() - call.began
        self._slots.release()
        tool = "A call" if call.work is None else f"A call of {call.work.tool}"
        server_state.log("warn", f"{tool} did not end within {seconds:.0f} s. " + (
            "It still works, so it goes on without its caller." if not call.quiet() else "It was given up, and the others go on."), "given_up",
            tool=call.work and call.work.tool, seconds=round(seconds))
        if not call.answer.done():
            call.answer.set_exception(GivenUp(seconds, moving=not call.quiet()))
            call.answer.exception()
        self._look()

    def _look(self):
        """See whether the server can go on, as long as there are calls that hang."""
        if self.healthy():
            if self._ending.is_set():
                self._ending.clear()
                self.on_end([])
        elif not self._ending.is_set():
            self._ending.set()
            self.on_end(self.hangs())
            for call in self._calls:
                if not call.answer.done():
                    call.answer.set_exception(Restarting())
                    call.answer.exception()
        if self._again is not None:
            self._again.cancel()
        # One that still works can stop doing so later.
        self._again = asyncio.get_running_loop().call_later(1, self._look) if any(call.lost for call in self._calls) else None

    def hangs(self):
        """The calls that hang, the oldest first, as (tool, seconds, question)."""
        return [(call.work.tool if call.work else None, time.monotonic() - call.began, call.question)
                for call in sorted(self._calls, key=lambda call: call.began) if call.lost and call.quiet()]

    def healthy(self):
        """Whether the server can still do its work, although some calls may hang."""
        return len(self.hangs()) <= self._spare


def read_token(path):
    """Read the shared token. A short or empty one stops the start."""
    token = Path(path).read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
        raise ValueError("The token file must hold 32 to 256 letters, digits, - or _.")
    return token


async def _until_gone(handle, data, scope, receive, send):
    """Handle one request with this body, and drop it when its client disconnects. The SDK alone would let it run on."""
    given, gone = False, asyncio.Event()

    async def body():
        nonlocal given
        if given:
            await gone.wait()
            return {"type": "http.disconnect"}
        given = True
        return {"type": "http.request", "body": data, "more_body": False}

    async def watch():
        while (await receive())["type"] != "http.disconnect":
            pass
        gone.set()

    GONE.set(gone)
    watching = asyncio.create_task(watch())
    try:
        await handle(scope, body, send)
    finally:
        watching.cancel()


def _agent(scope):
    """What the program at the other end calls itself."""
    return next((value for name, value in scope["headers"] if name == b"user-agent"), b"").decode("ascii", "replace")


def _wants_progress(scope, data):
    """Whether this is a tool call whose client asks for progress messages and can read a stream."""
    if not any(name == b"accept" and b"text/event-stream" in value for name, value in scope["headers"]):
        return False
    try:
        message = json.loads(data)
        return message["method"] == "tools/call" and type(message["params"]["_meta"]["progressToken"]) in (str, int)
    except (ValueError, KeyError, TypeError, RecursionError):
        return False


async def _unless_gone(function):
    """Run `await function()`, but not if the client leaves before the call has its turn. What runs already goes on."""
    gone, request = GONE.get(), server_state.REQUEST.get()
    if gone is None:
        return await function()
    call, leaving = asyncio.create_task(function()), asyncio.create_task(gone.wait())
    try:
        await asyncio.wait({call, leaving}, return_when=asyncio.FIRST_COMPLETED)
        if not call.done() and request.work.runs is None:
            raise server_state.Left
        return await call
    finally:
        leaving.cancel()
        call.cancel()   # Does nothing after it has ended.


async def answer(state, server, tool, function):
    """Run `await function()`, which answers one call of an MCP tool, and tell the client the steps if it asked for them."""
    tell = None
    if STREAM.get():
        context = server.request_context

        async def tell(seconds, line):
            await context.session.send_progress_notification(
                context.meta.progressToken, seconds, message=line, related_request_id=str(context.request_id))
    return await state.answer(tool, lambda: _unless_gone(function), tell)


def route(call, statuses, stays=False):
    """The HTTP path of one tool, for programs that do not speak MCP. `call` is an async function from the arguments to an answer,
    and `statuses` has the HTTP status of each error code that is not a wrong question. `stays` is for work that is done also if the client leaves
    before its turn, because somebody wanted it and not only its answer."""
    async def asked(body):
        try:
            arguments = json.loads(body or b"{}")
        except (ValueError, RecursionError):
            arguments = None
        reply = await call(arguments)
        # The error of something that failed, such as an import, is a good answer to the question how it is. It has data.
        if reply["error"] is None or reply["data"] is not None:
            return 200, reply
        return statuses.get(reply["error"]["code"], 400), reply
    asked.stays = stays
    return asked


def _named(scope, send, client):
    """Set `client` to the name that this client repeats, or send it one. MCP calls this name a session.

    The server keeps nothing for a name, so a client carries on with its own after a restart.
    """
    given = [value for name, value in scope["headers"] if name == b"mcp-session-id"]
    known = len(given) == 1 and re.fullmatch(rb"[0-9a-f]{32}", given[0]) is not None
    session = given[0].decode() if known else None
    if client is not None:
        client.set(session)
    server_state.CLIENT.set(server_state.client_label(_agent(scope), session))

    async def named(message):
        if message["type"] == "http.response.start" and not known:
            message = {**message, "headers": [*message["headers"], (b"mcp-session-id", secrets.token_hex(16).encode())]}
        await send(message)
    return named


async def _body(receive):
    """Read a small request body, return None if it is too long, and False if the client has gone."""
    data, more = b"", True
    while more:
        message = await receive()
        if message["type"] == "http.disconnect":
            return False
        data, more = data + message.get("body", b""), message.get("more_body", False)
        if len(data) > MAX_BODY:
            return None
    return data


def application(server, token, healthy, hosts, routes=None, background=None, client=None, state=None):
    """Build the ASGI application: a token check in front of stateless MCP requests.

    `routes` maps other paths to async functions for programs that do not speak
    MCP. Each takes the bytes of a JSON POST and returns a status and a reply.

    `background` is a coroutine function that runs beside the requests. `client` is a context variable that
    gets a name for the client of each request, or None if the client does not repeat the name that it got.

    `state` is the server_state.State of this server.
    """
    from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
    from mcp.server.transport_security import TransportSecuritySettings
    from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS

    # Stateless: each request stands alone, so a client carries on after a restart
    # and never has a session here that could be lost.
    security = TransportSecuritySettings(allowed_hosts=[f"{host}:*" for host in hosts],
                                         allowed_origins=[f"http://{host}:*" for host in hosts])
    # Plain JSON is the easiest answer to read. Only a stream can carry progress, so a client that asks for it gets one.
    manager, streaming = (StreamableHTTPSessionManager(server, json_response=plain, stateless=True, security_settings=security)
                          for plain in (True, False))
    expected = b"Bearer " + token.encode("ascii")
    state = state or server_state.State(server.name)
    state.healthy = healthy

    async def reply(send, status, body, *headers):
        data = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(data)).encode()), *headers]})
        await send({"type": "http.response.body", "body": data})

    async def refuse(send, status, code, text, *headers):
        state.refused(status, text)
        await reply(send, status, refusal(None, code, text), *headers)

    def noted(scope, send):
        """Count what the SDK refuses, such as a wrong Host header."""
        # A newer client first asks in a version that the SDK does not know, and then in an older one. That is normal.
        probe = any(name == b"mcp-protocol-version" and value.decode("latin-1") not in SUPPORTED_PROTOCOL_VERSIONS
                    for name, value in scope["headers"])

        async def sent(message):
            if message["type"] == "http.response.start" and message["status"] >= 400:
                if probe and message["status"] == 400:
                    server_state.log("debug", "A client asked in a version of MCP that is not known here.", "version")
                else:
                    state.refused(message["status"], "by the MCP library")
            await send(message)
        return sent

    async def lifespan(receive, send):
        await receive()
        async with manager.run(), streaming.run():
            task = asyncio.create_task(background()) if background else None
            await send({"type": "lifespan.startup.complete"})
            await receive()
            server_state.log("info", f"{state.server} stops.", "stop", server=state.server)
            for function in state.stopping:
                await asyncio.to_thread(function)
            if task:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        await send({"type": "lifespan.shutdown.complete"})

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            await lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        path, method = scope["path"], scope["method"]
        if path == HEALTH and method == "GET":
            good = healthy()
            await reply(send, 200 if good else 503, {"status": "ok" if good else "stuck"})
            return
        given = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(given) != 1 or not hmac.compare_digest(given[0], expected):
            state.refused(401, "without the right token")
            await reply(send, 401, refusal(None, "WRONG_TOKEN", "This request has no token of SPT's servers here, or a wrong one. "
                                              "Do not look for a token. The command `spt servers` says which client is not set up and how to repair it."),
                        (b"www-authenticate", b"Bearer"))
        elif path == DETAILS and method == "GET":
            await reply(send, 200, server_state.shown(await state.health()), (b"cache-control", b"no-store"))
        elif routes and path in routes:
            if client is None:
                server_state.CLIENT.set(server_state.client_label(_agent(scope)))
            else:
                send = _named(scope, send, client)
            # A browser page on this machine cannot send this type without asking first, which is refused.
            kinds = [value.split(b";")[0].strip().lower() for name, value in scope["headers"] if name == b"content-type"]
            if method != "POST":
                await refuse(send, 405, "WRONG_METHOD", "Use POST.", (b"allow", b"POST"))
            elif kinds != [b"application/json"]:
                await refuse(send, 415, "NOT_JSON", "Send JSON, with Content-Type: application/json.")
            elif (body := await _body(receive)) is None:
                await refuse(send, 413, "TOO_LONG", "The request is too long.")
            elif body is not False and getattr(routes[path], "stays", False):
                await reply(send, *await state.answer(path, lambda: routes[path](body)))
            elif body is not False:
                async def handle(scope, receive, send):
                    # A client that has gone gets no answer.
                    with contextlib.suppress(server_state.Left):
                        await reply(send, *await state.answer(path, lambda: _unless_gone(lambda: routes[path](body))))
                await _until_gone(handle, body, scope, receive, send)
        elif path != PATH:
            await refuse(send, 404, "PATH_UNKNOWN", f"This server has nothing at this address for {method}. The MCP endpoint is {PATH}.")
        elif method != "POST":
            # No server-sent stream and no session to end. Clients ask for both all the time, and then use POST only.
            await reply(send, 405, refusal(None, "WRONG_METHOD", "Use POST."), (b"allow", b"POST"))
        else:
            send = _named(scope, send, client)
            if (body := await _body(receive)) is None:
                await refuse(send, 413, "TOO_LONG", "The request is too long.")
                return
            if body is False:
                return
            stream = _wants_progress(scope, body)
            STREAM.set(stream)
            await _until_gone((streaming if stream else manager).handle_request, body, scope, receive, noted(scope, send))

    return app


def _probe(port):
    # The container publishes its port, so the server listens on the loopback address too.
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=PROBE_SECONDS)) as client:
        client.request("GET", HEALTH)
        return client.getresponse().status == 200


def supervise(command, port, *, start=START_SECONDS, interval=PROBE_SECONDS, failures=PROBE_FAILURES):
    """Run the server as a child process and return its exit status. End it when its address stops answering.

    Docker restarts only a container that exits. A separate process also notices
    a server whose threads are all blocked, or one that is frozen.
    """
    child = subprocess.Popen(command)
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda number, frame: child.send_signal(number))
    deadline = time.monotonic() + start
    ready, failed = False, 0
    while True:
        with contextlib.suppress(subprocess.TimeoutExpired):
            # Look often at first, so that a server which hangs soon after its start is noticed as one.
            return child.wait(interval if ready else min(interval, 1))
        try:
            good = _probe(port)
        except (OSError, http.client.HTTPException):
            good = False
        if good:
            ready, failed = True, 0
        elif ready:
            failed += 1
        if failed >= failures or not ready and time.monotonic() > deadline:
            server_state.log("error", "The server stopped answering. Exiting so that it is started again.", "stuck")
            child.kill()
            child.wait()
            return STUCK


def run(server, *, token_file, healthy, routes=None, host="0.0.0.0", port=8000, hosts=("127.0.0.1", "localhost"),
        background=None, client=None, state=None):
    """Serve until a stop signal. `healthy` says whether the server can still do its work.

    It runs on the event loop for each probe, so it must return at once. Keep it
    true while a backend starts, and answer tool calls with a "starting" error.
    """
    import uvicorn

    state = state or server_state.State(server.name)
    app = application(server, read_token(token_file), healthy, hosts, routes, background, client, state)
    state.libraries.install()
    config = uvicorn.Config(app, host=host, port=port, log_config=None, log_level="warning", access_log=False, ws="none",
                            lifespan="on", server_header=False, timeout_graceful_shutdown=5)
    server_state.log("info", f"{state.server} starts, version {state.version}.", "start", server=state.server,
                     version=state.version)
    uvicorn.Server(config).run()
