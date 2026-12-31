"""The shared HTTP part of the always-running MCP servers, without the MCP SDK."""

import asyncio
import contextvars
import json
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from commands import mcp_http, server_state

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "t" * 43


def test_queue_runs_a_few_calls_at_once_in_order():
    order, running, most = [], 0, 0
    lock = threading.Lock()

    def work(number):
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
            order.append(number)
        time.sleep(0.02)
        with lock:
            running -= 1
        return number

    async def main():
        queue = mcp_http.Queue(2, 10, 60)
        return await asyncio.gather(*[queue.run(work, number) for number in range(10)])

    assert asyncio.run(main()) == list(range(10))
    assert most == 2 and sorted(order[:2]) == [0, 1] and set(order) == set(range(10))


def test_queue_refuses_a_call_that_waits_too_long_and_recovers():
    release = threading.Event()

    async def main():
        queue = mcp_http.Queue(1, 0.05, 60)
        first = asyncio.create_task(queue.run(release.wait, 10))
        await asyncio.sleep(0.01)
        with pytest.raises(mcp_http.Busy):
            await queue.run(int)
        release.set()
        assert await first is True
        return await queue.run(int)

    assert asyncio.run(main()) == 0


def test_cancelled_callers_never_lose_a_slot():
    release = threading.Event()

    async def main():
        queue = mcp_http.Queue(1, 5, 60)
        running = asyncio.create_task(queue.run(release.wait, 10))
        await asyncio.sleep(0.01)
        waiting = asyncio.create_task(queue.run(int))
        await asyncio.sleep(0.01)
        waiting.cancel()
        running.cancel()
        await asyncio.gather(waiting, running, return_exceptions=True)
        # The thread still runs, so its slot is still taken.
        blocked = asyncio.create_task(queue.run(int))
        await asyncio.sleep(0.02)
        assert not blocked.done()
        release.set()
        assert await blocked == 0
        assert await asyncio.gather(*[queue.run(int) for _ in range(3)]) == [0, 0, 0]

    asyncio.run(main())


def test_queue_reports_a_failed_call_and_frees_its_slot():
    async def main():
        queue = mcp_http.Queue(1, 5, 60)
        with pytest.raises(ZeroDivisionError):
            await queue.run(lambda: 1 / 0)
        assert await queue.run(int) == 0

    asyncio.run(main())


def test_a_call_that_hangs_ends_alone_and_too_many_end_the_server(monkeypatch):
    """One call that hangs must not cost the others anything. When the server has to end, everybody who waits hears it."""
    monkeypatch.setattr(mcp_http, "QUIET_SECONDS", 0.01)
    release, ends = threading.Event(), []

    async def ask(queue, question, function=None):
        try:
            return await queue.run(function or (lambda: release.wait(20)), question=question)
        except mcp_http.Busy as exc:
            return mcp_http.why(exc), getattr(exc, "again", None)

    async def main():
        queue = mcp_http.Queue(1, 5, 0.1, spare=1)
        queue.on_end = ends.extend
        hanging = asyncio.create_task(ask(queue, "a"))
        await asyncio.sleep(0.02)
        # It waits behind the one that hangs, and gets its turn when that is given up.
        assert await ask(queue, "b", lambda: 5) == 5
        assert await hanging == ("QUESTION_GIVEN_UP", False)
        assert queue.healthy() and not ends
        assert await ask(queue, "a") == ("QUESTION_GIVEN_UP", True)       # It is not started a second time.
        second = asyncio.create_task(ask(queue, "c"))
        await asyncio.sleep(0.02)
        waiting = asyncio.create_task(ask(queue, "d", lambda: time.sleep(0.05)))
        assert await second == ("QUESTION_GIVEN_UP", False)
        assert (await waiting) == ("SERVER_RESTARTING", None) and not queue.healthy()
        assert [question for _, _, question in ends] == ["a", "c"]
        assert await ask(queue, "e", lambda: 1) == ("SERVER_RESTARTING", None)
        release.set()
        await asyncio.sleep(0.1)
        assert queue.healthy() and await ask(queue, "a", lambda: 1) == 1

    asyncio.run(main())


def test_a_slow_call_that_still_moves_goes_on_and_ends_no_server(monkeypatch):
    monkeypatch.setattr(mcp_http, "QUIET_SECONDS", 0.2)
    ended = threading.Event()

    def slow():
        for _ in range(20):
            server_state.alive()
            time.sleep(0.02)
        ended.set()

    async def main():
        queue = mcp_http.Queue(1, 5, 0.1)
        server_state.CURRENT.set(server_state.Work("slow"))
        with pytest.raises(mcp_http.GivenUp) as told:
            await queue.run(slow, question="a")
        assert mcp_http.why(told.value) == "STILL_WORKING"
        assert queue.healthy() and not ended.is_set()
        assert await queue.run(lambda: 1) == 1
        await asyncio.to_thread(ended.wait, 5)
        assert queue.healthy()

    asyncio.run(main())


@pytest.mark.parametrize("text", ["", "short", "a" * 31, "a" * 257, "a" * 40 + " b", "a" * 40 + "\n" + "b" * 40])
def test_a_weak_or_damaged_token_stops_the_start(tmp_path, text):
    path = tmp_path / "token"
    path.write_text(text)
    with pytest.raises(ValueError, match="token file"):
        mcp_http.read_token(path)
    path.write_text(TOKEN + "\n")
    assert mcp_http.read_token(path) == TOKEN


SERVER = """
import http.server, os, sys, time
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if os.path.exists(sys.argv[2]):
            time.sleep(60)
        self.send_response(200); self.send_header("content-length", "0"); self.end_headers()
    def log_message(self, *args): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


def supervised(port, stuck, code=SERVER, **options):
    """Run supervise() in its own process, because it installs signal handlers."""
    options = dict(dict(start=20, interval=0.1, failures=2), **options)
    script = (f"import sys; from commands import mcp_http; mcp_http.PROBE_SECONDS = 0.3; sys.exit(mcp_http.supervise("
              f"[sys.executable, '-c', {code!r}, '{port}', {str(stuck)!r}], {port}, **{options!r}))")
    return subprocess.Popen([sys.executable, "-B", "-c", script], cwd=ROOT, stderr=subprocess.PIPE, text=True)


@pytest.fixture
def port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for(port, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if mcp_http._probe(port):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("The server did not start.")


def test_supervise_ends_a_server_that_stops_answering(tmp_path, port):
    stuck = tmp_path / "stuck"
    process = supervised(port, stuck)
    wait_for(port)
    assert process.poll() is None
    time.sleep(1)  # Let supervise() see a good answer too. Without one, only the start limit applies.
    stuck.touch()
    _, errors = process.communicate(timeout=15)
    assert process.returncode == mcp_http.STUCK and "stopped answering" in errors
    with pytest.raises(OSError):
        mcp_http._probe(port)


def test_supervise_ends_a_server_that_never_answers(tmp_path, port):
    process = supervised(port, tmp_path / "no", code="import time; time.sleep(60)", start=0.5)
    assert process.wait(timeout=20) == mcp_http.STUCK
    process.stderr.close()


def test_supervise_passes_on_a_stop_and_the_exit_status(tmp_path, port):
    process = supervised(port, tmp_path / "no")
    wait_for(port)
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=20) != mcp_http.STUCK
    process.stderr.close()
    # The server itself got the signal too. It does not live on without its watcher.
    with pytest.raises(OSError):
        mcp_http._probe(port)
    process = supervised(port, tmp_path / "no", code="raise SystemExit(3)")
    assert process.wait(timeout=20) == 3
    process.stderr.close()


def call(app, method="POST", path="/mcp", headers=()):
    sent = []

    async def main():
        async def send(message):
            sent.append(message)

        await app({"type": "http", "path": path, "method": method, "headers": list(headers)}, None, send)

    asyncio.run(main())
    return sent[0]["status"], json.loads(sent[1]["body"])


def test_only_the_token_opens_the_server():
    pytest.importorskip("mcp")
    from mcp.server.lowlevel import Server

    state = {"good": True}
    app = mcp_http.application(Server("test"), TOKEN, lambda: state["good"], ("127.0.0.1",))
    good = (b"authorization", b"Bearer " + TOKEN.encode())
    assert call(app, "GET", "/healthz") == (200, {"status": "ok"})
    state["good"] = False
    assert call(app, "GET", "/healthz") == (503, {"status": "stuck"})
    for headers in ([], [(b"authorization", b"Bearer wrong")], [(b"authorization", TOKEN.encode())],
                    [(b"authorization", good[1] + b"x")], [good, good], [(b"x-token", good[1])]):
        for path in ("/mcp", "/", "/other"):
            assert call(app, path=path, headers=headers)[0] == 401
    assert call(app, path="/other", headers=[good])[0] == 404
    # Clients then neither wait on an event stream nor hold a session here.
    for method in ("GET", "DELETE"):
        assert call(app, method, headers=[good])[0] == 405



@pytest.mark.parametrize("path, stays", [("/mcp", False), ("/v1/work", False), ("/v1/work", True)])
def test_a_waiting_call_of_a_client_that_left_runs_only_if_it_is_wanted_for_itself(port, path, stays):
    pytest.importorskip("mcp")
    import httpx
    import uvicorn
    from mcp import types
    from mcp.server.lowlevel import Server

    release, ran = threading.Event(), []
    server = Server("test")
    queue = mcp_http.Queue(1, 20, 60)

    def work(number):
        ran.append(number)
        release.wait(20)

    @server.call_tool()
    async def tool(name, arguments):
        await queue.run(work, arguments["number"])
        return [types.TextContent(type="text", text="done")]

    async def asked(arguments):
        await queue.run(work, arguments["number"])
        return {"error": None, "data": {}}

    @server.list_tools()
    async def tools():
        return [types.Tool(name="work", inputSchema={"type": "object"})]

    async def main():
        app = mcp_http.application(server, TOKEN, queue.healthy, ("127.0.0.1",), {"/v1/work": mcp_http.route(asked, {}, stays)})
        web = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        serving = asyncio.create_task(web.serve())
        while not web.started:
            await asyncio.sleep(0.01)

        async def send(number, timeout):
            async with httpx.AsyncClient(timeout=timeout) as client:
                return await client.post(f"http://127.0.0.1:{port}{path}", headers={
                    "Authorization": f"Bearer {TOKEN}", "Accept": "application/json, text/event-stream"}, json={"number": number} if path != "/mcp" else {
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "work", "arguments": {"number": number}}})

        first = asyncio.create_task(send(1, 20))
        while not ran:
            assert not first.done(), first.result().text
            await asyncio.sleep(0.01)
        with pytest.raises(httpx.ReadTimeout):
            await send(2, 0.3)
        third = asyncio.create_task(send(3, 20))
        await asyncio.sleep(0.2)
        release.set()
        assert (await first).status_code == (await third).status_code == 200
        web.should_exit = True
        await serving

    asyncio.run(asyncio.wait_for(main(), 15))
    assert ran == ([1, 2, 3] if stays else [1, 3])


def test_a_client_keeps_the_name_that_it_got():
    name, seen = contextvars.ContextVar("name", default="unset"), []
    good = b"0123456789abcdef" * 2
    for given, known in (([], None), ([good], good.decode()), ([b"../x"], None), ([good, good], None)):
        sent = []

        async def send(message):
            sent.append(message)

        async def main():
            named = mcp_http._named({"headers": [(b"mcp-session-id", value) for value in given]}, send, name)
            seen.append(name.get())
            await named({"type": "http.response.start", "status": 200, "headers": [(b"x", b"y")]})
            await named({"type": "http.response.body", "body": b""})

        asyncio.run(main())
        assert seen[-1] == known
        new = [value for key, value in sent[0]["headers"] if key == b"mcp-session-id"]
        # Only a client without a good name gets one.
        assert not new if known else re.fullmatch(rb"[0-9a-f]{32}", new[0]) and new[0] != good
        assert sent[1] == {"type": "http.response.body", "body": b""}


def test_work_beside_the_requests_starts_and_stops_with_the_server():
    pytest.importorskip("mcp")
    from mcp.server.lowlevel import Server

    steps = []

    async def beside():
        steps.append("start")
        try:
            await asyncio.Event().wait()
        finally:
            steps.append("stop")

    async def main():
        messages = asyncio.Queue()
        app = mcp_http.application(Server("test"), TOKEN, lambda: True, ("127.0.0.1",), background=beside)

        async def send(message):
            steps.append(message["type"])

        messages.put_nowait({"type": "lifespan.startup"})
        running = asyncio.create_task(app({"type": "lifespan"}, messages.get, send))
        await asyncio.sleep(0.05)
        messages.put_nowait({"type": "lifespan.shutdown"})
        await asyncio.wait_for(running, 5)

    asyncio.run(main())
    assert steps == ["lifespan.startup.complete", "start", "stop", "lifespan.shutdown.complete"]
