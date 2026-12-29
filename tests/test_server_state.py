"""What an always-running server says about its work: steps, log lines and health."""

import asyncio
import json
import logging
import re
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands import mcp_http, server_state
from tests import answers

TOKEN = "t" * 43


def reply(code=None):
    return {"status": "error" if code else "ok", "error": {"code": code} if code else None}


def test_the_step_of_a_call_reaches_its_client_its_health_and_nothing_else(monkeypatch):
    monkeypatch.setattr(server_state, "TELL_SECONDS", 0.02)
    monkeypatch.setattr(server_state, "REPEAT_SECONDS", 60)
    state, told, release = server_state.State("spt-test", "1"), [], threading.Event()

    def work():
        # A thread that asyncio starts knows its call.
        server_state.step("Reading C files", 1200, 4000)
        release.wait(10)
        return reply()

    async def main():
        async def tell(seconds, line):
            told.append((seconds, line))
        call = asyncio.create_task(state.answer("trace_source", lambda: mcp_http.Queue(1, 5, 60).run(work), tell))
        await asyncio.sleep(0.2)
        health = await state.health()
        release.set()
        assert await call == reply()
        return health, await state.health()

    during, after = asyncio.run(main())
    # Once for the step, not at every look.
    assert [line for _, line in told] == ["Reading C files: 1,200 of 4,000 (30%)"]
    one, = during["work"]
    assert {key: one[key] for key in ("tool", "client", "state", "step", "done", "total")} == {
        "tool": "trace_source", "client": "unknown", "state": "running", "step": "Reading C files", "done": 1200, "total": 4000}
    assert (during["running"], during["waiting"], during["calls"]["ok"]) == (1, 0, 0)
    assert (after["running"], after["work"], after["calls"]["ok"]) == (0, [], 1)
    server_state.step("Outside of a call this does nothing")


def test_a_waiting_call_says_what_it_waits_for():
    state = server_state.State("spt-test", "1")
    release = threading.Event()

    async def main():
        queue = mcp_http.Queue(1, 5, 60)
        calls = [asyncio.create_task(state.answer("search_source", lambda: queue.run(release.wait, 10))) for _ in range(3)]
        await asyncio.sleep(0.05)
        health = await state.health()
        release.set()
        await asyncio.gather(*calls)
        return health
    health = asyncio.run(main())
    assert (health["running"], health["waiting"]) == (1, 2)
    assert [one["step"] for one in health["work"]] == [
        "Working on it", "Waiting for its turn, because 1 call can run at a time and 0 wait before it",
        "Waiting for its turn, because 1 call can run at a time and 1 waits before it"]

    first, second = server_state.Work("open_program"), server_state.Work("calls")
    first.at("Signing in")
    second.behind(lambda: first)
    assert second.line() == "Waiting for open_program. It is at: Signing in"
    second.running()
    assert second.line() == "Starting"


@pytest.mark.parametrize("result, code", [
    (reply(), None), (reply("BUSY"), "BUSY"), ((503, reply("SEARCH_BUSY")), "SEARCH_BUSY"), ({"status": "ok"}, None),
    (SimpleNamespace(isError=False, structuredContent=None, content=[SimpleNamespace(text="BUSY: a line of code")]), None),
    (SimpleNamespace(isError=True, structuredContent=None, content=[SimpleNamespace(text="SEARCH_BUSY: Wait.")]), "SEARCH_BUSY"),
    (SimpleNamespace(isError=True, structuredContent=None, content=[SimpleNamespace(text="secret\ntext")]), "FAILED"),
    (SimpleNamespace(isError=True, structuredContent=reply("TRACE_LIMIT"), content=[]), "TRACE_LIMIT")])
def test_the_log_gets_a_code_and_never_the_text_of_an_answer(result, code):
    assert server_state.outcome(result) == code


@pytest.mark.parametrize("name, text", [("memory.events", "low 0\noom 3\noom_kill 2\noom_group_kill 0\n"),
                                        ("memory/memory.oom_control", "oom_kill_disable 0\nunder_oom 0\noom_kill 2\n")])
def test_the_health_counts_what_the_kernel_ended(tmp_path, monkeypatch, name, text):
    whole, group = server_state.Path, Path("/sys/fs/cgroup")
    monkeypatch.setattr(server_state, "Path", lambda path: tmp_path / Path(path).relative_to(group) if group in Path(path).parents else whole(path))
    assert server_state.resources()["killed_for_memory"] is None
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_text(text)
    assert server_state.resources()["killed_for_memory"] == 2


def lines(capsys):
    return capsys.readouterr().err.splitlines()


def test_one_line_for_each_call_readable_or_as_json(monkeypatch, capsys):
    state = server_state.State("spt-test", "1")

    async def call(tool, code=None, fail=None):
        async def work():
            if fail:
                raise fail
            return reply(code)
        server_state.CLIENT.set(server_state.client_label("claude-code/2.1.358 (cli)", "0123456789abcdef" * 2))
        return await state.answer(tool, work)

    asyncio.run(call("search_source"))
    asyncio.run(call("search_source", "SEARCH_BUSY"))
    with pytest.raises(ValueError):
        asyncio.run(call("search_source", fail=ValueError("a secret")))
    asyncio.run(call("/v1/job"))
    found = lines(capsys)
    # What a site asks every second is only there with LOG_LEVEL=debug.
    assert [line[21:] for line in found] == [
        "[INFO ] call 1 search_source from claude-code/2.1.358 3eb1bd: ok in 0.0 s",
        "[INFO ] call 2 search_source from claude-code/2.1.358 3eb1bd: SEARCH_BUSY in 0.0 s",
        "[WARN ] call 3 search_source from claude-code/2.1.358 3eb1bd: FAILED in 0.0 s"]
    monkeypatch.setenv("LOG_FORMAT", "json")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    asyncio.run(call("/v1/job", "JOB_UNKNOWN"))
    line = json.loads(lines(capsys)[-1])
    assert {key: line[key] for key in ("level", "event", "call", "tool", "client", "result", "code")} == {
        "level": "info", "event": "call", "call": 5, "tool": "/v1/job", "client": "claude-code/2.1.358 3eb1bd", "result": "error",
        "code": "JOB_UNKNOWN"}
    monkeypatch.setenv("LOG_LEVEL", "error")
    asyncio.run(call("search_source"))
    assert not lines(capsys)


@pytest.mark.parametrize("agent, label", [
    ("codex_cli_rs/0.180.0 (Linux)", "codex_cli_rs/0.180.0"), ("", "unknown"), (None, "unknown"), ("[ERROR] forged", "unknown"),
    ("curl/8.5\nforged line", "curl/8.5"), ("a" * 5000, "a" * 40), ("x \x1b[31m", "x")])
def test_a_client_cannot_write_what_it_likes_into_the_log(agent, label):
    assert server_state.client_label(agent) == label
    assert server_state.printable("a\nb\x1b\u202e") == "a\\u{a}b\\u{1b}\\u{202e}"


def test_the_session_of_a_client_is_not_in_the_log():
    session = "0123456789abcdef" * 2
    label = server_state.client_label("a", session)
    assert label.startswith("a ") and len(label) == 8 and label[2:] not in session


def test_refused_requests_cannot_flood_the_log(capsys):
    state = server_state.State("spt-test", "1")
    for _ in range(500):
        state.refused(401, "without the right token")
    line, = lines(capsys)
    assert line.endswith("1 refused request since the last line like this. The latest: 401 without the right token")
    state._refused_since -= 61
    state.refused(401, "without the right token")
    assert "500 refused requests since" in lines(capsys)[0] and state.refusals == 501


def test_health_answers_when_the_server_itself_does_not(monkeypatch, capsys):
    monkeypatch.setattr(server_state, "DETAIL_SECONDS", 0.05)
    monkeypatch.setattr(server_state, "KEEP_SECONDS", 0)

    async def late():
        await asyncio.sleep(0.2)
        return {"state": "ready", "problem": None, "programs": 1}

    async def broken():
        raise ValueError("/a/secret/path")

    async def main():
        state = server_state.State("spt-test", "1", late)
        first = await state.health()
        await asyncio.sleep(0.2)
        assert first["problem"]["code"] == "DETAILS_LATE"
        state.details = broken
        assert (await state.health())["problem"]["code"] == "DETAILS_FAILED"
        state.healthy = lambda: False
        assert (await state.health())["state"] == "stuck"
        state.healthy, state.details = lambda: True, None
        return await state.health()

    health = asyncio.run(main())
    assert (health["state"], health["problem"], health["details"]) == ("ready", None, {})
    assert health["resources"]["open_files"] > 0 and "secret" not in capsys.readouterr().err


def test_progress_and_health_over_http(monkeypatch):
    pytest.importorskip("mcp")
    import httpx
    import uvicorn
    from mcp import types
    from mcp.server.lowlevel import Server

    monkeypatch.setattr(server_state, "TELL_SECONDS", 0.05)
    server, state = Server("spt-test"), server_state.State("spt-test", "1")

    @server.list_tools()
    async def tools():
        return [types.Tool(name="work", inputSchema={"type": "object"})]

    @server.call_tool()
    async def tool(name, arguments):
        async def work():
            server_state.step("Reading", 1, 2)
            await asyncio.sleep(0.2)
            return types.CallToolResult(content=[types.TextContent(type="text", text="done")])
        return await mcp_http.answer(state, server, name, work)

    async def main():
        web = uvicorn.Server(uvicorn.Config(mcp_http.application(server, TOKEN, lambda: True, ("127.0.0.1",), state=state),
                                            host="127.0.0.1", port=0, log_level="error"))
        serving = asyncio.create_task(web.serve())
        while not web.started:
            await asyncio.sleep(0.01)
        port = web.servers[0].sockets[0].getsockname()[1]
        good = {"Authorization": f"Bearer {TOKEN}"}
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            async def ask(accept="application/json, text/event-stream", **meta):
                return await client.post("/mcp", headers={**good, "Accept": accept}, json={
                    "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "work", "arguments": {}, **meta}})
            plain, told = await ask(), await ask(_meta={"progressToken": "p"})
            health = await client.get("/v1/health", headers=good)
            closed = [(await client.get("/v1/health", headers=headers)).status_code
                      for headers in ({}, {"Authorization": "Bearer wrong"})]
            long = await client.post("/mcp", headers={**good, "Accept": "application/json"}, content=b"x" * (mcp_http.MAX_BODY + 1))
            open_ = await client.get("/healthz")
            # A newer client first tries its own version, and then goes back to one that is known here.
            counted = [state.refusals]
            for headers, body in (({"MCP-Protocol-Version": "2999-01-01"}, b'{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}'), ({}, b"{")):
                reply = await client.post("/mcp", content=body, headers={
                    **good, "Content-Type": "application/json", "Accept": "application/json, text/event-stream", **headers})
                assert reply.status_code == 400 and ("Unsupported protocol version" in reply.text) == bool(headers)
                counted.append(state.refusals - counted[0])
        web.should_exit = True
        await serving
        return plain, told, health, closed, long, open_, counted[1:]

    plain, told, health, closed, long, open_, counted = asyncio.run(asyncio.wait_for(main(), 20))
    assert plain.json()["result"]["content"][0]["text"] == "done"
    messages = [json.loads(line[6:]) for line in told.text.splitlines() if line.startswith("data: {")]
    assert messages[0]["method"] == "notifications/progress" and messages[0]["params"]["progressToken"] == "p"
    assert messages[0]["params"]["message"] == "Reading: 1 of 2 (50%)" and messages[0]["params"]["progress"] > 0
    assert messages[-1]["id"] == 7 and messages[-1]["result"]["content"][0]["text"] == "done"
    health = answers.check(health.json())
    assert (health["status"], health["data"]["calls"]["ok"], health["data"]["server"]) == ("ok", 2, "spt-test")
    assert closed == [401, 401] and long.status_code == 413
    assert counted == [0, 1]
    # Without the token nobody learns more than this.
    assert open_.json() == {"status": "ok"}


def test_what_a_library_logs_loses_its_text_and_cannot_flood_the_log(monkeypatch, capsys):
    monkeypatch.setenv("LOG_FORMAT", "json")
    root = logging.getLogger()
    before = root.handlers[:], root.level
    try:
        server_state.Libraries().install()
        for _ in range(1000):
            logging.warning("Failed to validate request: input_value='TOP SECRET /home/x'")
        try:
            open("/nonexistent/private")
        except OSError as exc:
            logging.getLogger("other").error(exc)
    finally:
        root.handlers[:], root.level = before
    first, second = map(json.loads, lines(capsys))
    assert (first["event"], first["level"], first["count"], first["source"]) == ("library", "warn", 1, "root")
    assert second["level"] == "error" and "like this: other, FileNotFoundError (No such file or directory). " in second["message"]
    assert "SECRET" not in str(first) and "private" not in str(second)


def test_a_failure_says_where_but_not_what_was_asked():
    try:
        mcp_http.read_token("/nonexistent/private")
    except OSError as exc:
        assert re.fullmatch(r"FileNotFoundError \(No such file or directory\) at mcp_http\.py:\d+", server_state.failure(exc))


def test_a_client_that_leaves_before_its_turn_is_gone_at_once(capsys):
    state, release, ran = server_state.State("spt-test", "1"), threading.Event(), []

    async def main():
        queue = mcp_http.Queue(1, 5, 60)

        async def call(number, gone):
            mcp_http.GONE.set(gone)
            return await mcp_http.answer(state, None, "search_source", lambda: queue.run(lambda: ran.append(number) or release.wait(10)))
        gone = [asyncio.Event() for _ in range(3)]
        calls = [asyncio.create_task(call(number, event)) for number, event in enumerate(gone)]
        await asyncio.sleep(0.05)
        gone[0].set(), gone[1].set()   # The first one runs already, so it goes on.
        await asyncio.sleep(0.05)
        health = await state.health()
        assert (health["running"], health["waiting"], health["calls"]["codes"]) == (1, 1, {"CLIENT_LEFT": 1})
        release.set()
        first, second, third = await asyncio.gather(*calls, return_exceptions=True)
        assert first and third and isinstance(second, server_state.Left) and ran == [0, 2]
    asyncio.run(main())


def test_a_stuck_server_still_says_that_its_details_are_missing(monkeypatch):
    monkeypatch.setattr(server_state, "DETAIL_SECONDS", 0.01)

    async def main():
        state = server_state.State("spt-test", "1", lambda: asyncio.sleep(0.1))
        state.healthy = lambda: False
        return server_state.shown(await state.health())
    reply = answers.check(asyncio.run(main()))
    assert (reply["data"]["state"], reply["status"], reply["gaps"][0]["code"]) == ("stuck", "partial", "DETAILS_LATE")


def test_a_late_word_of_the_server_is_used_the_next_time(monkeypatch):
    monkeypatch.setattr(server_state, "DETAIL_SECONDS", 0.05)
    monkeypatch.setattr(server_state, "KEEP_SECONDS", 0)

    async def slow():
        await asyncio.sleep(0.1)
        return {"state": "ready", "problem": None}

    async def main():
        state = server_state.State("spt-test", "1", slow)
        first = await state.health()
        await asyncio.sleep(0.1)
        return first, (await state.health())
    first, after = asyncio.run(main())
    assert first["problem"]["code"] == "DETAILS_LATE" and after["state"] == "ready" and "seconds_old" in after["details"]
    told = [answers.check(server_state.shown(health)) for health in (first, after)]
    assert [(reply["status"], reply["gaps"][0]["code"]) for reply in told] == [("partial", "DETAILS_LATE"), ("partial", "DETAILS_OLD")]


def test_a_look_that_hangs_or_fails_does_not_stay(monkeypatch):
    release, results = threading.Event(), [OSError(5, "/home/private"), ["projects"]]

    def look():
        release.wait(10)
        result = results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    async def main():
        folder = server_state.Look(look)
        assert 0 < await folder.ask(0.02) < await folder.ask(0.02) and folder.result is None
        release.set()
        assert await folder.ask(5) == 0 and isinstance(folder.result, OSError)
        # A result that comes after nobody waits any more is there the next time.
        assert await folder.ask(5) == 0 and folder.result == ["projects"]
        assert await folder.ask(5, keep=60) == 0 and folder.result == ["projects"]
    asyncio.run(main())


@pytest.mark.parametrize("exc", [OSError("text", "x"), OSError(1 << 70, "x"), OSError([1], "x"), socket.gaierror(-2, "host.private"), ValueError("private")])
def test_any_failure_can_be_named(exc):
    assert server_state.failure(exc) == type(exc).__name__


def test_a_client_that_leaves_in_the_middle_of_its_request_is_no_refusal():
    async def main(messages):
        async def receive():
            return messages.pop(0)
        return await mcp_http._body(receive)
    part = {"type": "http.request", "body": b"x", "more_body": True}
    assert asyncio.run(main([part, {"type": "http.disconnect"}])) is False
    assert asyncio.run(main([{"type": "http.request"}])) == b""
    assert asyncio.run(main([dict(part, body=b"x" * (1 << 20)), part])) is None
