"""How long the reader waits for Ghidra: as long as anything works, and no longer."""

import asyncio
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from commands import server_state
from commands.ghidra_reader import bridge, transport, waiting


class Moves:
    """An Activity that says when something moved, and how many bytes came."""

    def __init__(self, moves, megabytes=0):
        self.moves, self.bytes, self.more = iter(moves), 0, megabytes * 1_000_000

    def moved(self):
        self.bytes += self.more
        return next(self.moves, False)


async def answer(seconds, value="answer"):
    await asyncio.sleep(seconds)
    return value


def waited(monkeypatch, work, moves=(), quiet=0.05, text=None, megabytes=0):
    monkeypatch.setattr(waiting, "LOOK_SECONDS", 0.02)
    monkeypatch.setattr(waiting, "Activity", lambda: Moves(moves, megabytes))
    return asyncio.run(waiting.wait(work, quiet, text))


def test_a_call_may_take_as_long_as_something_works(monkeypatch):
    assert waited(monkeypatch, answer(0.4), [True] * 100) == "answer"


def test_a_quiet_call_ends_and_is_cancelled(monkeypatch):
    seen = []

    async def never():
        try:
            await asyncio.sleep(60)
        finally:
            seen.append("cancelled")
    began = time.monotonic()
    with pytest.raises(TimeoutError):
        waited(monkeypatch, never(), [True, True])
    assert seen == ["cancelled"] and time.monotonic() - began < 5


def test_the_error_of_a_call_comes_through(monkeypatch):
    async def fails():
        raise ConnectionResetError
    with pytest.raises(ConnectionResetError):
        waited(monkeypatch, fails())


def test_a_cancelled_wait_cancels_the_call(monkeypatch):
    seen = []

    async def never():
        try:
            await asyncio.sleep(60)
        finally:
            seen.append("cancelled")

    async def run():
        task = asyncio.create_task(waiting.wait(never(), 60))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(run())
    assert seen == ["cancelled"]


def test_the_client_hears_how_much_came_and_the_server_does_not_count_as_stuck(monkeypatch):
    steps, alive = [], []
    monkeypatch.setattr(server_state, "step", lambda text, done=None: steps.append((text, done)))
    monkeypatch.setattr(server_state, "alive", lambda: alive.append(1))
    waited(monkeypatch, answer(0.2), [True] * 100, text="Opening", megabytes=1)
    assert len(alive) == 1 and steps[:2] == [("Opening. Megabytes received", 2), ("Opening. Megabytes received", 3)]


def test_only_programs_that_this_one_started_count():
    with subprocess.Popen([sys.executable, "-c", "while True: pass"]) as child:
        try:
            activity = waiting.Activity()
            time.sleep(0.5)
            assert child.pid in activity.processes and activity.moved()
        finally:
            child.kill()
    assert 1 not in activity.processes


def test_the_bridge_gets_no_time_limit_of_its_own(monkeypatch):
    dispatch = SimpleNamespace(ENDPOINT_TIMEOUTS={"get_functions": 75, "default": 30})
    package = SimpleNamespace(cli=SimpleNamespace(main=lambda: 0), dispatch=dispatch)
    monkeypatch.setitem(sys.modules, "bridge_mcp_ghidra", package)
    monkeypatch.setattr(sys, "argv", ["x", "--transport", "stdio"])
    assert bridge.main() == 0 and set(dispatch.ENDPOINT_TIMEOUTS.values()) == {bridge.SECONDS}
    assert sys.argv == ["bridge-mcp-ghidra", "--transport", "stdio"]


def test_ghidras_own_steps_reach_the_client_that_waits(monkeypatch, tmp_path):
    told, logged = [], []
    monkeypatch.setattr(waiting, "LOOK_SECONDS", 0.01)
    monkeypatch.setattr(waiting.Activity, "moved", lambda self: True)
    monkeypatch.setattr(server_state, "step", lambda text, done=None: told.append((text, done)))
    monkeypatch.setattr(server_state, "log", lambda level, text, event: logged.append((level, event)))

    async def run():
        login, stream = transport.LoginWatch(), asyncio.StreamReader()
        pump = asyncio.create_task(login.pump(stream, None))

        class Bridge:
            async def call_tool(self, name, arguments):
                for line in (b"INFO  Upgrading Symbol Table... (ConsoleTaskMonitor)  \n",
                             b"INFO  Performing Re-Dis",
                             b"assembly... (ConsoleTaskMonitor)  \nINFO  Opening secret... (ConsoleTaskMonitor)  \n",
                             b"INFO  Disassembled  128 K (ConsoleTaskMonitor)  \n"):
                    stream.feed_data(line)
                    await asyncio.sleep(0.05)
                return name

        upstream = transport.Upstream(Bridge(), None, login=login)
        server_state.CURRENT.set(server_state.Work("open_program"))
        assert await upstream._answer("open_program", {}) == "open_program"
        stream.feed_eof()
        await pump

    asyncio.run(run())
    why = "Ghidra converts the program, which an older version saved. "
    assert [told for told in dict.fromkeys(told) if told[0].startswith(why)] == [
        (why + "Upgrading Symbol Table", None), (why + "Performing Re-Disassembly", None),
        (why + "Performing Re-Disassembly, instructions", 128000)]
    assert logged == [("info", "converting")]


def test_a_long_reply_is_joined_once_and_not_for_each_piece():
    class Pipe:
        async def __aiter__(self):
            for piece in (b'{"a": 1}\n{"b"', b": ", "\u00e9".encode()[:1], "\u00e9".encode()[1:] + b"}\n", b"rest"):
                yield piece

    async def run():
        return [text async for text in transport.Lines(Pipe(), encoding="utf-8", errors="strict")]

    assert asyncio.run(run()) == ['{"a": 1}\n', '{"b": \u00e9}\n', "rest"]
