"""The opt-in private log for raw backend and bridge output. No JDK, bridge or server needed."""

import argparse
import asyncio
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from commands.ghidra_reader import config, responses, service, snapshot, transport
from test_reader_transport import settings


CANARY = b"canary-stderr-9c1e"


def feed(*chunks):
    stream = asyncio.StreamReader()
    for chunk in chunks:
        stream.feed_data(chunk)
    stream.feed_eof()
    return stream


def test_new_private_bounded_file(tmp_path, monkeypatch):
    path = tmp_path / "backend.log"
    monkeypatch.setattr(transport.PrivateLog, "MAX_BYTES", 60)

    async def run():
        log = transport.PrivateLog(path)
        await log.pump("backend-err", feed(b"first line\nsecond ", b"half\n" + CANARY + b"\n", b"x" * 100))
        log.close()

    asyncio.run(run())
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = path.read_bytes()
    assert data.startswith(b"backend-err: first line\nbackend-err: second half\n")
    assert len(data.split(b"\nspt:")[0]) == 60
    assert data.endswith(b"bytes not kept, the log reached its limit\n")
    # Never replace or follow an existing entry, and fail with a reader code.
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):
        transport.PrivateLog(path)
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):
        transport.PrivateLog(tmp_path / "link")
    assert not (tmp_path / "elsewhere").exists()
    with pytest.raises(config.ReaderError, match="OUTPUT_UNWRITABLE"):
        transport.PrivateLog(tmp_path / "missing" / "backend.log")


def test_a_failed_write_still_drains_the_pipe(tmp_path):
    class Full:
        """A disk that is full after the log was opened."""

        def write(self, data):
            raise OSError(28, "No space left on device")

        def close(self):
            pass

    log = transport.PrivateLog(tmp_path / "backend.log")
    log.file.close()
    log.file = Full()

    async def run():
        stream = asyncio.StreamReader()
        pump = asyncio.create_task(log.pump("backend-out", stream))
        stream.feed_data(b"first line\n")
        await asyncio.sleep(0.05)
        # The first write failed. The pump must still read what follows, or
        # the backend blocks once its pipe is full.
        for _ in range(4):
            stream.feed_data(b"x" * 50000 + b"\n")
            await asyncio.sleep(0)
        stream.feed_eof()
        await asyncio.wait_for(pump, timeout=5)
        assert stream.at_eof()

    asyncio.run(run())
    assert log.broken and log.written == 0
    assert log.dropped >= len(b"first line\n") + 4 * 50001
    log.close()


def test_backend_output_goes_to_the_log_only_when_asked(tmp_path, monkeypatch):
    s = settings(tmp_path)
    monkeypatch.setattr(transport.runtime, "classpath", lambda: "example")
    launched = []

    async def launch(*command, **options):
        launched.append(options)
        return SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0),
                               stdout=feed(b"started\n"),
                               stderr=feed(CANARY + b" at /private/path\n") if options["stderr"] == asyncio.subprocess.PIPE else None)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    monkeypatch.setattr(transport, "_ready", AsyncMock())
    path = tmp_path / "backend.log"

    async def run(log):
        home = tmp_path / str(len(launched))
        home.mkdir()
        async with transport._backend(s, home, "test", log):
            pass

    asyncio.run(run(None))
    # Without a log, the output is only searched for the reason of a failed login. Nothing is written.
    assert launched[0]["stdout"] == asyncio.subprocess.PIPE and launched[0]["stderr"] == asyncio.subprocess.DEVNULL
    assert not path.exists()
    log = transport.PrivateLog(path)
    asyncio.run(run(log))
    log.close()
    assert launched[1]["stdout"] == launched[1]["stderr"] == asyncio.subprocess.PIPE
    lines = sorted(path.read_bytes().splitlines())
    assert lines == [b"backend-err: " + CANARY + b" at /private/path", b"backend-out: started"]


def test_bridge_stderr_reaches_the_log_through_a_pipe(tmp_path):
    path = tmp_path / "bridge.log"

    async def run():
        log = transport.PrivateLog(path)
        async with transport._bridge_errors(log) as errors:
            child = await asyncio.create_subprocess_exec(
                sys.executable, "-c", "import sys; sys.stderr.write('bridge said hello\\n')",
                stderr=errors)
            await child.wait()
        log.close()
        async with transport._bridge_errors(None) as errors:
            assert errors.name == os.devnull

    asyncio.run(run())
    assert path.read_bytes() == b"bridge-err: bridge said hello\n"


def parser():
    cli = argparse.ArgumentParser()
    service.arguments(cli.add_subparsers(dest="task"))
    return cli


def test_option_is_off_by_default_and_keeps_old_abbreviations():
    cli = parser()
    for request in (["mcp"], ["repositories"], ["browse", "--repository", "W"],
                    ["read", "--repository", "W", "--path", "/a", "--revision", "1"]):
        assert cli.parse_args(request).backend_log is None
        assert cli.parse_args(request + ["--backend-log", "/artifacts/raw"]).backend_log == Path("/artifacts/raw")
    # Abbreviations that worked before still pick the same options.
    args = cli.parse_args(["read", "--rep", "W", "--p", "/a", "--rev", "1", "--o", "2", "--l", "3"])
    assert (args.repository, args.path, args.revision, args.offset, args.limit) == ("W", "/a", 1, 2, 3)
    with pytest.raises(SystemExit):
        cli.parse_args(["mcp", "--backend-log", "/artifacts/a", "--backend-log", "/artifacts/b"])


def test_log_needs_a_new_artifact_path_apart_from_the_export(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    monkeypatch.setattr(service, "run", lambda *a, **k: pytest.fail("unexpected session"))
    monkeypatch.setattr(service.logging, "disable", lambda level: None)
    (tmp_path / "taken").touch()
    for path, code in ((Path("/tmp/raw"), "INVALID_DESTINATION"), (tmp_path / "taken", "TARGET_EXISTS")):
        args = SimpleNamespace(task="mcp", backend_log=path)
        with pytest.raises(config.ReaderError, match=code):
            service.execute(tmp_path, args)
    args = SimpleNamespace(task="export", backend_log=tmp_path / "same", output=tmp_path / "same",
                           repository="Weather", path="/a", revision=1)
    with pytest.raises(config.ReaderError, match="INVALID_DESTINATION"):
        service.execute(tmp_path, args)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["taken"]


def test_log_is_closed_after_a_failed_session(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "load", lambda: SimpleNamespace(id="example"))
    seen = []

    def connected(settings, home, log=None):
        seen.append(log)
        raise config.ReaderError("BACKEND_FAILED")

    monkeypatch.setattr(service.transport, "connected", connected)
    args = SimpleNamespace(task="repositories", backend_log=tmp_path / "raw")
    with pytest.raises(config.ReaderError, match="BACKEND_FAILED"):
        asyncio.run(service.run(tmp_path, args))
    assert isinstance(seen[0], transport.PrivateLog) and seen[0].file.closed
    assert (tmp_path / "raw").read_bytes() == b""
    # A log that cannot be opened fails with a reader code before any connection.
    seen.clear()
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):
        asyncio.run(service.run(tmp_path, args))
    assert seen == []


def test_cli_read_keeps_the_reason_of_a_failed_open():
    class Reader:
        async def dispatch(self, tool, arguments):
            return responses.response("open_program", error="UPSTREAM_FAILED", reason="mcp_tool_error",
                                      session="open")

    args = SimpleNamespace(repository="Weather", path="/a", revision=1, offset=0, limit=10)
    result = asyncio.run(service.read_page(Reader(), args))
    assert result["status"] == "error" and result["tool"] == "functions"
    assert result["error"] == {"code": "UPSTREAM_FAILED", "reason": "mcp_tool_error", "session": "open"}
    responses.validate_result("functions", result)
