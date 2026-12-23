"""Offline controls for mounted settings, bounded discovery and session shutdown."""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from commands.ghidra_reader import config, local_project, service, transport


def settings(path, **overrides):
    value = dict(id="example", host="example.invalid", port=13100, username="viewer")
    value.update(overrides)
    (path / "server.json").write_text(json.dumps(value))
    (path / "password").write_text("example line with spaces \n")
    (path / "ca.crt").write_text("example")
    return config.load(path)


def test_restricted_child_environment(tmp_path, monkeypatch):
    s = settings(tmp_path, host="192.0.2.10")
    assert s.password.endswith(" ") and s.password not in repr(s)
    monkeypatch.setenv("UNRELATED_VALUE", "parent")
    monkeypatch.setattr(transport.runtime, "classpath", lambda: "example")
    command, env = transport._command(s, tmp_path, "test", 20000)
    assert s.password not in " ".join(command)
    assert "UNRELATED_VALUE" not in env and "UNRELATED_VALUE" not in transport._environment(tmp_path)
    assert s.password not in transport._environment(tmp_path).values()
    assert env["GHIDRA_SERVER_PASSWORD"] == s.password
    assert env["GHIDRA_MCP_ALLOW_SCRIPTS"] == "false"
    assert command[-4:] == ["--bind", "127.0.0.1", "--port", "20000"]
    assert "-Djava.awt.headless=true" in command
    assert transport.Upstream(None, s).project_url("Winter Sun") == "ghidra://192.0.2.10:13100/Winter%20Sun"


# An extra variable can change what upstream does. One of them makes a read take a checkout on the server.
BACKEND = {"HOME", "TMPDIR", "JAVA_HOME", "PATH", "LANG", "NO_PROXY", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE",
           "GHIDRA_MCP_AUTH_TOKEN", "GHIDRA_MCP_ALLOW_SCRIPTS", "GHIDRA_MCP_BIND_ADDRESS"}
SERVER = {"GHIDRA_SERVER_HOST", "GHIDRA_SERVER_PORT", "GHIDRA_SERVER_USER", "GHIDRA_SERVER_PASSWORD",
          "GHIDRA_MCP_SHARED_PROJECT_DIR"}


def test_the_backend_gets_exactly_these_variables(tmp_path, monkeypatch):
    monkeypatch.setattr(transport.runtime, "classpath", lambda: "example")
    server, env = transport._command(settings(tmp_path), tmp_path, "test", 20000)
    assert set(env) == BACKEND | SERVER
    local, env = transport._command(local_project.Project("work", tmp_path, "0" * 64), tmp_path, "test", 20000)
    assert set(env) == BACKEND
    # A local backend also has no option that belongs to a server, and is otherwise started the same way.
    assert [part for part in server if part not in local] == [f"-Dghidra.cacerts={tmp_path / 'ca.crt'}"]
    assert [part for part in local if part not in server] == []


@pytest.mark.parametrize("change", [
    {"host": "192.0.2.300"}, {"host": "example.invalid/path"}, {"host": "name:2"},
    {"port": 65534}, {"port": True}, {"id": "a/b"}, {"username": " "}, {"unknown": 1},
])
def test_bad_settings(tmp_path, change):
    with pytest.raises(config.ReaderError, match="^CONFIG_INVALID$"):
        settings(tmp_path, **change)


def test_no_linked_or_multiline_credential(tmp_path):
    settings(tmp_path)
    path = tmp_path / "password"
    path.write_text("first\nsecond\n")
    with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
        config.load(tmp_path)
    path.unlink()
    path.symlink_to(tmp_path / "ca.crt")
    with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
        config.load(tmp_path)


def test_advertised_parameters_and_cursors():
    async def run(fault):
        tools = [SimpleNamespace(name=name, inputSchema={"properties": dict.fromkeys(keys)})
                 for name, keys in transport.ROUTES.items()]
        if fault == "removed":
            tools.pop()
        if fault == "renamed":
            tools[-1].inputSchema["properties"].pop("program")
        if fault == "extra":
            tools[-1].inputSchema["required"] = ["new_argument"]
        if fault == "duplicate":
            tools.append(tools[0])
        client = AsyncMock()
        client.list_tools.side_effect = [
            SimpleNamespace(tools=tools[:3], nextCursor="more"),
            SimpleNamespace(tools=tools[3:], nextCursor="more" if fault == "loop" else None),
        ]
        upstream = transport.Upstream(client, None)
        await upstream.discover()
        client.list_tools.assert_awaited_with(cursor="more")
        for name, args in [("unlisted", {}), ("open_program", {"path": "/x"}), ("server_connect", {"user": "a"})]:
            with pytest.raises(config.ReaderError):
                await upstream.call(name, **args)
        client.call_tool.assert_not_awaited()

    asyncio.run(run(None))
    for fault in ("removed", "renamed", "extra", "duplicate", "loop"):
        with pytest.raises(config.ReaderError, match="BRIDGE_INCOMPATIBLE"):
            asyncio.run(run(fault))


def test_foreign_session_and_wrong_account(tmp_path):
    s = settings(tmp_path)
    for replies in [[{"connected": True}],
                    [{"connected": False}, {"status": "connected", "host": s.host, "port": s.port, "user": "else"}]]:
        upstream = transport.Upstream(None, s)
        upstream.call = AsyncMock(side_effect=replies)
        with pytest.raises(config.ReaderError):
            asyncio.run(upstream.connect())


def test_stop_backend_on_cancel(tmp_path, monkeypatch):
    s = settings(tmp_path)
    monkeypatch.setattr(transport.runtime, "classpath", lambda: "example")
    stopped = []
    child = SimpleNamespace(returncode=None, terminate=lambda: stopped.append("terminate"),
                            kill=lambda: stopped.append("kill"), wait=AsyncMock(side_effect=[TimeoutError, 0]))
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(return_value=child))
    stream = SimpleNamespace(close=lambda: None, wait_closed=AsyncMock())
    monkeypatch.setattr(asyncio, "open_connection", AsyncMock(return_value=(None, stream)))

    async def cancel():
        async with transport._backend(s, tmp_path, "test"):
            raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancel())
    assert stopped == ["terminate", "kill"]


def test_cli_checks_page_before_starting(monkeypatch):
    monkeypatch.setattr(config, "load", lambda: pytest.fail("unexpected startup"))
    for start, count in ((-1, 1), (0, 0), (0, 21)):
        args = SimpleNamespace(task="read", repository="Weather", path="/v1/gauge", revision=1,
                               offset=start, limit=count)
        with pytest.raises(config.ReaderError, match="INVALID_ARGUMENT"):
            asyncio.run(service.run(None, args))


def test_diagnostic_output(capsys):
    assert service.error_code(RuntimeError("internal message")) == "SESSION_FAILED"
    assert service.error_code(TimeoutError()) == "TIMEOUT"
    assert service.report_failure("mcp", "CONFIG_INVALID") == 1
    log = capsys.readouterr()
    assert not log.out and json.loads(log.err)["error"]["code"] == "CONFIG_INVALID"
    assert service.report_failure("read", "SESSION_FAILED") == 1
    failure = json.loads(capsys.readouterr().out)
    assert failure["tool"] == "functions" and failure["records"] == [] and failure["page"] is None
