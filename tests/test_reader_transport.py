"""Offline controls for mounted settings, bounded discovery and session shutdown."""

import asyncio
import json
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

import answers
from commands.ghidra_reader import config, local_project, responses, service, transport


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
    assert [part for part in server if part not in local] == ["-Duser.name=viewer",
                                                              f"-Dghidra.cacerts={tmp_path / 'ca.crt'}"]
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


def test_a_password_that_others_can_read_is_refused(tmp_path):
    """And settings that others can change, because they could have the password sent to a server of their own."""
    settings(tmp_path)
    for folder, name, mode, fine in ((0o755, "password", 0o600, True), (0o755, "password", 0o604, False),
                                     (0o755, "password", 0o640, False), (0o700, "password", 0o644, True),
                                     (0o755, "server.json", 0o644, True), (0o755, "server.json", 0o664, False),
                                     (0o755, "ca.crt", 0o646, False), (0o777, "password", 0o600, False)):
        for each in config.FILES:
            (tmp_path / each).chmod(mode if each == name else 0o600)
        tmp_path.chmod(folder)
        if fine:
            assert config.load(tmp_path).username == "viewer", (folder, name, mode)
        else:
            with pytest.raises(config.ReaderError, match="^PASSWORD_EXPOSED$"):
                config.load(tmp_path)
    tmp_path.chmod(0o700)


def test_a_login_is_stored_only_when_it_is_valid(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOGIN_GROUP", os.getegid())
    server = json.dumps(dict(id="example", host="example.invalid", port=13100, username="viewer"))
    config.store(json.dumps({"server.json": server, "password": "first", "ca.crt": "example"}), tmp_path)
    assert config.load(tmp_path).password == "first" and config.load(tmp_path).ca
    assert {(path.name, path.stat().st_mode & 0o777) for path in tmp_path.iterdir()} == {(name, 0o440) for name in config.FILES}
    for bad in ({"server.json": server, "password": "two\nlines", "ca.crt": None}, {"server.json": "{}", "password": "x", "ca.crt": None},
                {"server.json": server, "password": None, "ca.crt": None}, {"password": "x"}, []):
        with pytest.raises(config.ReaderError, match="^CONFIG_INVALID$"):
            config.store(json.dumps(bad), tmp_path)
    assert config.load(tmp_path).password == "first"
    # A login without a certificate leaves none of the old one behind.
    config.store(json.dumps({"server.json": server, "password": "second", "ca.crt": None}), tmp_path)
    assert config.load(tmp_path).password == "second" and config.load(tmp_path).ca is None


def test_an_address_is_used_only_while_nothing_else_knows_the_name(tmp_path, monkeypatch):
    settings(tmp_path)
    file = tmp_path / "server.json"
    data = dict(id="example", host="example.invalid", port=13100, username="viewer")
    for address, fine in (("192.0.2.7", True), ("192.0.2.300", False), ("other.invalid", False), (None, False), ("::1", False)):
        file.write_text(json.dumps(data | {"address": address}))
        if fine:
            assert config.load(tmp_path).address == address
        else:
            with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
                config.load(tmp_path)
    for host, fine in (("example.invalid.", True), ("build_server.invalid", False), (".", False), ("example.invalid..", False)):
        file.write_text(json.dumps(data | {"host": host}))
        if fine:
            assert config.load(tmp_path).host == host
        else:
            with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
                config.load(tmp_path)
    file.write_text(json.dumps(data | {"address": "192.0.2.7"}))
    monkeypatch.setattr(config.tempfile, "gettempdir", lambda: str(tmp_path))
    known = []

    def lookup(host, *_):
        assert host == "example.invalid"
        if not known:
            raise OSError
        return known

    monkeypatch.setattr(config.socket, "getaddrinfo", lookup)
    (_, names, _) = config.load(tmp_path).java()
    written = Path(names.removeprefix("-Djdk.net.hosts.file=")).read_text(encoding="ascii").splitlines()
    assert written[0].startswith("127.0.0.1 localhost ") and written[1:] == ["192.0.2.7 example.invalid"]
    known.append("found")
    assert len(config.load(tmp_path).java()) == 2


def test_the_certificate_is_optional_but_never_ignored(tmp_path):
    settings(tmp_path)
    ca = tmp_path / "ca.crt"
    ca.unlink()
    s = config.load(tmp_path)
    # Ghidra then trusts what the image trusts. There is no option that turns the check off.
    assert s.ca is None and s.java() == ["-Duser.name=viewer"]
    ca.symlink_to(tmp_path / "missing")
    with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
        config.load(tmp_path)
    ca.unlink()
    ca.write_text("")
    with pytest.raises(config.ReaderError, match="CONFIG_INVALID"):
        config.load(tmp_path)


@pytest.mark.parametrize("chunks,code", [
    ([b"ERROR Server access denied (example.invalid:13100). (RepositoryServerAdapter)\n"], "LOGIN_REFUSED"),
    ([b"INFO  x\n(certificate_unknown) Server authentic", b"ation failed: unable to find\n"],
     "CERTIFICATE_NOT_TRUSTED"),
    # Ghidra 12.0.4, which somebody put into the image, with a server that made its own certificate.
    ([b"ERROR An error occurred while connecting to the server (example.invalid:13100).\n(certificate_unk",
      b"nown) No name matching example.invalid found (RepositoryServerAdapter)\n"], "CERTIFICATE_NOT_TRUSTED"),
    ([b"x" * 70000, b"ERROR Server Not Found (example.invalid).\n", b"Server access denied (\n"],
     "SERVER_NOT_FOUND"),
    ([b"ERROR An error occurred while connecting to the server (example.invalid:13100).\n",
      b"Incompatible Ghidra Server - detected interface version 9.0.\n"], "SERVER_VERSION_UNSUPPORTED"),
])
def test_a_failed_login_says_why(tmp_path, chunks, code):
    async def run():
        stream = asyncio.StreamReader()
        login = transport.LoginWatch()
        client = AsyncMock()
        client.call_tool.side_effect = [
            SimpleNamespace(content=[SimpleNamespace(type="text", text='{"connected": false}')], isError=False),
            SimpleNamespace(content=[SimpleNamespace(type="text", text="Not connected")], isError=True)]
        upstream = transport.Upstream(client, settings(tmp_path), login=login)
        pump = asyncio.create_task(login.pump(stream, None))

        async def later():
            # The output can come after the reply.
            for chunk in chunks:
                await asyncio.sleep(0.01)
                stream.feed_data(chunk)
            stream.feed_eof()

        _, result = await asyncio.gather(later(), upstream.connect(), return_exceptions=True)
        await pump
        assert isinstance(result, config.ReaderError) and str(result) == code

    asyncio.run(run())


def test_an_unknown_login_failure_keeps_its_general_code(monkeypatch):
    async def run():
        login = transport.LoginWatch()
        stream = asyncio.StreamReader()
        stream.feed_data(b"ERROR Something new\n")
        stream.feed_eof()
        await login.pump(stream, None)
        monkeypatch.setattr(login.found, "wait", AsyncMock(side_effect=TimeoutError))
        return await login.why()

    assert asyncio.run(run()) == "CONNECTION_FAILED"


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
    child = SimpleNamespace(returncode=None, stdout=SimpleNamespace(read=AsyncMock(return_value=b"")), terminate=lambda: stopped.append("terminate"),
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
        with pytest.raises(config.ReaderError, match="INVALID_ARGUMENTS"):
            asyncio.run(service.run(None, args))


def test_a_program_too_large_for_the_listing_is_sent_to_the_full_export(capsys):
    assert service.report_failure("export", "EXPORT_LIMIT") == 1
    assert json.loads(capsys.readouterr().out)["error"] == {
        "code": "EXPORT_LIMIT",
        "message": "This export takes fewer than 50,000 functions and 256 MiB. "
                   "export-verbose exports the same saved program in full, without these limits.", "retry": "no"}
    service.report_failure("export", "CONFIG_INVALID")
    failure = answers.check(json.loads(capsys.readouterr().out))
    assert failure["data_schema"] == "spt.function-export/1" and failure["error"] == {
        "code": "CONFIG_INVALID", "message": responses.MESSAGES["CONFIG_INVALID"], "retry": "no"}


def test_diagnostic_output(capsys):
    assert service.error_code(RuntimeError("internal message")) == "SESSION_FAILED"
    assert service.error_code(TimeoutError()) == "TIMEOUT"
    assert service.report_failure("mcp", "CONFIG_INVALID") == 1
    log = capsys.readouterr()
    assert not log.out and json.loads(log.err)["error"]["code"] == "CONFIG_INVALID"
    assert service.report_failure("read", "SESSION_FAILED") == 1
    failure = json.loads(capsys.readouterr().out)
    assert answers.check(failure)["data_schema"] == "spt.ghidra-functions/1" and failure["data"] is None
    assert failure["error"] == {"code": "SESSION_FAILED", "message": responses.MESSAGES["SESSION_FAILED"], "retry": "same"}


def test_a_killed_upstream_asks_nothing_more():
    """A bridge that hangs would otherwise hold up each step of the end of a session for a minute."""
    class Client:
        async def call_tool(self, name, arguments):
            raise AssertionError(name)

    upstream = transport.Upstream(Client(), None)
    upstream.kill()
    with pytest.raises(ConnectionResetError):
        asyncio.run(upstream.call("close_project"))
