"""Exercise guardrails for local-only headless and bridge modes."""

import json
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import answers
import pytest

from commands.ghidra_reader import __main__ as cli
from commands.ghidra_reader import local_mcp


@pytest.mark.parametrize("var", [
    "GHIDRA_SERVER_HOST",
    "GHIDRA_SERVER_PORT",
    "GHIDRA_SERVER_USER",
    "GHIDRA_SERVER_PASSWORD",
    "SPT_GHIDRA_CONFIG",
    "SPT_GHIDRA_SERVER_CONFIG",
])
def test_refuses_server_env(tmp_path, monkeypatch, var):
    project = tmp_path / "proj"
    project.mkdir()
    monkeypatch.setenv(var, "configured")
    with pytest.raises(local_mcp.LocalMcpError) as exc:
        local_mcp.ensure_no_server_env()
    assert exc.value.code == "SERVER_WRITE_FORBIDDEN"


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8089",
    "http://localhost:8089",
    "http://[::1]:8089",
    "https://127.0.0.1:8443",
])
def test_accepts_loopback_urls(url):
    assert local_mcp.validate_loopback_url(url) == url


@pytest.mark.parametrize("url", [
    "http://10.0.0.5:8089",
    "http://ghidra.internal:8089",
    "http://user:pass@127.0.0.1:8089",
    "file:///tmp/project",
    "ftp://127.0.0.1:21",
    "http://127.0.0.1:99999",
])
def test_rejects_non_loopback_or_unsafe_urls(url):
    with pytest.raises(local_mcp.LocalMcpError) as exc:
        local_mcp.validate_loopback_url(url)
    assert exc.value.code == "LOCAL_ENDPOINT_ONLY"


def test_headless_guardrails_and_token_generation(tmp_path, monkeypatch):
    for var in ("GHIDRA_SERVER_HOST", "GHIDRA_SERVER_PORT", "GHIDRA_SERVER_USER",
                "GHIDRA_SERVER_PASSWORD", "SPT_GHIDRA_CONFIG", "SPT_GHIDRA_SERVER_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("GHIDRA_MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setattr(local_mcp.runtime, "classpath", lambda: "/opt/reader-extension.jar")

    project = tmp_path / "proj"
    project.mkdir()
    captured = {}

    def fake_popen(command, **options):
        captured["command"] = command
        captured["env"] = options["env"]
        proc = MagicMock()
        proc.poll.return_value = 0
        proc.wait.return_value = 0
        return proc

    monkeypatch.setattr(local_mcp.subprocess, "Popen", fake_popen)

    args = SimpleNamespace(
        task="headless",
        project_dir=project,
        bind="127.0.0.1",
        allow_non_loopback=False,
        port=8089,
        auth_token_file=None,
        write_token_file=None,
        allow_scripts=False,
        heap_mb=1024,
        max_cpu=2,
    )
    assert local_mcp.execute(tmp_path / "home", args) == 0
    assert captured["env"]["GHIDRA_MCP_ALLOW_SCRIPTS"] == "false"
    assert captured["env"]["GHIDRA_MCP_SHARED_PROJECT_DIR"] == str(project.resolve())
    assert captured["env"]["GHIDRA_MCP_BIND_ADDRESS"] == "127.0.0.1"
    assert not any(k.startswith("GHIDRA_SERVER_") for k in captured["env"])
    token_file = project / ".spt-headless-token"
    assert token_file.is_file()
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert captured["env"]["GHIDRA_MCP_AUTH_TOKEN"] == token_file.read_text(encoding="utf-8").strip()

    args.allow_scripts = True
    assert local_mcp.execute(tmp_path / "home", args) == 0
    assert captured["env"]["GHIDRA_MCP_ALLOW_SCRIPTS"] == "true"
    assert "-Djava.net.preferIPv4Stack=true" in captured["command"]

    args.bind = "::1"
    assert local_mcp.execute(tmp_path / "home", args) == 0
    assert "-Djava.net.preferIPv6Addresses=true" in captured["command"]
    assert "-Djava.net.preferIPv4Stack=true" not in captured["command"]

    token_file.chmod(0o644)
    monkeypatch.delenv("GHIDRA_MCP_AUTH_TOKEN", raising=False)
    args.bind = "127.0.0.1"
    assert local_mcp.execute(tmp_path / "home", args) == 0
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600

    monkeypatch.setenv("GHIDRA_MCP_AUTH_TOKEN", "   ")
    with pytest.raises(local_mcp.LocalMcpError) as exc:
        local_mcp.execute(tmp_path / "home", args)
    assert exc.value.code == "INVALID_ARGUMENTS"
    monkeypatch.delenv("GHIDRA_MCP_AUTH_TOKEN", raising=False)

    args.bind = "0.0.0.0"
    with pytest.raises(local_mcp.LocalMcpError) as exc:
        local_mcp.execute(tmp_path / "home", args)
    assert exc.value.code == "LOCAL_ENDPOINT_ONLY"

    bad_link = tmp_path / "link-proj"
    bad_link.symlink_to(project)
    args.bind = "127.0.0.1"
    args.project_dir = bad_link
    with pytest.raises(local_mcp.LocalMcpError) as exc:
        local_mcp.execute(tmp_path / "home", args)
    assert exc.value.code == "INVALID_PROJECT_DIR"


def test_bridge_runs_loopback_with_clean_env(tmp_path, monkeypatch):
    for var in ("GHIDRA_SERVER_HOST", "SPT_GHIDRA_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("UNRELATED_SECRET", "do-not-leak")
    token_file = tmp_path / "tok"
    token_file.write_text("abc123\n", encoding="utf-8")
    captured = {}

    class FakeProc:
        def poll(self):
            return 0

        def wait(self):
            return 0

        def send_signal(self, signum):
            pass

    def fake_popen(command, **options):
        captured["command"] = command
        captured["env"] = options["env"]
        return FakeProc()

    monkeypatch.setattr(local_mcp.subprocess, "Popen", fake_popen)
    args = SimpleNamespace(
        task="bridge",
        url="http://127.0.0.1:8089",
        auth_token_file=token_file,
        lazy=False,
    )
    assert local_mcp.execute(tmp_path / "home", args) == 0
    assert captured["command"] == [local_mcp.BRIDGE_BIN, "--transport", "stdio", "--no-lazy"]
    assert captured["env"]["GHIDRA_MCP_URL"] == "http://127.0.0.1:8089"
    assert captured["env"]["GHIDRA_MCP_PIN_URL"] == "1"
    assert captured["env"]["GHIDRA_MCP_AUTH_TOKEN"] == "abc123"
    assert "UNRELATED_SECRET" not in captured["env"]


def test_cli_reports_guardrail_errors_on_stderr(monkeypatch, capsys):
    monkeypatch.setenv("GHIDRA_SERVER_HOST", "shared.invalid")
    monkeypatch.setattr(sys, "argv", ["reader", "bridge", "--url", "http://127.0.0.1:8089"])
    assert cli.main() == 1
    out = capsys.readouterr()
    assert out.out == ""
    payload = answers.check(json.loads(out.err))
    assert payload["status"] == "error"
    assert payload["data"] is None
    assert payload["error"]["code"] == "SERVER_WRITE_FORBIDDEN"


def test_cli_handles_unexpected_bridge_error_on_stderr(monkeypatch, capsys):
    for var in ("GHIDRA_SERVER_HOST", "GHIDRA_SERVER_PORT", "GHIDRA_SERVER_USER",
                "GHIDRA_SERVER_PASSWORD", "SPT_GHIDRA_CONFIG", "SPT_GHIDRA_SERVER_CONFIG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(local_mcp, "execute", lambda *_: (_ for _ in ()).throw(OSError("missing bin")))
    monkeypatch.setattr(sys, "argv", ["reader", "bridge", "--url", "http://127.0.0.1:8089"])
    assert cli.main() == 1
    out = capsys.readouterr()
    assert out.out == ""
    payload = answers.check(json.loads(out.err))
    assert payload["status"] == "error"
    assert payload["error"]["code"] == "RUNTIME_FAILED"
