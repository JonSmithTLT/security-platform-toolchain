"""The one-time setup of the always-running MCP servers, without Docker."""

import importlib.util
import json
import re
import stat
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mcp_setup", ROOT / "mcp-servers/setup.py")
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)
URLS = {"spt-source": "http://127.0.0.1:8801/mcp"}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "owner", lambda: (1234, 5678))
    (tmp_path / "code/app/.git").mkdir(parents=True)
    return tmp_path / "settings"


def options(home, **changes):
    return SimpleNamespace(**dict(dict(projects=str(home.parent / "code"), image="site/image:1", source_port=8801,
                                       new_token=False), **changes))


def test_the_token_is_private_and_kept_until_a_new_one_is_asked_for(home):
    assert setup.configure(home, options(home)) is True
    token = (home / "token").read_text()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}\n", token)
    assert json.loads((home / "headers.json").read_text()) == {"Authorization": f"Bearer {token.strip()}"}
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    for path in home.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name
    assert setup.configure(home, options(home)) is False and (home / "token").read_text() == token
    assert setup.configure(home, options(home, new_token=True)) is True and (home / "token").read_text() != token
    settings = (home / ".env").read_text()
    assert "SPT_UID='1234'\nSPT_GID='5678'\nSPT_MCP_IMAGE='site/image:1'\n" in settings
    names = set(re.findall(r"^(\w+)=", settings, re.MULTILINE))
    compose = (home / "compose.yml").read_text()
    assert compose == (ROOT / "mcp-servers/compose.yml").read_text()
    assert set(re.findall(r"\$\{(\w+)", compose)) == names


def test_the_compose_file_restarts_and_confines_every_server():
    text = (ROOT / "mcp-servers/compose.yml").read_text(encoding="utf-8")
    assert "restart: unless-stopped" in text and "read_only: true" in text and "cap_drop: [ALL]" in text
    services = text.split("\nservices:\n")[1].split("\nsecrets:\n")[0]
    names = re.findall(r"^  (\w+):$", services, re.MULTILINE)
    assert names and services.count("<<: *server") == len(names)
    # A port without an address would open the server to the network.
    ports = re.findall(r"ports: (.*)", services)
    assert len(ports) == len(names) and all(re.fullmatch(r'\["127\.0\.0\.1:\$\{\w+:-\d+\}:8000"\]', p) for p in ports)


def test_a_folder_that_cannot_work_is_refused(home, tmp_path):
    for folder, words in (("gone", "no folder"), ("code/app", "contains your checkouts"), ("", "Git checkout")):
        with pytest.raises(setup.Failure, match=words):
            setup.projects_folder(tmp_path / folder)


@pytest.mark.parametrize("folder, expected", [
    ("/home/jo/code", "/home/jo/code"), ("/data/src", "/data/src"), ("/code", "/projects"), ("/tmp/code", "/projects"),
    ("/usr/src/code", "/projects"), ("/opt/spt", "/projects"), ("/", "/projects")])
def test_the_folder_keeps_its_path_unless_the_image_needs_it(folder, expected):
    assert setup.target(Path(folder)) == expected


def test_codex_settings_keep_everything_else(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    folder = tmp_path / "codex"
    folder.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(folder))
    path = folder / "config.toml"
    original = 'model = "m"\n\n[mcp_servers.other]\ncommand = "x"\n'
    path.write_text(original)
    assert setup.codex(home, URLS) is True
    once = path.read_text()
    assert once.startswith(original)
    entry = tomllib.loads(once)["mcp_servers"]["spt-source"]
    assert entry["url"] == URLS["spt-source"] and entry["tool_timeout_sec"] == setup.TIMEOUT
    assert entry["http_headers"] == {"Authorization": f"Bearer {(home / 'token').read_text().strip()}"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # Again, with settings added after the block: nothing is lost or doubled.
    path.write_text(once + '\n[tui]\ntheme = "dark"\n')
    assert setup.codex(home, URLS) is True
    again = tomllib.loads(path.read_text())
    assert again["tui"] == {"theme": "dark"} and again["mcp_servers"].keys() == {"other", "spt-source"}
    assert path.read_text().count(setup.BEGIN) == 1


@pytest.mark.parametrize("header", ["[mcp_servers.spt-source]", '[mcp_servers."spt-source"]',
                                    "[ mcp_servers . spt-source ]", "[mcp_servers.spt-source.http_headers]"])
def test_codex_settings_with_an_own_entry_are_not_touched(home, tmp_path, monkeypatch, header):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    path.write_text(f'{header}\nurl = "http://elsewhere"\n')
    with pytest.raises(setup.Failure, match="own entry"):
        setup.codex(home, URLS)
    assert path.read_text() == f'{header}\nurl = "http://elsewhere"\n'


def test_claude_gets_the_token_file_and_not_the_token(home, monkeypatch):
    setup.configure(home, options(home))
    commands = []

    def run(command, **_):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup.subprocess, "run", run)
    assert setup.claude(home, URLS) is True
    assert commands[0][:3] == ["claude", "mcp", "remove"]
    entry = json.loads(commands[1][-1])
    assert commands[1][-2] == "spt-source" and entry["type"] == "http" and entry["url"] == URLS["spt-source"]
    assert (home / "token").read_text().strip() not in str(commands)


def test_the_claude_helper_prints_the_header(home):
    folder = home.parent / "it's here"
    folder.mkdir()
    (folder / "headers.json").write_text('{"Authorization": "x"}')
    done = subprocess.run(setup.helper(folder), shell=True, capture_output=True, text=True, check=True)
    assert json.loads(done.stdout) == {"Authorization": "x"}
