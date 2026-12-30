"""Which Claude Code and Codex the setup of the servers uses, with several of them and with wrappers.

The programs here are small stand-ins that say and write what the real ones do."""

import contextlib
import http.server
import importlib.util
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mcp_setup_clients", ROOT / "mcp-servers/setup.py")
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)
clients = setup.clients

CLAUDE = f"""#!{sys.executable}
import json, os, pathlib, sys
folder = os.environ.get("CLAUDE_CONFIG_DIR")
path = pathlib.Path(folder or os.environ["HOME"]) / ".claude.json"
path.parent.mkdir(parents=True, exist_ok=True)
data = json.loads(path.read_text()) if path.exists() else {{}}
servers, action = data.setdefault("mcpServers", {{}}), sys.argv[2]
name, value = (sys.argv[-1], None) if action == "remove" else sys.argv[-2:]
if (name in servers) != (action == "remove"): sys.exit("There is one, or none: " + name)
if action == "remove": del servers[name]
else: servers[name] = json.loads(value) if action == "add-json" else {{"type": "http", "url": value}}
path.write_text(json.dumps(data))
print(f"Changed {{name}}")
if action != "add-json": print(f"File modified: {{path}}")
"""
CODEX = f"""#!{sys.executable}
import json, os, pathlib, sys, tomllib
folder = pathlib.Path(os.environ.get("CODEX_HOME") or os.environ["HOME"] + "/.codex")
if sys.argv[1] == "doctor": print(json.dumps({{"checks": {{"details": {{"CODEX_HOME": f"{{folder}} (dir)"}}}}}}, indent=2))
else: print(json.dumps(tomllib.loads((folder / "config.toml").read_text())))
"""


def program(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


def wrapper(path, real, line):
    return program(path, f'#!/bin/sh\necho "Team tools"\n{line}\nexec {real} "$@"\n')


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home folder with an older Claude Code and Codex first on the PATH, and a wrapper of each behind them."""
    home = tmp_path / "me"
    (home / "code/app/.git").mkdir(parents=True)
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "WSL_DISTRO_NAME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{tmp_path / 'raw'}:{tmp_path / 'team'}:/usr/bin:/bin")
    monkeypatch.setattr(setup, "owner", lambda: (1234, 5678))
    monkeypatch.setattr(setup.spt_folder, "NOTE", home / ".config/spt/folder")
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup.live, "folders", lambda: [])
    monkeypatch.setattr(setup.live, "setups", lambda: [])
    monkeypatch.setattr(setup.live, "tools", lambda command, arguments, server=None: (["search"], ""))
    program(tmp_path / "raw/docker", "#!/bin/sh\n")
    for name, text in (("claude", CLAUDE), ("codex", CODEX)):
        real = program(tmp_path / "raw" / name, text)
        wrapper(tmp_path / f"team/team-{name}", real, f'export {clients.VARIABLES[name]}="$HOME/team/{name}"')
    (home / "team/codex").mkdir(parents=True)
    return home


def run(home, *options):
    return setup.main(["--projects", str(home / "code"), *options])


def has(folder, file=None):
    """Whether Claude Code or Codex has the servers and the agents in this settings folder."""
    file = file or folder / ".claude.json"
    if (folder / "config.toml").exists():
        servers = tomllib.loads((folder / "config.toml").read_text())["mcp_servers"]
    else:
        servers = json.loads(file.read_text())["mcpServers"] if file.exists() else {}
    assert set(servers) in (set(), {"spt-source", "spt-search"})
    assert bool(servers) == (folder / "agents").is_dir()
    return bool(servers)


def test_a_wrapper_is_named_and_can_be_chosen_once_for_all_later_setups(home, capsys):
    assert run(home) == 0
    said = capsys.readouterr().out
    team = home.parent / "team"
    assert f"Command {home.parent}/raw/claude, settings in {home}/.claude\n" in said
    assert f"run this again with --claude {team}/team-claude\n" in said and f"run this again with --codex {team}/team-codex\n" in said
    assert has(home / ".claude", home / ".claude.json") and has(home / ".codex")
    assert not has(home / "team/claude") and not has(home / "team/codex")
    before = (home / ".claude.json").read_text()
    # By name and by path.
    assert run(home, "--claude", "team-claude", "--codex", str(team / "team-codex")) == 0
    said = capsys.readouterr().out
    assert f"Command {team}/team-claude, settings in {home}/team/claude\n" in said and f"settings in {home}/team/codex\n" in said
    assert "also here, and not set up" in said and "run this again" not in said
    assert has(home / "team/claude") and has(home / "team/codex") and (home / ".claude.json").read_text() == before
    # The next setup is not told again.
    for file in (home / "team/claude/.claude.json", home / "team/codex/config.toml"):
        file.unlink()
    assert run(home) == 0
    assert has(home / "team/claude") and "connect.py" in (home / "team/codex/config.toml").read_text()
    assert (home / ".claude.json").read_text() == before
    # `spt servers` looks at all of them.
    found = clients.set_up(home / ".config/spt-mcp")
    assert found == {"claude": [str(home / ".claude.json"), str(home / "team/claude/.claude.json")],
                     "codex": [str(home / ".codex/config.toml"), str(home / "team/codex/config.toml")]}


def test_a_client_that_could_not_be_set_up_whole_is_still_looked_at(home):
    path = home / ".codex/config.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text('[mcp_servers.spt-source]\nurl = "http://127.0.0.1:1/mcp"\n')
    assert run(home) == setup.PARTLY
    assert clients.set_up(home / ".config/spt-mcp")["codex"] == [str(path)]


def test_a_client_that_says_yes_and_writes_nothing_is_no_success(home, capsys):
    program(home.parent / "raw/claude", f"#!{sys.executable}\n")
    assert run(home) == setup.PARTLY
    errors = capsys.readouterr().err
    assert "spt-source: " in errors and ".claude.json has no entry for it" in errors


def running(folder, *ports, made="2026-01-02T03:04:05"):
    return {"folder": folder, "project": f"spt-{folder.name}", "containers": ["c1"], "made": made,
            "ports": dict(zip(("spt-source", "spt-search"), ports, strict=False))}


@pytest.fixture
def two(home, monkeypatch, capsys):
    """A setup whose servers run and that the clients use, and the arguments of a second one. Yields what was stopped too."""
    assert run(home) == 0
    first, stopped = home / ".config/spt-mcp", []
    monkeypatch.setattr(setup.live, "setups", lambda: [running(first, 8801, 8803)] if first not in stopped else [])
    monkeypatch.setattr(setup.live, "stop", lambda one: stopped.append(one["folder"]))
    monkeypatch.setattr(setup.live, "pause", lambda one, on=False: None)
    capsys.readouterr()
    return first, ["--projects", str(home / "code"), "--home", str(home / "second")], stopped


def test_ports_that_spt_itself_has_are_no_reason_to_take_others(home, two, capsys):
    first, command, stopped = two
    files = [home / name for name in (".claude.json", ".codex/config.toml", ".config/spt-mcp/.env")]
    before = [file.read_text() for file in files]
    (home / "second").mkdir()
    (home / "second/token").touch()
    assert setup.main(command) == 1
    said = capsys.readouterr().err
    assert "in use by SPT's own servers" in said and f"Used by Claude Code ({home}/.claude.json), Codex (" in said
    assert f"add --home {first} ." in said and "add --stop-others ." in said and "-port" not in said and "--clients-only" not in said
    assert not (home / "second/.env").exists() and not stopped and before == [file.read_text() for file in files]
    (home / "second/token").unlink()
    assert setup.main([*command, "--stop-others"]) == 0
    assert stopped == [first] and "second/connect.py" in files[1].read_text()


def test_servers_come_back_when_those_that_replace_them_do_not_start(home, two, monkeypatch, capsys):
    first, command, stopped = two
    done = []
    monkeypatch.setattr(setup.live, "pause", lambda one, on=False: done.append(on))

    def start(*_):
        raise setup.Failure("Docker cannot open a folder.")
    monkeypatch.setattr(setup, "start", start)
    assert setup.main([*command, "--stop-others"]) == 1
    said = capsys.readouterr().err
    assert done == [False, True] and not stopped and f"--clients-only --home {first} ." in said and "Docker cannot open" in said
    def broken(one, on=False):
        if on:
            raise ValueError("no space left")
    monkeypatch.setattr(setup.live, "pause", broken)
    assert setup.main([*command, "--stop-others"]) == 1
    assert f"do not run any more: no space left. To start them, run this with --home {first} ." in capsys.readouterr().err
    # A missing image is noticed before.
    monkeypatch.setattr(setup.live, "pause", lambda one, on=False: done.append(on))
    done.clear()
    program(home.parent / "raw/docker", '#!/bin/sh\n[ "$1 $2" != "image inspect" ]\n')
    assert setup.main([*command, "--stop-others"]) == 1
    assert not done and "the servers in use were not stopped" in capsys.readouterr().err


@pytest.mark.parametrize("reply, stops", [("y", True), ("n", False), ("", False), (None, False)])
def test_two_setups_are_shown_and_one_is_stopped_only_after_a_yes(home, two, monkeypatch, capsys, reply, stops):
    first, command, stopped = two
    asked = []
    if reply is not None:
        monkeypatch.setattr(setup.sys, "stdin", type("Terminal", (), {"isatty": lambda self: True})())
        monkeypatch.setattr(setup.sys.stdout, "isatty", lambda: True, raising=False)
        monkeypatch.setattr("builtins.input", lambda question: asked.append(question) or reply)
    assert setup.main([*command, "--source-port", "8811", "--search-port", "8813"]) == 0
    said = capsys.readouterr().out
    assert "You have 2 setups of SPT's servers running" in said and "spt-search on 8803, spt-source on 8801" in said
    assert stopped == ([first] if stops else []) and len(asked) == (reply is not None)
    assert ("run this again with --stop-others" in said) != stops
    # One with --no-clients is for a trial, and says nothing of the others.
    assert setup.main([*command, "--source-port", "8811", "--search-port", "8813", "--no-clients"]) == 0
    assert "2 setups" not in capsys.readouterr().out


def test_servers_that_an_example_left_behind_are_taken_away(home, monkeypatch, capsys):
    folder, stopped = home / "spt-data/examples/search/settings", []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    monkeypatch.setattr(setup.live, "stop", lambda one: stopped.append(one["folder"]))
    for made, gone in (("2026-01-02T03:04:05", [folder]), (now, [])):
        stopped.clear()
        monkeypatch.setattr(setup.live, "setups", lambda made=made: [running(folder, 8821, 8823, made=made)])
        assert run(home) == 0 and stopped == gone
    # Its own setup does not stop itself.
    monkeypatch.setattr(setup.live, "setups", lambda: [running(folder, 8821, 8823)])
    assert run(home, "--home", str(folder)) == 0 and not stopped


def test_codex_that_does_not_name_its_folder_is_believed_when_it_lists_the_entries(home, capsys):
    program(home.parent / "raw/codex", CODEX.replace('if sys.argv[1] == "doctor":', 'if sys.argv[1] == "doctor": sys.exit(1)\nif False:'))
    assert run(home) == 0
    assert "did not say where" not in capsys.readouterr().out


def test_a_default_folder_that_is_gone_is_made_again(home):
    assert run(home) == 0
    folder = setup.spt_folder.part(setup.spt_folder.current(), "exports")
    assert str(folder).startswith(str(home))
    shutil.rmtree(folder)
    assert setup.main([]) == 0 and folder.is_dir()
    # One that you chose is not: its drive is missing, and an empty folder would look right.
    mine = home.parent / "drive/exports"
    mine.mkdir(parents=True)
    assert run(home, "--exports", str(mine)) == 0
    shutil.rmtree(mine.parent)
    assert setup.main([]) == setup.PARTLY and not mine.parent.exists()


def test_a_program_of_your_own_is_not_started(home, monkeypatch, capsys):
    assert run(home) == 0
    path, started = home / ".codex/config.toml", []
    path.write_text('[mcp_servers.spt-source]\ncommand = "my-program"\nargs = ["--mine"]\n')
    monkeypatch.setattr(setup.live, "tools", lambda command, arguments, server=None: started.append((command, server)) or (["search"], ""))
    assert run(home) == setup.PARTLY
    assert "my-program" not in [command for command, _ in started] and len(started) == 2 + 3   # Each server once, and then each entry.


@pytest.mark.parametrize("option", [["--new-token"], ["--source-port", "8811"], ["--no-clients"], ["--image", "x:1"]])
def test_only_the_clients_goes_with_no_option_for_the_servers(home, option):
    assert run(home) == 0
    with pytest.raises(SystemExit) as stopped:
        setup.main(["--clients-only", *option])
    assert stopped.value.code == 2


def test_an_entry_that_does_not_work_is_no_success(home, monkeypatch, capsys):
    calls = []

    def broken(command, arguments, server):
        assert arguments[0] == str(home / ".config/spt-mcp/connect.py")
        calls.append(server)
        if len(calls) > good:
            raise ValueError("The server hangs.")
        return ["search"], ""

    monkeypatch.setattr(setup.live, "tools", broken)
    good = 2   # The setup asks each server itself before it tries the clients.
    assert run(home) == setup.PARTLY
    assert capsys.readouterr().err.count("its entries are written, but NOT every server answers through them. spt-source: The server hangs.") == 2
    calls, good = [], 0
    # A server that does not answer is said once, and not again for each client.
    assert run(home) == setup.PARTLY and len(calls) == 2
    assert capsys.readouterr().err.count("The server hangs.") == 2


def test_a_wrapper_with_the_usual_name_needs_no_choice(home):
    for name in ("claude", "codex"):
        real = (home.parent / "raw" / name).rename(home.parent / f"real-{name}")
        wrapper(home.parent / "raw" / name, real, f'export {clients.VARIABLES[name]}="$HOME/team/{name}"')
    assert run(home) == 0
    assert has(home / "team/claude") and has(home / "team/codex")
    assert not (home / ".claude").exists() and not (home / ".claude.json").exists() and not (home / ".codex").exists()


def test_a_wrapper_with_a_home_of_its_own(home):
    (home / "other/.claude").mkdir(parents=True)
    wrapper(home.parent / "team/team-claude", home.parent / "raw/claude", 'export HOME="$HOME/other"')
    assert run(home, "--claude", "team-claude") == 0
    assert has(home / "other/.claude", home / "other/.claude.json")


def test_a_settings_folder_can_be_chosen(home, monkeypatch):
    (home / "mine").mkdir()
    assert run(home, "--claude", str(home / "mine"), "--codex", "~/team/codex") == 0
    assert has(home / "mine") and has(home / "team/codex") and not (home / ".claude").exists()
    # The usual folder has its servers in a file beside it, also when the shell names another folder.
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "mine"))
    (home / ".claude").mkdir()
    assert run(home, "--claude", "~/.claude") == 0
    assert has(home / ".claude", home / ".claude.json")
    # Unless the shell names this very folder: then it is inside.
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / ".claude"))
    assert run(home) == 0 and has(home / ".claude")


def test_a_folder_that_the_command_does_not_use_is_refused(home, capsys):
    (home / "mine").mkdir()
    real = (home.parent / "raw/claude").rename(home.parent / "real")
    wrapper(home.parent / "raw/claude", real, 'export CLAUDE_CONFIG_DIR="$HOME/team/claude"')
    assert run(home, "--claude", str(home / "mine")) == setup.PARTLY
    assert f"NOT set up: {home.parent}/raw/claude keeps its settings in {home}/team/claude" in capsys.readouterr().err
    assert not has(home / "mine") and not has(home / "team/claude") and has(home / ".codex")
    # The usual folder is a choice like any other.
    (home / ".claude").mkdir()
    assert run(home, "--claude", "~/.claude") == setup.PARTLY
    assert not has(home / ".claude") and not has(home / "team/claude")


def test_a_command_that_does_not_say_where_its_settings_are(home, capsys):
    for name in ("claude", "codex"):
        real = home.parent / "raw" / name
        program(home.parent / f"team/team-{name}", f'#!/bin/sh\nexport {clients.VARIABLES[name]}="$HOME/team/{name}"\n{real} "$@" >/dev/null\n')
    # An earlier setup of another Claude Code must not look like a success.
    assert run(home) == 0
    before = (home / ".claude.json").read_text()
    capsys.readouterr()
    assert run(home, "--claude", "team-claude", "--codex", "team-codex") == setup.PARTLY
    out, errors = capsys.readouterr()
    assert errors.count("did not say where it keeps its settings") == 2 and "--claude FOLDER" in errors and "--codex FOLDER" in errors
    assert "set up. Start" not in out and (home / ".claude.json").read_text() == before
    # Without a choice it is the usual folder, with a warning.
    for name in ("claude", "codex"):
        (home.parent / "raw" / name).rename(home.parent / f"real-{name}")
        program(home.parent / "raw" / name, f'#!/bin/sh\n{home.parent}/real-{name} "$@" >/dev/null\n')
    assert run(home, "--claude", "claude") == setup.PARTLY
    (home / ".config/spt-mcp/clients.json").unlink()
    capsys.readouterr()
    assert run(home) == 0
    said = capsys.readouterr().out
    assert "name its folder: --claude FOLDER" in said and "name its folder: --codex FOLDER" in said


def test_a_wrapper_that_takes_no_servers_gets_nothing(home, capsys):
    program(home.parent / "team/team-claude", "#!/bin/sh\necho unknown option >&2\nexit 1\n")
    program(home.parent / "team/team-codex", "exit 0\n")
    assert run(home, "--claude", "team-claude", "--codex", "team-codex") == setup.PARTLY
    errors = capsys.readouterr().err
    assert "did not add a server: unknown option" in errors and "needs a first line" in errors
    assert not (home / ".claude").exists() and not (home / ".codex").exists()


def test_a_named_folder_works_when_only_the_check_is_refused(home, capsys):
    (home / "mine").mkdir()
    real = (home.parent / "raw/claude").rename(home.parent / "real")
    program(home.parent / "raw/claude", f'#!/bin/sh\ncase "$*" in *spt-setup-check*) echo not allowed >&2; exit 1;; esac\nexec {real} "$@"\n')
    assert run(home) == setup.PARTLY and "did not add a server: not allowed" in capsys.readouterr().err
    assert run(home, "--claude", str(home / "mine")) == 0 and has(home / "mine")


def test_a_check_entry_that_stays_is_said(home, capsys):
    real = home.parent / "raw/claude"
    program(home.parent / "team/team-claude", f'#!/bin/sh\n[ "$2" = remove ] && exit 1\nexec {real} "$@"\n')
    assert run(home, "--claude", "team-claude") == setup.PARTLY
    assert "team-claude mcp remove --scope user spt-setup-check" in capsys.readouterr().err
    # The next setup clears it.
    assert run(home, "--claude", "claude") == 0 and has(home / ".claude", home / ".claude.json")


@pytest.mark.parametrize("choice, words", [("gone", "no command gone on your PATH"), ("~/gone", "neither a program nor a folder"),
                                           ("~/note", "neither a program nor a folder"), ("", "no command"),
                                           ("~nobody-here/x", "no home folder")])
def test_a_wrong_choice_stops_before_anything_changes(home, capsys, choice, words):
    (home / "note").write_text("x")
    assert run(home, "--codex", choice) == 1
    assert words in capsys.readouterr().err and not (home / ".config").exists()


def test_a_chosen_command_that_is_gone_later_is_not_replaced_by_another(home, capsys):
    assert run(home, "--claude", "team-claude") == 0
    (home.parent / "team/team-claude").unlink()
    assert run(home) == setup.PARTLY
    out, errors = capsys.readouterr()
    assert "team-claude, which an earlier setup was told to use, is not here any more" in errors
    assert not (home / ".claude.json").exists() and has(home / ".codex")
    (home / ".config/spt-mcp/clients.json").write_text("[")
    assert run(home) == 0 and has(home / ".claude", home / ".claude.json")


def test_a_command_that_starts_a_session_does_not_hold_the_setup(home, monkeypatch, capsys):
    monkeypatch.setattr(clients, "SECONDS", 0.5)
    program(home.parent / "team/team-claude", "#!/bin/sh\nexec sleep 20\n")
    assert run(home, "--claude", "team-claude") == setup.PARTLY
    assert "did not end within" in capsys.readouterr().err and not (home / ".claude").exists() and has(home / ".codex")


def test_the_same_program_is_named_once_and_other_files_never(home):
    team = home.parent / "team"
    (home / ".local/bin").mkdir(parents=True)
    (home / ".local/bin/claude").symlink_to(home.parent / "raw/claude")
    (home / ".local/bin/claude-new").symlink_to(team / "team-claude")
    for name in ("claudette", "myclaude", "codex-linux-sandbox"):
        program(team / name, "#!/bin/sh\n")
    (team / "claude-notes").write_text("x")
    (team / "claude-folder").mkdir()
    assert clients.others("claude", home.parent / "raw/claude") == [str(team / "team-claude")]
    assert clients.others("claude") == [str(home.parent / "raw/claude"), str(team / "team-claude")]
    assert clients.others("codex", home.parent / "raw/codex") == [str(team / "team-codex")]


# The program that a client starts, with a server that answers as told

@pytest.fixture
def served(tmp_path):
    """A settings folder with connect.py, and a small MCP server for it. Yields the folder, what the server got, and how it answers."""
    got, how = [], {"status": 200, "wait": threading.Event()}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.answer({}, 200)

        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            got.append((message, dict(self.headers)))
            if how["status"] != 200 or self.headers["Authorization"] != f"Bearer {(tmp_path / 'token').read_text()}":
                return self.answer({"error": {}}, 401)
            key, method = message.get("id"), message["method"]
            if key is None:
                return self.answer(None, 202)
            if method == "initialize":
                return self.answer({"jsonrpc": "2.0", "id": key, "result": {"protocolVersion": "2025-06-18"}}, 200)
            if method == "tools/list":
                return self.answer({"jsonrpc": "2.0", "id": key, "result": {"tools": [{"name": name, "description": "D", "inputSchema": {}} for name in ("search", "status")]}}, 200)
            if message["params"]["name"] == "slow":
                # Ends when the client closes the connection.
                got.append(("left", self.rfile.read(1)))
                return how["wait"].set()
            if message["params"]["name"] == "list_repositories":
                return self.answer({"jsonrpc": "2.0", "id": key, "result": {"content": [{"type": "text", "text": how["text"]}]}}, 200)
            if message["params"]["name"] == "odd":
                return self.answer([1], 200)
            if message["params"]["name"] == "long":
                return self.answer({"error": {}}, 413)
            told = [{"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}, {"jsonrpc": "2.0", "id": key, "result": {"x": "é"}}]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for one in told[:1] if message["params"]["name"] == "cut" else told:
                self.wfile.write(f"event: message\ndata: {json.dumps(one)}\n\n".encode())

        def answer(self, body, status):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            for name, value in (("Content-Type", "application/json"), ("Content-Length", str(len(data))), ("Mcp-Session-Id", "a" * 32)):
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args): pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    shutil.copy(ROOT / "mcp-servers/connect.py", tmp_path)
    (tmp_path / "token").write_text("t" * 43)
    (tmp_path / ".env").write_text(f"SPT_SOURCE_PORT='{server.server_port}'\nCOMPOSE_PROFILES=''\n")
    yield tmp_path, got, how
    server.shutdown()
    server.server_close()


@contextlib.contextmanager
def connected(folder, name="spt-source"):
    """A client's side: a function that sends one message, and one that reads the next. A proxy in the shell must not matter."""
    child = subprocess.Popen([sys.executable, str(folder / "connect.py"), name], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env={"HTTP_PROXY": "http://127.0.0.1:9", "http_proxy": "http://127.0.0.1:9"})

    def send(method, number=None, **params):
        message = {"jsonrpc": "2.0", "method": method, "params": params} | ({} if number is None else {"id": number})
        child.stdin.write(json.dumps(message).encode() + b"\n")
        child.stdin.flush()

    with child:
        yield send, lambda: json.loads(child.stdout.readline())
        child.stdin.close()
        assert child.wait(10) == 0


HELLO = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x", "version": "1"}}


def test_a_client_gets_through_without_knowing_the_token(served):
    folder, got, how = served
    with connected(folder) as (send, read):
        send("initialize", 1, **HELLO)
        assert read()["result"]["protocolVersion"] == "2025-06-18"
        send("tools/list", "two")
        assert (told := read())["id"] == "two" and len(told["result"]["tools"]) == 2
        # The name of the client and the version of MCP go along from now on.
        assert got[-1][1]["Mcp-Session-Id"] == "a" * 32 and got[-1][1]["MCP-Protocol-Version"] == "2025-06-18"
        # A new token needs no new session.
        (folder / "token").write_text("n" * 43)
        send("tools/call", 3, name="search")
        assert read()["method"] == "notifications/progress" and read() == {"jsonrpc": "2.0", "id": 3, "result": {"x": "é"}}
        # A cancelled call is dropped by the server, and has no answer.
        send("tools/call", 4, name="slow")
        deadline = time.monotonic() + 10
        while got[-1][0].get("id") != 4 and time.monotonic() < deadline:
            time.sleep(0.02)
        send("notifications/cancelled", requestId=4)
        assert how["wait"].wait(10)
        # One that is cancelled at once is dropped too, whether it was sent already or not.
        send("tools/call", 6, name="search")
        send("notifications/cancelled", requestId=6)
        send("tools/call", 7, name="long")
        told = read()
        while told.get("id") != 7:   # It may have been faster than the cancellation.
            assert told.get("id") in (None, 6) and "error" not in told and not told.get("result", {}).get("isError"), told
            told = read()
        assert "too long" in told["error"]["message"]
        send("tools/call", 8, name="odd")
        assert (told := read())["id"] == 8 and told["result"]["isError"]
        send("tools/call", 5, name="cut")
        assert read()["method"] == "notifications/progress"
        assert (told := read())["id"] == 5 and told["result"]["isError"] and "went away" in told["result"]["content"][0]["text"]


def test_a_shell_asks_a_server_without_a_token(served):
    folder, _, how = served

    def ask(*arguments):
        return subprocess.run([sys.executable, str(folder / "connect.py"), *arguments], capture_output=True, text=True, timeout=30)

    how["text"] = '{"status":"ok"}'
    done = ask("spt-source", "list_repositories", '{"a": 1}')
    assert (done.returncode, done.stdout, done.stderr) == (0, '{"status":"ok"}\n', "")
    assert ask("spt-source", "list_repositories", "[1]").returncode == ask("spt-other", "x").returncode == 2
    assert ask("spt-source", "tools").stdout == "search: D.\nstatus: D.\n"
    assert ask("spt-source", "tools", "search").stdout == "D\n{}\n" and ask("spt-source", "tools", "none").returncode == 2
    done = ask("spt-source", "long")
    assert done.returncode == 1 and "too long" in done.stderr
    how["status"] = 401
    done = ask("spt-source", "list_repositories")
    assert done.returncode == 1 and "belongs to another setup" in done.stderr and "spt servers" in done.stderr and not done.stdout


@pytest.mark.parametrize("fault, words", [("token", "belongs to another setup"), ("port", "The server is not running"), ("settings", "cannot be read"), ("two tokens", "cannot be read"), ("no port", "cannot be read"),
                                          ("ghidra", "without spt-ghidra")])
def test_a_client_is_told_what_is_wrong_and_notices_the_repair(served, fault, words):
    folder, _, how = served
    before = (folder / ".env").read_text()
    if fault == "token":
        how["status"] = 401
    elif fault == "port":
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        (folder / ".env").write_text(f"SPT_SOURCE_PORT='{port}'\n")
    elif fault == "settings":
        (folder / ".env").unlink()
    elif fault == "two tokens":
        (folder / "token").write_text("t" * 43 + "\n" + "u" * 43)
    elif fault == "no port":
        (folder / ".env").write_text("SPT_SOURCE_PORT=''\n")
    (folder / "program").write_text("/spt/mcp-servers\n")
    with connected(folder, "spt-ghidra" if fault == "ghidra" else "spt-source") as (send, read):
        send("initialize", 1, **HELLO)
        assert words in read()["result"]["instructions"]
        send("tools/list", 2)
        (tool,) = read()["result"]["tools"]
        assert tool["name"] == "spt_connection_problem" and words in tool["description"]
        assert f"python3.12 '/spt/mcp-servers/status.py' --home '{folder}'" in tool["description"]
        send("tools/call", 3, name="search")
        assert (told := read())["result"]["isError"] and words in told["result"]["content"][0]["text"]
        send("prompts/list", 4)
        assert words in read()["error"]["message"]
        if fault in ("port", "settings"):
            (folder / ".env").write_text(before)
            send("tools/call", 5, name="spt_connection_problem")
            assert read()["method"] == "notifications/tools/list_changed" and "works again" in read()["result"]["content"][0]["text"]
            send("tools/list", 6)
            assert len(read()["result"]["tools"]) == 2


def test_an_entry_is_tried_as_the_client_does(served):
    folder, _, how = served
    live = spec_live()
    arguments = [str(folder / "connect.py"), "spt-source"]
    assert live.tools(sys.executable, arguments) == (["search", "status"], "")
    # Offering tools is not enough: the server has to answer a question.
    for told, note in (("3 repositories", ""), ('{"error": null}', ""), ('{"error": {"code": "STARTING", "message": "Soon."}}', "still starting")):
        how["text"] = told
        assert note in live.tools(sys.executable, arguments, "spt-source")[1]
        assert bool(note) == bool(live.tools(sys.executable, arguments, "spt-source")[1])
    how["text"] = '{"error": {"code": "LOGIN_REFUSED", "message": "The password is wrong."}}'
    with pytest.raises(ValueError, match="cannot answer: LOGIN_REFUSED: The password is wrong"):
        live.tools(sys.executable, arguments, "spt-source")
    how["status"] = 401
    with pytest.raises(ValueError, match="belongs to another setup"):
        live.tools(sys.executable, arguments)
    with pytest.raises(ValueError, match="no answer"):
        live.tools("true", [])
    with pytest.raises(ValueError, match="cannot be started"):
        live.tools("/gone", [])


def spec_live():
    """The module as it is, without what the other tests put in its place."""
    spec = importlib.util.spec_from_file_location("live_as_it_is", ROOT / "mcp-servers/live.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_servers_of_each_setup_are_told_apart(tmp_path, monkeypatch):
    live, me = spec_live(), str(setup.os.getuid())

    def one(number, project, service, port, user, made):
        return {"Id": number, "Created": made + ".123Z", "Config": {"User": f"{user}:5", "Labels": {
            "com.docker.compose.project": project, "com.docker.compose.service": service, live.FOLDER: str(tmp_path / project)}},
            "HostConfig": {"PortBindings": {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}}}
    told = [one("1", "old", "source", 8801, me, "2026-01-01T00:00:00"), one("2", "old", "search", 8803, me, "2026-01-01T00:00:01"),
            one("3", "new", "source", 8811, me, "2026-01-02T00:00:00"), one("4", "theirs", "source", 8821, "77777", "2026-01-03T00:00:00"),
            one("5", "of root", "source", 8831, "0", "2026-01-03T00:00:00")]
    monkeypatch.setattr(live.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(
        command, 0, json.dumps(told) if command[1] == "inspect" else "1\n2\n3\n4\n", ""))
    new, old = live.setups()   # The folders are gone, and the servers go on.
    assert (new["folder"], new["ports"], new["containers"]) == (tmp_path / "new", {"spt-source": 8811}, ["3"])
    assert (old["ports"], old["containers"], old["made"]) == ({"spt-source": 8801, "spt-search": 8803}, ["1", "2"], "2026-01-01T00:00:01")
    # Who uses which: by address, or by connect.py in its folder.
    claude, codex = tmp_path / "claude.json", tmp_path / "config.toml"
    claude.write_text(json.dumps({"mcpServers": {"spt-source": {"url": "http://127.0.0.1:8801/mcp"}, "mine": {"url": "http://127.0.0.1:8811/mcp"}}}))
    codex.write_text(f'[mcp_servers.spt-search]\ncommand = "python3"\nargs = ["{tmp_path}/new/connect.py", "spt-search"]\n')
    files = [("claude", str(claude)), ("codex", str(codex))]
    assert (live.users(old, files), live.users(new, files)) == (files[:1], files[1:])


def test_docker_says_whose_servers_run(tmp_path, monkeypatch):
    live = spec_live()
    one, second, example = (tmp_path / name for name in ("a/.config/spt-mcp", "b/servers", "c/settings"))
    for folder in (one, second, example):
        folder.mkdir(parents=True)
        (folder / ".env").touch(mode=0o600)
        folder.chmod(0o700)
    usual = tmp_path / "home/.config/spt-mcp"
    monkeypatch.setattr(live, "account_home", lambda: tmp_path / "account")

    def says(*folders, code=0, states=()):
        """What docker ps prints: the folders that run, and with --all the states of the containers of the usual one."""
        def run(command, **_):
            lines = states if "--all" in command else folders
            return subprocess.CompletedProcess(command, code, "".join(f"{line}\n" for line in lines), "")
        monkeypatch.setattr(live.subprocess, "run", run)

    says(one, example, tmp_path / "gone/spt-mcp")
    assert live.folders() == [one] and live.instead(usual) == one
    says(one, second)
    both = [running(one, 8801, made="2026-01-01T00:00:00"), running(second, 8811, made="2026-01-02T00:00:00")]
    monkeypatch.setattr(live, "setups", lambda: both)
    file = tmp_path / "claude.json"
    monkeypatch.setattr(live.clients, "known_files", lambda *_: [("claude", str(file))])
    assert live.instead(usual) == second   # The one made last, if no client says more.
    file.write_text(json.dumps({"mcpServers": {"spt-source": {"url": "http://127.0.0.1:8801/mcp"}}}))
    assert live.instead(usual) == one
    monkeypatch.setattr(live, "setups", lambda: [])
    assert live.instead(usual) is None
    says(one, code=1)
    assert live.folders() == [] and live.instead(usual) is None
    # What others can write to is not taken: a client would start what is in it.
    says(one)
    one.chmod(0o777)
    assert live.folders() == []
    one.chmod(0o700)
    monkeypatch.setattr(live.os, "getuid", lambda: -1)
    assert live.folders() == []
    monkeypatch.undo()
    monkeypatch.setattr(live, "account_home", lambda: tmp_path / "account")
    # A usual setup stays, also when it is stopped. Only one whose servers never ran gives way.
    usual.mkdir(parents=True)
    (usual / ".env").touch()
    (usual / "index").mkdir()
    for states, found in (([], None), (["exited", "exited"], None), (["running"], None), (["created"], one)):
        says(one, states=states)
        assert live.instead(usual) == found, states
    # New containers of a setup that was used can be in the same state.
    (usual / "index/index.sqlite").touch()
    assert live.instead(usual) is None
