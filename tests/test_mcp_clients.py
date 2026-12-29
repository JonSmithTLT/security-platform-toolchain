"""Which Claude Code and Codex the setup of the servers uses, with several of them and with wrappers.

The programs here are small stand-ins that say and write what the real ones do."""

import importlib.util
import json
import sys
import tomllib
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
    monkeypatch.setattr(setup, "start", lambda *_: None)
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
    assert run(home, "--source-port", "8811") == 0
    assert "8811" in (home / "team/claude/.claude.json").read_text() and "8811" in (home / "team/codex/config.toml").read_text()
    assert "8811" not in (home / ".claude.json").read_text() + (home / ".codex/config.toml").read_text()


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
    assert run(home, "--claude", str(home / "mine")) == setup.CLIENTS_FAILED
    assert f"NOT set up: {home.parent}/raw/claude keeps its settings in {home}/team/claude" in capsys.readouterr().err
    assert not has(home / "mine") and not has(home / "team/claude") and has(home / ".codex")
    # The usual folder is a choice like any other.
    (home / ".claude").mkdir()
    assert run(home, "--claude", "~/.claude") == setup.CLIENTS_FAILED
    assert not has(home / ".claude") and not has(home / "team/claude")


def test_a_command_that_does_not_say_where_its_settings_are(home, capsys):
    for name in ("claude", "codex"):
        real = home.parent / "raw" / name
        program(home.parent / f"team/team-{name}", f'#!/bin/sh\nexport {clients.VARIABLES[name]}="$HOME/team/{name}"\n{real} "$@" >/dev/null\n')
    # An earlier setup of another Claude Code must not look like a success.
    assert run(home) == 0
    before = (home / ".claude.json").read_text()
    capsys.readouterr()
    assert run(home, "--claude", "team-claude", "--codex", "team-codex") == setup.CLIENTS_FAILED
    out, errors = capsys.readouterr()
    assert errors.count("did not say where it keeps its settings") == 2 and "--claude FOLDER" in errors and "--codex FOLDER" in errors
    assert "set up. Start" not in out and (home / ".claude.json").read_text() == before
    # Without a choice it is the usual folder, with a warning.
    for name in ("claude", "codex"):
        (home.parent / "raw" / name).rename(home.parent / f"real-{name}")
        program(home.parent / "raw" / name, f'#!/bin/sh\n{home.parent}/real-{name} "$@" >/dev/null\n')
    assert run(home, "--claude", "claude") == setup.CLIENTS_FAILED
    (home / ".config/spt-mcp/clients.json").unlink()
    capsys.readouterr()
    assert run(home) == 0
    said = capsys.readouterr().out
    assert "name its folder: --claude FOLDER" in said and "name its folder: --codex FOLDER" in said


def test_a_wrapper_that_takes_no_servers_gets_nothing(home, capsys):
    program(home.parent / "team/team-claude", "#!/bin/sh\necho unknown option >&2\nexit 1\n")
    program(home.parent / "team/team-codex", "exit 0\n")
    assert run(home, "--claude", "team-claude", "--codex", "team-codex") == setup.CLIENTS_FAILED
    errors = capsys.readouterr().err
    assert "did not add a server: unknown option" in errors and "needs a first line" in errors
    assert not (home / ".claude").exists() and not (home / ".codex").exists()


def test_a_named_folder_works_when_only_the_check_is_refused(home, capsys):
    (home / "mine").mkdir()
    real = (home.parent / "raw/claude").rename(home.parent / "real")
    program(home.parent / "raw/claude", f'#!/bin/sh\ncase "$*" in *spt-setup-check*) echo not allowed >&2; exit 1;; esac\nexec {real} "$@"\n')
    assert run(home) == setup.CLIENTS_FAILED and "did not add a server: not allowed" in capsys.readouterr().err
    assert run(home, "--claude", str(home / "mine")) == 0 and has(home / "mine")


def test_a_check_entry_that_stays_is_said(home, capsys):
    real = home.parent / "raw/claude"
    program(home.parent / "team/team-claude", f'#!/bin/sh\n[ "$2" = remove ] && exit 1\nexec {real} "$@"\n')
    assert run(home, "--claude", "team-claude") == setup.CLIENTS_FAILED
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
    assert run(home) == setup.CLIENTS_FAILED
    out, errors = capsys.readouterr()
    assert "team-claude, which an earlier setup was told to use, is not here any more" in errors
    assert not (home / ".claude.json").exists() and has(home / ".codex")
    (home / ".config/spt-mcp/clients.json").write_text("[")
    assert run(home) == 0 and has(home / ".claude", home / ".claude.json")


def test_a_command_that_starts_a_session_does_not_hold_the_setup(home, monkeypatch, capsys):
    monkeypatch.setattr(clients, "SECONDS", 0.5)
    program(home.parent / "team/team-claude", "#!/bin/sh\nexec sleep 20\n")
    assert run(home, "--claude", "team-claude") == setup.CLIENTS_FAILED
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
