"""The menu of `spt`, its checks and its repairs. tests/containers/qualify_menu.py tries them on real servers."""

import ast
import fcntl
import json
import os
import pty
import re
import signal
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

import pytest

if sys.platform != "linux":
    pytest.skip("the menu runs on Linux", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts")]
import check_up  # noqa: E402
import menu  # noqa: E402
import replace_ghidra  # noqa: E402
import spt_version  # noqa: E402

from tests.test_terminal_ui import START, in_terminal  # noqa: E402

CHOOSE = START + ("items = ['Do', ('1', 'Fuzz', 'a note'), ('2', 'Build', ''), 'Look', ('w', 'Write', '')]\n"
                  "print('answer', ui.choose(items, lambda: print('ABOVE')), flush=True)\n")


@pytest.mark.parametrize(("typed", "answer"), [
    (b"\r", "1"), (b"2", "2"), (b"w", "4"), (b"W", "4"), (b"\x1b[B\r", "2"), (b"\x1b[B\x1b[B\r", "4"), (b"\x1b[A\r", "4"), (b"\x1b[B\x1b[C", "2"),
    (b"x2", "2"), (b"q", "None"), (b"\x1b", "None"), (b"\x1b[D", "None"), (b"\x04", "None")])
def test_one_key_chooses(typed, answer):
    shown, same = in_terminal(CHOOSE, typed=typed, after="q back")
    assert shown.rstrip().endswith(f"answer {answer}") and same and "ABOVE" in shown


def test_a_window_too_small_for_keys_asks_for_a_line():
    shown, _ = in_terminal(CHOOSE, typed=b"9\nw\n", after="go back: ", rows=6)
    assert "Choose one of 1, 2, w" in shown and shown.rstrip().endswith("answer 4") and "\x1b[?1049h" not in shown


@pytest.mark.parametrize("size", [(40, 8), (60, 12), (100, 40)])
def test_the_list_fits_every_window(size):
    shown, _ = in_terminal(CHOOSE, typed=b"2", after="q back", columns=80, rows=30, resizes=[size])
    last = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", shown.split("\x1b[H")[-3])
    assert "Fuzz" in last and all(len(line) <= size[0] for line in last.splitlines())


# The command in ~/.local/bin

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(spt_version, "COMMAND", tmp_path / ".local/bin/spt-version")
    return tmp_path


def test_spt_starts_from_any_folder(home):
    folder = home / "a folder with 'quotes'"
    (folder / "scripts").mkdir(parents=True)
    (folder / "scripts/spt").write_text("import sys, os; print(os.getcwd(), sys.argv[1:])")
    path = spt_version.launcher(folder)
    done = subprocess.run([path, "images", "a b"], capture_output=True, text=True, cwd="/")
    assert done.stdout == "/ ['images', 'a b']\n"
    assert spt_version.launcher(folder) == path   # Again, as each setup does.
    (folder / "scripts/spt").unlink()
    done = subprocess.run([path], capture_output=True, text=True)
    assert done.returncode == 1 and str(folder) in done.stderr


def test_another_program_called_spt_stays(home):
    path = home / ".local/bin/spt"
    path.parent.mkdir(parents=True)
    path.write_text("mine")
    assert spt_version.launcher(ROOT) is None and path.read_text() == "mine"


# The check

ENV = """SPT_SOURCE_PORT='8801'
SPT_SEARCH_PORT='8803'
SPT_GHIDRA_PORT='8802'
SPT_GHIDRA_LOGIN='spt-login'
SPT_GHIDRA_IMAGE='reader'
SPT_MCP_IMAGE='search'
COMPOSE_PROFILES='ghidra'
"""


@pytest.fixture
def servers(tmp_path, monkeypatch):
    """The settings of three servers, and nothing that runs."""
    folder = tmp_path / "spt-mcp"
    folder.mkdir()
    (folder / ".env").write_text(ENV)
    (folder / "token").write_text("the-token\n")
    used = set()
    monkeypatch.setattr(check_up, "in_use", lambda port: port in used)
    monkeypatch.setattr(check_up.ghidra_login, "stored", lambda volume: True)
    monkeypatch.setattr(check_up.live, "folders", list)
    monkeypatch.setattr(check_up, "client_files", lambda home: [])
    monkeypatch.setattr(check_up.first_run, "servers_home", lambda: folder)
    monkeypatch.setattr(check_up.first_run, "SERVERS", folder)
    return folder, used


def line(servers, name, code, state=None, port=8801):
    return check_up.silent(servers[0], name, {"code": code, "message": "m"}, port, (state, "id", "number") if state else None)


def keys(line):
    return [repair.key for repair in check_up.repairs(line)]


def test_a_window_of_80_columns_shows_what_a_repair_does():
    """A new terminal has 80 columns, and beside "Write a report to send to someone" 37 of them are left."""
    repairs = [call.args[2] for call in ast.walk(ast.parse(Path(check_up.__file__).read_text())) if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "Repair"]
    does = [text.value for text in repairs if isinstance(text, ast.Constant)]
    assert len(does) > 7 and not [text for text in does if len(text) > 37]


def test_every_image_that_can_be_here_can_be_compared(monkeypatch):
    monkeypatch.setattr(check_up, "pack", lambda: None)
    monkeypatch.setattr(check_up, "replaced", lambda: None)
    monkeypatch.setattr(check_up.first_run, "is_clone", lambda: True)
    monkeypatch.setattr(check_up.first_run, "output", lambda *_: None)
    line, = check_up.image_lines([*check_up.first_run.testing_pack.IMAGES])
    assert line.role == "good" and "10 images" in line.text


@pytest.mark.parametrize(("name", "code", "state", "found", "repair"), [
    ("spt-source", "NOT_RUNNING", "exited", "NOT_RUNNING", "servers"),
    ("spt-source", "NOT_RUNNING", None, "NOT_RUNNING", "servers"),
    ("spt-source", "WRONG_TOKEN", "running", "WRONG_TOKEN", "servers"),
    ("spt-source", "OLDER_SERVER", "running", "OLDER_SERVER", "servers"),
    ("spt-source", "NO_ANSWER", "running", "NO_ANSWER", "servers"),
    ("spt-ghidra", "LOGIN_REFUSED", "running", "LOGIN_REFUSED", "login"),
    ("spt-ghidra", "SERVER_VERSION_UNSUPPORTED", "running", "SERVER_VERSION_UNSUPPORTED", "replace"),
])
def test_each_fault_has_its_repair(servers, name, code, state, found, repair):
    told = line(servers, name, code, state)
    assert (told.role, told.code, keys(told)) == ("bad", found, [repair])


def test_a_login_that_is_gone_is_asked_for(servers, monkeypatch):
    monkeypatch.setattr(check_up.ghidra_login, "stored", lambda volume: False)
    told = line(servers, "spt-ghidra", "NOT_RUNNING", "exited")
    assert told.code == "NO_LOGIN" and keys(told) == ["login"]


def test_a_taken_port_gets_one_that_no_server_wants(servers):
    servers[1].update({8801, 8804})
    told = line(servers, "spt-source", "NOT_SPT", "exited")
    # 8802 and 8803 are free now, but they belong to the two others.
    assert told.code == "PORT_TAKEN" and "8805" in check_up.repairs(told)[0].title


def test_another_setup_of_yours_is_named_and_may_stay(servers, tmp_path, monkeypatch):
    other = tmp_path / "other/spt-mcp"
    other.mkdir(parents=True)
    (other / ".env").write_text(ENV)
    monkeypatch.setattr(check_up.live, "folders", lambda: [servers[0], other])
    servers[1].add(8801)
    told = line(servers, "spt-source", "WRONG_TOKEN", "exited")
    assert told.code == "OTHER_SETUP" and str(other) in told.text and keys(told) == ["use", "stop"]


def test_a_question_decides_and_not_the_health(servers):
    health = {"details": {}}
    told = [*check_up.answered(servers[0], "spt-source", health, ("OOPS", "it broke"), None)]
    assert [one.role for one in told] == ["bad"] and "it broke" in told[0].text


# Putting things back

@pytest.mark.parametrize("here, seen, told", [("one", "", True), ("one", "one", False), (None, "", False), ("one", None, False)])
def test_an_exports_folder_that_the_server_does_not_see_is_no_success(servers, tmp_path, monkeypatch, here, seen, told):
    """A drive that was mounted on the folder after the server started. An empty folder of yours, or no answer of Docker, is no fault."""
    exports = tmp_path / "exports"
    exports.mkdir()
    if here:
        (exports / here).mkdir()
    (servers[0] / ".env").write_text(f"SPT_EXPORTS='{exports}'\n")
    asked = []
    monkeypatch.setattr(check_up.first_run, "output", lambda *command: asked.append(command) or seen)
    monkeypatch.setattr(check_up.first_run, "image_id", lambda name: None)
    monkeypatch.setattr(check_up, "folders_away", lambda home: {})
    monkeypatch.setattr(check_up.status, "settings", lambda home: ("t", {"spt-search": 8803}))
    monkeypatch.setattr(check_up.status, "look", lambda home: {"spt-search": {"state": "ready", "details": {}, "problem": None}})
    monkeypatch.setattr(check_up, "containers", lambda home: {"spt-search": ("running", None, "number")})
    monkeypatch.setattr(check_up, "question", lambda home, name: None)
    monkeypatch.setattr(check_up, "client_lines", lambda *_: [])
    restarted = []
    monkeypatch.setattr(check_up, "restarted", restarted.append)
    line, = check_up.server_lines(servers[0])
    assert (line.role, line.code) == (("bad", "FOLDER_NOT_SEEN") if told else ("good", None))
    if told:
        check_up.repairs(line)[0].run()
        assert restarted == [servers[0]] and asked == [("docker", "exec", "number", "ls", "-A", "/exports")]


@pytest.mark.parametrize("order", [(True, False), (False, True)])
def test_a_restart_is_not_lost_beside_a_server_that_does_not_run(servers, order):
    lines = [check_up.Line("bad", "spt-x", check_up.servers_again(servers[0], restart=restart)) for restart in order]
    assert check_up.offers(lines)["servers"].restarts


def repair(*files, key="clients"):
    return check_up.Repair(key, "title", "does", lambda: None, files)


def test_everything_comes_back(tmp_path, servers, request):
    request.addfinalizer(lambda umask=os.umask(0o077): os.umask(umask))
    changed, gone, new = (tmp_path / name for name in ("changed", "gone", "new"))
    changed.write_text("before")
    changed.chmod(0o640)
    gone.write_text("was here")
    kept = check_up.Kept(repair(changed, gone, new))
    changed.write_text("after")
    gone.unlink()
    new.write_text("made")
    assert kept.back() == []
    assert changed.read_text() == "before" and changed.stat().st_mode & 0o777 == 0o640
    assert gone.read_text() == "was here" and not new.exists()


def test_what_claude_code_wrote_meanwhile_stays(tmp_path, servers):
    path = tmp_path / ".claude.json"
    old = {"mcpServers": {"spt-source": {"url": "old"}, "mine": {"url": "x"}}, "starts": 1}
    path.write_text(json.dumps(old))
    kept = check_up.Kept(repair(path))
    path.write_text(json.dumps({"mcpServers": {"spt-source": {"command": "new"}, "spt-search": {"command": "new"}, check_up.clients.CHECK: {"url": "x"}, "mine": {"url": "x"}}, "starts": 1}))
    told = json.loads(path.read_text())
    path.write_text(json.dumps(told | {"starts": 2}))
    assert kept.back() == []
    assert json.loads(path.read_text()) == old | {"starts": 2}


def test_entries_of_a_project_come_back_and_a_login_from_during_the_repair_stays(tmp_path, servers):
    path = tmp_path / ".claude.json"
    old = {"mcpServers": {"spt-source": {"url": "old"}}, "projects": {"/code": {"mcpServers": {"spt-source": {"url": "mine"}}, "history": [1]}}}
    path.write_text(json.dumps(old))
    kept = check_up.Kept(repair(path))
    path.write_text(json.dumps({"mcpServers": {"spt-source": {"command": "new"}}, "projects": {"/code": {"mcpServers": {}, "history": [1, 2]}}, "login": "new"}))
    assert kept.back() == []
    old["projects"]["/code"]["history"].append(2)
    assert json.loads(path.read_text()) == old | {"login": "new"}


@pytest.mark.parametrize("own", ["", '\n[tui]\ntheme = "dark"\n'])
def test_codex_gets_its_entries_back(tmp_path, servers, own):
    path = tmp_path / "config.toml"
    path.write_text(CODEX)
    kept = check_up.Kept(repair(path))
    change = check_up.setup.codex_text
    path.write_text(change(CODEX, "spt-source", "http://127.0.0.1:8801/mcp", "python", ["connect.py", "spt-source"], replace=True) + own)
    assert kept.back() == []
    if own:
        assert tomllib.loads(path.read_text()) == tomllib.loads(CODEX) | {"tui": {"theme": "dark"}}
    else:
        assert path.read_text() == CODEX


CLAUDE = {"first": 1, "mcpServers": {"spt-source": {"url": "old"}}, "projects": {"/code": {"mcpServers": None, "history": [1]}}, "last": "é"}


def claude_changed(path):
    told = json.loads(path.read_text())
    told["mcpServers"] |= {"spt-source": {"command": "new"}, "spt-search": {"command": "new"}}
    path.write_text(json.dumps(told))


def codex_changed(path):
    text = check_up.setup.codex_text(path.read_bytes().decode().replace("\r\n", "\n"), "spt-source", "http://127.0.0.1:8801/mcp", "python", ["connect.py", "spt-source"], replace=True)
    path.write_bytes(text.replace("\n", "\r\n").encode())


@pytest.mark.parametrize("name, before, change", [
    (".claude.json", json.dumps(CLAUDE | {"projects": {}}, indent=4), Path.unlink), (".claude.json", json.dumps(CLAUDE, ensure_ascii=False), claude_changed),
    (".claude.json", '{"mcpServers": null, "starts": 7}\n', lambda path: path.write_text('{"mcpServers": {"spt-source": {"command": "new"}}, "starts": 7}')),
    ("config.toml", "CODEX", Path.unlink), ("config.toml", "CODEX", codex_changed)], ids=["claude gone", "no servers in a project", "no servers", "codex gone", "windows lines"])
def test_the_settings_of_a_client_come_back_with_the_same_bytes(tmp_path, servers, name, before, change):
    path, before = tmp_path / name, (CODEX.replace("\n", "\r\n") if before == "CODEX" else before).encode()
    path.write_bytes(before)
    kept = check_up.Kept(repair(path))
    change(path)
    assert not path.exists() or path.read_bytes() != before
    assert kept.back() == [] and path.read_bytes() == before


def test_what_codex_got_meanwhile_keeps_its_windows_lines(tmp_path, servers):
    path = tmp_path / "config.toml"
    path.write_bytes(CODEX.replace("\n", "\r\n").encode())
    kept = check_up.Kept(repair(path))
    codex_changed(path)
    path.write_bytes(path.read_bytes() + b'\r\n[tui]\r\ntheme = "dark"\r\n')
    assert kept.back() == []
    data = path.read_bytes()
    assert data.count(b"\n") == data.count(b"\r\n") and tomllib.loads(data.decode()) == tomllib.loads(CODEX) | {"tui": {"theme": "dark"}}


@pytest.mark.parametrize("profile, goes", [("", True), ("ghidra", False)])
def test_a_first_connection_that_failed_leaves_no_server(servers, monkeypatch, profile, goes):
    (servers[0] / ".env").write_text(ENV.replace("PROFILES='ghidra'", f"PROFILES='{profile}'"))
    said = []
    monkeypatch.setattr(check_up, "containers", lambda home: {"spt-source": ("running", "i", "1"), "spt-ghidra": ("running", "i", "2")})
    monkeypatch.setattr(check_up, "docker", lambda *words: said.append([str(word) for word in words]))
    monkeypatch.setattr(check_up, "settled", lambda *_, **__: None)
    assert check_up.Kept.servers_back(servers[0]) is None
    assert (["rm", "--force", "2"] in said) is goes and said[-1][0] == "compose" and ["rm", "--force", "1"] not in said


@pytest.mark.parametrize("answer, replaced, failed", [(3, True, None), (3, False, "the same Ghidra"), (1, True, check_up.ABOVE)])
def test_a_server_of_another_version_leads_to_another_ghidra(servers, monkeypatch, answer, replaced, failed):
    """The login was typed once. The setup of the server follows when the Ghidra is there."""
    done, ids = [], ["old"]
    monkeypatch.setattr(check_up.ghidra_login, "stored", lambda volume: False)
    monkeypatch.setattr(check_up.first_run, "image_id", lambda image: ids[-1])
    monkeypatch.setattr(check_up, "run_and_wait", lambda command, **_: done.append("login") or answer)
    monkeypatch.setattr(check_up, "again", lambda home, *options: done.append("setup"))
    monkeypatch.setattr(check_up, "containers", lambda home: {})
    one = check_up.login_again(servers[0], connect=True)
    one.replace = lambda: (done.append("replace"), ids.append("new") if replaced else None)
    if failed:
        with pytest.raises(check_up.Failed, match=failed):
            one.run()
        assert done == ["login", "replace"][:1 + (answer == 3)] and bool(one.stays) == (answer == 3)
    else:
        one.run()
        assert done == ["login", "replace", "setup"]


def test_a_drive_that_hangs_is_named_soon_and_ctrl_c_works(servers, tmp_path, monkeypatch):
    """The program that looks is one that never ends, as with a file server that is gone. Killing it does not help at once there."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/stat").write_text("#!/bin/sh\ncase $3 in */hangs*) exec sleep 60 ;; esac\n")
    (tmp_path / "bin/stat").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:{os.environ['PATH']}")
    monkeypatch.setattr(check_up, "SECONDS", 0.5)
    monkeypatch.setattr(check_up, "HUNG", {})
    monkeypatch.setattr(check_up.first_run, "docker_problem", lambda: None)
    monkeypatch.setattr(check_up, "here", lambda: ["search"])
    monkeypatch.setattr(check_up, "containers", lambda home: pytest.fail("it went on"))
    for name in ("projects", "documents"):
        (tmp_path / f"hangs/{name}").mkdir(parents=True)
    (servers[0] / ".env").write_text(ENV + f"SPT_PROJECTS='{tmp_path}/hangs/projects'\nSPT_EXPORTS='{tmp_path}'\nSPT_DOCUMENTS='{tmp_path}/hangs/documents'\n")
    monkeypatch.setattr(check_up.first_run, "FOLDER", tmp_path)
    began = check_up.time.monotonic()
    bad = [line for line in check_up.look(whole=False) if line.role == "bad"]
    assert [line.code for line in bad] == ["FOLDER_HANGS"] * 2 and f"{tmp_path}/hangs/projects does not answer. Its network drive hangs" in bad[0].text
    monkeypatch.setattr(check_up.first_run, "FOLDER", tmp_path / "hangs/spt-data")
    assert [(line.code, f"{tmp_path}/hangs/spt-data" in line.text) for line in check_up.look()] == [("FOLDER_HANGS", True)]
    assert check_up.time.monotonic() - began < 20   # It took 5 s on a busy machine. The program would hang for 60 s each time.
    monkeypatch.setattr(check_up, "SECONDS", 60)
    check_up.HUNG.clear()
    threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGINT)).start()
    with pytest.raises(KeyboardInterrupt):
        check_up.folder_away()


def test_the_setup_that_was_used_instead_is_left_as_it_was(tmp_path, servers, monkeypatch):
    mine, other = servers[0], tmp_path / "other/spt-mcp"
    other.mkdir(parents=True)
    (other / "token").write_text("theirs")
    kept = check_up.Kept(repair(mine / "token", other / "token", key="use"))
    monkeypatch.setattr(check_up.setup, "say", lambda *_: None)
    check_up.setup.adopt(mine, other)
    (other / "token").write_text("changed")
    assert mine.is_symlink() and kept.back() == []
    assert not mine.is_symlink() and (mine / "token").read_text() == "the-token\n" and (other / "token").read_text() == "theirs"


@pytest.fixture
def docker(servers, monkeypatch):
    """Containers and images that only change their state and their name."""
    states, images, said = {}, {"one": "new"}, []

    def run(*words):
        said.append(words)
        if words[0] in ("start", "stop"):
            states.update(dict.fromkeys(words[1:], "running" if words[0] == "start" else "exited"))
        if words[0] == "tag":
            images[words[2]] = words[1]
    monkeypatch.setattr(check_up, "docker", run)
    monkeypatch.setattr(check_up, "quietly", lambda name, *command, **_: run(*command[1:]) if command[0] == "docker" else None)
    monkeypatch.setattr(check_up, "containers", lambda folder: {name: (state, "", name) for name, state in states.items() if name.startswith(folder.parent.name)})
    monkeypatch.setattr(check_up.first_run, "image_id", images.get)
    monkeypatch.setattr(check_up, "settled", lambda *_, **__: None)
    return states, images, said


def test_the_servers_of_the_other_setup_run_again(tmp_path, servers, docker, monkeypatch):
    other, mine = tmp_path / "other/spt-mcp", f"{servers[0].parent.name}-source"
    before = {"other-source": "running", "other-search": "exited", mine: "exited"}
    docker[0].update(before)
    monkeypatch.setattr(check_up, "again", lambda *_: docker[0].update({mine: "running"}))
    stop = check_up.stop_other(servers[0], other)
    kept = check_up.Kept(stop)
    stop.run()
    assert docker[0] == {"other-source": "exited", "other-search": "exited", mine: "running"}
    assert kept.back() == [] and docker[0] == before


def test_an_image_gets_its_name_back(servers, docker):
    docker[1]["one"] = "old"
    kept = check_up.Kept(check_up.Repair("images", "t", "d", None, servers=True, images=["one"]))
    docker[1]["one"] = "new"
    assert kept.back() == [] and docker[1]["one"] == "old"
    assert docker[2][-1][0] == "compose"   # The servers start with it again.


@pytest.mark.parametrize(("before", "after", "key", "better"), [
    ({"spt-source": "bad"}, {"spt-source": "good"}, "servers", True),
    ({"spt-source": "bad", "spt-search": "bad"}, {"spt-source": "good", "spt-search": "bad"}, "servers", True),
    ({"spt-source": "bad"}, {"spt-source": "bad"}, "servers", False),   # Whatever its new reason is.
    ({"spt-source": "bad"}, {"DOCKER": "bad"}, "servers", False),
    ({"spt-source": "bad", "spt-search": "good"}, {"spt-source": "good", "spt-search": "bad"}, "servers", False),
    ({"images": "warn", "spt-search": "good"}, {"images": "good", "spt-search": "bad"}, "images", False),
    ({"images": "warn", "spt-search": "warn"}, {"images": "good", "spt-search": "bad"}, "images", False),
    ({"spt-source": "good"}, {"spt-source": "good", "spt-ghidra": "bad"}, "connect", False),
    ({"spt-source": "good"}, {"spt-source": "good", "spt-ghidra": "good", "Codex": "bad"}, "connect", True),
    ({"spt-source": "bad", "spt-search": "bad"}, {"spt-source": "good", "spt-search": "bad"}, "stop", False),
    ({"spt-source": "bad", "spt-search": "bad"}, {"spt-source": "good", "spt-search": "good"}, "stop", True),
    ({"spt-source": "bad"}, {"spt-source": "good", "Codex": "bad"}, "servers", True),   # Seen for the first time.
])
def test_better_means_better(before, after, key, better):
    before, after = ([check_up.Line(role, "x", repair(key=key) if role != "good" else None, name, about=name) for name, role in lines.items()]
                     for lines in (before, after))
    assert check_up.better(before, after, repair(key=key)) is better


def test_an_entry_of_your_own_is_named_and_stays(servers, tmp_path, monkeypatch):
    path = tmp_path / ".claude.json"
    entry = {"type": "http", "url": "http://localhost:9000/mcp"}
    path.write_text(json.dumps({"mcpServers": {"spt-dashboard": entry, "spt-ghidra": entry}}))
    (servers[0] / ".env").write_text(ENV.replace("'ghidra'", "''"))
    monkeypatch.setattr(check_up.status, "places", lambda home: [("claude", str(path))])
    monkeypatch.setattr(check_up, "run_setup", lambda *_, **__: None)
    lines = list(check_up.client_lines(servers[0]))
    assert [line.role for line in lines] == ["dim", "bad"] and "spt-dashboard" in lines[0].text and "spt-dashboard" not in lines[1].text
    check_up.entries(servers[0])
    assert json.loads(path.read_text())["mcpServers"] == {"spt-dashboard": entry}


REPAIR = f"""
import os, pathlib, signal, sys, time
sys.path.insert(0, {str(ROOT / "scripts")!r})
import menu
check_up, file = menu.check_up, pathlib.Path(sys.argv[1])
check_up.first_run.SERVERS = file.parent
def run():
    file.write_text("HALF")
    print("HALF WAY", flush=True)
    if sys.argv[2] == "fault": raise check_up.status.NoSetup("it is gone")
    if sys.argv[2] == "gone": os.kill(os.getpid(), signal.SIGHUP)
    # One long sleep can miss a signal that comes just before it, and Python then sees it only at its end.
    for _ in range(600): time.sleep(0.1)
menu.checked = lambda: []
menu.listen()
menu.repaired(check_up.Repair("servers", "Repair", "", run, [file]), [])
print("END", menu.leaving, flush=True)
"""


@pytest.mark.parametrize("how", ["fault", "gone", "ctrl-c"])
def test_whatever_ends_a_repair_the_old_state_is_back(tmp_path, how):
    file = tmp_path / "token"
    file.write_text("whole")
    shown, _ = in_terminal(REPAIR, file, how, typed=b"\x03\x03" if how == "ctrl-c" else b"", after="HALF WAY")
    assert file.read_text() == "whole"
    assert ("END" in shown) is (how != "gone") and ("What was there before is back" in shown) is (how != "gone")


REPLACE = f"""
import os, sys
sys.path.insert(0, {str(ROOT / "scripts")!r})
import menu
file = menu.Path(sys.argv[1])
if sys.argv[2] == "child":
    import replace_ghidra as r
    r.BEFORE, r.works_now, r.served = file.parent / "before.json", lambda: False, lambda: None
    r.number, r.ghidra_in = lambda image: file.read_text() if image == r.USED else image, lambda image: "12.2"
    r.docker = lambda *_, **__: r.subprocess.CompletedProcess([], 0, "", "")
    def lead(image, server=None):
        print("NOW", image, flush=True)
        r.time.sleep(0.5)
        file.write_text("old" if "before-" in image else image)
        if "before-" not in image:
            print("HALF WAY", flush=True)
            for _ in range(600): r.time.sleep(0.1)   # As in REPAIR.
    import time
    r.time, r.lead = time, lead
    for number in (r.signal.SIGHUP, r.signal.SIGTERM, r.signal.SIGINT): r.signal.signal(number, r.stop)
    r.use("new")
else:
    menu.listen()
    try:
        menu.check_up.run_and_wait([sys.executable, __file__, str(file), "child"])
    except KeyboardInterrupt:
        pass
    (file.parent / "end").write_text(str(menu.leaving))
"""


def test_a_server_that_kept_its_old_image_is_no_success(servers, docker, monkeypatch):
    """The setup ends with 3 then, because the server of before goes on and answers."""
    monkeypatch.setattr(replace_ghidra, "docker", lambda *_: subprocess.CompletedProcess([], 0, "", ""))
    for name, value in {"run_setup": lambda *_, **__: "It still runs as an earlier setup started it.", "settled": lambda home: None,
                        "question": lambda *_: None}.items():
        monkeypatch.setattr(check_up, name, value)
    monkeypatch.setattr(check_up.spt_version, "follow_quietly", lambda: None)
    monkeypatch.setattr(check_up.first_run, "servers_home", lambda: servers[0])
    monkeypatch.setattr(check_up.first_run, "image_id", lambda image: "new")
    monkeypatch.setattr(check_up, "containers", lambda home: {"spt-ghidra": ("running", "new", "1")})
    assert replace_ghidra.lead("one") is None
    monkeypatch.setattr(check_up, "containers", lambda home: {"spt-ghidra": ("running", "old", "1")})
    with pytest.raises(replace_ghidra.Problem, match="still runs with the image of before"):
        replace_ghidra.lead("one")


@pytest.mark.parametrize("number", [signal.SIGHUP, signal.SIGTERM])
def test_a_closed_window_brings_the_old_ghidra_back(tmp_path, number):
    script, file = tmp_path / "menu_and_child.py", tmp_path / "image"
    script.write_text(REPLACE)
    file.write_text("old")
    main, terminal = pty.openpty()
    child = subprocess.Popen([sys.executable, script, file, "menu"], stdin=terminal, stdout=terminal, stderr=terminal, start_new_session=True)
    os.close(terminal)
    shown = b""
    while b"HALF WAY" not in shown:
        shown += os.read(main, 4096)
    assert file.read_text() == "new"
    if number == signal.SIGHUP:
        os.close(main)
    child.send_signal(number)
    assert child.wait(30) == 0 and file.read_text() == "old"
    assert (tmp_path / "end").read_text() == str(int(number))


def test_a_second_ctrl_c_waits_for_the_command_to_end(tmp_path, monkeypatch):
    file = tmp_path / "file"
    program = f"import signal, time; signal.signal(15, lambda *_: (time.sleep(1), open({str(file)!r}, 'w').write('late'), exit())); print('GO', flush=True); time.sleep(60)"

    def stopped():
        with pytest.raises(KeyboardInterrupt):
            check_up.quietly("Work", sys.executable, "-c", program)
        assert file.read_text() == "late"   # It has ended, so nothing comes after this.
    timers = [threading.Timer(seconds, os.kill, (os.getpid(), signal.SIGINT)) for seconds in (1.5, 2)]
    for timer in timers:
        timer.start()
    stopped()


@pytest.mark.parametrize("line", [
    "Authorization: Bearer abc123", "Authorization: Token s3cret more", 'password="s3cret s3cret s3cret"', "https://user:s3cret@host/x", "X-Api-Key: s3cret",
    "SPT_PASS=s3cret", "passphrase: s3cret s3cret", "Cookie: a=s3cret; b=s3cret", '{"token": "s3cret", "port": 1}', r'{"text": "{\"token\":\"s3cret\"}"}', "the-token", "bearer abc123"])
def test_no_secret_is_in_a_report(servers, line):
    told = check_up.without_secrets(f"before\n{line}\nafter", servers[0])
    assert not [secret for secret in ("abc123", "s3cret", "the-token") if secret in told] and "before\n" in told and "\nafter" in told


def test_a_report_is_useful_and_private(tmp_path, servers, monkeypatch):
    monkeypatch.setattr(check_up.first_run, "output", lambda *command: "all of it")
    monkeypatch.setattr(check_up, "containers", lambda home: {})
    monkeypatch.setattr(check_up.first_run, "FOLDER", tmp_path / "spt-data")
    text = "spt-source runs with another token than the one in SPT's settings"
    path = check_up.report([check_up.Line("bad", text, code="WRONG_TOKEN")], "tried")
    told = path.read_text()
    assert path.stat().st_mode & 0o777 == 0o600 and "WRONG_TOKEN" in told and "tried" in told and text in told


CODEX = """model = "x"

[mcp_servers.spt-source]
url = "http://127.0.0.1:8791/mcp"
# mine

[mcp_servers.spt-source.http_headers]
Authorization = "Bearer old"

[mcp_servers.other]
command = "y"
"""


def test_one_entry_of_codex_goes_and_the_rest_stays():
    text = check_up.setup.codex_without(CODEX, "spt-source")
    assert "spt-source" not in text and text.startswith('model = "x"') and text.endswith('[mcp_servers.other]\ncommand = "y"\n')
    assert check_up.setup.codex_without(text, "spt-source") == text


def test_an_entry_of_your_own_is_replaced_only_when_asked():
    change = check_up.setup.codex_text
    with pytest.raises(check_up.setup.Failure, match="codex mcp remove"):
        change(CODEX, "spt-source", "http://127.0.0.1:8801/mcp", "python", ["connect.py", "spt-source"])
    text = change(CODEX, "spt-source", "http://127.0.0.1:8801/mcp", "python", ["connect.py", "spt-source"], replace=True)
    assert "8791" not in text and "Bearer" not in text and 'command = "python"' in text and 'command = "y"' in text


# Ghidra

READER = replace_ghidra.READER


@pytest.fixture
def ghidra(tmp_path, monkeypatch):
    """Docker's names of the images, and what spt-ghidra says with each."""
    images, answers = {f"{READER}:latest": "a" * 12, f"{READER}:ghidra-12.0.4": "b" * 12}, {"a" * 12: None, "b" * 12: None}

    def docker(*words, **_):
        good = words[0] != "tag" or words[1] in images
        if words[0] == "tag" and good:
            images[words[2]] = images[words[1]]
        return subprocess.CompletedProcess(words, 0 if good else 1, "", "")

    def lead(image, server=replace_ghidra.USED):
        docker("tag", image, replace_ghidra.USED)
        answer = answers[images[replace_ghidra.USED]]
        if isinstance(answer, BaseException):
            raise answer
        return answer
    monkeypatch.setattr(replace_ghidra, "docker", docker)
    monkeypatch.setattr(replace_ghidra, "number", images.get)
    monkeypatch.setattr(replace_ghidra, "ghidra_in", lambda image: {"a": "12.2", "b": "12.0.4"}[images[image][0]])
    monkeypatch.setattr(replace_ghidra, "lead", lead)
    monkeypatch.setattr(replace_ghidra, "served", lambda: replace_ghidra.USED)
    monkeypatch.setattr(replace_ghidra, "deaf", lambda: None)
    monkeypatch.setattr(replace_ghidra, "works_now", lambda: answers[images[replace_ghidra.USED]] is None)
    monkeypatch.setattr(replace_ghidra, "BEFORE", tmp_path / "config/ghidra-before.json")
    return images, answers


def used(ghidra):
    return ghidra[0][replace_ghidra.USED][0]


def test_a_new_ghidra_is_used_and_the_old_one_comes_back(ghidra):
    assert replace_ghidra.before() is None
    replace_ghidra.use(f"{READER}:ghidra-12.0.4")
    assert used(ghidra) == "b" and replace_ghidra.before() == {"image": f"{READER}:before-{'a' * 12}", "ghidra": "12.2"}
    replace_ghidra.use(replace_ghidra.before()["image"])
    assert used(ghidra) == "a" and replace_ghidra.before()["ghidra"] == "12.0.4"


@pytest.mark.parametrize("answer", ["no answer", replace_ghidra.Problem("it did not start"), KeyboardInterrupt()])
def test_a_ghidra_that_breaks_the_server_goes_again(ghidra, answer):
    ghidra[1]["b" * 12] = answer
    with pytest.raises(KeyboardInterrupt if isinstance(answer, KeyboardInterrupt) else replace_ghidra.Problem):
        replace_ghidra.use(f"{READER}:ghidra-12.0.4")
    assert used(ghidra) == "a" and replace_ghidra.before() is None


def test_a_ghidra_is_named_by_its_version(ghidra):
    replace_ghidra.use("12.0.4")
    assert used(ghidra) == "b"
    with pytest.raises(replace_ghidra.Problem, match="no image .*ghidra-9.9 "):
        replace_ghidra.use("9.9")


def test_no_ghidra_is_used_while_the_drive_of_spts_folder_is_missing(ghidra, monkeypatch, tmp_path):
    monkeypatch.setattr(check_up, "folder_away", lambda: tmp_path / "drive/spt-data")
    with pytest.raises(replace_ghidra.Problem, match="(?s)drive/spt-data, is not there. Nothing has changed.*network drive"):
        replace_ghidra.use("12.0.4")
    assert used(ghidra) == "a" and not (tmp_path / "drive").exists()


def test_a_way_back_that_fails_is_no_success(ghidra):
    ghidra[1].update({"b" * 12: "no answer"})
    first = replace_ghidra.lead

    def lead(image, server):
        if "before-" in image:
            raise replace_ghidra.Problem("Docker is gone")
        return first(image)
    replace_ghidra.lead = lead   # The fixture puts the real one back.
    with pytest.raises(replace_ghidra.Problem, match="(?s)NOT back: Docker is gone.*--use"):
        replace_ghidra.use(f"{READER}:ghidra-12.0.4")


@pytest.mark.parametrize("version", ["11.4", "of an unknown version"])
def test_an_image_without_a_ghidra_that_works_is_not_used(ghidra, monkeypatch, version):
    monkeypatch.setattr(replace_ghidra, "ghidra_in", lambda image: version)
    with pytest.raises(replace_ghidra.Problem):
        replace_ghidra.use(f"{READER}:ghidra-12.0.4")
    assert used(ghidra) == "a"


def test_a_server_that_gave_no_answer_before_does_not_stop_the_change(ghidra, capsys):
    ghidra[1].update({"a" * 12: "down", "b" * 12: "down"})
    replace_ghidra.use(f"{READER}:ghidra-12.0.4")
    assert used(ghidra) == "b" and "still gives no answer" in capsys.readouterr().out


def test_packages_are_found_where_people_keep_them(tmp_path, monkeypatch):
    monkeypatch.setattr(menu.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(menu.first_run, "FOLDER", tmp_path / "spt-data")
    monkeypatch.setattr(menu.first_run, "wsl", lambda: "")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "Downloads").mkdir()
    for name in ("Downloads/ghidra_12.0.4_PUBLIC.zip", "Downloads/other.zip", "Ghidra-ours.tar.gz", "ghidra.txt"):
        (tmp_path / name).touch()
    os.symlink(tmp_path / "Ghidra-ours.tar.gz", tmp_path / "Downloads/ghidra-link.tar.gz")
    assert sorted(menu.short(path) for path in menu.packages()) == ["~/Downloads/ghidra_12.0.4_PUBLIC.zip", "~/Ghidra-ours.tar.gz"]


def test_a_folder_whose_drive_is_missing_is_said_and_not_made(tmp_path, monkeypatch):
    folder, link, note = tmp_path / "drive/spt-data", tmp_path / "spt-mcp", tmp_path / "folder"
    for name, value in {"FOLDER": folder, "SERVERS": link, "docker_problem": lambda: None}.items():
        monkeypatch.setattr(check_up.first_run, name, value)
    monkeypatch.setattr(check_up.first_run.spt_folder, "NOTE", note)
    assert check_up.folder_away() is None   # Nobody has chosen one, so the setup can make it.
    note.write_text(f"{folder}\n")
    for whole in (True, False):
        lines = list(check_up.look(whole))
        assert [(line.role, line.code, line.repair) for line in lines] == [("bad", "FOLDER_AWAY", None)] and str(folder) in lines[0].text
    assert not folder.parent.exists()
    # The empty folder under a mount point does not hide it.
    folder.mkdir(parents=True)
    assert check_up.folder_away() is None
    link.symlink_to(folder / "servers")
    assert check_up.folder_away() == folder


def test_a_drive_that_gives_an_error_is_missing_too(servers, tmp_path, monkeypatch):
    def stale(path):
        raise OSError(116, "Stale file handle")
    folder = tmp_path / "drive"
    monkeypatch.setattr(check_up.first_run, "FOLDER", folder)
    monkeypatch.setattr(check_up.first_run.spt_folder, "NOTE", servers[0] / "token")
    monkeypatch.setattr(check_up.first_run, "docker_problem", lambda: None)
    (servers[0] / ".env").write_text(ENV + f"SPT_PROJECTS='{folder}'\n")
    monkeypatch.setattr(check_up.Path, "is_dir", stale)
    assert ["Stale file handle" in line.text for line in check_up.look()] == [True]
    assert "Stale file handle" in next(check_up.server_lines(servers[0])).text


def test_nothing_in_the_menu_makes_the_folder_while_its_drive_is_missing(monkeypatch):
    done = []
    monkeypatch.setattr(menu.ui, "choose", lambda *_: None if done else 0)
    monkeypatch.setattr(menu, "home_items", lambda: [("Add a job", "", lambda: done.append("made"))])
    monkeypatch.setattr(menu, "everything_ok", lambda: done.append("check"))
    monkeypatch.setattr(menu.State, "look", lambda self: None)
    for away, does in ((Path("/drive"), "check"), (None, "made")):
        done.clear()
        monkeypatch.setattr(check_up, "folder_away", lambda away=away: away)
        assert menu.menu() == 0 and done == [does]


def test_a_folder_of_the_servers_whose_drive_is_missing(servers, tmp_path, monkeypatch):
    drive, own = tmp_path / "drive", tmp_path / "spt-data"
    monkeypatch.setattr(check_up.first_run, "FOLDER", own)
    values = {"SPT_PROJECTS": drive / "code", "SPT_EXPORTS": own / "exports", "SPT_DOCUMENTS": drive / "documents"}
    (servers[0] / ".env").write_text(ENV + "".join(f"{key}='{value}'\n" for key, value in values.items()))
    assert check_up.folders_away(servers[0]) == {"projects": drive / "code", "documents": drive / "documents"}   # The setup makes the other one.
    # A home folder that is a link gives the same folder two names.
    (tmp_path / "link").symlink_to(tmp_path)
    monkeypatch.setattr(check_up.first_run, "FOLDER", tmp_path / "link/spt-data")
    assert "exports" not in check_up.folders_away(servers[0])
    monkeypatch.setattr(check_up.first_run, "FOLDER", own)
    lines = [line for line in check_up.server_lines(servers[0]) if line.role == "bad"]
    assert [line.code for line in lines[:2]] == ["FOLDER_AWAY"] * 2 and str(drive / "code") in lines[0].text
    told = {line.about: line for line in lines[2:]}
    assert told["spt-source"].repair is None and "has to be there first" in told["spt-source"].text
    (drive / "code").mkdir(parents=True)
    told = {line.about: line for line in check_up.server_lines(servers[0]) if line.role == "bad"}
    assert keys(told["spt-source"]) == ["servers"] and not told["spt-search"].repair   # Only the search reads the documents.
    for path in values.values():
        path.mkdir(parents=True, exist_ok=True)
    assert not check_up.folders_away(servers[0])
    assert all(line.repair for line in check_up.server_lines(servers[0]) if line.role == "bad")


def test_a_setup_from_the_menu_can_choose_another_place(tmp_path, monkeypatch):
    note = tmp_path / "note"
    monkeypatch.setattr(check_up.first_run, "FOLDER", tmp_path / "home/spt-data")
    monkeypatch.setattr(check_up.first_run, "SERVERS", tmp_path / "spt-mcp")
    monkeypatch.setattr(check_up.first_run.spt_folder, "NOTE", note)

    def set_up(*_, **__):
        (tmp_path / "disk/spt-data").mkdir(parents=True)
        note.write_text(f"{tmp_path}/disk/spt-data\n")
        return 0
    monkeypatch.setattr(check_up, "run_and_wait", set_up)
    monkeypatch.setattr(check_up.subprocess, "run", set_up)
    check_up.first_run_again()
    assert check_up.first_run.FOLDER == tmp_path / "disk/spt-data" and check_up.folder_away() is None


# A repair that was killed

@pytest.fixture
def notes(tmp_path, servers, monkeypatch):
    monkeypatch.setattr(check_up.first_run, "SAVED", tmp_path / "config/setup.json")
    monkeypatch.setattr(check_up.first_run, "docker_problem", lambda: None)
    monkeypatch.setattr(check_up, "folder_away", lambda: None)
    return tmp_path / "config/unfinished"


def killed(repair, change):
    """Run the change in a process of its own, which is gone in the middle of it."""
    child = os.fork()
    if not child:
        try:
            check_up.Kept(repair).__enter__()
            change()
        finally:
            os._exit(9)
    os.waitpid(child, 0)


def test_the_next_start_puts_back_what_a_killed_repair_changed(tmp_path, servers, docker, notes):
    changed, gone, new = (tmp_path / name for name in ("changed", "gone", "new"))
    changed.write_text("before")
    gone.write_text("here")
    docker[0].update({"other-source": "running"})
    repair = check_up.Repair("stop", "Stop those", "", None, [changed, gone, new], servers=True, images=["one"], setups=(servers[0], tmp_path / "other/spt-mcp"))

    def change():
        changed.write_text("after")
        gone.unlink()
        new.write_text("half")
        os._exit(9)
    killed(repair, change)
    note, = notes.iterdir()
    assert note.stat().st_mode & 0o777 == 0o600   # It can hold a token.
    docker[0].update({"other-source": "exited"})
    docker[1]["one"] = "another"
    assert check_up.finish() == [("good", '"Stop those" was cut off in the middle. What was there before is back.')]
    assert (changed.read_text(), gone.read_text(), new.exists()) == ("before", "here", False)
    assert docker[0]["other-source"] == "running" and docker[1]["one"] == "new"
    assert check_up.finish() == [] and not list(notes.iterdir())


def test_a_repair_within_another_comes_back_first(tmp_path, notes):
    path = tmp_path / "file"

    def outer():
        path.write_text("2")
        with check_up.Kept(repair(path)):
            path.write_text("3")
            os._exit(9)
    path.write_text("1")
    killed(repair(path), outer)
    assert len(check_up.finish()) == 2 and path.read_text() == "1"


def test_what_a_killed_menu_started_is_waited_for(tmp_path, notes):
    path, child = tmp_path / "file", None
    path.write_text("before")
    with check_up.Kept(repair(path)):
        child = subprocess.Popen(["sleep", "60"], pass_fds=check_up.NOTED)
        note, = notes.iterdir()
        kept = note.read_bytes()
        path.write_text("after")
        assert "still going on" in check_up.finish()[0][1] and path.read_text() == "after"
        os.link(note, tmp_path / "note")   # As if this process was killed here: the note stays, and only the child holds it.
    (tmp_path / "note").rename(note)
    try:
        assert note.read_bytes() == kept and "still going on" in check_up.finish()[0][1] and path.read_text() == "after"
    finally:
        child.kill()
        child.wait()
    assert "is back" in check_up.finish()[0][1] and path.read_text() == "before"


@pytest.mark.parametrize("name, value", [("docker_problem", "Docker does not run"), ("folder_away", Path("/gone"))])
def test_a_note_stays_until_docker_and_the_folder_are_there(tmp_path, notes, monkeypatch, name, value):
    path = tmp_path / "file"
    path.write_text("before")
    killed(repair(path), lambda: path.write_text("after"))
    with monkeypatch.context() as patch:
        patch.setattr(check_up.first_run if name == "docker_problem" else check_up, name, lambda: value)
        assert "comes back at the first start" in check_up.finish()[0][1] and path.read_text() == "after"
    assert check_up.finish() and path.read_text() == "before"


def test_a_change_that_was_done_again_stays(tmp_path, notes, capsys):
    """Another command does it after the kill. Without settle(), the next start of SPT would undo its good work."""
    path = tmp_path / "file"
    path.write_text("before")
    killed(repair(path), lambda: path.write_text("half"))
    check_up.settle(ValueError)
    assert "is back" in capsys.readouterr().out and path.read_text() == "before"
    with check_up.Kept(repair(path)):
        check_up.settle(ValueError)   # As the setup of the servers does within another change.
        path.write_text("good")
    assert not capsys.readouterr().out and check_up.finish() == [] and path.read_text() == "good"


@pytest.mark.parametrize("program, calls", [("scripts/first_run.py", "use_folder(args.work)"), ("scripts/replace_ghidra.py", "now = number(USED)"), ("mcp-servers/setup.py", 'remember(home, args)\n        given')])
def test_each_command_that_changes_the_setup_puts_back_first(program, calls):
    text = (Path(check_up.ROOT) / program).read_text(encoding="utf-8")
    assert 0 < text.find("check_up.settle(") < text.index(calls)


@pytest.mark.parametrize("still", ["away", "going on"])
def test_no_other_change_begins_before_it_is_put_back(tmp_path, notes, monkeypatch, still):
    """Its good work would be undone once the folder is there again, or if the other one is killed."""
    path = tmp_path / "file"
    path.write_text("before")
    killed(repair(path), lambda: path.write_text("half"))
    note, = notes.glob("*.json")
    with note.open() as held, monkeypatch.context() as patch:
        if still == "away":
            patch.setattr(check_up, "folder_away", lambda: Path("/gone"))
        else:
            fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(ValueError, match="cut off" if still == "away" else "still going on"):
            check_up.settle(ValueError)
    check_up.settle(ValueError)
    assert path.read_text() == "before" and check_up.finish() == []


def test_a_repair_of_the_open_menu_waits_for_it_too(tmp_path, notes, monkeypatch):
    path = tmp_path / "file"
    path.write_text("before")
    killed(repair(path), lambda: path.write_text("half"))
    looked = [check_up.Line("good", "looked again")]
    monkeypatch.setattr(menu, "checked", lambda: looked)
    good = check_up.Repair("port", "Ports", "", lambda: path.write_text("good"), [path])
    with monkeypatch.context() as patch:
        patch.setattr(check_up, "folder_away", lambda: Path("/gone"))
        lines, said = menu.repaired(good, ["as it was"])
        assert lines == ["as it was"] and said[1].endswith("Nothing has changed.") and path.read_text() == "half"
    assert menu.repaired(good, []) == (looked, None) and path.read_text() == "before"
    monkeypatch.setattr(check_up, "better", lambda *_: True)
    menu.repaired(good, [])
    assert check_up.finish() == [] and path.read_text() == "good"


def test_a_note_that_was_never_whole_goes_after_an_hour(notes):
    notes.mkdir(parents=True)
    for name, age in (("old.new", 4000), ("fresh.new", 10)):
        (notes / name).write_text("{")
        os.utime(notes / name, (time.time() - age,) * 2)
    assert check_up.finish() == [] and [path.name for path in notes.iterdir()] == ["fresh.new"]


def test_a_note_of_the_version_before_an_upgrade_undoes_nothing(tmp_path, notes, monkeypatch):
    path = tmp_path / "file"
    path.write_text("before")
    killed(repair(path), lambda: path.write_text("of the new version"))
    monkeypatch.setattr(check_up.spt_version, "state", lambda: {"active": "9.0.0"})
    assert "moved to another version" in check_up.finish()[0][1] and check_up.finish() == [] and path.read_text() == "of the new version"


def test_a_damaged_note_does_not_stop_the_menu(notes):
    notes.mkdir(parents=True)
    (notes / "1.json").write_text("{")
    assert "can't read it" in check_up.finish()[0][1] and check_up.finish() == []
