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


RUNS = {"Id": "1", "RestartCount": 0, "State": {"Status": "running", "Health": {"Status": "healthy"}}, "HostConfig": {}, "Config": {"Labels": {"spt.token-id": "t"}}}


def runs_on(port, token="t"):
    return RUNS | {"HostConfig": {"PortBindings": {"8000/tcp": [{"HostPort": str(port)}]}}, "Config": {"Labels": {"spt.token-id": token}}, "Name": "/x"}


@pytest.fixture(autouse=True)
def installed(tmp_path, monkeypatch):
    """The clients that got the skills. No test here writes into the real home folder."""
    clients = []
    monkeypatch.setattr(setup.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(setup.spt_folder, "NOTE", tmp_path / ".config/spt/folder")
    monkeypatch.setattr(setup.spt_folder, "SAVED", tmp_path / ".config/spt/setup.json")
    monkeypatch.setattr(setup.skills, "install", lambda client, folder=None: clients.append(client) or ([], []))
    # No test here asks the Docker of this machine or starts a connection.
    monkeypatch.setattr(setup.live, "folders", lambda: [])
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS)
    monkeypatch.setattr(setup.live, "free", lambda port: True)
    monkeypatch.setattr(setup.person, "run", lambda *_, **__: 0)
    monkeypatch.setattr(setup.live, "tools", lambda command, arguments, server=None: (["search"], ""))
    return clients


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(setup, "owner", lambda image: (1234, 5678))
    (tmp_path / "code/app/.git").mkdir(parents=True)
    return tmp_path / "settings"


def own_commands(commands):
    """What was changed in Claude Code, without the questions where a client keeps its settings."""
    return [command for command in commands if command[2] in ("add-json", "remove") and setup.clients.CHECK not in command]


def program(home, name="spt-source"):
    command, arguments = setup.entry(home, name)
    return {"command": command, "args": arguments}


def options(home, **changes):
    return SimpleNamespace(**dict(dict(projects=str(home.parent / "code"), image="site/image:1", source_port=8801,
                                       ghidra=None, ghidra_image=None, ghidra_port=8802,
                                       search_port=8803, exports=str(home.parent / "code"), documents=str(home.parent / "code"),
                                       source_memory_mb=None, search_memory_mb=None, ghidra_heap_mb=None, ghidra_cores=None,
                                       new_token=False, log_level=None, log_format=None), **changes))


def asked(home, **changes):
    """The options as main() has them when it starts the servers."""
    return options(home, **dict(dict(broken={}, fixed=set(), before=set(), refused=False), **changes))


def test_the_token_is_private_and_kept_until_a_new_one_is_asked_for(home):
    setup.configure(home, options(home))
    token = (home / "token").read_text()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}\n", token)
    assert json.loads((home / "headers.json").read_text()) == {"Authorization": f"Bearer {token.strip()}"}
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    for path in home.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.name == "index" else 0o600), path.name
    first = (home / ".env").read_text()
    setup.configure(home, options(home))
    assert (home / "token").read_text() == token and (home / ".env").read_text() == first
    # A setup that is refused leaves the working token alone.
    with pytest.raises(setup.Failure):
        setup.configure(home, options(home, new_token=True, projects=str(home / "gone")))
    assert (home / "token").read_text() == token
    setup.configure(home, options(home, new_token=True))
    settings = (home / ".env").read_text()
    assert (home / "token").read_text() != token and token.strip() not in settings
    ident = re.compile(r"SPT_TOKEN_ID='(\w+)'")
    assert ident.search(settings)[1] != ident.search(first)[1]
    assert "SPT_UID='1234'\nSPT_GID='5678'\nSPT_MCP_IMAGE='site/image:1'\n" in settings
    names = set(re.findall(r"^(\w+)=", settings, re.MULTILINE))
    compose = (home / "compose.yml").read_text()
    assert compose == (ROOT / "mcp-servers/compose.yml").read_text()
    assert set(re.findall(r"\$\{(\w+)", compose)) | {"COMPOSE_PROFILES"} == names


def test_the_memory_of_the_servers_can_be_set_and_is_kept(home):
    def limits():
        return dict(re.findall(r"^SPT_(\w+_MB)='(\d+)'$", (home / ".env").read_text(), re.MULTILINE))

    setup.configure(home, options(home))
    usual = {"SOURCE_MEMORY_MB": "8192", "SEARCH_MEMORY_MB": "3072", "GHIDRA_HEAP_MB": "3072", "GHIDRA_MEMORY_MB": "7168"}
    assert limits() == usual
    assert set(re.findall(r"\{SPT_(\w+_MB):-(\d+)\}", (home / "compose.yml").read_text())) == set(usual.items())
    setup.configure(home, options(home, ghidra_heap_mb=12288, search_memory_mb=6000))
    changed = usual | {"GHIDRA_HEAP_MB": "12288", "GHIDRA_MEMORY_MB": "16384", "SEARCH_MEMORY_MB": "6000"}
    assert limits() == changed
    setup.configure(home, options(home))  # such as when spt init runs again
    assert limits() == changed
    with pytest.raises(setup.Failure, match="--ghidra-heap-mb must be from 512 to 32768, not 40000"):
        setup.configure(home, options(home, ghidra_heap_mb=40000))
    assert limits() == changed


def test_the_cores_of_ghidra_can_be_set_and_are_kept(home):
    def cores():
        return re.search(r"^SPT_GHIDRA_CORES='(.*)'$", (home / ".env").read_text(), re.MULTILINE)[1]

    setup.configure(home, options(home))
    assert cores() == "half"
    assert '--cores, "${SPT_GHIDRA_CORES:-half}"' in (home / "compose.yml").read_text()
    for given, kept in (("16", "16"), (None, "16"), ("all", "all")):
        setup.configure(home, options(home, ghidra_cores=given))
        assert cores() == kept
    for wrong in ("0", "many", "1.5"):
        with pytest.raises(setup.Failure, match="--ghidra-cores must be"):
            setup.configure(home, options(home, ghidra_cores=wrong))
    assert cores() == "all"
    text = (home / ".env").read_text()
    (home / ".env").write_text(text.replace("SPT_GHIDRA_CORES='all'", "SPT_GHIDRA_CORES='junk'"))
    setup.configure(home, options(home))
    assert cores() == "half"


def test_the_settings_of_the_logs_are_kept(home):
    def logs():
        return re.findall(r"^SPT_LOG_\w+='(\w+)'$", (home / ".env").read_text(), re.MULTILINE)

    setup.configure(home, options(home))
    assert logs() == ["info", "text"]
    setup.configure(home, options(home, log_format="json", log_level="debug"))
    setup.configure(home, options(home, log_level="warn"))
    assert logs() == ["warn", "json"]
    text = (home / ".env").read_text()
    (home / ".env").write_text(text.replace("'warn'", "'loud'").replace("SPT_SOURCE_MEMORY_MB='8192'", "SPT_SOURCE_MEMORY_MB='8g'"))
    setup.configure(home, options(home))
    assert logs() == ["info", "json"] and "SPT_SOURCE_MEMORY_MB='8192'\n" in (home / ".env").read_text()


def test_the_check_of_the_ghidra_server_sets_what_the_compose_file_needs():
    # Compose reads the whole file, also to start one server.
    script = (ROOT / ".github/ci/qualify-reader-server.sh").read_text()
    needed = re.findall(r"\$\{(\w+):?\?", (ROOT / "mcp-servers/compose.yml").read_text())
    assert {name for name in needed if f"\n{name}=" not in script} == set()


def test_the_ghidra_server_is_set_up_only_when_asked_for(home, tmp_path, monkeypatch, capsys):
    setup.configure(home, options(home))
    assert "COMPOSE_PROFILES=''\n" in (home / ".env").read_text()
    setup.configure(home, options(home, ghidra="spt-ghidra-1234", ghidra_image="site/reader:1", ghidra_port=8812))
    text = (home / ".env").read_text()
    assert ("SPT_GHIDRA_IMAGE='site/reader:1'\nSPT_GHIDRA_PORT='8812'\nSPT_GHIDRA_LOGIN='spt-ghidra-1234'\n"
            "COMPOSE_PROFILES='ghidra'\n") in text
    seen = []
    monkeypatch.setattr(setup.subprocess, "run",
                        lambda command, **_: seen.append(command) or subprocess.CompletedProcess(
                            command, 0, "0123abcd" if "ps" in command else ""))
    monkeypatch.setattr(setup.person, "run", lambda name, command, said, **_: seen.append(command) or 0)
    monkeypatch.setattr(setup.live, "clear", lambda home: None)
    assert setup.start(home, asked(home, ghidra="x")) == {}
    # One command for each: Compose stops all servers of a command when one of them fails.
    assert [command[-1] for command in seen if "up" in command] == ["source", "search", "ghidra"] and len(seen) == 3
    # A setup without it takes the one of an earlier setup away, and says what stays.
    setup.start(home, asked(home))
    assert [next(word for word in ("ps", "rm", "up") if word in command) for command in seen[3:]] == ["ps", "rm", "up", "up"]
    assert "spt-ghidra was removed, because this setup is without it." in capsys.readouterr().out


def test_the_ghidra_login_is_stored_once_and_asked_for_only_in_a_terminal(home, tmp_path, monkeypatch, capsys):
    login, calls = setup.ghidra_login, []
    monkeypatch.setattr(login, "storage", lambda: "spt-ghidra-1234")
    monkeypatch.setattr(login, "before", lambda *_: "stored" in calls)
    monkeypatch.setattr(login, "protect", lambda: None)
    monkeypatch.setattr(login, "take_over", lambda folder, *rest: calls.append((folder, *rest)))
    monkeypatch.setattr(login, "ask_until_it_works", lambda *_: "stored" in calls)
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, 0, ""))
    monkeypatch.setattr(setup.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    with pytest.raises(setup.Failure, match="--ghidra-image"):
        setup.ghidra_storage(options(home, ghidra=True))
    chosen = options(home, ghidra=True, ghidra_image="site/reader:1")
    with pytest.raises(setup.Failure, match="ghidra_login.py --image site/reader:1"):
        setup.ghidra_storage(chosen)
    monkeypatch.setattr(setup.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    # Leaving it out does not stop the other servers.
    assert setup.ghidra_storage(chosen) is None and "left out" in capsys.readouterr().out
    folder = options(home, ghidra=str(tmp_path), ghidra_image="site/reader:1")
    assert setup.ghidra_storage(folder) == "spt-ghidra-1234"
    assert calls == [(tmp_path, "site/reader:1", "spt-ghidra-1234", 1234)]
    calls.append("stored")
    assert setup.ghidra_storage(chosen) == "spt-ghidra-1234"


@pytest.fixture
def token(tmp_path, monkeypatch):
    """A token that other users can get to, and a Docker that gives containers the usual user numbers."""
    path = tmp_path / "token"
    path.write_text("example")
    path.chmod(0o644)
    status = setup.Path.stat
    # The folders above, up to the temporary folder of the machine, are private in some places.
    monkeypatch.setattr(setup.Path, "stat", lambda self, **options: status(self, **options) if self.is_relative_to(tmp_path)
                        else SimpleNamespace(st_mode=0o755))
    tmp_path.chmod(0o755)
    docker_says(monkeypatch, "[name=seccomp,profile=builtin name=cgroupns]")
    return path


def docker_says(monkeypatch, options, code=0):
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, code, options))


def mode(path):
    return stat.S_IMODE(path.lstat().st_mode)


@pytest.mark.parametrize("folder, file, told", [
    (0o755, 0o644, True), (0o750, 0o640, True), (0o700, 0o644, False), (0o710, 0o604, True), (0o755, 0o600, False)])
def test_a_token_that_was_opened_is_closed(token, folder, file, told):
    token.parent.chmod(folder)
    token.chmod(file)
    assert setup.close(token) == told
    # The folder can be one that a team shares, so it stays as it was.
    assert mode(token) == 0o600 and mode(token.parent) == folder and token.read_text() == "example"


@pytest.mark.parametrize("options, code", [("[name=userns]", 0), ("", 1)])
def test_a_token_that_a_container_may_need_open_is_left_alone(token, monkeypatch, options, code):
    docker_says(monkeypatch, options, code)
    assert not setup.close(token) and mode(token) == 0o644


def test_a_token_of_somebody_else_or_behind_a_link_is_left_alone(token, tmp_path, monkeypatch):
    (tmp_path / "link").symlink_to(token)
    assert not setup.close(tmp_path / "link") and not setup.close(tmp_path / "missing")
    monkeypatch.setattr(setup.os, "getuid", lambda: token.lstat().st_uid + 1)
    assert not setup.close(token) and mode(token) == 0o644


def test_a_folder_that_refuses_or_ignores_permissions_does_not_stop_the_setup(token, monkeypatch):
    def refuse(self, mode):
        raise PermissionError
    for chmod in (refuse, lambda self, mode: None):
        monkeypatch.setattr(setup.Path, "chmod", chmod)
        assert not setup.close(token)


@pytest.mark.parametrize("name", ["token", "headers.json"])
def test_a_setup_closes_the_token_says_so_and_keeps_it(token, home, monkeypatch, capsys, name):
    run = ["--projects", str(home.parent / "code"), "--home", str(home), "--no-clients"]
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    assert setup.main(run) == 0 and "--new-token" not in capsys.readouterr().out
    before = (home / "token").read_text()
    home.chmod(0o755)
    (home / name).chmod(0o644)
    # Said also when the setup then fails, because the next one finds the file closed.
    write = setup.write
    monkeypatch.setattr(setup, "write", lambda *_: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        setup.main(run)
    assert "--new-token" in capsys.readouterr().out and mode(home / name) == 0o600
    monkeypatch.setattr(setup, "write", write)
    # A client on Windows has a copy, so the setup never changes the token by itself.
    assert setup.main(run) == 0 and (home / "token").read_text() == before
    assert setup.main([*run, "--new-token"]) == 0 and "may have been" not in capsys.readouterr().out
    assert (home / "token").read_text() != before


def test_a_readable_password_is_not_forgotten_when_a_setup_stops(home, tmp_path):
    assert setup.old_login(home) is None
    setup.old_login(home, tmp_path / "old", 1234)
    assert setup.old_login(home) == (tmp_path / "old", 1234)
    assert stat.S_IMODE((home / "old-login.json").stat().st_mode) == 0o600
    # From the settings of a version that used the folder itself.
    (home / "old-login.json").unlink()
    (home / ".env").write_text("SPT_GHIDRA_SETTINGS='/ghidra'\n")
    assert setup.old_login(home) == (Path("/ghidra"), False)
    (home / "old-login.json").unlink()
    (home / ".env").write_text(f"SPT_GHIDRA_SETTINGS='{home}'\n")
    assert setup.old_login(home) is None


@pytest.mark.parametrize("change, reminded", [
    (None, False),                                            # Checked, told once, and kept by choice.
    ("another server still reads it", True),
    ("the password was changed after the check", True)])
def test_the_setup_reminds_of_a_readable_password_until_it_is_dealt_with(home, tmp_path, monkeypatch, capsys, change, reminded):
    folder = tmp_path / "old"
    folder.mkdir()
    (folder / "password").write_text("example")
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup, "ghidra_storage", lambda args: "spt-ghidra-1234")
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup.ghidra_login, "served_from", lambda _: change == "another server still reads it")
    monkeypatch.setattr(setup.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    setup.old_login(home, folder, 1 if change and "changed" in change else setup.ghidra_login.changed(folder))
    run = ["--projects", str(home.parent / "code"), "--home", str(home), "--no-clients", "--ghidra", "--ghidra-image", "a:1"]
    assert setup.main(run) == 0
    assert str(folder) in capsys.readouterr().out and (folder / "password").is_file()
    assert setup.main(run) == 0
    assert (str(folder) in capsys.readouterr().out) == reminded


def test_two_people_on_one_machine_get_their_own_servers(home, tmp_path):
    names = set()
    for folder in (home, tmp_path / "other"):
        setup.configure(folder, options(home))
        names.add(re.search(r"SPT_NAME='(spt-mcp-\w+)'", (folder / ".env").read_text())[1])
    assert len(names) == 2


def test_the_exports_folder_is_made_only_when_it_is_the_default(home, tmp_path, monkeypatch):
    monkeypatch.setattr(setup.Path, "home", lambda: tmp_path)
    with pytest.raises(setup.Failure, match="no folder"):
        setup.configure(home, options(home, exports=str(tmp_path / "typo")))
    assert not home.exists()
    setup.configure(home, options(home, exports=None, documents=None))
    assert f"SPT_EXPORTS='{tmp_path / 'spt-data/exports'}'" in (home / ".env").read_text()
    assert f"SPT_DOCUMENTS='{tmp_path / 'spt-data/documents'}'" in (home / ".env").read_text()
    assert [stat.S_IMODE(folder.stat().st_mode) for folder in (tmp_path / "spt-data/exports", home / "index")] == [0o700, 0o700]


def test_the_compose_file_restarts_and_confines_every_server():
    text = (ROOT / "mcp-servers/compose.yml").read_text(encoding="utf-8")
    assert "restart: unless-stopped" in text and "read_only: true" in text and "cap_drop: [ALL]" in text
    services = text.split("\nservices:\n")[1].split("\nsecrets:\n")[0]
    names = re.findall(r"^  (\w+):$", services, re.MULTILINE)
    assert names and services.count("<<: *server") == len(names)
    # A port without an address would open the server to the network.
    ports = re.findall(r"ports: (.*)", services)
    assert len(ports) == len(names) and all(re.fullmatch(r'\["127\.0\.0\.1:\$\{\w+:-\d+\}:8000"\]', p) for p in ports)


def test_the_compose_file_uses_the_settings_that_keep_setups_apart():
    lines = [line.split("   #")[0].rstrip() for line in
             (ROOT / "mcp-servers/compose.yml").read_text(encoding="utf-8").splitlines()]
    assert "name: ${SPT_NAME:?Run setup.py}" in lines
    # Without this label a new token would not make a new container, and clients would get 401.
    assert '  labels: {spt.token-id: "${SPT_TOKEN_ID:?Run setup.py}"}' in lines
    # Docker can put its client's proxy into every container.
    assert any(line.startswith('    test: [CMD, curl, --noproxy, "*",') for line in lines)


def test_variables_of_the_shell_do_not_change_the_servers(home, monkeypatch):
    seen = []
    monkeypatch.setattr(setup.subprocess, "run",
                        lambda command, env, **_: seen.append(env) or subprocess.CompletedProcess(command, 0, ""))
    monkeypatch.setattr(setup.person, "run", lambda *_, env: seen.append(env) or 0)
    monkeypatch.setattr(setup.live, "clear", lambda home: None)
    for name in ("COMPOSE_PROJECT_NAME", "SPT_SOURCE_PORT", "DOCKER_HOST"):
        monkeypatch.setenv(name, "x")
    setup.start(home, asked(home))
    assert len(seen) == 3 and all(env["DOCKER_HOST"] == "x" and not any(name.startswith(("COMPOSE_", "SPT_")) for name in env) for env in seen)


def test_only_containers_that_never_started_are_cleared(home, monkeypatch):
    """A setup that was killed in the middle leaves one. Compose would leave it as it is, and the server would not run."""
    seen = []
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: seen.append(command) or subprocess.CompletedProcess(command, 0, "one\ntwo\n" if "ps" in command else ""))
    setup.live.clear(home)
    assert seen[0][-3:] == [f"label={setup.live.FOLDER}={home.resolve()}", "--filter", "status=created"] and seen[1:] == [["docker", "rm", "one", "two"]]


def fails(*names, saying="no such thing"):
    """Docker Compose that cannot start some servers."""
    def run(name, command, said, **_):
        if (bad := name.removeprefix("Starting ") in names):
            said.append(f"Error response from daemon: {saying}")
        return int(bad)
    return run


@pytest.mark.parametrize("there, hint", [(1, "There is no image site/image:1"), (0, "Docker says: no such thing")])
def test_the_reason_is_named_for_the_server_that_did_not_start(home, monkeypatch, there, hint):
    setup.configure(home, options(home))
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **options: subprocess.CompletedProcess(
        command, {"image": there, "run": 0}.get(command[1], 1), "", ""))
    monkeypatch.setattr(setup.person, "run", fails("spt-search"))
    monkeypatch.setattr(setup.live, "container", lambda folder, server: None if server == "spt-search" else RUNS)
    found = setup.start(home, asked(home))
    assert list(found) == ["spt-search"] and found["spt-search"].startswith(hint)
    # Compose leaves the old one when it cannot make the new one.
    same_token(monkeypatch)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS)
    assert setup.start(home, asked(home))["spt-search"].startswith(f"{setup.GOES_ON} {hint}")


@pytest.mark.parametrize("state, reason", [
    ({"Status": "restarting", "ExitCode": 3, "Health": {"Status": "starting"}}, "It ended with exit code 3. Its last line is: “no such option”."),
    ({"Status": "exited", "ExitCode": 137, "OOMKilled": True}, "It needed more memory than it may use."),
    ({"Status": "running", "ExitCode": 0, "Health": {"Status": "unhealthy"}}, "It hangs: Docker's check of it gets no answer.")])
def test_a_server_that_ends_at_once_is_not_waited_for_and_says_why(home, monkeypatch, state, reason):
    setup.configure(home, options(home))
    looks = []

    def container(folder, server):
        if server == "spt-source":
            return RUNS
        looks.append(server)
        return RUNS | {"State": state, "RestartCount": len(looks)}

    monkeypatch.setattr(setup.live, "container", container)
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(
        command, 0, "no such option" if command[1] == "logs" else "", ""))
    found = setup.start(home, asked(home))
    assert list(found) == ["spt-search"] and found["spt-search"].startswith(reason) and len(looks) < 20   # Not until the end of its time.


def same_token(monkeypatch):
    kept = setup.saved
    monkeypatch.setattr(setup, "saved", lambda home: kept(home) and kept(home) | {"SPT_TOKEN_ID": "t"})


def port_of(home, name):
    return int(setup.saved(home)[setup.SERVERS[name][0]])


def test_a_port_of_another_program_is_left_to_it_and_the_next_free_one_is_kept(home, monkeypatch, capsys):
    monkeypatch.setattr(setup.live, "free", lambda port: port not in (8803, 8813))
    setup.configure(home, options(home))
    chosen = asked(home)
    assert setup.start(home, chosen) == {} and port_of(home, "spt-search") == chosen.search_port == 8833 and port_of(home, "spt-source") == 8801
    said = capsys.readouterr().out
    assert "Another program has port 8803, so spt-search uses 8833" in said and "needs the new one" not in said   # Nobody had the old one.
    # The next setup goes on with it.
    again = options(home, search_port=None, source_port=None, ghidra_port=None, no_ghidra=False)
    setup.remember(home, again)
    assert again.search_port == 8833 and not again.fixed and again.before == {"spt-source", "spt-search"}
    # A port that you name stays, and its own server on it is no other program.
    monkeypatch.setattr(setup.live, "free", lambda port: False)
    given = options(home, search_port=8813, source_port=None, no_ghidra=False)
    setup.remember(home, given)
    same_token(monkeypatch)
    setup.set_port(home, given, "spt-search", 8813)   # As configure() did.
    monkeypatch.setattr(setup.live, "container", lambda folder, server: runs_on({"spt-source": 8801, "spt-search": 8833}.get(server, 1)))
    monkeypatch.setattr(setup.live, "pause", lambda *_: pytest.fail("stopped"))
    found = setup.start(home, given)
    assert found == {"spt-search": f"{setup.GOES_ON} Another program has port 8813. Name another one with --search-port."} and given.search_port == 8833
    # It goes on where it was, and the clients read that port.
    assert port_of(home, "spt-search") == 8833
    # The same command again is still a choice, and one that spt init or spt-version repeats is none.
    for repeated, fixed in (("0", {"search_port"}), ("1", set())):
        monkeypatch.setenv("SPT_SETTINGS_REPEATED", repeated)
        given = options(home, search_port=8833, source_port=None, ghidra_port=None, no_ghidra=False)
        setup.remember(home, given)
        assert given.fixed == fixed


def test_two_servers_cannot_have_one_port(home):
    with pytest.raises(setup.Failure, match="a port of its own"):
        setup.remember(home, options(home, search_port=8801, no_ghidra=False))


def test_a_server_that_goes_on_with_the_old_token_is_stopped(home, monkeypatch):
    setup.configure(home, options(home))
    stopped = []
    monkeypatch.setattr(setup.live, "pause", stopped.append)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: runs_on(8803, "old"))
    found = setup.goes_on(home, asked(home), "spt-search", "There is no image.")
    assert stopped == [{"containers": ["1"]}] and found == "There is no image. The one of before was stopped, because it still took the old token."

    # Also one that is still starting.
    monkeypatch.setattr(setup.live, "container", lambda folder, server: runs_on(8803, "old") | {"State": {"Status": "running", "Health": {"Status": "starting"}}})
    assert "was stopped" in setup.goes_on(home, asked(home), "spt-search", "There is no image.") and len(stopped) == 2

    def broken(setup):
        raise ValueError("no")
    monkeypatch.setattr(setup.live, "pause", broken)
    assert "TAKES THE OLD TOKEN" in setup.goes_on(home, asked(home), "spt-search", "There is no image.")


def test_ports_that_change_places_stop_no_server_when_the_image_is_missing(home, monkeypatch):
    setup.configure(home, options(home))
    same_token(monkeypatch)
    monkeypatch.setattr(setup.live, "free", lambda port: port not in (8801, 8803))
    monkeypatch.setattr(setup.live, "container", lambda folder, server: runs_on({"spt-source": 8801, "spt-search": 8803}.get(server, 1)))
    monkeypatch.setattr(setup.live, "pause", lambda *_: pytest.fail("stopped"))
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, int(command[1] == "image"), "", ""))
    found = setup.start(home, asked(home, source_port=8803, search_port=8801, fixed={"source_port", "search_port"}))
    assert all(reason.startswith(f"{setup.GOES_ON} There is no image") for reason in found.values()) and len(found) == 2
    assert port_of(home, "spt-source") == 8801 and port_of(home, "spt-search") == 8803


def test_only_the_servers_on_the_ports_that_are_needed_are_stopped(monkeypatch, tmp_path):
    stopped = []
    monkeypatch.setattr(setup.live, "pause", stopped.append)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: runs_on(8802) | {"Id": "g"} if server == "spt-ghidra" else runs_on(8801))
    assert setup.live.stop_on(tmp_path, {8802}) == ["spt-ghidra"] and stopped == [{"containers": ["g"]}]


def test_a_port_that_only_docker_finds_taken_is_changed_too(home, monkeypatch):
    setup.configure(home, options(home))
    tries = []

    def run(name, command, said, **_):
        tries.append(name)
        if len(tries) < 3:
            said.append("Error: Bind for 127.0.0.1:8801 failed: port is already allocated")
        return int(len(tries) < 3)

    monkeypatch.setattr(setup.person, "run", run)
    assert setup.start(home, asked(home)) == {} and port_of(home, "spt-source") == 8831


@pytest.mark.parametrize("yes", [True, False])
def test_a_port_does_not_change_without_a_question_when_somebody_has_it_typed_in(home, tmp_path, monkeypatch, capsys, yes):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    (tmp_path / "config.toml").write_text('[mcp_servers.mine]\nurl = "http://localhost:8803/mcp"\n')
    monkeypatch.setattr(setup.live, "free", lambda port: port != 8803)
    monkeypatch.setattr(setup, "confirmed", lambda question: yes)
    same_token(monkeypatch)
    setup.configure(home, options(home))
    found = setup.start(home, asked(home, before={"spt-source", "spt-search"}))
    assert (port_of(home, "spt-search"), list(found)) == ((8813, []) if yes else (8803, ["spt-search"]))
    assert str(tmp_path / "config.toml") in capsys.readouterr().err
    assert yes or "--search-port 8813" in found["spt-search"]


def partly(home, monkeypatch, *more):
    monkeypatch.setattr(setup.shutil, "which", lambda name: name if name == "docker" else None)
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, 0, "", ""))
    code = str(home.parent / "code")
    return setup.main(["--home", str(home), "--projects", code, "--exports", code, "--documents", code, "--no-clients", *more])


def test_one_server_that_fails_leaves_the_others_and_is_named(home, monkeypatch, capsys):
    monkeypatch.setattr(setup.person, "run", fails("spt-search"))
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS if server == "spt-source" else None)
    assert partly(home, monkeypatch) == setup.PARTLY
    out, errors = capsys.readouterr()
    assert "  spt-source  http" in out and "  spt-search  http" not in out and "spt-search: NOT working: Docker says: no such thing" in errors
    assert "leaves spt-source alone" in errors and list(setup.live.reasons(home)) == ["spt-search"]
    # Repaired: nothing is left of it.
    monkeypatch.setattr(setup.person, "run", lambda *_, **__: 0)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS)
    assert partly(home, monkeypatch) == 0 and setup.live.reasons(home) == {}
    # None at all is another exit code.
    monkeypatch.setattr(setup.person, "run", fails("spt-search", "spt-source"))
    monkeypatch.setattr(setup.live, "container", lambda folder, server: None)
    assert partly(home, monkeypatch) == 1 and "No server runs." in capsys.readouterr().err


def test_a_server_that_runs_and_refuses_the_question_is_not_said_to_work(home, monkeypatch, capsys):
    def tools(command, arguments, server=None):
        if server == "spt-search":
            raise ValueError("no answer from it")
        return [], ""

    monkeypatch.setattr(setup.live, "tools", tools)
    assert partly(home, monkeypatch) == setup.PARTLY
    out, errors = capsys.readouterr()
    assert "  spt-search  http" not in out and "spt-search: NOT working: It runs, but gives no right answer. no answer from it" in errors


def test_a_ghidra_login_that_fails_does_not_stop_the_other_servers(home, monkeypatch, capsys):
    def refused(args):
        raise setup.ghidra_login.Failure("The server refused the login.")

    commands = []
    monkeypatch.setattr(setup, "ghidra_storage", refused)
    monkeypatch.setattr(setup.person, "run", lambda name, *_, **__: commands.append(name) or 0)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: None if server == "spt-ghidra" else RUNS)
    assert partly(home, monkeypatch, "--ghidra") == setup.PARTLY and commands == ["Starting spt-source", "Starting spt-search"]
    assert "spt-ghidra: NOT working: The server refused the login. To go on without it, add --no-ghidra." in capsys.readouterr().err
    # It is still asked for, so that a plain setup tries it again.
    assert "COMPOSE_PROFILES='ghidra'" in (home / ".env").read_text()
    # A new login that is refused leaves the one that works.
    monkeypatch.setattr(setup.ghidra_login, "stored", lambda volume: True)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS)
    assert partly(home, monkeypatch, "--ghidra", "/new") == setup.PARTLY and commands[-1] == "Starting spt-ghidra"
    out, errors = capsys.readouterr()
    assert "The login in /new was NOT taken: The server refused the login." in errors and "  spt-ghidra  http" in out


def test_a_folder_that_is_gone_stops_only_the_servers_that_read_it(home, monkeypatch, capsys):
    exports, code = home.parent / "exports", str(home.parent / "code")
    exports.mkdir()
    monkeypatch.setattr(setup.shutil, "which", lambda name: name if name == "docker" else None)
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, 0, "", ""))
    run = ["--home", str(home), "--no-clients"]
    assert setup.main([*run, "--projects", code, "--exports", str(exports), "--documents", code]) == 0
    exports.rmdir()
    monkeypatch.setattr(setup.live, "container", lambda folder, server: None if server == "spt-search" else RUNS)
    before = (home / ".env").read_text()
    assert setup.main(run) == setup.PARTLY and (home / ".env").read_text() == before
    assert f"spt-search: NOT working: There is no folder {exports}. --exports names another one." in capsys.readouterr().err
    # The one that started before it was gone goes on, and that is said.
    same_token(monkeypatch)
    monkeypatch.setattr(setup.live, "container", lambda folder, server: RUNS)
    assert setup.main(run) == setup.PARTLY and "spt-search: NOT updated: It still runs" in capsys.readouterr().err
    # A mistyped one changes nothing.
    assert setup.main([*run, "--exports", str(exports) + "x"]) == 1 and (home / ".env").read_text() == before


@pytest.mark.parametrize("closed", ["documents", "index", None])
def test_a_folder_that_docker_cannot_open_is_named(home, monkeypatch, closed):
    (home.parent / "documents, old").mkdir()
    setup.configure(home, options(home, documents=str(home.parent / "documents, old")))
    tried = []

    def run(command, **_):
        if command[1] == "run":
            tried.append(command[command.index("--mount") + 1])
            return subprocess.CompletedProcess(command, 126, "", f"stat {command[command.index('--mount') + 1]}: denied"
                                               if closed and closed in tried[-1] else "no such command: true")
        return subprocess.CompletedProcess(command, 0, "")

    monkeypatch.setattr(setup.subprocess, "run", run)
    monkeypatch.setattr(setup.person, "run", fails("spt-search"))
    said = setup.start(home, asked(home))["spt-search"]
    names = {"documents": home.parent / "documents, old", "index": home / "index"}
    assert (f"Docker cannot open {names[closed]}." if closed else "Docker says: no such thing") in said
    assert f'"source={home.parent}/documents, old",type=bind,target=/check,readonly' in tried


def skills_setup(home, monkeypatch, claude=True):
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup, "claude", lambda *_: claude)
    monkeypatch.setattr(setup, "codex", lambda *_: True)
    monkeypatch.setattr(setup, "prove", lambda *_: [])   # Nothing was written here.
    return setup.main(["--projects", str(home.parent / "code"), "--home", str(home)])


def test_a_client_that_is_not_there_gets_no_skills(home, monkeypatch, installed):
    assert skills_setup(home, monkeypatch, claude=False) == 0 and installed == ["codex"]


def test_a_skill_that_was_left_alone_is_said_and_is_no_error(home, monkeypatch, capsys):
    monkeypatch.setattr(setup.skills, "install", lambda client, folder: (["yours"], []))
    assert skills_setup(home, monkeypatch) == 0
    assert "Codex, skills and agents: yours" in capsys.readouterr().out


@pytest.mark.parametrize("problem", [OSError("full"), RecursionError("deep"), None])
def test_a_problem_with_the_skills_of_one_client_is_an_error_and_the_other_gets_its_own(home, monkeypatch, capsys, problem):
    clients = []

    def install(client, folder):
        clients.append(client)
        if client == "claude" and problem:
            raise problem
        return [], ["not written"] if client == "claude" else []

    monkeypatch.setattr(setup.skills, "install", install)
    assert skills_setup(home, monkeypatch) == setup.PARTLY and clients == ["claude", "codex"]
    assert capsys.readouterr().err.startswith("Claude Code, skills and agents: not ")


@pytest.mark.parametrize("client", ["claude", "codex", "locked"])
def test_a_problem_with_one_client_leaves_the_other_one_up_to_date(home, tmp_path, monkeypatch, capsys, installed, client):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    (tmp_path / "codex").mkdir()
    if client == "claude":
        (tmp_path / ".claude.json").write_text('{"mcpServers": {"spt-source": {"type": "http", "url": "x"}}}')
    elif client == "codex":
        (tmp_path / "codex/config.toml").write_text('[mcp_servers.spt-source]\nurl = "x"\n')
    else:
        (tmp_path / "codex/config.toml").symlink_to(tmp_path / "gone/config.toml")
    commands = []
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: commands.append(command)
                        or subprocess.CompletedProcess(command, 0, "", ""))
    assert setup.main(["--projects", str(tmp_path / "code"), "--home", str(home)]) == setup.PARTLY
    out, errors = capsys.readouterr()
    # The skills do not need the servers.
    assert installed == ["claude", "codex"]
    assert errors.count("NOT set up") == 1 and errors.startswith("Claude" if client == "claude" else "Codex")
    assert out.count("set up. Start") == 1
    if client == "claude":
        assert str(home / "connect.py") in (tmp_path / "codex/config.toml").read_text()
    else:
        assert [command[:3] for command in own_commands(commands)][-1] == ["claude", "mcp", "add-json"]


def test_a_checkout_can_lie_deeper_in_the_projects_folder(tmp_path):
    (tmp_path / "meter/feature/x/gauge/.git").mkdir(parents=True)
    assert setup.projects_folder(tmp_path) == tmp_path.resolve()


def test_a_folder_that_cannot_work_is_refused(home, tmp_path):
    (tmp_path / "none/of/these").mkdir(parents=True)
    for folder, words in (("gone", "no folder"), ("code/app", "contains your checkouts"), ("none", "Git checkout")):
        with pytest.raises(setup.Failure, match=words):
            setup.projects_folder(tmp_path / folder)


def test_a_folder_that_cannot_be_read_does_not_stop_the_setup(home, monkeypatch):
    # As root every folder can be read, so stand in for the refusal.
    code = home.parent / "code"
    (code / "aaa").mkdir()
    # The name puts the unreadable folder first, so that the search for a checkout reaches it.
    real = setup.os.stat

    def refuse(path, *args, **options):
        if str(path).endswith(("aaa/.git", "code/.git")):
            raise PermissionError(13, "Permission denied")
        return real(path, *args, **options)

    monkeypatch.setattr(setup.os, "stat", refuse)
    monkeypatch.setattr(setup.os, "lstat", refuse)
    assert setup.projects_folder(code) == code.resolve()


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
    assert entry == program(home) | {"tool_timeout_sec": setup.TIMEOUT}
    assert (home / "token").read_text().strip() not in once
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # Again, with settings added after the block: nothing is lost or doubled.
    path.write_text(once + '\n[tui]\ntheme = "dark"\n')
    assert setup.codex(home, URLS) is True
    again = tomllib.loads(path.read_text())
    assert again["tui"] == {"theme": "dark"} and again["mcp_servers"].keys() == {"other", "spt-source"}
    assert path.read_text().count(setup.MARK) == 1


OF_1_0 = """[mcp_servers.spt-source]
# SPT's setup.py wrote this table and updates url and http_headers.
url = "http://127.0.0.1:8801/mcp"
http_headers = { "X-Team" = "a", "Authorization" = "Bearer old" }
tool_timeout_sec = 300
"""


def test_a_second_setup_keeps_what_was_added_to_the_codex_entry(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    # Codex itself adds tables like these right after the entry.
    added = ('# mine\nenabled = false\n\n[mcp_servers.spt-source.tools.search_source]\napproval_mode = "approve"\n'
             '\n[projects."/code/app"]\ntrust_level = "trusted"\n')
    path.write_text(OF_1_0 + added)
    for _ in range(2):
        assert setup.codex(home, URLS) is True
        text = path.read_text()
        after = tomllib.loads(text)
        assert after["mcp_servers"]["spt-source"] == program(home) | {
            "tool_timeout_sec": 300, "enabled": False, "tools": {"search_source": {"approval_mode": "approve"}}}
        assert text.endswith("tool_timeout_sec = 300\n" + added) and "projects" in after and "Bearer" not in text
        assert text.count(setup.MARK) == 1 and setup.OLD_MARK not in text
    # A new token or port changes nothing in a client.
    setup.configure(home, options(home, new_token=True))
    setup.codex(home, {"spt-source": "http://127.0.0.1:9/mcp"})
    assert path.read_text() == text


@pytest.mark.parametrize("line", ['', 'http_headers = { "Authorization" = "wrong" }', 'bearer_token_env_var="X"', '\n[mcp_servers.spt-source.http_headers]\nAuthorization = "x"'])
def test_an_entry_that_somebody_typed_for_this_very_server_is_repaired(home, tmp_path, monkeypatch, line):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    path.write_text(f'[mcp_servers.spt-source]\nurl="{URLS["spt-source"]}"\n{line}\n')
    setup.codex(home, URLS)
    assert tomllib.loads(path.read_text())["mcp_servers"]["spt-source"] == program(home) | {"tool_timeout_sec": setup.TIMEOUT}


def test_codex_settings_keep_their_line_ends(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    path.write_bytes(b'model = "m"\r\n')
    setup.codex(home, URLS)
    data = path.read_bytes()
    assert data.startswith(b'model = "m"\r\n') and data.count(b"\n") == data.count(b"\r\n") > 5
    setup.codex(home, URLS)
    assert path.read_bytes() == data


def test_codex_changes_are_checked_before_they_are_written():
    text = setup.codex_text("", "spt-source", "http://a", "python", ["a"])
    # The table's end cannot be seen here: the line in the text looks like a line of ours.
    tricky = text + 'note = """\ncommand = "b"\n"""\n'
    with pytest.raises(ValueError, match="not updated"):
        setup.codex_text(tricky, "spt-source", "http://a", "python", ["b"])
    # A line of ours that was written another way is not found.
    with pytest.raises(ValueError):
        setup.codex_text(text.replace("command = ", '"command" = '), "spt-source", "http://a", "python", ["b"])


@pytest.mark.parametrize("text", ['mcp_servers = { other = { command = "x" } }\n', "model = \n", 'mcp_servers = "x"\n'])
def test_codex_settings_that_cannot_be_extended_safely_are_not_touched(home, tmp_path, monkeypatch, text):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(setup.Failure, match="was not changed"):
        setup.codex(home, URLS)
    assert path.read_text() == text


def test_codex_settings_in_another_encoding_are_refused(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    (tmp_path / "config.toml").write_bytes(b"# caf\xe9\n")
    with pytest.raises(setup.Failure, match="was not changed"):
        setup.codex(home, URLS)


@pytest.mark.parametrize("program", [None, "claude"])
def test_an_old_claude_entry_that_stays_is_said(home, tmp_path, monkeypatch, program):
    setup.configure(home, options(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(setup.shutil, "which", lambda name: program)
    assert program or setup.claude(home, URLS) is False
    entry = {"type": "http", "url": "http://127.0.0.1:1/mcp", "headersHelper": f"cat '{home}/headers.json'"}
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {"spt-source": entry}}))
    monkeypatch.setattr(setup.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(
        command, int(setup.clients.CHECK not in command), "", "no"))
    with pytest.raises(setup.Failure, match="still the old one: no" if program else "PATH"):
        setup.claude(home, URLS)
    (tmp_path / ".claude.json").write_text("{")
    if program:
        with pytest.raises(setup.Failure, match="cannot be read as JSON"):
            setup.claude(home, URLS)
    else:
        assert setup.claude(home, URLS) is False
        # Such as a file that root wrote.
        monkeypatch.setattr(setup, "claude_entries", lambda _: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
        assert setup.claude(home, URLS) is False


def test_an_own_entry_for_one_server_leaves_the_other_one_up_to_date(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    both = {"spt-source": URLS["spt-source"], "spt-search": "http://127.0.0.1:8803/mcp"}
    for own in both:
        other, = set(both) - {own}
        (tmp_path / "config.toml").write_text(f'[mcp_servers.{own}]\nurl = "http://mine"\n')
        (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {own: {"type": "http", "url": "http://mine"}}}))
        commands = []
        monkeypatch.setattr(setup.subprocess, "run",
                            lambda command, **_: commands.append(command) or subprocess.CompletedProcess(command, 0, "", ""))
        for client in (setup.codex, setup.claude):
            with pytest.raises(setup.Failure, match=f"your own for {own}.*It does have {other}"):
                client(home, both)
        servers = tomllib.loads((tmp_path / "config.toml").read_text())["mcp_servers"]
        assert servers[own] == {"url": "http://mine"} and servers[other]["args"][1] == other
        assert [command[5] for command in own_commands(commands)] == [other]


def test_a_linked_codex_config_stays_a_link(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    (tmp_path / "real.toml").write_text("")
    (tmp_path / "config.toml").symlink_to(tmp_path / "real.toml")
    setup.codex(home, URLS)
    assert (tmp_path / "config.toml").is_symlink() and "spt-source" in (tmp_path / "real.toml").read_text()


@pytest.mark.parametrize("header", ["[mcp_servers.spt-source]", '[mcp_servers."spt-source"]',
                                    "[ mcp_servers . spt-source ]", "[mcp_servers.spt-source.http_headers]", "[mcp_servers]\nspt-source.enabled = true\n[x]"])
def test_codex_settings_with_an_own_entry_are_not_touched(home, tmp_path, monkeypatch, header):
    setup.configure(home, options(home))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    path = tmp_path / "config.toml"
    path.write_text(f'{header}\nurl = "http://elsewhere"\n')
    with pytest.raises(setup.Failure, match=f"of your own.*SPT's server is at {URLS['spt-source']}.*codex mcp remove spt-source") as said:
        setup.codex(home, URLS)
    assert ("leads to http://elsewhere" in str(said.value)) == ("headers" not in header and "[x]" not in header)
    assert path.read_text() == f'{header}\nurl = "http://elsewhere"\n'


def test_claude_starts_the_connection_and_gets_no_token(home, tmp_path, monkeypatch):
    setup.configure(home, options(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    commands = []

    def run(command, **_):
        commands.extend(own_commands([command]))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup.subprocess, "run", run)
    assert setup.claude(home, URLS) is True
    (command,) = commands
    entry = json.loads(command[-1])
    assert command[:3] == ["claude", "mcp", "add-json"] and command[-2] == "spt-source" and entry == {"type": "stdio"} | program(home)
    assert (home / "token").read_text().strip() not in str(commands)
    settings = tmp_path / ".claude.json"

    def again(own, url=URLS["spt-source"]):
        settings.write_text(json.dumps({"mcpServers": {"spt-source": own, "other": {"command": "x"}}}))
        commands.clear()
        assert setup.claude(home, {"spt-source": url}) is True
        return [command[2] for command in commands], commands and json.loads(commands[-1][-1])

    # The same entry again: nothing to do, also with another port and with what the user added.
    assert again(entry) == again(entry, "http://127.0.0.1:9/mcp") == again(dict(entry, timeout=300000)) == ([], [])
    # The one of another settings folder, of SPT 1.0, and one that somebody typed for this very server are replaced.
    old = {"type": "http", "url": "http://127.0.0.1:1/mcp", "headersHelper": "cat '/old place/headers.json'", "timeout": 300000}
    typed = {"type": "http", "url": URLS["spt-source"], "headers": {"Authorization": "wrong"}}
    assert again(old) == (["remove", "add-json"], dict(entry, timeout=300000))
    assert again(typed) == again(dict(entry, args=["/old/connect.py", "spt-source"])) == (["remove", "add-json"], entry)
    commands.clear()
    for own in ({"type": "http", "url": "http://elsewhere"}, dict(old, headersHelper="cat ~/work/headers.json"), dict(entry, args=["x"]), "x"):
        settings.write_text(json.dumps({"mcpServers": {"spt-source": own}}))
        with pytest.raises(setup.Failure, match="of your own"):
            setup.claude(home, URLS)
    settings.write_text("{")
    with pytest.raises(setup.Failure, match="JSON"):
        setup.claude(home, URLS)
    assert commands == []


@pytest.mark.parametrize("bad, words", [("timeout", None), ("silent", None), ("stdio", "no entry for spt-source now.*yours: timeout, silent[.]$")])
def test_what_claude_refuses_is_said_and_the_plain_entry_is_tried(home, tmp_path, monkeypatch, capsys, bad, words):
    setup.configure(home, options(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    old = {"type": "http", "url": "http://127.0.0.1:1/mcp", "headersHelper": "cat '/old place/headers.json'", "timeout": "5m",
           "silent": 1}
    (tmp_path / ".config.json").write_text("\ufeff" + json.dumps({"mcpServers": {"spt-source": old}}))
    commands = []

    def run(command, **_):
        commands.extend(own_commands([command]))
        return subprocess.CompletedProcess(command, int(command[2] == "add-json" and bad in command[-1]), "",
                                           "" if bad == "silent" else "no " + bad)

    monkeypatch.setattr(setup.shutil, "which", lambda name: name)
    monkeypatch.setattr(setup.subprocess, "run", run)
    if words:
        with pytest.raises(setup.Failure, match=words):
            setup.claude(home, URLS)
    else:
        assert setup.claude(home, URLS) is True
        out = capsys.readouterr().out
        assert "gone: timeout, silent. Its message: " + ("none" if bad == "silent" else "no timeout") in out
    assert commands[0][2] == "remove"
    assert json.loads(commands[-1][-1]) == {"type": "stdio"} | program(home)


def test_a_setup_in_wsl_says_how_to_add_the_servers_on_windows(home, monkeypatch, capsys):
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(setup.Path, "home", lambda: home.parent)
    monkeypatch.setattr(setup.getpass, "getuser", lambda: "me")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    arguments = ["--projects", str(home.parent / "code"), "--home", str(home), "--search-port", "8813"]
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    assert setup.main(arguments) == 0
    assert "PowerShell" not in capsys.readouterr().out
    monkeypatch.setenv("WSL_DISTRO_NAME", "Rocky 8")
    assert setup.main(arguments) == 0
    said = capsys.readouterr().out
    assert f"$t = wsl.exe -d 'Rocky 8' -u 'me' -- cat '{home / 'token'}'" in said
    assert 'spt-source http://127.0.0.1:8801/mcp --header "Authorization: Bearer $t"' in said
    assert "spt-search http://127.0.0.1:8813/mcp" in said
    # The desktop app has no claude command, so it gets a text to paste, before the commands.
    assert "spt-source with url http://127.0.0.1:8801/mcp; spt-search with url http://127.0.0.1:8813/mcp" in said
    assert said.index("Code tab") < said.index("claude mcp add")
    assert '$env:Path += ";$env:USERPROFILE\\.local\\bin"' in said
    assert (home / "token").read_text().strip() not in said
    # A setup that finds Claude Code has nothing to add.
    monkeypatch.setattr(setup, "claude", lambda *_: True)
    monkeypatch.setattr(setup, "prove", lambda *_: [])
    assert setup.main(arguments) == 0
    assert "PowerShell" not in capsys.readouterr().out


def test_a_setup_without_options_keeps_what_the_last_one_was_told(home, monkeypatch, capsys):
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(setup, "ghidra_storage", lambda args: "spt-ghidra-1234")
    assert setup.main(["--home", str(home)]) == 1 and "with --projects" in capsys.readouterr().err
    code = str(home.parent / "code")
    assert setup.main(["--home", str(home), "--projects", code, "--exports", code, "--documents", code, "--search-port", "8813",
                       "--image", "site/search:1", "--ghidra", "--ghidra-image", "site/reader:1"]) == 0
    first, token = (home / ".env").read_text(), (home / "token").read_text()
    for tag, own in (("latest", False), ("1.0.0", False), ("1.0.0-rc.1", False), ("mine", True)):   # A newer SPT brings a newer image.
        image = setup.IMAGE.replace("latest", tag)
        assert setup.image_before(image) == (image if own else None)
    assert "SPT_MCP_IMAGE='site/search:1'" in first and "SPT_SEARCH_PORT='8813'" in first and "SPT_GHIDRA_IMAGE='site/reader:1'" in first
    assert setup.main(["--home", str(home)]) == 0
    assert (home / ".env").read_text() == first and (home / "token").read_text() == token
    assert setup.main(["--home", str(home), "--no-ghidra"]) == 0 and "COMPOSE_PROFILES=''" in (home / ".env").read_text()
    assert setup.main(["--home", str(home)]) == 0 and "COMPOSE_PROFILES=''" in (home / ".env").read_text()


def test_the_clients_are_set_up_also_when_the_servers_do_not_start(home, tmp_path, monkeypatch, capsys):
    (tmp_path / ".codex").mkdir()
    config = tmp_path / ".codex/config.toml"
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(setup.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)

    def start(*_):
        raise setup.Failure("Docker cannot open a folder.")

    monkeypatch.setattr(setup, "start", start)
    code = str(home.parent / "code")
    assert setup.main(["--home", str(home), "--projects", code, "--exports", code, "--documents", code]) == 1
    errors = capsys.readouterr().err
    assert "Docker cannot open a folder." in errors and "The clients are set up already." in errors
    assert set(tomllib.loads(config.read_text())["mcp_servers"]) == {"spt-source", "spt-search"}
    # Only the clients, without Docker and without a change of the servers.
    config.unlink()
    monkeypatch.setattr(setup.shutil, "which", lambda name: None)
    before = {path.name: path.read_text() for path in (home / ".env", home / "token")}
    assert setup.main(["--home", str(home), "--clients-only"]) == 0 and config.is_file()
    assert {name: (home / name).read_text() for name in before} == before
    assert setup.main(["--home", str(tmp_path / "none"), "--clients-only"]) == 1 and not (tmp_path / "none").exists()
    assert "There is no setup in" in capsys.readouterr().err


def test_servers_of_a_setup_with_another_home_are_used_and_get_no_second_token(home, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(setup, "start", lambda *_: None)
    monkeypatch.setattr(setup.shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else None)
    other = tmp_path / "other/.config/spt-mcp"
    setup.configure(other, options(home))
    token = (other / "token").read_text()
    monkeypatch.setattr(setup.live, "folders", lambda: [other])
    monkeypatch.setattr(setup.live, "used", lambda folder: folder.is_symlink())
    usual = tmp_path / ".config/spt-mcp"
    usual.mkdir(parents=True)
    (usual / "token").write_text("of a setup that failed")
    assert setup.main(["--projects", "/nowhere"]) == 1 and not usual.is_symlink()   # Nothing moves for a setup that cannot work.
    capsys.readouterr()
    assert setup.main([]) == 0
    said = capsys.readouterr().out
    assert f"Your servers run from {other}" in said
    # From now on it is found where every command looks, and what was there stays aside.
    assert (other / "token").read_text() == token and usual.resolve() == other
    (aside,) = usual.parent.glob("spt-mcp.*")
    assert (aside / "token").read_text() == "of a setup that failed"
    assert setup.main([]) == 0 and "Your servers run from" not in capsys.readouterr().out
    usual.unlink()
    # Not the real ones with a HOME for a trial.
    monkeypatch.setattr(setup.live, "account_home", lambda: tmp_path / "other")
    assert setup.main([]) == 1 and "with --projects" in capsys.readouterr().err


def test_the_settings_before_a_change_stay_as_a_copy(home):
    setup.configure(home, options(home))
    first = (home / ".env").read_text()
    setup.configure(home, options(home))
    assert not (home / ".env.before").exists()
    setup.configure(home, options(home, search_port=9803))
    assert (home / ".env.before").read_text() == first != (home / ".env").read_text()
    assert (home / ".env.before").stat().st_mode & 0o777 == 0o600
