"""The guided setup, `spt init`, with a Docker that only pretends."""

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("first_run", ROOT / "scripts/first_run.py")
first_run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(first_run)

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the setup runs on Linux")

# Images are files. "run" prints what the pages expect of native-rocky8, or fails when told to.
DOCKER = """#!/bin/bash
echo "$*" >> "$STATE/calls"
case "$1 $2" in
    "info --format") [[ ! -e $STATE/denied ]] || { echo "permission denied" >&2; exit 1; }
        if [[ $3 == *Root* ]]; then echo /; else echo 29.0; fi ;;
    "compose version") echo v5 ;;
    "buildx version") [[ ! -e $STATE/no-buildx ]] || exit 1; echo v0.30 ;;
    "image inspect") file="$STATE/${@: -1}"; [[ -e $file ]] && cat "$file" ;;
    "build -f") while [[ $1 != -t ]]; do shift; done; mkdir -p "$STATE/${2%/*}"; echo built > "$STATE/$2" ;;
    "run "*) for word in "$@"; do if [[ $word == *:/check || $word == *:/check:ro ]]; then
            place=${word%%:/check*}
            if [[ -e $STATE/closed && $place == "$(cat "$STATE/closed")"/* ]]; then
                printf "docker: Error response from daemon: stat $place: permission denied\\n\\nRun 'docker run --help' for more\\n" >&2
                exit 126
            fi
            [[ $word != *:ro && $* == *check/out* ]] && echo out > "$place/out"
            exit 0
        fi; done
        [[ ! -e $STATE/broken ]] || exit 1
        printf '[3/3] Linking CXX executable example\\n1/2 Test #1: arithmetic\\n2/2 Test #2: instrumentation\\n100%% tests passed, 0 tests failed out of 2\\n' ;;
esac
"""
PACK = """#!/bin/bash
echo "pack $*" >> "$STATE/calls"
[[ $1 == load ]] || exit 0
shift
for name in "$@"; do
    mkdir -p "$STATE/registry.internal/security-platform"
    for tag in 1 latest; do echo "$name" > "$STATE/registry.internal/security-platform/spt-$name:$tag"; done
done
"""
# make TARGET REGISTRY=... TAG=latest
MAKE = """#!/bin/sh
exec docker build -f Dockerfile -t registry.internal/security-platform/spt-$2:latest .
"""


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A machine with a home folder of its own and the pretended Docker. Returns the folder of its state."""
    state, programs, home = (tmp_path / name for name in ("state", "bin", "home"))
    for folder in (state, programs, home):
        folder.mkdir()
    # Nothing else of the real machine is there, so that the tests do not depend on it.
    for name in ("bash", "cat", "cp", "dirname", "id", "mkdir"):
        (programs / name).symlink_to(shutil.which(name))
    for name in ("docker", "jq", "curl", "git", "make", "python3.12"):
        (programs / name).write_text({"docker": DOCKER, "make": MAKE}.get(name, "#!/bin/sh\n"))
        (programs / name).chmod(0o755)
    monkeypatch.setenv("STATE", str(state))
    monkeypatch.setenv("USER", "someone")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(programs))
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    # The setup refuses root. Only the owner of a settings folder uses it, so everybody else keeps their own number.
    user = os.getuid() or 1234
    monkeypatch.setattr(first_run.os, "getuid", lambda: user)
    monkeypatch.setattr(first_run.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(first_run, "SAVED", home / ".config/spt/setup.json")
    monkeypatch.setattr(first_run, "SERVERS", home / ".config/spt-mcp")
    monkeypatch.setattr(first_run.spt_version, "COMMAND", home / ".local/bin/spt-version")
    monkeypatch.delenv("SHELL", raising=False)   # With one that it knows, the setup asks one question more.
    monkeypatch.setattr(first_run.spt_folder, "NOTE", home / ".config/spt/folder")
    monkeypatch.setattr(first_run.spt_folder, "SAVED", home / ".config/spt/setup.json")
    monkeypatch.setattr(first_run, "FOLDER", home / "spt-data")
    monkeypatch.setattr(first_run, "pack_nearby", lambda: [])
    return state


@pytest.fixture
def pack(tmp_path):
    folder = tmp_path / "pack"
    (folder / "images").mkdir(parents=True)
    (folder / "spt-pack.sh").write_text(PACK)
    rows = []
    for name in ("native-rocky8", "qa-native"):
        (folder / f"images/{name}.tar.gz").touch()
        rows.append(f"{name}\tregistry.internal/security-platform/spt-{name}:1\tlayers\n")
    (folder / "images.tsv").write_text("".join(rows))
    return folder


@pytest.fixture
def answers(monkeypatch):
    """Answer the questions in order. A question too many ends the test."""
    given = []
    monkeypatch.setattr("builtins.input", lambda question: (print(question), given.pop(0))[1])
    monkeypatch.setattr(first_run, "terminal", lambda: True)
    return given


def calls(state):
    return (state / "calls").read_text().splitlines()


def test_it_builds_only_the_chosen_job_after_the_review_and_ends_in_the_workspace(machine, answers, capfd):
    answers += ["9", "1", "", "", "1", "", ""]
    assert first_run.main([]) == 0
    assert answers == []
    built = [call for call in calls(machine) if call.startswith("build ")]
    assert len(built) == 1 and "spt-native-rocky8:latest" in built[0]
    shown = capfd.readouterr().out
    order = ["THIS MACHINE", "1  What do you want", "Enter numbers from the list", "SETUP REVIEW", "Press Enter to start",
             "BUILDING native-rocky8", "TRYING", "YOUR WORKSPACE", "ON YOUR OWN WORK", "build -- ./build.sh"]
    places = [shown.index(text) for text in order]
    assert places == sorted(places)
    assert "```" not in shown and "|---" not in shown


def test_nothing_changes_before_the_review_is_accepted(machine, answers, tmp_path):
    answers += ["1", "q"]
    assert first_run.main([]) == 130
    assert not [call for call in calls(machine) if call.startswith(("build ", "run", "pack"))]
    assert list((tmp_path / "home").iterdir()) == []


def test_a_pack_is_remembered_and_only_missing_images_are_loaded(machine, pack, capfd):
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0
    # The second job shares an image with the first, and nobody names the pack again.
    first_run.main(["--for", "fuzz"])
    assert [call for call in calls(machine) if call.startswith("pack")] == [
        "pack check --once", "pack load native-rocky8", "pack check --once", "pack load qa-native"]


def test_a_saved_pack_that_is_away_for_one_visit_is_not_forgotten(machine, pack, capfd):
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0
    pack.rename(pack.with_name("away"))
    assert first_run.main(["--for", "build"]) == 0
    assert f"The SPT pack is not at {pack} now" in capfd.readouterr().out
    pack.with_name("away").rename(pack)
    first_run.main(["--for", "fuzz"])
    assert "pack load qa-native" in calls(machine)


def test_the_typed_question_and_the_review_set_things_apart(machine, answers, capfd):
    answers += ["1, 3", "", "q"]
    first_run.main([])
    shown = capfd.readouterr().out
    assert "Choose numbers or all (for example 1 2): " in shown
    assert "  Jobs      - Build and test C or C++\n            - Fuzz a network protocol\n" in shown


def test_the_list_gets_all_that_was_said_above_it(machine, answers, monkeypatch, capfd):
    seen = []

    def pick(items, enter, above):
        capfd.readouterr()
        above()
        seen.append(capfd.readouterr().out)

    monkeypatch.setattr(first_run, "SAID", [])
    monkeypatch.setattr(first_run.terminal_ui, "styled", lambda stream=None: True)
    monkeypatch.setattr(first_run.terminal_ui, "can_pick", lambda count: True)
    monkeypatch.setattr(first_run.terminal_ui, "pick", pick)
    assert first_run.main([]) == 130
    for part in ("Security Platform Toolchain", "THIS MACHINE", "Linux x86-64", "Docker 29.0", "What do you want to do?"):
        assert seen[0].count(part) == 1


@pytest.fixture
def handed(monkeypatch):
    """The commands that the setup gives its place to, which ends it."""
    commands = []

    def replace(_, command):
        commands.append(command)
        raise SystemExit(0)

    monkeypatch.setattr(first_run.os, "execvp", replace)
    return commands


def test_a_pack_near_the_source_is_used_and_not_built_over(machine, pack, handed, answers, monkeypatch, tmp_path, capfd):
    monkeypatch.setattr(first_run, "is_clone", lambda: False)
    monkeypatch.setattr(first_run, "pack_nearby", lambda: ["/downloads/spt-1.sha256"])
    with pytest.raises(SystemExit):
        first_run.main(["--for", "build"])
    answers += [""]
    with pytest.raises(SystemExit):
        first_run.main([])
    # Newer files count more than the pack of an earlier visit.
    first_run.remember(pack)
    with pytest.raises(SystemExit):
        first_run.main(["--for", "build"])
    first_run.SAVED.unlink()
    script = str(ROOT / "scripts/spt-init.sh")
    assert handed == [["bash", script, "--for", "build"], ["bash", script], ["bash", script, "--for", "build"]]
    assert "/downloads/spt-1.sha256" in capfd.readouterr().out
    # Building stays possible, with a question and without.
    first_run.remember(pack)
    answers += ["b", "1", "", "q"]
    assert first_run.main([]) == 130
    shown = capfd.readouterr().out
    assert "Build     native-rocky8" in shown and "Load " not in shown
    first_run.SAVED.unlink()
    assert first_run.main(["--build", "--for", "build"]) == 0
    assert len(handed) == 3 and [call for call in calls(machine) if call.startswith("build ")]
    # A clone with images of its own, or without a person, goes on with them and only names the pack.
    monkeypatch.setattr(first_run, "is_clone", lambda: True)
    assert first_run.main(["--for", "build"]) == 0
    assert len(handed) == 3 and "Not used: /downloads/spt-1.sha256" in capfd.readouterr().out
    # When its own pack moved away, it does not build over that without a person, and offers what is near to one.
    (machine / first_run.tag("native-rocky8")).unlink()
    first_run.remember(tmp_path / "moved")
    assert first_run.main(["--for", "build"]) == 1
    assert "would be built from the internet" in capfd.readouterr().out
    answers += [""]
    with pytest.raises(SystemExit):
        first_run.main([])
    assert len(handed) == 4


def test_the_source_of_a_release_page_uses_the_repository_of_the_pack(machine, pack, handed, monkeypatch, tmp_path):
    monkeypatch.setattr(first_run, "is_clone", lambda: False)
    for options in (["--pack", str(pack), "--for", "build"], ["--for", "build", f"--pack={pack}"]):
        with pytest.raises(SystemExit):
            first_run.main(options)
    assert handed == [["bash", str(pack / "spt-pack.sh"), "init", "--for", "build"]] * 2


def test_without_a_pack_it_says_that_building_needs_internet_and_what_to_do(machine, monkeypatch, capfd):
    (machine / "registry.internal").touch()   # The pretended build cannot write its image, so it fails.
    first_run.main(["--for", "build"])
    shown = capfd.readouterr().out
    assert "no downloaded file of one" in shown and shown.count(f"next to {ROOT}") == 2


def test_a_home_folder_that_docker_cannot_use_is_found_before_the_examples(machine, pack, answers, tmp_path, monkeypatch, capfd):
    monkeypatch.setattr(first_run, "filesystem", lambda folder: "nfs4")
    home, disk = tmp_path / "home", tmp_path / "disk"
    (machine / "closed").write_text(str(home))
    # Without a question: say why, keep the image, try no example.
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 1
    shown = capfd.readouterr().out
    assert f"stat {home}/spt-data" in shown and "network drive (nfs4)" in shown and "with --work" in shown
    assert not (home / "spt-data/examples/native-rocky8.log").exists()
    # A folder that did not work is not remembered.
    assert first_run.main(["--for", "build", "--work", str(home / "bad")]) == 1
    assert not first_run.spt_folder.NOTE.exists()
    monkeypatch.setattr(first_run, "FOLDER", home / "spt-data")
    # With a question, asked until the folder is right. The next visit remembers it.
    answers += ["1", "", str(tmp_path / "a b"), str(home / "other"), str(disk), "", ""]
    assert first_run.main([]) == 0
    assert answers == [] and (disk / "spt-data/examples/native-rocky8.log").is_file()
    assert "without spaces" in capfd.readouterr().out
    assert first_run.spt_folder.NOTE.read_text() == f"{disk}/spt-data\n"
    monkeypatch.setattr(first_run, "FOLDER", first_run.spt_folder.current())
    assert first_run.main(["--for", "build"]) == 0
    assert json.loads(first_run.SAVED.read_text()) == {"pack": str(pack)}
    assert not list(disk.rglob(".spt-check-*"))


@pytest.fixture
def share(machine, tmp_path, monkeypatch):
    """A home folder on a network drive that gives root no access, and a disk of this machine."""
    home, disk = tmp_path / "home", tmp_path / "scratch"
    disk.mkdir()
    monkeypatch.setattr(first_run, "filesystem", lambda folder: "nfs4" if Path(folder).is_relative_to(home) else "xfs")
    monkeypatch.setattr(first_run, "local_places", lambda: [disk / "someone"])
    monkeypatch.setattr(first_run, "FOLDER", home / "spt-data")
    (machine / "closed").write_text(str(home))
    return home, disk


@pytest.mark.parametrize("before", [False, True], ids=["first visit", "images are here"])
def test_enter_at_each_question_works_with_a_home_folder_that_docker_cannot_use(share, pack, answers, capfd, before):
    home, disk = share
    if before:
        first_run.load_image("native-rocky8", pack)
    answers += ["1", "", "", ""]
    assert first_run.main(["--pack", str(pack)]) == 0 and answers == []
    said = capfd.readouterr().out
    assert f"{home} is on a network drive (nfs4), " + ("and Docker cannot use it." if before else "which Docker often cannot use.") in said
    assert f"[{disk}/someone]" in said and (disk / "someone/spt-data/examples/native-rocky8.log").is_file()
    assert not (home / "spt-data").exists()


def test_a_network_drive_that_docker_can_use_is_taken_when_it_is_typed(share, machine, pack, answers, capfd):
    home, _ = share
    (machine / "closed").unlink()
    answers += ["1", str(home), "", ""]
    assert first_run.main(["--pack", str(pack)]) == 0 and answers == []
    assert f"If Docker can use your network drive, type {home}." in capfd.readouterr().out
    assert first_run.spt_folder.NOTE.read_text() == f"{home}/spt-data\n"


def test_a_folder_that_was_made_and_refused_is_gone_again(share, pack, answers, monkeypatch, tmp_path):
    home, _ = share
    monkeypatch.setattr(first_run, "local_places", lambda: [])
    answers += ["1", str(home / "new/place"), "q", "q"]
    assert first_run.main(["--pack", str(pack)]) == 130 and answers == ["q"]
    assert not (home / "new").exists() and not (home / "spt-data").exists()
    # What was there before stays, also when it is empty.
    (home / "spt-data").mkdir()
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 1
    assert (home / "spt-data").is_dir() and not list((home / "spt-data").iterdir())


@pytest.mark.parametrize("image", [None, "an:image"])
def test_checkouts_on_a_network_drive_that_docker_cannot_use_are_not_proposed(share, machine, image):
    home, disk = share
    (home / "code/acme/.git").mkdir(parents=True)
    assert first_run.checkouts(image) == (None, home / "code")
    (disk / "someone/acme/.git").mkdir(parents=True)
    assert first_run.checkouts(image) == (disk / "someone", home / "code")
    if image:
        (machine / "closed").unlink()
        assert first_run.checkouts(image) == (home / "code", None)


def test_checkouts_that_docker_cannot_open_get_the_question_again(share, machine, answers, monkeypatch, capfd):
    home, disk = share
    for folder in (home / "code", disk / "code"):
        (folder / "acme/.git").mkdir(parents=True)
    (machine / "registry.internal/security-platform").mkdir(parents=True)
    (machine / first_run.tag("search")).write_text("search")
    started = []
    monkeypatch.setattr(first_run, "FOLDER", disk / "spt-data")
    monkeypatch.setattr(first_run, "example", lambda name: True)
    monkeypatch.setattr(first_run, "find_work", lambda *_: None)
    monkeypatch.setattr(first_run, "start_servers", lambda servers: started.append(str(servers["projects"])))
    given = {"projects": home / "code", "ghidra": None}
    answers += [str(home / "code"), str(disk / "code")]
    assert first_run.set_up(["search"], None, {}, None, [], [], False, given, True) == [] and answers == []
    assert started == [str(disk / "code")] and capfd.readouterr().out.count("Docker cannot use") == 2
    # Without a person to ask, or with no answer, it says that there are no servers and why.
    for ask in (False, True):
        answers += [""] * ask
        problem, = first_run.set_up(["search"], None, {}, None, [], [], False, {"projects": home / "code", "ghidra": None}, ask)
        assert "servers for agents were not started" in problem and "network drive (nfs4)" in problem and answers == []


def test_a_place_on_this_machine_is_one_to_write_and_keep_something_in(tmp_path, monkeypatch):
    real = Path.read_text
    mounts = "/dev/sda1 / xfs rw\n/dev/sdb1 {0}/a xfs rw\n/dev/sdb2 {0}/b xfs rw\nserver:/x {0}/c nfs4 rw\n/dev/sdc1 {0}/closed xfs rw\n/dev/sdd1 /tmp xfs rw\n"
    for name in ("a", "b/someone", "c", "closed", "home"):
        (tmp_path / name).mkdir(parents=True)
    monkeypatch.setattr(Path, "read_text", lambda path, **more: mounts.format("/disks") if str(path) == "/proc/self/mounts" else real(path, **more))
    monkeypatch.setattr(Path, "is_dir", lambda path: os.path.exists(tmp_path / str(path).removeprefix("/disks/")) if str(path).startswith("/disks/") else False)
    monkeypatch.setattr(Path, "exists", lambda path: True)
    monkeypatch.setattr(Path, "resolve", lambda path: path)
    monkeypatch.setattr(first_run.os, "access", lambda path, _: "closed" not in str(path))
    monkeypatch.setattr(first_run.getpass, "getuser", lambda: "someone")
    monkeypatch.setattr(first_run, "free_space", lambda place: {"a": 5, "someone": 9}[place.name])
    assert first_run.local_places() == [Path("/disks/b/someone"), Path("/disks/a/someone")]


def test_the_servers_follow_to_the_other_folder(machine, tmp_path, monkeypatch):
    home, disk = tmp_path / "home", tmp_path / "disk"
    disk.mkdir()
    first_run.SERVERS.mkdir(parents=True)
    (first_run.SERVERS / ".env").write_text(f"SPT_EXPORTS='{home}/spt-exports'\nSPT_DOCUMENTS='/given'\n")
    commands = []
    monkeypatch.setattr(first_run, "run", lambda *command, **_: commands.append([str(part) for part in command]))
    disk = disk / "spt-data"
    monkeypatch.setattr(first_run, "FOLDER", disk)
    for _ in range(2):
        first_run.start_servers({"projects": "/code", "ghidra": None})
    assert commands.pop(0) == ["docker", "compose", "--project-directory", str(home / ".config/spt-mcp"), "-f",
                               str(home / ".config/spt-mcp/compose.yml"), "down"]
    assert commands[0] == commands[1]
    assert commands[0][3:] == ["--projects", "/code", "--home", str(disk / "servers"), "--exports", str(disk / "exports"),
                               "--documents", "/given", "--no-ghidra"]
    assert first_run.SERVERS.resolve() == disk / "servers" and (disk / "servers/.env").is_file()
    # A second move takes the settings along too, and the link follows.
    (disk / "servers/.env").write_text(f"SPT_EXPORTS='{disk}/exports'\n")
    other = tmp_path / "other"
    other.mkdir()
    other = other / "spt-data"
    monkeypatch.setattr(first_run, "FOLDER", other)
    first_run.start_servers({"projects": "/code", "ghidra": None})
    assert commands[-2][-2:] == [str(disk / "servers/compose.yml"), "down"] and str(other / "exports") in commands[-1]
    assert first_run.SERVERS.resolve() == other / "servers" and (other / "servers/.env").is_file()


def test_the_servers_are_not_started_when_docker_cannot_use_the_projects(machine, tmp_path, monkeypatch, capfd):
    image = machine / first_run.tag("search")
    image.parent.mkdir(parents=True)
    image.write_text("search")
    code = tmp_path / "far/code"
    (code / "app/.git").mkdir(parents=True)
    (machine / "closed").write_text(str(tmp_path / "far"))
    monkeypatch.setattr(first_run, "example", lambda name, show=False: True)
    monkeypatch.setattr(first_run, "start_servers", lambda servers: pytest.fail("started"))
    assert first_run.main(["--for", "search", "--projects", str(code)]) == 1
    assert f"Docker cannot use {code}. Docker said: stat {code}: permission denied" in capfd.readouterr().out


def test_a_changed_home_is_named_because_clients_read_it(machine, tmp_path, monkeypatch, capfd):
    account = tmp_path / "account"
    account.mkdir()
    monkeypatch.setattr(first_run.pwd, "getpwuid", lambda _: type("Row", (), {"pw_dir": str(account)}))
    first_run.check_machine(None)
    assert f"home folder of your account is {account}" in capfd.readouterr().out
    monkeypatch.setenv("HOME", str(account))
    first_run.check_machine(None)
    assert "home folder of your account" not in capfd.readouterr().out


def test_every_example_can_run_in_another_folder():
    for _, images, _ in first_run.JOBS.values():
        for name in images:
            command, _ = first_run.check_docs.first_run(first_run.page(name))
            assert command.count("~") == 2 and command.count(first_run.TRY) == 1, name


def test_a_mistyped_folder_is_asked_for_again(machine, answers, tmp_path, capfd):
    (tmp_path / "home/code/app/.git").mkdir(parents=True)
    answers += [str(tmp_path / "gone"), str(tmp_path / "home/code/app"), "", ""]
    servers = first_run.choose_servers(argparse.Namespace(jobs=None, projects=None), ["search"])
    assert servers["projects"] == tmp_path / "home/code"
    shown = capfd.readouterr().out
    assert "There is no folder" in shown and "is a checkout" in shown


def test_the_setup_asks_for_the_command_of_a_wrapper_and_passes_it_on(machine, answers, tmp_path, monkeypatch, capfd):
    (tmp_path / "home/code/app/.git").mkdir(parents=True)
    for name in ("claude", "team-claude"):
        (tmp_path / "tools").mkdir(exist_ok=True)
        (tmp_path / "tools" / name).write_text("#!/bin/sh\n")
        (tmp_path / "tools" / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path / 'tools'}:/usr/bin:/bin")
    options = argparse.Namespace(jobs=None, projects=None, claude=None, codex=None)
    answers += ["", "y", "team-cloud", "team-claude", ""]
    servers = first_run.choose_servers(options, ["search"])
    shown = capfd.readouterr().out
    assert f"Claude Code  {tmp_path}/tools/claude\n" in shown and f"also here: {tmp_path}/tools/team-claude\n" in shown
    assert "There is no command team-cloud" in shown and servers["clients"] == {"claude": "team-claude"} and not answers
    commands = []
    monkeypatch.setattr(first_run, "run", lambda *command, **_: commands.append(command))
    first_run.start_servers(servers)
    assert commands[0][-2:] == ("--claude", "team-claude")
    # Without questions, only the options count, and a wrong one is said before the review.
    options = argparse.Namespace(jobs=["search"], projects=str(tmp_path / "home/code"), claude=None, codex=None)
    assert first_run.choose_servers(options, ["search"])["clients"] == {}
    options.codex = "gone"
    with pytest.raises(first_run.Problem, match="no command gone"):
        first_run.choose_servers(options, ["search"])


def test_the_vulnerability_data_is_added_only_when_the_pack_has_the_database(machine, pack):
    part = (pack / first_run.testing_pack.DATA).parent
    part.mkdir()
    (part / "vulnerability-data.tar.gz").touch()
    (part / "FILES.sha256").write_text("0  osv/npm/all.zip\n")
    assert not first_run.has_data(pack)
    (part / "FILES.sha256").write_text("0  grype-db/grype-db-manifest.json\n")
    assert first_run.has_data(pack)
    assert not first_run.has_data(None)


def test_the_steps_for_windows_are_shown_also_when_an_example_failed(machine, monkeypatch, tmp_path, capfd):
    (tmp_path / "code/app/.git").mkdir(parents=True)
    monkeypatch.setenv("WSL_DISTRO_NAME", "rocky")
    monkeypatch.setattr(first_run, "start_servers", lambda servers: None)
    monkeypatch.setattr(first_run, "windows_steps", lambda: "THE STEPS")
    (machine / "registry.internal/security-platform").mkdir(parents=True)
    (machine / "registry.internal/security-platform/spt-search:latest").write_text("here")
    monkeypatch.setattr(first_run, "example", lambda name: False)
    assert first_run.main(["--for", "search", "--projects", str(tmp_path / "code")]) == 1
    assert "THE STEPS" in capfd.readouterr().out


@pytest.mark.parametrize("code, shown", [(3, True), (1, False)])
def test_the_steps_for_windows_need_running_servers_but_no_client_here(machine, monkeypatch, tmp_path, capfd, code, shown):
    (tmp_path / "code/app/.git").mkdir(parents=True)
    monkeypatch.setenv("WSL_DISTRO_NAME", "rocky")
    monkeypatch.setattr(first_run, "windows_steps", lambda: "THE STEPS")
    monkeypatch.setattr(first_run, "example", lambda name: True)
    (machine / "registry.internal/security-platform").mkdir(parents=True)
    (machine / "registry.internal/security-platform/spt-search:latest").write_text("here")
    # The real command runs, with a Python that only gives the exit code of mcp-servers/setup.py.
    program = tmp_path / "python"
    program.write_text(f"#!/bin/sh\nexit {code}\n")
    program.chmod(0o755)
    monkeypatch.setattr(first_run.sys, "executable", str(program))
    assert first_run.main(["--for", "search", "--projects", str(tmp_path / "code")]) == 1
    output = capfd.readouterr().out
    assert ("THE STEPS" in output) is shown
    assert ("Not every server for agents works" in output) is shown


def test_an_image_of_another_version_is_replaced_by_the_one_in_the_pack(machine, pack):
    image = machine / "registry.internal/security-platform/spt-native-rocky8:latest"
    image.parent.mkdir(parents=True)
    image.write_text("old")
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0
    assert "pack load native-rocky8" in calls(machine)


@pytest.mark.parametrize("made, said", [("2026-01-01T00:00:00.5Z", True), ("2026-01-03T00:00:00Z", False), ("built", False)])
def test_the_review_names_an_image_from_before_the_last_change_of_its_files(machine, monkeypatch, capfd, made, said):
    image = machine / "registry.internal/security-platform/spt-native-rocky8:latest"
    image.parent.mkdir(parents=True)
    image.write_text(made)
    (machine.parent / "bin/git").write_text("#!/bin/sh\necho 1767312000\n")  # 2 January 2026
    assert first_run.main(["--for", "build"]) == 0
    shown = capfd.readouterr().out
    assert ("docker image rm -f registry.internal/security-platform/spt-native-rocky8:latest" in shown) is said


def image_made(machine, made, *tags):
    for name in tags:
        image = machine / f"registry.internal/security-platform/spt-{name}"
        image.parent.mkdir(parents=True, exist_ok=True)
        image.write_text(made)


def test_an_old_image_is_only_to_be_removed_when_it_can_be_made_again(machine, pack, capfd):
    """The pack may be all there is: without internet, a removed image that it does not have is gone."""
    (machine.parent / "bin/git").write_text("#!/bin/sh\necho 1767312000\n")  # 2 January 2026
    image_made(machine, "2026-01-01T00:00:00Z", "native-rocky8:1", "native-rocky8:latest")
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0
    shown = capfd.readouterr().out
    assert "A newer pack than" in shown and "docker image rm" not in shown
    (pack / "images/native-rocky8.tar.gz").unlink()
    assert first_run.main(["--for", "build"]) == 0
    shown = capfd.readouterr().out
    assert "Do not remove what is here" in shown and "docker image rm" not in shown
    pack.rename(pack.with_name("away"))
    assert first_run.main(["--for", "build"]) == 0
    shown = capfd.readouterr().out
    assert "Do not remove what is here" in shown and "docker image rm" not in shown


def test_the_advice_for_several_old_images_counts_all_of_them():
    packed = {"qa-native": "here"}
    assert "newer ones" in first_run.renewal(["qa-native"], "/pack", packed, None)
    assert "Do not remove" in first_run.renewal(["qa-native", "scanners"], "/pack", packed, None)


def test_the_day_of_an_image_is_compared_with_real_history(tmp_path, monkeypatch):
    """A change counts from its merge, a build from the cache counts as new, and a shallow clone says nothing."""
    root = tmp_path / "repository"
    (root / "images/x").mkdir(parents=True)
    (root / "images/tools-base").mkdir()
    (root / "images/x/Dockerfile").write_text("FROM scratch\nCOPY one.txt /\n")
    (root / "one.txt").write_text("1")

    def git(day, *command, folder=root):
        date = f"2026-01-{day:02}T00:00:00Z"
        subprocess.run(["git", "-c", "user.name=x", "-c", "user.email=x@localhost", "-c", "commit.gpgsign=false", *command], cwd=folder,
                       check=True, capture_output=True, env=os.environ | {"GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date})

    git(1, "init", "-q", "-b", "main")
    git(1, "add", ".")
    git(1, "commit", "-qm", "first")
    git(2, "checkout", "-qb", "topic")
    (root / "one.txt").write_text("2")
    git(2, "commit", "-qam", "change")
    git(2, "checkout", "-q", "main")
    git(9, "merge", "-q", "--no-ff", "--no-edit", "topic")
    (root / "images/x/README.md").write_text("A note about the recipe")
    git(20, "add", ".")
    git(20, "commit", "-qm", "note")
    days, real = {}, first_run.output
    monkeypatch.setattr(first_run, "output", lambda *command: real(*command) if command[0] == "git" else days[
        "tagged" if "LastTagTime" in command[4] else "created"])
    monkeypatch.setattr(first_run, "ROOT", root)
    for created, tagged, packed, old in ((5, 5, {}, ["x"]), (5, 10, {}, []), (5, 10, {"x": "id"}, ["x"]), (10, 5, {}, [])):
        days.update(created=f"2026-01-{created:02}T00:00:00Z", tagged=f'"2026-01-{tagged:02}T00:00:00.123456789Z"')
        assert first_run.older(["x"], packed) == old, (created, tagged, packed)
    days.update(created="2026-01-05T00:00:00Z", tagged="null")
    assert first_run.older(["x"], {}) == ["x"]
    git(21, "clone", "-q", "--depth", "1", f"file://{root}", str(tmp_path / "shallow"), folder=tmp_path)
    monkeypatch.setattr(first_run, "ROOT", tmp_path / "shallow")
    assert first_run.older(["x"], {}) == []


def test_only_a_change_to_the_files_of_an_image_makes_it_old(machine, monkeypatch):
    log = machine / "asked"
    (machine.parent / "bin/git").write_text(f"#!/bin/sh\necho \"$*\" >> {log}\n")
    first_run.older(["scanners", "ghidra-reader", "native-rocky8"], {})
    scanners, ghidra, native = (line for line in log.read_text().splitlines() if line.startswith("log"))
    assert "images/scanners/sbom/run-sbom.sh" in scanners and "common/entrypoint.sh" in scanners
    # What only other images take from the shared base, and its note, do not count.
    shared = ":(exclude)images/tools-base/"
    assert f"{shared}Dockerfile.compilers" in scanners and f"{shared}Dockerfile.node" in native
    assert f"{shared}Dockerfile.compilers" not in native and f"{shared}README.md" in native
    assert "commands/mcp_http.py" in ghidra and "requirements/ghidra" in ghidra and "docs" not in scanners + ghidra + native


@pytest.mark.parametrize("name", [*first_run.check_docs.IMAGES, *first_run.check_docs.BASES])
def test_the_files_of_every_image_are_found(name):
    """A path that is no longer there would hide a change. Downloads and staged copies are not in Git."""
    staged = ("data-bundles/", *(("app/", "assets/") if name == "ghidra-reader" else ()))
    found = [path for path in first_run.inputs(name) if not path.startswith(staged)]
    assert len(found) > 1 and all((ROOT / path).exists() for path in found)


def test_a_pack_that_is_gone_does_not_make_an_unattended_setup_build(machine, pack, capfd):
    # The first visit is blocked, and still the pack is remembered.
    assert first_run.main(["--for", "protocol", "--pack", str(pack)]) == 1
    pack.rename(pack.with_name("away"))
    assert first_run.main(["--for", "protocol"]) == 1
    assert "because the SPT pack is not at" in capfd.readouterr().out
    assert not [call for call in calls(machine) if call.startswith("build ")]


def test_with_questions_a_pack_that_is_gone_still_lets_you_build(machine, pack, answers, capfd):
    first_run.main(["--for", "protocol", "--pack", str(pack)])
    pack.rename(pack.with_name("away"))
    capfd.readouterr()
    answers += ["3", "", "q"]
    assert first_run.main([]) == 130
    shown = capfd.readouterr().out
    assert "Build     qa-protocol" in shown and "BLOCKED" not in shown


@pytest.mark.parametrize("text", ["To fix it:\n    sudo command --flag\nThen sign out."])
def test_a_command_is_on_its_own_line_in_plain_output(capfd, text):
    first_run.status("PROBLEM", text)
    assert capfd.readouterr().out == "  PROBLEM   To fix it:\n           sudo command --flag\n           Then sign out.\n"


def test_a_failed_command_is_named_on_a_line_of_its_own():
    with pytest.raises(first_run.Problem) as problem:
        first_run.run("bash", "-c", "exit 3")
    assert str(problem.value).endswith("exit code 3:\n    bash -c exit 3")


def test_the_commands_that_allow_docker_are_marked_as_commands(machine):
    (machine / "denied").touch()
    assert any(line.startswith("    ") and "usermod" in line for line in first_run.docker_problem().splitlines())


def test_an_agent_in_a_sandbox_is_not_told_to_ask_for_docker(machine, monkeypatch):
    """A pipe or a `cd` around `spt run` keeps it in the sandbox. The agent was told to give its user root rights, and could take the project for broken."""
    import run_guard
    (machine / "denied").touch()
    monkeypatch.setattr(first_run.os, "getgroups", lambda: [1000, 65534])
    monkeypatch.setattr(run_guard, "allowed", lambda: None)
    for line in (None, "spt run web --json"):
        said = first_run.docker_problem(line)
        assert "usermod" not in said and "Nothing is wrong with the project" in said and "\n    spt allow-agents\n" in said and "spt run web" not in said
    monkeypatch.setattr(run_guard, "allowed", lambda: {"folder": "/work"})
    monkeypatch.chdir(machine)
    said = first_run.docker_problem("spt run web --json")
    assert f"In {machine}, type:\n    spt run web --json\n" in said and "usermod" not in said and "spt allow-agents" not in said
    assert "\n    spt run build" in first_run.docker_problem()
    (machine / "denied").unlink()
    assert first_run.docker_problem("spt run web") is None, "a job that came out of the sandbox is right"


def test_what_is_typed_before_the_review_does_not_accept_it(machine, pack, answers, monkeypatch):
    seen, given = [], first_run.ask
    monkeypatch.setattr(first_run.terminal_ui, "forget_typed", lambda: seen.append("forgotten"))
    monkeypatch.setattr(first_run, "ask", lambda question: (seen.append(question), given(question))[1])
    answers += ["1", "", "q"]
    first_run.main(["--pack", str(pack)])
    assert seen[-2] == "forgotten" and seen[-1].startswith("Press Enter to start")


def test_an_image_that_does_not_load_is_shown_as_failed(machine, pack, capfd):
    (pack / "spt-pack.sh").write_text("[[ $1 != load ]] || { echo no space; exit 1; }\n")
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 1
    shown = capfd.readouterr()
    assert "FAILED" in shown.out and "no space" in shown.out + shown.err


@pytest.mark.parametrize("command", ["false; echo good", "false | cat; echo good"])
def test_an_example_stops_at_a_command_that_fails(machine, monkeypatch, tmp_path, command):
    page = tmp_path / "x.md"
    page.write_text(f"# x\n\n## First run\n\n```bash\n{command}\n```\n\n```text\ngood\n```\n")
    monkeypatch.setattr(first_run, "page", lambda name: page.read_text())
    assert not first_run.example("x")
    log = first_run.FOLDER / "examples/x.log"
    assert "This example failed. It ended with exit code 1." in log.read_text()
    page.write_text(page.read_text().replace(command, "echo good"))
    assert first_run.example("x") and log.read_text() == "good\n"
    page.write_text(page.read_text().replace("echo good", "echo fine"))
    assert not first_run.example("x") and log.read_text().endswith("these lines, and they did not come, or not in this order:\n  good\n")


@pytest.mark.parametrize("mode", ["set -eo pipefail\n", ""])
def test_the_search_example_stops_its_servers_when_it_fails(tmp_path, mode):
    programs, home = tmp_path / "bin", tmp_path / "home"
    programs.mkdir()
    home.mkdir()
    for program, text in (("docker", f'echo "$*" >> {tmp_path}/calls'), ("python3.12", "exit 0"), ("curl", "exit 22"),
                          ("sleep", "exit 0"), ("jq", "exit 0")):
        (programs / program).write_text(f"#!/bin/sh\n{text}\n")
        (programs / program).chmod(0o755)
    command, _ = first_run.check_docs.first_run(first_run.page("search"))
    subprocess.run(["bash", "-c", mode + command], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                   env=os.environ | {"HOME": str(home), "PATH": f"{programs}:{os.environ['PATH']}"})
    assert (tmp_path / "calls").read_text() == f"compose --project-directory {home}/spt-data/examples/search/settings down\n"


def test_the_search_example_is_safe_to_paste_and_to_stop():
    """Pasted, the trap must not wait for the shell to end. On Ctrl-C the setup stops reading, so `down` may not write."""
    command, _ = first_run.check_docs.first_run(first_run.page("search"))
    assert "\n(\n" in command and command.endswith("\n)\n")
    assert 'down > /dev/null 2>&1" EXIT' in command


def test_an_example_that_fails_is_a_problem_and_the_exit_code_says_so(machine, pack, capfd):
    (machine / "broken").touch()
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 1
    shown = capfd.readouterr().out
    assert "PROBLEM   The example of native-rocky8 failed." in shown and "docker image rm" not in shown
    # The sample can be the cause as well as the image.
    assert "If you changed files in" in shown and "spt-data/examples/native-rocky8" in shown
    image_made(machine, "2026-01-01T00:00:00Z", "native-rocky8:1", "native-rocky8:latest")
    (machine.parent / "bin/git").write_text("#!/bin/sh\necho 1767312000\n")  # 2 January 2026
    assert first_run.main(["--for", "build"]) == 1
    assert "The image is older than its files" in capfd.readouterr().out.split("PROBLEM")[1]


@pytest.mark.parametrize("distribution, expected", [("", "sudo usermod -aG docker"),
                                                    ("rocky", "wsl.exe -d rocky -u root -- usermod -aG docker")])
def test_docker_that_refuses_this_user_comes_with_the_fix(machine, monkeypatch, capfd, distribution, expected):
    (machine / "denied").touch()
    monkeypatch.setenv("WSL_DISTRO_NAME", distribution)
    real = first_run.shutil.which
    monkeypatch.setattr(first_run.shutil, "which",
                        lambda name: ("/usr/bin/sudo" if not distribution else None) if name == "sudo" else real(name))
    assert first_run.main(["--for", "build"]) == 1
    assert expected in capfd.readouterr().out


def test_a_missing_program_blocks_only_the_jobs_that_need_it(machine, pack, monkeypatch, capfd):
    real = first_run.shutil.which
    monkeypatch.setattr(first_run.shutil, "which", lambda name: None if name == "jq" else real(name))
    assert first_run.main(["--for", "ghidra"]) == 1
    assert "BLOCKED   jq missing" in capfd.readouterr().out
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0


@pytest.mark.parametrize(("job", "python"), [("search", "python3.12"), ("ghidra", "python3.12")])
def test_a_python_that_cannot_get_a_pip_blocks_the_setup_before_a_build(machine, tmp_path, monkeypatch, capfd, job, python):
    monkeypatch.setattr(first_run.testing_pack, "search_wheels", lambda: tmp_path / "none")
    (tmp_path / "bin" / python).write_text("#!/bin/sh\nexit 1\n")
    (tmp_path / "home/code/one/.git").mkdir(parents=True)
    assert first_run.main(["--for", job, *(["--projects", str(tmp_path / "home/code")] if job == "search" else [])]) == 1
    shown = capfd.readouterr().out
    assert f"BLOCKED   {python}-pip missing" in shown and "BUILDING" not in shown


def test_docker_without_buildx_blocks_a_build_but_not_a_pack(machine, pack, capfd):
    (machine / "no-buildx").touch()
    assert first_run.main(["--for", "build"]) == 1
    shown = capfd.readouterr().out
    assert "docker buildx missing" in shown and "docker-buildx-plugin" in shown and "BUILDING" not in shown
    assert first_run.main(["--for", "build", "--pack", str(pack)]) == 0


def test_a_build_that_fails_shows_its_last_messages_at_the_end(machine, tmp_path, capfd):
    (tmp_path / "bin/make").write_text("#!/bin/bash\necho 'python3.12: No module named pip' >&2\n"
                                       "echo 'make: *** [Makefile:67: scanners] Error 1' >&2\nexit 2\n")
    assert first_run.main(["--for", "scan"]) == 1
    shown = capfd.readouterr()
    assert "No module named pip" in shown.err
    problem = shown.out.split("scanners was not built.")[1]
    assert "exit code 2" in problem and "python3.12: No module named pip" in problem and "Error 1" not in problem


def test_the_cause_of_a_docker_failure_is_the_output_of_its_step():
    text = ("#5 0.1 early\r\n------\r\n > [2/4] RUN dnf -y install git:\r\n0.311 Errors during downloading metadata\r\n"
            "\x1b[31m0.312 Error: Failed to download\x1b[0m\r\n------\r\nDockerfile:20\r\n  20 | >>> RUN dnf\r\n"
            "ERROR: failed to solve\r\n")
    assert first_run.cause([text.encode()]) == ["0.311 Errors during downloading metadata", "0.312 Error: Failed to download"]
    assert first_run.cause([]) == []
    # Docker could not get the base image: the block is empty.
    text = ("------\n > [internal] load metadata for docker.io/library/rockylinux:8.10:\n------\nDockerfile:1\n"
            "ERROR: failed to solve: lookup registry-1.docker.io: no such host\n")
    assert first_run.cause([text.encode()]) == ["ERROR: failed to solve: lookup registry-1.docker.io: no such host"]


def test_a_build_does_not_wait_for_ever_when_nobody_reads_its_messages():
    code = ("import importlib.util, subprocess\n"
            f"spec = importlib.util.spec_from_file_location('first_run', {str(ROOT / 'scripts/first_run.py')!r})\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "with m.errors_kept() as kept:\n"
            "    subprocess.run(['bash', '-c', 'for i in {1..20000}; do echo line $i >&2; done'])\n"
            "print(m.cause(kept)[-1])\n")
    reader, writer = os.pipe()
    os.close(reader)
    done = subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=writer, text=True,
                          timeout=60)
    os.close(writer)
    assert done.stdout == "line 20000\n"


def test_wheels_that_are_here_need_no_pip(machine, tmp_path, monkeypatch, capfd):
    (tmp_path / "bin/python3.12").write_text("#!/bin/sh\nexit 1\n")
    monkeypatch.setattr(first_run.testing_pack, "search_wheels", lambda: tmp_path)
    first_run.main(["--for", "search"])
    assert "BUILDING search" in capfd.readouterr().out


def test_without_dnf_the_advice_names_the_package_of_debian(machine):
    assert "python3.12-venv" in first_run.install(["python3.12-pip"], None)


def test_a_build_in_a_terminal_still_gets_a_terminal_of_the_same_size(tmp_path):
    reader, writer = os.openpty()
    first_run.termios.tcsetwinsize(writer, (33, 111))
    code = ("import importlib.util, subprocess\n"
            f"spec = importlib.util.spec_from_file_location('first_run', {str(ROOT / 'scripts/first_run.py')!r})\n"
            "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
            "with m.errors_kept() as kept:\n"
            "    subprocess.run(['bash', '-c', 'test -t 2 && stty size <&2 >&2'])\n"
            "print(m.cause(kept))\n")
    done = subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=writer, text=True,
                          timeout=60)
    os.close(writer)
    assert done.stdout == "['33 111']\n" and b"33 111" in os.read(reader, 1000)
    os.close(reader)


def test_a_later_setup_of_the_servers_keeps_the_ports_and_the_ghidra_server(machine, monkeypatch, tmp_path):
    first_run.SERVERS.mkdir(parents=True)
    (first_run.SERVERS / ".env").write_text("SPT_PROJECTS='/old'\nSPT_SOURCE_PORT='9001'\nCOMPOSE_PROFILES='ghidra'\n"
                                            f"SPT_GHIDRA_SETTINGS='{tmp_path}'\nSPT_GHIDRA_IMAGE='mine/reader:1'\n")
    (machine / "mine").mkdir()
    (machine / "mine/reader:1").write_text("here")
    (tmp_path / "code/app/.git").mkdir(parents=True)
    again = argparse.Namespace(jobs=["search"], projects=str(tmp_path / "code"))
    stored = []
    monkeypatch.setattr(first_run.server_setup().ghidra_login, "stored", lambda volume: bool(stored))
    # An older setup kept the login in a folder. Once it was taken over, or is gone, the stored one counts.
    assert first_run.choose_servers(again, ["search"])["ghidra"] is True
    (tmp_path / "password").write_text("x")
    stored.append(1)
    assert first_run.choose_servers(again, ["search"])["ghidra"] is True
    stored.clear()
    servers = first_run.choose_servers(again, ["search"])
    seen = []
    monkeypatch.setattr(first_run, "run", lambda *command, **options: seen.append([str(part) for part in command]))
    first_run.start_servers(servers)
    command = " ".join(seen[0])
    assert f"--projects {tmp_path}/code" in command and "--source-port 9001" in command and f"--ghidra {tmp_path}" in command
    assert "--ghidra-image mine/reader:1" in command
    # The login of a newer setup is not in a folder.
    first_run.start_servers(servers | {"ghidra": True})
    assert " --ghidra --ghidra-image mine/reader:1" in " ".join(seen[1])
    settings = first_run.SERVERS / ".env"
    settings.write_text(settings.read_text().replace(f"SPT_GHIDRA_SETTINGS='{tmp_path}'", "SPT_GHIDRA_LOGIN='spt-ghidra-1'"))
    assert first_run.choose_servers(argparse.Namespace(jobs=["search"], projects=str(tmp_path / "code")),
                                    ["search"])["ghidra"] is True


@pytest.mark.parametrize("name", [name for _, images, _ in first_run.JOBS.values() for name in images])
def test_an_example_that_is_run_again_keeps_the_files_in_its_folder(tmp_path, name):
    """Also when Docker fails. An earlier result can move, and a sample file that was changed stays as it is."""
    programs, home = tmp_path / "bin", tmp_path / "home"
    programs.mkdir()
    home.mkdir()
    for program, code in (("docker", 17), ("curl", 1), ("sleep", 0)):
        (programs / program).write_text(f"#!/bin/sh\nexit {code}\n")
        (programs / program).chmod(0o755)
    command, _ = first_run.check_docs.first_run(first_run.page(name))

    def attempt():
        subprocess.run(["bash", "-c", command], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                       env=os.environ | {"HOME": str(home), "PATH": f"{programs}:{os.environ['PATH']}"})

    attempt()
    folder = home / "spt-data/examples" / name
    for place in [folder, *(path for path in folder.rglob("*") if path.is_dir() and ".git" not in path.parts)]:
        (place / "mine.txt").write_text(str(place))
    wanted = sorted(path.read_text() for path in folder.rglob("mine.txt"))
    assert wanted
    changed = next(folder.rglob("CMakeLists.txt"), None) or next(folder.rglob("package.json"), None)
    if changed:
        changed.write_text("mine")
    attempt()
    attempt()
    assert sorted(path.read_text() for path in folder.rglob("mine.txt")) == wanted
    assert changed is None or changed.read_text() == "mine"


def test_an_image_that_the_pack_does_not_have_blocks_the_setup_and_is_not_built(machine, pack, capfd):
    assert first_run.main(["--for", "build", "protocol", "--pack", str(pack)]) == 1
    shown = capfd.readouterr()
    assert "BLOCKED   images/qa-protocol.tar.gz, or the .part files, not in the pack" in shown.out
    assert "Nothing was set up" in shown.err
    assert not [call for call in calls(machine) if call.startswith(("build ", "run", "pack"))]
    # Without a pack it is built, and one that somebody built is no longer missing from the pack.
    first_run.SAVED.unlink()
    first_run.main(["--for", "protocol"])
    assert [call for call in calls(machine) if call.startswith("build ") and "qa-protocol" in call]
    first_run.main(["--for", "protocol", "--pack", str(pack)])
    assert "BLOCKED" not in capfd.readouterr().out


@pytest.mark.parametrize("one_disk, docker, home, blocked", [
    (True, 6, 6, "on one disk with 6 GB free"), (True, 8, 8, ""), (False, 6, 6, ""), (False, 6, 0, "for the vulnerability data"),
    (False, 0, 6, "not enough free space in /."), (False, None, 6, ""), (False, None, 4, "for the vulnerability data")])
def test_images_and_data_on_one_disk_need_the_space_of_both(machine, pack, monkeypatch, capfd, one_disk, docker, home, blocked):
    (pack / "images/scanners.tar.gz").touch()
    with (pack / "images.tsv").open("a") as rows:
        rows.write("scanners\tregistry.internal/security-platform/spt-scanners:1\tlayers\n")
    monkeypatch.setattr(first_run, "gigabytes", lambda name: 1)  # 1.5 GB while it is loaded
    monkeypatch.setattr(first_run, "has_data", lambda pack: True)
    monkeypatch.setattr(first_run, "same_disk", lambda one, other: one_disk)
    monkeypatch.setattr(first_run, "free_space", lambda folder: docker if str(folder) == "/" else home)
    monkeypatch.setattr(first_run, "set_up", lambda *arguments: [])
    assert first_run.main(["--for", "scan", "--pack", str(pack)]) == int(bool(blocked))
    shown = capfd.readouterr().out
    assert blocked in shown and ("BLOCKED" in shown) is bool(blocked)


def test_an_example_fails_when_only_its_last_command_works(machine, monkeypatch):
    monkeypatch.setattr(first_run, "page", lambda name: "## First run\n\n```bash\nbash -c 'exit 17'\necho good\n```\n\n"
                                                        "```text\ngood\n```\n")
    assert not first_run.example("native-rocky8")
    monkeypatch.setattr(first_run, "page", lambda name: "## First run\n\n```bash\necho good\n```\n\n```text\ngood\n```\n")
    assert first_run.example("native-rocky8")


def test_every_job_has_images_with_a_page_and_a_recipe():
    for title, images, _ in first_run.JOBS.values():
        assert title
        for name in images:
            assert first_run.check_docs.first_run(first_run.page(name)), name
            assert first_run.gigabytes(name) > 0 and first_run.summary(name), name
            assert name in first_run.testing_pack.IMAGES
        assert first_run.section(images[-1], "Use it on your own work")


@pytest.mark.parametrize("arguments, guided", [
    (["init"], True), (["init", "--for", "build"], True), (["init", "--help"], True), (["init", "folder"], False),
    (["init", "--sha256", "0"], False), (["init", "--root=x"], False), (["status"], False)])
def test_init_without_a_delivery_is_the_guided_setup(tmp_path, arguments, guided):
    script = ("import importlib.machinery, sys; loader = importlib.machinery.SourceFileLoader('spt', sys.argv[1]); "
              "import json; print(json.dumps(bool(loader.load_module().first_run(sys.argv[2:]))))")

    def answer():
        done = subprocess.run([sys.executable, "-B", "-W", "ignore", "-c", script, ROOT / "scripts/spt", *arguments],
                              cwd=tmp_path, capture_output=True, text=True, check=True)
        return json.loads(done.stdout)

    assert answer() is guided
    # In a delivery, init means that delivery, as before.
    (tmp_path / "catalog.json").touch()
    assert answer() is False


def test_the_setup_starts_isolated_through_spt(tmp_path):
    done = subprocess.run([sys.executable, "-I", "-B", ROOT / "scripts/spt", "init", "--help"], cwd=tmp_path,
                          env={**os.environ, "HOME": str(tmp_path)}, capture_output=True, text=True)
    assert done.returncode == 0 and "--projects" in done.stdout


def test_a_link_in_the_workspace_says_which_file_and_section_to_open():
    text = first_run.plain("Copy [the\ntemplate](../../examples/qa/protocol/campaign_template.py), "
                           "see [checks](../tasks/native-ci.md#run-one-job) or [here](#read-the-result).")
    assert text == (f"Copy the\ntemplate ({ROOT}/examples/qa/protocol/campaign_template.py), "
                    f'see checks ({ROOT}/docs/tasks/native-ci.md, section "run one job") or here.')


def test_every_file_that_the_workspace_names_is_there():
    for _, images, _ in first_run.JOBS.values():
        for name in images:
            text = first_run.plain(first_run.section(name, "Use it on your own work"))
            assert "](" not in text, name
            for path in first_run.re.findall(rf"\(({first_run.re.escape(str(ROOT))}[^,)]+)", text):
                assert Path(path).is_file(), path


def test_a_folder_is_tried_one_level_down_as_the_servers_use_theirs(machine, monkeypatch, tmp_path):
    """A network drive can let Docker into your folder, and not into one in it that only you may enter."""
    seen = []

    def container(image, mount, command):
        inside = Path(mount.removesuffix(":/check"))
        seen.append((inside.parent.stat().st_mode & 0o777, (inside / "in").read_text()))
        (inside / "out").touch()

    monkeypatch.setattr(first_run, "container", container)
    assert first_run.refused(tmp_path / "work", "an:image", private=True) is None and seen == [(0o700, "in")]
    # The examples use folders that others may enter, so without the servers it is no reason to refuse one.
    assert first_run.refused(tmp_path / "work", "an:image") is None and seen[1][0] == (tmp_path / "work").stat().st_mode & 0o777
    assert not list((tmp_path / "work").iterdir())


def test_a_network_drive_must_pass_the_trial_of_an_index(machine, tmp_path, monkeypatch):
    """Not every drive has the locks that SQLite needs, so a container tries them in the folder."""
    said, ran = [None], []

    def container(_, mount, command):
        ran.append(command)
        (Path(mount.removesuffix(":/check")) / "out").touch()
        return said[0] if "python3" in command else None
    monkeypatch.setattr(first_run, "container", container)
    folder = tmp_path / "share/spt-data"
    monkeypatch.setattr(first_run, "filesystem", lambda _: "xfs")
    assert first_run.refused(folder, "an:image", private=True) is None and len(ran) == 1
    monkeypatch.setattr(first_run, "filesystem", lambda _: "nfs4")
    assert first_run.refused(folder, "an:image", private=True) is None and len(ran) == 3
    said[0] = "Docker said: database is locked"
    assert "does not work on this network drive. Docker said: database is locked" in first_run.refused(folder, "an:image", private=True)
    assert first_run.refused(folder, "an:image") is None        # Without the servers there is no index.


def test_the_trial_of_an_index_sees_a_drive_that_works_and_one_that_does_not(tmp_path):
    def tried(trial):
        trial = trial.replace("/check/", f"{tmp_path}/")
        done = subprocess.run([sys.executable, "-c", trial], capture_output=True, text=True, env={"TRIAL": trial}, timeout=60)
        for path in tmp_path.glob("inside*"):
            path.unlink()
        return done.returncode, done.stderr
    assert tried(first_run.INDEX_TRIAL) == (0, "")
    # A drive that takes a lock and forgets it, one that keeps the lock of a process that is gone, and one that loses a file.
    for before, after, said in (
            ('    print("written"', '    db.execute("COMMIT")\n    print("written"', "Locks do nothing there, so two processes write at once\n"),
            ("other.kill()\nother.wait()\n", 'db.execute("PRAGMA busy_timeout = 100")\n', "The lock of a process that was killed stays there\n"),
            ("other.wait()\n", 'other.wait()\ndb.execute("DELETE FROM t WHERE x = 7")\n', "A change that was cut off damaged the file\n")):
        broken = first_run.INDEX_TRIAL.replace(before, after)
        assert broken != first_run.INDEX_TRIAL and tried(broken) == (1, said)


@pytest.mark.parametrize("place, stays", [("disk/new", True), ("other", False)])
def test_servers_that_were_set_up_with_another_home_go_on(machine, tmp_path, monkeypatch, place, stays):
    """They run and have the ports, so a second pair could not start next to them."""
    theirs = tmp_path / "disk/new/.config/spt-mcp"
    for folder in (theirs, tmp_path / "disk/new/spt-exports", tmp_path / "example/settings", tmp_path / place):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / ".env").write_text(f"SPT_EXPORTS='{tmp_path}/disk/new/spt-exports'\nSPT_PROJECTS='/code'\n")
    commands, printed = [], first_run.output
    # One of an example, and one of another person.
    listed = f"{tmp_path}/example/settings\n{theirs}\n/home/another/.config/spt-mcp"
    monkeypatch.setattr(first_run, "output", lambda *command: listed if command[:2] == ("docker", "ps") else printed(*command))
    monkeypatch.setattr(first_run, "run", lambda *command, **_: commands.append([str(part) for part in command]))
    monkeypatch.setattr(first_run, "FOLDER", tmp_path / place / "spt-data")
    assert first_run.server_settings()["SPT_PROJECTS"] == "/code"
    for _ in range(2):
        first_run.start_servers({"projects": "/code", "ghidra": None})
    home = theirs if stays else tmp_path / "other/spt-data/servers"
    assert first_run.SERVERS.resolve() == home and (home / ".env").is_file()
    stopped = [command for command in commands if command[-1] == "down"]
    assert len(stopped) == (0 if stays else 1) and all(str(theirs) in command for command in stopped)
    assert commands[-1][commands[-1].index("--home") + 1] == str(home)
    assert commands[-1][commands[-1].index("--exports") + 1] == f"{tmp_path}/disk/new/spt-exports"


def test_a_takeover_that_was_cut_off_goes_on_the_next_time(machine, tmp_path, monkeypatch):
    """The servers are found while they run. After they were stopped, only the link tells where they were."""
    theirs, listed = tmp_path / "disk/new/.config/spt-mcp", first_run.output
    theirs.mkdir(parents=True)
    (tmp_path / "other").mkdir()
    (theirs / ".env").write_text("SPT_SOURCE_PORT='8901'\n")
    monkeypatch.setattr(first_run, "output", lambda *command: str(theirs) if command[:2] == ("docker", "ps") else listed(*command))
    monkeypatch.setattr(first_run, "FOLDER", tmp_path / "other/spt-data")
    first_run.FOLDER.mkdir()
    monkeypatch.setattr(first_run, "run", lambda *_, **__: None)
    with monkeypatch.context() as cut:
        cut.setattr(first_run.shutil, "copytree", lambda *_, **__: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(OSError):
            first_run.move_servers()
        cut.setattr(first_run.shutil, "disk_usage", lambda folder: type("Usage", (), {"free": 5}))
        with pytest.raises(first_run.Problem, match="free"):
            first_run.move_servers()
    monkeypatch.setattr(first_run, "output", lambda *command: "" if command[:2] == ("docker", "ps") else listed(*command))
    assert first_run.server_settings()["SPT_SOURCE_PORT"] == "8901"
    assert first_run.move_servers() == first_run.FOLDER / "servers" and first_run.server_settings()["SPT_SOURCE_PORT"] == "8901"


@pytest.mark.parametrize("readable", [True, False])
def test_exports_of_an_earlier_setup_stay_searchable_from_another_place(machine, tmp_path, monkeypatch, readable):
    exports = tmp_path / "home/spt-exports"
    (exports / "program").mkdir(parents=True)
    first_run.SERVERS.mkdir(parents=True)
    (first_run.SERVERS / ".env").write_text(f"SPT_EXPORTS='{exports}'\n")
    commands = []
    monkeypatch.setattr(first_run, "run", lambda *command, **_: commands.append([str(part) for part in command]))
    monkeypatch.setattr(first_run, "container", lambda *_: None if readable else "Docker said: permission denied")
    monkeypatch.setattr(first_run, "FOLDER", tmp_path / "disk/spt-data")
    first_run.FOLDER.mkdir(parents=True)
    first_run.start_servers({"projects": "/code", "ghidra": None})
    given = commands[-1][commands[-1].index("--exports") + 1]
    assert given == str(exports if readable else first_run.FOLDER / "exports")


def test_the_reason_why_the_servers_did_not_move_is_shown(machine, tmp_path, monkeypatch, capfd):
    image = machine / first_run.tag("search")
    image.parent.mkdir(parents=True)
    image.write_text("search")
    (tmp_path / "code/app/.git").mkdir(parents=True)
    monkeypatch.setattr(first_run, "example", lambda name, show=False: True)

    def full(servers):
        raise first_run.Problem("The index takes 9 GB, and 1 GB is free.")

    monkeypatch.setattr(first_run, "start_servers", full)
    assert first_run.main(["--for", "search", "--projects", str(tmp_path / "code")]) == 1
    assert "The index takes 9 GB, and 1 GB is free." in capfd.readouterr().out


def test_the_running_servers_win_over_a_setup_that_failed_beside_them(machine, tmp_path, monkeypatch):
    """A second setup with another HOME wrote settings of its own and then found the ports taken."""
    running = tmp_path / "other/.config/spt-mcp"
    running.mkdir(parents=True)
    (running / ".env").touch()
    first_run.SERVERS.mkdir(parents=True)
    (first_run.SERVERS / ".env").touch()
    monkeypatch.setattr(first_run, "output", lambda *command: str(running))
    monkeypatch.setattr(first_run, "server_setup", lambda: SimpleNamespace(live=SimpleNamespace(instead=lambda _: running, mine=lambda _: True)))
    assert first_run.servers_home() == running
    monkeypatch.setattr(first_run, "server_setup", lambda: SimpleNamespace(live=SimpleNamespace(instead=lambda _: None, mine=lambda _: True)))
    assert first_run.servers_home() == first_run.SERVERS


def test_a_home_for_a_trial_does_not_take_the_servers_of_the_real_one(machine, tmp_path, monkeypatch):
    real = tmp_path / "real/.config/spt-mcp"
    real.mkdir(parents=True)
    (real / ".env").touch()
    monkeypatch.setattr(first_run, "output", lambda *command: str(real))
    assert first_run.servers_home() == real
    (tmp_path / "link").symlink_to(tmp_path / "real")
    monkeypatch.setattr(first_run, "account_home", lambda: tmp_path / "link")
    assert first_run.servers_home() == first_run.SERVERS
    # A setup of 2.0, whose settings are in SPT's folder.
    moved = tmp_path / "disk/spt-data/servers"
    moved.parent.mkdir(parents=True)
    real.rename(moved)
    real.symlink_to(moved)
    monkeypatch.setattr(first_run, "output", lambda *command: str(moved))
    assert first_run.servers_home() == first_run.SERVERS


@pytest.mark.parametrize(("reply", "added"), [("", True), ("n", False)])
def test_the_shell_finds_the_command_only_after_a_yes(machine, answers, monkeypatch, reply, added):
    home = first_run.spt_version.COMMAND.parents[2]
    for name, value in {"SHELL": "/bin/bash", "HOME": str(home), "PATH": "/usr/bin:/bin"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(first_run.shutil, "which", lambda name: None)
    settings, path = home / ".bashrc", str(home / ".local/bin/spt")
    settings.write_text("alias mine=ls\n")
    answers += [reply]
    assert first_run.add_command(True) == ("spt" if added else path) and answers == [] and Path(path).exists()
    assert settings.read_text().startswith("alias mine=ls\n") and (settings.read_text() != "alias mine=ls\n") == added
    found = subprocess.run(["bash", "-c", '. "$HOME/.bashrc"; command -v spt'], capture_output=True, text=True).stdout.strip()
    assert found == (path if added else "")
    # A second visit does not ask again, and never without a person.
    assert first_run.add_command(False) == ("spt" if added else path) and settings.read_text().count("For the spt command") == added
