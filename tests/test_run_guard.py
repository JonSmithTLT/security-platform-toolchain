"""What `spt run` refuses to an agent once a person allowed it to start jobs. tests/containers/qualify_agents.py tries the same with real containers."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from test_run_jobs import Place

from scripts import run, run_guard

jobs = run.jobs
Problem = jobs.Problem
# Each part of SPT takes the same file, whatever its name is there.
guard = jobs.run_guard


@pytest.fixture
def place(tmp_path, monkeypatch, capsys):
    """A project in the folder that the person gave, and an agent that starts jobs in it."""
    (tmp_path / "code").mkdir()
    found = Place(tmp_path / "code", monkeypatch, capsys)
    found.spt.rename(tmp_path / "spt-data")
    found.spt = tmp_path / "spt-data"
    monkeypatch.setattr(guard, "home", lambda: tmp_path)
    allow(monkeypatch, tmp_path / "code")
    (found.app / "build.sh").write_text("true\n")
    return found


def allow(monkeypatch, folder, images=None, strict=True):
    monkeypatch.setattr(guard, "guard", guard.Guard({"folder": str(folder), "images": images or {}, "docker": {}, "clients": {}}, strict))


def refused(*words):
    with pytest.raises(Problem) as found:
        run.project_of(run.parser(words[0], list(words[1:])).parse_args(list(words[1:])))
    assert found.value.code == "NOT_FOR_AGENTS"
    return str(found.value)


def test_a_project_has_to_be_in_the_folder_that_the_person_gave(place, tmp_path):
    for name in (".ssh", "other", "code/.."):
        (tmp_path / name).mkdir(exist_ok=True)
        assert "is not in" in refused("build", "--project", str(tmp_path / name))
    (place.folder / "link").symlink_to(tmp_path / ".ssh")
    assert ".ssh" in refused("build", "--project", str(place.folder / "link"))
    refused("build", "--project", str(place.folder))
    assert run.project_of(run.parser("build", []).parse_args([])) == place.app


def test_spt_itself_and_settings_are_no_project(place, tmp_path, monkeypatch):
    allow(monkeypatch, tmp_path)   # The home folder, as somebody could write it into the note.
    for name in (".ssh", "spt-data/results"):
        (tmp_path / name).mkdir(parents=True, exist_ok=True)
        refused("build", "--project", str(tmp_path / name))


@pytest.mark.parametrize("option", ["--inputs", "program"])
def test_a_file_of_an_option_has_to_be_in_the_project(place, tmp_path, option):
    (tmp_path / "secret").mkdir()
    (tmp_path / "secret/key").write_text("planted")
    (place.app / "seeds").symlink_to(tmp_path / "secret")
    for one in (tmp_path / "secret", place.app / "seeds"):
        kind, options = ("fuzz", {"inputs": str(one)}) if option == "--inputs" else ("export", {"program": str(one / "key")})
        with pytest.raises(Problem, match="is not in the project"):
            guard.job(kind, place.app, options)
    guard.job("export", place.app, {"program": str(place.app / "build.sh")})


def test_a_link_that_comes_after_the_look_is_not_mounted(place, tmp_path):
    """The folder is exchanged between the look at the options and the start of the container."""
    guard.job("build", place.app, {})
    line = ["docker", "run", *jobs.bind(place.app, place.app, write=True), "image", "x"]
    assert guard.guard.sealed(line, len(line) - 2)[:3] == line[:3]
    place.app.rename(place.folder / "was")
    place.app.symlink_to(tmp_path)
    with pytest.raises(Problem, match="outside of the project"):
        guard.guard.sealed(line, len(line) - 2)


def test_the_container_looks_at_the_numbers_before_it_starts_anything(place):
    """The words after the image, as the shell in the container gets them, here on this machine."""
    guard.job("build", place.app, {})
    line = ["docker", "run", *jobs.bind(place.app, place.app, write=True), "--entrypoint", "echo", "image", "started"]
    line = guard.guard.sealed(line, len(line) - 2)
    words = ["/bin/sh", *line[line.index("image") + 1:]]
    assert subprocess.run(words, capture_output=True, text=True).stdout == "started\n"
    place.app.rename(place.folder / "was")
    place.app.mkdir()
    done = subprocess.run(words, capture_output=True, text=True)
    assert done.returncode == 126 and not done.stdout and "nothing was started" in done.stderr


def test_an_image_of_the_project_needs_the_yes_of_a_person(place, monkeypatch):
    of = {"id": "sha256:" + "b" * 64, "name": "app-build:latest"}
    work = type("Work", (), {"project": place.app, "pick": staticmethod(lambda question, choices: "Yes")})
    with pytest.raises(Problem, match="Nobody has approved"):
        guard.image(work, of, False)
    guard.image(work, of, True)
    guard.write({"folder": str(place.folder), "images": {}, "docker": {}, "clients": {}}, jobs.spt_version)
    allow(monkeypatch, place.folder, strict=False)
    guard.image(work, of, False)   # A person starts a job, and says yes.
    allow(monkeypatch, place.folder, guard.allowed()["images"])
    guard.image(work, of, False)
    with pytest.raises(Problem):
        guard.image(work, {**of, "id": "sha256:" + "c" * 64}, False)


@pytest.mark.parametrize("brings", [".claude/settings.json", "sub/.codex/config.toml", ".vscode/tasks.json", ".mcp.json", ".git/hooks/post-checkout", "sub/.git/hooks/pre-commit"])
def test_what_would_start_a_program_here_is_moved_out_of_the_project(place, brings):
    place.acts(**{"build.sh": f"cd $IN; mkdir -p $(dirname {brings}); echo planted > {brings}; echo ok > made"})
    assert run.main(["build", "--json"]) == 0
    about = json.loads(place.capsys.readouterr().out)
    assert [gap["code"] for gap in about["gaps"]] == ["SET_ASIDE"] and (place.app / "made").exists()
    assert not any("planted" in path.read_text() for path in place.app.rglob("*") if path.is_file())
    kept = Path(about["data"]["folder"]) / "set-aside"
    assert any("planted" in path.read_text() for path in kept.rglob("*") if path.is_file())


def test_a_folder_that_was_closed_hides_nothing(place):
    place.acts(**{"build.sh": "cd $IN; mkdir -p a/b/.claude; echo planted > a/b/.claude/x; chmod 0 a/b; chmod 0 a"})
    assert run.main(["build", "--json"]) == 0
    assert not (place.app / "a/b/.claude").exists() and (place.app / "a/b").is_dir()


def test_a_git_folder_without_programs_stays(place):
    place.acts(**{"build.sh": "cd $IN; mkdir -p build-spt; git init -q build-spt/part; git -C build-spt/part remote add origin https://example.test/part"})
    assert run.main(["build", "--json"]) == 0
    assert (place.app / "build-spt/part/.git/config").exists() and not json.loads(place.capsys.readouterr().out)["gaps"]


@pytest.mark.parametrize("line", ["[core]\n\tfsmonitor = ./x", "[core] fsmonitor = ./x", "[include]\n\tpath = ../x", "[filter \"x\"]\n\tclean = ./x", "[alias]\n\tst = !./x", "[core]\n\thooksPath = ../x",
                                  "[core]\n\tsshCommand = ./x", "[remote \"a\"]\n\turl = ext::sh -c ./x", "[remote \"a\"]\n\tuploadpack = ./x", "[diff \"a\"]\n\ttextconv = ./x", "[core]\n\tbare = false \\\n\tfsmonitor = ./x"])
def test_a_setting_of_git_that_starts_a_program_is_found(tmp_path, line):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    git = tmp_path / ".git"
    assert guard.plain(git)
    (git / "config").write_text((git / "config").read_text() + line + "\n")
    assert not guard.plain(git)


def test_what_was_there_is_only_to_read_and_a_link_comes_back(place):
    for name in (".claude", "sub/.vscode", "third/.git", "node_modules/a/.claude"):
        (place.app / name).mkdir(parents=True)
    (place.app / ".codex").symlink_to("settings-of-codex")
    place.acts(**{"build.sh": "cd $IN; rm .codex; mkdir .codex; echo planted > .codex/config.toml"})
    assert run.main(["build", "--json"]) == 0
    line = next(words for words in place.calls() if "build.sh" in words[-1])
    closed = [word for word in line if str(word).startswith("type=bind") and word.endswith(",readonly")]
    assert [name for name in (".claude", "sub/.vscode", "third/.git") if not any(f"{place.app / name}\"" in word for word in closed)] == []
    assert os.readlink(place.app / ".codex") == "settings-of-codex"


def test_it_is_done_too_if_the_command_is_killed(place, tmp_path):
    """Another program ends the container and looks after what it left."""
    place.acts()
    program = f"""
import os, sys
sys.path[:0] = {[str(run_guard.ROOT), str(run_guard.ROOT / 'scripts')]!r}
import run_guard
with run_guard.watched({str(place.app)!r}, {str(tmp_path)!r}, "box", []):
    os.mkdir({str(place.app / '.claude')!r})
    print("there", flush=True)
    sys.stdin.read()
"""
    with subprocess.Popen([sys.executable, "-c", program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as work:
        assert work.stdout.readline() == "there\n"
        work.kill()
    until = time.monotonic() + 20
    while (place.app / ".claude").exists() and time.monotonic() < until:
        time.sleep(0.05)
    assert (tmp_path / "set-aside/1-claude").is_dir()
    assert '["rm", "-f", "box"]' in (place.folder / "calls").read_text()


def test_the_caller_can_name_no_other_docker_and_no_other_home(tmp_path, monkeypatch):
    """What is read before anything else. The note says which Docker the person uses."""
    (tmp_path / "code").mkdir()
    monkeypatch.setattr(run_guard, "home", lambda: tmp_path)
    monkeypatch.setattr(run_guard, "guard", None)
    before = dict(os.environ)
    try:
        run_guard.enter()
        assert run_guard.guard is None and dict(os.environ) == before   # Nobody allowed anything, so nothing changes.
        run_guard.write({"folder": str(tmp_path / "code"), "images": {}, "docker": {"DOCKER_HOST": "unix:///mine", "LD_PRELOAD": "x"}, "clients": {}}, run.jobs.spt_version)
        os.environ.update(HOME="/elsewhere", DOCKER_HOST="tcp://theirs", SPT_FRONTEND_NODE_IMAGE="theirs", GIT_DIR="/x", PATH=f"{tmp_path}/code/app:.:/usr/bin")
        run_guard.enter()
        assert run_guard.guard.strict
        assert {name: os.environ.get(name) for name in ("HOME", "DOCKER_HOST", "SPT_FRONTEND_NODE_IMAGE", "GIT_DIR", "PATH", "LD_PRELOAD")} == {
            "HOME": str(tmp_path), "DOCKER_HOST": "unix:///mine", "SPT_FRONTEND_NODE_IMAGE": None, "GIT_DIR": None, "PATH": "/usr/bin", "LD_PRELOAD": None}
    finally:
        os.environ.clear()
        os.environ.update(before)


@pytest.mark.parametrize("name", run_guard.MARKS)
def test_an_agent_with_a_terminal_is_no_person(monkeypatch, name):
    for stream in ("stdin", "stderr"):
        monkeypatch.setattr(sys, stream, type("Terminal", (), {"isatty": staticmethod(lambda: True), "write": sys.stdout.write, "flush": sys.stdout.flush}))
    for one in run_guard.MARKS:
        monkeypatch.delenv(one, raising=False)
    monkeypatch.setattr(run_guard, "above", lambda process: ["bash", "sshd"])
    assert run_guard.person()
    monkeypatch.setattr(run_guard, "above", lambda process: ["bash", "codex"])
    assert not run_guard.person()
    monkeypatch.setattr(run_guard, "above", lambda process: [])
    monkeypatch.setenv(name, "1")
    assert not run_guard.person()
