"""The parts of the lived-in test that need no container. tests/lived-in/README.md has the test itself."""

import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent / "lived-in"
sys.path.insert(0, str(HERE))
import visit  # noqa: E402


def make(folder):
    subprocess.run([sys.executable, HERE / "make_workplace.py", folder, "--small"], check=True, capture_output=True)
    return folder / "code/tidewatch", json.loads((folder / "facts.json").read_text())


@pytest.fixture(scope="module")
def workplace(tmp_path_factory):
    return make(tmp_path_factory.mktemp("work") / "made")


def git(repo, *words):
    return subprocess.run(["git", "-C", repo, *words], check=True, capture_output=True, text=True).stdout


def test_the_facts_are_what_the_files_say(workplace):
    repo, facts = workplace
    lines = (repo / facts["counted"]["file"]).read_text().splitlines()
    assert len(facts["counted"]["lines"]) == 3
    assert all("rejected_frames++" in lines[number - 1] for number in facts["counted"]["lines"])
    assert "memcpy(note->text" in lines[facts["crash"]["line"] - 1]
    assert "drift_guard_apply(" in (repo / facts["not_committed"]["file"]).read_text().splitlines()[facts["not_committed"]["line"] - 1]
    branch = git(repo, "show", f"feature/quiet-hours:{facts['on_a_branch']['file']}").splitlines()
    assert "quiet_hours_suppress(" in branch[facts["on_a_branch"]["line"] - 1]
    assert "ghp_" in (repo / facts["secret"]["file"]).read_text()


def test_each_hidden_thing_is_only_where_the_check_expects_it(workplace):
    repo, _ = workplace
    assert git(repo, "branch", "--show-current").strip() == "develop"
    # Another place would let a check pass for the wrong reason.
    assert subprocess.run(["git", "-C", repo, "grep", "-q", "-e", "quiet_hours_suppress", "-e", "drift_guard_apply", "develop"]).returncode == 1
    assert git(repo, "grep", "-l", "quiet_hours_suppress", "feature/quiet-hours")
    assert "src/drift/drift_0.c" in git(repo, "status", "--short")
    assert "?? src/alarm/storm_table.c" in git(repo, "status", "--short")
    assert "fix/frame-length" in git(repo, "worktree", "list")


def test_two_runs_make_the_same_project(workplace, tmp_path):
    repo, facts = workplace
    other, again = make(tmp_path / "made")
    assert again == facts
    assert (other / "captures/season-2018.zip").read_bytes() == (repo / "captures/season-2018.zip").read_bytes()


@pytest.fixture
def model(tmp_path):
    import socket
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    calls = json.dumps([{"tool": "look", "input": {"for": "water"}}])
    process = subprocess.Popen([sys.executable, HERE / "model.py", str(port), tmp_path / "log", calls])

    def ask(path, body):
        for _ in range(100):
            try:
                request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode())
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as reply:
                    return reply.read().decode()
            except ConnectionRefusedError:
                pass
            except urllib.error.URLError:
                import time
                time.sleep(.1)
        raise AssertionError("The stand-in did not start")
    yield ask, tmp_path / "log"
    process.kill()
    process.wait()


def test_the_stand_in_asks_for_each_tool_once_in_both_dialects(model):
    ask, log = model
    question = {"role": "user", "content": "Where?"}
    answer = {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_0", "content": "here"}]}
    assert '"name": "look"' in ask("/v1/messages", {"tools": [{}], "messages": [question], "stream": True})
    assert '"done"' in ask("/v1/messages", {"tools": [{}], "messages": [question, answer], "stream": True})
    assert '"name": "look"' in ask("/v1/responses", {"tools": [{}], "input": [], "stream": True})
    assert '"done"' in ask("/v1/responses", {"tools": [{}], "input": [{"type": "function_call_output"}], "stream": True})
    # A request without tools, such as one for a title, does not use up a call.
    assert '"done"' in ask("/v1/messages", {"messages": [question], "stream": True})
    assert len(log.read_text().splitlines()) == 5


@pytest.mark.parametrize("version, since, open_", [("1.0.0-rc.1", "2.0", True), ("2.0.0-rc.1", "2.0", False), ("2.1.0", "2.0", False),
                                                   ("2.0.0", None, True), ("10.0.0", "9.0", False)])
def test_a_fault_is_open_only_before_the_version_that_promises_it(version, since, open_):
    assert visit.later(version, since) == open_


def test_a_fault_of_the_test_is_no_fault_of_spt(monkeypatch, tmp_path, capsys):
    class Nothing:
        home, log = "/", []

        def __init__(self, args): pass

        def start(self): pass

        ready = stop = start

        def root(self, command): return 0, ""

    def breaks(machine): raise KeyError("facts")

    def fails(machine): raise visit.Failed("no")
    monkeypatch.setattr(visit, "Machine", Nothing)
    monkeypatch.setattr(visit, "CHECKS", [("one", "One", None, breaks), ("two", "Two", "9.0", fails)])
    monkeypatch.setattr(sys, "argv", ["visit.py", "--release", str(tmp_path), "--source", ".", "--version", "2.0.0", "--result", str(tmp_path / "out.json")])
    assert visit.main() == 1
    assert [row["state"] for row in json.loads((tmp_path / "out.json").read_text())["checks"]] == ["BROKEN", "open"]
    assert "the test itself stopped" in capsys.readouterr().out
