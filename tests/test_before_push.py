"""What .github/ci/before_push.py compares with, which tests it runs first, and that it says what it did not finish."""

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".github/ci"))

import before_push  # noqa: E402
import run_tests  # noqa: E402


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr(before_push, "ROOT", tmp_path)
    monkeypatch.setattr(run_tests, "ROOT", tmp_path)

    def git(*words):
        subprocess.run(["git", "-c", "user.name=A", "-c", "user.email=a@example.com", *words], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    return git


def _commit(git, text):
    git("commit", "-q", "--allow-empty", "-m", text)


@pytest.mark.parametrize("left, version", [("main", "3.0"), ("3.0", "3.0"), ("3.0.1", "3.0.1")])
def test_it_compares_with_the_branch_that_the_work_left(repo, left, version):
    _commit(repo, "first")
    repo("update-ref", "refs/remotes/origin/main", "HEAD")
    _commit(repo, "for the next version")
    repo("update-ref", f"refs/remotes/origin/{version}", "HEAD")
    # main goes on too, and further than the version that already has it.
    repo("checkout", "-q", "--detach", "origin/main")
    _commit(repo, "a fix")
    _commit(repo, "another fix")
    repo("update-ref", "refs/remotes/origin/main", "HEAD")
    repo("checkout", "-q", "--detach", f"origin/{version}" if left == version else "HEAD~2")
    _commit(repo, "work")
    # A branch of somebody is no place that work goes into, however close it is.
    repo("update-ref", "refs/remotes/origin/some-work", "HEAD")
    assert before_push.goes_into() == f"origin/{left}"


def test_without_a_branch_to_compare_with_it_says_so(repo, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["before_push.py"])
    assert before_push.main() == 2
    assert "no origin/main" in capsys.readouterr().err


def test_tests_that_name_a_changed_file_come_first(tmp_path, monkeypatch):
    monkeypatch.setattr(before_push, "ROOT", tmp_path)
    (tmp_path / "tests").mkdir()
    for name, text in {"test_large.py": "import oven\n" + "#" * 500, "test_small.py": "import oven\n", "test_other.py": "import ovenware\n",
                       "test_changed.py": "#" * 900, "test_far.py": "#" * 90}.items():
        (tmp_path / "tests" / name).write_text(text)
    near, others = before_push.ordered({"commands/oven.py", "tests/test_changed.py", "docs/README.md"})
    assert near == ["tests/test_small.py", "tests/test_large.py", "tests/test_changed.py"]
    assert others == ["tests/test_other.py", "tests/test_far.py"]
    assert before_push.ordered(set())[0] == []


def test_a_file_that_the_time_stops_has_no_result(tmp_path, monkeypatch):
    monkeypatch.setattr(run_tests, "ROOT", tmp_path)
    ended = tmp_path / "ended"
    (tmp_path / "test_slow.py").write_text(
        "import pathlib, pytest, time\n"
        f"@pytest.fixture\ndef server():\n    yield\n    pathlib.Path({str(ended)!r}).touch()\n"
        "def test_slow(server): time.sleep(60)\n")
    assert run_tests.run("test_slow.py", tmp_path / "scratch", time.monotonic() - 1)[1] is None
    assert not ended.exists()
    begin = time.monotonic()
    assert run_tests.run("test_slow.py", tmp_path / "scratch", begin + 3)[1] is None
    # It was asked to stop, so what the test started is ended too.
    assert ended.exists() and time.monotonic() - begin < 30


@pytest.mark.parametrize("wrong", ["def test_wrong(): assert 1 == 2", "@pytest.fixture\ndef broken(): assert 1 == 2\ndef test_wrong(broken): pass"])
def test_a_failure_before_the_time_was_up_is_told(tmp_path, monkeypatch, wrong):
    monkeypatch.setattr(run_tests, "ROOT", tmp_path)
    (tmp_path / "test_both.py").write_text(f"import pytest, time\n{wrong}\ndef test_slow(): time.sleep(60)\n")
    name, code, said, _ = run_tests.run("test_both.py", tmp_path / "scratch", time.monotonic() + 3)
    assert code == 1 and "assert 1 == 2" in said


def test_ctrl_c_starts_no_other_file(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / ".github/ci").mkdir(parents=True)
    shutil.copy(run_tests.__file__, tmp_path / ".github/ci/run_tests.py")
    for number in range(4):
        (tmp_path / f"tests/test_{number}.py").write_text(
            f"import pathlib, time\ndef test_it():\n    pathlib.Path({str(tmp_path)!r}, 'began-{number}').touch()\n    time.sleep(3)\n")
    # A new session gets the signal as from a terminal: the whole group at once.
    run = subprocess.Popen([sys.executable, tmp_path / ".github/ci/run_tests.py", "--at-once", "1"], start_new_session=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 30
    while not list(tmp_path.glob("began-*")):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    os.killpg(run.pid, signal.SIGINT)
    _, said = run.communicate(timeout=30)
    assert run.returncode == 130 and "Stopped." in said and "Traceback" not in said
    assert len(list(tmp_path.glob("began-*"))) == 1


@pytest.mark.parametrize("wrong", ["check", "test", None])
def test_one_failure_fails_the_whole(repo, tmp_path, monkeypatch, capsys, wrong):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_a.py").write_text(f"def test_a(): assert {wrong != 'test'}\n")
    (tmp_path / "tests/test_b.py").write_text("def test_b(): pass\n")
    _commit(repo, "first")
    repo("update-ref", "refs/remotes/origin/main", "HEAD")
    for name in (".github/ci/check.sh", "scripts/check_docs.py", "scripts/check_agent_text.py", ".github/ci/check_component_versions.py",
                 ".github/ci/check_places.py"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("exit(1)\n" if wrong == "check" and name.endswith("check_docs.py") else "")
    monkeypatch.setattr(before_push, "python", lambda: sys.executable)
    monkeypatch.setattr(before_push, "as_nobody", lambda scratch: {})
    monkeypatch.setattr(sys, "argv", ["before_push.py", "--minutes", "1"])
    assert before_push.main() == (1 if wrong else 0)
    said = capsys.readouterr().out
    assert "2 of 2 test files ran." in said and "NOT COMMITTED" in said
    assert ("Nothing failed here." in said) == (wrong is None)
    assert {"check": "FAILED: Documentation", "test": "FAILED: tests/test_a.py", None: ""}[wrong] in said
