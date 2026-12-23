"""Exercise the import boundary with a stand-in launcher. No JDK or Ghidra needed."""

import hashlib
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from commands.ghidra_reader import batch


DATA = b"offline fixture"
SHA = hashlib.sha256(DATA).hexdigest()
RECORD = f"temperature\n{SHA}\nx86\n0\nfalse\n".encode()


@pytest.fixture
def staged(tmp_path, monkeypatch):
    source = tmp_path / "temperature"
    source.write_bytes(DATA)
    source.chmod(0o444)
    state = SimpleNamespace(source=source, record=RECORD, roots=[], child=MagicMock())
    state.child.__enter__.return_value = state.child
    state.child.wait.return_value = 0

    def launch(command, **options):
        root = options["cwd"]
        state.roots.append(root)
        assert root.stat().st_mode & 0o077 == 0
        assert options["start_new_session"]
        for name in ("stdin", "stdout", "stderr"):
            assert options[name] == subprocess.DEVNULL
        assert options["env"]["JAVA_HOME"] == "/opt/jdk"
        assert options["env"]["GHIDRA_HOME"] == "/opt/ghidra"
        assert command[0] == "/opt/ghidra/support/analyzeHeadless"
        assert "-noanalysis" in command and "-deleteProject" in command
        assert Path(command[1]).parent == root
        target = Path(command[command.index("-import") + 1])
        assert target.is_relative_to(root) and target.name == source.name
        assert target.read_bytes() == DATA and not target.samefile(source)
        scripts = Path(command[command.index("-scriptPath") + 1])
        assert scripts.parent == root and target.parent != scripts
        script, report = command[command.index("-postScript") + 1:]
        assert script == "SptDescribe.java"
        assert (scripts / script).read_bytes() == batch.SCRIPT.read_bytes()
        assert Path(report).parent == root and not Path(report).exists()
        if state.record is not None:
            Path(report).write_bytes(state.record)
        return state.child

    monkeypatch.setattr(batch.subprocess, "Popen", launch)
    yield state
    assert not any(root.exists() for root in state.roots)


def test_import_identity_and_fresh_project(staged):
    expected = {
        "name": "temperature", "sha256": SHA, "processor": "x86",
        "function_count": 0, "analysis": "disabled",
    }
    assert batch.describe(staged.source) == expected
    staged.record = f"temperature\n{SHA.upper()}\nx86\n7\nfalse\n".encode()
    assert batch.describe(staged.source) == {**expected, "function_count": 7}
    assert len(set(staged.roots)) == 2
    assert staged.source.read_bytes() == DATA


def test_input_rejected_before_launch(staged, tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.touch()
    link = tmp_path / "alias"
    link.symlink_to(staged.source)
    for path in (tmp_path, tmp_path / "absent", empty, link):
        with pytest.raises(batch.BatchError):
            batch.describe(path)
    monkeypatch.setattr(batch, "LIMIT", len(DATA) - 1)
    with pytest.raises(batch.BatchError, match="at most"):
        batch.describe(staged.source)
    assert not staged.roots


@pytest.mark.parametrize("record", [
    None, RECORD * 2, RECORD.rstrip(), b"\xff\n", b"x" * 1025,
    RECORD.replace(b"temperature", b"unrelated"),
    RECORD.replace(SHA.encode(), b"a" * 64),
    RECORD.replace(b"x86", b" "), RECORD.replace(b"\n0\n", b"\n-1\n"),
    RECORD.replace(b"false", b"maybe"), RECORD.replace(b"\nfalse\n", b"\n"),
])
def test_zero_exit_alone_does_not_prove_import(staged, record):
    staged.record = record
    with pytest.raises(batch.BatchError) as caught:
        batch.describe(staged.source)
    assert "unrelated" not in str(caught.value)
    assert len(staged.roots) == 1


def test_failed_launch_rejects_complete_record(staged):
    staged.child.wait.return_value = 3
    with pytest.raises(batch.BatchError, match="import failed"):
        batch.describe(staged.source)


def test_timeout_stops_launcher_and_jvm(staged, monkeypatch):
    stopped = []
    monkeypatch.setattr(batch.os, "killpg", lambda pid, sig: stopped.append((pid, sig)))
    staged.child.pid = 123
    staged.child.wait.side_effect = subprocess.TimeoutExpired("fixture", 90)
    with pytest.raises(batch.BatchError, match="timed out"):
        batch.describe(staged.source)
    staged.child.wait.assert_called_once_with(timeout=90)
    assert stopped == [(123, signal.SIGKILL)]
