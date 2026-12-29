"""A job says who cannot write where, before it starts."""

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands import qa_native, qa_protocol, qa_tools  # noqa: E402

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")


@pytest.mark.parametrize("closed", ["artifacts", "state"])
@pytest.mark.parametrize("tool, words", [
    (qa_native, ["fuzz", "--engine", "libfuzzer", "--allow-default-seed", "--build-source", "x.c"]),
    (qa_protocol, ["run", "--campaign", "x.py", "--port", "9"])])
def test_a_closed_folder_is_named_before_the_job_starts(tmp_path, monkeypatch, capsys, tool, words, closed):
    folders = {name: tmp_path / name for name in ("artifacts", "state")}
    for folder in folders.values():
        folder.mkdir()
    folders[closed].chmod(0o500)
    monkeypatch.setenv("JOB_ID", "job")
    assert tool.main([*words, "--artifacts-dir", str(folders["artifacts"]), "--state-dir", str(folders["state"])]) == 1
    said = capsys.readouterr().err
    assert f"user {os.getuid()} cannot write to {folders[closed]}." in said and "--group-add" in said
    assert not list(folders["artifacts"].iterdir())


def test_a_folder_that_is_not_there_yet_is_no_fault(tmp_path):
    qa_tools.need_writable(tmp_path, None, tmp_path / "new")
