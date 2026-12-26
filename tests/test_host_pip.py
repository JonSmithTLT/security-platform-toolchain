"""A pip for the scripts on a machine whose Python came without one."""

import subprocess
import sys

import pytest

from common import host_pip


@pytest.fixture
def no_pip(monkeypatch):
    """This Python answers that it has no pip."""
    real = subprocess.run
    monkeypatch.setattr(host_pip.subprocess, "run", lambda command, **options: subprocess.CompletedProcess(command, 1)
                        if "pip" in command else real(command, **options))


def test_the_pip_that_is_there_is_used(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(host_pip.subprocess, "run",
                        lambda command, **_: (seen.append(command), subprocess.CompletedProcess(command, 0))[1])
    assert host_pip.python(tmp_path / "new") == sys.executable
    # With -I, as the scripts call it: a pip in the home folder does not count.
    assert seen == [[sys.executable, "-I", "-m", "pip", "--version"]]


def test_without_pip_an_environment_brings_one_of_the_same_version(tmp_path, no_pip):
    if not host_pip.importlib.util.find_spec("ensurepip"):
        pytest.skip("this Python has no ensurepip")
    python = host_pip.python(tmp_path / "new")
    shown = subprocess.check_output([python, "-I", "-c", "import pip, sys; print(pip.__file__, *sys.version_info[:2])"], text=True)
    assert str(tmp_path / "new") in shown and shown.endswith(f" {sys.version_info[0]} {sys.version_info[1]}\n")


def test_without_both_the_message_names_the_package(tmp_path, monkeypatch):
    monkeypatch.setattr(host_pip.importlib.util, "find_spec", lambda name: None)
    assert not host_pip.available()
    monkeypatch.setattr(host_pip.subprocess, "run", lambda *_, **__: subprocess.CompletedProcess([], 1, stdout="No module"))
    with pytest.raises(ValueError, match=rf"Install the package python{sys.version_info[0]}\.{sys.version_info[1]}-pip"):
        host_pip.python(tmp_path / "new")
