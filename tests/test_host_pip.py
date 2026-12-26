"""A pip for the scripts on a machine whose Python came without one."""

import subprocess
import sys

import pytest

from common import host_pip


def hide(monkeypatch, *names):
    real = host_pip.importlib.util.find_spec
    monkeypatch.setattr(host_pip.importlib.util, "find_spec", lambda name: None if name in names else real(name))


def test_the_pip_that_is_there_is_used(tmp_path, monkeypatch):
    monkeypatch.setattr(host_pip.importlib.util, "find_spec", lambda name: name == "pip")
    assert host_pip.python(tmp_path / "new") == sys.executable and not (tmp_path / "new").exists()


def test_without_pip_an_environment_brings_one_of_the_same_version(tmp_path, monkeypatch):
    hide(monkeypatch, "pip")
    if not host_pip.available():
        pytest.skip("this Python has no ensurepip")
    python = host_pip.python(tmp_path / "new")
    shown = subprocess.run([python, "-I", "-m", "pip", "--version"], capture_output=True, text=True, check=True).stdout
    assert str(tmp_path / "new") in shown and f"python {sys.version_info[0]}.{sys.version_info[1]}" in shown


def test_without_both_the_message_names_the_package(tmp_path, monkeypatch):
    hide(monkeypatch, "pip", "ensurepip")
    assert not host_pip.available()
    monkeypatch.setattr(host_pip.subprocess, "run", lambda *_, **__: subprocess.CompletedProcess([], 1, stdout="No module"))
    with pytest.raises(ValueError, match=rf"Install the package python{sys.version_info[0]}\.{sys.version_info[1]}-pip"):
        host_pip.python(tmp_path / "new")
