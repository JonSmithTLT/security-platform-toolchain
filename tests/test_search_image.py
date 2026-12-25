"""Keep the search image, the wheels and the jobs that run in it together."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import testing_pack


ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / "images/search/Dockerfile"
LEDGER = ROOT / "requirements/py312-wheels.sha256"
GROUP = "core-python/"


def text():
    return RECIPE.read_text(encoding="utf-8").replace("\\\n", "")


def test_packages_come_only_from_the_given_wheels():
    recipe = [" ".join(line.split()) for line in text().splitlines()]
    assert [line for line in recipe if line.startswith("FROM ")] == ["FROM scratch AS wheels", "FROM ${BASE_IMAGE}"]
    assert any(re.fullmatch(r"ARG BASE_IMAGE=\S*/spt-tools-base:\S+", line) for line in recipe)
    install, = [line for line in recipe if line.startswith("RUN ") and "-m pip" in line]
    assert {"--network=none", "--no-index", "--no-deps", "--only-binary=:all:"} <= set(install.split())
    # Rocky's Python does not look in /usr/local with -I, so the packages have an environment of their own.
    assert "ENV VIRTUAL_ENV=/opt/spt/python PATH=/opt/spt/python/bin:$PATH" in recipe
    assert install.index("sha256sum --strict") < install.index("-m venv") < install.index("-m pip")
    assert "USER spt" in recipe[recipe.index(install):]


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("sha256sum"), reason="uses GNU coreutils")
@pytest.mark.parametrize("case", ["valid", "changed", "missing", "extra", "empty"])
def test_only_the_approved_wheels_are_installed(tmp_path, case):
    # Run only the check of the recipe, against wheels whose bytes are their own names.
    check = re.search(r"set -eu;.*?exit 1; fi;", text(), re.S)[0]
    names = [line[66 + len(GROUP):] for line in LEDGER.read_text(encoding="utf-8").splitlines()
             if line[66:].startswith(GROUP)]
    assert len(names) > 30
    wheels, ledger = tmp_path / "wheels", tmp_path / "ledger"
    wheels.mkdir()
    for name in names:
        (wheels / name).write_text(name)
    ledger.write_text("".join(f"{hashlib.sha256(name.encode()).hexdigest()}  {GROUP}{name}\n" for name in names)
                      + f"{'0' * 64}  other-group/other-1.0-py3-none-any.whl\n")
    if case == "changed":
        (wheels / names[3]).write_text("other bytes")
    elif case == "missing":
        (wheels / names[3]).unlink()
    elif case == "extra":
        (wheels / "extra-1.0-py3-none-any.whl").touch()
    elif case == "empty":
        shutil.rmtree(wheels)
        wheels.mkdir()
    check = check.replace("/run/wheels", str(wheels)).replace("/usr/local/share/spt/search/py312-wheels.sha256", str(ledger))
    done = subprocess.run(["/bin/sh", "-c", check], env={"PATH": os.defpath}, capture_output=True, text=True, timeout=10)
    assert (done.returncode == 0) == (case == "valid"), done.stderr
    if case != "valid":
        assert "These are not the wheels" in done.stderr


def test_a_wheel_folder_that_was_named_wrong_is_not_filled(tmp_path):
    if not shutil.which("make"):
        pytest.skip("needs make")
    done = subprocess.run(["make", "-s", "-o", "tools-base", "search", f"SEARCH_WHEELS={tmp_path / 'typo'}",
                           "DOCKER_BUILD=false"], cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert done.returncode != 0 and "There is no folder" in done.stderr and not list(tmp_path.iterdir())


def test_a_new_list_of_wheels_gets_a_folder_of_its_own(tmp_path, monkeypatch):
    if not shutil.which("make"):
        pytest.skip("needs make")
    monkeypatch.setattr(testing_pack, "ROOT", tmp_path)
    shutil.copy(ROOT / "Makefile", tmp_path)
    (tmp_path / "requirements").mkdir()
    # In place of the download.
    fetch = tmp_path / "bin/python3.12"
    fetch.parent.mkdir()
    fetch.write_text('#!/bin/sh\necho fetched\nfor folder; do :; done\nmkdir -p "$folder/core-python"\n')
    fetch.chmod(0o755)

    def build(ledger):
        (tmp_path / "requirements/py312-wheels.sha256").write_text(ledger)
        done = subprocess.run(["make", "-s", "-o", "tools-base", "search", "DOCKER_BUILD=echo"], cwd=tmp_path, check=True,
                              env={"PATH": f"{fetch.parent}:{os.environ['PATH']}"}, capture_output=True, text=True,
                              timeout=30)
        assert testing_pack.search_wheels().is_dir()
        assert f"wheels={testing_pack.search_wheels().relative_to(tmp_path)} " in done.stdout
        return "fetched" in done.stdout

    assert [build("old"), build("old"), build("new"), build("new"), build("old")] == [True, False, True, False, False]
