"""spt-init.sh, with the files of a small release that hold a pack which only pretends."""

import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "spt-1.0.0-rc.9"
START = r"""echo "setup in $(cd "$(dirname "$0")" && pwd), asked: $*"
"""

pytestmark = pytest.mark.skipif(os.name != "posix" or os.getuid() == 0, reason="the setup runs on Linux, and not as root")


def make_pack(folder):
    folder.mkdir(parents=True)
    for name, text in (("spt-pack.sh", START), ("images.tsv", ""), ("SHA256SUMS", ""), ("images-one", "x" * 30000)):
        (folder / name).write_text(text)
    return folder


def make_files(folder, version=VERSION):
    """The files of a release page, without a pack."""
    pack = make_pack(folder / version)
    subprocess.run(f"tar -c {version} | split -b 30000 -d -a 3 - {version}.tar.part- && "
                   f"sha256sum {version}.tar.part-* > {version}.sha256", shell=True, cwd=folder, check=True)
    shutil.rmtree(pack)


@pytest.fixture
def downloads(tmp_path):
    """The files of a release next to the unpacked source, in a path with a space."""
    folder = tmp_path / "my downloads"
    folder.mkdir()
    make_files(folder)
    scripts = folder / "security-platform-toolchain-1.0.0-rc.9/scripts"
    scripts.mkdir(parents=True)
    shutil.copy(ROOT / "scripts/spt-init.sh", scripts)
    (scripts / "first_run.py").touch()
    return folder


def start(folder, *options, cwd=None):
    script = next(folder.glob("*/scripts/spt-init.sh"))
    return subprocess.run(["bash", script, *options], cwd=cwd or script.parents[1], capture_output=True, text=True)


def left(folder):
    return sorted(path.name for path in folder.iterdir())


def test_the_downloaded_files_next_to_the_source_become_a_pack_that_starts(downloads):
    done = start(downloads, "--for", "build")
    assert done.returncode == 0, done.stderr
    assert done.stdout.endswith(f"setup in {downloads / VERSION}, asked: init --for build\n")
    assert "Checking file 1 of 2" in done.stdout and "Unpacking file 2 of 2" in done.stderr
    assert not [name for name in left(downloads) if name.startswith(".")]
    # The next time it is the pack, and the files are not needed any more.
    for part in downloads.glob("*.part-*"):
        part.unlink()
    again = start(downloads)
    assert again.stdout == f"Found the SPT pack {downloads / VERSION}\nsetup in {downloads / VERSION}, asked: init\n"


def test_the_script_works_alone_among_the_downloaded_files(downloads, tmp_path):
    alone = shutil.copy(ROOT / "scripts/spt-init.sh", downloads)
    # A release lists this script too.
    with (downloads / f"{VERSION}.sha256").open("a") as stream:
        stream.write("0" * 64 + "  spt-init.sh\n")
    done = subprocess.run(["bash", alone], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0 and f"setup in {downloads / VERSION}" in done.stdout, done.stderr


@pytest.mark.parametrize("damage, said", [
    (lambda folder: (folder / f"{VERSION}.tar.part-001").unlink(), f"MISSING  {VERSION}.tar.part-001"),
    (lambda folder: (folder / f"{VERSION}.sha256").unlink(), f"{VERSION}.sha256 is missing"),
    (lambda folder: (folder / f"{VERSION}.tar.part-001").write_text("cut"), f"DAMAGED  {VERSION}.tar.part-001"),
    (lambda folder: (folder / f"{VERSION}.sha256").write_text(f"{'0' * 64}  ../other\n"), "is not the list of a release"),
    (lambda folder: (folder / f"{VERSION}.sha256").write_text("<html>"), "is not the list of a release"),
    (lambda folder: (folder / VERSION).mkdir(), "is not a whole pack")])
def test_it_names_what_is_wrong_and_unpacks_nothing(downloads, damage, said):
    damage(downloads)
    before = left(downloads)
    done = start(downloads)
    assert done.returncode == 1 and said in done.stdout + done.stderr
    assert "setup in" not in done.stdout and left(downloads) == before


def test_with_two_versions_or_none_it_does_not_choose(downloads, tmp_path):
    make_pack(downloads / "spt-2.0.0")
    done = start(downloads)
    assert done.returncode == 1 and str(downloads / "spt-2.0.0") in done.stderr and f"{VERSION}.sha256" in done.stderr
    empty = tmp_path / "empty"
    empty.mkdir()
    alone = shutil.copy(ROOT / "scripts/spt-init.sh", empty)
    done = subprocess.run(["bash", alone], cwd=empty, capture_output=True, text=True)
    assert done.returncode == 1 and f"Looked in:\n  {empty}\n" in done.stderr


def test_find_only_says_what_is_there(downloads):
    before = left(downloads)
    assert start(downloads, "--find").stdout == f"files {downloads / VERSION}.sha256\n"
    assert left(downloads) == before
    make_pack(downloads / VERSION)
    assert start(downloads, "--find").stdout == f"pack {downloads / VERSION}\n"
    assert start(downloads, "--find", cwd=downloads / VERSION).stdout == f"pack {downloads / VERSION}\n"
