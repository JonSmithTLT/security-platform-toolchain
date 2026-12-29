"""spt-init.sh, with the files of a small release that hold a pack which only pretends."""

import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "spt-2.0.0-rc.9"
START = r"""echo "setup in $(cd "$(dirname "$0")" && pwd), asked: $*"
"""

pytestmark = pytest.mark.skipif(os.name != "posix" or os.getuid() == 0, reason="the setup runs on Linux, and not as root")


def make_pack(folder):
    (folder / "images").mkdir(parents=True)
    for name, text in (("spt-pack.sh", START), ("images.tsv", ""), ("SHA256SUMS", "")):
        (folder / name).write_text(text)
    return folder


def make_files(folder, version=VERSION):
    """The files of a release page, without a pack: what release_files.py makes."""
    pack = make_pack(folder / version)
    (pack / "other").mkdir()
    for name in ("images/one.tar.gz", "images/two.tar.gz.part-000", "images/two.tar.gz.part-001", "other/rebuild.tar.gz"):
        (pack / name).write_text(name)
    subprocess.run(f"""tar -cf {version}-start.tar {version}/spt-pack.sh {version}/images.tsv {version}/SHA256SUMS
tar -cf {version}-one.tar {version}/images/one.tar.gz
tar -cf {version}-two.part-000.tar {version}/images/two.tar.gz.part-000
tar -cf {version}-two.part-001.tar {version}/images/two.tar.gz.part-001
tar -cf {version}-rebuild.tar {version}/other/rebuild.tar.gz
sha256sum {version}-*.tar > {version}.sha256""", shell=True, cwd=folder, check=True)
    shutil.rmtree(pack)


@pytest.fixture
def downloads(tmp_path):
    """The files of a release next to the unpacked source, in a path with a space."""
    folder = tmp_path / "my downloads"
    folder.mkdir()
    make_files(folder)
    scripts = folder / "security-platform-toolchain-2.0.0-rc.9/scripts"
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
    assert "Checking file 1 of 5" in done.stdout and "Unpacking file 5 of 5" in done.stdout and "Not downloaded" not in done.stdout
    assert (downloads / VERSION / "images/two.tar.gz.part-001").read_text() == "images/two.tar.gz.part-001"
    assert not [name for name in left(downloads) if name.startswith(".")]
    # The next time it is the pack, and the files are not needed any more.
    for path in downloads.glob("*.tar"):
        path.unlink()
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
    (lambda folder: (folder / f"{VERSION}-two.part-001.tar").unlink(), f"MISSING  {VERSION}-two.part-001.tar"),
    (lambda folder: (folder / f"{VERSION}-start.tar").unlink(), f"MISSING  {VERSION}-start.tar"),
    (lambda folder: (folder / f"{VERSION}.sha256").unlink(), f"{VERSION}.sha256 is missing"),
    (lambda folder: (folder / f"{VERSION}-two.part-001.tar").write_text("cut"), f"DAMAGED  {VERSION}-two.part-001.tar"),
    (lambda folder: (folder / f"{VERSION}.sha256").write_text(f"{'0' * 64}  ../other\n"), "is not the list of a release"),
    (lambda folder: (folder / f"{VERSION}.sha256").write_text("<html>"), "is not the list of a release"),
    (lambda folder: (folder / VERSION).mkdir(), "is not a whole pack")])
def test_it_names_what_is_wrong_and_unpacks_nothing(downloads, damage, said):
    damage(downloads)
    before = left(downloads)
    done = start(downloads)
    assert done.returncode == 1 and said in done.stdout + done.stderr
    assert "setup in" not in done.stdout and left(downloads) == before


def test_files_of_other_jobs_can_be_missing_and_come_later(downloads, tmp_path):
    late = tmp_path / "late"
    late.mkdir()
    for path in [*downloads.glob("*-two.*"), *downloads.glob("*-rebuild.tar")]:
        path.rename(late / path.name)
    done = start(downloads)
    assert done.returncode == 0 and "Not downloaded: rebuild, two. " in done.stdout, done.stderr
    pack = downloads / VERSION
    assert [path.name for path in (pack / "images").iterdir()] == ["one.tar.gz"]
    (downloads / f"{VERSION}-one.tar").unlink()   # It is in the pack.
    (late / f"{VERSION}-two.part-000.tar").rename(downloads / f"{VERSION}-two.part-000.tar")
    half = start(downloads)
    assert half.returncode == 1 and f"MISSING  {VERSION}-two.part-001.tar" in half.stdout
    (late / f"{VERSION}-two.part-001.tar").rename(downloads / f"{VERSION}-two.part-001.tar")
    (pack / "spt-pack.sh").write_text(f"# mine\n{START}")
    more = start(downloads, cwd=pack)
    assert more.returncode == 0 and "Checking file 2 of 2" in more.stdout and "Not downloaded: rebuild. " in more.stdout, more.stderr
    assert left(pack / "images") == ["one.tar.gz", "two.tar.gz.part-000", "two.tar.gz.part-001"]
    assert (pack / "spt-pack.sh").read_text().startswith("# mine") and not list(downloads.glob(".spt*"))
    assert start(downloads).stdout.startswith(f"Found the SPT pack {pack}\n")


def test_with_two_versions_or_none_it_does_not_choose(downloads, tmp_path):
    make_pack(downloads / "spt-2.1.0")
    done = start(downloads)
    assert done.returncode == 1 and str(downloads / "spt-2.1.0") in done.stderr and f"{VERSION}.sha256" in done.stderr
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
    assert start(downloads, "--find").stdout == f"files {downloads / VERSION}.sha256\n"   # Its images are not unpacked.
    for path in downloads.glob("*.tar"):
        path.unlink()
    assert start(downloads, "--find").stdout == f"pack {downloads / VERSION}\n"
    assert start(downloads, "--find", cwd=downloads / VERSION).stdout == f"pack {downloads / VERSION}\n"
