import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import testing_pack  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the pack is made and read on Linux")


def receive(pack, *arguments):
    home = pack.parent / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run(["bash", str(pack / "spt-pack.sh"), *map(str, arguments)], capture_output=True, text=True,
                          timeout=60, env={**os.environ, "HOME": str(home)})


@pytest.fixture
def pack(tmp_path):
    """A small pack with one split archive and one whole one, made with the sender's own functions."""
    folder = tmp_path / "pack"
    folder.mkdir()
    (folder / "spt-pack.sh").write_bytes((ROOT / testing_pack.RECEIVER).read_bytes())
    (folder / "START-HERE.md").write_text("guide\n")
    for name, content in (("tools", os.urandom(5000)), ("vulnerability-data", b"small")):
        source = tmp_path / name
        source.mkdir()
        (source / "file").write_bytes(content)
        target = testing_pack.DATA if name == "vulnerability-data" else f"other/{name}"
        testing_pack.save_folder(source, folder / f"{target}.tar.gz", 2000)
    (folder / "needs-approval/FILES.sha256").write_text("list\n")
    testing_pack.checksums(folder)
    return folder


def test_an_intact_pack_passes_and_unpacks_to_the_same_bytes(pack, tmp_path):
    assert len(list(pack.glob("other/tools.tar.gz.part-*"))) >= 3
    assert (pack / f"{testing_pack.DATA}.tar.gz").is_file()
    checked = receive(pack, "check")
    assert checked.returncode == 0, checked.stderr
    assert hashlib.sha256((pack / "SHA256SUMS").read_bytes()).hexdigest() in checked.stdout
    target = tmp_path / "new"
    assert receive(pack, "unpack", target).returncode == 0
    assert (target / "tools/file").read_bytes() == (tmp_path / "tools/file").read_bytes()
    assert sorted(path.name for path in target.iterdir()) == ["tools", "vulnerability-data"]


def test_an_archive_can_stay_behind(pack, tmp_path):
    (pack / f"{testing_pack.DATA}.tar.gz").unlink()
    assert receive(pack, "check").returncode == 0
    shutil.rmtree(pack / "needs-approval")
    checked = receive(pack, "check")
    assert checked.returncode == 0 and f"not here {testing_pack.DATA}" in checked.stdout
    unpacked = receive(pack, "unpack", tmp_path / "new")
    assert unpacked.returncode == 0 and f"Not here: {testing_pack.DATA}" in unpacked.stdout


def test_an_archive_that_comes_later_is_added(pack, tmp_path):
    target = tmp_path / "new"
    (pack / "needs-approval").rename(tmp_path / "waiting")
    assert receive(pack, "unpack", target).returncode == 0
    (target / "tools/file").write_bytes(b"my change")
    (tmp_path / "waiting").rename(pack / "needs-approval")
    assert receive(pack, "unpack", target).returncode == 0
    assert (target / "vulnerability-data/file").read_bytes() == b"small"
    assert (target / "tools/file").read_bytes() == b"my change"


def test_a_damaged_archive_leaves_no_folder_that_looks_whole(pack, tmp_path):
    (pack / "other/tools.tar.gz.part-002").unlink()
    assert receive(pack, "unpack", tmp_path / "new").returncode != 0
    assert list((tmp_path / "new").iterdir()) == []


@pytest.mark.parametrize("change, message", [
    (lambda pack: (pack / "other/tools.tar.gz.part-001").unlink(), "MISSING  other/tools.tar.gz.part-001"),
    (lambda pack: (pack / "START-HERE.md").unlink(), "MISSING  START-HERE.md"),
    (lambda pack: (pack / "other/tools.tar.gz.part-000").write_bytes(b"x"), "DAMAGED  other/tools.tar.gz.part-000"),
])
def test_a_pack_that_is_not_complete_fails(pack, change, message):
    change(pack)
    checked = receive(pack, "check")
    assert checked.returncode == 1 and message in checked.stdout, checked.stdout


def test_checksums_cannot_name_files_outside_the_pack(pack):
    with open(pack / "SHA256SUMS", "a", encoding="utf-8") as stream:
        stream.write("0" * 64 + "  ../outside\n")
    checked = receive(pack, "check")
    assert checked.returncode == 1 and "not valid" in checked.stderr


def test_a_failed_command_leaves_no_archive_that_looks_whole(tmp_path):
    with pytest.raises(testing_pack.Problem):
        testing_pack.save(["false"], tmp_path / "images/one.tar.gz", 1000)


def test_an_osv_folder_with_a_failed_download_is_refused(tmp_path):
    (tmp_path / "ecosystems.selected.txt").write_text("PyPI\nRocky Linux\n")
    for name in ("PyPI", "Rocky Linux"):
        with pytest.raises(testing_pack.Problem, match=name):
            testing_pack.check_osv(tmp_path)
        (tmp_path / "osv-scanner" / name).mkdir(parents=True)
        with zipfile.ZipFile(tmp_path / "osv-scanner" / name / "all.zip", "w") as archive:
            archive.writestr("one.json", "{}")
    testing_pack.check_osv(tmp_path)


@pytest.mark.parametrize("text, value", [("5", 5), ("650M", 650 << 20), ("2G", 2 << 30)])
def test_sizes(text, value):
    assert testing_pack.bytes_of(text) == value


def test_every_image_has_a_recipe_and_a_test():
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    receiver = (ROOT / testing_pack.RECEIVER).read_text(encoding="utf-8")
    for name, (how, _) in testing_pack.IMAGES.items():
        if how.startswith("make "):
            assert f"\n{how.removeprefix('make ')}: " in makefile
            assert f"$(REGISTRY)/spt-{name}:$(TAG)" in makefile or f"$({'FRONTEND_NODE_IMAGE'})" in makefile
        elif how.startswith("images/"):
            assert (ROOT / how).is_file()
        assert f" {name})" in receiver or f" {name} |" in receiver or f"| {name})" in receiver


@pytest.mark.skipif(os.getuid() == 0, reason="the guided setup refuses root")
def test_the_guided_setup_checks_each_pack_and_goes_on_after_a_stop(tmp_path, monkeypatch):
    git = ["git", "-c", "user.name=a", "-c", "user.email=a@localhost"]
    source = tmp_path / "tools"
    (tmp_path / "code/scripts").mkdir(parents=True)
    (tmp_path / "code/scripts/spt").write_text("import sys; print('SETUP', sys.argv[1:])\n")
    for command in (["init", "-q", "-b", "spt-testing-pack"], ["add", "."], ["commit", "-qm", "one"]):
        subprocess.run([*git, *command], cwd=tmp_path / "code", check=True)
    commit = subprocess.run([*git, "rev-parse", "HEAD"], cwd=tmp_path / "code", check=True, capture_output=True, text=True).stdout
    source.mkdir()
    subprocess.run([*git, "bundle", "create", "-q", source / "spt.bundle", "spt-testing-pack"], cwd=tmp_path / "code", check=True)
    folder = tmp_path / "pack"
    folder.mkdir()
    (folder / "spt-pack.sh").write_bytes((ROOT / testing_pack.RECEIVER).read_bytes())
    (folder / "CONTENTS.md").write_text(f"SPT commit `{commit.strip()}`, packed now.\n")
    testing_pack.save_folder(source, folder / "other/tools.tar.gz", 1 << 30)
    testing_pack.checksums(folder)
    programs = tmp_path / "bin"
    programs.mkdir()
    (programs / "docker").write_text("#!/bin/sh\n")
    (programs / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    first = receive(folder, "init", "--for", "build")
    assert first.returncode == 0, first.stderr
    assert "is intact" in first.stdout and f"SETUP ['init', '--pack', '{folder}', '--for', 'build']" in first.stdout
    assert "is intact" not in receive(folder, "init").stdout
    # The clone can fail after the tools are unpacked.
    shutil.rmtree(tmp_path / "home/spt")
    again = receive(folder, "init")
    assert again.returncode == 0 and "SETUP" in again.stdout, again.stderr
    # The same version in a pack that is not the same is checked again.
    (folder / "CONTENTS.md").write_text(f"SPT commit `{commit.strip()}`, changed.\n")
    (folder / "SHA256SUMS").write_text((folder / "SHA256SUMS").read_text() + f"{'0' * 64}  other.md\n")
    changed = receive(folder, "init")
    assert changed.returncode != 0 and "DAMAGED  CONTENTS.md" in changed.stdout and "SETUP" not in changed.stdout
