import contextlib
import gzip
import hashlib
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import termios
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
    (folder / "data/FILES.sha256").write_text("list\n")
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


def shown(pack, *arguments):
    """What a terminal gets, and the lines that stay on it."""
    home = pack.parent / "home"
    home.mkdir(exist_ok=True)
    main, side = pty.openpty()
    termios.tcsetwinsize(side, (40, 100))
    process = subprocess.Popen(["bash", str(pack / "spt-pack.sh"), *arguments], stdin=side, stdout=side, stderr=side, start_new_session=True,
                               env={name: value for name, value in os.environ.items() if name != "NO_COLOR"} | {"HOME": str(home), "TERM": "xterm"})
    os.close(side)
    said = b""
    with contextlib.suppress(OSError):  # Linux says so when the other side is closed
        while part := os.read(main, 65536):
            said += part
    os.close(main)
    text = said.decode().replace("\r\n", "\n")
    return process.wait(timeout=30), text, [re.sub(r"\x1b\[\d*m", "", line.split("\x1b[K")[-1]) for line in text.rstrip("\n").split("\n")]


def test_a_person_sees_how_far_a_check_is_and_only_the_files_with_a_problem(pack):
    code, text, lines = shown(pack, "check")
    assert code == 0 and "Checking, 0% done: " in text and re.search(r"Checking, [1-9]\d?% done: other/tools", text)
    assert re.fullmatch(r"ok  Every file that is here is intact: \d+ files", lines[-1]) and len(lines) == 3
    first = sorted(pack.glob("other/tools.tar.gz.part-*"))[0]
    first.write_bytes(b"x" + first.read_bytes()[1:])
    code, text, lines = shown(pack, "check")
    assert code == 1 and f"DAMAGED  other/{first.name}" in lines and "\x1b[31mDAMAGED" in text and lines[-1] == "ERROR: Copy the files above again."


def test_a_load_that_fails_says_why_on_a_line_of_its_own(pack):
    (pack / "images.tsv").write_text("one\ttag\tlayers\n")
    folder = pack.parent / "bin"
    folder.mkdir()
    (folder / "docker").write_text("#!/bin/sh\n[ $1 = info ] || { echo no space left >&2; exit 1; }\n")
    (folder / "docker").chmod(0o755)
    before = os.environ["PATH"]
    os.environ["PATH"] = f"{folder}:{before}"
    try:
        code, _, lines = shown(pack, "load", "two")
        (pack / "images").mkdir()
        (pack / "images/one.tar.gz").write_bytes(b"x")
        failed = shown(pack, "load")
        (folder / "docker").write_text("#!/bin/sh\n[ \"$2\" != load ] || { cat > /dev/null; echo a warning >&2; }\n")
        warned = receive(pack, "load").stderr
    finally:
        os.environ["PATH"] = before
    assert code == 1 and lines[-1] == "ERROR: There is no image two. CONTENTS.md lists them."
    assert failed[0] == 1 and failed[2] == ["ERROR: Docker did not load images/one. no space left"]
    assert warned.startswith("a warning\n")


def test_an_archive_can_stay_behind(pack, tmp_path):
    (pack / f"{testing_pack.DATA}.tar.gz").unlink()
    assert receive(pack, "check").returncode == 0
    shutil.rmtree(pack / "data")
    checked = receive(pack, "check")
    assert checked.returncode == 0 and f"not here {testing_pack.DATA}" in checked.stdout
    unpacked = receive(pack, "unpack", tmp_path / "new")
    assert unpacked.returncode == 0 and f"Not here: {testing_pack.DATA}" in unpacked.stdout


def test_an_archive_that_comes_later_is_added(pack, tmp_path):
    target = tmp_path / "new"
    (pack / "data").rename(tmp_path / "waiting")
    assert receive(pack, "unpack", target).returncode == 0
    (target / "tools/file").write_bytes(b"my change")
    (tmp_path / "waiting").rename(pack / "data")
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


@pytest.mark.parametrize("name", ["other/tools.tar.gz.part-999", "other/tools.tar.gz", "images/old.tar.gz"])
def test_a_piece_of_another_pack_is_refused(pack, name):
    (pack / "images").mkdir()
    (pack / name).write_bytes(b"old")
    checked = receive(pack, "check")
    assert checked.returncode == 1 and f"NOT OF THIS PACK  {name}\n" in checked.stdout and "intact" not in checked.stdout
    (pack / name).unlink()
    assert receive(pack, "check").returncode == 0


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


def test_the_reports_name_each_vulnerability_once_and_quote_no_advisory(tmp_path, monkeypatch):
    def match(severity, name, fixed):
        return {"vulnerability": {"id": "CVE-1", "severity": severity, "description": "EXPLOIT", "fix": {"versions": fixed}},
                "artifact": {"name": name, "version": "1.0"}}

    def fake(*command, **_):
        scan = tmp_path / "work/scan"
        if "save" in command:
            (scan / "image.tar").write_text("image")
        elif "syft" in command:
            (scan / "packages.json").write_text(json.dumps({"artifacts": packages}))
        elif "grype" in command:
            found = [match("Low", "b", []), match("High", "a", ["1.1"]), match("High", "a", ["1.1"]), match("Critical", "c", [])]
            (scan / "found.json").write_text(json.dumps({"matches": found}))

    monkeypatch.setattr(testing_pack, "run", fake)
    monkeypatch.setattr(testing_pack, "IMAGES", {"one": ("", "")})
    data = tmp_path / "grype-db"
    data.mkdir()
    (data / "grype-db-manifest.json").write_text('{"built": "2026-12-24T06:22:58Z"}')
    packages = [{}, {}]
    for name, database in (("with", data), ("without", None)):
        (tmp_path / name).mkdir()
        built = testing_pack.reports("v1", tmp_path / name, tmp_path / "work", database)
        assert built == ("2026-12-24" if database else None)
    folder = tmp_path / "with/reports"
    assert (folder / "one.vulnerabilities.tsv").read_text().splitlines() == [
        "severity\tid\tpackage\tinstalled\tfixed in", "Critical\tCVE-1\tc\t1.0\t", "High\tCVE-1\ta\t1.0\t1.1", "Low\tCVE-1\tb\t1.0\t"]
    assert "| one | 2 | 1 | 1 | 1 | 1 |" in (folder / "README.md").read_text()
    assert json.loads(gzip.decompress((folder / "one.packages.json.gz").read_bytes())) == {"artifacts": packages}
    assert sorted(path.name for path in (tmp_path / "without/reports").iterdir()) == ["README.md", "one.packages.json.gz"]
    assert "without the Grype database" in (tmp_path / "without/reports/README.md").read_text()
    packages = []
    (tmp_path / "empty").mkdir()
    with pytest.raises(testing_pack.Problem, match="no packages"):
        testing_pack.reports("v1", tmp_path / "empty", tmp_path / "work", None)


@pytest.mark.parametrize("manifest, message", [(None, "no manifest"), ("{}", "no manifest"), ('{"built": 1}', "no manifest"),
                                               ('{"built": "2020-01-01T00:00:00Z"}', "days old")])
def test_a_grype_database_that_cannot_scan_is_refused_before_the_slow_steps(tmp_path, manifest, message):
    folder = tmp_path / "grype-db"
    folder.mkdir()
    if manifest:
        (folder / "grype-db-manifest.json").write_text(manifest)
    with pytest.raises(testing_pack.Problem, match=message):
        testing_pack.data_part(tmp_path, tmp_path, tmp_path, ["grype-db"], 1000)


def test_a_severity_that_is_not_known_comes_last():
    found = [{"vulnerability": {"id": "CVE-1", "severity": severity, "fix": {"versions": []}},
              "artifact": {"name": "a", "version": "1"}} for severity in ("", "New", "Unknown", "High")]
    assert [row[0] for row in testing_pack.findings(found)] == ["High", "Unknown", "", "New"]
