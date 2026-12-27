import contextlib
import gzip
import hashlib
import io
import itertools
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tarfile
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
    return process.wait(timeout=30), text, [re.sub(r"\x1b\[\d*m", "", re.split(r"\x1b\[[JK]", line)[-1]) for line in text.rstrip("\n").split("\n")]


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


FAKE_DOCKER = """#!/usr/bin/env python3
import json, os, pathlib, sys
state = pathlib.Path(__file__).with_name("state.json")
images, containers = json.loads(state.read_text())
words = sys.argv[1:]
if words[0] == "info":
    print(os.environ.get("DOCKER_FOLDER", "/no/such/folder"))
elif words[:2] == ["image", "ls"]:
    repository, _, version = words[words.index("--filter") + 1].removeprefix("reference=").partition(":")
    for name in images:
        base, _, tag = name.rpartition(":")
        if version in ("", tag) and (base.startswith(repository.removesuffix("*")) or base == "mine/tool"):
            print(tag if "Tag" in words[-1] else base)
elif words[:2] == ["image", "inspect"]:
    if words[-1] not in images:
        sys.exit("Error: No such image")
    print(images[words[-1]])
elif words[:2] == ["container", "ls"]:
    for name in containers:
        print(name)
elif words[:2] == ["container", "inspect"]:
    if containers[words[-1]] is None:
        sys.exit("Error: No such container")
    print(containers[words[-1]], "/" + words[-1])
elif words[:2] == ["image", "rm"]:
    assert not any(word.startswith("-") for word in words[2:])
    for name in words[2:]:
        del images[name]
    state.write_text(json.dumps([images, containers]))
else:
    sys.exit(f"unexpected: {words}")
"""


@pytest.fixture
def machine(pack, monkeypatch):
    """A machine with these images and containers. Returns `remove`, which gives the output and the images that are left."""
    folder = pack.parent / "bin"
    folder.mkdir()
    (folder / "docker").write_text(FAKE_DOCKER)
    (folder / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}:{os.environ['PATH']}")
    base = "registry.internal/security-platform/spt-"
    (pack / "images.tsv").write_text("".join(f"{name}\t{base}{name}:2.0.0\tlayers\t\n" for name in ("build", "fuzz", "search")))

    def remove(images, containers, *arguments):
        state = {(name if "/" in name else base + name): number for name, number in images.items()}
        (folder / "state.json").write_text(json.dumps([state, containers]))
        done = receive(pack, "remove", *arguments)
        return done, {name.removeprefix(base) for name in json.loads((folder / "state.json").read_text())[0]}

    return remove


def test_the_images_of_an_older_version_go_and_everything_else_stays(machine):
    others = {"mine/spt-build:1.0.0": "a", "project:1.0.0/x:1.0.0": "p", "build:ghidra-9": "a", "build:1.0.1": "z"}
    new = {"build:2.0.0": "b", "build:latest": "b", "fuzz:2.0.0": "g", "fuzz:latest": "g"}
    done, left = machine({"build:1.0.0": "a", "fuzz:1.0.0": "f", **new, **others}, {"job": "g"}, "1.0.0")
    assert done.returncode == 0, done.stderr
    assert done.stdout == "removed  build\nremoved  fuzz\n" and left == {*new, *others}


def test_the_free_space_is_shown_where_docker_keeps_its_images(machine, monkeypatch):
    monkeypatch.setenv("DOCKER_FOLDER", "/")
    done, _ = machine({"build:1.0.0": "a"}, {}, "1.0.0")
    assert re.search(r"^Free space for Docker: \d+ GB before, \d+ GB now\.$", done.stdout, re.MULTILINE), done


def test_an_old_image_that_is_still_needed_stays_and_says_why(machine):
    images = {"build:1.0.0": "a", "build:latest": "a", "search:1.0.0": "s", "search:2.0.0": "t", "search:latest": "t"}
    done, left = machine(images, {"server": "s", "stopped": "s", "other": "t"}, "1.0.0")
    assert done.returncode == 0 and left == set(images)
    assert "kept     build: the guides still use it, because no newer one is loaded\n" in done.stdout
    assert "kept     search: used by the container server stopped\n" in done.stdout


def test_an_image_that_somebody_built_is_not_a_version_of_a_pack(machine):
    images = {"build:mine": "a", "build:ghidra-12.1.4": "g", "build:before-0123abcd": "o", "build:testing-20261201-0123abc": "t",
              "build:latest": "b"}
    done, left = machine(images, {})
    assert re.findall(r"^ +1 (.*)$", done.stdout, re.MULTILINE) == ["testing-20261201-0123abc"]
    done, left = machine(images, {}, "testing-20261201-0123abc")
    assert done.returncode == 0 and set(images) - left == {"build:testing-20261201-0123abc"}


def test_another_name_of_the_same_image_stays_also_if_docker_lists_it(machine):
    """Some programs that stand in for Docker list every name of an image that the filter found."""
    done, left = machine({"build:1.0.0": "a", "build:latest": "b", "mine/tool:1.0.0": "a"}, {"gone": None}, "1.0.0")
    assert done.returncode == 0, done.stderr
    assert left == {"build:latest", "mine/tool:1.0.0"}


def test_an_image_that_the_new_version_no_longer_has_goes_with_its_latest(machine):
    done, left = machine({"retired:1.0.0": "r", "retired:latest": "r", "build:latest": "b"}, {}, "1.0.0")
    assert done.returncode == 0 and left == {"build:latest"}


@pytest.mark.parametrize("version, message", [("2.0.0", "is the version of this pack"), ("latest", "is not the version"),
                                              ("*", "is not the version"), ("mine", "is not the version"), ("1.1.0", "There are no images of 1.1.0")])
def test_only_an_older_version_that_is_here_can_be_removed(machine, version, message):
    images = {"build:1.0.0": "a", "build:2.0.0": "b", "build:latest": "b"}
    done, left = machine(images, {}, version)
    assert done.returncode == 1 and message in done.stderr and left == set(images)


def test_remove_without_a_version_only_shows_what_is_here(machine):
    images = {"build:1.0.0": "a", "fuzz:1.0.0": "f", "build:2.0.0": "b", "build:latest": "b"}
    done, left = machine(images, {}, )
    assert done.returncode == 0 and left == set(images)
    assert re.search(r"^ +2 1\.0\.0$", done.stdout, re.MULTILINE) and re.search(r"^ +1 2\.0\.0  \(this pack\)$", done.stdout, re.MULTILINE)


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


def saved_image(path, layers, prefix="blobs/sha256/"):
    """A small file as `docker image save` writes it. A layer is named after its content."""
    with tarfile.open(path, "w") as archive:
        def add(name, content):
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))

        folder = tarfile.TarInfo("blobs")
        folder.type = tarfile.DIRTYPE
        archive.addfile(folder)
        paths = [prefix + hashlib.sha256(layer).hexdigest() for layer in layers]
        for name, layer in dict(zip(paths, layers)).items():
            add(name, layer)
        add("manifest.json", json.dumps([{"Layers": paths}]).encode())


def test_a_layer_that_images_share_is_there_once_and_docker_gets_every_image_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(testing_pack, "SHARED_BYTES", 1000)
    base, compilers, tiny = os.urandom(5000), os.urandom(3001), b"tiny"
    images = {"one": [base, tiny, compilers, b"1" * 2000], "two": [base, tiny, compilers], "three": [base, tiny, b"3" * 2000]}
    users = {}
    for name, layers in images.items():
        for layer in layers:
            users.setdefault(hashlib.sha256(layer).hexdigest(), []).append(name)
    known, needs = {}, {}
    folder = tmp_path / "pack/images"
    for name, layers in images.items():
        saved_image(tmp_path / f"{name}.tar", layers)
        needs[name], wrote = testing_pack.split_image(
            tmp_path / f"{name}.tar", [hashlib.sha256(layer).hexdigest() for layer in layers], users, known, folder, 4000)
        known.update(wrote)
    assert needs == {"one": ["shared-1", "shared-2"], "two": ["shared-1", "shared-2"], "three": ["shared-1"]}
    assert len(list(folder.glob("shared-1.tar.gz.part-*"))) == 2 and (folder / "shared-2.tar.gz").is_file()
    assert sum(path.stat().st_size for path in folder.iterdir()) < 10000
    # What the receiver gives to Docker for each image has exactly the files that Docker saved.
    (tmp_path / "pack/spt-pack.sh").write_bytes((ROOT / testing_pack.RECEIVER).read_bytes())
    (tmp_path / "pack/images.tsv").write_text("".join(
        f"{name}\t{name}:1\t{hashlib.sha256(b'layer' + bytes([10])).hexdigest()}\t{' '.join(needs[name])}\n" for name in images))
    programs = tmp_path / "bin"
    programs.mkdir()
    (programs / "docker").write_text(f"""#!/bin/sh
case "$2" in load) cat > {tmp_path}/loaded.tar.gz ;; inspect) echo layer ;; esac
""")
    (programs / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    for name in images:
        done = receive(tmp_path / "pack", "load", name)
        assert done.returncode == 0, done.stderr
        with tarfile.open(tmp_path / "loaded.tar.gz") as loaded, tarfile.open(tmp_path / f"{name}.tar") as saved:
            contents = [{member.name: member.isfile() and archive.extractfile(member).read() for member in archive}
                        for archive in (loaded, saved)]
            assert contents[0] == contents[1]
    # Docker can take an image without a layer, so a file that can't be read must be an error by itself.
    (programs / "cat").write_text(f'#!/bin/sh\ncase "$*" in *shared-1*) echo read error >&2; exit 1 ;; esac\nexec {shutil.which("cat")} "$@"\n')
    (programs / "cat").chmod(0o755)
    broken = receive(tmp_path / "pack", "load", "one")
    assert broken.returncode == 1 and "Docker did not load images/one. " in broken.stderr and "read error" in broken.stderr
    (programs / "cat").unlink()
    (folder / "shared-2.tar.gz").unlink()
    refused = receive(tmp_path / "pack", "load", "two")
    assert refused.returncode == 1 and "Not here: images/shared-2, for two." in refused.stderr
    rest = receive(tmp_path / "pack", "load")
    assert rest.returncode == 0 and "Not here: images/shared-2, for one" in rest.stdout and "three:1" in rest.stdout


def test_an_image_keeps_a_layer_that_was_saved_as_another_file(tmp_path, monkeypatch):
    monkeypatch.setattr(testing_pack, "SHARED_BYTES", 1)
    users, known, folder = {"base": ["one", "two", "old"]}, {}, tmp_path / "images"
    for name, content, prefix in (("one", b"gzip 1", "blobs/sha256/"), ("two", b"gzip 2", "blobs/sha256/"), ("old", b"gzip 1", "id/")):
        saved_image(tmp_path / f"{name}.tar", [content], prefix)
        needs, wrote = testing_pack.split_image(tmp_path / f"{name}.tar", ["base"], users, known, folder, 1 << 30)
        known.update(wrote)
        assert needs == (["shared-1"] if name == "one" else [])
        with tarfile.open(folder / f"{name}.tar.gz") as own:
            kept = [member.name for member in own if member.name.startswith(f"{prefix}{hashlib.sha256(content).hexdigest()}")]
        assert bool(kept) is (name != "one")


def test_a_writer_that_dies_is_a_problem_with_a_message(tmp_path, monkeypatch):
    programs = tmp_path / "bin"
    programs.mkdir()
    (programs / "split").write_text("#!/bin/sh\nexit 1\n")
    (programs / "split").chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    with pytest.raises(testing_pack.Problem, match="one.tar.gz failed"):
        with testing_pack.packed(tmp_path / "one.tar.gz", 1000) as stream:
            for _ in range(200):
                stream.write(os.urandom(100_000))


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
        assert how == "reader" or f"\n{how.removeprefix('make ')}: " in makefile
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
        testing_pack.check_data(tmp_path, ["grype-db"])


def test_a_severity_that_is_not_known_comes_last():
    found = [{"vulnerability": {"id": "CVE-1", "severity": severity, "fix": {"versions": []}},
              "artifact": {"name": "a", "version": "1"}} for severity in ("", "New", "Unknown", "High")]
    assert [row[0] for row in testing_pack.findings(found)] == ["High", "Unknown", "", "New"]


@pytest.fixture
def maker(tmp_path, monkeypatch):
    """The whole of make(), with small stand-ins for what needs Docker or the internet. `calls` has the slow steps."""
    calls, images, broken, serial = [], {}, set(), itertools.count()

    def slow(name):
        calls.append(name)
        if name in broken:
            raise testing_pack.Problem(f"{name} failed")

    def fake_run(*command, **_):
        words = [str(word) for word in command]
        if words[0] == "make":
            kept = {after for before, after in zip(words, words[1:]) if before == "-o"}
            targets = [word for word in words[2:] if "=" not in word and word != "-o" and word not in kept]
            if targets == ["frontend-npm-cache"]:
                assert "bases" not in calls, "it can name other bases"
                return
            assert "NO_CACHE=1" in words and kept == (set() if targets == list(testing_pack.BASES) else set(testing_pack.BASES))
            slow("bases" if len(targets) > 1 else targets[0])
            images.update({name: f"id-{name}-{next(serial)}" for name in targets})
        elif words[:3] == ["docker", "image", "save"]:
            Path(words[4]).write_text("saved")

    def fake_output(*command):
        if command[:2] == ("git", "status"):
            return ""
        if command[0] == "git":
            return "false" if "--is-shallow-repository" in command else "a" * 40
        name = command[-1].split("/spt-")[1].split(":")[0]
        if name not in images:
            raise testing_pack.Problem("no such image")
        return images[name] if "--format" in command else json.dumps([{"Id": images[name], "RootFS": {"Layers": [images[name]]}}])

    def reader(version, work, *_):
        (work / "reader-assets").mkdir()
        slow("ghidra-reader")
        images["ghidra-reader"] = f"id-reader-{next(serial)}"
        shutil.rmtree(work / "reader-assets")

    def prepared(name, scratch=None):
        def prepare(*given):
            folder, work = next(p for p in given if isinstance(p, Path)), tmp_path / f"out/.spt-pack-{version}"
            folder.mkdir()
            if scratch:
                (work / scratch).mkdir()  # it refuses a folder that a failed run left
            slow(name)
            (folder / "file").write_text(name)
        return prepare

    def save(command, target, split):
        slow(f"save-{target.name.split('.')[0]}")
        target.parent.mkdir(parents=True, exist_ok=True)
        assert not list(target.parent.glob(f"{target.name}*")), "an old part would get into the pack"
        (target.parent / f"{target.name}.part-000").write_text(" ".join(map(str, command)))

    def split_image(saved, layers, users, known, folder, split):
        """The first image writes the archive that all of them share."""
        folder.mkdir(exist_ok=True)
        wrote = {} if known else {"shared-1": {"users": ["all"], "layers": {}}}
        for title in [*wrote, saved.stem]:
            assert not list(folder.glob(f"{title}.*")), "an old part would get into the pack"
            (folder / f"{title}.tar.gz").write_text(" ".join(layers))
        slow(f"save-{saved.stem}")
        return ["shared-1"], wrote

    def reports(version, pack, work, database):
        (pack / "reports").mkdir()
        slow("reports")
        return "2026-12-24"

    version = "one"
    monkeypatch.setattr(testing_pack, "run", fake_run)
    monkeypatch.setattr(testing_pack, "output", fake_output)
    monkeypatch.setattr(testing_pack, "build_reader", reader)
    monkeypatch.setattr(testing_pack, "fetch_aflpp", lambda folder: folder.mkdir())
    monkeypatch.setattr(testing_pack, "tools", prepared("tools", "wheels"))
    monkeypatch.setattr(testing_pack, "rebuild_inputs", prepared("rebuild", "rebuild-in"))
    monkeypatch.setattr(testing_pack, "fetch_rpms", lambda kind, folder, work, names: prepared("host-setup", "host-in")(folder))
    monkeypatch.setattr(testing_pack, "save", save)
    monkeypatch.setattr(testing_pack, "split_image", split_image)
    monkeypatch.setattr(testing_pack, "reports", reports)
    monkeypatch.setattr(testing_pack.shutil, "which", lambda name: name)

    def make(*more, given=("--version", "one")):
        calls.clear()
        monkeypatch.setattr(sys, "argv", ["testing_pack.py", "--output", str(tmp_path / "out"), "--data", *given, *more])
        return testing_pack.main()

    make.calls, make.images, make.broken, make.out = calls, images, broken, tmp_path / "out"
    return make


def whole(folder):
    return {str(path.relative_to(folder)) for path in folder.rglob("*") if path.is_file()}


def test_a_pack_goes_on_after_a_failure_at_any_step(maker, capsys):
    assert maker() == 0
    steps, files = list(maker.calls), whole(maker.out / "spt-one")
    assert len(steps) == len(set(steps)) and {"bases", "search", "ghidra-reader", "save-search", "reports"} <= set(steps)
    assert [path.name for path in maker.out.iterdir()] == ["spt-one"]
    for position, step in enumerate(steps):
        shutil.rmtree(maker.out)
        maker.images.clear()
        maker.broken.add(step)
        assert maker() == 1 and maker.calls == steps[:position + 1]
        assert "The same command goes on from there" in capsys.readouterr().err
        assert [path.name for path in maker.out.iterdir()] == [".spt-pack-one"], "nothing may look like a whole pack"
        maker.broken.clear()
        # Preparing an archive and writing it are one step.
        again = position - 1 if step in ("save-tools", "save-rebuild", "save-host-setup") else position
        assert maker() == 0 and maker.calls == steps[again:], step
        assert whole(maker.out / "spt-one") == files and [path.name for path in maker.out.iterdir()] == ["spt-one"]
        listed = (maker.out / "spt-one/SHA256SUMS").read_text().splitlines()
        assert {line.split("  ", 1)[1] for line in listed} == files - {"SHA256SUMS"}


def test_an_image_that_is_gone_is_built_again_with_all_that_is_made_from_it(maker):
    maker.broken.add("reports")
    assert maker() == 1
    maker.broken.clear()
    del maker.images["qa-native"]
    assert maker() == 0
    assert maker.calls == ["qa-native", "tools", "save-tools", "rebuild", "save-rebuild", "host-setup", "save-host-setup",
                           *(f"save-{name}" for name in testing_pack.IMAGES), "reports"]


def test_another_base_builds_every_image_again(maker):
    """Images on two builds of the base would share no layer."""
    maker.broken.add("reports")
    assert maker() == 1
    maker.broken.clear()
    del maker.images["compilers"]
    assert maker() == 0
    built = maker.calls[:maker.calls.index("tools")]
    assert built == ["bases", *(name for name in testing_pack.IMAGES if name not in testing_pack.BASES)]


def test_a_stop_while_the_pack_gets_its_name_never_gives_an_empty_one(maker, monkeypatch):
    assert maker() == 0
    files = whole(maker.out / "spt-one")
    shutil.rmtree(maker.out)
    real = shutil.rmtree

    def stopped(path, *more, **options):
        if Path(path).name == ".spt-pack-one":
            raise KeyboardInterrupt
        real(path, *more, **options)

    monkeypatch.setattr(testing_pack.shutil, "rmtree", stopped)
    with pytest.raises(KeyboardInterrupt):
        maker()
    monkeypatch.setattr(testing_pack.shutil, "rmtree", real)
    (maker.out / "spt-one").rename(maker.out / "moved")
    assert maker() == 0 and whole(maker.out / "spt-one") == whole(maker.out / "moved") == files


def test_data_that_was_forgotten_can_be_fetched_and_the_run_repeated(maker, tmp_path, capsys):
    given = ("--version", "one", "--data-dir", str(tmp_path / "sources"))
    data = tmp_path / "sources/grype-db"
    assert maker("--data", "grype-db", given=given) == 1 and "Fetch it first" in capsys.readouterr().err
    data.mkdir(parents=True)
    (data / "grype-db-manifest.json").write_text(json.dumps({"built": testing_pack.datetime.now(testing_pack.timezone.utc).isoformat()}))
    maker.broken.add("reports")
    assert maker("--data", "grype-db", given=given) == 1 and maker.calls[0] == "save-vulnerability-data"
    maker.broken.clear()
    assert maker("--data", "grype-db", given=given) == 0 and maker.calls == ["reports"]
    # Newer data does not join the finished parts.
    shutil.rmtree(maker.out)
    maker.broken.add("reports")
    assert maker("--data", "grype-db", given=given) == 1
    (data / "more").write_text("new")
    assert maker("--data", "grype-db", given=given) == 1 and "(data)" in capsys.readouterr().err and maker.calls == []


def test_a_run_without_the_data_has_nothing_of_an_archive_that_failed(maker):
    assert maker() == 0
    files = whole(maker.out / "spt-one")
    shutil.rmtree(maker.out)
    broken = maker.out / ".spt-pack-one/pack/data/vulnerability-data.tar.gz.part-000"
    broken.parent.mkdir(parents=True)
    broken.write_text("half")
    assert maker() == 0 and whole(maker.out / "spt-one") == files


def test_parts_of_different_packs_do_not_come_together(maker, capsys):
    maker.broken.add("reports")
    assert maker() == 1
    maker.broken.clear()
    assert maker("--split", "5M") == 1 and maker.calls == []
    assert "begun with other values (split)" in capsys.readouterr().err
    assert maker("--extra-rpm", "zsh") == 1 and maker() == 0


def test_a_pack_that_was_begun_yesterday_keeps_its_version(tmp_path):
    assert testing_pack.unfinished(tmp_path, "a" * 40) is None
    for name in ("testing-20261226-aaaaaaa", "testing-20261227-bbbbbbb", "mine"):
        (tmp_path / f".spt-pack-{name}").mkdir()
    assert testing_pack.unfinished(tmp_path, "a" * 40) == "testing-20261226-aaaaaaa"


def test_two_runs_do_not_make_one_pack_together(maker, capsys):
    import fcntl
    work = maker.out / ".spt-pack-one"
    work.mkdir(parents=True)
    with (work / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert maker() == 1 and "Another run is making this pack" in capsys.readouterr().err


def test_the_images_are_scanned_with_a_database_that_stays_out_of_the_pack(maker, tmp_path, monkeypatch, capsys):
    used, fake = [], testing_pack.reports
    monkeypatch.setattr(testing_pack, "reports", lambda *given: used.append(given[-1]) or fake(*given))
    given = ("--version", "one", "--data-dir", str(tmp_path / "sources"))
    data = tmp_path / "sources/grype-db"
    data.mkdir(parents=True)
    assert maker(given=given) == 1 and "no manifest" in capsys.readouterr().err and maker.calls == []
    now = testing_pack.datetime.now(testing_pack.timezone.utc).isoformat()
    (data / "grype-db-manifest.json").write_text(json.dumps({"built": now}))
    assert maker(given=given) == 0 and used == [data]
    assert not (maker.out / "spt-one/data").exists()


@pytest.mark.parametrize("version, text", [("testing-20261227-abcdef0", "Testing build. This is not a release"),
                                           ("1.0.0-rc.1", "Release candidate 1.0.0-rc.1"), ("1.0.0", "Release 1.0.0")])
def test_a_pack_says_whether_it_is_a_release(version, text):
    assert testing_pack.kind(version) == text


@pytest.fixture
def release(tmp_path):
    pack = tmp_path / "spt-2.0.0-rc.1"
    for name, text in (("CONTENTS.md", "# Contents\n\nRelease candidate.\n\n## Images\n"), ("spt-pack.sh", "echo started\n"),
                       ("reports/README.md", "# What is in\n\n| one | 1 |\n"), ("images/shared-1.tar.gz", "s" * 3000), ("images/native-rocky8.tar.gz", "x" * 9000),
                       ("images/qa-native.tar.gz.part-000", "y"), ("images/qa-native.tar.gz.part-001", "z"),
                       ("other/tools.tar.gz", "t"), ("other/rebuild.tar.gz", "r"),
                       ("images.tsv", "".join(f"{name}\ttag\tlayers\tshared-1\n" for name in testing_pack.IMAGES))):
        (pack / name).parent.mkdir(parents=True, exist_ok=True)
        (pack / name).write_text(text)
    return pack


def release_files(pack, output):
    return subprocess.run([sys.executable, "-I", ROOT / "scripts/release_files.py", pack, output],
                          capture_output=True, text=True)


def test_the_files_of_a_release_unpack_with_the_commands_of_its_notes(release, tmp_path):
    for name in ("qa-protocol", "ghidra-reader", "search", "scanners", "frontend-node-toolchain", "frontend-browser"):
        (release / f"images/{name}.tar.gz").write_text(name)
    made = release_files(release, tmp_path / "out")
    assert made.returncode == 0, made.stderr
    output, title = tmp_path / "out", release.name
    names = {path.name for path in output.iterdir()} - {"RELEASE-NOTES.md"}
    assert {f"{title}.sha256", f"{title}-start.tar", f"{title}-shared-1.tar", f"{title}-native-rocky8.tar", f"{title}-rebuild.tar",
            f"{title}-qa-native.part-000.tar", f"{title}-qa-native.part-001.tar"} <= names and len(names) == 13
    notes = (output / "RELEASE-NOTES.md").read_text()
    for name in names:
        assert f"`{name}`" in notes and testing_pack.digest(output / name) in notes
    assert "](.." not in notes and "blob/v2.0.0-rc.1/KNOWN_LIMITATIONS.md" in notes and "### Images" in notes
    assert "docs/tasks/testing-pack.md#add-the-data-later" in notes
    assert "(`fuzz`) | `start`, `shared-1`, `native-rocky8`, `qa-native` |" in notes
    block = notes.split("```bash\n", 1)[1].split("```", 1)[0]

    def unpack(folder):
        return subprocess.run(["bash", "-c", block + "bash spt-pack.sh"], cwd=folder, capture_output=True, text=True)

    unpacked = unpack(output)
    assert unpacked.stdout.endswith("started\n"), unpacked.stderr
    assert whole(output / title) == whole(release)
    # Only the files of one job.
    few = tmp_path / "few"
    few.mkdir()
    for name in (f"{title}.sha256", *(f"{title}-{part}.tar" for part in ("start", "shared-1", "native-rocky8"))):
        shutil.copy(output / name, few)
    unpacked = unpack(few)
    assert unpacked.stdout.endswith("started\n"), unpacked.stderr
    assert {name for name in whole(few / title) if name.startswith(("images/", "other/"))} == {
        "images/shared-1.tar.gz", "images/native-rocky8.tar.gz", "other/tools.tar.gz"}
    (few / f"{title}-shared-1.tar").write_text("cut")
    assert unpack(few).returncode != 0


def test_a_release_has_no_vulnerability_data_and_needs_notes(release, tmp_path):
    (release / "data").mkdir()
    assert "vulnerability data" in release_files(release, tmp_path / "out").stderr
    (release / "data").rmdir()
    other = release.rename(tmp_path / "spt-9.9.9")
    assert "Write the notes" in release_files(other, tmp_path / "out").stderr
    assert "not the folder of a release" in release_files(other.rename(tmp_path / "spt-testing-1"), tmp_path / "out").stderr
    assert not (tmp_path / "out").exists()
