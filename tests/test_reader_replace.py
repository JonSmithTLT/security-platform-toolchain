"""Check what a user's own Ghidra package may look like, and what an image says after the replacement."""

import json
import tarfile
import zipfile

import pytest

from commands.ghidra_reader import profile, replace, runtime


def application(version="12.1.4", least="21", most=""):
    return (f"application.version={version}\napplication.build.date.short=20260921\napplication.java.min={least}\n"
            f"application.java.compiler=21\napplication.java.max={most}\n")


def files(**options):
    return {"Ghidra/application.properties": application(**options), "support/analyzeHeadless": "#!/bin/sh\n",
            "support/launch.sh": "#!/bin/sh\n", "Ghidra/Framework/a.txt": "a", "Ghidra/Features/a.txt": "a",
            "Ghidra/Processors/a.txt": "a", replace.DECOMPILER: "#!/bin/sh\nexit 0\n"}


def package(path, content, top="ghidra_12.1.4_PUBLIC/", separator="/"):
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in content.items():
            entry = zipfile.ZipInfo((top + name).replace("/", separator))
            entry.create_system = 0
            archive.writestr(entry, text)
    return path


@pytest.fixture
def image(tmp_path, monkeypatch):
    """The parts of a finished image that a replacement reads and writes."""
    opt, root = tmp_path / "opt", tmp_path / "opt/spt"
    (opt / "ghidra").mkdir(parents=True)
    (opt / "ghidra/old").touch()
    (opt / "jdk").mkdir()
    (opt / "jdk/release").write_text('JAVA_VERSION="25.0.5.1"\n')
    (opt / "extension.properties").write_text("name=GhidraMCP\nversion=12.2\n")
    root.mkdir()
    (root / "profile.json").write_bytes(profile.DEFAULT.read_bytes())
    (root / "reader-build.sha256").write_text("a" * 64 + "\n")
    monkeypatch.setattr(profile, "ROOT", root)
    monkeypatch.setattr(profile, "DEFAULT", root / "profile.json")
    monkeypatch.setattr(runtime, "REPLACED", root / "ghidra-replaced.json")
    return opt


def record():
    return json.loads(runtime.REPLACED.read_text())


@pytest.mark.parametrize(("top", "separator"), [("ghidra_12.1.4_PUBLIC/", "/"), ("", "/"), ("a/b c/", "/"), ("g/", "\\")])
def test_any_folder_name_works_and_programs_can_run(image, tmp_path, top, separator):
    replace.install(package(tmp_path / "mine.zip", files(), top, separator), opt=image)
    assert not (image / "ghidra/old").exists()
    assert (image / "ghidra/support/analyzeHeadless").stat().st_mode & 0o777 == 0o755
    assert (image / "ghidra/Ghidra/Features/a.txt").stat().st_mode & 0o777 == 0o644
    config = profile.load(profile.DEFAULT)
    assert config["ghidra"] == {"version": "12.1.4", "date": "20260921", "sha256": profile.digest(tmp_path / "mine.zip")}
    assert record()["was"] == "12.2" and record()["official_release"] is None
    assert runtime.build_id() != "a" * 64
    assert sorted(path.name for path in image.iterdir()) == ["extension.properties", "ghidra", "jdk", "spt"]


def test_a_tar_a_folder_and_a_zip_in_a_zip(image, tmp_path):
    folder = tmp_path / "unpacked"
    for name, text in files().items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)
    replace.install(folder, opt=image)
    assert record()["sha256"] is None
    with tarfile.open(tmp_path / "mine.tar.gz", "w:gz") as archive:
        archive.add(folder, "ghidra")
    replace.install(tmp_path / "mine.tar.gz", opt=image)
    inner = package(tmp_path / "ghidra_12.1.4_PUBLIC.zip", files())
    with zipfile.ZipFile(tmp_path / "outer.zip", "w") as archive:
        archive.write(inner, "tools/" + inner.name)
    replace.install(tmp_path / "outer.zip", opt=image)
    assert record()["sha256"] == profile.digest(tmp_path / "outer.zip") and record()["was"] == "12.1.4"


def test_a_mismatch_is_a_warning(image, tmp_path):
    content = files(most="21") | {replace.DECOMPILER: "#!/bin/sh\necho \"version \\`GLIBC_2.34' not found\" >&2\nexit 1\n"}
    replace.install(package(tmp_path / "mine.zip", content), opt=image)
    extension, java, server, decompiler = record()["warnings"]
    assert "made for Ghidra 12.2, not 12.1.4" in extension and "Java 21 or older" in java
    assert "ca.crt" in server and "GLIBC_2.34" in decompiler


def test_the_same_release_has_no_warning(image, tmp_path):
    replace.install(package(tmp_path / "mine.zip", files(version="12.2")), opt=image)
    assert record()["warnings"] == []


@pytest.mark.parametrize("without", [False, True])
def test_plugins_stay_unless_left_out(image, tmp_path, without):
    content = files() | {"Ghidra/Extensions/Team/extension.properties": "name=Team\nversion=11.0\n",
                         "Ghidra/Extensions/Team/lib/Team.jar": "x"}
    replace.install(package(tmp_path / "mine.zip", content), without, opt=image)
    assert (image / "ghidra/Ghidra/Extensions/Team").exists() is not without
    assert [plugin["made_for"] for plugin in record()["plugins"]] == ([] if without else ["11.0"])


@pytest.mark.parametrize(("content", "reason"), [
    (files(least="29"), "needs Java 29, and this image has Java 25"),
    ({"readme.txt": "x"}, "no Ghidra in the package"),
    ({"Ghidra/application.properties": application()}, "not a whole Ghidra"),
    (files() | {f"two/{name}": text for name, text in files().items()}, "more than one Ghidra"),
])
def test_what_cannot_start_stops_and_changes_nothing(image, tmp_path, content, reason):
    with pytest.raises(profile.Incompatible, match=reason):
        replace.install(package(tmp_path / "mine.zip", content), opt=image)
    assert (image / "ghidra/old").exists() and not runtime.REPLACED.exists()


def test_a_cut_file_and_a_path_outside(image, tmp_path):
    whole = package(tmp_path / "mine.zip", files() | {"../../../outside": "x"})
    replace.install(whole, opt=image)
    assert not (tmp_path / "outside").exists() and not (tmp_path.parent / "outside").exists()
    (tmp_path / "cut.zip").write_bytes(whole.read_bytes()[:300])
    with pytest.raises(profile.Incompatible, match="not a whole zip"):
        replace.install(tmp_path / "cut.zip", opt=image)


def test_only_a_replaced_image_takes_another_extension():
    config = profile.load(profile.DEFAULT)
    app = {"application.version": config["ghidra"]["version"], "application.build.date.short": config["ghidra"]["date"],
           "application.java.min": "21", "application.java.compiler": "21"}
    java = config["temurin"]["version"]
    release = {"IMPLEMENTOR_VERSION": "Temurin-" + java, "OS_NAME": "Linux", "OS_ARCH": "x86_64",
               "JAVA_VERSION": java.partition("+")[0]}
    other = {"name": "GhidraMCP", "version": "1.0"}
    with pytest.raises(profile.Incompatible, match="extension targets"):
        profile.java_compatibility(config, app, release, other)
    assert profile.java_compatibility(config, app, release, other, replaced=True) == int(java.split(".")[0])
