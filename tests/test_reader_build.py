"""Verify candidate isolation, identity and offline flags without building an image."""

import io
import json
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from commands.ghidra_reader import build, profile, runtime


def test_reader_inputs_survive_windows_git_export(tmp_path):
    """A Windows sender and Linux builder must see identical reader sources."""
    config = profile.load(profile.DEFAULT)
    paths = (
        build.RECIPE, *build.SOURCES,
        profile.DEFAULT.relative_to(profile.ROOT).as_posix(),
        profile.lock_path(config).relative_to(profile.ROOT).as_posix(),
        "examples/ghidra-reader/temperature.c", "tests/containers/local_session.py",
        "examples/ghidra-reader/settings.c",
    )

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "core.autocrlf=false", "-c", "core.eol=crlf", *args],
            cwd=tmp_path,
        )

    git("init", "-q")
    expected = {}
    for path in (".gitattributes", *paths):
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        expected[path] = (profile.ROOT / path).read_bytes().replace(b"\r\n", b"\n")
        target.write_bytes(expected[path])
    git("add", "--", ".gitattributes", *paths)
    tree = git("write-tree").decode("ascii").strip()
    archive = git("archive", "--format=tar", tree)
    with tarfile.open(fileobj=io.BytesIO(archive)) as source:
        for path in paths:
            assert source.extractfile(path).read() == expected[path], path


def test_staged_files_and_identity(tmp_path, monkeypatch):
    config = profile.load(profile.DEFAULT)
    assets = tmp_path / "inputs"
    paths = profile.paths(config, assets)
    (assets / "wheels").mkdir(parents=True)
    for key, path in paths.items():
        path.write_text(key, encoding="ascii")
    (assets / "unrelated.txt").write_text("unrelated", encoding="ascii")
    monkeypatch.setattr(profile, "verify", lambda *args: paths)
    first = tmp_path / "first"
    tag = build.stage(config, assets, first)
    assert tag.startswith("localhost/spt-ghidra-reader:")
    assert tag == build.stage(config, assets, tmp_path / "same")
    files = {str(path.relative_to(first)) for path in first.rglob("*") if path.is_file()}
    assert files == {
        "Dockerfile", "app/catalog/versions/ghidra-reader.json", "app/reader-build.sha256",
        "app/" + str(profile.lock_path(config).relative_to(profile.ROOT)),
        *("app/" + name for name in build.SOURCES),
        *(str(Path("assets") / path.relative_to(assets)) for path in paths.values()),
    }
    assert json.loads((first / "app/catalog/versions/ghidra-reader.json").read_text()) == config
    stamp = (first / "app/reader-build.sha256").read_text().strip()
    assert len(stamp) == 64 and tag.endswith(stamp[:24])
    for path in (first / "app").rglob("*"):
        assert path.stat().st_mode & stat.S_IROTH
        if path.is_dir():
            assert path.stat().st_mode & stat.S_IXOTH
    config["temurin"]["sha256"] = "b" * 64
    assert tag != build.stage(config, assets, tmp_path / "different")
    assert build.stage(config, assets, tmp_path / "base-a", base_image_id="sha256:aaa") != \
        build.stage(config, assets, tmp_path / "base-b", base_image_id="sha256:bbb")


def test_unverified_inputs_stop_before_build(tmp_path, monkeypatch):
    calls = []

    def inspect_only(args, **kwargs):
        calls.append(args)
        return type("Proc", (), {"stdout": "sha256:base1\n"})()

    monkeypatch.setattr(build.subprocess, "run", inspect_only)
    config = profile.load(profile.DEFAULT)
    with pytest.raises(profile.Incompatible, match="Rocky 8 profile requires"):
        build.build(config, tmp_path, "podman")
    assert calls == []
    with pytest.raises(profile.Incompatible, match="invalid --base-image"):
        build.build(config, tmp_path, "podman", base_image="--bad")
    with pytest.raises(profile.Incompatible):
        build.build(config, tmp_path, "podman", base_image="localhost/spt-tools-base:test")
    assert calls == [["podman", "image", "inspect", "--format", "{{.Id}}", "localhost/spt-tools-base:test"]]


@pytest.mark.parametrize("engine,pull", [("podman", "--pull=never"), ("docker", "--pull=false")])
def test_build_from_local_inputs(tmp_path, monkeypatch, engine, pull):
    config = profile.load(profile.DEFAULT)
    base_image = "localhost/spt-tools-base:test"
    calls = []

    def invoke(args, **kwargs):
        assert kwargs["check"]
        calls.append(args)
        if args[1] == "build":
            Path(args[args.index("--iidfile") + 1]).write_text("test-id\n")
            return None
        return type("Proc", (), {"stdout": "sha256:base1\n"})()

    monkeypatch.setattr(build.subprocess, "run", invoke)
    monkeypatch.setattr(build, "stage", lambda *args, **kwargs: "candidate")
    result = build.build(config, tmp_path, engine, base_image=base_image)
    assert result == {"image_id": "test-id", "profile_sha256": profile.profile_id(config), "tag": "candidate"}
    assert len(calls) == 2 and calls[1][:2] == [engine, "build"]
    assert {"--network=none", pull, "READER_BASE=" + base_image,
            "PROFILE_SHA256=" + result["profile_sha256"]} <= set(calls[1])
    assert not Path(calls[1][-1]).parent.exists()


def test_ghidra_finds_the_search_of_the_reader_before_its_own(tmp_path, monkeypatch):
    """Ghidra searches a folder of the class path, but not a jar outside its own modules."""
    ghidra, classes = tmp_path / "ghidra", tmp_path / "classes"
    for group in profile.GROUPS:
        jar = ghidra / "Ghidra" / group / "One/lib/One.jar"
        jar.parent.mkdir(parents=True)
        jar.touch()
    monkeypatch.setattr(runtime, "GHIDRA", ghidra)
    monkeypatch.setattr(runtime, "CLASSES", classes)
    with pytest.raises(profile.Incompatible, match="missing reader classes"):
        runtime.classpath()
    calls = []

    def run(command, check):
        assert check
        calls.append(command)
        if len(calls) == 1:
            (classes / "SptDataTypeReferenceFinder.class").touch()

    monkeypatch.setattr(runtime.subprocess, "run", run)
    runtime.make_classes()
    assert calls[0][-1].endswith("commands/ghidra_reader/SptDataTypeReferenceFinder.java")
    # The class that signs in to a server without setting the password there. Without it, no reader starts.
    assert calls[1][1].endswith("commands/ghidra_reader/SptKeepLogin.java")
    assert calls[1][2:] == [str(runtime.EXTENSION), str(classes)]
    with pytest.raises(profile.Incompatible, match="missing reader classes"):
        runtime.classpath()
    (classes / runtime.SERVER_CLASS).parent.mkdir(parents=True)
    (classes / runtime.SERVER_CLASS).touch()
    assert runtime.classpath() == f"{classes}:{calls[0][calls[0].index('-cp') + 1]}"
