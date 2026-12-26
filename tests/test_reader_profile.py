"""Check release wiring with small synthetic archives and no installed JDK."""

import hashlib
import io
import json
import re
import tarfile
from zipfile import ZipFile

import pytest

from commands.ghidra_reader import profile as p
from common import host_pip


def test_default_plan():
    config = p.load(p.DEFAULT)
    packages = p.pins(config)
    assert {"mcp", "ghidra-mcp-bridge", "jsonschema"} <= packages.keys()
    assert set(p.assets(config)) == {"ghidra", "jdk", "bridge", "extension"}
    assert config["python"]["version"] == "3.12"
    assert p.uses_rocky_base(config) is True
    assert len(p.profile_id(config)) == 64


@pytest.mark.parametrize(("actual", "expected", "ok"), [
    ("3.12.9", "3.12", True),
    ("3.12.18", "3.12", True),
    ("3.11.18", "3.12", False),
    ("3.12.18", "3.12.18", True),
    ("3.12.9", "3.12.18", False),
])
def test_python_matches(actual, expected, ok):
    assert p.python_matches(actual, expected) is ok


def test_jdk_change_leaves_other_inputs_alone():
    config = p.load(p.DEFAULT)
    before = p.assets(config)
    previous = p.profile_id(config)
    config["temurin"] = {"version": "31.1.2+3", "sha256": "c" * 64}
    after = p.assets(config)
    assert p.profile_id(config) != previous
    assert [key for key in after if before[key] != after[key]] == ["jdk"]
    assert after["jdk"][0].endswith("/jdk-31.1.2%2B3/OpenJDK31U-jdk_x64_linux_hotspot_31.1.2_3.tar.gz")


def test_ghidra_change_leaves_jdk_alone():
    config = p.load(p.DEFAULT)
    before = p.assets(config)
    config["ghidra"] = {"version": "42.0.1", "date": "20320102", "sha256": "d" * 64}
    after = p.assets(config)
    assert [key for key in after if before[key] != after[key]] == ["ghidra"]
    assert after["ghidra"][0].endswith("/Ghidra_42.0.1_build/ghidra_42.0.1_PUBLIC_20320102.zip")


@pytest.mark.parametrize(("component", "key", "bad"), [
    ("temurin", "version", "../other"),
    ("ghidra", "date", "20260230"),
    ("python", "image", "python:latest"),
    ("python", "image", "docker.io/library/ubuntu:24.04@sha256:" + "a" * 64),
    ("python", "version", "3.13.0"),
    ("mcp", "jar_sha256", "unknown"),
])
def test_bad_profile(tmp_path, component, key, bad):
    config = p.load(p.DEFAULT)
    config[component][key] = bad
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError):
        p.load(path)


def test_duplicate_release_metadata():
    with pytest.raises(p.Incompatible, match="duplicate"):
        p.properties(b"application.version=1\napplication.version=2\n")


def test_lock_must_match_profile():
    config = p.load(p.DEFAULT)
    config["python"]["lock_sha256"] = "0" * 64
    with pytest.raises(p.Incompatible, match="lock digest"):
        p.pins(config)


def test_bridge_lock_ships_the_pins_ci_tests():
    reader = p.pins(p.load(p.DEFAULT))
    ci = {}
    for line in (p.ROOT / ".github/ci/requirements.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            match = re.fullmatch(r"(\S+)==(\S+)((?: --hash=sha256:" + p.DIGEST + r"){1,2})", line)
            assert match, f"unexpected CI requirement line: {line}"
            # Three checks run on CPython 3.11, the others and the reader on 3.12. A compiled package has one wheel for each.
            ci[match[1]] = (match[2], re.findall(p.DIGEST, match[3]))
    shared = reader.keys() & ci.keys()
    assert {"mcp", "jsonschema"} <= shared
    drift = {name: {"reader": reader[name], "ci": ci[name]} for name in sorted(shared)
             if reader[name][0] != ci[name][0] or reader[name][1] not in ci[name][1]}
    assert not drift, ("Change the bridge lock, its python.lock_sha256 and .github/ci/requirements.txt "
                       f"together, so the reader ships the versions CI tests: {drift}")


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    config = p.load(p.DEFAULT)
    config["ghidra"].update(version="42.0.1", date="20320102")
    config["temurin"]["version"] = "31.1.2+3"
    config["mcp"]["version"] = "8.2.0"
    lock = tmp_path / "bridge.lock"
    (tmp_path / "wheels").mkdir()
    bridge = tmp_path / "wheels/ghidra_mcp_bridge-8.2.0-py3-none-any.whl"
    bridge.write_bytes(b"example bridge")
    lock.write_text(f"ghidra-mcp-bridge==8.2.0 --hash=sha256:{p.digest(bridge)}\n", encoding="utf-8")
    config["python"]["lock_sha256"] = p.digest(lock)
    monkeypatch.setattr(p, "lock_path", lambda _: lock)
    files = p.paths(config, tmp_path)
    with ZipFile(files["ghidra"], "w") as dist:
        dist.writestr("ghidra_42.0.1_PUBLIC/Ghidra/application.properties", (
            "application.version=42.0.1\napplication.build.date.short=20320102\n"
            "application.java.min=30\napplication.java.compiler=31\napplication.java.max=32\n"
        ))
    with tarfile.open(files["jdk"], "w:gz") as jdk:
        metadata = (b'IMPLEMENTOR_VERSION="Temurin-31.1.2+3"\nJAVA_VERSION="31.1.2"\n'
                    b'OS_ARCH="x86_64"\nOS_NAME="Linux"\n')
        for name in ["release", "bin/java", "bin/javac", "bin/jar"]:
            item = tarfile.TarInfo("jdk-31.1.2+3/" + name)
            item.mode = 0o755
            data = metadata if name == "release" else b"fixture"
            item.size = len(data)
            jdk.addfile(item, io.BytesIO(data))
    jar = io.BytesIO()
    with ZipFile(jar, "w") as classes:
        classes.writestr(p.MAIN_CLASS.replace(".", "/") + ".class", b"\xca\xfe\xba\xbe\0\0\0K")
    with ZipFile(files["extension"], "w") as extension:
        extension.writestr("GhidraMCP/extension.properties", "name=GhidraMCP\nversion=42.0.1\n")
        extension.writestr("GhidraMCP/lib/GhidraMCP-8.2.0.jar", jar.getvalue())
    config["ghidra"]["sha256"] = p.digest(files["ghidra"])
    config["temurin"]["sha256"] = p.digest(files["jdk"])
    config["mcp"].update(extension_sha256=p.digest(files["extension"]),
                         jar_sha256=hashlib.sha256(jar.getvalue()).hexdigest())
    return config, files


@pytest.mark.parametrize("header", [b"", b"\0\0\0\0", b"\0\0\0L", b"\xff\xff\0K"])
def test_class_header_must_be_supported(candidate, tmp_path, header):
    config, files = candidate
    jar = io.BytesIO()
    with ZipFile(jar, "w") as classes:
        classes.writestr(p.MAIN_CLASS.replace(".", "/") + ".class", b"\xca\xfe\xba\xbe" + header)
    with ZipFile(files["extension"], "w") as extension:
        extension.writestr("GhidraMCP/extension.properties", "name=GhidraMCP\nversion=42.0.1\n")
        extension.writestr("GhidraMCP/lib/GhidraMCP-8.2.0.jar", jar.getvalue())
    config["mcp"].update(extension_sha256=p.digest(files["extension"]),
                         jar_sha256=hashlib.sha256(jar.getvalue()).hexdigest())
    with pytest.raises(p.Incompatible, match="headless entry point"):
        p.verify(config, tmp_path)


def test_future_profile_passes_without_runtime_edits(candidate, tmp_path):
    config, files = candidate
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    assert p.verify(p.load(path), tmp_path) == files


@pytest.mark.parametrize("key", ["ghidra", "jdk", "extension", "bridge"])
def test_rejects_changed_bytes(candidate, tmp_path, key):
    config, files = candidate
    files[key].write_bytes(b"changed")
    with pytest.raises(p.Incompatible, match="digest mismatch"):
        p.verify(config, tmp_path)


@pytest.mark.parametrize(("key", "wrong"), [
    ("application.java.min", "32"),
    ("application.java.compiler", "32"),
    ("application.java.max", "30"),
    ("application.build.date.short", "20320101"),
    ("application.version", "42.0"),
])
def test_embedded_constraints(candidate, key, wrong):
    config, _ = candidate
    metadata = {"application.version": "42.0.1", "application.build.date.short": "20320102",
                "application.java.min": "30", "application.java.compiler": "31", "application.java.max": ""}
    release = {"IMPLEMENTOR_VERSION": "Temurin-31.1.2+3", "OS_NAME": "Linux",
               "OS_ARCH": "x86_64", "JAVA_VERSION": "31.1.2"}
    with pytest.raises(p.Incompatible):
        p.java_compatibility(config, {**metadata, key: wrong}, release, {"name": "GhidraMCP", "version": "42.0.1"})
    with pytest.raises(p.Incompatible, match="extension targets"):
        p.java_compatibility(config, metadata, release, {"name": "GhidraMCP", "version": "42.0.0"})


def test_the_wheels_are_downloaded_with_a_python_that_has_pip(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(p.sys, "version_info", (3, 12, 9))
    monkeypatch.setattr(p, "assets", lambda config: {})
    monkeypatch.setattr(p, "verify", lambda config, stage: None)
    monkeypatch.setattr(host_pip, "python", lambda folder: "/a/python/with/pip")
    monkeypatch.setattr(p.subprocess, "run", lambda command, **_: commands.append(command))
    p.fetch(p.load(p.DEFAULT), tmp_path / "new")
    assert [command[:4] for command in commands] == [["/a/python/with/pip", "-I", "-m", "pip"]]
