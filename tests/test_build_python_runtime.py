"""Check preflight and staged build contexts without an image engine."""

from argparse import Namespace
import json
from pathlib import Path

import pytest

from scripts import build_python_runtime as builder, wheel_profile
from test_wheel_profile import approve, supply


@pytest.fixture
def options(tmp_path, monkeypatch):
    folder, _ = supply(tmp_path, "core-python")
    sums = approve(folder)
    monkeypatch.setattr(wheel_profile, "CHECKSUMS", sums)
    profile = tmp_path / "installed profile"
    digest = wheel_profile.assemble("runtime", folder.parent, profile, sums)
    for key in ("BUILDX_BUILDER", "BUILDKIT_HOST", "DOCKER_BUILDKIT"):
        monkeypatch.delenv(key, raising=False)
    return Namespace(engine="podman", profile=profile, profile_sha256=digest,
                     base="localhost/base:prepared", base_id="a" * 64,
                     python="docker.io/library/python:3.11-slim", python_id="sha256:" + "b" * 64,
                     tag="local-preview", with_jobs=True)


def simulate(monkeypatch, options, existing="", platform="linux amd64", driver="docker"):
    ids = {options.base: "a" * 64, options.python: "sha256:" + "b" * 64}
    built = []

    def execute(tool, *argv, build=False):
        assert tool == options.engine
        if argv[:2] == ("buildx", "inspect"):
            assert argv == ("buildx", "inspect", "default") and tool == "docker"
            return f"Name:          default\nDriver:        {driver}\n\nNodes:\n"
        if argv[:2] == ("image", "ls"):
            return existing
        if argv[:2] == ("image", "inspect"):
            return f"{ids[argv[-1]]} {platform}"
        assert argv[0] == "build" and build
        assert "--network=none" in argv and "--platform=linux/amd64" in argv
        if tool == "docker":
            assert "--pull=false" in argv and argv[argv.index("--builder") + 1] == "default"
        else:
            assert "--pull=never" in argv and "--format=docker" in argv
        assert not any("wheelhouse" in v.lower() for v in argv)
        context = Path(argv[-1])
        recipe = Path(argv[argv.index("-f") + 1])
        tag = argv[argv.index("-t") + 1]
        if not built:
            assert "BASE_IMAGE=" + options.base in argv
            assert "PYTHON_IMAGE=" + options.python in argv
            assert "PROFILE_SHA256=" + options.profile_sha256 in argv
            assert recipe == builder.RECIPE
            assert list(context.iterdir()) == [context / "profile"]
            assert not (context / "profile").samefile(options.profile)
            wheel_profile.verify("runtime", context / "profile", options.profile_sha256)
        else:
            assert "BASE_IMAGE=" + built[0] in argv
            assert recipe == context / "images" / context.name / "Dockerfile"
            copied = {line.split()[1] for line in recipe.read_text().splitlines() if line.startswith("COPY ")}
            sources = {p for p in context.rglob("*") if p.is_file() and p != recipe}
            assert copied == {p.relative_to(context).as_posix() for p in sources}
            assert all(p.stat().st_mode & 0o004 for p in sources)
        built.append(tag)
        ids[tag] = f"{len(built):064x}"

    monkeypatch.setattr(builder, "engine", execute)
    return built


@pytest.mark.parametrize("tool", ["podman", "docker"])
@pytest.mark.parametrize("jobs", [False, True])
def test_build_only_local_inputs_under_new_tags(monkeypatch, options, tool, jobs):
    options.engine, options.with_jobs = tool, jobs
    built = simulate(monkeypatch, options)
    result = builder.build(options, {})
    expected = ["python-runtime", *(builder.JOBS if jobs else ())]
    assert built == [f"localhost/spt-{name}:local-preview" for name in expected]
    assert list(result["images"]) == expected
    assert result["deferred"] == ["symbolic"]
    assert result["profile_sha256"] == options.profile_sha256


@pytest.mark.parametrize("failure", [
    "digest", "changed", "unapproved", "existing", "base-id", "python-id", "arch",
    "tag", "ref", "remote", "builder", "platform",
])
def test_preflight_stops_before_building(monkeypatch, options, failure):
    if failure in ("remote", "builder", "platform"):
        options.engine = "docker"
    builds = simulate(monkeypatch, options,
                      existing="localhost/spt-schema-validator:local-preview" if failure == "existing" else "",
                      platform="linux arm64" if failure == "arch" else "linux amd64",
                      driver="docker-container" if failure == "builder" else "docker")
    if failure == "digest":
        options.profile_sha256 = "0" * 64
    elif failure == "changed":
        next((options.profile / "wheels").iterdir()).write_bytes(b"changed")
    elif failure == "unapproved":
        wheel_profile.CHECKSUMS.write_bytes(b"")
    elif failure == "base-id":
        options.base_id = "c" * 64
    elif failure == "python-id":
        options.python_id = "a" * 64
    elif failure == "tag":
        options.tag = "latest"
    elif failure == "ref":
        options.base = "--help"
    elif failure == "remote":
        monkeypatch.setenv("BUILDKIT_HOST", "remote")
    elif failure == "platform":
        monkeypatch.setenv("BUILDX_BUILDER", "remote-builder")
    with pytest.raises((builder.spt.Problem, ValueError)):
        builder.build(options, {})
    assert not builds


@pytest.mark.parametrize("details", [
    "", "Name: docker", "Driver: docker-container", "Driver: remote\nDriver: docker",
    "Driver: docker\nDriver: docker", "Driver: docker external",
])
def test_docker_builder_requires_an_unambiguous_local_driver(monkeypatch, details):
    monkeypatch.setattr(builder, "engine", lambda *args: details)
    assert not builder.default_driver()


def test_cli_missing_inputs_are_machine_readable(monkeypatch, capsys):
    monkeypatch.setattr(builder.sys, "argv", ["build_python_runtime.py", "--tag", "local-preview"])
    before = builder.os.umask(0o077)
    try:
        assert builder.main() == 1
    finally:
        builder.os.umask(before)
    reply = json.loads(capsys.readouterr().out)
    assert reply["error"]["code"] == "USAGE" and reply["error"]["completed"] == {}
