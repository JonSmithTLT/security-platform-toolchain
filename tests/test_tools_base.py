"""Keep the Rocky 8 tools base on the same shared files and Python pins as the rest of the tree."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
UBUNTU = "images/base/Dockerfile"
TOOLS = "images/tools-base/Dockerfile"


def instructions(path):
    source = (ROOT / path).read_text(encoding="utf-8").replace("\\\n", "")
    return [" ".join(line.split()) for line in source.splitlines() if line.strip() and not line.startswith("#")]


def test_tools_base_has_the_interface_of_the_ubuntu_base():
    ubuntu, tools = instructions(UBUNTU), instructions(TOOLS)
    # The shared files, their modes, the volume, the user and the entrypoint: from the first shared folder to the end.
    start = "RUN mkdir -p /usr/local/lib/spt"
    shared = [[line for line in lines[next(i for i, line in enumerate(lines) if line.startswith(start)):]
               if not line.startswith("RUN groupadd ")] for lines in (ubuntu, tools)]
    assert shared[0] == shared[1]
    assert sum(line.startswith("COPY common/") for line in shared[1]) == 5
    assert "COPY schemas/ /usr/local/share/spt/schemas/" in shared[1]
    user = "groupadd --gid 1001 spt && useradd --uid 1001 --gid spt --shell /bin/bash --create-home spt"
    assert all(user in " ".join(lines) for lines in (ubuntu, tools))


def test_tools_base_python_pins_match_the_core_wheels():
    text = (ROOT / "images/tools-base/requirements.txt").read_text(encoding="utf-8")
    pins = [line for line in text.splitlines() if not line.startswith("#")]
    lock = (ROOT / "requirements/py312/core-python.lock").read_text(encoding="utf-8").splitlines()
    wheels = dict(reversed(line.split()) for line in
                  (ROOT / "requirements/py312-wheels.sha256").read_text(encoding="utf-8").splitlines())
    names = set()
    for pin in pins:
        name, version, digest = re.fullmatch(r"([a-z-]+)==(\S+) --hash=sha256:([0-9a-f]{64})", pin).groups()
        assert f"{name}=={version}" in lock, pin
        wheel, = [path for path in wheels if path.startswith(f"core-python/{name.replace('-', '_')}-{version}-")]
        assert wheels[wheel] == digest, pin
        names.add(name)
    assert {"jsonschema", "rpds-py"} <= names
    install, = [line for line in instructions(TOOLS) if "pip install" in line]
    assert "python3.12 -m pip install" in install and "--require-hashes" in install and "--no-deps" in install


@pytest.mark.parametrize("image", ["secrets", "osv-scanner", "image-scanner"])
def test_scanner_images_build_and_qualify_on_the_tools_base(image):
    """Every way to build a scanner starts from the same Rocky 8 base."""
    assert "ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest" in instructions(
        f"images/{image}/Dockerfile")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert re.search(rf"^{image}: tools-base ## .*\n\t\$\(DOCKER_BUILD\) --build-arg BASE_IMAGE=\$\(TOOLS_BASE_IMAGE\) ",
                     makefile, re.M)
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    service = compose.split(f"dockerfile: images/{image}/Dockerfile\n", 1)[1].split("\n\n", 1)[0]
    assert "/spt-tools-base:${TAG:-latest}" in service and "/spt-base:" not in service
    script = (ROOT / f".github/ci/qualify-{image}.sh").read_text(encoding="utf-8")
    assert '-f "$stage/images/tools-base/Dockerfile" -t "$base"' in script and "images/base/" not in script
    workflow = (ROOT / f".github/workflows/{image}-qualification.yml").read_text(encoding="utf-8")
    assert "      - images/tools-base/**\n" in workflow and "images/base/**" not in workflow
