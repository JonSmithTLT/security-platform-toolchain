"""Keep the Rocky 8 tools base on the same shared files and Python pins as the rest of the tree."""

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = "images/tools-base/Dockerfile"


def instructions(path):
    source = (ROOT / path).read_text(encoding="utf-8").replace("\\\n", "")
    return [" ".join(line.split()) for line in source.splitlines() if line.strip() and not line.startswith("#")]


def test_tools_base_has_the_shared_files_and_the_non_root_user():
    lines = instructions(TOOLS)
    assert sum(line.startswith("COPY common/") for line in lines) == 5
    assert "COPY schemas/ /usr/local/share/spt/schemas/" in lines
    assert "groupadd --gid 1001 spt && useradd --uid 1001 --gid spt --shell /bin/bash --create-home spt" in " ".join(lines)
    assert lines[-4:] == ["WORKDIR /workspace", "USER spt",
                          'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]', 'CMD ["/bin/bash"]']


@pytest.mark.parametrize("script", ["qualify-frontend.sh", "qualify-images.sh", "qualify-scanners.sh"])
def test_a_check_that_builds_the_base_from_a_copy_copies_all_it_needs(script):
    text = (ROOT / ".github/ci" / script).read_text(encoding="utf-8")
    listed, = [names for names in re.findall(r"^ *for file in (.*?); do$", text, re.M | re.S) if TOOLS.rpartition("/")[0] in names]
    staged = subprocess.run(["bash", "-c", f"printf '%s\\n' {listed}"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    needed = [name for line in instructions(TOOLS) if line.startswith("COPY ") and "--from=" not in line
              for name in line.split()[1:-1] if not name.startswith("--") and not name.endswith("/")]
    assert "common/logging.sh" in needed and set(needed) <= set(staged)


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


def test_the_scanners_image_builds_and_qualifies_on_the_tools_base():
    """Every way to build it starts from the same Rocky 8 base."""
    assert "ARG BASE_IMAGE=registry.internal/security-platform/spt-tools-base:latest" in instructions(
        "images/scanners/Dockerfile")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert re.search(r"^scanners: tools-base ## .*\n\t\$\(DOCKER_BUILD\) --build-arg BASE_IMAGE=\$\(TOOLS_BASE_IMAGE\) ",
                     makefile, re.M)
    script = (ROOT / ".github/ci/qualify-scanners.sh").read_text(encoding="utf-8")
    assert '-f "$stage/images/tools-base/Dockerfile" -t "$base"' in script and "images/ghidra-reader/" not in script
    workflow = (ROOT / ".github/workflows/scanners-qualification.yml").read_text(encoding="utf-8")
    assert "      - images/tools-base/**\n" in workflow
