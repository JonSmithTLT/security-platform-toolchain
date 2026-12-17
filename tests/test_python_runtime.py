"""Keep the py311 wheelhouse and its consumers on the same CPython minor."""

import ast
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import wheel_profile
from test_wheel_profile import approve, sha, supply

ROOT = Path(__file__).resolve().parents[1]
PYTHON_MINOR = "3.11"
ABI = "cp" + PYTHON_MINOR.replace(".", "")
RUNTIME = "images/python-runtime/Dockerfile"
OFFLINE = "images/python-runtime/Dockerfile.offline"
FETCH = "data-bundles/fetch/fetch-python-wheels.sh"
SMOKE = "examples/python-wheelhouse-smoke/run-python-wheelhouse-smoke.sh"


def commands(path):
    source = (ROOT / path).read_text(encoding="utf-8").replace("\\\n", "")
    return [
        " ".join(line.split())
        for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


@pytest.mark.parametrize(
    ("path", "pattern"),
    [
        (RUNTIME, r"FROM (\S+) AS py311$"),
        (FETCH, r"docker run .* (\S+) python3 - "),
        (SMOKE, r"docker run .* (\S+) bash -c "),
    ],
)
def test_py311_interpreter(path, pattern):
    # Match the image running the command, ignoring other helpers and log messages.
    images = [m[1] for line in commands(path) if (m := re.match(pattern, line))]
    assert len(images) == 1, f"Expected one Python interpreter declaration in {path}"
    tag = (
        rf"(?:docker\.io/library/)?python:{re.escape(PYTHON_MINOR)}"
        r"(?:\.\d+)?(?:-[\w.-]+)?(?:@sha256:[a-f0-9]{64})?"
    )
    assert re.fullmatch(tag, images[0]), (
        f"{path} uses {images[0]} but the {ABI} wheelhouse requires CPython {PYTHON_MINOR}"
    )


def test_py311_runtime_inputs():
    runtime = commands(RUNTIME)
    assert any(
        re.fullmatch(r"ARG WHEELHOUSE_IMAGE=\S*/spt-python-wheelhouse-py311:\S+", line)
        for line in runtime
    )
    assert "FROM ${WHEELHOUSE_IMAGE} AS wheelhouse" in runtime
    assert "COPY --from=py311 /usr/local/ /usr/local/" in runtime
    assert "COPY --from=wheelhouse /wheelhouse/py311/core-python/ /tmp/spt-wheels/" in runtime
    assert "COPY --from=wheelhouse /requirements/py311/core-python.lock /tmp/spt-wheels/" in runtime


def test_py311_download_and_manifest():
    fetch = "\n".join(commands(FETCH))
    options = re.findall(r'^"(--(?:python-version|implementation|abi)=[^"]+)",', fetch, re.MULTILINE)
    assert sorted(options) == [
        f"--abi={ABI}",
        "--implementation=cp",
        f"--python-version={PYTHON_MINOR}",
    ]
    assert re.findall(r'"python_target":\s*"([^"]+)"', fetch) == [ABI]
    assert re.findall(r'"python":\s*"([^"]+)"', fetch) == [PYTHON_MINOR]
    platforms = re.findall(r'^"--platform=([^"]+)",', fetch, re.MULTILINE)
    assert len(platforms) == 1 and re.fullmatch(r"manylinux_\d+_\d+_x86_64", platforms[0])
    assert re.findall(r'"platform_target":\s*"([^"]+)"', fetch) == ["linux_x86_64"]
    assert re.findall(r'"platform":\s*"([^"]+)"', fetch) == ["linux_x86_64"]


def test_py311_build_default():
    makefile = commands("Makefile")
    assert "WHEELHOUSE_IMAGE ?= $(REGISTRY)/spt-python-wheelhouse-py311:$(TAG)" in makefile
    assert any(
        "--build-arg WHEELHOUSE_IMAGE=$(WHEELHOUSE_IMAGE)" in line
        and "-f images/python-runtime/Dockerfile" in line
        for line in makefile
    )


def test_offline_runtime_uses_preloaded_parents_and_no_final_wheel_layer():
    recipe = commands(OFFLINE)
    assert not re.search(r"^#\s*syntax\s*=", (ROOT / OFFLINE).read_text(), re.MULTILINE)
    assert [line for line in recipe if line.startswith(("ARG ", "FROM "))] == [
        "ARG BASE_IMAGE",
        "ARG PYTHON_IMAGE",
        "FROM scratch AS wheels",
        "FROM ${PYTHON_IMAGE} AS py311",
        "FROM ${BASE_IMAGE}",
        "ARG PROFILE_SHA256",
    ]
    scratch = recipe.index("FROM scratch AS wheels")
    assert recipe[scratch + 1] == "COPY profile/ /profile/"
    assert [line for line in recipe[scratch + 2:] if line.startswith(("COPY ", "ADD "))] == [
        line for line in commands(RUNTIME) if line.startswith("COPY --from=py311 ")
    ]
    install, check = [line for line in recipe if line.startswith("RUN ")]
    assert install.startswith("RUN --mount=type=bind,from=wheels,source=/profile,target=/tmp/spt-profile,ro ")
    assert {
        "--no-cache-dir", "--no-index", "--only-binary=:all:", "--require-hashes",
        "--force-reinstall", "--find-links=/tmp/spt-profile/wheels",
    } <= set(install.split())
    assert 'sys.implementation.name == "cpython"' in install
    assert f"sys.version_info[:2] == {tuple(map(int, PYTHON_MINOR.split('.')))}" in install
    assert "requirements.txt wheel-profile.json /usr/local/share/spt/python-runtime/" in install
    assert any('profile-sha256="${PROFILE_SHA256}"' in line for line in recipe)
    assert recipe[-2:] == ["USER spt", check]
    assert 'test "$(id -u):$(id -g)" = "1001:1001"' in check
    assert "-m pip " in check and " check && " in check
    probe = ast.parse(shlex.split(check)[-1])
    imports = {
        name.name for statement in probe.body if isinstance(statement, ast.Import)
        for name in statement.names
    }
    aliases = {"python-dotenv": "dotenv", "python-dateutil": "dateutil", "pyyaml": "yaml"}
    assert {"attr", "ssl", "sqlite3"} <= imports
    for name in commands("requirements/py311/core-python.in"):
        assert aliases.get(name, name.replace("-", "_")) in imports
    assert "USING fts5(" in check


@pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux image's sh, jq and coreutils interface")
@pytest.mark.parametrize("case", [
    "valid", "wrong-profile", "wrong-target", "wrong-digest", "requirements", "wheel", "missing", "extra", "empty",
])
def test_offline_runtime_integrity_before_install(tmp_path, case):
    # Exercise only the read-only checks in the Dockerfile, with metadata-only wheels.
    recipe = (ROOT / OFFLINE).read_text(encoding="utf-8").replace("\\\n", "")
    checks, marker, _ = recipe.split("cd /tmp/spt-profile;", 1)[1].partition("printf '/usr/local/lib/")
    assert marker and "\n" not in checks and "pip " not in checks
    source, pins = supply(tmp_path, "core-python")
    profile = tmp_path / "profile"
    name = "reporting" if case == "wrong-profile" else "runtime"
    digest = wheel_profile.assemble(name, source.parent, profile, approve(source))
    wheel = next((profile / "wheels").glob("*.whl"))
    if case == "wrong-digest":
        digest = "0" * 64
    elif case == "wrong-target":
        manifest = profile / "wheel-profile.json"
        data = json.loads(manifest.read_bytes())
        data["target"] = data["target"].replace("cp311", "cp312")
        manifest.write_text(json.dumps(data))
        digest = sha(manifest)
    elif case == "requirements":
        (profile / "requirements.txt").write_bytes(b"")
    elif case == "wheel":
        wheel.write_bytes(b"changed")
    elif case == "missing":
        wheel.unlink()
    elif case == "extra":
        (wheel.parent / "extra.whl").touch()
    elif case == "empty":
        wheel.parent.rename(tmp_path / "hidden")
        wheel.parent.mkdir()
    result = subprocess.run(
        ["/bin/sh", "-euc", checks], cwd=profile, env={"PROFILE_SHA256": digest, "PATH": os.defpath},
        capture_output=True, text=True, timeout=10,
    )
    assert (result.returncode == 0) == (case == "valid"), result.stderr
    if case == "requirements":
        assert "Wrong requirements.txt digest" in result.stderr
    elif case in {"missing", "extra", "empty"}:
        count = len(list(wheel.parent.glob("*.whl")))
        assert f"Expected {len(pins)} wheels, found {count}." in result.stderr
