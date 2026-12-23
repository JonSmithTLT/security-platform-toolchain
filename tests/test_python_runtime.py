"""Keep each Python image and its wheels on the same CPython minor."""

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
# The wheelhouse, the connected runtime built from it, and the offline parent with the delivered wheels.
PYTHON_MINOR = "3.12"
STAGE = "py" + PYTHON_MINOR.replace(".", "")
RUNTIME = "images/python-runtime/Dockerfile"
OFFLINE = "images/python-runtime/Dockerfile.offline"
CARRIER = f"images/python-wheelhouse-{STAGE}/Dockerfile"
FETCH = "data-bundles/fetch/fetch-python-wheels.sh"
SMOKE = "examples/python-wheelhouse-smoke/run-python-wheelhouse-smoke.sh"


def commands(path):
    source = (ROOT / path).read_text(encoding="utf-8").replace("\\\n", "")
    return [
        " ".join(line.split())
        for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def test_one_pinned_interpreter_for_fetch_and_smoke():
    images = [m[1] for line in commands(CARRIER) if (m := re.match(rf"FROM (\S+) AS {STAGE}$", line))]
    assert len(images) == 1 and re.fullmatch(
        rf"python:{re.escape(PYTHON_MINOR)}-slim@sha256:[a-f0-9]{{64}}", images[0])
    for path in (FETCH, SMOKE):
        # Both scripts read the image from the recipe, so an update of its digest reaches both.
        lines = commands(path)
        source, = [line for line in lines if line.startswith("PYTHON_IMAGE=")]
        assert f'$NF == "{STAGE}"' in source and f"/{CARRIER}" in source
        assert "python:" not in " ".join(line for line in lines if "docker run" in line)
        assert len([line for line in lines if "docker run" in line and '"${PYTHON_IMAGE}"' in line]) == 1


def test_connected_runtime_inputs():
    runtime = commands(RUNTIME)
    assert any(
        re.fullmatch(rf"ARG WHEELHOUSE_IMAGE=\S*/spt-python-wheelhouse-{STAGE}:\S+", line)
        for line in runtime
    )
    assert "FROM ${WHEELHOUSE_IMAGE} AS wheelhouse" in runtime
    # The interpreter is Rocky's own, from the tools base, and the packages have an environment that -I finds.
    assert any(re.fullmatch(r"ARG BASE_IMAGE=\S*/spt-tools-base:\S+", line) for line in runtime)
    assert [line for line in runtime if line.startswith("FROM ")] == [
        "FROM ${WHEELHOUSE_IMAGE} AS wheelhouse", "FROM ${BASE_IMAGE}"]
    assert "ENV VIRTUAL_ENV=/opt/spt/python PATH=/opt/spt/python/bin:$PATH" in runtime
    assert f"COPY --from=wheelhouse /wheelhouse/{STAGE}/core-python/ /tmp/spt-wheels/" in runtime
    assert f"COPY --from=wheelhouse /requirements/{STAGE}/core-python.lock /tmp/spt-wheels/" in runtime
    carrier = commands(CARRIER)
    assert [line for line in carrier if line.startswith("COPY ")] == [
        f"COPY data-bundles/sources/python-wheels/{STAGE}/ /wheelhouse/{STAGE}/",
        f"COPY requirements/{STAGE}/ /requirements/{STAGE}/",
    ]


def test_connected_build_default():
    makefile = commands("Makefile")
    assert f"WHEELHOUSE_IMAGE ?= $(REGISTRY)/spt-python-wheelhouse-{STAGE}:$(TAG)" in makefile
    assert any(
        "--build-arg WHEELHOUSE_IMAGE=$(WHEELHOUSE_IMAGE)" in line
        and "--build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE)" in line
        and "-f images/python-runtime/Dockerfile" in line
        for line in makefile
    )


def test_offline_runtime_uses_preloaded_parents_and_no_final_wheel_layer():
    recipe = commands(OFFLINE)
    assert not re.search(r"^#\s*syntax\s*=", (ROOT / OFFLINE).read_text(), re.MULTILINE)
    assert [line for line in recipe if line.startswith(("ARG ", "FROM "))] == [
        "ARG BASE_IMAGE",
        "FROM scratch AS wheels",
        "FROM ${BASE_IMAGE}",
        "ARG PROFILE_SHA256",
    ]
    scratch = recipe.index("FROM scratch AS wheels")
    assert recipe[scratch + 1] == "COPY profile/ /profile/"
    # The interpreter is the base's own. Nothing else is copied in.
    assert not [line for line in recipe[scratch + 2:] if line.startswith(("COPY ", "ADD "))]
    install, check = [line for line in recipe if line.startswith("RUN ")]
    # Rocky's Python does not look in /usr/local with -I, so the packages have an environment of their own.
    environment = next(line for line in recipe if line.startswith("ENV "))
    folder = re.search(r"VIRTUAL_ENV=(\S+)", environment)[1]
    assert f"PATH={folder}/bin:$PATH" in environment
    assert install.index('-m venv "$VIRTUAL_ENV"') < install.index("-m pip ")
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
    for name in commands("requirements/py312/core-python.in"):
        name = name.split("==")[0]
        assert aliases.get(name, name.replace("-", "_")) in imports
    assert "USING fts5(" in check


@pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux image's sh, jq and coreutils interface")
@pytest.mark.parametrize("case", [
    "valid", "wrong-profile", "wrong-target", "wrong-digest", "requirements", "wheel", "missing", "extra", "empty",
])
def test_offline_runtime_integrity_before_install(tmp_path, case):
    # Exercise only the read-only checks in the Dockerfile, with metadata-only wheels.
    recipe = (ROOT / OFFLINE).read_text(encoding="utf-8").replace("\\\n", "")
    checks, marker, _ = recipe.split("cd /tmp/spt-profile;", 1)[1].partition("python3 -I -B -c ")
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
        data["target"] = data["target"].replace("cp312", "cp311")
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


def test_symbolic_is_built_on_the_runtime_everywhere():
    recipe = commands("images/symbolic/Dockerfile")
    assert re.fullmatch(r"ARG BASE_IMAGE=\S*/spt-python-runtime:\S+", recipe[0])
    assert any("--build-arg BASE_IMAGE=$(PYTHON_RUNTIME_IMAGE)" in line and "-f images/symbolic/Dockerfile" in line
               for line in commands("Makefile"))
    service = (ROOT / "docker-compose.yml").read_text(encoding="utf-8").partition("\n  symbolic:\n")[2]
    assert "/spt-python-runtime:" in re.search(r"^ +BASE_IMAGE: (\S+)$", service, re.M)[1]
