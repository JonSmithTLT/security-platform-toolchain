"""Keep the py311 wheelhouse and its consumers on the same CPython minor."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYTHON_MINOR = "3.11"
ABI = "cp" + PYTHON_MINOR.replace(".", "")
RUNTIME = "images/python-runtime/Dockerfile"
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
