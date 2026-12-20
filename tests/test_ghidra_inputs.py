"""Keep the literal Ghidra build defaults in sync without invoking any build tools."""

import json
import re
from datetime import datetime
from itertools import takewhile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "catalog/versions/ghidra.json"
INPUTS = {
    "ghidra-base": ("GHIDRA_VERSION", "GHIDRA_DATE"),
    "ghidra-mcp": ("GHIDRA_VERSION", "GHIDRA_MCP_REPO", "GHIDRA_MCP_REF"),
}


def unique_fields(pairs):
    fields = dict(pairs)
    assert len(fields) == len(pairs), "duplicate field in Ghidra version record"
    return fields


def read_pins():
    record = json.loads(RECORD.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    assert set(record) == {"schema_version", "build_args", "java_major"}
    assert record["schema_version"] == "1.0.0"
    assert type(record["java_major"]) is int and record["java_major"] > 0
    args = record["build_args"]
    assert set(args) == set().union(*INPUTS.values())
    assert re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", args["GHIDRA_VERSION"])
    assert re.fullmatch(r"[0-9]{8}", args["GHIDRA_DATE"])
    datetime.strptime(args["GHIDRA_DATE"], "%Y%m%d")
    assert re.fullmatch(r"https://[^/\s]+/\S+", args["GHIDRA_MCP_REPO"])
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", args["GHIDRA_MCP_REF"])
    return args, record["java_major"]


def children(lines, key):
    # Match only the current two-space, block-style Compose declarations.
    header = f"{key}:"
    assert lines.count(header) == 1, f"expected one Compose block for {key}"
    rest = lines[lines.index(header) + 1:]
    return [line[2:] for line in takewhile(lambda line: line.startswith("  "), rest)]


def check_inputs(files):
    defaults, major = read_pins()
    make = files["Makefile"]
    for name, value in defaults.items():
        lines = re.findall(rf"^[ \t]*{name}\b.*", make, re.MULTILINE)
        assert len(lines) == 1 and re.fullmatch(
            rf"{name}\s*\?=\s*{re.escape(value)}", lines[0].strip()
        ), f"Makefile default for {name}"

    archive = (
        "ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/"
        "Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip"
    )
    base = files["images/ghidra-base/Dockerfile"]
    assert re.findall(r"^ARG GHIDRA_URL=.*", base, re.MULTILINE) == [archive], "Ghidra archive URL"

    mcp = files["images/ghidra-mcp/Dockerfile"]
    env = re.findall(r"^ENV (.*)", mcp.replace("\\\n", " "), re.MULTILINE)
    refs = [word for line in env for word in line.split() if word.startswith("GHIDRA_MCP_REF=")]
    assert refs == ["GHIDRA_MCP_REF=${GHIDRA_MCP_REF}"], "MCP revision forwarding"
    assert 'git remote add origin "${GHIDRA_MCP_REPO}"' in mcp, "MCP repository forwarding"
    assert 'git fetch --depth 1 origin "${GHIDRA_MCP_REF}"' in mcp, "MCP fetch revision"

    compose = [line.rstrip() for line in files["docker-compose.yml"].splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    services = children(compose, "services")
    for image, names in INPUTS.items():
        path = f"images/{image}/Dockerfile"
        dockerfile = files[path]
        recipes = [line for line in make.splitlines()
                   if line.startswith("\t$(DOCKER_BUILD) ") and f"-f {path} " in line]
        assert len(recipes) == 1, f"Makefile recipe for {image}"
        build = children(children(services, image), "build")
        assert f"dockerfile: {path}" in build, f"Compose recipe for {image}"
        args = children(build, "args")
        for name in names:
            value = defaults[name]
            forwarded = re.findall(rf"--build-arg[ =]{name}=(\S+)", recipes[0])
            assert forwarded == [f"$({name})"], f"Makefile {image} argument {name}"
            declarations = [line for line in args if line.startswith(f"{name}:")]
            assert declarations == [f"{name}: ${{{name}:-{value}}}"], f"Compose {image} {name}"
            values = re.findall(rf"^[ \t]*ARG[ \t]+{name}\b(.*)$", dockerfile, re.MULTILINE)
            assert values == [f"={value}"], f"{path} {name}"

        packages = re.findall(r"^[ \t]+openjdk-([0-9]+)-\S+", dockerfile, re.MULTILINE)
        assert packages == [str(major)], f"{path} Java major"


@pytest.fixture
def sources():
    paths = ["Makefile", "docker-compose.yml", *(f"images/{name}/Dockerfile" for name in INPUTS)]
    return {path: (ROOT / path).read_text(encoding="utf-8") for path in paths}


def test_ghidra_build_inputs(sources):
    check_inputs(sources)


@pytest.mark.parametrize(("path", "pattern", "replacement", "message"), [
    ("Makefile", r"^GHIDRA_DATE .*$", "GHIDRA_DATE ?= 00000000", "default for GHIDRA_DATE"),
    ("Makefile", r"--build-arg GHIDRA_MCP_REF=\S+", "", "argument GHIDRA_MCP_REF"),
    ("Makefile", r"^\t(?=.*-f images/ghidra-mcp/Dockerfile )", "\t# ", "recipe for ghidra-mcp"),
    ("docker-compose.yml", r"^ +GHIDRA_MCP_REPO:.*$", "", "Compose ghidra-mcp GHIDRA_MCP_REPO"),
    ("images/ghidra-base/Dockerfile", r"^ARG GHIDRA_VERSION=.*$", r"\g<0>.1", "GHIDRA_VERSION"),
    ("images/ghidra-base/Dockerfile", r"PUBLIC_\$\{GHIDRA_DATE\}", "PUBLIC_20000101", "archive URL"),
    ("images/ghidra-mcp/Dockerfile", r"openjdk-[0-9]+-", "openjdk-0-", "Java major"),
    ("images/ghidra-mcp/Dockerfile", r"GHIDRA_MCP_REF=\$\{GHIDRA_MCP_REF\}",
     "GHIDRA_MCP_REF=v0.0.0", "MCP revision forwarding"),
    ("images/ghidra-mcp/Dockerfile", r'git fetch --depth 1 origin "\$\{GHIDRA_MCP_REF\}"',
     "git fetch --depth 1 origin v0.0.0", "MCP fetch revision"),
])
def test_rejects_drift(sources, path, pattern, replacement, message):
    sources[path], count = re.subn(pattern, replacement, sources[path], count=1, flags=re.MULTILINE)
    assert count == 1
    with pytest.raises(AssertionError, match=message):
        check_inputs(sources)
