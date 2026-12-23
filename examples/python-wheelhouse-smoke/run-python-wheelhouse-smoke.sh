#!/usr/bin/env bash
# Offline install smoke for the approved CPython 3.12 wheels.
# For each group it creates a fresh environment in the Rocky Linux 8 tools base,
# installs the group without a network and imports its packages.
# Every group must pass. A probe may skip a package only if the container has no
# system library for it, and then the output names that library.

set -euo pipefail
umask 0000

REGISTRY="${1:-${REGISTRY:-registry.internal/security-platform}}"
TAG="${2:-${TAG:-latest}}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/artifacts/python-wheelhouse-smoke"
IMAGE="${REGISTRY}/spt-tools-base:${TAG}"
DATA_DIR="${3:-${DATA_DIR:-data-bundles/sources}}"
[[ "${DATA_DIR}" == /* ]] || DATA_DIR="${ROOT_DIR}/${DATA_DIR}"
WHEELS="${DATA_DIR}/python-wheels/py312"

fail() { printf 'python-wheelhouse-smoke failed: %s\n' "$*" >&2; exit 1; }
pass() { printf '[PASS] %s\n' "$*"; }

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

# Install one group and run its probe inside the tools base, without a network.
run_group_smoke() {
    local group="$1"
    local lock_file="${ROOT_DIR}/requirements/py312/${group}.lock"
    local wheel_dir="${WHEELS}/${group}"

    printf '  -- %s\n' "${group}"
    if [[ ! -f "${lock_file}" ]]; then
        printf 'lock file not found at %s\n' "${lock_file}" >&2
        return 1
    fi
    generate_probe "${group}" > "${OUT_DIR}/probe.py" || return 1

    # As the user who runs this, who can read the wheels even when nobody else can.
    docker run --rm --network none --user "$(id -u):$(id -g)" --env HOME=/tmp \
        -v "${wheel_dir}:/wheels:ro" \
        -v "${lock_file}:/lock.txt:ro" \
        -v "${OUT_DIR}/probe.py:/probe.py:ro" \
        "${IMAGE}" \
        bash -c "
            set -euo pipefail
            python3.12 -m venv /tmp/venv
            /tmp/venv/bin/pip install --quiet --no-index --find-links /wheels/ -r /lock.txt
            /tmp/venv/bin/python3 /probe.py
        " || return 1
    pass "${group}"
}

generate_probe() {
    local group="$1"
    cat <<'PY'
import importlib


def needs_library(module, *libraries):
    """Import a package that loads system libraries. Only one of them missing is a skip."""
    try:
        return importlib.import_module(module)
    except (ImportError, OSError) as error:
        missing = [name for name in libraries if name in str(error)]
        if not missing:
            raise
        print(f"[SKIP] {module}: this container has no system library {missing[0]}")


PY
    case "${group}" in
    core-python)
        cat <<'PY'
import jsonschema, yaml, requests, urllib3, certifi, click, typer, rich
import dotenv, packaging, tenacity, attr, dateutil, jinja2, tabulate, structlog, tomli
print('core-python imports OK')
PY
        ;;
    api-future-fastapi)
        cat <<'PY'
import fastapi, starlette, uvicorn, pydantic, pydantic_core, pydantic_settings
import httpx, httpcore, sse_starlette, anyio, sniffio, h11
from fastapi import FastAPI
app = FastAPI()
print('api-future-fastapi imports OK')
PY
        ;;
    normalizers-reporting)
        cat <<'PY'
from lxml import etree
import bs4, markdown, pygments, defusedxml, xmltodict, junitparser
import sarif_om, cyclonedx, packageurl, spdx_tools, cvss
print('normalizers-reporting imports OK')
PY
        ;;
    testing-dev)
        cat <<'PY'
import pytest, pytest_cov, hypothesis, coverage, ruff, mypy
import responses, freezegun
print('testing-dev imports OK')
PY
        ;;
    data-ingest-light)
        cat <<'PY'
import sqlalchemy, alembic, sqlite_utils, networkx
print('data-ingest-light imports OK')
PY
        ;;
    rag-light)
        cat <<'PY'
import rank_bm25, tiktoken, networkx
print('rag-light imports OK')
PY
        ;;
    security-research-python)
        cat <<'PY'
from cryptography.fernet import Fernet
from elftools.elf.elffile import ELFFile
import pefile, capstone
import yara
yara.compile(source='rule t { condition: false }')
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
magic = needs_library('magic', 'libmagic')
if magic:
    magic.from_buffer(b'\x7fELF')
print('security-research-python imports OK')
PY
        ;;
    data-science-optional)
        cat <<'PY'
import numpy as np, scipy, sklearn, pandas as pd, pyarrow as pa
np.zeros(3)
pa.array([1, 2, 3])
print('data-science-optional imports OK')
PY
        ;;
    dependency-audit)
        cat <<'PY'
import piptools, pipdeptree, pip_audit, cyclonedx, packageurl, spdx_tools
import license_expression, build, wheel, setuptools, virtualenv, distlib, platformdirs
import importlib_metadata, importlib_resources
print('dependency-audit imports OK')
PY
        ;;
    failure-log-analysis)
        cat <<'PY'
import structlog, loguru, pythonjsonlogger, coloredlogs, deepdiff, jsonpath_ng, rapidfuzz, regex, dateparser
from ruamel.yaml import YAML
import tomli_w
YAML().load('a: 1')
print('failure-log-analysis imports OK')
PY
        ;;
    fuzzing-optional)
        cat <<'PY'
import atheris, hypothesis, pytest_randomly, pytest_repeat, faker
print('fuzzing-optional imports OK')
PY
        ;;
    large-artifact-compression)
        cat <<'PY'
import duckdb, zstandard, lz4.frame, polars, ijson, ujson, msgpack, cbor2
duckdb.connect(':memory:').execute('select 1').fetchall()
print('large-artifact-compression imports OK')
PY
        ;;
    ml-runtime-light)
        cat <<'PY'
import onnxruntime as ort
ort.get_available_providers()
print('ml-runtime-light imports OK')
PY
        ;;
    network-os-evidence)
        cat <<'PY'
import psutil, pyroute2, netaddr, dns.resolver, scapy.all, dpkt, zmq, ldap3, paho.mqtt.client, pcapng, puremagic
import pyshark  # It needs tshark for useful runtime work, but not for the import.
psutil.cpu_count()
print('network-os-evidence imports OK')
PY
        ;;
    networking-protocol)
        cat <<'PY'
import requests, httpx, aiohttp, websockets, dns.resolver, paramiko, serial
import scapy.all as scapy, dpkt, construct, kaitaistruct, google.protobuf, grpc
from construct import Byte, Struct
from h2.connection import H2Connection
Struct('kind' / Byte).build({'kind': 1})
H2Connection()
print('networking-protocol imports OK')
PY
        ;;
    security-parsers)
        cat <<'PY'
from lxml import etree
import bs4, olefile, msoffcrypto, pdfminer, pypdf, docx, pptx
import openpyxl, xlsxwriter, defusedxml, xmltodict, ijson, ujson, msgpack, cbor2
import construct, bitstruct, filetype
from construct import Byte, Struct
magic = needs_library('magic', 'libmagic')
if magic:
    magic.from_buffer(b'\x7fELF')
Struct('kind' / Byte).build({'kind': 1})
bitstruct.pack('u1u3', 1, 2)
print('security-parsers imports OK')
PY
        ;;
    profiling-debugging)
        cat <<'PY'
import yappi, memory_profiler, objgraph, psutil, pyinstrument, line_profiler
psutil.cpu_count()
print('profiling-debugging imports OK')
PY
        ;;
    system-automation)
        cat <<'PY'
import click, typer, rich, shellingham, sh, plumbum, invoke, fabric, pexpect, psutil
import distro, humanfriendly, colorama, platformdirs, filelock, subprocess_tee
import python_on_whales, crontab, schedule
from plumbum import local
local['python3']('--version')
psutil.cpu_count()
print('system-automation imports OK')
PY
        ;;
    static-analysis-python)
        cat <<'PY'
import ruff, mypy, bandit, pylint, flake8
print('static-analysis-python imports OK')
PY
        ;;
    testing-evidence)
        cat <<'PY'
import pytest, pytest_jsonreport, pytest_metadata, pytest_html, testfixtures, junitparser, pytest_randomly, pytest_repeat
print('testing-evidence imports OK')
PY
        ;;
    testing-extended)
        cat <<'PY'
import pytest, xdist, requests_mock, responses, respx, factory, faker, freezegun, vcr, docker, testcontainers
print('testing-extended imports OK')
PY
        ;;
    ci-integration)
        cat <<'PY'
import tenacity, backoff, tqdm, requests, httpx, aiohttp, dotenv, keyring
print('ci-integration imports OK')
PY
        ;;
    packaging-build)
        cat <<'PY'
import build, piptools, twine, hatchling, poetry.core, setuptools_scm, auditwheel, check_wheel_contents
print('packaging-build imports OK')
PY
        ;;
    reporting-extended)
        cat <<'PY'
from lxml import etree
import jinja2, markdown, pygments, rich, tabulate, bs4, docx, pptx, openpyxl, xlsxwriter, pypdf
import reportlab
needs_library('weasyprint', 'libgobject-2.0', 'libpango-1.0')
print('reporting-extended imports OK')
PY
        ;;
    heavy-security-optional)
        cat <<'PY'
from Crypto.Cipher import AES
import bcrypt, jwt, OpenSSL, capstone, unicorn, elftools, pefile, lief, yara, z3, pwn
yara.compile(source='rule t { condition: false }')
capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print('heavy-security-optional imports OK')
PY
        ;;
    *)
        printf 'no import probe for %s; add one to this script\n' "${group}" >&2
        return 1
        ;;
    esac
}

printf '==> Running offline install smoke tests\n'

# The checksum file of this checkout names every wheel with its SHA-256. The folder may hold no other file.
bash "${ROOT_DIR}/data-bundles/fetch/fetch-python-wheels.sh" --check "${WHEELS}" \
    || fail "${WHEELS} does not hold exactly the wheels in requirements/py312-wheels.sha256"
pass "SHA256SUMS verified"
docker image inspect "${IMAGE}" >/dev/null 2>&1 || fail "${IMAGE} is not here. Run make tools-base, or load it."

# Run every group, so that one run names every failure.
mapfile -t groups < <(cut -c67- "${ROOT_DIR}/requirements/py312-wheels.sha256" | cut -d/ -f1 | sort -u)
(( ${#groups[@]} > 0 )) || fail "requirements/py312-wheels.sha256 names no group"
failed=()
for group in "${groups[@]}"; do
    run_group_smoke "${group}" || { printf '[FAIL] %s\n' "${group}" >&2; failed+=("${group}"); }
done
(( ${#failed[@]} == 0 )) || fail "${#failed[@]} of ${#groups[@]} groups: ${failed[*]}"

printf '\n==> Python wheel smoke passed: %s groups, %s\n' "${#groups[@]}" "${OUT_DIR}"
