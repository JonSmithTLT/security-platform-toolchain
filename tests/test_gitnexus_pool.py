"""Exercise both generated pool branches without installing the provider."""

import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

import pytest


PATCH = runpy.run_path(str(Path(__file__).resolve().parents[1] / "images/gitnexus/scripts/patch_pool.py"))
INSTALL = "await available[0].query('INSTALL VECTOR');"
LOAD = "await available[0].query('LOAD EXTENSION VECTOR');"
PAIR = f"{INSTALL}\n{LOAD}\n"


@pytest.mark.parametrize("source", ["", PAIR, PAIR * 3, PAIR * 2 + "await db.query('install vector');"])
def test_patch_refuses_unexpected_install_sites(source):
    with pytest.raises(ValueError):
        PATCH["patch"](source)


def test_both_pool_paths_guard_only_install():
    changed = PATCH["patch"](PAIR * 2)
    assert changed.count(PATCH["GUARDED"]) == 2
    assert changed.count(LOAD) == 2
    with pytest.raises(ValueError):
        PATCH["patch"](changed)


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node for JS behavior check")
@pytest.mark.parametrize("flag", [None, "GITNEXUS_OFFLINE", "SPT_OFFLINE"])
def test_pool_queries(flag):
    changed = PATCH["patch"](PAIR * 2)
    body = """
const calls = [];
const available = [{query: (statement) => calls.push(statement)}];
""" + changed + "console.log(JSON.stringify(calls));"
    env = {"PATH": os.environ["PATH"]}
    if flag:
        env[flag] = "1"
    result = subprocess.run(["node", "--input-type=module", "-e", body], env=env, capture_output=True,
                            check=True, timeout=15)
    expected = ["LOAD EXTENSION VECTOR"] if flag else ["INSTALL VECTOR", "LOAD EXTENSION VECTOR"]
    assert json.loads(result.stdout) == expected * 2
