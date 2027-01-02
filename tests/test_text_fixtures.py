"""The right answers for the text of source code are right: the languages themselves say so.

What is not installed is skipped. FIXTURE_TYPESCRIPT names an installed npm package `typescript`, for the page in React.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "fixtures/text"))
import expected  # noqa: E402
import prove  # noqa: E402

TYPESCRIPT = os.environ.get("FIXTURE_TYPESCRIPT")
NEEDS = {"forms.c": "gcc", "forms.cpp": "g++", "forms.py": None, "forms.js": "node", "forms.ts": "node", "Page.tsx": "node",
         "page.html": None, "forms.sh": "bash", "by-first-line": "bash"}


def node_reads_typescript():
    said = subprocess.run(["node", "--version"], capture_output=True, text=True).stdout if shutil.which("node") else "v0"
    return int(said.strip("v\n").split(".")[0]) >= 22


@pytest.mark.parametrize("name", expected.TEXTS)
def test_a_language_prints_what_the_list_says(name, tmp_path):
    if NEEDS[name] and not shutil.which(NEEDS[name]) or NEEDS[name] == "node" and not node_reads_typescript():
        pytest.skip(f"{NEEDS[name]} is not installed, or too old")
    if name == "Page.tsx" and not TYPESCRIPT:
        pytest.skip("FIXTURE_TYPESCRIPT is not set")
    assert prove.difference(name, tmp_path, TYPESCRIPT) == set()


@pytest.mark.parametrize("name", expected.TEXTS)
def test_the_lines_of_the_list_hold_its_texts(name):
    assert prove.misplaced(name) == []


def test_each_row_says_what_it_is():
    for name in expected.TEXTS:
        rows = list(expected.rows(name))
        assert [row[0] for row in rows] == sorted(row[0] for row in rows)
        assert {row[3] for row in rows} <= {"string", "docstring", "page text", "attribute"}
        assert expected.NOT_PRINTED[name] <= {row[5] for row in rows}
