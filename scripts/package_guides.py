#!/usr/bin/env python3
"""Check that the two package guides have a line for every package that an image offers, with its locked version.

What a package is for, a person writes. With --write: write the versions of the lockfiles into the guides first.

Exit status: 0 clean, 1 findings.
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NPM = Path("requirements/frontend")
PYTHON = Path("requirements/py312")
FRONTEND_GUIDE = "docs/tasks/frontend-choose-packages.md"
PYTHON_GUIDE = "docs/tasks/python-packages.md"
# They come with the MCP SDK, and people would miss a line about them.
ALSO = ("pydantic", "httpx")
# A row of a guide: | `name` | version | ...
ROW = re.compile(r"^(\| `([^` ]+)` \| )([^ |]+)(?= \|)", re.MULTILINE)


def packages(root):
    """Each guide, with the packages that need a line there and their locked versions."""
    manifest = json.loads((root / NPM / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((root / NPM / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    names = {**manifest["dependencies"], **manifest["devDependencies"]}
    yield FRONTEND_GUIDE, {name: lock[f"node_modules/{name}"]["version"] for name in names}
    lines = (root / PYTHON / "core-python.in").read_text(encoding="utf-8").splitlines()
    names = [re.match(r"[\w.-]+", line)[0] for line in lines if line.strip() and not line.startswith("#")]
    pins = dict(re.findall(r"^([\w.-]+)==([^\s;]+)", (root / PYTHON / "core-python.lock").read_text(encoding="utf-8"), re.MULTILINE))
    yield PYTHON_GUIDE, {name: pins[name] for name in [*names, *ALSO]}


def check(root):
    for page, versions in packages(root):
        rows = [(name, version) for _, name, version in ROW.findall((root / page).read_text(encoding="utf-8"))]
        count = Counter(name for name, _ in rows)
        for name in versions:
            if count[name] != 1:
                yield f"{page}: {name} is in the image and needs one line that says what it is for, not {count[name]}"
        for name, version in rows:
            if name not in versions:
                yield f"{page}: the image does not offer {name}, so remove its line"
            elif version != versions[name]:
                yield f"{page}: {name} is {versions[name]} now, not {version}. Run {Path(__file__).name} --write"


def write(root):
    for page, versions in packages(root):
        text = (root / page).read_text(encoding="utf-8")
        (root / page).write_text(ROW.sub(lambda row, new=versions: row[1] + new.get(row[2], row[3]), text), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--write", action="store_true", help="write the locked versions into the guides first")
    if parser.parse_args().write:
        write(ROOT)
    problems = list(check(ROOT))
    print("\n".join(problems) or "The package guides have every package, with its version")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
