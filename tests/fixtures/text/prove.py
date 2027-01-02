#!/usr/bin/env python3
"""Hold the right answers of the planted files against what each language makes of them.

    python3.12 tests/fixtures/text/prove.py [FOLDER]

Needs GCC, G++, Node 22 and Bash. FOLDER is an installed npm package `typescript`. Without it, the page in React is not proved.
SPT has no part in this.
"""

import html.parser
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from expected import NOT_PRINTED, PRINTED_JOINED, TEXTS, rows


HERE = Path(__file__).resolve().parent
TYPESCRIPT = """
const ts = require(process.argv[1]);
const fs = require("node:fs");
const options = { jsx: "react", jsxFactory: "h", jsxFragmentFactory: "Fragment", target: "es2022", module: "esnext" };
fs.writeFileSync(process.argv[3], ts.transpileModule(fs.readFileSync(process.argv[2], "utf8"), { compilerOptions: options }).outputText);
"""


def run(*command):
    done = subprocess.run(command, cwd=HERE / "source", env={**os.environ, "RUN": str(HERE / "run"), "PYTHONPATH": str(HERE / "run"),
                          "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode(errors="replace")
    return done.stdout


def texts(printed):
    """What was printed, without what has no text but a value."""
    found = [part.decode("utf-8", "backslashreplace") for part in printed.split(b"\x1e")]
    return {part for part in found if part.replace("{}", "").strip()}


def compiled(compiler, name, work):
    found = set()
    for side in "01":
        run(compiler, "-I", HERE / "run", f"-DSIDE={side}", '-DWEIGHT="{}"', "-w", "-o", work / "program", name)
        found |= texts(run(work / "program"))
    return found


class Page(html.parser.HTMLParser):
    """Text and attributes of a page, with the white space that a browser shows. A tag ends a text, and a comment does not."""

    def __init__(self):
        super().__init__()
        self.found, self.tag, self.text = set(), "", ""

    def handle_starttag(self, tag, attrs):
        self.flush()
        self.tag = tag
        self.found |= {value for _, value in attrs if value}

    def handle_endtag(self, tag):
        self.flush()
        self.tag = ""

    def handle_data(self, data):
        self.text += data

    def flush(self):
        if self.tag in ("pre", "textarea"):
            self.found.add(self.text.removeprefix("\n"))
        elif self.tag not in ("script", "style"):
            self.found.add(re.sub(r"\s+", " ", self.text).strip())
        self.text = ""


def page(name):
    reader = Page()
    reader.feed((HERE / "source" / name).read_text(encoding="utf-8"))
    return reader.found - {""}


def react(name, work, typescript):
    # Beside the source, because it imports from ../run
    with tempfile.NamedTemporaryFile(dir=HERE / "source", suffix=".mjs") as built:
        run("node", "-e", TYPESCRIPT, Path(typescript).resolve(), name, built.name)
        return texts(run("node", built.name))


def made(name, work, typescript=None):
    """The texts that the language makes of a planted file."""
    if name == "page.html":
        return page(name)
    if name in ("forms.c", "forms.cpp"):
        return compiled("gcc" if name == "forms.c" else "g++", name, work)
    if name == "Page.tsx":
        return react(name, work, typescript)
    command = {"by-first-line": ["bash"], "forms.py": [sys.executable], "forms.js": ["node"], "forms.ts": ["node", "--experimental-strip-types"], "forms.sh": ["bash"]}
    return texts(run(*command[name], name))


def difference(name, work, typescript=None):
    """What only the list has or only the run printed."""
    return (made(name, work, typescript) - PRINTED_JOINED.get(name, set())) ^ ({row[2] for row in TEXTS[name]} - NOT_PRINTED[name])


def misplaced(name):
    """The rows whose first and last word are not on the first and last line that they name."""
    lines = (HERE / "source" / name).read_text(encoding="utf-8").split("\n")
    wrong = []
    for first, last, _, _, _, text in rows(name):
        words = re.findall(r"[a-z]{2,}", text)
        if not words or text == "abc":
            continue
        # The quote that ends a text can stand alone, and the text ends before it.
        if words[0] not in lines[first - 1] or words[-1] not in "".join(lines[last - (3 if text.endswith("\n") else 1):last]):
            wrong.append((first, last, text))
    return wrong


def main():
    typescript = sys.argv[1] if len(sys.argv) > 1 else None
    wrong = 0
    for name in TEXTS:
        if name == "Page.tsx" and not typescript:
            print(f"{name}: not proved, because no typescript was named")
            continue
        with tempfile.TemporaryDirectory() as work:
            other = difference(name, Path(work), typescript)
        wrong += bool(other or misplaced(name))
        print(f"{name}: " + (f"WRONG: {sorted(other)} {misplaced(name)}" if other or misplaced(name) else
              f"{len({row[2] for row in TEXTS[name]} - NOT_PRINTED[name])} texts proved"))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
