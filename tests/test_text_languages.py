"""Each reader of a language hands over every text of its planted file: the right words on the right lines, and nothing else.

The right answers are in fixtures/text/expected.py, and the languages themselves prove them. A reader that is not built yet is
skipped, and the check of the scanners image, containers/qualify_text.py, skips nothing.
"""

from collections import Counter
import importlib
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "commands"), str(ROOT / "tests/fixtures/text")]
import expected  # noqa: E402

READERS = {"forms.c": "text_c", "forms.cpp": "text_c", "forms.py": "text_python", "forms.js": "text_web", "forms.ts": "text_web",
           "Page.tsx": "text_web", "page.html": "text_html", "forms.sh": "text_shell", "by-first-line": "text_shell"}
# Lines that no parser can follow to their end, with one string in them
DAMAGE = {
    ".c": 'DEPOT_EXPORT(int)\nvoid broken( { if (x { say("in the damage"); }\n#if DEPOT\n',
    ".cpp": 'DEPOT_EXPORT(int)\nvoid broken( { if (x { say("in the damage"); }\n#if DEPOT\n',
    ".py": 'print "in the damage"\ndef broken(:\n',
    ".js": 'function broken( { say("in the damage"; }\n',
    ".ts": 'function broken( { say("in the damage"; }\n',
    ".tsx": 'function broken( { say("in the damage"; }\n',
    ".html": '<p title="in the damage"><b',
    ".sh": 'if say "in the damage"; then\n',
    "": 'if say "in the damage"; then\n',
}
def read(name, source):
    try:
        reader = importlib.import_module(READERS[name])
    except ModuleNotFoundError as missing:
        if missing.name in (READERS[name], "tree_sitter") or str(missing.name).startswith("tree_sitter_"):
            pytest.skip(f"{missing.name} is not here")
        raise
    return reader.read(source, name)


def planted(name):
    return (ROOT / "tests/fixtures/text/source" / name).read_bytes()


def rows(reading):
    """What a list of texts has: not the comments, and not what is only counted."""
    return [(text.line, text.end_line, text.language, text.kind, text.used_in, text.text) for text in reading.texts
            if text.kind in ("string", "docstring", "page text", "attribute")]


def compare(found, wanted):
    """Exactly these rows in this order. What is wrong is shown from its first row on."""
    for number, row in enumerate(wanted):
        assert number < len(found), f"nothing for {row}"
        assert expected.same(found[number], row), f"{found[number]} and not {row}"
    assert found[len(wanted):] == []


@pytest.mark.parametrize("name", READERS)
def test_every_text_is_found_as_a_person_reads_it(name):
    reading = read(name, planted(name))
    compare(rows(reading), list(expected.rows(name)))
    assert reading.clean


@pytest.mark.parametrize("name", READERS)
def test_a_file_with_a_mistake_in_it_loses_no_text(name):
    source = planted(name)
    reading = read(name, source + DAMAGE[Path(name).suffix].encode())
    line = source.count(b"\n") + 1
    damaged = [row for row in rows(reading) if row[0] >= line]
    compare([row for row in rows(reading) if row[0] < line], list(expected.rows(name)))
    assert [row[5] for row in damaged] == ["in the damage"]
    assert not reading.clean


@pytest.mark.parametrize("name", expected.COUNTED)
def test_what_no_list_has_is_handed_over_to_be_counted(name):
    found = Counter(text.kind for text in read(name, planted(name)).texts)
    assert {kind: found[kind] for kind in expected.COUNTED[name]} == expected.COUNTED[name]


@pytest.mark.parametrize("name", READERS)
def test_an_empty_file_has_no_text(name):
    assert rows(read(name, b"")) == []
