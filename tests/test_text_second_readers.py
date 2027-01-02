"""The second readers of the scanners' check read the planted files right, so what they say of a real project can be believed.

What is not installed is skipped. FIXTURE_TYPESCRIPT names an installed npm package `typescript`, and FIXTURE_SHFMT the program.
"""

import os
from pathlib import Path
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "fixtures/text/source"
sys.path[:0] = [str(ROOT / "fixtures/text"), str(ROOT / "containers")]
import expected  # noqa: E402
import text_readers  # noqa: E402

TYPESCRIPT, SHFMT = os.environ.get("FIXTURE_TYPESCRIPT"), os.environ.get("FIXTURE_SHFMT")
NEEDS = {"c": shutil.which("clang"), "python": True, "web": TYPESCRIPT, "html": TYPESCRIPT, "shell": SHFMT}


def texts_of(root, name, work):
    if not NEEDS[text_readers.language_of(root, name)]:
        pytest.skip("its second reader is not installed")
    return text_readers.read(root, [name], work, typescript=TYPESCRIPT, shfmt=SHFMT)


def planted(folder, name, source):
    (folder / name).write_text(source, encoding="utf-8")
    work = folder / "work"
    work.mkdir()
    return folder, name, work


@pytest.mark.parametrize("name", expected.TEXTS)
def test_a_second_reader_finds_the_same(name, tmp_path):
    found, unread = texts_of(SOURCE, name, tmp_path)
    right = [{"file": name, "line": line, "end_line": end, "text": text} for line, end, _, _, _, text in expected.rows(name)]
    assert (unread, text_readers.compare(found, right)) == ([], ([], []))
    for number, row in enumerate(right):  # It notices each mistake in each text
        others = right[:number] + right[number + 1:]
        assert len(text_readers.compare(found, others)[0]) == 1, f"nobody misses {row}"
        assert text_readers.compare(found, [*right, row])[1] == [row]
        changes = [{"text": row["text"] + "x"}, {"text": row["text"][1:]}, {"text": row["text"] + "{}"}, {"text": "{} " + row["text"]}, {"text": row["text"] * 2},
                   {"line": row["line"] + 99, "end_line": row["end_line"] + 99}, {"line": 1, "end_line": 999}]
        if "{}" in row["text"]:
            changes.append({"text": row["text"].replace("{}", "", 1)})
        for change in changes:
            missed, unknown = text_readers.compare(found, [*others, {**row, **change}])
            assert len(missed) == 1 and unknown == [{**row, **change}], change
    everything = {"file": name, "line": 1, "end_line": 999, "text": "".join(row["text"] for row in right)}
    if len(right) > 1:
        assert len(text_readers.compare(found, [everything])[0]) == len(right)


@pytest.mark.parametrize(("name", "source"), [
    ("broken.py", 'say("here"\n'), ("long.py", "x = " + " + ".join(['"a"'] * 30000)), ("broken.sh", 'if say "here"; then\n'), ("broken.js", 'say("here";\n'),
    ("broken.tsx", "const a = <p>here;\n"), ("broken.c", 'char *a = "here;\n'), ("broken.html", '<p>text</p><p title="here')])
def test_a_file_that_a_second_reader_can_not_read_is_named(name, source, tmp_path):
    assert texts_of(*planted(tmp_path, name, source)) == ([], [name])


@pytest.mark.parametrize(("name", "source", "right"), [
    ("a.c", 'f("one", "two"); g("three"); char *s = "four"\n "five";\n#define A "six"\n"seven";', ["one", "two", "three", "fourfive", "six", "seven"]),
    ("a.c", 'x = L"\\x20ac" u8"\\xe2\\x82\\xac"; f(A "b" C); f("a" M("in") "b"); return "c";\n#define P(x) "p" #x\n', ["€€", "{}b{}", "in", "a{}b", "c", "p{}"]),
    ("a.c", '#include_next "a.h"\n#if __has_include("b.h")\n#error "no" text\n#endif\nextern "C" int a;\n', []),
    ("a.py", 'x = "a" + b + ("c" "d") + str(1)\ny = a + b + f"{x:>{w["k"]}} e"\nz = a + b\n', ["a{}cd{}", "{}{}{} e", "k"]),
    ("a.py", '# -*- coding: latin-1 -*-\nx = "ß"\n', ["ß"]),
    ("a.js", '"use strict";\nfunction f() { "use strict"; }\nf("a" + b + ("c" + `d${"e" + 1}`), "f");\nconst r = require("g");\n', ["a{}cd{}", "e{}", "f", "g"]),
    ("a.tsx", 'const a = <p title="t">a &amp; b {c}<b>d</b> {"&amp;"}</p>;\n', ["t", "a & b {}", "d", "&amp;"]),
    ("a.html", '<script type="">say("a")</script><script type="Text/JavaScript">say("b")</script><script type="x/y">say("c")</script><p>d <i>e</i></p>', ["Text/JavaScript", "x/y", "a", "b", "d", "e"]),
    ("a.sh", "a=\"b $c\"'d'; say e\"f\" > \"g$1\"\ncat <<E\n$x\n h \\$i\nE\n", ["b {}d", "ef", "g{}", "{}\n h $i\n"]),
])
def test_what_is_one_text_and_what_is_none(name, source, right, tmp_path):
    found, unread = texts_of(*planted(tmp_path, name, source))
    assert (sorted(one.text.strip(" ") for one in found), unread) == (sorted(right), [])


def test_bytes_that_are_not_utf_8_are_windows_1252():
    assert text_readers.as_text("Straße, é, €".encode("cp1252") + " é ß".encode()) == "Straße, é, € é ß"
