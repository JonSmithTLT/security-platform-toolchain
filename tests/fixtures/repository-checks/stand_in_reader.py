"""A reader of C for the tests of the text check, in place of the real one. It knows only comments, #include and plain strings."""

import re

import text_form

TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|(?m:^#include[^\n]*)|(?:(\w+)\()?("(?:[^"\\\n]|\\.)*"(?:\s*"(?:[^"\\\n]|\\.)*")*)', re.DOTALL)
ESCAPES = {"n": "\n", "t": "\t"}


def read(source, name):
    source = source.decode("utf-8")
    if "RAISE" in source:
        raise RecursionError
    texts = []
    for found in TOKEN.finditer(source):
        said, start = found[0], found.start(2) if found[2] else found.start()
        kind = "string" if found[2] else "import" if said.startswith("#") else "comment"
        text = "".join(re.findall(r'"((?:[^"\\\n]|\\.)*)"', found[2])) if found[2] else said
        text = re.sub(r"\\(ud800|.)", lambda part: "\ud800" if part[1] == "ud800" else ESCAPES.get(part[1], part[1]), text)
        line = source.count("\n", 0, start) + 1
        texts.append(text_form.Text(line, line + source.count("\n", start, found.end()), "c", kind if text.strip() else "empty", found[1], text))
    return text_form.Reading(texts, "BROKEN" not in source)
