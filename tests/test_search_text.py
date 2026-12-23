"""Cutting source files and documents into records."""

import pytest

from commands import search_text


def cut(text, path="src/a.c", **options):
    return list(search_text.records(path, text.encode() if isinstance(text, str) else text, **options))


def shown(records):
    return [(row["kind"].removeprefix("source_"), row["name"], row["line"], row["last"]) for row in records]


C = '''/* License text. */
#include <stdio.h>
#ifndef A_H
#define A_H
#define LIMIT 8000   /* most samples */
#define TWICE(x) \\
    ((x) * 2)

/* One station.
 * With its values. */
typedef struct station {
    int offset;            // in millivolts
    unsigned flags:3, more[4];
    void (*done)(int);
} Station;

enum mode { IDLE, BUSY = 0x1f40 };
struct station;
static const char *names[] = { "first name", "sec" "ond" };
int counter = 5, other;
int prototype(int a);

/* Reads it. */
static __attribute__((unused)) int
read_value(struct station *s, int channel)
{
    const char *text = "brace } in \\"text\\"\\n"; /* } */
    char c = '}';
    if (s->offset > LIMIT) { helper(channel, 0x101); }
    return c;
}

EXPORT(int) API_NAME(run)(void) { return 1; }
int old_style(a) int a; { return a; }
'''


def test_c_is_cut_at_its_definitions():
    records = cut(C)
    rows = {(row["kind"].removeprefix("source_"), row["name"]): row for row in records}
    assert ("macro", "LIMIT") in rows and ("macro", "TWICE") in rows and ("macro", "A_H") not in rows
    station = rows["type", "station"]
    assert station["members"] == ["offset", "flags", "more", "done"] and station["text"][0] == "/* One station."
    assert (station["first"], station["line"], station["last"]) == (9, 11, 15)
    assert rows["type", "mode"]["members"] == ["IDLE", "BUSY"] and rows["type", "mode"]["numbers"] == [8000]
    assert rows["variable", "names"]["strings"] == ["first name", "second"] and ("variable", "counter") in rows
    read = rows["function", "read_value"]
    assert (read["first"], read["line"], read["last"]) == (23, 24, 31)
    assert (read["strings"], read["calls"], read["numbers"]) == (['brace } in "text"\n'], ["helper"], [257])
    assert "prototype" in "".join(line for row in records if row["kind"] == "source_text" for line in row["text"])
    assert ("function", "old_style") in rows


def test_every_line_with_text_is_in_a_record():
    lines = C.split("\n")
    found = {number for row in cut(C) for number in range(row["first"], row["last"] + 1)}
    for row in cut(C):
        assert row["text"] == lines[row["first"] - 1:row["last"]]
    assert {number for number, line in enumerate(lines, 1) if any(letter.isalnum() for letter in line)} <= found


@pytest.mark.parametrize("text, expected", [
    ("#if A\nint f(int a) {\n#else\nint f(void) {\n#endif\n  return 1;\n}\nint g(void)\n{\n}\n", ["f", "g"]),
    ("int f(void)\n{\n#if A\n  if (a) {\n#else\n  if (b) {\n#endif\n  }\n}\nint g(void)\n{\n}\n", ["f", "g"]),
    ("namespace a {\nint Box::size() const { return 1; }\n}\nextern \"C\" {\nint g(void) { return 2; }\n}\n", ["size", "g"]),
    ("int f(void) { return '\\''; }\nint g(void) { return 'a'; }\n", ["f", "g"]),
    ("int f(void) { return 1; }\nint f(void) { return 2; }\n", ["f", "f"]),
    ('const char *t = R"x( } " )x";\nint g(void) { return 1; }\n', ["g"]),
    ("int f(void) {\n", []), ("}}}}\nint g(void) { }\n", ["g"]), ("/* never ends\nint f(void) { }\n", []), ('"never ends\n', []),
])
def test_odd_code_never_stops_the_reader(text, expected):
    records = cut(text)
    assert [row["name"] for row in records if row["kind"] == "source_function"] == expected
    assert len({row["id"] for row in records}) == len(records)


def test_documents_are_cut_at_their_headings():
    assert shown(cut("intro\n# One\ntext\n```\n# no heading\n```\n## Two ##\nmore\n# Three\n", "a.md")) == [
        ("document", "a.md", 1, 1), ("document", "One", 2, 6), ("document", "One > Two", 7, 8), ("document", "Three", 9, 9)]
    assert shown(cut("Title\n=====\n\ntext\n\nPart\n----\nmore\n\nNext\n----\nend\n", "a.rst")) == [
        ("document", "Title", 1, 4), ("document", "Title > Part", 6, 8), ("document", "Title > Next", 10, 12)]
    page = ("<html><head><title>T</title><style>x{}</style></head><body>\n<h1>Read\nvalues</h1>\n<p>Use <code>read_value</code> &amp; wait.</p>\n"
            "<script>no()</script><h2>Limits</h2>\n<ul><li>one</li><li>two</li></ul></body></html>")
    records = cut(page, "a.html")
    assert shown(records) == [("document", "a.html", 1, 1), ("document", "Read values", 2, 4), ("document", "Read values > Limits", 5, 6)]
    assert "Use `read_value` & wait." in records[1]["text"] and "no()" not in str(records)


def test_other_files_are_cut_into_pieces_and_binary_ones_are_left_out():
    text = "".join(f"line {number}\n" + "\n" * (number % 10 == 0) for number in range(1, 200))
    pieces = cut(text, "tool.py")
    assert len(pieces) > 2 and {row["kind"] for row in pieces} == {"source_text"}
    assert [line for row in pieces for line in row["text"] if line] == text.split()[0:0] + [line for line in text.split("\n") if line]
    assert cut(b"\x7fELF\0\0", "a.txt") == cut("", "a.c") == cut("x", "picture.png") == []
    assert cut("grün".encode("latin-1"), "a.txt")[0]["text"] == ["grün"]
    assert cut('{"a": 1}', "a.json")[0]["kind"] == "source_text" and cut('{"a": 1}', "a.json", documents=True)[0]["kind"] == "document"


@pytest.mark.parametrize("text", ["{" * 200_000, "(" * 200_000, "a " * 200_000, '"' * 200_001, "int f(" + "a," * 100_000 + ") { }",
                                  "#define A \\\n" * 20_000, "x = {" * 40_000, "struct a { " * 30_000 + "}" * 30_000, "/*" * 100_000,
                                  "f(){}" * 30_000, "[1]" * 60_000 + ";", "a::" * 60_000 + "f() {}", "\\" * 200_000, "'" * 200_001,
                                  " struct a" * 40_000 + " { }", "\n" * 200_000 + "a"])
def test_hostile_files_take_time_in_proportion(text):
    import time
    begin = time.process_time()
    cut(text)
    cut(text, "a.md")
    cut("<p>" + text, "a.html")
    assert time.process_time() - begin < 15
