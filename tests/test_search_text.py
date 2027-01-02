"""Cutting source files and documents into records."""

import json
import random
import time

import pytest

from commands import search_links, search_text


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
    assert shown(cut("= Top\n\n----\nint a;\n----\n\n== Part\ntext\n", "a.adoc")) == [
        ("document", "Top", 1, 5), ("document", "Top > Part", 7, 8)]
    assert shown(cut("git-add(1)\n==========\n\nNAME\n----\ntext\n\n[source,c]\n----\n= no\n----\n", "a.adoc")) == [
        ("document", "git-add(1)", 1, 2), ("document", "git-add(1) > NAME", 4, 11)]
    anchored = "[[OPTIONS]]\nOPTIONS\n-------\ntext\n\nFILES\n-----\ntext\n"
    assert [row[1] for row in shown(cut(anchored, "a.adoc"))][-2:] == ["OPTIONS", "FILES"]
    marked = "== A\n\nRun:\n----\nmake\n----\n\n== B\nz\n\n== C\nq\n"
    assert [row[1] for row in shown(cut(marked, "a.adoc"))] == ["A", "B", "C"]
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


@pytest.mark.parametrize("text", [
    "{" * 200_000, "(" * 200_000, "a " * 200_000, '"' * 200_001, "int f(" + "a," * 100_000 + ") { }", "#define A \\\n" * 20_000,
    "x = {" * 40_000, "struct a { " * 30_000 + "}" * 30_000, "/*" * 100_000, "f(){}" * 30_000, "[1]" * 60_000 + ";", "a::" * 60_000 + "f() {}",
    "\"" + "\\\n" * 60_000, "//" + "\\\n" * 60_000, "\\" * 200_000, "'" * 200_001, " struct a" * 40_000 + " { }", "\n" * 200_000 + "a", "struct a : " + "b::c<d>, " * 40_000 + "e {",
    "/*" + "x" * 300_000 + "*/ int f(void)\n{\n}", "a" * 200_000 + "{}", "operator" + " " * 200_000 + "{", "{}" * 100_000, "={}\n" * 60_000,
    "# a" + " " * 200_000 + "b", "# a" + "#" * 200_000 + "b", "X" * 300_000, "`" * 200_000, "\u201c" * 100_000, "_" * 200_000, "aA" * 100_000,
    "int a;" * 15_000, "struct a {}" * 15_000, "1" * 300_000, "0x" + "f" * 300_000, "a\n=\n" * 40_000, "&amp;<b>" * 40_000, 'R"(' * 15_000,
    ".a" * 100_000, "a()" * 60_000, "a <" * 60_000, "enum { A }" * 15_000,
    "<table><tr><td>" * 20_000, "<table>" + "<tr><td colspan=1000 rowspan=65534>x" * 8_000, "<table><tr>" + "<td rowspan=0>x" * 15_000 + "<tr><td>y" * 15_000])
def test_hostile_files_take_time_and_space_in_proportion(text):
    begin, size = time.process_time(), 0
    for name in ("a.c", "a.md", "a.rst", "a.html", "a.txt", "a.py"):
        try:
            for record in search_text.records(name, text.encode()):
                size += len(json.dumps(record))
                search_links.terms(record)
        except search_text.TooMuch:
            pass
    assert time.process_time() - begin < 12 and size < 6 * 12 * len(text) + 40_000_000


@pytest.mark.parametrize(("body", "members"), [
    ("int find(int a, int b) { int v = cells[{a, b}]; return v; }", ["a", "b"]), ("int a[2][3], b[4];", ["a", "b"]), ("int a; ] ]; int c;", ["a", "c"]), ("]", []), ("x = {1, 2}];", [])])
def test_a_bracket_that_was_opened_before_a_brace_ends_no_class(body, members):
    """The first one is ordinary C++, and stopped the import of its whole project."""
    record, = [row for row in cut(f"struct table {{ {body} }};\n", "a.hpp") if row["kind"] == "source_type"]
    assert record["name"] == "table" and [name for name in record["members"] if name in ("a", "b", "c")] == members


def test_no_mixture_of_words_stops_the_reading():
    words = [*"[]{}(),;:=*&<>~\"'#", "\n", "int", "a", "b", "struct", "enum", "class", "typedef", "operator", "template", "namespace", "extern"]
    chance = random.Random(1)
    for frame in ("struct a {{ {} }};", "{}", "enum b {{ {} }};", "class c : d {{ int e() {{ {} }} }};", "typedef struct {{ int a; }} {};") * 800:
        cut(frame.format(" ".join(chance.choices(words, k=chance.randint(1, 14)))), "a.cpp")


def test_several_things_on_one_line_each_have_their_part():
    records = cut("int a; int b; void f(void) { g(); } void h(void) { }\n")
    assert [(row["name"], row["text"]) for row in records] == [
        ("a", ["int a;"]), ("b", ["int b;"]), ("f", ["void f(void) { g(); }"]), ("h", ["void h(void) { }"])]


@pytest.mark.parametrize("text, kind, name", [
    ("void (*signal(int s, void (*f)(int)))(int) {\n}\n", "source_function", "signal"),
    ("struct is_foo : std::is_same<T, char*> {\n};\n", "source_type", "is_foo"),
    ("template<class T> class Foo final : public std::tuple<int, const char*> {\n};\n", "source_type", "Foo"),
    ("struct __attribute__((packed)) EXPORT foo {\n int a;\n};\n", "source_type", "foo"),
    ("struct foo *make(int a) {\n}\n", "source_function", "make"), ("static const struct foo table[] = { {1}, {2} };\n", "source_variable", "table"),
    ("std::map<int, char> names;\n", "source_variable", "names"), ("bool Foo::operator==(const Foo &o) const {\n}\n", "source_function", "operator=="),
    ("Foo::Foo(int a) : x(a), y(1) {\n}\n", "source_function", "Foo"), ("enum { RED, BLUE };\n", "source_type", "RED"),
    ("struct foo;\nint only(void);\nextern int there;\n", None, None),
    ("struct ALIGNED(8) foo {\n int a;\n};\n", "source_type", "foo"), ("struct __aligned(8) foo {\n int a;\n};\n", "source_type", "foo"),
    ("typedef struct __attribute__((packed)) {\n int a;\n} hdr_t;\n", "source_type", "hdr_t"),
    ("typedef struct ALIGNED(8) {\n int a;\n} u_t;\n", "source_type", "u_t"),
    ("struct foo __aligned(8) {\n int a;\n};\n", "source_type", "foo"),
    ("struct namespace {\n int a;\n};\n", "source_type", "namespace"),
    ("int Foo::Bar(int x) const ABSL_LOCKS_EXCLUDED(mu_)\n{\n}\n", "source_function", "Bar"),
    ("int Foo::size() const requires(sizeof(T) > 1)\n{\n}\n", "source_function", "size"),
    ("typedef struct {\n int a;\n} __attribute__((packed)) hdr_t;\n", "source_type", "hdr_t"),
    ("typedef struct {\n int a;\n} hdr_t __attribute__((packed, aligned(4)));\n", "source_type", "hdr_t"),
    ("typedef struct {\n int a;\n} ALIGNED(8) hdr_t;\n", "source_type", "hdr_t"), ("typedef struct {\n int a;\n} hdr_t __packed;\n", "source_type", "hdr_t"),
    ("typedef enum {\n A1\n} __attribute__((packed)) kind_t;\n", "source_type", "kind_t"),
    ("typedef struct {\n int a;\n} packed_header_t;\n", "source_type", "packed_header_t"),
    ("typedef struct packed_hdr {\n int a;\n} packed_hdr;\n", "source_type", "packed_hdr"),
    ("typedef struct {\n int a;\n} PACKED;\n", "source_type", "PACKED"), ("typedef union {\n int a;\n} aligned_t;\n", "source_type", "aligned_t"),
    ("typedef struct {\n int a;\n} foo_t QEMU_PACKED;\n", "source_type", "foo_t"), ("typedef struct {\n int a;\n} FOO, *PFOO;\n", "source_type", "FOO"),
    ("typedef struct __packed {\n int a;\n} foo_t;\n", "source_type", "foo_t"), ("typedef struct PACKED {\n int a;\n} foo_t;\n", "source_type", "foo_t"),
    ("int Foo::f() const noexcept REQUIRES(m)\n{\n}\n", "source_function", "f"),
    ("export namespace zz {\nvoid f()\n{\n}\n}\n", "source_function", "f"),
    ("struct foo __attribute__((packed)) {\n int a;\n};\n", "source_type", "foo"),
    ("static inline struct fd __to_fd(unsigned long v)\n{\n return (struct fd){v};\n}\n", "source_function", "__to_fd"),
    ("struct point ADD(struct point a)\n{\n}\n", "source_function", "ADD"),
    ("module_init(x)\nconst char *name_of(int x)\n{\n}\n", "source_function", "name_of"),
    ("module_init(foo)\nstatic int bar(void)\n{\n}\n", "source_function", "bar"), ("void operator delete(void *p) {\n}\n", "source_function", "operator delete"),
    ("int f(void)\n{\nfor_each(x)\n{\ng();\n}\nh();\n}\n", "source_function", "f"),
    ("static struct row rows[] = {\n{\n1, \"a\"\n},\n{\n2, \"b\"\n}\n};\n", "source_variable", "rows"),
    ("int main(argc, argv) int argc; char **argv;\n{\n}\n", "source_function", "main"),
])
def test_declarations_get_their_own_name(text, kind, name):
    assert [(row["kind"], row["name"]) for row in cut(text, "a.cpp") if row["kind"] != "source_text"] == ([(kind, name)] if kind else [])


def test_odd_headings_and_numbers_are_no_problem():
    names = [row["id"] for row in cut("# T\n\n# T\n\n# T~2\n\n# T\n", "a.md")]
    assert len(set(names)) == 4
    assert cut("int a = " + "1" * 5_000 + ";\nint b = 0x" + "f" * 5_000 + ";\n")
    text = "<p>one</p>\n\n\n<p>two\nthree</p>\n"
    record, = cut(text, "a.html")
    assert dict(zip(record["text_lines"], record["text"])) == {1: "one", 4: "two", 5: "three"}


def rows_of(table, path="a.html"):
    return [line.strip() for record in cut(table, path) for line in record["text"]]


@pytest.mark.parametrize("table, rows", [
    # Downwards, in the first column and in the middle.
    ("<tr><td rowspan=2>0x81</td><td>LENGTH</td><td>too long</td></tr><tr><td>SUM</td><td>differs</td></tr>",
     ["| 0x81 | LENGTH | too long", "| 0x81 | SUM | differs"]),
    ("<tr><td>a1</td><td rowspan='2'>both</td><td>c1</td></tr><tr><td>a2</td><td>c2</td></tr>", ["| a1 | both | c1", "| a2 | both | c2"]),
    # In the last column, also below a row that has too few cells.
    ("<tr><td>a1<td>b1<td rowspan=3>all<tr><td>a2<td>b2<tr><td>a3", ["| a1 | b1 | all", "| a2 | b2 | all", "| a3 |  | all"]),
    # Sideways, and both ways at once.
    ("<tr><th rowspan=2>Name</th><th colspan=2>Limits</th></tr><tr><th>low</th><th>high</th></tr><tr><td>t</td><td>1</td><td>9</td></tr>",
     ["| Name | Limits | Limits", "| Name | low | high", "| t | 1 | 9"]),
    ("<tr><td rowspan=2 colspan=2>x</td><td>1</td></tr><tr><td>2</td></tr><tr><td>a</td><td>b</td><td>3</td></tr>",
     ["| x | x | 1", "| x | x | 2", "| a | b | 3"]),
    # A title across the table stands there once.
    ("<tr><th colspan=3>Codes</th></tr><tr><td>1</td><td>2</td><td>3</td></tr>", ["| Codes", "| 1 | 2 | 3"]),
    # 0 is the rest of this part of the table. No cell leaves its part.
    ("<thead><tr><th rowspan=5>h</th><th>i</th></tr></thead><tbody><tr><td rowspan=0>a</td><td>1</td></tr><tr><td>2</td></tr></tbody>"
     "<tbody><tr><td>b</td><td>3</td></tr></tbody>", ["| h | i", "| a | 1", "| a | 2", "| b | 3"]),
    ("<tr><td rowspan=x>a</td><td colspan=-1>b</td><td rowspan>c</td></tr><tr><td>d</td></tr>", ["| a | b | c", "| d"]),
    # A row is one line, however its cells are written.
    ("<tr>\n<td><p>0x81</p></td>\n<td>\n  one<br>two\n</td>\n<td></td>\n<td>end</td>\n</tr>", ["| 0x81 | one two |  | end"]),
    # Code and a table in a cell keep their lines.
    ("<tr><td rowspan=2>a</td><td><pre>int b;\n  int c;</pre></td></tr><tr><td>d</td></tr>", ["| a", "|", "int b;", "int c;", "| a | d"]),
    ("<tr><td>out</td><td><table><tr><td rowspan=2>1</td><td>2</td></tr><tr><td>3</td></tr></table></td></tr><tr><td>e</td><td>f</td></tr>",
     ["| out", "|", "| 1 | 2", "| 1 | 3", "| e | f"]),
])
def test_a_merged_cell_stands_in_every_row_and_column_that_it_covers(table, rows):
    assert rows_of(f"<table>{table}</table>") == rows
    # The end of a page can be missing.
    assert rows_of(f"<table>{table}") == rows


def test_a_row_of_a_table_has_the_line_that_it_begins_in():
    record, = cut("<p>before</p>\n<table>\n<tr>\n<td rowspan=2>a</td>\n<td>b</td>\n</tr>\n<tr>\nbeside<td>c</td>\n</tr>\n</table>\n<p>after</p>\n", "a.html")
    assert list(zip(record["text_lines"], map(str.strip, record["text"]))) == [
        (1, "before"), (3, "| a | b"), (8, "beside"), (8, "| a | c"), (11, "after")]


def test_very_wide_cells_leave_room_for_the_tables_after_them():
    title = f"<tr><td>N</td><td colspan='100%'>{'t' * 60}</td></tr>"
    for wide in (title, title.replace("100%", "50")):
        rows = rows_of(f"<table>{wide * 60}</table><table><tr><td rowspan=2>0x81</td><td>A</td></tr><tr><td>B</td></tr></table>")
        assert rows[-2:] == ["| 0x81 | A", "| 0x81 | B"] and sum(map(len, rows)) < 80_000
    assert rows_of(f"<table>{title}</table>") == [f"| N | {'t' * 60}"]


def test_a_table_without_an_end_stays_in_its_section():
    records = cut("<h1>One</h1><table><tr><td>a</td><td>b</td>\n<h1>Two</h1>text", "a.html")
    assert [(row["name"], row["line"], [line.strip() for line in row["text"]]) for row in records] == [
        ("One", 1, ["One", "| a | b"]), ("Two", 2, ["Two", "text"])]


def test_headings_in_a_table_that_arranges_a_page_still_cut_it():
    records = cut("<table><tr><td>menu</td><td><h1>One</h1><p>first</p><h2>Two</h2><p>second</p></td></tr></table>", "a.html")
    assert [(row["name"], [line.strip() for line in row["text"]]) for row in records] == [
        ("a.html", ["| menu", "|"]), ("One", ["One", "first"]), ("One > Two", ["Two", "second"])]


def test_a_long_merged_cell_is_cut_in_the_other_rows_and_a_huge_table_says_that_values_are_missing():
    rows = rows_of(f"<table><tr><td rowspan=2>{'x' * 500}</td><td>1</td></tr><tr><td>2</td></tr></table>")
    assert rows == [f"| {'x' * 500} | 1", f"| {'x' * 200}\u2026 | 2"]
    # A long row that was one line stays one.
    assert len(rows_of("<table><tr>" + "<td>value" * 1_000 + "</table>")) == 1
    assert len(rows_of("<table><tr>" + "<td>value<br>more" * 1_000 + "</table>")) == 2_000
    text = "<table><tr>" + "<td rowspan=0>value" * 1_000 + "<tr><td>own" * 1_000
    rows = rows_of(text)
    assert len(rows) == 1_000 + 1 and sum(map(len, rows)) < 5 * len(text) + 100_000
    assert all("own" in row for row in rows[1:]) and rows[-1] == "| \u2026 | own"


def test_an_open_block_does_not_swallow_what_follows():
    lost = "int a(void)\n{\nEACH_BEGIN(x)\n {\n  EACH_END\n}\n\nstatic int b(void)\n{\n}\n"
    assert [row[1] for row in shown(cut(lost, "a.c"))] == ["a", "b"]
    inside = "BEGIN_NAMESPACE\n\nnamespace Foo {\n\nint a(int x)\n{\n}\n\nint b(int x)\n{\n}\n\n} // namespace Foo\n"
    assert [row[1] for row in shown(cut(inside, "a.cpp"))][:2] == ["a", "b"]
