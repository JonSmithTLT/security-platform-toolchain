"""What commands/text_c.py makes of single lines of C and C++, beyond the planted files of test_text_languages.py.

Each right answer was written by hand from the rules of the language and of commands/text_form.py.
"""

import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from commands.text_c import read  # noqa: E402


def texts(source, name="a.cc", kind="string"):
    return [(text.used_in, text.text) for text in read(source.encode(), name).texts if text.kind == kind]


@pytest.mark.parametrize(("source", "used_in"), [
    ('f("a");', "f"),
    ('f(1, ("a"));', "f"),
    ('f(x == "a");', "f"),
    ('f(x ? "a" : y);', "f"),
    ('f((const char *)"a");', "f"),
    ('f(static_cast<const char *>("a"));', "f"),
    ('f((struct parcel){ .name = "a" });', "f"),
    ('f({ { "a" } });', "f"),
    ('f(g(1), "a");', "f"),
    ('f(table["a"]);', "f"),
    ('x = table["a"];', None),
    ('log . error("a");', "log.error"),
    ('depot->log /* here */ .error("a");', "depot->log.error"),
    ('open(path)->log("a");', "open()->log"),
    ('handlers[3]("a");', "handlers[]"),
    ('options()(1)("a");', "options()"),
    ('(*fn)("a");', "(*fn)"),
    ('::ns::make<Parcel, 3>("a");', "::ns::make"),
    ('make<std::vector<int>>("a");', "make"),
    ('ns<T>::make("a");', "ns::make"),
    ('std::string name("a");', "std::string"),
    ('std::tuple<int, char>\n  values("a");', "std::tuple"),
    ('throw std::runtime_error("a");', "std::runtime_error"),
    ('throw Wrong{"a"};', "Wrong"),
    ('throw "a";', None),
    ('auto x = Parcel{"a"};', "Parcel"),
    ('struct Box { const char *label = "a"; };', None),
    ('class Box : public Base { std::string label{"a"}; };', None),
    ('void f(int n, const char *text = "a");', None),
    ('if (x == "a") {}', None),
    ('return ("a");', None),
    ('run([] { return "a"; });', None),
    ('run([](const char *text) { text = "a"; });', None),
    ('std::cout << "a";', None),
    ('__asm__ volatile ("a" : "=r"(x));', "__asm__"),
    ('[[deprecated("a")]] int f();', "deprecated"),
    ('void f() {\n#if A\n  if (x(1) {\n#else\n  if (y) {\n#endif\n  g("a"); }', "g"),
    ('a.b->c::d.e("a");', "a.b->c::d.e"),
    ('new T{"a"};', "T"),
    ('std::vector<T> x = { T{"a"} };', "T"),
    ('auto x = std::vector<T>{ T{1}, T{"a"} };', "T"),
    ('f(1, T{"a"});', "T"),
    ('Box::Box() : a_(1), b_(2) { name = "a"; }', None),
    ('namespace n { struct Box : A, B { const char *n[1] = {"a"}; }; }', None),
    ('foreach(x, y)\n  log("a");', "log"),
    ('foreach(x, y) log("a");', "log"),
    ('TRACE\n  log("a");', "log"),
    ('if (len < 4 && n > strlen("a")) ;', "strlen"),
    ('call<void(T &&)>("a");', "call"),
    ('#pragma message "a"', "message"),
    ('#pragma GCC warning "a"', "warning"),
    ('#pragma GCC warning("a")', "warning"),
    ('void f() {\n#if A\n  if (x) {\n#else\n  {\n#endif\n  }\n}\nT x = { "a" };', None),
    ('#define LOG(x) printf("a", x)', "printf"),
    ('#define TWO(x) { one(x); \\\n  two("a"); }', "two"),
])
def test_what_a_text_is_given_to(source, used_in):
    assert texts(source)[0] == (used_in, "a")


@pytest.mark.parametrize(("source", "wanted"), [
    ('"%"PRIu64" bytes"', ["%{} bytes"]),
    ('PREFIX "a" NAME(1, 2) "b" SUFFIX', ["{}a{}b{}"]),
    ('NAME("in") "a"', ["{}a", "in"]),
    ('#define SAY(x) "a " #x " b"', ["a {} b"]),
    ('return "a"', ["a"]),
    ('case 1: "a"; else "b"', ["a", "b"]),
    ('log.text "a"', ["a"]),
    ('PRAGMA(diagnostic ignored "-Wall")', ["{}{}-Wall"]),
    ('say(RED BOLD "late" RESET END);', ["{}{}late{}{}"]),
    ('f("a", "b")', ["a", "b"]),
    ('"a" // one\n  "b"', ["ab"]),
    (r'L"\xe9 \x20ac"', ["é €"]),
    ('"a\\\nb\\  \nc"', ["abc"]),
    ('R"(a\\\nb)"', ["a\\\nb"]),
    ('pri\\\nntf("a")', ["a"]),
    ("'\"' \"a\" '\\''", ["a"]),
    ("1'000'000 \"a\"", ["a"]),
    ('"/*" "*/" "//"', ["/**///"]),
    ('/*/ "a" */ "b"', ["b"]),
    ("f(1'000, \"a\", 0x1'f'e, \"b\")", ["a", "b"]),
    ('f("a"s, "b"sv, "c"_kg "d")', ["a", "b", "cd"]),
    ('\ufeff#error "a"\n"b"', ["b"]),
    (r'LR"(\)" "\xe9"', ["\\é"]),
    ('#pragma GCC diagnostic ignored "-Wx"', ["-Wx"]),
    ('#pragma message "a" "b" VERSION', ["ab{}"]),
    ('// "a" \\\n "b"\n"c"', ["c"]),
    ('#error don\'t "a"\n#warning "b"\n"c"', ["c"]),
    ('#pragma message("a " VERSION)', ["a {}"]),
    ('#ident "a"', ["a"]),
])
def test_what_the_text_is(source, wanted):
    assert [text for _, text in texts(source)] == wanted


def test_what_only_the_compiler_reads():
    source = ('#include <a.h>\n#  include "b.h"\n#if __has_include("c.h")\n#endif\n#if __has_warning("-Wall")\n#endif\n'
              '#line 3 "d.c"\n# 4 "e.c" 2\nimport "f.h";\nextern "C" int g(void);\nint operator ""_s(const char *);')
    assert [text for _, text in texts(source, kind="import")] == ["a.h", "b.h", "c.h", "d.c", "e.c", "f.h"]
    assert [text for _, text in texts(source, kind="syntax")] == ["-Wall", "C"]
    assert texts(source) == []
    assert texts(source, kind="empty") == [(None, "")]  # operator""_s


def test_the_lines_are_those_of_the_source_with_the_quotes():
    found = read(b'x\\\ny; "a\\\n";\n\n  PREFIX\n R"(c\n)";', "a.cc").texts
    assert [(text.line, text.end_line) for text in found] == [(2, 3), (5, 7)]


def test_comments_are_without_their_signs():
    assert texts('/** One.\n  * Two.\n  */\n/// Three.\n//! Four.\n//\n', kind="comment") == [
        (None, "One.\nTwo."), (None, "Three."), (None, "Four.")]
    assert texts('//\n/***/', kind="empty") == [(None, ""), (None, "")]


@pytest.mark.parametrize(("source", "language"), [
    ("int f(void);", "c"),
    ("#ifdef __cplusplus\nextern \"C\" {\nclass Box;\n#endif\nint f(void);", "c"),
    ("#ifdef __cplusplus\n#include <string>\n#endif\nint f(void);", "c"),
    ("#if !defined(__cplusplus)\nint f(void);\n#else\nnamespace a { }\n#endif", "c"),
    ("struct x { struct class *class; void *private; int new; };", "c"),
    ("/* class Box; */ [[gnu::packed]] int using;\n#include <string.h>", "c"),
    ("template <typename T> T f();", "cpp"),
    ("class Box;", "cpp"),
    ("namespace a::b { }", "cpp"),
    ("struct x { private: int a; };", "cpp"),
    ("#include <string>", "cpp"),
    ("std::string f();", "cpp"),
])
def test_a_header_is_what_its_content_says(source, language):
    assert {text.language for text in read((source + '\nX "a"').encode(), "a.h").texts} == {language}
    assert read(b'class Box; "a"', "a.c").texts[0].language == "c"
    assert read(b'"a"', "a.HPP").texts[0].language == "cpp"


@pytest.mark.parametrize("source", ['"a', "'a", "/* a", "f(", "f)", "{ ( }", "#if A", "#endif", "#else", "#elif A",
                                    "#if A\n#else\n#else\n#endif", "#if A\n#else\n#elif B\n#endif", 'R"(a"', "@"])
def test_it_says_when_it_did_not_understand_a_line(source):
    reading = read(b'say("before");\n' + source.encode() + b"\n", "a.c")
    assert not reading.clean
    assert reading.texts[0].text == "before"


def test_brackets_that_an_if_splits_are_understood():
    assert texts('f(\n#if A\n"a");\n#else\n"b");\n#endif') == [("f", "a"), ("f", "b")]
    assert read(b'f(\n#if A\n"a");\n#else\n"b");\n#endif', "a.c").clean
    assert read(b"#if A\nif (x) {\n#else\nif (y) {\n#endif\n}\n#define BEGIN {\n#define ODD don't\n", "a.c").clean


def test_many_raw_strings_without_an_end_hide_no_other():
    openings = "".join(f'R"d{number}(" ' for number in range(200))
    assert texts(openings + ';\nR"(C:\\n)"')[-1] == (None, "C:\\n")


def test_damage_raises_nothing_and_every_line_is_in_the_file():
    planted = [(ROOT / "tests/fixtures/text/source" / name).read_bytes() for name in ("forms.c", "forms.cpp")]
    pieces = [b'"', b"'", b"(", b")", b"{", b"}", b"[", b"]", b"\n#if A\n", b"\n#else\n", b"\n#endif\n", b"\n#define ", b"\\\n", b'R"x(',
              b')x"', b"/*", b"*/", b">", b"<", b"::", b"->", b".", b"operator", b"extern ", b"asm volatile(", b"\\", b"\0", b"#"]
    chance = random.Random(1)
    for _ in range(1500):
        source = bytearray(chance.choice(planted))
        del source[:chance.randrange(len(source))]
        for _ in range(chance.randrange(12)):
            at = chance.randrange(len(source) + 1)
            source[at:at + chance.choice((0, 1, 5, 60))] = chance.choice(pieces)
        found = read(bytes(source), chance.choice(("a.c", "a.h", "a.cc"))).texts
        assert all(1 <= text.line <= text.end_line <= source.count(b"\n") + 1 for text in found)
        assert [text.line for text in found] == sorted(text.line for text in found)


@pytest.mark.parametrize("piece", ['"', "(", '\\"', "'\\", 'f("x"', '"x")', "A ", '.b("x")', '("x",', "#if A\n(\n", "a<b ", "{", ")}"])
def test_the_work_grows_with_the_size_and_not_faster(piece):
    def steps(size):
        count = 0

        def step(_frame, event, _argument):
            nonlocal count
            count += event in ("call", "line", "c_call")
            return step
        sys.settrace(step)
        try:
            read((piece * (size // len(piece))).encode(), "a.h")
        finally:
            sys.settrace(None)
        return count
    assert steps(8000) < 2.5 * steps(4000) + 1000
