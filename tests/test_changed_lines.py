"""Whether the lines that a change touched run with an input: the diff, and what gdb answered. The programs are invented."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))

import changed_lines  # noqa: E402


def _lines(tmp_path: Path, text: str) -> list[tuple[str, int, bool]]:
    path = tmp_path / "fix.diff"
    path.write_text(text, encoding="utf-8")
    return [(item["file"], item["line"], item["macro"]) for item in changed_lines.read_diff(path)["lines"]]


def _file(name: str, hunk: str) -> str:
    return f"--- a/{name}\n+++ b/{name}\n{hunk}"


@pytest.mark.parametrize("hunk, expected", [
    # Changed and added lines count, and not the empty ones, the comments and the braces.
    ("@@ -3,4 +3,8 @@ int f(void)\n one();\n-two();\n+two(1);\n+\n+// why\n+{\n+three();\n four();\n five();\n", [(4, False), (8, False)]),
    # Lines that only went away: the next one that stayed.
    ("@@ -3,5 +3,3 @@\n one();\n-two();\n-three();\n \n four();\n", [(5, False)]),
    ("@@ -3,4 +3,3 @@\n one();\n-two();\n }\n four();\n", [(5, False)]),
    # A macro acts somewhere else, with the lines that go on with it.
    ("@@ -3 +3,3 @@\n-old\n+#define A(x) \\\n+  ((x) + 1)\n+go();\n", [(3, True), (4, True), (5, False)]),
    ("@@ -3,2 +3 @@\n-#define A 1\n go();\n", [(3, True)]),
    ("@@ -3 +3 @@\n-one();\n\\ No newline at end of file\n+two();\n\\ No newline at end of file\n", [(3, False)]),
    # A line that looks like the name of a file.
    ("@@ -3,2 +3,2 @@\n--- i;\n+++ i;\n go();\n", [(3, False)]),
    # An empty line that stayed can have lost its space.
    ("@@ -3,2 +3,3 @@\n\n+two();\n three();\n", [(4, False)]),
])
def test_the_lines_of_a_diff(tmp_path, hunk, expected):
    assert _lines(tmp_path, _file("src/x.c", hunk)) == [("src/x.c", *item) for item in expected]


@pytest.mark.parametrize("old, new, expected", [
    ("a/src/x.c", "b/src/x.c", "src/x.c"), ("src/x.c", "src/x.c", "src/x.c"),
    ("app-1.0/src/x.c\t2026-01-01", "app-1.1/src/x.c\t2026-01-02", "src/x.c"), ("/dev/null", "b/src/x.c", "src/x.c"),
])
def test_the_name_of_a_changed_file(tmp_path, old, new, expected):
    assert _lines(tmp_path, f"--- {old}\n+++ {new}\n@@ -1 +1 @@\n-a();\n+b();\n") == [(expected, 1, False)]


def test_files_that_are_not_watched(tmp_path):
    path = tmp_path / "fix.diff"
    hunk = "@@ -1 +1 @@\n-a\n+b\n"
    path.write_text(_file("notes.md", hunk) + _file('x" -line 1 if system("true").c', hunk) + "--- a/gone.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n", encoding="utf-8")
    read = changed_lines.read_diff(path)
    assert read["lines"] == [] and read["other_files"] == ["notes.md", 'x" -line 1 if system("true").c']


def test_a_long_diff_is_cut_and_says_so(tmp_path):
    count = changed_lines.MAX_LINES + 5
    path = tmp_path / "fix.diff"
    path.write_text(_file("x.c", f"@@ -0,0 +1,{count} @@\n" + "+go();\n" * count), encoding="utf-8")
    read = changed_lines.read_diff(path)
    assert (len(read["lines"]), read["left_out"]) == (changed_lines.MAX_LINES, 5)


def test_what_is_no_diff_is_refused(tmp_path):
    with pytest.raises(ValueError, match="No changed lines in fix.diff"):
        _lines(tmp_path, "int main(void) { return 0; }\n")
    with pytest.raises(ValueError, match="not found"):
        changed_lines.read_diff(tmp_path / "nothing.diff")


CODE = 'Line 5 of "x.c" starts at address 0x40 <f> and ends at 0x44 <f+4>.\n'
NO_CODE = 'Line 5 of "x.c" is at address 0x40 <f> but contains no code.\n'
NO_FILE = "No source file named x.c.\n"
PAST = 'Line number 5 is out of range for "x.c".\n'
EXITED = "[Inferior 1 (process 7) exited normally]\n"
LISTED = "Num     Type           Disp Enb Address            What\n"


def _seen(run: str, left: str, *places: str, exit_code: int | None = 0, macro: bool = False, value: bool = False, name: str = "x.c") -> dict:
    lines = [{"file": name, "line": number, "macro": macro, "value": value} for number in range(5, 5 + len(places))]
    text = run + LISTED + "".join(f"{number}       breakpoint     del  y   0x40 in f at x.c:5\n        continue\n" for number in left)
    text += "".join(f"SPT-LINE {number}\n{place}" for number, place in enumerate(places, 1))
    return changed_lines.seen(text, lines, exit_code)


HIT = "Temporary breakpoint 1, f (n=...) at x.c:5\n5\tgo();\n"


@pytest.mark.parametrize("found, answer, why", [
    (_seen(HIT + EXITED, "2", CODE, CODE), "ran", ""),
    # gdb names only the first of two breakpoints at one address. The other one is gone from its list.
    (_seen(HIT + EXITED, "", CODE, CODE), "ran", ""),
    (_seen("Temporary breakpoint 1 at 0x40: file x.c, line 5.\n" + EXITED, "1", CODE), "did_not_run", ""),
    (_seen('Thread 2 "x" hit Temporary breakpoint 1, f (n=...) at x.c:5\n' + EXITED, "", CODE), "ran", ""),
    (_seen("Program terminated with signal SIGABRT, Aborted.\n", "1", CODE, exit_code=None), "did_not_run", ""),
    (_seen("[Inferior 1 (process 7) exited with code 012]\n", "1", CODE, exit_code=10), "did_not_run", ""),
    # A line without code: gdb stops at the next one that has some, which is not the changed one.
    (_seen(HIT + EXITED, "", NO_CODE), "not_known", "no changed line has code"),
    (_seen(HIT + EXITED, "2", NO_CODE, CODE), "did_not_run", ""),
    (_seen(EXITED, "12", NO_CODE, CODE, name="x.h"), "not_known", "acts where it is used"),
    (_seen(EXITED, "12", NO_CODE, CODE, value=True), "not_known", "acts where it is used"),
    (_seen(EXITED, "1", CODE, value=True), "did_not_run", ""),
    (_seen(HIT + EXITED, "", CODE, macro=True), "not_known", "no changed line has code"),
    (_seen(EXITED, "1", NO_FILE), "not_known", "none of the changed files"),
    (_seen(EXITED, "1", PAST), "not_known", "does not fit this build"),
    (_seen(EXITED, "1", "No symbol table is loaded.  Use the \"file\" command.\n"), "not_known", "Build it with -g"),
    (_seen(EXITED, "1", CODE, exit_code=3), "not_known", "another way under gdb"),
    (_seen("Program terminated with signal SIGABRT, Aborted.\n", "1", CODE), "not_known", "another way under gdb"),
    (_seen("[Detaching after fork from child process 9]\n" + EXITED, "1", CODE), "not_known", "another process"),
    (_seen("[Detaching after vfork from child process 9]\n" + EXITED, "1", CODE), "not_known", "another process"),
    (_seen("process 7 is executing new program: /bin/other\n" + EXITED, "1", CODE), "not_known", "another process"),
    # What another process does cannot take back that a line ran here.
    (_seen("[Detaching after fork from child process 9]\n" + HIT + EXITED, "", CODE), "ran", ""),
    (_seen("warning: ptrace: Operation not permitted\n", "", CODE), "not_known", "could not run the program"),
    (changed_lines.seen(EXITED, [{"file": "x.c", "line": 5, "macro": False, "value": False}], 0), "not_known", "did not answer for every line"),
    (changed_lines.seen("", [{"file": "x.c", "line": 5, "macro": False, "value": False}], 0), "not_known", "could not run the program"),
])
def test_what_gdb_saw(found, answer, why):
    assert found["answer"] == answer and why in found["why"] and bool(found["why"]) == (answer == "not_known")
    assert bool(found["ran"]) == (answer == "ran")


@pytest.mark.parametrize("answers, expected", [
    (["ran", "ran"], "ran"), (["did_not_run"], "did_not_run"), (["ran", "did_not_run"], "ran_with_some"),
    (["ran", "not_known"], "ran_with_some"), (["did_not_run", "not_known"], "not_known"), ([], "not_known"),
])
def test_the_answer_for_a_bug(answers, expected):
    said = changed_lines.of_bug([{"input": "i", "answer": one, "why": "no reason" if one == "not_known" else "", "ran": []} for one in answers])
    assert said["answer"] == expected and said["why"] == ("no reason" if expected == "not_known" and answers else "")


@pytest.mark.parametrize("line, value", [
    ("static const int limit = 8;", True), ("    SPARE = 8,", True), ("enum {", True), ("    count += 1;", True),
    ("    if (a == b)", False), ("    if (a <= b)", False), ("    go();", False),
])
def test_a_line_that_can_act_somewhere_else(tmp_path, line, value):
    path = tmp_path / "fix.diff"
    path.write_text(_file("x.c", f"@@ -1 +1 @@\n-old();\n+{line}\n"), encoding="utf-8")
    assert changed_lines.read_diff(path)["lines"][0]["value"] is value
