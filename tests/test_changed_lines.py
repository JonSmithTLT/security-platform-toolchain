"""Whether the lines that a change touched run with an input: the diff, and what gdb answered. The programs are invented."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "commands"))

import changed_lines  # noqa: E402


def _lines(tmp_path: Path, text: str) -> list[tuple[str, int, bool]]:
    """(file, line, whether it can be watched)"""
    path = tmp_path / "fix.diff"
    path.write_text(text, encoding="utf-8")
    read = changed_lines.read_diff(path)
    return sorted([(item["file"], item["line"], True) for item in read["lines"]] + [(item["file"], item["line"], False) for item in read["unclear"]])


def _file(name: str, hunk: str) -> str:
    return f"--- a/{name}\n+++ b/{name}\n{hunk}"


@pytest.mark.parametrize("hunk, expected", [
    # Changed and added lines count, and not the empty ones, the comments and the braces.
    ("@@ -3,4 +3,8 @@ int f(void)\n one();\n-two();\n+two(1);\n+\n+// why\n+{\n+three();\n four();\n five();\n", [(4, True), (8, True)]),
    ("@@ -3 +3,4 @@\n one();\n+/* why\n+   two(); */\n+three();\n", [(6, True)]),
    # Lines that only went away: a line beside them, if it runs when they would have.
    ("@@ -3,5 +3,3 @@\n   one();\n-  two();\n-  three();\n \n   four();\n", [(5, True)]),
    ("@@ -3,4 +3,3 @@\n   one();\n-  two();\n }\n four();\n", [(3, True)]),
    ("@@ -3,3 +3,2 @@\n   if (a)\n-    two();\n }\n", [(4, False)]),
    ("@@ -3,3 +3,2 @@\n   one();\n-  two();\n   case 3:\n", [(3, True)]),
    # A macro acts somewhere else, with the lines that go on with it.
    ("@@ -3 +3,3 @@\n-old\n+#define A(x) \\\n+  ((x) + 1)\n+go();\n", [(3, False), (4, False), (5, True)]),
    ("@@ -3,2 +3 @@\n-#define A 1\n go();\n", [(3, False)]),
    ("@@ -3 +3 @@\n-one();\n\\ No newline at end of file\n+two();\n\\ No newline at end of file\n", [(3, True)]),
    # A line that looks like the name of a file.
    ("@@ -3,2 +3,2 @@\n--- i;\n+++ i;\n go();\n", [(3, True)]),
    # An empty line that stayed can have lost its space.
    ("@@ -3,2 +3,3 @@\n\n+two();\n three();\n", [(4, True)]),
])
def test_the_lines_of_a_diff(tmp_path, hunk, expected):
    assert _lines(tmp_path, _file("src/x.c", hunk)) == [("src/x.c", *item) for item in expected]


@pytest.mark.parametrize("old, new, expected", [
    ("a/src/x.c", "b/src/x.c", "src/x.c"), ("src/x.c", "src/x.c", "src/x.c"),
    ("app-1.0/src/x.c\t2026-01-01", "app-1.1/src/x.c\t2026-01-02", "src/x.c"), ("/dev/null", "b/src/x.c", "src/x.c"),
])
def test_the_name_of_a_changed_file(tmp_path, old, new, expected):
    assert _lines(tmp_path, f"--- {old}\n+++ {new}\n@@ -1 +1 @@\n-a();\n+b();\n") == [(expected, 1, True)]


def test_files_that_are_not_watched(tmp_path):
    path = tmp_path / "fix.diff"
    hunk = "@@ -1 +1 @@\n-a\n+b\n"
    path.write_text(_file("notes.md", hunk) + _file('x" -line 1 if system("true").c', hunk) + "--- a/gone.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n", encoding="utf-8")
    read = changed_lines.read_diff(path)
    assert read["lines"] == [{"file": 'x" -line 1 if system("true").c', "line": 1}]
    assert read["other_files"] == ["notes.md", "gone.c"] and read["other_unclear"] == "gone.c"


def test_a_long_number_is_no_hunk(tmp_path):
    with pytest.raises(ValueError, match="No changed lines"):
        _lines(tmp_path, _file("x.c", f"@@ -1 +{'9' * 5000} @@\n-a();\n+b();\n"))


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


def _change(*lines: int, **more) -> dict:
    return {"lines": [{"file": "x.c", "line": line} for line in lines], "unclear": [], "left_out": 0, "other_files": [], "other_unclear": ""} | more


def _seen(change: dict, *, exit_code: int | None = 0, code: tuple[int, ...] = (5,), **found) -> dict:
    """What gdb found: lines with code, those that ran, and those whose function ran."""
    answer = {"files": {"x.c": {"/src/x.c": list(code)} if code else {}}, "ran": [], "near": [], "unoptimized": [], "other_process": False,
              "exit_code": 0, "ended": True, "error": ""}
    return changed_lines.seen(answer | found, change, exit_code)


HERE = ["/src/x.c", 5]


@pytest.mark.parametrize("found, answer, why", [
    (_seen(_change(5), ran=[HERE]), "ran", ""),
    (_seen(_change(5)), "did_not_run", ""),
    (_seen(_change(5), exit_code=None), "not_known", "another way under gdb"),
    # The function ran. Only without optimization is that enough to say that the line did not.
    (_seen(_change(5), near=[HERE]), "not_known", "/src/x.c:5 was not seen"),
    (_seen(_change(5), near=[HERE], unoptimized=[HERE]), "did_not_run", ""),
    # One changed line that nobody could watch is enough, unless another one ran.
    (_seen(_change(5, 6)), "not_known", "x.c:6 has no code of its own"),
    (_seen(_change(5, 6), ran=[HERE]), "ran", ""),
    (_seen(_change(5, unclear=[{"file": "x.c", "line": 9, "why": "acts where it is used"}])), "not_known", "x.c:9 acts where it is used"),
    (_seen(_change(5, other_unclear="Makefile")), "not_known", "Makefile is changed too"),
    (_seen(_change(5, left_out=7)), "not_known", "the others were not watched"),
    (_seen(_change(5), code=()), "not_known", "none of the changed files"),
    (_seen(_change(5) | {"lines": [{"file": "x.c", "line": 5}, {"file": "y.c", "line": 1}]}), "not_known", "y.c is not in this build"),
    (_seen(_change(5), exit_code=3), "not_known", "another way under gdb"),
    (_seen(_change(5), other_process=True), "not_known", "another process"),
    (_seen(_change(5), other_process=True, ran=[HERE]), "ran", ""),
    (_seen(_change(5), ended=False), "not_known", "to its end"),
    (_seen(_change(5), error="ptrace: Operation not permitted"), "not_known", "Operation not permitted"),
])
def test_what_gdb_saw(found, answer, why):
    assert found["answer"] == answer and why in found["why"] and bool(found["why"]) == (answer == "not_known")
    assert found["ran"] == (["/src/x.c:5"] if answer == "ran" else [])


@pytest.mark.parametrize("answers, expected", [
    (["ran", "ran"], "ran"), (["did_not_run"], "did_not_run"), (["ran", "did_not_run"], "ran_with_some"),
    (["ran", "not_known"], "ran_with_some"), (["did_not_run", "not_known"], "not_known"), ([], "not_known"),
])
def test_the_answer_for_a_bug(answers, expected):
    said = changed_lines.of_bug([{"input": "i", "answer": one, "why": "no reason" if one == "not_known" else "", "ran": []} for one in answers])
    assert said["answer"] == expected and said["why"] == ("no reason" if expected == "not_known" and answers else "")
