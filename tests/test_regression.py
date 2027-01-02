"""The compare step of tests/regression: it has to notice a loss, and must not call one explained."""

import argparse
import gzip
import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent / "regression"
sys.path.insert(0, str(KIT))

import job  # noqa: E402
import regress  # noqa: E402
from areas import bugs, ghidra, runs, source, web  # noqa: E402

MACHINE = {"cpu": "one", "cores": 4}


def store(results, name, lines=("a 1", "b 2"), *, facts=None, scores=None, measures=None, machine=MACHINE, failed=None, revision=1, about=None, complete=True, left_out=()):
    folder = results / name
    (folder / "lines").mkdir(parents=True)
    text = "".join(f"{line}\n" for line in sorted(lines))
    (folder / "lines/calls.txt.gz").write_bytes(gzip.compress(text.encode(), mtime=0))
    result = {
        "format": regress.FORMAT, "name": name, "version": name, "started_at": f"2026-01-01T00:00:0{len(list(results.iterdir()))}+00:00",
        "inputs": {"public": "x"}, "machine": machine, "complete": complete, "left_out": list(left_out), "parts": {"part": {"seconds": 1, "failed": failed}},
        "facts": {"part: calls": {"revision": revision, "count": len(lines), "sha256": hashlib.sha256(text.encode()).hexdigest(), "file": "lines/calls.txt.gz"},
                  **(facts or {})},
        "scores": scores or {}, "measures": measures or {}, "about": about or {}}
    (folder / "result.json").write_text(json.dumps(result))


def compare(results, capsys, monkeypatch, rules=(), command=("compare", "1", "2")):
    explained = results / "explained.json"
    explained.write_text(json.dumps(list(rules)))
    monkeypatch.setattr(regress, "EXPLAINED", explained)
    monkeypatch.setattr(sys, "argv", ["regress.py", "--results", str(results), *command])
    code = regress.main()
    return code, capsys.readouterr().out


def rule(**more):
    return {"question": "part: *", "from": ["1"], "to": ["2"], "why": "a new column", "named_in": "MIGRATING", **more}


def test_equal_results_pass(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2")
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 0
    assert "| Answers that are the same | 1 |" in said


def test_a_lost_line_fails_and_is_shown(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1"])
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "1 the same, 1 only in the old one, 0 only in the new one" in said
    assert "- b 2" in said


def test_an_explained_addition_passes_but_does_not_cover_a_loss(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1", "b 2", "c 3"])
    assert compare(tmp_path, capsys, monkeypatch, [rule()])[0] == 0
    store(tmp_path / "lost", "1")
    store(tmp_path / "lost", "2", ["a 1", "c 3"])
    assert compare(tmp_path / "lost", capsys, monkeypatch, [rule()])[0] == 1
    assert compare(tmp_path / "lost", capsys, monkeypatch, [rule(lost=1)])[0] == 0


def test_an_explanation_is_only_for_its_versions(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1", "b 2", "c 3"])
    assert compare(tmp_path, capsys, monkeypatch, [rule(to=["3"])])[0] == 1


@pytest.mark.parametrize(("old", "new", "code"), [([9, 10], [8, 10], 1), ([8, 10], [9, 10], 0), (0, 1, 1), (2, 1, 0)])
def test_a_score_that_got_worse_fails(tmp_path, capsys, monkeypatch, old, new, code):
    store(tmp_path, "1", scores={"part: right": old})
    store(tmp_path, "2", scores={"part: right": new})
    got, said = compare(tmp_path, capsys, monkeypatch, [rule()])
    assert got == code
    assert ("WORSE" in said) == bool(code)


def test_new_questions_and_changed_ones_keep_old_results_useful(tmp_path, capsys, monkeypatch):
    more = {"part: more": {"revision": 1, "value": 3}}
    store(tmp_path, "1", scores={"part: calls": [2, 2], "part: calls, links": [1, 1]})
    store(tmp_path, "2", ["z"], facts=more, revision=2, scores={"part: calls": [3, 3], "part: calls, links": [2, 2]})
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 0
    assert "| Other questions that only the new one has | 1 |" in said
    assert "| Questions that changed, so not compared | 1 |" in said


@pytest.mark.parametrize("score", [[0, 3], [2, 3], [0, 0], 1])
def test_a_new_feature_has_to_give_all_its_right_answers(tmp_path, capsys, monkeypatch, score):
    """There is no older score to compare it with."""
    store(tmp_path, "1")
    store(tmp_path, "2", facts={"part: page": {"revision": 1, "value": 3}}, scores={"part: page": score}, about={"part: page": {"since": "2"}})
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "| Scores that are new, and not all right | 1 |" in said
    assert "NOT ALL RIGHT" in said


def test_a_raised_revision_does_not_hide_a_wrong_answer(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", scores={"part: calls, links": [2, 2]})
    store(tmp_path, "2", ["z"], revision=2, scores={"part: calls, links": [1, 2]})
    assert compare(tmp_path, capsys, monkeypatch)[0] == 1


def test_a_score_that_is_gone_fails(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", scores={"part: calls": [2, 2]})
    store(tmp_path, "2")
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "| part: calls | 2 of 2 | - | GONE |" in said


def small(value):
    return {"part: check": {"revision": 1, "value": value}}


@pytest.mark.parametrize(("now", "code"), [({"error": "NO_TESTS"}, 0), (None, 1), ({"error": "OTHER"}, 1), ({"exit_code": 0}, 1)])
def test_a_small_answer_is_explained_only_with_its_new_value(tmp_path, capsys, monkeypatch, now, code):
    store(tmp_path, "1", facts=small({"error": None, "exit_code": 1}))
    store(tmp_path, "2", facts=small({"error": "NO_TESTS", "exit_code": 1}))
    assert compare(tmp_path, capsys, monkeypatch, [rule(**({"now": now} if now else {}))])[0] == code


def test_an_explained_place_does_not_cover_another(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", facts=small({"error": None, "exit_code": 1}))
    store(tmp_path, "2", facts=small({"error": "NO_TESTS", "exit_code": 0}))
    assert compare(tmp_path, capsys, monkeypatch, [rule(now={"error": "NO_TESTS"})])[0] == 1


def test_an_entry_can_say_how_many_lines_are_new(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1", "b 2", "c 3", "d 4"])
    assert compare(tmp_path, capsys, monkeypatch, [rule(added=2)])[0] == 0
    assert compare(tmp_path, capsys, monkeypatch, [rule(added=1)])[0] == 1


def test_a_run_that_was_cut_off_is_never_a_pass(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", complete=False)
    store(tmp_path, "2")
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "NOT COMPLETE: 1" in said


def test_parts_that_nobody_asked_are_named(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", left_out=["web"])
    store(tmp_path, "2", left_out=["web"])
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 0
    assert "Not asked in 1: web" in said
    assert "Not asked in 2: web" in said


@pytest.mark.parametrize(("only", "said"), [("ghidar-*", "No part has the name ghidar-*"), ("fuzz-private", "needs --private")])
def test_a_run_without_any_part_is_refused_and_leaves_nothing(tmp_path, monkeypatch, only, said):
    monkeypatch.setattr(regress.os, "getuid", lambda: 1000)
    monkeypatch.setattr(sys, "argv", ["regress.py", "--results", str(tmp_path / "results"), "run", "1", "--tag", "1", "--inputs", str(tmp_path), "--only", only])
    with pytest.raises(SystemExit) as stopped:
        regress.main()
    assert said in str(stopped.value)
    assert not (tmp_path / "results").exists()


def test_an_answer_with_too_many_pages_is_no_answer(monkeypatch):
    monkeypatch.setattr(job, "answer", lambda reply: reply)

    class Session:
        def call(self, tool, arguments):
            return {"status": "ok", "error": None, "gaps": [], "data": {"rows": [arguments["offset"]]}, "next": {"offset": arguments["offset"] + 1}}

    with pytest.raises(job.Failed, match="more than 5 pages"):
        ghidra.everything(Session(), "functions", {"offset": 0}, most=5)


@pytest.mark.parametrize(("last", "gaps"), [([], {"CUT"}), (["TIME_BUDGET"], {"CUT", "TIME_BUDGET"})])
def test_a_page_that_ran_out_of_time_is_a_gap_only_at_the_end(monkeypatch, last, gaps):
    pages = [{"status": "ok", "error": None, "gaps": ["CUT", "TIME_BUDGET"], "data": {"rows": [1]}, "next": {"cursor": "a"}},
             {"status": "ok", "error": None, "gaps": last, "data": {"rows": [2]}, "next": None}]
    monkeypatch.setattr(job, "answer", lambda reply: reply)

    class Session:
        def call(self, tool, arguments):
            return pages.pop(0)

    assert ghidra.everything(Session(), "field_accesses", {}) == ([1, 2], gaps, None)


def test_codes_for_gaps_are_an_answer_since_2_0(tmp_path):
    kit = regress.Kit(argparse.Namespace(version="2.0", tag="2.0", keep=None), tmp_path, tmp_path, None)
    kit.gaps("trace", {"B", "A"})
    assert kit.facts == {"trace, gaps": {"revision": 1, "value": ["A", "B"]}}
    kit.gaps("other", set(), revision=2)
    assert kit.facts["other, gaps"]["revision"] == 2
    assert kit.about.pop("other, gaps")
    assert kit.about == {"trace, gaps": {"since": "2.0"}}


def test_a_folder_of_raw_exports_is_not_mixed(tmp_path):
    (tmp_path / "export").mkdir()
    kit = regress.Kit(argparse.Namespace(version="1", tag="1", keep=str(tmp_path / "keep")), tmp_path, tmp_path, None)
    kit.keep_folder("export", tmp_path / "export")
    with pytest.raises(FileExistsError):
        kit.keep_folder("export", tmp_path / "export")


def test_a_question_that_is_no_longer_answered_fails(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", facts={"part: more": {"revision": 1, "value": 3}})
    store(tmp_path, "2")
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "## Only in the old one\n\npart: more" in said


def test_a_part_that_failed_is_never_a_pass(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", failed="Failed: no answer")
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 1
    assert "FAILED part: None / Failed: no answer" in said


def test_times_count_only_on_the_same_machine(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", measures={"part: job": {"seconds": 10, "size": 1_000_000}})
    store(tmp_path, "2", measures={"part: job": {"seconds": 30, "size": 2_000_000}})
    assert "| part: job | seconds | 10 | 30 | +200% |" in compare(tmp_path, capsys, monkeypatch)[1]
    store(tmp_path / "other", "1", measures={"part: job": {"seconds": 10, "size": 1_000_000}})
    store(tmp_path / "other", "2", measures={"part: job": {"seconds": 30, "size": 2_000_000}}, machine={"cpu": "two"})
    said = compare(tmp_path / "other", capsys, monkeypatch)[1]
    assert "seconds" not in said
    assert "| part: job | size | 1,000,000 | 2,000,000 | +100% |" in said


def test_counts_are_compared_between_machines(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", measures={"part: job": {"pages": 200, "looks": 90}})
    store(tmp_path, "2", measures={"part: job": {"pages": 900, "looks": 95}}, machine={"cpu": "two"})
    said = compare(tmp_path, capsys, monkeypatch)[1]
    assert "| part: job | pages | 200 | 900 | +350% |" in said and "looks" not in said


@pytest.mark.parametrize("old,new,passes,said", [
    ({}, {"count": 200, "most": 200}, True, "| Counts above their limit | 0 |"),
    ({}, {"count": 7.2, "most": 5}, False, "| part: job | 7.2 | 5 | ABOVE |"),
    # Being no worse than the older version is no excuse.
    ({"count": 9_000, "most": 200}, {"count": 5_000, "most": 200}, False, "| part: job | 5,000 | 200 | ABOVE |"),
    ({}, {"count": 9_000, "most": 200, "waits_for": "a repair"}, True, "| part: job | 9,000 | 200 | waits for: a repair |"),
    ({"count": 9, "most": 200}, {"count": 9, "most": 200, "waits_for": "a repair"}, False, "| part: job | | | GONE, OR WAITS AGAIN |"),
    ({"count": 9_000, "most": 200, "waits_for": "a repair"}, {}, False, "| part: job | | | GONE, OR WAITS AGAIN |"),
    ({"count": 9, "most": 200}, {}, False, "| part: job | | | GONE, OR WAITS AGAIN |"),
])
def test_a_count_is_judged_by_its_limit_alone(tmp_path, capsys, monkeypatch, old, new, passes, said):
    for name, limit in (("1", old), ("2", new)):
        store(tmp_path, name)
        path = tmp_path / name / "result.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "limits": {"part: job": limit} if limit else {}}))
    code, text = compare(tmp_path, capsys, monkeypatch)
    assert (code == 0) == passes and said in text


def test_sqlite_reads_in_a_way_that_is_counted():
    """What comes through mmap is not in the count of the kernel, so every limit would pass."""
    root = regress.HERE.parents[1]
    assert not [path.name for folder in ("commands", "common") for path in (root / folder).rglob("*")
                if path.suffix in (".py", ".sql") and "mmap_size" in path.read_text().lower()]


def test_every_limit_says_what_it_counts():
    rows = json.loads((regress.HERE / "questions/reads.json").read_text())
    assert {row["part"] for row in rows} == {"store", "source", "ghidra-export"}
    assert all("growth" not in row or row["part"] == "store" and "most" in row for row in rows)
    # A name that nobody reads would be a limit that never counts.
    assert {key for row in rows for key in row} - {"waits_for"} == {"id", "since", "part", "tool", "of", "arguments", "in_program", "right", "most",
                                                                    "growth", "most_looks", "most_pages"}
    # Without a right answer, one that is empty or wrong would be the cheapest.
    assert all("right" in row or row["id"] in ("no-such-word", "export") for row in rows)


def test_inputs_that_changed_stop_the_run(tmp_path):
    (tmp_path / "a").write_text("one")
    listed = subprocess.run(["sha256sum", "a"], cwd=tmp_path, capture_output=True, text=True, check=True).stdout
    (tmp_path / "SHA256SUMS").write_text(listed)
    assert regress.digests(tmp_path) == hashlib.sha256(listed.encode()).hexdigest()
    (tmp_path / "a").write_text("two")
    with pytest.raises(SystemExit, match="1 of the inputs"):
        regress.digests(tmp_path)


def test_two_functions_of_one_name_make_no_wrong_write():
    """A row of an export names its function only by name."""
    facts = {"functions": ["00001000 twin 10", "00002000 twin 10"], "calls": [],
             "global-access": [json.dumps({"access_kind": "write", "address": "00009000", "width": 4, "function_name": "twin", "possible": False, "method": "direct"})]}
    code = {"F": {"4096": [0, ["twin"]], "8192": [0, ["twin"]]}, "edges": {}}
    write = [8200, 0x9000, "write", "mov", 4]
    score = ghidra.export_score(facts, code, {"4096": [], "8192": [write]})
    assert score["wrong writes called certain"] == 0
    assert score["writes to globals found"] == [1, 1]
    assert ghidra.export_score(facts, code, {"4096": [], "8192": []})["wrong writes called certain"] == 1


@pytest.mark.parametrize(("code", "site", "same", "right", "wanted"), [
    ("int f();", "00000010", 2, 1, 1), ("int g();", "00000010", 1, 1, 1), ("int f();", "00000011", 2, 0, 2), ("int f();", "00000010'), ('f', '00000012", 2, 1, 2)])
def test_the_sqlite_file_of_an_export_is_checked(tmp_path, monkeypatch, code, site, same, right, wanted):
    with sqlite3.connect(tmp_path / "export.sqlite") as file:
        file.executescript(f"CREATE TABLE function (name, c); INSERT INTO function VALUES ('f', '{code}'), ('no_c', NULL);"
                           f"CREATE TABLE calls (caller, site); INSERT INTO calls VALUES ('f', '{site}');")
    (tmp_path / "questions").mkdir()
    (tmp_path / "questions/sqlite.json").write_text(json.dumps([{"id": "who", "since": "2.0", "program": "one", "sql": "SELECT * FROM calls", "right": ["f 00000010"]}]))
    found = {"c-code": {f"00000001 f {job.digest('int f();')}", f"00000002 no_c {job.digest('')}"}}
    kit = regress.Kit(argparse.Namespace(version="2.0", tag="2.0", keep=None), tmp_path, tmp_path, None)
    kit.here = tmp_path
    ghidra.ask_sqlite(kit, "another", tmp_path, found)
    assert not kit.scores
    ghidra.ask_sqlite(kit, "one", tmp_path, found)
    assert kit.scores == {"one/SQLite who": [right, wanted], "one/SQLite, functions with the C of the records": [same, 2]}


def test_an_old_version_without_the_bug_commands_is_not_asked(tmp_path):
    kit = regress.Kit(argparse.Namespace(version="1.0.0-rc.1", tag="1.0.0-rc.1", keep=None), tmp_path, tmp_path, None)
    bugs.bugs(kit)
    assert not kit.facts and not kit.scores
    assert set(kit.about) == {"find-fix", "how-bad", "store", "ticket"}


def test_a_large_project_is_asked_again_until_it_is_read(monkeypatch):
    answers = ["TRACE_NOT_READY", "TRACE_NOT_READY", "NAME_NOT_FOUND"]
    monkeypatch.setattr(source.time, "sleep", lambda _: None)
    monkeypatch.setattr(job, "answer", lambda reply: {"error": reply})

    class Server:
        def call(self, tool, arguments):
            return answers.pop(0)

    source.ready(Server(), "big")
    assert answers == []


def test_a_write_to_a_constant_is_impossible():
    rows = [{"access_kind": kind, "address": at, "possible": True} for kind, at in
            (("write", "00001000"), ("write", "00009000"), ("read", "00001000"), ("write", "EXTERNAL:0001"), ("rmw", "000010ff"))]
    assert ghidra.impossible_writes({"global-access": [json.dumps(row) for row in rows]}, [(0x9000, 0xA000)]) == 2


@pytest.mark.parametrize(("version", "number"), [("1.0.0-rc.1", (1, 0, 0)), ("v2.0", (2, 0, 0)), ("2.0-abc1234", (2, 0, 0)), ("10.2.1", (10, 2, 1))])
def test_the_number_of_a_version(version, number):
    assert regress.number_of(version) == number
    assert regress.number_of("trial") > number


@pytest.mark.parametrize(("one", "other", "later"), [
    ("2.0.0", "1.9.9", True), ("2.0.0", "2.0.0-rc.2", True), ("2.0.0-rc.10", "2.0.0-rc.2", True), ("2.0.0-rc.1", "2.0.0-rc.1", False),
    ("2.0.0-rc.1", "2.0.0", False), ("2.0-abc1234", "2.0.0-rc.1", False), ("2.0.0-rc.1", "2.0-abc1234", False)])
def test_which_version_comes_later(one, other, later):
    assert regress.comes_later(one, other) == later


def test_a_feature_that_came_later_is_no_loss_of_the_old_version(tmp_path, capsys, monkeypatch):
    new = {"part: page": {"revision": 1, "value": 3}, "part: page, record": {"revision": 1, "value": 4}}
    store(tmp_path, "1")
    store(tmp_path, "2", facts=new, about={"part: page": {"since": "2", "requirement": "R9"}})
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 0
    assert "| Questions about features that the old one did not have yet | 2 |" in said
    assert "| Other questions that only the new one has | 0 |" in said


def test_a_difference_names_the_requirements(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1"], about={"part: calls": {"requirement": "R3"}})
    assert "**part: calls**, proves requirement R3" in compare(tmp_path, capsys, monkeypatch)[1]
    assert "(MIGRATING, requirement R4)" in compare(tmp_path, capsys, monkeypatch, [rule(lost=1, requirement="R4")])[1]


def test_check_compares_with_all_but_later_versions(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1", ["a 1", "b 2", "c 3"])
    store(tmp_path, "2")
    store(tmp_path, "3")
    store(tmp_path, "4", ["z"])
    code, said = compare(tmp_path, capsys, monkeypatch, command=("check", "3"))
    assert code == 1
    assert "| 1 | needs a person |\n| 2 | nothing open |" in said


def test_check_leaves_out_later_release_candidates(tmp_path, capsys, monkeypatch):
    for version in ("1.0.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0"):
        store(tmp_path, version)
    said = compare(tmp_path, capsys, monkeypatch, command=("check", "2.0.0-rc.2"))[1]
    assert said.endswith("| 1.0.0 | nothing open |\n| 2.0.0-rc.1 | nothing open |\n")


def test_an_old_version_is_not_asked_about_a_later_feature(tmp_path):
    (tmp_path / "questions").mkdir()
    (tmp_path / "questions/x.json").write_text(json.dumps([{"id": "old"}, {"id": "new", "since": "2.0", "requirement": "R1"}]))
    for version, asked in (("1.0.0-rc.1", ["old"]), ("2.0.0-rc.1", ["old", "new"]), ("3.0.0", ["old", "new"])):
        kit = regress.Kit(argparse.Namespace(version=version, tag=version, keep=None), tmp_path, tmp_path, None)
        kit.here = tmp_path
        assert [row["id"] for row in kit.questions("x")] == asked
        assert kit.about == {"new": {"since": "2.0", "requirement": "R1"}}


def test_every_question_has_its_own_name():
    for path in sorted((KIT / "questions").glob("*.json")):
        names = [row["id"] for row in json.loads(path.read_text())]
        assert len(names) == len(set(names)), path.name


def test_a_line_that_varies_by_itself_does_not_hide_another(tmp_path, capsys, monkeypatch):
    varies = {"question": "part: calls", "varies": "^b ", "why": "two forms"}
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1", "b 3"])
    assert compare(tmp_path, capsys, monkeypatch, [varies])[0] == 0
    store(tmp_path / "lost", "1")
    store(tmp_path / "lost", "2", ["b 3"])
    assert compare(tmp_path / "lost", capsys, monkeypatch, [varies])[0] == 1


def test_a_line_that_varies_is_still_missed_when_it_is_gone(tmp_path, capsys, monkeypatch):
    varies = {"question": "part: calls", "varies": "^b ", "why": "two forms"}
    store(tmp_path, "1")
    store(tmp_path, "2", ["a 1"])
    code, said = compare(tmp_path, capsys, monkeypatch, [varies])
    assert code == 1
    assert "- b 2" in said


def test_a_loss_among_several_lines_that_vary_shows(tmp_path, capsys, monkeypatch):
    varies = {"question": "part: calls", "varies": "^b ", "why": "two forms"}
    store(tmp_path, "1", ["a 1", "b 2", "b 3"])
    store(tmp_path, "2", ["a 1", "b 4"])
    assert compare(tmp_path, capsys, monkeypatch, [varies])[0] == 1


def test_a_result_in_an_older_form_is_refused(tmp_path, capsys, monkeypatch):
    store(tmp_path, "1")
    store(tmp_path, "2")
    path = tmp_path / "1/result.json"
    path.write_text(path.read_text().replace(regress.FORMAT, "spt.regression/1"))
    with pytest.raises(SystemExit, match="has the format spt.regression/1"):
        compare(tmp_path, capsys, monkeypatch)


def test_a_folder_for_raw_exports_is_refused_before_the_run(tmp_path, monkeypatch):
    monkeypatch.setattr(regress.os, "getuid", lambda: 1000)
    monkeypatch.setattr(sys, "argv", ["regress.py", "--results", str(tmp_path / "results"), "run", "1", "--tag", "1", "--inputs", str(tmp_path), "--keep", str(tmp_path)])
    with pytest.raises(SystemExit, match="is there already"):
        regress.main()
    assert not (tmp_path / "results").exists()


def test_every_entry_says_where_it_is_named():
    for entry in json.loads(regress.EXPLAINED.read_text()):
        assert entry["why"]
        assert "varies" in entry or (entry["from"] and entry["to"] and entry["named_in"])


def test_a_version_without_the_evidence_pages_is_not_asked(tmp_path):
    kit = regress.Kit(argparse.Namespace(version="2.0", tag="2.0", keep=None), tmp_path, tmp_path, None)
    web.PARTS["web-evidence"](kit)
    assert (kit.facts, kit.scores, kit.about) == ({}, {}, {})
    assert [regress.Kit(argparse.Namespace(version=None, tag=tag, keep=None), tmp_path, tmp_path, None).has("2.1") for tag in ("2.0.3", "2.1.0-rc.1", "2.10")] == [False, True, True]


def test_runs_are_asked_only_of_a_version_with_them_and_only_with_its_own_images(tmp_path, monkeypatch):
    """`spt run` takes the images with the tag `latest`. Answers of another version's images must not get this name."""
    monkeypatch.setattr(runs.job, "docker", lambda *words: argparse.Namespace(stdout=words[-1].rpartition(":")[2]))
    older, this = (regress.Kit(argparse.Namespace(version=version, tag="x", registry="x", keep=None), tmp_path, tmp_path, None) for version in ("2.1.2", "2.2"))
    runs.runs(older)
    assert (older.facts, older.scores, older.about) == ({}, {}, {})
    with pytest.raises(job.Failed, match="native-rocky8:latest is not the image with the tag x"):
        runs.runs(this)


def test_what_a_record_says_of_this_machine_is_left_out():
    record = {"kind": "build", "project": "/home/a/app", "ended": None, "compiler": "gcc", "source": {"edits": [{"path": "new.h"}]}, "options": {"program": "/home/a/app/build-spt/gcc-0123456789ab/reader"},
              "images": [], "inputs": [{"files": 1, "bytes": 2, "sha256": "x"}], "data": [], "steps": [], "made": [{"path": "build-spt/gcc16-0123456789ab/reader", "compilers": ["a"], "build_id": None}]}
    said = runs.told({"data": {"name": "build 1", "record": record}, "gaps": ["B", "A"]})
    assert said["options"] == {"program": "PROJECT/build-spt/gcc-IMAGE/reader"}
    assert (said["made"], said["gaps"], said["edits"], said["inputs"]) == ([["build-spt/gcc16-IMAGE/reader", 1, False]], ["A", "B"], ["new.h"], [[1, 2]])


def test_the_two_parts_of_the_frontend_can_run_in_one_result(tmp_path, monkeypatch):
    """Both keep their lines in one folder, so a name that both use would stop the second one."""
    inputs = tmp_path / "in/examples"
    for name in ("react-app", "evidence-app/src", "frontend-packages", "frontend-browser-smoke"):
        (inputs / name).mkdir(parents=True)
    for name in ("react-app/vite.config.mts", "frontend-packages/package.json", "frontend-packages/package-lock.json", "frontend-browser-smoke/check.cjs"):
        (inputs / name).write_text("")
    (inputs / "evidence-app/src/line-diff.ts").write_text("if (numbers.size > 0xd800) return")
    monkeypatch.setattr(web.job, "run", lambda *_, **__: {"code": 0, "out": "  ✓  1 [firefox] › a › b (1s)\n  1 passed\n", "err": ""})
    for part in ("web", "web-evidence"):
        (tmp_path / part).mkdir()
        web.PARTS[part](regress.Kit(argparse.Namespace(version="2.1", tag="x", registry="x", keep=None, inputs=tmp_path / "in"), tmp_path, tmp_path / part, None))
    assert {"browser-tests.txt.gz", "evidence-tests.txt.gz"} <= {path.name for path in (tmp_path / "lines").iterdir()}


def kit_for(version, folder):
    return regress.Kit(argparse.Namespace(version=version, tag=version, keep=None), folder, folder, None)


def test_a_version_without_the_facts_or_the_one_command_is_not_asked(tmp_path):
    kit = kit_for("2.1.0", tmp_path)
    web.one_command(kit)
    ghidra.kinds(kit)
    assert not kit.facts and not kit.scores


RIGHT = {"kind": "program", "damaged": None, "named_functions": 3, "languages": {"C": 1}, "likely": [], "debug_info": {"in_file": True, "versions": [4], "separate": None}}
TOLD = {"kind": "program", "damaged": None, "named_functions": 3, "languages": {"names": ["C"], "source_files": {"C": 1}, "likely": []},
        "debug_info": {"in_file": True, "versions": [4], "separate": None, "elsewhere": False, "used": True}}


@pytest.mark.parametrize(("change", "missing"), [
    ({}, 0), ({"named_functions": 4}, 1), ({"kind": None}, 1), ({"languages": {"names": ["C++"], "source_files": {"C": 1}, "likely": []}}, 1),
    ({"debug_info": {**TOLD["debug_info"], "used": False}}, 1), ({"debug_info": {**TOLD["debug_info"], "versions": []}}, 1)])
def test_a_wrong_fact_about_a_program_is_counted(tmp_path, change, missing):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"program": {"facts": {**TOLD, **change}}}))
    kit = kit_for("2.1.2", tmp_path)
    ghidra.facts_of(kit, {"id": "x", "right": RIGHT}, manifest)
    given, wanted = kit.scores["facts/x"]
    assert wanted - given == missing


def test_an_export_without_facts_has_none_right(tmp_path):
    """Also not those whose right answer is none, such as `damaged`."""
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"program": {}}))
    kit = kit_for("2.1.2", tmp_path)
    ghidra.facts_of(kit, {"id": "x", "right": RIGHT}, manifest)
    assert kit.scores["facts/x"] == [0, 11]


def test_a_step_that_was_not_seen_or_says_something_else_is_not_right(tmp_path):
    rows = json.loads((KIT / "questions/steps.json").read_text())
    said = [{"name": row["id"], "detail": row["detail"], "text": row["right"] + ": 3 of 9"} for row in rows[1:]]
    said.append({**said[-1], "text": "writing the records"})
    kit = kit_for("2.1.2", tmp_path)
    ghidra.steps_of(kit, "a line\n" + "".join(json.dumps({"data": {"progress": one}}) + "\n" for one in [None, *said]))
    assert list(kit.scores.values()) == [[0, 1], [1, 1], [1, 1], [0, 1]]


@pytest.mark.parametrize(("change", "right"), [({}, 4), ({"tried": ["larger_limits"]}, 3), ({"c": None}, 1), ({"c": "first_part(value + 0x425d4)"}, 3)])
def test_the_c_of_a_very_large_function(tmp_path, change, right):
    (tmp_path / "records").mkdir()
    code = {"c": "x = first_part(value + 0x425d4); return last_part(x ^ 0x4cb2f);", **change}
    (tmp_path / "records/function-1.jsonl").write_text(json.dumps({"name": "giant", "body_size": 165024, "decompiled": code}) + "\n")
    kit = kit_for("2.1.2", tmp_path)
    ghidra.giant_of(kit, tmp_path)
    assert kit.scores["giant"] == [right, 4]


def test_the_place_of_a_call_comes_from_the_source(tmp_path):
    (tmp_path / "x.c").write_text("one();\ntwo();\ntwo(1);\n")
    assert bugs.place(tmp_path / "x.c", "one()") == "x.c:1"
    with pytest.raises(job.Failed):
        bugs.place(tmp_path / "x.c", "two(")
