"""The compare step of tests/regression: it has to notice a loss, and must not call one explained."""

import argparse
import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

KIT = Path(__file__).resolve().parent / "regression"
sys.path.insert(0, str(KIT))

import job  # noqa: E402
import regress  # noqa: E402
from areas import ghidra, source  # noqa: E402

MACHINE = {"cpu": "one", "cores": 4}


def store(results, name, lines=("a 1", "b 2"), *, facts=None, scores=None, measures=None, machine=MACHINE, failed=None, revision=1, about=None):
    folder = results / name
    (folder / "lines").mkdir(parents=True)
    text = "".join(f"{line}\n" for line in sorted(lines))
    (folder / "lines/calls.txt.gz").write_bytes(gzip.compress(text.encode(), mtime=0))
    result = {
        "format": regress.FORMAT, "name": name, "version": name, "started_at": f"2026-01-01T00:00:0{len(list(results.iterdir()))}+00:00",
        "inputs": {"public": "x"}, "machine": machine, "parts": {"part": {"seconds": 1, "failed": failed}},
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
    store(tmp_path, "2", ["z"], facts=more, revision=2, scores={"part: calls": [1, 2], "part: calls, links": [0, 1]})
    code, said = compare(tmp_path, capsys, monkeypatch)
    assert code == 0
    assert "| Other questions that only the new one has | 1 |" in said
    assert "| Questions that changed, so not compared | 1 |" in said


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
