"""The one reader of all answers: that it refuses what the guide does not allow, and pages as the guide says."""

import copy
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import one_reader

ROOT = Path(__file__).resolve().parents[1]
GAP = {"code": "NOT_SEARCHED", "message": "Two files were not searched", "count": 2, "at": ["a", "b"]}
ANSWERS = {
    "ok": {"data": {"rows": [1]}},
    "partial": {"data": {"rows": [1]}, "gaps": [GAP]},
    "empty": {"data": {"rows": []}},
    "unknown": {"data": {"rows": []}, "gaps": [GAP]},
    "running": {"data": {"progress": {"text": "Reading", "done": 1, "total": 4, "percent": 25}}},
    "error": {"error": {"code": "BUSY", "message": "Try again", "retry": "same"}},
}


def made(status, **changes):
    return {"schema": "spt.answer/1", "data_schema": "spt.sample/1", "status": status, "gaps": [], "next": None, "data": None, "error": None,
            **copy.deepcopy(ANSWERS[status]), **changes}


def test_each_status_is_read():
    read = {status: one_reader.read(json.dumps(made(status))) for status in ANSWERS}
    assert [status for status, said in read.items() if said.is_none] == ["empty"]
    assert read["unknown"].lacks == {"NOT_SEARCHED": 2} and read["running"].progress == ("Reading", 1, 4, 25)
    assert (read["error"].failed, read["error"].retry, read["error"].text) == ("BUSY", "same", "failed: BUSY, Try again")
    assert read["partial"].text == "partial, but: Two files were not searched"


@pytest.mark.parametrize("status, changes", [
    ("ok", {"schema": "spt.answer/2"}), ("ok", {"more": 1}), ("ok", {"gaps": [GAP]}), ("ok", {"data": None}), ("ok", {"data": []}), ("ok", {"data_schema": None}),
    ("ok", {"next": {}}), ("ok", {"next": 3}), ("ok", {"error": ANSWERS["error"]["error"]}), ("empty", {"gaps": [GAP]}), ("partial", {"gaps": []}),
    ("unknown", {"gaps": []}), ("partial", {"gaps": [{**GAP, "count": 1}]}), ("partial", {"gaps": [{"code": "X"}]}), ("partial", {"gaps": [{**GAP, "at": ["a"] * 21}]}),
    ("running", {"data": {}}), ("running", {"data": {"progress": {"text": "Reading"}}}), ("running", {"gaps": [GAP]}),
    ("error", {"error": None}), ("error", {"error": {"code": "BUSY", "message": "Try again", "retry": "later"}}), ("error", {"status": "failed"})])
def test_what_the_guide_does_not_allow_is_refused(status, changes):
    with pytest.raises(one_reader.Unreadable):
        one_reader.read({**made(status), **changes})


def test_pages_are_put_together_as_the_guide_says():
    asked = []

    def ask(arguments):
        asked.append(arguments)
        place = arguments.get("cursor", 0)
        return made("ok", data={"rows": [place]}, next={"query": "x", "cursor": place + 1} if place < 2 else None)

    assert [page.data["rows"] for page in one_reader.pages(ask, {"query": "x"})] == [[0], [1], [2]]
    assert asked[1:] == [{"query": "x", "cursor": 1}, {"query": "x", "cursor": 2}]
    # Work that goes on gives all rows again.
    turns = iter([made("partial", data={"rows": [1], "unfinished": True}, next={"go": 1}), made("ok", data={"rows": [1, 2]})])
    assert [page.data["rows"] for page in one_reader.pages(lambda _: next(turns), {})] == [[1, 2]]
    with pytest.raises(one_reader.Unreadable, match="same page"):
        one_reader.pages(lambda _: made("ok", next={"query": "x"}), {"query": "x"})


def test_next_becomes_the_options_of_a_command():
    assert one_reader.options({"query": ["a", "-b"], "ignore_case": True, "limit": 5, "word": False}) == ["--query=a", "--query=-b", "--ignore-case", "--limit=5"]


def test_it_knows_no_product():
    source = (ROOT / "tests/one_reader.py").read_text(encoding="utf-8")
    assert set(re.findall(r"spt\.[a-z-]+/\d", source)) == {"spt.answer/1", "spt.search/1"}   # The second one is only an example in a comment.
    assert not re.search(r"^\s*(from|import) (?!json|os|sys|collections|dataclasses|pathlib)", source, re.MULTILINE)


def test_the_command_reads_a_folder(tmp_path):
    def read():
        return subprocess.run([sys.executable, "-I", ROOT / "tests/one_reader.py", tmp_path], capture_output=True, text=True, check=False)

    assert read().returncode == 1
    (tmp_path / "one.json").write_text(json.dumps(made("ok"), indent=2))
    (tmp_path / "lines.jsonl").write_text("no answer\n" + json.dumps(made("running")) + "\n" + json.dumps(made("running")) + "\n")
    done = read()
    assert done.returncode == 0 and done.stdout.split() == ["spt.sample/1", "ok", "1", "spt.sample/1", "running", "2"]
    (tmp_path / "wrong.json").write_text(json.dumps(made("ok", gaps=[GAP])))
    assert read().returncode == 1 and "wrong.json: ok with gaps" in read().stdout


@pytest.mark.parametrize("command, code", [
    (("scripts/check_runtime_mounts.py",), 2), (("common/spt_export.py",), 2), (("commands/finding_report.py",), 2),
    (("commands/finding_store.py",), 2), (("scripts/file_job_pack.py",), 1), (("scripts/file_jobs.py",), 2),
    (("scripts/spt", "find-fix", "--json"), 2), (("scripts/spt", "replace-ghidra", "--json"), 2)])
def test_a_command_with_a_wrong_option_still_prints_one_answer(command, code):
    done = subprocess.run([sys.executable, *command, "--no-such-option"], cwd=ROOT, capture_output=True, text=True)
    said = one_reader.read(done.stdout)
    assert (done.returncode, said.status, said.failed, said.retry) == (code, "error", "INVALID_ARGUMENTS", "no"), done.stderr


def test_work_that_goes_on_can_ask_the_same_question_again():
    """As the Ghidra tools do. A page that is whole must not."""
    replies = [made("partial", data={"rows": [1], "unfinished": True}, gaps=[GAP], next={"name": "a"}), made("ok", data={"rows": [1, 2]})]
    assert [page.data["rows"] for page in one_reader.pages(lambda _: replies.pop(0), {"name": "a"})] == [[1, 2]]
    with pytest.raises(one_reader.Unreadable, match="same page"):
        one_reader.pages(lambda _: made("ok", next={"name": "a"}), {"name": "a"})


@pytest.mark.parametrize("answer", [
    made("error", data={"rows": []}, data_schema=None), made("error", data_schema=5), made("error", next={"a": 1}), made("running", next={"a": 1}),
    made("partial", gaps=["NOT_SEARCHED"]), made("partial", gaps=[{**GAP, "percent": "half"}]), made("error", error="BUSY"),
    made("running", data={"progress": {"text": "Reading", "done": "one", "total": None, "percent": None}}), made("ok", data={"job": {}})])
def test_a_broken_part_of_an_answer_is_refused(answer):
    with pytest.raises(one_reader.Unreadable):
        one_reader.read(answer)


def test_the_command_does_not_pass_over_an_answer_that_was_cut_off(tmp_path):
    def reads(*places):
        return subprocess.run([sys.executable, "-I", ROOT / "tests/one_reader.py", *places], capture_output=True, text=True)

    (tmp_path / "good.json").write_text(json.dumps(made("ok")))
    assert reads(tmp_path).returncode == 0
    assert reads(tmp_path, tmp_path / "nothing").returncode == 1
    (tmp_path / "all.json").write_text(json.dumps([{"tool": "a", "answer": made("ok")}, {"tool": "b", "answer": made("empty")}]))
    assert "empty     1" in reads(tmp_path).stdout
    (tmp_path / "job-report.json").write_text(json.dumps(made("ok"), indent=1)[:-20])
    done = reads(tmp_path)
    assert done.returncode == 1 and "job-report.json: not there, or cut off" in done.stdout
