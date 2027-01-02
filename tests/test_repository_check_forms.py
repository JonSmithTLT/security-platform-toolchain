"""The forms that the text check, the readers of its languages and the one start of all checks are built to.

The examples in fixtures/repository-checks were written by hand, and not by the programs.
"""

import json
import sys
from pathlib import Path

import pytest
from jsonschema import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "commands"), str(ROOT / "images/scanners")]

import not_scanned  # noqa: E402
import project_lists  # noqa: E402
import spt_settings  # noqa: E402
import text_form  # noqa: E402

from tests import answers  # noqa: E402

EXAMPLES = ROOT / "tests/fixtures/repository-checks"


def read(name):
    return answers.check(json.loads((EXAMPLES / name).read_text(encoding="utf-8")))["data"]


def test_each_text_is_in_both_files_and_in_the_source():
    data, lines = read("text/text.json"), (EXAMPLES / "text/text.txt").read_text(encoding="utf-8").split("\n")
    after = 1
    for item in data["items"]:
        assert item["txt_line"] == after
        assert "\n".join(lines[item["txt_line"] - 1:item["txt_end_line"]]) == item["text"]
        assert lines[item["txt_end_line"]] == ""
        after = item["txt_end_line"] + 2
        source = (EXAMPLES / "project" / item["file"]).read_text(encoding="utf-8").split("\n")[item["line"] - 1:item["end_line"]]
        assert item["text"].split()[0] in "\n".join(source)
        for word in item["words"]:
            assert lines[word["txt_line"] - 1][word["column"] - 1:].startswith(word["found"])
    assert lines[after - 1:] == [""]
    report = read("text/job-report.json")
    assert (data["count"], sum(bool(item["words"]) for item in data["items"]), data["files"]["read"]) == (len(data["items"]), 3, 3)
    assert (report["text_count"], report["marked_count"], report["file_count"]) == (data["count"], 3, 3)


def test_the_answer_of_all_checks_names_what_is_missing():
    data = read("job-report.json")
    assert {row["check"] for row in data["missing"]} == {"sbom", "image-scanner"}
    assert data["checks"]["osv-scanner"]["error"] == "NOTHING_TO_CHECK"  # which is not missing
    assert data["checks"]["secrets"]["findings"] == 1 and data["job"]["exit_code"] == 10


@pytest.mark.parametrize("name, without", [("job-report.json", "missing"), ("text/job-report.json", "text_count")])
def test_an_answer_of_a_check_that_ran_has_its_facts(name, without):
    told = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    del told["data"][without]
    with pytest.raises(ValidationError):
        answers.check(told)
    told["data"]["job"]["exit_code"] = 20  # It did not run, for example because a name in CHECKS is wrong.
    answers.check(told)


def test_the_schema_has_the_words_of_the_form():
    item = answers.schema("spt.collected-text/1")["properties"]["items"]["items"]["properties"]
    assert tuple(item["language"]["enum"]) == text_form.LANGUAGES and tuple(item["kind"]["enum"]) == text_form.WRITTEN
    assert {"file", "txt_line", "txt_end_line", "words", *text_form.Text._fields} == set(item)
    left_out = answers.schema("spt.collected-text/1")["properties"]["left_out"]["properties"]
    assert set(left_out) == {"comment", *text_form.COUNTED}


def settings(tmp_path, text):
    path = tmp_path / "spt.toml"
    path.write_text(text, encoding="utf-8")
    data, _ = spt_settings.load(path)
    return project_lists.folders(data, path), project_lists.text(data, path)


def test_folders_and_words_are_read(tmp_path):
    folders, text = settings(tmp_path, """
[folders]
tests = ["./tests/", "**/testdata/**"]
product = ["tests/simulator"]
[text]
words = { "blacklist" = "blocklist", "Parcel   Portal" = "" }
leave-out = ["tests"]
comments = true
""")
    assert folders == {"product": ("tests/simulator",), "tests": ("tests", "**/testdata"), "documents": (), "pipeline": ()}
    assert text == ({"blacklist": "blocklist", "Parcel Portal": None}, ("tests",), True)
    assert settings(tmp_path, "") == ({part: () for part in project_lists.PARTS}, ({}, (), False))


@pytest.mark.parametrize("text, said", [
    ("[folders]\ntest = ['a']", "Did you mean tests?"), ("[folders]\ntests = 'tests'", "must be a list"),
    ("[folders]\ntests = [3]", "3 is not a path"), ("[text]\nwords = ['a']", "words must be written as"),
    ("[text]\nwords = { a = 1 }", "needs a word and a text"), ("[text]\nwords = { ' ' = 'a' }", "needs a word and a text"),
    ("[text]\nwords = { Master = 'a', master = 'b' }", "twice"), ("[text]\nleave-out = ['src']", "Folders go into [folders]"),
    ("[text]\nleave-out = ['tests']", "[folders] doesn't say which"), ("[text]\nleave-out = [['tests']]", "Folders go into [folders]"),
    ("[text]\ncomments = 'yes'", "true or false"), ("[texts]\n", "Did you mean [text]?")])
def test_a_mistake_is_named(tmp_path, text, said):
    with pytest.raises(spt_settings.SettingsError) as error:
        settings(tmp_path, text)
    assert said in str(error.value) and "spt.toml" in str(error.value)


def test_paths_are_those_of_the_list_of_the_scans(tmp_path, monkeypatch):
    """Both files take the same paths and read them alike."""
    place = tmp_path / ".spt-scan-exclude"
    monkeypatch.setenv("SPT_EXCLUDES", str(place))
    for item in ("tests", "./tests/", "a/**", "a/**/**", "**", "**/a", "a/**/b", "*.md", "a b", "./", "/", "/a", "a//b", "..", "a/../b", "a/./b",
                 "a**", "a!b", "a\\b", "a\tb", " a ", "a\ufffd", "*", "?"):
        place.write_text(item, encoding="utf-8")
        not_scanned.excludes.cache_clear()
        try:
            expected = next(iter(not_scanned.excludes().values()))
        except ValueError:
            expected = None
        try:
            found = project_lists.path(item, "here")
        except spt_settings.SettingsError:
            found = None
        assert found == expected, item
    not_scanned.excludes.cache_clear()
