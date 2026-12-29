"""What the four scans say about things that they could not read."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "images" / "scanners"))
import not_scanned  # noqa: E402


@pytest.mark.parametrize("written, name", [
    ("plain.zip", "plain.zip"),
    (r'"a\x7f.gz"', "a\x7f.gz"),
    (r'"\u00e9 \"q\"\\\n\U0001f600"', 'é "q"\\\n😀'),
    (r'"\xff.zip"', "�.zip"),
])
def test_names_in_the_log_of_gitleaks_are_read_as_go_writes_them(written, name):
    assert not_scanned.quoted(written) == name


def test_the_gaps_fit_a_command_line(tmp_path):
    rows = tmp_path / "rows"
    for code in not_scanned.MESSAGES:
        not_scanned.add(rows, [not_scanned.row(code, f"{code}{number}" + "\N{GRINNING FACE}" * 400, "x") for number in range(30)])
    gaps = not_scanned.report(rows, tmp_path / "list")
    assert len(json.dumps(gaps)) < 100_000 and all(gap["count"] == 30 and gap["at"] for gap in gaps)
    assert len((tmp_path / "list").read_text().splitlines()) == 30 * len(not_scanned.MESSAGES)


def test_what_a_tool_quotes_from_a_file_is_not_repeated(tmp_path):
    log, report = tmp_path / "log", tmp_path / "report"
    log.write_text('Error running go/gomod extractor: workspace/go.mod: could not extract: unknown directive: planted-value\n')
    (row,) = not_scanned.osv(log, "/workspace")
    assert row["path"] == "go.mod" and "planted" not in json.dumps(row)
    log.write_text("")
    report.write_text(json.dumps({"files": [{"location": {"path": "/yarn.lock"}, "unknowns": ["yarn: bad line planted-value"]}]}))
    (row,) = not_scanned.syft(log, report, "/workspace")
    assert row["path"] == "yarn.lock" and "planted" not in json.dumps(row)


def test_a_file_of_another_user_is_not_called_damaged(tmp_path):
    (tmp_path / "log").write_text("Error running javascript/packagelockjson extractor: w/package-lock.json: Open(package-lock.json): open x: permission denied\n")
    assert [row["code"] for row in not_scanned.osv(tmp_path / "log", "/w")] == ["NOT_READABLE"]


@pytest.fixture
def listed(tmp_path, monkeypatch):
    """The user's list of what to leave out."""
    def write(*lines):
        (tmp_path / "list").write_text("\n".join(lines), encoding="utf-8")
        monkeypatch.setenv("SPT_EXCLUDES", str(tmp_path / "list"))
        not_scanned.excludes.cache_clear()
    yield write
    monkeypatch.undo()
    not_scanned.excludes.cache_clear()


@pytest.mark.parametrize("line, left_out, scanned", [
    ("lib/a.zip", ["lib/a.zip"], ["lib/a.zipx", "x/lib/a.zip", "lib/aXzip", "lib"]),
    ("./lib/", ["lib", "lib/x/y"], ["libs", "a/lib"]),
    ("lib/**", ["lib", "lib/x"], ["libs"]),
    ("*.pdb", ["a.pdb", "a.pdb/x"], ["x/a.pdb", ".pdbx"]),
    ("**/*.pdb", ["a.pdb", "x/y/a.pdb"], ["a.pdb2"]),
    ("a/**/b", ["a/b", "a/x/y/b", "a/b/c"], ["a/xb", "ab"]),
    ("v?/[x]+(1).c", ["v1/[x]+(1).c"], ["v12/[x]+(1).c", "v1/x.c"]),
    ("**", ["a", "a/b"], []),
])
def test_a_line_of_the_list_names_these_paths(listed, line, left_out, scanned):
    listed("# a comment", "", f"  {line}  ")
    for archives in (False, True):
        skip = not_scanned.excluder(archives)
        assert all(map(skip, left_out)) and not any(map(skip, scanned))
    assert not_scanned.topmost(left_out[-1])[1] == 3


def test_a_name_with_a_star_is_about_files_and_not_about_those_in_an_archive(listed):
    listed("*.pem", "app.zip")
    skip = not_scanned.excluder(archives=True)
    assert not skip("other.zip!key.pem") and skip("app.zip!key.txt") and skip("a.pem")


@pytest.mark.parametrize("line", ["/lib", "../lib", "lib/../x", "lib//x", ".", "!lib", "a\\b", "a**/b", "a\x07"])
def test_a_line_that_is_no_path_is_refused(listed, line):
    listed("fine", line)
    with pytest.raises(ValueError, match="Line 2 of .*Write a path from the top"):
        not_scanned.excludes()


def test_a_lockfile_that_is_left_out_goes_out_of_the_result(listed, tmp_path, capsys):
    listed("old/yarn.lock")
    report, log = tmp_path / "report", tmp_path / "log"
    kept = {"source": {"path": "/w/yarn.lock"}, "packages": [{"groups": [{}, {}]}, {}]}
    report.write_text(json.dumps({"results": [kept, {"source": {"path": "/w/old/yarn.lock"}, "packages": [{"groups": [{}]}]}]}))
    log.write_text("Scanned /w/yarn.lock file and found 5 packages\nScanned /w/old/yarn.lock file and found 7 packages\nother\n")
    not_scanned.lockfiles("/w", report, log)
    assert json.loads(report.read_text())["results"] == [kept] and capsys.readouterr().out == "5 1 2\n"
    assert log.read_text() == "Scanned /w/yarn.lock file and found 5 packages\nother\n"
