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
