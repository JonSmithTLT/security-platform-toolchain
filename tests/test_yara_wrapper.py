"""Run the YARA wrapper with a stand-in scanner, without a container daemon."""

import json
import os
import shutil
import sys

import pytest


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not shutil.which("jq"),
    reason="uses the Linux image's bash and jq interface",
)

# Like yara 4.5: the arguments are [namespace:]file ... target. It refuses a folder as a rule
# file, and the same rule name twice in one namespace. It reads only a file's rule names.
FAKE_YARA = r"""#!/bin/bash
[ "$1 $2" = "-N -r" ] || exit 2
shift 2
target=${!#}
seen=" "
while [ $# -gt 1 ]; do
    space=default; file=$1
    case $file in *:*) space=${file%%:*}; file=${file#*:} ;; esac
    [ -f "$file" ] || { echo "$file(1): error: input in flex scanner failed" >&2; exit 1; }
    for rule in $(sed -n 's/^rule \([A-Za-z]*\).*/\1/p' "$file"); do
        case $seen in *" $space/$rule "*) echo "$file(1): error: duplicated identifier" >&2; exit 1 ;; esac
        seen="$seen$space/$rule "
        echo "warning: rule \"$rule\" in $file(1): string may slow down scanning" >&2
        [ "$rule" = Quiet ] || echo "$rule $target/sample"
    done
    shift
done
[ -z "${FAKE_UNREADABLE:-}" ] || echo "error scanning $target/private: could not open file" >&2
"""


@pytest.fixture
def scan(tmp_path, installed):
    fake = tmp_path / "runtime" / "yara"
    fake.write_text(FAKE_YARA, encoding="utf-8")
    fake.chmod(0o700)
    rules = tmp_path / "rules"
    rules.mkdir()
    target = tmp_path / "target"
    target.mkdir()

    def run(env=None, **files):
        for name, text in files.items():
            path = rules / name.replace("__", "/").replace("_", ".")
            path.parent.mkdir(exist_ok=True)
            path.write_text(text, encoding="utf-8")
        out = tmp_path / "out"
        installed("run-yara", out, "fixture", **{"YARA_RULES": str(rules), "YARA_TARGET": str(target), **(env or {})})
        report = json.loads((out / "job-report.json").read_text(encoding="utf-8"))
        return report, (out / "logs/yara.log")

    return run


def test_every_rule_file_in_the_folder_is_used(scan):
    # Two files share a rule name. One path has a colon, which yara also uses for namespaces.
    report, log = scan(a_yar="rule Same {}\n", more__b_yara="rule Other {}\n",
                       **{"more__c:d_yar": "rule Same {}\n", "notes_txt": "rule Ignored {}\n"})
    assert report["status"] == "success"
    assert sorted(row["rule_id"] for row in report["results"]["findings"]) == ["Other", "Same", "Same"]
    assert report["finding_count"] == 3
    assert log.read_text(encoding="utf-8").count("may slow down scanning") == 3


@pytest.mark.parametrize("files", [{}, {"a_yar": "rule Quiet {}\n"}])
def test_no_match_counts_zero(scan, files):
    report, _ = scan(**files)
    assert report["status"] == "success" and report["finding_count"] == 0
    assert report["results"]["findings"] == []


def test_a_rule_error_fails_the_job_and_is_not_a_finding(scan):
    report, log = scan(a_yar="rule Twice {}\nrule Twice {}\n")
    assert report["status"] == "failure"
    assert "duplicated identifier" in log.read_text(encoding="utf-8")
    assert not any("duplicated" in row["message"] for row in report["results"]["findings"])


def test_a_file_that_yara_cannot_open_fails_the_job(scan):
    # yara itself exits 0 here. The other matches stay in the result.
    report, log = scan({"FAKE_UNREADABLE": "1"}, a_yar="rule Match {}\n")
    assert report["status"] == "failure" and report["finding_count"] == 1
    assert "could not open file" in log.read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="root can read every folder")
@pytest.mark.parametrize("name,mode", [("rules", 0), ("target", 0), ("target", 0o444)])
def test_a_folder_that_cannot_be_read_fails_the_job(scan, tmp_path, name, mode):
    closed = tmp_path / name / "closed"
    closed.mkdir()
    closed.chmod(mode)
    try:
        report, log = scan(a_yar="rule Match {}\n")
    finally:
        closed.chmod(0o700)
    assert report["status"] == "failure" and report["finding_count"] == 1
    assert "closed" in log.read_text(encoding="utf-8")


def test_links_in_the_target_do_not_fail_a_scan(scan, tmp_path):
    (tmp_path / "target/loop").symlink_to(tmp_path / "target")
    (tmp_path / "target/dangling").symlink_to(tmp_path / "absent")
    report, _ = scan(a_yar="rule Match {}\n")
    assert report["status"] == "success" and report["finding_count"] == 1


@pytest.mark.parametrize("source", ["rules", "rules/a.yar", "rules/plain.txt"])
def test_the_rules_path_can_be_a_link_or_one_file(scan, tmp_path, source):
    link = tmp_path / "link"
    link.symlink_to(tmp_path / source)
    for path in (tmp_path / source, link):
        report, _ = scan({"YARA_RULES": str(path)}, a_yar="rule Match {}\n", plain_txt="rule Match {}\n")
        assert report["status"] == "success" and report["finding_count"] == 1


@pytest.mark.parametrize("name", ["absent", "dangling"])
def test_a_missing_rules_folder_fails(scan, tmp_path, name):
    (tmp_path / "dangling").symlink_to(tmp_path / "absent")
    report, _ = scan({"YARA_RULES": str(tmp_path / name)})
    assert report["status"] == "failure" and report["finding_count"] == 0
