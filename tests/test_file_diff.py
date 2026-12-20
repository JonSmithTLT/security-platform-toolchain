"""Compare real file jobs with the installed diff wrapper on private fixtures."""

import json
import os
import subprocess
import sys
from pathlib import Path

from scripts import check_smoke_job as smoke
from scripts import qualify_diff as sample


CLI = Path(__file__).resolve().parents[1] / "scripts/file_jobs.py"
RAW = Path("results/diff-impact/raw")


def run(repo, out, *refs):
    # Neither a shell's Git selection nor a missing external report command
    # should change a file job. Use an empty search path on the receiver.
    return subprocess.run(
        [sys.executable, "-I", "-B", CLI, "diff", "--input", repo, "--artifacts", out, *refs],
        cwd=repo.parent, text=True, capture_output=True, timeout=20,
        env={"PATH": str(repo.parent / "no-tools"), "JOB_ID": "paths",
             "GIT_DIR": str(repo.parent / "unrelated"), "GIT_INDEX_FILE": str(repo.parent / "absent")},
    )


def verify(repo, out, mode, expected, *refs):
    proc = run(repo, out, *refs)
    assert proc.returncode == int(mode is None), proc.stderr
    report = json.loads((out / "job-report.json").read_bytes())
    result = json.loads((out / RAW.parent / "tool-result.json").read_bytes())
    assert report["job_id"] == "paths" and report["results"] == result
    assert report["tool"] == result["tool"] == "diff-impact" and result["target"] == str(repo)
    assert report["status"] == result["status"] == ("success" if mode else "failure")
    assert type(report["exit_code"]) is int and report["exit_code"] == proc.returncode
    assert (out / "logs/diff-impact.log").read_bytes()
    if not mode:
        assert result["error"] and "changed_file_count" not in report and not (out / RAW).exists()
        return report
    data = json.loads((out / RAW / "impact.json").read_bytes())
    assert data["changed_files"] == expected
    assert (out / RAW / "changed-files.txt").read_bytes() == "".join(s + "\n" for s in expected).encode()
    for doc in (report, result, data):
        assert doc["mode"] == mode
        assert type(doc["changed_file_count"]) is int and doc["changed_file_count"] == len(expected)
    return report


def compare_wrapper(installed, repo, out, report, **refs):
    legacy = out.with_name("old-" + out.name)
    proc = installed("run-diff-impact", legacy, "paths", TARGET_REPO=str(repo), check=False, **refs)
    assert proc.returncode == report["exit_code"]
    old = json.loads((legacy / "job-report.json").read_bytes())
    for key in old.keys() - {"timestamp", "duration_seconds"}:
        assert report[key] == old[key]
    if proc.returncode:
        assert not (legacy / RAW).exists()
        return
    for filename in ("impact.json", "changed-files.txt"):
        assert (out / RAW / filename).read_bytes() == (legacy / RAW / filename).read_bytes()


def test_commit_pair_and_local_work_are_distinct(tmp_path, installed):
    repo = tmp_path / 'project "one"'
    first, last = sample.history(repo)
    verify(repo, tmp_path / "clean", "working-tree", [])
    sample.modify(repo)
    (repo / "unchanged.txt").rename(repo / "β staged.txt")
    subprocess.run(["git", "-C", repo, "add", "--", "unchanged.txt", "β staged.txt"],
                   check=True, timeout=15,
                   env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    before = (repo / ".git/index").read_bytes()
    pair = tmp_path / "one pair"
    report = verify(repo, pair, "commits", sample.CHANGED, "--base", "HEAD~1", "--head", last)
    assert (report["results"]["base_commit"], report["results"]["head_commit"]) == (first, last)
    compare_wrapper(installed, repo, pair, report, DIFF_BASE="HEAD~1", DIFF_HEAD=last)
    dirty = tmp_path / "local"
    names = [*sample.WORKING, "unchanged.txt", "β staged.txt"]
    compare_wrapper(installed, repo, dirty, verify(repo, dirty, "working-tree", names))
    assert (repo / ".git/index").read_bytes() == before
    verify(repo, tmp_path / "same", "commits", [], "--base", last)
    verify(repo, tmp_path / "missing", None, None, "--base", "no-such-commit")
    verify(repo, tmp_path / "head-only", None, None, "--head", first)


def test_loose_files_and_failed_comparisons(tmp_path, installed):
    repo = tmp_path / "copy"
    repo.mkdir()
    verify(repo, tmp_path / "empty", None, None)
    for name in ("app.py", "requirements.txt"):
        (repo / name).write_text("sample\n", encoding="utf-8")
    (repo / "link").symlink_to(repo / "app.py")
    out = tmp_path / "inventory"
    report = verify(repo, out, "inventory", ["app.py", "requirements.txt"])
    smoke.check_fixture("diff-impact", out, report)
    compare_wrapper(installed, repo, out, report)
    refused = tmp_path / "no-git"
    failure = verify(repo, refused, None, None, "--base", "HEAD")
    compare_wrapper(installed, repo, refused, failure, DIFF_BASE="HEAD")
    (repo / "line\nbreak").write_bytes(b"data")
    verify(repo, tmp_path / "newline", None, None)


def test_artifacts_stay_separate_and_cannot_be_relabelled(tmp_path):
    repo = tmp_path / "project"
    sample.history(repo)
    out = tmp_path / "report"
    verify(repo, out, "working-tree", [])
    prior = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    sample.modify(repo)
    assert run(repo, out).returncode != 0
    assert prior == {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert run(repo, repo / "artifacts").returncode != 0
    assert not (repo / "artifacts").exists()
