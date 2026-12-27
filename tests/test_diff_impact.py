"""Exercise the diff worker through the source-diff file job on small local Git histories."""

import json
import os
import subprocess
import sys
from pathlib import Path

import jobs
import pytest

from scripts import check_smoke_job as smoke
from containers import qualify_file_jobs as sample


JOBS = Path(__file__).resolve().parents[1] / "scripts/file_jobs.py"


def diff(repo, out, name, *refs):
    return subprocess.run(
        [sys.executable, "-I", "-B", JOBS, "diff", "--input", repo, "--artifacts", out, *refs],
        cwd=out.parent, capture_output=True, text=True, timeout=20, env={**os.environ, "JOB_ID": name},
    )


@pytest.fixture
def run(tmp_path):
    def check(repo, name, *refs, fail=False):
        out = tmp_path / name
        p = diff(repo, out, name, *refs)
        assert p.returncode == int(fail), p.stdout
        report = jobs.file_job(p.stdout, out, p.returncode)
        result = smoke.read(out / "results/diff-impact/tool-result.json")
        assert report["job_id"] == name and result["target"] == str(repo)
        assert report["results"] == result and report["tool"] == result["tool"] == "diff-impact"
        assert report["status"] == result["status"] == ("failure" if fail else "success")
        assert type(report["exit_code"]) is int and report["exit_code"] == p.returncode
        raw = out / "results/diff-impact/raw"
        if fail:
            assert result["error"] and "changed_file_count" not in report and not raw.exists()
            return result
        impact = smoke.read(raw / "impact.json")
        names = impact["changed_files"]
        assert impact["target"] == str(repo)
        assert (raw / "changed-files.txt").read_bytes() == "".join(n + "\n" for n in names).encode()
        for doc in [report, result, impact]:
            assert doc["mode"] == impact["mode"]
            assert type(doc["changed_file_count"]) is int and doc["changed_file_count"] == len(names)
        return impact

    return check


def test_commits_ignore_dirty_checkout_and_resolve_both_refs(tmp_path, run):
    repo = tmp_path / 'project "one"'
    first, last = sample.history(repo)
    sample.modify(repo)
    comparison = run(repo, "diff", "--base", "HEAD~1", "--head", "HEAD")
    assert comparison["mode"] == "commits"
    assert comparison["base_commit"] == first and comparison["head_commit"] == last
    assert comparison["changed_files"] == sample.CHANGED
    assert run(repo, "same", "--base", first, "--head", first)["changed_files"] == []
    run(repo, "unknown", "--base", "missing-commit", fail=True)
    run(repo, "other", "--base", first, "--head", "missing", fail=True)
    run(repo, "options", "--base=--help", fail=True)
    run(repo, "head-only", "--head", first, fail=True)


def test_working_tree_and_renames(tmp_path, run):
    repo = tmp_path / "source"
    sample.history(repo)
    clean = run(repo, "clean")
    assert clean["mode"] == "working-tree" and clean["changed_files"] == []
    sample.modify(repo)
    (repo / "unchanged.txt").rename(repo / "β staged.txt")
    subprocess.run(["git", "-C", str(repo), "add", "--", "unchanged.txt", "β staged.txt"], check=True)
    dirty = run(repo, "dirty")
    assert dirty["mode"] == "working-tree"
    assert dirty["changed_files"] == ["changed file.txt", "drafts/new note.txt", "unchanged.txt", "β staged.txt"]
    (repo / "line\nbreak").write_text("not a single line")
    run(repo, "newline", fail=True)


def test_non_git_inventory_is_explicit_and_checked_by_smoke(tmp_path, run):
    repo = tmp_path / "folder"
    repo.mkdir()
    run(repo, "empty", fail=True)
    for name in ("requirements.txt", "app.py"):
        (repo / name).write_text("sample")
    (repo / "link").symlink_to(repo / "app.py")
    listing = run(repo, "inventory")
    assert listing["mode"] == "inventory" and listing["changed_files"] == ["app.py", "requirements.txt"]
    out = tmp_path / "inventory"
    report = smoke.read_report(out / "job-report.json")
    smoke.check_fixture("diff-impact", out, report)
    path = out / "results/diff-impact/raw/impact.json"
    path.write_text(json.dumps({**listing, "changed_files": ["requirements.txt", "unrelated"]}))
    with pytest.raises(ValueError, match="missing fixture inputs"):
        smoke.check_fixture("diff-impact", out, report)
    run(repo, "comparison", "--base", "HEAD", fail=True)
    run(repo, "missing", "--head", "v2", fail=True)
    (repo / ".git").write_text("gitdir: missing\n")
    run(repo, "broken", fail=True)
    run(tmp_path / "absent", "absent-job", fail=True)


def test_nested_output_does_not_change_the_source(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "example.txt").write_text("example")
    output = repo / "reports"
    p = diff(repo, output, "nested")
    assert p.returncode != 0 and json.loads(p.stdout)["error"]["code"] == "OVERLAP"
    assert not output.exists()


def test_reusing_output_never_relabels_the_previous_job(tmp_path, run):
    repo = tmp_path / "repo"
    sample.history(repo)
    run(repo, "first")
    saved = tmp_path / "first"
    before = {p: p.read_bytes() for p in saved.rglob("*") if p.is_file()}
    p = diff(repo, saved, "second")
    assert p.returncode != 0 and json.loads(p.stdout)["error"]["code"] == "NEW_DIRECTORY"
    assert {p: p.read_bytes() for p in saved.rglob("*") if p.is_file()} == before
