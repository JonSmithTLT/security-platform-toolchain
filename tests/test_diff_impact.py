"""Exercise the installed diff command against small local Git histories."""

import json
import subprocess
from pathlib import Path

import pytest

from scripts import check_smoke_job as smoke
from scripts import qualify_diff as sample


EXAMPLES = Path(__file__).resolve().parents[1] / "examples/diff-impact"


def example(name):
    text = (EXAMPLES / f"{name}.env").read_text(encoding="utf-8")
    return dict(line.split("=", 1) for line in text.splitlines())


@pytest.fixture
def run(installed, tmp_path):
    def check(repo, name, *, fail=False, **env):
        out = tmp_path / name
        p = installed("run-diff-impact", out, name, TARGET_REPO=str(repo), check=False, **env)
        assert p.returncode == int(fail), p.stderr
        report = smoke.read(out / "job-report.json")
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
    comparison = run(repo, "diff", **example("accepted"))
    assert comparison["mode"] == "commits"
    assert comparison["base_commit"] == first and comparison["head_commit"] == last
    assert comparison["changed_files"] == ["added folder/new.txt", "changed file.txt", "removed.txt"]
    assert run(repo, "same", DIFF_BASE=first, DIFF_HEAD=first)["changed_files"] == []
    run(repo, "unknown", fail=True, **example("rejected"))
    run(repo, "other", fail=True, DIFF_BASE=first, DIFF_HEAD="missing")
    run(repo, "options", fail=True, DIFF_BASE="--help")
    run(repo, "head-only", fail=True, DIFF_HEAD=first)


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
    report = smoke.read(out / "job-report.json")
    smoke.check_fixture("diff-impact", out, report)
    path = out / "results/diff-impact/raw/impact.json"
    path.write_text(json.dumps({**listing, "changed_files": ["requirements.txt", "unrelated"]}))
    with pytest.raises(ValueError, match="missing fixture inputs"):
        smoke.check_fixture("diff-impact", out, report)
    run(repo, "comparison", fail=True, DIFF_BASE="HEAD")
    run(repo, "missing", fail=True, DIFF_HEAD="v2")
    (repo / ".git").write_text("gitdir: missing\n")
    run(repo, "broken", fail=True)
    run(tmp_path / "absent", "absent-job", fail=True)


def test_nested_output_does_not_change_the_source(tmp_path, installed):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "example.txt").write_text("example")
    output = repo / "reports"
    p = installed("run-diff-impact", output, "nested", check=False, TARGET_REPO=str(repo))
    assert p.returncode == 1 and "outside the source tree" in p.stderr
    assert not output.exists()


def test_reusing_output_never_relabels_the_previous_job(tmp_path, installed, run):
    repo = tmp_path / "repo"
    sample.history(repo)
    run(repo, "first")
    saved = tmp_path / "first"
    before = {p: p.read_bytes() for p in saved.rglob("*") if p.is_file()}
    p = installed("run-diff-impact", saved, "second", check=False, TARGET_REPO=str(repo))
    assert p.returncode == 1 and "fresh artifacts directory" in p.stderr
    assert {p: p.read_bytes() for p in saved.rglob("*") if p.is_file()} == before
