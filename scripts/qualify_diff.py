#!/usr/bin/env python3
"""Verify the loaded diff-impact image against a disposable local Git history."""

import argparse
import json
import os
import subprocess
from pathlib import Path


CHANGED = ["added folder/new.txt", "changed file.txt", "removed.txt"]
WORKING = ["changed file.txt", "drafts/new note.txt"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def history(repo):
    """Make two known commits without the caller's Git config, hooks or identity."""
    repo.mkdir()

    def git(*args):
        env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        return subprocess.run(
            ["git", "-c", "user.name=Example", "-c", "user.email=example@example.invalid",
             "-c", "core.hooksPath=/dev/null", *args],
            cwd=repo, env=env, check=True, capture_output=True, text=True, timeout=15,
        ).stdout.strip()

    def save(label):
        git("add", "--all")
        git("commit", "-qm", label)
        return git("rev-parse", "HEAD")

    git("init", "-q")
    (repo / "unchanged.txt").write_text("stable\n")
    (repo / "removed.txt").write_text("old\n")
    (repo / "changed file.txt").write_text("first\n")
    first = save("first")
    (repo / "changed file.txt").write_text("second\n")
    (repo / "removed.txt").unlink()
    (repo / "added folder").mkdir()
    (repo / "added folder/new.txt").write_text("new\n")
    return first, save("second")


def modify(repo):
    (repo / "changed file.txt").write_text("a local change\n")
    (repo / "drafts").mkdir()
    (repo / "drafts/new note.txt").write_text("untracked\n")


def read(path):
    require(path.is_file() and not path.is_symlink(), f"missing report: {path}")
    info = path.stat()
    require((info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and os.access(path, os.R_OK | os.W_OK),
            f"check output ownership: {path}")
    return path.read_bytes()


def check(out, job, code, mode, names, commits):
    report = json.loads(read(out / "job-report.json"))
    folder = out / "results/diff-impact"
    result = json.loads(read(folder / "tool-result.json"))
    raw = folder / "raw"
    status = "success" if mode else "failure"
    require(code == int(not mode) and type(report["exit_code"]) is int and report["exit_code"] == code,
            f"{job} unexpected exit code {code}")
    require(report["job_id"] == job and report["results"] == result, f"{job} stale report")
    for data in (report, result):
        require(data["tool"] == "diff-impact" and data["status"] == status, f"{job} wrong verdict")
    require(result["target"] == "/workspace", "wrong source mount")
    if not mode:
        require(result.get("error") and not raw.exists() and "changed_file_count" not in report,
                f"{job} presented a failure as a file list")
        return

    impact = json.loads(read(raw / "impact.json"))
    require(impact["target"] == "/workspace" and impact["changed_files"] == names, f"{job} wrong paths")
    require(read(raw / "changed-files.txt") == "".join(n + "\n" for n in names).encode(),
            f"{job} text and JSON disagree")
    for data in (report, result, impact):
        count = data["changed_file_count"]
        require(data["mode"] == mode and type(count) is int and count == len(names), f"{job} wrong mode or count")
    if commits:
        for data in (impact, result):
            require((data["base_commit"], data["head_commit"]) == commits, f"{job} wrong revisions")


def qualify(engine, image, root):
    identity = (["--userns=keep-id:uid=1001,gid=1001"] if engine == "podman" else
                ["--user", f"{os.getuid()}:{os.getgid()}"])

    def run(name, source, mode=None, names=None, base="", head="HEAD", commits=None):
        out = root / name
        out.mkdir(mode=0o700)
        job = "diff-" + name
        proc = subprocess.run([
            engine, "run", "--rm", "--network=none", "--pull=never", "--read-only", *identity,
            "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec",
            "-v", f"{source}:/workspace:ro,Z", "-v", f"{out}:/artifacts:rw,Z", "-e", f"JOB_ID={job}",
            "-e", f"DIFF_BASE={base}", "-e", f"DIFF_HEAD={head}", image,
        ], stdin=subprocess.DEVNULL, timeout=60)
        check(out, job, proc.returncode, mode, names, commits)

    repo = root / "sample project"
    first, last = history(repo)
    run("clean", repo, "working-tree", [])
    modify(repo)
    run("commits", repo, "commits", CHANGED, first, last, (first, last))
    run("same", repo, "commits", [], last, last, (last, last))
    run("working", repo, "working-tree", WORKING)
    run("unknown", repo, base="missing-commit")
    source = root / "copy"
    source.mkdir()
    (source / "release notes.txt").write_text("example\n")
    run("inventory", source, "inventory", ["release notes.txt"])
    run("no-history", source, base=first)

    print(f"Verified {first}..{last} | {len(CHANGED)} changed paths, {len(WORKING)} local paths")
    print(f"Checks passed. Inspect {root / 'commits/results/diff-impact/raw/impact.json'}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for inputs and reports")
    parser.add_argument("image")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("use a non-root receiving user")
    if not args.image or args.image.startswith("-") or any(c.isspace() for c in args.image):
        parser.error("expected a local image reference")
    try:
        output = args.output.resolve()
        require(not args.output.is_symlink() and ":" not in str(output), "choose a new output path without a colon")
        output.mkdir(mode=0o700)
        qualify(args.engine, args.image, output)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Diff qualification failed: {exc}") from exc


if __name__ == "__main__":
    main()
