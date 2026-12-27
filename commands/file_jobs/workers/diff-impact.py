#!/usr/bin/env python3
"""Record an exact file list and distinguish Git comparisons from inventories."""

import json
import stat
import subprocess


def git(repo, *args):
    # Do not refresh the index or run file monitoring on a read-only bind.
    result = subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
        stdin=subprocess.DEVNULL, capture_output=True,
    )
    # Git can still return zero when it warns that a directory was skipped.
    if result.returncode or result.stderr.strip():
        detail = result.stderr.decode(errors="replace").strip()
        raise ValueError(f"git {args[0]} failed: {detail}")
    return result.stdout


def commit(repo, ref):
    if ref.startswith("-") or not ref.strip():
        raise ValueError("expected a Git revision")
    return git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def inventory(repo):
    pending = [repo]
    while pending:
        for entry in pending.pop().iterdir():
            mode = entry.lstat().st_mode
            if entry.name == ".git":
                raise ValueError("select a single Git worktree root or a source-only copy")
            if stat.S_ISDIR(mode):
                pending.append(entry)
            elif stat.S_ISREG(mode):
                yield entry.relative_to(repo).as_posix()


def inspect(repo, base, head):
    entries = {p.name for p in repo.iterdir()}
    if ".git" not in entries:
        if base or head != "HEAD" or {"HEAD", "objects", "refs"} <= entries:
            raise ValueError("mount the root of a Git worktree including its .git directory")
        files = sorted(inventory(repo))
        if not files:
            raise ValueError("no files to inventory, check the source mount")
        return {"mode": "inventory"}, files
    if git(repo, "rev-parse", "--is-inside-work-tree", "--show-prefix") != b"true\n\n":
        raise ValueError("mount the root of a Git worktree")

    if base:
        first, last = commit(repo, base), commit(repo, head)
        details = {"mode": "commits", "base_commit": first, "head_commit": last}
        raw = git(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                  "--name-only", "-z", first, last, "--")
        names = [name.decode() for name in raw.split(b"\0") if name]
    else:
        if head != "HEAD":
            raise ValueError("set DIFF_BASE when selecting DIFF_HEAD")
        details = {"mode": "working-tree"}
        raw = git(repo, "status", "--porcelain=v1", "-z", "--no-renames", "--untracked-files=all")
        # Each NUL-terminated record begins with two status bytes and a space.
        names = [record[3:].decode() for record in raw.split(b"\0") if record]
    return details, sorted(set(names))


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
