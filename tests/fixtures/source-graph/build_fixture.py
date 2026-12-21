#!/usr/bin/env python3
"""Build the source-graph fixture project as a Git repository with a submodule.

The project text lives next to this script: main/ is the main repository and tally/ is the
library pinned at lib/tally. A committed submodule cannot be stored as plain files, so this
script creates both repositories at DEST with fixed names, dates and content. The commit IDs
are the same on every run and are recorded in commits.json.

    build_fixture.py DEST            build both repositories and print their commit IDs
    build_fixture.py DEST --no-git   lay out the same files without Git, for compiler runs

Git runs with no global or system configuration, so local settings such as autocrlf, hooks
or signing cannot change the result. Both repositories use SHA-1 object IDs (git 2.29 or
later).
"""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
SUBMODULE = "lib/tally"
GITMODULES = f'[submodule "tally"]\n\tpath = {SUBMODULE}\n\turl = ../tally.git\n'
# Files in the main repository's first commit, with .gitmodules and the submodule pin.
FIRST = ("README",)
PERSON = ("Fixture Author", "fixture@example.invalid")
MESSAGES = {
    "tally": ("Add the tally counters", 1767600000),
    "main-1": ("Pin the tally submodule", 1767603600),
    "main-2": ("Add the counter modules", 1767607200),
}


def sources(folder):
    """Every fixture file below folder, as relative POSIX path and LF bytes."""
    found = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            found[path.relative_to(folder).as_posix()] = path.read_bytes().replace(b"\r\n", b"\n")
    return found


def lay_out(dest):
    """Write the main and submodule files under dest. Return the two file maps."""
    main, tally = sources(HERE / "main"), sources(HERE / "tally")
    for files, base in ((main, dest), (tally, dest / SUBMODULE)):
        for name, data in files.items():
            target = base / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return main, tally


def git_env():
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME=PERSON[0], GIT_AUTHOR_EMAIL=PERSON[1],
        GIT_COMMITTER_NAME=PERSON[0], GIT_COMMITTER_EMAIL=PERSON[1], TZ="UTC", LC_ALL="C",
    )
    return env


def git(repo, *args, stdin=None, env=None):
    result = subprocess.run(
        ["git", "-c", "init.defaultBranch=main", "-c", "core.autocrlf=false", *args],
        cwd=repo, input=stdin, capture_output=True, text=True, check=True, timeout=60,
        env=env or git_env(),
    )
    return result.stdout.strip()


def commit(repo, key, parent=None):
    message, when = MESSAGES[key]
    env = git_env()
    env.update(GIT_AUTHOR_DATE=f"{when} +0000", GIT_COMMITTER_DATE=f"{when} +0000")
    tree = git(repo, "write-tree")
    extra = ["-p", parent] if parent else []
    sha = git(repo, "commit-tree", tree, *extra, "-m", message, env=env)
    git(repo, "update-ref", "refs/heads/main", sha)
    return sha


def build(dest):
    """Create both repositories at dest and return their commit IDs."""
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} is not empty")
    dest.mkdir(parents=True, exist_ok=True)
    main, tally = lay_out(dest)

    sub = dest / SUBMODULE
    # Pin the hash: a git whose default is SHA-256 would give other commit IDs.
    git(sub, "init", "-q", "--object-format=sha1")
    git(sub, "add", "--", *sorted(tally))
    tally_head = commit(sub, "tally")

    (dest / ".gitmodules").write_bytes(GITMODULES.encode())
    git(dest, "init", "-q", "--object-format=sha1")
    git(dest, "add", "--", ".gitmodules", *FIRST)
    git(dest, "update-index", "--add", "--cacheinfo", f"160000,{tally_head},{SUBMODULE}")
    first = commit(dest, "main-1")
    git(dest, "add", "--", *sorted(set(main) - set(FIRST)))
    second = commit(dest, "main-2", first)
    # Register the submodule as checked out. No clone or fetch: its repository is already there.
    git(dest, "submodule", "init", "-q")
    return {"main": [first, second], "tally": [tally_head]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dest", type=Path)
    parser.add_argument("--no-git", action="store_true", help="write the files only")
    args = parser.parse_args(argv)
    if args.no_git:
        args.dest.mkdir(parents=True, exist_ok=True)
        lay_out(args.dest)
        return 0
    json.dump(build(args.dest), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
