#!/usr/bin/env python3
"""Find in about two minutes what would otherwise turn a check on GitHub red later.

    make check

It works out by itself which branch the work goes into and what changed. It runs the quick checks of SPT CI, then the tests:
first those that name a changed file, then the others from small to large, until the time is up. It says what it left out.
GitHub runs everything, so a pass here is no pass there.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import run_tests

ROOT = Path(__file__).resolve().parents[2]


def git(*words):
    return subprocess.run(["git", *words], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def goes_into():
    """The main or version branch that this work left last."""
    names = git("for-each-ref", "--format=%(refname:short)", "refs/remotes/origin").split()
    bases = [name for name in names if re.fullmatch(r"origin/(main|\d+(\.\d+)+)", name)]
    # Work that left main is just as far from a version branch that has all of main.
    return min(bases, key=lambda name: (int(git("rev-list", "--count", f"{name}..HEAD")), name != "origin/main", name), default=None)


NOBODY = 65534


def as_nobody(scratch):
    """How to start a test when root runs this: as another user, because tests about closed folders say nothing for root."""
    if os.geteuid():
        return {}
    home = Path(scratch) / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f"[safe]\n\tdirectory = {ROOT}\n", encoding="utf-8")
    for folder in (Path(scratch), home):
        os.chown(folder, NOBODY, NOBODY)
    if subprocess.run(["ls", ROOT], user=NOBODY, group=NOBODY, extra_groups=[], capture_output=True).returncode:
        raise SystemExit(f"Root runs the tests as another user, and that one can't read {ROOT}. Use a clone outside root's own folder.")
    return {"user": NOBODY, "group": NOBODY, "extra_groups": [], "env": {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin"}}


def python():
    """A Python with the pinned packages of the checks. The first run makes it, and a changed list makes a new one."""
    listed = ROOT / ".github/ci/requirements.txt"
    # Root's own folder is closed to the user that the tests run as.
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") if os.geteuid() else Path("/var/cache")
    folder = cache / f"spt-checks/{hashlib.sha256(listed.read_bytes()).hexdigest()[:16]}"
    if not (folder / "ready").is_file():
        print("Getting the packages of the checks, once", flush=True)
        subprocess.run([sys.executable, "-m", "venv", "--clear", folder], check=True)
        subprocess.run([folder / "bin/python", "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--require-hashes",
                        "--only-binary=:all:", "-r", listed], check=True)
        (folder / "ready").touch()
    return folder / "bin/python"


def ordered(changed):
    """All test files: those that changed or name a changed file, then the rest, each from small to large."""
    # test_search_index.py says search_index, and a check of an image says qualify-images.sh.
    names = {Path(name).stem for name in changed} - {"__init__", "README", "Dockerfile", "index", "conftest"}
    said = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(names)))})\b") if names else None
    near, others = [], []
    for path in [path for folder in (".github/ci", "tests") for path in (ROOT / folder).rglob("test_*.py")]:
        name = path.relative_to(ROOT).as_posix()
        close = name in changed or said and said.search(path.read_text(encoding="utf-8"))
        (near if close else others).append((path.stat().st_size, name))
    return [name for _, name in sorted(near)], [name for _, name in sorted(others)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--minutes", type=float, default=2, help="for the tests (default 2)")
    args = parser.parse_args()
    run_tests.let_tests_be_stopped()
    base = goes_into()
    if not base:
        print("There is no origin/main here to compare with.", file=sys.stderr)
        return 2
    start = git("merge-base", base, "HEAD").strip()
    changed = {*git("diff", "--name-only", start).splitlines(), *git("ls-files", "--others", "--exclude-standard").splitlines()}
    waiting = git("status", "--porcelain").splitlines()
    print(f"{len(changed)} files changed since {base}", flush=True)
    if waiting:
        print(f"NOT COMMITTED: {len(waiting)} files. Several checks only see what is committed.", flush=True)
    here = python()
    checks = {
        "Source analysis": ["bash", ".github/ci/check.sh", "analyze"],
        "Documentation": [here, "scripts/check_docs.py"],
        "Hidden text": [here, "scripts/check_agent_text.py"],
        "Hidden text in commit messages": [here, "scripts/check_agent_text.py", "--commits", f"{start}..HEAD"],
        "One place for each fact": [here, ".github/ci/check_places.py"],
        "File job versions": [here, ".github/ci/check_component_versions.py", base, "origin/main"],
    }
    failed, late = [], []
    end = time.monotonic() + args.minutes * 60
    near, others = ordered(changed)
    print(f"{len(near)} test files name something that changed. They come first.", flush=True)
    # Most tests wait more than they compute.
    with tempfile.TemporaryDirectory(prefix="spt-tests-") as scratch, ThreadPoolExecutor(len(checks)) as quick, \
            ThreadPoolExecutor(2 * (os.cpu_count() or 1)) as pool, run_tests.ended_by_ctrl_c(quick, pool):
        options = as_nobody(scratch)
        runs = {quick.submit(subprocess.run, words, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True): name
                for name, words in checks.items()}
        runs |= {pool.submit(run_tests.run, name, scratch, end, here, **options): name for name in [*near, *others]}
        for run in as_completed(runs):
            name, done = runs[run], run.result()
            code, said = (done.returncode, done.stdout) if name in checks else done[1:3]
            if code is None:
                late.append(name)
            elif code not in (0, run_tests.NOTHING_RAN if name not in checks else 0):
                failed.append(name)
                print(f"\nFAILED: {name}\n{said.strip()}\n", flush=True)
            elif name in checks:
                print(f"ok       {name}", flush=True)
                for line in said.splitlines():
                    if "known-findings.txt" in line:  # The check changed the list, which has to go with the push.
                        print(f"         {line}", flush=True)
    print(f"\n{len(near) + len(others) - len(late)} of {len(near) + len(others)} test files ran.")
    if late:
        print(f"Left to GitHub: {', '.join(sorted(late))}")
    print("Always left to GitHub: the search for secrets, new dependencies, the text of the pull request, and everything in the images.")
    print(f"FAILED: {', '.join(failed)}" if failed else "Nothing failed here.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
