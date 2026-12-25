"""Build the small two-commit meter history used by the source-search guides and tests."""

import os
import subprocess


SOURCE = "src/meter.c"
DECOY = "src/decoy.c"
CALLEES = ("scale_reading", "offset_reading")
SAMPLE = """/* Small meter fixture. */
int scale_reading(int x) {
    return x * 2;
}

int offset_reading(int x) {
    return x + 4;
}

int meter_report(int x) {
    return CALLEE(x);
}
"""
# An ignore line of an old tool. The exact answers that tests/test_source_search.py
# expects hold the commit IDs, and those change with this line.
IGNORE = ".gitnexus\n"


def git(repo, *args):
    """Use only the fixture. Do not inherit user hooks, configuration or author data."""
    date = "2025-01-01T00:00:00Z"
    env = dict(PATH=os.environ["PATH"], GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS="0", GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date)
    return subprocess.run(
        ["git", "-c", "user.name=Example", "-c", "user.email=example@example.invalid",
         "-c", f"core.hooksPath={os.devnull}", *args],
        cwd=repo, env=env, check=True, capture_output=True, text=True, timeout=15,
    ).stdout.strip()


LARGE_FILES, LARGE_CODE = 21_000, 40


def large(repo):
    """Add a commit on a branch of its own that no small reader can hold: over 20,000 files and 40 MiB of C. Return its ID.

    The checkout and its branch stay as they are. The word tally is on line 2 of every hundredth note, and in each C file.
    """
    comment = "/*" + "\n   Nothing to see here, only text." * 29_000 + "\n*/\n"
    out = ["commit refs/heads/large\ncommitter Example <example@example.invalid> 1735689600 +0000\ndata 5\nlarge\n"]

    def add(path, text):
        out.append(f"M 100644 inline {path}\ndata {len(text)}\n{text}\n")

    for number in range(LARGE_FILES):
        add(f"notes/{number // 1000:02}/{number:05}.txt", f"note {number}\n" + "tally\n" * (number % 100 == 0))
    add("code/tally.h", "struct tally { int seen; };\nextern struct tally tally;\n")
    for number in range(LARGE_CODE):
        add(f"code/part{number:02}.c", f'#include "tally.h"\n{comment}void part{number}(int on)\n{{\n    if (on > {number})\n'
                                       "        tally.seen++;\n}\n")
    subprocess.run(["git", "fast-import", "--quiet"], cwd=repo, input="".join(out), text=True, check=True, timeout=60)
    return git(repo, "rev-parse", "refs/heads/large")


def history(root):
    """Create root/original with two commits on main and root/meter.bundle. Return both commit IDs."""
    original = root / "original"
    original.mkdir()
    git(original, "init", "-q")
    git(original, "symbolic-ref", "HEAD", "refs/heads/main")
    (original / "src").mkdir()
    (original / ".gitignore").write_text(IGNORE)
    (original / DECOY).write_text("/* Same name, different file. */\nint meter_report(int x) {\n    return x;\n}\n")
    commits = []
    for name in CALLEES:
        (original / SOURCE).write_text(SAMPLE.replace("CALLEE", name))
        git(original, "add", "--all")
        git(original, "commit", "-qm", name)
        commits.append(git(original, "rev-parse", "HEAD"))
    git(original, "bundle", "create", str(root / "meter.bundle"), "refs/heads/main")
    return commits
