"""Build the small two-commit meter history used by the source-search guides and tests."""

import os
import subprocess


CALLER = "meter_report"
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
# The sample once fed a removed graph tool, which kept its index in a .gitnexus
# folder. Keep this ignore line: without it both commit IDs change, and so do
# the bundle bytes that the source-search component ships.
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
