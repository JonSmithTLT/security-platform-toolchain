#!/usr/bin/env python3
"""Check the Python and shell code with Ruff, ty, Pyrefly and ShellCheck, which must be on PATH.

A finding of today is a line in known-findings.txt. A new one fails. One that is gone leaves the list: here by itself, on
CI with a note. This check never adds one: repair a new finding, or say in the code why it is none.

Exit status: 0 nothing new, 1 new findings, 2 a tool could not run.
"""

import os
import re
import subprocess
import sys
import tempfile
import tomllib
import venv
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KNOWN = ROOT / ".github/ci/known-findings.txt"
ON_CI = os.environ.get("GITHUB_ACTIONS") == "true"
HEAD = """\
# What check_code.py found when it was added: file, rule, how often, message. Most are no mistakes: the tool cannot
# see what the code around it makes sure of. A line goes away when its finding does. None is added.
"""
FINDING = {
    "ruff": re.compile(r"(?P<path>.+?):(?P<line>\d+):\d+: (?P<rule>[\w-]+):? (?:\[\*\] )?(?P<text>.+)"),
    "ty": re.compile(r"(?P<path>.+?):(?P<line>\d+):\d+: \w+\[(?P<rule>[\w-]+)\] (?P<text>.+)"),
    "pyrefly": re.compile(r"\s*\w+ (?P<path>.+?):(?P<line>\d+):[\d:-]+: (?P<text>.+) \[(?P<rule>[\w-]+)\]"),
    "shellcheck": re.compile(r"(?P<path>.+?):(?P<line>\d+):\d+: \w+: (?P<text>.+) \[(?P<rule>SC\d+)\]"),
}
SUMMARY = re.compile(r"Found \d+ (errors?|diagnostics?)\.?|All checks passed!|.* with .*`--(fix|unsafe-fixes)\b.*|")
# Each tool has to find these, or it does not check what it seems to.
CONTROL = {
    "ruff": ("control.py", "def same():\n    pass\n\n\ndef same():\n    pass\n", "F811"),
    "ty": ("control.py", "def one(value):\n    return value\n\n\none()\n", "missing-argument"),
    "pyrefly": ("control.py", "def three():\n    return 1, 2, 3\n\n\none, two = three()\n", "bad-unpacking"),
    "shellcheck": ("control.sh", "#!/usr/bin/env bash\ncd /somewhere\n", "SC2164"),
}
AGAIN = {"ruff": "# noqa: RULE - why", "ty": "# ty: ignore[RULE] - why", "pyrefly": "# pyrefly: ignore[RULE] - why",
         "shellcheck": "# shellcheck disable=RULE  # why"}


class Failed(Exception):
    pass


def commands(empty):
    roots = tomllib.loads((ROOT / "ty.toml").read_text(encoding="utf-8"))["environment"]["root"]
    return {
        "ruff": ["ruff", "check", "--config", str(ROOT / "ruff.toml"), "--no-cache", "--output-format", "concise", "--force-exclude", "--"],
        # Without the packages of this machine, or the answer would depend on them.
        "ty": ["ty", "check", "--config-file", str(ROOT / "ty.toml"), "--python", str(empty), "--output-format", "concise", "--"],
        # Only what ty misses. The other rules say much about good code.
        "pyrefly": ["pyrefly", "check", "--only", "bad-unpacking", "--error", "bad-unpacking", "--preset", "default",
                    "--check-unannotated-defs=true", "--infer-return-types", "checked", "--python-version", "3.12", "--python-platform", "linux",
                    "--skip-interpreter-query", *(word for folder in roots for word in ("--search-path", folder)),
                    "--output-format", "min-text", "--summary=none", "--"],
        # Rocky's cp is GNU's, so SC2336 says nothing here.
        "shellcheck": ["shellcheck", "--norc", "--severity=warning", "--exclude=SC2336", "--format=gcc", "--"],
    }


def run(tool, command, files):
    """The findings of a tool in these files, as (path, line, rule, text)."""
    # Settings of this machine, such as for colors, would change what comes out.
    environment = {name: value for name, value in os.environ.items() if not name.startswith(("RUFF_", "TY_", "PYREFLY_", "SHELLCHECK_", "FORCE_COLOR", "CLICOLOR"))}
    try:
        done = subprocess.run([*command, *files], cwd=ROOT, env=environment, capture_output=True, text=True, check=False)
    except OSError as error:
        raise Failed(f"{tool} could not start: {error}") from error
    if done.returncode not in (0, 1):
        raise Failed(f"{tool} ended with status {done.returncode}:\n{done.stderr or done.stdout}")
    found = []
    for line in done.stdout.split("\n"):
        if match := FINDING[tool].fullmatch(line):
            # The number of another line changes with every edit above it.
            found.append((match["path"], int(match["line"]), match["rule"], re.sub(r"\bline \d+", "line N", match["text"])))
        elif not SUMMARY.fullmatch(line):
            raise Failed(f"{tool} wrote a line that this check cannot read:\n{line}")
    if bool(found) != bool(done.returncode):
        raise Failed(f"{tool} ended with status {done.returncode}, but {len(found)} findings could be read:\n{done.stdout}{done.stderr}")
    return found


def check(tool, command, files):
    name, text, rule = CONTROL[tool]
    with tempfile.TemporaryDirectory() as folder:
        planted = Path(folder, name)
        planted.write_text(text, encoding="utf-8")
        if rule not in {found[2] for found in run(tool, command, [str(planted)])}:
            raise Failed(f"{tool} did not find the mistake that was planted for it ({rule})")
    return run(tool, command, files)


def tracked():
    """The files of the repository, also those that are new and not added yet."""
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            cwd=ROOT, stdout=subprocess.PIPE, check=True).stdout
    python, shell = [], []
    for name in sorted({os.fsdecode(name) for name in listed.split(b"\0") if name}):
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix in (".py", ".sh"):
            (python if path.suffix == ".py" else shell).append(name)
        elif not path.suffix:
            with path.open("rb") as file:
                first = file.readline(200)
            if first.startswith(b"#!"):
                if b"python" in first:
                    python.append(name)
                elif re.search(rb"\b(ba)?sh\b", first):
                    shell.append(name)
    return python, shell


def main():
    python, shell = tracked()
    if not python or not shell:
        raise Failed("no Python or no shell files were found")
    print(f"Checking {len(python)} Python files with Ruff, ty and Pyrefly, and {len(shell)} shell scripts with ShellCheck", flush=True)
    with tempfile.TemporaryDirectory() as work, ThreadPoolExecutor() as pool:
        venv.create(Path(work) / "empty", with_pip=False)
        jobs = {tool: pool.submit(check, tool, command, shell if tool == "shellcheck" else python)
                for tool, command in commands(Path(work) / "empty").items()}
        found = [(*finding, tool) for tool, job in jobs.items() for finding in job.result()]

    known = Counter()
    for line in KNOWN.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            path, rule, count, text = line.split("  ", 3)
            known[path, rule, text] = int(count)
    now, new = Counter(), []
    for path, line, rule, text, tool in sorted(found):
        now[path, rule, text] += 1
        new.append((path, line, rule, text, tool))
    # Which of several alike is the new one cannot be told, so all of them are shown.
    new = [(path, line, rule, text, tool) for path, line, rule, text, tool in new if now[path, rule, text] > known[path, rule, text]]
    if gone := (known - now).total():
        if ON_CI:
            print(f"{gone} known findings are gone. The next run of this check outside CI takes them off the list.")
        elif new:
            # After a syntax error, Ruff does not look for the others in that file. They are not gone.
            print(f"{gone} known findings do not show. They stay on the list until nothing is new.")
        else:
            KNOWN.write_text(HEAD + "".join(f"{path}  {rule}  {count}  {text}\n" for (path, rule, text), count in sorted((known & now).items())), encoding="utf-8")
            print(f"{gone} known findings are gone, so they are off the list now. Commit {KNOWN.relative_to(ROOT)} with your change.")
    for path, line, rule, text, tool in new:
        print(f"{path}:{line}: {text} ({tool} {rule})")
        if ON_CI:
            print(f"::error file={path},line={line},title={tool} {rule}::{text.replace('%', '%25')}")
    if new:
        print(f"\n{len(new)} new. Repair each, or say at its line why it is no mistake: "
              + ", ".join(f"{tool} {AGAIN[tool]}" for tool in sorted({finding[4] for finding in new})))
        return 1
    print(f"Nothing new. {(known & now).total()} known findings are left.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Failed, OSError, subprocess.CalledProcessError) as error:
        print(f"check_code: {error}", file=sys.stderr)
        sys.exit(2)
