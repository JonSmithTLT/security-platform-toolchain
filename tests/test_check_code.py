"""The check of the Python and shell code, with stand-ins for Ruff, ty, Pyrefly and ShellCheck."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ".github/ci/check_code.py"
KNOWN = ".github/ci/known-findings.txt"

# Finds a rule in each line that names it, as "# finds: RULE", and in the planted mistake.
TOOL = """\
#!{python}
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
with open(os.environ["CALLS"], "a", encoding="utf-8") as calls:
    print(json.dumps([name, sys.argv[1:]]), file=calls)
if os.environ.get("BROKEN") == name:
    print(os.environ.get("SAYS", ""))
    sys.exit(int(os.environ["STATUS"]))
form, control = {{
    "ruff": ("{{0}}:{{1}}:1: {{2}} found in {{3}}", "F811"),
    "ty": ("{{0}}:{{1}}:1: error[{{2}}] found in {{3}}", "missing-argument"),
    "pyrefly": ("ERROR {{0}}:{{1}}:1-9: found in {{3}} [{{2}}]", "bad-unpacking"),
    "shellcheck": ("{{0}}:{{1}}:1: warning: found in {{3}} [{{2}}]", "SC2164"),
}}[name]
status = 0
for path in sys.argv[sys.argv.index("--") + 1:]:
    planted = pathlib.Path(path).name.startswith("control.")
    for number, line in enumerate(pathlib.Path(path).read_text(encoding="utf-8").splitlines(), 1):
        rule = control if planted and number == 1 else line.partition(f"# {{name}} finds: ")[2]
        if rule:
            status = 1
            print(form.format(path, number, rule, f"this, and line {{number}}"))
if status and name == "ruff":
    print(os.environ.get("CLOSING", ""))
sys.exit(status)
"""


@pytest.fixture
def check(tmp_path):
    repo, tools = tmp_path / "repo", tmp_path / "bin"
    (repo / ".github/ci").mkdir(parents=True)
    tools.mkdir()
    shutil.copy(ROOT / CHECK, repo / CHECK)
    shutil.copy(ROOT / "ty.toml", repo / "ty.toml")
    for name in ("ruff", "ty", "pyrefly", "shellcheck"):
        (tools / name).write_text(TOOL.format(python=sys.executable), encoding="utf-8")
        (tools / name).chmod(0o755)
    (repo / KNOWN).write_text("# Known\n", encoding="utf-8")
    (repo / "one.py").write_text("a = 1\n", encoding="utf-8")
    (repo / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)

    def run(**extra):
        environment = {name: value for name, value in os.environ.items() if name != "GITHUB_ACTIONS"}
        environment |= {"PATH": f"{tools}{os.pathsep}{environment['PATH']}", "CALLS": str(tmp_path / "calls")} | extra
        return subprocess.run([sys.executable, CHECK], cwd=repo, env=environment, capture_output=True, text=True, timeout=60)

    run.repo, run.tools, run.calls = repo, tools, tmp_path / "calls"
    return run


def test_nothing_new(check):
    done = check()
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.splitlines()[-1] == "Nothing new. 0 known findings are left."


@pytest.mark.parametrize("tool, file, rule", [("ruff", "one.py", "F401"), ("ty", "one.py", "not-callable"),
                                              ("pyrefly", "one.py", "bad-unpacking"), ("shellcheck", "run.sh", "SC2086")])
def test_a_new_finding_fails_and_the_list_stays(check, tool, file, rule):
    with (check.repo / file).open("a", encoding="utf-8") as out:
        out.write(f"# {tool} finds: {rule}\n")
    before = (check.repo / KNOWN).read_text(encoding="utf-8")
    done = check()
    assert done.returncode == 1
    assert f"{file}:2: found in this, and line N ({tool} {rule})" in done.stdout
    assert "::error" not in done.stdout
    assert (check.repo / KNOWN).read_text(encoding="utf-8") == before
    done = check(GITHUB_ACTIONS="true")
    assert done.returncode == 1
    assert f"::error file={file},line=2,title={tool} {rule}::found in this" in done.stdout


@pytest.mark.parametrize("closing", [
    "Found 2 errors.",
    "[*] 1 fixable with the `--fix` option.",
    "[*] 1 fixable with `--fix` (1 unsafe fix available with `--fix --unsafe-fixes`).",
    "1 unsafe fix available with `--fix --unsafe-fixes`.",
    "No fixes available (2 hidden fixes can be enabled with the `--unsafe-fixes` option).",
])
def test_what_ruff_says_at_its_end_is_no_finding(check, closing):
    done = check(CLOSING=closing)
    assert (done.returncode, done.stderr) == (0, "")


def test_a_known_finding_may_move_but_not_come_twice(check):
    (check.repo / KNOWN).write_text("one.py  F401  1  found in this, and line N\n", encoding="utf-8")
    (check.repo / "one.py").write_text("\n\n# ruff finds: F401\n", encoding="utf-8")
    done = check()
    assert done.returncode == 0
    assert "Nothing new. 1 known findings are left." in done.stdout
    with (check.repo / "one.py").open("a", encoding="utf-8") as out:
        out.write("# ruff finds: F401\n")
    done = check()
    assert done.returncode == 1
    assert "one.py:3: " in done.stdout and "one.py:4: " in done.stdout


def test_a_finding_that_is_gone_leaves_the_list_but_not_on_ci(check):
    lines = "one.py  F401  2  found in this, and line N\ntwo.py  F401  1  found in this, and line N\n"
    (check.repo / KNOWN).write_text(lines, encoding="utf-8")
    (check.repo / "one.py").write_text("# ruff finds: F401\n", encoding="utf-8")
    done = check(GITHUB_ACTIONS="true")
    assert done.returncode == 0
    assert "2 known findings are gone." in done.stdout
    assert (check.repo / KNOWN).read_text(encoding="utf-8") == lines
    done = check()
    assert done.returncode == 0
    kept = [line for line in (check.repo / KNOWN).read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    assert kept == ["one.py  F401  1  found in this, and line N"]


def test_the_list_stays_as_it_is_while_something_is_new(check):
    lines = "one.py  F401  1  found in this, and line N\n"
    (check.repo / KNOWN).write_text(lines, encoding="utf-8")
    (check.repo / "one.py").write_text("# ruff finds: invalid-syntax\n", encoding="utf-8")
    done = check()
    assert done.returncode == 1
    assert "1 known findings do not show." in done.stdout
    assert (check.repo / KNOWN).read_text(encoding="utf-8") == lines


@pytest.mark.parametrize("tool", ["ruff", "ty", "pyrefly", "shellcheck"])
@pytest.mark.parametrize("problem, says", [
    ({"STATUS": "2"}, "ended with status 2"),
    ({"STATUS": "1", "SAYS": "Something else"}, "wrote a line that this check cannot read"),
    ({"STATUS": "1"}, "0 findings could be read"),
    ({"STATUS": "0"}, "did not find the mistake that was planted"),
])
def test_a_tool_that_does_not_work_is_no_pass(check, tool, problem, says):
    done = check(BROKEN=tool, **problem)
    assert done.returncode == 2
    assert f"check_code: {tool} " in done.stderr and says in done.stderr


def test_a_tool_that_is_not_there_is_no_pass(check):
    (check.tools / "ty").unlink()
    (check.tools / "git").symlink_to(shutil.which("git"))
    done = check(PATH=str(check.tools))
    assert done.returncode == 2
    assert "ty could not start" in done.stderr


def test_which_files_are_checked(check):
    write = {"tool": "#!/usr/bin/env python3\n", "start": "#!/usr/bin/env bash\n", "notes": "text\n", "ignored.py": "a = 1\n", ".gitignore": "ignored.py\n"}
    for name, text in write.items():
        (check.repo / name).write_text(text, encoding="utf-8")
    (check.repo / "link.py").symlink_to("one.py")
    assert check().returncode == 0
    files = {name: call[call.index("--") + 1:] for name, call in map(json.loads, check.calls.read_text(encoding="utf-8").splitlines())
             if "control." not in call[-1]}
    assert files == {"ruff": [CHECK, "one.py", "tool"], "ty": [CHECK, "one.py", "tool"],
                     "pyrefly": [CHECK, "one.py", "tool"], "shellcheck": ["run.sh", "start"]}
