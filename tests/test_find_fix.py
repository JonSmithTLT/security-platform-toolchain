"""Tests of `spt find-fix` with small Git repositories in which the fix is known.

Docker is a stand-in here: a crash is there as long as its line is in the source. tests/containers/qualify_find_fix.py builds
and replays with the real images.
"""

import json
import os
import runpy
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests import answers

ROOT = Path(__file__).resolve().parents[1]
COMMAND = [sys.executable, "-I", "-B", str(ROOT / "scripts/find_fix.py")]
MODULE = runpy.run_path(str(ROOT / "scripts/find_fix.py"))

FAKE_DOCKER = f"#!{sys.executable}\n" + '''
import json, sys
from pathlib import Path
sys.path.insert(0, %r)
import crash_report

args = sys.argv[1:]
if args[:2] == ["image", "inspect"]:
    raise SystemExit(print("sha256:" + args[-1]))
if args[0] != "run":
    raise SystemExit(0)
mounts = {}
for before, value in zip(args, args[1:]):
    if before == "-v":
        host, inside = value.split(":")[:2]
        mounts[inside] = Path(host)
out, package = mounts["/artifacts"], mounts["/workspace/package"]
if "/workspace/baseline.json" in mounts:
    earlier = {row["input"]: row["crash_key"] for row in json.loads(mounts["/workspace/baseline.json"].read_text())["results"]}
else:
    earlier = {}
raw = out / "results/replay-runner/raw"
raw.mkdir(parents=True)
rows = []
for number, case in enumerate(sorted(mounts["/workspace/cases"].iterdir()), 1):
    want = json.loads(case.read_text() or '{"line": null}')
    frames, via, second, early = [], [], [], []
    for path in sorted(package.rglob("*.c")):
        function = ""
        for at, line in enumerate(path.read_text().splitlines(), 1):
            if line.startswith("int "):
                function = line[4:].split("(")[0]
            if line.strip() == want["line"] or line.strip() == "crash_at_start();":
                frames.append((function, f"/build/{path.relative_to(package)}:{at}:5"))
            if line.strip() == want.get("then"):
                second.append((function, f"/build/{path.relative_to(package)}:{at}:5"))
            if line.strip() == want.get("first"):
                early.append((function, f"/build/{path.relative_to(package)}:{at}:5"))
            if line.strip() == want.get("via"):
                via.append((function, f"/build/{path.relative_to(package)}:{at}:5"))
    frames = early or frames or second
    if want.get("flaky") and out.name.endswith("-2"):
        frames = []
    key = None
    noname = frames and (package / "stripped").exists()
    if frames:
        log = raw / f"case-{number:04d}.stderr.log"
        log.write_text("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011 at pc 0x000000400c37 bp 0x7fff sp 0x7ffe\\nREAD of size 1 at 0x602000000011 thread T0\\n"
                       + "".join(f"    #{n} 0x000000400c37 in {name} {place}\\n" for n, (name, place) in enumerate([frames[0], *via, ("LLVMFuzzerTestOneInput", "/build/fuzz.c:3:1")]))
                       + "\\nSUMMARY: AddressSanitizer: heap-buffer-overflow\\n==1==ABORTING\\n")
        key = crash_report.read_report(log)["crash_key"]
        if noname:
            key = {**key, "value": None}
    rows.append({"input": case.name, "status": "reproduced" if frames else "not_reproduced", "crash_key": key, "outcome_reason": "" if frames or not (package / "nostart").exists() else "nonzero_exit:1",
                 "comparison": crash_report.compare_crashes(earlier[case.name], key)[0] if key and case.name in earlier else "not_comparable"})
target = out / "results/replay-runner/normalized/replay-result.json"
target.parent.mkdir(parents=True)
target.write_text(json.dumps({"results": rows}))
''' % str(ROOT / "commands")

BUILD = """#!/bin/sh
set -e
echo "$SPT_VERSION" >> "$BUILD_LOG"
[ ! -e broken ] || { echo "this version is broken"; exit 7; }
[ -z "$SLOW" ] || sleep "$SLOW"
mkdir "$SPT_PACKAGE"
for file in $(git ls-files --recurse-submodules '*.c'); do mkdir -p "$SPT_PACKAGE/$(dirname "$file")"; cp "$file" "$SPT_PACKAGE/$file"; done
for file in nostart stripped; do [ ! -e $file ] || cp $file "$SPT_PACKAGE"; done
echo '{}' > "$SPT_PACKAGE/fuzz-package.json"
"""

HEADER, BODY = "return table[n];", "return body[n + 1];"
SOURCE = f"""int read_header(int n)
{{
    {HEADER}
}}

int unused(int n)
{{
    return 1;
}}

int read_body(int n)
{{
    {BODY}
}}
"""


class Lab:
    def __init__(self, folder):
        self.folder, self.repo, self.cases = folder, folder / "repo", folder / "cases"
        for one in (self.repo, self.cases, folder / "bin"):
            one.mkdir()
        (folder / "bin/docker").write_text(FAKE_DOCKER)
        (folder / "build.sh").write_text(BUILD)
        for one in ("bin/docker", "build.sh"):
            (folder / one).chmod(0o755)
        self.log, self.clock = folder / "builds.log", 1_700_000_000
        self.env = {**os.environ, "PATH": f"{folder / 'bin'}:{os.environ['PATH']}", "BUILD_LOG": str(self.log), "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_NOSYSTEM": "1", "NO_COLOR": "1", "COLUMNS": "200"}
        self.git("init", "-q", "-b", "main")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *command, repo=None):
        self.clock += 60
        env = {**self.env, "GIT_AUTHOR_NAME": "Ada", "GIT_AUTHOR_EMAIL": "ada@localhost", "GIT_COMMITTER_NAME": "Bo", "GIT_COMMITTER_EMAIL": "bo@localhost",
               "GIT_AUTHOR_DATE": f"{self.clock} +0000", "GIT_COMMITTER_DATE": f"{self.clock} +0000"}
        return subprocess.run(["git", "-C", str(repo or self.repo), "-c", "protocol.file.allow=always", *command], check=True, env=env, capture_output=True, text=True).stdout.strip()

    def commit(self, title, tag=None, repo=None, **files):
        for name, text in files.items():
            path = (repo or self.repo) / name.replace("__", "/").replace("_c", ".c")
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.unlink()
            else:
                path.write_text(text)
        self.git("add", "-A", repo=repo)
        self.git("commit", "-q", "--allow-empty", "-m", title, repo=repo)
        if tag:
            self.git("tag", tag, repo=repo)
        return self.git("rev-parse", "HEAD", repo=repo)

    def change(self, title, old, new, tag=None, path="parser.c"):
        file = self.repo / path
        assert old in file.read_text()
        file.write_text(file.read_text().replace(old, new))
        return self.commit(title, tag)

    def case(self, name, line, **more):
        (self.cases / name).write_text(json.dumps({"line": line, **more}))

    def command(self, *more, bad="v1", releases=True):
        return [*COMMAND, "--repo", str(self.repo), "--cases", str(self.cases), "--bad", bad, "--build", str(self.folder / "build.sh"),
                "--output", str(self.folder / "out"), "--json", *(["--releases", "v*"] if releases else []), *more]

    def run(self, *more, code=0, **options):
        done = subprocess.run(self.command(*more, **options), env=self.env, capture_output=True, text=True, timeout=120)
        assert code is None or done.returncode == code, done.stdout + done.stderr
        self.screen = done.stderr
        found = answers.check(json.loads(done.stdout))
        if found["data"]:
            assert json.loads((Path(more[more.index("--output") + 1] if "--output" in more else self.folder / "out") / "result.json").read_text()) == found
        return found

    def builds(self):
        return self.log.read_text().split() if self.log.exists() else []


@pytest.fixture
def lab(tmp_path):
    if not os.getuid():
        pytest.skip("the command refuses to work as root")
    lab = Lab(tmp_path)
    lab.commit("Start", "v1", parser_c=SOURCE)
    return lab


def checks(bug):
    return {one["check"]: one["passed"] for one in bug["checks"]}


def test_names_the_commit_the_line_and_the_releases(lab):
    lab.case("header", HEADER)
    lab.case("body", BODY)
    for number in range(6):
        lab.commit(f"Other work {number}", other_c=f"int other(int n)\n{{\n    return {number};\n}}\n")
    before = lab.git("rev-parse", "HEAD")
    fix = lab.change("Check the size of the header", HEADER, "return n < 4 ? table[n] : 0;")
    lab.commit("More work", "v2", more_c="int more(int n)\n{\n    return 2;\n}\n")
    lab.commit("Last", "v3", last_c="int last(int n)\n{\n    return 3;\n}\n")
    refs = lab.git("for-each-ref"), lab.git("status", "--porcelain")

    data = lab.run()["data"]
    header, body = sorted(data["bugs"], key=lambda bug: bug["functions"][0] != "read_header")
    assert (header["verdict"], header["commit"]["commit"], header["commit"]["title"], header["commit"]["author"]) == ("fixed", fix, "Check the size of the header", "Ada")
    assert header["inputs"] == ["header"] and header["functions"][0] == "read_header"
    assert len(header["crash_key"]) == 64 and header["crash_key"] != body["crash_key"]
    change = header["changes"][0]
    assert (change["near"], change["before"]["path"], change["before"]["line"], change["before"]["text"]) == ("line", "parser.c", 3, HEADER)
    assert change["after"]["text"] == "return n < 4 ? table[n] : 0;"
    assert checks(header) == {"switch": True, "added": True, "place": True}
    assert [(row["commit"], row["first_release"], row["before"], row["seen"]) for row in header["releases"]] == [(fix, "v2", None, True)]
    assert header["affected"] == []
    assert body["verdict"] == "still_there" and body["commit"] is None
    assert [row["release"] for row in body["affected"]] == ["v2", "v3"]
    # The search looks at the only commit that touches the file, and at the one before it.
    assert not any(row["commit"] in lab.git("rev-list", f"v1..{before}~1").split() for row in data["versions"])
    # The user's repository is as before.
    assert refs == (lab.git("for-each-ref"), lab.git("status", "--porcelain")) and not (lab.repo / ".git/worktrees").exists()
    assert not (lab.folder / "out/work").exists() and not list((lab.folder / "out/versions").glob("*/package"))
    page = (lab.folder / "out/report.md").read_text()
    assert "Check the size of the header" in page and "parser.c:3" in page and "Not fixed" in page
    assert "Fixed by" in lab.screen

    # The same command again builds nothing.
    count = len(lab.builds())
    assert lab.run()["data"] == data and len(lab.builds()) == count


def test_backports_and_the_range_of_affected_releases(lab):
    lab.case("header", HEADER)
    lab.git("tag", "v1.0")
    lab.commit("Branch work", "v1.1", branch_c="int a(int n)\n{\n    return 1;\n}\n")
    lab.commit("More branch work", "v1.2", branch_c="int a(int n)\n{\n    return 2;\n}\n")
    lab.git("checkout", "-q", "-b", "old")
    lab.git("checkout", "-q", "main")
    lab.commit("Two", "v2.0", two_c="int two(int n)\n{\n    return 2;\n}\n")
    fix = lab.change("Check the header", HEADER, "return 0;")
    lab.commit("Three", "v3.0", two_c="int two(int n)\n{\n    return 3;\n}\n")
    lab.git("checkout", "-q", "old")
    lab.git("cherry-pick", fix)
    lab.git("commit", "-q", "--amend", "--no-edit")
    copy = lab.git("rev-parse", "HEAD")
    lab.commit("Release", "v1.3", branch_c="int a(int n)\n{\n    return 3;\n}\n")
    lab.git("checkout", "-q", "main")

    bug = lab.run(bad="v1.0")["data"]["bugs"][0]
    assert copy != fix and bug["commit"]["commit"] == fix and bug["verdict"] == "fixed"
    assert {row["commit"]: (row["before"], row["first_release"], row["seen"]) for row in bug["releases"]} == {
        fix: ("v2.0", "v3.0", True), copy: ("v1.2", "v1.3", True)}
    assert [(row["release"], row["replayed"]) for row in bug["affected"]] == [("v1.1", False), ("v1.2", True), ("v2.0", True)]
    assert "Seen to crash: v1.0, v1.2, v2.0." in (lab.folder / "out/report.md").read_text()


def test_goes_into_a_merge(lab):
    lab.case("header", HEADER)
    lab.git("checkout", "-q", "-b", "topic")
    lab.commit("Prepare", topic_c="int t(int n)\n{\n    return 1;\n}\n")
    fix = lab.change("Fix it on a branch", HEADER, "return 0;")
    lab.commit("Clean up", topic_c="int t(int n)\n{\n    return 2;\n}\n")
    lab.git("checkout", "-q", "main")
    lab.commit("Beside it", main_c="int m(int n)\n{\n    return 1;\n}\n")
    lab.git("merge", "-q", "--no-ff", "-m", "Merge topic", "topic")
    merge = lab.git("rev-parse", "HEAD")
    lab.commit("After", "v2", main_c="int m(int n)\n{\n    return 2;\n}\n")
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["merge"]) == ("fixed", fix, merge)


def test_versions_that_do_not_build_leave_a_range(lab):
    lab.case("header", HEADER)
    lab.commit("Break the build", broken="x")
    fix = lab.change("Fix the header", HEADER, "return 0;")
    good = lab.commit("Repair the build", "v2", broken=None)
    found = lab.run(code=3)
    bug = found["data"]["bugs"][0]
    assert bug["verdict"] == "between" and bug["commit"] is None
    assert (bug["range"]["after"], bug["range"]["until"], bug["range"]["commits"]) == (lab.git("rev-parse", "v1"), good, 3)
    assert {gap["code"] for gap in found["gaps"]} == {"VERSIONS_NOT_BUILT", "FIX_NOT_KNOWN"}
    problem = next(row["problem"] for row in found["data"]["versions"] if row["commit"] == fix)
    assert "exit code 7" in problem


def test_a_broken_version_beside_the_fix_does_not_hide_it(lab):
    lab.case("header", HEADER)
    lab.commit("Break the build", broken="x")
    lab.commit("Repair the build", broken=None)
    lab.commit("Quiet", quiet_c="int q(int n)\n{\n    return 1;\n}\n")
    fix = lab.change("Fix the header", HEADER, "return 0;")
    lab.commit("Last", "v2", quiet_c="int q(int n)\n{\n    return 2;\n}\n")
    assert lab.run()["data"]["bugs"][0]["commit"]["commit"] == fix


def test_a_change_elsewhere_is_not_called_the_fix(lab):
    """The caller is gone, but the mistake is still in the source that nobody builds any more."""
    lab.case("header", HEADER)
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("echo '{}'", 'if [ -e no-parser ]; then rm "$SPT_PACKAGE/parser.c"; fi\necho \'{}\''))
    lab.commit("Quiet")
    lab.git("commit", "-q", "--allow-empty", "-m", "Nothing")
    (lab.repo / "no-parser").write_text("x")
    cut = lab.commit("Leave the parser out", "v2")
    found = lab.run(code=3)
    bug = found["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("stopped", cut)
    assert checks(bug)["place"] is False and "It changes nothing on the crash's call stack" in lab.screen
    assert "Fixed by" not in lab.screen


def test_the_same_mistake_elsewhere_is_only_possible(lab):
    lab.case("header", "return table[n + 7];")
    twin = SOURCE.replace(HEADER, "return table[n + 7];").replace("return 1;", "return table[n + 7];")
    lab.git("checkout", "-q", "--orphan", "fresh")
    lab.commit("Twin", "w1", parser_c=twin)
    fixed = twin.replace("return table[n + 7];", "return 0;", 1)
    # The stand-in takes the first line that it finds, so the crash moves to the twin, as it can in a real program.
    fix = lab.commit("Fix one of the two", "w2", parser_c=fixed)
    data = lab.run("--releases", "w*", bad="w1", releases=False, code=3)["data"]
    bug = data["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("changed", fix)
    assert [(row["path"], row["line"]) for row in bug["alike"]] == [("parser.c", 8)]
    assert "nobody tried them" in lab.screen


def test_unsteady_inputs_are_left_out_and_named(lab):
    lab.case("header", HEADER)
    lab.case("sometimes", BODY, flaky=True)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    found = lab.run(code=3)
    assert [bug["inputs"] for bug in found["data"]["bugs"]] == [["header"]]
    assert [(gap["code"], gap["at"]) for gap in found["gaps"]] == [("INPUTS_NOT_STEADY", ["sometimes"])]


def test_a_crash_that_came_back_is_said(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    lab.change("Undo by accident", "return 0;", HEADER, "v3")
    again = lab.change("Fix it again", HEADER, "return 0; /* again */", "v4")
    found = lab.run("--version", "v2", "--version", "v3", code=3)
    assert "CAME_BACK" in {gap["code"] for gap in found["gaps"]}
    assert "It came back" in lab.screen
    assert found["data"]["bugs"][0]["commit"]["commit"] in (again, lab.git("rev-parse", "v2"))


def test_submodules_come_from_the_users_copy(lab):
    library = lab.folder / "library"
    library.mkdir()
    lab.git("init", "-q", "-b", "main", repo=library)
    lab.commit("Library", repo=library, lib_c=SOURCE.replace(HEADER, "return lib[n];"))
    lab.git("submodule", "--quiet", "add", str(library), "lib")
    lab.commit("Use the library", "v2")
    (library / "lib.c").write_text(SOURCE)
    lab.commit("Fix the library", repo=library)
    lab.git("fetch", "-q", repo=lab.repo / "lib")
    lab.git("checkout", "-q", "origin/main", repo=lab.repo / "lib")
    update = lab.commit("Update the library", "v3")
    library.rename(lab.folder / "gone")     # Nothing may ask for it any more.
    lab.case("library", "return lib[n];")
    bug = lab.run(bad="v2", code=3)["data"]["bugs"][0]
    # A new version of a submodule holds many changes, so it is named but not called the fix.
    assert (bug["verdict"], bug["commit"]["commit"]) == ("stopped", update)


def test_no_crash_on_the_bad_version_is_an_error(lab):
    lab.case("other", "return nothing;")
    lab.commit("Two", "v2", two_c="int two(int n)\n{\n    return 2;\n}\n")
    found = lab.run(code=1)
    assert (found["status"], found["error"]["code"]) == ("error", "NO_CRASH")


@pytest.mark.parametrize("change, code", [({"bad": "v9"}, "NO_VERSION"), ({"more": ("--build", "/nowhere")}, "BUILD_SCRIPT"),
                                          ({"more": ("--cases", "/nowhere")}, "NO_INPUTS"), ({"more": ("--repo", "/")}, "NO_REPOSITORY")])
def test_mistakes_get_an_answer(lab, change, code):
    lab.case("header", HEADER)
    more = change.pop("more", ())
    assert lab.run(*more, code=1, **change)["error"]["code"] == code


def test_a_shallow_repository_is_refused(lab):
    lab.case("header", HEADER)
    lab.commit("Two", "v2")
    lab.git("clone", "-q", "--depth=1", f"file://{lab.repo}", str(lab.folder / "shallow"))
    assert lab.run("--repo", str(lab.folder / "shallow"), code=1)["error"]["code"] == "SHALLOW_REPOSITORY"


def test_a_folder_with_other_files_is_not_used(lab):
    lab.case("header", HEADER)
    (lab.folder / "out").mkdir()
    (lab.folder / "out/mine").write_text("mine")
    assert lab.run(code=1)["error"]["code"] == "OUTPUT_FOLDER"
    assert (lab.folder / "out/mine").read_text() == "mine"


def test_stop_and_go_on(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    child = subprocess.Popen(lab.command(), env={**lab.env, "SLOW": "1.5"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 30
    while len(lab.builds()) < 2 and time.monotonic() < deadline:
        time.sleep(0.05)
    child.send_signal(signal.SIGINT)
    out, screen = child.communicate(timeout=30)
    assert child.returncode == 130 and json.loads(out)["error"]["code"] == "STOPPED" and "goes on from here" in screen
    done = lab.builds()
    assert lab.run()["data"]["bugs"][0]["verdict"] == "fixed"
    # The bad version is not built again. Its second build is the one with the fix added.
    assert lab.builds()[len(done):] == ["v2", "v1"]


def test_a_failed_build_is_tried_again_only_when_asked(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;")
    lab.commit("Break the build", "v2", broken="x")
    lab.commit("Repair the build", "v3", broken=None)
    lab.run("--version", "v2", code=3)
    count = lab.builds().count("v2")
    lab.run("--version", "v2", code=3)
    assert lab.builds().count("v2") == count == 1
    lab.run("--version", "v2", "--retry", code=3)
    assert lab.builds().count("v2") == 2


def tree(repo):
    return {str(path.relative_to(repo)): path.read_bytes() for path in sorted(repo.rglob("*")) if path.is_file() and ".git" not in path.parts}


def test_the_users_repository_is_safe_from_git_variables_and_a_lost_copy(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    (lab.repo / "parser.c").write_text("work of today")
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("echo '{}'", "rm -rf .git\necho '{}'"))
    before = lab.git("rev-parse", "HEAD"), lab.git("symbolic-ref", "HEAD"), lab.git("diff"), tree(lab.repo)
    lab.env.update(GIT_DIR=str(lab.repo / ".git"), GIT_WORK_TREE=str(lab.repo))
    try:
        found = lab.run("--output", str(lab.repo / "result"))
    finally:
        del lab.env["GIT_DIR"], lab.env["GIT_WORK_TREE"]
    assert found["data"]["bugs"][0]["verdict"] == "fixed"
    after = {name: data for name, data in tree(lab.repo).items() if not name.startswith("result/")}
    assert before == (lab.git("rev-parse", "HEAD"), lab.git("symbolic-ref", "HEAD"), lab.git("diff"), after)


def test_a_fix_on_an_old_line_only_does_not_hide_the_newest(lab):
    lab.case("header", HEADER)
    lab.git("checkout", "-q", "-b", "old")
    fix = lab.change("Fix the old line", HEADER, "return 0;", "v1.1")
    lab.git("checkout", "-q", "main")
    lab.commit("Go on", "v2", two_c="int two(int n)\n{\n    return 2;\n}\n")
    for more in ((), ("--only-versions",)):
        found = lab.run(*more, code=3)
        bug = found["data"]["bugs"][0]
        assert bug["newest"] == "same" and "NEWEST_NOT_FIXED" in {gap["code"] for gap in found["gaps"]}
        assert "It still crashes at" in lab.screen
    assert lab.run(code=3)["data"]["bugs"][0]["commit"]["commit"] == fix


def test_a_program_that_does_not_start_says_nothing(lab):
    lab.case("header", HEADER)
    (lab.repo / "nostart").write_text("x")
    lab.change("Break the start, and the line goes too", HEADER, "return 0;", "v2")
    found = lab.run("--only-versions", code=3)
    assert found["data"]["bugs"][0]["verdict"] == "unknown" and "--control" in found["data"]["versions"][1]["problem"]


def test_a_program_that_always_crashes_says_nothing_about_the_inputs(lab):
    lab.case("header", HEADER)
    lab.change("Crash at the start", HEADER, "crash_at_start();", "v2")
    found = lab.run("--only-versions", code=3)
    assert found["data"]["bugs"][0]["verdict"] == "unknown" and "control input" in found["data"]["versions"][1]["problem"]


def test_a_change_after_the_function_is_not_a_change_of_it(lab):
    lab.case("header", HEADER)
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("echo '{}'", 'if [ -e no-parser ]; then rm "$SPT_PACKAGE/parser.c"; fi\necho \'{}\''))
    (lab.repo / "no-parser").write_text("x")
    # Git writes read_header beside this change, because it is the function before it.
    cut = lab.change("Leave the parser out", "}\n\nint unused", "}\n\nint number;\n\nint unused", "v2")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("stopped", cut) and checks(bug)["place"] is False


def test_a_change_in_a_caller_can_only_turn_the_input_away(lab):
    lab.git("tag", "-d", "v1")
    caller = "int first(int n)\n{\n    if (n < 5) return 0;\n    return read_header(n);\n}\n"
    lab.commit("Call it", "v1", all_c=caller)
    lab.case("header", HEADER, via="return read_header(n);")
    # The stand-in cannot read a condition, so the build leaves the parser out from this change on.
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("echo '{}'", 'if grep -q "n < 6" all.c; then rm "$SPT_PACKAGE/parser.c"; fi\necho \'{}\''))
    lab.change("Ask for more", "n < 5", "n < 6", "v2", path="all.c")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert bug["verdict"] == "stopped" and bug["changes"][0]["near"] == "caller"
    assert "only turn these inputs away" in lab.screen and "Fixed by" not in lab.screen


def test_another_bad_version_or_other_inputs_do_not_mix_with_kept_results(lab):
    lab.case("header", HEADER)
    lab.commit("Two", "v2", two_c="int two(int n)\n{\n    return 2;\n}\n")
    fix = lab.change("Fix it", HEADER, "return 0;", "v3")
    first = lab.run()["data"]
    assert first["bugs"][0]["commit"]["commit"] == fix
    assert lab.run(bad="v2")["data"]["bugs"][0]["verdict"] == "fixed"
    lab.case("body", BODY)
    assert {bug["verdict"] for bug in lab.run()["data"]["bugs"]} == {"fixed", "still_there"}
    (lab.cases / "body").unlink()
    assert lab.run()["data"] == first


def test_a_crash_without_a_key_is_not_called_another_crash(lab):
    lab.case("header", HEADER)
    lab.commit("Strip the names", "v2", stripped="x")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["newest"]) == ("still_there", "unclear")


def test_releases_that_nobody_ran_are_never_called_fine(lab):
    """Fixed, taken back and fixed again. And a line that split off before the bug."""
    lab.git("tag", "-d", "v1")
    lab.git("commit", "-q", "--amend", "--allow-empty", "-m", "Clean")
    lab.change("Clean", HEADER, "return 1 + n;")
    lab.git("checkout", "-q", "-b", "clean")
    lab.commit("Old line", "v2.1", old_c="int a(int n)\n{\n    return 1;\n}\n")
    lab.commit("Old line goes on", "v2.2", old_c="int a(int n)\n{\n    return 2;\n}\n")
    lab.git("checkout", "-q", "main")
    lab.change("Bring the bug", "return 1 + n;", HEADER, "v1")
    lab.change("Fix", HEADER, "return 2 + n;", "v3")
    lab.commit("Go on", "v3.1", go_c="int g(int n)\n{\n    return 1;\n}\n")
    lab.git("tag", "v4", lab.change("Take it back", "return 2 + n;", HEADER))
    lab.change("Fix again", HEADER, "return 3 + n;", "v5")
    lab.case("header", HEADER)
    for more, wrong in (((), None), (("--every-release",), [])):
        found = lab.run(*more, "--version", "v4", code=3)
        bug = found["data"]["bugs"][0]
        sure = {row["release"] for row in bug["affected"] if row["replayed"]}
        assert sure == {"v4"}, bug
        assert "v2.1" not in {row["release"] for row in bug["affected"]}
        if wrong is None:
            # Not known, or only called probable.
            assert "v2.1" in bug["not_known"]
        else:
            assert bug["not_known"] == wrong and [row["release"] for row in bug["affected"]] == ["v4"]


def test_a_bad_version_on_a_branch_that_was_merged_later(lab):
    lab.git("tag", "-d", "v1")
    lab.change("Clean", HEADER, "return 1 + n;")
    lab.git("checkout", "-q", "-b", "topic")
    lab.change("Bring the bug", "return 1 + n;", HEADER, "v1")
    lab.git("checkout", "-q", "main")
    for number in range(3):
        lab.commit(f"Main {number}", main_c=f"int m(int n)\n{{\n    return {number};\n}}\n")
    lab.git("merge", "-q", "--no-ff", "-m", "Merge topic", "topic")
    lab.commit("Beside it", main_c="int m(int n)\n{\n    return 8;\n}\n")
    fix = lab.change("Fix it", HEADER, "return 0;")
    lab.commit("Last", "v2", main_c="int m(int n)\n{\n    return 9;\n}\n")
    lab.case("header", HEADER)
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("fixed", fix)


def test_texts_of_the_repository_are_only_text(lab):
    lab.case("header", HEADER)
    lab.change("Fix \x1b[31mred\x1b]0;title\x07 <img src=x> `a` [b](c)", HEADER, "return 0; /* \x1b[2J ``` */", "v2")
    lab.run()
    page = (lab.folder / "out/report.md").read_text()
    assert "\x1b" not in page + lab.screen and "\x07" not in page + lab.screen
    assert "<img" not in page.replace("\\<img", "") and "](c)" not in page.replace("\\]", "")


def test_a_file_that_starts_with_empty_lines_and_odd_settings_of_the_user(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Empty lines", "v1", parser_c="\n\n\n" + SOURCE)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    settings = lab.folder / "gitconfig"
    settings.write_text("[diff]\n noprefix = true\n mnemonicPrefix = true\n interHunkContext = 50\n[log]\n showSignature = true\n[grep]\n column = true\n[color]\n ui = always\n")
    lab.env["GIT_CONFIG_GLOBAL"] = str(settings)
    lab.case("header", HEADER)
    bug = lab.run()["data"]["bugs"][0]
    assert bug["verdict"] == "fixed" and (bug["changes"][0]["before"]["line"], bug["changes"][0]["before"]["text"]) == (6, HEADER)


def test_two_runs_do_not_share_a_folder(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    first = subprocess.Popen(lab.command(), env={**lab.env, "SLOW": "2"}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 30
    while not lab.builds() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert lab.run(code=1)["error"]["code"] == "OUTPUT_IN_USE"
    assert first.communicate(timeout=60) and first.returncode == 0


@pytest.mark.parametrize("line, name, wanted", [(3, "read_header", (1, 4)), (13, "read_body", (11, 14)), (8, "unused", (6, 9)), (3, "read_body", None),
                                                (3, "ns::read_header(int)", (1, 4))])
def test_function_range(line, name, wanted):
    assert MODULE["function_range"](SOURCE.split("\n"), name, line) == wanted


def test_function_range_passes_over_braces_in_texts_and_calls():
    rows = ["void f(int);", "void f(int a) {", '  puts("}");  // }', "  /* } */ char c = '}';", "  if (a) { g(); }", "  f(a);", "}", "int h;"]
    assert MODULE["function_range"](rows, "f", 6) == (2, 7)


def test_only_versions(lab):
    lab.case("header", HEADER)
    lab.change("Fix it", HEADER, "return 0;", "v2")
    bug = lab.run("--only-versions")["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]) == ("gone", None)


def with_notes(lab, name, *, code="return n < 4 ? table[n] : 0;", old=True):
    """Each commit adds to a list of changes, so that no commit fits there on another version."""
    lab.git("tag", "-d", "v1")
    lab.commit("Notes", "v1", **({name: "* Start\n"} if old else {}))
    lab.commit("Beside it", **{name: "* Beside it\n* Start\n"})
    lab.case("header", HEADER)
    (lab.repo / name).write_text("* Check the header\n* Beside it\n* Start\n")
    fix = lab.change("Check the header", HEADER, code)
    lab.commit("Last", "v2", **{name: "* Last\n* Check the header\n* Beside it\n* Start\n"})
    return fix


@pytest.mark.parametrize("name, old", [("ChangeLog", True), ("docs/NEWS.md", True), ("CHANGES", False)])
def test_a_list_of_changes_does_not_keep_a_fix_from_being_added(lab, name, old):
    fix = with_notes(lab, name, old=old)
    # The build sees the list as the version has it.
    build = lab.folder / "build.sh"
    build.write_text(build.read_text() + f'if [ -e {name} ]; then cat {name}; else echo "no list"; fi\ngit status --short\n')
    bug = lab.run("--keep-packages")["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("fixed", fix)
    assert {one["check"]: (one["passed"], one["left_out"]) for one in bug["checks"]} == {"switch": (True, []), "added": (True, [name]), "place": (True, [])}
    said = f"Added to v1, it stops the crash. It does not fit there with its part for {name}, so that was left out."
    assert said in " ".join(lab.screen.split()) and said in (lab.folder / "out/report.md").read_text().replace("\\", "")
    log, = (lab.folder / "out/versions").glob("*-cherry-pick-*/build.log")
    assert log.read_text().splitlines() == ["* Start" if old else "no list", "M  parser.c"]
    # Another input uses the program that is built already, and the answer still says it.
    count = len(lab.builds())
    lab.case("body", BODY)
    bug = next(one for one in lab.run("--keep-packages", code=None)["data"]["bugs"] if one["inputs"] == ["header"])
    assert [one["left_out"] for one in bug["checks"]] == [[], [name], []] and len(lab.builds()) == count


def test_a_list_of_changes_with_a_name_that_is_no_text_is_not_left_out(lab):
    fix = with_notes(lab, "NEWS")
    lab.git("tag", "-d", "v2")
    lab.git("checkout", "-q", "--detach", f"{fix}~1")
    odd = os.fsencode(lab.repo) + b"/d\xff"
    os.mkdir(odd)
    with open(odd + b"/NEWS", "w") as file:
        file.write("* Another list\n")
    (lab.repo / "NEWS").write_text("* Check the header\n* Beside it\n* Start\n")
    lab.change("Check the header", HEADER, "return 0;", "v2")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert checks(bug)["added"] is None and [one["left_out"] for one in bug["checks"]] == [[]] * len(bug["checks"])


def fix_that_can_only_be_taken_out(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Notes", "v1", ChangeLog="* Start\n")
    lab.case("header", HEADER)
    moved = HEADER + "\n    /* the size */"
    lab.change("Write about the size", HEADER, moved)
    (lab.repo / "ChangeLog").write_text("* Check the header\n* Start\n")
    fix = lab.change("Check the header", moved, "return 0;")
    lab.commit("Last", "v2", ChangeLog="* Last\n* Check the header\n* Start\n")
    return fix


def test_a_fix_can_be_taken_out_although_the_list_of_changes_went_on(lab):
    fix = fix_that_can_only_be_taken_out(lab)
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("fixed", fix)
    assert {one["check"]: (one["passed"], one["left_out"]) for one in bug["checks"]} == {
        "switch": (True, []), "added": (None, []), "removed": (True, ["ChangeLog"]), "place": (True, [])}


def test_any_other_file_that_does_not_fit_keeps_a_fix_from_being_added(lab):
    with_notes(lab, "changes.h")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert bug["verdict"] == "stopped" and [one["left_out"] for one in bug["checks"]] == [[]] * 4
    assert checks(bug) == {"switch": True, "added": None, "removed": None, "place": True}


def test_a_fix_that_moves_the_list_of_changes_leaves_it_where_it_was(lab):
    fix = with_notes(lab, "NEWS")
    # The same history, but the fix gives the list a new name too.
    lab.git("tag", "-d", "v2")
    lab.git("checkout", "-q", "--detach", f"{fix}~1")
    lab.git("mv", "NEWS", "NEWS.md")
    (lab.repo / "NEWS.md").write_text("* Check the header\n* Beside it\n* Start\n")
    fix = lab.change("Check the header", HEADER, "return 0;", "v2")
    build = lab.folder / "build.sh"
    build.write_text(build.read_text() + "cat NEWS* | wc -l; ls NEWS*\n")
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["checks"][1]["left_out"]) == ("fixed", fix, ["NEWS", "NEWS.md"])
    log, = (lab.folder / "out/versions").glob("*-cherry-pick-*/build.log")
    assert log.read_text().split() == ["1", "NEWS"]


def test_a_submodule_with_the_name_of_a_list_is_not_left_out(lab):
    library = lab.folder / "library"
    library.mkdir()
    lab.git("init", "-q", "-b", "main", repo=library)
    lab.commit("Library", repo=library, lib_c=SOURCE)
    lab.git("submodule", "--quiet", "add", str(library), "changes")
    lab.git("tag", "-d", "v1")
    lab.commit("Use the library", "v1", parser_c=None)
    for title, text, tag in (("Go on", SOURCE + "/* more */\n", None), ("Fix", SOURCE.replace(HEADER, "return 0;"), "v2")):
        lab.commit(title, repo=library, lib_c=text)
        lab.git("fetch", "-q", repo=lab.repo / "changes")
        lab.git("checkout", "-q", "origin/main", repo=lab.repo / "changes")
        lab.commit(title, tag)
    lab.case("header", HEADER)
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert bug["verdict"] == "stopped" and checks(bug)["added"] is None and [one["left_out"] for one in bug["checks"]] == [[]] * len(bug["checks"])


def test_a_conflict_about_a_moved_folder_is_not_set_aside(lab):
    """Git names no file for this one."""
    lab.git("tag", "-d", "v1")
    texts = {letter: "".join(f"int {letter}{number};\n" for number in range(20)) for letter in "ab"}
    lab.commit("Two folders", "v1", ChangeLog="* Start\n", e__a_c=texts["a"], h__b_c=texts["b"])
    lab.commit("One folder", ChangeLog="* One folder\n* Start\n", e__a_c=None, h__b_c=None, d__a_c=texts["a"], d__b_c=texts["b"])
    (lab.repo / "d/new.c").write_text("int new;\n")
    (lab.repo / "ChangeLog").write_text("* Check the header\n* One folder\n* Start\n")
    lab.change("Check the header", HEADER, "return 0;", "v2")
    lab.case("header", HEADER)
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert checks(bug)["added"] is None and [one["left_out"] for one in bug["checks"]] == [[]] * len(bug["checks"])


def test_a_result_of_an_older_version_that_gave_up_at_a_list_of_changes_is_not_kept(lab):
    """What failed at the old version is tried again in any case, so this looks at the newest one."""
    fix_that_can_only_be_taken_out(lab)
    data = lab.run()["data"]
    kept, = (lab.folder / "out/versions").glob("*-revert-*/result-*.json")
    old = json.loads(kept.read_text())
    del old["left_out"]
    kept.write_text(json.dumps({**old, "turns": [], "problem": "CONFLICT"}))
    assert lab.run()["data"] == data


@pytest.mark.parametrize("name, wanted", [
    ("ChangeLog", True), ("CHANGELOG.md", True), ("CHANGES", True), ("Changes.rst", True), ("NEWS", True), ("ChangeLog.old", True),
    ("ChangeLog.2023", True), ("ChangeLog-2023", True), ("HISTORY.md", True), ("NEWS-1.2.md", True), ("changes.c", False), ("news.h", False), ("history.py", False),
    ("changelog.json", False), ("CHANGES.in", False), ("newsletter", False), ("README", False), ("changelog.c.txt", False)])
def test_what_counts_as_a_list_of_changes(name, wanted):
    assert bool(MODULE["NOTES"].fullmatch(name)) is wanted


@pytest.mark.parametrize("first", range(12))
@pytest.mark.parametrize("unknown", [(), (3,), (0, 1, 2), (5, 6, 7, 8), tuple(range(11))])
def test_search_finds_the_neighbors_or_a_range_around_them(first, unknown):
    """`first` is where the crash is gone. Whatever is not known, the range has the truth in it and nothing known."""
    asked = []

    def ask(number):
        asked.append(number)
        return None if number in unknown else number < first
    low, high = MODULE["search"](list(range(12)), ask)
    assert low < first <= high and set(range(low + 1, high)) <= set(unknown)
    assert len(asked) == len(set(asked))


def test_ranges():
    order = ["v1", "v1.1", "v1.2", "v2", "v3"]
    assert MODULE["ranges"](["v1", "v1.1", "v1.2", "v3"], order) == "v1 to v1.2, v3"


def test_files_with_one_name_in_two_folders():
    found = MODULE["files_in_repository"](["/b/lib/a.c", "a.c", "../src/x/b.c"], ["lib/a.c", "src/a.c", "src/x/b.c"])
    assert found == {"/b/lib/a.c": "lib/a.c", "../src/x/b.c": "src/x/b.c"}


def test_a_bad_version_deep_in_a_merged_branch(lab):
    lab.git("tag", "-d", "v1")
    lab.change("Clean", HEADER, "return 1 + n;")
    lab.git("checkout", "-q", "-b", "topic")
    lab.change("Bring the bug", "return 1 + n;", HEADER, "v1")
    lab.commit("More on the branch", t_c="int t;\n")
    fix = lab.change("Fix it on the branch", HEADER, "return 0;")
    lab.commit("Still more", t_c="int t2;\n")
    lab.git("checkout", "-q", "main")
    lab.commit("Main", main_c="int m;\n")
    lab.git("merge", "-q", "--no-ff", "-m", "Merge topic", "topic")
    lab.commit("Last", "v2", main_c="int m2;\n")
    lab.case("header", HEADER)
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("fixed", fix)


def test_a_second_bug_behind_the_first_does_not_get_its_fix(lab):
    second = "int deeper(int n)\n{\n    return deep[n];\n}\n"
    lab.git("tag", "-d", "v1")
    lab.commit("Both", "v1", z_c=second)
    # The stand-in stops at the first line of the two that is there.
    lab.case("header", HEADER, then="return deep[n];")
    first = lab.change("Fix the first", HEADER, "return 0;")
    lab.commit("Beside it", x_c="int x;\n")
    lab.change("Fix the second", "return deep[n];", "return 1;", "v2", path="z.c")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["newest"]) == ("changed", first, "gone")
    assert "Fixed by" not in lab.screen and "Fix the first" in lab.screen


def test_the_innermost_function_has_to_be_in_the_repository(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Generated", "v1", parser_c=None, all_c="int first(int n)\n{\n    if (n < 5) return 0;\n    return generated(n);\n}\n")
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("echo '{}'", 'grep -q "n < 6" all.c || printf "int generated(int n)\\n{\\n    return made[n];\\n}\\n" > "$SPT_PACKAGE/y.tab.c"\necho \'{}\''))
    lab.case("made", "return made[n];", via="return generated(n);")
    lab.change("Turn it away", "n < 5", "n < 6", "v2", path="all.c")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["changes"][0]["near"]) == ("stopped", "caller")


def test_a_version_from_before_the_bug_fixed_nothing(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Old", "v0", parser_c=SOURCE.replace(HEADER, "return 1 + n;"))
    lab.change("Bring the bug", "return 1 + n;", HEADER, "v1")
    lab.commit("Go on", "v2", x_c="int x;\n")
    lab.case("header", HEADER)
    found = lab.run("--version", "v0")
    assert found["data"]["bugs"][0]["verdict"] == "still_there" and "came back" not in lab.screen and "no longer" not in lab.screen


def test_another_crash_on_an_old_line_does_not_hide_the_newest(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Both", "v1", z_c="int deeper(int n)\n{\n    return deep[n];\n}\n")
    lab.case("header", HEADER, then="return deep[n];")
    lab.git("checkout", "-q", "-b", "old")
    lab.change("Fix the first on the old line", HEADER, "return 0;", "v1.1")
    lab.git("checkout", "-q", "main")
    lab.commit("Go on", "v2", x_c="int x;\n")
    found = lab.run(code=3)
    assert found["data"]["bugs"][0]["verdict"] == "changed" and "NEWEST_NOT_FIXED" in {gap["code"] for gap in found["gaps"]}
    assert "It still crashes at" in lab.screen


def test_every_release_is_in_a_list_or_was_run(lab):
    lab.case("header", HEADER)
    lab.change("Fix", HEADER, "return 2 + n;", "v2")
    lab.commit("Go on", "v2.1", g_c="int g;\n")
    lab.change("Take it back", "return 2 + n;", HEADER, "v3")
    lab.change("Fix again", HEADER, "return 3 + n;", "v4")
    found = lab.run()["data"]
    bug, ran = found["bugs"][0], {row["name"] for row in found["versions"]}
    assert {"v2", "v2.1", "v3", "v4"} <= ran | {row["release"] for row in bug["affected"]} | {*bug["not_known"], *bug["with_fix"]}
    assert "v2.1 to v3. A later change can have brought the crash back there" in " ".join(lab.screen.split())


def test_a_fix_in_a_submodule_can_be_added(lab):
    library = lab.folder / "library"
    library.mkdir()
    lab.git("init", "-q", "-b", "main", repo=library)
    lab.commit("Library", repo=library, lib_c=SOURCE)
    lab.git("submodule", "--quiet", "add", str(library), "lib")
    lab.git("tag", "-d", "v1")
    lab.commit("Use the library", "v1", parser_c=None)
    lab.commit("Fix the library", repo=library, lib_c=SOURCE.replace(HEADER, "return 0;"))
    lab.git("fetch", "-q", repo=lab.repo / "lib")
    lab.git("checkout", "-q", "origin/main", repo=lab.repo / "lib")
    lab.commit("Update the library", "v2")
    lab.case("header", HEADER)
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert bug["verdict"] == "stopped" and checks(bug)["added"] is True


SECOND = "int deeper(int n)\n{\n    return deep[n];\n}\n"


def two_lines(lab, *innocent):
    """Both lines have the second mistake. Only the old one gets the first."""
    lab.git("tag", "-d", "v1")
    lab.commit("Both lines", z_c=SECOND, parser_c=SOURCE.replace(HEADER, "return 1 + n;"))
    lab.git("checkout", "-q", "-b", "old")
    lab.change("Bring the first", "return 1 + n;", HEADER, "v1")
    lab.git("checkout", "-q", "main")
    for title in innocent:
        lab.commit(title, parser_c=(lab.repo / "parser.c").read_text() + f"/* {title} */\n")
    lab.change("Fix the second", "return deep[n];", "return 1;", "v2", path="z.c")
    lab.case("header", HEADER, then="return deep[n];")


@pytest.mark.parametrize("innocent", [(), ("Innocent 0", "Innocent 1")])
def test_a_line_that_never_had_this_crash_names_no_commit(lab, innocent):
    two_lines(lab, *innocent)
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"], bug["merge"]) == ("not_found", None, None)
    assert "Innocent" not in "\n".join(line for line in lab.screen.splitlines() if "crash" in line)


def test_another_bug_later_is_not_the_first_one_again(lab):
    fix = lab.change("Fix the first", HEADER, "return 0;", "v1.1")
    lab.commit("Bring another", "v2", z_c=SECOND)
    lab.case("header", HEADER, then="return deep[n];")
    found = lab.run(code=3)
    bug = found["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["newest"], bug["other_crash"]) == ("fixed", fix, "other", ["v2"])
    assert [gap["code"] for gap in found["gaps"]] == ["NEWEST_NOT_FIXED"]
    assert "came back" not in lab.screen and "still crashes at v2" not in lab.screen and "crash in another way at v2" in lab.screen


def test_the_first_fix_keeps_its_credit_with_another_bug_fixed_later(lab):
    fix = lab.change("Fix the first", HEADER, "return 0;")
    lab.commit("Bring another", z_c=SECOND)
    lab.commit("Beside it", x_c="int x;\n")
    lab.change("Fix another", "return deep[n];", "return 1;", "v2", path="z.c")
    lab.case("header", HEADER, then="return deep[n];")
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"]) == ("fixed", fix)


def test_the_newest_version_can_not_be_older(lab):
    lab.commit("Two", "v2", x_c="int x;\n")
    lab.case("header", HEADER)
    assert lab.run("--newest", "v1", bad="v2", code=1)["error"]["code"] == "NEWEST_IS_OLDER"


def test_a_merge_of_a_branch_that_never_had_this_crash(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Only the second", z_c=SECOND, parser_c=SOURCE.replace(HEADER, "return 1 + n;"))
    lab.git("checkout", "-q", "-b", "topic")
    lab.commit("Stop both", z_c=SECOND.replace("deep[n]", "1"), parser_c=SOURCE.replace(HEADER, "return 1 + n;") + "/* topic */\n")
    lab.git("checkout", "-q", "main")
    lab.change("Bring the first", "return 1 + n;", HEADER, "v1")
    lab.git("merge", "-q", "--no-commit", "--no-ff", "topic")
    (lab.repo / "parser.c").write_text(SOURCE.replace(HEADER, "return 1 + n;"))
    merge = lab.commit("Merge topic", "v2")
    lab.case("header", HEADER, then="return deep[n];")
    bug = lab.run(code=None)["data"]["bugs"][0]
    assert bug["commit"]["commit"] == merge and bug["range"] is None


def test_versions_that_do_not_build_around_the_second_fix(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Both", "v1", z_c=SECOND)
    first = lab.change("Fix the first", HEADER, "return 0;")
    (lab.repo / "broken").write_text("x")
    lab.commit("Break the build")
    lab.commit("Fix the second", z_c=SECOND.replace("deep[n]", "1"))
    (lab.repo / "broken").unlink()
    lab.commit("Mend the build", "v2")
    lab.case("header", HEADER, then="return deep[n];")
    bug = lab.run(code=None)["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["newest"]) == ("changed", first, "gone")


def test_a_second_bug_that_came_back_is_named_at_the_newest(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Both", "v1", z_c=SECOND)
    lab.change("Fix the first", HEADER, "return 0;")
    lab.change("Fix the second", "return deep[n];", "return 1;", "v2", path="z.c")
    lab.change("Bring the second back", "return 1;", "return deep[n];", path="z.c")
    lab.case("header", HEADER, then="return deep[n];")
    bug = lab.run(code=None)["data"]["bugs"][0]
    assert (bug["verdict"], bug["newest"]) == ("changed", "other") and "At HEAD they crash in another way too" in lab.screen


def test_a_crash_that_comes_first_to_a_line_did_not_come_back(lab):
    two_lines(lab)
    lab.change("Bring the first here too", "return 1 + n;", HEADER, "v3")
    found = lab.run("--every-release", code=3)
    assert "CAME_BACK" not in {gap["code"] for gap in found["gaps"]} and "came back" not in lab.screen


def test_another_bug_that_hides_this_one_for_a_while_is_not_its_end(lab):
    lab.commit("Early", "v1.1", a_c=SECOND)
    lab.git("rm", "-q", "a.c")
    lab.commit("Without the early one", "v1.2")
    fix = lab.change("The real fix", HEADER, "return 0;", "v2")
    # The early one stops the program before the other can.
    lab.case("header", HEADER, first="return deep[n];")
    bug = lab.run("--every-release")["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"]["commit"], bug["other_crash"]) == ("fixed", fix, ["v1.1"])


def test_a_split_that_crashes_in_another_way_says_only_that(lab):
    lab.git("tag", "-d", "v1")
    lab.commit("Early", a_c=SECOND)
    lab.git("checkout", "-q", "-b", "old")
    lab.git("rm", "-q", "a.c")
    lab.commit("Out on the old line", "v1")
    lab.git("checkout", "-q", "main")
    lab.git("rm", "-q", "a.c")
    lab.commit("Out on the main line")
    lab.change("The real fix", HEADER, "return 0;", "v2")
    lab.case("header", HEADER, first="return deep[n];")
    bug = lab.run(code=3)["data"]["bugs"][0]
    assert bug["verdict"] == "not_found" and "not known to be the same crash" in bug["reason"]


@pytest.mark.parametrize("builds", [True, False])
def test_versions_whose_crash_is_not_clear_are_in_the_range(lab, builds):
    lab.commit("Strip", stripped="x")
    fix = lab.change("The real fix", HEADER, "return 0;")
    (lab.repo / "stripped").unlink()
    if not builds:
        (lab.repo / "broken").write_text("x")
    lab.commit("Unstrip")
    lab.commit("Mend", "v2", x_c="int x;\n")
    if not builds:
        (lab.repo / "broken").unlink()
        lab.commit("Mend again", "v3")
    lab.commit("Second", a_c="int a;\n")
    lab.case("header", HEADER)
    bug = lab.run(code=3)["data"]["bugs"][0]
    if bug["verdict"] == "between":
        assert fix in lab.git("rev-list", f"{bug['range']['after']}..{bug['range']['until']}").split()
    else:
        assert (bug["verdict"], bug["commit"]["commit"]) == ("stopped", fix)


def test_an_unclear_crash_does_not_make_a_release_affected(lab):
    lab.case("header", HEADER)
    lab.commit("Strip the names", "v2", stripped="x")
    lab.commit("Go on", "v3", x_c="int x;\n")
    lab.commit("Go on", "v3.1", x_c="int y;\n")
    bug = lab.run("--every-release", code=3)["data"]["bugs"][0]
    assert bug["affected"] == [] and bug["other_crash"] == ["v2", "v3", "v3.1"] and "Probably affected" not in lab.screen


def test_a_release_in_the_middle_that_was_replayed_ends_the_range(lab):
    lab.case("header", HEADER)
    (lab.repo / "broken").write_text("x")
    lab.commit("Broken")
    lab.change("Fix", HEADER, "return 0;")
    (lab.repo / "broken").unlink()
    middle = lab.commit("Mend", "v1.2")
    (lab.repo / "broken").write_text("x")
    for number in range(30):
        lab.commit(f"Broken {number}", x_c=f"int x{number};\n")
    (lab.repo / "broken").unlink()
    lab.commit("Mend again", "v2")
    bug = lab.run("--every-release", code=3)["data"]["bugs"][0]
    assert (bug["verdict"], bug["range"]["until"]) == ("between", middle)


def test_more_runs_for_one_bug_can_take_back_what_was_said_about_another(lab):
    lab.case("a1", HEADER)
    lab.case("a2", HEADER, second=True)
    lab.case("body", BODY)
    docker = lab.folder / "bin/docker"
    # At v2 the first bug is there again, but only from the second run on.
    docker.write_text(docker.read_text().replace("    key = None\n", """    if want["line"] == "return table[n];" and (package / "late.c").exists() and not out.name.endswith("-1"):
        frames = [("read_header", "/build/parser.c:3:5")]
    key = None
""", 1))
    lab.change("Fix the header", HEADER, "return 0;", "v1.5")
    lab.commit("Beside it", x_c="int x;\n")
    lab.commit("Fix the body", "v2", late_c="int late;\n", parser_c=(lab.repo / "parser.c").read_text().replace(BODY, "return 0;"))
    found = lab.run(code=3)
    header = next(bug for bug in found["data"]["bugs"] if "a1" in bug["inputs"])
    assert header["newest"] == "same" and {"release": "v2", "replayed": True} in header["affected"]
    assert "NEWEST_NOT_FIXED" in {gap["code"] for gap in found["gaps"]}


def test_a_commit_that_does_not_do_the_same_in_every_run_is_not_named(lab):
    lab.case("header", HEADER)
    docker = lab.folder / "bin/docker"
    docker.write_text(docker.read_text().replace("    key = None\n", """    if want["line"] and (package / "late.c").exists() and not out.name.endswith("-1"):
        frames = [("read_header", "/build/parser.c:3:5")]
    key = None
""", 1))
    lab.commit("Seems to fix it", "v2", late_c="int late;\n", parser_c=SOURCE.replace(HEADER, "return 0;"))
    bug = lab.run()["data"]["bugs"][0]
    assert (bug["verdict"], bug["commit"], bug["newest"], bug["checks"]) == ("still_there", None, "same", [])
    assert "do not crash" not in lab.screen and "gone from" not in lab.screen


def test_a_version_that_does_not_build_a_second_time_changes_the_answer(lab):
    build = lab.folder / "build.sh"
    build.write_text(build.read_text().replace("set -e\n", 'set -e\n[ "$SPT_VERSION" != v2 ] || ! grep -q "^v2$" "$BUILD_LOG" || { echo later; exit 5; }\n', 1))
    lab.case("header", HEADER)
    lab.case("body", BODY)
    lab.change("Fix the body", BODY, "return 0;", "v2")
    for number in range(3, 10):     # So many that the package of v2 is gone when it is needed again.
        lab.commit("Go on", f"v{number}", y_c=f"int y{number};\n")
    first = lab.run("--every-release", code=3)["data"]
    assert next(row for row in first["versions"] if row["name"] == "v2")["problem"]
    assert "v2" not in {release["release"] for bug in first["bugs"] for release in bug["affected"] if release["replayed"]}
    assert lab.run("--every-release", code=3)["data"] == first
