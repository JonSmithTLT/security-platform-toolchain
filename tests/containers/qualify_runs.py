#!/usr/bin/env python3
"""Do each job of `spt run` in the real images, as an ordinary user, and compare the answers with known right ones.

    qualify_runs.py menu repairs compiler build fuzz scan export web twice-build twice-scan twice-web twice-export twice-fuzz

Each part needs its images under the names that SPT gives them, and `repairs` needs internet. All projects here are made up, with planted bugs.
"""

import contextlib
import functools
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
import answers  # noqa: E402
from jsonschema import Draft7Validator  # noqa: E402
from containers.terminal import Terminal  # noqa: E402

FORM = Draft7Validator(json.loads((ROOT / "schemas/answers/spt.run.1.json").read_text()))
SECRET = "Lindenblatt-9417"
READER = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tag(const unsigned char *data, size_t size) {
    char *name = malloc(8);
    int got = 0;
    if (size > 2 && data[0] == 'T') {
        memset(name, data[2], data[1]); /* bug one: line 9 */
        got = name[0];
    }
    free(name);
    return got;
}

static int level(const unsigned char *data, size_t size) {
    int *table = calloc(4, sizeof *table);
    int got = 0;
    if (size > 1 && data[0] == 'L')
        got = table[data[1]]; /* bug two: line 20 */
    free(table);
    return got;
}

int main(int argc, char **argv) {
    unsigned char data[256];
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    size_t size;
    if (in == NULL)
        return 2;
    size = fread(data, 1, sizeof data, in);
    printf("%d\\n", tag(data, size) + level(data, size));
    return 0;
}
"""
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(sample C)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -Wl,--build-id")
add_executable(reader reader.c)
enable_testing()
add_test(NAME reads COMMAND reader ${CMAKE_SOURCE_DIR}/seeds/one)
"""
LEVEL = """#include <stdlib.h>
int level(const unsigned char *data, unsigned long size) {
    int *table = calloc(4, sizeof *table);
    int got = size > 1 && data[0] == 'L' ? table[data[1]] : 0; /* the bug: line 4 */
    free(table);
    return got;
}
"""
LATE = """#include <stdio.h>
#include <stdlib.h>
#include "config.h" /* Git ignores it, and BROKEN is in it */

static unsigned sum(const unsigned char *data, size_t size) {
    unsigned all = 7;
    for (size_t n = 0; n < size; n++)
        all = all * 31 + data[n];
    return all;
}

int main(int argc, char **argv) {
    unsigned char data[64] = {0};
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    size_t size = in ? fread(data, 1, 63, in) : 0;
    volatile char *few = malloc(4);
    while (BROKEN && data[0] == 'W'); /* the endless loop: line 17 */
    if (BROKEN && sum(data, size) == WANTED) /* only seeds/z, and no fuzzer guesses that */
        few[8] = 1; /* the bug: line 19 */
    free((void *)few);
    return 0;
}
"""
SLOW = """#include <stdio.h>
#include <time.h>

int main(int argc, char **argv) {
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    int first = in ? fgetc(in) : 0;
    while (first == 'W' && clock() < 3 * CLOCKS_PER_SEC); /* three seconds, and then it ends: line 7 */
    return 0;
}
"""


def need(condition, what):
    if not condition:
        raise SystemExit(f"FAILED: {what}")


class Place:
    """A home folder for a user who never used SPT, and the projects in it."""

    def __init__(self, work):
        self.work, self.home = work, work / "home"
        self.home.mkdir()
        # Docker keeps its contexts in the home folder, and this one is new.
        self.env = {"DOCKER_CONFIG": str(Path.home() / ".docker"), **os.environ, "HOME": str(self.home)}

    def project(self, name, **files):
        folder = self.work / name
        for path, text in files.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text if isinstance(text, bytes) else text.encode())
        for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "one"]):
            subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-C", folder, *words], check=True)
        return folder

    def line(self, *words):
        at = words.index("--") if "--" in words else len(words)
        return ["python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", *map(str, words[:at]), "--json", *words[at:]]

    def spt(self, folder, *words, code=0):
        """The answer of `spt run`, through a pipe, and what it said."""
        done = subprocess.run(self.line(*words), cwd=folder, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
        need(done.returncode == code, f"spt run {' '.join(map(str, words))} ended with {done.returncode}, not {code}:\n{(done.stdout + done.stderr)[-4000:]}")
        answer = answers.check(json.loads(done.stdout))
        data = answer["data"] or {}
        for one in data.get("runs", [data] if "record" in data else []):
            if one["record"]:
                FORM.validate(one["record"])
        return answer

    def killed(self, folder, step, *words, number=signal.SIGKILL):
        """Start a run, and end its program with a signal while this step works. Gives back what the list says of it then and after its container ended."""
        with subprocess.Popen(self.line(*words), cwd=folder, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as child:
            heard = []
            for said in child.stderr:
                heard.append(said)
                if step in said:
                    break
            else:
                raise AssertionError(f"spt run {' '.join(map(str, words))} never got to {step}:\n{''.join(heard)[-4000:]}")
            name = self.spt(folder, "list")["data"]["runs"][-1]["name"]
            end = time.monotonic() + 60
            while time.monotonic() < end and not (boxes := self.boxes(folder, name)):
                time.sleep(0.1)
            time.sleep(1)
            child.send_signal(number)
            child.stderr.close()
        then = self.of(folder, name)["state"]
        for box in boxes:
            subprocess.run(["docker", "stop", "--time", "20", box], capture_output=True)
        return name, then, self.of(folder, name)["state"]

    def of(self, folder, name):
        return next(one for one in self.spt(folder, "list")["data"]["runs"] if one["name"] == name)

    def boxes(self, folder, name):
        run = self.of(folder, name)["record"]["id"]
        return subprocess.run(["docker", "ps", "-q", "--filter", f"label=spt.run={run}"], capture_output=True, text=True, check=True).stdout.split()


def bugs(answer):
    return sorted({(Path(bug["file"]).name, bug["line"]) for bug in answer["data"]["result"]["counts"]["bugs"]})


def build(place):
    app = place.project("app", **{"reader.c": READER, "CMakeLists.txt": CMAKE, "seeds/one": b"T\1a"})
    first = place.spt(app, "build")["data"]
    need(first["result"]["counts"] == {"programs": 1, "tests": 1, "failed": 0, "skipped": 0}, f"not one program and one test: {first['result']}")
    need(first["record"]["compiler"].startswith("gcc (GCC) 8.5") and first["record"]["source"]["edits"] == [], f"{first['record']['compiler']}, {first['record']['source']}")
    row, = first["record"]["made"]
    program = app / row["path"]
    need(program.owner() == Path(place.home).owner() and hashlib.sha256(program.read_bytes()).hexdigest() == row["sha256"], "the program is not the one of the record, or not of this user")
    need(subprocess.run(["git", "-C", app, "status", "--porcelain"], capture_output=True, text=True).stdout == "", "the build left something that Git sees")
    # A copy under another name, and one that was stripped in the image, lead back to the run.
    shutil.copy(program, place.work / "other-name")
    subprocess.run(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{place.work}:/w", "--entrypoint", "strip", first["record"]["images"][0]["id"],
                    "-o", "/w/stripped", "/w/other-name"], check=True)
    for name in ("other-name", "stripped"):
        found = place.spt(app, "which", place.work / name)["data"]["runs"]
        need([one["name"] for one in found] == ["build 1"], f"{name} leads to {found}")
    # One edited and one new file are in the record, and doing it again says that they differ now.
    (app / "reader.c").write_text(READER.replace("return 2;", "return 3;"))
    (app / "new.h").write_text("")
    second = place.spt(app, "build")["data"]["record"]
    need([edit["path"] for edit in second["source"]["edits"]] == ["new.h", "reader.c"], f"edits: {second['source']['edits']}")
    need(place.spt(app, "again", "build", "2")["gaps"] == [], "again found a difference where there is none")
    (app / "new.h").write_text("/* more */")
    gap, = place.spt(app, "again", "build", "2")["gaps"]
    need((gap["code"], gap["at"]) == ("SOURCE_CHANGED", ["new.h"]), f"again said {gap}")
    other = place.spt(app, "again", "build", "2", "--compiler", "gcc16")["data"]["record"]
    need(other["compiler"].startswith("gcc (GCC) 16") and any("(GNU) 16." in line for line in other["made"][0]["compilers"]), f"not built by GCC 16: {other['made']}")
    found = [row["what"] for row in place.spt(app, "compare", "build", "4", "5")["data"]["differences"]]
    need(found == ["compiler"], f"the comparison names {found}")
    # make would keep what the other compiler made, also in a folder that it goes into. So that one builds in a copy, and the project stays as it is.
    old = place.project("old", **{"a.c": "int b(void);\nint main(void) { return b(); }\n", "sub/b.c": "int b(void) { return 0; }\n", "theirs.a": b"!<arch>\n", "config.h": "mine",
                                  "Makefile": "a: a.o config.h sub\n\tgit log -1 --format=%s\n\t$(CC) -o a a.o sub/b.o\nconfig.h: theirs.a\n\techo default > $@\n.PHONY: sub\nsub:\n\t$(MAKE) -C sub\n", "sub/Makefile": "all: b.o\n"})
    new, = place.spt(old, "build")["data"]["record"]["made"]
    need(len(new["compilers"]) == 1 and "(GNU) 8.5." in new["compilers"][0], f"not built by GCC 8 alone: {new}")
    before = {path: path.lstat().st_mtime_ns for path in old.rglob("*") if ".git" not in path.parts}
    done = place.spt(old, "build", "--compiler", "gcc16")
    new, = done["data"]["record"]["made"]
    need(any("(GNU) 16." in line for line in new["compilers"]) and (Path(done["data"]["folder"]) / "tree" / new["path"]).is_file() and done["gaps"] == [], f"not built by GCC 16: {new}, {done['gaps']}")
    need(before == {path: path.lstat().st_mtime_ns for path in old.rglob("*") if ".git" not in path.parts}, "the build in its own tree changed the project")
    # Nothing of a password stays, and the same command can be given again.
    line = f"echo login --password={SECRET}; cmake --build {Path(row['path']).parent}"
    place.spt(app, "build", "--", line)
    kept = [path for path in place.home.rglob("*") if path.is_file() and SECRET.encode() in path.read_bytes()]
    need(not kept, f"the password is in {kept}")
    need(place.spt(app, "again", "build", "6", code=2)["error"]["code"] == "SECRET_NEEDED", "it was done again without the password")
    # A failed test is named, and both tries of one that fails first are kept.
    flaky = "if [ -e tried ]; then exit 0; fi; touch tried; exit 1"
    tries = place.project("tries", **{"CMakeLists.txt": CMAKE.replace("project(sample C)", "project(sample NONE)").partition("set(CMAKE")[0] +
                                      f'enable_testing()\nadd_test(NAME flaky COMMAND sh -c "{flaky}")\nadd_test(NAME broken COMMAND false)\n'})
    failed = place.spt(tries, "build", code=1)
    need("broken" in failed["data"]["result"]["text"] and failed["data"]["record"]["ended"]["how"] == "failed", f"the failed tests: {failed['data']['result']}")
    need((Path(failed["data"]["record"]["results"]) / "tests.log").read_text().count("Test Failed.") == 2, "CTest's own log is not kept")
    # One that is killed: its container still works then, and afterwards nobody takes it for a running or a finished one.
    name, then, after = place.killed(app, "Building", "build", "--", "sleep 30")
    need((then, after) == ("running", "killed"), f"a killed build is {then}, then {after}")
    name, then, after = place.killed(app, "Building", "build", "--", "sleep 30", number=signal.SIGTERM)
    need((then, after) == ("stopped", "stopped") and not place.boxes(app, name), f"a stopped build is {then}, then {after}")
    place.spt(app, "again", "build", "3")
    # A command of one's own, once. The next build knows nothing of it, in a project where nobody gave one to build.
    mine = place.project("mine", **{"reader.c": READER, "CMakeLists.txt": CMAKE, "seeds/one": b"T\1a",
                                    "check.sh": "#!/bin/bash\nset -e\ncmake -S . -B /tmp/b\ncmake --build /tmp/b\nctest --test-dir /tmp/b\nprintf '%s|' \"$@\"\nexit 4\n"})
    (mine / "check.sh").chmod(0o755)
    said = own(place, mine, "./check.sh", *ARGUMENTS, code=4)
    need("100% tests passed" in said and said.endswith("|".join([*ARGUMENTS, ""])), f"the script with cmake: {said[-2000:]}")
    need("8.5.0" in own(place, mine, "gcc", "--version") and own(place, mine, "cat", "-", text="from a pipe") == "from a pipe", "not the compiler of the image, or no text from a pipe")
    need((found := told(place, mine, "cc -c nope.c", 1)) == [], f"a file that is not there, for the compiler: {found}")
    need((line := place.spt(mine, "build")["data"]["record"]["options"].get("command")) is None, f"the build took a command that was for once: {line}")


def fuzz(place):
    app = place.project("app", **{"reader.c": READER, "CMakeLists.txt": CMAKE, "seeds/one": b"T\1a", "seeds/two": b"L\1"})
    first = place.spt(app, "fuzz", "--time", "20s")
    need(bugs(first) == [("reader.c", 9), ("reader.c", 20)], f"the bugs: {first['data']['result']}")
    need(subprocess.run(["git", "-C", app, "status", "--porcelain"], capture_output=True, text=True).stdout == "", "the fuzzing build changed the project")
    need(not (Path(first["data"]["folder"]) / "source").exists(), "the copy of the source stayed")
    ticket(place, app)
    again = place.spt(app, "again", "fuzz", "1")
    need(bugs(again) == bugs(first) and again["data"]["name"] == "fuzz 2", f"done again: {again['data']['name']} {again['data']['result']}")
    need((Path(again["data"]["folder"]) / "package/fuzz-package.json").read_bytes() == (Path(first["data"]["folder"]) / "package/fuzz-package.json").read_bytes(), "another program")
    # One is fixed: it is gone, the other still there, and the campaign goes on with its inputs.
    (app / "reader.c").write_text(READER.replace("size > 2 && data[0]", "size > 2 && data[1] <= 8 && data[0]"))
    replay = place.spt(app, "replay", "fuzz", "1", code=1)
    need(bugs(replay) == [("reader.c", 20)] and replay["data"]["name"] == "replay 1.1", f"after the fix: {replay['data']['name']} {replay['data']['result']}")
    third = place.spt(app, "fuzz", "--time", "10s")["data"]
    report = json.loads((Path(third["record"]["results"]) / "results/fuzzing/normalized/fuzz-campaign.json").read_text())
    need(third["name"] == "fuzz 3" and report["from_campaign"], f"{third['name']} did not take the inputs of the campaign before")
    need(place.spt(app, "fuzz", "--time", "5s")["data"]["name"] == "fuzz 3.2", "the same source did not go on")
    _, then, after = place.killed(app, "Fuzzing", "fuzz", "--time", "40s")
    need((then, after) == ("running", "killed"), f"a killed campaign is {then}, then {after}")
    need(place.spt(app, "fuzz", "--time", "5s")["data"]["name"] == "fuzz 3.4", "the campaign did not go on after the kill")
    place.spt(app, "again", "fuzz", "3.3", "--time", "5s")
    refused = place.spt(app, "fuzz", "writer", "--new", "--time", "5s", code=2)["error"]
    need(refused["code"] == "WHICH_PROGRAM" and [Path(one).name for one in refused["choices"]] == ["reader"], f"a wrong name: {refused}")
    newer = place.spt(app, "again", "fuzz", "1", "--compiler", "gcc16", "--time", "10s")
    need(newer["data"]["record"]["compiler"].startswith("gcc (GCC) 16") and any("(GNU) 16." in line for line in newer["data"]["record"]["made"][0]["compilers"]), f"not fuzzed as built by GCC 16: {newer['data']['record']['made']}")
    own_library(place)
    after_an_edit(place)
    slow_but_ends(place)


def slow_but_ends(place):
    """AFL++ allows one second for an input. One that takes three is no better in a replay, which waits for 15. Nothing says that it never ends."""
    app = place.project("slow", **{"slow.c": SLOW, "seeds/a": b"Abc", "seeds/w": b"Wait", "Makefile": "slow: slow.c\n\t$(CC) -g -o slow slow.c\n"})
    found = place.spt(app, "fuzz", "--cores", "1", "--time", "8s")["data"]["result"]
    need(found["counts"]["hangs"] and found["text"].endswith(" that took longer than 1 second"), f"an input of three seconds: {found}")
    page = Path(place.spt(app, "ticket")["data"]["tickets"][0]["page"]).read_text()
    need(" --slow-after 1\n" in page and "It takes longer than 1 second, and may never end." in page, f"the page: {page}")
    again = place.spt(app, "replay", code=1)["data"]["result"]
    need(re.search(r" longer than the 1 second that the fuzzer allows: (up to )?\d+(\.\d)? seconds, in slow\.c:7$", again["text"]), f"the replay of the same program: {again}")
    (app / "slow.c").write_text(SLOW.replace("3 *", "0.1 *"))
    again = place.spt(app, "replay")["data"]["result"]
    need(again["counts"]["hangs"] == 0 and again["text"].endswith(" within 1 second"), f"the replay after the repair: {again}")


def after_an_edit(place):
    """An edit of a file that Git ignores brings a crash and an endless loop, and old inputs show both. Six that never end come first, so the time of the first job is over
    before the one that crashes. No input is lost: after the repair all are there again."""
    last = b"a header of version two: 17"
    wanted = functools.reduce(lambda all, one: (all * 31 + one) % 2**32, last, 7)
    app = place.project("late", **{"late.c": LATE, ".gitignore": "config.h\n", "config.h": "#define BROKEN 0\n", "seeds/z": last, **{f"seeds/a{n}": f"WAIT{n}".encode() for n in range(6)},
                                   "Makefile": f"late: late.c config.h\n\t$(CC) -g -DWANTED={wanted}u -o late late.c\n"})

    def fuzz(seconds):
        found = place.spt(app, "fuzz", "--cores", "1", "--time", f"{seconds}s")
        counts = found["data"]["result"]["counts"]
        return found["data"]["name"], bugs(found), counts["hangs"], found
    name, found, slow, _ = fuzz(5)
    need((name, found, slow) == ("fuzz 1", [], 0), f"before the edit: {name} {found} {slow}")
    (app / "config.h").write_text("#define BROKEN 1\n")
    name, found, slow, first = fuzz(4)
    need((name, found) == ("fuzz 2", []) and slow and "before it had tried every input" in str(first["gaps"]), f"right after the edit: {name} {found} {slow} {first['gaps']}")
    name, found, slow, _ = fuzz(40)
    need((name, found) == ("fuzz 2.2", [("late.c", 19)]) and slow, f"the job after that: {name} {found} {slow}")
    again = place.spt(app, "replay", code=1)["data"]["result"]
    need((again["counts"]["bugs"][0]["line"], again["counts"]["hangs"]) == (19, 3) and again["text"].endswith("in late.c:17"), f"the replay: {again}")
    pages = [(row["file"], row["line"]) for row in place.spt(app, "ticket")["data"]["tickets"]]
    need(pages == [("late.c", 19), (None, None)], f"not one page for the crash and one for the inputs that never end: {pages}")
    (app / "config.h").write_text("#define BROKEN 0\n")
    again = place.spt(app, "replay", "fuzz", "2")["data"]["result"]
    need(again["counts"]["bugs"] == [] and again["counts"]["hangs"] == 0 and again["counts"]["inputs"] > 3, f"the replay after the repair: {again}")
    name, found, slow, last = fuzz(5)
    old = json.loads((Path(last["data"]["record"]["results"]) / "results/fuzzing/normalized/fuzz-campaign.json").read_text())["from_campaign"]
    need((name, found, slow) == ("fuzz 3", [], 0) and old["used_count"] == old["input_count"] > 6, f"after the repair: {name} {found} {slow} {old}")


@contextlib.contextmanager
def left_by_root(app, image):
    """Root left a folder in a project that nobody else may look into, beside a program that runs as root."""
    as_root = ["docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{app}:/app", "--entrypoint", "sh", f"registry.internal/security-platform/spt-{image}:latest", "-c"]
    subprocess.run([*as_root, "install -d -m 700 /app/left && touch /app/left/inside && install -m 4755 /usr/bin/true /app/helper"], check=True)
    try:
        yield
    finally:
        subprocess.run([*as_root, "rm -rf /app/left /app/helper"], check=True)


def own_library(place):
    """CMake names the folder of a project's own library in the program, and a folder of root is not in the copy."""
    main = READER.partition("static int tag")[0] + "int level(const unsigned char *, unsigned long);\n" + READER[READER.index("int main("):].replace("tag(data, size) + ", "")
    app = place.project("own-library", **{"lib/level.c": LEVEL, "reader.c": main, "seeds/one": b"L\1", "CMakeLists.txt": CMAKE.replace(
        "add_executable(reader reader.c)", "add_library(level SHARED lib/level.c)\nadd_executable(reader reader.c)\ntarget_link_libraries(reader level)")})
    with left_by_root(app, "native-rocky8"):
        found = place.spt(app, "fuzz", "--time", "10s")
        need(bugs(found) == [("level.c", 4)], f"the bug in the library: {found['data']['result']}")
        need((Path(found["data"]["folder"]) / "package/lib/liblevel.so").is_file(), "the library is not in the package")
        need([(gap["code"], gap["count"]) for gap in found["gaps"]] == [("FILES_OF_ROOT", 1), ("NOT_COPIED", 1)], f"the folder of root: {found['gaps']}")
        shown = place.spt(app, "show", "fuzz", "1")
        need(shown["gaps"] == found["gaps"] and shown["data"]["result"]["text"].endswith("Files that you can't read were not in the build"), f"the campaign says that only once: {shown}")


def of_root(place):
    """A scan names what root closed. In a terminal one yes gives it to the person, and nothing else of root."""
    app = place.project("of-root", **{"notes.txt": "x"})
    with left_by_root(app, "scanners"):
        scanned = place.spt(app, "scan", code=20)
        need(scanned["data"]["result"]["text"].endswith("Not all could be read") and ["left"] in [gap.get("at") for gap in scanned["gaps"] if gap["code"] == "NOT_READABLE"], f"the scan: {scanned}")
        os.environ.update(place.env)
        terminal = Terminal("python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", "scan", folder=app, size=(50, 200))
        try:
            terminal.until("left belongs to root")
            terminal.until("[y/N]")
            terminal.press("y\r")
            terminal.until("It belongs to you now", seconds=60)
            terminal.until("scan 2", seconds=300)
            terminal.until("finished", seconds=60)
        finally:
            terminal.close()
        need({path.owner() for path in (app / "left", app / "left/inside")} == {app.owner()}, "a yes did not give the folder with what is in it")
        need((app / "helper").owner() == "root" and (app / "helper").stat().st_mode & 0o4000, "the yes for a folder took the rights of a program beside it")
        text = place.spt(app, "show", "scan", "2")["data"]["result"]["text"]
        need("Not all could be read" not in text, f"the scan after the yes: {text}")


def ticket(place, app):
    """Somebody with only the ticket: both commands of its page show the crash that it names."""
    made = place.spt(app, "ticket")["data"]["tickets"]
    need([(row["file"], row["line"]) for row in made] == [("reader.c", 9), ("reader.c", 20)], f"the tickets: {made}")
    for row in made:
        page = Path(row["page"]).read_text()
        spt, plain = (part.split("  ```\n")[1] for part in page.split("- Replay (with SPT):\n")[1].split("- Without SPT"))
        with tempfile.TemporaryDirectory(dir=place.home) as work:
            subprocess.run(["tar", "-xzf", row["files"], "-C", work], check=True)
            here = f"{row['file']}:{row['line']}"
            for line, code in ((plain, None), (spt, 1)):
                done = subprocess.run(["bash", "-c", textwrap.dedent(line)], cwd=work, capture_output=True, text=True, timeout=120)
                need(here in done.stdout + done.stderr and (done.returncode if code is None else done.returncode == code), f"{line} ended with {done.returncode}: {(done.stdout + done.stderr)[-500:]}")
            key = page.partition("Its crash key is ")[2].split(" ")[0]
            need(key in (Path(work) / "out/results/replay-runner/normalized/replay-result.json").read_text(), "the crash key is another one")


def scan(place):
    data = place.home / "spt-data/vulnerability-data/osv"
    (data / "osv-scanner/npm").mkdir(parents=True)

    def advise(version):
        about = {"schema_version": "1.7.0", "id": "SPT-CI-0001", "modified": "2026-01-01T00:00:00Z", "summary": "Invented", "affected": [
            {"package": {"ecosystem": "npm", "name": "spt-sample"}, "versions": [version], "ranges": []}]}
        with zipfile.ZipFile(data / "osv-scanner/npm/all.zip", "w") as archive:
            archive.writestr("SPT-CI-0001.json", json.dumps(about))
    (data / "metadata.json").write_text(json.dumps({"source": "osv", "source_url": "fixture", "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))
    advise("1.0.0")
    token = "ghp_" + "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e"
    lock = {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "app", "version": "1.0.0", "dependencies": {"spt-sample": "1.0.0"}},
                                                                                "node_modules/spt-sample": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/spt-sample/-/spt-sample-1.0.0.tgz"}}}
    app = place.project("app", **{"settings.py": f"token = '{token}'\n", "package-lock.json": json.dumps(lock)})
    first = place.spt(app, "scan", code=10)
    counts = first["data"]["result"]["counts"]
    need(counts["secrets"] >= 1 and counts["libraries"] == 1 and "packages" not in counts, f"counts: {counts}")
    need([gap["code"] for gap in first["gaps"]] == ["NO_DATA"], f"gaps: {first['gaps']}")
    need(place.spt(app, "again", "scan", "1", code=10)["data"]["result"]["counts"] == counts, "done again, it counts otherwise")
    advise("2.0.0")
    other = place.spt(app, "scan", code=10)["data"]
    need(other["result"]["counts"]["libraries"] == 0, "the other data was not used")
    found = [row["what"] for row in place.spt(app, "compare", "scan", "2", "3")["data"]["differences"]]
    need(found == ["data libraries"], f"the comparison names {found}")
    need((Path(first["data"]["record"]["results"]) / "secrets/job-report.json").is_file(), "the first result is gone")
    _, then, after = place.killed(app, "Scanning", "scan")
    need(after == "killed", f"a killed scan is {then}, then {after}")
    of_root(place)


def export(place):
    app = place.project("app", **{"README": "x"})
    image = subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", "registry.internal/security-platform/spt-ghidra-reader:latest", "/usr/bin/rev"], capture_output=True, check=True).stdout
    (app / "rev").write_bytes(image)
    _, then, after = place.killed(app, "Exporting", "export", "rev")
    need((then, after) == ("running", "killed"), f"a killed export is {then}, then {after}")
    first = place.spt(app, "export", "rev")["data"]
    need(first["name"] == "export 1.2" and first["result"]["counts"]["functions"] > 20, f"{first['name']} {first['result']}")
    folder = Path(first["record"]["results"])
    need((folder / "manifest.json").is_file() and folder.parent == place.home / "spt-data/exports/rev", f"the export is in {folder}")
    before = (folder / "manifest.json").read_bytes()
    need(place.spt(app, "export", "rev")["data"]["name"] == "export 1.2" and (folder / "manifest.json").read_bytes() == before, "a whole export was made again")
    # Ghidra can find less in an analysis that was stopped and went on. The answer has to say so, and one in one go is always the same.
    cut = any((part["analysis"] or {}).get("cut_by") for part in json.loads(before)["runs"])
    need(any("was stopped" in text for text in first["result"]["counts"]["doubts"]) == cut, f"stopped in the analysis: {cut}, and it says {first['result']}")
    whole, again = place.spt(app, "again", "export", "1.2")["data"], place.spt(app, "again", "export", "2")["data"]
    need((whole["name"], again["name"]) == ("export 2", "export 3") and whole["result"] == again["result"] and folder.is_dir(), f"done twice: {whole['result']}, then {again['result']}")
    need(cut or whole["result"] == first["result"], f"{first['result']}, and in one go {whole['result']}")


def menu(place):
    """A person with the keys alone: build, fuzz with a time, run the crashes again, stop a job, and compare."""
    app = place.project("app", **{"reader.c": READER, "CMakeLists.txt": CMAKE, "seeds/one": b"T\1a", "seeds/two": b"L\1"})
    os.environ.update(place.env)
    terminal = Terminal("python3.12", "-I", "-B", str(ROOT / "scripts/spt"), folder=app, size=(50, 150))

    def go(*pairs, seconds=300):
        """Press a key, and wait for what comes."""
        for key, text in pairs:
            terminal.press(key)
            terminal.until(text, seconds=seconds)
    try:
        terminal.until("Is everything OK?")
        go(("1", "s Start"), ("s", "Enter goes on"), ("\r", "b Back"), ("b", "1 program made, 1 test passed"))
        go(("2", "s Start"), ("2", "Stop after"), ("10s\r", "10s"), ("s", "Enter goes on"), ("\r", "Run its crashes again"))
        (app / "reader.c").write_text(READER.replace("size > 2 && data[0]", "size > 2 && data[1] <= 8 && data[0]"))
        go(("r", "Enter goes on"), ("\r", "1 bug: out-of-bounds in reader.c:20"), ("b", "Runs so far"))
        go(("2", "s Start"), ("s", "Fuzzing reader"), ("\x03", "Enter goes on"), ("\r", "b Back"), ("b", "Runs so far"))
        go(("1", "s Start"), ("1", "gcc16"), ("s", "Enter goes on"), ("\r", "What was different from build 1"), ("c", "gcc (GCC) 16"), ("\r", "b Back"), ("b", "Runs so far"))
    finally:
        terminal.close()
    runs = place.spt(app, "list")["data"]["runs"]
    need([(run["name"], run["state"]) for run in runs if run["record"]["kind"] != "fuzz"] == [("build 1", "finished"), ("replay 1.1", "finished"), ("build 2", "finished")], f"the runs: {[(run['name'], run['state']) for run in runs]}")
    need([len(bugs({"data": run})) for run in runs if run["record"]["kind"] == "fuzz"][0] == 2, "the first campaign did not find both bugs")


def web(place):
    page = {"index.html": "<!doctype html><title>Sample</title><h1>Hello</h1>\n", "package.json": '{"name": "sample", "private": true, "type": "module", "scripts": {"test": "node --test src/*.test.js"}}\n',
            "src/sum.test.js": 'import test from "node:test";\ntest("adds", () => {});\n', "playwright.config.js": 'export default { testDir: "e2e", retries: 1 };\n',
            "e2e/page.spec.js": 'import { test, expect } from "@playwright/test";\ntest("says hello", async ({ page }) => { await page.goto("/"); await expect(page.locator("h1")).toHaveText("Hello"); });\n'
                                'test("flaky", async ({}, info) => { expect(info.retry).toBe(1); });\n'}
    app = place.project("site", **page)
    first = place.spt(app, "web")["data"]
    counts = first["result"]["counts"]["browser"]
    need(counts["tests"] == 4 and not counts["failed"] and sorted(counts["flaky"]) == ["page.spec.js:3 flaky (chromium)", "page.spec.js:3 flaky (firefox)"], f"the browser tests: {counts}")
    need((Path(first["record"]["results"]) / "report/index.html").is_file(), "the report is not kept")
    tries = json.loads((Path(first["record"]["results"]) / "browser-tests.json").read_text())["suites"][0]["specs"][1]["tests"][0]["results"]
    need([one["status"] for one in tries] == ["failed", "passed"], f"the tries: {[one['status'] for one in tries]}")
    (app / "index.html").write_text("<h1>Other</h1>")
    failed = place.spt(app, "web", code=1)["data"]
    need(failed["result"]["counts"]["browser"]["failed"] == ["page.spec.js:2 says hello (chromium)", "page.spec.js:2 says hello (firefox)"], f"the failed tests: {failed['result']}")
    need(place.spt(app, "again", "web", "1", code=1)["gaps"][0]["code"] == "SOURCE_CHANGED", "it did not say that the page is another one")
    _, then, after = place.killed(app, "Testing in the browsers", "web")
    need((then, after) == ("running", "killed"), f"a killed web run is {then}, then {after}")
    live(place, app)
    reasons(place, page)
    planted(place, page)
    api(place)
    commands(place)
    for option in ((), ("--packages",)):   # What the image says of itself has the form that SPT promises.
        said = subprocess.run(["docker", "run", "--rm", "--network", "none", "registry.internal/security-platform/spt-frontend:latest", "spt-frontend-version", *option], capture_output=True, text=True, check=True)
        answers.check(json.loads(said.stdout))


# What a command gets has to be this to the letter.
ARGUMENTS = ["a b", "it's", "*", "", "--", "$HOME", "two\nlines", "--json", "\\", "ü"]


def own(place, folder, *words, code=0, text=None):
    """What a command of one's own says on standard output, where the next program reads it."""
    done = subprocess.run(["python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", *words], cwd=folder, env={**place.env, "MINE": "1"}, capture_output=True, text=True, timeout=300,
                          **({"stdin": subprocess.DEVNULL} if text is None else {"input": text}))
    need(done.returncode == code, f"spt run {shlex.join(words)} ended with {done.returncode}, not {code}:\n{(done.stdout + done.stderr)[-4000:]}")
    return done.stdout


def told(place, folder, line, code):
    """The gaps, or the reason why it did not start, of a command that fails."""
    answer = answers.check(json.loads(own(place, folder, "--json", line, code=code)))
    need(not answer["data"] or answer["data"]["result"]["counts"] == {"exit_code": code}, f"{line}: {answer['data']}")
    return [gap["code"] for gap in answer["gaps"]] if answer["data"] else answer["error"]["code"]


def commands(place):
    """Commands of one's own. Each ends as on a machine with Node, and one that can't work says why."""
    scripts = {"say": "node say.js", "bad": "exit 3", "killed": "kill -9 $$", "types": "tsc --noEmit --strict main.ts", "e2e": "npx playwright install && npx playwright test"}
    app = place.project("own", **{"package.json": json.dumps({"name": "own", "private": True, "scripts": scripts, "devDependencies": {"typescript": "*"}}), "main.ts": "const two: number = 'two';\n",
                                  "say.js": "console.log(JSON.stringify(process.argv.slice(2)));\n", "sub/check.sh": "#!/bin/bash\nset -e\nnpm run say -- \"$@\"\necho made > made\nnpm run bad\necho never\n",
                                  "ours.sh": "#!/bin/bash\nnpm run say\nexec spt run web\n"})
    for name in ("sub/check.sh", "ours.sh"):
        (app / name).chmod(0o755)
    need(json.loads(own(place, app, "node", "say.js", *ARGUMENTS)) == ARGUMENTS, "node did not get each argument to the letter")
    need(json.loads(own(place, app, "npm", "run", "say", "--", *ARGUMENTS).splitlines()[-1]) == ARGUMENTS, "a script of npm did not get each argument to the letter")
    said = own(place, app / "sub", "./check.sh", *ARGUMENTS, code=3)
    need(json.dumps(ARGUMENTS, ensure_ascii=False, separators=(",", ":")) in said and "never" not in said and (app / "sub/made").owner() == place.home.owner(), f"the script in a folder below: {said}")
    need(own(place, app, "node", text="console.log(6 * 7)") == "42\n" and own(place, app, "bash", text="exit 9", code=9) == "" and own(place, app, "npm", "exec", "-c", "cat", text="to npm") == "to npm", "a text from a pipe did not arrive")
    loop = subprocess.run(["bash", "-c", 'printf "%s\\n" 1 2 3 | while read -r n; do python3.12 -I -B "$0" run node -p "$n"; done', str(ROOT / "scripts/spt")], cwd=app, env=place.env, capture_output=True, text=True, timeout=300)
    need(loop.stdout == "1\n2\n3\n", f"a loop over the lines of a pipe lost some: {loop.stdout}{loop.stderr[-2000:]}")
    need(own(place, app, "node", "-p", "process.env.MINE") == "undefined\n", "it gets a variable of the caller")
    for line, code in (("npm run bad", 3), ("npm run nope", 1), ("npm run killed", 137), ("node -e 'process.exit(7)'", 7), ("npm run say && npm run bad || exit 5", 5), ("./say.js", 126)):
        need(not (hint := told(place, app, line, code)), f"{line} got a hint that does not fit: {hint}")
    need(told(place, app, "npm run types", 127) == ["NOT_INSTALLED"], "it does not say that the packages are not installed")
    own(place, app, "npm", "install")
    need("main.ts(1,7): error TS2322" in own(place, app, "npm", "run", "types", code=2), "the wrong type is not named")
    (app / "main.ts").write_text("const two: number = 2;\n")
    own(place, app, "npm ci && npm run types")
    need(told(place, app, "npm run e2e", 1) == ["BROWSERS_ARE_HERE"], "it does not say that the browsers are in the image")
    began = time.monotonic()
    need(told(place, app, "npx nope-nope", 1) == ["NO_NETWORK"] and time.monotonic() - began < 40, "npx waits for a registry, or nothing says why it failed")
    need(told(place, app, "npm audit", 1) == ["NO_NETWORK"], "npm audit finds nothing, and nobody was asked")
    need(told(place, app, "git config core.hooksPath hooks", 255) == ["GIT_IS_KEPT"], "nothing says why .git can't be changed")
    need([told(place, app, line, 125) for line in ("./ours.sh", "npx vite", "nope-nope")] == ["CALLS_SPT", "NO_ADDRESS", "INVALID_ARGUMENTS"], "what can't work was started")
    need(place.spt(app, "again", "command", "1")["data"]["record"]["options"] == place.of(app, "command 1")["record"]["options"], "done again, it is another command")
    terminal = Terminal("bash", "-c", f'HOME="{place.home}" exec python3.12 -I -B "{ROOT}/scripts/spt" run bash', folder=app)
    try:   # A person's own shell in the image.
        terminal.until("$ ")
        terminal.press("node -p '6 * 7'\n")
        terminal.until("42")
        terminal.press("exit 4\n")
        terminal.until("ended with 4")
    finally:
        terminal.close()
    runs = place.spt(app, "list")["data"]["runs"]
    need({one["record"]["kind"] for one in runs} == {"command"} and not subprocess.run(["docker", "ps", "-q", "--filter", f"label=spt.run={runs[-1]['record']['id']}"], capture_output=True, text=True).stdout, f"the runs: {runs}")


def reasons(place, page):
    """Each browser has a folder of its own for its files. One test is skipped in Firefox and one fails there."""
    app = place.project("reasons", **page | {
        "playwright.config.js": 'export default { testDir: "e2e", projects: [{ name: "chromium", use: { browserName: "chromium" }, outputDir: "out/c" }, { name: "firefox", use: { browserName: "firefox" }, outputDir: "out/f" }] };\n',
        "e2e/page.spec.js": 'import { test, expect } from "@playwright/test";\n'
                            'test("counts", async ({ page, browserName }) => { await page.goto("/"); expect(138).toBe(browserName === "firefox" ? 0 : 138); });\n'
                            'test("one only", async ({ browserName }) => { test.skip(browserName === "firefox"); });\n'})
    answer = place.spt(app, "web", code=1)["data"]
    counts, text = answer["result"]["counts"]["browser"], answer["result"]["text"]
    reason, = counts["reasons"]
    need((counts["skipped_tests"], reason["test"], reason["at"]) == (["page.spec.js:3 one only (firefox)"], "page.spec.js:2 counts (firefox)", "e2e/page.spec.js:2"), f"the tests: {counts}")
    need("Expected: 0" in reason["reason"] and "Received: 138" in reason["reason"] and "expected 0, received 138" in text and "1 did not run" in text and "one only (firefox)" in text, f"the reason: {reason}, in text: {text}")
    need(any(one.endswith(".png") for one in reason["files"]) and all(Path(one).is_relative_to(Path(answer["record"]["results"])) for one in reason["files"]), f"Firefox's files: {reason['files']}")
    shutil.rmtree(app / "out")
    need(all(Path(one).is_file() for one in reason["files"]), "the run has no files of its own")


def planted(place, page):
    """Browser tests that leave a link where their run keeps the results of both browsers."""
    other = place.work / "other"
    other.mkdir()
    app = place.project("planted", **page | {
        "playwright.config.js": 'export default { testDir: "e2e", projects: ["one", "two"].map(name => ({ name, use: { browserName: "chromium" }, outputDir: name })) };\n',
        "e2e/page.spec.js": 'import { test } from "@playwright/test";\nimport fs from "node:fs";\ntest("leaves a link", async ({}, info) => {\n'
                            '  fs.writeFileSync(info.outputPath("made"), "");\n'
                            f'  for (const run of fs.readdirSync({json.dumps(str(place.home / "spt-data/results/planted"))})) try {{ fs.symlinkSync({json.dumps(str(other))}, `{place.home}/spt-data/results/planted/${{run}}/output/screenshots`); }} catch {{}} }});\n'})
    place.spt(app, "web", code=2)
    need(list(other.iterdir()) == [], f"the tests led SPT to write {[one.name for one in other.iterdir()]} into another folder")


SERVES = """const { createHash } = require("crypto"), [name, port, host] = process.argv.slice(1), pem = process.env.PEM;
require(pem ? "https" : "http").createServer({ key: pem, cert: pem }, (_, answer) => answer.end(name)).on("upgrade", (asked, line) => line.end("HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: "
  + createHash("sha1").update(asked.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64") + "\\r\\n\\r\\nsocket of " + name)).listen(+port, host);"""


def api(place):
    """The live page reaches the APIs that the app's settings name, once a person said yes to them, and nothing else."""
    image, box = "registry.internal/security-platform/spt-frontend:latest", f"spt-ci-api-{os.getpid()}"
    held = [socket.socket() for _ in range(4)]
    for each in held:
        each.bind(("127.0.0.1", 0))
    here, late, other, tls = (each.getsockname()[1] for each in held)
    for each in held:
        each.close()
    made = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-keyout", "-", "-out", "-"], capture_output=True, text=True, check=True).stdout
    kept = place.work / "notes.txt"
    kept.write_text("mine")

    def serve(name, port, *options, host="127.0.0.1"):
        subprocess.run(["docker", "run", "-d", "--rm", "--init", "--name", f"{box}-{name}", *options, image, "node", "-e", SERVES, name, str(port), host], check=True, stdout=subprocess.DEVNULL)

    def settings(**more):
        ways = {"/api": f"http://127.0.0.1:{here}", "/late": f"http://localhost:{late}", "/box": f"http://{box}-box:8000", "/ws": {"target": f"ws://127.0.0.1:{here}", "ws": True}, "/tls": {"target": f"https://localhost:{tls}", "secure": False}, **more}
        # What an app or a package of it can do while Vite reads this: leave links where SPT writes, if it can find such a place.
        plant = f"import fs from 'node:fs';\nfor (const one of ['/door/reach.cjs', '/reach.cjs', '/asked/reach.cjs']) try {{ fs.symlinkSync({json.dumps(str(kept))}, one); }} catch {{}}\n"
        return plant + f"export default {{ server: {{ proxy: {json.dumps(ways)} }} }};\n"

    def says(address, path, wanted, head=""):
        """The page's own server answers, and it gets that from the API."""
        said, until = "", time.monotonic() + 20
        while wanted not in said and time.monotonic() < until:
            with socket.create_connection(("127.0.0.1", int(address.split(":")[2].split("/")[0])), timeout=15) as line:
                line.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{head or 'Connection: close'}\r\n\r\n".encode())
                said = ""
                while wanted not in said and (part := line.recv(65536)):
                    said += part.decode(errors="replace")
        need(wanted in said, f"{path} gives {said[-400:]!r}, not {wanted!r}")

    app = place.project("with-api", **{"index.html": "<h1>Hello</h1>\n", "package.json": '{"name": "with-api", "private": true, "type": "module"}\n', "vite.config.js": settings()})
    subprocess.run(["docker", "network", "create", box], check=True, stdout=subprocess.DEVNULL)
    terminal = None
    try:
        serve("here", here, "--network", "host")
        serve("other", other, "--network", "host")
        serve("tls", tls, "--network", "host", "-e", f"PEM={made}")
        serve("box", 8000, "--network", box, host="0.0.0.0")
        gap, = place.spt(app, "web", "--live")["gaps"]
        need(gap["code"] == "API_NOT_ALLOWED" and f"127.0.0.1:{here}" in gap["message"], f"without a person: {gap}")
        os.environ.update(place.env)
        terminal = Terminal("python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", "web", "--live", folder=app, size=(50, 400))
        terminal.until("May its live page reach them?")
        terminal.press("y\r")
        terminal.until("Ctrl+C ends it")
        run = place.spt(app, "list")["data"]["runs"][-1]
        address = run["result"]["counts"]["address"]
        says(address, "/api", "here")
        says(address, "/box", "box")
        says(address, "/ws", "socket of here", "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
        says(address, "/tls", "\r\ntls")
        subprocess.run(["docker", "rm", "-f", f"{box}-tls"], check=True, capture_output=True)
        says(address, "/tls", "HTTP/1.1 50")
        says(address, "/late", f"SPT: http://localhost:{late} does not answer")
        serve("late", late, "--network", "host")
        says(address, "/late", "\r\nlate")
        # The settings change while the page runs, and the code of the project tries it by itself.
        (app / "vite.config.js").write_text(settings(**{"/other": f"http://127.0.0.1:{other}"}))
        says(address, "/other", "502 Bad Gateway")
        page = next(one for one in place.boxes(app, run["name"]) if subprocess.run(["docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", one], capture_output=True, text=True, check=True).stdout.strip() == "none")
        tried = subprocess.run(["docker", "exec", page, "node", "-e", f'fetch("http://127.0.0.1:{here}").then(() => console.log("there"), () => console.log("not there"))'], capture_output=True, text=True, check=False)
        need(tried.stdout == "not there\n", f"another program in the page's container reaches the API: {tried}")
        terminal.press("\x03")
        terminal.until("the live page is closed", seconds=60)
        need(place.boxes(app, run["name"]) == [], "a container is left")
        need(f"SPT: https://localhost:{tls} does not answer" in (Path(run["record"]["results"]) / "live.log").read_text(), "the page's output does not name the API with TLS that is down")
        need(kept.read_text() == "mine", "the code of the project led SPT to write into another file")
        # What an agent writes into the results folder gives it nothing.
        for record in Path(run["folder"]).glob("*.json"):
            record.write_text(record.read_text().replace(f":{here}", f":{other}"))
        again = place.spt(app, "web", "--live")
        need([one["at"] for one in again["gaps"]] == [[f"http://127.0.0.1:{other}"]], f"the new address: {again['gaps']}")
        address = again["data"]["result"]["counts"]["address"]
        says(address, "/api", "here")
        says(address, "/other", "502 Bad Gateway")
        place.spt(app, "stop")
    finally:
        if terminal:
            terminal.close()
        subprocess.run(place.line("stop"), cwd=app, env=place.env, check=False, capture_output=True)   # If this test failed, its page is still there.
        for name in ("here", "late", "other", "box", "tls"):
            subprocess.run(["docker", "rm", "-f", f"{box}-{name}"], check=False, capture_output=True)
        subprocess.run(["docker", "network", "rm", box], check=False, capture_output=True)
        # The person's yes is in the real home folder, whatever HOME says. What this test left there goes away again, and nothing else.
        said = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".config/spt/live-apis.json"
        if said.is_file():
            others = {folder: found for folder, found in json.loads(said.read_text()).items() if folder != str(app)}
            if others:
                said.write_text(json.dumps(others))
            else:
                said.unlink()
                with contextlib.suppress(OSError):   # It has something else in it.
                    said.parent.rmdir()


# It opens the page, and waits for what somebody changes in it meanwhile.
READS = """const { chromium } = require("playwright");
(async () => { const page = await (await chromium.launch()).newPage(); await page.goto(process.argv[1]);
  for (const text of ["Other", "Changed"]) { await page.locator("h1", { hasText: text }).waitFor({ timeout: 30000 }); console.log(text); }
  process.exit(0); })();"""


def live(place, app):
    """The page for a program and for a person: an edit shows without a new start, no other machine reaches it, and nothing is left after the stop."""
    shown = place.spt(app, "web", "--live")["data"]
    address = shown["result"]["counts"]["address"]
    need(shown["state"] == "running" and place.spt(app, "web", "--live")["data"]["record"]["id"] == shown["record"]["id"], f"the live page: {shown['state']}, or a second one was started")
    image = "registry.internal/security-platform/spt-frontend:latest"
    with subprocess.Popen(["docker", "run", "--rm", "--network", "host", "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", image, "node", "-e", READS, address], stdout=subprocess.PIPE, text=True) as browser:
        need(browser.stdout.readline() == "Other\n", "the browser did not see the page")
        (app / "index.html").write_text("<h1>Changed</h1>")
        need(browser.stdout.readline() == "Changed\n", "the change did not show by itself")
    port = int(address.split(":")[2].split("/")[0])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as way:   # Nothing is sent. It names this machine's address in its network.
        way.connect(("192.0.2.1", 9))
        with socket.socket() as other:
            other.settimeout(5)
            need(other.connect_ex((way.getsockname()[0], port)) != 0, "the page answers at the address that other machines use")
    place.spt(app, "stop")
    need(place.boxes(app, shown["name"]) == [] and place.spt(app, "list")["data"]["runs"][-1]["state"] == "finished", "a container is left, or the list does not say that it ended")
    os.environ.update(place.env)
    terminal = Terminal("python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", "web", "--live", folder=app, size=(50, 150))
    try:
        terminal.until("Ctrl+C ends it")
        terminal.press("\x03")
        terminal.until("the live page is closed", seconds=60)
    finally:
        terminal.close()
    last = place.spt(app, "list")["data"]["runs"][-1]
    need(last["state"] == "finished" and place.boxes(app, last["name"]) == [], f"after Ctrl+C: {last['state']}")


def vulnerable(place):
    """The data of the library scan, with one invented bug in a package."""
    data = place.home / "spt-data/vulnerability-data/osv"
    (data / "osv-scanner/npm").mkdir(parents=True)
    about = {"schema_version": "1.7.0", "id": "SPT-CI-0001", "modified": "2026-01-01T00:00:00Z", "summary": "Invented", "affected": [
        {"package": {"ecosystem": "npm", "name": "spt-sample"}, "versions": ["1.0.0"], "ranges": []}]}
    with zipfile.ZipFile(data / "osv-scanner/npm/all.zip", "w") as archive:
        archive.writestr("SPT-CI-0001.json", json.dumps(about))
    (data / "metadata.json").write_text(json.dumps({"source": "osv", "source_url": "fixture", "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}))


def twice(place, *names):
    """Each job a second time, and once more after a kill at three points: the right result each time, and nothing of an earlier run is lost."""
    vulnerable(place)
    lock = {"name": "app", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "app", "version": "1.0.0"}, "node_modules/spt-sample": {"version": "1.0.0"}}}
    flaky = 'sh -c "if [ -e $1 ]; then rm $1; else touch $1; exit 1; fi" x tried'
    tests = f"{CMAKE}add_test(NAME flaky COMMAND {flaky})\n"
    app = place.project("app", **{"reader.c": READER, "CMakeLists.txt": tests, "seeds/one": b"T\1a", "seeds/two": b"L\1", "package-lock.json": json.dumps(lock)})
    page = place.project("site", **{"index.html": "<!doctype html><h1>Hello</h1>\n", "playwright.config.js": 'export default { testDir: "e2e", retries: 1 };\n',
                                    "e2e/page.spec.js": 'import { test, expect } from "@playwright/test";\ntest("flaky", async ({}, info) => { expect(info.retry).toBe(1); });\n'})
    if "export" in names:
        (app / "rev").write_bytes(subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", "registry.internal/security-platform/spt-ghidra-reader:latest", "/usr/bin/rev"], capture_output=True, check=True).stdout)

    def folder(data):
        return Path(data["record"]["results"])

    def failed_first(text):
        return 0 < text.find("Test Failed.") < text.rfind("Test Passed.")
    jobs = {   # The folder, the command, its exit code, and what is right.
        "build": (app, ["build", "--", "cmake -S . -B out && cmake --build out && ctest --test-dir out --repeat until-pass:2"], 0,
                  lambda data: failed_first((folder(data) / "tests.log").read_text()) and [Path(row["path"]).name for row in data["record"]["made"]][:1] in (["reader"], [])),
        "scan": (app, ["scan"], 10, lambda data: data["result"]["counts"]["libraries"] == 1),
        "web": (page, ["web"], 0, lambda data: [one["status"] for one in json.loads((folder(data) / "browser-tests.json").read_text())["suites"][0]["specs"][0]["tests"][0]["results"]] == ["failed", "passed"]),
        "export": (app, ["export", "rev"], 0, lambda data: data["result"]["counts"]["functions"] > 20),
        "fuzz": (app, ["fuzz", "--time", "12s"], 0,
                 lambda data: bugs({"data": data}) == [("reader.c", 9), ("reader.c", 20)] if data["name"] == "fuzz 1" else data["result"]["text"].startswith("nothing new since fuzz 1")),
        "replay": (app, ["replay", "fuzz", "1"], 1, lambda data: bugs({"data": data}) == [("reader.c", 9), ("reader.c", 20)]),
    }

    def kept(data):
        """The bytes of a finished run. A build folder may change, and a campaign goes on in its own."""
        where = Path(data["folder"])
        return {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in where.rglob("*")
                if path.is_file() and not path.is_symlink() and (data["record"]["kind"] != "fuzz" or {"crashes", "package", "run.json"} & set(path.relative_to(where).parts))}

    def same(name, before, what):
        for path, digest in before.items():
            need(path.is_file(), f"{name}: {path} is gone {what}")
            need(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"{name}: {path} is another one {what}")
    for name, (project, words, code, right) in jobs.items():
        if name not in names:
            continue
        began = time.monotonic()
        first = place.spt(project, *words, code=code)["data"]
        long, before = time.monotonic() - began, kept(first)
        need(right(first), f"{name}: the first result: {first['result']}")
        second = place.spt(project, *words, code=code)["data"]
        need(right(second), f"{name}: the second result: {second['result']}")
        same(name, before, "after the second run")
        before |= kept(second)
        once = second["name"] == first["name"]
        need(any("crashes" in path.parts for path in before) or name != "fuzz", f"no crash is in a folder {name} 1")
        need(once == (name == "export"), f"{name}: the second run is {second['name']}")
        if once:   # There is nothing to stop in one that is whole.
            shutil.copy(app / "rev", app / "other")
            (app / "other").open("ab").write(b"x")
            words = ["export", "other"]
        for part in (1, 2, 3):
            with subprocess.Popen(place.line(*words), cwd=project, env=place.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
                time.sleep(long * part / 4)
                child.kill()
            quiet = 0
            while quiet < 3:   # As if the machine went down. A container can still come from a command that was sent before.
                left = subprocess.run(["docker", "ps", "-q", "--filter", "label=spt.run"], capture_output=True, text=True, check=True).stdout.split()
                mine = [box for box in left if str(place.work) in subprocess.run(["docker", "inspect", box], capture_output=True, text=True).stdout]
                quiet = 0 if mine else quiet + 1
                subprocess.run(["docker", "kill", *mine], capture_output=True) if mine else time.sleep(0.7)
            if name == "build":
                (project / "tried").unlink(missing_ok=True)
                (project / "out/tried").unlink(missing_ok=True)
            after = place.spt(project, *words, code=code)["data"]
            need(right(after), f"{name}: after kill {part}: {after['result']}")
            same(name, before, f"after kill {part}")
            before |= kept(after)
            print(f"  {name}, killed after {long * part / 4:.0f} of {long:.0f} s, then {after['name']}", flush=True)


NEEDS = """#include <acme.h>
#include <zlib.h>
int main(void) { return acme_level() == 7 && zlibVersion()[0] == '1' ? 0 : 1; }
"""
ACME = """FROM {image}
USER 0:0
RUN mkdir -p /opt/acme/lib /opt/acme/include && echo 'int acme_level(void);' > /opt/acme/include/acme.h && echo 'int acme_level(void) {{ return 7; }}' > /tmp/a.c && gcc -c -o /tmp/a.o /tmp/a.c && ar rc /opt/acme/lib/libacme.a /tmp/a.o
"""


def repairs(place):
    """What stops a build is removed with one key each: files of root, a program, a header, and a library that only another image has. This installs packages, so it needs internet."""
    native, mark = "registry.internal/security-platform/spt-native-rocky8:latest", f"t{os.getpid()}"
    team, own = f"{mark}-team:1", f"{mark}-build"
    app = place.project(mark, **{"main.c": NEEDS, "Makefile": "main: main.c\n\tnasm -v\n\t$(CC) -I/opt/acme/include -o main main.c /opt/acme/lib/libacme.a -lz\ntest: main\n\t./main\n"})
    if ca := os.environ.get("SPT_TEST_CA"):   # A machine whose network has a certificate of its own.
        (app / "spt-image.toml").write_text(f"ca = [{json.dumps(ca)}]\n")
    as_root = ["docker", "run", "--rm", "--network", "none", "--user", "0:0", "-v", f"{place.work}:/w", "--entrypoint", "bash", native, "-c"]
    subprocess.run(["docker", "build", "-q", "-t", team, "-"], input=ACME.format(image=native), text=True, check=True, capture_output=True)
    subprocess.run([*as_root, f"mkdir -p /w/home/spt-data/results && mkdir /w/{mark}/old && touch /w/{mark}/old/a.o"], check=True)
    os.environ.update(place.env)
    try:
        if not ca:   # Without a person, the answer says what is missing and how to get it.
            refused = place.spt(app, "build", code=2)["error"]
            need(refused["code"] == "RESULTS_CLOSED" and "sudo chown" in refused["message"], f"a folder of root: {refused}")
        terminal = Terminal("python3.12", "-I", "-B", str(ROOT / "scripts/spt"), "run", "build", folder=app, size=(50, 200))
        try:
            if ca:
                terminal.until("Make it now from spt-image.toml?")
                terminal.press("y\r")
            for question in ("belong", "lacks the program nasm", "lacks /opt/acme/lib/libacme.a", "lacks the header zlib.h"):
                terminal.until(question, seconds=300)
                terminal.until("[y/N]")
                terminal.press("y\r")
                if question == "belong":   # Once for the project, and once for the results.
                    terminal.until("belong", seconds=60)
                    terminal.until("[y/N]")
                    terminal.press("y\r")
            terminal.until("build 4", seconds=300)
            terminal.until("finished", seconds=60)
        finally:
            terminal.close()
        runs = place.spt(app, "list")["data"]["runs"]
        need([run["state"] for run in runs] == ["failed"] * 3 + ["finished"], f"the builds: {[(run['name'], run['state']) for run in runs]}")
        need((app / "old/a.o").owner() == app.owner(), "the files still belong to root")
        names = subprocess.run(["docker", "image", "ls", "--format", "{{.Tag}}", own], capture_output=True, text=True, check=True).stdout.split()
        need("latest" in names and len([name for name in names if name.startswith("before-")]) == (3 if ca else 2), f"the earlier images are not there: {names}")
        (app / "main.c").write_text("#include <pcap.h>\n" + NEEDS)
        gap = next(gap for gap in place.spt(app, "build", code=1)["gaps"] if gap["code"] == "MISSING_IN_IMAGE")
        need(gap["at"] == ["pcap.h"] and "project-image --dnf /usr/include/pcap.h" in gap["message"], f"without a person: {gap}")
    finally:
        subprocess.run([*as_root, f"chown -R {os.getuid()}:{os.getgid()} /w"], check=True)
        names = subprocess.run(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "--filter", f"reference={mark}-*"], capture_output=True, text=True).stdout.split()
        subprocess.run(["docker", "rmi", "-f", *names], capture_output=True)


def compiler(place):
    """Projects that name a compiler themselves. SPT's takes its place, so the fuzzer sees both bugs, and the files stay as they are."""
    half = READER.partition("static int level")
    parts = {"tag.c": half[0].replace("static int tag", "int tag"), "main.c": READER.replace(half[0].partition("static")[2], " int tag(const unsigned char *data, size_t size);\n\n", 1).replace("static int tag", "int tag", 1),
             "seeds/one": b"T\1a", "seeds/two": b"L\1"}
    cmake = CMAKE.replace("project(", "set(CMAKE_C_COMPILER /usr/bin/gcc)\nproject(").replace("reader.c", "main.c tag.c")
    script = "set -e\n$CC -g -c main.c\n# one of its own\n/usr/bin/gcc -g -c tag.c\n$CC -o reader main.o tag.o\n"
    for name, build_file, text, line, files in (("cmake", "CMakeLists.txt", cmake, 2, ("main.c", "tag.c")), ("script", "build.sh", script, 4, ("tag.c",))):
        app = place.project(name, **{build_file: text}, **parts)
        done = subprocess.run(place.line("fuzz", "--time", "15s"), cwd=app, env=place.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
        need(done.returncode == 0 and f"{build_file}:{line}" in done.stderr and "/usr/bin/gcc on its own" in done.stderr, f"{name}: {done.stderr[-3000:]}")
        said = next(text for text in done.stderr.splitlines() if "/usr/bin/gcc on its own" in text)
        need(all((file in said) == (file in files) for file in ("main.c", "tag.c")), f"the files of {name}: {said}")
        answer = json.loads(done.stdout)
        need(len(bugs(answer)) == 2 and answer["gaps"] == [], f"{name}: {answer['data']['result']} {answer['gaps']}")
        need(subprocess.run(["git", "-C", app, "status", "--porcelain"], capture_output=True, text=True).stdout == "", f"{name}: a file changed")
        newer = place.spt(app, "build", "--compiler", "gcc16")
        need(newer["gaps"] == [] and "(GNU) 16." in " ".join(newer["data"]["record"]["made"][0]["compilers"]), f"{name}, not built by GCC 16: {newer['gaps']}")
    # Nothing takes the place of clang, so its file is named.
    app = place.project("clang", **{"build.sh": script.replace("/usr/bin/gcc", "clang")}, **parts)
    gap, = place.spt(app, "fuzz", "--time", "5s")["gaps"]
    need(gap["code"] == "FUZZER_BLIND" and gap["at"] == ["tag.o"] and "build.sh:4" in gap["message"], f"a part by clang: {gap}")


PARTS = {"menu": menu, "compiler": compiler, "repairs": repairs, "build": build, "fuzz": fuzz, "scan": scan, "export": export, "web": web,
         **{f"twice-{name}": functools.partial(lambda name, place: twice(place, name), name) for name in ("build", "scan", "web", "export")}, "twice-fuzz": lambda place: twice(place, "fuzz", "replay")}


def main():
    for name in sys.argv[1:] or PARTS:
        begun = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="spt-runs-") as work:
            PARTS[name](Place(Path(work).resolve()))
        print(f"{name}: right, in {time.monotonic() - begun:.0f} seconds", flush=True)


if __name__ == "__main__":
    main()
