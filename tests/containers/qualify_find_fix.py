#!/usr/bin/env python3.12
"""Check `spt find-fix` with the real images on a small C project whose history has the right answers.

    python3.12 tests/containers/qualify_find_fix.py --work-dir FOLDER [--native-image NAME] [--qa-image NAME]

It makes the project in the folder and leaves it there, so that you can try the commands of docs/tasks/find-fix.md on it.
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

import one_reader  # noqa: E402

PUBLIC = "registry.internal/security-platform"

FUZZ = """\
#include <stddef.h>
#include <stdint.h>

int parse(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    parse(data, size);
    return 0;
}
"""
PARSE = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int read_name(const uint8_t *data, size_t size)
{
    uint8_t *copy = malloc(size), length = data[1];
    memcpy(copy, data, size);
    int last = copy[length];
    free(copy);
    return last;
}

static int read_table(const uint8_t *data, size_t size)
{
    uint32_t rows;
    memcpy(&rows, data + 1, 4);
    void *table = malloc((size_t)rows * 4096);
    if (!table)
        return -1;
    memset(table, 1, 1);
    int first = *(volatile char *)table;
    free(table);
    return first;
}

int parse(const uint8_t *data, size_t size)
{
    if (size < 5)
        return 0;
    return data[0] == 'N' ? read_name(data, size) : data[0] == 'T' ? read_table(data, size) : 0;
}
"""
BUILD = """\
#!/usr/bin/env bash
set -euo pipefail
afl=/opt/spt/afl/gcc16/bin
make -C "$PWD" O="$SPT_BUILD" CC="$afl/afl-gcc-fast" CFLAGS="-g -O1 -fsanitize=address,fuzzer"
spt-fuzz-package --target "$SPT_BUILD/parser" --output "$SPT_PACKAGE"
"""
NOTES = "* The parser\n"
MAKE = "$(O)/parser: parse.c fuzz.c\n\t$(CC) $(CFLAGS) -o $@ parse.c fuzz.c\n"


class Project:
    def __init__(self, folder):
        self.folder, self.clock = folder, 1_700_000_000
        folder.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *command):
        self.clock += 3600
        who = {f"GIT_{role}_{what}": value for role in ("AUTHOR", "COMMITTER")
               for what, value in (("NAME", "Sample"), ("EMAIL", "sample@localhost"), ("DATE", f"{self.clock} +0000"))}
        return subprocess.run(["git", "-C", str(self.folder), "-c", "commit.gpgsign=false", *command], check=True, capture_output=True, text=True,
                              env={**os.environ, **who}).stdout.strip()

    def commit(self, title, files, tag=None):
        for name, text in files.items():
            (self.folder / name).write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", title)
        if tag:
            self.git("tag", tag)
        return self.git("rev-parse", "HEAD")


def make(folder):
    """The project, its crash inputs and the build script. Return the right answers."""
    project = Project(folder / "project")
    project.commit("Add the parser", {"parse.c": PARSE, "fuzz.c": FUZZ, "Makefile": MAKE, "README": "1\n", "ChangeLog": NOTES}, "v1.0")
    project.git("branch", "old")
    # Every version adds to the list of changes, so the fix does not fit there on another one.
    project.commit("Write more about it", {"README": "2\n", "ChangeLog": "* More about it\n" + NOTES})
    # A version that does not build lies between the crash and its fix.
    project.commit("Start to move the limits", {"parse.c": PARSE.replace("#include <string.h>\n", "#include <string.h>\n#include \"limits_of_parser.h\"\n")})
    project.commit("Leave the limits where they were", {"parse.c": PARSE})
    good = PARSE.replace("    int last = copy[length];", "    int last = length < size ? copy[length] : -1;")
    fix = project.commit("Check the length of a name", {"parse.c": good, "ChangeLog": "* Length of a name\n* More about it\n" + NOTES})
    project.commit("Write about names", {"README": "3\n"}, "v1.1")
    project.commit("Release", {"README": "4\n"}, "v2.0")
    project.git("checkout", "-q", "old")
    project.commit("Write about the old line", {"README": "1.0.1\n"}, "v1.0.1")
    project.git("cherry-pick", "-X", "ours", fix)     # The list of changes stays as it is on this line.
    copy = project.git("rev-parse", "HEAD")
    project.commit("Release", {"README": "1.0.2\n"}, "v1.0.2")
    project.git("checkout", "-q", "main")
    cases = folder / "crashes"
    cases.mkdir()
    (cases / "name").write_bytes(b"N\xf0abc")
    (cases / "other-name").write_bytes(b"N\x64abcdef")
    (cases / "table").write_bytes(b"T\xff\xff\xff\xff")
    script = folder / "fuzz-build.sh"
    script.write_text(BUILD, encoding="utf-8")
    script.chmod(0o755)
    return fix, copy


def run(folder, native, qa, *more):
    command = [sys.executable, "-I", "-B", str(ROOT / "scripts/spt"), "find-fix", "--repo", str(folder / "project"), "--cases", str(folder / "crashes"),
               "--bad", "v1.0", "--releases", "v*", "--build", str(folder / "fuzz-build.sh"), "--build-image", native, "--qa-image", qa,
               "--output", str(folder / "result"), "--json", *more]
    done = subprocess.run(command, stdout=subprocess.PIPE, text=True)
    one_reader.read(done.stdout)
    return done.returncode, json.loads(done.stdout)


def same(what, found, wanted):
    # The whole answer is in result/result.json.
    if found != wanted:
        raise SystemExit(f"FAILED: {what}\n  found:  {found}\n  wanted: {wanted}")
    print(f"ok: {what}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--native-image", default=f"{PUBLIC}/spt-native-rocky8:latest")
    parser.add_argument("--qa-image", default=f"{PUBLIC}/spt-qa-native:latest")
    args = parser.parse_args()
    folder = args.work_dir.absolute()
    folder.mkdir(parents=True)
    fix, copy = make(folder)

    code, found = run(folder, args.native_image, args.qa_image)
    data = found["data"]
    same("every bug has an answer", (code, found["status"], len(data["bugs"])), (0, "ok", 2))
    name, table = sorted(data["bugs"], key=lambda bug: bug["functions"][0] != "read_name")
    same("both inputs of one bug are together", sorted(name["inputs"]), ["name", "other-name"])
    same("the kinds of both crashes", (name["kind"], table["kind"]), ("out-of-bounds", "huge-allocation"))
    same("the commit of the fix", (name["verdict"], name["commit"]["commit"]), ("fixed", fix))
    same("the line of the fix", [(one["near"], one["before"]["path"], one["before"]["line"], one["before"]["text"]) for one in name["changes"]],
         [("line", "parse.c", 9, "int last = copy[length];")])
    same("the checks of the fix", {one["check"]: one["passed"] for one in name["checks"]}, {"switch": True, "added": True, "place": True})
    same("what did not fit on the old version", {one["check"]: one["left_out"] for one in name["checks"]}, {"switch": [], "added": ["ChangeLog"], "place": []})
    same("the releases with the fix", {one["commit"]: (one["before"], one["first_release"], one["seen"]) for one in name["releases"]},
         {fix: (None, "v1.1", True), copy: ("v1.0.1", "v1.0.2", True)})
    same("the affected releases", [one["release"] for one in name["affected"]], ["v1.0.1"])
    same("the bug that nobody fixed", (table["verdict"], table["commit"], [one["release"] for one in table["affected"]]),
         ("still_there", None, ["v1.0.1", "v1.0.2", "v1.1", "v2.0"]))
    began = time.monotonic()
    same("the same command again gives the same answer", run(folder, args.native_image, args.qa_image), (code, found))
    same("and builds nothing", time.monotonic() - began < 20, True)
    same("the page for a person has the fix", "Check the length of a name" in (folder / "result/report.md").read_text(encoding="utf-8"), True)
    same("the project is as it was", project_state(folder), "")
    print("find-fix: every answer is right")


def project_state(folder):
    return subprocess.run(["git", "-C", str(folder / "project"), "status", "--porcelain", "--ignored"], check=True, capture_output=True, text=True).stdout


if __name__ == "__main__":
    main()
