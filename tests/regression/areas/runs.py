"""`spt run`: each job once, and what its record says. The record is how a result leads back to the code, the image and the options that made it."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import job

BUGS = [["two-bugs.c", 12], ["two-bugs.c", 22]]
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(sample C)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -g -Wl,--build-id")
add_executable(reader two-bugs.c)
enable_testing()
add_test(NAME reads COMMAND reader ${CMAKE_SOURCE_DIR}/seeds/one)
"""
IMAGES = ("native-rocky8", "qa-native", "scanners", "ghidra-reader")


class Person:
    """Somebody who never used SPT, with a home folder of their own, and a small project in Git."""

    def __init__(self, kit):
        self.kit, self.home, self.project = kit, kit.work / "home", kit.work / "sample"
        self.home.mkdir()
        # Docker keeps its contexts in the home folder, and this one is new.
        self.env = {"DOCKER_CONFIG": str(Path.home() / ".docker"), **os.environ, "HOME": str(self.home)}
        files = {"two-bugs.c": (kit.here / "questions/two-bugs.c").read_bytes(), "CMakeLists.txt": CMAKE.encode(), "seeds/one": b"T\1a", "seeds/two": b"L\1",
                 "settings.py": ("token = 'ghp_" + "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e'\n").encode()}
        for name, data in files.items():
            (self.project / name).parent.mkdir(parents=True, exist_ok=True)
            (self.project / name).write_bytes(data)
        for words in (["init", "-q", "-b", "main"], ["add", "-A"], ["commit", "-qm", "one"]):
            subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "-C", self.project, *words], check=True)

    def run(self, *words, code=0):
        """What `spt run` answers to a program."""
        start = self.kit.clock()
        done = subprocess.run([sys.executable, "-I", "-B", str(self.kit.source("scripts/spt")), "run", *map(str, words), "--json"],
                              cwd=self.project, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1800)
        if done.returncode != code:
            raise job.Failed(f"spt run {' '.join(map(str, words))}: exit code {done.returncode} {done.stdout[-800:]}{done.stderr[-800:]}")
        if words[0] in ("build", "scan", "export", "fuzz") and words[0] not in self.kit.measures:
            self.kit.measure(words[0], {"seconds": round(self.kit.clock() - start, 1)})
        return job.answer(json.loads(done.stdout))


def told(answer):
    """What a record says that is the same each time: no time, number of a process, ID or folder of this machine. The path is in the program, so its checksum and its size change too."""
    record, gaps = answer["data"]["record"], answer["gaps"]
    about = {"name": answer["data"]["name"], "ended": record["ended"] and [record["ended"]["how"], record["ended"]["exit_code"]], "gaps": sorted(gaps),
            "compiler": record["compiler"], "edits": [edit["path"] for edit in record["source"]["edits"]], "options": record["options"],
            "images": [[row["for"], row["name"]] for row in record["images"]], "inputs": [[row["files"], None if record["kind"] == "export" else row["bytes"]] for row in record["inputs"]],
            "data": [row["for"] for row in record["data"]], "steps": [[step["name"], step["exit_code"]] for step in record["steps"]],
            "made": [[row["path"], len(row["compilers"]), bool(row["build_id"])] for row in record["made"]]}
    return json.loads(re.sub(r"(build-spt/\w+)-[0-9a-f]{12}", r"\1-IMAGE", json.dumps(about).replace(record["project"], "PROJECT")))


def runs(kit):
    if not kit.has("2.2"):
        return
    for name in IMAGES:
        # `spt run` takes the images by the name that loading a pack gives them.
        used = [job.docker("image", "inspect", "--format", "{{.Id}}", f"{kit.args.registry}/spt-{name}:{tag}").stdout.strip() for tag in (kit.args.tag, "latest")]
        if used[0] != used[1]:
            raise job.Failed(f"spt-{name}:latest is not the image with the tag {kit.args.tag}. Load the images with spt-pack.sh, or give them that second name")
    person = Person(kit)

    def ask(name, right, answer, seen, number):
        """`right` is what the project, its two planted bugs and its one planted token say."""
        kit.about[name] = {"since": "2.2", "requirement": number}
        kit.fact(name, {**answer, "result": seen})
        kit.score(name, [sum(seen.get(key) == value for key, value in right.items()), len(right)])

    first = person.run("build")
    made, = first["data"]["record"]["made"]
    program = person.project / made["path"]
    copy = kit.work / "copy"
    shutil.copy(program, copy)
    same = hashlib.sha256(copy.read_bytes()).hexdigest() == made["sha256"]
    ask("build", {"counts": {"programs": 1, "tests": 1, "failed": 0, "skipped": 0}, "a copy leads to": ["build 1"], "its checksum": True},
        told(first), {"counts": first["data"]["result"]["counts"], "a copy leads to": [row["name"] for row in person.run("which", copy)["data"]["runs"]],
                      "its checksum": same}, "2.2-1, 2.2-4")
    again, other = person.run("again", "build", "1"), person.run("again", "build", "1", "--compiler", "gcc16")
    (person.project / "new.h").write_text("")
    edited = person.run("build")
    changed = {name: [row["what"] for row in person.run("compare", "build", "1", number)["data"]["differences"]] for name, number in (("again", 2), ("compiler", 3), ("new file", 4))}
    ask("one change", {"again": [], "compiler": ["compiler"], "new file": ["edits"], "edits": ["new.h"]}, {"again": told(again), "gcc16": told(other)},
        {**changed, "edits": [edit["path"] for edit in edited["data"]["record"]["source"]["edits"]]}, "2.2-2")
    (person.project / "new.h").unlink()
    scan = person.run("scan", code=10)
    # One token, once in the file and once in the commit.
    found = json.loads((Path(scan["data"]["record"]["results"]) / "secrets/results/secrets/raw/gitleaks.json").read_text())
    secrets = sorted((row["RuleID"], row["File"], bool(row["Commit"])) for row in found)
    ask("scan", {"secrets": [("github-pat", "settings.py", False), ("github-pat", "settings.py", True)], "without data": ["NO_DATA", "NO_DATA"]}, told(scan),
        {"secrets": secrets, "without data": sorted(scan["gaps"])}, "2.2-5")
    fuzz = person.run("fuzz", "--time", "20s")
    ask("fuzz", {"bugs": BUGS}, told(fuzz), {"bugs": sorted([Path(bug["file"]).name, bug["line"]] for bug in fuzz["data"]["result"]["counts"]["bugs"])}, "2.2-6")
    export = person.run("export", made["path"])
    once = (Path(export["data"]["record"]["results"]) / "manifest.json").read_bytes()
    twice = person.run("export", made["path"])
    ask("export", {"again": export["data"]["name"], "same export": True}, told(export),
        {"again": twice["data"]["name"], "same export": (Path(twice["data"]["record"]["results"]) / "manifest.json").read_bytes() == once, "counts": export["data"]["result"]["counts"]}, "2.2-5, 2.2-21")
    shutil.rmtree(again["data"]["folder"])
    listed = [[row["name"], row["state"]] for row in person.run("list")["data"]["runs"]]
    ask("list", {"runs": [[name, "finished"] for name in ("build 1", "build 3", "build 4", "export 1", "fuzz 1", "scan 1")]}, {}, {"runs": sorted(listed, key=lambda row: row[0])}, "2.2-11")


PARTS = {"runs": runs}
