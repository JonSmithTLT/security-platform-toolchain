"""native-rocky8: compilers, the preset runner with its reports, a real build, and planted bugs."""

import json
import re
import tempfile
from pathlib import Path

import job
from areas.ghidra import short

IMAGE = "native-rocky8"
ROOM = ["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g"]
# (preset, options, what is right: [passed, failed, exit code is 0])
PRESETS = (("debug", (), [2, 0, True]), ("sanitized", (), [2, 0, True]), ("failing", (), [1, 1, False]), ("empty", (), [0, 0, False]),
           ("sanitized-gcc16", (), [5, 0, True]), ("lld-gcc16", (), [4, 0, True]), ("wrong-compiler", (), [2, 1, False]),
           ("coverage", ("--with-coverage", "--with-analysis"), [2, 0, True]), ("coverage-gcc16", ("--with-coverage",), [3, 0, True]))


def script(kit, name, mounts):
    text = (kit.here / f"questions/{name}.sh").read_text()
    return job.bash(kit.image(IMAGE), text, mounts=mounts, options=ROOM)


def compilers(kit):
    kit.lines("compilers", set(script(kit, "compilers", [])["out"].splitlines()))


def presets(kit):
    project = kit.input("examples/native-ci")
    for preset, options, right in PRESETS:
        with tempfile.TemporaryDirectory(dir=kit.work) as out:
            done = job.run(kit.image(IMAGE), preset, *options, codes=None, mounts=[(project, "/workspace:ro"), (out, "/artifacts")],
                           options=[*ROOM, "-e", "JOB_ID=regression"])
            told = json.loads((Path(out) / "results/native-ci/tool-result.json").read_text())
            tests = told.get("tests") or {}
            reply = job.answer(job.last_json(done["out"]))
            kit.fact(f"preset/{preset}", {
                "exit_code": done["code"], "error": reply["error"], "stage": told["stage"], "tests": tests, "cases": told.get("cases"),
                "compilers": told.get("compilers"), "object_compilers": told.get("object_compilers"), "coverage": told.get("coverage"),
                "analysis": {key: value for key, value in (told.get("analysis") or {}).items() if key != "jobs"} or None,
                "findings": sorted(short(row) for row in told.get("findings") or [])})
            kit.score(f"preset/{preset}", [sum(a == b for a, b in zip([tests.get("passed", 0), tests.get("failed", 0), done["code"] == 0], right)), 3])
            kit.measure(f"preset {preset}", done, size=job.size_of(out))


def checkers(kit):
    done = script(kit, "checkers", [(kit.input("examples/planted"), "/in:ro")])
    said = set(done["out"].splitlines())
    kit.lines("planted-bugs", said)
    # GCC has no MemorySanitizer. Everything else has to find its bug.
    kit.score("planted-bugs", [sum(bool(re.search(r"found at planted\.c:\d+$", line)) for line in said), 17])


def mosquitto(kit):
    done = script(kit, "mosquitto-build", [(kit.input("projects"), "/in:ro")])
    lines = set(done["out"].splitlines())
    kit.lines("mosquitto/commands", {line for line in lines if line.startswith("command ")})
    kit.lines("mosquitto/programs", {line for line in lines if not line.startswith("command ")})
    kit.measure("mosquitto", done)


def build(kit):
    for part in (compilers, presets, checkers, mosquitto):
        part(kit)


PARTS = {"build": build}
