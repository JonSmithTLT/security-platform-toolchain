"""What comes after a crash: what fixed it, how bad it is, and the file that keeps all bugs. These programs run outside the images."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import job
from areas import fuzz

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "containers"))

import qualify_find_fix  # noqa: E402

RULE = """[[rule]]
name = "planted-division"
match.crash_key = "{key}"
accept = true
reason_kind = "intentional"
reason = "planted for a test"
who = "regression"
since = 2026-01-01
"""


def start(kit, program, *arguments, codes=(0,), names=None):
    """Run a program of this version outside the images. `names` are more environment variables."""
    done = subprocess.run([sys.executable, "-I", "-B", str(kit.source(program)), *map(str, arguments)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          timeout=1200, env={**os.environ, **(names or {})})
    if done.returncode not in codes:
        raise job.Failed(f"{program}: exit code {done.returncode} {done.stdout[-800:]}{done.stderr[-800:]}")
    return done


def ask(kit, program, *arguments, **options):
    return json.loads(start(kit, program, *arguments, **options).stdout)


def find_fix(kit, row):
    """A small project with one bug that was fixed on two branches, and one that nobody fixed. Its history has the right answers."""
    folder = kit.work / "find-fix"
    folder.mkdir()
    fix, copy = qualify_find_fix.make(folder)
    start = kit.clock()
    reply = job.answer(ask(kit, "scripts/spt", "find-fix", "--repo", folder / "project", "--cases", folder / "crashes", "--bad", "v1.0", "--releases", "v*",
                           "--build", folder / "fuzz-build.sh", "--build-image", kit.image("native-rocky8"), "--qa-image", kit.image("qa-native"),
                           "--output", folder / "result", "--json"))
    kit.measure("find-fix", {"seconds": round(kit.clock() - start, 1)})
    found = {}
    for bug in reply["data"]["bugs"]:
        found[bug["functions"][0]] = {
            "inputs": sorted(bug["inputs"]), "kind": bug["kind"], "verdict": bug["verdict"], "fix": (bug["commit"] or {}).get("commit"),
            "lines": [f"{change['before']['path']}:{change['before']['line']}" for change in bug["changes"]],
            "fixed in": sorted(f"{one['first_release']} by {one['commit']}" for one in bug["releases"]), "affected": sorted(one["release"] for one in bug["affected"])}
    # The project is made with fixed dates, so its commits have the same names each time.
    # If qualify_find_fix.py changes the project, they get other names. Then raise `revision` of the question.
    right = {"read_name": {"inputs": ["name", "other-name"], "kind": "out-of-bounds", "verdict": "fixed", "fix": fix, "lines": ["parse.c:9"],
                           "fixed in": sorted([f"v1.1 by {fix}", f"v1.0.2 by {copy}"]), "affected": ["v1.0.1"]},
             "read_table": {"inputs": ["table"], "kind": "huge-allocation", "verdict": "still_there", "fix": None, "lines": [], "fixed in": [],
                            "affected": ["v1.0.1", "v1.0.2", "v1.1", "v2.0"]}}
    kit.fact("find-fix", {"error": reply["error"], "gaps": sorted(reply["gaps"]), "bugs": found}, revision=row.get("revision", 1))
    checks = [found.get(bug, {}).get(key) == value for bug, about in right.items() for key, value in about.items()] + [found.keys() == right.keys(), reply["error"] is None]
    kit.score("find-fix", [sum(checks), len(checks)])


def records(kit):
    """One finding record for each planted bug, by the input that shows it."""
    built, out = kit.work / "built", kit.work / "crashes"
    built.mkdir()
    out.mkdir()
    job.bash(kit.image(fuzz.IMAGE), "AFL_USE_ASAN=1 afl-gcc-fast -g -O1 -fno-delete-null-pointer-checks /source/campaign_file.c -o /built/asan",
             mounts=[(kit.input("fuzz"), "/source:ro"), (built, "/built")], options=fuzz.ROOM)
    job.run(kit.image(fuzz.IMAGE), "replay", "--target", "/built/asan", "--cases", "planted", "--timeout", "3", codes=(0, 1),
            mounts=[(kit.input("fuzz"), "/workspace:ro"), (built, "/built:ro"), (out, "/artifacts")], options=fuzz.ROOM)
    made = {}
    for finding in json.loads((out / "results/replay-runner/tool-result.json").read_text())["findings"]:
        case = finding["raw_source"]
        if case in fuzz.PLANTED:
            (out / f"{case}.json").write_text(json.dumps(finding))
            made[case] = ask(kit, "commands/finding_report.py", "build", out / f"{case}.json", "--where", "library", "--found-by", "fuzzing")
    return out, made


def how_bad(kit, row, made):
    """The source of each planted bug says what it does. docs/tasks/finding-report.md says how bad that is, from 0 to 3."""
    scores = {case: record["scores"]["bad"]["score"] for case, record in made.items()}
    kit.fact("how-bad", {case: {"bad": scores[case], "basis": record["scores"]["bad"]["basis"], "kind": record["what"]["detail_kind"]} for case, record in sorted(made.items())})
    kit.score("how-bad", [sum(scores.get(case) == right for case, right in row["right"].items()), len(row["right"])])


def store(kit, row, out, made):
    """Seven bugs go in. One is then accepted by a rule. The store has to know which, and what it said before."""
    file, program = kit.work / "bugs.sqlite", "commands/finding_store.py"
    ask(kit, program, "init", file)

    def put(case, record):
        path = out / f"{case}-record.json"
        path.write_text(json.dumps(record))
        ask(kit, program, "put", file, path, "--who", "regression")

    def listed(*options):
        return {one["key"] for one in ask(kit, program, "list", file, *options)["data"]["findings"]}

    for case, record in made.items():
        put(case, record)
    before = ask(kit, program, "list", file)["data"]["cursor"]
    division = made["DIV"]["key"]
    (out / "rules.toml").write_text(RULE.format(key=made["DIV"]["what"]["crash_key"]["value"]))
    put("DIV", ask(kit, "commands/finding_report.py", "build", out / "DIV.json", "--where", "library", "--found-by", "fuzzing", "--rules", out / "rules.toml"))
    match = ask(kit, program, "match", file, "--crash-key", "sptCrashKey/v1:" + made["UAF"]["what"]["crash_key"]["value"])
    history = ask(kit, program, "history", file, division)
    everything = {record["key"] for record in made.values()}
    checks = {
        "has every bug": listed() == everything and len(everything) == len(made) == len(fuzz.PLANTED),
        "the accepted one": listed("--accepted") == {division},
        "all others": listed("--not-accepted") == everything - {division},
        "only what is new since then": listed("--since", str(before)) == {division},
        "a crash is found by its key": made["UAF"]["key"] in json.dumps(match["data"]) and made["HOF"]["key"] not in json.dumps(match["data"]),
        "both changes are kept": [(one["what"], one["from"], one["to"]) for one in history["data"]["changes"]] == [("added", None, "normal"), ("changed", "normal", "normal")],
    }
    kit.fact("store", checks)
    kit.score("store", [sum(checks.values()), len(checks)])


def place(path, text):
    """FILE:LINE of the only line of a source file that has a text. So the source says where a call is, and nobody counts lines."""
    found = [number for number, line in enumerate(path.read_text().splitlines(), 1) if text in line]
    if len(found) != 1:
        raise job.Failed(f"{path.name} has {len(found)} lines with {text}")
    return f"{path.name}:{found[0]}"


def goes_on(kit):
    """A program with a shift that is too wide. The sanitizer reports it, and the program runs to its end: no crash."""
    built, cases, out = (kit.work / f"goes-on-{name}" for name in ("built", "cases", "out"))
    for folder in (built, cases, out):
        folder.mkdir()
    (cases / "wide").write_bytes(b"Z")
    job.bash(kit.image(fuzz.IMAGE), "gcc -g -O1 -fsanitize=undefined /source/goes-on.c -o /built/goes-on",
             mounts=[(kit.here / "questions", "/source:ro"), (built, "/built")], options=fuzz.ROOM)
    job.run(kit.image(fuzz.IMAGE), "replay", "--target", "/built/goes-on", "--cases", "cases", "--timeout", "3", codes=(0, 1),
            mounts=[(cases, "/workspace/cases:ro"), (built, "/built:ro"), (out, "/artifacts")], options=fuzz.ROOM)
    finding = json.loads((out / "results/replay-runner/tool-result.json").read_text())["findings"][0]
    (out / "wide.json").write_text(json.dumps(finding))
    return out


def ticket(kit, row, crashes):
    """The bug report of each planted bug, with the stack of its log: who called the function that crashed, and did the program end there?

    The source has the answers: where each bug is called, and that only one of the programs goes on.
    """
    header, main = kit.input("fuzz/campaign_bugs.h"), kit.input("fuzz/campaign_file.c")
    goes = kit.here / "questions/goes-on.c"
    right = {case: {"callers": [f"spt_campaign_one_input {place(header, f'SPT_FIRE({bug}())')}", f"main {place(main, 'spt_campaign_one_input(')}"],
                    "whole stack": True, "ended the program": True, "says": f"The program crashes in {bug}"} for case, bug in fuzz.PLANTED.items()}
    right["wide"] = {"callers": [f"spt_read_size {place(goes, 'return spt_shift(')}", f"main {place(goes, 'printf(')}"],
                     "whole stack": True, "ended the program": False, "says": "The error was reported in spt_shift"}
    found = {}
    for case, about in right.items():
        folder = goes_on(kit) if case == "wide" else crashes
        file = folder / f"{case}.json"
        log = folder / "results/replay-runner" / re.search(r"raw/\S+\.log", json.loads(file.read_text())["message"])[0]
        frames = folder / f"{case}-frames.txt"
        frames.write_text("".join(f"{line}\n" for line in log.read_text(errors="replace").splitlines() if re.match(r"\s*#\d+ ", line)))
        record = ask(kit, "commands/finding_report.py", "build", file, "--where", "library", "--found-by", "fuzzing", "--frames", frames)
        (folder / f"{case}-ticket.json").write_text(json.dumps(record))
        text = start(kit, "commands/finding_report.py", "render", folder / f"{case}-ticket.json").stdout
        what = record["what"]
        callers = [f"{one['function']} {Path(one['file'] or '').name}:{one['line_start']}" for one in what.get("callers") or []]
        # A person reads the text, so it must name the same callers in the same order.
        shown = re.findall(r"^- (\S+) \((?:\S*/)?([^/\s]+:\d+)\)$", text, re.MULTILINE)
        found[case] = {"callers": callers, "callers in the text": [" ".join(one) for one in shown], "whole stack": what.get("callers_from") == "stack",
                       "ended the program": what.get("fatal"), "says": about["says"] if f"{about['says']} (" in text else None}
        about["callers in the text"] = about["callers"]
    kit.fact("ticket", found, revision=row.get("revision", 1))
    checks = [found[case][key] == value for case, about in right.items() for key, value in about.items()]
    kit.score("ticket", [sum(checks), len(checks)])


def bugs(kit):
    rows = {row["id"]: row for row in kit.questions("bugs")}
    if "find-fix" in rows:
        find_fix(kit, rows["find-fix"])
    if rows.keys() & {"how-bad", "store", "ticket"}:
        out, made = records(kit)
        if "how-bad" in rows:
            how_bad(kit, rows["how-bad"], made)
        if "store" in rows:
            store(kit, rows["store"], out, made)
        if "ticket" in rows:
            ticket(kit, rows["ticket"], out)


PARTS = {"bugs": bugs}
