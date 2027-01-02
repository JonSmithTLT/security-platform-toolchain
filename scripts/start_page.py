"""What `spt` says: its help, what is ready on this machine for somebody without a terminal, and what a mistyped command was meant to be.

    start_page.py                     what is here, and how each job starts, as text
    start_page.py --json              the same for a program
    start_page.py help                the help of spt
    start_page.py unknown WORD...     the words after spt, if there is no such command

scripts/spt starts it. The list of jobs is in run.py, and that of the other commands in spt.
"""

import importlib.machinery
import importlib.util
import json
import re
import shlex
import shutil
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "common"), str(ROOT / "mcp-servers")]
import check_up  # noqa: E402
import first_run  # noqa: E402
import run  # noqa: E402
import run_record as records  # noqa: E402
import status  # noqa: E402

from commands import answer, command_help  # noqa: E402

SCHEMA = "spt.start/1"
# The jobs of `spt run`, and the job of first_run.JOBS that has the images of each.
DAILY = {"build": "build", "fuzz": "fuzz", "replay": "fuzz", "scan": "scan", "export": "ghidra", "web": "web"}
GROUPS = {"A crash that you have": ["reachability", "find-fix"], "Your project": ["settings", "project-image", "browser-tests"],
          "SPT itself": ["init", "servers", "images", "allow-agents", "replace-ghidra"],
          "Parts of SPT from a delivery of files": ["tasks", "update", "rollback", "status", "pack"]}
GUIDE = "docs/tasks/README.md"
# What people type for the same.
OTHER_WORDS = {"setup": "init", "install": "init", "add": "init", "server": "servers", "mcp": "servers", "config": "settings", "image": "images", "playwright": "browser-tests"}
PROTOCOL = "python3.12 commands/qa_protocol_target.py run --help"


def launcher():
    """scripts/spt as a module. Its name has no .py."""
    loader = importlib.machinery.SourceFileLoader("spt", str(ROOT / "scripts/spt"))
    made = importlib.util.module_from_spec(importlib.util.spec_from_loader("spt", loader))
    loader.exec_module(made)
    return made


def start(kind):
    """The shortest call of a job: what it needs, and no option."""
    return re.sub(r" \[.*", "", run.parser(kind, []).format_usage().strip().removeprefix("usage: "))


def rows(pairs):
    wide, longest = command_help.width(), max(len(call) for call, _ in pairs)
    for call, what in pairs:
        yield from textwrap.wrap(what, wide, initial_indent=f"  {call:<{longest}}  ", subsequent_indent=" " * (longest + 4), break_long_words=False, break_on_hyphens=False)


def own_command():
    """How a person puts `spt run` in front of a command, in the words of its help."""
    return run.HELP.split("\n\n")[1]


def help_text():
    spt = launcher()
    about = {**dict(spt.COMPONENTS), **{name: what for name, (_, what) in spt.PROGRAMS.items()}}
    parts = ["usage: spt COMMAND [OPTIONS]",
             textwrap.fill("Builds, tests, scans and fuzzes your projects in containers, and reads programs with Ghidra. It works without internet.", command_help.width()),
             own_command(),
             "Most often\n" + "\n".join(rows([("spt", "The menu, in a terminal window. Without one: what is ready here, and how it starts"),
                                            ("spt help fuzz", "All about one command"), ("spt run list", "What was run in this project, and what came out")])),
             "Every day, in the folder of your project\n" + "\n".join(rows([(start(kind), run.OPTIONS[kind][0]) for kind in DAILY]))]
    parts += [f"{title}\n" + "\n".join(rows([(f"spt {name}", about[name]) for name in names])) for title, names in GROUPS.items()]
    return "\n\n".join([*parts, f"Guide: {command_help.guide_place(GUIDE)}\nNext:  spt run --help has the jobs and what you can do with their results."]) + "\n"


# What is here

def images_here():
    """The names of SPT's images on this machine, or None and the reason if Docker doesn't say it."""
    problem = first_run.docker_problem()
    if problem:
        return None, problem
    tags = set((first_run.output("docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}") or "").split())
    return {name for name in first_run.testing_pack.IMAGES if first_run.tag(name) in tags}, None


def jobs(here):
    """Each job, whether its images are here, and the line that starts it."""
    found = []
    for kind, job in DAILY.items():
        found.append({"job": kind, "what": run.OPTIONS[kind][0], "start": start(kind), "where": "project", "help": f"spt help {kind}", "guide": str(ROOT / run.GUIDE), "needs": job})
    title = first_run.JOBS["protocol"][0]
    found.append({"job": "protocol", "what": f"{title}.", "start": PROTOCOL, "where": "spt", "help": PROTOCOL, "guide": str(ROOT / "docs/images/qa-protocol.md"), "needs": "protocol"})
    for one in found:
        names = first_run.JOBS[one.pop("needs")][1]
        missing = None if here is None else [name for name in names if name not in here]
        one |= {"ready": None if missing is None else not missing, "missing": missing or [], "add": None if not missing else f"spt init --for {DAILY.get(one['job'], one['job'])}"}
    return found


def servers():
    """How each server is, and what an answer about them lacks. None if they were never set up."""
    home = first_run.servers_home()
    if not (home / ".env").is_file():
        return None, []
    try:
        found = status.look(home)
    except status.NoSetup:
        return None, []
    return ([{"name": name, "state": health["state"], "problem": (health["problem"] or {}).get("message")} for name, health in found.items()],
            status.told(found, [])["gaps"])


def told():
    """The answer for a program."""
    put_back = check_up.finish() if any(check_up.unfinished().glob("*.json")) else []
    here, problem = images_here()
    found, gaps = servers()
    gaps = [*([answer.gap("DOCKER_NOT_READY", " ".join(str(problem).split()))] if problem else []),
            *(answer.gap("CHANGE_CUT_OFF", text) for role, text in put_back if role != "good"), *gaps]
    data = {"folder": str(ROOT), "version": records.spt()["version"], "program": str(ROOT / "scripts/spt"), "jobs": jobs(here), "servers": found, "help": "spt --help",
            "put_back": [text for role, text in put_back if role == "good"]}
    return answer.found(SCHEMA, data, gaps=gaps)


def page(said):
    data = said["data"]
    yield f"SPT{' ' * bool(data['version'])}{data['version'] or ''} in {data['folder']}. A person gets a menu here: type spt in a terminal window."
    for gap in said["gaps"]:
        if gap["code"] in ("DOCKER_NOT_READY", "CHANGE_CUT_OFF"):
            yield f"\n{gap['message']}"
    yield from (f"\n{text}" for text in data["put_back"])
    for where, title in (("project", "Start these in the folder of your project"), ("spt", "Start this in the folder of SPT")):
        ready = [(one["start"], one["what"]) for one in data["jobs"] if one["where"] == where and one["ready"] is not False]
        if ready:
            yield "\n" + "\n".join([title, *rows(ready)])
    if any(one["job"] in run.jobs.IMAGES and one["ready"] is not False for one in data["jobs"]):
        yield f"\n{own_command()}"
    missing = {}
    for one in data["jobs"]:
        if one["add"]:
            missing.setdefault(one["add"], []).append(one["job"])
    if missing:
        yield "\n" + "\n".join(["Not here yet", *rows([(call, f"adds {' and '.join(names)}") for call, names in missing.items()])])
    if data["servers"] is None:
        yield "\nThe servers that let an agent search code and programs are not set up. spt init --for search does it."
    else:
        bad = [one for one in data["servers"] if one["state"] != "ready"]
        good = [one["name"] for one in data["servers"] if one["state"] == "ready"]
        yield "\n" + "\n".join(["Servers for agents", *([f"  {', '.join(good)}: {'work' if len(good) > 1 else 'works'}"] if good else []),
                                *(f"  {one['name']}: {one['state']}. {one['problem'] or ''}".rstrip() for one in bad),
                                *(["  spt servers says more, and how to repair it."] if bad else [])])
    if not shutil.which("spt"):
        yield f"\nYour shell does not find spt. Type {shlex.quote(data['program'])} in its place."
    yield "\nAll about a job: spt help fuzz. All commands: spt --help. This page for a program: spt --json."


# A command that is not there

def meant(words):
    """The words that were probably meant, or None."""
    spt = launcher()
    first, rest = words[0], words[1:]
    own, kinds = [*spt.PROGRAMS, *dict(spt.COMPONENTS)], [*run.OPTIONS, *run.LOOKS, "again"]
    if first.startswith("-"):
        right = command_help.near(first, ["--help", "--json"])
        return [right] if right else None
    if "/" in first or any(re.fullmatch(names, first) for _, _, names in run.jobs.IMAGES.values()):
        return ["run", *words]   # A command of the person's own.
    right = OTHER_WORDS.get(first) or (["run", first] if first in kinds else None) or (["run", run.OTHER_COMMANDS[first]] if first in run.OTHER_COMMANDS else None)
    if right is None:
        right = command_help.near(first, [*own, *kinds])
        right = ["run", right] if right in kinds and right not in own else right
    if right is None:
        return None
    if isinstance(right, str):
        return [right, *rest] if not rest or right != "init" and set(rest) <= {"--help", "--json"} else [right]
    return [*right, *rest] if run.works(right[1], rest) else shlex.split(run.USE[right[1]][0][0][0])[1:] if right[1] in run.USE else ["run", right[1], "--help"]


def unknown(words):
    right = meant(words)
    text = f"There is no `spt {command_help.on_one_line(words[0])}`."
    if right:
        text += f" Did you mean spt {' '.join(right[:2] if right[0] == 'run' else right[:1])}? This works: {shlex.join(['spt', *right])}"
    else:
        text += " All commands: spt --help"
    if "--json" in words:
        print(json.dumps(answer.failed(None, "INVALID_ARGUMENTS", text)))
    else:
        print(f"INVALID_ARGUMENTS  {text}", file=sys.stderr)
    return 1


def main(argv):
    if argv[:1] == ["help"]:
        print(help_text(), end="")
    elif argv[:1] == ["unknown"]:
        return unknown(argv[1:])
    else:
        said = told()
        print(json.dumps(said) if argv == ["--json"] else "\n".join(page(said)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
