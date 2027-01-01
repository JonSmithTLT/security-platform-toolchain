"""The jobs of a project in the menu: choose one, change what you want, and see what fits next.

Each job starts as `spt run`, so a person and an agent get the same. The options, their kinds and their defaults are those of scripts/run.py.
"""

import argparse
import contextlib
import os
import shlex
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "common")]
import browser_tests  # noqa: E402
import first_run  # noqa: E402
import run  # noqa: E402
import run_jobs as jobs  # noqa: E402
import run_record as records  # noqa: E402
import terminal_ui as ui  # noqa: E402

KEYS = "123456789abcdefghilmnprtuvwxyz"   # without q, which goes back, j and k, which move, and o and s, which have a place of their own
# Kind: (title, the job of the setup that brings its images).
JOBS = {"build": ("Build it and run its tests", "build"), "web": ("Build and test the web app", "web"), "fuzz": ("Find bugs by fuzzing it", "fuzz"),
        "scan": ("Look for secrets and known vulnerabilities", "scan"), "export": ("Look inside a program with Ghidra", "ghidra")}
# What a person reads for an option, and for the value that it has if nobody chose one.
LABELS = {"compiler": ("Compiler", ""), "time": ("Stop after", "only when you press Ctrl+C"), "cores": ("Processor cores", "half"), "inputs": ("Files to start with", "the folder seeds or corpus of the project"),
          "checks": ("Extra checks", ""), "new": ("Start anew, and keep the earlier one", ""), "program": ("Program", "the only one that the build makes"), "of": ("Campaign", "the newest")}
EXAMPLES = {"time": "such as 30m, 12h or 3d", "cores": "all, half or a number", "inputs": "a folder", "program": "its name", "of": "such as fuzz 3"}
SHOWN = 20   # runs in the list


def say(text, role=None):
    print(f"  {ui.paint(text, role) if role else text}", flush=True)


def ask(question):
    """Ask, and return "" when the person goes back."""
    ui.forget_typed()
    try:
        return input(f"  {ui.paint(ui.sign('point'), 'accent', 'bold')} {question}").strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return ""


def short(path):
    path, home = Path(path), Path.home()
    return str(Path("~") / path.relative_to(home)) if path.is_relative_to(home) else str(path)


# Which project

def buildable(folder):
    try:
        return bool(jobs.detected(folder, jobs.TREE, folder))
    except (jobs.Problem, OSError):
        return False


def here():
    """The project that this folder belongs to, or None."""
    try:
        folder = Path.cwd().resolve()
    except OSError:
        return None
    if folder == Path.home().resolve():
        return None   # Some people keep their settings there in Git.
    return records.checkout(folder) or (folder if buildable(folder) or browser_tests.is_project(folder) else None)


def known():
    """Projects to offer: those with runs, the newest first, and the checkouts in the folder that the servers read."""
    with contextlib.suppress(jobs.Problem):
        for one in reversed(records.every()):
            if not one.problem:
                yield Path(one.data["project"])
    with contextlib.suppress(OSError):
        folder = first_run.server_settings().get("SPT_PROJECTS")
        for entry in sorted(os.scandir(folder), key=lambda entry: entry.name) if folder else ():
            if (Path(entry.path) / ".git").exists():
                yield Path(entry.path)


def choose_project():
    """Go into another project. The jobs after that are about it."""
    now = here()
    found = [folder for folder in dict.fromkeys(known()) if folder != now and folder.is_dir()][:len(KEYS)]
    chosen = ui.choose([*((key, folder.name, short(folder)) for key, folder in zip(KEYS, found)), ("o", "Type the path of another one", "")], lambda: say("WHICH PROJECT?", "bold"))
    if chosen is None:
        return
    folder = found[chosen] if chosen < len(found) else Path(os.path.expanduser(ask("The folder: ") or "."))
    if not folder.is_dir():
        say(f"{folder} is no folder", "bad")
        ask("Enter goes back ")
        return
    os.chdir(folder)


# The jobs

def items(jobs_here):
    """What the menu offers for this project: [(title, note, what it does)], with a heading. `jobs_here` are the jobs whose images are here."""
    project = here()
    if project is None:
        return ["Your project", ("Choose a project", "to build, fuzz, scan or export it", choose_project)]
    try:
        runs = records.every(project)
    except jobs.Problem as problem:
        return [f"{project.name}: {problem}", ("Another project", "", choose_project)]
    native, web = buildable(project) or jobs.last_command(project)[0], browser_tests.is_project(project)
    fits = {"web": web, "build": native or not web, "fuzz": native or not web, "scan": True, "export": True}
    rows = [f"{project.name}"]
    for kind, (title, needs) in JOBS.items():
        if fits[kind] and needs in jobs_here:
            last = next((one for one in reversed(runs) if one.kind == kind and not one.problem), None)
            rows.append((title, note(last) if last else "", lambda kind=kind: start_page(kind)(project, kind)))
    if runs:
        rows.append(("Runs so far", records_note(len(runs)), lambda: past(project)))
    return [*rows, ("Another project", "", choose_project)]


def records_note(count):
    return f"{count}, with their results" if count > 1 else "one, with its result"


def note(one):
    """A run in a few words."""
    about = run.described(one)
    return f"{one.name} {about['state']}" + (f": {about['result']['text']}" if about["result"] and about["result"]["text"] else "")


def start_page(kind):
    return programs if kind == "export" else page


def value_of(name, how, default, chosen):
    """An option as the page of a job shows it."""
    value = chosen.get(name, default)
    if how.get("action") == "store_true":
        return "yes" if value else "no"
    return LABELS[name][1] if value is None else str(value)


def change(kind: str, name: str, chosen: dict[str, Any]) -> None:
    """Ask for a value, or take the next one if there are only a few."""
    how: dict[str, Any] = run.OPTIONS[kind][1][name][1]
    default = run.OPTIONS[kind][1][name][2]
    if how.get("action") == "store_true":
        chosen[name] = not chosen.get(name, default)
    elif "choices" in how:
        values = list(how["choices"])
        chosen[name] = values[(values.index(chosen.get(name, default)) + 1) % len(values)]
    else:
        while typed := ask(f"{LABELS[name][0]}, {EXAMPLES[name]}: "):
            try:
                value = how["type"](os.path.expanduser(typed)) if "type" in how else typed
                if name == "inputs" and not Path(value).is_dir():
                    raise ValueError(f"{value} is no folder")
                chosen[name] = value
                return
            except (ValueError, argparse.ArgumentTypeError) as error:
                say(str(error), "warn")


def words(kind, chosen, command=None, given=None):
    """The words after `spt run` for these choices. `given` is what it does without them: what the run that is done again had, or the defaults."""
    line, last = [kind], []
    for name, value in chosen.items():
        flag, how, default = run.OPTIONS[kind][1][name]
        if value is None or value == (given or {}).get(name, default):
            continue
        if not flag.startswith("--"):
            last += str(value).split() if how.get("nargs") == "*" else [str(value)]
        else:
            line += [flag] if how.get("action") == "store_true" else [flag, str(value)]
    return [*line, *last, *(["--", command] if command else [])]


def page(project, kind, chosen=None, of=None):
    """A job before its start: Enter starts it, and each line is one thing to change. `of` is the run that it does again."""
    chosen, command = dict(chosen or {}), None
    given = {name: of.data["options"].get(name) for name in run.OPTIONS[kind][1]} if of else {}
    while True:
        rows = [("s", "Start", f"as {of.name} was done" if of else "")]
        names = [name for name, (flag, _, _) in run.OPTIONS[kind][1].items() if not of or flag.startswith("--") and name != "new"]   # Done again is always anew.
        for key, name in zip(KEYS, names):
            _, how, default = run.OPTIONS[kind][1][name]
            rows.append((key, LABELS[name][0], value_of(name, how, given.get(name, default), chosen)))
        if kind == "build":
            rows.append(("o", "Command that builds it", command or current(project)))

        def above():
            say((JOBS[kind][0] if kind in JOBS else "Run its crashes again").upper(), "bold")
            say(short(project), "dim")
        at = ui.choose(rows, above)
        if at is None:
            return
        if at == 0:
            if kind == "build" and not command and current(project) == NONE:
                command = ask("The command that builds it, as you type it in the project: ")
                if not command:
                    continue
            start(project, kind, [*(["again", *of.name.split()] if of else []), *words(kind, chosen, command, given)[bool(of):]])
            return
        if rows[at][0] == "o":
            command = ask("The command that builds it, as you type it in the project: ") or command
        else:
            name = names[at - 1]
            if of and name not in chosen and name in given:
                chosen[name] = given[name]
            change(kind, name, chosen)


NONE = "none yet, and SPT can't tell it from the files. It asks"


def current(project):
    """What builds the project now."""
    command, _ = jobs.last_command(project)
    if command:
        return command
    try:
        jobs.detected(project, jobs.TREE, project)
    except jobs.Problem:
        return NONE
    return "as its files say"


def start(project, kind, line):
    """Run `spt run` and wait. Ctrl+C goes to it, and it ends its container itself."""
    before = {one.id for one in records.every(project)}
    print()
    say(ui.paint(f"spt run {shlex.join(line)}", "dim"))
    at = line.index("--") if "--" in line else len(line)
    code = alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), *line[:at], "--project", str(project), *line[at:]])
    made = next((one for one in reversed(records.every(project)) if one.id not in before and not one.problem), None)
    print()
    ask("Enter goes on ")
    if made:
        after(project, made, new=True)
    return code


def alone(line):
    """Wait for a program that gets Ctrl+C itself. If somebody ends the menu, the program ends first."""
    child, gone = None, []

    def pass_on(number, _):
        if number != signal.SIGINT:   # The terminal gives that one to both.
            gone.append(number)
            if child:
                child.send_signal(signal.SIGTERM)
    old = {number: signal.signal(number, pass_on) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        child = subprocess.Popen(line)
        if gone:
            child.send_signal(signal.SIGTERM)
        code = child.wait()
    finally:
        for number, handler in old.items():
            signal.signal(number, handler)
    if gone:
        os.kill(os.getpid(), gone[0])
    return code


def after(project, one, new=False):
    """A run and what fits next. Of a new one the person has just read the page."""
    while True:
        one = records.read(one.folder)
        if one.problem:
            say(one.problem, "bad")
            ask("Enter goes back ")
            return
        about = run.described(one)
        bugs = ((about["result"] or {}).get("counts") or {}).get("bugs")
        earlier = [other for other in records.every(project) if other.kind == one.kind and other.id != one.id and records.order(other) < records.order(one) and not other.problem]
        rows = []
        if one.kind == "fuzz" and bugs:
            rows.append(("r", "Try a fix: run its crashes again", "with the source of today", lambda: start(project, "replay", ["replay", *one.name.split()])))
        if one.kind in ("fuzz", "replay"):
            rows.append(("g", "Go on fuzzing", "with what it has found so far", lambda: page(project, "fuzz")))
        if about["state"] != "running":
            rows += [("a", "Do it again", "with the same image and options", lambda: start(project, one.kind, ["again", *one.name.split()])),
                     *([("o", "Do it again with one change", "", lambda: page(project, one.kind, of=one))] if any(flag.startswith("--") for flag, _, _ in run.OPTIONS[one.kind][1].values()) else [])]
        if earlier:
            rows.append(("c", f"What was different from {earlier[-1].name}", "", lambda: compared(project, earlier[-1], one)))
        rows.append(("b", "Back", "", None))
        at = ui.choose([row[:3] for row in rows], lambda about=about: print(run.line(about)) if new else run.page(about))
        if at is None or rows[at][3] is None:
            return
        rows[at][3]()
        if rows[at][0] != "c":
            return


def compared(project, one, other):
    alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), "compare", *one.name.split(), *other.name.split(), "--project", str(project)])
    print()
    ask("Enter goes back ")


def past(project):
    """The runs so far, the newest first."""
    while True:
        found = records.every(project)[::-1]
        shown = found[:SHOWN]
        at = ui.choose([(key, one.name, one.problem or f"{one.data['started'][:16].replace('T', ' ')}  {note(one).removeprefix(one.name).strip()}") for key, one in zip(KEYS, shown)],
                       lambda count=len(found): say(f"RUNS SO FAR{f', the newest {SHOWN} of {count}. `spt run list` has all' if count > SHOWN else ''}", "bold"))
        if at is None:
            return
        after(project, shown[at])


# Programs for Ghidra

def made(project):
    """The programs that the builds of this project made and that are still there, each once, the newest first."""
    found = {}
    for one in reversed(records.every(project)):
        root = one.folder / "tree" if not one.problem and one.data["options"].get("in_tree") else Path(one.data.get("project") or "/")
        for row in one.data.get("made", ()) if one.kind == "build" else ():
            if (path := root / row["path"]).is_file():
                found.setdefault(path)
    return list(found)


def exported(program):
    """What is there of a program, and so what a start would do."""
    try:
        there = jobs.exports_of(program, records.checksum(program))[1]
    except OSError as error:
        return f"can't be read: {error.strerror}"
    if not there:
        return "no export yet"
    about = jobs.loaded(there[-1] / "manifest.json")
    if not about:
        return "its export was stopped, and goes on"
    missing = sum(len(about[name]) for name in ("timeouts", "errors", "decompile_errors"))
    return f"exported, but {run.many(missing, 'item')} missing. SPT tries those again" if missing else "exported already"


def programs(project, kind):
    found = made(project)[:len(KEYS)]
    at = ui.choose([*((key, short(path) if not path.is_relative_to(project) else str(path.relative_to(project)), exported(path)) for key, path in zip(KEYS, found)), ("o", "Type the path of another one", "")],
                   lambda: say("WHICH PROGRAM?", "bold"))
    if at is None:
        return
    path = found[at] if at < len(found) else Path(os.path.expanduser(ask("The program: "))).resolve()
    if not path.is_file():
        if path != Path.cwd():
            say(f"{path} is no file", "bad")
            ask("Enter goes back ")
        return
    page(project, kind, {"program": str(path)})
