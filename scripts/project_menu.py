"""The jobs of a project in the menu: choose one, change what you want, and see what fits next.

Each job starts as `spt run`, so a person and an agent get the same. The options, their kinds and their defaults are those of scripts/run.py.
"""

import argparse
import contextlib
import os
import shlex
import signal
import stat
import subprocess
import sys
import time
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
        "scan": ("Look for secrets and vulnerabilities", "scan"), "export": ("Look inside a program with Ghidra", "ghidra")}
LIVE = "See it live while you work on it"   # The option --live is a line of its own here.
# What a person reads for an option, and for the value that it has if nobody chose one.
LABELS = {"compiler": ("Compiler", ""), "time": ("Stop after", "no limit. Ctrl+C stops it"), "cores": ("Processor cores", "half"), "inputs": ("Files to start with", "its folder seeds or corpus"),
          "checks": ("Extra checks", ""), "new": ("Start anew, and keep the earlier one", ""), "program": ("Program", "the only one that the build makes"), "of": ("Campaign", "the newest"), "live": (LIVE, "")}
EXAMPLES = {"time": "such as 30m, 12h or 3d", "cores": "all, half or a number", "inputs": "a folder", "program": "its name", "of": "such as fuzz 3"}
SHOWN = 20   # runs in the list
picked = None   # The folder that somebody chose as the project, also if nothing in it says so.
looked_at: dict[Any, str] = {}   # The checksums of large programs take long.


class Leave(KeyboardInterrupt):
    """Nobody is there any more, so no question is asked again."""


def say(text, role=None):
    print(f"  {ui.paint(text, role) if role else text}", flush=True)


def ask(question):
    """Ask, and return None when the person presses Ctrl+C."""
    ui.forget_typed()
    try:
        return input(f"  {ui.paint(ui.sign('point'), 'accent', 'bold')} {ui.question(question, 4)}").strip()
    except Leave:
        raise
    except (KeyboardInterrupt, EOFError):
        print()
        return None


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
        if folder == Path.home().resolve():
            return None   # Some people keep their settings there in Git.
        return records.checkout(folder) or (folder if folder == picked or buildable(folder) or browser_tests.is_project(folder) else None)
    except OSError:   # Such as a folder that this user may not read.
        return None


def web_app(project):
    """The web app that this folder belongs to, which can be a part of the project, or None."""
    try:
        folder = run.project_of(argparse.Namespace(project=None), "web")
        return folder if folder.is_relative_to(project) and browser_tests.is_project(folder) else None
    except OSError:
        return None


def known():
    """Projects to offer: those with runs, the newest first, and the checkouts in the folder that the servers read."""
    with contextlib.suppress(jobs.Problem):
        for one in reversed(records.every()):
            if not one.problem:
                yield Path(one.data["project"])
    with contextlib.suppress(OSError):
        folder = first_run.server_settings().get("SPT_PROJECTS")
        for entry in sorted(os.scandir(folder), key=lambda entry: entry.name) if folder else ():
            if os.path.exists(Path(entry.path) / ".git"):
                yield Path(entry.path)


def choose_project():
    """Go into another project. The jobs after that are about it."""
    global picked
    now = here()
    found = [folder for folder in dict.fromkeys(known()) if folder != now and os.path.isdir(folder)][:len(KEYS)]
    chosen = ui.choose([*((key, folder.name, short(folder)) for key, folder in zip(KEYS, found)), ("o", "Type the path of another one", "")], lambda: say("WHICH PROJECT?", "bold"))
    if chosen is None:
        return
    typed = None if chosen < len(found) else ask("The folder: ")
    if chosen >= len(found) and not typed:
        return
    folder = Path(os.path.expanduser(typed)) if typed else found[chosen]
    try:
        os.chdir(folder)
    except OSError as error:
        say(f"{folder} can't be opened: {error.strerror}", "bad")
        ask("Enter goes back ")
        return
    picked = folder.resolve()
    if here() is None:
        say(f"{folder} is your home folder. Choose a folder in it", "warn")
        ask("Enter goes back ")


# The jobs

def items(jobs_here):
    """What the menu offers for this project: [(title, note, what it does)], with a heading. `jobs_here` are the jobs whose images are here."""
    project = here()
    if project is None:
        return ["Your project", ("Choose a project", "to build, fuzz, scan or export it", choose_project)]
    try:
        runs = records.every(project, run.progress("runs"))
    except jobs.Problem as problem:
        return [f"{project.name}: {problem}", ("Another project", "", choose_project)]
    web = web_app(project)
    native = web != project or buildable(project) or jobs.last_command(project)[0]
    fits = {"web": web, "build": native, "fuzz": native, "scan": True, "export": True}
    rows = [f"{project.name}"]
    for kind, (title, needs) in JOBS.items():
        if fits[kind] and needs in jobs_here:
            where = web if kind == "web" else project
            last = next((one for one in reversed(runs) if one.kind == kind and not one.problem and one.data["project"] == str(where) and not one.data["options"].get("live")), None)
            rows.append((title, newest(last) if last else "" if where == project else f"in {where.relative_to(project)}", lambda kind=kind, where=where: start_page(kind)(where, kind)))
        if kind == "web" and web and needs in jobs_here:
            now = next((one for one in reversed(runs) if jobs.is_live(one, web)), None)
            rows.append((LIVE, note(now) if now else "each save shows in your browser", lambda now=now: after(project, now) if now else start(web, "web", ["web", "--live"])))
    if runs:
        rows.append(("Runs so far", records_note(len(runs)), lambda: past(project)))
    return [*rows, ("Another project", "", choose_project)]


def records_note(count):
    return f"{count}, with their results" if count > 1 else "one, with its result"


def note(one):
    """A run in a few words."""
    about = run.described(one)
    return f"{one.name} {about['state']}" + (f": {about['result']['text']}" if about["result"] and about["result"]["text"] else "")


def newest(one):
    """The same beside its job in the menu. Half of a window has room for a result, and not for more."""
    said = note(one).removeprefix(f"{one.name} ")
    return said.removeprefix("finished: ")


def asked(kind):
    """The options that the page of a job shows, with what each is."""
    return {name: about for name, about in run.OPTIONS[kind][1].items() if name != "live"}


def start_page(kind):
    return programs if kind == "export" else page


def value_of(name, how, default, chosen):
    """An option as the page of a job shows it."""
    value = chosen.get(name, default)
    if how.get("action") == "store_true":
        return "yes" if value else "no"
    return LABELS[name][1] if value is None else str(value)


def change(kind: str, name: str, chosen: dict[str, Any], given: dict[str, Any] | None = None) -> None:
    """Ask for a value, or take the next one if there are only a few."""
    how: dict[str, Any] = run.OPTIONS[kind][1][name][1]
    default = run.OPTIONS[kind][1][name][2]
    if how.get("action") == "store_true":
        chosen[name] = not chosen.get(name, default)
    elif "choices" in how:
        values = list(how["choices"])
        chosen[name] = values[(values.index(chosen.get(name, default)) + 1) % len(values)]
    else:
        usual = value_of(name, how, (given or {}).get(name, default), {})
        while (typed := ask(f"{LABELS[name][0]}, {EXAMPLES[name]}. Enter alone is: {usual}. ")) is not None:
            if not typed:
                chosen.pop(name, None)
                return
            try:
                value = how["type"](os.path.expanduser(typed)) if "type" in how else typed
                if name == "inputs" and not os.path.isdir(value):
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
    return [*line, *last, *([] if command is None else ["--", command] if command else ["--"])]


def page(project, kind, chosen=None, of=None):
    """A job before its start: Enter starts it, and each line is one thing to change. `of` is the run that it does again. True: it was started."""
    chosen, command = dict(chosen or {}), None
    given = {name: of.data["options"].get(name) for name in run.OPTIONS[kind][1]} if of else {}
    while True:
        rows = [("s", "Start", f"as {of.name} was done" if of else "")]
        names = [name for name, (flag, _, _) in asked(kind).items() if (not of or name != "new") and (flag.startswith("--") or not of and kind != "export")]   # Done again is always anew, and an export has its program already.
        for key, name in zip(KEYS, names):
            _, how, default = run.OPTIONS[kind][1][name]
            rows.append((key, LABELS[name][0], value_of(name, how, given.get(name, default), chosen)))
        if kind == "build":
            rows.append(("o", "Command that builds it", command if command else AS_FILES if command == "" else current(project, of)))

        def above():
            say((JOBS[kind][0] if kind in JOBS else "Run its crashes again").upper(), "bold")
            say(short(chosen["program"] if kind == "export" and "program" in chosen else project), "dim")
        at = ui.choose(rows, above)
        if at is None:
            return False
        if at == 0:
            if kind == "build" and not command and current(project, of) == NONE:
                command = ask("The command that builds it, as you type it in the project: ") or None
                if not command:
                    continue
            start(project, kind, [*(["again", *of.name.split()] if of else []), *words(kind, chosen, command, given)[bool(of):]])
            return True
        if rows[at][0] == "o":
            command = build_command(project, command, of)
        else:
            name = names[at - 1]
            if of and name not in chosen and name in given:
                chosen[name] = given[name]
            change(kind, name, chosen, given)


NONE = "none yet, and SPT can't tell it from the files. It asks"
AS_FILES = "as its files say"


def current(project, of=None):
    """What builds the project now, or what built it in the run `of`."""
    command = of.data["options"].get("command") if of else jobs.last_command(project)[0]
    return command or (AS_FILES if of or buildable(project) else NONE)


def build_command(project, command, of):
    """Ask for the command. Enter alone takes back what somebody gave, now or for an earlier run, if the files of the project say how to build it."""
    usual = buildable(project)
    typed = ask(f"The command that builds it, as you type it in the project{f'. Enter alone is: {AS_FILES}. ' if usual else ': '}")
    if typed or typed is None or not usual:
        return typed or command
    return None if current(project, of) == AS_FILES else ""


def start(project, kind, line):
    """Run `spt run` and wait. Ctrl+C goes to it, and it ends its container itself."""
    before = {one.id for one in records.every(project)}
    at = line.index("--") if "--" in line else len(line)
    line = [*line[:at], "--project", str(project), *line[at:]]
    print()
    say(ui.paint(f"spt run {shlex.join(line)}", "dim"))
    code, child = alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), *line])
    first_run.FOLDER = first_run.spt_folder.current()   # It can have recorded another place.
    # Another one can have started elsewhere at the same time.
    made = next((one for one in reversed(records.every(project)) if not one.problem and one.id not in before and one.data["process"]["pid"] == child and one.data["machine"] == records.machine()), None)
    print()
    ask("Enter goes on ")
    if made:
        after(project, made, new=True)
    return code


def alone(line):
    """Wait for a program that gets Ctrl+C itself, and return its exit code and its number. If somebody ends the menu, the program ends first."""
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
        code = child.wait(), child.pid
    finally:
        for number, handler in old.items():
            signal.signal(number, handler)
    if gone:
        os.kill(os.getpid(), gone[0])
    return code


def after(project, one, new=False):
    """A run and what fits next. Of a new one the person has just read the page."""
    while True:
        # The list has the runs of folders in the project too, and those can have the same names.
        project = Path(one.data.get("project") or project)
        one = records.read(one.folder)
        if one.problem:
            say(one.problem, "bad")
            ask("Enter goes back ")
            return
        about = run.described(one)
        bugs = ((about["result"] or {}).get("counts") or {}).get("bugs")
        earlier = [other for other in records.every(project) if other.kind == one.kind and other.data.get("project") == str(project) and other.id != one.id and bool(other.data["options"].get("live")) == bool(one.data["options"].get("live")) and records.order(other) < records.order(one) and not other.problem]
        rows = []
        if one.kind == "fuzz" and bugs:
            rows.append(("r", "Run its crashes again", "with today's source, also after a fix", lambda: start(project, "replay", ["replay", *one.name.split()])))
        if one.kind == "fuzz" and bugs:
            rows.append(("t", "Write a ticket", "a page for others, with the crashes", lambda: ticket(project, one)))
        if about["state"] != "running" and (choices := goes_on(project, one)):
            rows.append(("g", "Go on fuzzing", "with what it has found so far", lambda choices=choices: page(project, "fuzz", choices)))
        if about["state"] != "running":
            rows += [("a", "Do it again", "with the same image and options", lambda: start(project, one.kind, ["again", *one.name.split()])),
                     *([("o", "Do it again with one change", "", lambda: page(project, one.kind, of=one))] if any(flag.startswith("--") for flag, _, _ in asked(one.kind).values()) else [])]
        else:
            rows.append(("e", "End it", "", lambda: ended(project, one)))
        if earlier:
            rows.append(("c", f"What was different from {earlier[-1].name}", "", lambda: compared(project, earlier[-1], one)))
        rows.append(("b", "Back", "", None))

        def above(about=about):
            if not new:
                run.details(about)
                run.told(run.lacking(one))
                print()
            print(run.line(about))   # Last, because a low window has no room for what is above it.
        at = ui.choose([row[:3] for row in rows], above)
        if at is None or rows[at][3] is None:
            return
        if rows[at][3]() is not False:
            return


def goes_on(project, one):
    """The choices with which `spt run fuzz` goes on with the campaign of this run, or None. It always takes the newest one of a program."""
    if one.kind not in ("fuzz", "replay"):
        return None
    first = jobs.campaign(one)
    if first.problem:
        return None
    was = first.data["options"]
    newest = next((other for other in reversed(records.every(project)) if other.kind == "fuzz" and not other.problem and not other.goes_inside
                   and other.data["project"] == str(project) and other.data["options"].get("program") == was.get("program")), None)
    return {name: was[name] for name in ("program", "compiler", "checks") if was.get(name)} if newest and newest.id == first.id and was.get("program") else None


def ended(project, one):
    alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), "stop", *one.name.split(), "--project", str(project)])
    print()
    return False


def ticket(project, one):
    alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), "ticket", *one.name.split(), "--project", str(project)])
    print()
    ask("Enter goes back ")
    return False


def compared(project, one, other):
    alone([sys.executable, "-I", "-B", str(ROOT / "scripts/run.py"), "compare", *one.name.split(), *other.name.split(), "--project", str(project)])
    print()
    ask("Enter goes back ")
    return False


def past(project):
    """The runs so far, the newest first."""
    while True:
        found = records.every(project, run.progress("runs"))[::-1]
        shown = found[:SHOWN]
        at = ui.choose([(key, one.name, one.problem or f"{one.data['started'][:16].replace('T', ' ')}  {within(project, one)}{note(one).removeprefix(one.name).strip()}") for key, one in zip(KEYS, shown)],
                       lambda count=len(found): say(f"RUNS SO FAR{f', the newest {SHOWN} of {count}. `spt run list` has all' if count > SHOWN else ''}", "bold"))
        if at is None:
            return
        after(project, shown[at])


def within(project, one):
    """The folder in the project that a run was about."""
    folder = Path(one.data["project"])
    return f"in {folder.relative_to(project)}: " if folder != project and folder.is_relative_to(project) else ""


# Programs for Ghidra

def made(project):
    """The programs that the builds of this project made and that are still there, each once, the newest first."""
    found = {}
    for one in reversed(records.every(project)):
        root = one.folder / "tree" if not one.problem and one.data["options"].get("in_tree") else Path(one.data.get("project") or "/")
        for row in one.data.get("made", ()) if one.kind == "build" else ():
            if os.path.isfile(path := root / row["path"]):
                found.setdefault(path)
    return list(found)


def lying(project, known, seconds=5):
    """Other programs in the project, such as one without its source, the newest first. And whether all folders were looked at:
    a large project on a network drive can take minutes."""
    found, until = [], time.monotonic() + seconds
    for place, names, files in os.walk(project):
        if time.monotonic() > until:
            break
        names[:] = [name for name in names if name not in records.SKIPPED]
        for name in files:
            path = Path(place, name)
            with contextlib.suppress(OSError):
                about = path.lstat()
                if stat.S_ISREG(about.st_mode) and (about.st_mode & 0o111 or ".so" in name) and path not in known and records.is_program(path):
                    found.append((-about.st_mtime_ns, path))
    else:
        return [path for _, path in sorted(found)], True
    return [path for _, path in sorted(found)], False


def exported(program):
    """What is there of a program, and so what a start would do."""
    try:
        if not any(os.scandir(place) if os.path.isdir(place := jobs.exports_of(program, "")[0]) else ()):
            return "no export yet"   # Its checksum, which can take long, says nothing more.
        about = program.stat()
        key = program, about.st_size, about.st_mtime_ns
        if key not in looked_at:
            looked_at[key] = records.checksum(program)
        there = jobs.exports_of(program, looked_at[key])[1]
    except OSError as error:
        return f"can't be read: {error.strerror}"
    if not there:
        return "no export yet"
    about = jobs.loaded(there[-1] / "manifest.json")
    if not about:
        return "its export was stopped, and goes on"
    missing = sum(len(about.get(name) or ()) for name in ("timeouts", "errors", "decompile_errors"))
    return f"exported, but {run.many(missing, 'item')} missing. SPT tries those again" if missing else "exported already"


def programs(project, kind):
    with ui.Progress("Looking for programs") if ui.styled() else contextlib.nullcontext():
        everything = made(project)
        others, whole = lying(project, set(everything))
        everything += others
        found, rows = everything[:len(KEYS)], []
        for key, path in zip(KEYS, found):
            rows.append((key, short(path) if not path.is_relative_to(project) else str(path.relative_to(project)), exported(path)))
    more = f", the first {len(found)} of {len(everything)}. Type the path of another one" if len(everything) > len(found) else ""
    if not found:
        more = " SPT found none in this project"
    if not whole:
        more += ". It did not look into all folders, because that takes too long here"
    at = ui.choose([*rows, ("o", "Type the path of another one", "")], lambda: say(f"WHICH PROGRAM?{more}", "bold"))
    if at is None:
        return
    if at < len(found):
        path = found[at]
    else:
        typed = ask("The program: ")
        if not typed:
            return
        path = Path(os.path.expanduser(typed)).resolve()
    if not os.path.isfile(path):
        say(f"{path} is no file", "bad")
        ask("Enter goes back ")
        return
    if not page(project, kind, {"program": str(path)}):
        programs(project, kind)   # Back from there is another choice.
