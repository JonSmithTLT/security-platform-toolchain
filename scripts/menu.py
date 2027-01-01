#!/usr/bin/env -S python3.12 -I -B
"""The menu of SPT, for a person: `spt` without anything after it, in a terminal and from any folder.

It starts the jobs of a project (scripts/project_menu.py), opens guides, checks and repairs SPT, and replaces its Ghidra. Whatever it does, SPT works out the folders,
ports, names and tokens itself. scripts/check_up.py has the checks and the repairs.
"""

import contextlib
import os
import re
import shlex
import signal
import sys
import textwrap
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ("scripts", "common", "mcp-servers")]
import allow_agents  # noqa: E402
import check_up  # noqa: E402
import first_run  # noqa: E402
import project_menu  # noqa: E402
import run_guard  # noqa: E402
import terminal_ui as ui  # noqa: E402

KEYS = "123456789abcdefg"
PACKAGES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz")
STOPPED = (KeyboardInterrupt, EOFError, first_run.Stopped)
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
AGAIN = 20   # The line over the menu is looked up again after so many seconds.
leaving = 0  # The signal after which nobody is there any more to choose anything.
repairing = False


def stop(number, _):
    """Ctrl+C goes back to the menu. After the other two, the menu ends, but first it finishes what must not stay half done."""
    global leaving
    if number != signal.SIGINT:
        leaving = number
    if leaving or repairing:
        ignore()   # At once, so that a second one cannot stop the way back.
    if number == signal.SIGHUP:
        ui.closed()
    raise project_menu.Leave if leaving else KeyboardInterrupt


def ignore():
    for number in SIGNALS:
        signal.signal(number, ui.closed if number == signal.SIGHUP else signal.SIG_IGN)


def listen():
    for number in SIGNALS:
        signal.signal(number, stop)


def say(text="", role=None):
    for number, line in enumerate(str(text).splitlines() or [""]):
        line = f"  {line}" if number == 0 or not line.strip() else f"    {line}"
        print(ui.paint(line, role) if role else line, flush=True)


def ask(question):
    """Ask, and return "" when the person goes back."""
    ui.forget_typed()
    try:
        return input(f"  {ui.paint(ui.sign('point'), 'accent', 'bold')} {ui.question(question, 4)}").strip()
    except STOPPED:
        print()
        return ""


def wait():
    ask("Enter goes back ")


# The state over the menu

class State:
    """Looks at SPT while the menu is there already, and again after a while."""

    def __init__(self):
        self.text, self.role, self.closed = "looking whether all is well", "dim", threading.Event()
        threading.Thread(target=self.watch, daemon=True).start()

    def watch(self):
        while True:
            self.look()
            if self.closed.wait(AGAIN):
                return

    def look(self):
        try:
            lines = list(check_up.look(whole=False))
        except Exception as exc:  # whatever it is, the menu goes on
            self.text, self.role = f"could not look: {type(exc).__name__}", "warn"
            return
        wrong = sum(line.role == "bad" for line in lines)
        if wrong:
            role, text = "bad", f"{ui.sign('bad')} {'something needs' if wrong == 1 else f'{wrong} things need'} a repair"
        elif any(line.code == "NO_IMAGES" for line in lines):
            role, text = "dim", "not set up yet"
        elif any(line.role == "warn" for line in lines):
            role, text = "warn", f"{ui.sign('warn')} it works, but look at \"Is everything OK?\""
        elif any(line.about in check_up.SERVICES for line in lines):
            role, text = "good", f"{ui.sign('good')} the servers and their clients work"
        else:
            role, text = "good", f"{ui.sign('good')} Docker works"
        self.role, self.text = role, text


def place():
    """The folder that you are in, short."""
    try:
        here = Path.cwd()
    except OSError:
        return "a folder that is gone"
    home = Path.home()
    return str(Path("~") / here.relative_to(home)) if here.is_relative_to(home) else str(here)


# The menu

def home_items():
    """What can be chosen now: [(title, note, what it does)] and the headings between."""
    if first_run.docker_problem():
        # Without Docker nobody can say what is here.
        return [("Is everything OK?", "says what Docker needs", everything_ok), ("Set up SPT", "once Docker works", check_up.first_run_again)]
    here = {name for name in first_run.testing_pack.IMAGES if first_run.image_id(first_run.tag(name))}
    if not here:
        return [("Set up SPT", "asks what you want to do", check_up.first_run_again),
                ("Is everything OK?", "checks this machine", everything_ok)]
    jobs = [job for job, (_, names, _) in first_run.JOBS.items() if here.issuperset(names)]
    items = [*project_menu.items(jobs), "SPT itself", ("What else SPT can do", "the guide of each job, with examples", lambda: guides(jobs)), ("Is everything OK?", "checks, and repairs what is not", everything_ok)]
    if "ghidra-reader" in here:
        items.append(("Connect your Ghidra Server", "for agents, or change its login", connect_ghidra))
        items.append(("Replace Ghidra", "with a zip that you have, or back", replace_ghidra))
    if here & {"native-rocky8", "qa-native", "scanners", "ghidra-reader", "frontend-node-toolchain"}:
        items.append(("Agents may start jobs", "take it back, or change the folder", agents) if run_guard.allowed() else
                     ("Let agents start jobs", "Claude Code and Codex, without a question each time", agents))
    items.append(("Add a job, or set up again", f"{len(jobs)} of {len(first_run.JOBS)} jobs are here", check_up.first_run_again))
    return items


def menu():
    with ui.Progress("Look for a change that was cut off") if ui.styled() and any(check_up.unfinished().glob("*.json")) else contextlib.nullcontext():
        cut = check_up.finish()
    state = State()
    while True:
        items, keys = home_items(), iter(KEYS)
        shown = [item if isinstance(item, str) else (next(keys), item[0], item[1]) for item in items]

        def above():
            print(f"  {ui.paint('SPT', 'accent', 'bold')}   {ui.paint(place(), 'dim')}   {ui.paint(state.text, state.role)}")
            if cut:
                print()
            for role, text in cut:
                show(check_up.Line(role, text))
        try:
            chosen = ui.choose(shown, above, "q quit", lambda: state.text)
        finally:
            state.closed.set()
        if chosen is None or leaving:
            return 128 + leaving if leaving else 0
        try:
            # The others would make an empty folder where a drive is missing.
            (everything_ok if check_up.folder_away() else items[chosen][2])()
        except STOPPED:
            print()
        except Exception as exc:  # Nothing that goes wrong in one part may end the menu.
            say(f"{ui.sign('bad')} {exc or type(exc).__name__}", "bad")
            wait()
        if leaving:
            return 128 + leaving
        cut, state = [], State()


def guides(jobs):
    while True:
        chosen = ui.choose([(key, first_run.JOBS[job][0], "") for key, job in zip(KEYS, jobs)], lambda: say("WHAT ELSE SPT CAN DO", "bold"))
        if chosen is None:
            return
        open_job(jobs[chosen])


def open_job(job):
    try:
        first_run.open_job(job)
    except first_run.Stopped:
        return
    if job == "search" and not first_run.server_settings() and ask("Set up the servers for Claude Code and Codex now? [y/N]: ").lower() in ("y", "yes"):
        check_up.first_run_again("--for", "search")


# Is everything OK?

def show(line):
    # In the second screen a long line would be cut off.
    room, lines = max(ui.width() - 6, 20), line.text.splitlines()
    parts = []
    for number, text in enumerate(lines):
        indent = "  " * bool(number)
        # A line to copy stays whole.
        parts += [text] if text.startswith("    ") else textwrap.wrap(text, room, initial_indent=indent, subsequent_indent=indent,
                                                                     break_long_words=False, break_on_hyphens=False)
    for number, part in enumerate(parts):
        print(f"  {ui.paint(ui.sign(line.role), line.role)} {part}" if not number else f"    {part}", flush=True)


def checked():
    """Run the check, with each line as soon as it is known."""
    lines, going = [], iter(check_up.look())
    while True:
        with ui.Progress("Looking") if ui.styled() else contextlib.nullcontext():
            line = next(going, None)
        if line is None:
            return lines
        lines.append(line)
        show(line)


def everything_ok():
    ui.heading("IS EVERYTHING OK?")
    lines, said = checked(), None
    while True:
        wrong = [line for line in lines if line.role in ("bad", "warn")]
        offers = check_up.offers(lines)
        if "connect" in offers:
            offers["connect"] = offers.pop("connect")   # A wish, so it comes after what is broken.
        if "stop" in offers:
            offers.pop("servers", None)   # They cannot start while others have their ports.
        items = [] if wrong else [("m", "Back to the menu", "", None)]
        items += [(KEYS[number], repair.title, repair.does, lambda repair=repair: repaired(repair, lines))
                 for number, repair in enumerate(offers.values())]
        items.append(("s", "Show how it is connected", "", connected))
        items.append(("a", "Look again", "", again))
        if wrong:
            items.append(("w", "Write a report to send to someone", "no tokens or passwords in it", lambda: report(lines, said[1] if said else "")))

        def above():
            title = "ALL IS WELL" if not wrong else "IS EVERYTHING OK?"
            print(ui.paint(f"  {title}", "bold"))
            print()
            for line in lines:
                show(line)
            if said:
                print()
                show(check_up.Line(*said))
        chosen = ui.choose([item[:3] for item in items], above)
        if chosen is None or not items[chosen][3]:
            return
        if result := items[chosen][3]():
            lines, said = result
        if leaving:
            return


def again():
    ui.heading("LOOKING AGAIN")
    return checked(), None


ENDED = {"connect": "CONNECTED"}
SESSIONS = {"clients": "Start a new session of Claude Code or Codex. One that is open keeps its old entries.",
            "port": "Sessions of Claude Code and Codex that are open find the new port by themselves."}
SESSIONS |= {"use": SESSIONS["clients"], "stop": SESSIONS["clients"]}


def repaired(repair, before):
    """Repair, look again, and put everything back when it did not help. Return the lines, and how it ended as (role, text)."""
    if repair.key == "replace":
        replace_ghidra()
        return again()
    ui.heading(repair.title.upper())
    try:
        # The menu did that when it opened, if it could. Docker can be there only since then.
        if check_up.settle(check_up.Failed):
            return again()   # So this repair may not be needed any more.
    except check_up.Failed as why:
        said = "warn", f"{why} Nothing has changed."
        show(check_up.Line(*said))
        return before, said
    with check_up.Kept(repair) as kept:
        return tried(repair, kept, before)


def tried(repair, kept, before):
    global repairing
    lines, told, failed = before, None, None
    repair.replace = replace_ghidra
    repairing = True
    try:
        try:
            told = repair.run()
            print()
            lines = checked()
            if not check_up.better(before, lines, repair):
                failed = told or "It is no better after it."
        except STOPPED:
            raise
        except Exception as exc:
            failed = str(exc) or type(exc).__name__
        if failed is not None:
            ignore()   # What follows must run to its end.
    except STOPPED:
        ignore()
        failed = "You stopped it."
    finally:
        repairing = False
    if failed is None:
        return well(repair, kept, lines, told)
    try:
        with ui.Progress("Put back what was there") as work:
            left = kept.back()
        work.result(not left)
    finally:
        if not leaving:
            listen()
    said = "bad", f"NOT REPAIRED. {failed}\n" + ("What was there before is back." if not left else "Not all could be put back:\n" + "\n".join(left)) + (
        f"\n{repair.stays}" if repair.stays else "")
    if repair.key in ("connect", "login") and failed == check_up.ABOVE and not left and not repair.stays:
        said = "warn", "Nothing has changed."   # The form said why, or the person left it.
    show(check_up.Line(*said))
    if leaving:
        return lines, said
    print()
    try:
        # Not the lines of before: what the repair had done until then can be all that was missing.
        lines = checked()
        if not left and not any(line.role == "bad" for line in lines) and any(line.role == "bad" for line in before):
            said = "good", f"{failed} But all works now, so nothing is left to repair."
        return lines, said
    except STOPPED:
        return lines, said


def well(repair, kept, lines, told):
    """How a repair ended that made something better."""
    missed = [line.client for line in lines if line.client and line.role == "bad"] if repair.key == "clients" else []
    if missed:
        # The other client is repaired. This one can have lost an entry without getting its new one.
        names = " and ".join(check_up.clients.TITLES[one["client"]] for one in missed)
        left = kept.back([one["file"] for one in missed])
        said = "warn", f"REPAIRED, except {names}, which has its old entries back.\n{told or ''}" + "".join(f"\n{one}" for one in left)
        show(check_up.Line(*said))
        return checked(), said
    left = sum(line.role == "bad" for line in lines)
    said = "warn" if left else "good", "\n".join(filter(None, (
        ENDED.get(repair.key, "REPAIRED") + (f", but {'one more thing needs' if left == 1 else f'{left} more things need'} a repair" if left else ""),
        SESSIONS.get(repair.key.partition("-")[0]))))
    print()
    show(check_up.Line(*said))
    return lines, said


def connect_ghidra():
    home = first_run.servers_home()
    if not (home / ".env").is_file():
        say("First set up the servers for Claude Code and Codex. That asks for your Ghidra Server too.")
        if ask("Do it now? [Y/n]: ").lower() not in ("n", "no"):
            check_up.first_run_again("--for", "search")
        return
    there = "ghidra" in check_up.settings(home).get("COMPOSE_PROFILES", "")
    repair = check_up.login_again(home, connect=not there)
    if there:
        repair.title = "Change the Ghidra Server or its login"
    repaired(repair, list(check_up.look(whole=False)))
    if not leaving:
        wait()


def agents():
    """Let agents start jobs without a question, or take that back."""
    ask_here = lambda question: input(ui.question(question, 0)).strip()   # noqa: E731
    if now := run_guard.allowed():
        ui.heading("JOBS FROM AGENTS")
        say(f"Agents may start jobs in the projects of {now['folder'] or 'no folder, because the note about it is damaged'}.")
        chosen = ask_here("  b to take it back, c to change the folder, or Enter to leave it: ").lower()
        if chosen == "b":
            allow_agents.off()
            show(check_up.Line("good", "Agents have to ask you again, from their next session on."))
        if chosen != "c":
            return wait() if chosen else None
    allow_agents.on(ask=ask_here)
    wait()


def connected():
    ui.heading("HOW IT IS CONNECTED")
    print("\n".join(check_up.connected()))
    print()
    ask("Enter goes back ")


def report(lines, tried):
    path = check_up.report(lines, tried)
    ui.heading("WRITTEN")
    show(check_up.Line("good", str(path)))
    say("It has the check, the versions, and the last messages of the servers, which can name your folders and programs.\n"
        "Tokens and passwords are taken out. Read it before you send it.")
    print()
    ask("Enter goes back ")


# Ghidra

def packages():
    """The Ghidra packages in the usual places."""
    places = [Path.cwd(), Path.home() / "Downloads", Path.home(), first_run.FOLDER, first_run.FOLDER.parent]
    if first_run.wsl():
        with contextlib.suppress(OSError):
            places += sorted(Path("/mnt/c/Users").glob("*/Downloads"))
    found = {}
    for folder in places:
        with contextlib.suppress(OSError):
            for path in sorted(folder.iterdir()):
                if re.match(r"ghidra", path.name, re.IGNORECASE) and path.name.lower().endswith(PACKAGES) and path.is_file():
                    found.setdefault(path.resolve(), path)
    return list(found.values())[:7]


@contextlib.contextmanager
def completing():
    """Let Tab complete a path."""
    try:
        import readline
    except ImportError:
        yield
        return

    def complete(text, number):
        folder, _, start = text.rpartition("/")
        base = Path(folder + "/" if folder or text.startswith("/") else ".").expanduser()
        try:
            names = sorted(name + ("/" if (base / name).is_dir() else "") for name in os.listdir(base) if name.startswith(start))
        except OSError:
            return None
        names = [name for name in names if name.endswith("/") or name.lower().endswith(PACKAGES)]
        return (f"{folder}/" if folder or text.startswith("/") else "") + names[number] if number < len(names) else None
    former, marks = readline.get_completer(), readline.get_completer_delims()
    readline.set_completer(complete)
    readline.set_completer_delims("\n")
    readline.parse_and_bind("tab: complete")
    try:
        yield
    finally:
        readline.set_completer(former)
        readline.set_completer_delims(marks)


def replace_ghidra():
    import replace_ghidra as ghidra
    while True:
        now, former, found = ghidra.ghidra_in(ghidra.USED), ghidra.before(), packages()
        items = [(KEYS[number], short(path), "", path) for number, path in enumerate(found)]
        items.append(("t", "Type the path of a zip", "Tab completes it", None))
        if former:
            items.append(("b", f"Go back to Ghidra {former['ghidra']}", "the one before this", "back"))

        def above():
            print(ui.paint("  REPLACE GHIDRA", "bold"))
            print()
            print(f"  SPT uses Ghidra {now}{'' if check_up.replaced() else ', from SPT'}. " + (
                "Which one do you want?" if found else "No other one was found in your folders."))
            print(ui.paint("  SPT tries it first, and asks again before it changes anything.", "dim"))
        chosen = ui.choose([item[:3] for item in items], above)
        if chosen is None:
            return
        picked = items[chosen][3]
        if picked is None:
            with completing():
                typed = ask("Path: ")
            if not typed:
                continue
            words = [typed]
            with contextlib.suppress(ValueError):   # Pasted with quotes, or dragged into the terminal.
                words = shlex.split(typed)
            picked = Path(typed if Path(typed).expanduser().exists() or len(words) != 1 else words[0]).expanduser()
        # Its own process, so that Ctrl+C ends it with its own cleanup.
        check_up.run_and_wait([sys.executable, "-I", "-B", str(ROOT / "scripts/replace_ghidra.py"), *(["--back"] if picked == "back" else [str(picked.absolute())])])
        wait()


def short(path):
    home = Path.home()
    return str(Path("~") / path.relative_to(home)) if path.is_relative_to(home) else str(path)


def main():
    listen()
    try:
        return menu()
    except STOPPED:
        print()
        return 128 + (leaving or signal.SIGINT)


if __name__ == "__main__":
    raise SystemExit(main())
