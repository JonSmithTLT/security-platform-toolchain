#!/usr/bin/env -S python3.12 -I -B
"""Let Claude Code and Codex start `spt run` without asking you each time, and nothing else, and tell them that SPT is here: `spt allow-agents`.

It shows what it writes for them and asks first. --off takes it back.
"""

import argparse
import contextlib
import json
import os
import re
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ("scripts", "common", "commands", "mcp-servers")]
import answer  # noqa: E402
import clients  # noqa: E402
import first_run  # noqa: E402
import run_guard  # noqa: E402
import spt_version  # noqa: E402
import terminal_ui as ui  # noqa: E402

FORM = "spt.allowed-agents/1"
GUIDE = "docs/tasks/agents-allowed.md"
# In the folder of each client: its settings, and then what it reads at the start of each session. Of two, Codex takes the first that has a text.
FILES = {"claude": ("settings.json", "rules/spt.md"), "codex": ("rules/spt.rules", "AGENTS.override.md", "AGENTS.md")}
RULE, OUTSIDE = "Bash(spt run *)", "spt run *"
MARK = "# SPT wrote this file. `spt allow-agents --off` removes it."
# Without the second line, Codex takes every program of this name for SPT, also ./spt in a project.
RULES = (f'{MARK}\nprefix_rule(pattern = ["spt", "run"], decision = "allow", justification = "SPT itself looks at what an agent may start")\n'
         f'host_executable(name = "spt", paths = {json.dumps([str(spt_version.COMMAND.with_name("spt")), str(ROOT / "scripts/spt")])})\n')
# Without it, an agent does not know that SPT has what it misses on this machine.
NOTE = ("SPT is installed, and `spt` is on PATH. If a command is not found on this machine, such as npm, node or cmake, put `spt run` in front of it: "
        "`spt run npm test`, `spt run ./check.sh`. `spt --help` has the rest.")
# A later version has to find these two marks too, so they stay as they are.
START, END = "<!-- SPT wrote these lines. `spt allow-agents --off` removes them. -->", "<!-- The end of SPT's lines -->"
LINES = f"{START}\n{NOTE}\n{END}\n"
# From mark to mark, also if somebody changed what is between them. Without the second mark, only what SPT itself wrote.
WRITTEN = re.compile(rf"(?:\r\n(?={re.escape(START)}\r)|\n)?{re.escape(START)}\r?\n(?:(?:(?!{re.escape(START)}).)*?{re.escape(END)}|{re.escape(NOTE)})?(?:\r?\n)?", re.DOTALL)
Problem = spt_version.Problem


def found_clients():
    """{client: (its settings file, [what it can read at the start of a session])} for those that are on this machine."""
    told, found = clients.kept(first_run.servers_home()), {}
    for name in clients.TITLES:
        with contextlib.suppress(clients.Failure, OSError):
            place = clients.find(name, told.get(name))
            if place.choice == "command":
                clients.look(place)   # A wrapper can have a settings folder of its own.
            if place.program or place.folder.is_dir():
                file, *notes = (Path(os.path.realpath(place.folder / one)) for one in FILES[name])
                found[name] = file, notes
    return found


def recorded():
    """What a person allowed, with each file where it is now: somebody can have moved one since, and left a link to it."""
    if found := run_guard.allowed():
        for about in found["clients"].values():
            about.update({key: os.path.realpath(about[key]) for key in ("file", "note") if about.get(key)})
    return found


def read(file):
    """Its text to the letter: with its own ends of lines, and with what is not UTF-8."""
    try:
        return file.read_bytes().decode("utf-8", "surrogateescape")
    except FileNotFoundError:
        return None


def settings(file, text):
    try:
        found = json.loads(text or "{}")
        if isinstance(found, dict) and all(isinstance(found.get(name, {}), dict) for name in ("permissions", "sandbox")) and \
                isinstance(found.get("permissions", {}).get("allow", []), list) and isinstance(found.get("sandbox", {}).get("excludedCommands", []), list):
            return found
    except ValueError:
        pass
    raise Problem(f'{file} is not in the form that SPT knows, so it stays as it is. Repair it, and start this again. '
                  f'To take the permission back by hand, remove "{RULE}" from permissions.allow and "{OUTSIDE}" from sandbox.excludedCommands.')


def shown(text, found):
    """The settings as text, indented as they were."""
    line = next((line for line in (text or "").splitlines()[1:] if line.strip()), "  x")
    return json.dumps(found, indent=line[:len(line) - len(line.lstrip())] or 2, ensure_ascii=False) + ("\n" if text is None or text.endswith("\n") else "")


def has_line(file, text):
    found = settings(file, text)
    return RULE in found.get("permissions", {}).get("allow", []) or OUTSIDE in found.get("sandbox", {}).get("excludedCommands", [])


def with_line(name, file, text):
    """What the file of a client is with the line."""
    if name == "codex":
        if text is not None and not text.startswith(MARK):
            raise Problem(f"{file} is not from SPT, so it stays. Move it to another name, and start this again.")
        return RULES
    found = settings(file, text)
    for part, key, line in (("permissions", "allow", RULE), ("sandbox", "excludedCommands", OUTSIDE)):
        kept = found.setdefault(part, {}).setdefault(key, [])
        if line not in kept:
            kept.append(line)
    return shown(text, found)


def without_line(name, file, text, before):
    """What it is without the line. If nobody changed it since, that is exactly what was there."""
    if text is None or name == "claude" and not has_line(file, text):
        return text
    if name == "codex":
        return None if text.startswith(MARK) else text
    if text == with_line(name, file, before):
        return before
    found, had = settings(file, text), settings(file, before)
    for part, key, line in (("permissions", "allow", RULE), ("sandbox", "excludedCommands", OUTSIDE)):
        if line in had.get(part, {}).get(key, []):
            continue
        kept = found.get(part, {}).get(key, [])
        if line in kept:
            kept.remove(line)
        for holder, name_of in ((found.get(part, {}), key), (found, part)):
            if name_of in holder and not holder[name_of] and name_of not in (had if holder is found else had.get(part, {})):
                del holder[name_of]
    return shown(text, found)


def with_note(text):
    """What an agent reads at its start, with SPT's note below all that is there. A file that SPT makes begins with it."""
    before = without_note(text)
    return LINES if before is None else f"{before}\n{LINES}"


def without_note(text):
    """What it is without the note, and None for a file that SPT made or that is not there."""
    if text is None:
        return None

    def between(found):
        # Somebody wrote on below it, and the last line above it has no end of its own.
        return "\n" if found.start() and text[found.start() - 1] != "\n" and found.end() < len(text) else ""
    left = WRITTEN.sub(between, text)
    return None if not left and text.startswith(START) else left


def seen(file):
    """Its text for an agent, which can't read either what the person can't."""
    with contextlib.suppress(OSError):
        return read(file) or ""
    return ""


def read_first(files, text_of=seen):
    """The one that a client reads now."""
    return next((file for file in files if text_of(file).strip()), files[-1])


def with_notes(found, here):
    """The files that have the note now. The record of the permission also knows those that a client read before."""
    files = [file for _, notes in here.values() for file in notes] + [Path(about["note"]) for about in (found["clients"] if found else {}).values() if about.get("note")]
    return [file for file in dict.fromkeys(files) if START in seen(file)]


def places(here, before):
    """Where the note goes, {client: file}, and where it goes away. A file with nothing but the note counts as empty: Codex would read only that, and not what the person wrote in the other one."""
    told = {name: read_first(notes, lambda file: without_note(seen(file)) or "") for name, (_, notes) in here.items()}
    return told, [file for file in with_notes({"clients": {name: about for name, about in before["clients"].items() if name in here}}, here) if file not in told.values()]


def put(file, text):
    if text is None:
        file.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            file.parent.rmdir() if file.name in ("spt.rules", "spt.md") else None   # Only if nothing else is in it.
        return
    mode = file.stat().st_mode & 0o777 if file.exists() else 0o600
    spt_version.write(file, text)
    file.chmod(mode)


def good_folder(value):
    """A folder that has projects, and not the whole home folder of somebody."""
    folder = Path(os.path.realpath(Path(value).expanduser()))
    if not folder.is_dir():
        raise Problem(f"There is no folder {folder}.")
    if run_guard.home().is_relative_to(folder):
        raise Problem(f"{folder} has your own settings and keys in it. Name the folder in it that has your projects.")
    return folder


def with_lines(found, here):
    """{client: its settings file, and what was there before} for those with SPT's lines now. A lost or damaged record names none, and the lines still count for the client."""
    known = {name: {"file": str(file), "before": None} for name, (file, _) in here.items()} | (found["clients"] if found else {})

    def has(name):
        try:
            text = read(Path(known[name]["file"])) or ""
        except OSError:
            return not (found and found["clients"]) or name in found["clients"]   # So --off names it, and doesn't say that all is gone.
        return RULE in text or OUTSIDE in text or text.startswith(MARK)
    return {name: about for name, about in known.items() if has(name)}


def state():
    """What is allowed now, for a program."""
    found, here = recorded(), found_clients()
    return {"allowed": bool(found and found["folder"]), "folder": found and found["folder"], "clients": {name: about["file"] for name, about in with_lines(found, here).items()},
            "notes": {name: str(file) for name, (_, notes) in here.items() if START in seen(file := read_first(notes))},
            "images": sorted(name for name in found["images"].values() if name) if found else []}


def person():
    """Whether a person sees the question and answers it. An agent can have a terminal too, in the setup and in the menu."""
    return run_guard.person() and sys.stdout.isatty()


def planned(here, before):
    """What to write: {client: (its settings file, what that is with the lines)}, what the record has of each client, and what becomes of a file that a client no longer reads.
    And then where the note goes, and where it goes away."""
    new, kept, left, (told, gone) = {}, dict(before["clients"]), {}, places(here, before)
    for name, (file, _) in here.items():
        text = read(file)
        if name in kept and kept[name]["file"] != str(file):
            # A client has one line, where it looks now. In a file that the record no longer names, --off would leave it, without the guard.
            old = Path(kept[name]["file"])
            left[name] = old, without_line(name, old, read(old), kept.pop(name)["before"])
        # To go back to, and so always without the line: without the guard it would let an agent start anything. A lost record can't say who wrote it.
        was = without_line(name, file, text, kept[name]["before"]) if name in kept else text if name == "claude" and not has_line(file, text) else without_line(name, file, text, None)
        new[name] = (file, with_line(name, file, text))
        kept[name] = {"file": str(file), "before": was, "note": str(told[name])}
    return new, kept, left, told, gone


def on(folder=None, ask=first_run.ask):
    """Ask, and write the lines. Gives back whether it is allowed now."""
    if not person():
        raise Problem("Only a person can allow this, in a terminal: spt allow-agents")
    here, before = found_clients(), recorded() or {"folder": None, "images": {}, "docker": {}, "clients": {}}
    if not here:
        raise Problem("Neither Claude Code nor Codex is on this machine.")
    proposed = folder or before["folder"] or first_run.server_settings().get("SPT_PROJECTS")
    folder = good_folder(folder) if folder else Path(first_run.choose_folder("Which folder has the projects that agents may work on?", proposed, good_folder, skip=False))
    new, _, left, told, gone = planned(here, before)
    ui.heading("JOBS FROM AGENTS")
    say("  Agents can then build, test, scan, fuzz and export without a question to you. This is what SPT looks at each time:\n"
        f"    - only projects in {folder}, and no file outside of them\n"
        "    - each job runs in a container without a network. Nothing of a project is started on this machine\n"
        "    - a project's own image only after you said yes to it\n"
        "  Everything else of SPT still asks, such as an upgrade.")
    say()
    for name, (file, _) in new.items():
        say(f"  {clients.TITLES[name]}   {file}")
        for line in ([f'permissions.allow: "{RULE}"', f'sandbox.excludedCommands: "{OUTSIDE}"   because Docker does not work in its sandbox'] if name == "claude" else RULES.splitlines()[1:]):
            say(f"      {line}")
        if name in left:
            say(f"      Here it goes away, because {clients.TITLES[name]} reads another file now: {left[name][0]}")
    say()
    show_note(told, gone)
    if ROOT.is_relative_to(folder):
        say()
        ui.note("warn", f"SPT itself is in that folder: {ROOT}. An agent that you start there, or in a folder above it, can change SPT, and with it this guard.")
    if (pack := run_guard.pack()) and pack.is_relative_to(folder):
        say()
        ui.note("warn", f"Your SPT pack is in that folder: {pack}. So a job of an agent never loads an image from it.")
    say()
    if ask("Write this? [y/N]: ").lower() not in ("y", "yes"):
        say("  Nothing was changed.")
        return False
    before = recorded() or before   # The question can wait for hours, and the files and the record can change meanwhile.
    new, kept, left, told, gone = planned(here, before)
    docker = {name: value for name, value in os.environ.items() if run_guard.OF_DOCKER.fullmatch(name)}
    # First what guards, and then what lets them in.
    for file, text in left.values():
        if read(file) != text:
            put(file, text)
    run_guard.write({**before, "folder": str(folder), "docker": docker, "clients": kept}, spt_version)
    for file, text in new.values():
        put(file, text)
    tell(told, gone)
    ui.note("good", "Agents may start `spt run` now, from their next session on. To take it back: spt allow-agents --off")
    return True


def show_note(told, gone=()):
    say("  So that an agent knows about SPT, it gets this note at the start of each session, in any folder:")
    for line in textwrap.wrap(NOTE, max(ui.width() - 8, 20), break_long_words=False, break_on_hyphens=False):
        say(f"      {line}")
    for name, file in told.items():
        say(f"  {clients.TITLES[name]:<11}   {file}{', below what is in it' if (without_note(seen(file)) or '').strip() else ''}")
    for file in gone:
        say(f"      Here it goes away, because nobody reads this file then: {file}")


def tell(told, gone=()):
    """Write the note, take it out of what nobody reads, and give back who gets it. A file that can't be changed takes nothing from the permission."""
    done = []
    for name, file in told.items():
        try:
            put(file, with_note(read(file)))
            done.append(name)
        except OSError as error:
            ui.note("warn", f"{clients.TITLES[name]} doesn't get the note, because {file} can't be changed: {error.strerror}")
    for file in gone:
        try:
            put(file, without_note(read(file)))
        except OSError as error:
            ui.note("warn", f"The note stays in {file}, because it can't be changed: {error.strerror}")
    return done


def unasked():
    """The record of the permission, as long as nobody was asked for the note."""
    found = recorded()
    return found if found and found["folder"] and not any("note" in about for about in found["clients"].values()) else None


def offer_note(ask=first_run.ask):
    """Ask for the note alone, once. Who allowed agents to start jobs in a version without the note has never seen it."""
    if not person() or not (found := unasked()):
        return
    here = {name: about for name, about in found_clients().items() if name in found["clients"]}
    if not here:
        return
    ui.heading("TELL AGENTS ABOUT SPT")
    say("  Agents may start `spt run` already. Now it also runs a command of their own, such as npm test, in SPT's image.")
    show_note(*places(here, found))
    say()
    ui.forget_typed()   # An upgrade takes minutes, and what somebody typed meanwhile is no answer.
    yes = ask("Write this? [y/N]: ").lower() in ("y", "yes")
    if not (found := unasked()):   # The question can wait for hours, and the permission can change meanwhile.
        return say("  Nothing was changed.")
    told, gone = places(here, found)
    run_guard.write({**found, "clients": {name: {**about, "note": str(told[name]) if yes and name in told else None} for name, about in found["clients"].items()}}, spt_version)
    if not yes:
        say("  Nothing was changed. For later: spt allow-agents")
    elif tell(told, gone):
        ui.note("good", "They know about it from their next session on.")


def each(*works):
    """Do each (names, take), and then name what failed. One file that can't be changed keeps the others from nothing."""
    failed = []
    for names, take in works:
        for name in names:
            try:
                take(name)
            except (Problem, OSError) as error:
                failed.append(str(error))
    if failed:
        raise Problem("\n".join(failed))


def take_note_out():
    """For a version of SPT that can't do what the note says. Whoever had it is asked again after the next move."""
    here, found = found_clients(), recorded()
    files = with_notes(found, here)
    # The record first. After a power cut between the files, a move up then asks again.
    if found and any(about.get("note") for about in found["clients"].values()):
        run_guard.write({**found, "clients": {name: {key: value for key, value in about.items() if key != "note"} for name, about in found["clients"].items()}}, spt_version)

    def take(file):
        put(file, without_note(read(file)))
        spt_version.say(f"  Agents no longer get the note about SPT, because the earlier version can't do what it says: {file}")
    each((files, take))


def off():
    """Take the lines and the note for agents back, and then the record of it."""
    found, here = recorded(), found_clients()
    lines, notes, changed = with_lines(found, here), with_notes(found, here), []

    def take(name):
        file = Path(lines[name]["file"])
        if (text := read(file)) != (new := without_line(name, file, text, lines[name]["before"])):
            put(file, new)
            changed.append(file)
    each((lines, take), (notes, lambda file: put(file, without_note(read(file)))))
    if found:
        run_guard.note().unlink()
    return bool(found or changed or notes)


def say(text=""):
    print(text, flush=True)


def main(argv=None):
    parser = answer.parser(argv, prog="spt allow-agents", description="Let Claude Code and Codex start `spt run` without asking you each time, and nothing else, and tell them that SPT is here. It shows what it writes for them, and asks first.",
                           allow_abbrev=False, guide=GUIDE,
                           calls=[("spt allow-agents", "Allow it, after a look at what is written"), ("spt allow-agents --off", "Take it back"), ("spt allow-agents --json", "Only say what is allowed now")],
                           then="Start a new session of the agent, and tell it what to build or to fuzz.")
    parser.add_argument("--folder", metavar="FOLDER", help="the folder that has the projects (default: it asks, and proposes the one of the setup)")
    parser.add_argument("--off", action="store_true", help="agents have to ask again, and their settings are as they were")
    parser.add_argument("--json", action="store_true", help="only say what is allowed now, for a program, on standard output")
    parser.add_argument("--note", choices=("ask", "out"), help=argparse.SUPPRESS)   # For spt_version.py, after a move to this version and on the way back from it.
    args = parser.parse_args(argv)
    try:
        if args.note:
            take_note_out() if args.note == "out" else offer_note()
            return 0
        if args.json and not args.off:
            print(json.dumps(answer.found(FORM, state())))
            return 0
        if args.off:
            was = off()
            if args.json:
                print(json.dumps(answer.found(FORM, state())))
            else:
                ui.note("good", "Agents have to ask you again, from their next session on." if was else "Nothing was allowed, so nothing was changed.")
            return 0
        on(args.folder)
        return 0
    except first_run.Stopped:
        say("\n  Nothing was changed.")
        return 130
    except KeyboardInterrupt:
        print("\nStopped", file=sys.stderr)
        return 130
    except (Problem, first_run.Problem, clients.Failure, OSError) as problem:
        if args.json:
            print(json.dumps(answer.failed(FORM, "NOT_POSSIBLE", str(problem))))
        else:
            print(f"{ui.sign('bad', stream=sys.stderr)} {problem}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
