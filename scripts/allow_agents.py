#!/usr/bin/env -S python3.12 -I -B
"""Let Claude Code and Codex start `spt run` without asking you each time, and nothing else: `spt allow-agents`.

It shows what it writes into their settings and asks first. --off takes it back.
"""

import contextlib
import json
import os
import sys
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
RULE, OUTSIDE = "Bash(spt run *)", "spt run *"
MARK = "# SPT wrote this file. `spt allow-agents --off` removes it."
# Without the second line, Codex takes every program of this name for SPT, also ./spt in a project.
RULES = (f'{MARK}\nprefix_rule(pattern = ["spt", "run"], decision = "allow", justification = "SPT itself looks at what an agent may start")\n'
         f'host_executable(name = "spt", paths = {json.dumps([str(spt_version.COMMAND.with_name("spt")), str(ROOT / "scripts/spt")])})\n')
Problem = spt_version.Problem


def found_clients():
    """{client: its settings file} for those that are on this machine."""
    told, found = clients.kept(first_run.servers_home()), {}
    for name in clients.TITLES:
        with contextlib.suppress(clients.Failure, OSError):
            place = clients.find(name, told.get(name))
            if place.choice == "command":
                clients.look(place)   # A wrapper can have a settings folder of its own.
            if place.program or place.folder.is_dir():
                found[name] = Path(os.path.realpath(place.folder / ("settings.json" if name == "claude" else "rules/spt.rules")))
    return found


def read(file):
    try:
        return file.read_text(encoding="utf-8")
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
    raise Problem(f'{file} is not in the form that SPT knows, so it stays as it is. By hand: add "{RULE}" to permissions.allow, and "{OUTSIDE}" to sandbox.excludedCommands.')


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
    if text is None:
        return None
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


def put(file, text):
    if text is None:
        file.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            file.parent.rmdir() if file.name == "spt.rules" else None   # Only if nothing else is in it.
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


def with_lines(found):
    """{client: its settings file, and what was there before} for those with SPT's lines now. A lost or damaged note names none, and the lines still count for the client."""
    known = {name: {"file": str(file), "before": None} for name, file in found_clients().items()} | (found["clients"] if found else {})
    return {name: about for name, about in known.items() if (text := read(Path(about["file"]))) and (RULE in text or OUTSIDE in text or text.startswith(MARK))}


def state():
    """What is allowed now, for a program."""
    found = run_guard.allowed()
    return {"allowed": bool(found and found["folder"]), "folder": found and found["folder"], "clients": {name: about["file"] for name, about in with_lines(found).items()},
            "images": sorted(name for name in found["images"].values() if name) if found else []}


def person():
    """Whether a person sees the question and answers it. An agent can have a terminal too, in the setup and in the menu."""
    return run_guard.person() and sys.stdout.isatty()


def on(folder=None, ask=first_run.ask):
    """Ask, and write the lines. Gives back whether it is allowed now."""
    if not person():
        raise Problem("Only a person can allow this, in a terminal: spt allow-agents")
    here, before = found_clients(), run_guard.allowed() or {"folder": None, "images": {}, "docker": {}, "clients": {}}
    if not here:
        raise Problem("Neither Claude Code nor Codex is on this machine.")
    proposed = folder or before["folder"] or first_run.server_settings().get("SPT_PROJECTS")
    folder = good_folder(folder) if folder else Path(first_run.choose_folder("Which folder has the projects that agents may work on?", proposed, good_folder, skip=False))
    new, kept, left = {}, dict(before["clients"]), {}
    for name, file in here.items():
        text = read(file)
        if name in kept and kept[name]["file"] != str(file):
            # A client has one line, where it looks now. In a file that the note no longer names, --off would leave it, without the guard.
            old = Path(kept[name]["file"])
            left[name] = old, without_line(name, old, read(old), kept.pop(name)["before"])
        # To go back to, and so always without the line: without the guard it would let an agent start anything. A lost note can't say who wrote it.
        was = without_line(name, file, text, kept[name]["before"]) if name in kept else text if name == "claude" and not has_line(file, text) else without_line(name, file, text, None)
        new[name] = (file, with_line(name, file, text))
        kept[name] = {"file": str(file), "before": was}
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
    docker = {name: value for name, value in os.environ.items() if run_guard.OF_DOCKER.fullmatch(name)}
    # First what guards, and then what lets them in.
    for file, text in left.values():
        if read(file) != text:
            put(file, text)
    run_guard.write({**before, "folder": str(folder), "docker": docker, "clients": kept}, spt_version)
    for file, text in new.values():
        put(file, text)
    ui.note("good", "Agents may start `spt run` now, from their next session on. To take it back: spt allow-agents --off")
    return True


def off():
    """Take the lines back, and then the note."""
    found, changed = run_guard.allowed(), False
    for name, about in with_lines(found).items():
        file = Path(about["file"])
        if (text := read(file)) != (new := without_line(name, file, text, about["before"])):
            put(file, new)
            changed = True
    if found:
        run_guard.note().unlink()
    return bool(found) or changed


def say(text=""):
    print(text, flush=True)


def main(argv=None):
    parser = answer.parser(argv, prog="spt allow-agents", description="Let Claude Code and Codex start `spt run` without asking you each time, and nothing else. It shows what it writes into their settings, and asks first.",
                           allow_abbrev=False, guide=GUIDE,
                           calls=[("spt allow-agents", "Allow it, after a look at what is written"), ("spt allow-agents --off", "Take it back"), ("spt allow-agents --json", "Only say what is allowed now")],
                           then="Start a new session of the agent, and tell it what to build or to fuzz.")
    parser.add_argument("--folder", metavar="FOLDER", help="the folder that has the projects (default: it asks, and proposes the one of the setup)")
    parser.add_argument("--off", action="store_true", help="agents have to ask again, and their settings are as they were")
    parser.add_argument("--json", action="store_true", help="only say what is allowed now, for a program, on standard output")
    args = parser.parse_args(argv)
    try:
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
