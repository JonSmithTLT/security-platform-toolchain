"""Find the Claude Code and Codex that a person really starts, and the folder where each keeps its settings.

A machine can have several, and a program around one of them, a wrapper, can choose a settings folder of its own. So this
asks the command itself where its settings are, instead of taking the usual folder for granted."""

import errno
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import SimpleNamespace


TITLES = {"claude": "Claude Code", "codex": "Codex"}
# Both programs take their settings folder from a variable.
VARIABLES = {"claude": "CLAUDE_CONFIG_DIR", "codex": "CODEX_HOME"}
# An entry that is added to Claude Code and removed at once: it then names the file that it changed.
CHECK = "spt-setup-check"
KEPT = "clients.json"
# The settings files that a setup wrote into, for `spt servers`.
SET_UP = "set-up.json"
SECONDS = 60


class Failure(Exception):
    """A message for the person who runs the setup."""


def ask(program, *arguments, env=None):
    """Run a client's command. A wrapper that starts a session instead gets no input and must end."""
    try:
        return subprocess.run([program, *arguments], capture_output=True, text=True, errors="replace", env=env,
                              stdin=subprocess.DEVNULL, timeout=SECONDS)
    except subprocess.TimeoutExpired:
        raise Failure(f"{program} {' '.join(arguments[:2])} did not end within {SECONDS} seconds. It must pass its options on "
                      f"to the real program.") from None
    except OSError as exc:
        raise Failure(f"{program} could not be started: {exc.strerror}."
                      + (" A script needs a first line such as #!/bin/sh." if exc.errno == errno.ENOEXEC else "")) from None


def usual(client):
    return Path.home() / f".{client}"


def checked(client, choice):
    """A choice as it is kept: a settings folder, a program with its full path, or the name of a command."""
    try:
        path = Path(choice).expanduser()
    except RuntimeError:
        raise Failure(f"There is no home folder for {choice}.") from None
    if os.sep in choice or choice.startswith("~"):
        path = Path(os.path.abspath(path))   # Not resolve(): a link can choose what the program behind it does.
        if path.is_dir() or shutil.which(str(path)):
            return str(path)
        raise Failure(f"{path} is neither a program nor a folder, so it cannot be the {TITLES[client]} that you use.")
    if choice and shutil.which(choice):
        return choice
    raise Failure(f"There is no command {choice} on your PATH for {TITLES[client]}. An alias or a function of your shell does not "
                  "count: give the program that it starts, or the settings folder with its full path.")


def kept(home):
    """What an earlier setup was told, as {client: choice}."""
    try:
        found = json.loads((home / KEPT).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {name: value for name, value in found.items() if name in TITLES and isinstance(value, str)} if isinstance(found, dict) else {}


def set_up(home):
    """The settings files that got the servers, as {client: [file]}."""
    try:
        found = json.loads((home / SET_UP).read_text(encoding="utf-8"))
        return {name: [str(path) for path in found[name]] for name in TITLES if name in found}
    except (OSError, ValueError, TypeError, KeyError):
        return {}


def settings_file(place):
    """The file in which a client keeps its servers."""
    return place.file if place.client == "claude" else place.folder / "config.toml"


def known_files(*homes):
    """Every settings file of a client that the setups in these folders wrote into, or that the clients of this shell read,
    as [(client, file)]."""
    found = {(name, path) for home in homes for name, paths in set_up(home).items() for path in paths}
    for name in TITLES:
        try:
            found.add((name, str(settings_file(find(name)))))
        except (Failure, OSError):
            continue
    return sorted(found)


def servers_in(client, path):
    """The servers of the user in a settings file, as {name: entry}. ValueError if it cannot be read as such."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
        found = json.loads(text or "{}").get("mcpServers", {}) if client == "claude" else tomllib.loads(text).get("mcp_servers", {})
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError) as exc:
        raise ValueError(f"{path} cannot be read: {type(exc).__name__}") from None
    return found if isinstance(found, dict) else {}


def address(url):
    """An address to show, without what can be a secret in it."""
    return re.sub(r"[?#].*", "", re.sub(r"//[^/@]*@", "//", url), flags=re.DOTALL)


def connections(place, names):
    """The program and its arguments of each server that a client starts."""
    try:
        found = servers_in(place.client, settings_file(place))
    except ValueError as exc:
        raise Failure(str(exc)) from None
    return {name: (entry["command"], entry["args"]) for name in names
            if isinstance(entry := found.get(name), dict) and "command" in entry and isinstance(entry.get("args"), list)}


def others(client, used=None):
    """Commands that look like this client by their name, such as claude or team-claude, without the one that is used."""
    if os.name != "posix":
        return []
    home, found = Path.home(), {}
    if used:
        found[os.path.realpath(used)] = None
    name = re.compile(rf"(.*[-_.])?{client}([-_](?!.*sandbox).*)?")
    for folder in dict.fromkeys([*os.get_exec_path(), str(home / ".local/bin"), str(home / "bin"), str(home / ".claude/local"),
                                 "/usr/local/bin"]):
        try:
            names = sorted(entry for entry in os.listdir(folder or ".") if name.fullmatch(entry))
        except OSError:
            continue
        for entry in names:
            path = os.path.join(os.path.abspath(folder), entry)
            if os.path.isfile(path) and os.access(path, os.X_OK):
                found.setdefault(os.path.realpath(path), path)
    return [path for path in found.values() if path]


def find(client, choice=None):
    """The program, its environment, its settings folder, and whether the program itself named that folder.

    program is None when there is none. For Claude Code, file is where it keeps its servers."""
    variable, env = VARIABLES[client], dict(os.environ)
    folder = Path(choice) if choice and os.sep in choice and Path(choice).is_dir() else None
    program = shutil.which(client if folder else choice or client)
    if choice and not folder and not program:
        raise Failure(f"{choice}, which an earlier setup was told to use, is not here any more. Name another with --{client}.")
    if folder and folder.resolve() == usual(client).resolve():
        # Claude Code keeps its servers in another file when the variable names the usual folder. So the variable goes,
        # unless this shell already works like that.
        if env.get(variable) and Path(env[variable]).resolve() != folder.resolve():
            del env[variable]
    elif folder:
        env[variable] = str(folder)
    named = env.get(variable)
    place = SimpleNamespace(client=client, program=program, env=env, folder=Path(named) if named else usual(client), choice="folder" if folder else choice and "command",
                            sure=False, wrong=False)
    if client == "claude":
        # Claude Code still prefers the file of its older versions where there is one.
        older = place.folder / ".config.json"
        place.file = older if older.exists() else (place.folder if named else Path.home()) / ".claude.json"
    return place


def look(place):
    """Ask the program where its settings are, and correct the place."""
    if not place.program:
        return
    place.wrong = True   # Until the program has answered.
    told = (claude_file if place.client == "claude" else codex_folder)(place)
    if not told and place.choice == "command":
        raise Failure(f"{place.program} did not say where it keeps its settings. Name that folder: --{place.client} FOLDER")
    place.wrong = False
    if not told:
        return
    if place.client == "claude":
        same, folder = os.path.realpath(told) == os.path.realpath(place.file), place.folder
        if not same:
            folder = claude_folder(told)
    else:
        same, folder = os.path.realpath(told) == os.path.realpath(place.folder), told
    if not same and place.choice == "folder":
        place.wrong = True
        raise Failure(f"{place.program} keeps its settings in {folder}, also when it is told to use {place.folder}. Name the "
                      f"command that uses {place.folder} with --{place.client}, or choose {folder}.")
    place.sure = True
    if not same:
        place.folder = folder
        if place.client == "claude":
            place.file = told


def claude_file(place):
    """The file in which this Claude Code keeps the servers of the user. Nothing else in it changes."""
    remove = ("mcp", "remove", "--scope", "user", CHECK)
    added = removed = None
    try:
        added = ask(place.program, "mcp", "add", "--scope", "user", "--transport", "http", CHECK, "http://127.0.0.1:9/mcp",
                    env=place.env)
    finally:
        try:
            # Also after a stop, and when an entry of an earlier setup is still there.
            removed = ask(place.program, *remove, env=place.env)
        except Failure:
            if not added:
                raise
    if removed is None or removed.returncode:
        if added.returncode and place.choice == "folder":
            return None   # A rule of a company can refuse this entry and allow SPT's own.
        if added.returncode:
            raise Failure(f"{place.program} did not add a server: {added.stderr.strip() or added.stdout.strip() or 'it gave no reason'}. "
                          f"If it is a wrapper, name its settings folder: --{place.client} FOLDER")
        raise Failure(f"{place.program} did not remove the entry {CHECK}, which the setup had added for a moment. Remove it with "
                      f"{place.program} {' '.join(remove)}")
    found = re.findall(r"^File modified: (/.*\.json)\s*$", f"{added.stdout}\n{removed.stdout}", re.MULTILINE)
    return Path(found[-1]) if found else None


def claude_folder(file):
    """The folder with the skills and agents that goes with a settings file."""
    beside = file.parent / ".claude"
    if file.name == ".claude.json" and (file.parent == Path.home() or beside.is_dir() and not (file.parent / "backups").is_dir()):
        return beside
    return file.parent


def codex_folder(place):
    said = ask(place.program, "doctor", "--json", env=place.env).stdout
    found = re.search(r'"CODEX_HOME": ("/(?:[^"\\]|\\.)*")', said)
    return Path(re.sub(r" \((?:dir|missing)\)$", "", json.loads(found[1]))) if found else None
