#!/usr/bin/env python3
"""Set up SPT's always-running MCP servers once: token, containers, Codex and Claude Code."""

import contextlib
import getpass
import hashlib
import json
import os
import re
import shlex
import secrets
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.append(str(Path(__file__).resolve().parents[1] / "commands"))
import command_help  # noqa: E402
import clients  # noqa: E402
import ghidra_login  # noqa: E402
import live  # noqa: E402
import person  # noqa: E402
import skills  # noqa: E402
import spt_folder  # noqa: E402
from clients import Failure  # noqa: E402
from person import say  # noqa: E402
import git_checkouts  # noqa: E402  (person finds the folder common)


HERE = Path(__file__).resolve().parent
IMAGE = "registry.internal/security-platform/spt-search:latest"
GHIDRA_IMAGE = "registry.internal/security-platform/spt-ghidra-reader:latest"
# Name in the clients: port setting and default port.
SERVERS = {"spt-source": ("SPT_SOURCE_PORT", 8801), "spt-ghidra": ("SPT_GHIDRA_PORT", 8802),
           "spt-search": ("SPT_SEARCH_PORT", 8803)}
ABOUT = {"spt-source": "Searches and traces the code in your checkouts", "spt-ghidra": "Reads the programs of your Ghidra Server",
         "spt-search": "Searches exports, source and documents together"}
TARGET = "/projects"
# Folders the image needs. A projects folder under one of them is mounted at TARGET.
SYSTEM = ("artifacts", "bin", "dev", "documents", "etc", "exports", "index", "lib", "lib64", "opt", "proc", "run", "sbin", "sys", "tmp", "usr", "var")
# The first line in each Codex table that this script writes, so that it never changes a table of yours.
MARK = "# SPT's setup.py wrote this table and updates command and args."
# The one of SPT 1.0, whose table had the address and a copy of the token.
OLD_MARK = "# SPT's setup.py wrote this table and updates url and http_headers."
# What belongs to a connection by address. An entry that starts a program must not have it.
BY_ADDRESS = ("url", "http_headers", "env_http_headers", "bearer_token_env_var", "headers", "headersHelper", "oauth")
TIMEOUT = 120
# How the servers write their logs: the setting and its values, the default first.
LOGS = {"log_level": ("SPT_LOG_LEVEL", ("info", "debug", "warn", "error")), "log_format": ("SPT_LOG_FORMAT", ("text", "json"))}
# How much memory each server may use, in MiB: the setting, the default, and the smallest and largest value.
MEMORY = {"source_memory_mb": ("SPT_SOURCE_MEMORY_MB", 8192, 2048, 1048576),
          "search_memory_mb": ("SPT_SEARCH_MEMORY_MB", 3072, 1024, 1048576),
          "ghidra_heap_mb": ("SPT_GHIDRA_HEAP_MB", 3072, 512, 32768)}
# Not the one of a virtual environment, which can be deleted and would take the servers out of the clients.
PYTHON = next((path for path in ("/usr/bin/python3.12", "/usr/local/bin/python3.12") if os.access(path, os.X_OK)),
              os.path.realpath(sys.executable) if sys.prefix != sys.base_prefix else shutil.which("python3.12"))
CORES = re.compile(r"half|all|[1-9][0-9]{0,3}")
GHIDRA_EXTRA_MB = 4096  # What the Ghidra container gets on top of Java's part.
# The exit code when at least one server runs, but another one, a client or its skills do not work. scripts/first_run.py reads it.
PARTLY = 3
# What each folder is for, so that one that is gone stops only the servers that read it.
READ_BY = {"projects": ("spt-source", "spt-search"), "exports": ("spt-search",), "documents": ("spt-search",)}
START_SECONDS = 300
EXAMPLE_PORTS = {8821, 8822, 8823}   # docs/images/search.md starts servers there.
GOES_ON = "It still runs as an earlier setup started it."


def write(path, text, mode=0o600):
    """Replace a file in one step. It never exists with wider permissions."""
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w", encoding="utf-8",
              newline="\n") as stream:
        stream.write(text)
    os.replace(temporary, path)


def projects_folder(value):
    folder = Path(value).expanduser().resolve()
    if not folder.is_dir():
        raise Failure(f"There is no folder {folder}.")
    # lexists() skips a folder that cannot be read, where Path.exists() stops with an error.
    if os.path.lexists(folder / ".git"):
        raise Failure(f"{folder} is a checkout. Give the folder that contains your checkouts, such as {folder.parent}.")
    if next(git_checkouts.find(folder), None) is None:
        raise Failure(f"No folder in {folder} is a Git checkout, and none in the {git_checkouts.DEPTH - 1} levels below. Give the folder that contains your checkouts.")
    if any(character in str(folder) for character in "\n\r'"):
        raise Failure("The path of the projects folder cannot contain a quote or a line break.")
    return folder


def ghidra_storage(args):
    """Return the Docker volume with the login of the Ghidra Server, or None when the person leaves the server out.

    args.ghidra is True to use the stored login, or to ask for one, and a folder to take the login from there."""
    if not args.ghidra_image:
        raise Failure("Give the image of the Ghidra reader with --ghidra-image.")
    if subprocess.run(["docker", "image", "inspect", args.ghidra_image], capture_output=True).returncode:
        raise Failure(f"There is no image {args.ghidra_image} on this machine. Build it, load it from a bundle, or name the one "
                      "that you have with --ghidra-image.")
    volume, user = ghidra_login.storage(), owner(args.ghidra_image)[0]
    if args.ghidra is True:
        if ghidra_login.before(args.ghidra_image, volume):
            return volume
        if not sys.stdin.isatty():
            raise Failure("SPT has no login for your Ghidra Server yet, and asks for the password in a terminal. Run this there:"
                          + ("\n    " if person.drawn(sys.stderr) else " ") +
                          f"python3.12 {HERE / 'ghidra_login.py'} --image {args.ghidra_image}")
    ghidra_login.protect()
    if args.ghidra is not True:
        args.checked = ghidra_login.take_over(Path(args.ghidra).expanduser().resolve(), args.ghidra_image, volume, user)
    elif not ghidra_login.ask_until_it_works(args.ghidra_image, volume, user):
        say("spt-ghidra is left out, because there is no login. Run this again to add it.", "warn")
        return None
    return volume


def old_login(home, folder=None, checked=False):
    """Remember the folder that a login was taken from until its readable password is dealt with, or return it.

    A setup can stop in between, and the next one takes the stored login and is not told of the folder."""
    note = home / "old-login.json"
    if folder:
        home.mkdir(mode=0o700, parents=True, exist_ok=True)
        write(note, json.dumps({"folder": str(folder), "checked": checked}) + "\n")
    try:
        found = json.loads(note.read_text(encoding="utf-8"))
        return Path(found["folder"]), found["checked"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        before = re.search(r"^SPT_GHIDRA_SETTINGS='(.+)'$", (home / ".env").read_text(encoding="utf-8"), re.MULTILINE)
    except OSError:
        return None
    if before and Path(before[1]) != home:
        return old_login(home, before[1])
    return None


def own_folder(value, name):
    """The folder for exports or documents. The default one is made when it is missing, a mistyped one is not."""
    usual = Path(spt_folder.part(spt_folder.current(), name)).expanduser()
    folder = Path(value or usual).expanduser().resolve()
    # A link leads to a folder that you chose. When its drive is missing, an empty one in its place would look right.
    if value is None or folder == usual.resolve() and not usual.is_symlink():
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
    if not folder.is_dir():
        raise Failure(f"There is no folder {folder}.")
    if any(character in str(folder) for character in "\n\r'"):
        raise Failure(f"The path of the {name} folder cannot contain a quote or a line break.")
    return folder


def saved(home):
    """The settings of the setup before."""
    try:
        return dict(re.findall(r"^(\w+)='(.*)'$", (home / ".env").read_text(encoding="utf-8"), re.MULTILINE))
    except FileNotFoundError:
        return {}


def folder_of(home, args, name):
    """One of the three folders. One of an earlier setup that is gone is no reason to stop the servers that do not need it,
    and one that you name now has to be right."""
    given = getattr(args, name)
    try:
        return projects_folder(given) if name == "projects" else own_folder(given, name)
    except (Failure, OSError) as exc:
        if not given or name in getattr(args, "named", ()) or saved(home).get(f"SPT_{name.upper()}") != str(given):
            raise
        for server in READ_BY[name]:
            args.broken.setdefault(server, f"{exc} --{name} names another one.")
        return Path(given)


def lead_there(args):
    """Let SPT's folder lead to the exports and documents that the servers read, so that a new export lands there."""
    folder = spt_folder.current()
    folder.mkdir(parents=True, exist_ok=True)
    spt_folder.adopt(folder)
    for name in ("exports", "documents"):
        try:
            read = own_folder(getattr(args, name), name)
        except (Failure, OSError):
            continue   # configure() said so.
        if not spt_folder.point(folder, name, read):
            say(f"The servers read {read}, but {folder / name} has files too. Move them there, so that agents can search them.", "warn")
    spt_folder.record(folder)


def target(folder):
    # The same path as on the host keeps linked worktrees working: Git records their full path.
    parts = folder.parts
    return str(folder) if os.name == "posix" and len(parts) > 2 and parts[1] not in SYSTEM else TARGET


def owner(image):
    """The user of the container: yours, so that it can read your checkouts and nothing else."""
    if os.name != "posix":
        return 1001, 1001
    options = subprocess.run(["docker", "info", "--format", "{{.SecurityOptions}}"], capture_output=True, text=True)
    if options.returncode:
        raise Failure("Docker does not answer. Start Docker, or ask for access to it, then run this again.")
    try:
        return (0, 0) if ghidra_login.owner(image) == 0 else (os.getuid(), os.getgid())
    except ghidra_login.Failure as exc:
        raise Failure(str(exc)) from None


def kept(home, args):
    """The settings for logs, memory and cores: from the options, else those of an earlier setup, else the defaults."""
    try:
        old = dict(re.findall(r"^(\w+)='(\w+)'$", (home / ".env").read_text(encoding="utf-8"), re.MULTILINE))
    except FileNotFoundError:
        old = {}
    settings = {}
    for option, (name, values) in LOGS.items():
        settings[name] = getattr(args, option) or (old.get(name) if old.get(name) in values else values[0])
    for option, (name, default, least, most) in MEMORY.items():
        given = getattr(args, option)
        settings[name] = given if given is not None else int(old[name]) if old.get(name, "").isdecimal() else default
        if not least <= settings[name] <= most:
            raise Failure(f"--{option.replace('_', '-')} must be from {least} to {most}, not {settings[name]}.")
    before = old.get("SPT_GHIDRA_CORES", "")
    cores = args.ghidra_cores or (before if CORES.fullmatch(before) else "half")
    if not CORES.fullmatch(cores):
        raise Failure(f"--ghidra-cores must be half, all or a whole number from 1, not {cores}.")
    return settings | {"SPT_GHIDRA_MEMORY_MB": settings["SPT_GHIDRA_HEAP_MB"] + GHIDRA_EXTRA_MB, "SPT_GHIDRA_CORES": cores}


def close(path):
    """Take a file with the token away from other users, and return whether they may have read it.

    The setup makes it private, so this is for one that was opened later. It never stops a setup, and leaves alone what a
    server may need: a file or link of somebody else, and any file when Docker gives containers other user numbers."""
    try:
        if os.name != "posix":
            return False
        found = path.lstat()
        if not stat.S_ISREG(found.st_mode) or found.st_uid != os.getuid() or not found.st_mode & 0o077:
            return False
        options = subprocess.run(["docker", "info", "--format", "{{.SecurityOptions}}"], capture_output=True, text=True)
        if options.returncode or "name=userns" in options.stdout:
            return False
        # Others also need to get through every folder above it.
        folders = [folder.stat().st_mode for folder in path.resolve().parents]
        could = found.st_mode & 0o044 and all(mode & 0o011 for mode in folders)
        path.chmod(0o600)
        # A Windows drive in WSL can ignore this. Then there is nothing to report as closed.
        return bool(could and not path.lstat().st_mode & 0o077)
    except OSError:
        return False


def program_files(home):
    """Put what the clients start beside the token, so that it needs no option for it, and a moved repository does no harm."""
    write(home / "connect.py", (HERE / "connect.py").read_text(encoding="utf-8"))
    write(home / "program", f"{HERE}\n")


def configure(home, args):
    """Write the token and the settings. Everything that can be wrong is checked before anything is written."""
    folder = folder_of(home, args, "projects")
    ghidra = args.ghidra
    remembered = kept(home, args)
    uid, gid = owner(args.image)
    exports, documents = folder_of(home, args, "exports"), folder_of(home, args, "documents")
    compose = (HERE / "compose.yml").read_text(encoding="utf-8")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Docker would make a missing folder as root.
    (home / "index").mkdir(mode=0o700, exist_ok=True)
    path = home / "token"
    if any([close(file) for file in (path, home / "headers.json")]) and not args.new_token:
        say("Other users of this machine may have been able to read SPT's token until now. The setup closed the file, so a "
            "program of another user cannot read it any more. The token itself still works. If somebody could have a copy, "
            "run mcp-servers/setup.py with --new-token. Clients on Windows then need the "
            "new token too.", "warn")
    if args.new_token or not path.exists():
        write(path, secrets.token_urlsafe(32) + "\n")
    token = path.read_text(encoding="utf-8").strip()
    write(home / "headers.json", json.dumps({"Authorization": f"Bearer {token}"}) + "\n")
    program_files(home)
    settings = {
        # One project name for each settings folder. Two people on one machine then never replace each other's servers.
        "SPT_NAME": "spt-mcp-" + hashlib.sha256(str(home).encode()).hexdigest()[:8],
        # Compose does not look into the token file. With this, it makes the containers again for a new token.
        "SPT_TOKEN_ID": hashlib.sha256(token.encode()).hexdigest()[:16],
        "SPT_PROJECTS": folder, "SPT_PROJECTS_TARGET": target(folder), "SPT_UID": uid, "SPT_GID": gid,
        "SPT_MCP_IMAGE": args.image, "SPT_SOURCE_PORT": args.source_port,
        "SPT_EXPORTS": exports, "SPT_DOCUMENTS": documents, "SPT_SEARCH_PORT": args.search_port,
        "SPT_GHIDRA_IMAGE": args.ghidra_image or "none", "SPT_GHIDRA_PORT": args.ghidra_port,
        "SPT_GHIDRA_LOGIN": ghidra or "none", "COMPOSE_PROFILES": "ghidra" if ghidra else "", **remembered}
    # Single quotes: Compose takes the value as it is, without looking for variables.
    for name, text in ((".env", "".join(f"{name}='{value}'\n" for name, value in settings.items())), ("compose.yml", compose)):
        before = (home / name).read_text(encoding="utf-8") if (home / name).exists() else text
        if before != text:
            write(home / f"{name}.before", before)
        write(home / name, text)


def closed_to_docker(home, server):
    """The first folder of a server that Docker itself cannot open, or None."""
    old = saved(home)
    image = old["SPT_MCP_IMAGE"]
    for folder in (*(old[f"SPT_{name.upper()}"] for name, servers in READ_BY.items() if server in servers),
                   *([str(home / "index")] if server == "spt-search" else [])):
        # The engine reads this as CSV, and a path can have a comma.
        mount = '"' + f"source={folder}".replace('"', '""') + '",type=bind,target=/check,readonly'
        done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none", "--entrypoint", "true", "--mount", mount,
                               image],
                              capture_output=True, text=True)
        if done.returncode and folder in done.stderr:
            return folder
    return None


class Taken(Failure):
    """Another setup of yours has the ports."""


def confirmed(question):
    """Ask yes or no. Without a person at the terminal, the answer is no."""
    return sys.stdin.isatty() and sys.stdout.isatty() and input(person.question(f"{question} [y/N] ")).strip().lower() in ("y", "yes")


def stopping(home):
    """The whole command that keeps only this setup. Another command can have started this one, and has no such option."""
    usual = (Path.home() / ".config/spt-mcp").resolve()
    return f"python3.12 {HERE / 'setup.py'}{'' if home == usual else f' --home {shlex.quote(str(home))}'} --stop-others"


def free_ports(home, args):
    """Say so when other servers of yours have the ports, before anything changes: the clients that use them work, and must
    not move to servers that cannot start. Returns the setups to stop first."""
    wanted = {args.source_port, args.search_port, *([args.ghidra_port] if args.ghidra else [])}
    taken = [one for one in live.setups() if one["folder"].resolve() != home.resolve() and wanted & set(one["ports"].values())]
    if not taken or args.stop_others:
        return taken
    files = clients.known_files(home, *(one["folder"] for one in taken))
    said = "The ports are in use by SPT's own servers, of another setup of yours:\n" + "\n".join(f"    {live.described(one, files)}" for one in taken)
    say(said, "warn", sys.stderr)
    if confirmed(f"Stop those, and start the ones of {home}? Their settings stay in their folder."):
        return taken
    use = f"To go on with the servers that run, add --home {taken[0]['folder']} . " if (taken[0]["folder"] / ".env").is_file() else ""
    raise Taken("Nothing was changed. Do not take other ports: two setups have two tokens, and a client can end up with the wrong one. "
                f"{use}To replace them with the ones of {home}:\n    {stopping(home)}")


def can_start(args):
    """Notice what would stop the start while the servers in use still run."""
    if args.broken:
        raise Failure("The servers in use were not stopped, because not all of the new ones could start. "
                      + " ".join(f"{name}: {reason}" for name, reason in args.broken.items()))
    for option, image in (("--image", args.image), *([("--ghidra-image", args.ghidra_image)] if args.ghidra else [])):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            raise Failure(f"There is no image {image} on this machine, so the servers in use were not stopped. Name the one that you have with {option}.")


def look_at_others(home, args):
    """Show every other setup of yours that runs, and offer to stop it."""
    others = []
    for one in live.setups():
        if one["folder"].resolve() == home.resolve():
            continue
        if live.left_over(one):
            stop_other(one)
        else:
            others.append(one)
    if not others:
        return
    files = clients.known_files(home, *(one["folder"] for one in others))
    say(f"You have {len(others) + 1} setups of SPT's servers running. This one is {home}. Also:\n"
        + "\n".join(f"    {live.described(one, files)}" for one in others), "warn")
    for one in others:
        if args.stop_others or confirmed(f"Stop the servers of {one['folder']}? A folder with its settings stays."):
            stop_other(one)
        else:
            say(f"The servers of {one['folder']} go on. One setup is enough. To stop the others:\n    {stopping(home)}")


def looked_at_others(home, args):
    """The same, and whether it went well."""
    try:
        look_at_others(home, args)
    except (Failure, OSError) as exc:
        say(str(exc), "bad", sys.stderr)
        return False
    except (EOFError, KeyboardInterrupt):
        print()
    return True


def replace(others, home, begin):
    """Start servers in place of others, which come back when that fails."""
    stopped = []
    try:
        for one in others:
            stopped.append(one)
            live.pause(one)
        begin()
    except (Failure, OSError, ValueError, KeyboardInterrupt) as exc:
        with contextlib.suppress(ValueError):
            for name in live.stop_on(home, {port for one in stopped for port in one["ports"].values()}):
                say(f"{name} of {home} is stopped, because the servers of the other setup need its port.", "warn", sys.stderr)
        for one in stopped:
            back = f" --home {one['folder']} ." if (one["folder"] / ".env").is_file() else None
            try:
                live.pause(one, on=True)
                say(f"The servers of {one['folder']} run again." + (f" To lead the clients back to them, run this with --clients-only{back}" if back else ""),
                    "warn", sys.stderr)
            except ValueError as why:
                say(f"The servers of {one['folder']} do not run any more: {why}." + (f" To start them, run this with{back}" if back else ""), "bad", sys.stderr)
        if isinstance(exc, ValueError):
            raise Failure(str(exc)) from None
        raise
    for one in stopped:
        stop_other(one)


def stop_other(one):
    try:
        live.stop(one)
    except ValueError as exc:
        raise Failure(f"The servers of {one['folder']} could not be stopped: {exc}") from None
    kept = (one["folder"] / ".env").is_file()
    say(f"The servers of {one['folder']} are stopped." + (" Their settings are still there." if kept else ""), "good")


def no_image(home, name):
    """What to say when the image of a server is not here, or None."""
    old = saved(home)
    image, option = (old["SPT_GHIDRA_IMAGE"], "--ghidra-image") if name == "spt-ghidra" else (old["SPT_MCP_IMAGE"], "--image")
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        return f"There is no image {image} on this machine. Build it, load it from a bundle, or name the one that you have with {option}."
    return None


def explain(home, name, said):
    """Why a server did not start, and what repairs it."""
    ghidra, old = name == "spt-ghidra", saved(home)
    if missing := no_image(home, name):
        return missing
    if live.PORT_TAKEN.search(said):
        setting = SERVERS[name][0]
        return f"Another program has port {old[setting]}, which you chose. Name another one with --{name.removeprefix('spt-')}-port."
    if not ghidra and (closed := closed_to_docker(home, name)):
        return (f"Docker cannot open {closed}. Docker opens folders as root, and a network drive often gives root no access. Use a folder on "
                "a disk of this machine: --projects, --exports and --documents name yours, and --home the one with the settings, "
                f"which is {home} now.")
    found = live.why(home, name, said) or "Docker does not say why."
    return found + ("" if said else " The image can be older than this checkout: build it or load it again.")


def set_port(home, args, name, port):
    """Keep the port that a server has, for the next setup and for the clients, which read it there."""
    setting, text = SERVERS[name][0], (home / ".env").read_text(encoding="utf-8")
    write(home / ".env", re.sub(rf"^{setting}='.*'$", f"{setting}='{port}'", text, flags=re.MULTILINE))
    setattr(args, f"{name.removeprefix('spt-')}_port", port)


def goes_on(home, args, name, reason):
    """What to say about a server that could not be changed, when its container of before still runs."""
    told = live.container(home, name)
    if live.healthy(told) is False:   # None is one that is still starting.
        return reason
    if told["Config"]["Labels"]["spt.token-id"] != saved(home)["SPT_TOKEN_ID"]:
        with contextlib.suppress(ValueError):
            live.pause({"containers": [told["Id"]]})
            return f"{reason} The one of before was stopped, because it still took the old token."
        return f"{reason} The one of before still runs and TAKES THE OLD TOKEN. Stop it: docker stop {told['Name'].removeprefix('/')}"
    # The clients must find it, and must not send the token to another program.
    for port in live.ports_of(told) - {getattr(args, f"{name.removeprefix('spt-')}_port")}:
        set_port(home, args, name, port)
    return f"{GOES_ON} {reason}"


def move_port(home, args, name):
    """Give a server another port when a program that is not SPT's has its own. Returns why not, or None."""
    option = name.removeprefix("spt-") + "_port"
    port = getattr(args, option)
    taken = EXAMPLE_PORTS | {getattr(args, f"{other.removeprefix('spt-')}_port") for other in SERVERS}
    new = next((number for number in range(port + 10, min(port + 1000, 65536), 10) if number not in taken and live.free(number)), None)
    if option in args.fixed or new is None:
        return f"Another program has port {port}. Name another one with --{option.replace('_', '-')}."
    typed = typed_in(home, port) if name in args.before else []
    if typed:
        say(f"Another program has port {port} of {name}. SPT can use {new}, but this has the old address and does not follow by itself: "
            + ", ".join(typed), "warn", sys.stderr)
        if not confirmed(f"Use port {new} for {name}?"):
            return (f"Another program has port {port}, and {', '.join(typed)} would not follow to another one. End that program, or say yes to "
                    f"another port with --{option.replace('_', '-')} {new}.")
    set_port(home, args, name, new)
    say(f"Another program has port {port}, so {name} uses {new} from now on. SPT's entries in Claude Code and Codex follow by themselves."
        + (f" A site, a script or a client on Windows that has the old address needs the new one: http://127.0.0.1:{new}/mcp" if name in args.before else ""),
        "warn")
    return None


def typed_in(home, port):
    """What is known to have the address of a server typed in, so that it cannot follow to another port."""
    found = ["the clients on Windows, if you added any"] if os.environ.get("WSL_DISTRO_NAME") else []
    for client, file in clients.known_files(home):
        with contextlib.suppress(ValueError):
            if any(isinstance(one, dict) and re.match(rf"http://(127\.0\.0\.1|localhost):{port}/", str(one.get("url"))) for one in clients.servers_in(client, file).values()):
                found.append(f"{clients.TITLES[client]} ({file})")
    return found


def start(home, args):
    """Start each server by itself, and return {server: why it does not run}.

    Compose stops the servers that started when another one of the same command fails, so each has a command of its own.
    One that runs already with the same settings goes on."""
    compose = ["docker", "compose", "--project-directory", str(home), "-f", str(home / "compose.yml")]
    # Compose prefers these variables to the settings file. COMPOSE_PROJECT_NAME would even make it remove the
    # containers of another project.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("COMPOSE_", "SPT_"))}
    if not args.ghidra:
        # Compose leaves a server of an earlier setup running when it is no longer asked for.
        old = [*compose, "--profile", "ghidra"]
        if subprocess.run([*old, "ps", "--all", "--quiet", "ghidra"], env=env, capture_output=True, text=True).stdout:
            subprocess.run([*old, "rm", "--stop", "--force", "ghidra"], env=env, capture_output=True)
            say("spt-ghidra was removed, because this setup is without it. Clients that have it are told so.")
    live.clear(home)
    failed, started = dict(args.broken), {}
    for name in ("spt-source", "spt-search", *(["spt-ghidra"] if args.ghidra else [])):
        if name in failed:
            continue
        command = [*compose, "up", "--detach", "--no-deps", "--remove-orphans", name.removeprefix("spt-")]
        port = f"{name.removeprefix('spt-')}_port"
        for _ in range(5):
            said, before = [], live.container(home, name)
            if getattr(args, port) not in live.ports_of(before) and any(getattr(args, port) in live.ports_of(live.container(home, other)) for other in SERVERS):
                # Another server of this setup can have it and get another one in its turn. It is not stopped for nothing.
                if missing := no_image(home, name):
                    failed[name] = missing
                    break
                live.stop_on(home, {getattr(args, port)})
            if not live.free(getattr(args, port)) and getattr(args, port) not in live.ports_of(before):
                if reason := move_port(home, args, name):
                    failed[name] = reason
                    break
            if not person.run(f"Starting {name}", command, said, env=env):
                started[name] = (live.container(home, name) or {}).get("RestartCount", 0)
                break
            problem = said[-1] if said else "Docker does not say why."
            # A port can also be taken where this machine does not see it, such as on the Windows side.
            if not live.PORT_TAKEN.search(problem):
                failed[name] = explain(home, name, problem)
                break
            if reason := move_port(home, args, name):
                failed[name] = reason
                break
        else:
            failed[name] = "No free port was found for it."
    wait_for(home, started, failed)
    # Such as with a missing image: Compose then leaves the container that it could not replace.
    return {name: reason if name in started else goes_on(home, args, name, reason) for name, reason in failed.items()
            if name not in started or not live.healthy(live.container(home, name))}


def wait_for(home, started, failed):
    """Wait until every server that was started can answer, or does not get there."""
    waiting, until, slow, unknown = dict(started), time.monotonic() + START_SECONDS, [], dict.fromkeys(started, 0)
    with person.progress("Waiting for the servers") as shown:
        while waiting:
            shown.text = f"until {' and '.join(waiting)} can answer"
            for name, restarts in list(waiting.items()):
                told = live.container(home, name)
                if not told and unknown[name] < 10:   # Docker can be too busy to say.
                    unknown[name] += 1
                    continue
                state = live.healthy(told)
                if state is None and (told["RestartCount"] >= restarts + 2 or time.monotonic() > until):
                    state = False
                if state is not None:
                    del waiting[name]
                    slow += [] if state else [name]
            if waiting:
                time.sleep(.3)
    shown.result(not slow)
    for name in slow:
        failed[name] = explain(home, name, "")


def entry(home, name):
    """The program that a client starts to reach a server, and its arguments. Neither holds a token or a port."""
    return PYTHON or sys.executable, [str(home / "connect.py"), name]


def claude_entries(path):
    """The servers that Claude Code has for this user, or none when it has no settings yet."""
    try:
        entries = json.loads(path.read_text(encoding="utf-8-sig") or "{}").get("mcpServers", {})
    except FileNotFoundError:
        return {}
    except (ValueError, AttributeError):
        raise Failure(f"{path} cannot be read as JSON.") from None
    return entries if isinstance(entries, dict) else {}


def ours(old, name, url):
    """Whether an entry of Claude Code leads to SPT's server: one of this script, also of SPT 1.0, or one with its very address."""
    if type(old) is not dict:
        return False
    arguments = old.get("args")
    return (type(arguments) is list and len(arguments) == 2 and str(arguments[0]).endswith("/connect.py") and arguments[1] == name
            or old.get("url") == url
            or re.fullmatch(r"http://127\.0\.0\.1:\d+/mcp", str(old.get("url"))) is not None
            and re.fullmatch(r"""(cat '|type ").*headers\.json['"]""", str(old.get("headersHelper"))) is not None)


def claude(home, urls, place=None, replace=False):
    """Register the servers for this user."""
    place = place or clients.find("claude")
    clients.look(place)
    try:
        entries = claude_entries(place.file)
    except (Failure, OSError):
        # Settings that nothing uses here are no reason to fail.
        if place.program:
            raise
        entries = {}
    if not place.program:
        if any(ours(entries.get(name), name, url) for name, url in urls.items()):
            raise Failure("the claude command is not on your PATH, so the entry from an earlier setup was not updated. "
                          "Run this again from a shell that finds claude.")
        return False
    return each(urls, lambda name, url: claude_entry(place, home, entries, name, url, replace))


def each(urls, register):
    """Register every server, also when one of them cannot be. Then say what went wrong."""
    problems = []
    for name, url in urls.items():
        try:
            register(name, url)
        except Failure as exc:
            problems.append(str(exc))
    if problems:
        done = [name for name in urls if name not in " ".join(problems)]
        raise Failure(" Also: ".join(problems) + (f" It does have {', '.join(done)}." if done else ""))
    return True


def yours(old, name, url, remove):
    """What to do about an entry that SPT did not write. It can lead to another machine, so only a person removes it."""
    leads = f" leads to {clients.address(old['url'])} and" if type(old) is dict and type(old.get("url")) is str else ""
    return Failure(f"it already has an entry of your own for {name}, which{leads} was not changed. SPT's server is at {url}. "
                   f"To use that, remove yours and run this again: {remove} {name}. With a wrapper, use its name in that command.")


def claude_entry(place, home, entries, name, url, replace=False):
    """Add or update one server in Claude Code."""
    old = entries.get(name)
    own = name in entries and not ours(old, name, url)
    if own and not replace:
        raise yours(old, name, url, "claude mcp remove --scope user")
    program, arguments = entry(home, name)
    plain = {"type": "stdio", "command": program, "args": arguments}
    # Keep what you added to the entry, such as a timeout.
    config = plain if own else {key: value for key, value in (old or {}).items() if key not in BY_ADDRESS} | plain
    if old == config:
        return
    if name in entries:
        done = clients.ask(place.program, "mcp", "remove", "--scope", "user", name, env=place.env)
        if done.returncode:
            raise Failure(f"its entry for {name} could not be replaced and is still the old one: "
                          f"{done.stderr.strip() or done.stdout.strip()}")
    problem = None
    # Name what is gone, but not its value, which can be a secret.
    added = ", ".join(key for key in config if key not in plain)
    for attempt in (config, plain) if config != plain else (plain,):
        done = clients.ask(place.program, "mcp", "add-json", "--scope", "user", name, json.dumps(attempt), env=place.env)
        if done.returncode == 0:
            break
        problem = problem or done.stderr.strip() or done.stdout.strip()
    else:
        raise Failure(f"it has no entry for {name} now, because it did not accept one: {problem}"
                      + (f" The old entry also had these settings of yours: {added}." if added else ""))
    if attempt != config:
        say(f"Claude Code did not accept its entry for {name} with these settings of yours, so they are gone: {added}. "
            f"Its message: {problem or 'none'}", "warn")


def codex_text(text, name, url, program, arguments, replace=False):
    """Return Codex's settings with one server added or updated, and every other line as it was.

    A comment on a line that is replaced is lost."""
    before = tomllib.loads(text)
    old = before.get("mcp_servers", {}).get(name, {})
    values = {"command": program, "args": arguments}
    lines = [f"{key} = {json.dumps(value)}" for key, value in values.items()]
    if "tool_timeout_sec" not in old:   # An entry that somebody typed. Codex would end a long call after a minute.
        values["tool_timeout_sec"] = TIMEOUT
        lines.append(f"tool_timeout_sec = {TIMEOUT}")
    table = re.search(rf"^\[mcp_servers\.{re.escape(name)}\]\n(?:(?!\[).*\n?)*", text, re.MULTILINE)
    if table and (table[0].split("\n")[1] in (MARK, OLD_MARK) or old.get("url") == url):
        rest = [line for line in table[0].split("\n")[1:]
                if line not in (MARK, OLD_MARK) and not re.match(rf"\s*({'|'.join((*values, *BY_ADDRESS))})\s*=", line)]
        text = text[:table.start()] + "\n".join([f"[mcp_servers.{name}]", MARK, *lines, *rest]) + text[table.end():]
        # Headers can also have a table of their own.
        text = re.sub(rf"^\[mcp_servers\.{re.escape(name)}\.(?:env_)?http_headers\]\n(?:(?!\[).*\n?)*", "", text, flags=re.MULTILINE)
    elif name in before.get("mcp_servers", {}):
        if not replace:
            raise yours(old, name, url, "codex mcp remove")
        return codex_text(codex_without(text, name), name, url, program, arguments)
    else:
        lines = [f"[mcp_servers.{name}]", MARK, *lines]
        text = (text.rstrip("\n") + "\n\n").lstrip("\n") + "\n".join(lines) + "\n"
    # Read the result as Codex will. Only this server may differ, and only in the values above.
    after = tomllib.loads(text)
    wanted = {key: value for key, value in old.items() if key not in BY_ADDRESS} | values
    if after["mcp_servers"][name] != wanted:
        raise ValueError("The entry was not updated.")
    if after != before | {"mcp_servers": before.get("mcp_servers", {}) | {name: wanted}}:
        raise ValueError("Other settings would change.")
    return text


def codex_without(text, name):
    """Return Codex's settings without one server, and every other line as it was."""
    before = tomllib.loads(text)
    text = re.sub(rf"^\[mcp_servers\.(?:{re.escape(name)}|\"{re.escape(name)}\")(?:\.[^\]\n]*)?\]\n?(?:(?!\[).*\n?)*", "", text, flags=re.MULTILINE)
    after, rest = tomllib.loads(text), {key: value for key, value in before.get("mcp_servers", {}).items() if key != name}
    if after.get("mcp_servers", {}) != rest or after | {"mcp_servers": rest} != before | {"mcp_servers": rest}:
        raise ValueError(f"The entry for {name} could not be taken out alone.")
    return text


def codex(home, urls, place=None, replace=False):
    """Add or update the servers in Codex's settings."""
    place = place or clients.find("codex")
    clients.look(place)
    folder = place.folder
    if not folder.is_dir() and not place.program:
        return False
    path = folder / "config.toml"

    def register(name, url):
        try:
            data = path.read_bytes() if path.exists() else b""
            original = data.decode("utf-8").replace("\r\n", "\n")
            text = codex_text(original, name, url, *entry(home, name), replace)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise Failure(f"{path} was not changed for {name}, because this script cannot add it safely ({exc}). Add it "
                          f"yourself: command and args as in {json.dumps(entry(home, name))}.") from None
        if text != original:
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Follow a link, so that a config file kept elsewhere is updated and not replaced.
            windows = b"\r\n" in data and data.count(b"\r\n") == data.count(b"\n")
            write(path.resolve(), text.replace("\n", "\r\n") if windows else text)

    each(urls, register)
    # Without its program, the folder is all there is to know.
    if not place.sure:
        place.sure = not place.program or str(home / "connect.py") in clients.ask(place.program, "mcp", "list", "--json", env=place.env).stdout
    return True


def windows_steps(home, urls):
    """How to add the servers to Claude Code on Windows when the setup ran in WSL. "" outside WSL."""
    distro = os.environ.get("WSL_DISTRO_NAME")
    if not distro:
        return ""
    token = f"wsl.exe -d '{distro}' -u '{getpass.getuser()}' -- cat '{home / 'token'}'"
    servers = "; ".join(f"{name} with url {url}" for name, url in urls.items())
    commands = ['$env:Path += ";$env:USERPROFILE\\.local\\bin"', f"$t = {token}",
                *(f'claude mcp add --transport http --scope user {name} {url} --header "Authorization: Bearer $t"'
                  for name, url in urls.items()), "claude mcp list"]
    return "\n".join([
        "", "The servers run in WSL. For the Claude desktop app on Windows, start a local session in its Code tab",
        "and paste this:", "",
        "  Add these MCP servers to the top-level mcpServers in .claude.json in my Windows home folder: "
        f"{servers}. Each has type http and the header Authorization with the value Bearer TOKEN. "
        f"In PowerShell, this prints the token: {token}. Write the file with a script that reads the token itself, "
        "and never show the token. First make a backup. Keep everything else in the file, and save it as UTF-8 "
        "without a byte order mark.", "",
        "Then quit the app, open it again and start a new session.", "",
        "Or use PowerShell on Windows, if you have the claude command there:", "",
        *(f"  {line}" for line in commands), "",
        'For Codex on Windows, and to keep WSL running, read "Clients on Windows" in docs/tasks/mcp-servers.md.'])


def prove(home, place, urls, whole=True):
    """Use each entry as the client will, and return what went wrong. An entry that was written is no connection yet.

    whole is False when it was said already that some are missing. An own entry is not started."""
    try:
        found = {name: one for name, one in clients.connections(place, urls).items() if list(one[1]) == entry(home, name)[1]}
    except Failure as exc:
        return [str(exc)] if whole else []
    problems = [f"{name}: {clients.settings_file(place)} has no entry for it, although the setup added one." for name in urls if whole and name not in found]
    good = []
    for name, (command, arguments) in found.items():
        try:
            found, note = live.tools(command, arguments, name)
            good.append(f"{name} ({len(found)} tools{f', but {note}' if note else ''})")
        except ValueError as exc:
            problems.append(f"{name}: {exc}")
    if good:
        say(f"{clients.TITLES[place.client]}: a question through its entries was answered by {', '.join(good)}", "good")
    return problems


def addresses(args):
    return {name: f"http://127.0.0.1:{getattr(args, name.removeprefix('spt-') + '_port')}/mcp"
            for name in ("spt-source", "spt-search", *(["spt-ghidra"] if args.ghidra else []))}


def adopt(usual, other):
    """Let the usual place lead to the setup that is in use, so that it is also found when its servers do not run."""
    if os.path.lexists(usual):
        # Such as the one of a setup that found the ports taken. Its token is of no use, but it is not ours to delete.
        aside = usual.with_name(f"{usual.name}.{datetime.now():%Y%m%d%H%M%S}")
        usual.rename(aside)
        say(f"The settings in {usual} belonged to no running server. They are in {aside} now.")
    usual.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    usual.symlink_to(other)


def image_before(image):
    """An image of the last setup, if a person chose it. SPT's own is taken in the version that is latest now."""
    name, _, tag = (image or "none").rpartition(":")
    ours = name.startswith(IMAGE.rpartition("/")[0] + "/") and (tag == "latest" or re.fullmatch(r"\d+\.\d+\.\d+(-rc\.\d+)?", tag))
    return None if ours or image in (None, "", "none") else image


def ghidra_or_why(home, args):
    """The volume with the login of the Ghidra Server, or None when it is left out. What is wrong with it must not stop
    the other servers. It stays asked for, so that the next setup tries it again."""
    try:
        return ghidra_storage(args)
    except (Failure, ghidra_login.Failure) as exc:
        args.checked, volume = None, ghidra_login.storage()
        if args.ghidra is not True and ghidra_login.stored(volume) and "spt-ghidra" in args.before:
            args.refused = True
            say(f"The login in {args.ghidra} was NOT taken: {exc} spt-ghidra goes on with the one that it had.", "bad", sys.stderr)
        else:
            args.broken["spt-ghidra"] = f"{exc} To go on without it, add --no-ghidra."
        return volume


def remember(home, args):
    """Take what is not given from the setup before, so that running this again without options repairs and loses nothing."""
    old = saved(home)
    # What is broken, by server, the ports that you gave now, which stay as they are, and the servers of the setup before.
    args.broken, args.fixed, args.refused = {}, set(), False
    # spt init and spt-version repeat what the last setup had. Only a person's option is a choice that has to stay.
    repeated = os.environ.get("SPT_SETTINGS_REPEATED") == "1"
    args.named = {name for name in READ_BY if getattr(args, name) is not None and not repeated}
    args.before = {"spt-source", "spt-search", *(["spt-ghidra"] if "ghidra" in old.get("COMPOSE_PROFILES", "") else [])} if old else set()
    for option, name in (("projects", "SPT_PROJECTS"), ("exports", "SPT_EXPORTS"), ("documents", "SPT_DOCUMENTS")):
        if getattr(args, option) is None and old.get(name):
            setattr(args, option, old[name])
    for name, (setting, default) in SERVERS.items():
        option = name.removeprefix("spt-") + "_port"
        if getattr(args, option) is None:
            setattr(args, option, int(old[setting]) if old.get(setting, "").isdecimal() else default)
        elif not repeated or str(getattr(args, option)) != old.get(setting):
            args.fixed.add(option)
    if args.ghidra is None and "ghidra" in old.get("COMPOSE_PROFILES", "") and not args.no_ghidra:
        args.ghidra = True
    if args.ghidra:
        args.ghidra_image = args.ghidra_image or image_before(old.get("SPT_GHIDRA_IMAGE")) or GHIDRA_IMAGE
    if args.image is None:
        args.image = image_before(old.get("SPT_MCP_IMAGE")) or IMAGE
    ports = [getattr(args, f"{name.removeprefix('spt-')}_port") for name in SERVERS if name != "spt-ghidra" or args.ghidra]
    if len(set(ports)) < len(ports):
        raise Failure(f"Each server needs a port of its own, not {', '.join(map(str, ports))}.")
    if args.projects is None:
        raise Failure("Name the folder that contains your Git checkouts with --projects.")


def report(place, chosen):
    """Say which program and folder were set up, and warn when the person may start another one."""
    title, option = clients.TITLES[place.client], f"--{place.client}"
    say(f"{title}: set up. Start a new session to use the servers.\n"
        f"    {f'Command {place.program}, settings' if place.program else 'Settings'} in {place.folder}", "good")
    if not place.sure:
        say(f"{title}: {place.program} did not say where it keeps its settings. If a new session does not have the servers, run "
            f"this again and name its folder: {option} FOLDER", "warn")
    look_alikes(place, chosen)


def look_alikes(place, chosen):
    """Name what else looks like this client. It is a warning until the person has chosen."""
    if found := clients.others(place.client, place.program):
        say(f"{clients.TITLES[place.client]}: also here, and not set up: {', '.join(found)}."
            + ("" if chosen else f" If you start one of these, run this again with --{place.client} {found[0]}"),
            "dim" if chosen else "warn")


def show(urls, status, failed=None, notes=None):
    """Say for each server whether it works, and why not."""
    failed, notes = failed or {}, notes or {}
    good = {name: url for name, url in urls.items() if name not in failed}
    if person.drawn():
        if good:
            say(f"{'These servers work' if failed else 'The servers work'}. Docker starts them again when needed.", "good")
            person.ui.box([row for name, url in good.items() for row in ((name, ABOUT[name] + (f" ({notes[name]})" if name in notes else "")), ("", url))])
    elif good:
        print("Running, and started again by Docker when needed:")
        for name, url in good.items():
            print(f"  {name}  {url}" + (f"  ({notes[name]})" if name in notes else ""), flush=True)
    for name, reason in failed.items():
        say(f"{name}: NOT {'updated' if reason.startswith(GOES_ON) else 'working'}: {reason}", "bad", sys.stderr)
    if failed:
        say("After the repair, run this again. It " + (f"leaves {' and '.join(good)} alone and " if good else "") + "keeps your settings and the token.", "warn", sys.stderr)
    say(f"See what they are doing:{chr(10) + '    ' if person.drawn() else ' '}{status}")


def answers(home, names):
    """Ask each server a real question. Returns what is wrong, and what is only not finished yet, by server."""
    wrong, notes = {}, {}
    for name in names:
        try:
            _, note = live.tools(*entry(home, name), name)
            if note:
                notes[name] = note
        except ValueError as exc:
            wrong[name] = f"It runs, but gives no right answer. {str(exc).removeprefix(live.CONNECTED)}"
    return wrong, notes


def main(argv=None):
    parser = command_help.Parser(prog=command_help.typed(), description=__doc__, allow_abbrev=False, guide="docs/tasks/mcp-servers.md",
                                 calls=[(f"{command_help.typed()} --projects ~/src", "The first time: for the checkouts in this folder"),
                                        (command_help.typed(), "Again with what was set up before, such as after an update"),
                                        (f"{command_help.typed()} --ghidra", "With your Ghidra Server too. It asks for the login")],
                                 parts={"What the servers read": ["--projects", "--exports", "--documents"],
                                        "Your Ghidra Server": ["--ghidra", "--no-ghidra", "--ghidra-image", "--ghidra-cores", "--ghidra-heap-mb"],
                                        "Memory, ports and logs": ["--source-memory-mb", "--search-memory-mb", "--source-port", "--search-port", "--ghidra-port", "--log-level", "--log-format"],
                                        "Claude Code and Codex": ["--claude", "--codex", "--no-clients", "--clients-only", "--replace-entries"],
                                        "The setup itself": ["--image", "--home", "--new-token", "--stop-others"]},
                                 then="spt servers shows whether they are well. Start a new session of your agent, so that it sees them.")
    parser.add_argument("--projects", help="folder that contains your Git checkouts; agents can read "
                        "every committed file in all of them, including old commits. Needed the first time")
    parser.add_argument("--exports", help="folder for finished Ghidra exports, which spt-search indexes by itself; "
                        "default: the one of the last setup, at first exports in SPT's folder, which is made if needed")
    parser.add_argument("--documents", help="folder with text documents, which spt-search indexes by itself; "
                        "default: the one of the last setup, at first documents in SPT's folder, which is made if needed")
    parser.add_argument("--image", help=f"default: the one of the last setup if it was your own, else {IMAGE}")
    parser.add_argument("--source-port", type=int, help="default: the one of the last setup, at first 8801")
    parser.add_argument("--search-port", type=int, help="default: the one of the last setup, at first 8803")
    parser.add_argument("--ghidra", metavar="FOLDER", nargs="?", const=True, help="also run spt-ghidra for your Ghidra Server. "
                        "The first time, this asks for the login and keeps it in Docker's own storage. With a folder, it takes "
                        "server.json, password and ca.crt from there. Later setups keep the server")
    parser.add_argument("--no-ghidra", action="store_true", help="stop running spt-ghidra")
    parser.add_argument("--ghidra-image", metavar="TAG", help="image of the Ghidra reader, for --ghidra")
    parser.add_argument("--ghidra-port", type=int, help="default: the one of the last setup, at first 8802")
    for option, help_text in (
            ("source_memory_mb", "most memory of spt-source in MiB. Raise it if a trace of a very large project says TRACE_LIMIT, or often TRACE_STOPPED"),
            ("search_memory_mb", "most memory of spt-search in MiB. Raise it if it ends while it indexes a very large export"),
            ("ghidra_heap_mb", f"memory of Java in spt-ghidra in MiB. The container gets {GHIDRA_EXTRA_MB} more. Raise it for "
                               "large programs")):
        _, default, least, most = MEMORY[option]
        parser.add_argument(f"--{option.replace('_', '-')}", type=int, metavar="MB",
                            help=f"{help_text}. {least} to {most}, default: the value of the last setup, at first {default}")
    parser.add_argument("--ghidra-cores", metavar="CORES", help="how many CPU cores Ghidra uses in spt-ghidra: a number, half or "
                        "all. Default: the value of the last setup, at first half")
    parser.add_argument("--home", type=Path, default=Path.home() / ".config" / "spt-mcp",
                        help="folder for the token and settings, default: %(default)s")
    parser.add_argument("--log-level", choices=LOGS["log_level"][1], help="how much the servers write in their logs: "
                        "info has a line for each call, debug also each step and Ghidra's own messages, which can name programs "
                        "and accounts. Default: the value of the last setup, at first info")
    parser.add_argument("--log-format", choices=LOGS["log_format"][1], help="json is for programs that read the "
                        "logs. Default: the value of the last setup, at first text")
    parser.add_argument("--new-token", action="store_true", help="replace the token")
    parser.add_argument("--no-clients", action="store_true", help="do not change the Codex and Claude Code settings")
    parser.add_argument("--stop-others", action="store_true", help="stop the servers of your other setups. Their settings stay")
    parser.add_argument("--clients-only", action="store_true", help="only repair the entries in Claude Code and Codex. Changes and "
                        "starts no server, and needs no Docker")
    parser.add_argument("--replace-entries", action="store_true", help="also replace an entry of your own that has the name of an SPT "
                        "server. Without this it stays, and the setup says where it leads")
    for name, title in clients.TITLES.items():
        parser.add_argument(f"--{name}", metavar="COMMAND|FOLDER", help=f"the command that starts your {title}, such as a wrapper, or "
                            f"the folder with its settings. Default: the one of the last setup, at first {name}")
    args = parser.parse_args(argv)
    if args.ghidra and args.no_ghidra:
        parser.error("--ghidra and --no-ghidra exclude each other")
    others = [name for name, value in vars(args).items() if value != parser.get_default(name) and name not in ("home", "clients_only", "replace_entries", *clients.TITLES)]
    if args.clients_only and others:
        parser.error(f"--clients-only changes no server, so it does not go with --{others[0].replace('_', '-')}")
    home, usual, other, plain = args.home.expanduser().resolve(), args.home == parser.get_default("home"), None, None
    try:
        if usual and shutil.which("docker") and (other := live.instead(args.home)):
            say(f"Your servers run from {other}, which a setup with another HOME made. This setup uses that one, with its token, so that "
                "there is only one.")
            home = other.resolve()
        if os.environ.get("SPT_SETTINGS_REPEATED") != "1":   # An upgrade and `spt init` look at it themselves.
            sys.path.append(str(Path(__file__).resolve().parents[1] / "scripts"))
            import check_up  # It uses this file.
            check_up.settle(Failure)   # Before the settings are read.
        if args.clients_only and not (home / ".env").is_file():
            raise Failure(f"There is no setup in {home}. Run this without --clients-only first.")
        remember(home, args)
        given = {name: clients.checked(name, getattr(args, name)) for name in clients.TITLES if getattr(args, name) is not None}
        if args.clients_only:
            program_files(home)
        else:
            if not shutil.which("docker"):
                raise Failure("Docker is not installed, or not on your PATH. --clients-only repairs the clients without it.")
            if why := spt_folder.newer(spt_folder.current()):
                raise Failure(why)
            folder_of(home, args, "projects")
            in_the_way = free_ports(home, args)
            kept(home, args)   # A wrong value is refused before anyone types a password.
            folder, args.checked = args.ghidra, None
            args.ghidra = ghidra_or_why(home, args) if args.ghidra else None
            if args.ghidra and args.checked is not None:
                old_login(home, Path(folder).expanduser().resolve(), args.checked)
            # Before the settings are written again, which forgets the folder of an older version.
            plain = old_login(home)
            if not args.ghidra or folder is not True and args.checked is None:
                plain = None   # Its password is not the one that SPT uses.
            if in_the_way:
                can_start(args)
            configure(home, args)
        urls = addresses(args)
        if other:
            adopt(args.home, other)
        if home == parser.get_default("home").resolve() and not args.clients_only:
            lead_there(args)
        chosen = clients.kept(home) | given
        if given:
            write(home / clients.KEPT, json.dumps(chosen) + "\n")
    except (Failure, ghidra_login.Failure, OSError) as exc:
        say(f"Setup stopped: {exc}", "bad", sys.stderr)
        if (home / "token").is_file() and not args.clients_only and not isinstance(exc, Taken):
            say("To repair only the entries in Claude Code and Codex, add --clients-only.", stream=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nSetup stopped. Run it again to finish.", file=sys.stderr)
        return 1
    # Before the servers start: a client needs only the folder, and must not be left with old entries because Docker failed.
    failed = {}
    places, partly, missing = ({}, {}, False) if args.no_clients else set_up_clients(home, urls, chosen, args.replace_entries)
    try:
        if not args.clients_only:
            def begin():
                failed.update(args.broken | (start(home, args) or {}))
                if failed and in_the_way:
                    raise Failure("Not every server started. " + " ".join(f"{name}: {reason}" for name, reason in failed.items()))

            replace(in_the_way, home, begin)
            urls = addresses(args)   # A port can be another one now.
            wrong, notes = answers(home, [name for name in urls if name not in failed])
            none = len(failed) == len(urls) and not any(reason.startswith(GOES_ON) for reason in failed.values())
            failed |= wrong
            write(home / live.REASONS, json.dumps(failed) + "\n")
            show(urls, f"python3.12 {HERE / 'status.py'}" + ("" if home == args.home.resolve() and usual else f" --home {home}"), failed, notes)
            if none:
                raise Failure("No server runs.")
        if plain:
            # Only now, when no server reads the folder any more.
            if (plain[0] / "password").is_file():
                ghidra_login.offer_to_delete(*plain)
            if (plain[1] == ghidra_login.changed(plain[0]) and not ghidra_login.served_from(plain[0])
                    or not (plain[0] / "password").is_file()):
                (home / "old-login.json").unlink(missing_ok=True)
    except (Failure, ghidra_login.Failure, OSError) as exc:
        say(f"Setup stopped: {exc}", "bad", sys.stderr)
        if places:
            say("The clients are set up already. They name a server that does not run, until this is repaired.", "warn", sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nSetup stopped. Run it again to finish.", file=sys.stderr)
        return 1
    if args.no_clients:
        say(f"Clients were not changed. They send the header in {home / 'headers.json'}.")
        stopped = not args.stop_others or looked_at_others(home, args)
        return PARTLY if failed or args.refused else int(not stopped)
    # What is wrong with a server was said already, and is not the fault of a client.
    urls = {name: url for name, url in urls.items() if name not in failed}
    failed = bool(partly or failed or args.refused)
    for name, place in (partly | places).items():
        if place and (problems := prove(home, place, urls, name not in partly)):
            failed = True
            say(f"{clients.TITLES[name]}: its entries are written, but NOT every server answers through them. " + " ".join(problems), "bad", sys.stderr)
    if not args.clients_only and not looked_at_others(home, args):
        failed = True
    if failed:
        say(f"Until this is repaired, an agent can ask from a shell: python3.12 {home / 'connect.py'} spt-source tools", stream=sys.stderr)
    if missing and (steps := windows_steps(home, urls)):
        print(steps)
    return PARTLY if failed else 0


def set_up_clients(home, urls, chosen, replace=False):
    """Write the entries, skills and agents. Returns the clients that have the entries, those with which
    something failed, and whether Claude Code is missing."""
    missing = False
    places, partly, known = {}, {}, clients.set_up(home)
    # A problem with one client must not leave the other one with old entries.
    for name, register in (("claude", claude), ("codex", codex)):
        title, place, choice, found = clients.TITLES[name], None, chosen.get(name), True
        try:
            place = clients.find(name, choice)
            found = register(home, urls, place, replace)
            if found:
                report(place, choice)
                places[name] = place
                known[name] = sorted({*known.get(name, []), str(clients.settings_file(place))})
            else:
                missing = missing or name == "claude"
                say(f"{title}: not found here, so not set up. If you install it here later, run this again.")
                look_alikes(place, choice)
        except (Failure, OSError) as exc:
            partly[name] = None if not place or place.wrong else place
            say(f"{title}: NOT set up: {exc}", "bad", sys.stderr)
            if partly[name]:   # So that `spt servers` shows what is wrong there.
                known[name] = sorted({*known.get(name, []), str(clients.settings_file(place))})
        # Without the right folder, the skills would go to a client that is not in use.
        if not found or not place or place.wrong:
            continue
        # Also after a problem with a server: the skills do not depend on it.
        try:
            notes, errors = skills.install(name, place.folder)
        except Exception as exc:  # whatever it is, the other client still gets its turn
            notes, errors = [], [f"not installed: {exc}"]
        for note in notes:
            say(f"{title}, skills and agents: {note}")
        for error in errors:
            partly.setdefault(name, place)
            say(f"{title}, skills and agents: {error}", "bad", sys.stderr)
    # One whose settings are gone is no client any more.
    write(home / clients.SET_UP, json.dumps({name: [path for path in paths if Path(path).exists()] for name, paths in known.items()}) + "\n")
    return places, partly, missing


if __name__ == "__main__":
    raise SystemExit(main())
