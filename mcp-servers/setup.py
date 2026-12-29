#!/usr/bin/env python3
"""Set up SPT's always-running MCP servers once: token, containers, Codex and Claude Code."""

import argparse
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clients  # noqa: E402
import ghidra_login  # noqa: E402
import person  # noqa: E402
import skills  # noqa: E402
import spt_folder  # noqa: E402
from clients import Failure  # noqa: E402
from person import say  # noqa: E402
import git_checkouts  # noqa: E402  (person finds the folder common)


HERE = Path(__file__).resolve().parent
IMAGE = "registry.internal/security-platform/spt-search:latest"
# Name in the clients: port setting and default port.
SERVERS = {"spt-source": ("SPT_SOURCE_PORT", 8801), "spt-ghidra": ("SPT_GHIDRA_PORT", 8802),
           "spt-search": ("SPT_SEARCH_PORT", 8803)}
ABOUT = {"spt-source": "Searches and traces the code in your checkouts", "spt-ghidra": "Reads the programs of your Ghidra Server",
         "spt-search": "Searches exports, source and documents together"}
TARGET = "/projects"
# Folders the image needs. A projects folder under one of them is mounted at TARGET.
SYSTEM = ("artifacts", "bin", "dev", "documents", "etc", "exports", "index", "lib", "lib64", "opt", "proc", "run", "sbin", "sys", "tmp", "usr", "var")
# The first line in each Codex table that this script writes, so that it never changes a table of yours.
MARK = "# SPT's setup.py wrote this table and updates url and http_headers."
TIMEOUT = 120
# How the servers write their logs: the setting and its values, the default first.
LOGS = {"log_level": ("SPT_LOG_LEVEL", ("info", "debug", "warn", "error")), "log_format": ("SPT_LOG_FORMAT", ("text", "json"))}
# How much memory each server may use, in MiB: the setting, the default, and the smallest and largest value.
MEMORY = {"source_memory_mb": ("SPT_SOURCE_MEMORY_MB", 8192, 2048, 1048576),
          "search_memory_mb": ("SPT_SEARCH_MEMORY_MB", 3072, 1024, 1048576),
          "ghidra_heap_mb": ("SPT_GHIDRA_HEAP_MB", 3072, 512, 32768)}
CORES = re.compile(r"half|all|[1-9][0-9]{0,3}")
GHIDRA_EXTRA_MB = 4096  # What the Ghidra container gets on top of Java's part.
# The exit code when the servers run, but a client or its skills are not set up. scripts/first_run.py reads it.
CLIENTS_FAILED = 3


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
    volume, user = ghidra_login.storage(), owner()[0]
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
    folder = Path(value or spt_folder.part(spt_folder.current(), name)).expanduser().resolve()
    if value is None:
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
    if not folder.is_dir():
        raise Failure(f"There is no folder {folder}.")
    if any(character in str(folder) for character in "\n\r'"):
        raise Failure(f"The path of the {name} folder cannot contain a quote or a line break.")
    return folder


def lead_there(args):
    """Let SPT's folder lead to the exports and documents that the servers read, so that a new export lands there."""
    folder = spt_folder.current()
    folder.mkdir(parents=True, exist_ok=True)
    spt_folder.adopt(folder)
    for name in ("exports", "documents"):
        read = own_folder(getattr(args, name), name)
        if not spt_folder.point(folder, name, read):
            say(f"The servers read {read}, but {folder / name} has files too. Move them there, so that agents can search them.", "warn")
    spt_folder.record(folder)


def target(folder):
    # The same path as on the host keeps linked worktrees working: Git records their full path.
    parts = folder.parts
    return str(folder) if os.name == "posix" and len(parts) > 2 and parts[1] not in SYSTEM else TARGET


def owner():
    """The user of the container: yours, so that it can read your checkouts and nothing else."""
    if os.name != "posix":
        return 1001, 1001
    options = subprocess.run(["docker", "info", "--format", "{{.SecurityOptions}}"], capture_output=True, text=True)
    if options.returncode:
        raise Failure("Docker does not answer. Start Docker, or ask for access to it, then run this again.")
    # Rootless Docker shows your user as root inside the container.
    return (0, 0) if "name=rootless" in options.stdout else (os.getuid(), os.getgid())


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


def configure(home, args):
    """Write the token and the settings. Everything that can be wrong is checked before anything is written."""
    folder = projects_folder(args.projects)
    ghidra = args.ghidra
    remembered = kept(home, args)
    uid, gid = owner()
    exports, documents = own_folder(args.exports, "exports"), own_folder(args.documents, "documents")
    compose = (HERE / "compose.yml").read_text(encoding="utf-8")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Docker would make a missing folder as root.
    (home / "index").mkdir(mode=0o700, exist_ok=True)
    path = home / "token"
    if any([close(file) for file in (path, home / "headers.json")]) and not args.new_token:
        say("Other users of this machine may have been able to read SPT's token until now. The setup closed the file, so a "
            "program of another user cannot read it any more. The token itself still works. If somebody could have a copy, "
            "run mcp-servers/setup.py with all the options of this setup and --new-token. Clients on Windows then need the "
            "new token too.", "warn")
    if args.new_token or not path.exists():
        write(path, secrets.token_urlsafe(32) + "\n")
    token = path.read_text(encoding="utf-8").strip()
    write(home / "headers.json", json.dumps({"Authorization": f"Bearer {token}"}) + "\n")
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


def closed_to_docker(home, image):
    """The first folder of the servers that Docker itself cannot open, or None."""
    text = (home / ".env").read_text(encoding="utf-8")
    for folder in (*re.findall(r"^SPT_(?:PROJECTS|EXPORTS|DOCUMENTS)='(.*)'$", text, re.MULTILINE), str(home / "index")):
        # The engine reads this as CSV, and a path can have a comma.
        mount = '"' + f"source={folder}".replace('"', '""') + '",type=bind,target=/check,readonly'
        done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none", "--entrypoint", "true", "--mount", mount,
                               image],
                              capture_output=True, text=True)
        if done.returncode and folder in done.stderr:
            return folder
    return None


def start(home, images, ghidra=False):
    compose = ["docker", "compose", "--project-directory", str(home), "-f", str(home / "compose.yml")]
    command = [*compose, "up", "--detach", "--wait", "--remove-orphans"]
    # Compose prefers these variables to the settings file. COMPOSE_PROJECT_NAME would even make it remove the
    # containers of another project.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("COMPOSE_", "SPT_"))}
    if not ghidra:
        # Compose leaves a server of an earlier setup running when it is no longer asked for.
        old = [*compose, "--profile", "ghidra"]
        if subprocess.run([*old, "ps", "--all", "--quiet", "ghidra"], env=env, capture_output=True, text=True).stdout:
            subprocess.run([*old, "rm", "--stop", "--force", "ghidra"], env=env, capture_output=True)
            say("spt-ghidra was removed, because this setup is without it. Its entries in Codex and Claude Code are still there.")
    if person.run("Starting the servers", command, env=env):
        for option, image in images.items():
            if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
                raise Failure(f"There is no image {image} on this machine. Build it, load it from a bundle, or name the one that "
                              f"you have with {option}.")
        if closed := "--image" in images and closed_to_docker(home, images["--image"]):
            raise Failure(f"Docker cannot open {closed}, so the servers did not start. Docker opens folders as root, and a network drive "
                          "often gives root no access. Use a folder on a disk of this machine: --projects, --exports and --documents "
                          f"name yours, and --home the one with the settings, which is {home} now.")
        raise Failure("The servers did not start. Docker's message is above. If a port is in use, for example by "
                      "another person's servers, choose others: python3.12 mcp-servers/setup.py --projects FOLDER with "
                      "--source-port, --search-port or --ghidra-port. The guided setup keeps them after that. If "
                      "a server ended at once, the image can be older than this checkout: build it again.")


def helper(home):
    path = str(home / "headers.json")
    return f'type "{path}"' if os.name == "nt" else "cat " + "'" + path.replace("'", "'\\''") + "'"


def claude_entries(path):
    """The servers that Claude Code has for this user, or none when it has no settings yet."""
    try:
        entries = json.loads(path.read_text(encoding="utf-8-sig") or "{}").get("mcpServers", {})
    except FileNotFoundError:
        return {}
    except (ValueError, AttributeError):
        raise Failure(f"{path} cannot be read as JSON.") from None
    return entries if isinstance(entries, dict) else {}


def ours(entry):
    """Whether this script wrote an entry of Claude Code, perhaps for another settings folder or port."""
    return (type(entry) is dict and re.fullmatch(r"http://127\.0\.0\.1:\d+/mcp", str(entry.get("url"))) is not None
            and re.fullmatch(r"""(cat '|type ").*headers\.json['"]""", str(entry.get("headersHelper"))) is not None)


def claude(home, urls, place=None):
    """Register the servers for this user. The token stays in its file, which Claude Code reads when it connects."""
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
        if any(ours(entries.get(name)) for name in urls):
            raise Failure("the claude command is not on your PATH, so the entry from an earlier setup was not updated. "
                          "Run this again from a shell that finds claude.")
        return False
    return each(urls, lambda name, url: claude_entry(place, home, entries, name, url))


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


def claude_entry(place, home, entries, name, url):
    """Add or update one server in Claude Code."""
    old = entries.get(name)
    if name in entries and not ours(old):
        raise Failure(f"it already has an entry of your own for {name}, which was not changed. "
                      "Rename or remove it, then run this again.")
    plain = {"type": "http", "url": url, "headersHelper": helper(home)}
    # Keep what you added to the entry, such as a timeout.
    config = (old or {}) | plain
    # Header names ignore case, so a second one would send an old token too.
    if type(config.get("headers")) is dict:
        config["headers"] = {key: value for key, value in config["headers"].items() if key.lower() != "authorization"}
    if old == config:
        return
    if old:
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


def codex_text(text, name, url, header):
    """Return Codex's settings with one server added or updated, and every other line as it was.

    A comment on the line of the address or of the headers is lost."""
    before = tomllib.loads(text)
    old = before.get("mcp_servers", {}).get(name, {"tool_timeout_sec": TIMEOUT})
    # Keep a header that you added.
    headers = {key: value for key, value in old.get("http_headers", {}).items() if key.lower() != "authorization"}
    headers["Authorization"] = header
    values = {"url": json.dumps(url), "http_headers": "{ " + ", ".join(
        f"{json.dumps(key)} = {json.dumps(value)}" for key, value in headers.items()) + " }"}
    table = re.search(rf"^\[mcp_servers\.{re.escape(name)}\]\n{re.escape(MARK)}\n(?:(?!\[).*\n?)*", text, re.MULTILINE)
    if table:
        if "bearer_token_env_var" in old or "authorization" in map(str.lower, old.get("env_http_headers", {})):
            raise Failure(f"its entry for {name} takes a token from an environment variable, which Codex would send in place "
                          "of the right one. Remove bearer_token_env_var or that header, then run this again.")
        body = table[0]
        for key, value in values.items():
            body = re.sub(rf"^{key} = .*$", lambda _: f"{key} = {value}", body, flags=re.MULTILINE)
        text = text[:table.start()] + body + text[table.end():]
    elif name in before.get("mcp_servers", {}):
        raise Failure(f"it already has an entry of your own for {name}, which was not changed. "
                      "Rename or remove it, then run this again.")
    else:
        lines = [f"[mcp_servers.{name}]", MARK, *(f"{key} = {value}" for key, value in values.items()),
                 f"tool_timeout_sec = {TIMEOUT}"]
        text = (text.rstrip("\n") + "\n\n").lstrip("\n") + "\n".join(lines) + "\n"
    # Read the result as Codex will. Only this server may differ, and only in the values above.
    after = tomllib.loads(text)
    entry = after["mcp_servers"][name]
    wanted = dict(url=url, http_headers=headers)
    if entry | wanted != entry:
        raise ValueError("The entry was not updated.")
    if after != before | {"mcp_servers": before.get("mcp_servers", {}) | {name: old | wanted}}:
        raise ValueError("Other settings would change.")
    return text


def codex(home, urls, place=None):
    """Add or update the servers in Codex's settings."""
    place = place or clients.find("codex")
    clients.look(place)
    folder = place.folder
    if not folder.is_dir() and not place.program:
        return False
    path = folder / "config.toml"
    header = json.loads((home / "headers.json").read_text(encoding="utf-8"))["Authorization"]

    def register(name, url):
        try:
            data = path.read_bytes() if path.exists() else b""
            original = data.decode("utf-8").replace("\r\n", "\n")
            text = codex_text(original, name, url, header)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise Failure(f"{path} was not changed for {name}, because this script cannot add it safely ({exc}). Add it "
                          f"yourself: url {url} and the header in {home / 'headers.json'}.") from None
        if text != original:
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Follow a link, so that a config file kept elsewhere is updated and not replaced.
            windows = b"\r\n" in data and data.count(b"\r\n") == data.count(b"\n")
            write(path.resolve(), text.replace("\n", "\r\n") if windows else text)

    each(urls, register)
    # Without its program, the folder is all there is to know.
    if not place.sure:
        place.sure = not place.program or all(url in clients.ask(place.program, "mcp", "list", "--json", env=place.env).stdout
                                              for url in urls.values())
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


def show(urls, status):
    """Say which servers run, and where."""
    if person.drawn():
        say("The servers run. Docker starts them again when needed.", "good")
        person.ui.box([row for name, url in urls.items() for row in ((name, ABOUT[name]), ("", url))])
        say(f"See what they are doing:\n    {status}")
        return
    print("Running, and started again by Docker when needed:")
    for name, url in urls.items():
        print(f"  {name}  {url}")
    print(f"See what they are doing: {status}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--projects", required=True, help="folder that contains your Git checkouts; agents can read "
                        "every committed file in all of them, including old commits")
    parser.add_argument("--exports", help="folder for finished Ghidra exports, which spt-search indexes by itself; "
                        "default: exports in SPT's folder, which is made if needed")
    parser.add_argument("--documents", help="folder with text documents, which spt-search indexes by itself; "
                        "default: documents in SPT's folder, which is made if needed")
    parser.add_argument("--image", default=IMAGE, help="default: %(default)s")
    parser.add_argument("--source-port", type=int, default=SERVERS["spt-source"][1], help="default: %(default)s")
    parser.add_argument("--search-port", type=int, default=SERVERS["spt-search"][1], help="default: %(default)s")
    parser.add_argument("--ghidra", metavar="FOLDER", nargs="?", const=True, help="also run spt-ghidra for your Ghidra Server. "
                        "The first time, this asks for the login and keeps it in Docker's own storage. With a folder, it takes "
                        "server.json, password and ca.crt from there")
    parser.add_argument("--ghidra-image", metavar="TAG", help="image of the Ghidra reader, for --ghidra")
    parser.add_argument("--ghidra-port", type=int, default=SERVERS["spt-ghidra"][1], help="default: %(default)s")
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
    for name, title in clients.TITLES.items():
        parser.add_argument(f"--{name}", metavar="COMMAND|FOLDER", help=f"the command that starts your {title}, such as a wrapper, or "
                            f"the folder with its settings. Default: the one of the last setup, at first {name}")
    args = parser.parse_args(argv)
    urls = {"spt-source": f"http://127.0.0.1:{args.source_port}/mcp",
            "spt-search": f"http://127.0.0.1:{args.search_port}/mcp"}
    home = args.home.expanduser().resolve()
    try:
        if not shutil.which("docker"):
            raise Failure("Docker is not installed, or not on your PATH.")
        if why := spt_folder.newer(spt_folder.current()):
            raise Failure(why)
        projects_folder(args.projects)
        kept(home, args)   # A wrong value is refused before anyone types a password.
        given = {name: clients.checked(name, getattr(args, name)) for name in clients.TITLES if getattr(args, name) is not None}
        folder, args.checked = args.ghidra, None
        args.ghidra = ghidra_storage(args) if args.ghidra else None
        if args.ghidra and args.checked is not None:
            old_login(home, Path(folder).expanduser().resolve(), args.checked)
        # Before the settings are written again, which forgets the folder of an older version.
        plain = old_login(home)
        if not args.ghidra or folder is not True and args.checked is None:
            plain = None   # Its password is not the one that SPT uses.
        if args.ghidra:
            urls["spt-ghidra"] = f"http://127.0.0.1:{args.ghidra_port}/mcp"
        configure(home, args)
        if home == parser.get_default("home").resolve():
            lead_there(args)
        chosen = clients.kept(home) | given
        if given:
            write(home / clients.KEPT, json.dumps(chosen) + "\n")
        start(home, {"--image": args.image} | ({"--ghidra-image": args.ghidra_image} if args.ghidra else {}), bool(args.ghidra))
        show(urls, f"python3.12 {HERE / 'status.py'}" + ("" if args.home == parser.get_default("home") else f" --home {home}"))
        if plain:
            # Only now, when no server reads the folder any more.
            if (plain[0] / "password").is_file():
                ghidra_login.offer_to_delete(*plain)
            if (plain[1] == ghidra_login.changed(plain[0]) and not ghidra_login.served_from(plain[0])
                    or not (plain[0] / "password").is_file()):
                (home / "old-login.json").unlink(missing_ok=True)
        if args.no_clients:
            say(f"Clients were not changed. They send the header in {home / 'headers.json'}.")
            return 0
    except (Failure, ghidra_login.Failure, OSError) as exc:
        say(f"Setup stopped: {exc}", "bad", sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nSetup stopped. Run it again to finish.", file=sys.stderr)
        return 1
    failed = missing = False
    # A problem with one client must not leave the other one with an old token or port.
    for name, register in (("claude", claude), ("codex", codex)):
        title, place, choice, found = clients.TITLES[name], None, chosen.get(name), True
        try:
            place = clients.find(name, choice)
            found = register(home, urls, place)
            if found:
                report(place, choice)
            else:
                missing = missing or name == "claude"
                say(f"{title}: not found here, so not set up. If you install it here later, run this again.")
                look_alikes(place, choice)
        except (Failure, OSError) as exc:
            failed = True
            say(f"{title}: NOT set up: {exc}", "bad", sys.stderr)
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
            failed = True
            say(f"{title}, skills and agents: {error}", "bad", sys.stderr)
    if missing and (steps := windows_steps(home, urls)):
        print(steps)
    return CLIENTS_FAILED if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
