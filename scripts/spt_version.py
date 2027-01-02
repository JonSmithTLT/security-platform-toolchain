#!/usr/bin/env -S python3.12 -I
"""Move SPT on this machine to another version, and back.

It uses only Python's own library and lives outside every version, in ~/.local/bin, so that it still works when a new
version does not. Each version stays whole: its images in Docker, and its repository and tools in ~/.local/share/spt-version
while another one is in use. A switch only moves folders, moves the tag `latest` and lets the version's own setup start the
servers. Every step looks at what is there, so a switch that was cut off can be repeated or undone at any time.
"""

import argparse
import contextlib
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

HOME = Path.home()
DATA = HOME / ".local/share/spt-version"
COMMAND = HOME / ".local/bin/spt-version"
SAVED = HOME / ".config/spt/setup.json"
SERVERS = HOME / ".config/spt-mcp"
# The one line with the path of SPT's folder, as in mcp-servers/spt_folder.py.
FOLDER = HOME / ".config/spt/folder"
REGISTRY = "registry.internal/security-platform"
# The second name of the images on this machine, and which images SPT gave it to. `spt images --name` writes it.
SECOND = HOME / ".config/spt/image-name.json"
SECOND_NAME = re.compile(r"[a-z0-9]+(?:(?:\.|-+)[a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
# What belongs to a version, outside Docker. The vulnerability data beside the tools does not.
ITEMS = {"spt": HOME / "spt", "spt-pack/tools": HOME / "spt-pack/tools", "spt-pack/rebuild": HOME / "spt-pack/rebuild"}
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?|testing-\d{8}-[0-9a-f]+")
# An image with another name in a later version. The first is of 1.0.
RENAMED = {"rockylinux": "compilers"}
# Only an image with one of these names is SPT's when it comes from another registry.
NAMES = ("native-rocky8", "qa-native", "qa-protocol", "ghidra-reader", "search", "scanners", "frontend", "frontend-node-toolchain",
         "frontend-browser", "tools-base", "compilers", "node")
# Images that only a rebuild needs. A pack can come without them.
BASES = ("tools-base", "compilers")
# What a version before the given one cannot use, once a later one made it.
NOT_BEFORE = [((2, 0), "A protocol fuzzing campaign that began in 2.0 does not go on in {}. Keep its state folder for later."),
              ((2, 0), "A site or script that reads the answers of 2.0 needs its earlier reader again: {} gives them in the older form.")]
# Docker keeps the compressed layers and the unpacked ones.
UNPACKED = 3
SPARE = 1_000_000_000
LOCK = []
STOPS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
INDEX_MINUTES = 15


class Problem(Exception):
    """A message for the person who runs this."""


FAILURES = (Problem, OSError, subprocess.SubprocessError, sqlite3.Error, tarfile.TarError)


def reached(point):
    """A place where a switch can be cut off. The tests do that at each one."""


def say(text="", color=""):
    if color and sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ:
        text = f"\033[{color}m{text}\033[0m"
    # A terminal that was closed must not stop the way back.
    with contextlib.suppress(OSError):
        print(text, flush=True)


def start(command, **options):
    """Run a command out of reach of Ctrl-C, which only this program gets. When this stops, all of the command stops first."""
    # If only this program is killed, what it started goes on. It has the lock, so nothing else begins before it ends.
    with subprocess.Popen([str(part) for part in command], stdin=subprocess.DEVNULL, start_new_session=True, text=True,
                          errors="replace", pass_fds=LOCK, **options) as process:
        try:
            out, err = process.communicate()
        except BaseException:
            # A second Ctrl-C must not cut this short.
            before = {number: signal.signal(number, signal.SIG_IGN) for number in STOPS}
            for number, seconds in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
                until = time.monotonic() + seconds
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, number)
                    while time.monotonic() < until:
                        process.poll()
                        os.killpg(process.pid, 0)
                        time.sleep(0.05)
            for number, handler in before.items():
                signal.signal(number, handler)
            raise
    return subprocess.CompletedProcess(command, process.returncode, out, err)


def run(*command, **options):
    """Run a command and return what it prints. A failure is a Problem with its last words."""
    done = start(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
    if done.returncode:
        words = (done.stderr.strip() or done.stdout.strip()).splitlines()
        raise Problem(f"{' '.join(map(str, command[:3]))} failed. {' '.join(words[-3:])}")
    return done.stdout.strip()


def attempt(*command, **options):
    """What a command prints, or None when it fails."""
    try:
        return run(*command, **options)
    except (Problem, OSError):
        return None


def opened(path, links=True):
    """A file to read, which has to be one. A pipe that somebody put there would never answer."""
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | (0 if links else os.O_NOFOLLOW)), "rb")
    if stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        return stream
    stream.close()
    raise OSError(errno.EINVAL, "this is no file", str(path))


def write(path, text):
    """Replace a file so that a stop or a power cut leaves the old one or the new one."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # A name that nobody can know: somebody else's project could have a link of a known one, which leads to another file.
    number, new = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        with open(number, "w", encoding="utf-8", errors="surrogateescape") as stream:   # A file of somebody else need not be UTF-8.
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            umask = os.umask(0)
            os.umask(umask)
            os.fchmod(stream.fileno(), 0o666 & ~umask)
        os.replace(new, path)
    except BaseException:
        os.unlink(new)
        raise
    folder = os.open(path.parent, os.O_RDONLY)
    os.fsync(folder)
    os.close(folder)


def load_json(path, other):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return other
    except ValueError:
        raise Problem(f"{path} is damaged.") from None


def state():
    return load_json(DATA / "state.json", {"active": None, "previous": None, "versions": {}})


def save(now):
    write(DATA / "state.json", json.dumps(now, indent=2) + "\n")


def pending():
    return load_json(DATA / "pending.json", None)


def order(version):
    """A release as numbers that sort, or None for a testing build. A release comes after its candidates."""
    match = VERSION.fullmatch(version)
    return (*map(int, match.group(1, 2, 3)), int(match[4]) if match[4] else 1 << 30) if match and match[1] else None


# Docker

def all_images():
    """(repository, tag, image ID) of each name that an image has."""
    listed = run("docker", "image", "ls", "--no-trunc", "--format", "{{.Repository}}\t{{.Tag}}\t{{.ID}}")
    return [row for line in listed.splitlines() if (row := line.split("\t"))[1] != "<none>"]


def images(prefix=REGISTRY):
    """{name: {tag: image ID}} for the images of SPT, under its own name or another one."""
    found = {}
    for repository, tag, number in all_images():
        if repository.startswith(f"{prefix}/spt-") and "/" not in repository.removeprefix(f"{prefix}/"):
            found.setdefault(repository.removeprefix(f"{prefix}/spt-"), {})[tag] = number
    return found


@contextlib.contextmanager
def names_locked():
    """One change of the second name at a time. `make -j` ends several builds together."""
    SECOND.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The folder itself, because a lock file that root made in a sudo would shut you out.
    folder = os.open(SECOND.parent, os.O_RDONLY)
    try:
        fcntl.flock(folder, fcntl.LOCK_EX)
        yield
    finally:
        os.close(folder)


def second_name():
    """{"name": the second name or None, "given": {"NAME:TAG": the image ID that SPT gave it to}}."""
    known = load_json(SECOND, {"name": None, "given": {}})
    if not (isinstance(known, dict) and isinstance(known.get("given"), dict)
            and isinstance(known.get("planned", {}), dict) and (known.get("name") is None or isinstance(known["name"], str) and SECOND_NAME.fullmatch(known["name"]))):
        raise Problem(f"{SECOND} is damaged. Delete it, then run spt images --name again.")
    return known


def follow():
    """Do what `follow_name` does if there is a second name."""
    if not second_name()["name"]:
        return [], []
    with names_locked():
        known = second_name()
        if not known["name"]:
            return [], []
        found = follow_name(known)
        save_second(known)
        return found


def save_second(known):
    write(SECOND, json.dumps(known, indent=2) + "\n")


def settle(known, theirs):
    """Write down what a run that was cut off had begun. It can have given a name without doing that."""
    for key, number in known.pop("planned", {}).items():
        if theirs.get(key.partition(":")[0], {}).get(key.partition(":")[2]) == number:
            known["given"][key] = number


def follow_name(known):
    """Let the second name point to the same images as SPT's own. Return (what changed, what is another image).

    An image that came with only the second name, as from a pull, gets SPT's name too. One whose SPT name somebody
    removed does not get it back. No image loses its last name here.
    """
    ours, theirs, given = images(), images(known["name"]), known["given"]
    named = {number for tags in ours.values() for number in tags.values()}
    settle(known, theirs)
    save_second(known | {"planned": {f"{name}:{tag}": number for name, tags in ours.items() for tag, number in tags.items()}})
    changed, differ = [], []
    for name, tag in sorted({(name, tag) for found in (ours, theirs) for name, tags in found.items() for tag in tags}):
        if tag != "latest" and not VERSION.fullmatch(tag) or name not in ours and name not in NAMES:
            continue
        key, here, there = f"{name}:{tag}", ours.get(name, {}).get(tag), theirs.get(name, {}).get(tag)
        own, second = f"{REGISTRY}/spt-{key}", f"{known['name']}/spt-{key}"
        if here and there and here != there and there != given.get(key) and there not in named:
            differ.append((own, second))
            continue
        if here and here != there:
            run("docker", "image", "tag", own, second)
            changed.append(second)
        elif not here and given.get(key) == there:
            # The version in use has no such image, or somebody removed it. The second name goes if another one keeps the image.
            if there in named:
                run("docker", "image", "rm", second)
                changed.append(second)
                given.pop(key)
            continue
        elif not here:
            run("docker", "image", "tag", second, own)
            changed.append(own)
        given[key] = here or there
    return changed, differ


def follow_quietly():
    """After a change of the images. The second name is a help, so a fault in it stops nothing."""
    try:
        for own, second in follow()[1]:
            say(f"  LOOK AT THIS: {second} is another image than {own}. spt images says what to do", "33")
    except FAILURES as exc:
        say(f"  LOOK AT THIS: the second name of the images is not up to date. {exc}", "33")


def in_use(found):
    """The version whose images have the tag `latest`, and the names whose `latest` is an image of your own."""
    versions, own, seen = {}, [], set()
    for name, tags in sorted(found.items()):
        if "latest" in tags:
            same = [tag for tag, number in tags.items() if number == tags["latest"] and VERSION.fullmatch(tag)]
            for tag in same:
                if (tag, tags["latest"]) not in seen:   # An image with an earlier name too counts once.
                    versions.setdefault(tag, []).append(name)
                seen.add((tag, tags["latest"]))
            if not same:
                own.append(name)
    return versions, own


def containers(running=True):
    """(image ID, name, Compose project) of each container."""
    rows = []
    for number in run("docker", "container", "ls", "--quiet", *([] if running else ["--all"])).split():
        # One that has ended since then can be gone.
        found = attempt("docker", "container", "inspect", "--format",
                        '{{.Image}}\t{{.Name}}\t{{index .Config.Labels "com.docker.compose.project"}}', number)
        if found:
            image, name, project = (found + "\t\t").split("\t")[:3]
            rows.append((image, name.removeprefix("/"), project))
    return rows


def free(folder):
    """The free space at a folder that this user may not be able to see, such as Docker's. None when unknown."""
    with contextlib.suppress(OSError):
        return shutil.disk_usage(folder).free
    return None


def device(folder):
    """The number of the disk that a folder is on."""
    return folder.stat().st_dev


# The servers

def settings():
    """The settings of the servers, or None when they are not set up here."""
    try:
        text = (SERVERS / ".env").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    return dict(re.findall(r"^(\w+)='(.*)'$", text, re.MULTILINE)) if (SERVERS / "compose.yml").is_file() else None


def compose(*arguments):
    # Compose prefers these variables to the settings file.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("COMPOSE_", "SPT_"))}
    return run("docker", "compose", "--project-directory", SERVERS, "-f", SERVERS / "compose.yml", "--profile", "ghidra",
               *arguments, env=env)


def account_home():
    with contextlib.suppress(KeyError):
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    return None


def other_home():
    """The home folder that an SPT was set up with, if its servers run and it was another one than now. None otherwise.

    People changed HOME for 1.0 where Docker could not use their own. Clients read their settings from the usual one.
    """
    if settings() or os.path.lexists(SERVERS):
        return None
    homes = {}   # The first is the one that was made last.
    for number in run("docker", "container", "ls", "--quiet").split():
        place = Path(attempt("docker", "container", "inspect", "--format",
                             '{{index .Config.Labels "com.docker.compose.project.working_dir"}}', number) or "/")
        # Nobody else can write to yours.
        if place.parts[-2:] == (".config", SERVERS.name) and os.access(place / ".env", os.W_OK):
            homes.setdefault(place.parent.parent)
    if not homes:
        return None
    account = account_home()
    if account and account.resolve() in {home.resolve() for home in homes} and not (HOME.exists() and account.samefile(HOME)):
        raise Problem(f"The SPT in use is the one of your home folder {account}, but HOME is {HOME} now. Nothing was changed. To move it, run this "
                      f"with HOME={account}.")
    if len(homes) > 1 or ITEMS["spt"].exists() or not (next(iter(homes)) / "spt/mcp-servers/setup.py").is_file():
        raise Problem(f"The servers that run were set up with HOME={' and '.join(map(str, sorted(homes)))}, and this can't move them together with "
                      f"{ITEMS['spt']}. Nothing was changed. The setup of this pack takes them over and keeps the old files, but has no "
                      f"command that leads back:\n    bash spt-pack.sh init --work {shlex.quote(str(next(iter(homes))))}\n"
                      f"If {ITEMS['spt']} is there, move it away first.")
    return next(iter(homes))


@contextlib.contextmanager
def taken_over(home):
    """Let an SPT of another home folder be the one of this one too, with links. They go away if the move does not begin."""
    made, before = [], state()
    try:
        if home:
            # First, so that a run that is killed before the switch leaves links that the next one knows.
            save(before | {"home": str(home)})
            saved = home / ".config/spt/setup.json"
            for live in (*ITEMS.values(), SERVERS):
                there = home / live.relative_to(HOME)
                if there.exists() and not os.path.lexists(live):
                    live.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    live.symlink_to(there)
                    made.append(live)
            if saved.is_file() and not SAVED.exists():
                write(SAVED, saved.read_text(encoding="utf-8"))
                made.append(SAVED)
        yield made
    finally:
        for path in made:
            path.unlink(missing_ok=True)
        if made:
            save(before)


def known_to_a_client():
    """Whether Claude Code or Codex has the servers. A setup can have left them out on purpose."""
    if SERVERS.is_symlink() and SERVERS.resolve().parts[-2:] == (".config", SERVERS.name):
        return True  # Taken over from another home folder, and the clients read this one.
    claude = os.environ.get("CLAUDE_CONFIG_DIR")
    for path in (Path(claude or HOME / ".claude") / ".config.json", Path(claude or HOME) / ".claude.json",
                 Path(os.environ.get("CODEX_HOME") or HOME / ".codex") / "config.toml"):
        with contextlib.suppress(OSError):
            if "spt-source" in path.read_text(encoding="utf-8", errors="replace"):
                return True
    # The setup was told of a wrapper, which has a folder of its own. 1.0 would not know it, and set up others.
    if not (ITEMS["spt"] / "mcp-servers/clients.py").is_file():
        return False
    with contextlib.suppress(OSError, ValueError):
        return bool(json.loads((SERVERS / "clients.json").read_text(encoding="utf-8")))
    return False


def is_second(repository, name, tag):
    """Whether this is the second name of SPT's image, and not of another image that somebody put there."""
    with contextlib.suppress(Problem, OSError):
        known = second_name()
        if known["name"] and repository == f"{known['name']}/spt-{name}":
            number = images(known["name"]).get(name, {}).get(tag)
            return number is not None and (number == known["given"].get(f"{name}:{tag}") or number in images().get(name, {}).values())
    return False


def image_of(now, setting, name):
    """The image that a server is set to, and whether it is one of your own instead of SPT's."""
    usual, chosen = f"{REGISTRY}/spt-{name}", now.get(setting) or "none"
    repository, _, tag = chosen.rpartition(":")
    ours = chosen == "none" or (repository == usual or is_second(repository, name, tag)) and (tag == "latest" or VERSION.fullmatch(tag))
    return (f"{usual}:latest", False) if ours else (chosen, True)


def setup_command(now):
    """The setup of the version in ~/spt, with all settings that the servers have. It would forget one that is left out."""
    command = ["python3.12", "-B", str(ITEMS["spt"] / "mcp-servers/setup.py"), "--projects", now["SPT_PROJECTS"]]
    for option, name in (("--exports", "SPT_EXPORTS"), ("--documents", "SPT_DOCUMENTS"), ("--source-port", "SPT_SOURCE_PORT"),
                         ("--search-port", "SPT_SEARCH_PORT"), ("--ghidra-port", "SPT_GHIDRA_PORT")):
        if now.get(name):
            command += [option, now[name]]
    image = image_of(now, "SPT_MCP_IMAGE", "search")[0]
    command += ["--image", image]   # The setup would keep a second name of the old version's image.
    if now.get("COMPOSE_PROFILES") == "ghidra":
        command += ["--ghidra", "--ghidra-image", image_of(now, "SPT_GHIDRA_IMAGE", "ghidra-reader")[0]]
    # In WSL the clients can be on the Windows side, and the setup prints steps for them.
    if not known_to_a_client() and not os.environ.get("WSL_DISTRO_NAME"):
        command.append("--no-clients")
    return command


def start_servers():
    """Let the setup start the servers and update the clients, their skills and their agents."""
    reasons = SERVERS / "not-started.json"
    reasons.unlink(missing_ok=True)   # 1.0 does not write it, and one of a newer version would say nothing about it.
    done = start(setup_command(settings()), cwd=ITEMS["spt"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                 env=os.environ | {"SPT_SETTINGS_REPEATED": "1"})
    lines = [line for line in done.stdout.splitlines() if not re.match(r" (Container|Network|Volume) ", line)]
    # 3: a server runs, but another one or a client is not completely set up. That is no reason to leave a version.
    if done.returncode not in (0, 3):
        raise Problem("The servers did not start:\n" + "\n".join(lines[-15:]))
    # The setup keeps what works when one server does not start. A version has to start all that ran before.
    with contextlib.suppress(FileNotFoundError):
        if away := {name: why for name, why in json.loads(reasons.read_text(encoding="utf-8")).items() if not why.startswith("It runs, but")}:
            raise Problem("Not every server started:\n" + "\n".join(f"{name}: {why}" for name, why in away.items()))
    for line in lines if os.environ.get("WSL_DISTRO_NAME") else [line for line in lines if "NOT set up" in line or "NOT every server" in line or "NOT working" in line or "NOT updated" in line or "uses" in line and "Another program" in line or "--stop-others" in line or "skills and agents" in line]:
        say(f"  {line}")
    if found := re.findall(r"also here, and not set up.*(--(?:claude|codex) \S+)", done.stdout):
        say(f"  LOOK AT THIS: there is another Claude Code or Codex. If you start that one, set it up too:\n"
            f"    {ITEMS['spt']}/scripts/spt init --for search {' '.join(found)}", "33")


def ask_server(port, tool, arguments):
    """One question to a server, as a client asks it. Return the whole answer as text."""
    token = json.loads((SERVERS / "headers.json").read_text(encoding="utf-8"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    session = {}

    def post(body):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", json.dumps({"jsonrpc": "2.0", **body}).encode(), {
            **token, **session, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
        with opener.open(request, timeout=120) as answer:
            if answer.headers.get("Mcp-Session-Id"):
                session["Mcp-Session-Id"] = answer.headers["Mcp-Session-Id"]
            return answer.read().decode()

    post({"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                    "clientInfo": {"name": "spt-version", "version": "1"}}})
    post({"method": "notifications/initialized"})
    return post({"id": 2, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})


def questions(folder=SERVERS / "index"):
    """Questions whose right answer is known without the servers: from Git, and from the index that they will have."""
    now, found = settings(), []
    if not now:
        return found
    with contextlib.suppress(OSError):
        # A checkout can lie up to three folders deeper, such as in PROJECT/BRANCH.
        projects = Path(now["SPT_PROJECTS"])
        for checkout in (git.parent for depth in range(4) for git in sorted(projects.glob("*/" * depth + "*/.git"))):
            name = str(checkout.relative_to(projects))
            # The servers look into no hidden folder and no checkout, and take no other names.
            if not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,63}(/[A-Za-z0-9][\w.-]{0,63})*", name, re.ASCII) or any(
                    os.path.lexists(projects / place / ".git") for place in Path(name).parents):
                continue
            if known := in_one_file(checkout):
                word, path = known
                found.append({"port": now["SPT_SOURCE_PORT"], "tool": "search_source",
                              "arguments": {"repository": name, "query": word}, "answer": [path]})
                break
    index = folder / "index.sqlite"
    if index.is_file():
        with contextlib.suppress(sqlite3.Error), contextlib.closing(sqlite3.connect(f"{index.as_uri()}?mode=ro", uri=True)) as db:
            versions = db.execute("SELECT 1 FROM sqlite_master WHERE name = 'has'").fetchone()     # An index of before has none.
            # Not a record that is only in another version of a repository, which a plain question does not find.
            for name, collection in db.execute("SELECT record.name, program.name FROM record JOIN program ON program.id = "
                                               f"record.program WHERE {'' if versions is None else 'record.id NOT IN (SELECT record.id FROM record JOIN has USING (file)) AND '}length(record.name) BETWEEN 6 AND 60 LIMIT 2000"):
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]+", name) and re.fullmatch(r"[\w@./ -]+", collection, re.ASCII):
                    found.append({"port": now["SPT_SEARCH_PORT"], "tool": "search",
                                  "arguments": {"query": name, "collection": collection}, "answer": [name, collection]})
                    break
    return found


def still_true(asked):
    """Without the questions whose file or name has changed since a move was cut off."""
    now = questions()
    return [question for question in asked if question in now]


def in_one_file(repository):
    """A word that only one committed file of a repository has, and that file."""
    listed = attempt("git", "-C", repository, "ls-tree", "-r", "-z", "--name-only", "HEAD") or ""
    names = [name for name in listed.split("\0") if re.fullmatch(r"[\w./-]+\.(c|h|cc|cpp|py|md|txt|java|js|ts|go|rs|sh)", name)]
    for name in names[:20]:
        text = attempt("git", "-C", repository, "show", f"HEAD:{name}") or ""
        for word in sorted(set(re.findall(r"\b[A-Za-z][A-Za-z0-9_]{7,40}\b", text[:100_000])), key=len, reverse=True)[:5]:
            if attempt("git", "-C", repository, "grep", "-l", "-i", "-F", "-e", word, "HEAD") == f"HEAD:{name}":
                return word, name
    return None


def healthy():
    """[(name, image ID)] of the servers. One that is not healthy is a Problem."""
    found = []
    for number in compose("ps", "--all", "--quiet").split():
        image, name, health = run("docker", "container", "inspect", "--format",
                                  "{{.Image}} {{.Name}} {{if and .State.Running .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", number).split(" ")
        if health != "healthy":
            raise Problem(f"The server {name.removeprefix('/')} is not healthy. Docker says: {health}.")
        found.append((name.removeprefix("/"), image))
    if not found:
        raise Problem("No server is running.")
    return found


def is_right(question):
    """Whether a server gives the known answer."""
    until = time.monotonic() + INDEX_MINUTES * 60
    while True:
        try:
            answer = ask_server(question["port"], question["tool"], question["arguments"])
        except (OSError, ValueError) as exc:
            raise Problem(f"The server on port {question['port']} did not answer: {exc}") from None
        # A version can bring the index up to date first. On a network drive it first makes sure that no other machine uses it.
        if not any(code in answer for code in ("INDEX_UPGRADING", "STARTING")) or time.monotonic() > until:
            return all(part in answer for part in question["answer"])
        time.sleep(5)


def check(version, latest, asked, strict):
    """The servers must be healthy and run the images of this version. A wrong answer is a Problem, or only said if not strict.
    Return whether all was right."""
    now = settings()
    if not now:
        return True
    wanted = set()
    for setting, name in (("SPT_MCP_IMAGE", "search"), ("SPT_GHIDRA_IMAGE", "ghidra-reader")):
        image, own = image_of(now, setting, name)
        wanted.add(attempt("docker", "image", "inspect", "--format", "{{.Id}}", image) if own else latest.get(name))
    running = healthy()
    for name, image in running:
        if image not in wanted:
            raise Problem(f"The server {name} does not run the image of {version}.")
    right = 0
    for question in asked:
        if is_right(question):
            right += 1
            continue
        text = f"{question['tool']} did not find {question['arguments']['query']} in {' of '.join(question['answer'])}."
        if strict:
            raise Problem(text)
        say(f"  LOOK AT THIS: the servers run, but {text}", "33")
    say(f"  ok  {len(running)} servers are healthy" + (f". Right answers to real questions: {right} of {len(asked)}" if asked else ""))
    return right == len(asked)


def can_start(version, folder):
    """What the setup of a version needs to start the servers. Without it, nothing may stop."""
    for item, live in ITEMS.items():
        path = DATA / version / item if os.path.lexists(DATA / version / item) else live
        if path.is_symlink() and not path.exists():
            raise Problem(f"{version} is not whole any more: {path} leads to {os.readlink(path)}, which is gone. Nothing was changed.")
    now = settings()
    if not now:
        return
    known = attempt("grep", "-ohE", "^LAYOUT = [0-9]+", folder / "mcp-servers/spt_folder.py")
    layout = 0
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):  # As in mcp-servers/spt_folder.py.
        layout = int(json.loads((own_folder() / ".spt-folder.json").read_text(encoding="utf-8"))["layout"])
    if known and layout > int(known.split()[-1]):
        raise Problem(f"A newer SPT changed {own_folder()}, and {version} could damage it. Nothing was changed.")
    if not (folder / "mcp-servers/setup.py").is_file():
        raise Problem(f"The servers are set up, but the repository of {version} is not in {folder}, so nothing could start them again. "
                      "Nothing was changed.")
    for name in ("SPT_PROJECTS", "SPT_EXPORTS", "SPT_DOCUMENTS"):
        if now.get(name) and not Path(now[name]).is_dir():
            raise Problem(f"The servers read {now[name]}, which is not there, so they could not start again. Nothing was changed.")


def own_folder():
    """SPT's folder, if it was named."""
    with contextlib.suppress(OSError):
        line = FOLDER.read_text(encoding="utf-8").strip()
        return Path(line) if line.startswith("/") else None
    return None


def try_examples(names):
    """Run the example of each image, as the guided setup does, but in a folder of its own."""
    # Docker can be unable to open the home folder, and was able to open SPT's folder when it got its place.
    work = (own_folder() or DATA) / "upgrade-check"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    code = ("import sys\nsys.path.insert(0, 'scripts')\nimport first_run\n"
            "known = {name for job in first_run.JOBS.values() for name in job[1]}\n"
            "names = [name for name in sys.argv[1:] if name in known]\n"
            "sys.exit(sum([not first_run.example(name) for name in names]))")
    env = os.environ | {"HOME": str(work), "DOCKER_CONFIG": os.environ.get("DOCKER_CONFIG") or str(HOME / ".docker")}
    if start(["python3.12", "-B", "-c", code, *names], cwd=ITEMS["spt"], env=env).returncode:
        raise Problem(f"An example failed. What it printed is in {work}.")
    shutil.rmtree(work, ignore_errors=True)


# The search index

def index_format(folder):
    """The number of the format of an index, or None when there is none that can be read."""
    path = folder / "index.sqlite"
    if not path.is_file():
        return None
    with contextlib.suppress(sqlite3.Error), contextlib.closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as db:
        return db.execute("PRAGMA user_version").fetchone()[0]
    return None


def format_of(repository):
    """The number of the format that a version reads."""
    try:
        return int(re.search(r"^VERSION = (\d+)", (repository / "commands/search_index.py").read_text(encoding="utf-8"), re.MULTILINE)[1])
    except (OSError, TypeError):
        return None


def move_index(source, target):
    """Move an index. SPT's folder can be on another disk than the versions, where a folder must be copied."""
    try:
        os.rename(source, target)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
    copy, gone = target.with_name(f"{target.name}.copy"), source.with_name(f"{source.name}.gone")
    for left in (copy, gone):
        shutil.rmtree(left, ignore_errors=True)
    shutil.copytree(source, copy)
    os.sync()
    # A stop in between leaves no index, and the server makes a new one. It never leaves the same one under two versions.
    os.rename(source, gone)
    os.rename(copy, target)
    shutil.rmtree(gone, ignore_errors=True)


def live_index():
    """The folder of the index in use. It can be a link, or lie behind one."""
    return (SERVERS / "index").resolve()


def index_of(version):
    """Where a version finds its index again. A large one on another disk, such as a network drive, stays on that disk: the one of the
    home folder can be too small for it."""
    live, kept = live_index(), DATA / version / "index"
    if kept.is_dir() or not live.parent.is_dir() or not DATA.is_dir() or device(live.parent) == device(DATA):
        return kept
    return live.with_name(f"index-of-{version}")


def size(folder):
    return sum(path.stat().st_size for path in folder.glob("*"))


def place_index(target, other):
    """Give a version an index that it can read. The servers are stopped."""
    live, back, aside = live_index(), index_of(target), index_of(other)
    if back.is_dir():
        # This version left its index here, because the other one changed the format.
        if live.exists():
            shutil.rmtree(aside, ignore_errors=True)
            aside.parent.mkdir(parents=True, exist_ok=True)
            move_index(live, aside)
            reached("index aside")
        move_index(back, live)
        return
    here = repository(target)
    if live.is_dir() and not aside.exists() and (live / "index.sqlite").exists() and index_format(live) != format_of(here):
        if (index_format(live) or 0) > (format_of(here) or 0):
            say(f"  {target} can't read the search index of {other}, so it makes a new one from your exports and repositories. A large export takes a while")
            aside.parent.mkdir(parents=True, exist_ok=True)
            move_index(live, aside)
            live.mkdir(mode=0o700)
            return
        copy = aside.with_name(f"{aside.name}.copy")
        shutil.rmtree(copy, ignore_errors=True)
        if size(live) + SPARE > (free(live.parent) or 0) and aside.parent == live.parent:
            say(f"  There is no room in {live.parent} for a copy of the old search index. After a way back, {other} would make its index again")
            return
        say("  The new version changes the format of the search index, so a copy of the old one stays")
        shutil.copytree(live, copy)
        os.sync()
        reached("index copied")
        os.rename(copy, aside)


# A switch

def repository(version):
    """Where the repository of a version is now: in its own folder, or in use."""
    kept = DATA / version / "spt"
    return kept if kept.exists() else ITEMS["spt"]


def place(target, other, versions):
    """Put the folders of one version into use, and those of the other one aside."""
    for item, live in ITEMS.items():
        want, aside = DATA / target / item, DATA / other / item
        has = item in versions[target]["items"]
        if want.exists() or not has:
            if live.exists():
                if aside.exists():
                    raise Problem(f"{live} and {aside} are both there. Move the one away that is not SPT's, then run this again.")
                aside.parent.mkdir(parents=True, exist_ok=True)
                os.rename(live, aside)
                reached(f"{item} aside")
            if has:
                live.parent.mkdir(parents=True, exist_ok=True)
                os.rename(want, live)
                reached(f"{item} in use")
        elif not live.exists():
            raise Problem(f"{live} of {target} is missing.")


def place_tags(target, versions):
    """Let `latest` name the images of one version."""
    wanted, found = versions[target]["latest"], images()
    for name, number in wanted.items():
        if found.get(name, {}).get("latest") != number:
            run("docker", "image", "tag", number, f"{REGISTRY}/spt-{name}:latest")
            reached(f"tag of {name}")
    for name, tags in found.items():
        # An image that this version does not have. It keeps its other name.
        if name not in wanted and "latest" in tags and list(tags.values()).count(tags["latest"]) > 1:
            run("docker", "image", "rm", f"{REGISTRY}/spt-{name}:latest")


def writes_note(folder):
    """The program of a version that writes the note for agents, or None. An earlier version can't do what that note says."""
    program = folder / "scripts/allow_agents.py"
    with contextlib.suppress(OSError):
        if '"--note"' in program.read_text(encoding="utf-8"):
            return program
    return None


def switch(target, other, now, asked, strict):
    versions = now["versions"]
    if settings():
        say("  Stopping the servers")
        compose("stop")
        reached("servers stopped")
        place_index(target, other)
    reached("index placed")
    say(f"  Putting {target} in place")
    place(target, other, versions)
    place_tags(target, versions)
    if not writes_note(repository(target)) and (program := writes_note(repository(other))):
        command = ["python3.12", "-I", "-B", str(program), "--note", "out"]
        if start(["timeout", "300", *command]).returncode:
            say(f"  LOOK AT THIS: agents still get the note about SPT, and {target} can't do what it says. To take it out, run\n    {shlex.join(command)}", "33")
        reached("note taken out")
    if versions[target]["setup"] is None:
        SAVED.unlink(missing_ok=True)
    else:
        write(SAVED, versions[target]["setup"])
    reached("setup written")
    if settings():
        say("  Starting the servers")
        start_servers()
        reached("servers started")
    return check(target, versions[target]["latest"], asked, strict)


def commit(now, active, previous):
    """From here on the version counts as the one in use."""
    now["active"], now["previous"] = active, previous
    save(now)
    reached("saved")
    (DATA / "pending.json").unlink(missing_ok=True)
    if (ITEMS["spt"] / "scripts/menu.py").is_file():
        with contextlib.suppress(OSError):   # Only a shorter way to type it.
            launcher(ITEMS["spt"])


def as_it_is(version, found, now):
    """What the version in use has now, exactly, for the way back to it."""
    latest, before = {}, now["versions"].get(version, {}).get("latest", {})
    for name, tags in found.items():
        if "latest" in tags:
            same = [tag for tag, number in tags.items() if number == tags["latest"] and VERSION.fullmatch(tag)]
            # Loading an image from the pack of another version moves `latest`. An image without a version is your own.
            number = tags["latest"] if version in same or not same else tags.get(version) or before.get(name)
            if number:
                latest[name] = number
    return {"latest": latest,
            "items": [item for item, live in ITEMS.items() if live.exists()],
            "setup": SAVED.read_text(encoding="utf-8") if SAVED.exists() else None}


def keep_own(version, found):
    """Give an image of your own that is only `latest` one more name. Docker's cleanup would take one without any."""
    for name, tags in found.items():
        if "latest" in tags and list(tags.values()).count(tags["latest"]) == 1:
            tag, number = f"own-{version}", 1
            while tag in tags:
                number += 1
                tag = f"own-{version}-{number}"
            run("docker", "image", "tag", tags["latest"], f"{REGISTRY}/spt-{name}:{tag}")


def find_images(version, now):
    """Check that Docker still has every image of a version, before anything stops. Loading its pack again brings one back."""
    found, record = images(), now["versions"][version]
    everything = {number for tags in found.values() for number in tags.values()}
    gone = []
    for name, number in record["latest"].items():
        if number not in everything:
            if version in found.get(name, {}):
                record["latest"][name] = found[name][version]
            else:
                gone.append(name)
    if gone:
        raise Problem(f"Docker no longer has these images of {version}: {', '.join(gone)}. Nothing was changed. Get the pack of "
                      f"{version} again and run this in its folder, then repeat the command:\n"
                      f"    bash spt-pack.sh load {' '.join(name for name in gone)}")


def no_jobs(found):
    """A job that runs now would end up between two versions."""
    ours = {number for tags in found.values() for number in tags.values()}
    busy = [name for image, name, project in containers() if image in ours and not project.startswith("spt-mcp-")]
    if busy:
        raise Problem(f"These jobs still run: {', '.join(busy)}. Let them end or stop them, then run this again. "
                      "A fuzzing campaign with a state folder goes on later with --resume.")


@contextlib.contextmanager
def alone():
    """Only one of these at a time."""
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (DATA / "lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Problem("spt-version is already at work in another window, or something that it started has not ended yet. "
                          "Try again in a minute.") from None
        for number in (signal.SIGTERM, signal.SIGHUP):
            # nohup has it ignored.
            if signal.getsignal(number) != signal.SIG_IGN:
                signal.signal(number, hang_up)
        LOCK[:] = [stream.fileno()]
        try:
            yield
        finally:
            LOCK.clear()


def hang_up(*_):
    raise KeyboardInterrupt


def write_down(older, newer, asked):
    """From here on, `back` leads to the older version and `finish` to the newer one, whatever happens."""
    # The folders that were made for this must be on the disk before anything relies on them.
    os.sync()
    write(DATA / "pending.json", json.dumps({"from": older, "to": newer, "questions": asked}) + "\n")
    reached("written down")


def carry_out(target, other, now, asked):
    """Move to a newer version, check it, and go back without being asked if that fails."""
    write_down(other, target, asked)
    try:
        switch(target, other, now, asked, strict=True)
        say("  Trying the example of each image, a minute or two")
        # Real servers have answered already, and the example of `search` would start two more, on ports that can be taken.
        try_examples([name for name in now["versions"][target]["latest"] if name != "search" or not asked
                      or image_of(settings(), "SPT_MCP_IMAGE", "search")[1]])
        reached("checked")
        commit(now, target, other)
        return
    except (*FAILURES, KeyboardInterrupt) as exc:
        reason = "It was stopped." if isinstance(exc, KeyboardInterrupt) else str(exc)
    say(f"\n{target} did not pass: {reason}", "31")
    say(f"\nGOING BACK TO {other}", "1")
    # A second Ctrl-C must not leave it in the middle.
    for number in STOPS:
        signal.signal(number, signal.SIG_IGN)
    try:
        right = switch(other, target, now, asked, strict=False)
    except FAILURES as exc:
        raise Problem(f"Going back did not work either: {exc}\n{both_here()}") from None
    commit(now, other, None)
    raise Problem(f"{target} is not in use, for the reason above. {other} is in use again, "
                  + ("and it passed its check." if right else "but look at the wrong answer above."))


def both_here():
    return (f"Nothing is lost: both versions are still here. When the cause is gone, run one of these:\n"
            f"    {called()} back\n    {called()} finish")


def called():
    """How to call this program: by its name if the shell finds it."""
    return "spt-version" if shutil.which("spt-version") == str(COMMAND) else shlex.quote(str(COMMAND))


def install():
    """Keep this program outside the versions, before the first change."""
    text = Path(__file__).read_text(encoding="utf-8")
    if COMMAND.exists() and "Move SPT on this machine to another version, and back." not in COMMAND.read_text(errors="replace"):
        raise Problem(f"{COMMAND} is another program. Move it away, then run this again.")
    write(COMMAND, text)
    COMMAND.chmod(0o755)


# The commands

def launcher(folder):
    """Put `spt` into ~/.local/bin, so that it works from any folder. Return its path, or None when another program has the name."""
    path, mark = COMMAND.with_name("spt"), "# Starts SPT from any folder. The setup of SPT wrote this."
    if os.path.lexists(path) and mark not in (path.read_text(errors="replace") if path.is_file() else ""):
        return None
    program = shlex.quote(str(folder / "scripts/spt"))
    write(path, f"""#!/bin/sh
{mark}
[ -f {program} ] || {{ echo "SPT is not in" {shlex.quote(str(folder))} "any more. Run scripts/spt init in its new folder." >&2; exit 1; }}
exec python3.12 -I -B {program} "$@"
""")
    path.chmod(0o755)
    return path


def unfinished():
    if left := pending():
        raise Problem(f"A move between {left['from']} and {left['to']} did not finish. Choose one of them:\n"
                      f"    {called()} finish    puts {left['to']} into use\n    {called()} back      puts {left['from']} into use")


def pack_images(pack):
    """{name: (layers, the archives that it needs)} from a pack."""
    rows = [line.split("\t") for line in (pack / "images.tsv").read_text(encoding="utf-8").splitlines()]
    return {row[0]: (row[2], [*(row[3].split() if len(row) > 3 else []), row[0]]) for row in rows}


def older_names(pack):
    """{earlier name of an image: its name} from a pack. Who uses an earlier name gets that image by it."""
    rows = [line.split("\t") for line in (pack / "images.tsv").read_text(encoding="utf-8").splitlines()]
    return {old: row[0] for row in rows if len(row) > 4 for old in row[4].split()}


def archive(pack, name):
    return sorted((pack / "images").glob(f"{name}.tar.gz*"))


def commit_of(pack):
    return re.search(r"^SPT commit `([0-9a-f]+)`", (pack / "CONTENTS.md").read_text(encoding="utf-8"), re.MULTILINE)[1]


def has_commit(folder, commit):
    return attempt("git", "-C", folder, "merge-base", "--is-ancestor", commit, "HEAD") is not None


def note_files(pack, version):
    """Write down what the archives of a pack put beside the repository. `remove` deletes nothing else."""
    path = DATA / version / "unpacked.json"
    if path.exists():
        return
    known = {}
    for part in ("tools", "rebuild"):
        files = sorted((pack / "other").glob(f"{part}.tar.gz*"))
        if files:
            with subprocess.Popen(["cat", *files], stdout=subprocess.PIPE) as whole, tarfile.open(fileobj=whole.stdout, mode="r|gz") as archived:
                known[part] = {member.name.removeprefix("./"): [member.size, int(member.mtime)] for member in archived if not member.isdir()}
    write(path, json.dumps(known))


def layers_of(tag):
    listed = attempt("docker", "image", "inspect", "--format", "{{range .RootFS.Layers}}{{println .}}{{end}}", tag)
    return listed and hashlib.sha256(("\n".join(listed.split()) + "\n").encode()).hexdigest()


def is_aside(version):
    """Whether the repository of a version is kept apart, so that another version is in use, whatever `latest` names."""
    kept = DATA / version / "spt"
    return kept.exists() and ITEMS["spt"].exists() and (
        attempt("git", "-C", kept, "rev-parse", "HEAD") != attempt("git", "-C", ITEMS["spt"], "rev-parse", "HEAD"))


def look(pack, now):
    """What an upgrade would do. This changes nothing."""
    packed, found = pack_images(pack), images()
    target = (pack / "images.tsv").read_text(encoding="utf-8").split("\t")[1].rpartition(":")[2]
    if not VERSION.fullmatch(target):
        raise Problem(f"The version {target} of this pack is not a release or a testing build.")
    versions, own = in_use(found)
    here = ITEMS["spt"].exists() and has_commit(ITEMS["spt"], commit_of(pack))
    newer = [version for version in versions if order(version) and order(target) and order(version) > order(target)]
    if here and target in versions and not newer:
        active = target
    else:
        known = any(now["active"] in tags for tags in found.values()) and now["active"] != target
        # The new images can have the name `latest` already, from `load` or from another person who uses the same Docker.
        older = {version: names for version, names in versions.items() if version != target and not is_aside(version)}
        if not older and target in versions and ITEMS["spt"].exists():
            older = {tag: [name for name in found if tag in found[name]] for tags in found.values() for tag in tags
                     if VERSION.fullmatch(tag) and tag != target and not is_aside(tag)}
            if now["active"] in older:
                older = {now["active"]: older[now["active"]]}
            if len(older) != 1:
                raise Problem(f"The images of {target} are in use, but {ITEMS['spt']} is from another version. Run bash spt-pack.sh load "
                              "in the folder of the pack that it came from, then run this again.")
        if not older and not versions and not known:
            raise Problem("There is no SPT from a pack on this machine. Set this one up: bash spt-pack.sh init")
        if not older and not known and target not in versions and not (here and any(target in tags for tags in found.values())):
            raise Problem(f"Docker no longer has the images of the version in {ITEMS['spt']}. Run bash spt-pack.sh load in the folder of "
                          "the pack that it came from, then run this again. Nothing was changed.")
        # An image that a later version no longer has can still be `latest` from the time before.
        # What was in use last can be out of date too, after a move by hand, so it only decides a tie.
        active = max(older, key=lambda version: (len(older[version]), version == now["active"]), default=now["active"] if known else target)
        if len(older) > 1 and active != now["active"] and 2 * len(older[active]) <= sum(map(len, older.values())):
            listed = "\n".join(f"    {version}: {', '.join(names)}" for version, names in older.items())
            raise Problem(f"Images of several versions are here, and it is not clear which one you use:\n{listed}\nRun "
                          "bash spt-pack.sh load in the folder of the pack that you use, then run this again.")
    if active == target:
        # Loading an image of another pack moves its name.
        moved = [name for name, tags in found.items() if target in tags and tags.get("latest") != tags[target]
                 and any(VERSION.fullmatch(tag) and number == tags.get("latest") for tag, number in tags.items())]
        raise Problem(f"{target} is already in use." + (f" But the name latest of {', '.join(moved)} is on another version. This puts it "
                                                        f"right, in the folder of this pack: bash spt-pack.sh load {' '.join(moved)}" if moved else ""))
    if order(target) and order(active) and order(target) < order(active):
        raise Problem(f"{active} is in use, and {target} is older. To go back to an earlier version: {called()} back")
    names, left, renamed = [], [], RENAMED | older_names(pack)
    # Also what was added in the new version, before a way back.
    for name in dict.fromkeys([*(name for name in found if "latest" in found[name]), *now["versions"].get(target, {}).get("latest", [])]):
        name = renamed.get(name, name) if name not in packed else name
        if name not in packed:
            left.append(name)
        elif all(archive(pack, part) for part in packed[name][1]):
            names.append(name)
        elif name not in BASES:
            missing = [part for part in packed[name][1] if not archive(pack, part)]
            raise Problem(f"You use the image {name}, and the pack lacks its files: images/{', images/'.join(missing)}. "
                          "Copy them into the pack, then run this again.")
    names = [name for name in packed if name in names]
    to_load = [name for name in names if layers_of(f"{REGISTRY}/spt-{name}:{target}") != packed[name][0]]
    return {"active": active, "target": target, "names": names, "load": to_load, "left": left, "own": own, "found": found}


def fits(pack, plan):
    """Stop when the space is too small, and return what the images need."""
    parts = {part for name in plan["load"] for part in pack_images(pack)[name][1]}
    needed = UNPACKED * sum(path.stat().st_size for part in parts for path in archive(pack, part))
    tools = UNPACKED * sum(path.stat().st_size for path in pack.glob("other/tools.tar.gz*"))
    # On another disk it stays there, and without room for a copy the move goes on.
    index = size(live_index()) if settings() and index_of(plan["active"]).is_relative_to(DATA) else 0
    root = Path(attempt("docker", "info", "--format", "{{.DockerRootDir}}") or "/none")
    # With its newer kind of store, Docker leaves the images to containerd.
    stores = [Path("/var/lib/containerd")] if "containerd.snapshotter" in (attempt("docker", "info", "--format", "{{.DriverStatus}}") or "") else []
    rooms = [(free(folder), device(folder)) for folder in (root, *stores) if folder.exists()]
    room, disk = min(rooms, default=(None, None))
    home, extra = free(HOME), index + tools
    if disk == device(HOME):
        needed_here, extra = needed + extra, needed + extra
    else:
        needed_here = needed
    for what, need, here in (("Docker's images", needed_here, room), ("your home folder", extra, home)):
        if here is not None and need + SPARE > here:
            raise Problem(f"There is too little space for {what}: {(need + SPARE) / 1e9:.0f} GB are needed, and {here / 1e9:.0f} GB "
                          "are free. Nothing was changed.")
    return needed


def movable(active, home):
    """The folders of a version must be plain ones that a rename can move, without anything of yours in them."""
    now = settings() or {}
    for item, live in ITEMS.items():
        if live.exists() and (DATA / active / item).exists():
            raise Problem(f"{active} seems to be in use, but its folder {DATA / active / item} is kept apart, and {live} is there too. "
                          f"Nothing was changed. Look at both with git log. If {live} is from another version, move the older one of them away.")
        # The links of taken_over() are fine: a rename moves the link.
        if live.is_symlink() and not (home and live.resolve() == (Path(home) / live.relative_to(HOME)).resolve()):
            raise Problem(f"{live} is a link. Put the folder itself there, then run this again.")
        if live.exists() and live.lstat().st_dev != DATA.stat().st_dev:
            raise Problem(f"{live} is on another disk than {DATA}, so it can't be moved there in one step.")
        for name in ("SPT_PROJECTS", "SPT_EXPORTS", "SPT_DOCUMENTS"):
            if now.get(name) and Path(now[name]).is_relative_to(live.resolve()):
                raise Problem(f"The servers read {now[name]}, which is inside {live}. Move that folder out, and run "
                              "mcp-servers/setup.py with its new place first.")


def upgrade(pack, yes):
    unfinished()
    home, known = other_home(), state()
    if not home and known.get("home") and not known["versions"]:
        home = Path(known["home"])      # The run before this one was killed while it prepared.
    with taken_over(home) as taken:
        upgrade_here(pack, yes, home, taken)


def upgrade_here(pack, yes, home, taken):
    now = state()
    plan = look(pack, now)
    active, target, found = plan["active"], plan["target"], plan["found"]
    movable(active, home or now.get("home"))
    no_jobs(found)
    can_start(active, ITEMS["spt"])
    needed = fits(pack, plan)
    say(f"MOVE FROM {active} TO {target}", "1")
    if home:
        say(f"  From      {home}, which was HOME when {active} was set up. Its files stay there, and from now on SPT is used from {HOME}")
    say(f"  Images    {', '.join(plan['names'])}")
    say(f"  Space     about {needed / 1e9:.0f} GB more for Docker, until you remove {active}")
    if now_set := settings():
        say("  Servers   stop for the switch, and come back with the same settings")
        for setting, name in (("SPT_MCP_IMAGE", "search"), ("SPT_GHIDRA_IMAGE", "ghidra-reader")):
            image, own = image_of(now_set, setting, name)
            if own:
                say(f"  Yours     the servers use your image {image}, and go on with it")
    if plan["left"]:
        say(f"  Gone      {target} has no {', '.join(plan['left'])}")
    for name in [name for name in plan["own"] if name not in plan["left"]]:
        say(f"  Yours     {name} is an image that you put there yourself. {target} starts with its own")
    before = now["versions"].get(target, {}).get("latest", {})
    for name in [name for name in plan["names"] if any(tag.startswith("own-") and number == before.get(name) for tag, number in found.get(name, {}).items())]:
        say(f"  Yours     {name} was an image of your own in {target}. It is still here, and {target} starts with its own")
    changes = own_changes(ITEMS["spt"])
    if changes:
        say(f"  Changes   you changed files in {ITEMS['spt']}. They stay with {active}, in {DATA / active / 'spt'}")
    say(f"  Way back  {called()} back")
    if not yes:
        if not sys.stdin.isatty():
            raise Problem("There is no terminal to ask in. Give --yes to start.")
        if input("\nStart? [y/N]: ").strip().lower() not in ("y", "yes"):
            say("Nothing was changed.")
            return
    install()
    say(f"\nPREPARING {target}. {active} stays in use", "1")
    if plan["load"]:
        if start(["bash", pack / "spt-pack.sh", "load", "--version-only", *plan["load"]]).returncode:
            raise Problem(f"The new images were not loaded. {active} is still in use.")
    folder = DATA / target
    if (folder / "spt").exists() and not has_commit(folder / "spt", commit_of(pack)):
        # The same version, but made from another commit.
        aside = DATA / f"{target}.{int(time.time())}"
        os.rename(folder, aside)
        say(f"  You had {target} from another commit before. Its folders are in {aside} now. Delete them if you don't need them.")
    parts = ["other/tools"]
    if ITEMS["spt-pack/rebuild"].exists() and list(pack.glob("other/rebuild.tar.gz*")):
        parts.append("other/rebuild")
    run("bash", pack / "spt-pack.sh", "prepare", folder, *parts)
    note_files(pack, target)
    # The old version came without such a list. Without its pack, `remove` keeps those folders.
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError, tarfile.TarError, EOFError):
        older = Path(json.loads(SAVED.read_text(encoding="utf-8"))["pack"])
        if f":{active}\t" in (older / "images.tsv").read_text(encoding="utf-8"):
            note_files(older, active)
    # What does not work now would look like a fault of the new version, and could not come back either.
    asked = []
    if settings():
        try:
            healthy()
            asked = [question for question in questions() if is_right(question)]
        except Problem as exc:
            raise Problem(f"The servers of {active} do not work now: {exc} Repair or start them first:\n"
                          f"    {shlex.join(setup_command(settings()))}\n{active} is still in use.") from None
    if home and not FOLDER.exists():
        # The new exports and results go where Docker can use the disk.
        write(FOLDER, f"{home / 'spt-data'}\n")
        taken.append(FOLDER)
    earlier = [old for old, name in older_names(pack).items() if name in plan["names"]]
    for old in earlier:
        run("docker", "image", "tag", f"{REGISTRY}/spt-{older_names(pack)[old]}:{target}", f"{REGISTRY}/spt-{old}:{target}")
    found = images()
    keep_own(active, found)
    now["versions"][active] = as_it_is(active, found, now)
    now["versions"][target] = {"latest": {name: found[name][target] for name in [*plan["names"], *earlier]},
                               "items": [item for item in ITEMS if (folder / item).exists()],
                               "setup": json.dumps({"pack": str(pack)}) + "\n"}
    now["active"] = active
    save(now)
    no_jobs(found)
    # From here on `back` and `finish` need the links.
    taken.clear()
    say(f"\nSWITCHING TO {target}", "1")
    carry_out(target, active, now, asked)
    say(f"\n{target} is in use", "32")
    say(f"  {active} is still here. To go back: {called()} back")
    say(f"  To get its space back once you are sure: {called()} remove {active}")
    say("  Start a new session in Claude Code and Codex. Build your own images on SPT again, because each has the old version in it.")
    if "ghidra-reader" in plan["own"]:
        say("  You had your own Ghidra in ghidra-reader. To put it into this version: docs/tasks/ghidra-replace.md")


def back():
    now, left = state(), pending()
    if left:
        target, other, asked = left["from"], left["to"], still_true(left["questions"])
    else:
        target, other = now["previous"], now["active"]
        if not target:
            raise Problem("There is no earlier version to go back to.")
        kept, live = index_of(target), live_index()
        # Without an index that it can read, that version begins a new one, which knows no answer yet.
        readable = (index_format(live) or 0) <= (format_of(repository(target)) or 0)
        asked = questions(kept if kept.is_dir() or not readable else live)
    find_images(target, now)
    no_jobs(images())
    can_start(target, repository(target))
    say(f"GOING BACK FROM {other} TO {target}", "1")
    for since, text in NOT_BEFORE:
        if order(target) and order(other) and order(target) < since <= order(other):
            say(f"  {text.format(target)}")
    if not left:
        found = images()
        keep_own(other, found)
        now["versions"][other] = as_it_is(other, found, now)
    save(now)
    write_down(target, other, asked)
    try:
        switch(target, other, now, asked, strict=False)
    except FAILURES as exc:
        raise Problem(f"{exc}\n{both_here()}") from None
    commit(now, target, None)
    say(f"\n{target} is in use", "32")
    say(f"  {other} is still here. To move to it again, run bash spt-pack.sh upgrade in its pack. To get its space back: "
        f"{called()} remove {other}")


def finish():
    left, now = pending(), state()
    if not left:
        raise Problem("Nothing is unfinished.")
    find_images(left["to"], now)
    no_jobs(images())
    can_start(left["to"], repository(left["to"]))
    say(f"FINISHING THE MOVE FROM {left['from']} TO {left['to']}", "1")
    save(now)
    carry_out(left["to"], left["from"], now, still_true(left["questions"]))
    say(f"\n{left['to']} is in use", "32")


def own_changes(folder):
    """What is only in this repository: changed, added and ignored files, changes that were put aside, and commits."""
    if not folder.exists():
        return []
    if not (folder / ".git").exists():
        return ["It has no Git history, so what you changed can't be seen"]
    said = [attempt("git", "-C", folder, *command) for command in (
        ("status", "--porcelain", "--ignored", "--untracked-files=all"), ("stash", "list"),
        ("log", "--oneline", "HEAD", "--branches", "--tags", "--not", "--remotes"))]
    lines = [line for text in said for line in ("Git can't read it" if text is None else text).splitlines()]
    return [line for line in lines if "__pycache__/" not in line]


def added_files(folder):
    """What is beside the repository of a version and did not come from its pack."""
    known, found = load_json(folder / "unpacked.json", {}), []
    for part in ("tools", "rebuild"):
        here = folder / "spt-pack" / part
        if here.exists() and part not in known:
            found.append(f"{here}: its pack was not here, so what you added can't be seen")
            continue
        for path in here.rglob("*"):
            info = path.lstat()
            came = known[part].get(str(path.relative_to(here.parent)))
            if "__pycache__" not in path.parts and (path.is_symlink() or not path.is_dir()):
                if not came or int(info.st_mtime) != came[1] or path.is_file() and not path.is_symlink() and info.st_size != came[0]:
                    found.append(str(path))
    return found


def show(now, found):
    versions, own = in_use(found)
    counted = {}   # An image with an earlier name too counts once.
    for tags in found.values():
        for tag, number in tags.items():
            if VERSION.fullmatch(tag):
                counted.setdefault(tag, set()).add(number)
    if not counted:
        say("There is no SPT from a pack on this machine.")
    for version in sorted(counted, key=lambda version: order(version) or (0, 0, 0, 0)):
        # In the middle of a move, neither is.
        used = "here" if pending() else "in use" if version == now["active"] or version in versions and not now["active"] else "kept"
        say(f"  {version:<24} {used:<8} {len(counted[version])} images")
    for name in own:
        say(f"  {name}: the image in use is one that you put there")


def remove(version, pack):
    now, found = state(), images()
    for folder in DATA.glob(".removing-*"):
        shutil.rmtree(folder)
    if not version:
        show(now, found)
        return 0
    unfinished()
    if not VERSION.fullmatch(version):
        raise Problem(f"{version} is not the version of a pack.")
    # The names that the version in use has: an old image with one of them is still needed until a newer one is here.
    known = {*pack_images(pack), *older_names(pack)} if pack else now["versions"].get(now["active"], {}).get("latest")
    if pack and f":{version}\t" in (pack / "images.tsv").read_text(encoding="utf-8"):
        raise Problem(f"{version} is the version of this pack. Give the older one.")
    if version == now["active"]:
        raise Problem(f"{version} is in use. Go back or move to another version first.")
    there = {name: tags for name, tags in sorted(found.items()) if version in tags}
    kept_folder, index = DATA / version, index_of(version)
    if not there and not kept_folder.exists():
        raise Problem(f"There are no images of {version}. Run this without a version to see which are here.")
    used, kept, second = containers(running=False), 0, None
    with contextlib.suppress(Problem, OSError):
        second = second_name()["name"]
    everything = [(f"{repository}:{tag}", number) for repository, tag, number in all_images()]
    room = attempt("docker", "info", "--format", "{{.DockerRootDir}}") or "/none"
    before = free(room)
    for name, tags in there.items():
        number, names = tags[version], [f"{REGISTRY}/spt-{name}:{version}"]
        users = [container for image, container, _ in used if image == number]
        same = [tag for tag in tags if tag != version and tags[tag] == number and VERSION.fullmatch(tag)]
        if tags.get("latest") == number and not same:
            if known is None or name in known:
                say(f"  kept     {name}: the guides still use it, because no newer one is loaded")
                kept += 1
                continue
            # The version in use has no such image, so nothing replaces it.
            names.append(f"{REGISTRY}/spt-{name}:latest")
        # Docker frees the space only when the last name is gone.
        names += [f"{second}/spt-{name}:{tag}" for tag in (version, "latest")
                  if (f"{second}/spt-{name}:{tag}", number) in everything and (tag == version or not same)]
        others = [other for other, its in everything if its == number and other not in names and not other.startswith(f"{REGISTRY}/spt-")]
        if users and not same:
            say(f"  kept     {name}: used by the container {' '.join(users)}")
            kept += 1
        elif attempt("docker", "image", "rm", *names) is None:
            say(f"  kept     {name}: Docker did not remove it")
            kept += 1
        else:
            say(f"  removed  {name}" + (f", but it still takes space, because you also named it {', '.join(others)}" if others and not same else ""))
    if kept_folder.exists() and not kept:
        changes = own_changes(kept_folder / "spt") + added_files(kept_folder)
        if changes:
            say(f"  kept     {kept_folder}, because you changed or added files in it. Save what you need, then delete it:")
            for line in changes[:10]:
                say(f"             {line}")
            if len(changes) > 10:
                say(f"             and {len(changes) - 10} more")
    elif kept_folder.exists():
        say("  kept     its repository and tools, as long as one of its images is here")
    if not kept:
        now["versions"].pop(version, None)
        if now["previous"] == version:
            now["previous"] = None
        if now["active"]:
            save(now)
        if index.is_dir() and not index.is_relative_to(DATA):
            shutil.rmtree(index)
            say(f"  removed  its search index in {index.parent}")
        if kept_folder.exists() and not changes:
            # From here on it does not count as a version any more, also if this is cut off.
            gone = DATA / f".removing-{version}"
            os.rename(kept_folder, gone)
            reached("renamed")
            shutil.rmtree(gone)
            say("  removed  its repository and tools")
    after = free(room)
    if before is not None and after is not None:
        say(f"Free space for Docker: {before / 1e9:.1f} GB before, {after / 1e9:.1f} GB now.")
    if kept:
        say("The guide says what to do about those that were kept: docs/tasks/testing-pack.md")
    return 0


def main(argv=None):
    # This file travels alone as spt-version, without command_help.py.
    parser = argparse.ArgumentParser(
        prog="spt-version", allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Shows the versions of SPT on this machine, or changes the one in use.\n\nMost often\n"
                    "  spt-version                 which versions are here, and which one is in use\n"
                    "  spt-version back            go back to the version before this one\n"
                    "  spt-version remove 1.0.0    remove one that is not in use",
        epilog="Guide: docs/tasks/testing-pack.md in SPT's folder\nNext:  To move to a newer version, run bash spt-pack.sh upgrade in the folder of its pack.")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    up = commands.add_parser("upgrade", help="move to the version of a pack; its spt-pack.sh upgrade calls this")
    up.add_argument("--pack", type=Path, required=True, help="folder of the new pack")
    up.add_argument("--yes", action="store_true", help="start without a question (default: it asks)")
    commands.add_parser("back", help="go back to the version before this one")
    # For spt-pack.sh, after it loaded images. No help text, so that it is not listed.
    commands.add_parser("follow")
    commands.add_parser("finish", help="finish a move that was cut off")
    down = commands.add_parser("remove", help="remove a version that is not in use")
    down.add_argument("--pack", type=Path, help=argparse.SUPPRESS)
    down.add_argument("version", nargs="?", help="such as 1.0.0 (default: none; it shows what is here)")
    args = parser.parse_args(argv)
    try:
        if args.command == "follow":
            # Also for root, who can load and build images.
            follow_quietly()
            return 0
        if os.getuid() == 0:
            raise Problem("Run this as yourself and not as root.")
        if attempt("docker", "info") is None:
            raise Problem("Docker does not answer. Start it, or ask for access to it.")
        if not args.command:
            show(state(), images())
            unfinished()
            return 0
        with alone():
            if args.command == "upgrade":
                upgrade(args.pack.resolve(), args.yes)
            elif args.command == "back":
                back()
            elif args.command == "finish":
                finish()
            else:
                remove(args.version, args.pack and args.pack.resolve())
                return 0
            # Not before a version counts as the one in use: a stop in here must not lead back.
            follow_quietly()
        if args.command in ("upgrade", "finish") and not getattr(args, "yes", False) and (program := writes_note(ITEMS["spt"])):
            # All is done, so nothing waits for the answer. It asks only a person, and only once.
            with contextlib.suppress(KeyboardInterrupt):
                subprocess.run(["python3.12", "-I", "-B", program, "--note", "ask"])
        return 0
    except KeyboardInterrupt:
        print("\nStopped." + (f" {both_here()}" if pending() else ""), file=sys.stderr)
        return 130
    except FAILURES as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
