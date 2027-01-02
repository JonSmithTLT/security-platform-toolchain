#!/usr/bin/env -S python3.12 -I -B
"""Set up SPT for what you want to do: `spt init`.

It checks this machine, asks which jobs you want, sets up only those and tries each one. Then it shows your workspace.
Run it again to come back to the workspace or to add a job. Enter q at any question to stop.
"""

import contextlib
from datetime import datetime
import functools
import getpass
import importlib.util
import json
import os
from pathlib import Path
import platform
import pwd
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import termios
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "common"), str(ROOT / "mcp-servers"), str(ROOT / "commands")]
import command_help  # noqa: E402
import check_docs  # noqa: E402
import git_checkouts  # noqa: E402
import run_guard  # noqa: E402
import spt_folder  # noqa: E402
import terminal_ui  # noqa: E402
import spt_version  # noqa: E402
import testing_pack  # noqa: E402

REGISTRY = testing_pack.REGISTRY
SAVED = Path.home() / ".config/spt/setup.json"
# SPT's folder, for all that containers use. use_folder() takes another one.
FOLDER = spt_folder.current()
# File systems on another machine.
SHARES = ("nfs", "cifs", "smb", "afs", "lustre", "gpfs", "ceph", "beegfs", "fuse.sshfs", "fuse.glusterfs")
DATA_GB = 5
BLOCK = 64 * 1024
NOBODY = 65534   # the number of each group that a user namespace does not know
# How the first run on each page finds its folder.
TRY = f"try=$(cat ~/.config/spt/folder 2>/dev/null || echo ~/{spt_folder.NAME})/examples/"
SERVERS = Path.home() / ".config/spt-mcp"
# Name: (what you want to do, its images in the order of their examples, the programs that it needs here).
# The example of a job, and what to do next, come from the page of each image.
JOBS = {
    "build": ("Build and test C or C++", ["native-rocky8"], []),
    "fuzz": ("Fuzz a function, or a program that reads files", ["native-rocky8", "qa-native"], []),
    "protocol": ("Fuzz a network protocol", ["qa-protocol"], []),
    "ghidra": ("Look inside a program with Ghidra", ["ghidra-reader"], ["jq"]),
    "search": ("Let Claude Code or Codex search code, documents and programs", ["search"],
               ["docker compose", "git", "jq", "curl"]),
    "scan": ("Find secrets, known vulnerabilities and packages", ["scanners"], []),
    "web": ("Build and test a web app", ["frontend"], []),
}
# What `spt-pack.sh host` can install.
IN_PACK = {"docker compose", "git", "jq", "make"}
PACKAGES = {"docker compose": "docker-compose-plugin", "docker buildx": "docker-buildx-plugin"}


class Problem(Exception):
    """A message for the person who runs the setup."""


class Stopped(Exception):
    """The person entered q or pressed Ctrl-C."""


SAID = []


def kept(function):
    """What this prints can be printed again, when the window has another size."""
    @functools.wraps(function)
    def keep(*args):
        SAID.append((function, args))
        return function(*args)
    return keep


def say_again():
    for function, args in SAID:
        function(*args)


@kept
def say(text=""):
    print(text, flush=True)


@kept
def heading(text, step=0):
    """Announce a part. `step` is one of the five of the whole visit: machine, jobs, review, set up, workspace."""
    if terminal_ui.styled():
        terminal_ui.heading(re.sub(r"^\d+ +", "", text), step, 5)
    else:
        say(f"\n{text}")


@kept
def status(kind, text):
    """One checked thing: ok, note, missing, MISSING, BLOCKED or PROBLEM. A command to copy goes on a line of its own."""
    if terminal_ui.styled():
        terminal_ui.note({"ok": "good", "note": "dim", "missing": "warn"}.get(kind, "bad"), text)
    else:
        first, *rest = text.splitlines()
        # What stops you stands out a little more.
        say(f"  {kind}   {first}" if kind in ("BLOCKED", "PROBLEM") else f"  {kind:<8} {first}")
        for line in rest:
            say(f"           {line.removeprefix('    ')}")


def ask(question):
    if terminal_ui.styled():
        # The pointer shows where you type: before the last line of the question.
        above, line, last = question.rpartition("\n")
        above = "".join(f"  {part}".rstrip() + "\n" for part in above.splitlines()) if above.strip() else line
        question = f"{above}  {terminal_ui.paint(terminal_ui.sign('point'), 'accent', 'bold')} {last.lstrip()}"
    try:
        answer = input(terminal_ui.question(question, 0)).strip()
    except EOFError:
        raise Stopped from None
    if answer.lower() == "q":
        raise Stopped
    return answer


def output(*command):
    """What a command prints, or None when it fails or is not here."""
    try:
        done = subprocess.run([str(part) for part in command], capture_output=True, text=True, cwd=ROOT)
    except OSError:
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def tag(name):
    return testing_pack.tag(name, "latest")


def terminal():
    return sys.stdin.isatty() and sys.stdout.isatty()


def wsl():
    return os.environ.get("WSL_DISTRO_NAME", "")


# This machine

def as_root(command):
    """How to run a command as root here. A WSL distribution often has no sudo."""
    if wsl() and not shutil.which("sudo"):
        return f"in PowerShell on Windows: wsl.exe -d {wsl()} -u root -- {command}"
    return f"sudo {command}"


def in_sandbox():
    """Whether this runs in the sandbox of an agent. It takes the groups of the user away, docker too, and each then has the number of nobody."""
    return NOBODY in os.getgroups()


def outside(line):
    """What gets a job out of the sandbox. `line` is the one that was typed, or None if that was no job."""
    import run_guard   # Only here, because most of the setup needs nothing of it.
    about = ("This ran in the sandbox of Claude Code or Codex, and Docker can't be reached from there. Nothing is wrong with the project, or with a script that calls SPT. "
             "So leave both as they are. ")
    if run_guard.allowed() is None:
        return f"{about}A person can let `spt run` out of it, once, in a terminal:\n    spt allow-agents\nUntil then nothing can be built or tested from here. Say so in your answer."
    if line is None:
        return f"{about}Only `spt run` leaves it, if it is typed alone, such as:\n    spt run build"
    return (f"{about}`spt run` leaves it only if it is typed alone. In {os.getcwd()}, type:\n    {line}\nIf that passes, a script with this line passes too, where no sandbox is. "
            "If it was typed alone, this session of the agent is older than the permission, and a new one has it.")


def docker_problem(line=None):
    """Why Docker cannot be used and how to fix it, or None. `line` is the job that was typed, if it was one."""
    if not shutil.which("docker"):
        return "Docker is not installed. Install Docker 25 or later, or ask your administrator for it."
    done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True)
    if done.returncode == 0:
        return None
    if in_sandbox():
        return outside(line)
    # The indented lines are to copy, so status() keeps them whole.
    if "permission denied" in done.stderr.lower():
        again = f"wsl.exe --terminate {wsl()} in PowerShell, and open it again" if wsl() else "sign out and in again"
        return (f"Your user may not use Docker. You or your administrator can allow it:\n    {as_root(f'usermod -aG docker {getpass.getuser()}')}\n"
                f"Then {again}. This gives your user root rights on this machine.")
    if Path("/run/systemd/system").is_dir():
        return f"Docker is not running. Start it:\n    {as_root('systemctl enable --now docker')}"
    if wsl():
        return ("Docker is not running, and this WSL distribution has no systemd to start it. Put this in /etc/wsl.conf "
                "as root, then run wsl.exe --shutdown in PowerShell and open WSL again:\n"
                "    [boot]\n    command = /usr/bin/dockerd > /var/log/dockerd.log 2>&1")
    return "Docker does not answer. Start it, then run this again."


def has(program):
    if program in ("docker compose", "docker buildx"):
        return output(*program.split(), "version") is not None
    if program.endswith("-pip"):
        return output(program.removesuffix("-pip"), "-I", "-B", ROOT / "common/host_pip.py") is not None
    return shutil.which(program) is not None


def install(programs, pack):
    """How to add programs. The pack has its own copies for a Rocky Linux 8 machine without internet."""
    release = Path("/etc/os-release")
    if pack and IN_PACK.issuperset(programs) and list((pack / "other").glob("host-setup.tar.gz*")) and "platform:el8" in release.read_text(encoding="utf-8"):
        return as_root(f"bash {shlex.quote(str(pack / 'spt-pack.sh'))} host")
    names = " ".join(PACKAGES.get(name, name) for name in programs)
    if shutil.which("dnf"):
        return as_root(f"dnf install {names}")
    # Debian and Ubuntu have no pip for one version of Python, but its venv brings one.
    return f"install {names.replace('-pip', '-venv')} with your package manager"


def check_machine(pack):
    heading("THIS MACHINE", 1)
    if sys.platform != "linux" or platform.machine() != "x86_64":
        raise Problem("SPT needs Linux on x86-64. On Windows, run it in WSL.")
    if os.getuid() == 0:
        raise Problem("Run this as your own user and not as root, so that the results belong to you.")
    problem = docker_problem()
    if problem:
        status("MISSING", problem)
        raise Problem("SPT runs in Docker. Fix the line above, then run this again.")
    status("ok", f"Linux x86-64{f' in WSL ({wsl()})' if wsl() else ''}")
    try:
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        moved = home.is_dir() and not home.samefile(Path.home())
    except (KeyError, OSError):
        moved = False
    if moved:
        status("note", f"HOME is {Path.home()}, but the home folder of your account is {home}. Claude Code and Codex read their "
               "settings from HOME, so one that you start the usual way will not see SPT's servers, skills and agents. If you "
               f"changed HOME because Docker cannot use {home}, change it back and use --work FOLDER instead.")
        if (SERVERS / ".env").is_file():
            status("note", "Servers run from a setup with this HOME. Leave them running when you change it back, because SPT finds "
                   "them by that and goes on with them.")
    status("ok", f"Docker {output('docker', 'info', '--format', '{{.ServerVersion}}')}")
    missing = [name for name in dict.fromkeys(sum((needs for _, _, needs in JOBS.values()), [])) if not has(name)]
    for name in missing:
        jobs = ", ".join(job for job, (_, _, needs) in JOBS.items() if name in needs)
        status("missing", f"{name}, only needed for: {jobs}. To add it:\n    {install([name], pack)}")
    if str(ROOT).startswith("/mnt/"):
        status("note", "This folder is on a Windows drive, which is slow. Your Linux home folder is much faster.")
    return missing


# What is here

def pack_images(pack):
    """The version of each image in an SPT pack."""
    if not pack:
        return {}
    rows = (line.split("\t") for line in (pack / "images.tsv").read_text(encoding="utf-8").splitlines())
    return {row[0]: row[1] for row in rows if not left_behind(pack, row[0])}


def left_behind(pack, name):
    """The archives that an image needs, its own and those that it shares, and that are not in the pack."""
    return [archive for archive in testing_pack.needed(pack).get(name, [name])
            if not list((pack / "images").glob(f"{archive}.tar.gz*"))]


def image_id(name):
    return output("docker", "image", "inspect", "--format", "{{.Id}}", name)


def ready(name, packed):
    """Whether the image is here, and is the one of the pack when the pack has it."""
    here = image_id(tag(name))
    return here is not None and (name not in packed or here == image_id(packed[name]))


def inputs(name):
    """The files of this repository that an image is made from, as its recipes name them."""
    folder, found = ROOT / "images" / name, [f"images/{name}"]
    for recipe in sorted(folder.glob("Dockerfile*")):
        text = recipe.read_text(encoding="utf-8").replace("\\\n", " ")
        for line in re.findall(r"^COPY (.*)$", text, re.MULTILINE):
            words = line.split()
            if not any(word.startswith("--from") for word in words):
                found += [word for word in words[:-1] if not word.startswith("--")]
    if name != "tools-base":
        # Every image starts from it, directly or through the compilers or Node.
        found += inputs("tools-base")
    if name == "ghidra-reader":
        # Its build first puts together a copy of the files that this program lists.
        listed = (ROOT / "commands/ghidra_reader/build.py").read_text(encoding="utf-8")
        found += ["catalog/versions/ghidra-reader.json", "requirements/ghidra"]
        found += re.findall(r'^    "([\w./-]+)",$', listed, re.MULTILINE)
    return found


def older(names, packed):
    """The images that were made before the last change here of the files that they are made from."""
    if output("git", "rev-parse", "--is-shallow-repository") == "true":
        # Its first commit seems to change every file.
        return []
    found = []
    for name in names:
        # The first parent: a change counts from its merge, and not from the day it was written. The note about the recipe
        # is not in the image.
        recipe = (ROOT / "images" / name / "Dockerfile").read_text(encoding="utf-8")
        others = [f"images/tools-base/Dockerfile.{shared}" for shared in ("compilers", "node")
                  if f"${{{shared.upper()}_IMAGE}}" not in recipe]
        changed = output("git", "log", "-1", "--first-parent", "--format=%ct", "--", *inputs(name),
                         *(f":(exclude){path}" for path in (f"images/{name}/README.md", "images/tools-base/README.md", *others)))
        # A build that finds all its steps in Docker's cache keeps the old day, but it names the image again. Loading an
        # image names it too, so that day says nothing about the images of a pack.
        days = ["{{.Created}}"] if name in packed else ["{{.Created}}", "{{json .Metadata.LastTagTime}}"]
        made = []
        for day in days:
            with contextlib.suppress(ValueError):
                text = output("docker", "image", "inspect", "--format", day, tag(name)) or ""
                made.append(datetime.fromisoformat(text.strip('"')).timestamp())
        if changed and made and max(made) < int(changed):
            found.append(name)
    return found


def renewal(names, pack, packed, lost):
    """How to replace images. Only what can be made again here may be removed."""
    if lost:
        return (f"Do not remove what is here: the SPT pack is not at {lost} now. Name a newer pack with --pack. To build "
                f"without a pack, remove {SAVED} and run the setup again.")
    if pack and all(name in packed for name in names):
        return f"A newer pack than {pack} brings newer ones."
    if pack:
        return f"Use a newer pack. Do not remove what is here, because {pack} cannot replace all of it."
    return ("To build again, which needs internet, first remove what is here with this, then run the setup again:\n"
            f"    docker image rm -f {' '.join(map(tag, names))}")


def find_pack(given, saved):
    """The SPT pack to load images from. A saved one can be gone, one that you name can not."""
    pack = given or (Path(saved["pack"]) if saved.get("pack") else None)
    if pack is None:
        return None
    pack = pack.expanduser().resolve()
    if (pack / "spt-pack.sh").is_file() and (pack / "images.tsv").is_file():
        return pack
    if given:
        raise Problem(f"{pack} is not an SPT pack: it has no spt-pack.sh and images.tsv.")
    say(f"\nThe SPT pack is not at {pack} now. Without it, new images are built, which needs internet.")
    return None


def pack_nearby():
    """What spt-init.sh finds near this folder: unpacked packs, and the downloaded files of a release."""
    # Not with output(), because the folder that you are in counts.
    found = subprocess.run(["bash", ROOT / "scripts/spt-init.sh", "--find"], stdout=subprocess.PIPE, text=True)
    return [line.partition(" ")[2] for line in found.stdout.splitlines()]


def hand_over(pack, options):
    """Let a pack set up its own version of SPT, with its own copy of the repository. This does not return."""
    command = ["bash", str(pack / "spt-pack.sh"), "init"] if pack else ["bash", str(ROOT / "scripts/spt-init.sh")]
    sys.stdout.flush()
    os.execvp(command[0], [*command, *options])


def without_pack(options):
    """The options without --pack, which spt-pack.sh adds itself."""
    kept = []
    for option in options:
        if kept and kept[-1] == "--pack":
            kept.pop()
        elif not option.startswith("--pack="):
            kept.append(option)
    return kept


def is_clone():
    """Whether this is a repository. The source of a release page has no history."""
    return (ROOT / ".git").exists()


def use_nearby(args, options, found):
    """Offer the pack, or its downloaded files, that is near this folder. Without one, say what building needs.

    Return whether the person chose to build instead.
    """
    here = any(image_id(tag(name)) for name in testing_pack.IMAGES)
    if found and is_clone() and (args.jobs or here and not recall().get("pack")):
        # A clone builds its own images, as before, unless a person at the first visit, or whose pack moved, wants the pack.
        say(f"\nNot used: {', '.join(found)}. To set up SPT from it, run bash {ROOT}/scripts/spt-init.sh")
    elif found:
        say("\nFound here, so nothing needs to be built:")
        for path in found:
            say(f"  {path}")
        if args.jobs or not ask("Press Enter to set up SPT from it, b to build the images from this folder instead, "
                                "or q to stop: "):
            hand_over(None, options)
        return True
    elif not here:
        say("\nThere is no SPT pack, and no downloaded file of one, in this folder or next to it. So the images are built, "
            "which needs internet.\nTo set up without internet, put all files of the release page next to "
            f"{ROOT}, and run this again.")
    return False


def page(name):
    return (ROOT / check_docs.PAGES / f"{name}.md").read_text(encoding="utf-8")


def gigabytes(name):
    found = re.search(r"^\| \*\*Size\*\* \| ([\d.]+) GB", page(name), re.MULTILINE)
    return float(found[1]) if found else 0


def free_space(folder):
    """Free gigabytes, or None when the folder cannot be seen, as with Docker Desktop."""
    try:
        return shutil.disk_usage(folder).free / 1e9
    except OSError:
        return None


def same_disk(one, other):
    try:
        return os.stat(one).st_dev == os.stat(other).st_dev
    except OSError:
        return False


# A folder that Docker can use

def use_folder(place):
    """Keep what containers use in SPT's folder there."""
    global FOLDER
    FOLDER = work_folder(place)


def work_folder(value):
    """SPT's folder in a place that a person named. It is made."""
    folder = spt_folder.inside(Path(value).expanduser().absolute())
    if not re.fullmatch(r"[\w./+@-]+", str(folder)):
        raise Problem(f"SPT cannot use {folder}, because its commands need a path without spaces and special characters.")
    if why := spt_folder.newer(folder):
        raise Problem(why)
    try:
        make(folder)
    except OSError as exc:
        raise Problem(f"{folder} cannot be made: {exc.strerror}.") from None
    return folder.resolve()


# The folders that this made and that no example has used yet.
MADE = []


def make(folder):
    """Make a folder, and note each one that was not there."""
    new = [place for place in (folder, *folder.parents) if not os.path.lexists(place)]
    folder.mkdir(parents=True, exist_ok=True)
    MADE.extend(reversed(new))


def unmake():
    """Take the folders away that were made only to try them. One with something in it stays."""
    while MADE:
        with contextlib.suppress(OSError):
            MADE.pop().rmdir()


def existing(folder):
    """The folder, or the nearest one above it that is there."""
    return next(place for place in (folder, *folder.parents) if place.exists())


def filesystem(folder):
    """The kind of file system that a folder is on, such as xfs or nfs4."""
    folder, best, kind = folder.resolve(), Path(), ""
    for line in Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
        _, place, name, *_ = line.split(" ")
        place = Path(place.replace("\\040", " "))
        # A later line is mounted over an earlier one.
        if folder.is_relative_to(place) and len(place.parts) >= len(best.parts):
            best, kind = place, name
    return kind


def on_share(folder):
    """The kind of the network drive that a folder is on, or None. Docker often can't open such a folder, and sometimes can."""
    kind = filesystem(existing(folder))
    return kind if kind.startswith((*SHARES, "fuse", "autofs")) else None


def local_places():
    """Places on disks of this machine where this user can write, with the most free space first. The home folder is none."""
    user, found = getpass.getuser(), {}
    roots = [Path(place) for place in ("/scratch", "/data", "/local", "/work", "/srv")]
    for line in Path("/proc/self/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
        device, place, *_ = line.split(" ")
        if device.startswith("/dev/") and "\\" not in place:
            roots.append(Path(place))
    for root in roots:
        # What a restart or the system itself empties is no place to keep something. A Windows drive is slow.
        if root == Path("/") or root.parts[1] in ("boot", "dev", "etc", "mnt", "proc", "run", "sys", "tmp", "usr", "var") or Path.home().is_relative_to(root):
            continue
        for place in (root / user, root):
            if place.is_dir() and os.access(place, os.W_OK | os.X_OK) and not on_share(place):
                found.setdefault(place if place.name == user else place / user, free_space(place) or 0)
                break
    return sorted(found, key=found.get, reverse=True)


def trial_image():
    """One of SPT's images that is here already, to try a folder with, or None."""
    return next((tag(name) for name in testing_pack.IMAGES if image_id(tag(name))), None)


def cannot_read(folder, image):
    """Why Docker can't show a container what is in a folder, or None when it can, or when no image is here to try it."""
    return container(image, f"{folder}:/check:ro", "ls /check") if image else None


def container(image, mount, command):
    """Run a command as you in a container with this folder. Return what Docker or the command said, or None if it worked."""
    done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
                           "--user", ":".join(map(str, server_setup().owner(image))), "-v", mount, "--entrypoint", "/bin/sh", image, "-c", command], capture_output=True, text=True)
    if done.returncode == 0:
        return None
    said = [line for line in done.stderr.splitlines() if line.strip() and "docker run --help" not in line.lower()]
    reason = said[-1].strip().removeprefix("docker: ").removeprefix("Error response from daemon: ") if said else "no reason"
    return f"Docker said: {reason}"


# Two processes use one SQLite file at once, as the search servers do. One is killed in the middle of a change.
INDEX_TRIAL = """
import os, sqlite3, subprocess, sys
path = "/check/inside.sqlite"
def opened():
    return sqlite3.connect(path, timeout=5, isolation_level=None)
if len(sys.argv) > 1:
    db = opened()
    db.execute("PRAGMA cache_size = 5")
    db.execute("BEGIN IMMEDIATE")
    db.execute("INSERT INTO t SELECT randomblob(2000) FROM t, t AS u LIMIT 500")    # More than fits in memory, so half of it is on the drive.
    print("written", flush=True)
    sys.stdin.read()
    os._exit(0)
db = opened()
if db.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
    sys.exit("SQLite cannot use its write-ahead log there")
db.execute("CREATE TABLE t (x)")
db.executemany("INSERT INTO t VALUES (?)", [(n,) for n in range(50)])
other = subprocess.Popen([sys.executable, "-c", os.environ["TRIAL"], "x"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
if other.stdout.readline().strip() != b"written":
    sys.exit("A second process cannot write to the same file there")
db.execute("PRAGMA busy_timeout = 0")
try:
    db.execute("BEGIN IMMEDIATE")
    sys.exit("Locks do nothing there, so two processes write at once")
except sqlite3.OperationalError:
    pass
other.kill()
other.wait()
db.execute("PRAGMA busy_timeout = 5000")
try:
    db.execute("BEGIN IMMEDIATE")
    db.execute("INSERT INTO t VALUES (50)")
    db.execute("DELETE FROM t WHERE x = 50")
    db.execute("COMMIT")
except sqlite3.OperationalError:
    sys.exit("The lock of a process that was killed stays there")
if opened().execute("SELECT count(*) FROM t").fetchone()[0] != 50 or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
    sys.exit("A change that was cut off damaged the file")
"""


def refused(folder, image, private=False):
    """Try what every example does: a container of yours reads and writes a file there. Return what went wrong, or None."""
    try:
        make(folder)
        with tempfile.TemporaryDirectory(prefix=".spt-check-", dir=folder) as place:
            # The servers keep files in a folder that only you may enter. This one is too, so they need a look inside it.
            inside = Path(place) / "inside" if private else Path(place)
            inside.mkdir(exist_ok=True)
            (inside / "in").write_text("in", encoding="utf-8")
            problem = container(image, f"{inside}:/check", "cat /check/in && echo out > /check/out")
            if private and not problem and filesystem(existing(folder)).startswith(SHARES):
                # Only one machine may use the index then, and the server sees to that. Whether the drive has the locks that it needs is tried here.
                quoted = shlex.quote(INDEX_TRIAL)
                if said := container(image, f"{inside}:/check", f"export TRIAL={quoted}; python3 -c \"$TRIAL\""):
                    problem = f"The search index does not work on this network drive. {said}"
            if not problem and not (inside / "out").is_file():
                problem = "A container did not see the files there."
            return problem
    except server_setup().Failure as exc:
        return str(exc)
    except OSError as exc:
        return f"You cannot write there: {exc.strerror}."


def why_refused(folder):
    """What is usually behind it."""
    if "name=selinux" in (output("docker", "info", "--format", "{{.SecurityOptions}}") or ""):
        return ("SELinux protects this machine, and lets containers use only folders with its label for them. To label this one:"
                f"\n    chcon -R -t container_file_t {folder}")
    kind = filesystem(folder)
    if kind.startswith((*SHARES, "fuse", "autofs")):
        return (f"It is on a network drive ({kind}). Docker opens folders as root, and such a drive often gives root no access. "
                "A folder on a disk of this machine works.")
    return "Docker needs to get into the folder, and your user needs to write there."


def settle():
    """Keep SPT's folder for the next visits and the guides, now that it is known to work."""
    MADE.clear()
    spt_folder.adopt(FOLDER)
    spt_folder.record(FOLDER)


def ask_for_folder():
    """The one question about files. Its answer is kept, so it comes only once."""
    heading("2  SPT's folder", 2)
    say(f"  SPT makes one folder, {spt_folder.NAME}, for its exports, results, search index and examples.\n"
        "  Choose a place on a disk of this machine with room. A network drive often does not work with Docker.")
    image, proposed = trial_image(), FOLDER.parent

    def tried(place):
        use_folder(place)
        if image and (problem := refused(FOLDER, image)):
            why = why_refused(FOLDER)
            unmake()
            raise Problem(f"Docker cannot use {FOLDER}. {problem}\n  {why}")

    kind = on_share(proposed)
    if kind and not (image and not refused(FOLDER, image)):
        unmake()
        home, proposed = proposed, next(iter(local_places()), None)
        say(f"  {home} is on a network drive ({kind}), " + ("and Docker cannot use it." if image else "which Docker often cannot use.") + (
            " So SPT proposes a folder on a disk of this machine." if proposed else
            " SPT found no other place where you may write, so it proposes none.\n  Type a folder on a disk of this machine. Your administrator can make "
            f"you one, such as /scratch/{getpass.getuser()}.") + ("" if image else f"\n  If Docker can use your network drive, type {home}."))
    choose_folder("Where should it be?", proposed, tried, skip=False)


def find_work(image, ask_for_one, servers=False):
    """Make sure that containers can use SPT's folder, or ask for another one. Return the problem that is left, or None."""
    while problem := refused(FOLDER, image, servers):
        where = FOLDER
        unmake()
        status("PROBLEM", f"Docker cannot use {where}, so {'the servers cannot' if servers else 'no example can'} work there.\n{problem}\n{why_refused(where)}")
        if not ask_for_one:
            return (f"No example was tried, because Docker cannot use {where}. The reason is above. Fix it there, or run this again with "
                    "--work and a folder that Docker can use, on a disk of this machine.")
        other = next((place for place in local_places() if spt_folder.inside(place) != where), None)
        while True:
            answer = ask(f"In which place can SPT make its folder, {spt_folder.NAME}, instead? It needs a few GB.\n"
                         f"  [{other or 'Enter to try the same one again'}]: ") or other
            try:
                if answer:
                    use_folder(answer)
                break
            except Problem as exc:
                say(f"  {exc}")
    return None


def another_folder():
    """Ask for another place, until Docker can use SPT's folder there."""
    ask_for_folder()
    if problem := find_work(trial_image(), True):
        raise Problem(problem)
    settle()


# The questions

def choose(states):
    heading("1  What do you want to do?", 2)
    names = list(JOBS)
    if terminal_ui.can_pick(len(names)):
        say()
        items = [(title, "ready" if states[name] else f"{sum(map(gigabytes, images)):.0f} GB", f"Uses {', '.join(images)}")
                 for name, (title, images, _) in JOBS.items()]
        picked = terminal_ui.pick(items, "open your workspace" if any(states.values()) else "continue", say_again)
        if picked is None:
            raise Stopped
        return [names[place] for place in picked]
    for number, name in enumerate(names, 1):
        say(f"  {number}. {JOBS[name][0]}{'   [ready]' if states[name] else ''}")
    enter = "Enter alone opens your workspace" if any(states.values()) else "for example 1 2"
    while True:
        answer = ask(f"Choose numbers or all ({enter}): ").lower()
        if answer == "all":
            return names
        if not answer and any(states.values()):
            return []
        parts = re.split(r"[,\s]+", answer)
        if all(part.isdecimal() and 1 <= int(part) <= len(names) for part in parts):
            return [name for number, name in enumerate(names, 1) if str(number) in {str(int(part)) for part in parts}]
        say("  Enter numbers from the list, all, or q to stop.")


@functools.cache
def server_setup():
    """The setup of the always-running servers, for its checks and its steps for Windows."""
    spec = importlib.util.spec_from_file_location("spt_server_setup", ROOT / "mcp-servers/setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def account_home():
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        return Path.home()


def servers_home():
    """The folder with the settings of your servers. A setup that ran with another HOME left them there, and they still
    have the ports."""
    if not (SERVERS / ".env").is_file() or server_setup().live.instead(SERVERS):
        running = output("docker", "ps", "--filter", "label=com.docker.compose.service=source", "--format",
                         '{{.Label "com.docker.compose.project.working_dir"}}') or ""
        # The one of an example has another name, and nobody can write to those of another person.
        found = {Path(line) for line in running.splitlines()
                 if Path(line).name in (SERVERS.name, "servers") and server_setup().live.mine(Path(line))}
        # With a HOME for a trial, the servers of the real one are not to be touched.
        found -= {place for place in found if place.resolve() == (account_home() / ".config" / SERVERS.name).resolve()}
        if len(found) == 1:
            return found.pop()
        if found:   # The one that was set up last. The setup shows both.
            return server_setup().live.instead(SERVERS) or SERVERS
    return SERVERS


def server_settings():
    """The settings of an earlier setup of the servers."""
    try:
        text = (servers_home() / ".env").read_text(encoding="utf-8")
    except OSError:
        return {}
    return dict(re.findall(r"^(\w+)='(.*)'$", text, re.MULTILINE))


def checkouts(image=None):
    """The first folder with Git checkouts that Docker can use, in your home folder or on a disk of this machine. And the first one
    on a network drive that it could not use, or that nothing was here to try with."""
    names, left_out = ("code", "projects", "src", "repos", "git", "work", "dev"), None
    for folder in (*(Path.home() / name for name in names), *(place / name for place in local_places() for name in ("", *names))):
        try:
            if (folder / ".git").exists() or not next(git_checkouts.find(folder), None):
                continue
        except OSError:
            continue
        if not on_share(folder) or image and not cannot_read(folder, image):
            return folder, left_out
        left_out = left_out or folder
    return None, left_out


def projects_folder(value, image):
    """The folder with your checkouts, which Docker can use as far as this can be tried now."""
    folder = server_setup().projects_folder(value)
    if problem := cannot_read(folder, image):
        raise Problem(f"Docker cannot use {folder}. {problem}\n  {why_refused(folder)}")
    return folder


def choose_folder(question, default, check, skip=True):
    """Ask for a folder until it is right. Enter takes the default. When there is none, it skips, or asks again without `skip`."""
    while True:
        answer = ask(f"{question}\n  [{default or ('Enter to skip' if skip else 'type a folder')}]: ")
        if not answer and not default:
            if skip:
                return None
            continue
        try:
            return check(answer or str(default))
        except (OSError, RuntimeError, Problem, spt_version.Problem, server_setup().Failure) as exc:
            say(f"  {exc}")


def choose_clients(setup, args, unattended):
    """Which Claude Code and Codex get the servers, as far as the person says it. They can have several, or a wrapper."""
    clients = setup.clients
    given = {name: clients.checked(name, getattr(args, name)) for name in clients.TITLES if getattr(args, name, None) is not None}
    if unattended:
        return given
    known = clients.kept(SERVERS) | given
    say("  The Claude Code and Codex that you start get the servers, skills and agents of SPT. It would use these:")
    for name, title in clients.TITLES.items():
        program = None
        try:
            place = clients.find(name, known.get(name))
            program = place.program
            used = f"settings in {place.folder}" if known.get(name) == str(place.folder) else program or "not found"
        except setup.Failure as exc:
            used = str(exc)
        say(f"    {title:<12} {used}")
        for other in clients.others(name, program):
            say(f"    {'':<12} also here: {other}")
    if ask("Do you start one of them with another command, such as a wrapper? [y/N]: ").lower() not in ("y", "yes"):
        return given
    for name, title in clients.TITLES.items():
        while answer := ask(f"Which command starts {title}? Its settings folder works too.\n  [Enter for the one above]: "):
            try:
                given[name] = clients.checked(name, answer)
                break
            except (OSError, RuntimeError, setup.Failure) as exc:
                say(f"  {exc}")
    return given


def choose_servers(args, chosen):
    """What the servers need: the folder with your projects, your clients and perhaps your Ghidra Server."""
    setup, old = server_setup(), server_settings()

    def given(value, check):
        try:
            return check(value)
        except (OSError, setup.Failure) as exc:
            raise Problem(str(exc)) from None

    result = {"projects": None, "ghidra": None, "windows": False, "clients": {}}
    if args.jobs:
        value = args.projects or old.get("SPT_PROJECTS")
        result["projects"] = given(value, setup.projects_folder) if value else None
    else:
        heading("3  Your code", 2)
        say("  Agents can read every commit of every Git checkout in the folder that you name.")
        image, proposed = trial_image(), args.projects or old.get("SPT_PROJECTS")
        if not proposed:
            proposed, left_out = checkouts(image)
            if left_out:
                say(f"  {left_out} is on a network drive ({on_share(left_out)}), " + ("and Docker cannot use it." if image else
                    "which Docker often cannot use. If it can, type it.") + " A copy of your checkouts on a disk of this machine works.")
        result["projects"] = choose_folder("Which folder contains your checkouts?", proposed, lambda value: projects_folder(value, image))
    if old.get("COMPOSE_PROFILES") == "ghidra":
        # Before SPT kept the login itself, it was in a folder. The setup of the servers takes it over from there.
        folder, login = Path(old.get("SPT_GHIDRA_SETTINGS", "")), setup.ghidra_login
        plain = "SPT_GHIDRA_LOGIN" not in old and (folder / "password").is_file() and not login.stored(login.storage())
        result["ghidra"] = folder if plain else True
    elif not args.jobs and result["projects"] and "ghidra" in chosen:
        say("  With a login, agents can also read the programs on your Ghidra Server. SPT asks for it when the images are "
            "ready,\n  hides the password while you type, and keeps it out of your files.")
        result["ghidra"] = ask("Do you have a Ghidra Server? [y/N]: ").lower() in ("y", "yes")
    if result["projects"]:
        result["clients"] = given(None, lambda _: choose_clients(setup, args, bool(args.jobs)))
    if wsl() and result["projects"]:
        result["windows"] = bool(args.jobs) or ask("Do you use Claude Code or Codex on Windows? [Y/n]: ").lower() != "n"
    return result


# The review

def has_data(pack):
    """Whether the Grype database is unpacked or in the pack, which can also have other data alone."""
    unpacked = spt_folder.part(FOLDER, "vulnerability-data")
    if unpacked.is_dir():
        return (unpacked / "grype-db/grype-db-manifest.json").is_file()
    archive = pack and pack / testing_pack.DATA
    return bool(archive and list(archive.parent.glob(f"{archive.name}.tar.gz*"))
                and "  grype-db/" in (archive.parent / "FILES.sha256").read_text(encoding="utf-8"))


def ghidra_image():
    """The reader that the servers use: the one of an earlier setup while it is here."""
    old = server_settings().get("SPT_GHIDRA_IMAGE", "none")
    return old if old != "none" and image_id(old) else tag("ghidra-reader")


def review(chosen, missing, pack, packed, servers, lost, unattended):
    """Show everything that will happen. Return the images to get and whether the vulnerability data comes along."""
    images = list(dict.fromkeys(name for job in chosen for name in JOBS[job][1]))
    wanted = [name for name in images if not ready(name, packed)]
    if servers.get("ghidra") and not image_id(ghidra_image()) and "ghidra-reader" not in images:
        images.append("ghidra-reader")
        wanted.append("ghidra-reader")
    # import-grype-db writes the manifest last.
    data = "scan" in chosen and not (spt_folder.part(FOLDER, "grype-db") / "grype-db-manifest.json").is_file() and has_data(pack)
    heading("SETUP REVIEW", 3)
    rows = [("Jobs", [JOBS[job][0] for job in chosen])]
    # With a pack nothing is built: the machine can be offline, and nobody asked for it.
    absent = {name: left_behind(pack, name) or [name] for name in wanted if pack and name not in packed}
    build = [name for name in wanted if name not in packed and name not in absent]
    load = [name for name in wanted if name in packed]
    if load:
        rows.append(("Load", f"{', '.join(load)}   (from {pack})"))
    if build:
        rows.append(("Build", f"{', '.join(build)}   (needs internet, often 5 to 15 minutes for each)"))
    if absent:
        rows.append(("Missing", f"{', '.join(absent)}   (not in {pack})"))
    if not wanted:
        rows.append(("Images", f"{', '.join(images)}: already here"))
    size = sum(map(gigabytes, load + build))
    root = Path(output("docker", "info", "--format", "{{.DockerRootDir}}") or "/")
    # Docker keeps the packed layers for a while, or for good, next to the unpacked ones.
    need, free = 1.5 * size, free_space(root)
    if size:
        rows.append(("Space", f"about {need:.0f} GB for images{'' if free is None else f', {free:.0f} GB are free'}"))
    if data:
        rows.append(("Data", [f"vulnerability data, {DATA_GB} GB in {FOLDER}",
                              "its advisories can quote exploit code, which some antivirus programs report"]))
    elif "scan" in chosen and pack and not (spt_folder.part(FOLDER, "grype-db") / "grype-db-manifest.json").is_file():
        rows.append(("Not here", "vulnerability data. Secrets and package lists work without it, known vulnerabilities do not"))
    if "search" in chosen:
        if servers["projects"]:
            rows.append(("Servers", f"spt-source and spt-search{', spt-ghidra' if servers['ghidra'] else ''}, always running, "
                         "for this machine only"))
            if (former := servers_home()) != SERVERS:
                rows.append(("", f"the ones that run now, with their settings in {former}, go on with this version"))
            rows.append(("Agents", f"may read {servers['projects']}"))
            rows.append(("Clients", "Claude Code and Codex get the servers, skills and agents of SPT, where they are "
                         "installed here"))
            rows += [("", f"{name}: {choice}") for name, choice in servers.get("clients", {}).items()]
            if servers["windows"]:
                rows.append(("Windows", "the steps for Claude Code and Codex there are shown at the end"))
        else:
            rows.append(("Servers", "none yet, because you named no folder with checkouts"))
    rows.append(("Folder", f"{FOLDER}, for examples, results, exports and the servers"))
    rows.append(("Examples", "one for each image"))
    if terminal_ui.styled():
        terminal_ui.box(rows)
        say()
    else:
        for label, value in rows:
            for number, line in enumerate([value] if isinstance(value, str) else [f"- {entry}" for entry in value]):
                say(f"  {'' if number else label:<10}{line}")
    old = older([name for name in images if name not in wanted], packed)
    if old:
        status("note", f"Older than their files in this repository: {', '.join(old)}. {renewal(old, pack, packed, lost)}")
    blocks = [f"{testing_pack.listing([f'images/{archive}.tar.gz' for archive in archives])}, or the .part files, "
              f"not in the pack. Copy what is missing there, or build {name} as {ROOT / check_docs.PAGES / name}.md says."
              for name, archives in absent.items()]
    # Without questions nobody sees the review in time, so then a pack that is gone stops a build.
    if lost and build and unattended:
        blocks.append(f"{', '.join(build)} would be built from the internet, because the SPT pack is not at {lost} now. "
                      f"Name its folder with --pack. To build without a pack, remove {SAVED}.")
    needs = [name for name in dict.fromkeys(sum((JOBS[job][2] for job in chosen), [])) if name in missing]
    if build and not has("make"):
        needs.append("make")
    # The builds of these two download Python packages on this machine, and not in a container.
    if "ghidra-reader" in build or "search" in build and not testing_pack.search_wheels().is_dir():
        needs += [name for name in ("python3.12", "python3.12-pip") if not has(name)]
    if build and not has("docker buildx"):
        needs.append("docker buildx")
    if needs:
        blocks.append(f"{', '.join(needs)} missing. To add:\n    {install(needs, pack)}")
    home = existing(FOLDER)
    if data and free is not None and same_disk(root, home):
        if free < need + DATA_GB:
            blocks.append(f"There is not enough free space: {root} and {home} are on one disk with {free:.0f} GB free, "
                          f"and images and vulnerability data need about {need + DATA_GB:.0f} GB.")
    else:
        if free is not None and free < need:
            blocks.append(f"There is not enough free space in {root}.")
        left = free_space(home) if data else None
        if left is not None and left < DATA_GB:
            blocks.append(f"There is not enough free space in {home} for the vulnerability data.")
    for block in blocks:
        status("BLOCKED", block)
    if blocks:
        raise Problem("Nothing was set up. Fix what is blocked, or choose other jobs.")
    return load, build, data


# The work

def run(*command, **options):
    done = subprocess.run([str(part) for part in command], cwd=ROOT, **options)
    if done.returncode:
        problem = Problem(f"This command failed with exit code {done.returncode}:\n    {' '.join(map(str, command))}")
        problem.code = done.returncode
        raise problem


@contextlib.contextmanager
def errors_kept():
    """Show what the commands inside write to stderr as before, and keep it: gives a list with its bytes.

    In a terminal they get a terminal of the same size, so that Docker still draws its progress.
    """
    kept, real = [], os.dup(2)
    if os.isatty(real):
        reader, writer = os.openpty()
        settings = termios.tcgetattr(writer)
        settings[1] &= ~termios.OPOST
        termios.tcsetattr(writer, termios.TCSANOW, settings)
    else:
        reader, writer = os.pipe()
    terminal_here = os.isatty(writer)

    def show(data):
        while data:
            try:
                data = data[os.write(real, data):]
            except BlockingIOError:
                select.select([], [real], [])
        if terminal_here and termios.tcgetwinsize(reader) != (size := termios.tcgetwinsize(real)):
            termios.tcsetwinsize(reader, size)

    def copy():
        # A terminal whose last writer is gone ends with an error.
        with contextlib.suppress(OSError):
            while data := os.read(reader, BLOCK):
                kept.append(data)
                while len(kept) > 1 and sum(map(len, kept[1:])) > BLOCK:
                    del kept[0]
                # When nobody can see it any more, still read all, or the command would wait for ever.
                with contextlib.suppress(OSError, termios.error):
                    show(data)

    if terminal_here:
        termios.tcsetwinsize(reader, termios.tcgetwinsize(real))
    copier = threading.Thread(target=copy, daemon=True)
    sys.stderr.flush()
    os.dup2(writer, 2)
    os.close(writer)
    copier.start()
    try:
        yield kept
    finally:
        sys.stderr.flush()
        os.dup2(real, 2)
        # A program that was left behind can hold it open.
        copier.join(5)
        if not copier.is_alive():
            os.close(reader)
            os.close(real)


def cause(kept):
    """The last lines that name a reason, from the output of a failed build."""
    text = terminal_ui.CODES.sub("", b"".join(kept).decode("utf-8", "replace")).replace("\r\n", "\n").replace("\r", "\n")
    # Docker repeats the output of the step that failed between two lines, and after it the recipe.
    steps = re.findall(r"^-{6}\n > .*\n((?:.*\n)*?)-{6}$", text, re.MULTILINE)
    if steps:
        # A step without output, or a base image that Docker could not get: the reason is only in the line after the recipe.
        text = steps[-1] if steps[-1].strip() else "\n".join(re.findall(r"^ERROR: .*", text, re.MULTILINE)[-1:])
    lines = [line.strip() for line in text.splitlines()]
    lines = ["".join(character for character in line if character.isprintable())[:300] for line in lines]
    return [line for line in lines if line and not line.startswith("make: ")][-8:]


def build_image(name):
    how = testing_pack.IMAGES[name][0]
    # The reader's own target would keep 700 MB of downloads.
    target = "tools-base" if how == "reader" else how.removeprefix("make ")
    run("make", "--no-print-directory", target, f"REGISTRY={REGISTRY}", "TAG=latest")
    if how == "reader":
        with tempfile.TemporaryDirectory(prefix="spt-reader-") as work:
            testing_pack.build_reader("latest", Path(work))


def add_data(pack):
    if not (FOLDER / "vulnerability-data").is_dir():
        run("bash", pack / "spt-pack.sh", "check", "--once")
        run("bash", pack / "spt-pack.sh", "unpack", FOLDER, testing_pack.DATA)
    (FOLDER / "grype-db").mkdir(exist_ok=True)
    run("docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{FOLDER}/vulnerability-data/grype-db:/in:ro", "-v", f"{FOLDER}/grype-db:/grype-db", tag("scanners"),
        "import-grype-db", "/in")


def stay(settings):
    """Whether the settings of an earlier setup are where SPT's folder is too, so that they can stay."""
    usual = [SERVERS.parent] if FOLDER.parent == Path.home().resolve() else [FOLDER.parent, FOLDER.parent / ".config"]
    return (settings / ".env").is_file() and settings.parent in [place.resolve() for place in usual]


def link_servers(settings):
    SERVERS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not SERVERS.is_symlink() and SERVERS.exists():
        SERVERS.rename(SERVERS.with_name(f"spt-mcp.{datetime.now():%Y%m%d%H%M%S}"))
    # In one step, so that a visit that is killed leaves the old link or the new one.
    new = SERVERS.with_name(f"{SERVERS.name}.new")
    new.unlink(missing_ok=True)
    new.symlink_to(settings)
    new.replace(SERVERS)


def move_servers():
    """Bring the settings of the servers to SPT's folder, and leave a link for `spt servers` and the next setup."""
    own, former = FOLDER / "servers", servers_home().resolve()
    if former != SERVERS.resolve():
        # Before they stop, because a visit that is cut off in between finds them only by this link.
        link_servers(former)
    if stay(former):
        return former
    if former != own:
        if (former / ".env").is_file():
            size, free = sum(path.stat().st_size for path in former.rglob("*") if path.is_file()), shutil.disk_usage(FOLDER).free
            if size >= free:
                raise Problem(f"The servers' settings and index in {former} take {size / 1e9:.1f} GB, and {FOLDER} has only {free / 1e9:.1f} GB free.")
            # Docker names them after their folder, so the old ones would stay and hold the ports.
            # Compose prefers these variables, and could then stop another project.
            run("docker", "compose", "--project-directory", former, "-f", former / "compose.yml", "down",
                env={name: value for name, value in os.environ.items() if not name.startswith(("COMPOSE_", "SPT_"))})
        if former.is_dir():
            if own.exists():
                own.rename(own.with_name(f"servers.{datetime.now():%Y%m%d%H%M%S}"))
            # It gets its name only when it is complete.
            shutil.rmtree(own.with_name("servers.new"), ignore_errors=True)
            shutil.copytree(former, own.with_name("servers.new"), symlinks=True).rename(own)
        link_servers(own)
    own.mkdir(mode=0o700, parents=True, exist_ok=True)
    return own


def filled(folder):
    try:
        return any(folder.iterdir())
    except OSError:
        return False


def start_servers(servers):
    """Run the setup of the servers. If this is killed, the next start of SPT brings back the servers of before."""
    import check_up  # It needs this module.
    former = servers_home()
    if not (former / ".env").is_file():
        return lead_servers(servers, ())
    with check_up.Kept(check_up.Repair("set-up", "Set up SPT", "", None, check_up.client_files(former), servers=True, setups={FOLDER / "servers", former.resolve()})):
        return lead_servers(servers, check_up.NOTED)


def lead_servers(servers, notes):
    """With what an earlier setup was told."""
    old = server_settings()
    command = [sys.executable, "-B", "mcp-servers/setup.py", "--projects", servers["projects"]]
    former = servers_home().resolve()
    for name, part in (("SPT_EXPORTS", "exports"), ("SPT_DOCUMENTS", "documents")):
        folder, before = spt_folder.part(FOLDER, part).resolve(), old.get(name)
        # A folder that a person chose stays. One that an earlier setup made stays too, if it has files that a container can read.
        made = [place / kind for place in (Path.home(), former.parent) for kind in (spt_folder.EARLIER[part], part)]
        if not before or Path(before) in made and Path(before) != folder and not (
                filled(Path(before)) and not container(tag("search"), f"{before}:/check:ro", "ls /check")):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            if before and filled(Path(before)):
                status("note", f"The servers now read {folder}. Copy what you need there from {before}")
            old[name] = str(folder)
    command += ["--home", move_servers()]
    for option, name in (("--exports", "SPT_EXPORTS"), ("--documents", "SPT_DOCUMENTS"),
                         ("--source-port", "SPT_SOURCE_PORT"), ("--search-port", "SPT_SEARCH_PORT"),
                         ("--ghidra-port", "SPT_GHIDRA_PORT")):
        if old.get(name):
            command += [option, old[name]]
    if servers["ghidra"]:
        command += ["--ghidra", *([] if servers["ghidra"] is True else [servers["ghidra"]]), "--ghidra-image", ghidra_image()]
    else:
        command.append("--no-ghidra")   # The setup would keep one that it had.
    for name, choice in servers.get("clients", {}).items():
        command += [f"--{name}", choice]
    # It prints its steps for Windows only in WSL. Here they come at the end, where they are not scrolled away.
    run(*command, env={name: value for name, value in os.environ.items() if name != "WSL_DISTRO_NAME"} | {"SPT_SETTINGS_REPEATED": "1"},
        pass_fds=notes)


def windows_steps():
    old = server_settings()
    urls = {"spt-source": old["SPT_SOURCE_PORT"], "spt-search": old["SPT_SEARCH_PORT"]}
    if old.get("COMPOSE_PROFILES") == "ghidra":
        urls["spt-ghidra"] = old["SPT_GHIDRA_PORT"]
    return server_setup().windows_steps(SERVERS, {name: f"http://127.0.0.1:{port}/mcp" for name, port in urls.items()})


def follow(progress, *command, show=False):
    """Run a command that shows its last line next to a spinner, or all it prints. Return the exit code and the output."""
    lines = []
    with (contextlib.nullcontext() if show else progress,
          subprocess.Popen([str(part) for part in command], cwd=ROOT, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process):
        for line in process.stdout:
            lines.append(line)
            progress.text = line
            if show:
                print(line, end="", flush=True)
    return process.returncode, "".join(lines)


def load_image(name, pack):
    progress = terminal_ui.Progress(name)
    code, text = follow(progress, "bash", pack / "spt-pack.sh", "load", name)
    progress.result(code == 0)
    if code:
        raise Problem(f"{name} was not loaded.\n{text.strip()}")


def example(name, show=False):
    """Run the first run of an image's page. Return whether it printed what the page says."""
    command, expected = check_docs.first_run(page(name))
    # The page reads the note with the folder, which is written only once the folder is known to work.
    command = command.replace(TRY, f"try={FOLDER}/examples/")
    folder = FOLDER / "examples"
    folder.mkdir(parents=True, exist_ok=True)
    log = folder / f"{name}.log"
    if show:
        say("\n" + "".join(f"  {terminal_ui.paint(line, 'accent')}\n" for line in command.splitlines()))
    progress = terminal_ui.Progress(name)
    # A command that fails ends it. Otherwise the last one could succeed with what an earlier run left.
    code, text = follow(progress, "bash", "-e", "-o", "pipefail", "-c", command, show=show)
    log.write_text(text, encoding="utf-8")
    absent = check_docs.not_printed(expected, check_docs.ANSI.sub("", text))
    good = code == 0 and not absent
    if not good:
        # Without this, the log of a run with one other line looks as if all went well.
        with log.open("a", encoding="utf-8") as stream:
            stream.write(f"\nThis example failed. It ended with exit code {code}.\n")
            stream.writelines(["Its page promises these lines, and they did not come, or not in this order:\n", *(f"  {line}\n" for line in absent)] if absent else [])
    if show:
        result = terminal_ui.paint("ok", "good") if good else terminal_ui.paint("FAILED", "bad")
        say(f"\n  {result}, in {progress.seconds()}. The output is in {log}")
    else:
        progress.result(good, "" if good else f"See {log}")
    return good


def set_up(chosen, pack, packed, lost, load, build, data, servers, ask_for_work):
    """Do what the review said. A failure of one part does not stop the others. Return the problems."""
    problems, images = [], list(dict.fromkeys(name for job in chosen for name in JOBS[job][1]))
    tried = []

    def try_folder():
        """With the first image that is here, so that a question comes early and not after all of them."""
        here = None if tried else next((tag(name) for name in images if image_id(tag(name))), None)
        if here:
            tried.append(find_work(here, ask_for_work, "search" in chosen))
            if not tried[0]:
                settle()

    try_folder()
    if load:
        run("bash", pack / "spt-pack.sh", "check", "--once")
        heading(f"LOADING {len(load)} of {len(images)} images, up to a minute each", 4)
        for name in load:
            load_image(name, pack)
            try_folder()
    for name in build:
        heading(f"BUILDING {name}", 4)
        kept = []
        try:
            with errors_kept() as kept:
                build_image(name)
        except (Problem, testing_pack.Problem) as exc:
            lines = "".join(f"\n  {line}" for line in cause(kept))
            problems.append(f"{name} was not built. {exc}{f'{chr(10)}Its last messages:{lines}' if lines else ''}")
        try_folder()
    if problems and not pack:
        problems.append("Building needs internet. To set up without it, put all files of SPT's release page next to "
                        f"{ROOT}, and run this again.")
    if any(tried):
        return problems + tried
    if data:
        heading("ADDING the vulnerability data, a few minutes", 4)
        try:
            add_data(pack)
        except Problem as exc:
            problems.append(f"The vulnerability data was not added. {exc}")
    heading("TRYING the example of each image", 4)
    for name in images:
        if image_id(tag(name)) and not example(name):
            problems.append(f"The example of {name} failed. If you changed files in {FOLDER / 'examples' / name}, move "
                            "that folder away and run this again.")
            if name not in load + build and older([name], packed):
                problems[-1] += f" The image is older than its files in this repository. {renewal([name], pack, packed, lost)}"
    if "search" in chosen and servers["projects"] and image_id(tag("search")):
        heading("STARTING the servers for agents", 4)
        problem = None
        try:
            problem = cannot_read(servers["projects"], tag("search"))
            if problem and ask_for_work:
                status("PROBLEM", f"Docker cannot use {servers['projects']}. {problem}\n{why_refused(Path(servers['projects']))}")
                # Enter leaves the servers out, and the line below says so.
                if other := choose_folder("Which other folder contains your checkouts? A copy on a disk of this machine works.", None,
                                          lambda value: projects_folder(value, tag("search"))):
                    servers["projects"], problem = other, None
            if problem:
                raise Problem(problem)
            start_servers(servers)
            servers["started"] = True
        except (Problem, OSError, server_setup().Failure) as exc:
            # A command that failed has said why.
            if not problem and not hasattr(exc, "code"):
                status("PROBLEM", str(exc))
            if problem:
                problems.append(f"The servers for agents were not started, because Docker cannot use {servers['projects']}. "
                                f"{problem}\n{why_refused(Path(servers['projects']))}")
                return problems
            # A server can run although another one, or a client in this Linux, does not work. Windows can use it then.
            servers["started"] = getattr(exc, "code", None) == server_setup().PARTLY
            problems.append("Not every server for agents works, or Claude Code or Codex is not completely set up here. The lines above say "
                            "which and why." if servers["started"] else "The servers for agents are not set up. The reason is above.")
    return problems


# The workspace

def section(name, title):
    found = re.search(rf"^## {title}\n+(.*?)(?=^## |\Z)", page(name), re.MULTILINE | re.DOTALL)
    return found[1].strip() if found else ""


def summary(name):
    """The bottom line of an image's page."""
    found = re.search(r"\*\*Bottom line:\*\* (.*?)\n\n", page(name), re.DOTALL)
    return " ".join(found[1].split())


def place(link):
    """A link of an image's page for a terminal: its text, and the file and section to open."""
    text, target = link.groups()
    if "://" in target:
        return f"{text} ({target})"
    path, _, section = target.partition("#")
    if not path:
        return text
    where = (ROOT / check_docs.PAGES / path).resolve()
    return f"{text} ({where}" + (f', section "{section.replace("-", " ")}")' if section else ")")


def plain(markdown):
    """Text of a page for a terminal: links get their full path, table rows become a list, and code is indented."""
    lines, code = [], False
    rows = markdown.splitlines()
    for number, line in enumerate(rows):
        if re.match(r" *```", line):
            code = not code
        elif code:
            lines.append(f"    {line}")
        elif line.startswith("|"):
            # The line under the head of a table has only dashes.
            if not re.fullmatch(r"[|: -]+", line) and not re.fullmatch(r"[|: -]+", "".join(rows[number + 1:number + 2])):
                lines.append("- " + ": ".join(filter(None, (cell.strip() for cell in line.split("|")))))
        else:
            lines.append(line)
    return re.sub(r"\[([^\]]+)\]\(([^)]+)\)", place, "\n".join(lines)).replace("**", "")


def named(text):
    """The commands of a page with the second name of the images, if they have one here."""
    try:
        second = spt_version.second_name()["name"]
    except (spt_version.Problem, OSError):
        second = None
    if not second:
        return text

    def other(found):
        name = f"{second}/{found[1]}"
        here = image_id(name)
        return name if here and here == image_id(found[0]) else found[0]

    # Only where both names are the same image.
    return re.sub(rf"{re.escape(REGISTRY)}/(spt-[a-z0-9-]+:[\w.-]+)", other, text)


def indented(text):
    return "\n".join(f"  {line}".rstrip() for line in text.splitlines())


def open_job(job):
    for name in JOBS[job][1]:
        heading(name.upper())
        text = plain(summary(name))
        say(indented(terminal_ui.markdown(text[0].upper() + text[1:])))
        say(f"  Guide: {ROOT / check_docs.PAGES / name}.md")
    # The last image is the one that the job is about.
    name = JOBS[job][1][-1]
    heading("ON YOUR OWN WORK")
    say(indented(terminal_ui.markdown(named(plain(section(name, "Use it on your own work"))))))
    if ask("\nEnter e to run the example now, or Enter to go back: ").lower() == "e":
        for name in JOBS[job][1]:
            example(name, show=True)


def let_agents(states):
    """Offer once more what each client would ask for every job. Who allowed that before gets the question for the note alone, if it is new."""
    import allow_agents   # It uses this file.
    allowed = run_guard.allowed()
    if not allow_agents.person() or not allowed and (recall().get("agents") is False or not any(states.get(name) for name in ("build", "fuzz", "scan", "ghidra", "web")) or not allow_agents.found_clients()):
        return
    terminal_ui.forget_typed()   # The setup takes minutes, and what somebody typed meanwhile is no answer.
    try:
        if allowed:
            allow_agents.offer_note(ask)
        elif ask("\nLet Claude Code and Codex start SPT's jobs in your projects without a question each time? You see first what that writes. [y/N]: ").lower() not in ("y", "yes"):
            remember(agents=False)   # The menu of `spt` has it for later.
        else:
            allow_agents.on(ask=ask)
    except Stopped:
        say("  Nothing was changed.")   # All that was set up before is done.
    except (spt_version.Problem, Problem, OSError) as problem:
        status("note", str(problem))


def workspace(states, interactive):
    names = [name for name in JOBS if states[name]]
    heading("YOUR WORKSPACE", 5)
    for number, name in enumerate(names, 1):
        say(f"  {terminal_ui.paint(f'{number}.', 'accent')} {terminal_ui.paint(JOBS[name][0], 'bold')}")
        say(terminal_ui.paint(f"     Guide: {ROOT / check_docs.PAGES / JOBS[name][1][-1]}.md", "dim"))
    if server_settings():
        say(f"  Servers for agents: {SERVERS}   Guide: {ROOT}/docs/tasks/mcp-servers.md")
    if names:
        say(f"  From now on, from any folder: {terminal_ui.paint(add_command(interactive), 'bold')}   It opens a menu with all of this, "
            "and repairs SPT.")
    while interactive and names:
        answer = ask("\nEnter a number to see how to start, or Enter to finish: ")
        if not answer:
            return
        if answer.isdecimal() and 1 <= int(answer) <= len(names):
            open_job(names[int(answer) - 1])
        else:
            say("  Enter a number from the list.")


def remember(pack=None, **more):
    """Keep the pack, and what a person said, for the next visit."""
    before = recall()
    saved = {**before, **({"pack": str(pack)} if pack else {}), **more}
    if saved != before:
        spt_version.write(SAVED, json.dumps(saved) + "\n")


def add_command(interactive):
    """Let `spt` work from any folder. Return what to type."""
    place = str(ROOT / "scripts/spt")
    try:
        path = spt_version.launcher(ROOT)
    except OSError as exc:
        status("note", f"{exc.filename} could not be written: {exc.strerror}. To start SPT, use {place}")
        return place
    if not path:
        status("note", f"{spt_version.COMMAND.with_name('spt')} is another program, so it stays. To start SPT, use {place}")
        return place
    if shutil.which("spt") == str(path):
        return "spt"
    if shutil.which("spt"):
        status("note", f"Another program is called spt: {shutil.which('spt')}. To start this one, use {path}")
        return str(path)
    shell = Path(os.environ.get("SHELL", "")).name
    settings = Path.home() / f".{shell}rc"
    line = 'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) PATH="$HOME/.local/bin:$PATH" ;; esac'
    if shell in ("bash", "zsh"):
        with contextlib.suppress(OSError):
            if line in settings.read_text(encoding="utf-8", errors="replace"):
                return "spt"   # A shell that opens now has it.
        if interactive and ask(f"\nYour shell does not look for programs in {path.parent}. Add that to {settings}, so that you can type "
                               "spt? [Y/n]: ").lower() in ("", "y", "yes"):
            try:
                with settings.open("a", encoding="utf-8") as file:
                    file.write(f"\n# For the spt command\n{line}\n")
            except OSError as exc:
                status("note", f"{settings} cannot be changed ({exc.strerror}). To start SPT, use {path}")
                return str(path)
            say("  Done. It works in each terminal that you open from now on.")
            return "spt"
    return str(path)


def recall():
    try:
        saved = json.loads(SAVED.read_text(encoding="utf-8"))
        return saved if isinstance(saved, dict) else {}
    except (OSError, ValueError):
        return {}


def main(argv=None):
    parser = command_help.Parser(prog="spt init", description=__doc__.replace(": `spt init`", ""), allow_abbrev=False, guide="docs/tasks/README.md",
                                 calls=[("spt init", "Ask what you want to do, and set up that"), ("spt init --for build fuzz", "Set up these two without a question"),
                                        ("spt init --for search --projects ~/src", "The search of source, for the checkouts in this folder")],
                                 parts={"What is set up": ["--for"], "For search": ["--projects", "--claude", "--codex"], "Where from, and where to": ["--pack", "--build", "--work"]},
                                 then="spt opens the menu with the jobs that are ready.", epilog="With a folder that has a catalog.json, `spt init FOLDER` installs file jobs instead.")
    parser.add_argument("--for", dest="jobs", nargs="+", choices=[*JOBS, "all"], metavar="JOB",
                        help=f"set up these jobs without a question: {', '.join(JOBS)} or all")
    parser.add_argument("--projects", metavar="FOLDER", help="for search: the folder that contains your Git checkouts")
    for name, title in (("claude", "Claude Code"), ("codex", "Codex")):
        parser.add_argument(f"--{name}", metavar="COMMAND|FOLDER", help=f"for search: the command that starts your {title}, such "
                            "as a wrapper, or the folder with its settings")
    parser.add_argument("--pack", type=Path, metavar="FOLDER", help="SPT pack to load the images from; without one "
                        "they are built, which needs internet")
    parser.add_argument("--work", metavar="FOLDER", help=f"the place for SPT's folder, {spt_folder.NAME}, which holds exports, "
                        "results, the search index and examples. Default: the one of the last visit, at first your home folder")
    parser.add_argument("--build", action="store_true", help="build the images from this folder, also when a pack is near")
    options = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(options)
    if args.build and args.pack:
        parser.error("--build and --pack exclude each other")
    if not args.jobs and not terminal():
        parser.error("there is no terminal to ask in, so name the jobs with --for")
    try:
        about = "It checks this machine, asks what you want to do and sets up only that. Enter q to stop."
        if terminal_ui.styled():
            kept(terminal_ui.banner)("SPT", "Security Platform Toolchain", about)
        else:
            say(f"WELCOME TO SPT\n{about}")
        pack = None if args.build else find_pack(args.pack, recall())
        # Files next to the source of a release page can be newer than the pack of an earlier visit.
        found = [] if args.build or args.pack or pack and is_clone() else pack_nearby()
        if pack and not found and not is_clone():
            # The pack brings a repository of the same version as its images.
            hand_over(pack, without_pack(options))
        if not args.build and (found or not pack) and use_nearby(args, options, found):
            # The pack of an earlier visit does not count either.
            pack, args.build = None, True
        import check_up   # It uses this file.
        check_up.settle(Problem)
        if args.work:
            use_folder(args.work)
        elif why := spt_folder.newer(FOLDER):
            raise Problem(why)
        missing = check_machine(pack)
        packed = pack_images(pack)
        states = {job: all(ready(name, packed) for name in images) for job, (_, images, _) in JOBS.items()}
        chosen = args.jobs or choose(states)
        chosen = [job for job in JOBS if job in chosen or "all" in chosen]
        problems, servers = [], {"windows": False}
        if chosen:
            if not (args.jobs or args.work or spt_folder.recorded()):
                ask_for_folder()
            if "search" in chosen:
                servers = choose_servers(args, chosen)
            # Also when the review stops it: the next visit must not build what this pack can have by then.
            remember(pack)
            lost = None if pack or args.build else recall().get("pack")
            load, build, data = review(chosen, missing, pack, packed, servers, lost, bool(args.jobs))
            if not args.jobs:
                terminal_ui.forget_typed()
                ask("Press Enter to start, or q to stop: ")
            problems = set_up(chosen, pack, packed, lost, load, build, data, servers, not args.jobs)
            states |= {job: all(image_id(tag(name)) for name in JOBS[job][1]) for job in chosen}
        if servers["windows"] and servers.get("started"):
            heading("ON WINDOWS")
            say(windows_steps().strip())
            say("For SPT's skills there, copy the folders skills and agents as the same page says.")
        for problem in problems:
            say()
            status("PROBLEM", problem)
        if not args.jobs and not problems:
            let_agents(states)
        workspace(states, not args.jobs)
        return int(bool(problems))
    except (Stopped, KeyboardInterrupt):
        unmake()
        say("\nStopped. Run it again at any time: what is done stays done.")
        return 130
    except (Problem, testing_pack.Problem) as exc:
        unmake()
        print(f"\n{terminal_ui.paint('Setup stopped:', 'bad', stream=sys.stderr)} {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.modules["first_run"] = sys.modules[__name__]   # The files that it uses import it too, and there has to be only one.
    sys.exit(main())
