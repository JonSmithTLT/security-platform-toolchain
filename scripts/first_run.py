#!/usr/bin/env -S python3.12 -I -B
"""Set up SPT for what you want to do: `spt init`.

It checks this machine, asks which jobs you want, sets up only those and tries each one. Then it shows your workspace.
Run it again to come back to the workspace or to add a job. Enter q at any question to stop.
"""

import argparse
import contextlib
from datetime import datetime
import functools
import getpass
import importlib.util
import json
import os
from pathlib import Path
import platform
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
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "common")]
import check_docs  # noqa: E402
import terminal_ui  # noqa: E402
import testing_pack  # noqa: E402

REGISTRY = testing_pack.REGISTRY
SAVED = Path.home() / ".config/spt/setup.json"
UNPACKED = Path.home() / "spt-pack"
GRYPE = Path.home() / "grype-db"
DATA_GB = 5
BLOCK = 64 * 1024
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
    "web": ("Build and test a web app", ["frontend-node-toolchain", "frontend-browser"], []),
}
# What `spt-pack.sh host` can install.
IN_PACK = {"docker compose", "git", "jq", "make", "python3.11"}
PACKAGES = {"docker compose": "docker-compose-plugin", "docker buildx": "docker-buildx-plugin"}


class Problem(Exception):
    """A message for the person who runs the setup."""


class Stopped(Exception):
    """The person entered q or pressed Ctrl-C."""


def say(text=""):
    print(text, flush=True)


def heading(text, step=0):
    """Announce a part. `step` is one of the five of the whole visit: machine, jobs, review, set up, workspace."""
    if terminal_ui.styled():
        terminal_ui.heading(re.sub(r"^\d+ +", "", text), step, 5)
    else:
        say(f"\n{text}")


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
        answer = input(question).strip()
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


def docker_problem():
    """Why Docker cannot be used and how to fix it, or None."""
    if not shutil.which("docker"):
        return "Docker is not installed. Install Docker 25 or later, or ask your administrator for it."
    done = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True)
    if done.returncode == 0:
        return None
    # The indented lines are to copy, so status() keeps them whole.
    if "permission denied" in done.stderr.lower():
        again = f"wsl.exe --terminate {wsl()} in PowerShell, and open it again" if wsl() else "sign out and in again"
        return (f"Your user may not use Docker. To allow it:\n    {as_root(f'usermod -aG docker {getpass.getuser()}')}\n"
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
    return {name: full for name, full, _ in rows
            if any((pack / "images").glob(f"{name}.tar.gz*"))}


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
        if "${BASE_IMAGE}" in text:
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
        changed = output("git", "log", "-1", "--first-parent", "--format=%ct", "--", *inputs(name),
                         f":(exclude)images/{name}/README.md")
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


def use_nearby(args, options):
    """Offer the pack, or its downloaded files, that is near this folder. Without one, say what building needs."""
    found = pack_nearby()
    if found:
        say("\nFound here, so nothing needs to be built:")
        for path in found:
            say(f"  {path}")
        if args.jobs or not ask("Press Enter to set up SPT from it, b to build the images from this folder instead, "
                                "or q to stop: "):
            hand_over(None, options)
    elif not any(image_id(tag(name)) for name in testing_pack.IMAGES):
        say("\nThere is no SPT pack, and no downloaded file of one, in this folder or next to it. So the images are built, "
            "which needs internet.\nTo set up without internet, put all files of the release page next to "
            f"{ROOT}, and run this again.")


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


# The questions

def choose(states):
    heading("1  What do you want to do?", 2)
    names = list(JOBS)
    if terminal_ui.can_pick(len(names)):
        say()
        items = [(title, "ready" if states[name] else f"{sum(map(gigabytes, images)):.0f} GB", f"Uses {', '.join(images)}")
                 for name, (title, images, _) in JOBS.items()]
        picked = terminal_ui.pick(items, "open your workspace" if any(states.values()) else "continue")
        if picked is None:
            raise Stopped
        return [names[place] for place in picked]
    for number, name in enumerate(names, 1):
        say(f"  {number}. {JOBS[name][0]}{'   [ready]' if states[name] else ''}")
    enter = "Enter alone opens your workspace" if any(states.values()) else "For example 1 2"
    while True:
        answer = ask(f"Choose numbers or all. {enter}: ").lower()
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


def server_settings():
    """The settings of an earlier setup of the servers."""
    try:
        text = (SERVERS / ".env").read_text(encoding="utf-8")
    except OSError:
        return {}
    return dict(re.findall(r"^(\w+)='(.*)'$", text, re.MULTILINE))


def checkouts():
    """The first folder in your home folder that contains Git checkouts."""
    for name in ("code", "projects", "src", "repos", "git", "work", "dev"):
        folder = Path.home() / name
        try:
            if not (folder / ".git").exists() and any((child / ".git").exists() for child in folder.iterdir()):
                return folder
        except OSError:
            continue
    return None


def choose_folder(question, default, check):
    """Ask for a folder until it is right. Enter takes the default, or skips when there is none."""
    while True:
        answer = ask(f"{question}\n  [{default or 'Enter to skip'}]: ")
        if not answer and not default:
            return None
        try:
            return check(answer or str(default))
        except (OSError, RuntimeError, server_setup().Failure) as exc:
            say(f"  {exc}")


def choose_servers(args, chosen):
    """What the servers need: the folder with your projects and perhaps your Ghidra Server."""
    setup, old = server_setup(), server_settings()

    def given(value, check):
        try:
            return check(value)
        except (OSError, setup.Failure) as exc:
            raise Problem(str(exc)) from None

    result = {"projects": None, "ghidra": None, "windows": False}
    if args.jobs:
        value = args.projects or old.get("SPT_PROJECTS")
        result["projects"] = given(value, setup.projects_folder) if value else None
    else:
        heading("2  Your code", 2)
        say("  Agents can read every commit of every Git checkout in the folder that you name.")
        result["projects"] = choose_folder("Which folder contains your checkouts?",
                                           args.projects or old.get("SPT_PROJECTS") or checkouts(), setup.projects_folder)
    if old.get("COMPOSE_PROFILES") == "ghidra":
        # Before SPT kept the login itself, it was in a folder. The setup of the servers takes it over from there.
        folder, login = Path(old.get("SPT_GHIDRA_SETTINGS", "")), setup.ghidra_login
        plain = "SPT_GHIDRA_LOGIN" not in old and (folder / "password").is_file() and not login.stored(login.storage())
        result["ghidra"] = folder if plain else True
    elif not args.jobs and result["projects"] and "ghidra" in chosen:
        say("  With a login, agents can also read the programs on your Ghidra Server. SPT asks for it when the images are "
            "ready,\n  hides the password while you type, and keeps it out of your files.")
        result["ghidra"] = ask("Do you have a Ghidra Server? [y/N]: ").lower() in ("y", "yes")
    if wsl() and result["projects"]:
        result["windows"] = bool(args.jobs) or ask("Do you use Claude Code or Codex on Windows? [Y/n]: ").lower() != "n"
    return result


# The review

def has_data(pack):
    """Whether the Grype database is unpacked or in the pack, which can also have other data alone."""
    if (UNPACKED / "vulnerability-data").is_dir():
        return (UNPACKED / "vulnerability-data/grype-db/grype-db-manifest.json").is_file()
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
    data = "scan" in chosen and not (GRYPE / "grype-db-manifest.json").is_file() and has_data(pack)
    heading("SETUP REVIEW", 3)
    rows = [("" if number else "Jobs", JOBS[job][0]) for number, job in enumerate(chosen)]
    # With a pack nothing is built: the machine can be offline, and nobody asked for it.
    absent = [name for name in wanted if pack and name not in packed]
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
        rows.append(("Data", f"vulnerability data, {DATA_GB} GB in {UNPACKED} and {GRYPE}"))
        rows.append(("", "Its advisories can quote exploit code, which some antivirus programs report"))
    elif "scan" in chosen and pack and not (GRYPE / "grype-db-manifest.json").is_file():
        rows.append(("Not here", "vulnerability data. Secrets and package lists work without it, known vulnerabilities do not"))
    if "search" in chosen:
        if servers["projects"]:
            rows.append(("Servers", f"spt-source and spt-search{', spt-ghidra' if servers['ghidra'] else ''}, always running, "
                         "for this machine only"))
            rows.append(("Agents", f"may read {servers['projects']}"))
            rows.append(("Clients", "Claude Code and Codex get the servers, skills and agents of SPT, where they are "
                         "installed here"))
            if servers["windows"]:
                rows.append(("Windows", "the steps for Claude Code and Codex there are shown at the end"))
        else:
            rows.append(("Servers", "none yet, because you named no folder with checkouts"))
    rows.append(("Examples", f"one for each image, in {Path.home() / 'spt-try'}"))
    if terminal_ui.styled():
        terminal_ui.box(rows)
        say()
    else:
        for label, value in rows:
            say(f"  {label:<10}{value}")
    old = older([name for name in images if name not in wanted], packed)
    if old:
        status("note", f"Older than their files in this repository: {', '.join(old)}. {renewal(old, pack, packed, lost)}")
    blocks = [f"images/{name}.tar.gz, or its .part files, is not in the pack. Copy it there, or build this image as "
              f"{ROOT / check_docs.PAGES / name}.md says." for name in absent]
    # Without questions nobody sees the review in time, so then a pack that is gone stops a build.
    if lost and build and unattended:
        blocks.append(f"{', '.join(build)} would be built from the internet, because the SPT pack is not at {lost} now. "
                      f"Name its folder with --pack. To build without a pack, remove {SAVED}.")
    needs = [name for name in dict.fromkeys(sum((JOBS[job][2] for job in chosen), [])) if name in missing]
    if any(testing_pack.IMAGES[name][0].startswith("make ") for name in build) and not has("make"):
        needs.append("make")
    # The builds of these two download Python packages on this machine, and not in a container.
    pythons = ["python3.12"] if "search" in build and not testing_pack.search_wheels().is_dir() else []
    pythons += ["python3.11"] if "ghidra-reader" in build else []
    for python in pythons:
        needs += [name for name in (python, f"{python}-pip") if not has(name)]
    if build and not has("docker buildx"):
        needs.append("docker buildx")
    if needs:
        blocks.append(f"{', '.join(needs)} missing. To add:\n    {install(needs, pack)}")
    home = Path.home()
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
    if how.startswith("make "):
        run("make", "--no-print-directory", how.removeprefix("make "), f"REGISTRY={REGISTRY}", "TAG=latest")
    elif how == "reader":
        with tempfile.TemporaryDirectory(prefix="spt-reader-") as work:
            testing_pack.build_reader("latest", Path(work))
    else:
        run("docker", "build", "-f", how, "-t", tag(name), ".")


def add_data(pack):
    if not (UNPACKED / "vulnerability-data").is_dir():
        run("bash", pack / "spt-pack.sh", "check", "--once")
        run("bash", pack / "spt-pack.sh", "unpack", UNPACKED, testing_pack.DATA)
    GRYPE.mkdir(exist_ok=True)
    run("docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{UNPACKED}/vulnerability-data/grype-db:/in:ro", "-v", f"{GRYPE}:/grype-db", tag("scanners"),
        "import-grype-db", "/in")


def start_servers(servers):
    """Run the setup of the servers, with what an earlier one was told."""
    old = server_settings()
    command = [sys.executable, "-B", "mcp-servers/setup.py", "--projects", servers["projects"]]
    for option, name in (("--exports", "SPT_EXPORTS"), ("--documents", "SPT_DOCUMENTS"),
                         ("--source-port", "SPT_SOURCE_PORT"), ("--search-port", "SPT_SEARCH_PORT"),
                         ("--ghidra-port", "SPT_GHIDRA_PORT")):
        if old.get(name):
            command += [option, old[name]]
    if servers["ghidra"]:
        command += ["--ghidra", *([] if servers["ghidra"] is True else [servers["ghidra"]]), "--ghidra-image", ghidra_image()]
    # It prints its steps for Windows only in WSL. Here they come at the end, where they are not scrolled away.
    run(*command, env={name: value for name, value in os.environ.items() if name != "WSL_DISTRO_NAME"})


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
    folder = Path.home() / "spt-try"
    folder.mkdir(exist_ok=True)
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


def set_up(chosen, pack, packed, lost, load, build, data, servers):
    """Do what the review said. A failure of one part does not stop the others. Return the problems."""
    problems, images = [], list(dict.fromkeys(name for job in chosen for name in JOBS[job][1]))
    if load:
        run("bash", pack / "spt-pack.sh", "check", "--once")
        heading(f"LOADING {len(load)} of {len(images)} images, up to a minute each", 4)
        for name in load:
            load_image(name, pack)
    for name in build:
        heading(f"BUILDING {name}", 4)
        kept = []
        try:
            with errors_kept() as kept:
                build_image(name)
        except (Problem, testing_pack.Problem) as exc:
            lines = "".join(f"\n  {line}" for line in cause(kept))
            problems.append(f"{name} was not built. {exc}{f'{chr(10)}Its last messages:{lines}' if lines else ''}")
    if problems and not pack:
        problems.append("Building needs internet. To set up without it, put all files of SPT's release page next to "
                        f"{ROOT}, and run this again.")
    if data:
        heading("ADDING the vulnerability data, a few minutes", 4)
        try:
            add_data(pack)
        except Problem as exc:
            problems.append(f"The vulnerability data was not added. {exc}")
    heading("TRYING the example of each image", 4)
    for name in images:
        if image_id(tag(name)) and not example(name):
            problems.append(f"The example of {name} failed. If you changed files in {Path.home() / 'spt-try' / name}, move "
                            "that folder away and run this again.")
            if name not in load + build and older([name], packed):
                problems[-1] += f" The image is older than its files in this repository. {renewal([name], pack, packed, lost)}"
    if "search" in chosen and servers["projects"] and image_id(tag("search")):
        heading("STARTING the servers for agents", 4)
        try:
            start_servers(servers)
            servers["started"] = True
        except Problem as exc:
            # The servers can run although a client in this Linux is not set up. Windows can use them then.
            servers["started"] = getattr(exc, "code", None) == server_setup().CLIENTS_FAILED
            problems.append("The servers for agents run, but Claude Code or Codex is not completely set up here. The reason "
                            "is above." if servers["started"] else "The servers for agents are not set up. The reason is above.")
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
    say(indented(terminal_ui.markdown(plain(section(name, "Use it on your own work")))))
    if ask("\nEnter e to run the example now, or Enter to go back: ").lower() == "e":
        for name in JOBS[job][1]:
            example(name, show=True)


def workspace(states, interactive):
    names = [name for name in JOBS if states[name]]
    heading("YOUR WORKSPACE", 5)
    for number, name in enumerate(names, 1):
        say(f"  {terminal_ui.paint(f'{number}.', 'accent')} {terminal_ui.paint(JOBS[name][0], 'bold')}")
        say(terminal_ui.paint(f"     Guide: {ROOT / check_docs.PAGES / JOBS[name][1][-1]}.md", "dim"))
    if server_settings():
        say(f"  Servers for agents: {SERVERS}   Guide: {ROOT}/docs/tasks/mcp-servers.md")
    say(f"  Come back or add a job: {ROOT}/scripts/spt init")
    while interactive and names:
        answer = ask("\nEnter a number to see how to start, or Enter to finish: ")
        if not answer:
            return
        if answer.isdecimal() and 1 <= int(answer) <= len(names):
            open_job(names[int(answer) - 1])
        else:
            say("  Enter a number from the list.")


def remember(pack):
    if pack is None:
        return
    SAVED.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    SAVED.write_text(json.dumps({"pack": str(pack)}) + "\n", encoding="utf-8")


def recall():
    try:
        saved = json.loads(SAVED.read_text(encoding="utf-8"))
        return saved if isinstance(saved, dict) else {}
    except (OSError, ValueError):
        return {}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="spt init", description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog="With a folder that has a catalog.json, `spt init FOLDER` installs file jobs instead.")
    parser.add_argument("--for", dest="jobs", nargs="+", choices=[*JOBS, "all"], metavar="JOB",
                        help=f"set up these jobs without a question: {', '.join(JOBS)} or all")
    parser.add_argument("--projects", metavar="FOLDER", help="for search: the folder that contains your Git checkouts")
    parser.add_argument("--pack", type=Path, metavar="FOLDER", help="SPT pack to load the images from; without one "
                        "they are built, which needs internet")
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
            terminal_ui.banner("SPT", "Security Platform Toolchain", about)
        else:
            say(f"WELCOME TO SPT\n{about}")
        pack = None if args.build else find_pack(args.pack, recall())
        if pack and not (ROOT / ".git").exists():
            # The source of a release page has no history. The pack brings a repository of the same version as its images.
            hand_over(pack, without_pack(options))
        if not pack and not args.build:
            use_nearby(args, options)
        missing = check_machine(pack)
        packed = pack_images(pack)
        states = {job: all(ready(name, packed) for name in images) for job, (_, images, _) in JOBS.items()}
        chosen = args.jobs or choose(states)
        chosen = [job for job in JOBS if job in chosen or "all" in chosen]
        problems, servers = [], {"windows": False}
        if chosen:
            if "search" in chosen:
                servers = choose_servers(args, chosen)
            # Also when the review stops it: the next visit must not build what this pack can have by then.
            remember(pack)
            lost = None if pack or args.build else recall().get("pack")
            load, build, data = review(chosen, missing, pack, packed, servers, lost, bool(args.jobs))
            if not args.jobs:
                terminal_ui.forget_typed()
                ask("Press Enter to start, or q to stop: ")
            problems = set_up(chosen, pack, packed, lost, load, build, data, servers)
            states |= {job: all(image_id(tag(name)) for name in JOBS[job][1]) for job in chosen}
        if servers["windows"] and servers.get("started"):
            heading("ON WINDOWS")
            say(windows_steps().strip())
            say("For SPT's skills there, copy the folders skills and agents as the same page says.")
        for problem in problems:
            say()
            status("PROBLEM", problem)
        workspace(states, not args.jobs)
        return int(bool(problems))
    except (Stopped, KeyboardInterrupt):
        say("\nStopped. Run it again at any time: what is done stays done.")
        return 130
    except (Problem, testing_pack.Problem) as exc:
        print(f"\n{terminal_ui.paint('Setup stopped:', 'bad', stream=sys.stderr)} {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
