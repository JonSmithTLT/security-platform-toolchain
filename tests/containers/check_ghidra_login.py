"""Check in a real terminal that ghidra_login.py hides and stores a password, and that nobody without Docker can read it."""

import argparse
import os
import pty
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def require(condition, label):
    if not condition:
        raise SystemExit(f"The check of the Ghidra login failed: {label}")


def ask(args):
    """Type a login as a person does: first with a wrong password, then with the right one."""
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(sys.executable, [sys.executable, "-B", str(ROOT / "mcp-servers/ghidra_login.py"), "--image", args.image,
                                   "--name", args.name, "--network", args.network])
    shown = b""

    def answer(question, text):
        nonlocal shown
        end, seen = time.monotonic() + 180, len(shown)
        while question.encode() not in shown[seen:]:
            require(time.monotonic() < end, f"no question {question!r} in {shown.decode(errors='replace')}")
            try:
                shown += os.read(terminal, 4096)
            except OSError:
                require(False, f"it ended before {question!r}: {shown.decode(errors='replace')}")
        os.write(terminal, text.encode() + b"\n")

    for number, password in enumerate(("not-the-password", args.password)):
        # The second time, Enter keeps every answer but the password.
        answer("Name or IPv4 address", "" if number else args.host)
        answer("Port", "" if number else "13100")
        answer("Name for it in results", "" if number else "weather-lab")
        answer("Username", "" if number else "viewer")
        answer("Certificate [", "" if number else str(args.ca))
        answer("Password", password)
        if not number:
            for name in ("environ", "mem"):
                try:
                    Path("/proc", str(pid), name).open("rb").close()
                except PermissionError:
                    continue
                require(os.getuid() == 0, f"the {name} of the setup can be read while it has the password")
            limit = next(row for row in Path("/proc", str(pid), "limits").read_text().splitlines() if "core file" in row)
            require(limit.split()[4:6] == ["1", "1"], f"core dumps of the setup: {limit}")
            answer("Try again?", "y")
    try:
        while data := os.read(terminal, 4096):
            shown += data
    except OSError:
        pass
    _, code = os.waitpid(pid, 0)
    require(code == 0 and b"(LOGIN_REFUSED)" in shown and b"Signed in. The account sees 1 repository: Weather." in shown,
            shown.decode(errors="replace"))
    require(b"not-the-password" not in shown and args.password.encode() not in shown, "the terminal showed a password")
    left = subprocess.run(["docker", "volume", "ls", "--quiet", "--filter", f"name={args.name}"], capture_output=True, text=True)
    require(left.stdout.split() == [args.name], f"volumes left: {left.stdout}")
    print("The password was typed without being shown, a wrong one was refused, and the right one was stored")


def leftovers(args):
    """Close the terminal during a sign-in. The next run, or --remove, leaves nothing of it. An empty volume is no login."""
    program = [sys.executable, "-B", str(ROOT / "mcp-servers/ghidra_login.py"), "--image", args.image, "--name", args.name]
    found = ["docker", "volume", "ls", "--quiet", "--filter", f"name={args.name}"]
    docker("volume", "create", args.name)
    for number in (signal.SIGHUP, signal.SIGKILL):
        process = subprocess.Popen([*program, "--network", args.network, "--from", str(args.ca.parent)],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        require("Signing in" in process.stdout.readline(), "no sign-in")
        process.send_signal(number)
        process.wait(60)
        left = [name for name in docker(*found[1:]).split() if name != args.name]
        require(len(left) == (number == signal.SIGKILL), f"volumes after {number.name}: {left}")
    # The sign-in of the killed one can still run.
    refused = subprocess.run([*program, "--remove"], capture_output=True, text=True)
    require(refused.returncode == 1 and "did not make" in refused.stderr, "it deleted a volume that is not its own")
    require(docker(*found[1:]).split() == [args.name], "a trial is left")
    print("A setup that was closed or killed left no password behind")


def folder(args):
    """Take a login over from a folder of an older setup and say yes to deleting its readable password."""
    place = args.ca.parent
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(sys.executable, [sys.executable, "-B", str(ROOT / "mcp-servers/ghidra_login.py"), "--image", args.image,
                                   "--name", args.name, "--network", args.network, "--from", str(place)])
    shown = b""
    try:
        while data := os.read(terminal, 4096):
            shown += data
            if shown.endswith(b"now? [Y/n]: "):
                os.write(terminal, b"\n")
    except OSError:
        pass
    _, code = os.waitpid(pid, 0)
    require(code == 0 and b"Signed in." in shown and b"Deleted." in shown, shown.decode(errors="replace"))
    require(sorted(path.name for path in place.iterdir()) == ["ca.crt", "server.json"], "the wrong files are gone")
    print("A login was taken over from a folder, and only its readable password was deleted")


def docker(*arguments):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, check=True).stdout


def private(args):
    """As the user who runs the server, but without Docker, look for the password where it could be."""
    require(os.getuid() != 0, "run this as an ordinary user")
    secret = args.password.encode()
    # As root in a container it is there, so the searches below look for the right thing.
    require(docker("exec", "--user", "0:60999", args.container, "cat", "/run/spt/password") == args.password, "the stored password")
    place = docker("volume", "inspect", "--format", "{{.Mountpoint}}", args.name).strip()
    end = time.monotonic() + 90
    # Ghidra has the password in its environment, so wait until it runs.
    while not any("java" in row for row in docker("top", args.container, "-eo", "pid,comm").splitlines()):
        require(time.monotonic() < end, "Ghidra did not start")
        time.sleep(1)
    pids = [row.split()[0] for row in docker("top", args.container, "-eo", "pid,comm").splitlines()[1:]]
    own = 0
    for path in [Path(place, "password"), *(Path("/proc", pid, name) for pid in pids
                                            for name in ("environ", "mem", "root/run/spt/password", "cwd/../run/spt/password"))]:
        try:
            with path.open("rb") as stream:
                stream.read(1)
        except PermissionError:
            continue
        except FileNotFoundError:
            require(False, f"{path} is gone")
        require(False, f"{path} can be read")
    for pid in pids:
        status = Path("/proc", pid, "status").read_text(encoding="utf-8")
        own += f"\nUid:\t{os.getuid()}\t" in status
        if f"\nUid:\t{os.getuid()}\t" in status and "tini" not in status and "docker-init" not in status:
            limit = next(row for row in Path("/proc", pid, "limits").read_text().splitlines() if "core file" in row)
            require(limit.split()[4:6] == ["1", "1"], f"core dumps of {pid}: {limit}")
    require(own >= 3, "the server does not run as this user")
    for text in (docker("inspect", args.container), docker("logs", args.container), docker("top", args.container, "-eo", "pid,args")):
        require(secret not in text.encode(), "Docker shows the password")
    print(f"{own} processes of the same user, their memory and their storage gave no password away")


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("what", choices=("ask", "folder", "leftovers", "private"))
for option in ("--image", "--name", "--network", "--host", "--password", "--container"):
    parser.add_argument(option)
parser.add_argument("--ca", type=Path)
arguments = parser.parse_args()
signal.alarm(900)
{"ask": ask, "folder": folder, "leftovers": leftovers, "private": private}[arguments.what](arguments)
