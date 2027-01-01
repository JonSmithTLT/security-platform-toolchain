"""Break SPT on purpose, one thing at a time, and let the menu repair it with the keys that a person presses.

Run this as the user of a finished setup with the servers: `python3.12 tests/containers/qualify_menu.py`. It changes the
settings of that setup and starts its servers again, so use a machine that is only for tests. The parts kill-* run only if you name them. On one without any setup, --set-up
makes a small one first, with stand-ins for Claude Code and Codex. Every fault is proven twice from
outside the menu: a real question does not work with the fault, and gets its right answer after the repair.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from containers.terminal import Terminal  # noqa: E402

HOME = Path.home()
SERVERS = HOME / ".config/spt-mcp"


def require(condition, text):
    if not condition:
        raise SystemExit(f"FAILED: {text}")


def output(*command):
    return subprocess.run([str(part) for part in command], capture_output=True, text=True).stdout.strip()


def container(service):
    return output("docker", "ps", "--all", "--quiet", "--filter", f"label=com.docker.compose.project.working_dir={SERVERS.resolve()}",
                  "--filter", f"label=com.docker.compose.service={service}")


def setting(name):
    return re.search(rf"^{name}='(.*)'$", (SERVERS / ".env").read_text(), re.MULTILINE)[1]


def answer(server, tool="", arguments="{}"):
    """What the entry of Claude Code gives for a question, not through SPT's own check."""
    entry = json.loads((HOME / ".claude.json").read_text())["mcpServers"].get(server, {})
    return ask(entry.get("command"), entry.get("args"), tool, arguments)


def answer_codex(server, tool, arguments="{}"):
    import tomllib
    entry = tomllib.loads((HOME / ".codex/config.toml").read_text())["mcp_servers"].get(server, {})
    return ask(entry.get("command"), entry.get("args"), tool, arguments)


def ask(command, args, tool, arguments):
    if not command:
        return "no entry"
    messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": json.loads(arguments)}}]
    try:
        with subprocess.Popen([command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as child:
            clock = threading.Timer(60, child.kill)
            clock.start()
            try:
                for message in messages:
                    child.stdin.write(json.dumps(message) + "\n")
                    child.stdin.flush()
                    reply = child.stdout.readline()
            finally:
                clock.cancel()
                child.kill()
        return json.loads(reply)["result"]["content"][0]["text"]
    except (OSError, ValueError, KeyError, IndexError) as exc:
        return f"no answer: {type(exc).__name__}"


def right(clients=(answer, answer_codex)):
    """Whether every client gets the known answer from every server that this checks."""
    return [client.__name__ + " " + server for client in clients for server, tool, known in QUESTIONS
            if known not in client(server, tool)]


QUESTIONS = [("spt-source", "list_repositories", "weather"), ("spt-search", "collection_status", '"collection":"weather"')]


def repair(name, key="1", says="REPAIRED", typed=(), stop_at=None):
    """Open the menu, take the check and press one key."""
    terminal = Terminal("spt")
    try:
        terminal.until("Is everything OK?")
        place = re.findall(r"(\w) Is everything OK\?", terminal.text)[-1]
        terminal.press(place)
        terminal.until("a Look again")
        shown = terminal.text
        terminal.press(key)
        if stop_at:
            terminal.until(stop_at[0])
            time.sleep(stop_at[1])
            os.write(terminal.end, b"\x03")
        for question, reply in typed:
            terminal.until(question)
            terminal.press(reply)
        ended = terminal.until("NOT REPAIRED", "REPAIRED, except", "REPAIRED", "CONNECTED")
        if stop_at and stop_at[1] and ended == "REPAIRED":
            return None   # It was faster than the stop, which may have left this screen already.
        terminal.until("a Look again")
        require(ended == says, f"{name}: it said {ended}\n{terminal.text[-3000:]}")
        return shown, terminal.text
    finally:
        terminal.close()


def fault(name, plant, sign, typed=(), key="1", questions=right):
    started = time.monotonic()
    require(not questions(), f"{name}: SPT did not work before the fault: {questions()}")
    undo = plant()
    try:
        require(questions(), f"{name}: the fault does no harm, so its repair proves nothing")
        shown, _ = repair(name, key, typed=typed)
        require(sign in " ".join(shown.split()), f"{name}: the check did not say {sign!r}:\n{shown[-3000:]}")
        require(not questions(), f"{name}: no right answer after the repair from {questions()}")
    finally:
        if undo:
            undo()
    print(f"  ok  {name}, {time.monotonic() - started:.0f} s", flush=True)


def stopped_server():
    subprocess.run(["docker", "stop", container("source")], check=True, capture_output=True)


def old_entries():
    path = HOME / ".codex/config.toml"
    text = re.sub(r'\[mcp_servers\.spt-search\]\n(?:(?!\[).*\n?)*', '[mcp_servers.spt-search]\nurl = "http://127.0.0.1:8791/mcp"\n\n', path.read_text())
    path.write_text(text)
    path = HOME / ".claude.json"
    told = json.loads(path.read_text())
    told["mcpServers"]["spt-source"] = {"type": "http", "url": "http://127.0.0.1:8791/mcp", "headers": {"Authorization": "Bearer old"}}
    path.write_text(json.dumps(told))


def wrong_token():
    (SERVERS / "token").write_text(f"another-token-{time.time_ns()}\n")   # The repair keeps it, so it is a new one each time.


def taken_port():
    subprocess.run(["docker", "stop", container("search")], check=True, capture_output=True)
    other = subprocess.Popen([sys.executable, "-m", "http.server", "--bind", "127.0.0.1", setting("SPT_SEARCH_PORT")],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/usr/share")
    time.sleep(1)
    return lambda: (other.kill(), other.wait())


def no_login():
    subprocess.run(["docker", "rm", "--force", container("ghidra")], check=True, capture_output=True)
    subprocess.run(["docker", "volume", "rm", setting("SPT_GHIDRA_LOGIN")], check=True, capture_output=True)


def refused_login():
    subprocess.run(["docker", "run", "--rm", "--network=none", "--user=0", "--volume", f"{setting('SPT_GHIDRA_LOGIN')}:/login", "--entrypoint=/bin/sh",
                    setting("SPT_GHIDRA_IMAGE"), "-c", "printf wrong > /login/password"], check=True, capture_output=True)
    subprocess.run(["docker", "restart", container("ghidra")], check=True, capture_output=True)
    time.sleep(12)


def files():
    return {path: path.read_bytes() for path in (HOME / ".claude.json", HOME / ".codex/config.toml", *(SERVERS / name for name in (".env", "token", "compose.yml")))}


def entries_of(content):
    return json.loads(content)["mcpServers"]


def same(before, name, *only):
    for path, content in files().items():
        if only and path.name not in only:
            continue
        # Claude Code counts its own starts in this file, so only the entries have to be the same.
        equal = entries_of(content) == entries_of(before[path]) if path.name == ".claude.json" else content == before[path]
        require(equal, f"{name}: {path} is not as it was before")


def failing_repair():
    """A client that refuses its new entry. Nothing may be left half changed."""
    name = "a repair that fails"
    real = HOME / ".local/bin/claude"
    kept = real.read_bytes()
    old_entries()
    before = files()
    real.write_text('#!/bin/sh\ncase "$*" in *add-json*) echo "No new servers today" >&2; exit 1;; esac\n' + kept.decode().partition("\n")[2])
    try:
        _, text = repair(name, says="REPAIRED, except")
        require("No new servers today" in text, f"{name}: it did not say what the client said")
        same(before, name, ".claude.json")
        require(not right([answer_codex]), f"{name}: the other client was not repaired")
    finally:
        real.write_bytes(kept)
    repair(name)
    require(not right(), f"{name}: SPT does not work after it: {right()}")
    print(f"  ok  {name} puts the old entries back", flush=True)


def stopped_repairs():
    """Ctrl+C at several moments of two repairs."""
    def early(name):
        require(not right(), f"{name}: SPT does not work after it: {right()}")
        print(f"  --  {name}: it had ended before that, and all works", flush=True)

    for seconds in (0, 0.3, 0.6, 1.5):
        name = f"a repair of the entries, stopped after {seconds} s"
        old_entries()
        before = files()
        done = repair(name, says="NOT REPAIRED", stop_at=("Write the entries", seconds))
        if not done:
            early(name)
            continue
        require("You stopped it" in done[1], f"{name}: it did not say so")
        same(before, name)
        repair(name)
        print(f"  ok  {name}", flush=True)
    for seconds in (0, 1, 3):
        name = f"a repair of the servers, stopped after {seconds} s"
        stopped_server()
        before = files()
        if not repair(name, says="NOT REPAIRED", stop_at=("Set up the servers again", seconds)):
            early(name)
            continue
        same(before, name)
        require([gap for gap in right() if "spt-source" not in gap] == [], f"{name}: a server that worked before does not now: {right()}")
        if right():
            repair(name)
        require(not right(), f"{name}: SPT does not work after it: {right()}")
        print(f"  ok  {name}", flush=True)


def set_up():
    """A repository, two clients that only write their settings, the servers and the command `spt`."""
    for path in (SERVERS, HOME / ".claude.json", HOME / ".codex"):
        require(not path.exists(), f"--set-up is for a user without a setup, and {path} is there")
    sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
    import spt_version
    from tests.client_stand_ins import CLAUDE, CODEX
    programs, code = HOME / ".local/bin", HOME / "code/weather"
    for folder in (programs, HOME / ".codex", code):
        folder.mkdir(parents=True, exist_ok=True)
    for name, text in (("claude", CLAUDE), ("codex", CODEX)):
        real = HOME / f".local/{name}-stand-in"
        real.write_text(text)
        (programs / name).write_text(f'#!/bin/sh\nexec {real} "$@"\n')
        for path in (real, programs / name):
            path.chmod(0o755)
    require(spt_version.launcher(ROOT), "another program is called spt")
    os.environ["PATH"] = f"{programs}:{os.environ['PATH']}"
    (code / "station.c").write_text("int poll_sensor(void) { return 21; }\n")
    git = ("git", "-C", str(code), "-c", "user.name=check", "-c", "user.email=check@example.invalid")
    for words in (("init", "--quiet"), ("add", "."), ("commit", "--quiet", "--message=First")):
        subprocess.run([*git, *words], check=True)
    subprocess.run([sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--projects", str(code.parent)], check=True)


def running(folder):
    return output("docker", "ps", "--quiet", "--filter", f"label=com.docker.compose.project.working_dir={folder}").split()


def two_setups():
    """The servers of a second setup have the ports. Ctrl+C in each of the two repairs, and then one to its end."""
    home, other = SERVERS.resolve(), HOME / "second/spt-mcp"
    here = running(home)
    subprocess.run(["docker", "stop", *here], check=True, capture_output=True)
    other.parent.mkdir(exist_ok=True)
    subprocess.run([sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--home", str(other), "--no-clients", "--projects", setting("SPT_PROJECTS"),
                    "--source-port", setting("SPT_SOURCE_PORT"), "--search-port", setting("SPT_SEARCH_PORT")], check=True, capture_output=True)
    try:
        theirs, before = {name: (other / name).read_bytes() for name in (".env", "token", "compose.yml")}, files()
        started, link = sorted(running(other)), (os.readlink(SERVERS) if SERVERS.is_symlink() else None)
        for key, moment in (("1", "Repair that setup"), ("1", "Wait for the servers"), ("2", "Stop the other servers"), ("2", "Set up the servers again")):
            name = f"two setups, stopped at {moment!r}"
            done = repair(name, key, says="NOT REPAIRED", stop_at=(moment, 0.3))
            require(done, f"{name}: it had ended before the stop")
            text = done[1]
            require("What was there before is back" in text, f"{name}: not all is back:\n{text[-2000:]}")
            same(before, name)
            require({file: (other / file).read_bytes() for file in theirs} == theirs, f"{name}: the files of the other setup changed")
            require((os.readlink(SERVERS) if SERVERS.is_symlink() else None) == link, f"{name}: the settings folder leads elsewhere")
            require(len(running(other)) == len(started), f"{name}: the servers of the other setup do not all run")
            print(f"  ok  {name}", flush=True)
        repair("two setups", "2")
        require(not right() and not running(other), f"two setups: the ones of this setup do not work: {right()}")
        print("  ok  two setups, stop those and start these", flush=True)
    finally:
        subprocess.run(["docker", "rm", "--force", *output("docker", "ps", "--all", "--quiet", "--filter", f"label=com.docker.compose.project.working_dir={other}").split()],
                       capture_output=True)


def session(leader):
    """The processes of a terminal and all that they started, also what has a session of its own."""
    parents = [line.split() for line in output("ps", "-eo", "pid=,ppid=").splitlines()]
    found = {leader}
    while more := {int(child) for child, parent in parents if int(parent) in found} - found:
        found |= more
    return found


def in_menu(title):
    """Take the check in the menu, and then the repair with this title. Return the terminal."""
    terminal = Terminal("spt")
    for wanted in ("Is everything OK?", title):
        terminal.until("q quit" if wanted != title else "a Look again")
        found = re.findall(rf"(\w) {re.escape(wanted)}", terminal.text)
        require(found, f"the menu does not offer {wanted!r}:\n{terminal.text[-3000:]}")
        terminal.press(found[-1])
    return terminal


def command(*words):
    return lambda: Terminal(sys.executable, "-I", "-B", *map(str, words), folder=ROOT)


def killed(what, tries):
    """A change, killed with SIGKILL at ten moments: only the program that the person sees, and by turns all that it started too."""
    home, other = SERVERS.resolve(), HOME / "second/spt-mcp"
    other.parent.mkdir(exist_ok=True)
    second = [sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--home", str(other), "--no-clients", "--projects", setting("SPT_PROJECTS"),
              "--source-port", setting("SPT_SOURCE_PORT"), "--search-port", setting("SPT_SEARCH_PORT")]

    def other_runs():
        subprocess.run(["docker", "stop", *running(home)], check=True, capture_output=True)
        subprocess.run(second, check=True, capture_output=True)

    def other_gone():
        subprocess.run(["docker", "rm", "--force", *output("docker", "ps", "--all", "--quiet", "--filter", f"label=com.docker.compose.project.working_dir={other}").split()],
                       capture_output=True)
        if SERVERS.is_symlink():   # The one that was used to its end moved the settings of this setup aside.
            SERVERS.unlink()
            max(SERVERS.parent.glob(f"{SERVERS.name}.2*")).rename(SERVERS)
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--replace-entries"], check=True, capture_output=True)

    def nothing():
        return None
    projects, code = setting("SPT_PROJECTS"), HOME / "more code"   # Setting it up again with another folder, which has the same repository.
    if not code.exists():
        shutil.copytree(projects, code)

    def first_folder():
        subprocess.run([sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--projects", projects], check=True, capture_output=True)
    reader = "registry.internal/security-platform/spt-ghidra-reader"
    begun = json.loads((HOME / ".config/spt/setup.json").read_text()) if (HOME / ".config/spt/setup.json").is_file() else {}
    changes = {
        "kill-servers": (stopped_server, lambda: in_menu("Start and repair the servers"), nothing),
        "kill-entries": (old_entries, lambda: in_menu("Repair the entries"), nothing),
        "kill-port": (taken_port, lambda: in_menu("Use port"), nothing),
        "kill-stop": (other_runs, lambda: in_menu("Stop those, and start these"), other_gone),
        "kill-use": (other_runs, lambda: in_menu("Use the servers of that setup"), other_gone),
        "kill-set-up": (nothing, command("scripts/first_run.py", "--for", "search", "--projects", code, *(["--pack", begun["pack"]] if begun.get("pack") else [])), first_folder),
    }
    if what == "kill-ghidra":
        changes[what] = nothing, command("scripts/replace_ghidra.py", "--use", "99.9"), nothing
        subprocess.run(["docker", "build", "--quiet", "--tag", f"{reader}:ghidra-99.9", "-"], input=f"FROM {reader}:latest\nLABEL check=another\n", text=True, check=True, capture_output=True)

    def state():
        """All that worked, in the order that says it: who answers, the settings, the images, and where the settings folder leads."""
        return {"answers": right(), "files": {path: entries_of(content) if path.name == ".claude.json" else content for path, content in files().items()},
                "images": output("docker", "image", "inspect", "--format", "{{.Id}}", f"{reader}:latest"), "place": os.readlink(SERVERS) if SERVERS.is_symlink() else None,
                "other": len(running(other))}

    def back(name, before, text):
        now = state()
        if now == whole:
            return   # It had come to its end.
        # Nothing that worked is gone. More can work than before, such as a server that Docker had started already.
        lost = [what for what in now["answers"] if what not in before["answers"]]
        differs = [what for what in ("files", "images", "place", "other") if now[what] != before[what]]
        require(not lost and not differs, f"{name}: lost {lost}, another {differs}:\n{text[-2500:]}")

    (plant, begin, after), longest, whole = changes[what], None, None
    for number in range(tries + 1):
        undo = plant()
        try:
            before, terminal = state(), begin()
            started = time.monotonic()
            if longest is None:   # Once to its end, to know how long it takes.
                while terminal.read(1) is not None and not re.search(r"REPAIRED|a Look again\s*$", terminal.text[terminal.seen:]) and time.monotonic() - started < 300:
                    pass
                longest = time.monotonic() - started
                terminal.close()
                whole = state()
                continue
            # The setup tries the examples first, and that changes nothing.
            early = terminal.until("STARTING the servers", seconds=300) and time.monotonic() - started if what == "kill-set-up" else 0
            moment = early + (longest - early) * number / (tries + 1)
            name = f"{what}, killed after {moment:.1f} of {longest:.1f} s"
            while (left := started + moment - time.monotonic()) > 0:
                terminal.read(min(left, 0.2))
            group = session(terminal.pid) if number % 2 else {terminal.pid}
            for process in group:
                try:
                    os.kill(process, 9)
                except ProcessLookupError:
                    pass
            terminal.close()
            for _ in range(60):
                again = Terminal("spt")
                again.until("Is everything OK?", seconds=200)
                again.until("q quit")
                shown = again.text
                again.close()
                if "still going on" not in shown:
                    break
                time.sleep(2)
            back(name, before, shown)
            print(f"  ok  {name}{', all of it' if number % 2 else ''}: {'put back' if 'was cut off in the middle' in shown else 'nothing was changed yet, or all was done'}", flush=True)
        finally:
            if undo:
                undo()
            after()
    # What was put back last can be the fault.
    subprocess.run([sys.executable, "-I", "-B", str(ROOT / "mcp-servers/setup.py"), "--replace-entries"], check=True, capture_output=True)
    if what == "kill-ghidra":
        subprocess.run(["docker", "image", "rm", f"{reader}:ghidra-99.9"], capture_output=True)


GHIDRA = ("spt-ghidra", "repositories", '"status":"ok"')
FAULTS = {
    "stopped": ("a stopped server", stopped_server, "spt-source does not run"),
    "entries": ("old entries in both clients", old_entries, "127.0.0.1:8791"),
    "token": ("a wrong token", wrong_token, "another token"),
    "port": ("a port that another program has", taken_port, "another program has its port"),
}


ALONE = {"fails": failing_repair, "stops": stopped_repairs, "two": two_setups}
KILLED = ("kill-servers", "kill-entries", "kill-port", "kill-stop", "kill-use", "kill-set-up", "kill-ghidra")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("faults", nargs="*", help=f"only these: {', '.join([*FAULTS, *ALONE, *KILLED])}, no-login, refused")
    parser.add_argument("--ghidra", nargs=4, metavar=("HOST", "USER", "PASSWORD", "CERTIFICATE"), help="the Ghidra Server of the setup, for the two faults of its login")
    parser.add_argument("--tries", type=int, default=10, help="at how many moments each change is killed")
    parser.add_argument("--set-up", action="store_true", help="make a small setup first, for a user who has none")
    args = parser.parse_args()
    if args.set_up:
        set_up()
    if args.ghidra:
        QUESTIONS.append(GHIDRA)
        host, user, password, certificate = args.ghidra
        FAULTS["no-login"] = ("no Ghidra login", no_login, "no login for your Ghidra Server",
                              [("Name or IPv4", f"{host}\n"), ("Port", "\n"), ("Name for it", "lab\n"), ("Username", f"{user}\n"),
                               ("\nCertificate", f"{certificate}\n"), ("Password", f"{password}\n")])
        FAULTS["refused"] = ("a refused Ghidra login", refused_login, "refused the username or the password",
                             [("Username", "\n"), ("Password", f"{password}\n")])
    for name in args.faults or [*FAULTS, *ALONE]:
        killed(name, args.tries) if name in KILLED else ALONE[name]() if name in ALONE else fault(*FAULTS[name])


if __name__ == "__main__":
    main()
