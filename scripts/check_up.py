"""Whether SPT works on this machine, what is wrong, and the repair of it. scripts/menu.py shows this to a person.

A check asks a real question wherever there is one to ask, because a server can run and still refuse every client. A repair
first keeps what it is going to change. If things are no better after it, or somebody stops it, all of that comes back.
It also notes that in a file, so that the next start of SPT does the same after a repair that was killed.
"""

import base64
import contextlib
import fcntl
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ("scripts", "common", "mcp-servers")]
import first_run  # noqa: E402
import live  # noqa: E402
import spt_version  # noqa: E402
import status  # noqa: E402
import terminal_ui as ui  # noqa: E402

setup = first_run.server_setup()
clients, ghidra_login = status.clients, setup.ghidra_login
SERVICES = {"spt-source": "source", "spt-search": "search", "spt-ghidra": "ghidra"}
PROJECT = "com.docker.compose.project.working_dir"
FIRST_PORT, LAST_PORT = 8801, 8899
# What the login itself can be blamed for. The rest is the server's or the network's.
LOGIN = {"LOGIN_REFUSED", "CERTIFICATE_NOT_TRUSTED", "SERVER_NOT_FOUND", "LOGIN_UNREADABLE", "SETTINGS_MISSING", "PASSWORD_EXPOSED"}
OLD_SERVER = "SERVER_VERSION_UNSUPPORTED"
WAIT = 90
WITHIN = "SPT_WITHIN_CHANGE"   # Set for what a change starts itself.
ABOVE = "What it said is above."


class Failed(Exception):
    """Why a repair did not work."""

    code = None


class Line:
    """One thing that was checked: good, warn, bad or dim. `repair` is what one key can do about it. `about` names the thing,
    so that the lines of two checks can be compared."""

    def __init__(self, role, text, repair=None, code=None, client=None, about=None):
        self.role, self.text, self.repair, self.code, self.client = role, text, repair, code, client
        self.about = about or (client and clients.TITLES[client["client"]]) or next((name for name in SERVICES if text.startswith(name)), code)


class Repair:
    """`does` says in a few words what it changes. Two lines with the same repair need it once.

    What it changes comes back when it does not help: the `files`, the names of the `images`, and which servers of these `setups` run.
    A run can note in `stays` what is kept on purpose."""

    def __init__(self, key, title, does, run, files=(), servers=False, images=(), setups=()):
        self.key, self.title, self.does, self.run, self.files, self.servers = key, title, does, run, files, servers
        self.images, self.setups, self.stays, self.restarts = images, setups, "", False
        self.replace = None   # How the menu lets a person put another Ghidra into SPT, for a login that needs one.


# What is here

def here():
    """SPT's images on this machine."""
    return [name for name in first_run.testing_pack.IMAGES if first_run.image_id(first_run.tag(name))]


def replaced():
    """The version of the Ghidra that a person put into the reader, or None while it is SPT's own."""
    used, name = first_run.image_id(first_run.tag("ghidra-reader")), first_run.tag("ghidra-reader").rpartition(":")[0]
    rows = first_run.output("docker", "image", "ls", "--no-trunc", "--filter", f"reference={name}:ghidra-*", "--format", "{{.Tag}}\t{{.ID}}") or ""
    return next((line.split("\t")[0].removeprefix("ghidra-") for line in rows.splitlines() if line.split("\t")[1] == used), None)


def pack():
    """The folder of the pack that SPT was set up from, while it is there."""
    folder = first_run.recall().get("pack")
    return Path(folder) if folder and (Path(folder) / "spt-pack.sh").is_file() and (Path(folder) / "images.tsv").is_file() else None


def containers(home):
    """{server: (state, the ID of its image, the ID of the container)}"""
    done = first_run.output("docker", "ps", "--all", "--no-trunc", "--filter", f"label={PROJECT}={home.resolve()}", "--format",
                            '{{.Label "com.docker.compose.service"}}\t{{.State}}\t{{.ID}}') or ""
    rows, found = [line.split("\t") for line in done.splitlines()], {}
    for service, state, number in rows:
        name = next((name for name, value in SERVICES.items() if value == service), None)
        if name:
            found[name] = state, first_run.output("docker", "inspect", "--format", "{{.Image}}", number), number
    return found


def settings(home):
    return dict(re.findall(r"^(\w+)='(.*)'$", (home / ".env").read_text(encoding="utf-8"), re.MULTILINE))


def in_use(port):
    """Whether something has this port, also something that does not answer."""
    with socket.socket() as test:
        test.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            test.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


def free_port(home):
    """A port that nothing has, and that none of these servers would want later."""
    values = settings(home)
    taken = {int(values.get(name, default)) for name, default in setup.SERVERS.values()}
    return next((port for port in range(FIRST_PORT, LAST_PORT + 1) if port not in taken and not in_use(port)), None)


def neighbor(home, port):
    """The folder of another setup of yours whose servers have this port."""
    for folder in live.folders():
        if folder.resolve() != home.resolve():
            with contextlib.suppress(OSError):
                if str(port) in {value for name, value in settings(folder).items() if name.endswith("_PORT")}:
                    return folder
    return None


# The check

def look(whole=True):
    """Check one thing after the other, and give a Line for each as soon as it is known. Without `whole` it starts no
    container and compares no images, which is enough for the line over the menu."""
    if problem := first_run.docker_problem():
        yield Line("bad", problem, code="DOCKER")
        return
    if folder := folder_away():
        if (why := absent(folder) or absent(first_run.SERVERS)) == HANGS:
            yield Line("bad", f"{folder} {why}", code="FOLDER_HANGS")
            return
        # The next check would make an empty folder there, in which all looks well.
        yield Line("bad", f"SPT's folder, {folder}, {absent(folder) or 'has no settings of the servers'}. {NOT_CONNECTED}", code="FOLDER_AWAY")
        return
    version = first_run.output("docker", "info", "--format", "{{.ServerVersion}}")
    images = here()
    if not images:
        yield Line("good", f"Docker {version}")
        yield Line("warn", "SPT is not set up yet: none of its images is here", set_up(), "NO_IMAGES")
        return
    if whole:
        yield folder_line(version, images)
        yield from image_lines(images)
    home = first_run.servers_home()
    if not (home / ".env").is_file():
        yield Line("dim", "No servers for Claude Code and Codex are set up. The job for that in the menu does it")
        return
    yield from server_lines(home)


NOT_CONNECTED = ("If it is on a network drive or a second disk, connect that, and then look again. SPT makes no empty one in its place. "
                 "If you moved or deleted it, choose a folder with: spt init --work FOLDER")


MISSING = "is not there"
HANGS = "does not answer. Its network drive hangs, so nothing on this machine can read it until its file server answers again"
SECONDS = 5      # How long a folder may take to answer.
HUNG = {}        # {path: when it gave no answer}, so that the same folder is not waited for twice in one check.


def hanging(paths):
    """Those of the paths that give no answer. Other programs look, all at once, because whoever asks such a drive itself can't be stopped."""
    began = time.monotonic()
    known = {path for path in paths if began - HUNG.get(str(path), -60) < 20}
    asked = {path: subprocess.Popen(["stat", "-L", "--", str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for path in paths if path not in known}
    try:
        while any(child.poll() is None for child in asked.values()) and time.monotonic() - began < SECONDS:
            time.sleep(0.01)
    finally:
        for path, child in asked.items():
            if child.poll() is None:
                child.kill()   # It is not waited for: the drive can hold it.
                HUNG[str(path)] = time.monotonic()
                known.add(path)
    return known


def absent(folder):
    """Why a folder cannot be used, or None. A network drive that lost its server gives an error and not a missing folder."""
    if hanging([folder]):
        return HANGS
    try:
        return None if folder.is_dir() else MISSING
    except OSError as exc:
        return f"cannot be opened ({exc.strerror})"


def folder_away():
    """The folder that SPT was told to use, or that has its servers, when it is not there."""
    folder, servers = first_run.FOLDER, first_run.SERVERS
    if hanging([folder, servers]):
        return folder
    if servers.is_symlink() and absent(servers):
        return folder
    why = absent(folder)
    return folder if why and (why != MISSING or folder.is_symlink() or first_run.spt_folder.NOTE.is_file()) else None


def folders_away(home):
    """{what it is for: path} of the folders that the servers read and that are not there. The setup makes only SPT's own again."""
    values = settings(home)
    found = {what: Path(values[key]) for what, key in (("projects", "SPT_PROJECTS"), ("exports", "SPT_EXPORTS"), ("documents", "SPT_DOCUMENTS")) if values.get(key)}
    hanging(found.values())
    return {what: path for what, path in found.items() if absent(path) and (what == "projects" or not spt_makes(path, what))}


def spt_makes(path, what):
    """Whether this is SPT's own folder for it, which the setup makes again. A link in its place leads to one that a person chose."""
    own = first_run.FOLDER / what
    return not own.is_symlink() and os.path.realpath(path) == os.path.realpath(own)


def folder_line(version, images):
    folder = first_run.FOLDER
    problem = first_run.refused(folder, first_run.tag(images[0]))
    if not problem:
        return Line("good", f"Docker {version}, and it can open SPT's folder, {folder}")
    why = first_run.why_refused(folder)
    if "chcon" in why:
        repair = Repair("label", "Give the folder that label", "changes no file in it", lambda: label(folder))
    else:
        repair = Repair("folder", "Choose another place for SPT's folder", "what is in the old one stays there", another_folder, [spt_version.FOLDER])
    return Line("bad", f"Docker cannot use SPT's folder, {folder}. {problem}\n{why}", repair, "FOLDER")


def image_lines(images):
    source = pack()
    packed = first_run.pack_images(source)
    other = replaced() if "ghidra-reader" in images else None
    compared = [name for name in images if not (other and name == "ghidra-reader")]
    if packed:
        old = [name for name in compared if name in packed and not first_run.ready(name, packed)]
    else:
        # The compilers are a part of another recipe, and only a build of the images needs them.
        compared = [name for name in compared if (ROOT / "images" / name / "Dockerfile").is_file()]
        old = first_run.older(compared, packed) if first_run.is_clone() else []
    count = f"{len(images)} image{'s' if len(images) != 1 else ''}"
    if old:
        names = ", ".join(old)
        if packed:
            repair = Repair("images", f"Load {'it' if len(old) == 1 else 'them'} from the pack again", f"about a minute each, from {source}",
                            lambda: load(old, source), image_files(), servers=True, images=[first_run.tag(name) for name in old])
        else:
            repair = Repair("images", f"Build {'it' if len(old) == 1 else 'them'} again", "needs internet, and takes minutes for each",
                            lambda: build(old), image_files(), servers=True, images=[first_run.tag(name) for name in old])
        yield Line("warn", f"{count}. Not of the version of this SPT: {names}", repair, "OLD_IMAGES", about="images")
    else:
        yield Line("good", count + (" of one version" if packed or first_run.is_clone() else ""), about="images")
    if other:
        yield Line("good", f"Ghidra {other}, which you put in")


def sees_an_empty_folder(home, container):
    """Whether the search server looks into an empty exports folder although the one here has files. That is so when a drive was
    mounted on that folder after the server started. For projects and documents the server says it itself."""
    with contextlib.suppress(OSError, KeyError):
        return bool(os.listdir(settings(home)["SPT_EXPORTS"])) and first_run.output("docker", "exec", container[2], "ls", "-A", "/exports") == ""
    return False


def server_lines(home):
    try:
        token, ports = status.settings(home)
    except status.NoSetup as exc:
        yield Line("bad", str(exc), servers_again(home), "SETTINGS")
        return
    away = folders_away(home)
    if hung := [path for path in away.values() if absent(path) == HANGS]:
        for path in hung:
            yield Line("bad", f"{path} {HANGS}", code="FOLDER_HANGS", about=str(path))
        yield Line("dim", "The servers were not asked, because they wait for it too")
        return
    for what, path in away.items():
        yield Line("bad", f"The servers' folder for {what}, {path}, {absent(path)}. If its network drive or disk is missing, connect that, and then "
                   f"look again. SPT makes no empty one in its place. If you moved it: {sys.executable} {ROOT / 'mcp-servers/setup.py'} --{what} FOLDER", code="FOLDER_AWAY")
    found, running = status.look(home), containers(home)
    fine = [name for name, health in found.items() if health["state"] in status.GOOD]
    with ThreadPoolExecutor() as pool:
        asked = {name: pool.submit(question, home, name) for name in fine}
        for name, health in found.items():
            if name == "spt-search" and name in asked and name in running and sees_an_empty_folder(home, running[name]):
                yield Line("bad", "spt-search runs, but sees an empty folder for exports, so new exports are not found. This happens when "
                           "their drive comes after the server started. What was in the search before is still there", servers_again(home, restart=True), "FOLDER_NOT_SEEN")
            elif name in asked:
                yield from answered(home, name, health, asked[name].result(), running.get(name))
            else:
                told = silent(home, name, health["problem"] or {}, ports[name], running.get(name))
                if any(name in setup.READ_BY[what] for what in away) and [one.key for one in repairs(told)] == ["servers"]:
                    told.repair, told.text = None, f"{told.text}. Its folder has to be there first"
                yield told
    if "spt-ghidra" not in ports and first_run.image_id(first_run.tag("ghidra-reader")):
        yield Line("dim", "No Ghidra Server is connected. If you have one, agents can read the programs on it", login_again(home, connect=True), "NO_GHIDRA")
    if fine:
        yield from client_lines(home, [name for name in ports if name not in fine or asked[name].result()])
    else:
        yield Line("dim", "Not checked yet: Claude Code and Codex. That comes when a server answers")


def question(home, name):
    """Ask a server a real question, the way a client does. Return (code, message), or None when the answer is right."""
    try:
        _, note = live.tools(*setup.entry(home, name), name)
        return ("STARTING", note) if note else None
    except ValueError as exc:
        found = re.search(r"cannot answer: ([A-Z_]+): (.*)", str(exc), re.DOTALL)
        return (found[1], found[2]) if found else ("NO_ANSWER", str(exc))


def right_entry(home, client, path, name):
    """Whether a client starts SPT's program for this server, so that a missing answer is not the fault of its entry."""
    with contextlib.suppress(ValueError):
        entry = clients.servers_in(client, path).get(name)
        told = entry.get("args") if isinstance(entry, dict) and "command" in entry else None
        return isinstance(told, list) and len(told) == 2 and told[1] == name and os.path.realpath(told[0]) == os.path.realpath(home / "connect.py")
    return False


def answered(home, name, health, problem, container):
    """The lines for a server whose health is good. The question decides."""
    code, message = problem or (None, "")
    if name == "spt-ghidra" and code and code != "STARTING":
        yield ghidra_line(home, code, message)
        return
    if code == "STARTING":
        yield Line("warn", f"{name} runs, but {message}", code=code)
        return
    if code:
        yield Line("bad", f"{name} runs, but does not answer a question: {message}", servers_again(home), code)
        return
    more = ", and your Ghidra Server too" if name == "spt-ghidra" else ""
    wanted = settings(home).get("SPT_GHIDRA_IMAGE" if name == "spt-ghidra" else "SPT_MCP_IMAGE", "")
    now = first_run.image_id(wanted)
    if container and now and container[1] != now:
        yield Line("warn", f"{name} answers{more}, but it runs from an older image than the one here", servers_again(home), "OLDER_IMAGE")
    else:
        yield Line("good", f"{name} answers{more}")
    job = health["details"].get("indexing") if name == "spt-search" else None
    if job:
        part = f": {100 * job['done'] // job['total']}%" if job["total"] else ""
        yield Line("dim", f"It adds {'an' if job['type'][0] in 'aeiou' else 'a'} {status.clean(job['type'])} to the search now{part}")
    if name == "spt-search" and health["details"].get("failed"):
        count = health["details"]["failed"]
        yield Line("warn", f"{count} thing{'s' if count != 1 else ''} could not be added to the search. An agent's collection_status says which and why")


def ghidra_line(home, code, message):
    if code == OLD_SERVER:
        return Line("bad", "Your Ghidra Server is too old for the Ghidra in SPT. Ghidra 12.0.4 connects to servers from 9.0 on",
                    Repair("replace", "Replace SPT's Ghidra", "you need the zip of Ghidra 12.0.4", None), code)
    if code in LOGIN:
        reason = ghidra_login.REASONS.get(code, message)
        return Line("bad", f"spt-ghidra cannot sign in to your Ghidra Server. {reason}", login_again(home, same=code == "LOGIN_REFUSED"), code)
    return Line("bad", f"spt-ghidra runs, but your Ghidra Server does not answer. {ghidra_login.REASONS.get(code, message)}", login_again(home), code)


def silent(home, name, problem, port, container):
    """The line for a server that does not answer, with the reason that has a repair."""
    code, state = problem.get("code", "NO_ANSWER"), container[0] if container else None
    if name == "spt-ghidra" and not ghidra_login.stored(settings(home).get("SPT_GHIDRA_LOGIN", ghidra_login.storage())):
        return Line("bad", "spt-ghidra does not run, because SPT has no login for your Ghidra Server", login_again(home), "NO_LOGIN")
    if state != "running" and in_use(port):
        if other := neighbor(home, port):
            return Line("bad", f"{name} does not run: the servers of another setup of yours have its port, {port}. That one is in {other}",
                        [Repair("use", "Use the servers of that setup", "Claude Code and Codex get them, and yours stay stopped",
                                lambda: use_other(other), [*client_files(home), *client_files(other)], servers=True), stop_other(home, other)], "OTHER_SETUP")
        new = free_port(home)
        return Line("bad", f"{name} does not run: another program has its port, {port}",
                    Repair(f"port-{name}", f"Use port {new} for {name}", "clients that SPT set up find it by themselves",
                           lambda: again(home, f"--{SERVICES[name]}-port", new), client_files(home), servers=True) if new else None, "PORT_TAKEN")
    if state == "running" and code in ("WRONG_TOKEN", "OLDER_SERVER"):
        why = "with another token than the one in SPT's settings" if code == "WRONG_TOKEN" else "from an older image"
        return Line("bad", f"{name} runs {why}", servers_again(home), code)
    if state == "running" and name == "spt-ghidra" and code not in ("NO_ANSWER", "NOT_RUNNING", "NOT_SPT"):
        return ghidra_line(home, code, problem.get("message", ""))
    if state == "running":
        return Line("bad", f"{name} runs, but does not answer. {problem.get('message', '')}", servers_again(home, restart=True), code)
    return Line("bad", f"{name} does not run", servers_again(home), "NOT_RUNNING")


NUMBERS = {1: "", 2: "both ", 3: "all three "}


def client_lines(home, silent=()):
    """The lines about each client. That a silent server gives no answer has its own line already."""
    found, ports = status.look_at_clients(home), status.settings(home)[1]
    if not found:
        yield Line("dim", "No Claude Code and no Codex was found here")
    for one in found:
        others = {name: problem for name, problem in one["servers"].items() if problem and name.partition(" in ")[0] not in status.SERVERS}
        if others:
            # Whoever wrote these may need them, so no repair takes them out.
            yield Line("dim", f"{clients.TITLES[one['client']]} also has {'an entry' if len(others) == 1 else 'entries'} of your own that can lead an agent to a wrong "
                       f"server: {', '.join(others)}, in {one['file']}. SPT leaves {'it' if len(others) == 1 else 'them'} there")
        title, bad = clients.TITLES[one["client"]], {name: problem for name, problem in one["servers"].items()
                                                      if problem and name not in others and not (name in silent and right_entry(home, one["client"], one["file"], name))}
        if not bad and silent:
            yield Line("dim", about=title, text=f"{title} is set up. It gets answers from {', '.join(name for name in ports if name not in silent) or 'no server'}")
            continue
        if not bad:
            count = len(ports)
            yield Line("good", about=title, text=f"{title} gets answers from {NUMBERS.get(count, '')}{'servers' if count > 1 else 'the server'}")
            continue
        missing = [name for name, problem in bad.items() if problem == status.NO_ENTRY]
        if len(missing) == len(ports) == len(bad):
            text = f"{title} doesn't have SPT's servers yet"
        else:
            text = f"{title} doesn't get to all of SPT's servers\n" + "\n".join(
                f"{name}: {'SPT runs no such server here, so the repair takes the entry out.' if name in status.SERVERS and name not in ports else problem}"
                for name, problem in bad.items())
        # SPT does not write into a file of a project, which others share.
        by_hand = all(".mcp.json" in name for name in bad)
        yield Line("bad", text, None if by_hand else
                   Repair("clients", "Repair the entries", "in the settings of Claude Code and Codex", lambda: entries(home), client_files(home)), "CLIENT", one)


# The repairs

NOTED = []   # The open notes of what was there before. A program that a repair started holds them too, until it has ended.


def quietly(name, *command, asks=False):
    """Run a command with one line of progress. One that can ask something gets the terminal instead."""
    env = {key: value for key, value in os.environ.items() if key != "WSL_DISTRO_NAME"}
    if asks:
        code = run_and_wait([str(part) for part in command], env=env, cwd=ROOT)
        if code in (130, -signal.SIGINT):
            raise KeyboardInterrupt
        if code:
            failed = Failed(ABOVE)
            failed.code = code
            raise failed
        return
    lines = []
    with ui.Progress(name) as work:
        with subprocess.Popen([str(part) for part in command], cwd=ROOT, env=env, text=True, errors="replace", stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, pass_fds=NOTED) as child:
            try:
                for line in child.stdout:
                    if line.strip():
                        lines.append(line.rstrip())
                        work.text = line.strip()
            except BaseException:
                # It must not go on while things are put back. Docker finishes the one step that it is at.
                # A second Ctrl+C must not end this wait, or it writes after that.
                former = {number: signal.signal(number, signal.SIG_IGN) for number in (signal.SIGINT, signal.SIGTERM)}
                former[signal.SIGHUP] = signal.signal(signal.SIGHUP, ui.closed)
                child.terminate()
                try:
                    child.wait(30)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                finally:
                    for number, handler in former.items():
                        signal.signal(number, handler)
                raise
    work.result(child.returncode == 0)
    if child.returncode:
        failed = Failed(reason(lines))
        failed.code = child.returncode
        raise failed


def run_and_wait(command, **options):
    """Run a program in this terminal. Ctrl+C goes to it, and it ends with its own cleanup. Return its exit code.
    When the terminal closes or something ends this program, the other one is told and cleans up first."""
    child, got = None, []

    def tell(number, _):
        got.append(number)
        if child:
            child.send_signal(number)

    former = {number: signal.signal(number, tell) for number in (signal.SIGTERM, signal.SIGHUP)}
    former[signal.SIGINT] = signal.signal(signal.SIGINT, lambda *_: None)
    try:
        child = subprocess.Popen(command, pass_fds=NOTED, **options)
        for number in got[:1]:
            child.send_signal(number)
        code = child.wait()
    finally:
        for number, handler in former.items():
            signal.signal(number, handler)
    if got:
        signal.raise_signal(got[0])
    return code


def docker(*words):
    """Run Docker without the variables of this shell, which could name another project. Return the reason if it fails."""
    done = subprocess.run(["docker", *map(str, words)], capture_output=True, text=True,
                          env={key: value for key, value in os.environ.items() if not key.startswith(("COMPOSE_", "SPT_"))})
    return None if done.returncode == 0 else (done.stderr.strip().splitlines() or ["Docker gave no reason"])[-1]


def reason(lines):
    """What a person needs of the output of a command that failed."""
    lines = [ui.CODES.sub("", line).strip() for line in lines]
    for line in lines:
        if "ports are not available" in line or "port is already allocated" in line or "address already in use" in line:
            return "Another program has a port that a server needs."
    told = [line for line in lines if re.match(r"(Setup stopped|Stopped|Error|.* NOT )", line) or "rror response from daemon" in line]
    return "\n".join((told or lines)[-3:])


def run_setup(home, *options, name="Set up the servers again", asks=False):
    place = [] if home.resolve() == first_run.SERVERS.resolve() else ["--home", home]
    try:
        quietly(name, sys.executable, "-B", ROOT / "mcp-servers/setup.py", *place, *options, asks=asks)
    except Failed as exc:
        # Something runs. The check that follows says which server or client lacks what, and has a repair of its own for it.
        if exc.code != setup.PARTLY:
            raise
        return str(exc)


def again(home, *options):
    """The setup keeps all that an earlier one was told, and changes only what is given."""
    run_setup(home, *options)
    settled(home)


def restarted(home):
    numbers = [number for state, _, number in containers(home).values() if state == "running"]
    quietly("Restart the servers", "docker", "restart", *numbers)
    again(home)


def servers_again(home, restart=False):
    repair = Repair("servers", "Start and repair the servers", "keeps your settings, takes up to half a minute",
                    lambda: restarted(home) if restart else again(home), client_files(home), servers=True)
    repair.restarts = restart
    return repair


def settled(home, quiet=False):
    """Wait until no server is starting any more, so that the check afterwards says how it really is."""
    end, work = time.monotonic() + WAIT, ui.Progress("Wait for the servers")
    with contextlib.nullcontext() if quiet else work:
        while time.monotonic() < end:
            starting = [name for name, health in status.look(home).items()
                        if health["state"] == "starting" or (health["problem"] or {}).get("code") == "NO_ANSWER"]
            if not starting:
                break
            work.text = ", ".join(starting)
            time.sleep(1)
    if not quiet:
        work.result(True)


def entries(home):
    """Only entries with the names of SPT's servers are SPT's to change."""
    ports = status.settings(home)[1]
    for one in status.look_at_clients(home):
        for name, problem in one["servers"].items():
            if problem and name not in ports and ".mcp.json" not in name and name.partition(" in ")[0] in status.SERVERS:
                remove_entry(one["client"], Path(one["file"]), name)
    return run_setup(home, "--clients-only", "--replace-entries", name="Write the entries")


def remove_entry(client, path, name):
    """Take out an entry that is in the way of SPT's. status.py names one of a project `NAME in FOLDER`."""
    name, _, project = name.partition(" in ")
    if client == "codex":
        text = path.read_text(encoding="utf-8")
        setup.write(path.resolve(), setup.codex_without(text, name))
        return

    def change(told):
        part = told["projects"][project] if project else told
        part["mcpServers"].pop(name, None)
    change_claude(path, change)


def change_claude(path, change):
    """Claude Code writes into this file too, so read it and write it back at once."""
    told = json.loads(path.read_text(encoding="utf-8-sig"))
    change(told)
    setup.write(path.resolve(), json.dumps(told, indent=2, ensure_ascii=False) + "\n")


def use_other(other):
    run_setup(other, name="Repair that setup")
    if first_run.SERVERS.resolve() != other.resolve():
        setup.adopt(first_run.SERVERS, other)
    settled(other)


def stop_other(home, other):
    """Stop the servers of another setup and start these. The others worked, so they come back when this does not."""
    def run():
        # By their numbers, because a variable of this shell can lead `docker compose` to another project.
        quietly("Stop the other servers", "docker", "stop", *running(other).values())
        again(home)
    return Repair("stop", "Stop those, and start these", "clients of the other setup lose their servers", run, client_files(home), servers=True, setups=(home, other))


def running(folder):
    """{server: the ID of its container} of a setup."""
    return {name: number for name, (state, _, number) in containers(folder).items() if state == "running"}


def login_again(home, connect=False, same=False):
    """`same` asks only for the name and the password, because the server was reached."""
    def ask():
        # It signs in with the new login before it replaces the one of before.
        values = settings(home)
        image = values.get("SPT_GHIDRA_IMAGE", "none")
        image = image if image != "none" else first_run.tag("ghidra-reader")
        if not (connect and ghidra_login.stored(ghidra_login.storage())):   # One that was given before, and works.
            print("  Enter keeps what is in [ ]. q leaves this, and then nothing changes.")
            try:
                quietly("", sys.executable, "-B", ROOT / "mcp-servers/ghidra_login.py", "--image", image, "--from-menu", *["--same-server"] * same, asks=True)
            except Failed as exc:
                if exc.code != ghidra_login.OTHER_GHIDRA or not repair.replace:
                    raise
                repair.stays, now = "SPT keeps the login that you gave.", first_run.image_id(image)
                repair.replace()
                if first_run.image_id(image) == now:
                    raise Failed("SPT still has the same Ghidra, which your Ghidra Server does not accept.") from None
            repair.stays = "SPT keeps the login that you gave, whatever this repair ends with."
        port = int(values.get("SPT_GHIDRA_PORT", setup.SERVERS["spt-ghidra"][1]))
        running = containers(home).get("spt-ghidra", ("",))[0] == "running"
        # A server that never ran can get any port: no client knows it yet.
        again(home, "--ghidra", *(["--ghidra-port", free_port(home)] if not running and in_use(port) else []))
    title, does = (("Connect your Ghidra Server", "asks for its address and your login") if connect else
                   ("Give the login again", "SPT tries it before it replaces the one it has"))
    repair = Repair("connect" if connect else "login", title, does, ask, client_files(home), servers=True)
    return repair


def set_up():
    return Repair("set-up", "Set up SPT", "asks what you want to do, and sets up only that", first_run_again)


def first_run_again(*options):
    run_and_wait([sys.executable, "-I", "-B", str(ROOT / "scripts/first_run.py"), *options])
    first_run.FOLDER = first_run.spt_folder.current()   # It can have recorded another place.


def another_folder():
    with contextlib.suppress(first_run.Stopped):
        first_run.ask_for_folder()
        images = here()
        if problem := first_run.find_work(first_run.tag(images[0]), True):
            raise Failed(problem)
        first_run.settle()


def label(folder):
    quietly("Label the folder", "chcon", "-R", "-t", "container_file_t", folder)


def load(names, source):
    for name in names:
        first_run.load_image(name, source)
    finish_images()


def build(names):
    for name in names:
        first_run.build_image(name)
    finish_images()


def finish_images():
    spt_version.follow_quietly()
    home = first_run.servers_home()
    if (home / ".env").is_file():
        again(home)


def image_files():
    home = first_run.servers_home()
    return client_files(home) if (home / ".env").is_file() else []


# Keeping what a repair changes

def client_files(home):
    """The settings of the servers and of the clients, which a repair can write into."""
    files = [home / name for name in (".env", "compose.yml", "token", "headers.json", "connect.py", "program", clients.KEPT, clients.SET_UP)]
    with contextlib.suppress(Exception):
        files += [Path(path) for _, path in status.places(home)]
    return files


# With the entry that the setup makes for a moment to find the file. A stop can leave it.
OURS = *status.SERVERS, clients.CHECK


def entries_of(told):
    """SPT's entries in the settings of Claude Code: {None or the folder of a project: {name: entry}}."""
    parts = {None: told, **told.get("projects", {})}
    return {place: {name: entry for name, entry in (part.get("mcpServers") or {}).items() if name in OURS}
            for place, part in parts.items() if isinstance(part, dict)}


def claude_before(old, now):
    """The settings of now with SPT's entries of before, as text. Claude Code writes much else into this file."""
    if now is None and old:
        return old.decode("utf-8")
    old, now = (json.loads(text.decode("utf-8-sig")) if text else {} for text in (old, now))
    before = entries_of(old)
    for place in {*before, *entries_of(now)}:
        part = now if place is None else now.setdefault("projects", {}).setdefault(place, {})
        own = part["mcpServers"] = part.get("mcpServers") or {}
        for name in OURS:
            own.pop(name, None)
        own.update(before.get(place, {}))
        was = old if place is None else old.get("projects", {}).get(place, {})
        if not own and "mcpServers" not in was:
            del part["mcpServers"]
        elif not own and not was["mcpServers"]:
            part["mcpServers"] = was["mcpServers"]   # It can be null.
    return json.dumps(now, indent=2, ensure_ascii=False) + "\n" if now else ""


def codex_before(old, now):
    """The same for Codex."""
    if now is None and old:
        return old.decode("utf-8")
    windows = b"\r\n" in (now or b"")
    old, now = ((text or b"").decode("utf-8").replace("\r\n", "\n") for text in (old, now))
    others, tables = old, ""
    for name in OURS:
        rest = setup.codex_without(others, name)
        # What went is one or more whole tables.
        left = rest.splitlines(keepends=True)
        for line in others.splitlines(keepends=True):
            if left and left[0] == line:
                left.pop(0)
            else:
                tables += line
        others, now = rest, setup.codex_without(now, name)
    if [line for line in now.splitlines() if line.strip()] == [line for line in others.splitlines() if line.strip()]:
        return old   # Nobody else wrote into it, so it also looks as before.
    text = now + ("\n" if now and not now.endswith("\n\n") and tables else "") + tables
    if setup.tomllib.loads(text).get("mcp_servers", {}) != {**setup.tomllib.loads(now).get("mcp_servers", {}),
                                                         **setup.tomllib.loads(tables).get("mcp_servers", {})}:
        raise ValueError("SPT's entries of before do not fit into it any more")
    return text.replace("\n", "\r\n") if windows else text


CLIENT_FILES = {".claude.json": claude_before, "config.toml": codex_before}


class Kept:
    """What a repair is going to change, as it was before."""

    def __init__(self, repair):
        self.title, self.servers, self.place, self.folder = repair.title, repair.servers, first_run.SERVERS, first_run.FOLDER
        self.before = {path.resolve(): self.read(path) for path in repair.files}
        self.images = {name: first_run.image_id(name) for name in repair.images}
        self.running = {Path(home): running(home) for home in repair.setups}
        self.identity, self.note, self.version = self.which(self.place), None, spt_version.state()["active"]

    # The note for the next start, if this one is killed

    def __enter__(self):
        """Write down what was there before. The note is locked until this program and all that it started have ended."""
        told = {"title": self.title, "version": self.version, "servers": self.servers, "place": str(self.place), "folder": str(self.folder), "identity": self.identity,
                "files": {str(path): None if data is None else base64.b64encode(data).decode("ascii") for path, data in self.before.items()},
                "images": self.images, "running": {str(home): found for home, found in self.running.items()}}
        folder = unfinished()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        # It holds tokens, and mkstemp makes a file that only its owner can read.
        number, name = tempfile.mkstemp(prefix=f"{time.time_ns()}-", suffix=".new", dir=folder)
        with os.fdopen(os.dup(number), "w", encoding="utf-8") as stream:
            json.dump(told, stream)
            stream.flush()
            os.fsync(number)
        with contextlib.suppress(OSError):   # A file system without locks.
            fcntl.flock(number, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.note = number, Path(name).with_suffix(".json")
        os.rename(name, self.note[1])
        NOTED.append(number)
        os.environ[WITHIN] = str(len(NOTED))
        return self

    def __exit__(self, *_):
        number, path = self.note
        path.unlink(missing_ok=True)
        NOTED.remove(number)
        os.close(number)
        if not NOTED:
            os.environ.pop(WITHIN, None)

    @classmethod
    def noted(cls, text):
        told, self = json.loads(text), cls.__new__(cls)
        self.title, self.servers, self.place, self.folder = told["title"], told["servers"], Path(told["place"]), Path(told["folder"])
        self.before = {Path(path): None if data is None else base64.b64decode(data) for path, data in told["files"].items()}
        self.images, self.running = told["images"], {Path(home): found for home, found in told["running"].items()}
        self.identity = told["identity"] and tuple(told["identity"])
        self.version = told.get("version")
        return self

    @staticmethod
    def read(path):
        try:
            return path.read_bytes()
        except OSError:
            return None

    @staticmethod
    def which(path):
        """What a path is itself, also when it only leads elsewhere."""
        try:
            found = path.lstat()
        except OSError:
            return None
        return found.st_dev, found.st_ino

    def back(self, only=None, killed=False):
        """Put everything back, or `only` these files. Return what could not be. This prints nothing: the terminal can be gone.
        `killed`: nobody knows how far it came, so the servers are looked at even if no file is another one."""
        left, changed = [], set()
        if only is None:
            first_run.FOLDER = self.folder
            # First of all, because the paths of the files lead through it.
            self.attempt(left, "The settings folder", self.place_back)
            for name, number in self.images.items():
                if number and first_run.image_id(name) != number:
                    problem = docker("tag", number, name)
                    left += [f"{name}: {problem}"] if problem else []
                    changed.add(first_run.servers_home().resolve())
            if any(self.images.values()):
                self.attempt(left, "The second names of the images", spt_version.follow_quietly)
        for path, data in self.before.items():
            if only is None or path in {Path(one).resolve() for one in only}:
                self.attempt(left, path, lambda path=path, data=data: self.file_back(path, data) and path.name not in CLIENT_FILES and changed.add(path.parent))
        if killed:
            changed |= {path.parent for path, data in self.before.items() if path.name == ".env" and data}
        if only is None and self.running:
            self.attempt(left, "The servers", lambda: left.extend(filter(None, [self.others_back()])))
        elif self.servers:
            for home in changed:
                self.attempt(left, "The servers", lambda home=home: left.extend(filter(None, [self.servers_back(home)])))
        return left

    @staticmethod
    def attempt(left, what, do):
        """One part that fails must not keep the others from coming back."""
        try:
            do()
        except Exception as exc:
            left.append(f"{what}: {exc or type(exc).__name__}")

    def place_back(self):
        """setup.py moves the settings folder aside when the servers of another one are used."""
        if self.which(self.place) == self.identity:
            return
        aside = next((path for path in self.place.parent.glob(f"{self.place.name}.*") if self.which(path) == self.identity), None) if self.identity else None
        if self.identity and not aside:
            raise ValueError(f"the one of before is not in {self.place.parent} any more")
        if self.place.is_symlink():
            self.place.unlink()
        elif self.place.exists():
            raise ValueError(f"{self.place} is a new folder")
        if aside:
            aside.rename(self.place)

    def file_back(self, path, data):
        """Put one file back. Return whether it was changed."""
        now = self.read(path)
        if now == data:
            return False
        if path.name in CLIENT_FILES:
            text = CLIENT_FILES[path.name](data, now)
            if text == (now or b"").decode("utf-8", "replace"):
                return False
            if data and (json.loads(text) == json.loads(data.decode("utf-8-sig")) if path.name == ".claude.json" else
                         text.replace("\r\n", "\n") == data.decode("utf-8").replace("\r\n", "\n")):
                text = data.decode("utf-8")   # Nobody else wrote into it, so it also looks as before.
            data = text.encode() if text or data is not None else None
        if data is None:
            path.unlink()
        else:
            mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
            setup.write(path, data.decode("utf-8"), mode)
            path.chmod(mode)   # Whatever umask this shell has.
        return True

    def others_back(self):
        """Stop the servers that a repair started, and start again those that it stopped."""
        if started := [number for home, before in self.running.items() for name, number in running(home).items() if name not in before]:
            docker("stop", *started)
        problems = []
        for home, before in self.running.items():
            stopped = [number for name, number in before.items() if name not in running(home)]
            # One that was removed is made again from its settings.
            problem = docker("start", *stopped) and (self.servers_back(home) or "") if stopped else None
            problems += [f"The servers of {home}: {problem}"] if problem else []
        return "\n".join(problems) or None

    @staticmethod
    def servers_back(home):
        if not (home / ".env").is_file():
            return None
        extra = containers(home).get("spt-ghidra")
        if extra and "ghidra" not in settings(home).get("COMPOSE_PROFILES", ""):
            docker("rm", "--force", extra[2])   # A first connection that failed. Compose leaves one that the settings don't ask for.
        live.clear(home)
        problem = docker("compose", "--project-directory", home, "-f", home / "compose.yml", "up", "--detach", "--remove-orphans")
        settled(home, quiet=True)
        # A port that was taken before the repair is taken now too.
        return None if not problem or "port is already allocated" in problem or "address already in use" in problem else f"The servers: {problem}"


def unfinished():
    """The folder with the notes of repairs that go on, or that were killed."""
    return first_run.SAVED.parent / "unfinished"


class Waits(Exception):
    """A note is there, and nothing can be done about it now."""


def finish():
    """Put back what a killed repair left half done. Return [(role, text)] about it."""
    said = []
    try:
        put_back(said)
    except Waits as why:
        said.append(("warn", str(why)))
    return said


def put_back(said):
    for path in unfinished().glob("*.new"):   # Written by halves, before anything was changed.
        with contextlib.suppress(OSError):
            if time.time() - path.stat().st_mtime > 3600:
                path.unlink()
    notes = sorted(unfinished().glob("*.json"), reverse=True)   # One that ran within another comes back first.
    if notes and (first_run.docker_problem() or folder_away()):
        raise Waits("A change to SPT was cut off in the middle. What was there before comes back at the first start of SPT with Docker and SPT's folder there.")
    for path in notes:
        try:
            with path.open("r+", encoding="utf-8") as stream:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Waits("A change to SPT is still going on, here or in another terminal. Wait for its end before you start another one.") from None
                except OSError:
                    continue   # Without locks nobody knows whether it still goes on.
                if not path.exists():
                    continue   # It ended just now.
                kept = Kept.noted(stream.read())
                if kept.version != spt_version.state()["active"]:
                    path.unlink()   # An upgrade wrote the settings and named the images since, and these are of the version before.
                    said.append(("warn", f"\"{kept.title}\" was cut off in the middle before SPT moved to another version. \"Is everything OK?\" finds what is broken."))
                    continue
                left = kept.back(killed=True)
                path.unlink()
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            said.append(("warn", f"{path} says what a change to SPT had begun, and SPT can't read it: {exc or type(exc).__name__}. \"Is everything OK?\" finds what is broken."))
            with contextlib.suppress(OSError):
                path.rename(path.with_suffix(".damaged"))
            continue
        said.append(("warn" if left else "good", f"\"{kept.title}\" was cut off in the middle. " + (
            "What was there before is back." if not left else "Not all could be put back:\n" + "\n".join(left))))


def settle(problem):
    """Before another command changes the setup: put back what was cut off, or a later start of SPT would do it over the new one. If that
    can't be done now, it raises this `problem`. A command that is a part of a change has WITHIN, and leaves the note of that one alone. Gives back what was put back."""
    said = []
    if os.environ.get(WITHIN):
        return said
    try:
        put_back(said)
    except Waits as why:
        raise problem(str(why)) from None
    finally:
        for role, text in said:
            ui.note(role, text)
    return said


def repairs(line):
    return line.repair if isinstance(line.repair, list) else [line.repair] if line.repair else []


def offers(lines):
    """{key: repair} for all lines. Of two for the servers, the one that restarts them does what the other does too."""
    found = {}
    for line in lines:
        for repair in repairs(line):
            if repair.key not in found or not found[repair.key].restarts:
                found[repair.key] = repair
    return found


RANK = {"bad": 2, "warn": 1}


def better(before, after, repair):
    """Whether something that this repair is for is better now, and no server that answered is worse."""
    if any(line.code == "DOCKER" for line in after):
        return False
    ranks = [{}, {}]
    for lines, found in zip((before, after), ranks):
        for line in lines:
            found[line.about] = max(found.get(line.about, 0), RANK.get(line.role, 0))
    was, now = ranks
    if any(now.get(name, 0) == 2 and was.get(name, 2) < 2 for name in SERVICES):
        return False
    wanted = {line.about for line in before if repair.key in [one.key for one in repairs(line)] and line.role in RANK}
    if repair.key == "connect" and now.get("spt-ghidra") == 2:
        return False
    if repair.key == "stop" and any(now.get(name) == 2 for name in wanted):
        return False   # The servers of the other setup worked, so half of these is less than before.
    return not wanted or any(now.get(name, 0) < was[name] for name in wanted)


# A report for somebody else

WORDS = r"pass(?:word|wd|phrase)?|pwd|token|secret|credentials?|api[-_]?key|private[-_]?key|authorization|cookie|bearer|basic"
SECRETS = (
    (re.compile(r"(?<=://)[^/\s@]+(?=@)"), "[removed]"),
    # A quoted value whole, and any other one up to the end of its line: a password can have spaces.
    (re.compile(rf"""(?i)((?<![a-z])(?:[\w-]{{0,40}}[-_])?(?:{WORDS})(?:[-_][\w-]*)?\\*["']?\s*[:=]\s*)("(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\n]+)"""), r"\1[removed]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]+"), r"\1 [removed]"),
)


def without_secrets(text, home):
    with contextlib.suppress(OSError):
        value = (home / "token").read_text(encoding="ascii").strip()
        text = text.replace(value, "[removed]") if value else text
    for pattern, instead in SECRETS:
        text = pattern.sub(instead, text)
    return text


def report(lines, tried=""):
    """Write what somebody needs who helps, without a token or a password. Return the file."""
    home = first_run.servers_home()
    parts = [f"SPT report, {time.strftime('%Y-%m-%d %H:%M %Z')}", "",
             *(f"[{line.role}] {ui.CODES.sub('', line.text)}{f' ({line.code})' if line.code else ''}" for line in lines)]
    if tried:
        parts += ["", "What a repair said:", tried]
    parts += ["", f"SPT: {ROOT}, {first_run.output('git', 'describe', '--always', '--tags') or 'no Git repository'}",
              f"Python: {sys.version.split()[0]}", f"System: {os.uname().sysname} {os.uname().release}{' in WSL' if first_run.wsl() else ''}",
              f"SPT's folder: {first_run.FOLDER}", f"Settings of the servers: {home}"]
    parts += [f"{name} is set in this shell" for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy", "DOCKER_HOST")
              if os.environ.get(name)]
    for title, command in (("Docker", ("docker", "version")), ("Images", ("docker", "image", "ls", "--filter", "reference=*/*/spt-*")),
                           ("Containers", ("docker", "ps", "--all", "--filter", f"label={PROJECT}={home.resolve()}"))):
        parts += ["", f"## {title}", first_run.output(*command) or "no answer"]
    for name, (state, _, number) in containers(home).items():
        done = subprocess.run(["docker", "logs", "--tail", "40", number], capture_output=True, text=True, errors="replace")
        parts += ["", f"## The last messages of {name}, which is {state}", (done.stdout + done.stderr).strip()]
    text = without_secrets("\n".join(parts) + "\n", home)
    folder = first_run.FOLDER / "reports" if not folder_away() else Path.home()
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder):
            pass
    except OSError:
        folder = Path.home()
    path = folder / f"spt-report-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    setup.write(path, text)
    return path


# How it is connected

def connected():
    """The way from each client to each server, as lines for a person."""
    home = first_run.servers_home()
    try:
        _, ports = status.settings(home)
    except status.NoSetup:
        return ["  No servers are set up."]
    found, signs = status.look(home), {}
    for name, health in found.items():
        good = health["state"] in status.GOOD
        signs[name] = ui.paint(ui.sign("good" if good else "bad"), "good" if good else "bad")
    lines = []
    places = status.places(home)
    for client, path in places:
        lines += [f"  {ui.paint(clients.TITLES[client], 'bold')}  {ui.paint(path, 'dim')}"]
    if not places:
        lines.append(f"  {ui.paint('No Claude Code or Codex found', 'dim')}")
    lines += [ui.paint("    start this program of SPT", "dim"), f"  {ui.paint('connect.py', 'bold')}  {ui.paint(str(home / 'connect.py'), 'dim')}",
              ui.paint("    which knows the token and the ports, and asks", "dim")]
    for name, port in ports.items():
        lines.append(f"  {signs[name]} {ui.paint(f'{name:<11}', 'bold')} 127.0.0.1:{port}" + ("  which asks your Ghidra Server" if name == "spt-ghidra" else ""))
    values = settings(home)
    lines += ["", f"  Token     one, in {home / 'token'}. No client has a copy",
              f"  Reads     code in {values.get('SPT_PROJECTS')}", f"            exports in {values.get('SPT_EXPORTS')}",
              f"            documents in {values.get('SPT_DOCUMENTS')}", f"  Messages  docker compose --project-directory {home} logs"]
    return lines


