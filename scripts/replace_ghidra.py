#!/usr/bin/env -S python3.12 -I -B
"""Put your own Ghidra into the SPT image: `spt replace-ghidra PACKAGE`. Nothing is downloaded.

PACKAGE is a zip or tar of Ghidra, or its unpacked folder, also with plugins added. The result is a new image next to
the one you have. It is tried on a small program and, if SPT keeps a login, on your Ghidra Server. What does not work is
told, not hidden and not a reason to stop.
docs/tasks/ghidra-replace.md is the guide.
"""

import contextlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import uuid
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "common"), str(ROOT / "commands"), str(ROOT / "mcp-servers"), str(ROOT / "scripts")]
import answer  # noqa: E402
import ghidra_login  # noqa: E402
import terminal_ui as ui  # noqa: E402

READER = "registry.internal/security-platform/spt-ghidra-reader"
USED = f"{READER}:latest"      # what all SPT commands start
RECIPE = ROOT / "images/ghidra-reader/Dockerfile.replace"
PYTHON = "/opt/reader/bin/python"
SCHEMA = "spt.ghidra-replacement/1"
BEFORE = Path.home() / ".config/spt/ghidra-before.json"
COMMAND = f"{'spt' if shutil.which('spt') else ROOT / 'scripts/spt'} replace-ghidra"
SAID = re.compile(r"SPT: (.*)")


class Problem(Exception):
    """A message for the person."""


def user():
    """The reader refuses root, so with sudo the image's own user runs it."""
    return ["--user", f"{os.getuid()}:{os.getgid()}"] if os.getuid() else []


def docker(*command, **options):
    return subprocess.run(["docker", *command], capture_output=True, text=True, **options)


def deaf():
    """From here on only clean up. A second Ctrl-C must not leave an image of 4 GB behind."""
    signal.signal(signal.SIGHUP, ui.closed)
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, signal.SIG_IGN)


def stop(number, _):
    deaf()   # Another one can come at once: the terminal and the menu can both send it.
    if number == signal.SIGHUP:
        ui.closed()
    raise KeyboardInterrupt


def containers(image):
    """The names of the two containers that a temporary image gets: one asks what it is, and one tries it."""
    return [f"spt-replace-{word}-{image.rpartition(':')[2]}" for word in ("ask", "try")]


def last(text):
    return "\n".join(text.strip().splitlines()[-15:])


def check(image, package):
    if not package.exists():
        raise Problem(f"There is no file or folder {package}")
    if package.is_file() and package.stat().st_size == 0:
        raise Problem(f"{package} is empty")
    try:
        with os.scandir(package) if package.is_dir() else open(package, "rb"):
            pass
    except PermissionError:
        raise Problem(f"You may not read {package}") from None
    try:
        known = docker("image", "inspect", image)
    except FileNotFoundError:
        raise Problem("Docker is not installed") from None
    if known.returncode:
        if "such image" in known.stderr.lower() or "not found" in known.stderr.lower():
            raise Problem(f"There is no image {image} on this machine. Load it first, or name the one you have with --image.")
        raise Problem(f"Docker does not answer:\n{last(known.stderr)}")
    done = docker("run", "--rm", "--pull=never", "--network=none", "--entrypoint", "test", image, "-f",
                  "/opt/spt/commands/ghidra_reader/try_out.py")
    if done.returncode == 1 and not done.stderr.strip():
        raise Problem(f"{image} is from before this command. Load the image of this SPT version.")
    if done.returncode:
        raise Problem(f"Docker cannot run {image}:\n{last(done.stderr)}")


def version_in(package):
    """The version that a package says it has, or None when it does not say. This needs no image."""
    name = re.compile(r"(?:.*[/\\])?Ghidra[/\\]application\.properties")
    try:
        if package.is_dir():
            text = next(path for path in (package / "Ghidra/application.properties", *package.glob("*/Ghidra/application.properties"))
                        if path.is_file()).read_bytes()
        elif zipfile.is_zipfile(package):
            with zipfile.ZipFile(package) as archive:
                text = archive.read(next(entry for entry in archive.namelist() if name.fullmatch(entry)))
        else:
            with tarfile.open(package) as archive:
                text = archive.extractfile(next(entry for entry in archive if name.fullmatch(entry.name))).read()
    except (StopIteration, OSError, ValueError, tarfile.TarError, zipfile.BadZipFile, NotImplementedError, RuntimeError, AttributeError):
        return None   # The build says what is wrong with it.
    found = re.search(rb"^application\.version=(\d+[\w.-]*)", text, re.MULTILINE)
    return found and found[1].decode()


class Counted:
    """The pipe to Docker, which tells how much of the package has gone through."""

    def __init__(self, stream, total, tell):
        self.stream, self.total, self.tell, self.sent, self.stopped = stream, total, tell, 0, False

    def write(self, data):
        if self.stopped:
            return len(data)
        self.stream.write(data)
        self.sent += len(data)
        self.tell(f"Giving Docker the package, {min(100 * self.sent // max(self.total, 1), 100)}%")
        return len(data)


def size(package):
    if package.is_file():
        return package.stat().st_size
    return sum(path.lstat().st_size for path in package.rglob("*") if not path.is_dir())


def send(package, stream, tell):
    """Write what the build needs as one tar, so that the package is not copied on this disk first."""
    pipe = Counted(stream, size(package), tell)
    with tarfile.open(fileobj=pipe, mode="w|") as context:
        recipe = tarfile.TarInfo("Dockerfile")
        content = RECIPE.read_bytes()
        recipe.size = len(content)
        try:
            context.addfile(recipe, io.BytesIO(content))
            context.add(package.resolve(), "package")
        except BaseException:
            # Leaving `with` writes the rest, which would wait forever for a Docker that no longer reads.
            pipe.stopped = True
            raise


def build(image, name, package, without_plugins, work):
    command = ["docker", "build", "--progress=plain", "--network=none", "--pull=false", "--build-arg", f"READER={image}",
               *(["--build-arg", "WITHOUT_PLUGINS=yes"] if without_plugins else []), "--tag", name, "-"]
    lines = []

    def read():
        for line in io.TextIOWrapper(child.stdout, encoding="utf-8", errors="replace"):
            lines.append(line)
            said = SAID.search(line)
            if said:
                work.text = said[1]

    # A process group of its own, because `docker build` starts another program that does the work.
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
    reading = threading.Thread(target=read, daemon=True)
    try:
        reading.start()
        with contextlib.suppress(BrokenPipeError):
            send(package, child.stdin, lambda text: setattr(work, "text", text))
        with contextlib.suppress(BrokenPipeError):
            child.stdin.close()
        child.wait()
    except BaseException:
        # Docker must have ended before the cleanup, or it can still finish the image after it.
        deaf()
        for signum in (signal.SIGTERM, signal.SIGKILL):
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signum)
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(10)
        raise
    finally:
        with contextlib.suppress(BrokenPipeError):
            child.stdin.close()
        reading.join(10)
    if child.returncode:
        text = "".join(lines)
        stopped = re.search(r"SPT: STOPPED: (.*)", text)
        raise Problem(stopped[1] if stopped else f"Docker could not build the image:\n{last(text)}")


def try_out(name, work):
    """Run each part of the new image, and return what it says about them."""
    said = []
    command = ["docker", "run", "--rm", "--name", containers(name)[1], "--pull=never", "--network=none", "--read-only",
               "--cap-drop=ALL", "--security-opt=no-new-privileges", *user(), "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g",
               "--entrypoint", PYTHON, name,
               "-B", "-m", "commands.ghidra_reader.try_out"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
        try:
            for line in child.stderr:
                said.append(line)
                work.text = line.strip()
            answer = child.stdout.read()
        except BaseException:
            child.kill()
            raise
    try:
        return json.loads(answer)
    except ValueError:
        raise Problem("The new image could not be tried. Is there enough memory? It needs about 2 GB.\n"
                      + last("".join(said))) from None


def doctor(name):
    done = docker("run", "--rm", "--name", containers(name)[0], "--pull=never", "--network=none", "--read-only",
                  "--tmpfs", "/tmp:rw,exec,size=512m", *user(), name, "doctor")
    try:
        reply = json.loads(done.stdout)
    except ValueError:
        raise Problem(f"The new image does not start:\n{last(done.stderr)}") from None
    if reply["status"] != "ok":
        raise Problem(f"The new image does not start: {(reply['error'] or {}).get('message', 'it gives no reason')}")
    return reply["data"]


def works(parts):
    return all(part["works"] for part in parts)


def make(image, package, without_plugins, temporary):
    """Build an image and try it. Return its name, what it says about itself, and what the try-out said."""
    name = f"localhost/spt-ghidra-replaced:{uuid.uuid4().hex[:12]}"
    temporary.append(name)
    with ui.Progress("Build without plugins" if without_plugins else "Build the image") as work:
        build(image, name, package, without_plugins, work)
    work.result(True)
    result = doctor(name)
    with ui.Progress("Try each part") as work:
        tried = try_out(name, work)
    good = works(tried["parts"])
    work.result(good, "" if good else "a part does not work")
    return name, result, tried


def too_old(ghidra):
    return int(re.match(r"\d+", ghidra)[0]) < 12


def why_not(code, ghidra):
    """The reason for a person. When a login is set up, the advice about a version is only about the image's own Ghidra."""
    if code == "SERVER_VERSION_UNSUPPORTED":
        return f"Ghidra {ghidra} cannot connect to a server of this version." + (
            "" if ghidra == "12.0.4" else " For an older server, put Ghidra 12.0.4 into the image: it connects to servers from 9.0 on.")
    if code in ("CONNECTION_FAILED", "BACKEND_FAILED") and too_old(ghidra):
        return f"Ghidra {ghidra} is too old for this SPT. That can be the reason, and not the server or the network."
    return ghidra_login.REASONS.get(code, "The sign-in failed.")


def ask_server(before, image, ghidra):
    """Sign in to the Ghidra Server with the login that SPT keeps, once, and change nothing. None when there is no login."""
    volume = ghidra_login.storage()
    if not ghidra_login.stored(volume):
        return None
    server = {"host": None, "port": None, "signed_in": False, "repositories": None, "code": None, "problem": None}
    login = ghidra_login.before(before, volume)
    try:
        settings = json.loads(login["server.json"])
        server |= {"host": settings["host"], "port": settings["port"]}
    except (TypeError, ValueError, KeyError):
        return server | {"code": "LOGIN_UNREADABLE", "problem": "SPT could not read the login that it keeps. "
                         "Run mcp-servers/ghidra_login.py to give it again."}
    with ui.Progress("Sign in to the server") as work:
        work.text = f"{server['host']}, port {server['port']}"
        try:
            server |= {"signed_in": True, "repositories": len(ghidra_login.sign_in(image, volume, ghidra_login.owner(image), "bridge"))}
        except ghidra_login.Refused as exc:
            server |= {"code": exc.code, "problem": why_not(exc.code, ghidra)}
        except ghidra_login.Failure as exc:
            server |= {"code": "READER_FAILED", "problem": str(exc)}
        except BaseException:
            # A second Ctrl+C can end the cleanup of the sign-in, and its container would go on.
            deaf()
            for container in docker("ps", "--all", "--quiet", "--filter", f"volume={volume}", "--filter", f"ancestor={image}",
                                    "--filter", "name=spt-ghidra-check-").stdout.split():
                docker("rm", "--force", container)
            raise
    work.result(server["signed_in"], server["code"] or "")
    return server


def show_server(server, skipped):
    if server is None:
        ui.note("dim", "Not tried: your Ghidra Server, " + ("as you asked." if skipped else "because SPT keeps no login for one."))
        return
    place = f"your Ghidra Server {server['host']}" if server["host"] else "your Ghidra Server"
    if server["signed_in"]:
        count = server["repositories"]
        ui.note("good", f"Sign in to {place}. The account sees {count} repositor{'y' if count == 1 else 'ies'}")
    else:
        ui.note("bad", f"Sign in to {place}: {server['problem']} ({server['code']})")


def show(result, tried, why_without, server, skipped):
    replaced = result["replaced"]
    ui.heading(f"Ghidra {result['ghidra']} is in a new image")
    official = replaced["official_release"]
    ui.box([("Package", f"the official release {official}" if official else
             "not an official release that SPT knows, which is normal for one that somebody packed again"),
            ("Before", f"Ghidra {replaced['was']}"),
            ("Plugins", [f"{plugin['name']} (for Ghidra {plugin['made_for'] or 'unknown'})"
                         for plugin in replaced["plugins"]] or "none")])
    print()
    for part in tried["parts"]:
        ui.note("good" if part["works"] else "bad", part["text"] + ("" if part["works"] else f": {part['problem']}"))
    show_server(server, skipped)
    for warning in replaced["warnings"]:
        ui.note("warn", warning)
    for line in tried["plugin_errors"]:
        ui.note("warn", f"Ghidra says about a plugin: {line}")
    if replaced["left_out"]:
        ui.note("warn", f"Without the plugins {', '.join(plugin['name'] for plugin in replaced['left_out'])}, {why_without}.")
    if replaced["plugins"]:
        ui.note("dim", "Not tried: what the plugins themselves do.")
    if replaced["sha256"]:
        ui.note("dim", f"SHA-256 of the package:\n    {replaced['sha256']}")


def number(image):
    """The first part of an image's ID, or None when there is no such image."""
    done = docker("image", "inspect", "--format", "{{.Id}}", image)
    return done.stdout.strip().rpartition(":")[2][:12] if done.returncode == 0 else None


def check_age(package):
    """Refuse a Ghidra that cannot work before anything is made."""
    ghidra = version_in(package)
    if ghidra and too_old(ghidra):
        now = ghidra_in(USED) if number(USED) else None
        raise Problem(f"Don't use this one. Ghidra {ghidra} is too old for this SPT, which can't analyze or export with it. "
                      f"{f'SPT keeps Ghidra {now}' if now else 'Nothing has changed'}.\nTake the zip of Ghidra 12.0.4 instead. It also connects to a Ghidra Server from 9.0 on.")


def advise(name, ghidra):
    if too_old(ghidra):
        print()
        ui.note("bad", f"Do not use this image. Ghidra {ghidra} is too old for this SPT, which cannot analyze or export with it. "
                       "Take the zip of Ghidra 12.0.4 instead. It also connects to a Ghidra Server from 9.0 on.\n"
                       f"To remove the new image:\n    docker image rm {name}")
        return
    print()
    ui.note("dim", f"Nothing uses the new image yet. To make it the one that all SPT commands and servers use:\n    {COMMAND} --use {name}\n"
                   f"To go back after that:\n    {COMMAND} --back")


# Taking a new image into use, and going back

def before():
    """The image that was in use before this one, as {"image": ..., "ghidra": ...}, or None."""
    try:
        found = json.loads(BEFORE.read_text(encoding="utf-8"))
        return found if number(found["image"]) and number(found["image"]) != number(USED) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def ghidra_in(image):
    """The version of the Ghidra in an image."""
    done = docker("run", "--rm", "--pull=never", "--network=none", "--entrypoint", "sed", image, "-n", "s/^application.version=//p",
                  "/opt/ghidra/Ghidra/application.properties")
    return done.stdout.strip() or "of an unknown version"


def served():
    """The image that spt-ghidra is set up with, or None without that server."""
    import check_up
    home = check_up.first_run.servers_home()
    values = check_up.settings(home) if (home / ".env").is_file() else {}
    return values.get("SPT_GHIDRA_IMAGE") if "ghidra" in values.get("COMPOSE_PROFILES", "") else None


def lead(image, server=USED):
    """Let all SPT commands use an image, and then the always-running server. Return what is wrong with its answer, or None."""
    import check_up  # It needs the whole repository, which building an image does not.
    if docker("tag", image, USED).returncode:
        raise Problem(f"Docker could not name the image {USED}")
    check_up.spt_version.follow_quietly()
    home = check_up.first_run.servers_home()
    if not (home / ".env").is_file() or "ghidra" not in check_up.settings(home).get("COMPOSE_PROFILES", ""):
        return None
    try:
        said = check_up.run_setup(home, "--no-clients", "--ghidra-image", server, name="Restart spt-ghidra")
        check_up.settled(home)
    except check_up.Failed as exc:
        raise Problem(f"spt-ghidra did not start with it.\n{exc}") from None
    # The setup leaves a container that it cannot replace, and that one would answer below.
    runs = check_up.containers(home).get("spt-ghidra")
    if runs and runs[1] != check_up.first_run.image_id(server):
        raise Problem(f"spt-ghidra still runs with the image of before.\n{said or ''}".rstrip())
    with ui.Progress("Ask spt-ghidra") as work:
        problem = check_up.question(home, "spt-ghidra")
    work.result(not problem or problem[0] == "STARTING", problem[0] if problem else "")
    return None if not problem or problem[0] == "STARTING" else f"{problem[1]} ({problem[0]})"


def works_now():
    """Whether spt-ghidra gives right answers with the image of now."""
    import check_up
    home = check_up.first_run.servers_home()
    return (home / ".env").is_file() and "ghidra" in check_up.settings(home).get("COMPOSE_PROFILES", "") and not check_up.question(home, "spt-ghidra")


def use(image, former=None):
    """Take an image into use. The one of before keeps a name, and comes back when this does not work or is stopped.
    `former` is what before() says, on the way back."""
    import check_up
    if folder := check_up.folder_away():
        # The setup of the servers would make an empty one in its place.
        raise Problem(f"SPT's folder, {folder}, {check_up.absent(folder) or 'has no settings of the servers'}. Nothing has changed. {check_up.NOT_CONNECTED}")
    check_up.settle(Problem)
    now = number(USED)
    if re.fullmatch(r"\d[\w.-]*", image) and not number(image):
        image = f"{READER}:ghidra-{image}"   # A person names the version.
    if not number(image):
        raise Problem(f"There is no image {image} on this machine.")
    ghidra = ghidra_in(image)
    found = re.match(r"(\d+)", ghidra)
    if not former and (not found or int(found[1]) < 12):
        raise Problem(f"{image} has Ghidra {ghidra}, so SPT cannot use it." if found else f"{image} has no Ghidra that SPT knows, so it stays unused.")
    if now == number(image):
        ui.note("good", f"SPT uses Ghidra {ghidra} already")
        return
    was, kept, noted = None, None, BEFORE.read_bytes() if BEFORE.is_file() else None
    if now:
        # Named after its content, so that a second replacement cannot take the name of the first image away.
        was, kept = ghidra_in(USED), f"{READER}:before-{now}"
        if docker("tag", USED, kept).returncode:
            raise Problem(f"Docker could not name the image {kept}")
    # A person can have chosen an image of their own for the server.
    worked, own, home = works_now(), served(), check_up.first_run.servers_home()
    # If this is killed, the next start of SPT finds the note and goes back.
    with check_up.Kept(check_up.Repair("ghidra", "Replace Ghidra", "", None, [*check_up.client_files(home), BEFORE], servers=True, images=[USED])):
        problem = put(image, former, kept, was, now, own, worked, noted, ghidra)
    print()
    ui.note("good", f"SPT uses Ghidra {ghidra} now: new exports, and the always-running server if you have it")
    if problem:
        ui.note("warn", f"spt-ghidra still gives no answer, as before: {problem}")
    if was:
        ui.note("dim", f"Ghidra {was} stays here. An unfinished export goes on only with the Ghidra that began it.\n"
                       f"To go back, use the menu of spt, or:\n    {COMMAND} --back")


def put(image, former, kept, was, now, own, worked, noted, ghidra):
    """The change itself. Return what is wrong with the answer of a server that gave none before either."""
    try:
        problem = lead(image, (former or {}).get("server") or USED)
        if problem and worked:
            raise Problem(f"spt-ghidra answered before, and does not with Ghidra {ghidra}: {problem}")
        if kept:
            BEFORE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            BEFORE.write_text(json.dumps({"image": kept, "ghidra": was} | ({"server": own} if own not in (None, "none", USED) else {})) + "\n", encoding="utf-8")
    except BaseException as exc:
        deaf()
        ended = ""
        if kept:
            print()
            ui.note("warn", f"Going back to Ghidra {was}")
            try:
                wrong = lead(kept, own or USED)
            except Problem as problem:
                wrong = str(problem)
            ended = f"SPT uses Ghidra {was} as before."
            if number(USED) != now:
                ended = f"Ghidra {was} is NOT back: {wrong}\nTo try again:\n    {COMMAND} --use {kept}"
            elif wrong and worked:
                ended += f" But spt-ghidra does not answer: {wrong}\nTo repair it, use \"Is everything OK?\" in the menu of spt."
        if noted is not None:
            BEFORE.write_bytes(noted)
        elif BEFORE.is_file():
            BEFORE.unlink()
        if isinstance(exc, KeyboardInterrupt):
            if ended:
                ui.note("warn" if "NOT back" in ended or "But" in ended else "good", ended)
            raise
        raise Problem(f"{exc}\n{ended}".rstrip()) from None
    return problem


def offer(name, ghidra, good):
    """The last step, for a person: use it or not."""
    print()
    ui.forget_typed()
    try:
        typed = input(f"  {ui.paint(ui.sign('point'), 'accent', 'bold')} " + ui.question(
            f"Use Ghidra {ghidra} from now on? Nothing has changed yet. [Y/n]: " if good else
            f"Not everything works with it. Use Ghidra {ghidra} anyway? [y/N]: ", 4)).strip().lower()
    except EOFError:
        typed = "n"
    if typed in ("y", "yes") or good and not typed:
        use(name)
    else:
        ui.note("dim", f"Nothing has changed: SPT uses Ghidra {ghidra_in(USED)}. Ghidra {ghidra} stays on this machine. To use it "
                       f"later:\n    {COMMAND} --use {ghidra}\nTo remove it:\n    docker image rm {name}")


def main():
    parser = answer.parser(prog="spt replace-ghidra", description="Put the Ghidra that you have into SPT's reader image, in place of its own.", guide="docs/tasks/ghidra-replace.md",
                           calls=[("spt replace-ghidra ghidra_12.2_PUBLIC.zip", "Take this Ghidra, try it, and ask whether SPT shall use it"),
                                  ("spt replace-ghidra --back", "Use the one from before again")],
                           parts={"The new Ghidra": ["package", "--image", "--without-plugins"], "The one that SPT uses": ["--use", "--back"],
                                  "The try, and the result": ["--without-server", "--json"]},
                           then="spt run export PROGRAM uses the new Ghidra.",
                           epilog="Exit code 0: everything works. 3: the image is there, but a part of it does not "
                                  "work or it cannot sign in to your Ghidra Server. 1: there is no new image. 130: you stopped it.")
    parser.add_argument("package", type=Path, nargs="?", help="zip or tar of Ghidra, or its unpacked folder")
    parser.add_argument("--image", default=USED, help="SPT image to start from (default: %(default)s)")
    parser.add_argument("--without-plugins", action="store_true", help="leave out plugins that were added to the package")
    parser.add_argument("--without-server", action="store_true",
                        help="do not sign in to your Ghidra Server with the login that SPT keeps")
    parser.add_argument("--json", action="store_true", help="print the result as JSON, and the progress on stderr")
    parser.add_argument("--use", metavar="IMAGE", help="let all SPT commands and servers use a Ghidra that this command put into an image: its version, or the image. In a "
                        "terminal, the command asks for that itself")
    parser.add_argument("--back", action="store_true", help="use the image from before the last change again")
    args = parser.parse_args()
    if sum((args.package is not None, args.use is not None, args.back)) != 1:
        parser.error("give a package, or --use IMAGE, or --back")
    if args.json and not args.package:
        parser.error("--json goes only with a package")
    out = sys.stdout
    if args.json:
        sys.stdout = sys.stderr
    temporary, name = [], None
    for signum in (signal.SIGHUP, signal.SIGTERM):
        # nohup ignores SIGHUP, so that the command goes on when the terminal closes.
        if signal.getsignal(signum) is not signal.SIG_IGN:
            signal.signal(signum, stop)
    try:
        if args.use or args.back:
            if args.back:
                import check_up
                check_up.settle(Problem)   # It can change which one was before.
            if args.back and not before():
                raise Problem("There is no image from before, so there is nothing to go back to.")
            use(args.use) if args.use else use(before()["image"], before())
            return 0
        package = args.package.expanduser()
        check(args.image, package)
        check_age(package)
        ui.heading(f"Putting {package.name} into the SPT image")
        built, result, tried = make(args.image, package, args.without_plugins, temporary)
        why_without = "as you asked"
        if not works(tried["parts"]) and result["replaced"]["plugins"]:
            ui.note("warn", "The package has plugins, and one of them can be the reason. Trying it without them.")
            try:
                again = make(args.image, package, True, temporary)
            except (Problem, OSError) as exc:
                # The image with plugins is there, and a part of it works.
                ui.note("warn", f"That did not work, so this is the image with the plugins. {exc}")
            else:
                if sum(part["works"] for part in again[2]["parts"]) > sum(part["works"] for part in tried["parts"]):
                    why_without = "because not every part worked with them"
                    built, result, tried = again
        good = works(tried["parts"])
        wanted = f"{READER}:ghidra-{result['ghidra']}"
        earlier = number(wanted)
        if docker("tag", built, wanted).returncode:
            raise Problem(f"Docker could not name the image {wanted}")
        name = wanted
        server = None if args.without_server else ask_server(args.image, name, result["ghidra"])
        good = good and (server is None or server["signed_in"])
        show(result, tried, why_without, server, args.without_server)
        if earlier and earlier != number(name):
            ui.note("dim", f"You put a Ghidra {result['ghidra']} in before. It is still on this machine. If you don't need it, this frees its space:\n"
                           f"    docker image rm {earlier}")
        if args.image == USED and not args.json and sys.stdin.isatty() and sys.stdout.isatty() and not too_old(result["ghidra"]):
            offer(name, result["ghidra"], good)
        else:
            advise(name, result["ghidra"])
        if args.json:
            gaps = [answer.gap("PART_DOES_NOT_WORK", f"{part['text']}: {part['problem']}", at=[part["part"]])
                    for part in tried["parts"] if not part["works"]]
            if server and not server["signed_in"]:
                gaps.append(answer.gap("SERVER_SIGN_IN_FAILED", f"{server['problem']} ({server['code']})", at=["server"]))
            print(json.dumps(answer.found(SCHEMA, {
                "image": name, "ghidra": result["ghidra"], **result["replaced"], "parts": tried["parts"],
                "server": server, "plugin_errors": tried["plugin_errors"]}, gaps=gaps)), file=out)
        return 0 if good else 3
    except (Problem, OSError) as exc:
        # Not when the new image ran out of its own /tmp, which is in memory.
        if "no space left on device" in str(exc).lower() and not str(exc).startswith("The new image"):
            exc = ("Docker has no free disk space. This needs about 6 GB. Earlier builds, also ones that failed, can hold space. "
                   "See how much with\n    docker system df\nand free it with\n    docker builder prune")
        print()
        ui.note("bad", str(exc) + ("" if not args.package or str(exc).startswith("Don't") else "\n" + (
            f"The new image is there: {name}" if name else "No new image was made.") + " The one you have is as it was."))
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, "NOT_REPLACED", str(exc))), file=out)
        return 1
    except KeyboardInterrupt:
        print("\nStopped. " + (f"The new image is there: {name}. " if name else "") + "The image you have is as it was.")
        if args.json:
            print(json.dumps(answer.failed(SCHEMA, "STOPPED", "Stopped.", retry=answer.SAME)), file=out)
        return 130
    finally:
        deaf()
        for made in temporary:
            # After a stop, Docker's client has ended and the container can still go on.
            docker("rm", "--force", *containers(made))
            docker("image", "rm", made)


if __name__ == "__main__":
    raise SystemExit(main())
