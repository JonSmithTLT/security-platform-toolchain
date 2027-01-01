#!/usr/bin/env python3
"""Ask for the login of a Ghidra Server, check it there and keep it in Docker's own storage, out of your home folder."""

import argparse
import contextlib
import ctypes
import functools
import getpass
import hashlib
import json
import os
import re
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import uuid
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.append(str(Path(__file__).resolve().parents[1] / "commands"))
import command_help  # noqa: E402
from person import question as asked, say  # noqa: E402

IMAGE = "registry.internal/security-platform/spt-ghidra-reader:latest"
# The group that may read the stored login. commands/ghidra_reader/config.py says why it is this one.
GROUP = 60999
LABEL = "spt.ghidra-login"
FILES = ("server.json", "password", "ca.crt")
LIMITS = ["--rm", "--interactive", "--pull=never", "--log-driver=none", "--read-only", "--cap-drop=ALL",
          "--security-opt=no-new-privileges", "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=1g"]
SECONDS = 180
REASONS = {
    "LOGIN_REFUSED": "The server refused the username or the password.",
    "CERTIFICATE_NOT_TRUSTED": "The certificate of the server does not match. It must also be for the name that you gave. A server "
                               "before 12.0.3 that made its own certificate names no host in it: docs/tasks/ghidra-server.md says what to do.",
    "SERVER_NOT_FOUND": "The container cannot find a server with that name, or the name that the server sends its clients on to.",
    "SERVER_VERSION_UNSUPPORTED": "The Ghidra in the image cannot connect to a server of this version. Ghidra 12.2 needs "
                                  "12.1 or newer. For an older server, put Ghidra 12.0.4 into the image, as docs/tasks/ghidra-replace.md says.",
    "CONNECTION_FAILED": "The container cannot connect to the server. Check the name, the port and the network.",
    "TIMEOUT": "The server did not answer in time.",
}


# The exit code when the login is kept and SPT's own Ghidra is the one that has to change.
OTHER_GHIDRA = 3


class Failure(Exception):
    """A message for the person who runs this."""


# With these, the login itself can still be right: the server was not asked about it.
UNREACHABLE = {"SERVER_NOT_FOUND", "CONNECTION_FAILED", "SERVER_VERSION_UNSUPPORTED", "TIMEOUT"}


class Refused(Failure):
    """The server did not accept the login."""

    def __init__(self, code):
        super().__init__(f"{REASONS.get(code, 'The sign-in failed.')} ({code})")
        self.code = code


def storage():
    """The name of the Docker volume of this user."""
    return f"spt-ghidra-{os.getuid() if os.name == 'posix' else 1001}"


def docker(*arguments, **options):
    if "input" not in options:
        # `docker run --interactive` would take what is meant for this program, and stop it when it runs in the background.
        options["stdin"] = subprocess.DEVNULL
    return subprocess.run(["docker", *map(str, arguments)], capture_output=True, text=True, **options)


def protect():
    """Keep your other programs out of this one while it has the password, and end cleanly when the terminal closes."""
    def stop(*_):
        raise KeyboardInterrupt

    if os.name != "posix":
        return
    import resource
    # The limit 1 also stops a dump that the kernel hands to a program, which 0 does not. Docker's client inherits it.
    limit = 1 if resource.getrlimit(resource.RLIMIT_CORE)[1] else 0
    resource.setrlimit(resource.RLIMIT_CORE, (limit, limit))
    with contextlib.suppress(OSError, AttributeError):
        ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)   # PR_SET_DUMPABLE: no other program of this user may read its memory.
    for number in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(number, stop)


def label(volume):
    """The label of a volume that this program made: its name, or for a trial the name that it is for. None without one."""
    done = docker("volume", "inspect", "--format", f'{{{{index .Labels "{LABEL}"}}}}', volume)
    return done.stdout.strip() or None if done.returncode == 0 else None


def stored(volume):
    return label(volume) is not None


def make(image, volume, owner):
    """Make the volume. Docker makes an empty one by itself when a reader is started before there is a login."""
    if docker("volume", "inspect", volume).returncode == 0:
        inside = docker("run", *LIMITS, "--network=none", "--user=0:0", "--volume", f"{volume}:/run/spt:ro",
                        "--entrypoint=/bin/ls", image, "-A", "/run/spt")
        if inside.returncode or inside.stdout.strip():
            raise Failure(f"The Docker volume {volume} has other data. Choose another name with --name.")
        if docker("volume", "rm", volume).returncode:
            raise Failure(f"The empty Docker volume {volume} is in use. Remove the container that uses it, then run this again.")
    if docker("volume", "create", "--label", f"{LABEL}={owner}", volume).returncode:
        raise Failure("Docker could not make the storage for the login.")


def clean(volume):
    """Delete what a run that was killed left behind."""
    for name in trials(volume):
        # A sign-in goes on in its container after this program was killed.
        for container in docker("ps", "--all", "--quiet", "--filter", f"volume={name}").stdout.split():
            docker("rm", "--force", container)
        docker("volume", "rm", name)


def trials(volume):
    found = docker("volume", "ls", "--quiet", "--filter", f"label={LABEL}={volume}").stdout.split()
    return [name for name in found if name != volume]


@contextlib.contextmanager
def alone(volume):
    """Let one setup at a time work on a login. The kernel frees the lock when the program ends, however it ends."""
    if os.name != "posix":
        yield
        return
    import fcntl
    place = Path.home() / ".cache/spt"
    place.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (place / f"{volume}.lock").open("w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Failure("Another setup of this login is running. Finish or stop it first.") from None
        yield


def from_folder(folder):
    """Return the login in a folder of an older setup. The reader takes no links, and neither does this."""
    linked = [name for name in FILES if (folder / name).is_symlink()]
    if linked:
        raise Failure(f"{' and '.join(linked)} in {folder} must be a file and not a link.")
    missing = [name for name in FILES[:2] if not (folder / name).is_file()]
    if missing:
        raise Failure(f"{folder} has no {' and no '.join(missing)}. If SPT keeps the login already, leave the folder out.")
    try:
        return {name: (folder / name).read_text(encoding="utf-8") if (folder / name).exists() else None for name in FILES}
    except UnicodeDecodeError:
        raise Failure(f"A file in {folder} is not UTF-8 text.") from None


def keep(image, volume, login, owner=None):
    """Store a login. It goes through standard input, so that no command line, variable, file or log has it."""
    new = not stored(volume)
    if new:
        make(image, volume, owner or volume)
    done = docker("run", *LIMITS, "--network=none", f"--user=0:{GROUP}", "--volume", f"{volume}:/run/spt", image,
                  "store-login", input=json.dumps(login))
    if done.returncode:
        if new:
            docker("volume", "rm", volume)
        if "store-login" in done.stderr:
            raise Failure(f"The image {image} is older than this checkout. Build it or load it again.")
        if '"CONFIG_INVALID"' in done.stdout:
            raise Failure("The login is not valid. The name of the server must be a DNS name without an underscore or an IPv4 "
                          "address, and the username and the password must each be one line of text.")
        raise Failure(f"The login could not be stored: {done.stderr.strip()[-400:]}")


def sign_in(image, volume, user, network):
    """Sign in with a stored login and return the names of the repositories that the account sees."""
    name = f"spt-ghidra-check-{uuid.uuid4().hex[:12]}"
    try:
        done = docker("run", *LIMITS, "--name", name, f"--user={user}:{GROUP}", f"--network={network}",
                      "--volume", f"{volume}:/run/spt:ro", image, "repositories", timeout=SECONDS)
    except subprocess.TimeoutExpired:
        raise Refused("TIMEOUT") from None
    finally:
        docker("rm", "--force", name)
    try:
        reply = json.loads(done.stdout)
        if reply["error"] is None:
            return [row["repository"] for row in reply["data"]["rows"]]
        code = reply["error"]["code"]
    except (ValueError, KeyError, TypeError):
        if done.stdout.startswith('{"schema": "spt.tool-result/'):   # How SPT 1.0 answered.
            raise Failure(f"The image {image} is older than this checkout. Build it or load it again.") from None
        raise Failure(f"The reader did not start: {done.stderr.strip()[-400:]}") from None
    raise Refused(code)


def check_and_keep(image, volume, login, user, network, unchecked):
    """Sign in with a login that is stored on the side. Only one that works replaces the one of before.

    Return the repositories, or None when the server cannot be reached and unchecked() says to store the login anyway."""
    with alone(volume):
        return _check_and_keep(image, volume, login, user, network, unchecked)


def _check_and_keep(image, volume, login, user, network, unchecked):
    trial = f"{volume}-new-{uuid.uuid4().hex[:8]}"
    clean(volume)
    try:
        keep(image, trial, login, volume)
        print("Signing in to the Ghidra Server. This starts Ghidra and can take half a minute ...", flush=True)
        try:
            found = sign_in(image, trial, user, network)
        except Refused as exc:
            known = with_address(login) if exc.code == "SERVER_NOT_FOUND" else None
            if known is None:
                raise
            login = known
            say("The container could not find the server. This machine knows its address, so SPT tries again with that.")
            keep(image, trial, login, volume)
            found = sign_in(image, trial, user, network)
            say("That worked. SPT keeps the address with the login. If the server moves, run this again.", "good")
    except Refused as exc:
        if exc.code not in UNREACHABLE:
            raise
        if not unchecked(exc):
            raise
        found = None
    finally:
        # Also when a signal stopped this while a container still has the trial.
        clean(volume)
    keep(image, volume, login)
    return found


def with_address(login):
    """The login with the address of its server, if this machine knows that. Docker passes on DNS, but not /etc/hosts."""
    settings = json.loads(login["server.json"])
    try:
        found = {entry[4][0] for entry in socket.getaddrinfo(settings["host"], None, socket.AF_INET)}
    except (OSError, UnicodeError):
        return None
    # An address such as 127.0.1.1 is this machine itself, and inside a container the container.
    found = sorted(address for address in found if not address.startswith("127."))
    if not found or settings.get("address") == found[0]:
        return None
    return login | {"server.json": json.dumps(settings | {"address": found[0]})}


def certificate(host, port):
    """Take the certificate from the server, and use it only after a person compared it."""
    try:
        text = ssl.get_server_certificate((host, port + 1), timeout=15)
    except (OSError, ValueError, socket.gaierror) as exc:
        print(f"The server gave no certificate on port {port + 1}: {exc}")
        return None
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(text)).hexdigest().upper()
    print("The server showed a certificate with this SHA-256 fingerprint:\n")
    for start in (0, 32):
        print("  " + ":".join(re.findall("..", digest[start:start + 32])))
    print("\nCompare it with your administrator. If it is not the right one, someone else can get your password.")
    return text if input("Is it the right one? Type yes to trust it: ").strip().lower() == "yes" else None


def password_typed():
    with warnings.catch_warnings():
        # Where typing cannot be hidden, getpass only warns and shows it.
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            password = getpass.getpass("Password (it is not shown while you type): ")
        except getpass.GetPassWarning:
            raise Failure("This terminal cannot hide what you type, so the password was not asked.") from None
    if not password:
        raise Failure("The password is empty.")
    return password


def ask(before=None, same_server=False):
    """Ask for a login. Enter keeps the value of before. None when the person leaves it out. With same_server, ask only who signs in."""
    old = json.loads(before["server.json"]) if before else {}

    def question(text, default=""):
        typed = input(asked(f"{text}{f' [{default}]' if default else ''}: ")).strip()
        if typed.lower() == "q":   # As everywhere in SPT. Not in the password.
            raise KeyboardInterrupt
        return typed or str(default)

    if same_server and old and "ca.crt" in before:
        print(f"Ghidra Server {old['host']}, port {old['port']}")
        username = question("Username", old["username"])
        return {"server.json": json.dumps(old | {"username": username}), "password": password_typed(), "ca.crt": before["ca.crt"]}
    host = question("Name or IPv4 address of your Ghidra Server" + ("" if old else ", or Enter to skip"), old.get("host", ""))
    if not host:
        return None
    if host.lower() == "localhost" or host.startswith("127."):
        raise Failure("Inside a container, that name is the container itself. Give the name that other machines use.")
    if "_" in host:
        raise Failure("Java accepts no certificate for a name with an underscore. Give another name of the server, or its IPv4 "
                      "address, that is in its certificate.")
    port = question("Port", old.get("port", 13100))
    if not port.isdecimal() or not 1 <= int(port) <= 65533:
        raise Failure("The port is a number from 1 to 65533.")
    same = bool(old) and (host, int(port)) == (old["host"], old["port"])
    # Results and exports name their server by this id, so a password change must not change it.
    ident = question("Name for it in results and exports", old["id"] if same else re.sub(r"[^A-Za-z0-9_.-]", "-", host)[:64])
    username = question("Username, best of an account that may only read", old.get("username", ""))
    # Before the password: whoever has the wrong certificate must not get it.
    print("The certificate shows that it is the right server. Give the path of the file that you got from your administrator.\n"
          "Or type 'server' to take the one that the server sends, and compare it. Or 'public' if a public authority issued it.")
    choice = question("Certificate", "keep" if same and "ca.crt" in before else "server")
    while choice not in ("keep", "public", "server") and not Path(choice).expanduser().is_file():
        say(f"There is no file {choice}.", "bad")
        choice = question("Certificate", "server")
    if choice == "keep" and same and "ca.crt" in before:
        ca = before["ca.crt"]
    elif choice == "public":
        ca = None
    elif choice == "server":
        ca = certificate(host, int(port))
        if ca is None:
            raise Failure("Without a certificate that you trust, SPT does not send the password.")
    else:
        try:
            ca = Path(choice).expanduser().read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            raise Failure(f"There is no PEM certificate {choice}.") from None
    return {"server.json": json.dumps({"id": ident, "host": host, "port": int(port), "username": username}),
            "password": password_typed(), "ca.crt": ca}


def before(image, volume):
    """The stored login without its password, or None."""
    if not stored(volume):
        return None
    result = {}
    for name in ("server.json", "ca.crt"):
        done = docker("run", *LIMITS, "--network=none", f"--user=0:{GROUP}", "--volume", f"{volume}:/run/spt:ro",
                      "--entrypoint=/bin/cat", image, f"/run/spt/{name}")
        result[name] = done.stdout if done.returncode == 0 else None
    return result if result["server.json"] else None


def ask_until_it_works(image, volume, user, network="bridge", same_server=False):
    """Ask, sign in and store. Return whether there is a login now, and OTHER_GHIDRA when it waits for another Ghidra in SPT."""
    old, other = before(image, volume), []

    def unchecked(exc):
        if exc.code == "SERVER_VERSION_UNSUPPORTED":
            # Nothing is wrong with what was typed, and no second try can help.
            say(str(exc), "bad")
            if input(asked("Keep this login, and put another Ghidra into SPT next? [Y/n]: ")).strip().lower() in ("", "y", "yes"):
                other.append(exc.code)
            return bool(other)
        return input(asked(f"{exc}\nStore the login without a check? [y/N]: ")).strip().lower() == "y"

    while True:
        answers = None
        try:
            login = ask(old, same_server)
            if login is None:
                return False
            # After a mistake, Enter keeps what was right. A certificate that failed is asked for again.
            answers = login | {"password": None}
            found = check_and_keep(image, volume, login, user, network, unchecked)
        except Failure as exc:
            print()
            if getattr(exc, "code", None) != "SERVER_VERSION_UNSUPPORTED":   # That one was said.
                say(str(exc), "bad")
            # Without an answer about the account, the server is not known to be the right one.
            same_server = same_server and getattr(exc, "code", None) in (None, "LOGIN_REFUSED")
            if answers:
                old = answers
                if getattr(exc, "code", None) == "CERTIFICATE_NOT_TRUSTED":
                    del old["ca.crt"]
            # Never by itself: a server can lock an account after some wrong passwords.
            if input("Try again? [Y/n]: ").strip().lower() in ("n", "no", "q"):
                return False
            continue
        if other:
            say("SPT keeps the login. It was not checked, because that needs the other Ghidra.", "warn")
            return OTHER_GHIDRA
        report(found)
        restart(volume)
        return True


def report(found):
    if found is None:
        say("The login was stored WITHOUT a check, because SPT could not connect to the server.", "warn")
    else:
        say(f"Signed in. The account sees {len(found)} repositor{'y' if len(found) == 1 else 'ies'}"
            f"{': ' + ', '.join(found[:5]) if found else ''}{' and more' if len(found) > 5 else ''}.", "good")
    say("The login is in Docker's own storage. Only a person or program that may use Docker here can read it.")
    if "name=rootless" in docker("info", "--format", "{{.SecurityOptions}}").stdout:
        say("Docker runs rootless here, so its storage belongs to your account: your other programs can still open it.")


def take_over(folder, image, volume, user, network="bridge"):
    """Store the login of a folder. Return the time of the password file when it was checked: that file can go. Return False
    when it was stored without a check, and None when the server cannot be reached and SPT has a login already: that one
    can be newer, so it stays."""
    time = changed(folder)
    login = from_folder(folder)
    try:
        found = check_and_keep(image, volume, login, user, network, lambda exc: not stored(volume))
    except Refused as exc:
        if exc.code not in UNREACHABLE:
            raise
        say(f"{exc}\nSPT keeps the login that it has. The one in {folder} was not checked and not used.", "warn")
        return None
    report(found)
    restart(volume)
    return False if found is None else time


def changed(folder):
    """The time of the last change of the readable password, or None."""
    try:
        return (folder / "password").stat().st_mtime_ns
    except OSError:
        return None


def served_from(folder):
    """Whether an always-running server of an older setup still reads the folder."""
    ids = docker("ps", "--all", "--quiet", "--filter", "label=com.docker.compose.service=ghidra").stdout.split()
    return bool(ids) and str(folder) in docker("inspect", "--format", "{{range .Mounts}}{{println .Source}}{{end}}",
                                               *ids).stdout.splitlines()


def offer_to_delete(folder, checked):
    """Get rid of the readable password, unless a server still needs it."""
    path = folder / "password"
    if served_from(folder):
        print(f"spt-ghidra still reads {folder}, so keep it for now. To move the server to the stored login, run "
              f"mcp-servers/setup.py with --ghidra {shlex.quote(str(folder))}.")
        return
    if not path.is_file():
        return
    exposed = path.stat().st_mode & 0o077 and folder.stat().st_mode & 0o077
    say(f"{path} still has the password as plain text. SPT does not need this file any more.", "warn")
    if exposed:
        say("Its permissions let other users of this machine in, so change the password on the server too.", "warn")
    # Only the file that was checked, and not one that was changed since.
    if (checked and checked == changed(folder) and sys.stdin.isatty()
            and input(f"Delete {path} now? [Y/n]: ").strip().lower() != "n" and checked == changed(folder)):
        try:
            path.unlink()
            say("Deleted. Backups can still have it.", "good")
        except OSError as exc:
            print(f"It could not be deleted ({exc.strerror}). Delete it yourself: rm {shlex.quote(str(path))}")
    else:
        print(f"Delete it when nothing else uses it: rm {shlex.quote(str(path))}")


def restart(volume):
    """Let an always-running server use the new login at once. An export that runs is left alone."""
    found = docker("ps", "--quiet", "--filter", f"volume={volume}", "--filter", "label=com.docker.compose.service=ghidra")
    for container in found.stdout.split():
        docker("restart", container)
        say("spt-ghidra was started again with the new login.", "good")


def owner(image=IMAGE):
    """The user of the containers that read and write files of yours: you. Rootless Docker usually shows you as root inside a
    container. It can also keep the numbers as they are, so then this tries which one may read a file that only you may."""
    if os.name != "posix":
        return 1001
    if "name=rootless" not in docker("info", "--format", "{{.SecurityOptions}}").stdout:
        return os.getuid()
    if docker("image", "inspect", image).returncode:
        return 0   # Nothing to try it with yet.
    return tried_owner(image)


@functools.cache
def tried_owner(image):
    with tempfile.TemporaryDirectory(prefix="spt-who-", dir=Path.home()) as folder:   # Docker may not see /tmp of here.
        (Path(folder) / "mine").touch(mode=0o600)
        for user in (0, os.getuid()):
            done = docker("run", *LIMITS, "--network=none", f"--user={user}:{user and os.getgid()}", "--volume", f"{folder}:/mine:ro",
                          "--entrypoint=/bin/cat", image, "/mine/mine")
            if done.returncode == 0:
                return user
    raise Failure("Docker says that it runs rootless, and no user in its containers may read a file that only you may: neither root nor your "
                  f"own number, {os.getuid()}. So SPT's servers could not read their token. Use Docker with the usual numbers of a rootless one, "
                  "where root in a container is you, or a Docker that is not rootless. If your home folder is on a network drive, that can be the "
                  f"reason too. Docker said: {(done.stderr.strip().splitlines() or ['nothing'])[-1]}")


def main(argv=None):
    parser = command_help.Parser(prog=command_help.typed(), description=__doc__, allow_abbrev=False, guide="docs/tasks/ghidra-server.md",
                                 calls=[(command_help.typed(), "Ask for the server, the name and the password"), (f"{command_help.typed()} --same-server", "Only a new name or password"),
                                        (f"{command_help.typed()} --remove", "Delete the login that is kept")],
                                 parts={"The login": ["--from", "--same-server", "--name", "--remove"], "How it is checked": ["--image", "--network"]},
                                 then="spt servers says whether spt-ghidra can sign in with it.")
    parser.add_argument("--image", default=IMAGE, help="image of the Ghidra reader, default: %(default)s")
    parser.add_argument("--name", default=storage(), help="Docker volume for the login, default: %(default)s. Use another "
                        "name for each further server")
    parser.add_argument("--from", dest="folder", metavar="FOLDER", type=Path,
                        help="take server.json, password and ca.crt from this folder and do not ask")
    parser.add_argument("--network", default="bridge", help="Docker network to sign in from, default: %(default)s")
    parser.add_argument("--same-server", action="store_true", help="ask only for the name and the password, and keep the server of the stored login")
    parser.add_argument("--from-menu", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--remove", action="store_true", help="delete the stored login")
    args = parser.parse_args(argv)
    protect()
    try:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", args.name):
            raise Failure("The name can have letters, digits, dots, dashes and underscores.")
        if docker("info").returncode:
            raise Failure("Docker does not answer. Start Docker, or ask for access to it, then run this again.")
        if args.remove:
            with alone(args.name):
                clean(args.name)
            if trials(args.name):
                raise Failure("Docker could not delete the login of a setup that was stopped: " + " ".join(trials(args.name)))
            if docker("volume", "inspect", args.name).returncode == 0 and not stored(args.name):
                raise Failure(f"SPT did not make the Docker volume {args.name}, so it was not deleted.")
            if stored(args.name) and docker("volume", "rm", args.name).returncode:
                raise Failure("A container still has the login, perhaps a stopped one. Remove it, then run this again.")
            say("No login is stored now.", "good")
            return 0
        if docker("image", "inspect", args.image).returncode:
            raise Failure(f"There is no image {args.image} here. Build it or load it, or name yours with --image.")
        if args.folder:
            folder = args.folder.expanduser().resolve()
            checked = take_over(folder, args.image, args.name, owner(args.image), args.network)
            if checked is None:
                return 1
            offer_to_delete(folder, checked)
        elif not sys.stdin.isatty():
            raise Failure("Run this in a terminal, because it asks for the password. Without one, use --from.")
        else:
            done = ask_until_it_works(args.image, args.name, owner(args.image), args.network, args.same_server)
            if done is OTHER_GHIDRA:
                if not args.from_menu:
                    say("Next, give SPT the zip of Ghidra 12.0.4, in the menu of spt or with: spt replace-ghidra FILE")
                return OTHER_GHIDRA
            if not done:
                say("Nothing was changed.")
                return 1
    except (Failure, OSError) as exc:
        say(f"Stopped: {exc}", "bad", sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nStopped.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
