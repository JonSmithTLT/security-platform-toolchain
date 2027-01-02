#!/usr/bin/env -S python3.12 -I -B
"""Make an image of your own from an SPT image: your repositories, packages and prebuilt libraries added to it.

What you ask for is kept in spt-image.toml in your project. `spt project-image` without options makes the image again
from that file, for example after a newer SPT or on the machine of a colleague.
"""

import argparse
import configparser
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "commands")]
import answer  # noqa: E402
import run_guard  # noqa: E402
import spt_version  # noqa: E402
from spt_version import REGISTRY, Problem, run, say  # noqa: E402

FORM = "spt.project-image/1"
FILE = "spt-image.toml"
SPT = ROOT / "scripts/spt"
GUIDE = ROOT / "docs/tasks/project-image.md"
# The program that each image starts, and the package list that belongs to it. An image keeps both under any name.
BASES = {"native_ci.py": ("native-rocky8", "native"), "qa_native.py": ("qa-native", "qa-native"),
         "qa_protocol.py": ("qa-protocol", "qa-protocol")}
LISTS = ("repo", "ca", "dnf", "copy", "env")
KEYS = {"base": str, "tag": str, "allow-unsigned": bool, **dict.fromkeys(LISTS, list)}
SITE = "/run/site-repos"
SECRETS = "/run/spt-secrets"
LABEL = "org.security-platform-toolchain.project-image"
PACKAGE = re.compile(r"[@/A-Za-z0-9][-A-Za-z0-9_.+:~^()/@*]*")
IMAGE = re.compile(r"[a-z0-9][A-Za-z0-9._:/@-]*")
PLACE = re.compile(r"/[^\s$*?\[\]\\\"']+")
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=[^\n\r]*")
# A copy of one of these as a whole would replace what SPT's image itself runs on.
SYSTEM = {"/", *(f"/{name}" for name in "bin boot dev etc lib lib64 proc root run sbin sys tmp usr var opt opt/rh opt/spt".split()),
          *(f"/usr/{name}" for name in "bin include lib lib64 libexec sbin share local local/bin local/sbin".split())}
STEP = re.compile(r"#(\d+) \[[^\]]*\] (.*)")
LINE = re.compile(r"#(\d+) (?:[0-9.]+ )?(.*)")
HEADER = f"""\
# What the project adds to SPT's image. `spt project-image` in this folder makes the image from this file.
# Edit it to take something away. Options that you give are added here, and the file is then written again.
# Never put a password here. {GUIDE.relative_to(ROOT)} in SPT's repository explains each line.
"""

INSTALL = """\
set -euo pipefail
options=(--setopt=install_weak_deps=False)
if [[ -e /run/spt-secrets ]]; then
    mkdir /run/site-dnf/repos
    cp /run/spt-secrets/*.repo /run/site-dnf/repos/
    options+=(--setopt=reposdir=/run/site-dnf/repos --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log)
    if [[ ! -e /run/spt/allow-unsigned ]]; then options+=('--setopt=*.gpgcheck=1'); fi
else
    options+=(--enablerepo=powertools --setopt=minrate=20k --setopt=timeout=15)
fi
mapfile -t packages < /run/spt/packages
dnf -y "${options[@]}" install "${packages[@]}"
dnf clean all > /dev/null
rpm -qa | LC_ALL=C sort > "/opt/spt/$1-rpms.txt"
"""

# Runs in the finished image as an ordinary user, with the copied places as arguments. One problem on each line.
CHECK = r"""
set -uo pipefail
libraries=$(find "$@" \( -name '*.so' -o -name '*.so.*' \) -type f 2> /dev/null)
folders=$(sed 's#/[^/]*$##' <<< "$libraries" | sort -u | paste -sd:)
find "$@" -xtype l -printf 'link\t%p\t%l\n' 2> /dev/null
find "$@" ! -type l ! -readable -printf 'unreadable\t%p\t\n' 2> /dev/null | head -5
while IFS= read -r file; do
    [[ $file && $(head -c 4 "$file" 2> /dev/null | tr -d '\0') == $'\x7fELF' ]] || continue
    LD_TRACE_LOADED_OBJECTS=1 LD_WARN=yes LD_LIBRARY_PATH=$folders /lib64/ld-linux-x86-64.so.2 "$file" 2>&1 | while IFS= read -r line; do
        case $line in
            *"=> not found"*) printf 'needs\t%s\t%s\n' "$file" "$(awk '{print $1}' <<< "$line")" ;;
            *"version \`"*"' not found"*) printf 'version\t%s\t%s\n' "$file" "$(sed "s/.*version \`\([^']*\)'.*/\1/" <<< "$line")" ;;
            *"cannot open shared object file"*|*"wrong ELF class"*) printf 'broken\t%s\t%s\n' "$file" "${line##*: }" ;;
        esac
    done
done <<< "$libraries"
if command -v readelf > /dev/null; then
    find "$@" -name '*.a' -type f 2> /dev/null | while IFS= read -r file; do
        if [[ $(readelf -SW "$file" 2> /dev/null | grep -m1 -F .gnu.lto_) ]]; then
            printf 'lto\t%s\t%s\n' "$file" "$(readelf -p .comment "$file" 2> /dev/null | grep -om1 'GCC: .*')"
        fi
    done
fi
printf 'count\t%s\t%s\n' "$(find "$@" -name '*.a' -type f 2> /dev/null | wc -l)" "$(grep -c . <<< "$libraries")"
"""

# Runs in an image that SPT may know nothing about, so it uses only what nearly every image has.
LOOK = r"""
. /etc/os-release 2> /dev/null; printf 'system\t%s %s\n' "$ID" "$VERSION_ID"
printf 'glibc\t%s\n' "$( (ldd --version 2>&1 || true) | sed -n '1s/.* //p')"
find / \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var -o -path /usr/share \) -prune -o \
    \( -name '*.a' -o -name '*.so' -o -name '*.so.*' -o -name '*.h' -o -name '*.hpp' -o -name '*.cmake' -o -name '*.pc' -o -path '/etc/ld.so.conf.d/*' \) \
    ! -type d -print 2> /dev/null | sort > /tmp/spt-files
if command -v rpm > /dev/null; then
    rpm -qa --qf 'package\t%{NAME}\n'
    # The ones that somebody asked for, without what came along with them.
    dnf -q -C repoquery --userinstalled --qf 'chosen\t%{name}' 2> /dev/null | grep '^chosen'
    rpm -qal | sed 's#^/lib64/#/usr/lib64/#; s#^/lib/#/usr/lib/#' | sort > /tmp/spt-owned
    find /usr /etc -type d 2> /dev/null | sort | comm -12 - /tmp/spt-owned | sed 's/^/owned\t/'
    comm -23 /tmp/spt-files /tmp/spt-owned | while IFS= read -r file; do
        # Links such as those of alternatives lead to a file of a package.
        [ -L "$file" ] && grep -qxF "$(readlink -f "$file")" /tmp/spt-owned || printf 'loose\t%s\n' "$file"
    done
    rpm -Va --noscripts --nodeps --nomtime --nouser --nogroup --nomode 2> /dev/null \
        | sed -n 's/^..5......  *\(\/.*\.\(a\|h\|hpp\|so[.0-9]*\)\)$/changed\t\1/p'
else
    sed 's/^/loose\t/' /tmp/spt-files
fi
"""


# The file

def load(path):
    """The choices in the file, or None if there is no file."""
    try:
        with spt_version.opened(path) as stream:
            found = tomllib.load(stream)
    except FileNotFoundError:
        return None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise Problem(f"{path}: {exc}") from None
    except OSError as exc:
        raise Problem(f"{path} could not be read: {exc.strerror}.") from None
    for key, value in found.items():
        if key not in KEYS:
            raise Problem(f"{path}: there is no {key!r}. The file can have: {', '.join(KEYS)}.")
        if not isinstance(value, KEYS[key]) or KEYS[key] is list and not all(isinstance(item, str) for item in value):
            kind = {str: "text", bool: "true or false", list: 'a list such as ["one", "two"]'}[KEYS[key]]
            raise Problem(f"{path}: {key} must be {kind}.")
    return found


def mark(path):
    """What tells one state of the file from another."""
    try:
        with spt_version.opened(path) as stream:
            return hashlib.sha256(stream.read()).hexdigest()
    except FileNotFoundError:
        return "none"
    except OSError as exc:
        raise Problem(f"{path} could not be read: {exc.strerror}.") from None


def text(choices):
    lines = [HEADER]
    for key in KEYS:
        value = choices.get(key)
        if isinstance(value, list) and len(value) > 1:
            lines.append(f"{key} = [\n" + "".join(f"    {json.dumps(item, ensure_ascii=False)},\n" for item in value) + "]")
        elif value:
            lines.append(f"{key} = {json.dumps(value, ensure_ascii=False)}")
    return "\n".join(lines) + "\n"


def kept(name, folder):
    """A path as the file has it: from the project or the home folder, so that it holds for a colleague too."""
    path = Path(name).expanduser().absolute()
    path = Path(os.path.normpath(path))
    for start, sign in ((folder, "./"), (Path.home(), "~/")):
        if path.is_relative_to(start):
            return f"{sign}{path.relative_to(start)}"
    return str(path)


def split(entry, folder):
    """(what to copy, its place in the image, whether it comes from an image) of `our-build:latest:/opt/vendor` or `./vendor:/opt/vendor`."""
    source, colon, place = entry.rpartition(":/")
    place = os.path.normpath(f"/{place}")
    if not colon or not source:
        raise Problem(f"--copy {entry}: write where it comes from, a colon and the full path in the image, "
                      "such as our-build:latest:/opt/vendor or ./vendor:/opt/vendor.")
    here = folder / Path(source).expanduser()
    # Docker's names never begin like a path.
    from_here = source.startswith(("/", ".", "~")) or here.exists()
    if from_here and here.is_file() and Path(place).name != here.name:
        if re.search(r"\.(a|so[.0-9]*|h|hpp|conf|cmake|pc)$", place):
            raise Problem(f"--copy {entry}: a file keeps its name. Rename it here first, or give the folder that {here.name} goes to.")
        place = os.path.join(place, here.name)  # a file always keeps its name, so that a folder can be given for it
    if place in SYSTEM or place.startswith(("/opt/spt/", "/proc/", "/sys/", "/dev/", "/run/")):
        raise Problem(f"--copy {entry}: a copy of all of {place} would replace parts of SPT's image. Name the folder or the files with your "
                      "libraries, such as /usr/local/lib or /usr/lib64/libacme.a.")
    if not PLACE.fullmatch(place):
        raise Problem(f"--copy {entry}: {place} can't be used. Name a folder or a file by its full path, without spaces, quotes, $ and wildcards.")
    if from_here:
        if not here.exists():
            raise Problem(f"--copy {entry}: there is no {here}.")
        return here, place, False
    if not IMAGE.fullmatch(source):
        raise Problem(f"--copy {entry}: {source} is neither a file or folder here nor the name of an image.")
    return source, place, True


def check(choices, folder):
    """Refuse what cannot work before anything is built."""
    for name in choices.get("dnf", []):
        if not PACKAGE.fullmatch(name) and not name.endswith(".rpm"):
            raise Problem(f"--dnf {name}: this is no name of a package.")
        if name.startswith((".", "~", "/")) and name.endswith(".rpm") and not (folder / Path(name).expanduser()).is_file():
            raise Problem(f"--dnf {name}: there is no such file.")
    for entry in choices.get("env", []):
        if not VARIABLE.fullmatch(entry):
            raise Problem(f"--env {entry}: write NAME=VALUE.")
    for name in choices.get("ca", []):
        if b"BEGIN CERTIFICATE" not in contents(folder / Path(name).expanduser(), "--ca"):
            raise Problem(f"--ca {name}: this file has no certificate in text form (PEM).")
    tag = choices["tag"]
    if not IMAGE.fullmatch(tag) or "@" in tag or tag != tag.lower() and tag.rpartition(":")[0] != tag.rpartition(":")[0].lower():
        raise Problem(f"--tag {tag}: this can't be the name of an image. Use small letters, such as my-project-build:1.")
    second = spt_version.second_name()["name"]
    if tag.startswith(tuple(f"{prefix}/spt-" for prefix in (REGISTRY, second) if prefix)):
        raise Problem(f"--tag {tag}: this is the name of one of SPT's own images, which would then be hidden. Take a name of your own.")
    return [split(entry, folder) for entry in choices.get("copy", [])]


def contents(path, option):
    try:
        with spt_version.opened(path) as stream:
            return stream.read()
    except OSError as exc:
        raise Problem(f"{option} {path} could not be read: {exc.strerror}.") from None


# What the build gets

def repositories(choices, folder):
    """(secrets, files, what was read) for dnf, the first two as {name: contents or path}. They are there only while it runs, and never part of the image.

    The .repo files and the keys that they name can hold passwords. As secrets they are not in Docker's build cache either.
    """
    secrets, files, named, read = {}, {}, set(), set()
    for number, entry in enumerate(choices.get("repo", [])):
        if "://" in entry:
            address = entry.rstrip("/")
            if "@" in address:
                raise Problem("Don't give a password in the address, because it would be in a file of your project. Write a .repo file "
                              "with username= and password=, readable only for you, and name that file with --repo.")
            secrets[f"{number}.repo"] = "".join(
                f"[spt-{number}-{part.lower()}]\nname={part} of {address}\nbaseurl={address}/{part}/x86_64/os/\nenabled=1\ngpgcheck=1\n"
                "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-rockyofficial\n\n" for part in ("BaseOS", "AppStream", "PowerTools")).encode()
            continue
        path = folder / Path(entry).expanduser()
        found = sorted(path.glob("*.repo")) if path.is_dir() else [path]
        if not found:
            raise Problem(f"--repo {path}: this folder has no .repo file.")
        for place, one in enumerate(found):
            secrets[f"{number}-{place}.repo"], brought = with_files(contents(one, "--repo"), one, secrets)
            named |= brought
            read |= {one.resolve(), *brought}
        if path.is_dir():
            files |= {str(one.relative_to(path)): one for one in sorted(path.rglob("*"))
                      if one.is_file() and one.suffix != ".repo" and one.resolve() not in named}
    return secrets, files, read


def with_files(raw, path, secrets):
    """The .repo file, with the certificates and keys that it names among the secrets, and the paths of those on this machine.

    It names one by its path here or, as the other recipes of SPT need it, by its path below /run/site-repos."""
    lines = raw.decode("utf-8", "replace")
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(lines)
    except configparser.Error:  # Its message quotes the line, which can have a password.
        raise Problem(f"--repo {path}: this is no .repo file for dnf.") from None
    if not parser.sections():
        raise Problem(f"--repo {path}: no repository is in this file.")
    found, brought = {}, set()
    for section in parser.values():
        for key in ("sslcacert", "sslclientcert", "sslclientkey", "gpgkey"):
            value = section.get(key, "")
            for word in re.split(r"[\s,]+", value) if key == "gpgkey" else [value]:
                named = word.removeprefix("file://")
                here = path.parent / named.removeprefix(f"{SITE}/") if named.startswith(f"{SITE}/") else Path(named)
                if named.startswith("/") and named not in found and here.is_file():
                    found[named] = f"key{len(secrets)}"
                    secrets[found[named]] = contents(here, "--repo")
                    brought.add(here.resolve())
    if found:
        names = "|".join(re.escape(name) for name in found)
        lines = re.sub(rf"(=\s*|[\s,]|file://)({names})(?=[\s,]|$)", lambda match: f"{match[1]}{SECRETS}/{found[match[2]]}", lines)
    return lines.encode(), brought


def without_login(words):
    """An address can have a name and a password in it."""
    return re.sub(r"(\w://)[^/\s]+@", r"\1", words)


def full(name):
    return name if ":" in name.rpartition("/")[2] or "@" in name else f"{name}:latest"


def made_here(tag):
    """Whether an image may be replaced: there is none, or this command made it. What was built from such an image has another tag."""
    return spt_version.attempt("docker", "image", "inspect", tag) is None or (inspect(tag, "Labels") or {}).get(LABEL) == full(tag)


def recipe(choices, copies, base, user, listed, folder, read=None):
    """The Dockerfile, {name: bytes, or a path on this machine} for the build, and {name: bytes} that must not stay anywhere. `read` gets the files that the last ones come from."""
    files, secrets, lines, images = {}, {}, [], {}
    for source, _, from_image in copies:
        if from_image:
            images.setdefault(source, f"from{len(images)}")
    lines += [f"FROM {name} AS {stage}" for name, stage in images.items()]
    lines += [f"FROM {base}", "USER 0:0"]
    if choices.get("ca"):
        for number, name in enumerate(choices["ca"]):
            path = folder / Path(name).expanduser()
            files[f"certificates/spt-{number}-{re.sub(r'[^A-Za-z0-9._-]', '_', path.stem)}.pem"] = path
        lines += ["COPY certificates/ /etc/pki/ca-trust/source/anchors/", "RUN update-ca-trust"]
    if choices.get("dnf"):
        packages = []
        for name in choices["dnf"]:
            path = folder / Path(name).expanduser()
            if name.endswith(".rpm") and path.is_file():
                files[f"install/rpms/{path.name}"] = path
                name = f"/run/spt/rpms/{path.name}"
            packages.append(name)
        files |= {"install/packages": "".join(f"{name}\n" for name in packages).encode(), "install/install.sh": INSTALL.encode()}
        secrets, found, used = repositories(choices, folder)
        if read is not None:
            read |= used
        mounts = ["--mount=type=bind,source=install,target=/run/spt", "--mount=type=tmpfs,target=/run/site-dnf"]
        # Docker does not look at a secret to see whether a step has to run again. So the step names what the files say without a login.
        said = hashlib.sha256(b"".join(re.sub(rb"(?m)^\s*(user(name)?|(proxy_)?password|proxy_username)\s*=.*$", b"", without_login(
            value.decode("utf-8", "replace")).encode()) for name, value in secrets.items() if name.endswith(".repo"))).hexdigest()[:16]
        mounts += [f"--mount=type=secret,id={name},required=true,target={SECRETS}/{name}" for name in secrets]
        if found:
            files |= {f"repos/{name}": value for name, value in found.items()}
            mounts.append(f"--mount=type=bind,source=repos,target={SITE}")
        if choices.get("allow-unsigned"):
            files["install/allow-unsigned"] = b""
        lines.append("RUN " + " \\\n    ".join([*mounts, f"bash /run/spt/install.sh {listed} {said}"]))
    elif choices.get("repo"):
        raise Problem("--repo is only for packages, and there are none yet. Name some with --dnf.")
    for number, (source, place, from_image) in enumerate(copies):
        if from_image:
            lines.append(f"COPY --from={images[source]} {json.dumps([place, place])}")
        else:
            files[f"copy/{number}"] = source
            lines.append(f"COPY {json.dumps([f'copy/{number}', place])}")
    if copies:
        lines.append("RUN ldconfig")
    for entry in choices.get("env", []):
        name, _, value = entry.partition("=")
        # A $ stays, so that PATH=/opt/tools/bin:$PATH works as in any Dockerfile.
        value = value.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'ENV {name}="{value}"')
    lines += [f"LABEL {LABEL}={json.dumps(full(choices['tag']))}", f"USER {user or '0:0'}"]
    return "\n".join(lines) + "\n", files, secrets


def send(stream, dockerfile, files):
    """The build's inputs as a tar archive. So nothing is copied to another disk, and no .dockerignore leaves anything out."""
    def plain(item):
        item.uid = item.gid = 0
        item.uname = item.gname = ""
        # A library that only its owner can read here would be of no use to the user of the image.
        item.mode |= 0o555 if item.isdir() or item.mode & 0o100 else 0o444
        return item

    with tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT) as archive:
        for name, value in {"Dockerfile": dockerfile.encode(), **files}.items():
            if isinstance(value, bytes):
                item = tarfile.TarInfo(name)
                item.size, item.mode = len(value), 0o644
                archive.addfile(item, io.BytesIO(value))
            else:
                # The name itself can be a link. Those inside a folder stay links.
                archive.add(os.path.realpath(value), name, filter=plain)


# The build

def in_memory(value, cleanup):
    """A path at which docker can read this. It is never on a disk, so a command that is killed leaves no password behind."""
    number = os.memfd_create("spt-secret")
    cleanup.callback(os.close, number)
    while value:
        value = value[os.write(number, value):]
    return f"/proc/{os.getpid()}/fd/{number}"


def build(dockerfile, files, secrets, tag, fresh, packages):
    """Run docker build and say which step it is at. The whole output goes to a file, which stays only after a failure."""
    installing = "Installing one package and what it needs" if packages == 1 else f"Installing {packages} packages and what they need"
    names = {"RUN update-ca-trust": "Trusting your certificates", "RUN --mount": installing, "COPY": "Copying your files", "RUN ldconfig": "Listing the libraries for the loader"}
    live = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    steps, tail, shown = {}, {}, set()
    began = last = time.monotonic()
    ended = threading.Event()

    def alive():
        """A mirror can be silent for minutes, and that must not look like a command that hangs."""
        while not ended.wait(30):
            if time.monotonic() - last >= 30:
                say(f"  Still at it after {int(time.monotonic() - began)} seconds. The whole output so far is in {log.name}")

    log = tempfile.NamedTemporaryFile("w", prefix="spt-project-image-", suffix=".log", delete=False, encoding="utf-8")  # noqa: SIM115
    with log, tempfile.TemporaryFile() as archive, contextlib.ExitStack() as memory:
        command = ["docker", "build", "--progress=plain", *(["--no-cache"] if fresh else [])]
        for name, value in secrets.items():
            command += ["--secret", f"id={name},src={in_memory(value, memory)}"]
        command += ["--tag", tag, "-"]
        send(archive, dockerfile, files)
        archive.seek(0)
        with subprocess.Popen(command, stdin=archive, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                              env={**os.environ, "DOCKER_BUILDKIT": "1"}) as process:
            threading.Thread(target=alive, daemon=True).start()
            for line in map(without_login, process.stdout):
                log.write(line)
                log.flush()
                line = line.rstrip()
                step, words = STEP.match(line), LINE.match(line)
                if step:
                    steps[step[1]] = next((name for start, name in names.items() if step[2].startswith(start)), "")
                elif words:
                    tail.setdefault(words[1], []).append(words[2])
                    name = steps.get(words[1])
                    if name and name not in shown and words[2] != "CACHED":
                        shown.add(name)
                        say(f"\r\033[K{name} ..." if live else f"{name} ...")
                    if name and (live or time.monotonic() - last > 15) and re.search(r"\(\d+/\d+\)| \d+/\d+$", words[2]):
                        last, line = time.monotonic(), " ".join(words[2].split())
                        print(f"\r\033[K  {line[:70]}" if live else f"  {line[:100]}", end="" if live else "\n", flush=True)
        ended.set()
        if live:
            print("\r\033[K", end="", flush=True)
    if process.returncode:
        raise Problem(explain(Path(log.name).read_text(encoding="utf-8"), tail) + f"\n\nThe whole output is in {log.name}.")
    os.unlink(log.name)


def explain(output, tail):
    """What a failed build means for the person, with everything that is missing at once."""
    missing = sorted(set(re.findall(r"No match for argument: (\S+)", output)))
    if missing:
        return (f"No repository has {'this package' if len(missing) == 1 else 'these packages'}: {', '.join(missing)}\n"
                "Names can differ from those of Ubuntu: Rocky calls them NAME-devel, not libNAME-dev. You can also ask for the package that has a "
                "file, such as --dnf /usr/include/openssl/ssl.h. Some packages are only in EPEL: add its .repo file with another --repo.")
    failed = re.search(r"Failed to download metadata for repo '([^']+)'(.*)", output)
    if failed:
        why = ""
        if "Curl error (77)" in output:
            why = "\nThe .repo file names a certificate that is not on this machine. Correct its path, or give the certificate with --ca."
        elif re.search(r"Curl error \(60\)|SSL certificate problem|Curl error \(35\).*(?:rsa routines|certificate)", output):
            # 35: this machine trusts an authority of the same name with another key, such as one that was renewed.
            why = "\nThe certificate of this address is not trusted. Give your company's CA file of now with --ca."
        elif "Status code: 401" in output or "Status code: 403" in output:
            why = "\nThe server wants a login. Write username= and password= into a .repo file that only you can read, and give it with --repo."
        elif "Status code: 404" in output:
            why = ("\nThe address answers, but has no repository there. After --repo URL, SPT looks for BaseOS/x86_64/os/, AppStream/x86_64/os/ and "
                   "PowerTools/x86_64/os/ below it. If your mirror is arranged in another way, give its .repo file.")
        elif re.search(r"Curl error \((6|7|28)\)", output):
            why = "\nThe address does not answer from inside a container. Try it with curl on this machine first."
        else:
            why = f"\ndnf says: {failed[2].strip(' :') or 'no reason'}"
        address = re.search(r"for (https?://\S+)", output)
        return f"dnf could not read the repository {failed[1]}{f' at {address[1]}' if address else ''}.{why}"
    unsigned = sorted(set(re.findall(r"Package (\S+) is not signed", output)))
    if unsigned:
        return (f"No signature is on: {', '.join(unsigned)}\nIf these are your company's own packages and you trust that repository, "
                "add --allow-unsigned.")
    if "GPG check FAILED" in output or "Public key for" in output:
        return "dnf does not know the key that signed a package. Name the key in the .repo file, such as gpgkey=file:///path/on/this/machine."
    last = [line for line in max(tail.values(), key=lambda lines: any("ERROR" in line for line in lines)) if line.strip()] if tail else []
    return "The build of the image failed:\n  " + "\n  ".join(last[-12:] or output.splitlines()[-12:])


def inside(image, script, *arguments, user="0:0"):
    """What a bash or sh script prints in a new container of the image, without a network."""
    return run("docker", "run", "--rm", "--network", "none", "--user", user, "--entrypoint", "sh", image, "-c", script, "sh", *arguments)


def inspect(image, what):
    done = spt_version.attempt("docker", "image", "inspect", "--format", f"{{{{json .Config.{what}}}}}", image)
    return None if done is None else json.loads(done)


def present(image, option):
    if inspect(image, "Entrypoint") is None and spt_version.attempt("docker", "image", "inspect", image) is None:
        say(f"Getting {image} ...")
        if spt_version.attempt("docker", "pull", image) is None:
            raise Problem(f"{option}: there is no image {image} on this machine, and it could not be pulled.")


def find_base(name):
    """(the image to start from, its user, the name of its package list)."""
    names = [short for short, _ in BASES.values()]
    image = f"{REGISTRY}/spt-{name}:latest" if name in names else name
    if not IMAGE.fullmatch(image):
        raise Problem(f"--base {name}: this can't be the name of an image.")
    present(image, "--base")
    start = [Path(word).name for word in inspect(image, "Entrypoint") or []]
    found = next((known for program, known in BASES.items() if program in start), None)
    if not found:
        raise Problem(f"--base {image}: this is not one of SPT's images {', '.join(names)}, or made from one. To take libraries out of your "
                      f"own image, leave --base out and run: {SPT} project-image --compare {image}")
    return image, inspect(image, "User"), found[1]


def there(copies):
    """Say it before the build if an image does not have what is to be copied."""
    for source in dict.fromkeys(source for source, _, from_image in copies if from_image):
        present(source, "--copy")
        container = run("docker", "create", "--network", "none", source, "spt-never-started")
        try:
            for one, place, _ in copies:
                # docker cp also works for an image without a shell. Only the first bytes are read.
                if one == source:
                    with subprocess.Popen(["docker", "cp", "-L", f"{container}:{place}", "-"], stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL) as process:
                        begun = process.stdout.read(512)
                        process.kill()
                    if len(begun) < 512:
                        raise Problem(f"--copy {source}:{place}: the image has no {place}. To see where its libraries are: "
                                      f"{SPT} project-image --compare {source}")
        finally:
            spt_version.attempt("docker", "rm", container)


def findings(tag, base, copies):
    """What is wrong with the finished image, one line for each. A warning, because only the project knows what it uses."""
    problems, counts = [], (0, 0)
    versions = [dict(line.rsplit("\t", 1) for line in inside(which, "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n'").splitlines())
                for which in (base, tag)]
    for name in ("gcc", "gcc-toolset-16-gcc"):
        if versions[0].get(name) != versions[1].get(name):
            problems.append(f"Your packages replaced {name} {versions[0].get(name)} with {versions[1].get(name)}. Builds work, but AFL++'s compiler "
                            "works only with the exact GCC that it was made for. Before a fuzz build, rebuild SPT's image from the same repositories.")
    changed = sorted(name for name in versions[0].keys() & versions[1].keys() if versions[0][name] != versions[1][name])
    if spt_version.attempt("docker", "run", "--rm", "--network", "none", tag, "--help") is None:
        problems.append("SPT's own program does not start any more in this image. Something that you added replaced what it needs, such as "
                        "a library in /usr/lib64 or a variable.")
    if copies:
        user = inspect(tag, "User") or "0:0"
        listed = run("docker", "run", "--rm", "--network", "none", "--user", user, "--entrypoint", "bash", tag, "-c", CHECK, "bash",
                     *dict.fromkeys(place for _, place, _ in copies))
        rows = [line.split("\t") for line in listed.splitlines()]
        needs = {}
        for kind, name, value in rows:
            if kind == "count":
                counts = int(name), int(value)
            elif kind == "needs":
                needs.setdefault(value, []).append(name)
            else:
                problems.append({
                    "link": f"{name} is a link to {value}, which is not in the image. Copy that too.",
                    "unreadable": f"{name} can't be read by an ordinary user, so a build can't use it.",
                    "version": f"{name} needs {value}, which is newer than what Rocky Linux 8 has. It was made for a newer system and won't load here.",
                    "broken": f"{name} can't be loaded: {value}.",
                    "lto": f"{name} was made with -flto by {value or 'another compiler'}. Only that same compiler can link it.",
                }[kind])
        problems += [f"{', '.join(names)} need{'s' * (len(names) == 1)} {value}, which the image doesn't have. Add its package, such as --dnf '{value}()(64bit)', or copy it."
                     for value, names in sorted(needs.items())]
    return list(dict.fromkeys(problems)), counts, sorted(versions[1].keys() - versions[0].keys()), changed


# Looking at the image that a project has today

def place_of(path, owned=frozenset()):
    """The folder to copy for a file that belongs to no package. In a folder that a package owns too, it is the file itself."""
    parents = [str(parent) for parent in reversed(Path(path).parents)]
    if path.startswith(("/opt/", "/srv/", "/home/", "/root/", "/mnt/")):
        parents = parents[2:]
    for parent in parents:
        if parent in ("/usr/local/lib64", "/usr/local/lib", "/usr/local/include") or parent not in SYSTEM and parent not in owned:
            return parent
    return path


def compare(image, base, folder, options):
    """Print what the project's image has and SPT's lacks, and the command that adds it."""
    present(image, "--compare")
    say(f"Looking at {image} ...")
    rows = [line.split("\t", 1) for line in inside(image, LOOK).splitlines() if "\t" in line]
    ours = {}
    for kind, value in rows:
        ours.setdefault(kind, []).append(value)
    theirs = {name.split("\t", 1)[1] for name in inside(base, "rpm -qa --qf 'package\\t%{NAME}\\n'").splitlines()}
    system, glibc = ours.get("system", ["unknown"])[0], ours.get("glibc", [""])[0]
    say(f"\nIt is {system.strip() or 'an unknown system'} with glibc {glibc or 'unknown'}. SPT's image is Rocky Linux 8 with glibc 2.28.")
    if re.fullmatch(r"2\.\d+", glibc) and int(glibc[2:]) > 28:
        say("Libraries from a newer system often don't link or load in SPT's image. Take those that were made for Rocky or RHEL 8.", "33")
    chosen = ours.get("chosen") or ours.get("package", [])
    packages = sorted(set(chosen) - theirs - {"gpg-pubkey"})
    changed = ours.get("changed", [])
    owned = set(ours.get("owned", [])) | {"/etc/ld.so.conf.d"}
    places = {}
    for path in ours.get("loose", []) + changed:
        places.setdefault(path if path in changed else place_of(path, owned), []).append(path)
    say("\nPackages that SPT's image lacks" + ("" if "chosen" in ours else ", with what came along with them"), "1")
    say(f"  {' '.join(packages) or 'none'}" if "package" in ours else "  Its packages are not from Rocky or RHEL, so look for the names yourself.")
    say("\nLibraries and headers that belong to no package", "1")
    for place, paths in sorted(places.items()):
        kinds = [(sum(bool(re.search(ending, path)) for path in paths), name) for ending, name in ((r"\.a$", ".a"), (r"\.so[.0-9]*$", ".so"), (r"\.h(pp)?$", ".h"), (r"\.(cmake|pc)$", "for CMake or pkg-config"))]
        note = "  (a file of a package that somebody changed)" if place in changed else ""
        say(f"  {place}  {', '.join(f'{count} {name}' for count, name in kinds if count)}{note}".rstrip())
    if not places:
        say("  none")
    variables, others = [], []
    tools = [part for entry in inspect(image, "Env") or [] if entry.startswith("PATH=") for part in entry[5:].split(":")
             if any(f"{part}/".startswith(f"{place}/") for place in places)]
    if tools:
        variables.append(f"PATH={':'.join(tools)}:$PATH")
    for entry in inspect(image, "Env") or []:
        name, _, value = entry.partition("=")
        if name not in ("PATH", "HOME", "LANG", "LC_ALL", "container"):
            (variables if any(place in value for place in places) else others).append(entry if any(place in value for place in places) else name)
    if variables or others:
        say("\nVariables", "1")
        for entry in variables:
            say(f"  {entry}")
        if others:
            say(f"  Not in the command below, because they name none of these folders: {', '.join(others)}")
    words = [str(SPT), "project-image", *options]
    words += ["--dnf", *packages] if packages and "package" in ours else []
    for place in sorted(places):
        words += ["--copy", f"{image}:{place}"]
    for entry in variables:
        words += ["--env", entry]
    if len(words) == 2 + len(options):
        say("\nNothing is missing in SPT's image.")
        return
    say("\nThis adds what is listed here. Leave out what the build doesn't need, and add --repo with your own .repo file or mirror:", "1")
    line = ""
    tag = default_tag(folder)
    if not made_here(tag):
        tag = tag.replace("-build:", "-spt-build:")
    for word in words + ["--tag", tag]:
        line += (" \\\n        " if word.startswith("--") else " ") * bool(line) + shlex.quote(word)
    say(f"    {line}")


def default_tag(folder):
    return f"{re.sub(r'[^a-z0-9]+', '-', folder.name.lower()).strip('-') or 'project'}-build:latest"


def make(args, folder):
    path = folder / FILE
    if args.part and mark(path) != args.part:
        raise Problem(f"{path} changed after you said yes. Start again to see what is in it now.")
    before = load(path)
    given = {key: value for key in KEYS if (value := getattr(args, key.replace("-", "_")))}
    if before is None and not any(given.get(key) for key in LISTS):
        raise Problem(f"There is no {FILE} in {folder}, so say what to add, with --dnf or --copy. To see what the image of your project has "
                      f"and SPT's lacks: {SPT} project-image --compare IMAGE")
    choices = dict(before or {})
    for key in ("repo", "ca"):
        given[key] = [entry if "://" in entry else kept(entry, folder) for entry in given.get(key, [])]
    given["dnf"] = [kept(name, folder) if name.endswith(".rpm") and Path(name).expanduser().is_file() else name for name in given.get("dnf", [])]
    entries = []
    for entry in given.get("copy", []):
        source, place, from_image = split(entry, Path.cwd())
        entries.append(f"{source if from_image else kept(source, folder)}:{place}")
    given["copy"] = entries
    for key, value in given.items():
        if key in LISTS:
            choices[key] = list(dict.fromkeys([*choices.get(key, []), *value]))
        else:
            choices[key] = value
    # A later value of a variable, or another source for the same place, replaces the earlier one.
    choices["env"] = list({entry.partition("=")[0]: entry for entry in choices["env"]}.values()) if choices.get("env") else []
    choices["copy"] = list({entry.rpartition(":/")[2]: entry for entry in choices["copy"]}.values())
    usual = {"base": "native-rocky8", "tag": default_tag(folder)}
    choices = usual | choices
    copies = check(choices, folder)
    base, user, listed = find_base(choices["base"])
    dockerfile, files, secrets = recipe(choices, copies, base, user, listed, folder)
    if args.show:
        print(dockerfile, end="")
        return 0
    tag = choices["tag"]
    if full(tag) in {full(source) for source, _, from_image in copies if from_image} or not made_here(tag):
        raise Problem(f"--tag {tag}: you have or use an image of this name that spt project-image did not make here. It would lose its name. "
                      "Give the new image another one with --tag.")
    there(copies)
    say(f"Making {tag} from {base}")
    build(dockerfile, files, secrets, tag, args.fresh, len(choices.get("dnf", [])))
    problems, (static, shared), added, changed = findings(tag, base, copies)
    if not before or {key: value for key, value in choices.items() if value} != {key: value for key, value in (usual | before).items() if value}:
        spt_version.write(path, text(choices))
    say(f"\n{tag} is ready.", "32")
    if choices.get("dnf"):
        say(f"  Packages    {len(added)} new{f', {len(changed)} in another version: ' + ' '.join(changed) if changed else ''}")
    for entry in choices["copy"]:
        say(f"  Copied      {entry.rpartition(':/')[0]}  ->  /{entry.rpartition(':/')[2]}")
    if copies:
        say(f"  Libraries   {static} .a and {shared} .so")
    say(f"  Choices     {path}")
    run_guard.approve(run("docker", "image", "inspect", "--format", "{{.Id}}", tag).strip(), tag)   # Who started this said yes to the image, so agents may use it, if they may start jobs at all.
    args.made = {"image": tag, "base": base, "choices": str(path), "new_packages": len(added), "problems": problems}
    for problem in problems:
        say(f"\nLook at this: {problem}", "33")
    if args.part:
        return 0
    if listed == "native":
        say("\nBuild your project with it, in the folder of the project:\n"
            f'    docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD:$PWD" -w "$PWD" {tag} build -- ./build.sh')
    else:
        say(f"\nUse {tag} in your commands in place of {base}.")
    return 0


def main(argv=None):
    parser = answer.parser(argv, prog="spt project-image", description=__doc__, allow_abbrev=False, guide="docs/tasks/project-image.md",
                           calls=[("spt project-image --dnf libpng-devel", "An image that has this package too, for the project in this folder"),
                                  ("spt project-image", "Make it again from spt-image.toml, which the first call wrote"),
                                  ("spt project-image --compare our-build:latest", "What SPT's image lacks against one that you build in today")],
                           parts={"What to add": ["--dnf", "--copy", "--env", "--ca"], "Where packages come from": ["--repo", "--allow-unsigned", "--fresh"],
                                  "The image": ["--base", "--tag", "folder"], "Only look": ["--compare", "--show"], "For a program": ["--json"]},
                           meant={"--package": "--dnf", "--packages": "--dnf", "--install": "--dnf", "--yum": "--dnf", "--image": "--base", "--from": "--base", "--name": "--tag"},
                           then="spt run build takes the new image by itself.")
    parser.add_argument("folder", nargs="?", type=Path, default=Path("."), help=f"the folder of the project, where {FILE} is (default: this one)")
    parser.add_argument("--base", metavar="IMAGE", help="SPT's image to start from: native-rocky8 (the default), qa-native, qa-protocol, or the "
                                                        "name that one of them has in your registry")
    parser.add_argument("--repo", action="append", metavar="FILE", help="your .repo file, a folder with some, or the address of a Rocky 8 mirror. "
                                                                        "dnf then uses only these, not the public mirrors")
    parser.add_argument("--ca", action="append", metavar="FILE", help="a certificate of your company that the image has to trust")
    parser.add_argument("--dnf", nargs="+", action="extend", metavar="PACKAGE", help="packages to install, or .rpm files")
    parser.add_argument("--copy", action="append", metavar="FROM:PATH",
                        help="libraries, headers or other files. our-build:latest:/opt/vendor takes that folder out of an image, to the same place. "
                             "./vendor:/opt/vendor takes a folder of this machine")
    parser.add_argument("--env", action="append", metavar="NAME=VALUE", help="a variable that your build reads")
    parser.add_argument("--tag", metavar="NAME", help="the name of the new image (default: FOLDER-build:latest)")
    parser.add_argument("--allow-unsigned", action="store_true", help="follow gpgcheck=0 in your .repo file. Otherwise every package needs a signature")
    parser.add_argument("--fresh", action="store_true", help="install the packages again, to get the newest ones")
    parser.add_argument("--compare", metavar="IMAGE", help="only look at an image that you build in today, and print what SPT's image lacks")
    parser.add_argument("--show", action="store_true", help="only print the Dockerfile")
    parser.add_argument("--json", action="store_true", help="answer for a program, on standard output, and everything else on standard error")
    parser.add_argument("--part", metavar="MARK", help=argparse.SUPPRESS)   # `spt run` goes on with the build itself. A person said yes to the file with this mark.
    args = parser.parse_args(argv)
    args.made = {}
    if not args.json:
        return work(args)
    with contextlib.redirect_stdout(sys.stderr):
        code = work(args)
    print(json.dumps(answer.failed(FORM, "STOPPED" if code == 130 else "NOT_POSSIBLE", args.why) if code else answer.found(FORM, args.made)))
    return code


def work(args):
    try:
        folder = args.folder.expanduser().resolve()
        if not folder.is_dir():
            raise Problem(f"There is no folder {folder}. Packages go after --dnf.")
        if spt_version.attempt("docker", "info") is None:
            raise Problem("Docker does not answer. Start it, or ask for access to it.")
        if args.json and (args.compare or args.show):
            raise Problem("--json goes only with making an image, not with --compare or --show.")
        if args.compare:
            compare(args.compare, find_base(args.base or "native-rocky8")[0], folder, ["--base", args.base] if args.base else [])
            return 0
        return make(args, folder)
    except KeyboardInterrupt:
        args.why = "Stopped. No new image was made."
        print(f"\n{args.why}", file=sys.stderr)
        return 130
    except spt_version.FAILURES as exc:
        args.why = str(exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
