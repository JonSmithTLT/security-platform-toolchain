"""What stops a job of `spt run` although SPT can remove it: each with its repair, or with who can do it and how.

A repair that loses nothing is done without a question. One that changes files of a person or needs internet asks them, and a
program that started the job gets the line to show to its person. A repair counts only if what it was for works afterwards.
"""

import configparser
import contextlib
import os
import pwd
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "mcp-servers")]
import first_run  # noqa: E402
import project_image  # noqa: E402
import run_guard  # noqa: E402
import run_record as records  # noqa: E402
import spt_folder  # noqa: E402
import spt_version  # noqa: E402
import testing_pack  # noqa: E402
from run_record import Problem  # noqa: E402

SPT = ROOT / "scripts/spt"
OTHERS = 10   # How many other images are searched for a library, the newest first.
NAMED = 5     # files that a line for a person names


def enforcing():
    with contextlib.suppress(OSError):
        return Path("/sys/fs/selinux/enforce").read_text(encoding="ascii").strip() == "1"
    return False


def bind(source, target, write=False):
    """A mount of a folder or file, whose name can have a colon or a comma."""
    source, target = (str(one).replace('"', '""') for one in (source, target))
    return ["--mount", f'type=bind,"source={source}","target={target}"{"" if write else ",readonly"}']


def sure(job, question):
    """True or False from a person, and None if nobody is there."""
    said = job.pick(question, ["Yes", "No"])
    return None if said is None else said == "Yes"


def shown(command, job, **options):
    """Run a program of SPT, and show what it prints beside the other lines of the job."""
    done = subprocess.run([str(part) for part in command], stdin=subprocess.DEVNULL, stdout=sys.stderr, **options)
    return done.returncode == 0


# Who starts it

def leave_root():
    """With sudo, go on as the person who typed it: files of root would stop their next job. Root itself stays root."""
    if os.geteuid() or not os.environ.get("SUDO_UID", "").isdecimal() or os.environ["SUDO_UID"] == "0":
        return
    try:
        person = pwd.getpwuid(int(os.environ["SUDO_UID"]))
    except KeyError:
        return
    env = {**{name: value for name, value in os.environ.items() if not name.startswith("SUDO_")}, "HOME": person.pw_dir, "USER": person.pw_name, "LOGNAME": person.pw_name}
    who = {"user": person.pw_uid, "group": person.pw_gid, "extra_groups": os.getgrouplist(person.pw_name, person.pw_gid)}
    if "permission denied" in subprocess.run(["docker", "info"], capture_output=True, text=True, env=env, **who).stderr.lower():
        raise Problem("NO_DOCKER", f"With sudo, the results would belong to root and stop your next job. {person.pw_name} may not use Docker yet. You or your administrator can allow it:\n"
                                   f"    sudo usermod -aG docker {person.pw_name}\nThen sign out and in again, and start this without sudo.")
    os.setgroups(who["extra_groups"])
    os.setgid(person.pw_gid)
    os.setuid(person.pw_uid)
    os.environ.clear()
    os.environ.update(env)
    print(f"  Going on as {person.pw_name}, so that the results belong to you", file=sys.stderr)


# Folders and files

def owned_by_root(folder, need=os.W_OK):
    """What root owns in a folder and this user can't write, or can't read if that is what it needs, such as after a container that ran as root."""
    found = []
    if not os.getuid():
        return found

    def look(path):
        with contextlib.suppress(OSError):
            about = os.lstat(path)
            if about.st_uid == 0 and not stat.S_ISLNK(about.st_mode) and not os.access(path, need | (os.X_OK if stat.S_ISDIR(about.st_mode) else 0)):
                found.append(path)
    look(str(folder))
    for place, folders, files in os.walk(folder):
        for name in (*folders, *files):
            look(os.path.join(place, name))
    return found


def own_image(of):
    """The ID of an image of SPT. One of a project could do anything with the rights of root."""
    ours = [f"{project_image.REGISTRY}/spt-{name}:latest" for name in testing_pack.IMAGES]
    if (of or {}).get("name") in ours:
        return of["id"]
    return next((found for name in sorted(ours, key=lambda name: "native-rocky8" not in name) if (found := spt_version.attempt("docker", "image", "inspect", "--format", "{{.Id}}", name))), None)


def of_root(found, folder):
    return f"{found[0]} belongs to root" if len(found) == 1 else f"{len(found):,} files and folders in {folder} belong to root, such as {os.path.relpath(found[0], folder)}"


# Root gives away what stands on its input, and what root owns in those folders. Not all of root in the project: a program that runs as root would lose that right.
GIVE = 'exec find "$@" -xdev -uid 0 -exec chown -h "$0" {} +'


def give_back(job, folder, of, need=os.W_OK):
    """Let a person have the files in their folder that belong to root. Gives back those that are still root's."""
    if not (found := owned_by_root(folder, need)) or not (with_image := own_image(of)):
        return found
    them, folders = ("it", "it") if len(found) == 1 else ("them", "the folders")
    why = "that can stop the job" if need == os.W_OK else f"you can't read {them}"
    # Nobody sees what is in a closed folder before it is theirs.
    if sure(job, f"{of_root(found, folder)}, and {why}. Give {them} to you{f', with what is in {folders}' if any(map(os.path.isdir, found)) else ''}?"):
        inside = b"\0".join(os.fsencode(os.path.join("/folder", os.path.relpath(one, folder))) for one in topmost(found))
        # Without DAC_READ_SEARCH, root can't look into the folders that are closed for everybody but this user.
        subprocess.run(["docker", "run", "--rm", "-i", "--pull=never", "--network", "none", "--user", "0:0", "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_READ_SEARCH", "--security-opt=no-new-privileges",
                        *(["--security-opt=label=disable"] if enforcing() else []), *bind(folder, "/folder", write=True), "--entrypoint", "xargs", with_image,
                        "-0", "-r", "sh", "-c", GIVE, f"{os.getuid()}:{os.getgid()}"], input=inside, capture_output=True)
        found = owned_by_root(folder, need)
        if not found:
            job.say("They belong to you now" if them == "them" else "It belongs to you now")
    return found


def topmost(found):
    """These files and folders without those that lie in one of the folders. Each folder stands before what is in it."""
    seen, tops = set(), []
    for one in found:
        if os.path.dirname(one) not in seen:
            tops.append(one)
        seen.add(one)
    return tops


def to_own(*folders, below=()):
    """The line that lets root give folders or files to this user, with what root owns in them, or only the folders `below`, which root makes."""
    who = f"{os.getuid()}:{os.getgid()}"
    if below:
        return f"sudo install -d -o {os.getuid()} -g {os.getgid()} {shlex.join(map(str, below))}"
    return f"sudo chown -R --from=root {who} {shlex.join(map(str, folders))}"


def owner(folder):
    number = folder.stat().st_uid
    try:
        return pwd.getpwuid(number).pw_name
    except KeyError:
        return f"user {number}"


def results(job, of):
    """Make sure that this user can write where SPT keeps its results. A line for an administrator names only SPT's own folders."""
    place, other = records.results(), f"To keep them in another folder: {SPT} init --work FOLDER"
    with contextlib.suppress(OSError):
        place.mkdir(parents=True, exist_ok=True)
    if not place.is_dir():
        above = first_run.existing(place)
        if not above.is_dir():
            raise Problem("RESULTS_CLOSED", f"{above} is no folder, so SPT can't keep the results in {place}. {other}")
        if os.statvfs(above).f_flag & os.ST_RDONLY:
            raise Problem("RESULTS_CLOSED", f"{above} is on a drive that can only be read now, so nothing can be kept there. Connect it again so that you can write. {other}")
        missing_ones = [one for one in (*reversed(place.parents), place) if one != above and one.is_relative_to(above)]
        raise Problem("RESULTS_CLOSED", f"SPT keeps the results in {place}, and you may not make that folder. This line makes it for you:\n    {to_own(below=missing_ones)}\n{other}")
    for folder in (place, place / records.place_of(job.project)):
        if not folder.is_dir() or os.access(folder, os.W_OK | os.X_OK):
            continue
        number = folder.stat().st_uid
        if os.statvfs(folder).f_flag & os.ST_RDONLY:
            raise Problem("RESULTS_CLOSED", f"{folder} is on a drive that can only be read now, so nothing can be kept there. Connect it again so that you can write. {other}")
        if number == os.getuid():
            if sure(job, f"{folder} is yours, but closed for writing, and SPT keeps the results there. Open it?"):
                folder.chmod(folder.stat().st_mode | 0o700)
                continue
            raise Problem("RESULTS_CLOSED", f"{folder} is yours, but closed for writing, and SPT keeps the results there. This opens it:\n    chmod u+rwx {shlex.quote(str(folder))}\n{other}")
        if number:
            raise Problem("RESULTS_CLOSED", f"{folder}, where SPT keeps the results, belongs to {owner(folder)}, and you may not write there. Ask {owner(folder)} for access. {other}")
        if (folder.is_relative_to(Path.home()) or folder.is_relative_to(spt_folder.current())) and not give_back(job, folder, of):
            continue
        # The folder can be one that a person chose for more than SPT, so only it changes hands, and not what is in it.
        line = to_own(folder) if folder != place else f"sudo chown {os.getuid()}:{os.getgid()} {shlex.quote(str(folder))}"
        raise Problem("RESULTS_CLOSED", f"{folder}, where SPT keeps the results, belongs to root, and you may not write there. This line gives it to you:\n    {line}\n{other}")


def project(job, of, need=os.W_OK):
    """Files of root in the project can stop a build that writes there, and a scan or a copy has not all of it if they can't be read."""
    mine = job.project.stat().st_uid == os.getuid()
    left = give_back(job, job.project, of, need) if mine or job.project.is_relative_to(Path.home()) else owned_by_root(job.project, need)
    if left:
        tops = topmost(left)
        line = f"this gives {'it' if len(left) == 1 else 'them'} to you: {to_own(*tops)}" if len(tops) <= NAMED else f"this gives you all that root owns there: {to_own(job.project)}"
        who = line if mine else f"ask {owner(job.project)}, who owns the folder"
        when = "If the build can't write there" if need == os.W_OK else f"You can't read {'it. If it matters' if len(left) == 1 else 'them. If they matter'} here"
        job.lacks("FILES_OF_ROOT", f"{of_root(left, job.project)}. {when}, {who}", count=len(left), at=left[:50])


def closed(mounts, said):
    """The folder that Docker refused to open, or None if its words are about something else."""
    folders = [Path(part.removeprefix('type=bind,"source=').partition('","target=')[0].replace('""', '"')) for part in mounts if str(part).startswith("type=bind")]
    if not re.search(r"bind source path|permission denied|invalid mount|error while creating mount|not shared|stale", said, re.IGNORECASE):
        return None
    return next((one for one in sorted(folders, key=lambda one: -len(str(one))) if str(one) in said), None)


def why_closed(folder):
    """What it means that Docker can't open a folder, with who can change it."""
    kind, home = first_run.filesystem(folder), spt_folder.current()
    other = f"To keep SPT's folder on a disk of this machine: {SPT} init --work {next(iter(first_run.local_places()), 'FOLDER')}" if folder.is_relative_to(home) else f"Or copy {folder.name} to a disk of this machine."
    if kind.startswith("fuse"):
        return f"Docker opens folders as root, and {folder} is on a drive ({kind}) that lets in only you. The option allow_other of that drive lets root in. {other}"
    if kind.startswith((*first_run.SHARES, "autofs")):
        ways = [str(one) for one in (folder, *folder.parents) if one.is_dir() and not one.stat().st_mode & 0o001] or [str(folder)]
        return (f"Docker opens folders as root, and the network drive of {folder} ({kind}) gives root no access. Root gets in if everybody may pass through {'these folders' if len(ways) > 1 else 'this folder'}:\n"
                f"    chmod o+x {shlex.join(ways)}\n{other}")
    return f"Docker can't open {folder}. Docker Desktop shares only the folders that its settings name, and a Docker that came as a snap only those in your home folder."


def refused(folders, of=None):
    """The one of these folders that Docker can't open, or None. A network drive can keep root out, so a container that does nothing tries those that are on one."""
    mounts = [part for number, one in enumerate(folders) if os.path.exists(one) and first_run.on_share(one) for part in bind(one, f"/{number}")]
    if not mounts or not (with_image := own_image(of)):
        return None
    done = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", *(["--security-opt=label=disable"] if enforcing() else []), *mounts, "--entrypoint", "true", with_image], capture_output=True, text=True)
    return closed(mounts, done.stderr) if done.returncode else None   # What else can be wrong, the job itself says.


def reach(job, of):
    """Say before a job that Docker can't open the project or SPT's folder. That one can go elsewhere, if a person wants it."""
    mask = os.umask(0o077)
    os.umask(mask)   # There is no other way to read it.
    while not job.reached:
        home = inside = spt_folder.current()
        with contextlib.suppress(OSError):
            first_run.make(home)
            if first_run.on_share(home):
                # There root can be nobody, and has to get through each folder above those that a job opens. So the new ones in SPT's folder let everybody pass, until
                # the job ends. Who gets as far as SPT's folder is up to the person, and no file is more open than before.
                os.umask(mask & ~0o001)
                inside = records.results() / records.place_of(job.project)
                first_run.make(inside)
        inside = inside if inside.is_dir() else home
        # A job opens more in these two, which takes another right than to open them. So something in each is tried too: the history of the project, and an earlier run.
        past = next((one for one in inside.glob("*-[1-9]*") if records.FOLDER.fullmatch(one.name)), inside)
        tried = {job.project: job.project, job.project / ".git": job.project, past: inside, inside: inside}
        folder = tried.get(refused([*tried], of))
        job.reached = folder is None
        if folder == job.project:
            first_run.unmake()
            raise Problem("PROJECT_CLOSED", why_closed(folder))
        if folder:
            # With a run in it that could work there, or servers that read it, more than the next job depends on where it is.
            used = first_run.server_settings() or any(not run.problem and (run.data["ended"] or {}).get("how") in ("finished", "stopped") for run in records.every())
            if not used and sure(job, f"Docker can't open SPT's folder, {home}, which is on a network drive ({first_run.filesystem(home.parent)}). Choose another place for it now?"):
                first_run.unmake()
                os.umask(mask)
                # Standard output can go into a file, and then the questions have to stay on the screen.
                with contextlib.suppress(first_run.Stopped), contextlib.redirect_stdout(sys.stderr):
                    first_run.another_folder()
                    continue
            raise Problem("RESULTS_CLOSED", why_closed(folder))   # The new folders stay: its line names them.


# Images

def pack():
    """The folder of the setup's pack, or None. An agent could have changed what is in the folder of its projects, and this starts on this machine, outside of a container."""
    with contextlib.suppress(ValueError):
        place = Path(first_run.recall().get("pack") or "/nowhere")
        if (place / "spt-pack.sh").is_file() and not (run_guard.strict() and place.resolve().is_relative_to(run_guard.guard.folder)):
            return place
    return None


def image(job, name):
    """Bring an image of SPT that is not here: from the pack of the setup without a question, or built, if a person wants that."""
    short = name.rpartition("/spt-")[2].partition(":")[0]
    if short not in testing_pack.IMAGES:
        return False
    with contextlib.suppress(first_run.Problem, OSError, ValueError):
        if (place := pack()) and short in first_run.pack_images(place):
            job.say(f"Loading the image {short} from your pack in {place}. This takes about a minute")
            return shown(["bash", place / "spt-pack.sh", "check", "--once"], job) and shown(["bash", place / "spt-pack.sh", "load", short], job)
    if (ROOT / "Makefile").is_file() and sure(job, f"The image {short} is not here. Build it now? That needs internet, and takes from some minutes to an hour."):
        try:
            first_run.build_image(short)
            return True
        except (first_run.Problem, testing_pack.Problem) as problem:
            raise Problem("NO_IMAGE", f"The image {short} could not be built. {problem}") from None
    return False


def chosen(project):
    """(the mark of the project's file, what it has SPT take from outside of the project). Whoever wrote the project wrote this file too."""
    try:
        return described(project)
    except spt_version.Problem as problem:
        raise Problem("BAD_PROJECT_IMAGE", str(problem)) from None


def described(project):
    path = project / project_image.FILE
    if path.is_symlink():
        raise Problem("BAD_PROJECT_IMAGE", f"{path} is a link, and SPT changes only files of the project. Put the file itself there.")
    mark, choices = project_image.mark(path), project_image.load(path) or {}
    outside = [] if (base := choices.get("base") or "native-rocky8") in [short for short, _ in project_image.BASES.values()] else [f"the image {base} to start from"]
    outside += [f"packages from {project_image.without_login(entry)}" for entry in choices.get("repo", []) if "://" in entry]
    outside += [f"the package {project_image.without_login(name)}" for name in choices.get("dnf", []) if "://" in name]
    # What the build would get, so that nothing else can differ from what is said here. The sources of packages count as soon as there is one.
    full = {"tag": project_image.default_tag(project), **choices, "dnf": choices.get("dnf") or ["bash"]}
    copies, read = project_image.check(full, project), set()
    _, files, secrets = project_image.recipe(full, copies, "base", None, "native", project, read)
    for name, lines in secrets.items():
        if re.fullmatch(r"\d+-\d+\.repo", name):
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            parser.read_string(lines.decode("utf-8", "replace"))
            outside += [f"packages from {project_image.without_login(one)}" for part in parser.values() for key in ("baseurl", "mirrorlist", "metalink") for one in re.split(r"[\s,]+", part.get(key, "")) if one]
            outside += [f"the key {project_image.without_login(one)}" for part in parser.values() for one in re.split(r"[\s,]+", part.get("gpgkey", "")) if re.match(r"(?:https?|ftp):", one)]
    outside += [f"{place} of the image {source}" for source, place, from_image in copies if from_image]
    real = {os.path.realpath(one) for one in [*read, *(one for one in files.values() if not isinstance(one, bytes))]}
    outside += [f"a copy of {one}" for one in sorted(real) if not Path(one).is_relative_to(project.resolve())]
    if choices.get("allow-unsigned"):
        outside.append("packages without a signature")
    return mark, list(dict.fromkeys(outside))


def with_these(outside):
    return f" {project_image.FILE} of the project has it take from outside of the project: {'; '.join(outside)}." if outside else ""


def project_image_of(job, name):
    """Make the project's own image, which its file describes, if a person wants that."""
    mark, outside = chosen(job.project)
    if sure(job, f"The image of this project, {name}, is not here.{with_these(outside)} Make it now from {project_image.FILE}? That needs your package source or internet, and takes some minutes."):
        if add(job, [], mark):
            return True
        raise Problem("NO_PROJECT_IMAGE", "The image of the project could not be made. The lines above say why.")
    return False


# Vulnerability data

def packed_data():
    """The pack of the setup, if it has the data of known vulnerabilities and nobody has unpacked that yet."""
    place, packed = pack(), Path(testing_pack.DATA)
    if not place or spt_folder.part(spt_folder.current(), "vulnerability-data").exists() or not any((place / packed).parent.glob(f"{packed.name}.tar.gz*")):
        return None
    return place


def data(job, part, of):
    """Get the data of a scan. Gives back whether it may be here now."""
    home, place = spt_folder.current(), packed_data()
    unpacked = spt_folder.part(home, "vulnerability-data")
    raw = unpacked / "grype-db/grype-db-manifest.json"
    if not (raw.is_file() if part == "packages" else (unpacked / "osv").is_dir()):
        # The data quotes exploit code, which can set off the virus scanner of a machine. So a person decides.
        if not place or not sure(job, f"The data of known vulnerabilities is not unpacked. Unpack it from {place}? It takes some minutes and several GB, and can set off antivirus programs."):
            return False
        if not (shown(["bash", place / "spt-pack.sh", "check", "--once"], job) and shown(["bash", place / "spt-pack.sh", "unpack", home, testing_pack.DATA], job)):
            return False
    if part == "packages" and raw.is_file():
        target = home / "grype-db"
        target.mkdir(exist_ok=True)
        job.say("Preparing the data of known vulnerabilities, once. This takes about a minute and 4 GB")
        return job.step("Importing the vulnerability data", of, ["import-grype-db", "/in"], mounts=[bind(raw.parent, "/in"), bind(target, "/grype-db", write=True)], init=False) == 0
    return part != "packages"


# Memory for Ghidra

def more_memory(said, settings):
    """A larger heap in MiB after Ghidra ran out of its own, or None if this machine has no more or a person chose the size."""
    had = re.search(r"ran out of its (\d+) MiB", said or "")
    if not had or "heap-mb" in (settings or {}):
        return None
    more = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") * 3 // 4 >> 20
    return more if more > int(had[1]) * 1.2 else None


# What a build lacks

NAME = r"[\w][\w.+/-]*"
# What the tools print when something is missing: (pattern, kind).
SIGNS = [(re.compile(pattern, re.MULTILINE), kind) for pattern, kind in (
    (rf"fatal error: ({NAME}): No such file or directory", "header"),
    (rf"fatal error: '({NAME})' file not found", "header"),
    (rf": line \d+: ({NAME}): command not found", "program"),
    (rf"(?:^|[ /])(?:ba|da)?sh: (?:line )?\d+: ({NAME}): (?:command )?not found", "program"),
    (rf"(?:^|[ /])(?:ba)?sh: ({NAME}): command not found", "program"),
    (rf"^make(?:\[\d+\])?: ({NAME}): (?:Command not found|No such file or directory)", "program"),
    (rf"^(?:/usr/bin/)?env: ['‘]({NAME})['’]: No such file or directory", "program"),
    (rf"cannot find -l({NAME})", "library"),
    (rf"^(?:--)?\s*(?:No package|Package) '({NAME})'(?:, required by '[^']*',)? (?:not )?found", "pkgconfig"),
    (rf"^Package ({NAME}) was not found in the pkg-config search path", "pkgconfig"),
    (rf"^  Could NOT find ({NAME})", "cmake"),
    (rf"Could not find a package configuration file provided by \"({NAME})\"", "cmake"),
    (rf"^  Could not find \S+ using the following names: ({NAME})", "either"),
    (r"(?:error:|cannot find) (/[^\s:'\"]+\.(?:a|o|so[.\d]*|h|hpp))(?:: No such file| *$)", "file"),
    (r"^ninja: error: '(/[^']+)', needed by .* missing", "file"),
    (r"^make(?:\[\d+\])?: \*\*\* No rule to make target ['`](/[^']+)', needed by", "file"),
    (rf"error while loading shared libraries: ({NAME}): cannot open", "loaded"))]
# CMake has its own search for these, and their packages say nothing of CMake.
MODULES = {"ZLIB": "zlib-devel", "OpenSSL": "openssl-devel", "CURL": "libcurl-devel", "BZip2": "bzip2-devel", "LibLZMA": "xz-devel", "EXPAT": "expat-devel", "LibXml2": "libxml2-devel",
           "PNG": "libpng-devel", "JPEG": "libjpeg-turbo-devel", "SQLite3": "sqlite-devel", "Curses": "ncurses-devel", "FLEX": "flex", "BISON": "bison", "Doxygen": "doxygen", "Boost": "boost-devel",
           "PkgConfig": "pkgconf-pkg-config", "Perl": "perl-interpreter", "GnuTLS": "gnutls-devel", "LibArchive": "libarchive-devel", "Protobuf": "protobuf-devel", "Git": "git-core", "SWIG": "swig", "ICU": "libicu-devel"}


def missing(text, project):
    """What a build lacks, by what it printed: [(kind, name)]. A header that the project has itself is a wrong path and no missing one."""
    found = []
    for pattern, kind in SIGNS:
        found += [(match.start(), kind, match[1]) for match in pattern.finditer(text)]
    rows = dict.fromkeys((kind, name) for _, kind, name in sorted(found))
    have = None
    for kind, name in list(rows):
        if name.endswith("-NOTFOUND") or not name.isprintable():
            del rows[kind, name]   # CMake's word for a library that it did not find and told of before.
        elif kind == "header":
            if have is None:
                have = [f"/{os.path.relpath(os.path.join(place, file), project)}" for place, _, files in os.walk(project) for file in files]
            if any(path.endswith(f"/{name}") for path in have):
                del rows[kind, name]
        elif kind == "file" and Path(name).is_relative_to(project):
            del rows[kind, name]   # The build itself should have made it.
        elif kind in ("program", "either") and "/" in name:
            del rows[kind, name]   # Such as ./generate, which the project makes or has.
    return list(rows)


def words(kind, name):
    return {"header": f"the header {name}", "program": f"the program {name}", "library": f"the library {name}", "loaded": f"the library {name}", "pkgconfig": f"the library {name}",
            "cmake": f"{name}", "either": f"{name}", "file": name}[kind]


def packages(kind, name, static=False):
    """What to ask dnf for, the likeliest first. It takes the path of a file for the package that has it. A `static` program needs the .a of a library."""
    found = {"header": [f"/usr/include/{name}", f"/usr/include/*/{name}"], "program": [f"/usr/bin/{name}", f"/usr/sbin/{name}"],
            "library": [f"/usr/lib64/lib{name}.so", f"/usr/lib64/lib{name}.a"], "loaded": [f"{name}()(64bit)"], "pkgconfig": [f"pkgconfig({name})"],
            "cmake": [MODULES[name]] if name in MODULES else [f"cmake({name})", f"cmake({name.lower()})"], "either": [f"/usr/lib64/lib{name}.so", f"/usr/bin/{name}"], "file": [name]}[kind]
    return found[::-1] if static and kind == "library" else found


def files(kind, name):
    """How a file ends that has it, in another image."""
    library = (f"/lib{name}.a", f"/lib{name}.so")
    return {"header": (f"/{name}",), "program": (f"/bin/{name}",), "library": library, "loaded": (f"/{name}",), "pkgconfig": (f"/{name}.pc",),
            "cmake": (f"/{name}Config.cmake", f"/{name.lower()}-config.cmake"), "either": (*library, f"/bin/{name}"), "file": (name,)}[kind]


def line_for(job, options):
    return f"cd {shlex.quote(str(job.project))} && {shlex.join([str(SPT), 'project-image', *options])}"


def add(job, options, mark):
    """Make the image of the project with these added, if its file is still the one with this mark. The first image before all repairs stays, under a name of its own."""
    choices = project_image.load(job.project / project_image.FILE) or {}
    name = project_image.full(choices.get("tag") or project_image.default_tag(job.project))
    before = spt_version.attempt("docker", "image", "inspect", "--format", "{{.Id}}", name)
    kept = f"{name.rpartition(':')[0]}:before-{before.strip()[7:19]}" if before else None
    if kept:
        subprocess.run(["docker", "tag", before.strip(), kept], check=True, capture_output=True)
    made = shown([sys.executable, "-I", "-B", ROOT / "scripts/project_image.py", "--part", mark, *options], job, cwd=job.project)
    after = spt_version.attempt("docker", "image", "inspect", "--format", "{{.Id}}", name)
    if kept and before == after:
        subprocess.run(["docker", "rmi", "--no-prune", kept], capture_output=True)   # Only the second name of the same image.
    elif kept:
        job.say(f"The earlier image is still here, as {kept}")
    return made


def other_images():
    """The images of a person, without SPT's and those that are made from them, the newest first."""
    done = subprocess.run(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], capture_output=True, text=True)
    named = [name for name in done.stdout.split() if "<none>" not in name and "/spt-" not in name]
    return [name for name in named if project_image.LABEL not in (project_image.inspect(name, "Labels") or {})][:OTHERS]


def in_images(job, kind, name):
    """[(image, folder or file to copy, variables)] of the images here that have it outside of their packages."""
    found = []
    for other in other_images():
        if other not in job.looked:
            job.say(f"Looking into the image {other}")
            job.looked[other] = []   # Such as one without a shell.
            with contextlib.suppress(*spt_version.FAILURES):
                job.looked[other] = [line.split("\t", 1) for line in project_image.inside(other, project_image.LOOK).splitlines() if "\t" in line]
        rows = job.looked[other]
        owned = {value for key, value in rows if key == "owned"} | {"/etc/ld.so.conf.d"}
        # Without rpm nobody knows what belongs to the system there, and a library of another system does not fit.
        foreign = not any(key == "package" for key, _ in rows)
        path = next((value for key, value in rows if key == "loose" and value.isprintable() and value.endswith(files(kind, name)) and not (foreign and re.match(r"/(?:usr/)?(?:local/)?(?:include|s?bin|lib(?:32|64|exec)?)/", value))), None)
        if path:
            place = project_image.place_of(path, owned)
            found.append((other, place, [entry for entry in project_image.inspect(other, "Env") or [] if place in entry.partition("=")[2] and not entry.startswith("PATH=")]))
    return found


def can_add(project):
    """Whether the image of the project is one for builds, so that it can get more."""
    try:
        return ((project_image.load(project / project_image.FILE) or {}).get("base") or "native-rocky8").rpartition("/")[2].startswith(("native-rocky8", "spt-native-rocky8"))
    except spt_version.Problem:
        return False


def complete(job):
    """After a build that failed: add what it lacks to the image of the project. True: try the build again. `job.tried` has the ways that were tried for each part."""
    if not job.log or not can_add(job.project):
        return False
    try:
        text = records.end_of(job.log, 400_000)
    except OSError:
        return False
    static, ways = re.search(r"(?<!\S)-static(?!\S)", text), {}
    for kind, name in missing(text, job.project):
        done = job.tried.setdefault((kind, name), {})
        ways[kind, name] = [way for way in (["--dnf", spec] for spec in packages(kind, name, static)) if tuple(way) not in done]
    if not ways:
        return False
    for one in [one for one in ways if not ways[one]]:
        worked = [way[1] for way, made in job.tried[one].items() if made]
        job.lacks("MISSING_IN_IMAGE", f"SPT added {' and '.join(worked)} to the image, and the build still does not find {words(*one)}. Maybe it looks in another place or for another version." if worked else
                  f"SPT could not add {words(*one)}: the lines above say why. With another package source: {line_for(job, ['--repo', 'FILE_OR_ADDRESS', *list(job.tried[one])[0]])}", at=[one[1]])
        del ways[one]
    if not ways:
        return False
    it, what = "it" if len(ways) == 1 else "them", ", ".join(words(*one) for one in list(ways)[:5]) + (f" and {len(ways) - 5} more" if len(ways) > 5 else "")

    def firsts():
        return list(dict.fromkeys(tuple(found[0]) for found in ways.values()))

    def not_added(why=""):
        job.lacks("MISSING_IN_IMAGE", f"The image of the build lacks {what}. {why}{'After that is put right, this' if why else 'This'} adds {it}, if your package source has {it}: {line_for(job, [word for way in firsts() for word in way])}\n"
                                      "To take it from an image that has it: spt project-image --copy IMAGE:/FOLDER", at=[name for _, name in ways])
    try:
        mark, outside = chosen(job.project)
    except Problem as problem:
        not_added(f"SPT can't add {it} now: {problem} ")
        return False
    elsewhere = [one for one in ways if one[0] != "program" and not job.tried[one]]
    try:
        said = sure(job, f"The image of the build lacks {what}.{' The last one did not help.' if any(job.tried[one] for one in ways) else ''}{with_these(outside)} Add {it} and build again? "
                         f"{'SPT looks into your other images first, and then asks your package source. ' if elsewhere else ''}The earlier image stays.")
        for one in elsewhere if said else []:
            ways[one][:0] = from_image(job, *one)
    except BaseException:
        not_added()
        raise
    if not said:
        not_added()
        return False

    def put(options):
        nonlocal mark
        made = add(job, options, mark)
        mark = project_image.mark(job.project / project_image.FILE)
        return made
    everything = firsts()
    if len(everything) > 1 and put([word for way in everything for word in way]):
        for one, found in ways.items():
            job.tried[one][tuple(found[0])] = True
        return True
    # One that no source has must not keep the others out, so each goes alone, in all of its ways.
    added = False
    for one, found in ways.items():
        for way in found:
            job.tried[one][tuple(way)] = made = put(way)
            if made:
                added = True
                break
    if added:
        return True
    job.lacks("MISSING_IN_IMAGE", f"SPT could not add {what}: the lines above say why. With another package source: {line_for(job, ['--repo', 'FILE_OR_ADDRESS', *(word for way in everything for word in way)])}", at=[name for _, name in ways])
    return False


def from_image(job, kind, name):
    """[the options that take it from another image here], or []. If more than one has it, a person chooses."""
    found = in_images(job, kind, name)
    if len(found) > 1:
        picked = job.pick(f"{words(kind, name).capitalize()} is in more than one image. Which one?", [f"{other}: {place}" for other, place, _ in found])
        found = [row for row in found if f"{row[0]}: {row[1]}" == picked]
    for other, place, _ in found:
        job.say(f"Taking {place} from {other}")
    return [["--copy", f"{other}:{place}", *(part for entry in variables for part in ("--env", entry))] for other, place, variables in found]
