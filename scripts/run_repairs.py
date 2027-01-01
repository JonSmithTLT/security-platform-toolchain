"""What stops a job of `spt run` although SPT can remove it: each with its repair, or with who can do it and how.

A repair that loses nothing is done without a question. One that changes files of a person or needs internet asks them, and a
program that started the job gets the line to show to its person. A repair counts only if what it was for works afterwards.
"""

import contextlib
import os
import pwd
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "mcp-servers")]
import first_run  # noqa: E402
import project_image  # noqa: E402
import run_record as records  # noqa: E402
import spt_folder  # noqa: E402
import spt_version  # noqa: E402
import testing_pack  # noqa: E402
from run_record import Problem  # noqa: E402

SPT = ROOT / "scripts/spt"
OTHERS = 10   # How many other images are searched for a library, the newest first.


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

def owned_by_root(folder):
    """What root owns in a folder and this user can't write, such as after a container that ran as root."""
    found = []
    if not os.getuid():
        return found

    def look(path):
        with contextlib.suppress(OSError):
            about = os.lstat(path)
            if about.st_uid == 0 and not os.path.islink(path) and not os.access(path, os.W_OK):
                found.append(path)
    look(str(folder))
    for place, folders, files in os.walk(folder):
        for name in (*folders, *files):
            look(os.path.join(place, name))
    return found


def give_back(job, folder, of):
    """Let a person have the files in their folder that belong to root. Gives back those that are still root's."""
    if not (found := owned_by_root(folder)):
        return []
    many, names = f"{len(found)} {'file or folder' if len(found) == 1 else 'files and folders'}", os.path.relpath(found[0], folder) if len(found) > 1 or found[0] != str(folder) else str(folder)
    if sure(job, f"{many} in {folder} belong{'s' * (len(found) == 1)} to root, such as {names}, and that can stop the job. Give {'it' if len(found) == 1 else 'them'} to you?"):
        subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "--user", "0:0", "--cap-drop=ALL", "--cap-add=CHOWN", "--cap-add=DAC_READ_SEARCH", "--security-opt=no-new-privileges",
                        *(["--security-opt=label=disable"] if enforcing() else []), *bind(folder, "/folder", write=True), "--entrypoint", "find", of["id"],
                        "/folder", "-xdev", "-uid", "0", "-exec", "chown", "-h", f"{os.getuid()}:{os.getgid()}", "{}", "+"], capture_output=True)
        found = owned_by_root(folder)
        if not found:
            job.say("They belong to you now")
    return found


def to_own(folder):
    return f"sudo chown -R --from=root {os.getuid()}:{os.getgid()} {shlex.quote(str(folder))}"


def results(job, of):
    """Make sure that this user can write where SPT keeps its results."""
    place = records.results()
    with contextlib.suppress(OSError):
        place.mkdir(parents=True, exist_ok=True)
    here = first_run.existing(place)
    own = here / records.place_of(job.project)
    for folder in (here, own):
        if not folder.is_dir() or os.access(folder, os.W_OK | os.X_OK):
            continue
        about = folder.stat()
        if about.st_uid == 0 and (folder.is_relative_to(Path.home()) or folder.is_relative_to(spt_folder.current())) and not give_back(job, folder, of):
            continue
        if os.statvfs(folder).f_flag & os.ST_RDONLY:
            raise Problem("RESULTS_CLOSED", f"{folder} is on a drive that can only be read now, so nothing can be kept there. Connect it again so that you can write, or choose another folder: {SPT} init --work FOLDER")
        raise Problem("RESULTS_CLOSED", f"You may not write into {folder}, where SPT keeps the results. This line gives it to you:\n    {to_own(folder) if about.st_uid == 0 else f'sudo chown -R {os.getuid()}:{os.getgid()} {shlex.quote(str(folder))}'}")


def project(job, of):
    """Files of root in the project can stop a build that writes there."""
    left = give_back(job, job.project, of)
    if left:
        job.lacks("FILES_OF_ROOT", f"{len(left)} files or folders of the project belong to root, such as {os.path.relpath(left[0], job.project)}. If the build can't write there, this gives them to you: {to_own(job.project)}", count=len(left), at=left[:50])


def why_not_mounted(mounts, said):
    """What Docker's refusal of a folder means, with who can change it. "" if it is about something else."""
    folders = [Path(part.removeprefix('type=bind,"source=').partition('","target=')[0].replace('""', '"')) for part in mounts if str(part).startswith("type=bind")]
    folder = next((one for one in sorted(folders, key=lambda one: -len(str(one))) if str(one) in said), None)
    if folder is None or not re.search(r"bind source path|permission denied|invalid mount|error while creating mount|not shared|stale", said, re.IGNORECASE):
        return ""
    kind = first_run.filesystem(folder)
    if kind.startswith("fuse"):
        return (f"Docker opens folders as root, and {folder} is on a drive of yours ({kind}) that lets in only you. Mount it with the option allow_other, or copy the project to a disk of this machine.")
    if kind.startswith((*first_run.SHARES, "autofs")):
        closed = next((one for one in (folder, *folder.parents) if not one.stat().st_mode & 0o001), folder)
        return (f"Docker opens folders as root, and the network drive of {folder} ({kind}) gives root no access. Root gets in if everybody may pass through {closed}:\n    chmod o+x {shlex.quote(str(closed))}\n"
                "Or copy the project to a disk of this machine.")
    return f"Docker can't open {folder}. Docker Desktop shares only the folders that its settings name, and a Docker that came as a snap only those in your home folder."


# Images

def image(job, name):
    """Bring an image of SPT that is not here: from the pack of the setup without a question, or built, if a person wants that."""
    short = name.rpartition("/spt-")[2].partition(":")[0]
    if short not in testing_pack.IMAGES:
        return False
    with contextlib.suppress(first_run.Problem, OSError, ValueError):
        place = Path(first_run.recall().get("pack") or "/nowhere")
        if (place / "spt-pack.sh").is_file() and short in first_run.pack_images(place):
            job.say(f"Loading the image {short} from your pack in {place}. This takes about a minute")
            return shown(["bash", place / "spt-pack.sh", "check", "--once"], job) and shown(["bash", place / "spt-pack.sh", "load", short], job)
    if (ROOT / "Makefile").is_file() and sure(job, f"The image {short} is not here. Build it now? That needs internet, and takes from some minutes to an hour."):
        try:
            first_run.build_image(short)
            return True
        except (first_run.Problem, testing_pack.Problem) as problem:
            raise Problem("NO_IMAGE", f"The image {short} could not be built. {problem}") from None
    return False


def project_image_of(job, name):
    """Make the project's own image, which its file describes, if a person wants that."""
    if sure(job, f"The image of this project, {name}, is not here. Make it now from {project_image.FILE}? That needs your package source or internet, and takes some minutes."):
        if add(job, []):
            return True
        raise Problem("NO_PROJECT_IMAGE", "The image of the project could not be made. The lines above say why.")
    return False


# Vulnerability data

def data(job, part, of):
    """Get the data of a scan. Gives back whether it may be here now."""
    home = spt_folder.current()
    unpacked, pack = spt_folder.part(home, "vulnerability-data"), None
    with contextlib.suppress(ValueError):
        pack = Path(first_run.recall().get("pack") or "/nowhere")
    packed = pack and list((pack / testing_pack.DATA).parent.glob(f"{Path(testing_pack.DATA).name}.tar.gz*"))
    raw = unpacked / "grype-db/grype-db-manifest.json"
    if not (raw.is_file() if part == "packages" else (unpacked / "osv").is_dir()):
        if unpacked.exists():
            return False
        # The data quotes exploit code, which can set off the virus scanner of a machine. So a person decides.
        if not packed or not sure(job, f"The data of known vulnerabilities is not unpacked. Unpack it from {pack}? It takes some minutes and several GB, and can set off antivirus programs."):
            return False
        if not (shown(["bash", pack / "spt-pack.sh", "check", "--once"], job) and shown(["bash", pack / "spt-pack.sh", "unpack", home, testing_pack.DATA], job)):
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
        if kind == "header":
            have = have if have is not None else {file for _, _, files in os.walk(project) for file in files}
            if Path(name).name in have:
                del rows[kind, name]
        elif kind == "file" and Path(name).is_relative_to(project):
            del rows[kind, name]   # The build itself should have made it.
        elif kind in ("program", "either") and "/" in name:
            del rows[kind, name]   # Such as ./generate, which the project makes or has.
    return list(rows)


def words(kind, name):
    return {"header": f"the header {name}", "program": f"the program {name}", "library": f"the library {name}", "loaded": f"the library {name}", "pkgconfig": f"the library {name}",
            "cmake": f"{name}", "either": f"{name}", "file": name}[kind]


def packages(kind, name):
    """What to ask dnf for, the likeliest first. It takes the path of a file for the package that has it."""
    return {"header": [f"/usr/include/{name}", f"/usr/include/*/{name}"], "program": [f"/usr/bin/{name}", f"/usr/sbin/{name}"],
            "library": [f"/usr/lib64/lib{name}.so", f"/usr/lib64/lib{name}.a"], "loaded": [f"{name}()(64bit)"], "pkgconfig": [f"pkgconfig({name})"],
            "cmake": [MODULES[name]] if name in MODULES else [f"cmake({name})", f"cmake({name.lower()})"], "either": [f"/usr/lib64/lib{name}.so", f"/usr/bin/{name}"], "file": [name]}[kind]


def files(kind, name):
    """How a file ends that has it, in another image."""
    library = (f"/lib{name}.a", f"/lib{name}.so")
    return {"header": (f"/{name}",), "program": (f"/bin/{name}",), "library": library, "loaded": (f"/{name}",), "pkgconfig": (f"/{name}.pc",),
            "cmake": (f"/{name}Config.cmake", f"/{name.lower()}-config.cmake"), "either": (*library, f"/bin/{name}"), "file": (name,)}[kind]


def line_for(job, options):
    return f"cd {shlex.quote(str(job.project))} && {shlex.join([str(SPT), 'project-image', *options])}"


def add(job, options):
    """Make the image of the project with these added. The earlier image stays, under a name of its own."""
    choices = project_image.load(job.project / project_image.FILE) or {}
    name = project_image.full(choices.get("tag") or project_image.default_tag(job.project))
    before = project_image.spt_version.attempt("docker", "image", "inspect", "--format", "{{.Id}}", name)
    kept = f"{name.rpartition(':')[0]}:before-{before.strip()[7:19]}" if before else None
    if kept:
        subprocess.run(["docker", "tag", before.strip(), kept], check=True, capture_output=True)
    made = shown([sys.executable, "-I", "-B", ROOT / "scripts/project_image.py", "--part", *options], job, cwd=job.project)
    after = project_image.spt_version.attempt("docker", "image", "inspect", "--format", "{{.Id}}", name)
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
        path = next((value for key, value in rows if key == "loose" and value.endswith(files(kind, name))), None)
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
    """After a build that failed: add what it lacks to the image of the project. True: try the build again."""
    if not job.log or not can_add(job.project):
        return False
    try:
        lacking = missing(job.log.read_text(encoding="utf-8", errors="replace")[-400_000:], job.project)
    except OSError:
        return False
    lacking = [one for one in lacking if one not in job.tried]
    if not lacking:
        return False
    what = ", ".join(words(*one) for one in lacking[:5])
    said = sure(job, f"The image of the build lacks {what}. Add {'it' if len(lacking) == 1 else 'them'} and build again? The earlier image stays.")
    if not said:
        options = ["--dnf", *(packages(*one)[0] for one in lacking)]
        job.lacks("MISSING_IN_IMAGE", f"The image of the build lacks {what}. This adds {'it' if len(lacking) == 1 else 'them'}, if your package source has {'it' if len(lacking) == 1 else 'them'}: {line_for(job, options)}\n"
                                      "To take it from an image that has it: spt project-image --copy IMAGE:/FOLDER", at=[name for _, name in lacking])
        return False
    job.tried += lacking
    options = []
    for kind, name in lacking:
        found = in_images(job, kind, name)
        if len(found) > 1:
            picked = job.pick(f"{words(kind, name).capitalize()} is in more than one image. Which one?", [f"{other}: {place}" for other, place, _ in found])
            found = [row for row in found if f"{row[0]}: {row[1]}" == picked]
        if found:
            other, place, variables = found[0]
            job.say(f"Taking {place} from {other}")
            options += ["--copy", f"{other}:{place}", *(part for entry in variables for part in ("--env", entry))]
            continue
        options += ["--dnf", packages(kind, name)[0]]
    if add(job, options):
        return True
    # A second way for each, such as a header that is in a folder of its own.
    for kind, name in lacking:
        for spec in packages(kind, name)[1:]:
            if packages(kind, name)[0] in options:
                options[options.index(packages(kind, name)[0])] = spec
                if add(job, options):
                    return True
    job.lacks("MISSING_IN_IMAGE", f"SPT could not add {what}: the lines above say why. With another package source: {line_for(job, ['--repo', 'FILE_OR_ADDRESS', *options])}", at=[name for _, name in lacking])
    return False
