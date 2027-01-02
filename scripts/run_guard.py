"""What `spt run` lets an agent do once a person allowed Claude Code or Codex to start it without a question (`spt allow-agents`).

The client then asks nobody, so this is the only guard. It holds only while that is allowed, and only for a caller who is no
person in a terminal:
- the project is below the folder that the person gave, and a program or a folder in an option lies in the project
- an image that is not SPT's own counts only by the ID that the person approved
- what a container gets is still what was looked at, also if somebody puts a link there in between
- what starts programs on this machine, such as .git/hooks and .claude, can't be changed or added by a job
- no variable of the caller counts, such as DOCKER_HOST
scripts/allow_agents.py asks the person and writes NOTE, the one place that says what is allowed. docs/tasks/agents-allowed.md is the guide.
"""

import contextlib
import errno
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TREE = "build-spt"   # As in run_jobs.py, which needs this file first.
# What a client, an editor, a shell or Git starts by itself. A job must neither change it nor bring it.
STARTERS = (".git", ".claude", ".codex", ".agents", ".mcp.json", ".cursor", ".vscode", ".idea", ".devcontainer", ".husky", ".envrc", ".gitconfig")
MARKS = ("CLAUDECODE", "CODEX_CI", "CODEX_THREAD_ID", "CODEX_SANDBOX")
CLIENTS = ("claude", "codex")
# All that a job needs of the surroundings. DOCKER_HOST and the like come from NOTE, as they were for the person.
KEPT = re.compile(r"PATH|USER|LOGNAME|LANG|LC_\w+|TERM|COLORTERM|NO_COLOR|COLUMNS|LINES|TZ")
OF_DOCKER = re.compile(r"DOCKER_(?:HOST|CONTEXT|CONFIG|TLS_VERIFY|CERT_PATH|API_VERSION)|XDG_RUNTIME_DIR")
# Git's own settings for a new or copied repository. Every other one can start a program, such as core.fsmonitor.
PLAIN = re.compile(r"\s*(?:$|[#;]|\[(?:core|user|advice|(?:remote|branch|submodule) \"[^\"\\]*\")\]\s*$"
                   r"|(?:repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|name|email|detachedhead|precomposeunicode|symlinks|url|fetch|pushurl|remote|merge|active|tagopt)\s*=(?!.*(?:ext::|\\$)))", re.IGNORECASE)
# Runs as the first program in a container: the numbers of each mounted file have to be those that were looked at.
SEAL = ('n=$1; shift; while [ "$n" -gt 0 ]; do if [ "$(stat -c %d:%i -- "$1")" != "$2" ]; then echo "SPT: $1 is not what it was a moment ago, so nothing was started" >&2; exit 126; fi; '
        'shift 2; n=$((n - 1)); done; exec "$@"')
TRIES = 20   # How often a project is looked through that somebody changes meanwhile.
guard = None


@contextlib.contextmanager
def held(path, within, flags=os.O_RDONLY):
    """Open a file or folder of a project, and keep it. Somebody can put a link there or on the way to it at any moment, so what was opened has to lie in `within`, which is a path without links as place() gives it."""
    handle = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not Path(os.readlink(f"/proc/self/fd/{handle}")).is_relative_to(within):
            raise OSError(errno.ELOOP, f"this leads out of {within}", str(path))
        yield handle
    finally:
        os.close(handle)


def place(folder):
    """Where a folder really is. An agent's project was looked at before the job began, and nobody follows a link that took its place since."""
    folder = Path(folder)
    return folder if strict() and (folder.is_relative_to(guard.project_folder) or guard.project_folder.is_relative_to(folder)) else folder.resolve()


def copy_tree(source, target, within, left=lambda place, names: ()):
    """Copy a folder as shutil.copytree does, with links as links. That one takes what was a folder a moment ago for one, and would follow a link that took its place."""
    wrong = []

    def one(handle, name, place, to):
        about = os.stat(name, dir_fd=handle, follow_symlinks=False)
        if stat.S_ISLNK(about.st_mode):
            os.symlink(os.readlink(name, dir_fd=handle), to)
            os.utime(to, ns=(about.st_atime_ns, about.st_mtime_ns), follow_symlinks=False)
            return
        inner = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=handle)
        try:
            kind = os.fstat(inner).st_mode
            if stat.S_ISDIR(kind):
                folder(inner, place, to)
            elif stat.S_ISREG(kind):
                with open(inner, "rb", closefd=False) as stream, open(to, "xb") as new:
                    shutil.copyfileobj(stream, new, 1 << 20)
                shutil.copystat(f"/proc/self/fd/{inner}", to)
            else:
                raise OSError(errno.EINVAL, "this is no file", str(place))
        finally:
            os.close(inner)

    def folder(handle, place, to):
        os.mkdir(to, 0o700)
        names = os.listdir(handle)
        for name in sorted(set(names) - set(left(str(place), names))):
            try:
                one(handle, name, place / name, to / name)
            except OSError as error:
                wrong.append((str(place / name), str(to / name), str(error)))
        shutil.copystat(f"/proc/self/fd/{handle}", to)
    with held(source, within, os.O_RDONLY | os.O_DIRECTORY) as handle:
        folder(handle, Path(source), Path(target))
    if wrong:
        raise shutil.Error(wrong)


def home():
    """The home folder of this user as the system has it. A variable could name another one."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def note():
    return home() / ".config/spt/agents.json"


def allowed():
    """What a person allowed, or None. A file that can't be read allows nothing, and still counts."""
    try:
        found = json.loads(note().read_text(encoding="utf-8"))
        return {"folder": str(found["folder"]), "images": dict(found["images"]), "docker": dict(found["docker"]), "clients": dict(found["clients"])}
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return {"folder": None, "images": {}, "docker": {}, "clients": {}}


def above(process):
    """The names of the programs that started this one."""
    while process > 1:
        try:
            yield Path(f"/proc/{process}/comm").read_text(encoding="utf-8", errors="replace").strip()
            process = int(Path(f"/proc/{process}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()[1])
        except (OSError, ValueError, IndexError):
            return


def person():
    """Whether a person types here. An agent can have a terminal too, and could answer a question in it."""
    return sys.stdin.isatty() and sys.stderr.isatty() and not any(name in os.environ for name in MARKS) and not set(CLIENTS) & set(above(os.getppid()))


def enter():
    """Look who starts this, before anything reads a variable."""
    global guard
    found = allowed()
    if found is None:
        return
    guard = Guard(found, strict=not person())
    if guard.strict:
        folder = found["folder"] and os.path.realpath(found["folder"])
        paths = [one for one in os.environ.get("PATH", os.defpath).split(":") if one.startswith("/") and not (folder and Path(os.path.realpath(one)).is_relative_to(folder))]
        clean = {name: value for name, value in os.environ.items() if KEPT.fullmatch(name)}
        os.environ.clear()
        os.environ.update({**clean, **{name: str(value) for name, value in found["docker"].items() if OF_DOCKER.fullmatch(name)}, "HOME": str(home()), "PATH": ":".join(paths) or os.defpath})


def refused(text, line=None):
    from run_record import Problem   # It reads the home folder, so it comes after enter().
    return Problem("NOT_FOR_AGENTS", f"{text} A person can start this in a terminal{': ' + line if line else '.'}")


class Guard:
    def __init__(self, found, strict):
        self.folder, self.images, self.strict = found["folder"] and Path(os.path.realpath(found["folder"])), found["images"], strict
        self.project_folder, self.extra, self.entries = None, [], {}

    def project(self, project):
        """Refuse a project that the person did not give."""
        if not self.strict:
            return
        real, own = Path(os.path.realpath(project)), home()
        if self.folder is None:
            raise refused(f"{note()} can't be read, so agents may not start anything. `spt allow-agents` writes it again.")
        if real == self.folder or not real.is_relative_to(self.folder):
            raise refused(f"{real} is not in {self.folder}, the folder whose projects agents may use.")
        if own.is_relative_to(real) or own.is_relative_to(self.folder) and real.is_relative_to(own) and real.relative_to(own).parts[0].startswith("."):
            raise refused(f"{real} has settings of yours, and is no project.")
        for place in spt_places():
            if real.is_relative_to(place) or place.is_relative_to(real):
                raise refused(f"{real} has files of SPT itself: {place}.")
        self.project_folder = real

    def inside(self, path, what):
        """Refuse a file or folder of an option that is not in the project or in the results of its runs."""
        import run_record as records
        real = Path(os.path.realpath(path))
        if not real.is_relative_to(self.project_folder) and not real.is_relative_to(os.path.realpath(records.results() / records.place_of(self.project_folder))):
            raise refused(f"{what} {path} is not in the project {self.project_folder}.")
        self.extra.append(real)

    def reads(self, handle):
        """Refuse an open file that is not in the project, its checkout or SPT's folder: its checksum and size in a record would say something about it."""
        import run_record as records
        import spt_folder
        real = Path(os.readlink(f"/proc/self/fd/{handle}"))
        if self.strict and self.project_folder and not any(real.is_relative_to(one) for one in (self.project_folder, records.checkout(self.project_folder) or self.project_folder, os.path.realpath(spt_folder.current()))):
            raise OSError(errno.ELOOP, "this is not in the project", str(real))

    def sealed(self, line, at):
        """A `docker run` line, whose image is at this place, so that the container first looks whether it has what was looked at."""
        if not self.strict:
            return line
        seen = []
        for word in line[:at]:
            if str(word).startswith("type=bind,"):
                source, target = (part.replace('""', '"') for part in re.fullmatch(r'type=bind,"source=(.*?)","target=(.*?)"(?:,readonly)?', word, re.DOTALL).groups())
                seen += [target, self.number(source)]
        options = list(line[:at])
        if "--entrypoint" in options:
            where = options.index("--entrypoint")
            entry = [options[where + 1]]
            del options[where:where + 2]
        else:
            entry = self.entry(line[at])
        return [*options, "--entrypoint", "/bin/sh", line[at], "-c", SEAL, "sh", str(len(seen) // 2), *seen, *entry, *line[at + 1:]]

    def number(self, source):
        """The number of a file or folder, after a look at where it really is."""
        handle = os.open(source, os.O_PATH)
        try:
            real, about = Path(os.readlink(f"/proc/self/fd/{handle}")), os.fstat(handle)
        finally:
            os.close(handle)
        places = [place for place in (self.project_folder, *self.extra) if Path(source).is_relative_to(place)]
        if places and not any(real.is_relative_to(place) for place in places):
            raise refused(f"{source} leads to {real}, outside of the project.")
        return f"{about.st_dev}:{about.st_ino}"

    def entry(self, image):
        if image not in self.entries:
            done = subprocess.run(["docker", "image", "inspect", "--format", "{{json .Config.Entrypoint}}", image], capture_output=True, text=True)
            self.entries[image] = (json.loads(done.stdout) if done.returncode == 0 else None) or []
        return self.entries[image]


def pack():
    """The folder of the pack that the setup came from, or None. Its script starts on this machine."""
    import first_run
    with contextlib.suppress(Exception):   # A damaged note names no pack, so nothing starts from one.
        if found := first_run.recall().get("pack"):
            return Path(os.path.realpath(found))
    return None


def spt_places():
    """Where SPT itself is, its settings, and all that it keeps."""
    import spt_folder
    return [Path(os.path.realpath(place)) for place in (ROOT, pack() or ROOT, spt_folder.current(), home() / ".config/spt", home() / ".config/spt-mcp", home() / ".claude", home() / ".codex")]


def strict():
    return bool(guard and guard.strict)


def project(path):
    if guard:
        guard.project(path)


def job(kind, path, options):
    """Look at what a job was asked to do, also one that is done again."""
    if not strict():
        return
    guard.project(path)
    if Path(path) != guard.project_folder:
        raise refused(f"{path} leads to {guard.project_folder} now.")
    if options.get("inputs"):
        guard.inside(options["inputs"], "The folder")
    if kind == "export":
        guard.inside(options["program"], "The program")


def shared(folder):
    """The Git folder that a worktree shares has to be one of the person's projects too."""
    if strict() and not folder.is_relative_to(guard.folder):
        raise refused(f"The Git folder of this project, {folder}, is not in {guard.folder}.")


def image(work, of, own):
    """Let the project's own image be used if a person approved exactly this one. `own` says whether it is SPT's."""
    if not guard or own or guard.images.get(of["id"]):
        return
    if guard.strict:
        raise refused(f"Nobody has approved the image of this project for agents yet: {of['name']} {of['id'][7:19]}.", f"spt run build --project {work.project}")
    if of["id"] not in guard.images:
        said = work.pick(f"May agents start jobs of this project in its own image too, {of['name']}?", ["Yes", "No"])
        if said:
            approve(of["id"], of["name"], said == "Yes")


def reached():
    """{folder of a project: the addresses that its live page may reach}, as a person said yes to them. It is beside NOTE, because NOTE is there only while agents may start jobs."""
    try:
        found = json.loads((home() / ".config/spt/live-apis.json").read_text(encoding="utf-8"))
        return {str(folder): [str(one) for one in addresses] for folder, addresses in found.items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def reach(project, addresses):
    """Write down that the live page of this project may reach these addresses."""
    import spt_version
    found = reached()
    found[str(project)] = sorted({*found.get(str(project), []), *addresses})
    spt_version.write(home() / ".config/spt/live-apis.json", json.dumps(found, indent=2) + "\n")


def approve(number, name, yes=True):
    """Write down that agents may use this image. Without the permission for agents there is nothing to write."""
    found = allowed()
    if found and found["folder"]:
        import spt_version
        found["images"][number] = name if yes else None
        write(found, spt_version)
        if guard:
            guard.images = found["images"]


def write(found, spt_version):
    spt_version.write(note(), json.dumps(found, indent=2) + "\n")
    note().chmod(0o600)   # It has the earlier settings of a client, which can hold a token.


# What a job leaves behind

def plain(folder):
    """Whether a Git folder has nothing that starts a program."""
    try:
        if folder.is_symlink() or not folder.is_dir() or os.path.lexists(folder / "commondir"):
            return False
        if any(not name.endswith(".sample") for name in (os.listdir(folder / "hooks") if (folder / "hooks").exists() else ())):
            return False
        names = [name for name in ("config", "config.worktree") if os.path.lexists(folder / name)]
        return all(stat.S_ISREG(os.lstat(folder / name).st_mode) and all(PLAIN.match(line) for line in (folder / name).read_text(encoding="utf-8").splitlines()) for name in names)
    except (OSError, UnicodeDecodeError):
        return False


def starters(project, closed=lambda error: None):
    """{path in the project: what it is} for all that starts programs. A Git folder without a name of its own counts too, because Git takes it."""
    found = {}
    for place, folders, files in os.walk(project, onerror=closed):
        here = Path(place)
        names = [name for name in (*folders, *files) if name in STARTERS]
        if {"objects", "refs"} <= set(folders) and "HEAD" in files and here != Path(project):
            found[str(here.relative_to(project))] = what(here)
            folders.clear()
            continue
        for name in names:
            found[str((here / name).relative_to(project))] = what(here / name)
        folders[:] = [name for name in folders if name not in (*STARTERS, "node_modules")]
    return found


def what(path):
    about = os.lstat(path)
    return os.readlink(path) if stat.S_ISLNK(about.st_mode) else [about.st_dev, about.st_ino]


def built(name):
    return Path(name).parts[0] == TREE


def protected(project):
    """What of the project a job gets only to read: all that starts programs. A link is not mounted, and compared afterwards."""
    found = starters(project)
    links = [Path(os.path.realpath(Path(project) / name)) for name, one in found.items() if isinstance(one, str)]
    led = [str(one.relative_to(project)) for one in links if one.exists() and one.is_relative_to(project) and one != Path(project)]
    return [*(name for name, one in found.items() if not isinstance(one, str) and not built(name)), *(name for name in dict.fromkeys(led) if name not in found)]


def set_aside(project, before, folder, moved=None):
    """Move what a job brought that would start a program here into the folder of the run. Gives back what it was. Somebody can change
    the project in between, so each step holds the folder that it works in, and is done once more if that was another one."""
    moved, project = [] if moved is None else moved, Path(project)   # The caller's own list has what was moved also if the rest fails.
    for _ in range(TRIES):
        left = aside(project, before, folder, moved)
        if not left:
            return moved
    from run_record import Problem
    raise Problem("NOT_SET_ASIDE", f"The job brought {', '.join(left[:5])} into the project, which could start programs on this machine, and SPT can't move that away. Look at it, and remove it.")


def aside(project, before, folder, moved):
    """One look at the whole project for set_aside(). Gives back what could not be moved."""
    shut, left = [], []
    starters(project, lambda error: shut.append(error.filename))
    while shut:   # A job can have closed a folder, so that nobody looks into it.
        place = shut.pop()
        with contextlib.suppress(OSError), held(place, project, os.O_PATH | os.O_DIRECTORY) as handle:
            if not os.access(f"/proc/self/fd/{handle}", os.R_OK | os.X_OK):
                os.chmod(f"/proc/self/fd/{handle}", 0o700)
                starters(place, lambda error: shut.append(error.filename))
    for name, now in sorted(starters(project).items()):
        known = before.get(name) == now
        is_git = Path(name).name == ".git" or Path(name).name not in STARTERS
        if known and not built(name) or is_git and plain(project / name):
            continue
        place = Path(folder) / "set-aside"
        place.mkdir(exist_ok=True)
        try:
            with held((project / name).parent, project, os.O_PATH | os.O_DIRECTORY) as handle, writable(f"/proc/self/fd/{handle}"):
                move(f"/proc/self/fd/{handle}", Path(name).name, place / f"{len(os.listdir(place)) + 1}-{Path(name).name.lstrip('.')}")
            moved.append(name)
        except OSError:
            left.append(name)
    for name, was in before.items():
        if isinstance(was, str) and not os.path.lexists(project / name):
            with contextlib.suppress(OSError), held((project / name).parent, project, os.O_PATH | os.O_DIRECTORY) as handle:
                os.symlink(was, f"/proc/self/fd/{handle}/{Path(name).name}")   # A link of yours that the job took away.
    return left


@contextlib.contextmanager
def writable(folder):
    """A job can have closed the folder for writing, and nothing can be moved out of it then."""
    if os.access(folder, os.W_OK | os.X_OK):
        yield
        return
    mode = stat.S_IMODE(os.stat(folder).st_mode)
    os.chmod(folder, mode | 0o700)
    try:
        yield
    finally:
        os.chmod(folder, mode)


def move(parent, name, target):
    with contextlib.suppress(OSError), held(f"{os.path.realpath(parent)}/{name}", os.path.realpath(parent), os.O_PATH | os.O_DIRECTORY) as handle:
        os.chmod(f"/proc/self/fd/{handle}", 0o700)   # A folder gets another parent, which is written into it.
    try:
        os.rename(f"{parent}/{name}", target)
    except OSError as error:
        if error.errno != errno.EXDEV:
            raise
        if not os.path.islink(f"{parent}/{name}") and os.path.isdir(f"{parent}/{name}"):
            real = os.path.realpath(parent)
            for place, _, _ in os.walk(f"{real}/{name}"):   # Also those in it can be closed.
                with held(place, real, os.O_PATH | os.O_DIRECTORY) as handle:
                    os.chmod(f"/proc/self/fd/{handle}", 0o700)
            try:
                copy_tree(f"{real}/{name}", target, real)
            except OSError:   # shutil.Error is one too.
                shutil.rmtree(target, ignore_errors=True)
                raise
            shutil.rmtree(f"{parent}/{name}")
        else:
            shutil.copy2(f"{parent}/{name}", target, follow_symlinks=False)
            os.unlink(f"{parent}/{name}")


@contextlib.contextmanager
def watched(project, folder, box, moved):
    """Look after a container that can write into the project. If this program is killed, another one ends the container and does the same."""
    before = starters(project)
    reading, writing = os.pipe()
    try:
        # It leaves the group and the family of this program, so that who ends those does not end it.
        subprocess.run([sys.executable, "-I", "-B", __file__, str(project), str(folder), box], stdin=reading, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, check=True)
        os.close(reading)
        reading = None
        with os.fdopen(writing, "w", encoding="utf-8") as told:
            told.write(json.dumps(before) + "\n")
            told.flush()
            try:
                yield
            finally:
                set_aside(project, before, folder, moved)
                told.write("done\n")
    finally:
        if reading is not None:
            os.close(reading)


def after(project, folder, box):
    """The other program: wait until the first one is done or gone."""
    if os.fork():
        return
    told = sys.stdin.read().splitlines()
    if len(told) == 1:
        subprocess.run(["docker", "rm", "-f", box], capture_output=True)
        with contextlib.suppress(Exception):   # Nobody is there any more who could read it.
            set_aside(project, json.loads(told[0]), folder)


if __name__ == "__main__":
    after(*sys.argv[1:])
