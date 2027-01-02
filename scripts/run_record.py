"""The record of each run: `run.json` in the run's own folder, and the only place for what it says.

    SPT's folder/results/PROJECT/build-12/run.json         build 12
    SPT's folder/results/PROJECT/fuzz-3/run.json           fuzz 3
    SPT's folder/results/PROJECT/fuzz-3/fuzz-2/run.json    fuzz 3.2, which goes on from fuzz 3
    SPT's folder/results/PROJECT/fuzz-3/replay-1/run.json  replay 3.1, of what fuzz 3 found

`output` beside it has what the job wrote. The container gets that folder and never the record, so nothing that runs in it
can change what SPT does again later. There is no list of the runs: every() reads the records each time. What a job found is
in its own report, and not here. schemas/answers/spt.run.1.json has the form, and docs/tasks/runs.md explains it.
"""

import contextlib
import datetime
import errno
import fcntl
import functools
import hashlib
import json
import mmap
import os
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts"), str(ROOT / "mcp-servers")]
import run_guard  # noqa: E402
import spt_folder  # noqa: E402
import spt_version  # noqa: E402

from commands import source_git, source_version  # noqa: E402

SCHEMA = "spt.run/1"
FILE, OUTPUT = "run.json", "output"
LABEL = "spt.run"   # each container of a run has it, with the run's ID
KINDS = ("build", "scan", "export", "fuzz", "replay", "web", "command")
FOLDER = re.compile(rf"({'|'.join(KINDS)})-([1-9][0-9]{{0,8}})")
NAME = re.compile(rf"({'|'.join(KINDS)})[ -]([1-9][0-9]{{0,8}})(?:\.([1-9][0-9]{{0,8}}))?")
HIDDEN = "***"
MAX_RECORD = 64 << 20
MAX_EDITS = 2000    # files with edits that a record names
SOURCES = (".c", ".cc", ".cpp", ".cxx", ".C", ".c++", ".s", ".S", ".f", ".f90")
# What a build reads, by its name: code, scripts, and what make, CMake or a script takes its settings from. And what a compiler made, which a build takes as it is if nothing tells it to make it anew.
READ = re.compile(r"[^.].*\.(c|cc|cp|cpp|cxx|c\+\+|h|hh|hp|hpp|hxx|h\+\+|inc|inl|ipp|ixx|tcc|tpp|def|s|asm|f|f90|y|yy|l|ll|proto|idl|in|m4|ac|am|ld|lds|mk|mak|make|cmake|gn|gni|pri|pro|ninja"
                  r"|sh|bash|py|pl|pm|rb|tcl|awk|conf|cfg|ini|env|toml|ya?ml|json|properties)|(gnu)?makefile(\..+)?|cmakelists\.txt|configure|config\.(status|site|cache)|\.config|\.env(\..+)?|scons(truct|cript)", re.IGNORECASE)
OBJECT = re.compile(r".+\.l?o")
COMPILED = re.compile(rf"{OBJECT.pattern}|.+\.(a|so(\.[\d.]+)?)")
MORE = "more files than a record names"
GIT_SECONDS = 60
AT_ONCE = 16        # requests to a drive


class Problem(Exception):
    """A message for the person, with a code for a program."""

    def __init__(self, code, message, **details):
        super().__init__(message)
        self.code, self.details = code, details


def results():
    return spt_folder.current() / "results"


def now():
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# The record

class Run:
    """One run, or a folder of a run whose record cannot be read: then `problem` says why and `data` is empty."""

    def __init__(self, folder, data, problem=None):
        self.folder, self.data, self.problem = Path(folder), data, problem

    @property
    def id(self):
        return self.data.get("id")

    @property
    def kind(self):
        return FOLDER.fullmatch(self.folder.name)[1]

    @property
    def name(self):
        """What a person calls it, by where it lies: that cannot be wrong."""
        above, own = FOLDER.fullmatch(self.folder.parent.name), FOLDER.fullmatch(self.folder.name)
        return f"{own[1]} {above[2]}.{own[2]}" if above else f"{own[1]} {own[2]}"

    @property
    def goes_inside(self):
        """Whether this is a later part of a run, in the folder of that one."""
        return bool(FOLDER.fullmatch(self.folder.parent.name))

    @property
    def output(self):
        return self.folder / OUTPUT

    def save(self):
        """Replace the record as a whole, so that a stop leaves the old one or the new one."""
        # As ASCII, because a file name on Linux can have bytes that are no text, and the record has to come back as it was.
        write(self.folder / FILE, json.dumps(self.data, indent=2) + "\n")

    def end(self, how, exit_code, message=None):
        """`how` is finished, failed or stopped. What a job found, such as a crash, is no failure."""
        self.data["ended"] = {"at": now(), "how": how, "exit_code": exit_code, "message": message}
        self.save()


def write(path, text):
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, 0o644)
        os.replace(name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


def claim(parent, kind, data, first=1):
    """Give a run the next number. Its folder comes into being with the record in it, so nobody sees a run without one, and two
    that start at the same moment can't get the same number."""
    parent.mkdir(parents=True, exist_ok=True)
    new = Path(tempfile.mkdtemp(prefix=".new-", dir=parent))
    try:
        new.chmod(0o755)
        (new / OUTPUT).mkdir()
        while True:
            taken = [int(found[2]) for entry in os.scandir(parent) if (found := FOLDER.fullmatch(entry.name)) and found[1] == kind]
            run = Run(parent / f"{kind}-{max([first - 1, *taken]) + 1}", data)
            run.data = {**data, "number": run.name.partition(" ")[2], "results": data["results"] or str(run.output)}
            write(new / FILE, json.dumps(run.data, indent=2) + "\n")
            try:
                os.rename(new, run.folder)   # It fails if somebody has this number now: that folder is not empty.
            except OSError as error:
                if error.errno in (errno.EEXIST, errno.ENOTEMPTY):
                    continue
                raise
            return run
    finally:
        shutil.rmtree(new, ignore_errors=True)


def begin(kind, project, *, options, images, on=None, same_as=None, **facts):
    """Write down a run that starts now. It goes on from the run `on`, or does `same_as` again."""
    project = Path(project).resolve()
    # Git can need a minute for a large project, so all of this is known before there is a run.
    data = {
        "schema": SCHEMA, "id": str(uuid.uuid4()), "kind": kind, "number": "", "started": now(), "ended": None,
        "spt": spt(), "machine": machine(), "process": process(), "project": str(project), "source": facts.pop("source", None) or source(project), "images": images,
        "options": options, "compiler": None, "inputs": [], "data": [], "goes_on_from": on.id if on else None, "same_as": same_as.id if same_as else None,
        "results": None, "steps": [], "made": [], "gaps": [], **facts}
    if on is None:
        return claim(results() / place_of(project), kind, data)
    first = on.folder.parent if FOLDER.fullmatch(on.folder.parent.name) else on.folder
    # The campaign itself is its own first part.
    return claim(first, kind, data, first=2 if FOLDER.fullmatch(first.name)[1] == kind else 1)


def place_of(project):
    """The name of the folder that has the runs of a project. Two projects can share it."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", Path(project).name).lstrip(".-") or "project"


@contextlib.contextmanager
def alone(what):
    """Only one job at a time does this. The system opens the lock again when this process ends, however it ends."""
    results().mkdir(parents=True, exist_ok=True)
    with open(results() / f".{what}.lock", "a", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        except OSError:
            pass   # A network drive can lack locks. The runs themselves still say what works now.
        yield True


def read(folder):
    folder, problem, data = Path(folder), None, None
    try:
        with os.fdopen(os.open(folder / FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            raw = stream.read(MAX_RECORD + 1)
        data = json.loads(raw) if len(raw) <= MAX_RECORD else None
        if not isinstance(data, dict):
            problem = "is no record of SPT"
        elif data.get("schema") != SCHEMA:
            problem = "is of another SPT, which writes it in a form that this one does not know"
        elif (lacks := unfit(data, FIELDS) or unfit(data["options"], NEEDED.get(data["kind"], {}), "options")) is not None:
            problem = f"is damaged at {lacks.strip('.')}"
    except FileNotFoundError:
        problem = "is missing"
    except OSError as error:
        problem = f"cannot be read: {error.strerror}"
    except (ValueError, RecursionError):
        problem = "is damaged"
    return Run(folder, {} if problem else data, problem and f"{folder / FILE} {problem}")


TEXT = (str, type(None))
# What SPT reads of a record. A tuple has the types that fit, a list the form of each item in one.
FIELDS = {"id": str, "kind": KINDS, "number": str, "started": str, "ended": (None, {"how": ("finished", "failed", "stopped"), "message": TEXT, "exit_code": (int, type(None))}),
          "spt": {"version": str}, "machine": {"name": str, "id": str, "boot": str}, "process": {"pid": int, "started": int}, "project": str,
          "source": {"commit": TEXT, "files": TEXT, "unknown": TEXT, "edits": [{"path": str, "sha256": TEXT}], "edits_total": int, "left_out": [{"path": str, "bytes": (int, type(None)), "modified": TEXT}],
                     "ignored": (list, type(None)), "ignored_total": int, "ignored_rest": (str, type(None))},
          "images": [{"for": str, "name": str, "id": str}], "options": {}, "compiler": TEXT, "inputs": [{"path": str, "sha256": str, "files": int}],
          "data": [{"for": str, "version": TEXT, "sha256": str}], "goes_on_from": TEXT, "same_as": TEXT, "results": str,
          "steps": [{"name": str, "command": [str]}], "made": [{"path": str, "sha256": str, "build_id": TEXT}], "gaps": [{"code": str, "message": str}]}


BUILT = {"compiler": ("gcc", "gcc16", "clang")}
# The options without which a run can't be done again.
NEEDED = {"build": BUILT, "fuzz": {**BUILT, "checks": ("address", "none")}, "replay": {"of": str}, "export": {"program": str}, "command": {"command": str, "folder": str, "in": ("web", "build")}}


def unfit(value, form, at=""):
    """Where a record is not as SPT writes it, or None. Somebody can have changed it, and one record must not stop the list."""
    if isinstance(form, dict):
        return at or "its start" if not isinstance(value, dict) else next((found for key, part in form.items() if (found := unfit(value.get(key, ...), part, f"{at}.{key}"))), None)
    if isinstance(form, list):
        return at if not isinstance(value, list) else next((found for number, row in enumerate(value) if (found := unfit(row, form[0], f"{at}[{number}]"))), None)
    if isinstance(form, tuple) and any(isinstance(one, dict) for one in form):
        return None if value is None else unfit(value, form[1], at)
    if isinstance(form, tuple) and isinstance(form[0], str):
        return None if value in form else at
    return None if isinstance(value, form) else at


def folders(place):
    """The runs in a folder."""
    return sorted(Path(entry.path) for entry in os.scandir(place) if FOLDER.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False))


def family(folder):
    """A run and those in its folder, which are the later parts of a campaign and its replays."""
    return [read(folder), *map(read, folders(folder))]


def together(look, things, progress=lambda done, of: None):
    """What `look` gives for each of these, in their order. A network drive takes its time for each request, but answers many at once. One after the other, a thousand runs took a minute there."""
    found = []
    with ThreadPoolExecutor(AT_ONCE) as pool:
        for one in pool.map(look, things):
            found.append(one)
            progress(len(found), len(things))
    return found


def every(project=None, progress=lambda done, of: None):
    """All runs, the oldest first, or those of one project and of the folders in it, such as a web app that is a part of it. Each call reads the records again, also those that changed a moment ago."""
    home = results()

    def within(look, folder):
        try:
            return look(folder)
        except FileNotFoundError:
            return []   # Somebody removes it now.
        except OSError as error:
            if project is None or folder == home or folder.relative_to(home).parts[0] == place_of(project):
                raise Problem("RESULTS_UNREADABLE", f"{error.filename or folder} can't be read: {error.strerror}") from None
            return []
    places = within(lambda _: [Path(entry.path) for entry in os.scandir(home) if entry.is_dir(follow_symlinks=False)], home)
    runs = [run for some in together(functools.partial(within, folders), places) for run in some]
    found = [run for some in together(functools.partial(within, family), runs, progress) for run in some]
    if project is not None:
        # A damaged record does not say whose it is, so its folder has to do.
        project = Path(project).resolve()
        found = [run for run in found if project == Path(run.data.get("project") or "/") or project in Path(run.data.get("project") or "/").parents
                 or run.problem and run.folder.relative_to(results()).parts[0] == place_of(project)]
    return sorted(found, key=order)


def order(run):
    return run.data.get("started", ""), [int(part) for part in run.name.partition(" ")[2].split(".")]


def find(words, project):
    """The run that a person means: "fuzz 3", "fuzz-3", "fuzz 3.2", an ID or its beginning, or "fuzz" for the newest one."""
    text = " ".join(words).strip()
    # Two projects can have a run of the same name. The one that is asked for comes before the folders in it.
    here = sorted(every(project), key=lambda run: run.data.get("project") == str(Path(project).resolve()))
    if text in KINDS:
        match = [run for run in here if run.kind == text][-1:]
    elif found := NAME.fullmatch(text):
        wanted = f"{found[1]} {found[2]}{f'.{found[3]}' if found[3] else ''}"
        match = [run for run in here if run.name == wanted][-1:]
    elif re.fullmatch(r"[0-9a-f-]{8,36}", text):
        match = [run for run in (here if run_guard.strict() else every()) if (run.id or "").startswith(text)]
    else:
        raise Problem("NO_SUCH_RUN", f"{text or 'Nothing'} names no run. Give one as `spt run list` shows it, such as: build 3")
    if not match:
        raise Problem("NO_SUCH_RUN", f"This project has no run {text}. `spt run list` shows those it has.", choices=[run.name for run in here[-20:]])
    if match[0].problem:
        raise Problem("RECORD_UNREADABLE", match[0].problem)
    return match[0]


# What it was done with

def spt():
    """This SPT: its version, if the folder came with one, and its commit."""
    version = None
    # A checkout somewhere else is what it is, also beside an SPT that was installed.
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        if ROOT == spt_version.ITEMS["spt"].resolve():
            version = spt_version.state()["active"]
        elif ROOT.parent.parent == spt_version.DATA.resolve():
            version = ROOT.parent.name
    commit = None
    with contextlib.suppress(source_git.SourceError, OSError, subprocess.SubprocessError):
        from commands import source_http
        commit = source_http.head(ROOT, time.monotonic() + GIT_SECONDS)
    return {"version": version or (f"commit {commit[:12]}" if commit else "unknown"), "commit": commit}


def machine():
    """This machine, and its last start. The number of a machine is not written as it is, because other programs keep it private."""
    def text(path):
        with contextlib.suppress(OSError):
            return Path(path).read_text(encoding="ascii").strip()
        return ""
    return {"name": socket.gethostname(), "id": hashlib.sha256(f"spt {text('/etc/machine-id')}".encode()).hexdigest()[:12], "boot": text("/proc/sys/kernel/random/boot_id")}


def process(pid=None):
    """This process. Its start tells it from a later one with the same number. None: there is no such process."""
    pid = pid or os.getpid()
    try:
        # The name before the last bracket can have spaces and brackets itself.
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rpartition(")")[2].split()
    except OSError:
        return None
    return None if fields[0] in "ZX" else {"pid": pid, "started": int(fields[19])}


def checkout(project):
    """The checkout that the project is in, or None."""
    return next((folder for folder in (project, *project.parents) if os.path.exists(folder / ".git")), None)


def source(project):
    """The commit of a project and the files with edits that nobody committed. Git runs with none of the project's own settings, which can start a program."""
    known = {"repository": None, "commit": None, "branch": None, "files": None, "edits": [], "edits_total": 0, "left_out": [], "ignored": None, "ignored_total": 0, "ignored_rest": None, "unknown": None}
    root = checkout(project)
    if root is None:
        return {**known, "unknown": "The project is not in a Git checkout, so its files are not known"}
    known["repository"] = str(root)
    deadline = time.monotonic() + GIT_SECONDS
    try:
        frozen = source_version.freeze(root, deadline, overlooked=True)
        changed = sorted(source_version.between(root, frozen.on, frozen.commit, deadline))
    except FileNotFoundError:
        return {**known, "unknown": "Git is not installed here, so the commit is not known"}
    except (source_git.SourceError, OSError, subprocess.SubprocessError) as error:
        code = str(error) or type(error).__name__
        with contextlib.suppress(source_git.SourceError, OSError, subprocess.SubprocessError):
            from commands import source_http
            known["commit"] = source_http.head(root, time.monotonic() + GIT_SECONDS)
        return {**known, "unknown": f"Git could not say which files have edits: {code}" if known["commit"] else f"Git could not say the commit: {code}"}
    edits, total = [{"path": name, "sha256": quietly(root / name)} for name in changed[:MAX_EDITS]], len(changed)
    left_out, files = [], frozen.commit
    for name in (*frozen.left_out, *frozen.secrets):
        if not name.endswith("/"):   # A checkout in this one, which follows below.
            left_out.append({"path": name, **looks(root / name)})
    # Git tells only the commit of a checkout in this one, and not what was edited there.
    unknown = []
    for name in sorted({*inner(root), *(name.rstrip("/") for name in frozen.left_out if name.endswith("/"))}):
        if not is_inner(root, name):   # Such as one whose name is no text.
            unknown.append(f"{name} is a checkout of its own that can't be read")
            continue
        part = source(root / name)
        if part["unknown"]:
            unknown.append(f"{name} is a checkout of its own. {part['unknown']}")
            continue
        if name in changed or f"{name}/" in frozen.left_out:
            # It has another commit than the project says, or the project says none.
            edits = [row for row in edits if row["path"] != name] + [{"path": name, "sha256": hashlib.sha256(part["commit"].encode()).hexdigest()}]
        edits += [{**row, "path": f"{name}/{row['path']}"} for row in part["edits"]]
        left_out += [{**row, "path": f"{name}/{row['path']}"} for row in part["left_out"]]
        total += part["edits_total"]
        if part["files"] != part["commit"] or f"{name}/" in frozen.left_out:
            files = hashlib.sha256(f"{files} {name} {part['files']}".encode()).hexdigest()
    # `files` is the ID of all files together: the same files on the same commit always have the same.
    return {**known, "commit": frozen.on, "branch": (frozen.ref or "").removeprefix("refs/heads/") or None, "files": None if unknown else files, "unknown": ". ".join(unknown) or None,
            "edits": edits[:MAX_EDITS], "edits_total": total, "left_out": sorted(left_out, key=lambda row: row["path"])[:MAX_EDITS]}


def inner(root):
    """The submodules that are checked out."""
    try:
        text = text_of(root / ".gitmodules")
    except OSError:
        return []
    names = (name.strip().strip('"') for name in re.findall(r"^\s*path\s*=\s*(.+?)\s*$", text, re.MULTILINE))
    return [name for name in names if is_inner(root, name)]


def is_inner(root, name):
    """Whether this is a checkout in the other one, and no link, which would lead out of it."""
    place = root.resolve() / name
    return os.path.exists(place / ".git") and place.resolve() == place != root.resolve() and root.resolve() in place.parents


def end_of(path, most):
    """The last bytes of a file as text. A container can have put a link or a pipe there, which would lead out of its folder or never answer."""
    with spt_version.opened(path, links=False) as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - most))
        return stream.read(most).decode("utf-8", "replace")


def text_of(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        return stream.read(MAX_RECORD).decode("utf-8", "replace")


def looks(path):
    """What changes when somebody writes a file again. A checksum would take long for a large file, and let others guess a short password."""
    with contextlib.suppress(OSError):
        return look_of(path.lstat())
    return {"bytes": None, "modified": None}


def look_of(about):
    return {"bytes": about.st_size, "modified": f"{about.st_mtime_ns // 10**9}.{about.st_mtime_ns % 10**9:09d}"}


def each_file(source):
    """{path: what tells its content} of the files that are not as the commit has them."""
    return {**{row["path"]: row["sha256"] for row in source["edits"]}, **{row["path"]: f"{row['bytes']} bytes, written {row['modified']}" for row in source["left_out"]}}


def changed_since(run, build=True):
    """What differs now in the files of the project from those of the run: paths, and "commit" if that is another one. None: nobody can say.
    Without `build` only in those that Git keeps or would."""
    was, is_now = run.data["source"], source(Path(run.data["project"]))
    if was["unknown"] or is_now["unknown"]:
        return None
    others = changed_beside_git(run) if build else []
    if was["files"] == is_now["files"] and was["left_out"] == is_now["left_out"]:
        return others
    before, after = each_file(was), each_file(is_now)
    # A file without edits is as its commit has it. So with the same commit, one that is in only one list has changed.
    paths = sorted({*others, *(path for path in before.keys() | after.keys() if before.get(path, 0) != after.get(path, 0))})
    if was["commit"] != is_now["commit"]:
        paths = [f"commit {(was['commit'] or '')[:12]}, now {(is_now['commit'] or '')[:12]}", *paths]
    return paths or [MORE]


def unreadable(path):
    """Whether this user can't read a file or look into a folder. A drive in the project that does not answer is such a folder."""
    try:
        return not path.is_symlink() and not os.access(path, os.R_OK | (os.X_OK if path.is_dir() else 0))
    except OSError:
        return True


def in_git(project):
    """The files of the project that Git keeps, or none if it can't say. No setting of the project starts a program."""
    done = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "ls-files", "-z", "--recurse-submodules"], cwd=project, capture_output=True,
                          env={"PATH": os.environ["PATH"], "HOME": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0"}) if shutil.which("git") else None
    return {os.fsdecode(name) for name in done.stdout.split(b"\0")} if done and done.returncode == 0 else set()


def stays_behind(name, names):
    """Whether this is an object whose source is beside it. No copy for a build gets it, so the build makes it again."""
    return bool(OBJECT.fullmatch(name)) and any(os.path.splitext(name)[0] + end in names for end in SOURCES)


def beside_git(project, folder=None):
    """{path: size and time} of each file that a build can read and that Git does not keep, such as an ignored config.h: in the project, or in this copy of it.
    What no copy for a build gets is left out: see copy_source in run_jobs.py."""
    folder, kept, home, found = str(folder or project), in_git(project), str(spt_folder.current().resolve()), []
    for place, names, files in os.walk(folder):
        inside = os.path.relpath(place, folder)
        if inside != "." and {"CMakeCache.txt", "pyvenv.cfg"} & set(files):
            names[:] = []
            continue
        names[:] = [name for name in names if name not in {*SKIPPED, run_guard.TREE} and os.path.join(place, name) != home]
        hidden = inside != "." and any(part[0] == "." for part in inside.split(os.sep))   # Such as .vscode, whose settings are for no build.
        for name in files:
            if READ.fullmatch(name) and not hidden and name != "compile_commands.json" or COMPILED.fullmatch(name) and not stays_behind(name, files):
                where = os.path.normpath(os.path.join(inside, name))
                if where not in kept:
                    found.append(where)

    def about(where):
        path = os.path.join(folder, where)
        with contextlib.suppress(OSError):
            facts = os.lstat(path)
            # Of a link only its text counts. What it leads to can be missing in a copy. And no copy has a pipe.
            return look_of(facts) if stat.S_ISLNK(facts.st_mode) or stat.S_ISREG(facts.st_mode) and os.access(path, os.R_OK) else None
    return {where: facts for where, facts in zip(found, together(about, found), strict=True) if facts}


def by_look(path):
    """Whether only its size and time tell a change in this file that Git does not keep: see looks."""
    with contextlib.suppress(OSError):
        return path.lstat().st_size > source_version.MAX_FILE or source_version._secret(path.parent, os.fsencode(path.name))
    return False


def one_sum(what):
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()


def tells(path):
    """The checksum of a file that Git does not keep, or of its size and time."""
    return one_sum(looks(path)) if by_look(path) else quietly(path)


def above(project):
    """The place of the project in its checkout, because a record names all files from there."""
    return os.path.relpath(project, checkout(project))


def read_beside_git(project, folder, found):
    """{path: checksum} of what a build finds in `folder`, the copy of the project, before it starts. `found` is beside_git of the project before the copy was made: an edit since then is not in the
    copy, so it counts as one. None for a file that the copy does not have."""
    return dict(zip(found, together(lambda path: one_sum(found[path]) if by_look(Path(project, path)) else quietly(Path(folder, path)), found), strict=True))


def noted_beside_git(project, folder, read):
    """What the record says of these files. `read` is what the build found in `folder`, and now it has run. A file that it made itself has no `sha256`, because the next one makes it too. What it made
    is beside that: somebody's own build can make the same file in the project, such as a config.h, and then they edit it. Not so for a library, because each compiler makes another one."""
    place, made = above(project), [path for path in beside_git(project, folder) if path not in read and not OBJECT.fullmatch(path)]
    # If there are too many, those far down in a folder are mostly somebody else's code.
    names = [*sorted(read, key=lambda path: (path.count("/"), path)), *sorted(made)]
    wrote = [path for path in names[:MAX_EDITS] if path not in read and not COMPILED.fullmatch(path)]
    wrote = dict(zip(wrote, together(lambda path: tells(Path(folder, path)), wrote), strict=True))
    return {"ignored": [{"path": os.path.normpath(os.path.join(place, path)), "sha256": read.get(path), **({"made_sha256": wrote[path]} if wrote.get(path) else {})} for path in names[:MAX_EDITS]],
            "ignored_total": len(names),
            "ignored_rest": one_sum({path: read[path] for path in names[MAX_EDITS:] if path in read and not OBJECT.fullmatch(path)}) if len(names) > MAX_EDITS else None}


def changed_beside_git(run):
    """Which files that the build of this run found beside those of Git are not as they were, are new, or could not be read then."""
    project, was = Path(run.data["project"]), run.data["source"]
    place, root = above(project), checkout(project)
    closed = [path for gap in run.data["gaps"] if gap["code"] == "NOT_COPIED" for path in gap.get("at") or ()]
    found = {os.path.normpath(os.path.join(place, path)) for path in closed if os.path.lexists(project / path) and not unreadable(project / path)}
    if was["ignored"] is None:
        return sorted(found)
    had = {row["path"]: row["sha256"] for row in was["ignored"]}
    known = [path for path, digest in had.items() if digest]
    found |= {path for path, digest in zip(known, together(lambda path: tells(root / path), known), strict=True) if digest != had[path]}
    # An object that is new comes from a compiler: whoever adds one has to name it in a file, and that is the change.
    there = {path: os.path.normpath(os.path.join(place, path)) for path in beside_git(project) if not OBJECT.fullmatch(path)}
    # What the build made itself counts if the next build would find it in the project, and not the same.
    made = {row["path"]: row["made_sha256"] for row in was["ignored"] if row.get("made_sha256")}
    both = {path: name for path, name in there.items() if name in made}
    found |= {name for name, digest in zip(both.values(), together(lambda path: tells(project / path), both), strict=True) if digest != made[name]}
    more = {path: name for path, name in there.items() if name not in had}
    if was["ignored_rest"] is None:
        found |= set(more.values())
    elif one_sum(dict(zip(more, together(lambda path: tells(project / path), more), strict=True))) != was["ignored_rest"]:
        found.add(MORE)
    return sorted(found)


@contextlib.contextmanager
def to_look_at(path):
    """A file whose facts go into a record. For an agent it has to be one that it may use."""
    with open(path, "rb") as stream:
        if run_guard.guard:
            run_guard.guard.reads(stream.fileno())
        yield stream


def checksum(path):
    with to_look_at(path) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def quietly(path):
    """The checksum of a file, or None if it is gone, is no file or cannot be read."""
    try:
        if stat.S_ISLNK(path.lstat().st_mode):
            return hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        return checksum(path) if path.is_file() else None
    except OSError:
        return None


def contents(path):
    """A file or a folder as an input: its checksum, which for a folder follows the names and the bytes of all files in it. A link in it is
    left out, because what it leads to is not in the folder. The fuzzer takes no folder with one."""
    path, files, size, total = Path(path), 0, 0, hashlib.sha256()
    if path.is_file():
        return {"path": str(path), "sha256": checksum(path), "files": 1, "bytes": path.stat().st_size}
    for place, names, found in os.walk(path):
        names.sort()
        for name in sorted(found):
            one = Path(place, name)
            with contextlib.suppress(FileNotFoundError):
                if not one.is_symlink() and one.is_file():
                    total.update(os.fsencode(one.relative_to(path)) + b"\0" + checksum(one).encode() + b"\n")
                    files, size = files + 1, size + one.stat().st_size
    return {"path": str(path), "sha256": total.hexdigest(), "files": files, "bytes": size}


# Secrets

# A name that stands before a password, also with something in front of it, as in PGPASSWORD or -DAPI_TOKEN.
NAMED = (r"(?:[\w.-]*(?:password|passwd|passphrase|token|secret|credentials?|api[-_]?key|private[-_]?key|secret[-_]?key|access[-_]?key|authorization)"
         r"|(?:[\w.-]*[^A-Za-z])?(?:pass|pwd|pat|auth|jwt|pin))(?:[-_](?:key|id|value))?")
WORDS = re.compile(r"""(?:[^\s;&|<>()'"\\]|\\[^\n]|'[^']*'|"(?:[^"\\]|\\.)*")+""", re.DOTALL)   # as the shell takes them
# NAME=value, "name": "value" and Name: value. A colon alone says little, as in Token:Parser.
ASSIGNED = re.compile(rf"""(?<![A-Za-z0-9])(?!(?:OLD)?PWD=)(?i:{NAMED})(?:["']?\s*\+?=\s*|["']\s*:\s*|:\s+)""")
HEADER = re.compile(rf"(?i){NAMED}:\s*")   # after curl -H
HEADS = re.compile(r"-[A-Za-z]*H|--header")
PLAIN = re.compile(r"(?i)|on|off|yes|no|true|false|none|null|int|string|[0-9]{1,3}")   # A switch, such as WITH_TOKEN=ON, is no secret.
FLAG = re.compile(rf"(?i)--?{NAMED}")
USER = re.compile(r"-[A-Za-z]*[uU]|--(?:proxy-)?user")   # curl takes name:password there
USER_IN_ONE = re.compile(r"(-u|--(?:proxy-)?user=)[^\s:]+:")
IN_ADDRESS = re.compile(r"(?i)(?:https?|ftps?)://([^/\s]+)@|[a-z][a-z0-9+.-]*://[^/\s:@]*:([^/\s]+)@")
BY_LOOKS = re.compile(r"\b(?:gh[opsur]_\w{10,}|github_pat_\w{10,}|glpat-[\w-]{10,}|xox[a-z]-[\w-]{10,}|AKIA[A-Z0-9]{12,}|eyJ[\w-]{10,}\.[\w.-]+)|(?i:\bbearer\s+)(?=[\w.~+/=-]*[0-9])([\w.~+/=-]{6,})")
ASKS_P = ("sshpass", "login", "mysql", "mysqldump", "mysqladmin", "mariadb")   # -p has their password, and something else in other programs
COLON = re.compile(rf"(?i)^--?{NAMED}:|^--header={NAMED}:\s*")
WEAK = re.compile(r"(?i)(?:^|[^a-z])(?:(auth)|pin)[\"']?\s*\+?[:=]?\s*$")   # These two names also stand before ordinary words.
VARIABLE = re.compile(r'"?\$(?:\w+|\{\w+\})?"?')   # The name of a variable tells nothing.


def without_secrets(line):
    """A command as it may be written down, and the values that were taken out of it. It hides a word too many rather than one too few."""
    found, made, at, before, program = [], [], 0, "", ""

    def hide(value, *more):
        found.extend(one for one in (value, *more) if one and one != HIDDEN)
        return HIDDEN

    def ordinary(name, value):
        """Whether this value is a switch or a plain word, and no secret."""
        weak = WEAK.search(name)
        return PLAIN.fullmatch(value) or weak and not (re.search(r"\d", value) or len(value) > 7 if weak[1] else re.fullmatch(r"\d{4,}|(?=.*\d)\S{8,}", value))

    def cleaned(raw, word):
        """A word of the command without its secret, or None if it has none."""
        scheme = re.fullmatch(r"(?i)bearer|basic|token|digest", word) and HEADER.fullmatch(before)   # as in Authorization: Bearer
        if HIDDEN in word or VARIABLE.fullmatch(raw) or scheme or PLAIN.fullmatch(word):
            return None
        if re.fullmatch(r"-[a-z]*c|eval", before) and re.search(r"[\s;&|]", word):   # A command in the command
            return command_in(word)
        if FLAG.fullmatch(before) and ordinary(before, word):
            return None
        if FLAG.fullmatch(before) or HEADER.fullmatch(before) or before == "-p" and program in ASKS_P:
            return hide(word, raw)
        if program == "curl" and USER.fullmatch(before) and ":" in word:
            return f"{word.partition(':')[0]}:{hide(word.partition(':')[2])}"
        if program in ASKS_P and re.match(r"-p.", word):
            return f"-p{hide(word[2:])}"
        for pattern in (ASSIGNED, COLON, *([HEADER] if HEADS.fullmatch(before) else []), *([USER_IN_ONE] if program == "curl" else [])):
            if match := pattern.search(word):
                value, as_typed = word[match.end():], raw.partition(match[0])[2]
                if ordinary(match[0], value) or VARIABLE.fullmatch(as_typed):
                    continue
                command_in(value)   # It can have more than one.
                # A tool can print only the last part of "Bearer abc".
                return word[:match.end()] + hide(value, as_typed, as_typed[2:-1] if as_typed.startswith("$'") else "", value.split("&")[0], *(part for part in re.split("[\"']+", as_typed) if len(part) > 5), *(part for part in re.split(r"""[\s"'{},&]+""", value) if len(part) > 5))
        text = word
        for pattern in (IN_ADDRESS, BY_LOOKS):
            for match in reversed(list(pattern.finditer(text))):
                number = next((number for number in range(1, pattern.groups + 1) if match[number]), 0)
                if "/git@" not in match[0]:
                    text = text[:match.start(number)] + hide(match[number], match[number].partition(":")[2]) + text[match.end(number):]
        if text != word:
            return text
        return command_in(word) if re.search(r"[\s;&|]", word) else None

    def command_in(word):
        text, more = without_secrets(word)
        found.extend(more)
        return text if more else None
    for match in WORDS.finditer(line):
        raw, between = match[0], line[at:match.start()]
        if re.search(r"[;&|\n(]", between.replace("\\\n", "")):
            before = program = ""
        try:
            word = "".join(shlex.split(raw)) or ""
        except ValueError:
            word = raw
        text = cleaned(raw, word)
        made += [between, raw if text is None else text if re.fullmatch(r"[\w@%+=:,./*-]+", text) else shlex.quote(text)]
        # After "Authorization:" without quotes, the word Bearer is not yet the secret.
        if not (HEADER.fullmatch(before) and re.fullmatch(r"(?i)bearer|basic|token|digest", word)):
            before = word
        if Path(word).name in (*ASKS_P, "curl"):
            program = Path(word).name
        at = match.end()
    return "".join(made) + line[at:], list(dict.fromkeys(found))


def scrubbed(text, secrets):
    for value in sorted(secrets, key=len, reverse=True):
        # A short one is also a part of ordinary words.
        text = text.replace(value, HIDDEN) if len(value) > 3 else re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", lambda _: HIDDEN, text)
    return text


# The programs that a run made

SKIPPED = {".git", "node_modules", "CMakeFiles"}   # CMake tries its compiler in the last one.


def files_in(folder):
    """{path: (time, size, number)} of each file that can be a program, to see later which are new."""
    found = {}
    for place, names, files in os.walk(folder):
        names[:] = [name for name in names if name not in SKIPPED]
        for name in files:
            with contextlib.suppress(OSError):
                path = os.path.join(place, name)
                about = os.lstat(path)
                if stat.S_ISREG(about.st_mode) and (about.st_mode & 0o111 or ".so" in name):
                    found[path] = about.st_mtime_ns, about.st_size, about.st_ino
    return found


def test_logs(folder, since):
    """CTest's own logs that were written since then. They have each try of a test, and the next run writes over them."""
    for place, names, files in os.walk(folder):
        names[:] = [name for name in names if name not in SKIPPED]
        if "LastTest.log" in files and place.endswith("/Testing/Temporary"):
            with contextlib.suppress(OSError):
                about = os.lstat(path := Path(place, "LastTest.log"))
                if stat.S_ISREG(about.st_mode) and about.st_mtime_ns >= since:
                    yield path


def made_since(folder, before):
    """The programs and shared libraries below the folder that are new or other ones than `before`."""
    made = []
    for path, about in sorted(files_in(folder).items()):
        if before.get(path) != about and (facts := program(path)):
            made.append({"path": str(Path(path).relative_to(folder)), **facts})
    return made


def program(path):
    """What tells a program from every other one, and the compilers that wrote their name into it. None if it is no Linux program."""
    try:
        with to_look_at(path) as stream:
            if stream.read(4) != b"\x7fELF" or os.fstat(stream.fileno()).st_size < 64:
                return None
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                kind, build_id, compilers = elf(data)
                return None if kind == 1 else {"sha256": hashlib.sha256(data).hexdigest(), "build_id": build_id, "compilers": compilers, "bytes": len(data)}
    except (OSError, ValueError):
        return None


def is_program(path):
    """The same question with one look at the head of the file, for many files."""
    try:
        with to_look_at(path) as stream:
            head = stream.read(64)
            return head[:4] == b"\x7fELF" and len(head) == 64 and int.from_bytes(head[16:18], "little" if head[5] == 1 else "big") in (2, 3)
    except (OSError, ValueError):
        return False


def compilers_of(path):
    """The compilers that wrote their name into an object file."""
    with open(path, "rb") as stream:
        if stream.read(4) != b"\x7fELF" or os.fstat(stream.fileno()).st_size < 64:
            return []
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return elf(data)[2]


def elf(data):
    """(type, build ID, compilers) of a program. What a damaged one does not tell is left out."""
    order, wide = "<" if data[5] == 1 else ">", data[4] == 2
    kind, build_id, compilers = struct.unpack_from(f"{order}H", data, 16)[0], None, []
    with contextlib.suppress(struct.error, IndexError, ValueError, OverflowError):
        table, = struct.unpack_from(f"{order}{'Q' if wide else 'I'}", data, 40 if wide else 32)
        size, count, names = struct.unpack_from(f"{order}HHH", data, 58 if wide else 46)

        def section(number):
            if wide:
                name, form, _, _, offset, length = struct.unpack_from(f"{order}IIQQQQ", data, table + number * size)
            else:
                name, form, _, _, offset, length = struct.unpack_from(f"{order}6I", data, table + number * size)
            return name, form, data[offset:offset + length] if form in (1, 3, 7) and length < 1 << 20 else b""
        titles = section(names)[2]
        for number in range(min(count, 4096)):
            name, form, raw = section(number)
            if form == 7 and raw[12:16] == b"GNU\0" and struct.unpack_from(f"{order}I", raw, 8)[0] == 3:
                build_id = raw[16:16 + min(struct.unpack_from(f"{order}I", raw, 4)[0], 64)].hex() or None
            elif form == 1 and titles[name:name + 9] == b".comment\0":
                compilers = sorted({text.decode("utf-8", "replace") for text in raw.split(b"\0") if text})[:20]
    return kind, build_id, compilers


def made_by(path):
    """The runs that made this program, as (run, what the record says of it, "sha256" or "build_id"). A copy that was stripped has other bytes and the same build ID."""
    facts = program(path)
    if facts is None:
        raise Problem("NO_PROGRAM", f"{path} is no Linux program that can be read.")
    rows = [(run, row) for run in every() for row in run.data.get("made", [])]
    for key in ("sha256", "build_id"):
        if same := [(run, row, key) for run, row in rows if facts[key] and row.get(key) == facts[key]]:
            return same
    return []


# Two runs

def differences(one, other):
    """What the one run was done with and the other was not, as {what, first, second}. Not when they ran, and not what came out."""
    found = []

    def compare(what, first, second):
        if first != second:
            found.append({"what": what, "first": first, "second": second})
    a, b = one.data, other.data
    compare("kind", a["kind"], b["kind"])
    compare("project", a["project"], b["project"])
    compare("commit", a["source"]["commit"], b["source"]["commit"])
    edits = [each_file(data["source"]) for data in (a, b)]
    if None not in (a["source"]["ignored"], b["source"]["ignored"]):   # What a build for the fuzzer read beside them, if both are one.
        edits = [{**{row["path"]: row["sha256"] for row in data["source"]["ignored"] if row["sha256"]}, **one} for data, one in zip((a, b), edits, strict=True)]
    if edits[0] != edits[1]:
        # Only the files that differ, because both can have many.
        other_files = sorted(path for path in edits[0].keys() | edits[1].keys() if edits[0].get(path, 0) != edits[1].get(path, 0))
        compare("edits", *({path: (one[path] or "deleted") if path in one else "no edit" for path in other_files} for one in edits))
    elif a["source"]["commit"] == b["source"]["commit"] and a["source"]["files"] != b["source"]["files"]:
        compare("edits", *(f"{data['source']['edits_total']} files, more than a record names, as a whole {(data['source']['files'] or 'not known')[:12]}" for data in (a, b)))
    elif None not in (a["source"]["ignored"], b["source"]["ignored"]):
        compare("edits", *(f"files that Git ignores, more than a record names, as a whole {(data['source']['ignored_rest'] or 'none')[:12]}" for data in (a, b)))
    compare("SPT", a["spt"]["version"], b["spt"]["version"])
    images = [{row["for"]: row for row in data["images"]} for data in (a, b)]
    for purpose in sorted(images[0].keys() | images[1].keys()):
        rows = [one.get(purpose) or {} for one in images]
        if rows[0].get("id") != rows[1].get("id"):
            compare(f"image {purpose}", *(f"{row['name']} {row['id'].removeprefix('sha256:')[:12]}" if row else None for row in rows))
    compare("compiler", a["compiler"], b["compiler"])
    for name in sorted(a["options"].keys() | b["options"].keys()):
        # The version of the compiler says more, and where a command was taken from changes nothing.
        if name not in ("command_from", "in_tree") and (name != "compiler" or a["compiler"] == b["compiler"]):
            compare(f"option {name}", a["options"].get(name), b["options"].get(name))
    inputs = [[(row["path"], row["sha256"]) for row in data["inputs"]] for data in (a, b)]
    if inputs[0] != inputs[1]:
        compare("inputs", *([f"{row['path']}, {row['files']} files, {row['sha256'][:12]}" for row in data["inputs"]] for data in (a, b)))
    vulnerabilities = [{row["for"]: f"{row['version'] or 'no date'}, {row['sha256'][:12]}" for row in data["data"]} for data in (a, b)]
    for purpose in sorted(vulnerabilities[0].keys() | vulnerabilities[1].keys()):
        compare(f"data {purpose}", *(one.get(purpose) for one in vulnerabilities))
    return found


def unseen(one, other):
    """Why two runs without a difference can still have had another source, or None. Only a build for the fuzzer looks at the files that Git ignores."""
    run = next((run for run in (one, other) if run.data["source"]["ignored"] is None and not run.data["source"]["unknown"]), None)
    if run and Path(run.data["project"]).is_dir() and beside_git(Path(run.data["project"])):
        return f"{run.name.capitalize()} did not look at the files that Git ignores, such as a config.h. So nobody knows whether these were the same."
    return None


def doubt(one, other):
    """Why nobody can say whether two runs had the same source, or None."""
    return next((f"{run.name.capitalize()}: {run.data['source']['unknown']}" for run in (one, other) if run.data["source"]["unknown"]), None)


# What a list says

def living():
    """The IDs of the runs that have a container now, or None if Docker does not say it."""
    try:
        done = subprocess.run(["docker", "ps", "--no-trunc", "--filter", f"label={LABEL}", "--format", f'{{{{.Label "{LABEL}"}}}}'],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return set(done.stdout.split()) if done.returncode == 0 else None


def state(run, alive=...):
    """finished, failed, stopped, running, killed, damaged, or unknown if nobody can say it from here. `alive` is what living() gave."""
    if run.problem:
        return "damaged"
    if run.data["ended"]:
        return run.data["ended"]["how"]
    here, there = machine(), run.data["machine"]
    if (there["name"], there["id"]) != (here["name"], here["id"]):
        return "unknown"
    if there["boot"] == here["boot"] and process(run.data["process"]["pid"]) == run.data["process"]:
        return "running"
    alive = living() if alive is ... else alive
    if alive is None or run.id in alive:
        return "unknown" if alive is None else "running"
    # It can have ended since its record was read.
    later = read(run.folder)
    run.data = later.data or run.data
    return run.data["ended"]["how"] if run.data["ended"] else "killed"


def results_gone(run):
    """Whether the results of a run are not where its record says. One that failed can have none."""
    return not run.problem and (run.data["ended"] or {}).get("how") != "failed" and not Path(run.data["results"]).exists()


def words(line):
    """A command as a list, for showing it. It can have quotes that a shell would refuse."""
    try:
        return shlex.split(line)
    except ValueError:
        return [line]
