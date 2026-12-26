"""Copy one local Ghidra project into the reader's private folder, and say which of its programs is open.

Ghidra writes into a project that it opens, and upstream saves a changed
program when it closes one. So the reader opens only its own copy, and
deletes it at the end. The project itself is only read.

Upstream answers `shared: false` also for a project of a Ghidra Server, and
Ghidra connects to that server while it opens the project. Nothing in a reply
shows it. So prepare() looks at the files before Ghidra does.
"""

import contextlib
import hashlib
import os
import shutil
import signal
import stat
from contextlib import contextmanager
from pathlib import Path
from posixpath import basename, dirname, join
from xml.parsers import expat

from . import saved, wire
from .config import ReaderError, require
from .local_mcp import LocalMcpError, ensure_no_server_env
from .research import MIN_FREE
from .routes import leaf


# The folder of the copy in the reader's private folder.
FOLDER = "local"
CONFIGURATION = Path("/run/spt")
BLOCK = 1024 * 1024
MAX_PROPERTIES = 64 * 1024
# Ghidra puts its files four folders deep. Python cannot delete a copy that is a thousand deep.
MAX_DEPTH = 100
# Any of these in the properties of a project binds it to a server.
SERVER = {"SERVER", "PORT_NUMBER", "REPOSITORY_NAME"}
# The copy always gets these properties, so whatever else the original says cannot reach Ghidra.
PROPERTIES = b"""<?xml version="1.0" encoding="UTF-8"?>
<FILE_INFO>
    <BASIC_INFO>
        <STATE NAME="OWNER" TYPE="string" VALUE="reader" />
    </BASIC_INFO>
</FILE_INFO>
"""
NEEDED = "The folder must hold exactly one Ghidra project: the file NAME.gpr and the folder NAME.rep."
UNREADABLE = "The reader's user may not read every file and folder of the project."
# What upstream lists for a program. A save changes the version, but not that of a file that is checked out.
STATE = ("content_type", "version", "latest_version", "is_versioned", "is_checked_out", "is_checked_out_exclusive")


def _refuse(code, message):
    raise LocalMcpError(code, message)


def _find(directory):
    """Return the name of the one project in a folder. Refuse it while Ghidra has it open."""
    try:
        found = os.listdir(directory) if stat.S_ISDIR(os.lstat(directory).st_mode) else []
    except FileNotFoundError:
        found = []
    except OSError:
        _refuse("PROJECT_UNREADABLE", UNREADABLE)
    names = [name.removesuffix(".gpr") for name in found if name.endswith(".gpr")]
    if len(names) != 1 or not leaf(names[0]):
        _refuse("PROJECT_NOT_FOUND", NEEDED)
    if not {f"{names[0]}.lock", f"{names[0]}.lock~"}.isdisjoint(found):
        _refuse("PROJECT_OPEN", "The project has a lock file. Close it in Ghidra first.")
    return names[0]


def _state(info):
    """Return what changes when a file is written or replaced, also if the writer sets the old time again."""
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino


def _files(directory, name):
    """Return the state of each file of the project, and None for each folder."""
    found, left = {}, [f"{name}.gpr", f"{name}.rep"]
    # The windows and views of the Ghidra user. Opening such a view connects to a server or opens another project.
    skipped = f"{name}.rep/projectState"
    while left:
        path = left.pop()
        info = os.lstat(directory / path)
        if stat.S_ISDIR(info.st_mode):
            if path.count("/") > MAX_DEPTH:
                _refuse("PROJECT_INVALID", f"{name}.rep has more folders inside each other than Ghidra makes.")
            found[path] = None
            left += [f"{path}/{child}" for child in os.listdir(directory / path)]
        elif not stat.S_ISREG(info.st_mode):
            _refuse("PROJECT_HAS_LINKS", f"The project holds a link or a special file: {path}")
        elif path != skipped:
            found[path] = _state(info)
    return {path: found[path] for path in sorted(found, key=os.fsencode)}


def _programs(folder, name):
    """Return the state of each file of the copy that holds a part of a program.

    Ghidra itself writes the others: the properties, what it keeps for a user, its index of the files, and
    scratch files that come and go while a program is open.
    """
    top, found = str(folder / f"{name}.rep"), {}
    for parent, folders, files in os.walk(top):
        if parent == top:
            folders[:] = [child for child in folders if child != "user"]
            continue
        for file in files:
            if not file.startswith(("~index.", "~journal.")) and not file.endswith(".ps"):
                path = join(parent, file)
                try:
                    found[path] = _state(os.lstat(path))
                except FileNotFoundError:
                    found[path] = None
    return found


def _read(path):
    return os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb")


def _on_server(path):
    """True if the properties of the project name a Ghidra Server."""
    with _read(path) as source:
        # What is cut here no longer parses, or it is only text after the last element.
        data = source.read(MAX_PROPERTIES)
    names = set()

    def refuse(*_):
        raise ValueError("a document type")

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = refuse
    parser.StartElementHandler = lambda _, attributes: names.add(attributes.get("NAME"))
    parser.Parse(data, True)
    return not SERVER.isdisjoint(names)


def _copy(source, target, properties, tell):
    """Copy one file and return the digest of the original. tell() gets the size of each block."""
    digest = hashlib.sha256()
    with _read(source) as ours, open(target, "xb") as copy:
        while chunk := ours.read(BLOCK):
            digest.update(chunk)
            tell(len(chunk))
            if not properties:
                copy.write(chunk)
        if properties:
            copy.write(PROPERTIES)
    return digest.hexdigest()


@contextmanager
def _stoppable():
    """Let a stop signal or Ctrl-C end prepare() at once. The caller then deletes what is there."""
    def stop(*_):
        raise KeyboardInterrupt

    before = {number: signal.signal(number, stop) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


def size(directory):
    """How many bytes the project has. prepare() finds what is wrong with it."""
    with contextlib.suppress(OSError, LocalMcpError):
        return sum(state[0] for state in _files(directory, _find(directory)).values() if state)
    return 0


@_stoppable()
def prepare(directory, home, progress=None):
    """Copy the project in `directory` into the private folder `home`, or refuse it. Return the Project.

    The digest of the project is what sha256sum prints for its own list of all
    files, sorted by their bytes. projectState is not part of it. progress() gets
    how many bytes are copied, and how many there are.
    """
    ensure_no_server_env()
    if CONFIGURATION.exists():
        _refuse("SERVER_WRITE_FORBIDDEN",
                f"Refusing to start on a local project with reader settings at {CONFIGURATION}. Remove that mount.")
    name = _find(directory)
    properties = f"{name}.rep/project.prp"
    try:
        files = _files(directory, name)
        if files[f"{name}.gpr"] is None or files[f"{name}.rep"] is not None or not files.get(properties):
            _refuse("PROJECT_NOT_FOUND", NEEDED)
        on_server = _on_server(directory / properties)
    except (ValueError, expat.ExpatError):
        _refuse("PROJECT_INVALID", f"{properties} is not as Ghidra writes it.")
    except FileNotFoundError:
        _refuse("PROJECT_NOT_FOUND", NEEDED)
    except OSError:
        _refuse("PROJECT_UNREADABLE", UNREADABLE)
    if on_server:
        _refuse("PROJECT_ON_SERVER", "The project is connected to a Ghidra Server. Read it from that server.")
    sizes = [state[0] for state in files.values() if state]
    # Ghidra writes a program that it opens a second time, next to the copy.
    needed = sum(sizes) + max(sizes) + MIN_FREE
    free = shutil.disk_usage(home).free
    if free < needed:
        # What the guide says: twice the project, plus 1 GB.
        advised = 2 * sum(sizes) + 2 ** 30
        _refuse("NO_ROOM_FOR_COPY", f"The start needs {needed >> 20} MiB in /tmp, and {free >> 20} MiB are free. "
                f"A session can need {advised >> 20} MiB.")
    digest, changed = hashlib.sha256(), "The project changed while it was copied. Close it in Ghidra first."
    folder = home / FOLDER
    folder.mkdir()
    copied = 0

    def tell(size):
        nonlocal copied
        copied += size
        if progress:
            progress(copied, sum(sizes))

    try:
        for path, state in files.items():
            if state is None:
                (folder / path).mkdir()
            else:
                line = f"{_copy(directory / path, folder / path, path == properties, tell)}  {path}\n"
                digest.update(os.fsencode(line))
        same = _files(directory, name) == files and _find(directory) == name
    except PermissionError:
        _refuse("PROJECT_UNREADABLE", UNREADABLE)
    except FileNotFoundError:
        _refuse("PROJECT_CHANGED", changed)
    except OSError:
        _refuse("COPY_FAILED", "The project could not be copied to /tmp.")
    if not same:
        _refuse("PROJECT_CHANGED", changed)
    return Project(name, folder, digest.hexdigest())


def discard(home):
    """Delete the copy, also a half made one."""
    shutil.rmtree(home / FOLDER, ignore_errors=True)


class Project:
    """Says which program is open: one program in the reader's own copy of a local project.

    It has the parts of saved.Server for the session, and those of config.Settings for the backend.
    """

    local = True
    # The copy is deleted, so the session does not close what it opened.
    disposable = True
    id = None

    def __init__(self, name, folder, sha256):
        self.project = name
        self.folder = folder
        self.sha256 = sha256
        # How upstream listed each program right after it was opened.
        self.listed = {}
        # The files of all programs, as start() finds them. Upstream may write only one flag into them.
        self.files = None

    # For the backend.

    def backend(self, home):
        """The backend gets no variable and no option that names a server."""
        return {}, []

    async def start(self, upstream):
        status = await upstream.call("server_status")
        require(status.get("connected") is False and status.get("credentials_configured") is False,
                "UNEXPECTED_SESSION")
        try:
            reply = await upstream.call("open_project", path=str(self.folder / f"{self.project}.gpr"))
        except wire.ProtocolError:
            raise ReaderError("PROJECT_NOT_OPENED") from None
        require(reply.get("project") == self.project and reply.get("local_project_dir") == str(self.folder)
                and reply.get("shared") is False and "repository" not in reply, "PROJECT_NOT_OPENED")
        self.files = _programs(self.folder, self.project)

    async def stop(self, upstream):
        """Nothing to do. The backend ends next, and then the copy goes."""

    # For the session.

    def source(self, program):
        return {key: program[key] for key in ("project", "program_path", "project_sha256", "binary_sha256")}

    def program(self, selection, count):
        """Return the record of a program that was just opened, without its handle. opened() adds what Ghidra knows."""
        return dict(project=self.project, program_path=selection["program_path"], project_sha256=self.sha256,
                    function_count=count)

    def same_project(self, selection):
        """There is only one project."""

    async def _list(self, client, folder):
        view, cut = await saved._listing(client, "list_project_files", folder=folder)
        require(view["project_name"] == self.project and view["current_folder"] == folder)
        require(type(view["folders"]) is list and type(view["files"]) is list
                and all(leaf(name) for name in view["folders"])
                and all(leaf(row["name"]) and row["path"] == join(folder, row["name"])
                        and type(row["content_type"]) is str for row in view["files"]))
        return view, cut

    async def _folder(self, client, path):
        """List one folder that can be reached without a link.

        Upstream also lists and opens through a link, and a link can lead to a server.
        """
        folder = "/"
        view, cut = await self._list(client, folder)
        for name in path.split("/")[1:] if path != "/" else ():
            if name not in view["folders"]:
                raise cut or ReaderError("PATH_NOT_FOUND")
            folder = join(folder, name)
            view, cut = await self._list(client, folder)
        return view, cut

    async def browse(self, client, path):
        """Return the sorted rows and the cut error, or None when the folder is complete. A link is `other`."""
        view, cut = await self._folder(client, path)
        rows = [dict(name=name, path=join(path, name), kind="folder") for name in view["folders"]]
        rows += [dict(name=row["name"], path=row["path"],
                      kind="program" if row["content_type"] == "Program" else "other") for row in view["files"]]
        return sorted(rows, key=lambda row: row["name"]), cut

    async def find(self, client, selection):
        path = selection["program_path"]
        view, cut = await self._folder(client, dirname(path))
        kinds = [row["content_type"] for row in view["files"] if row["path"] == path]
        if not kinds and basename(path) not in view["folders"]:
            raise cut or ReaderError("PATH_NOT_FOUND")
        require(kinds == ["Program"], "NOT_A_PROGRAM")

    async def check(self, client, selection):
        """Check that the program to open is still in the files that were copied. find() has checked its kind."""
        self._unchanged()

    def accepts(self, path, reply):
        """Ghidra opens most programs of the copy for writing. The project itself is out of its reach.

        opened() checks the name, because the program can be closed again there.
        """

    def _unchanged(self):
        require(_programs(self.folder, self.project) == self.files, "UNSAFE_WORKING_COPY")

    async def _row(self, client, path):
        view, _ = await self._list(client, dirname(path))
        row, = [row for row in view["files"] if row["path"] == path]
        return {key: row[key] for key in STATE}

    async def opened(self, upstream, program, name):
        """Remember the files as they are now, and refuse a program that is not as it was saved.

        `name` is the name in the program. The first open of a program that was never analyzed saves a flag.
        No other open may save anything.
        """
        path, before = program["program_path"], self.files
        self.listed[path] = await self._row(upstream, path)
        self.files = _programs(self.folder, self.project)
        # Ghidra keeps the old name in the program when its file is renamed, and upstream answers with that one.
        # So this comes first: a read of such a program looks like an answer about another one.
        require(name == basename(path), "PROGRAM_RENAMED")
        program.update((await upstream.read("get_program_options", program=path, group="Program Information")).value)
        require(self.files == before or not program["analyzed"], "UNSAFE_WORKING_COPY")

    def same_version(self, program, token):
        version = self.listed[program["program_path"]]["version"]
        require(token.get("file_version", version) == version, "UNSAFE_WORKING_COPY")

    async def confirm(self, client, program):
        path = program["program_path"]
        require(await self._row(client, path) == self.listed[path], "UNSAFE_WORKING_COPY")
        self._unchanged()
