"""A local Ghidra project: the checks before Ghidra sees it, the private copy, its hash, and a session on it."""

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from posixpath import basename, dirname
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import local_project, research, responses, routes, service, wire
from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.local_mcp import LocalMcpError
from commands.ghidra_reader.session import Reader
from test_reader_research import SAMPLE, Lab


ROOT = Path(__file__).parents[1]
OWNER = '<STATE NAME="OWNER" TYPE="string" VALUE="someone" />'
PROPERTIES = '<?xml version="1.0" encoding="UTF-8"?>\n<FILE_INFO><BASIC_INFO>{}</BASIC_INFO></FILE_INFO>\n'
CONTENT = {
    "work.gpr": b"",
    "work.rep/project.prp": PROPERTIES.format(OWNER).encode(),
    "work.rep/projectState": b"<PROJECT />",
    "work.rep/idata/~index.dat": b"VERSION=1\n",
    "work.rep/idata/00/00000001.prp": b"a program",
    "work.rep/idata/00/~00000001.db/db.2.gbf": b"\0data" * 500,
    "work.rep/user/~index.dat": b"VERSION=1\n",
}
# The command that docs/tasks/ghidra-local.md gives for the hash of a project.
RECIPE = ("find NAME.gpr NAME.rep -type f ! -path NAME.rep/projectState -print0 | LC_ALL=C sort -z | "
          "xargs -0 sha256sum | sha256sum")


@pytest.fixture(autouse=True)
def alone(monkeypatch, tmp_path):
    """No setting of the machine that runs the tests may count."""
    for name in list(os.environ):
        if name.upper().startswith(("GHIDRA_SERVER_", "SPT_GHIDRA_")):
            monkeypatch.delenv(name)
    monkeypatch.setattr(local_project, "CONFIGURATION", tmp_path / "no-configuration")


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    for name, data in CONTENT.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
    (folder / "work.rep/versioned").mkdir()
    (folder / "notes.txt").write_text("not part of the project")
    return folder


@pytest.fixture
def home(tmp_path):
    (tmp_path / "home").mkdir()
    return tmp_path / "home"


def state(folder):
    """Everything about a folder that a write could change."""
    return {str(path.relative_to(folder)): (path.lstat().st_mode, path.lstat().st_mtime_ns,
                                            path.read_bytes() if path.is_file() else None)
            for path in [folder, *folder.rglob("*")]}


def refused(directory, home):
    with pytest.raises(LocalMcpError) as failure:
        local_project.prepare(directory, home)
    return failure.value.code


# The copy.

def test_the_copy_has_every_file_but_the_windows_and_properties_of_its_user(project, home):
    for path in [*project.rglob("*"), project]:
        path.chmod(0o550 if path.is_dir() else 0o440)
    before = state(project)
    found = local_project.prepare(project, home)
    assert state(project) == before
    copy = home / "local"
    assert (found.project, found.folder) == ("work", copy)
    files = {str(path.relative_to(copy)): path.read_bytes() for path in copy.rglob("*") if path.is_file()}
    assert files == {**{name: data for name, data in CONTENT.items() if name != "work.rep/projectState"},
                     "work.rep/project.prp": local_project.PROPERTIES}
    assert (copy / "work.rep/versioned").is_dir()
    # Ghidra must be able to write here, also when the original is read-only.
    assert all(os.access(path, os.W_OK) for path in [copy, *copy.rglob("*")])
    assert not local_project._on_server(copy / "work.rep/project.prp")
    local_project.discard(home)
    assert list(home.iterdir()) == []


@pytest.mark.skipif(not all(map(shutil.which, ("bash", "find", "sort", "xargs", "sha256sum"))), reason="needs findutils")
def test_the_hash_is_what_the_command_in_the_guide_prints(project, home):
    assert RECIPE in (ROOT / "docs/tasks/ghidra-local.md").read_text(encoding="utf-8")
    printed = subprocess.run(["bash", "-c", RECIPE.replace("NAME", "work")], cwd=project, timeout=30,
                             capture_output=True, text=True, check=True).stdout
    assert local_project.prepare(project, home).sha256 == printed.split()[0]


def test_the_hash_moves_with_the_saved_files_only(project, home):
    def digest():
        local_project.discard(home)
        return local_project.prepare(project, home).sha256

    first = digest()
    lines = [f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(CONTENT.items())
             if name != "work.rep/projectState"]
    assert first == hashlib.sha256("".join(lines).encode()).hexdigest()
    (project / "work.rep/projectState").write_text("<PROJECT><TOOL /></PROJECT>")
    (project / "notes.txt").write_text("changed")
    os.utime(project / "work.gpr", (1, 1))
    assert digest() == first
    program = project / "work.rep/idata/00/00000001.prp"
    program.write_bytes(b"b program")
    second = digest()
    program.rename(program.with_name("00000002.prp"))
    assert len({first, second, digest()}) == 3


# The refusals. Each has its own code, and none leaves anything behind.

def put(name, text=""):
    return lambda folder: (folder / name).write_text(text)


def properties(text):
    return put("work.rep/project.prp", text)


@pytest.mark.parametrize("change,code", [
    (put("work.lock"), "PROJECT_OPEN"),
    (put("work.lock~"), "PROJECT_OPEN"),
    (properties(PROPERTIES.format('<STATE NAME="SERVER" TYPE="string" VALUE="example.invalid" />')),
     "PROJECT_ON_SERVER"),
    (properties(PROPERTIES.format('<STATE NAME="REPOSITORY_NAME" TYPE="string" VALUE="r" />')), "PROJECT_ON_SERVER"),
    (properties(PROPERTIES.format('<STATE NAME="PORT&#95;NUMBER" TYPE="int" VALUE="13100" />')), "PROJECT_ON_SERVER"),
    (properties("not xml"), "PROJECT_INVALID"),
    (properties('<?xml version="1.0"?><!DOCTYPE F [<!ENTITY a "SERVER">]><F><S NAME="&a;" /></F>'), "PROJECT_INVALID"),
    (properties("<F>" + " " * local_project.MAX_PROPERTIES + "</F>"), "PROJECT_INVALID"),
    (properties(""), "PROJECT_INVALID"),
    (lambda folder: (folder / "work.rep/project.prp").unlink(), "PROJECT_NOT_FOUND"),
    (lambda folder: (folder / "work.gpr").unlink(), "PROJECT_NOT_FOUND"),
    (put("other.gpr"), "PROJECT_NOT_FOUND"),
    (lambda folder: shutil.rmtree(folder / "work.rep"), "PROJECT_NOT_FOUND"),
    (lambda folder: shutil.rmtree(folder), "PROJECT_NOT_FOUND"),
    (lambda folder: (folder / "work.rep/idata/00/link").symlink_to("/etc/passwd"), "PROJECT_HAS_LINKS"),
    (lambda folder: (folder / "work.rep/idata/01").symlink_to("00"), "PROJECT_HAS_LINKS"),
    (lambda folder: os.mkfifo(folder / "work.rep/pipe"), "PROJECT_HAS_LINKS"),
    (lambda folder: (folder / "work.rep" / "/".join("d" * 102)).mkdir(parents=True), "PROJECT_INVALID"),
])
def test_a_project_that_the_reader_cannot_use_is_refused(change, code, project, home):
    change(project)
    assert refused(project, home) == code
    assert list(home.iterdir()) == []


def test_a_link_in_the_place_of_the_folder_or_of_the_project_is_refused(project, home, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(project)
    assert refused(link, home) == "PROJECT_NOT_FOUND"
    (project / "work.rep").rename(tmp_path / "elsewhere")
    (project / "work.rep").symlink_to(tmp_path / "elsewhere")
    assert refused(project, home) == "PROJECT_HAS_LINKS"


def test_a_refusal_says_where_to_look(project, home, monkeypatch):
    def message():
        with pytest.raises(LocalMcpError) as failure:
            local_project.prepare(project, home)
        return failure.value.message

    size = sum(len(data) for name, data in CONTENT.items() if name != "work.rep/projectState")
    with monkeypatch.context() as patch:
        patch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=0))
        assert f"A session can need {(2 * size + 2 ** 30) >> 20} MiB" in message()
    with monkeypatch.context() as patch:
        patch.setattr(local_project, "CONFIGURATION", project)
        assert f"{project}. Remove that mount" in message()
    (project / "work.rep/idata/00/link").symlink_to("/etc/passwd")
    assert message().endswith(": work.rep/idata/00/link")
    (project / "work.rep/idata/00/link").unlink()
    (project / "work.rep/project.prp").write_text("not xml")
    assert message().startswith("work.rep/project.prp ")


@pytest.mark.parametrize("call,part", [("listdir", "00"), ("open", "00"), ("listdir", "project")])
def test_what_the_user_may_not_read_is_named_as_such(call, part, project, home, tmp_path, monkeypatch):
    real = getattr(os, call)

    def denied(path, *arguments, **options):
        # Root can read everything, and tests can run as root.
        if part in str(path).removeprefix(str(tmp_path)):
            raise PermissionError
        return real(path, *arguments, **options)

    monkeypatch.setattr(os, call, denied)
    assert refused(project, home) == "PROJECT_UNREADABLE"


@pytest.mark.parametrize("name", ["GHIDRA_SERVER_HOST", "ghidra_server_password", "SPT_GHIDRA_CONFIG"])
def test_a_server_setting_is_refused(name, project, home, monkeypatch):
    monkeypatch.setenv(name, "x")
    assert refused(project, home) == "SERVER_WRITE_FORBIDDEN"


def test_a_mounted_configuration_is_refused(project, home, monkeypatch, tmp_path):
    monkeypatch.setattr(local_project, "CONFIGURATION", tmp_path)
    assert refused(project, home) == "SERVER_WRITE_FORBIDDEN"


def test_the_room_for_the_copy_and_for_opening_its_largest_file_is_checked_first(project, home, monkeypatch):
    sizes = [len(data) for name, data in CONTENT.items() if name != "work.rep/projectState"]
    needed = sum(sizes) + max(sizes) + research.MIN_FREE
    free = [needed - 1, needed]
    monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=free.pop(0)))
    assert refused(project, home) == "NO_ROOM_FOR_COPY"
    assert list(home.iterdir()) == []
    local_project.prepare(project, home)


def test_a_disk_that_fills_up_during_the_copy_is_a_failed_copy(project, home, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(local_project, "_copy", full)
    assert refused(project, home) == "COPY_FAILED"


def replaced(folder, name="work.rep/idata/00/~00000001.db/db.2.gbf"):
    """Put another file in the place of one, with its size and its time."""
    file = folder / name
    info, new = file.stat(), file.with_name("new")
    new.write_bytes(b"x" * info.st_size)
    os.utime(new, ns=(info.st_atime_ns, info.st_mtime_ns))
    new.replace(file)


@pytest.mark.parametrize("change,code", [
    (put("work.lock"), "PROJECT_OPEN"),
    (replaced, "PROJECT_CHANGED"),
    (put("work.rep/idata/00/00000001.prp", "changed"), "PROJECT_CHANGED"),
    (put("work.rep/idata/00/new"), "PROJECT_CHANGED"),
    (lambda folder: (folder / "work.rep/idata/00/00000001.prp").unlink(), "PROJECT_CHANGED"),
    (lambda folder: (folder / "work.gpr").unlink(), "PROJECT_CHANGED"),
])
def test_a_project_that_changes_while_it_is_copied_is_refused(change, code, project, home, monkeypatch):
    real, left = local_project._copy, [None]

    def copy(source, *arguments):
        done = real(source, *arguments)
        if left:
            left.clear()
            change(project)
        return done

    monkeypatch.setattr(local_project, "_copy", copy)
    assert refused(project, home) == code


def test_a_file_that_becomes_a_link_is_not_followed(project, tmp_path):
    (tmp_path / "secret").write_text("secret")
    (project / "link").symlink_to(tmp_path / "secret")
    with pytest.raises(OSError):
        local_project._copy(project / "link", tmp_path / "copy", False, None)
    assert not (tmp_path / "copy").exists()


# A stop.

def arguments(*request):
    parser = argparse.ArgumentParser()
    service.arguments(parser.add_subparsers(dest="task"))
    return parser.parse_args(request)


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
@pytest.mark.parametrize("moment", ["look", "copy", "session"])
def test_a_stopped_session_leaves_no_copy(moment, number, project, home, monkeypatch):
    copies = []

    def stop():
        copies.append((home / "local").is_dir())
        os.kill(os.getpid(), number)

    class Backend:
        def __init__(self, *_, **__):
            pass

        async def __aenter__(self):
            if moment == "session":
                stop()
            await asyncio.sleep(10)
            pytest.fail("the stop did not arrive")

        async def __aexit__(self, *_):
            pass

    if moment != "session":
        step = {"look": "_on_server", "copy": "_copy"}[moment]
        monkeypatch.setattr(local_project, step, lambda *_: stop() or pytest.fail("the start went on"))
    monkeypatch.setattr(service.transport, "connected", Backend)
    before = signal.getsignal(number)
    with pytest.raises((asyncio.CancelledError, KeyboardInterrupt)):
        asyncio.run(service.run(home, arguments("mcp", "--local-project", str(project))))
    assert copies == [moment != "look"] and list(home.iterdir()) == []
    assert signal.getsignal(number) == before


def test_a_stop_does_not_wait_for_a_silent_client():
    """The client keeps its end open and says nothing more, as an idle one does."""
    program = ("import asyncio\nfrom commands.ghidra_reader import service\n"
               "async def run():\n"
               "    lines = service._lines()\n"
               "    print(repr(await anext(lines)), flush=True)\n"
               "    await asyncio.wait_for(anext(lines), 0.2)\n"
               "try:\n    asyncio.run(run())\n"
               "except TimeoutError:\n    print('stopped', flush=True)\n")
    child = subprocess.Popen([sys.executable, "-c", program], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        child.stdin.write("{\"text\": \"\u00e9\"}\n".encode())
        child.stdin.flush()
        assert child.wait(20) == 0
        assert child.stdout.read().split(b"\n")[1:] == [b"stopped", b""]
    finally:
        child.kill()
        child.wait(20)
        child.stdin.close()
        child.stdout.close()


def test_the_input_ends_with_the_client():
    program = ("import asyncio\nfrom commands.ghidra_reader import service\n"
               "async def run():\n    return [line async for line in service._lines()]\n"
               "print(ascii(asyncio.run(run())))\n")
    done = subprocess.run([sys.executable, "-c", program], cwd=ROOT, input=b"one\n\xfftwo\nthree", timeout=20,
                          capture_output=True)
    assert (done.returncode, done.stdout.strip()) == (0, rb"['one\n', '\ufffdtwo\n', 'three']")


@pytest.mark.parametrize("local", [False, True])
def test_only_a_local_session_reads_its_input_itself(local, monkeypatch):
    given = []

    @asynccontextmanager
    async def stdio_server(**options):
        given.append(options)
        yield None, None

    class Server:
        def __init__(self, *_, **__):
            pass

        def list_tools(self):
            return lambda function: function

        def call_tool(self, **_):
            return lambda function: function

        def create_initialization_options(self):
            pass

        async def run(self, *_):
            pass

    for name, module in (("mcp", SimpleNamespace(types=None)), ("mcp.server.lowlevel", SimpleNamespace(Server=Server)),
                         ("mcp.server.stdio", SimpleNamespace(stdio_server=stdio_server))):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(service, "_lines", lambda: "our own reader")
    place = local_project.Project("work", FOLDER, SHA256) if local else None
    asyncio.run(service.serve(Reader(None, "example", research=True, project=place)))
    assert given == [{"stdin": "our own reader" if local else None}]


# The option.

def test_only_the_mcp_server_takes_a_local_project(project, home, monkeypatch):
    seen = []

    class Stop(Exception):
        pass

    def connected(settings, home, **options):
        seen.append((settings, options))
        raise Stop

    monkeypatch.setattr(service.transport, "connected", connected)
    monkeypatch.setattr(service.config, "load", lambda: pytest.fail("no server settings are read"))
    with pytest.raises(Stop):
        asyncio.run(service.run(home, arguments("mcp", "--local-project", str(project))))
    (settings, options), = seen
    assert type(settings) is local_project.Project and options == {"research": True, "heap_mb": 2048, "asked_cores": "half"}
    for task in ("browse", "read", "export", "repositories"):
        assert "--local-project" not in service_help(task)


def service_help(task):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="task")
    service.arguments(commands)
    return commands.choices[task].format_help()


# A session.

FOLDER = Path("/reader/local")
SHA256 = "ab" * 32
BINARY = "cd" * 32
FILES = ["/raw", "/a", "/b", "/c", "/d/main", "/d/deep/e"]
STATE = {"version": 1, "latest_version": 1, "is_versioned": False, "is_checked_out": False,
         "is_checked_out_exclusive": False, "is_read_only": False}


class Bench(Lab):
    """The programs of a local project, and two links in it that Ghidra would follow."""

    def __init__(self, folder=FOLDER):
        super().__init__()
        self.folder = folder
        self.files = {path: {**STATE, "path": path, "name": basename(path), "content_type": "Program"}
                      for path in FILES}
        for path, kind in (("/link", "ProgramLink"), ("/folder link", "FolderLink")):
            self.files[path] = {**STATE, "path": path, "name": basename(path), "content_type": kind}
        self.status = {"connected": False, "host": "localhost", "port": 13100, "credentials_configured": False}
        self.project = {"success": True, "project": "work", "shared": False, "local_project_dir": str(folder)}
        # Programs whose file was renamed, that an older Ghidra saved, and with several address spaces.
        self.renamed, self.older, self.segmented = set(), set(), set()
        # What the open of a program does to the copy.
        self.write = lambda path: None
        self.analyzed = {"/raw": None}
        self.binary = BINARY

    def server_status(self):
        return self.status

    def open_project(self, path):
        assert path == str(self.folder / "work.gpr")
        return self.project

    def list_project_files(self, folder):
        below = {path for name in self.files for path in [dirname(name)] if path != "/"}
        folders = sorted(basename(path) for path in {*below, "/d", "/d/deep"} if dirname(path) == folder)
        return {"project_name": "work", "current_folder": folder, "folders": folders,
                "files": [dict(row) for path, row in self.files.items() if dirname(path) == folder]}

    def open_program(self, path, auto_analyze):
        assert self.files[path]["content_type"] == "Program", "a link was opened"
        if path == "/raw" and self.files[path]["version"] == 1:
            # Upstream saves a flag into a program that was never analyzed.
            self.files[path].update(version=2, latest_version=2)
        self.write(path)
        return {**super().open_program(path, auto_analyze), "read_only": False, "name": self.name(path)}

    def name(self, path):
        return "old name" if path in self.renamed else basename(path)

    def list_open_programs(self):
        listed = super().list_open_programs()
        for row in listed["programs"]:
            row["has_multiple_address_spaces"] = row["path"] in self.segmented
        return listed

    def get_functions(self, program, functions, fields):
        reply = super().get_functions(program, functions, fields)
        for row in reply["functions"].values():
            row["revision"] = {"unsaved_changes": program in self.older}
        return reply

    def answer_get_change_token(self, program):
        return {**super().answer_get_change_token(program), "program": self.name(program),
                "unsaved_changes": program in self.older}

    def answer_get_program_options(self, program, group):
        flags = [("Executable SHA256", "STRING_TYPE", self.binary),
                 ("Analyzed", "BOOLEAN_TYPE", self.analyzed.get(program, "true"))]
        rows = [{"name": name, "type": kind, "value": value, "default_value": "", "is_default": False,
                 "registered": False} for name, kind, value in flags if value is not None]
        return {"program": self.name(program), "group": group, "options": rows, "count": len(rows)}

    def server_repositories(self):
        raise AssertionError("a local session asked a server")

    server_repository_file = server_repository_files = close_project = server_repositories


def source(path):
    return {"project": "work", "program_path": path, "project_sha256": SHA256, "binary_sha256": BINARY}


def session(work, lab=None, **options):
    async def run():
        upstream = lab or Bench()
        place = local_project.Project("work", upstream.folder, SHA256)
        await place.start(upstream)
        async with Reader(upstream, None, research=True, project=place, **options) as reader:
            return await work(reader, upstream)
    return asyncio.run(run())


async def opened(reader, path):
    result = await reader.dispatch("open_program", {"program_path": path})
    responses.validate_result("open_program", result, True)
    assert result["status"] == "ok" and result["source"] == source(path), result
    return result["records"][0]


async def failed(reader, tool, code, session="open", **arguments):
    result = await reader.dispatch(tool, arguments)
    assert result["status"] in ("error", "partial") and result["records"] == [] and result["source"] is None
    assert (result["error"]["code"], result["error"]["session"]) == (code, session)


def test_a_program_is_opened_from_the_copy_and_named_by_the_project_and_its_hash():
    async def work(reader, upstream):
        row = await opened(reader, "/d/main")
        assert row == {"program_id": row["program_id"], **source("/d/main"), "analyzed": True, "function_count": 3,
                       "listed_function_count": 3, "import_count": 0}
        listed = await reader.dispatch("programs", {})
        assert listed["records"] == [row]
        page = await reader.dispatch("functions", {"program_id": row["program_id"], "offset": 0, "limit": 2})
        assert page["status"] == "ok" and page["source"] == source("/d/main")
        # An answer about a local program is never valid as one of a server program, nor the other way round.
        for tool, result in (("programs", listed), ("functions", page)):
            with pytest.raises(ValueError):
                responses.validate_result(tool, result)
    session(work)


def test_a_folder_is_listed_and_a_link_is_never_followed():
    async def work(reader, upstream):
        listed = await reader.dispatch("browse", {"path": "/"})
        assert {row["path"]: row["kind"] for row in listed["records"]} == {
            "/a": "program", "/b": "program", "/c": "program", "/raw": "program", "/d": "folder",
            "/link": "other", "/folder link": "other"}
        assert [set(row) for row in listed["records"]] == [{"name", "path", "kind"}] * 7
        deep = await reader.dispatch("browse", {"path": "/d/deep"})
        assert [row["path"] for row in deep["records"]] == ["/d/deep/e"]
        await failed(reader, "browse", "PATH_NOT_FOUND", path="/folder link")
        await failed(reader, "browse", "PATH_NOT_FOUND", path="/a")
        await failed(reader, "open_program", "PATH_NOT_FOUND", program_path="/folder link/main")
        await failed(reader, "open_program", "PATH_NOT_FOUND", program_path="/d/none")
        for path in ("/link", "/folder link", "/d", "/d/deep"):
            await failed(reader, "open_program", "NOT_A_PROGRAM", program_path=path)
        assert "open_program" not in upstream.events and upstream.opened == []
        await opened(reader, "/d/deep/e")
    session(work)


def test_the_inputs_are_those_of_a_local_project():
    async def work(reader, upstream):
        await failed(reader, "open_program", "INVALID_ARGUMENT", repository="r", program_path="/a", revision=1)
        await failed(reader, "browse", "INVALID_ARGUMENT", repository="r", path="/")
        await failed(reader, "browse", "INVALID_ARGUMENT")
        with pytest.raises(ReaderError, match="UNKNOWN_TOOL"):
            await reader.dispatch("repositories", {})
    session(work)


def test_four_programs_can_be_open_and_nothing_is_closed_at_the_end():
    async def work(reader, upstream):
        rows = [await opened(reader, path) for path in ("/a", "/b", "/c", "/d/main")]
        await failed(reader, "open_program", "PROGRAM_LIMIT", program_path="/raw")
        assert (await reader.dispatch("close_program", {"program_id": rows[0]["program_id"]}))["status"] == "ok"
        await opened(reader, "/raw")
        upstream.events.clear()
        return upstream
    # The copy is thrown away, so the session ends without another call.
    assert session(work).events == []


@pytest.mark.parametrize("flag,analyzed", [("true", True), ("false", False), (None, False)])
def test_a_program_that_was_never_analyzed_opens_and_says_so(flag, analyzed):
    async def work(reader, upstream):
        upstream.analyzed["/raw"] = flag
        row = await opened(reader, "/raw")
        assert row["analyzed"] is analyzed and upstream.files["/raw"]["version"] == 2
        # The flag that upstream saved at the first open is not a change of the program.
        assert (await reader.dispatch("programs", {}))["records"] == [row]
        await reader.dispatch("close_program", {"program_id": row["program_id"]})
        assert (await opened(reader, "/raw"))["analyzed"] is analyzed
    session(work)


@pytest.mark.parametrize("value", [None, "", "none", BINARY.upper()])
def test_a_hash_that_upstream_does_not_give_is_null(value):
    async def work(reader, upstream):
        upstream.binary = value
        result = await reader.dispatch("open_program", {"program_path": "/a"})
        assert result["status"] == "ok" and result["source"] == {**source("/a"), "binary_sha256": None}
    session(work)


@pytest.mark.parametrize("change", [
    lambda lab: lab.files["/a"].update(version=2),
    lambda lab: lab.files["/a"].update(is_checked_out=True),
    lambda lab: lab.files["/a"].update(content_type="ProgramLink"),
    lambda lab: lab.files.pop("/a"),
    lambda lab: lab.tokens.update({"/a": "b2"}),
    lambda lab: lab.version.update(file_version=7),
])
def test_a_change_of_the_saved_file_or_in_memory_ends_the_session(change):
    async def work(reader, upstream):
        row = await opened(reader, "/a")
        change(upstream)
        await failed(reader, "functions", "INCONSISTENT_RESULT" if "/a" not in upstream.files
                     else "UNSAFE_WORKING_COPY", session="ended", program_id=row["program_id"], offset=0, limit=2)
        await failed(reader, "browse", "SESSION_ENDED", session="ended", path="/")
    session(work)


@pytest.fixture
def copied(project, home):
    """The lab on a real copy, because the reader looks at its files."""
    return Bench(local_project.prepare(project, home).folder)


PROGRAM = "work.rep/idata/00/~00000001.db/db.2.gbf"


@pytest.mark.parametrize("change", [
    replaced,
    put(PROGRAM, "changed"),
    put("work.rep/idata/00/~00000001.db/db.3.gbf"),
    put("work.rep/versioned/new"),
    lambda folder: (folder / PROGRAM).unlink(),
    lambda folder: shutil.rmtree(folder / "work.rep/idata/00"),
])
@pytest.mark.parametrize("moment", ["before", "open", "closed"])
def test_a_change_of_a_program_in_the_copy_ends_the_session(moment, change, copied):
    """Upstream reports none of these. It lists a checked-out file with the same version after a save."""
    async def work(reader, upstream):
        if moment != "before":
            row = await opened(reader, "/a")
        if moment == "closed":
            await reader.dispatch("close_program", {"program_id": row["program_id"]})
        change(upstream.folder)
        if moment == "open":
            await failed(reader, "functions", "UNSAFE_WORKING_COPY", session="ended",
                         program_id=row["program_id"], offset=0, limit=2)
        else:
            await failed(reader, "open_program", "UNSAFE_WORKING_COPY", session="ended", program_path="/a")
            assert len(upstream.opened) == 0
    session(work, copied)


def test_what_ghidra_writes_beside_the_programs_is_no_change(copied):
    async def work(reader, upstream):
        row = await opened(reader, "/a")
        for name in ("project.prp", "projectState", "user/~index.dat", "user/00000000.prp", "idata/~index.dat",
                     "idata/~index.bak", "idata/~journal.bak", "idata/00/~00000001.db/save1.ps"):
            put("work.rep/" + name, "written")(upstream.folder)
        (upstream.folder / "work.rep/idata/01").mkdir()
        assert (await reader.dispatch("programs", {}))["records"] == [row]
        await opened(reader, "/b")
    session(work, copied)


def test_a_scratch_file_that_goes_away_during_the_check_does_no_harm(copied, monkeypatch):
    put("work.rep/idata/00/~00000001.db/save1.ps")(copied.folder)
    real = os.lstat

    def lstat(path, *arguments, **options):
        if str(path).endswith((".ps", "db.2.gbf")):
            raise FileNotFoundError
        return real(path, *arguments, **options)

    whole = local_project._programs(copied.folder, "work")
    monkeypatch.setattr(os, "lstat", lstat)
    found = local_project._programs(copied.folder, "work")
    # A file of a program that is gone is a change, and no error.
    assert found == {**whole, str(copied.folder / PROGRAM): None} != whole


@pytest.mark.parametrize("path,code", [("/raw", None), ("/a", "UNSAFE_WORKING_COPY")])
def test_only_the_open_of_a_program_that_was_never_analyzed_may_save(path, code, copied):
    async def work(reader, upstream):
        upstream.write = lambda path: put(PROGRAM, "a flag")(upstream.folder)
        if code:
            return await failed(reader, "open_program", code, session="ended", program_path=path)
        row = await opened(reader, path)
        upstream.write = lambda path: None
        assert (await reader.dispatch("programs", {}))["records"] == [row]
        await reader.dispatch("close_program", {"program_id": row["program_id"]})
        await opened(reader, "/b")
    session(work, copied)


@pytest.mark.parametrize("trait,code", [
    ("renamed", "PROGRAM_RENAMED"), ("segmented", "UNSUPPORTED_ADDRESS_SPACE")])
@pytest.mark.parametrize("path", ["/b", "/raw"])
def test_a_program_that_cannot_be_read_is_closed_and_the_others_stay_open(path, trait, code):
    async def work(reader, upstream):
        row = await opened(reader, "/a")
        getattr(upstream, trait).add(path)
        for _ in range(2):
            await failed(reader, "open_program", code, program_path=path)
            assert upstream.opened == ["/a"]
        assert (await reader.dispatch("programs", {}))["records"] == [row]
        result = await reader.dispatch("functions", {"program_id": row["program_id"], "offset": 0, "limit": 2})
        assert result["status"] == "ok"
        await opened(reader, "/c")
    session(work)


def test_a_program_of_an_older_ghidra_is_converted_in_memory():
    async def work(reader, upstream):
        upstream.older.add("/a")
        row = await opened(reader, "/a")
        assert row["converted"] is True
        result = await reader.dispatch("functions", {"program_id": row["program_id"], "offset": 0, "limit": 2})
        assert result["status"] == "ok"
        await reader.dispatch("close_program", {"program_id": row["program_id"]})
        assert upstream.converted == set()
    session(work)


def test_a_program_that_changes_while_it_is_open_was_not_converted():
    async def work(reader, upstream):
        row = await opened(reader, "/a")
        upstream.older.add("/a")
        await failed(reader, "functions", "UNSAFE_WORKING_COPY", session="ended", program_id=row["program_id"],
                     offset=0, limit=2)
    session(work)


@pytest.mark.parametrize("change", [
    lambda lab: lab.status.update(connected=True),
    lambda lab: lab.status.update(credentials_configured=True),
    lambda lab: lab.project.update(shared=True),
    lambda lab: lab.project.update(repository="r"),
    lambda lab: lab.project.update(project="other"),
    lambda lab: lab.project.update(local_project_dir="/project"),
])
def test_the_backend_must_have_no_server_and_only_the_copy_open(change):
    lab = Bench()
    change(lab)
    with pytest.raises(ReaderError, match="^(UNEXPECTED_SESSION|PROJECT_NOT_OPENED)$"):
        session(None, lab)


def test_a_project_that_upstream_does_not_open_has_its_own_code():
    lab = Bench()

    def refuse(path):
        raise wire.ProtocolError("UPSTREAM_ERROR")

    lab.open_project = refuse
    with pytest.raises(ReaderError, match="^PROJECT_NOT_OPENED$"):
        session(None, lab)


def test_a_research_answer_names_the_local_source(monkeypatch):
    monkeypatch.setitem(research.TOOLS, "find_sample", SAMPLE)

    async def work(reader, upstream):
        first, second = [(await opened(reader, path))["program_id"] for path in ("/a", "/d/main")]
        one = await reader.dispatch("find_sample", {"program_ids": [first], "text": "north"})
        assert one["status"] == "ok" and one["source"] == source("/a")
        assert one["records"][0]["programs"] == [{"program": "a", "program_id": first, **source("/a")}]
        two = await reader.dispatch("find_sample", {"program_ids": [first, second], "text": "north"})
        assert two["source"] is None
        assert [row["program_path"] for row in two["records"][0]["programs"]] == ["/a", "/d/main"]
        for result in (one, two):
            research.validate_result("find_sample", result, True)
            assert responses._Validator(research.output_schema()).is_valid(result)
            with pytest.raises(ValueError):
                research.validate_result("find_sample", result)
        upstream.tokens["/a"] = "b2"
        moved = await reader.dispatch("find_sample", {"program_ids": [first], "text": "north"})
        assert moved["error"]["code"] == "UNSAFE_WORKING_COPY" and moved["error"]["session"] == "ended"
    session(work)


def test_the_tool_list_of_a_local_project_says_nothing_of_a_server():
    place = local_project.Project("work", FOLDER, SHA256)
    reader, server = (Reader(None, None, research=True, project=project)
                      for project in (place, None))
    listed = {tool["name"]: tool for tool in service.listing(reader)}
    other = {tool["name"]: tool for tool in service.listing(server)}
    assert set(listed) == set(other) - {"repositories"}
    changed = {name for name in listed if listed[name]["inputSchema"] != other[name]["inputSchema"]}
    assert changed == {"browse", "open_program"}
    assert set(listed["open_program"]["inputSchema"]["properties"]) == {"program_path"}
    assert set(listed["browse"]["inputSchema"]["properties"]) == {"path"}
    text = json.dumps(list(listed.values()))
    assert not any(word in text for word in ("repository", '"server"', '"revision"'))
    said = service.instructions(reader)
    assert said == service.LOCAL + service.RESEARCH and "revision" not in said
    # The research tools and their schemas are the same in both modes.
    assert all(listed[name] == other[name] for name in research.TOOLS)


def test_the_local_tools_replace_tools_of_the_server():
    assert set(routes.LOCAL_TOOLS) < set(routes.TOOLS)
