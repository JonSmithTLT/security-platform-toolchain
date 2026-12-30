"""Validate server and working-copy identity for one read-only Ghidra project."""

from posixpath import basename, dirname, join

from . import rebatch, wire
from .config import ReaderError, require
from .routes import leaf


def count(value, expected):
    return type(value) is int and value == expected


def remote_path(row):
    name, path = row["name"], row["path"]
    require(leaf(name))
    # The 7.1 bridge doubles the slash for a child of the repository root only.
    return "/" + name if path == "//" + name else path


async def _listing(client, tool, **arguments):
    """Return a reply and the cut error if upstream marked it as cut short."""
    try:
        with rebatch.keeping():
            return await client.call(tool, **arguments), None
    except wire.ProtocolError as exc:
        if not exc.cut:
            raise
        return exc.value, exc


async def repository_list(client):
    """Return the sorted names and the cut error, or None when the list is complete."""
    data, cut = await _listing(client, "server_repositories")
    names = data["repositories"]
    require(type(names) is list and all(leaf(item) for item in names))
    # The count of a cut list is not a total.
    require((cut is not None or count(data["count"], len(names))) and len(names) == len(set(names)))
    return sorted(names), cut


async def repositories(client):
    names, cut = await repository_list(client)
    if cut is not None:
        raise cut
    return names


async def visible(client, repository):
    names, cut = await repository_list(client)
    if repository not in names:
        # A name missing from a cut list may still exist.
        if cut is not None:
            raise cut
        raise ReaderError("REPOSITORY_NOT_FOUND")


async def browse(client, repository, path):
    """Return the sorted rows and the cut error, or None when the folder is complete."""
    await visible(client, repository)
    data, cut = await _listing(client, "server_repository_files", repo=repository, path=path)
    require(data["repository"] == repository and data["path"] == path)
    folders, files = data["folders"], data["files"]
    require(type(folders) is list and type(files) is list
            and (cut is not None or count(data["total_count"], len(folders) + len(files))))
    rows = []
    for name in folders:
        require(leaf(name))
        rows.append(dict(name=name, path=join(path, name), kind="folder", revision=None))
    for item in files:
        full = remote_path(item)
        require(full == join(path, item["name"]) and type(item["type"]) is str and item["type"])
        program = item["type"] == "Program"
        revision = item["version"] if program else None
        require(not program or (type(revision) is int and revision > 0))
        rows.append(dict(name=item["name"], path=full, kind="program" if program else "other", revision=revision))
    require(len({row["name"] for row in rows}) == len(rows))
    return sorted(rows, key=lambda row: row["name"]), cut


async def _exists(client, repository, path):
    """Raise PATH_NOT_FOUND if a complete list of a folder on the way does not have the path, or NOT_A_PROGRAM."""
    folder, names = "/", path.split("/")[1:]
    for at, name in enumerate(names):
        try:
            rows, cut = await browse(client, repository, folder)
        except (wire.ProtocolError, ReaderError):
            # Then nobody knows, and the first error stands.
            return
        kind = next((row["kind"] for row in rows if row["name"] == name), None)
        if cut is not None and kind is None:
            return
        require(kind == "folder" or kind is not None and at == len(names) - 1, "PATH_NOT_FOUND")
        require(kind == "program" or at < len(names) - 1, "NOT_A_PROGRAM")
        folder = join(folder, name)


async def revision(client, repository, path, expected=None):
    """The newest saved revision of a program, which must be the expected one if there is one."""
    row = await client.call("server_repository_file", repo=repository, path=path)
    require(remote_path(row) == path and row["name"] == basename(path) and row["type"] == "Program",
            "PROGRAM_MISMATCH")
    require(type(row["version"]) is int and row["version"] > 0)
    require(expected in (None, row["version"]), "REVISION_MISMATCH")
    return row["version"]


async def working_copy(client, repository, path, expected):
    parent = dirname(path)
    view = await client.call("list_project_files", folder=parent)
    require(view["project_name"] == repository and view["current_folder"] == parent)
    files = [row for row in view["files"] if row["path"] == path]
    require(len(files) == 1, "PROGRAM_MISMATCH")
    file = files[0]
    require(file["content_type"] == "Program" and file["is_versioned"] is True
            and file["is_checked_out"] is False and file["is_checked_out_exclusive"] is False,
            "UNSAFE_WORKING_COPY")
    require(count(file["version"], expected) and count(file["latest_version"], expected), "REVISION_MISMATCH")


async def confirm(client, program):
    args = program["repository"], program["program_path"], program["revision"]
    await working_copy(client, *args)
    await revision(client, *args)


class Server:
    """Says which program is open: one saved revision in a repository of a Ghidra Server.

    local_project.Project has the same parts for a program of a local project. The session asks this object
    for everything that differs between the two.
    """

    local = False
    # The session closes what it opened on a server.
    disposable = False

    def __init__(self, name):
        self.name = name
        # The open project. It has the name of its repository.
        self.project = None

    def source(self, program):
        return {"server": self.name, **{key: program[key] for key in ("repository", "program_path", "revision")}}

    def program(self, selection, count):
        """Return the record of a program that was just opened, without its handle."""
        return dict(repository=selection["repository"], program_path=selection["program_path"],
                    revision=selection["revision"], function_count=count, read_only=True)

    def same_project(self, selection):
        require(self.project in (None, selection["repository"]), "OTHER_REPOSITORY")

    async def browse(self, client, **folder):
        return await browse(client, **folder)

    async def find(self, client, selection):
        """Check that the server has this program, and this revision of it if one was asked for. Return the revision."""
        await visible(client, selection["repository"])
        try:
            return await revision(client, selection["repository"], selection["program_path"], selection.get("revision"))
        except wire.ProtocolError as exc:
            # Upstream has the same error for a path that does not exist and for a failure.
            if str(exc) == "TOOL_ERROR":
                await _exists(client, selection["repository"], selection["program_path"])
            raise

    async def open_project(self, client, selection):
        repository = selection["repository"]
        project = await client.call("open_project", path=client.project_url(repository))
        self.project = repository
        require(project["project"] == project["repository"] == repository and project["shared"] is True,
                "PROGRAM_MISMATCH")

    async def check(self, client, selection):
        """Check the file of the project that open_program will open."""
        await working_copy(client, selection["repository"], selection["program_path"], selection["revision"])

    def accepts(self, path, reply):
        """Check how upstream opened the program. On a server it has the name of its file, and is read-only."""
        require(reply["name"] == basename(path), "PROGRAM_MISMATCH")
        require(reply["read_only"] is True, "UNSAFE_WORKING_COPY")

    async def opened(self, upstream, program, name):
        """Check what can be wrong with a program that is open now, and read what else its record says."""

    def same_version(self, program, token):
        require(token.get("file_version", program["revision"]) == program["revision"], "REVISION_MISMATCH")

    async def confirm(self, client, program):
        await confirm(client, program)


async def verify_open(client, programs):
    view = await client.call("list_open_programs")
    require(count(view["count"], len(programs)) and type(view["programs"]) is list
            and len(view["programs"]) == len(programs))
    remaining = {p["program_path"]: p for p in programs}
    for row in view["programs"]:
        expected = remaining.pop(row["path"])
        require(row["name"] == basename(expected["program_path"])
                and count(row["function_count"], expected["function_count"]), "PROGRAM_MISMATCH")
        require(row.get("has_multiple_address_spaces", False) is False, "UNSUPPORTED_ADDRESS_SPACE")
    require(not remaining)
