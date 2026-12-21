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


async def revision(client, repository, path, expected):
    row = await client.call("server_repository_file", repo=repository, path=path)
    require(remote_path(row) == path and row["name"] == basename(path) and row["type"] == "Program",
            "PROGRAM_MISMATCH")
    require(count(row["version"], expected), "REVISION_MISMATCH")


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
