"""Search Ghidra exports, repositories and documents on this machine, without Ghidra."""

import argparse
import json
import os
import sys
from pathlib import Path

from commands import search_files, search_index, search_jobs, source_http


INDEX = Path.home() / ".local/share/spt-search/index.sqlite"


def status(index, root=None, projects=None):
    """What is indexed, what is missing from it, and what still has to be indexed."""
    try:
        collections = search_index.collections(index)
    except search_index.Problem:
        if Path(index).exists():
            raise
        collections = []
    result = {"collections": collections, "jobs": [], "unfinished": [], "unreadable": [], "too_deep": []}
    if Path(index).with_name("jobs.sqlite").exists():
        result["jobs"] = search_jobs.jobs(index)
    if root is not None:
        result["unfinished"], result["unreadable"] = search_jobs.problems(root)
        result["too_deep"] = search_jobs.too_deep(root)
    if projects is not None:
        result["not_readable_repositories"] = source_http.list_repositories(projects)["skipped"]
    return result


def run(args):
    index = args.index
    if args.command == "import":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return search_index.add(index, args.export)
    if args.command == "import-files":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sources, skipped = search_files.found(args.projects, args.documents)
        done = []
        for source in sources:
            listed, details = source.list()
            done.append(search_index.add_files(index, details, source.digest, listed, source.read))
        return {"collections": done, "not_readable_repositories": skipped or []}
    if args.command == "remove":
        search_index.require(index.is_file(), "INDEX_UNAVAILABLE")
        return search_index.remove(index, args.collection)
    if args.command == "status":
        return status(index)
    if args.command == "search":
        return search_index.search(index, args.query, collection=args.collection, kind=args.kind, field=args.field,
                                   limit=args.limit, cursor=args.cursor)
    return search_index.evidence(index, args.evidence, field=args.field, offset=args.offset)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--index", type=Path, default=INDEX, help="default: %(default)s")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("import", help="add or update the program of one finished export", allow_abbrev=False)
    command.add_argument("export", type=Path, help="folder that export-verbose wrote")
    command = commands.add_parser("import-files", help="add or update repositories and documents", allow_abbrev=False)
    command.add_argument("--projects", type=Path, help="folder that contains your checkouts")
    command.add_argument("--documents", type=Path, help="folder with text documents")
    commands.add_parser("status", help="show the indexed collections and what is missing from them", allow_abbrev=False)
    command = commands.add_parser("search", help="find code, strings, types and text", allow_abbrev=False)
    command.add_argument("query", help="words, a number, an address or \"a phrase\"; a final * matches any ending")
    command.add_argument("--collection", help="a name from status, or a part of one")
    command.add_argument("--kind", choices=search_index.GROUPS)
    command.add_argument("--field", choices=search_index.FIELDS, help="search only this part of each record")
    command.add_argument("--limit", type=int, default=10, help="1 to 50, default: %(default)s")
    command.add_argument("--cursor", help="next_cursor of the page before")
    command = commands.add_parser("evidence", help="open one result in full", allow_abbrev=False)
    command.add_argument("evidence", help="the evidence value of a search result")
    command.add_argument("--field", help="read only this field, such as disassembly")
    command.add_argument("--offset", type=int, default=0, help="next_offset of the page before")
    command = commands.add_parser("remove", help="take one collection out of the index", allow_abbrev=False)
    command.add_argument("collection", help="the full name from status")
    args = parser.parse_args(argv)
    try:
        reply = {"status": "ok", "result": run(args), "error": None}
    except search_index.Problem as exc:
        reply = {"status": "error", "result": None, "error": {
            "code": exc.code, "message": search_index.MESSAGES[exc.code], **exc.details}}
    print(json.dumps(reply, indent=2))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
