"""Search Ghidra exports, repositories and documents on this machine, without Ghidra."""

import argparse
import json
import os
import sys
from pathlib import Path

from commands import answer, search_files, search_index, search_jobs, source_http


INDEX = Path.home() / ".local/share/spt-search/index.sqlite"
COLLECTIONS, SEARCH, EVIDENCE, JOB, CHANGE = (
    "spt.collections/1", "spt.search/1", "spt.evidence/1", "spt.import-job/1", "spt.index-change/1")
# What helps after an error. Everything else needs another question or a person.
SAME = {"SEARCH_BUSY", "INDEX_UPGRADING", "INDEX_BUSY", "EXPORT_INCOMPLETE"}
RESTART = {"INVALID_CURSOR", "INDEX_CHANGED", "EVIDENCE_UNKNOWN"}
# What the check of a collection says when something of it can't be found by a search.
NOT_WHOLE = {"damaged", "unfinished", "gaps", "not_checked"}


def failed(data_schema, code, message, **details):
    retry = answer.SAME if code in SAME else answer.RESTART if code in RESTART else answer.NO
    return answer.failed(data_schema, code, message, retry=retry, **details)


# The answers, from what the index returns

def missing(index, collection=None):
    """What a search of the server's index cannot cover now, for found()."""
    waiting, broken = search_jobs.pending(index, collection)
    return {"waiting": waiting, "broken": broken, "looked": search_jobs.looked(index) is not None}


def found(result, asked, *, waiting=0, broken=0, looked=True):
    """The answer to a search. `asked` has its arguments. The numbers say which imports the search could not cover."""
    result, gaps = dict(result), []
    if not looked:
        gaps.append(answer.gap("FIRST_LOOK_RUNNING", "The server has not looked through all folders since it started, so something can be missing. "
                                                     "Search again in a while."))
    if waiting:
        gaps.append(answer.gap("NOT_INDEXED_YET", "Exports, repositories or documents that still wait for the index were not searched. "
                                                  "Search again in a while.", count=waiting))
    if broken:
        gaps.append(answer.gap("IMPORT_FAILED", "Exports, repositories or documents that the index could not read were not searched. "
                                                "The list of collections says which and why.", count=broken))
    if result.pop("incomplete"):
        gaps.append(answer.gap("TOO_MANY_HITS", "More records match than the pages can list. Ask a narrower question."))
    if result.pop("links_incomplete"):
        gaps.append(answer.gap("LINKS_LEFT_OUT", "The links took too long, so some hits have none. The evidence of a hit still has them."))
    if absent := result.get("not_found_by_ghidra"):
        gaps.append(answer.gap("FUNCTION_NOT_DETECTED", absent[0]["text"], count=len(absent),
                               at=[f"{row['collection']} {row['address']}" for row in absent]))
    if alone := result.pop("not_checked", None):
        gaps.append(answer.gap("NOT_CHECKED", alone["text"], at=alone["collections"]))
    cursor = result.pop("next_cursor")
    return answer.found(SEARCH, result, gaps=gaps, anything=bool(result["hits"]), following=cursor and {**asked, "cursor": cursor})


def opened(result, asked):
    """The answer with one record."""
    result, gaps = dict(result), []
    shows_code = asked.get("field", "decompiled").startswith("decompiled")
    doubt = result.get("trust")
    if doubt and doubt["grade"] != "good" and shows_code:
        code = {"none": "C_MISSING", "unusable": "C_UNUSABLE", "partial": "C_PARTIAL"}.get(doubt["grade"], "FUNCTION_NOT_EXPORTED")
        gaps.append(answer.gap(code, "The C of this function is missing or can't be relied on in full. trust says why and what to do."))
    if (text := result.pop("not_checked", None)) and shows_code:
        gaps.append(answer.gap("NOT_CHECKED", text))
    if result["record"].get("links", ()) is None:
        gaps.append(answer.gap("LINKS_LEFT_OUT", "The links took too long to work out. Ask again when the server has less to do."))
    offset = result.pop("next_offset")
    return answer.found(EVIDENCE, result, gaps=gaps, following=None if offset is None else {**asked, "offset": offset})


def listed(result):
    """The answer to what is indexed. The gaps are what the index lacks."""
    result, gaps = dict(result), []

    def lacks(code, message, names):
        if names:
            gaps.append(answer.gap(code, message, count=len(names), at=names))

    def jobs(*states):
        return [job["source"] for job in result["jobs"] if job["state"] in states]

    lacks("FOLDER_MISSING", "These folders are missing, empty or not readable. The index keeps what it had from there, which can be old.",
          result.pop("missing_folders", ()))
    if result.pop("first_look", False):
        gaps.append(answer.gap("FIRST_LOOK_RUNNING", "The server has not looked through all folders since it started, so something can be missing."))
    if result.get("indexing") is False:
        gaps.append(answer.gap("INDEXER_DOWN", "The process that fills the index is not running, so new files are not found. It is started again by itself."))
    lacks("NOT_INDEXED_YET", "These still wait for the index.", jobs("queued", "running"))
    lacks("IMPORT_FAILED", "These could not be imported. jobs says why.", jobs("failed"))
    lacks("EXPORT_UNFINISHED", "These exports are not finished, or not copied in full.", result["unfinished"])
    lacks("EXPORT_UNREADABLE", "These exports cannot be read.", result["unreadable"])
    lacks("EXPORT_TOO_DEEP", "These exports lie too deep in the folders to be found. Import them by name.", result["too_deep"])
    skipped = result.get("not_readable_repositories", ())
    if skipped is None:
        result["not_readable_repositories"] = []
        gaps.append(answer.gap("PROJECTS_UNAVAILABLE", "The projects folder cannot be read or holds too many checkouts."))
    else:
        lacks("REPOSITORY_NOT_READABLE", "These folders cannot be read as repositories. not_readable_repositories says why.",
              [row["folder"] for row in skipped])
    lacks("COLLECTION_NOT_WHOLE", "Something of these is missing or was not checked. The check of each one says what.",
          [row["collection"] for row in result["collections"] if (row.get("check") or search_index.NOT_CHECKED)["verdict"] in NOT_WHOLE])
    return answer.found(COLLECTIONS, result, gaps=gaps, anything=bool(result["collections"]))


def told(job):
    """The answer about one import."""
    job = dict(job)
    problem, done, total = job.pop("error"), job.pop("done"), job.pop("total")
    if job["state"] in ("queued", "running"):
        waits = job["state"] == "queued"
        return answer.running(JOB, job, "Waiting for its turn" if waits else "Indexing", None if waits else done, total)
    if problem:
        return failed(JOB, problem["code"], problem["message"], data=job)
    return answer.found(JOB, job)


def changed(result):
    """The answer of a command that changed the index."""
    if "collections" not in result:
        return answer.found(CHANGE, {"collections": [result]})
    skipped = result["not_readable_repositories"]
    gaps = []
    if skipped is None:
        gaps = [answer.gap("PROJECTS_UNAVAILABLE", "The projects folder cannot be read or holds too many checkouts.")]
    elif skipped:
        gaps = [answer.gap("REPOSITORY_NOT_READABLE", "These folders cannot be read as repositories. not_readable_repositories says why.",
                           count=len(skipped), at=[row["folder"] for row in skipped])]
    return answer.found(CHANGE, dict(result, not_readable_repositories=skipped or []), gaps=gaps, anything=bool(result["collections"]))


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
        reply = source_http.list_repositories(projects)
        # None: the folder itself cannot be read.
        result["not_readable_repositories"] = None if reply["status"] == "error" else reply["skipped"]
    return result


def run(args):
    """Return the answer to one command."""
    index = args.index
    if args.command == "import":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return changed(search_index.add(index, args.export))
    if args.command == "import-files":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sources, skipped = search_files.found(args.projects, args.documents)
        done = []
        for source in sources:
            files, details = source.list()
            done.append(search_index.add_files(index, details, source.digest, files, source.read))
        return changed({"collections": done, "not_readable_repositories": skipped})
    if args.command == "remove":
        search_index.require(index.is_file(), "INDEX_UNAVAILABLE")
        return changed(search_index.remove(index, args.collection))
    if args.command == "status":
        return listed(status(index))
    if args.command == "search":
        asked = {key: getattr(args, key) for key in ("query", "collection", "kind", "field", "limit") if getattr(args, key) is not None}
        # The index of a server has a list of imports beside it.
        lacks = missing(index, args.collection) if index.with_name("jobs.sqlite").exists() else {}
        return found(search_index.search(index, **asked, cursor=args.cursor), asked, **lacks)
    asked = {"evidence": args.evidence, **({"field": args.field} if args.field is not None else {})}
    return opened(search_index.evidence(index, args.evidence, field=args.field, offset=args.offset), asked)


def main(argv=None):
    parser = answer.Parser(description=__doc__, allow_abbrev=False)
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
    command.add_argument("--cursor", help="the cursor in next of the page before")
    command = commands.add_parser("evidence", help="open one result in full", allow_abbrev=False)
    command.add_argument("evidence", help="the evidence value of a search result")
    command.add_argument("--field", help="read only this field, such as disassembly")
    command.add_argument("--offset", type=int, default=0, help="the offset in next of the page before")
    command = commands.add_parser("remove", help="take one collection out of the index", allow_abbrev=False)
    command.add_argument("collection", help="the full name from status")
    args = parser.parse_args(argv)
    try:
        reply = run(args)
    except search_index.Problem as exc:
        reply = failed({"status": COLLECTIONS, "search": SEARCH, "evidence": EVIDENCE}.get(args.command, CHANGE), exc.code,
                       search_index.MESSAGES[exc.code], **exc.details)
    print(json.dumps(reply, indent=2))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
