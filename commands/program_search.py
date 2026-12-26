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
# Reasons that say that a record itself stops early, so that also its instructions, calls and strings do.
CUT = {"cut_short", "cut_after_call", "listing_cut", "part_cut", "goes_on_elsewhere", "slightly_short", "no_instructions", "bad_instructions",
       "unimplemented_instructions", "flow_cut", "lost_switch"}
# Lists of folders end here, so a longer one has no count.
MOST_FOLDERS = 100


def failed(data_schema, code, message, **details):
    retry = answer.SAME if code in SAME else answer.RESTART if code in RESTART else answer.NO
    return answer.failed(data_schema, code, message, retry=retry, **details)


# The answers, from what the index returns

def lacks(known, collections):
    """The gaps of everything that is read from the index. `known` has what is_known() and the server found out, and
    `collections` are those that the question is about."""
    gaps = []

    def add(code, message, names, most=None):
        if names:
            more = most is not None and len(names) >= most
            gaps.append(answer.gap(code, message + (" There can be more of them." if more else ""), count=None if more else len(names), at=names))

    add("FOLDER_MISSING", "These folders are missing, empty or not readable. The index keeps what it had from there, which can be old.",
        known.get("missing_folders"))
    if known.get("looked") is False:
        gaps.append(answer.gap("FIRST_LOOK_RUNNING", "The server has not looked through all folders since it started, so something can be missing. "
                                                     "Ask again in a while."))
    if known.get("indexing") is False:
        gaps.append(answer.gap("INDEXER_DOWN", "The process that fills the index is not running, so new files are not found. It is started again by itself."))
    if known.get("no_jobs"):
        gaps.append(answer.gap("JOBS_UNAVAILABLE", search_index.MESSAGES["JOBS_UNAVAILABLE"]))
    if known.get("folders_unknown"):
        gaps.append(answer.gap("FOLDERS_NOT_CHECKED", "Whether the folders hold something that cannot be indexed is not known now. Ask again in a while."))
    add("NOT_INDEXED_YET", "These still wait for the index. Ask again in a while.", known.get("waiting"))
    add("IMPORT_FAILED", "These could not be imported. collection_status and program_search status say why.", known.get("broken"))
    add("EXPORT_REFUSED", "These exports were not used, because the index has more of the program or they have nothing to search. "
                          "collection_status and program_search status say why.", known.get("refused"))
    add("EXPORT_UNFINISHED", "These exports are not finished, or not copied in full.", known.get("unfinished"), MOST_FOLDERS)
    add("EXPORT_UNREADABLE", "These exports cannot be read.", known.get("unreadable"), MOST_FOLDERS)
    add("EXPORT_TOO_DEEP", "These exports lie too deep in the folders to be found. Import them by name.", known.get("too_deep"), MOST_FOLDERS)
    if known.get("no_projects"):
        gaps.append(answer.gap("PROJECTS_UNAVAILABLE", "The projects folder cannot be read or holds too many checkouts."))
    add("REPOSITORY_NOT_READABLE", "These folders cannot be read as repositories. collection_status says why.", known.get("skipped"))
    verdicts = {row["collection"]: (row.get("check") or search_index.NOT_CHECKED)["verdict"] for row in collections}
    add("COLLECTION_NOT_WHOLE", "Something of these is missing or was not checked. The check of each one in collection_status says what.",
        [name for name, verdict in verdicts.items() if verdict not in ("nothing_found", "doubts")])
    add("COLLECTION_IN_DOUBT", "Nothing is plainly missing from these, but they have files of kinds that are not read, or code that can't be "
                               "trusted in full. The check of each one in collection_status says what.",
        [name for name, verdict in verdicts.items() if verdict == "doubts"])
    return gaps


def is_known(index, collection=None):
    """What the files beside the index of a server say about what is missing from it. An index of your own has none."""
    index = Path(index)
    if not index.with_name("jobs.sqlite").exists():
        return {}
    known = {"looked": search_jobs.looked(index) is not None, "missing_folders": search_jobs.missing(index)}
    try:
        return known | search_jobs.pending(index, collection)
    except search_index.Problem:
        return known | {"no_jobs": True}


def in_folders(result):
    """What status() found in the folders themselves, for lacks()."""
    skipped = result.get("not_readable_repositories", ())
    return {"unfinished": result["unfinished"], "unreadable": result["unreadable"], "too_deep": result["too_deep"],
            "no_projects": skipped is None, "skipped": [row["folder"] for row in skipped or ()]}


def _asked_for(index, collection, kind):
    """The collections that a search looks at."""
    rows = search_index.collections(index)
    if collection is not None:
        named = [row for row in rows if row["collection"] == collection]
        rows = named or [row for row in rows if collection.lower() in row["collection"].lower()]
    if kind in ("program", *search_index.GROUPS["program"]):
        rows = [row for row in rows if row["type"] == "program"]
    elif kind is not None:
        rows = [row for row in rows if row["type"] != "program"]
    return rows


def search(index, asked, *, brief=False, folders=None, **more):
    """The answer to a search. `asked` has its arguments, `folders` what in_folders() found, and `more` what else is known."""
    collection = asked.get("collection")
    # Before the search: what is imported while it runs can be missing from it.
    known = is_known(index, collection) | more
    if collection is None:
        known |= folders or {}
    try:
        gaps = lacks(known, _asked_for(index, collection, asked.get("kind")))
        result = search_index.search(index, **asked)
    except search_index.Problem as exc:
        if exc.code == "COLLECTION_UNKNOWN" and (known.get("waiting") or known.get("looked") is False):
            return answer.failed(SEARCH, exc.code, "No indexed collection matches, but something still waits for the index. Ask again in a while.",
                                 retry=answer.SAME, gaps=lacks(known, ()))
        raise
    if brief:
        result = search_index.brief_hits(result)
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
    if doubt and doubt["grade"] in ("timed_out", "error", "failed"):
        gaps.append(answer.gap("FUNCTION_NOT_EXPORTED", "Nothing of this function was exported but its name. trust says why and what to do."))
    elif doubt and doubt["grade"] != "good" and shows_code:
        code = {"none": "C_MISSING", "unusable": "C_UNUSABLE"}.get(doubt["grade"], "C_PARTIAL")
        gaps.append(answer.gap(code, "The C of this function is missing or can't be relied on in full. trust says why and what to do."))
    elif doubt and CUT & set(doubt["reasons"]):
        gaps.append(answer.gap("RECORD_CUT", "The instructions, calls and strings of this record can stop before the function does. trust says why."))
    if text := result.pop("not_judged", None):
        gaps.append(answer.gap("NOT_JUDGED", text))
    if (text := result.pop("not_checked", None)):
        gaps.append(answer.gap("NOT_CHECKED", text))
    if result["record"].get("links", ()) is None:
        gaps.append(answer.gap("LINKS_LEFT_OUT", "The links took too long to work out. Ask again when the server has less to do."))
    offset = result.pop("next_offset")
    return answer.found(EVIDENCE, result, gaps=gaps, following=None if offset is None else {**asked, "offset": offset})


def listed(index, result, **more):
    """The answer to what is indexed, from status(). The gaps are what the index lacks."""
    gaps = lacks(is_known(index) | in_folders(result) | more, result["collections"])
    if "not_readable_repositories" in result:
        result = dict(result, not_readable_repositories=result["not_readable_repositories"] or [])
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


def changed(index, rows, skipped=(), folders=()):
    """The answer of a command that changed the index. `skipped` are checkouts, or None if their folder cannot be read, and
    `folders` those that are missing."""
    names = {row["collection"] for row in rows if row["state"] != "removed"}
    gaps = lacks({"no_projects": skipped is None, "skipped": [row["folder"] for row in skipped or ()], "missing_folders": folders},
                 [row for row in search_index.collections(index) if row["collection"] in names] if names else ())
    return answer.found(CHANGE, {"collections": rows, "not_readable_repositories": skipped or []}, gaps=gaps, anything=bool(rows))


def folders(root=None, projects=None):
    """What lies in the folders and cannot be indexed."""
    result = {"unfinished": [], "unreadable": [], "too_deep": []}
    if root is not None:
        result["unfinished"], result["unreadable"] = search_jobs.problems(root)
        result["too_deep"] = search_jobs.too_deep(root)
    if projects is not None:
        reply = source_http.list_repositories(projects)
        # None: the folder itself cannot be read.
        result["not_readable_repositories"] = None if reply["status"] == "error" else reply["skipped"]
    return result


def status(index, root=None, projects=None):
    """What is indexed, what is missing from it, and what still has to be indexed."""
    try:
        collections = search_index.collections(index)
    except search_index.Problem:
        if Path(index).exists():
            raise
        collections = []
    listed_jobs = search_jobs.jobs(index) if Path(index).with_name("jobs.sqlite").exists() else []
    return {"collections": collections, "jobs": listed_jobs, **folders(root, projects)}


def run(args):
    """Return the answer to one command."""
    index = args.index
    if args.command == "import":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return changed(index, [search_index.add(index, args.export)])
    if args.command == "import-files":
        index.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sources, skipped = search_files.found(args.projects, args.documents)
        done = []
        for source in sources:
            files, details = source.list()
            done.append(search_index.add_files(index, details, source.digest, files, source.read))
        lost = args.documents is not None and not args.documents.is_dir()
        return changed(index, done, skipped, ["documents"] if lost else ())
    if args.command == "remove":
        search_index.require(index.is_file(), "INDEX_UNAVAILABLE")
        return changed(index, [search_index.remove(index, args.collection)])
    if args.command == "status":
        return listed(index, status(index))
    if args.command == "search":
        asked = {key: getattr(args, key) for key in ("query", "collection", "kind", "field", "limit", "cursor") if getattr(args, key) is not None}
        return search(index, asked)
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
