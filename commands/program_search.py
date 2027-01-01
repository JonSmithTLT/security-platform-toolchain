"""Search Ghidra exports, repositories and documents on this machine, without Ghidra."""

import argparse
import contextlib
import json
import os
import sys
import time
from pathlib import Path

from commands import answer, search_files, search_index, search_jobs, server_state, source_http
from commands.ghidra_reader import trust


INDEX = Path.home() / ".local/share/spt-search/index.sqlite"
COLLECTIONS, SEARCH, EVIDENCE, JOB, CHANGE = (
    "spt.collections/1", "spt.search/1", "spt.evidence/1", "spt.import-job/1", "spt.index-change/1")
# What helps after an error. Everything else needs another question or a person.
SAME = {"STARTING", "STILL_WORKING", "SERVER_RESTARTING", "INDEX_DAMAGED", "INDEX_IN_USE", "SEARCH_BUSY", "INDEX_UPGRADING", "INDEX_BUSY", "EXPORT_INCOMPLETE", "EXPORT_BUSY"}
RESTART = {"INVALID_CURSOR", "INDEX_CHANGED", "EVIDENCE_UNKNOWN"}
# Reasons that say that a record itself can stop early, so that also its instructions, calls and strings do.
CUT = {"after_exception", "after_no_return", "lost_jump", "cut_short", "cut_after_call", "listing_cut", "part_cut",
       "goes_on_elsewhere", "slightly_short", "no_instructions", "bad_instructions",
       "unimplemented_instructions", "flow_cut", "lost_switch"}
# The lists of folders in data end here.
MOST_FOLDERS = 100
# The indexing process looks every few seconds. After so long without a look, new files are not found, unless it is busy.
OLD_SECONDS = 120
# The folder that each type of collection comes from.
FROM = {"program": "exports", "repository": "projects", "documents": "documents"}


def failed(data_schema, code, message, **details):
    retry = answer.SAME if code in SAME else answer.RESTART if code in RESTART else answer.NO
    return answer.failed(data_schema, code, message, retry=retry, **details)


# The answers, from what the index returns

def _reading(known):
    """What is read into the index now, and what to do about what waits for it."""
    if not known.get("running"):
        return ". Ask again in a while."
    if not known.get("still"):
        return f". Being read now is {known['running']}. Ask again in a while."
    return (f". Being read now is {known['running']}. That has not moved for {server_state.seconds_text(known['still'])}. The end of a large import can take some minutes "
            "without a new number. If it still stands there then, waiting does not help: tell the person that `spt servers` says more.")


def lacks(known, collections):
    """The gaps of everything that is read from the index. `known` has what is_known() and the server found out, and
    `collections` are those that the question is about."""
    gaps = []

    held, programs = {row["collection"]: row for row in collections}, known.get("programs", {})

    def lacking(key):
        """The exports of this list, without those that the index has something later of."""
        return [name for name in known.get(key, ()) if not ((program := programs.get(name)) and (row := held.get(program["collection"]))
                                                            and search_index.outdated(program, row))]

    def add(code, message, names, listed=False):
        if names:
            # A look at too many folders stops.
            more = listed and bool(known.get("cut"))
            gaps.append(answer.gap(code, message + (" There can be more of them." if more else ""), count=None if more else len(names), at=names))

    add("FOLDER_MISSING", "These folders are missing, empty or not readable. The index keeps what it had from there, which can be old.",
        known.get("missing_folders"))
    if known.get("no_exports"):
        gaps.append(answer.gap("EXPORTS_MAY_BE_AWAY", "The folder for exports is empty. If there should be some, the folder can be away, or its drive came after this server "
                                                      "started, which then sees an empty folder. Tell the person to check the folder, and then to run spt, which restarts the servers."))
    if known.get("doubted"):
        gaps.append(answer.gap("INDEX_BEING_CHECKED", "The machine stopped suddenly or the index seems damaged, so it is checked now. Until that ends, an answer can "
                                                      "be wrong or lack something. Ask again in a while."))
    if known.get("looked") is False:
        gaps.append(answer.gap("FIRST_LOOK_RUNNING", "The server has not looked through all folders since it started, so something can be missing. "
                                                     "Ask again in a while."))
    if known.get("silent"):
        gaps.append(answer.gap("FOLDER_SILENT", "One of the folders for projects, documents and exports does not answer, so new files are not found."))
    if known.get("frozen"):
        gaps.append(answer.gap("INDEXER_STUCK", "The process that fills the index does nothing, so new files are not found. server_status says more."))
    elif known.get("old"):
        gaps.append(answer.gap("LAST_LOOK_OLD", f"Nobody looked for new files for over {OLD_SECONDS} seconds. The server can be busy or stopped."))
    if known.get("look_failed"):
        gaps.append(answer.gap("LOOK_FAILED", "The last look at the projects and documents failed, so new files there can be missing."))
    if known.get("indexing") is False:
        gaps.append(answer.gap("INDEXER_DOWN", "The process that fills the index is not running, so new files are not found. It is started again by itself."))
    if known.get("no_jobs"):
        gaps.append(answer.gap("JOBS_UNAVAILABLE", search_index.MESSAGES["JOBS_UNAVAILABLE"]))
    if known.get("folders_unknown"):
        gaps.append(answer.gap("FOLDERS_NOT_CHECKED", "Whether the folders hold something that cannot be indexed is not known now."))
    if known.get("cut"):
        gaps.append(answer.gap("TOO_MANY_FOLDERS", "The folder for exports has more folders than are looked at, so exports can be missing. Move "
                                                   "what is no export somewhere else."))
    add("NOT_INDEXED_YET", "These still wait for the index. An answer has nothing of what is new in them, and of an older state only what the index had before" + _reading(known),
        known.get("waiting"))
    add("IMPORT_FAILED", "These could not be imported. collection_status and program_search status say why.", known.get("broken"))
    add("EXPORT_REFUSED", "These exports were not used, because the index has more of the program or they have nothing to search. "
                          "collection_status and program_search status say why.", known.get("refused"))
    ended = set(known.get("stopped", ()))
    add("EXPORT_UNFINISHED", "These exports are not finished, or not copied in full.", [name for name in lacking("unfinished") if name not in ended], listed=True)
    add("EXPORT_STOPPED", "Nobody seems to work on these exports any more: the run that made or filled them ended before its end, or gave no sign for at least "
                          f"{search_jobs.SILENT_SECONDS // 60} minutes. So waiting does not help. Tell the person to run the same export-verbose command again, with "
                          "--resume, or if the folder of the export has a folder gaps, with --fill-gaps and without the program. It keeps what is done.",
        [name for name in lacking("unfinished") if name in ended], listed=True)
    add("EXPORT_UNREADABLE", "These exports cannot be read, or lie in the folder for exports itself (.) and not in one of their own.", lacking("unreadable"), listed=True)
    add("EXPORT_TOO_DEEP", "These exports lie too deep in the folders to be found. Import them by name.",
        [name for name in lacking("too_deep") if known["too_deep"][name] not in known.get("imported", ())], listed=True)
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


def is_known(index, collection=None, types=None):
    """What the files beside the index of a server say about what is missing from it. An index of your own has none."""
    index = Path(index)
    if not index.with_name("jobs.sqlite").exists():
        return {}
    looked = search_jobs.looked(index)
    known = {"doubted": search_index.doubted(index) is not None, "looked": looked is not None, "old": looked is not None and time.time() - looked > OLD_SECONDS,
             "missing_folders": search_jobs.missing(index), "look_failed": search_jobs.look_failed(index),
             "no_exports": search_jobs.no_exports(index)}
    try:
        return known | search_jobs.pending(index, collection, types)
    except search_index.Problem:
        return known | {"no_jobs": True}


def in_folders(result):
    """What status() found in the folders themselves, for lacks()."""
    skipped = result.get("not_readable_repositories", ())
    return {**result["found"],
            "no_projects": skipped is None, "skipped": [row["folder"] for row in skipped or ()], "cut": result["cut"]}


def _about(known, types, collection=None, exact=False):
    """What of this is about collections of these types, and about the one that was asked for by its name or a part of it.

    With a part of a name, an export counts by the program in it, and always if nobody can read which one that is. A full name
    asks about that collection as it is, and not about the exports."""
    kept = dict(known)
    if "program" not in types:
        kept |= {"unfinished": [], "unreadable": [], "too_deep": {}, "cut": False, "no_exports": False}
    if "repository" not in types:
        kept |= {"no_projects": False, "skipped": []}
        if "documents" not in types:
            kept["look_failed"] = False
    if exact:
        kept["no_exports"] = False
    if collection is not None:
        part, programs = collection.lower(), known.get("programs", {})

        def meant(export):
            program = programs.get(export)
            return not exact and (program is None or part in program["collection"].lower())
        kept["skipped"] = [name for name in kept.get("skipped", ()) if (name == collection if exact else part in name.lower())]
        for key in ("unfinished", "unreadable"):
            kept[key] = [name for name in kept.get(key, ()) if meant(name)]
        kept["too_deep"] = {name: number for name, number in kept.get("too_deep", {}).items() if meant(name)}
        if exact and "repository" not in types:
            kept |= {"folders_unknown": False, "cut": False}
    return kept | {"missing_folders": [name for name in known.get("missing_folders", ()) if name in {FROM[type_] for type_ in types}]}


def _asked_for(index, collection, kind):
    """The collections that a search looks at, the types that they can have, and whether one has exactly this name."""
    rows, exact = search_index.collections(index), False
    if collection is not None:
        named = [row for row in rows if row["collection"] == collection]
        rows, exact = named or [row for row in rows if collection.lower() in row["collection"].lower()], bool(named)
    # A document can also lie in a repository, and a piece of source in the folder with documents.
    types = set(FROM) if kind is None else {"program"} if kind in ("program", *search_index.GROUPS["program"]) else {"repository", "documents"}
    if collection is not None and not exact and collection.lower() not in search_files.DOCUMENTS_NAME:
        types -= {"documents"}
    rows = [row for row in rows if row["type"] in types]
    # With a part of a name, a collection of another type can be the one that is meant.
    return rows, {row["type"] for row in rows} if exact and rows else types, exact


def not_newest(late):
    """What an answer lacks that could not have the edits of these repositories: {name: why}."""
    return answer.gap("EDITS_NOT_READ", "The newest files of these repositories are not in this answer, because " + "; ".join(sorted(set(late.values())))
                      + ". It has their last commit that was indexed. search_source reads the newest ones.", count=len(late), at=sorted(late))


def search(index, asked, *, brief=False, folders=None, versions=(), late=None, **more):
    """The answer to a search. `asked` has its arguments, `folders` what in_folders() found, and `more` what else is known."""
    collection = asked.get("collection")
    # Before the search: what is imported while it runs can be missing from it.
    rows, types, exact = _asked_for(index, collection, asked.get("kind"))
    known = is_known(index, collection, types)
    if folders is not None:
        known |= folders
    elif known:   # Without a server, nobody looked.
        known["folders_unknown"] = True
    known = _about(known | more, types, collection, exact)
    try:
        result = search_index.search(index, **asked, **({"versions": versions} if versions else {}))
    except search_index.Problem as exc:
        waits = known.get("waiting") or known.get("looked") is False
        if exc.code == "COLLECTION_UNKNOWN" and (gaps := lacks(known, ())):
            return answer.failed(SEARCH, exc.code, "No indexed collection matches, but " + (
                ("something still waits for the index" + _reading(known)) if waits else "not everything could be looked at: see gaps."),
                                 retry=answer.SAME if waits else answer.NO, gaps=gaps)
        raise
    cursor = result.pop("next_cursor")
    if result["hits"]:   # Only who finds nothing has to know it. Many people have no exports.
        known["no_exports"] = False
    gaps = lacks(known, [row for row in rows if search_index.bears(row, asked.get("kind"), bool(cursor))]) + ([not_newest(late)] if late else [])
    if brief:
        result = search_index.brief_hits(result)
    if result.pop("incomplete"):
        gaps.append(answer.gap("TOO_MANY_HITS", "More records match than the pages can list. Ask a narrower question."))
    if result.pop("names_incomplete", False):
        gaps.append(answer.gap("NAMES_LEFT_OUT", "Names that only contain the text took too long to look for, so some hits can be missing. Ask again: "
                                                 "what this question has read makes the next one faster."))
    if result.pop("shifting", False):
        gaps.append(answer.gap("ORDER_CHANGES", "While something is imported, the order of the hits can change between two pages, so one can be missing or come "
                                                "twice. Repeat the search when collection_status shows no import."))
    if result.pop("links_incomplete"):
        gaps.append(answer.gap("LINKS_LEFT_OUT", "The links took too long, so some hits have none. The evidence of a hit still has them."))
    unread = result.get("files_not_read")
    # While there are more hits, next says that the answer goes on. This is about what no page has.
    if unread and not cursor:
        gaps.append(answer.gap("FILES_NOT_READ", unread["text"], count=unread.get("count"), at=unread.get("files")))
    if absent := result.get("not_found_by_ghidra"):
        gaps.append(answer.gap("FUNCTION_NOT_DETECTED", absent[0]["text"], count=len(absent),
                               at=[f"{row['collection']} {row['address']}" for row in absent]))
    if alone := result.pop("not_checked", None):
        gaps.append(answer.gap("NOT_CHECKED", alone["text"], at=alone["collections"]))
    return answer.found(SEARCH, result, gaps=gaps, anything=bool(result["hits"]), following=cursor and {**asked, "cursor": cursor})


def opened(result, asked):
    """The answer with one record."""
    result, gaps = dict(result), []
    shows_code = asked.get("field", "decompiled").startswith("decompiled")
    doubt = result.get("trust")
    if doubt and doubt["grade"] in ("timed_out", "error", "failed"):
        gaps.append(answer.gap("FUNCTION_NOT_EXPORTED", "Nothing of this function was exported but its name. trust says why and what to do."))
    elif doubt and doubt["grade"] == "good" and shows_code:
        gaps.append(answer.gap("C_IN_DOUBT", "The C of this function seems whole, but something speaks against it. trust says what to look out for."))
    elif doubt and shows_code and not set(doubt["reasons"]) <= trust.ALL_CODE:
        code = {"none": "C_MISSING", "unusable": "C_UNUSABLE"}.get(doubt["grade"], "C_PARTIAL")
        gaps.append(answer.gap(code, "The C of this function is missing or can't be relied on in full. trust says why and what to do."))
    elif doubt and CUT & set(doubt["reasons"]):
        gaps.append(answer.gap("RECORD_CUT", "The instructions, calls and strings of this record can stop before the function does. trust says why."))
    if doubt and trust.NO_TYPES in doubt["reasons"] and (shows_code or asked["field"].startswith("memory")):
        gaps.append(answer.gap("TYPES_LEFT_OUT", "Ghidra gave C for this function only without its types. Names of fields and types are missing in it. "
                               "Its reads and writes of memory don't say which struct they belong to, and some can be missing. trust says how to "
                               "find the names."))
    if doubt and trust.NO_USES in doubt["reasons"] and (shows_code or asked["field"].startswith("memory")):
        gaps.append(answer.gap("MEMORY_USES_MISSING", "The reads and writes of memory of this function could not be found, so none or few are here. "
                               "That does not mean that it has none. trust says what to do."))
    if "earlier.c" in result["record"]:
        gaps.append(answer.gap("C_FROM_EARLIER_EXPORT", f"The C in earlier.c is from the export of {result['earlier_c']['exported']}. The export that source "
                               "names has none that can be used. Give this date with whatever you say about this C."))
    if (state := result.pop("unfinished", None)) and not gaps:
        gaps.append(answer.gap("RECORD_NOT_EXPORTED", f"Ghidra did not finish this record ({state}), so most of it is missing."))
    if text := result.pop("not_judged", None):
        gaps.append(answer.gap("NOT_JUDGED", text))
    if (text := result.pop("not_checked", None)):
        gaps.append(answer.gap("NOT_CHECKED", text))
    if result["record"].get("links", ()) is None:
        gaps.append(answer.gap("LINKS_LEFT_OUT", "The links took too long to work out. Ask again when the server has less to do."))
    offset = result.pop("next_offset")
    return answer.found(EVIDENCE, result, gaps=gaps, following=None if offset is None else {**asked, "offset": offset})


def listed(result, known):
    """The answer to what is indexed, from status(). The gaps are what the index lacks.

    `known` comes from is_known() before status(), or else an import that ends in between is nowhere."""
    gaps = lacks(known | in_folders(result), result["collections"])
    result = {key: value for key, value in result.items() if key not in ("cut", "found")}
    if "not_readable_repositories" in result:
        result = dict(result, not_readable_repositories=result["not_readable_repositories"] or [])
    return answer.found(COLLECTIONS, result, gaps=gaps, anything=bool(result["collections"]))


def told(job, index):
    """The answer about one import. Its gaps are what the collection lacks now."""
    job = dict(job)
    problem, done, total = job.pop("error"), job.pop("done"), job.pop("total")
    if job["state"] in ("queued", "running"):
        waits = job["state"] == "queued"
        return answer.running(JOB, job, "Waiting for its turn" if waits else job["step"] or "Indexing", None if waits else done, total)
    if problem:
        return failed(JOB, problem["code"], problem["message"], data=job)
    gaps = lacks({}, [row for row in search_index.collections(index) if row["collection"] == job["collection"]])
    return answer.found(JOB, job, gaps=gaps)


def changed(index, rows, skipped=(), folders=()):
    """The answer of a command that changed the index. `skipped` are checkouts, or None if their folder cannot be read, and
    `folders` those that are missing."""
    names = {row["collection"] for row in rows if row["state"] != "removed"}
    gaps = lacks({"no_projects": skipped is None, "skipped": [row["folder"] for row in skipped or ()], "missing_folders": folders},
                 [row for row in search_index.collections(index) if row["collection"] in names] if names else ())
    return answer.found(CHANGE, {"collections": rows, "not_readable_repositories": skipped or []}, gaps=gaps, anything=bool(rows))


def folders(root=None, projects=None):
    """What lies in the folders and cannot be indexed."""
    unfinished, unreadable, deep, cut = [], [], {}, []
    if root is not None:
        unfinished, unreadable = search_jobs.problems(root, cut)
        deep = search_jobs.too_deep(root, cut)
    result = {"unfinished": unfinished[:MOST_FOLDERS], "unreadable": unreadable[:MOST_FOLDERS], "too_deep": list(deep)[:MOST_FOLDERS], "cut": bool(cut),
              # This and cut are for lacks(), and not in an answer.
              "found": {"unfinished": unfinished, "stopped": [name for name in unfinished if search_jobs.stopped(root, name)], "unreadable": unreadable, "too_deep": deep,
                        "programs": {name: search_jobs.program_of(root, name) for name in (*unfinished, *unreadable, *deep)}}}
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
    listed_jobs = []
    if Path(index).with_name("jobs.sqlite").exists():
        with contextlib.suppress(search_index.Problem):   # lacks() says that the list cannot be read.
            listed_jobs = search_jobs.jobs(index)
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
            done.append(search_index.add_files(index, details, source.digest, files, source.read, others=source.others, peek=source.peek))
        lost = args.documents is not None and not args.documents.is_dir()
        return changed(index, done, skipped, ["documents"] if lost else ())
    if args.command == "remove":
        search_index.require(index.is_file(), "INDEX_UNAVAILABLE")
        return changed(index, [search_index.remove(index, args.collection)])
    if args.command == "status":
        known = is_known(index)
        # The command does not know which folders the server has.
        return listed(status(index), known | ({"folders_unknown": True} if known else {}))
    if args.command == "search":
        args.query = args.query_option or args.query
        asked = {key: getattr(args, key) for key in ("query", "collection", "kind", "field", "limit", "cursor") if getattr(args, key) is not None}
        return search(index, asked)
    args.evidence = args.evidence_option or args.evidence
    asked = {"evidence": args.evidence, **({"field": args.field} if args.field is not None else {})}
    return opened(search_index.evidence(index, args.evidence, field=args.field, offset=args.offset), asked)


def _named(command, name, text):
    """What is asked, as the word after the command or as an option. `next` of an answer gives every argument by its name."""
    group = command.add_mutually_exclusive_group(required=True)
    group.add_argument(name, nargs="?", help=text)
    group.add_argument(f"--{name}", dest=f"{name}_option", help="the same, as next of an answer gives it")


def main(argv=None):
    me, guide = "python3.12 -m commands.program_search", "docs/tasks/program-search.md"
    parser = answer.Parser(
        prog=me, description=__doc__, allow_abbrev=False, guide=guide, then="Agents search by themselves, through the servers: spt servers",
        calls=[(f"{me} import exports/reader", "Add a finished export of Ghidra"), (f"{me} search 'sensor value'", "Find it in all that was added"),
               (f"{me} status", "What was added, and what is missing")],
        parts={"Fill": ["import", "import-files", "remove"], "Look": ["status", "search", "evidence"], "Where": ["--index"]})
    parser.add_argument("--index", type=Path, default=INDEX, help="the file of the index")
    commands = parser.add_subparsers(dest="command", required=True)
    about = {"import": ("import exports/reader", "Add an export, or update it", "Search it: search 'WORDS'"),
             "import-files": ("import-files --projects ~/code --documents ~/notes", "Add all repositories and documents in these folders", "Search them: search 'WORDS'"),
             "status": ("status", "Show what is in the index", "Add what is missing with import or import-files."),
             "search": ("search 'sensor value' --limit 5", "Find the five best places", "Open one: evidence, with the evidence value of a result"),
             "evidence": ("evidence EVIDENCE", "Open one result. Each result of a search has its evidence value", "For the next part, give --offset as next of the answer says."),
             "remove": ("remove COLLECTION", "Take one out. status has the names", "The export and the files themselves stay.")}
    command = commands.add_parser("import", help="add or update the program of one finished export", allow_abbrev=False)
    command.add_argument("export", type=Path, help="folder that export-verbose wrote")
    command = commands.add_parser("import-files", help="add or update repositories and documents", allow_abbrev=False)
    command.add_argument("--projects", type=Path, help="folder that contains your checkouts")
    command.add_argument("--documents", type=Path, help="folder with text documents")
    commands.add_parser("status", help="show the indexed collections and what is missing from them", allow_abbrev=False)
    command = commands.add_parser("search", help="find code, strings, types and text", allow_abbrev=False)
    _named(command, "query", "words, a number, an address or \"a phrase\"; a final * matches any ending")
    command.add_argument("--collection", help="a name from status, or a part of one")
    command.add_argument("--kind", choices=search_index.GROUPS, help="only results of this kind (default: all)")
    command.add_argument("--field", choices=search_index.FIELDS, help="search only this part of each record")
    command.add_argument("--limit", type=int, default=10, help="1 to 50, default: %(default)s")
    command.add_argument("--cursor", help="the cursor in next of the page before")
    command = commands.add_parser("evidence", help="open one result in full", allow_abbrev=False)
    _named(command, "evidence", "the evidence value of a search result")
    command.add_argument("--field", help="read only this field, such as disassembly")
    command.add_argument("--offset", type=int, default=0, help="the offset in next of the page before")
    command = commands.add_parser("remove", help="take one collection out of the index", allow_abbrev=False)
    command.add_argument("collection", help="the full name from status")
    for name, (call, what, then) in about.items():
        commands.choices[name].about(calls=[(f"{me} {call}", what)], guide=guide, then=then)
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
