"""Give the answers about source code the one form of every SPT answer: the search, the trace, the history and the list of repositories."""

from commands import answer, source_search


SEARCH, TRACE, HISTORY, REPOSITORIES = "spt.source-search/1", "spt.source-trace/1", "spt.source-history/1", "spt.repositories/1"
CHANGES = "spt.source-changes/1"
# What helps after an error. Everything else needs another question or a person.
SAME = {"SEARCH_BUSY", "STILL_WORKING", "SERVER_RESTARTING", "TRACE_NOT_READY", "TRACE_STOPPED"}
RESTART = {"INVALID_CURSOR", "BUILD_CHANGED"}
# Files whose text nobody read. Those that are too large have a gap of their own, which names them.
UNREAD = ("binary", "non_utf8", "path_encoding")


def failed(data_schema, code, message, **more):
    retry = answer.SAME if code in SAME else answer.RESTART if code in RESTART else answer.NO
    return answer.failed(data_schema, code, message, retry=retry, **more)


def _covered(coverage):
    """What a search did not look at."""
    gaps, skipped = [], coverage["skipped"]
    if count := skipped.get("before_start"):
        gaps.append(answer.gap("BEFORE_START", "This answer says nothing about the files before start.", count=count))
    if left := coverage.get("not_reached"):
        gaps.append(answer.gap("NOT_REACHED", f"The time ran out before these files. Go on with start {left['start']}, or ask in a narrower path.",
                               count=left["files"]))
    if count := sum(skipped.get(key, 0) for key in UNREAD):
        kinds = ", ".join(f"{skipped[key]:,} {source_search.SKIPPED[key]}" for key in UNREAD if skipped.get(key))
        gaps.append(answer.gap("FILES_NOT_READ", f"These files were not searched: {kinds}.", count=count))
    if count := skipped.get("too_large"):
        gaps.append(answer.gap("FILES_TOO_LARGE", f"These files were not searched, because they are {source_search.SKIPPED['too_large']}.",
                               count=count, at=coverage["too_large"]))
    if count := coverage.get("links_elsewhere"):
        gaps.append(answer.gap("LINKS_NOT_FOLLOWED", "These symbolic links lead to files that are not in the part that was searched, "
                               "or could not be followed. Ask for those files by their own path.", count=count))
    if count := skipped["gitlink"]:
        # One whose name is no UTF-8 is only counted.
        gaps.append(answer.gap("SUBMODULES_NOT_READ", "These submodules were not searched. Run git submodule update --init in the checkout.",
                               count=count, at=[module["path"] for module in coverage.get("submodules", ()) if not module["searched"]]))
    return gaps


def searched(reply, asked):
    """The answer to a text search, from source_search. `asked` has the arguments of the call."""
    if reply["status"] == "error":
        if reply["error"]["code"] == "SEARCH_TIMEOUT" and (asked.get("cursor") or asked.get("offset")):
            # The page before had enough time, so this one can have it too.
            return answer.failed(SEARCH, **reply["error"], retry=answer.SAME)
        return failed(SEARCH, **reply["error"])
    data = dict(reply["result"])
    page = data.pop("page")
    data["total"] = page["total"]
    gaps, following = _covered(data["coverage"]), None
    if page["next_offset"] is not None:
        following = {**asked, **({"cursor": page["next_cursor"]} if "next_cursor" in page else {"offset": page["next_offset"]})}
    elif left := data["coverage"].get("not_reached"):
        following = {key: value for key, value in asked.items() if key not in ("cursor", "offset")} | {"start": left["start"]}
    if cut := sum(record.get("cut", False) for record in data["records"]):
        gaps.append(answer.gap("LINES_CUT", f"These lines are longer than {source_search.MAX_LINE:,} bytes, and only their start is here.", count=cut))
    return answer.found(SEARCH, data, gaps=gaps, following=following, anything=bool(data["total"]))


def _cut(node, name=None):
    """The names of the lists that have a size beside them because they were cut."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key.endswith("_total"):
                yield key.removesuffix("_total")
            else:
                yield from _cut(value)
    elif isinstance(node, list):
        for value in node:
            yield from _cut(value)


def _missing(data):
    """Which thing was not there, for a question that found nothing."""
    if "at" in data:
        return "NOTHING_ON_LINE" if "line" in data else "FILE_NOT_FOUND"
    # The name of a field that is a function has it here too.
    return "NAME_IS_FUNCTION" if "name" in data and "function" in data else "NAME_NOT_FOUND"


def traced(reply, asked):
    """The answer to a trace, from source_trace."""
    status = reply["status"]
    if status == "error":
        return failed(TRACE, **reply["error"])
    data = dict(reply["result"])
    gaps = [answer.gap("NOT_FOLLOWED", row["why"][:1].upper() + row["why"][1:] + ".", at=row.get("at"),
                       count=row.get("at_total", len(row["at"])) if "at" in row else None) for row in data.pop("gaps")]
    page = data.pop("page", None)
    if page is not None:
        data["total"] = page["total"]
    if status == "ambiguous":
        return failed(TRACE, "NAME_AMBIGUOUS", data.pop("note"), data=data, gaps=gaps)
    if status == "unknown" and "note" in data:
        gaps.insert(0, answer.gap(_missing(data), data["note"]))
    if "build_problem" in data["coverage"]:
        gaps.append(answer.gap("BUILD_NOT_USED", f"The compile database was not used: {data['coverage']['build_problem']}. "
                               "So some code can be here that no build has.", at=None))
    # Which programs have a function is not what was asked, so a cut list of them hides nothing.
    if short := sorted(set(_cut(data)) - {"programs"}):
        gaps.append(answer.gap("LISTS_CUT", "These lists end early. The key with _total beside each has its full size.", at=short))
    if routes := [route["function"] for route in data.get("paths", ()) if not route["complete"]]:
        gaps.append(answer.gap("PATHS_NOT_COMPLETE", "More calls can lead to these functions than paths shows.", count=len(routes), at=routes))
    following = {**asked, "cursor": page["next_cursor"]} if page and page["next_cursor"] else None
    return answer.found(TRACE, data, gaps=gaps, following=following, anything=status == "ok")


UNTOLD = {
    "shallow": ("HISTORY_CUT", "This checkout has only the newest part of its history. The oldest commit that it has can be named for older changes. "
                               "Run git fetch --unshallow --tags in it."),
    "tags": ("TAGS_NOT_KNOWN", "Not all tags and copies could be read, or the time ran out before. Ask for one commit with change."),
    "older": ("HISTORY_NOT_READ_TO_THE_END", "The time ran out before the whole history was searched. Older commits can have added or removed the text too. "
                                             "Give the path of a file or a smaller directory."),
    "state": ("TEXT_STATE_DIFFERS", "has_text says whether the commit that was asked has the text, and after the newest commit in this list it is the other way "
                                    "round. That one can be from another branch, or a merge took the version of one side. Such a merge is not listed."),
    "unknown_state": ("TEXT_STATE_NOT_KNOWN", "It is not known whether the commit that was asked has the text: a file could not be read, or the time ran out."),
    "large": ("CHANGE_NOT_SHOWN", "A commit changed too much to show its lines in one answer. Without files, it was too much to list them too. "
                                  "Ask for it with change and path, or run git show."),
    "moves": ("MOVES_NOT_KNOWN", "There was too little time to look for all files that moved. A file that a commit moved and also changed can be shown as a new file."),
    "submodules": ("SUBMODULES_NOT_READ", "This project has submodules, and each has a history of its own. The text was not searched for there."),
}


def history(reply, asked):
    """The answer about the change of a line or a text, from source_history."""
    if reply["status"] == "error":
        return failed(HISTORY, **reply["error"])
    data = dict(reply["result"])
    gaps = [answer.gap(*UNTOLD[why]) for why in dict.fromkeys(row["why"] for row in data.pop("gaps"))]
    following = {**asked, "skip": data.pop("skip")} if "skip" in data else None
    if short := sorted(set(_cut(data["changes"]))):
        gaps.append(answer.gap("LISTS_CUT", "These lists end early. The key with _total beside each has its full size.", at=short))
    return answer.found(HISTORY, data, gaps=gaps, following=following, anything=bool(data["changes"]))


NOT_COMPARED = {
    "unread": ("FILES_NOT_COMPARED", "The functions of these files were not compared, because there are too many files, or one is too large or can't be cut into functions. Give path."),
    "callers": ("CALLERS_NOT_COMPLETE", "There was not enough time or room to find all callers. Give path, or ask trace_source with function."),
    "names": ("CALLERS_NOT_LOOKED_FOR", "So many functions changed that nobody looked for the callers of these. Give path."),
    "secrets": ("SECRETS_LEFT_OUT", "These files are not committed as they are now and may hold a password or a key, by their name or content, or because Git was told to overlook their edit. "
                "This answer has only what is committed of them. If that is not enough, open the file yourself. To hide this for a new file, name it in .gitignore."),
    "left_out": ("FILES_LEFT_OUT", "Edits of these files are not in this version: they are too large or too many, in repositories of their own, or Git changes them with a filter such as git-lfs or git-crypt. What is committed of them is."),
}


def changed(reply, asked):
    """The answer to what a version changed, from source_changes."""
    if reply["status"] == "error":
        return failed(CHANGES, **reply["error"])
    data = dict(reply["result"])
    gaps = [answer.gap(*NOT_COMPARED[row["why"]], count=len(row["at"]) if "at" in row else None, at=row.get("at")) for row in data.pop("gaps")]
    following = {**asked, "skip": data.pop("skip")} if "skip" in data else None
    if data["parts_total"] > len(data["parts"]):
        gaps.append(answer.gap("LISTS_CUT", "This list ends early. Give path to see the rest.", at=["parts"]))
    return answer.found(CHANGES, data, gaps=gaps, following=following, anything=bool(data["files_total"]))


def listed(reply):
    """The answer to which repositories there are, from source_http.list_repositories()."""
    if reply["status"] == "error":
        return failed(REPOSITORIES, **reply["error"])
    skipped = reply["skipped"]
    gaps = [answer.gap("REPOSITORY_NOT_READABLE", "These folders cannot be searched. skipped says why.", count=len(skipped),
                       at=[row["folder"] for row in skipped])] if skipped else []
    if not reply["repositories"]:
        gaps.append(answer.gap("PROJECTS_MAY_BE_AWAY", "No repository is here. If there should be some, their folder can be away, or its drive came after this server started, "
                                                       "which then sees an empty folder. Tell the person to check the folder, and then to run spt, which restarts the servers."))
    return answer.found(REPOSITORIES, {"repositories": reply["repositories"], "skipped": skipped}, gaps=gaps,
                        anything=bool(reply["repositories"]))
