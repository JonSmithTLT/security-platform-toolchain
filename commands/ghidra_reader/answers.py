"""Give the answers of the Ghidra tools the one form of every SPT answer, see commands/answer.py.

The session and the tools work with the checked results of responses.py and research.py. Only what leaves the program
is changed here: for an agent, at /v1 and on standard output.
"""

import re
from collections import Counter
from copy import deepcopy

from commands import answer, server_state

from . import research, responses
from .routes import available


# What the list of tools says about every answer. It is short because a client gets a copy with each tool.
OUTPUT = {"type": "object", "required": answer.OUTPUT["required"]}
# What helps after an error. Everything else needs another question or a person.
SAME = {"UNEXPECTED_SESSION", "CLOSE_FAILED", "DISCONNECT_FAILED", "STARTING", "BUSY", "STILL_WORKING", "TIMEOUT", "CONNECTION_FAILED", "BACKEND_FAILED", "SESSION_FAILED", "UPSTREAM_FAILED",
        "INCONSISTENT_RESULT"}
RESTART = {"CURSOR_STALE", "UNKNOWN_PROGRAM", "UNSAFE_WORKING_COPY", "SESSION_ENDED"}
# Why something is not known, in words. The code of the gap is the same reason in capitals.
WHY = {
    "timed_out": "Ghidra's decompiler ran out of time.",
    "time_budget": "The time of this call ran out. Go on with next. While data.unfinished is there, a next without a cursor gives all rows again.",
    "lookup_budget": "This call used all its lookups. Make the same call again to go on.",
    "bridge_gave_up": "Ghidra needed too long. Ask again in a minute, or ask for less.",
    "backend_busy": "Ghidra was busy with something else. Ask again.",
    "upstream_cap": "Ghidra cut this list short.",
    "upstream_error": "Ghidra reported a failure.",
    "response_too_large": "The answer of Ghidra was too large.",
    "match_limit": "There are more than this tool follows.",
    "list_shortened": "Only the first are in the list.",
    "block_too_large": "The memory block is too large for this search. A larger --heap-mb helps.",
    "split_body": "The function has several parts, and only one was read.",
    "decompile_failed": "Ghidra could not turn the code into C.",
    "lookup_failed": "Ghidra did not answer for this one.",
    "short_scan": "The search may have missed matches. Make room in /tmp, then close the program and open it again.",
    "indirect_target": "The code gets there through a pointer, so the other end is not known.",
    "not_reported_by_bridge": "Ghidra's bridge does not report it.",
    "target_not_reported": "Ghidra's bridge does not report what it stands for.",
    "not_read": "It was not read.",
    "not_searched": "It was not searched.",
    "thunk_callers_not_resolved": "Calls through a stub are not resolved here.",
    "pointer_accesses_not_complete": "Code can also get there through pointers that were not followed.",
    "helper_accesses_not_included": "What the called functions do with the address is not included.",
    "base_type_unclear": "The type behind the pointer is not known.",
    "upstream_may_skip_functions": "Ghidra can leave out functions here without a word.",
    "undefined_addresses_not_listed": "Bytes that Ghidra did not define as data are not listed.",
    "layout_incomplete": "The layout of the type is not complete.",
    "uninitialized": "The program file has no bytes for it. It gets its value at run time.",
    "untyped": "Ghidra has no type for it.",
    "several_names_one_value": "Several names have this value.",
    "outside_program": "The address is not in the program. Check the load base and the build.",
    "no_function_at_address": "Ghidra has no function there.",
    "needs_load_base": "Give load_base for the module, or an offset. If you gave them, they do not fit.",
    "ambiguous_name": "Several things have this name. Ask again with an id.",
    "ambiguous_space": "The address is in more than one address space.",
    "library_not_open": "No open program defines it. Open its library too.",
    "external_library": "Its code is in another library.",
    "newer_revision": "Somebody saved a newer revision or moved the program, so it was left out. Close it, and open it again without a revision.",
}
# How to get the rest of a list that Call.first() made shorter, by what the list has.
REST = {
    "callers": "Ask with detail full for all.",
    "callees": "Ask with detail full for all.",
    "users": "detail full gives up to 100. references with the id or address of the string gives all.",
    "data_references": "detail full gives up to 100. references with the id or address of the string gives all.",
    "call_sites": "detail full gives up to 100. references with the called function gives all. For a call through a pointer, the "
                  "disassembly of the caller has all.",
    "access_sites": "The disassembly of the function has all.",
    "could_be": "find_type and find_global show which globals have this type.",
    "held_in": "references with the address gives all.",
    "members": "Ask for a part of the member's name, or for its value.",
    "globals": "find_global with the name of the type gives all.",
    "candidates": "Ask with the id or the address, or look for the name with find_function or find_global.",
}
# How many entries of one gap data.unknown has.
UNKNOWN = 100
MESSAGES = {
    "UNKNOWN_TOOL": "This server has no such tool.",
    "NAME_MISMATCH": "The function has another name than expected, so nothing was read. Compare the program with the one you mean.",
    "TYPE_MATCH_LIMIT": "Too many types have a similar name to find this one.",
    "AMBIGUOUS_TYPE": "Several types have this name, so none was read.",
    "UNSUPPORTED_TYPE": "This type has no fields that can be read.",
    "UNSUPPORTED_LAYOUT": "Ghidra does not describe this layout in a form that can be read.",
    "BRIDGE_INCOMPATIBLE": "The parts of this Ghidra do not fit together. Use the image as it was built.",
    "PASSWORD_EXPOSED": "Other users can read the password or change the settings. Close the folder with chmod 700.",
    "CANCELLED": "The work was stopped.",
    "UNEXPECTED_SESSION": "Ghidra did not start in the state that the reader needs.",
    "CLOSE_FAILED": "Ghidra did not close the project.",
    "DISCONNECT_FAILED": "Ghidra did not sign out of the server.",
    "PROJECT_NOT_OPENED": "Ghidra could not open its copy of the project.",
    "INVALID_DESTINATION": "An output must be a new name directly below /artifacts.",
    "TARGET_EXISTS": "The output exists already. Give another name.",
    "OUTPUT_UNWRITABLE": "The output cannot be written. Check the mount of /artifacts and who owns it.",
}


def name(tool):
    """The data_schema of one tool, such as spt.ghidra-find-function/1."""
    return f"spt.ghidra-{tool.replace('_', '-')}/1"


def _place(item):
    return " ".join(item[key] for key in ("program", "address", "subject") if key in item)


def _exact(item):
    """Whether this item is one place. "35 accesses of ..." and a whole program can stand for many."""
    return "count" in item or "address" in item and "subject" not in item or "subject" in item and not re.match(
        r"(?:more than )?[0-9,]+ [a-z]{3}", item["subject"])


def _gaps(unknown):
    """One gap for each reason and what it is about, with the places."""
    groups = {}
    for item in unknown:
        groups.setdefault((item["reason"], item["fact"]), []).append(item)
    gaps = []
    for (reason, fact), items in groups.items():
        where = [place for item in items if (place := _place(item))]
        gaps.append(answer.gap(reason.upper(), f"Not complete: {fact}. {WHY[reason]}" + (
            f" {REST[fact]}" if reason == "list_shortened" else ""), at=where or None,
                               count=sum(item.get("count", 1) for item in items if _place(item)) if all(map(_exact, items)) else None))
        if any("untrusted_text" in item for item in items):
            gaps[-1]["untrusted_text"] = True
    return gaps


def _absent(searched):
    """The names that were asked for and that the program does not have. The rows of the other programs never say so."""
    names = list(dict.fromkeys(name for row in searched for name in row.get("not_found", ())))
    return [answer.gap("NOT_FOUND", "The program has nothing with this name or address. Check how it is written.",
                       count=len(names), at=names)] if names else []


def _researched(record):
    """The parts of an answer of a research tool. What it repeats of the question is left out."""
    data = {key: value for key, value in record.items() if key not in ("query", "basis", "answer", "unknown", "more")}
    gaps, following = _absent(record["searched"]) + _gaps(record["unknown"]), None
    seen, kept = Counter(), []
    for item in record["unknown"]:
        seen[item["reason"], item["fact"]] += 1
        kept += [item] if seen[item["reason"], item["fact"]] <= UNKNOWN else []
    if max(seen.values(), default=0) > answer.MAX_PLACES:
        data["unknown"] = kept   # The gaps name only the first places.
        if len(kept) < len(record["unknown"]):
            data["unknown_total"] = len(record["unknown"])
    if (more := record.get("more")) is not None:
        data.update(total=more["total"], returned=more["returned"])
        following = more["next"]["arguments"]
    return data, gaps, following, record["answer"] == "found"


def _listed(result, asked):
    """The parts of an answer of the other tools."""
    rows, page = deepcopy(result["records"]), result["page"] or {}
    data, gaps, following = {"source": result["source"], "rows": rows}, [], None
    data.update({key: page[key] for key in ("total", "function_count", "import_count") if page.get(key) is not None})
    if result["status"] == "truncated":
        gaps.append(answer.gap("UPSTREAM_CAP", WHY["upstream_cap"]))
    if page.get("next_offset") is not None:
        following = {**asked, "offset": page["next_offset"]}
    elif page.get("next_cursor") is not None:
        following = {**asked, "cursor": page["next_cursor"]}
    if result["tool"] in ("defined_data", "struct_layout"):
        fields = [item for row in rows for item in row.get("fields", [row])]
        if short := [item.get("address") or item["name"] for item in fields if "shortened" in item]:
            gaps.append(answer.gap("TEXT_SHORTENED", "A name or type is too long for this answer, so only its beginning is here. "
                                   "data.rows has its full length and its SHA-256 in shortened.", count=len(short), at=short))
    if result["tool"] == "struct_layout":
        for row in rows:
            gaps += _gaps(row.pop("unknown", ()))
            nested = [(field["nested"]["reason"], field["name"]) for field in row["fields"] if field.get("nested", {}).get("reason")]
            nested += [("ambiguous_name", field["name"]) for field in row["fields"] if field.get("nested", {}).get("kind") == "ambiguous"]
            gaps += _gaps([{"reason": reason, "fact": "nested", "subject": field} for reason, field in nested])
    return data, gaps, following, bool(rows) or bool(page.get("total"))


def words(code):
    """What an error means, for a code without a message of its own."""
    return responses.MESSAGES.get(code) or MESSAGES.get(code, "The reader failed.")


def failed(tool, error):
    """The answer after an error of the reader. `reason`, `session` and the wrong `argument` stay in it."""
    more = dict(error)
    code = more.pop("code")
    message = more.pop("message", None) or words(code)
    # After the session has ended, the same call can't help: its programs are closed.
    same = answer.RESTART if more.get("session") == "ended" else answer.SAME
    retry = same if code in SAME else answer.RESTART if code in RESTART else answer.NO
    return answer.failed(name(tool) if tool in available(True) or tool in research.TOOLS else None, code, message, retry=retry, **more)


def told(tool, asked, result):
    """The answer to one call. `asked` has its arguments, and `result` is from Reader.dispatch() or Shared.dispatch()."""
    if result["error"] is not None:
        return failed(tool, result["error"])
    try:
        return _told(tool, asked, result)
    except Exception as exc:
        # An answer in another form would be worse than none.
        server_state.log("error", f"The answer of {tool} has no form: {server_state.failure(exc)}", "failure", tool=tool)
        return failed(tool, {"code": "INCONSISTENT_RESULT", "session": "open"})


def _told(tool, asked, result):
    data, gaps, following, anything = (
        _researched(result["records"][0]) if tool in research.TOOLS else _listed(result, asked))
    return answer.found(name(tool), data, gaps=gaps, following=following, anything=anything)


def schema(tool):
    """The JSON Schema of `data`, from the one that the server checks each result against. schemas/answers has it as a file."""
    kinds = []
    for local in (False, True):
        if tool not in available(True, local=local) and tool not in research.TOOLS:
            continue
        if tool in research.TOOLS:
            data = deepcopy(research.strict_schema(tool, local)["properties"]["records"]["items"])
            for key in ("query", "basis", "answer", "more"):
                data["properties"].pop(key)
            data["properties"].update(total={"type": ["integer", "null"], "minimum": 1}, returned={"type": "integer", "minimum": 0},
                                      unknown_total={"type": "integer", "minimum": 1})
        else:
            whole = responses.output_schema(tool, local)["properties"]
            data = {"type": "object", "required": ["source", "rows"], "properties": {
                "source": whole["source"], "rows": whole["records"], **{
                    key: {"type": "integer", "minimum": 0} for key in ("total", "function_count", "import_count")
                    if any(key in page.get("properties", ()) for page in whole["page"].get("anyOf", ()))}}}
            if tool == "struct_layout":
                data["properties"]["rows"]["items"]["properties"].pop("unknown")
        data["required"] = [key for key in data["required"] if key in data["properties"] and key != "unknown"]
        kinds.append(_open(data))
    title = {"$schema": "http://json-schema.org/draft-07/schema#", "title": f"data of {tool}, from a Ghidra Server or a local project"}
    return {**title, **kinds[0]} if len(kinds) == 1 or kinds[0] == kinds[1] else {**title, "anyOf": kinds}


def _open(node):
    """The same schema for a reader of the answers, who has to accept keys that a later version adds."""
    if isinstance(node, dict):
        return {key: _open(value) for key, value in node.items() if not (key == "additionalProperties" and value is False)}
    return [_open(value) for value in node] if isinstance(node, list) else node
