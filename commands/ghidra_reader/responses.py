"""Typed, transport-independent results for the read-only Ghidra tools."""

import hashlib
import re
from copy import deepcopy

from jsonschema import Draft7Validator, validators


def _object(**properties):
    return {"type": "object", "properties": properties,
            "required": list(properties), "additionalProperties": False}


_TEXT = {"type": "string", "pattern": r"\S"}
_NUMBER = {"type": "integer", "minimum": 0}
_POSITIVE = {"type": "integer", "minimum": 1}
_NULL = {"type": "null"}
_SOURCE = _object(server=_TEXT, repository=_TEXT, program_path=_TEXT, revision=_POSITIVE)
_PAGE = _object(offset=_NUMBER, limit={**_POSITIVE, "maximum": 20}, total=_NUMBER,
                function_count=_NUMBER, import_count=_NUMBER,
                next_offset={"type": ["integer", "null"], "minimum": 0})
# Fixed sub-codes for error.reason. Never raw upstream, Java or bridge text.
REASONS = (
    "mcp_tool_error", "invalid_envelope", "provider_error", "provider_status", "provider_timeout",
    "nested_marker", "invalid_json", "invalid_response", "upstream_truncated", "response_too_large",
    "validation_failed", "timeout_exception", "connection_reset", "connection_error", "io_error",
    "unexpected_exception",
)
_ERROR = {"type": "object", "required": ["code"], "additionalProperties": False, "properties": {
    "code": {"type": "string", "pattern": r"^[A-Z][A-Z0-9_]*(?![\s\S])"},
    "reason": {"enum": list(REASONS)},
    # What it means and what to do, in fixed words. The MCP servers add it.
    "message": {"type": "string", "minLength": 1},
    # Whether later calls in this session still work.
    "session": {"enum": ["open", "ended"]},
}}
# Only routes that cannot page return rows cut short by upstream, and they say so.
_CUT_TOOLS = ("repositories", "browse")
_CUT_PAGE = _object(returned=_NUMBER, total=_NULL, truncated_by={"const": "upstream"})
_PROGRAM = _object(program_id=_TEXT, repository=_TEXT, program_path=_TEXT,
                   revision=_POSITIVE, function_count=_NUMBER, listed_function_count=_NUMBER,
                   import_count=_NUMBER, read_only={"type": "boolean", "const": True})
# A program of a local project. It has no revision, and no key says that a server was read.
_SHA256 = {"type": "string", "pattern": r"^[0-9a-f]{64}(?![\s\S])"}
_LOCAL_SOURCE = _object(project=_TEXT, program_path=_TEXT, project_sha256=_SHA256,
                        binary_sha256={"anyOf": [_NULL, _SHA256]})
_LOCAL_PROGRAM = _object(program_id=_TEXT, **_LOCAL_SOURCE["properties"], analyzed={"type": "boolean"},
                         function_count=_NUMBER, listed_function_count=_NUMBER, import_count=_NUMBER)
# Only with a program that an older Ghidra saved. This one converted it in memory, and the saved program stays as it is.
for _record in (_PROGRAM, _LOCAL_PROGRAM):
    _record["properties"]["converted"] = {"const": True}
_ADDRESS = {"type": "string", "pattern": r"^[A-Fa-f0-9]{1,64}(?![\s\S])"}
_NAME = {"type": "string", "pattern": r"^[A-Za-z_][A-Za-z_0-9]*(?![\s\S])", "maxLength": 128}
MAX_LABEL = 1024
_LABEL = {**_TEXT, "maxLength": MAX_LABEL}
_FULL_TEXT = _object(length={"type": "integer", "minimum": MAX_LABEL + 1}, sha256=_SHA256)


def _shortened(*keys):
    """What a row says about its texts that are not whole: how long each one is, and its SHA-256 to compare it."""
    return {"type": "object", "properties": dict.fromkeys(keys, _FULL_TEXT), "minProperties": 1, "additionalProperties": False}


def shorten(row, *keys):
    """Cut the texts of a row that are too long for an answer, such as C++ names with many templates, and say so in it."""
    long = {key: row[key] for key in keys if type(row.get(key)) is str and len(row[key]) > MAX_LABEL}
    if not long:
        return row
    return {**row, **{key: text[:MAX_LABEL] for key, text in long.items()},
            "shortened": {key: {"length": len(text), "sha256": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()}
                          for key, text in long.items()}}


_DATA_PAGE = _object(offset=_NUMBER, limit={**_POSITIVE, "maximum": 20}, returned=_NUMBER,
                     total=_NUMBER, next_offset={"type": ["integer", "null"], "minimum": 0})
FIELD_PAGE = 256
_TYPE_PATH = {**_TEXT, "maxLength": 4096}
_CURSOR = r"^[0-9]{1,10}\.[0-9a-f]{16}(?![\s\S])"


MESSAGES = {
    "STARTING": "Ghidra is not ready yet. Make the same call again in some seconds.",
    "BUSY": "Another call is still running, and nothing was read. Make the same call again in some seconds.",
    "STILL_WORKING": "This call is not finished, and it goes on. Make the same call again to get its answer.",
    "INVALID_ARGUMENTS": "An argument is wrong. Compare the call with the schema of the tool.",
    "UNKNOWN_PROGRAM": "No open program has this program_id. Open the program again with open_program.",
    "REPOSITORY_NOT_FOUND": "The account sees no repository with this name. Call repositories for the names.",
    "PATH_NOT_FOUND": "There is no such folder or program. Take the path from browse. If it worked before, somebody moved or deleted it.",
    "NOT_A_PROGRAM": "This path is a folder, a link or another kind of file, not a program. Take a program from browse.",
    "REVISION_MISMATCH": "This is not the latest saved revision. Call browse for the current one, and open that.",
    "REVISION_NOT_FOUND": "The program has no such revision. Call browse for the current one.",
    "PROGRAM_RENAMED": "The file has another name than the program in it. Somebody has to rename the file in Ghidra to the Program Name that About Program shows.",
    "PROGRAM_MISMATCH": "Ghidra showed another program or file than the one asked for. Call browse again and compare the path and revision.",
    "UNSAFE_WORKING_COPY": "The open program is no longer as it was saved. Do not use the last answer. Open the program again.",
    "UNSUPPORTED_ADDRESS_SPACE": "The program uses more than one address space, which this server does not read.",
    "DUPLICATE_NAME": "A program with the same file name is open. Close it first.",
    "PROGRAM_LIMIT": "Four programs are open already. Close one first.",
    "OTHER_REPOSITORY": "The open programs are from another repository. Close them first.",
    "CURSOR_STALE": "The place that this cursor continues is gone. Ask the question again without it.",
    "CONFIG_INVALID": "The settings of the Ghidra Server cannot be used. Tell the person who set it up to check server.json, the password and ca.crt.",
    "LOGIN_REFUSED": "The Ghidra Server refused the account or the password. Tell the person who set it up. Asking again does not help.",
    "CERTIFICATE_NOT_TRUSTED": "The certificate of the Ghidra Server is not trusted, or it is not for this host name. Tell the person who set it up to check ca.crt and the host name. A server before 12.0.3 that made its own certificate names no host in it.",
    "SERVER_NOT_FOUND": "The host name of the Ghidra Server cannot be found inside the container. Tell the person who set it up to run ghidra_login.py again.",
    "SERVER_VERSION_UNSUPPORTED": "The Ghidra Server has a version that the Ghidra in this server cannot connect to. Ghidra 12.2 needs a server of 12.1 or newer. For an older server, the person who set it up can put Ghidra 12.0.4 into the image. Asking again does not help.",
    "CONNECTION_FAILED": "The Ghidra Server cannot be reached. This server tries again by itself. If it stays so, tell the person who set it up.",
    "TIMEOUT": "Ghidra did not answer in time, so the work was given up. Ask for less, or try once more.",
    "BRIDGE_GAVE_UP": "Ghidra needed too long for this twice. Ask for less.",
    "BACKEND_FAILED": "Ghidra did not start. This server tries again by itself. If it stays so, see its log.",
    "UPSTREAM_FAILED": "Ghidra reported a failure. Try once more. If it fails again, close the program and open it again.",
    "INCONSISTENT_RESULT": "The answer of Ghidra failed a check, so it is not shown. Try once more, or ask for something else.",
    "SESSION_ENDED": "The session with Ghidra has ended. Open the programs again. A reader that runs for one client only must be started again.",
    "SESSION_FAILED": "The session with Ghidra failed. This server starts a new one by itself.",
}


def _optional(required, **properties):
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


# Rows of an ordinary layout keep their four keys. The others appear only where they apply.
# The reason a nested member type was not followed, by kind.
_NESTED_REASONS = {"struct": {None}, "union": {None}, "ambiguous": {None}, "typedef": {"target_not_reported"},
                   "unknown": {"lookup_budget", "match_limit", "lookup_failed"}}
_NESTED = _optional(["kind", "type_path", "children", "next"], kind={"enum": list(_NESTED_REASONS)},
                    type_path={"anyOf": [_NULL, _TYPE_PATH]}, children={"type": ["integer", "null"], "minimum": 0},
                    next={"anyOf": [_NULL, _object(tool={"const": "struct_layout"},
                                                   arguments=_object(program_id=_TEXT, name=_NAME))]},
                    reason={"enum": sorted(set().union(*_NESTED_REASONS.values()) - {None})})
_FIELD = _optional(["name", "offset", "type", "size"], name=_LABEL, offset=_NUMBER, type=_LABEL, size=_NUMBER,
                   unnamed={"const": True},
                   view=_object(offset=_NUMBER, size=_NUMBER, members={"type": "integer", "minimum": 2}),
                   bit_offset={"type": ["integer", "null"], "minimum": 0},
                   bit_size={"type": ["integer", "null"], "minimum": 0}, nested=_NESTED, shortened=_shortened("type"))
# Every layout record says how many fields the whole layout has and whether
# this record holds them all. A union's member count is unknown, so it is null.
LAYOUT_KEYS = ("field_total", "fields_complete")
_LAYOUT = _optional(["name", "type_path", "size", "alignment", "fields", *LAYOUT_KEYS],
                    name=_NAME, type_path=_TYPE_PATH, size=_POSITIVE,
                    alignment={"type": ["integer", "null"], "minimum": 1},
                    fields={"type": "array", "items": _FIELD, "maxItems": FIELD_PAGE},
                    field_total={"type": ["integer", "null"], "minimum": 0},
                    fields_complete={"type": "boolean"},
                    type_kind={"const": "union"},
                    unknown={"type": "array", "minItems": 1, "items": {"anyOf": [
                        _object(fact={"const": "members"}, reason={"const": "not_reported_by_bridge"}),
                        _object(fact={"const": "alignment"}, reason={"const": "not_read"})]}})
_LAYOUT_PAGE = _object(offset=_NUMBER, returned=_NUMBER, total=_NUMBER,
                       next_cursor={"anyOf": [_NULL, {"type": "string", "pattern": _CURSOR}]})
_DATA = _optional(["block", "address", "label", "type", "size"], block=_LABEL, address=_ADDRESS, label=_LABEL, type=_LABEL,
                  size=_POSITIVE, shortened=_shortened("block", "label", "type"))
_PAGES = {"functions": _PAGE, "defined_data": _DATA_PAGE}
_TOOLS = {
    "repositories": ("repository", _object(repository=_TEXT)),
    "browse": ("entry", _object(name=_TEXT, path=_TEXT, kind={"enum": ["folder", "program", "other"]},
                                revision={"type": ["integer", "null"], "minimum": 1})),
    "open_program": ("program", _PROGRAM),
    "programs": ("program", _PROGRAM),
    "functions": ("function", _object(address={"type": "string", "pattern": r"^[a-fA-F0-9]+(?![\s\S])"},
                                      name=_TEXT, is_thunk={"type": "boolean"},
                                      is_external={"type": "boolean"}, signature={"type": ["string", "null"]},
                                      plate_comment={"type": ["string", "null"]})),
    "close_program": ("closed_program", _object(program_id=_TEXT)),
    "defined_data": ("defined_data", _DATA),
    "struct_layout": ("structure", _LAYOUT),
}
# The records that differ for a local project.
_LOCAL_TOOLS = {
    "browse": ("entry", _object(name=_TEXT, path=_TEXT, kind={"enum": ["folder", "program", "other"]})),
    "open_program": ("program", _LOCAL_PROGRAM),
    "programs": ("program", _LOCAL_PROGRAM),
}

# Draft 7 treats 1.0 as an integer. Emit integer tokens for revisions and paging.
_Validator = validators.extend(
    Draft7Validator,
    type_checker=Draft7Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int),
)


def source_schema(local):
    return _LOCAL_SOURCE if local else _SOURCE


def output_schema(tool, local=False):
    """Return a fresh Draft 7 schema for the complete structured response."""
    if not isinstance(tool, str) or tool not in _TOOLS:
        raise ValueError("unknown reader tool")
    kind, record = local and _LOCAL_TOOLS.get(tool) or _TOOLS[tool]
    single = tool in ("open_program", "close_program")
    records = {"type": "array", "items": record}
    if single or tool == "struct_layout":
        records["maxItems"] = 1
    cut = tool in _CUT_TOOLS
    page = _NULL
    if tool in _PAGES:
        page = {"anyOf": [_NULL, _PAGES[tool]]}
    elif tool == "struct_layout":
        page = {"anyOf": [_NULL, _LAYOUT_PAGE]}
    elif cut:
        page = {"anyOf": [_NULL, _CUT_PAGE]}
    schema = _object(
        schema={"const": "spt.tool-result/2"}, tool={"const": tool}, kind={"const": kind},
        status={"enum": ["ok", "empty", "partial", "error", *(["truncated"] if cut else [])]},
        source={"anyOf": [_NULL, source_schema(local)]}, records=records, page=page,
        error={"anyOf": [_NULL, _ERROR]},
    )
    success = {"error": _NULL}
    if tool in ("open_program", "functions", "defined_data", "struct_layout"):
        success["source"] = {"type": "object"}
    if tool in _PAGES:
        success["page"] = {"type": "object"}
    if cut:
        success["page"] = _NULL
    schema["$schema"] = "http://json-schema.org/draft-07/schema#"
    schema["oneOf"] = [
        {"properties": {**success, "status": {"const": "ok"}, "records": {"minItems": 1}}},
        {"properties": {"status": {"enum": ["error", "partial"]}, "records": {"maxItems": 0},
                        "page": _NULL, "error": {"type": "object"}}},
    ]
    if not single:
        schema["oneOf"].append(
            {"properties": {**success, "status": {"const": "empty"}, "records": {"maxItems": 0}}}
        )
    if cut:
        # Rows that upstream cut short. Never complete, so never "ok".
        schema["oneOf"].append(
            {"properties": {"status": {"const": "truncated"}, "page": _CUT_PAGE, "error": _NULL}}
        )
    return deepcopy(schema)


def response(tool, records=None, *, source=None, page=None, error=None, partial=False,
             reason=None, session=None, truncated=False, local=False):
    """Build a validated result. Failed and incomplete calls must withhold all rows.

    truncated marks rows that upstream cut short, on a route that cannot page.
    local is for an answer about a local project.
    """
    if not isinstance(tool, str) or tool not in _TOOLS:
        raise ValueError("unknown reader tool")
    if not isinstance(partial, bool) or not isinstance(truncated, bool):
        raise ValueError("expected boolean flags")
    rows = [] if records is None else records
    status = "ok" if rows else "empty"
    if partial:
        status = "partial"
    elif error is not None:
        status = "error"
    elif truncated:
        status = "truncated"
        page = {"returned": len(rows), "total": None, "truncated_by": "upstream"}
    detail = None
    if error is not None:
        detail = {"code": error}
        if reason is not None:
            detail["reason"] = reason
        if session is not None:
            detail["session"] = session
    result = {
        "schema": "spt.tool-result/2", "tool": tool, "kind": _TOOLS[tool][0], "status": status,
        "source": source, "records": rows, "page": page, "error": detail,
    }
    validate_result(tool, result, local)
    return deepcopy(result)


def validate_result(tool, result, local=False):
    """Enforce the same schema and semantic checks on either side of the wire."""
    if not _Validator(output_schema(tool, local)).is_valid(result):
        raise ValueError("invalid reader result")
    rows, source, page = result["records"], result["source"], result["page"]
    if tool == "open_program" and rows:
        # The record of a program has every key of its source, but not the name of the server.
        if any(rows[0][key] != value for key, value in source.items() if key != "server"):
            raise ValueError("program and source disagree")
    if tool in ("open_program", "programs"):
        for row in rows:
            if not 0 <= row["function_count"] - row["listed_function_count"] <= row["import_count"]:
                raise ValueError("inconsistent inventory counts")
    if tool == "struct_layout" and page is not None and not rows:
        raise ValueError("page without a layout")
    if tool == "struct_layout" and rows:
        row, = rows
        path = row["type_path"]
        if (not path.startswith("/") or not path.isprintable() or not path.endswith("/" + row["name"])
                or any(part in ("", ".", "..") for part in path[1:].split("/"))):
            raise ValueError("inconsistent structure identity")
        union = row.get("type_kind") == "union"
        if union != (row["alignment"] is None) or union != ("unknown" in row) or (union and row["fields"]):
            raise ValueError("inconsistent structure kind")
        # A union's members are unknown. Otherwise the total is the page's, or this record's when unpaged,
        # and the record is complete only when it holds every field.
        total = None if union else len(row["fields"]) if page is None else page["total"]
        if (row["field_total"] != total or (union and page is not None)
                or row["fields_complete"] != (not union and len(row["fields"]) == total)):
            raise ValueError("inconsistent field total")
        start = end = 0
        names = set()
        groups = []
        for field in row["fields"]:
            offset, stop, view = field["offset"], field["offset"] + field["size"], field.get("view")
            # Only members marked as views of one byte range may start together or overlap.
            placed = (offset >= end if view is None else
                      view["offset"] <= offset and stop <= view["offset"] + view["size"])
            bits, width = "bit_offset" in field, field.get("bit_size")
            generated = re.fullmatch(r"field_0x[0-9a-f]+(?:_[1-9][0-9]*)?", field["name"])
            # A member without nested passes the nested checks below.
            nested = field.get("nested", {"kind": "struct", "next": True})
            if (field["name"] in names or offset < start or not placed or not field["type"].isprintable()
                    or not field["name"].isprintable() or stop > row["size"]
                    or bits != ("bit_size" in field) or (bits and view is None and width is None)
                    or (view is not None and not bits)
                    or (width is not None and (width > 8 * field["size"]
                                               # A type that was shortened has lost its end.
                                               or "shortened" not in field and not field["type"].endswith(f":{width}")))
                    or (field.get("unnamed") and not generated)
                    # Only a followed structure or union has a next call; the others say why not.
                    or nested.get("reason") not in _NESTED_REASONS[nested["kind"]]
                    or (nested["next"] is None) == (nested["kind"] in ("struct", "union"))):
                raise ValueError("unsupported or inconsistent field")
            if view is not None and groups and groups[-1][0] == view:
                groups[-1][1].append(field)
            else:
                groups.append((view, [field]))
            start, end = offset, max(end, stop)
            names.add(field["name"])
        # Consecutive members with one view form its group. A page may cut only its first and last groups.
        for index, (view, members) in enumerate(groups):
            if view is None:
                continue
            whole_start = index > 0 or page is None or page["offset"] == 0
            whole_end = index < len(groups) - 1 or page is None or page["next_cursor"] is None
            # The member that reaches furthest may be on another page.
            whole = whole_start and whole_end
            if (len(members) > view["members"] or (whole_start and members[0]["offset"] != view["offset"])
                    or (whole and max(m["offset"] + m["size"] for m in members) != view["offset"] + view["size"])
                    or (whole and len(members) != view["members"])):
                raise ValueError("inconsistent view group")
        if page is not None:
            following = page["offset"] + page["returned"]
            cursor = page["next_cursor"]
            if (page["returned"] != len(row["fields"])
                    or page["returned"] != min(FIELD_PAGE, max(0, page["total"] - page["offset"]))
                    or (cursor is None) != (following >= page["total"])
                    or (cursor is not None and int(cursor.partition(".")[0]) != following)):
                raise ValueError("inconsistent page boundaries")
    if page is not None and tool in _CUT_TOOLS:
        if len(rows) != page["returned"]:
            raise ValueError("inconsistent returned count")
        return
    if page is not None and tool == "defined_data":
        if len(rows) != page["returned"]:
            raise ValueError("inconsistent returned count")
        advance_blocks({}, rows)
    if page is not None and tool == "functions":
        if not 0 <= page["function_count"] - page["total"] <= page["import_count"]:
            raise ValueError("inconsistent inventory counts")
        addresses = [int(row["address"], 16) for row in rows]
        if addresses != sorted(set(addresses)):
            raise ValueError("unordered or repeated function addresses")
    if page is not None and tool in _PAGES:
        offset, limit, total = page["offset"], page["limit"], page["total"]
        count = min(limit, max(0, total - offset))
        following = offset + count if offset + count < total else None
        if len(rows) != count or page["next_offset"] != following:
            raise ValueError("inconsistent page boundaries")


def advance_blocks(previous, rows):
    """Listing addresses can restart at zero in another block."""
    high = previous.copy()
    for row in rows:
        # Two long names can begin alike.
        block = row["block"], row.get("shortened", {}).get("block", {}).get("sha256")
        address = int(row["address"], 16)
        if (address <= high.get(block, -1)
                or not all(row[key].isprintable() for key in ("label", "type", "block"))):
            raise ValueError("invalid data definition or repeated position")
        high[block] = address
    return high
