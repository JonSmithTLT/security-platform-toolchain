"""Typed, transport-independent results for the read-only Ghidra tools."""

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
    # Whether later calls in this session still work.
    "session": {"enum": ["open", "ended"]},
}}
# Only routes that cannot page return rows cut short by upstream, and they say so.
_CUT_TOOLS = ("repositories", "browse")
_CUT_PAGE = _object(returned=_NUMBER, total=_NULL, truncated_by={"const": "upstream"})
_PROGRAM = _object(program_id=_TEXT, repository=_TEXT, program_path=_TEXT,
                   revision=_POSITIVE, function_count=_NUMBER, listed_function_count=_NUMBER,
                   import_count=_NUMBER, read_only={"type": "boolean", "const": True})
_ADDRESS = {"type": "string", "pattern": r"^[A-Fa-f0-9]{1,64}(?![\s\S])"}
_NAME = {"type": "string", "pattern": r"^[A-Za-z_][A-Za-z_0-9]*(?![\s\S])", "maxLength": 128}
_LABEL = {**_TEXT, "maxLength": 1024}
_DATA_PAGE = _object(offset=_NUMBER, limit={**_POSITIVE, "maximum": 20}, returned=_NUMBER,
                     total=_NUMBER, next_offset={"type": ["integer", "null"], "minimum": 0})
_FIELD = _object(name=_NAME, offset=_NUMBER, type=_LABEL, size=_POSITIVE)
_LAYOUT = _object(name=_NAME, type_path={**_TEXT, "maxLength": 4096}, size=_POSITIVE,
                  alignment=_POSITIVE, fields={"type": "array", "items": _FIELD, "minItems": 1, "maxItems": 256})
_DATA = _object(block=_LABEL, address=_ADDRESS, label=_LABEL, type=_LABEL, size=_POSITIVE)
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

# Draft 7 treats 1.0 as an integer. Emit integer tokens for revisions and paging.
_Validator = validators.extend(
    Draft7Validator,
    type_checker=Draft7Validator.TYPE_CHECKER.redefine("integer", lambda _, value: type(value) is int),
)


def output_schema(tool):
    """Return a fresh Draft 7 schema for the complete structured response."""
    if not isinstance(tool, str) or tool not in _TOOLS:
        raise ValueError("unknown reader tool")
    kind, record = _TOOLS[tool]
    single = tool in ("open_program", "close_program")
    records = {"type": "array", "items": record}
    if single or tool == "struct_layout":
        records["maxItems"] = 1
    cut = tool in _CUT_TOOLS
    page = _NULL
    if tool in _PAGES:
        page = {"anyOf": [_NULL, _PAGES[tool]]}
    elif cut:
        page = {"anyOf": [_NULL, _CUT_PAGE]}
    schema = _object(
        schema={"const": "spt.tool-result/1"}, tool={"const": tool}, kind={"const": kind},
        status={"enum": ["ok", "empty", "partial", "error", *(["truncated"] if cut else [])]},
        source={"anyOf": [_NULL, _SOURCE]}, records=records, page=page,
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
             reason=None, session=None, truncated=False):
    """Build a validated result. Failed and incomplete calls must withhold all rows.

    truncated marks rows that upstream cut short, on a route that cannot page.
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
        "schema": "spt.tool-result/1", "tool": tool, "kind": _TOOLS[tool][0], "status": status,
        "source": source, "records": rows, "page": page, "error": detail,
    }
    validate_result(tool, result)
    return deepcopy(result)


def validate_result(tool, result):
    """Enforce the same schema and semantic checks on either side of the wire."""
    if not _Validator(output_schema(tool)).is_valid(result):
        raise ValueError("invalid reader result")
    rows, source, page = result["records"], result["source"], result["page"]
    if tool == "open_program" and rows:
        if any(rows[0][key] != source[key] for key in ("repository", "program_path", "revision")):
            raise ValueError("program and source disagree")
    if tool in ("open_program", "programs"):
        for row in rows:
            if not 0 <= row["function_count"] - row["listed_function_count"] <= row["import_count"]:
                raise ValueError("inconsistent inventory counts")
    if tool == "struct_layout" and rows:
        row, = rows
        path = row["type_path"]
        if (not path.startswith("/") or not path.isprintable() or not path.endswith("/" + row["name"])
                or any(part in ("", ".", "..") for part in path[1:].split("/"))):
            raise ValueError("inconsistent structure identity")
        end = 0
        names = set()
        for field in row["fields"]:
            if (field["name"] in names or field["offset"] < end or not field["type"].isprintable()
                    or field["offset"] + field["size"] > row["size"]):
                raise ValueError("unsupported or inconsistent field")
            end = field["offset"] + field["size"]
            names.add(field["name"])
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
    if page is not None:
        offset, limit, total = page["offset"], page["limit"], page["total"]
        count = min(limit, max(0, total - offset))
        following = offset + count if offset + count < total else None
        if len(rows) != count or page["next_offset"] != following:
            raise ValueError("inconsistent page boundaries")


def advance_blocks(previous, rows):
    """Listing addresses can restart at zero in another block."""
    high = previous.copy()
    for row in rows:
        block = row["block"]
        address = int(row["address"], 16)
        if (address <= high.get(block, -1)
                or not all(row[key].isprintable() for key in ("label", "type", "block"))):
            raise ValueError("invalid data definition or repeated position")
        high[block] = address
    return high
