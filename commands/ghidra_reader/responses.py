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
_ERROR = _object(code={"type": "string", "pattern": r"^[A-Z][A-Z0-9_]*(?![\s\S])"})
_PROGRAM = _object(program_id=_TEXT, repository=_TEXT, program_path=_TEXT,
                   revision=_POSITIVE, function_count=_NUMBER, listed_function_count=_NUMBER,
                   import_count=_NUMBER, read_only={"type": "boolean", "const": True})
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
    if single:
        records["maxItems"] = 1
    schema = _object(
        schema={"const": "spt.tool-result/1"}, tool={"const": tool}, kind={"const": kind},
        status={"enum": ["ok", "empty", "partial", "error"]},
        source={"anyOf": [_NULL, _SOURCE]}, records=records,
        page={"anyOf": [_NULL, _PAGE]} if tool == "functions" else _NULL,
        error={"anyOf": [_NULL, _ERROR]},
    )
    success = {"error": _NULL}
    if tool in ("open_program", "functions"):
        success["source"] = {"type": "object"}
    if tool == "functions":
        success["page"] = {"type": "object"}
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
    return deepcopy(schema)


def response(tool, records=None, *, source=None, page=None, error=None, partial=False):
    """Build a validated result. Failed and incomplete calls must withhold all rows."""
    if not isinstance(tool, str) or tool not in _TOOLS:
        raise ValueError("unknown reader tool")
    if not isinstance(partial, bool):
        raise ValueError("expected a boolean partial flag")
    rows = [] if records is None else records
    status = "ok" if rows else "empty"
    if partial:
        status = "partial"
    elif error is not None:
        status = "error"
    result = {
        "schema": "spt.tool-result/1", "tool": tool, "kind": _TOOLS[tool][0], "status": status,
        "source": source, "records": rows, "page": page,
        "error": None if error is None else {"code": error},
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
    if page is not None:
        if not 0 <= page["function_count"] - page["total"] <= page["import_count"]:
            raise ValueError("inconsistent inventory counts")
        addresses = [int(row["address"], 16) for row in rows]
        if addresses != sorted(set(addresses)):
            raise ValueError("unordered or repeated function addresses")
        offset, limit, total = page["offset"], page["limit"], page["total"]
        count = min(limit, max(0, total - offset))
        following = offset + count if offset + count < total else None
        if len(rows) != count or page["next_offset"] != following:
            raise ValueError("inconsistent page boundaries")
