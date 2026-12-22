"""The opt-in, experimental research tools: their registry, their one record and its strict schemas.

Every tool answers with one record. Its `answer` is none only if nothing
matched and nothing was skipped. What was skipped is always in `unknown`.
Status ok means that the record is valid, not that a list is complete.
"""

import hashlib
import json
from copy import deepcopy
from posixpath import basename
from typing import NamedTuple

from .config import require
from .research_routes import Reply
from .responses import (_CURSOR, _ERROR, _NULL, _NUMBER, _POSITIVE, _SOURCE, _TEXT, _object, _optional,
                        _Validator)


# Why a fact is not known. One fixed list for all research tools.
REASONS = (
    # Time and load.
    "timed_out", "time_budget", "lookup_budget", "bridge_gave_up", "backend_busy",
    # Limits and failures upstream.
    "upstream_cap", "upstream_error", "response_too_large", "match_limit", "block_too_large", "split_body",
    "decompile_failed", "lookup_failed", "short_scan",
    # Facts that these routes or a tool's method do not give.
    "indirect_target", "not_reported_by_bridge", "target_not_reported", "not_read", "not_searched",
    "thunk_callers_not_resolved", "pointer_accesses_not_complete", "helper_accesses_not_included",
    "base_type_unclear", "upstream_may_skip_functions", "undefined_addresses_not_listed", "layout_incomplete",
    "uninitialized", "untyped", "several_names_one_value",
    # Addresses and programs.
    "outside_program", "no_function_at_address", "needs_load_base", "ambiguous_name", "ambiguous_space",
    "library_not_open", "external_library",
)
CURSOR = {"type": "string", "pattern": _CURSOR}
_KEYS = ("query", "basis", "answer", "programs", "rows", "searched", "unknown")
_ANSWER = {"enum": ["found", "none", "unknown"]}
_LISTED = _object(program=_TEXT, program_id=_TEXT, **_SOURCE["properties"])
_UNKNOWN = _optional(["fact", "reason"], fact=_TEXT, reason={"enum": list(REASONS)}, program=_TEXT, address=_TEXT)


class Tool(NamedTuple):
    description: str
    kind: str
    # JSON Schemas by argument name, and the names a caller may leave out.
    inputs: dict
    optional: tuple
    # Schemas made with row() for the rows, for what was searched, and for the tool's own lists.
    rows: dict
    searched: dict
    lists: dict
    # async run(call, **arguments), which returns the arguments of response() after `query`.
    run: object


# Later changes add the tools.
TOOLS = {}


def row(required, **properties):
    """Return the schema of one row. Every row names its program."""
    return _optional(["program", *required], program=_TEXT, **properties)


def input_schema(name):
    tool = TOOLS[name]
    return {"type": "object", "properties": deepcopy(tool.inputs), "additionalProperties": False,
            "required": [key for key in tool.inputs if key not in tool.optional]}


def validate(name, arguments):
    require(_Validator(input_schema(name)).is_valid(arguments), "INVALID_ARGUMENT")


def _envelope(tool, kind, record):
    schema = _object(schema={"const": "spt.tool-result/2"}, tool=tool, kind=kind, status={"enum": ["ok", "error"]},
                     source={"anyOf": [_NULL, _SOURCE]}, records={"type": "array", "items": record, "maxItems": 1},
                     page=_NULL, error={"anyOf": [_NULL, _ERROR]})
    schema["$schema"] = "http://json-schema.org/draft-07/schema#"
    schema["oneOf"] = [
        {"properties": {"status": {"const": "ok"}, "records": {"minItems": 1}, "error": _NULL}},
        {"properties": {"status": {"const": "error"}, "source": _NULL, "records": {"maxItems": 0},
                        "error": {"type": "object"}}},
    ]
    return deepcopy(schema)


def output_schema():
    """Return the one small schema advertised for every research tool. Each strict reply satisfies it."""
    lists = {key: {"type": "array", "items": {"type": "object"}} for key in ("programs", "rows", "searched", "unknown")}
    return _envelope(_TEXT, _TEXT, {"type": "object", "required": list(_KEYS), "properties": {
        "query": {"type": "object"}, "basis": {"const": "live"}, "answer": _ANSWER, **lists,
        "more": {"type": "object", "required": ["total", "returned", "next"]}}})


def strict_schema(name):
    """Return the complete schema that the server checks each reply of one tool against."""
    tool, arguments = TOOLS[name], input_schema(name)
    lists = {"rows": tool.rows, "searched": tool.searched, "unknown": _UNKNOWN, **tool.lists}
    return _envelope({"const": name}, {"const": tool.kind}, _optional(
        [*_KEYS, *tool.lists], query=arguments, basis={"const": "live"}, answer=_ANSWER,
        programs={"type": "array", "items": _LISTED, "minItems": 1},
        **{key: {"type": "array", "items": item} for key, item in lists.items()},
        more=_object(total={"anyOf": [_NULL, _POSITIVE]}, returned=_NUMBER,
                     next=_object(tool={"const": name}, arguments=arguments))))


def page(name, query, rows, size):
    """Cut sorted rows to one page. Return it and the `more` that reaches the rest, or None at the end.

    The cursor is tied to the query and to all rows, so a changed list refuses it.
    """
    query = dict(query)
    cursor = query.pop("cursor", None)
    stamp = hashlib.sha256(json.dumps([name, query, rows], sort_keys=True).encode()).hexdigest()[:16]
    start = 0
    if cursor is not None:
        offset, _, check = cursor.partition(".")
        start = int(offset)
        require(check == stamp and 0 < start < len(rows), "CURSOR_STALE")
    shown = rows[start:start + size]
    end = start + len(shown)
    if end == len(rows):
        return shown, None
    return shown, {"total": len(rows), "returned": len(shown),
                   "next": {"tool": name, "arguments": {**query, "cursor": f"{end}.{stamp}"}}}


class Call:
    """The upstream reads of one tool call: the programs they touch and what they left out."""

    def __init__(self, upstream, server, opened, unmoved):
        self.upstream = upstream
        self.server = server
        self.opened = opened
        self.unmoved = unmoved
        self.touched = {}
        self.unknown = []

    async def program(self, handle):
        """Return the label of one open program. The record then lists that program."""
        require(handle in self.opened, "UNKNOWN_PROGRAM")
        program = self.opened[handle]
        if handle not in self.touched:
            await self.unmoved(program)
            self.touched[handle] = program
        return basename(program["program_path"])

    def miss(self, fact, reason, **where):
        """Say that a fact is not known. `where` can name a program label and an address."""
        gap = {"fact": fact, "reason": reason, **where}
        self.unknown.append(gap)
        return gap

    async def read(self, handle, route, /, **arguments):
        """Read one route from one program. What the reply left out goes into `unknown` by itself.

        A tool that then learns the fact in another way removes that gap again.
        """
        label = await self.program(handle)
        path = self.opened[handle]["program_path"]
        reply = await self.upstream.read(route, program=path, **arguments)
        return Reply(reply.value, [self.miss(**gap, program=label) for gap in reply.unknown])


def response(name, call, query, *, rows, searched, more=None, **lists):
    """Build the checked result of one call. `answer` follows from the rows and from what is unknown."""
    unknown = list({json.dumps(gap, sort_keys=True): gap for gap in call.unknown}.values())
    programs = [{"program": basename(program["program_path"]), "program_id": handle, "server": call.server,
                 **{key: program[key] for key in ("repository", "program_path", "revision")}}
                for handle, program in call.touched.items()]
    record = {"query": query, "basis": "live", "answer": "found" if rows else "unknown" if unknown else "none",
              "programs": programs, "rows": rows, "searched": searched, "unknown": unknown}
    if not record.keys().isdisjoint(lists):
        raise ValueError("a tool cannot replace a shared key")
    record.update(lists)
    if more is not None:
        record["more"] = more
    source = {key: programs[0][key] for key in _SOURCE["properties"]} if len(programs) == 1 else None
    return _checked(name, status="ok", source=source, records=[record], error=None)


def failure(name, *, error, reason=None, session=None):
    detail = {"code": error, "reason": reason, "session": session}
    return _checked(name, status="error", source=None, records=[],
                    error={key: value for key, value in detail.items() if value is not None})


def _checked(name, *, status, source, records, error):
    result = {"schema": "spt.tool-result/2", "tool": name, "kind": TOOLS[name].kind, "status": status,
              "source": source, "records": records, "page": None, "error": error}
    validate_result(name, result)
    return deepcopy(result)


def validate_result(name, result):
    """Check the strict schema and the rules it cannot express, on either side of the wire."""
    if not _Validator(strict_schema(name)).is_valid(result):
        raise ValueError("invalid reader result")
    if not result["records"]:
        return
    record, = result["records"]
    programs, rows, unknown, more = record["programs"], record["rows"], record["unknown"], record.get("more")
    if record["answer"] != ("found" if rows else "unknown" if unknown else "none"):
        raise ValueError("the answer does not follow from the record")
    labels = [program["program"] for program in programs]
    if (len(set(labels)) != len(labels)
            or any(basename(program["program_path"]) != program["program"] for program in programs)
            or result["source"] != ({key: programs[0][key] for key in _SOURCE["properties"]}
                                    if len(programs) == 1 else None)):
        raise ValueError("inconsistent programs")
    named = [item["program"] for key in ("rows", *TOOLS[name].lists) for item in record[key]]
    named += [gap["program"] for gap in unknown if "program" in gap]
    if not set(named) <= set(labels) or sorted(item["program"] for item in record["searched"]) != sorted(labels):
        raise ValueError("a program is not listed or was not searched")
    if more is not None:
        total, returned = more["total"], more["returned"]
        # Work that is not done yet has no total. `unknown` must then say so too.
        if returned != len(rows) or (not unknown if total is None else not 0 < returned < total):
            raise ValueError("inconsistent rest of the answer")
