"""The research tools of the MCP server: their registry, their one record and its strict schemas.

Every tool answers with one record. Its `answer` is none only if nothing
matched and nothing was skipped. What was skipped is always in `unknown`.
Status ok means that the record is valid, not that a list is complete.
Addresses in `unknown` have the form 0x400d60.

Names, strings, comments and C come from the program and can be written to
mislead. response() shows the hidden characters in them, see escape().
"""

import hashlib
import json
import re
import time
from copy import deepcopy
from posixpath import basename
from typing import NamedTuple

from .config import ReaderError, require
from .definitions import _failed
from .research_routes import ROUTES, Reply, about, missing, whole
from .responses import (_CURSOR, _ERROR, _NULL, _NUMBER, _POSITIVE, _TEXT, _object, _optional, _Validator,
                        source_schema)


# Why a fact is not known. One fixed list for all research tools.
REASONS = (
    # Time and load.
    "timed_out", "time_budget", "lookup_budget", "bridge_gave_up", "backend_busy",
    # Limits and failures upstream.
    "upstream_cap", "upstream_error", "response_too_large", "match_limit", "list_shortened", "block_too_large", "split_body",
    "decompile_failed", "lookup_failed", "short_scan",
    # Facts that these routes or a tool's method do not give.
    "indirect_target", "not_reported_by_bridge", "target_not_reported", "not_read", "not_searched",
    "thunk_callers_not_resolved", "pointer_accesses_not_complete", "helper_accesses_not_included",
    "base_type_unclear", "upstream_may_skip_functions", "undefined_addresses_not_listed", "layout_incomplete",
    "uninitialized", "untyped", "several_names_one_value",
    # Addresses and programs.
    "outside_program", "no_function_at_address", "needs_load_base", "ambiguous_name", "ambiguous_space",
    "library_not_open", "external_library", "newer_revision",
)
# The codes with which a tool may refuse a call after it has read something. The session goes on.
REFUSALS = frozenset({"CURSOR_STALE", "NAME_MISMATCH"})
# The reasons for work that a later call can still do.
LATER = frozenset({"time_budget", "lookup_budget", "bridge_gave_up", "backend_busy"})
clock = time.monotonic
# How many programs one session can have open.
PROGRAMS = 4
# The most that the rows of one page take as JSON. One row can be larger.
PAGE_BYTES = 24 * 1024
# The most things that a name without a clear meaning can stand for in one answer.
CANDIDATES = 50
# After the bridge gave up on a route, the route rests until this long after that call started.
REST_SECONDS = 60
# With less room than this in its temporary folder, upstream can leave out matches, also later.
MIN_FREE = 100 * 1024 * 1024
FUNCTION_PAGE = 1000000
BLOCK_PAGE = 1000
# Ghidra keeps a placeholder for each import in a block of this name. A program can use the name too.
EXTERNAL = "EXTERNAL"
CURSOR = {"type": "string", "pattern": _CURSOR}
_TOP = ("schema", "tool", "kind", "status", "source", "records", "page", "error")
_KEYS = ("query", "basis", "answer", "programs", "rows", "searched", "unknown")
_ANSWER = {"enum": ["found", "none", "unknown"]}
_MARKED = {"const": True}
_UNKNOWN = _optional(["fact", "reason"], fact=_TEXT, reason={"enum": list(REASONS)}, program=_TEXT, subject=_TEXT,
                     count={"type": "integer", "minimum": 1}, address={"type": "string", "pattern": r"^0x[0-9a-f]{1,16}(?![\s\S])"}, untrusted_text=_MARKED)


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


# The session adds the tools of research_find.
TOOLS = {}


def row(required, **properties):
    """Return the schema of one row. Every row names its program. response() sets untrusted_text."""
    return _optional(["program", *required], program=_TEXT, untrusted_text=_MARKED, **properties)


def input_schema(name):
    tool = TOOLS[name]
    return {"type": "object", "properties": deepcopy(tool.inputs), "additionalProperties": False,
            "required": [key for key in tool.inputs if key not in tool.optional]}


# The arguments that name something in a program.
_WRITTEN = ("function", "functions", "target", "reach", "field")


class WrongArgument(ReaderError):
    """An argument that is valid alone, but not with the others."""

    def __init__(self, argument):
        super().__init__("INVALID_ARGUMENTS")
        self.argument = argument


def validate(name, arguments):
    require(_Validator(input_schema(name)).is_valid(arguments), "INVALID_ARGUMENTS")
    for key in _WRITTEN:
        value = arguments.get(key, [])
        # Upstream cannot find what has no visible character, and it refuses a control character.
        require(all(text.strip() and min(text) >= " " for text in ([value] if type(value) is str else value)),
                "INVALID_ARGUMENTS")


def wrong(name, arguments):
    """Say what is wrong with a refused call: the first bad `argument`, or all `arguments` that the tool takes.

    A name that the tool does not have comes from the caller, so it is not repeated.
    """
    schema = input_schema(name)
    known = schema["properties"]
    if set(arguments) - set(known) or set(schema.get("required", ())) - set(arguments):
        return {"arguments": list(known)}
    for key, value in arguments.items():
        alone = {**schema, "properties": {key: known[key]}, "required": []}
        texts = [text for text in (value if type(value) is list else [value]) if type(text) is str]
        if not _Validator(alone).is_valid({key: value}) or key in _WRITTEN and any(
                not text.strip() or min(text) < " " for text in texts) or (
                # resolve() wants a function.
                key in ("function", "functions", "reach") and any(_OTHER_ID.fullmatch(text) for text in texts)):
            return {"argument": key}
    return {}


def refusal(name, arguments, exc):
    """Return what failure() can say about the input of a call that ended with this error."""
    if isinstance(exc, WrongArgument):
        return {"argument": exc.argument}
    return wrong(name, arguments) if str(exc) == "INVALID_ARGUMENTS" else {}


def strict_schema(name, local=False):
    """Return the complete schema that the server checks each reply of one tool against."""
    tool, arguments, source = TOOLS[name], input_schema(name), source_schema(local)
    listed = _object(program=_TEXT, program_id=_TEXT, **source["properties"])
    lists = {"rows": tool.rows, "searched": tool.searched, "unknown": _UNKNOWN, **tool.lists}
    record = _optional(
        [*_KEYS, *tool.lists], query=arguments, basis={"const": "live"}, answer=_ANSWER, unfinished=_MARKED,
        programs={"type": "array", "items": listed, "minItems": 1},
        **{key: {"type": "array", "items": item} for key, item in lists.items()},
        more=_object(total={"anyOf": [_NULL, _POSITIVE]}, returned=_NUMBER,
                     next=_object(tool={"const": name}, arguments=arguments)))
    schema = _object(schema={"const": "spt.tool-result/2"}, tool={"const": name}, kind={"const": tool.kind},
                     status={"enum": ["ok", "error"]}, source={"anyOf": [_NULL, source]},
                     records={"type": "array", "items": record, "maxItems": 1}, page=_NULL,
                     error={"anyOf": [_NULL, {**_ERROR, "properties": {
                         **_ERROR["properties"], "argument": {"enum": sorted(TOOLS[name].inputs)},
                         "arguments": {"type": "array", "items": _TEXT, "minItems": 1}}}]})
    schema["$schema"] = "http://json-schema.org/draft-07/schema#"
    schema["oneOf"] = [
        {"properties": {"status": {"const": "ok"}, "records": {"minItems": 1}, "error": _NULL}},
        {"properties": {"status": {"const": "error"}, "source": _NULL, "records": {"maxItems": 0},
                        "error": {"type": "object"}}},
    ]
    return deepcopy(schema)


# Characters that print as nothing, although Python calls them printable: fillers and variation selectors.
_BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
                    "\U000e0100-\U000e01ef]")


def escape(text):
    """Write each hidden character of a program's text as \\u{202e}, and leave all other text as it is.

    That is each control, invisible or direction-changing character, and each blank other than a space, a
    tab and a line feed. A backslash that the program itself put before u{ becomes \\u{5c}. So replacing
    every \\u{...} by its character gives the program's text again.
    """
    text = text.replace("\\u{", "\\u{5c}u{")
    if text.isprintable() and not _BLANK.search(text):
        return text
    return "".join(char if char in "\t\n" or char.isprintable() and not _BLANK.match(char) else f"\\u{{{ord(char):x}}}"
                   for char in text)


def _shown(value):
    """Escape a value and everything in it."""
    if type(value) is str:
        return escape(value)
    if type(value) is list:
        return [_shown(item) for item in value]
    if type(value) is dict:
        return {key: _shown(item) for key, item in value.items()}
    return value


def _marked(row):
    """Escape a row, apart from its program labels. A row that changed is marked. A tool can also page plain lines."""
    if type(row) is not dict:
        return _shown(row)
    shown = {key: item if key.endswith("program") else _shown(item) for key, item in row.items()}
    return shown if shown == row else {**shown, "untrusted_text": True}


def _bytes(row):
    return len(json.dumps(_marked(row), separators=(",", ":"))) + 1


def page(name, query, rows, size, unfinished=False):
    """Cut sorted rows to one page. Return it and the `more` that reaches the rest, or None at the end.

    A page has at most `size` rows and PAGE_BYTES, but always one row.
    The cursor is tied to the query, to all rows and to `unfinished`, so a changed list refuses it. So a
    call with a cursor starts no new work: it pages through the rows that an earlier call kept in
    Call.cache(). A call that forgets to say that work is still open is refused too.
    While work is `unfinished` there is no total, and after the last page `next` is the query without
    a cursor. That call goes on with the work. `unknown` must say what is still open.
    A tool that adds ids or more facts to the rows of the page uses Call.finish() in place of page().
    """
    query = dict(query)
    cursor = query.pop("cursor", None)
    stamp = hashlib.sha256(json.dumps([name, query, rows, unfinished], sort_keys=True).encode()).hexdigest()[:16]
    start = 0
    if cursor is not None:
        offset, _, check = cursor.partition(".")
        start = int(offset)
        require(check == stamp and 0 < start < len(rows), "CURSOR_STALE")
    shown, room = [], PAGE_BYTES
    for item in rows[start:start + size]:
        room -= _bytes(item)
        if shown and room < 0:
            break
        shown.append(item)
    end = start + len(shown)
    if end < len(rows):
        query["cursor"] = f"{end}.{stamp}"
    elif not unfinished:
        return shown, None
    return shown, {"total": None if unfinished else len(rows), "returned": len(shown),
                   "next": {"tool": name, "arguments": query}}


def place(address):
    """Return the address of a row in the form that the routes and `unknown` take, such as 0x401000.

    Not for a row with an address_space: in the default space that is another address.
    """
    return f"0x{int(address, 16):x}"


def _ranges(blocks):
    return [(int(block["start"], 16), int(block["end"], 16)) for block in blocks]


def _within(row, ranges):
    address = int(row["address"], 16)
    return any(start <= address <= end for start, end in ranges)


def _by_name(blocks):
    ranges = {}
    for block in blocks:
        ranges.setdefault(block["name"], []).extend(_ranges([block]))
    return ranges


class Blocks:
    """The memory blocks of one program. Only a loaded block is part of the running program.

    Two blocks can have the same name. The block of the import placeholders is marked readable, but it has
    no bytes, and Ghidra puts it after all blocks of the program. A program without imports has none.
    """

    def __init__(self, rows, imports):
        """`imports` is the number of imports of the program."""
        empty = [block for block in rows if block["name"] == EXTERNAL and not block["initialized"]] if imports else []
        placeholder = max(empty, key=lambda block: int(block["start"], 16), default=None)
        self.rows = rows
        self.loaded = [block for block in rows if block["readable"] and block is not placeholder]
        left_out = [block for block in rows if not block["readable"] or block is placeholder]
        # A tool that leaves these blocks out names them in `searched`.
        self.dropped = [block["name"] for block in left_out]
        self.placeholder = _ranges([placeholder] if placeholder else [])
        self.ranges = _ranges(self.loaded)
        self.named, self.dropped_named = _by_name(self.loaded), _by_name(left_out)

    def holds(self, row):
        """True if a row from upstream lies in a loaded block."""
        if "block" in row:
            return _within(row, self.named.get(row["block"], ()))
        if "address_space" in row:
            # A block outside the default space gives that space its name.
            return row["address_space"] not in self.dropped
        return _within(row, self.ranges)

    def loaded_at(self, address):
        """Return how many loaded blocks have this address. More than one means that its space is not sure."""
        return sum(start <= address <= end for start, end in self.ranges)

    def default_space(self, row):
        """True if the address of a data_items row surely lies in the default space.

        Upstream gives such a row its block, but drops the address space. A block that is not loaded can have
        its own space, and so can one of two loaded blocks that share an address.
        """
        return (self.holds(row) and not _within(row, self.dropped_named.get(row["block"], ()))
                and self.loaded_at(int(row["address"], 16)) == 1)


class Functions:
    """The functions of one program in address order. The placeholders of imports are left out."""

    def __init__(self, rows, blocks):
        self.rows, self.dropped = [], []
        # The placeholder of each import, by address. Code that calls an import refers to it.
        self.placeholders = {}
        for row in rows:
            space = row.get("address_space")
            if space == EXTERNAL or space is None and _within(row, blocks.placeholder):
                # A tool that leaves these names out says so in `searched`.
                self.dropped.append(row["name"])
                if space is None:
                    self.placeholders[int(row["address"], 16)] = row["name"]
            else:
                self.rows.append(row)
        # By address in the default space, and by name. A name from an earlier answer is escaped.
        self.entries = {int(row["address"], 16): row for row in self.rows if "address_space" not in row}
        self.names = {}
        for row in self.rows:
            for name in {row["name"], escape(row["name"])}:
                self.names.setdefault(name, []).append(row)
        self.imports = {text for name in self.dropped for text in (name, escape(name))}


class Past:
    """What one session remembers about upstream from one research call to the next."""

    def __init__(self):
        # The routes that the bridge gave up on, each with the time until which it rests.
        self.rests = {}
        self.gave_up = 0
        # The most instructions that one search through the whole program has read, per handle.
        self.scans = {}
        # The handles that were open while the disk was nearly full.
        self.low = set()
        # The seconds of a call in which work may start, on top of Route.starts. For a client that waits longer.
        self.extra = 0

    def watch(self, upstream, opened):
        """Remember the open programs if the disk is nearly full now.

        Ghidra then cannot save its buffers of a program. After that, a search in this program can leave
        out matches without a mark until it is closed, also when there is room again.
        """
        if upstream.free() < MIN_FREE:
            self.low.update(opened)


# An id or an address, and without a prefix perhaps a name such as add or dead.
_PLACE = re.compile(r"(function:|0x)?([0-9a-f]{1,16})", re.IGNORECASE)
# The id of an import. Its code is in another library.
_IMPORT_ID = re.compile(r"function:EXTERNAL:[0-9a-f]{1,16}", re.IGNORECASE)
# The ids of other kinds. string::append is a name.
_OTHER_ID = re.compile(r"(global|string):[0-9a-f]{1,16}|data_type:/.*", re.IGNORECASE | re.DOTALL)


class Call:
    """The upstream reads of one tool call: the programs they touch and what they left out."""

    def __init__(self, upstream, place, opened, kept, unmoved, past, started, paging=False):
        self.upstream = upstream
        # The saved.Server of the session, or its local_project.Project.
        self.place = place
        self.opened = opened
        self.kept = kept
        self.unmoved = unmoved
        self.past = past
        # When the tool call arrived, by clock().
        self.started = started
        # True for a call with a cursor. It shows what an earlier call kept.
        self.paging = paging
        self.touched = {}
        self.unknown = []
        # True once the rows are known and finish() adds to those of the page.
        self.paged = False
        # The programs that attempt() gave up in this call.
        self.failed = set()

    async def program(self, handle):
        """Return the label of one open program. The record then lists that program."""
        require(handle in self.opened, "UNKNOWN_PROGRAM")
        program = self.opened[handle]
        if handle not in self.touched:
            await self.unmoved(program)
            self.touched[handle] = program
        return basename(program["program_path"])

    async def attempt(self, handle, work, *arguments):
        """Return what `await work(self, handle, *arguments)` gives for one of several programs, or None.

        If a reply about this program cannot be used, `unknown` says so and the other programs still count.
        This call then attempts nothing more in it, and the session checks every open program afterwards.
        An error that leaves the session in doubt, such as a timeout, still ends the whole call.
        """
        label = await self.program(handle)
        broken = self.cache(handle).get("broken", False)
        if handle in self.failed or self.paging and broken:
            # A call with a cursor says what the call before it said.
            if handle not in self.failed:
                self.failed.add(handle)
                self.miss("program", "upstream_error", program=label)
            return None
        self.cache(handle).pop("broken", None)
        try:
            return await work(self, handle, *arguments)
        except Exception as exc:
            if not _failed(exc):
                raise
            # A list that is not whole can hold the reply that failed. all_rows() keeps it under a tuple.
            kept = self.cache(handle)
            for key in [key for key in kept if type(key) is tuple]:
                del kept[key]
            self.failed.add(handle)
            if not self.paged:
                kept["broken"] = True
            self.miss("program", "upstream_error", program=label)
            return None

    def cache(self, handle):
        """Return the dict in which the tools keep facts about one open program until it is closed.

        Keep what a read left out with its value. Each later answer from it must say so again.
        Do not keep a read that gave nothing for a reason in LATER, so that a later call does it.
        With the matches of a search through the whole program, keep its instructions_scanned.
        They are short if past.scans[handle] is larger by now. The keys "blocks" and "functions" are taken.
        """
        require(handle in self.opened, "UNKNOWN_PROGRAM")
        return self.kept.setdefault(handle, {})

    def miss(self, fact, reason, **where):
        """Say that a fact is not known. `where` can name a program label, an address and a subject.

        The subject is the name or pattern the fact is about. Without it, two gaps can look the same.
        `count` says how many places one entry stands for, if it is more than one.
        """
        gap = {"fact": fact, "reason": reason, **where}
        self.unknown.append(gap)
        return gap

    def shortened(self, fact, size, total, name, program):
        """Say that a list has only the first `size` of `total`, if that is so. Its row can have the total too.

        Without that, a reader takes the list for the whole one. answers.REST must say how to get the rest.
        Call it for the rows of the page only.
        """
        gap = {"fact": fact, "reason": "list_shortened", "program": program, "subject": f"{name}: {size} of {total}"}
        if size < total and gap not in self.unknown:
            self.unknown.append(gap)

    def first(self, items, size, fact, name, program):
        """Return the first `size` of these, and say so if there are more."""
        self.shortened(fact, min(size, len(items)), len(items), name, program)
        return items[:size]

    @property
    def unfinished(self):
        """True while `unknown` names work that a later call can still do. page() must know it."""
        return any(gap["reason"] in LATER for gap in self.unknown)

    def _stopped(self, route):
        """Return why this route may not start now, or None."""
        if clock() - self.started >= ROUTES[route].starts + self.past.extra:
            return "time_budget"
        return "backend_busy" if clock() < self.past.rests.get(route, 0) else None

    def may_start(self, route, **where):
        """True while new work may start on this route. If not, `unknown` says that what it gives is still open.

        A tool asks before each piece of work that is not in cache() yet. If the answer is False, it stops
        and passes call.unfinished to page(), which gives the call that goes on. A call with a cursor starts
        no new work, so there the answer is always False.
        """
        reason = self._stopped(route) or ("time_budget" if self.paging else None)
        if reason is not None:
            self.miss(ROUTES[route].fact, reason, **where)
        return reason is None

    async def read(self, handle, route, /, **arguments):
        """Read one route from one program. What the reply left out goes into `unknown` by itself.

        The value is None if upstream refused this one item, for example a function it could not decompile.
        A tool that then learns the fact in another way removes that gap again.
        It is also None if the call was not made: too late, on a route that rests, or for too large a block.
        """
        label = await self.program(handle)
        key = route, json.dumps(arguments, sort_keys=True)
        reply = self.refused(handle).get(key) or await self._ask(handle, route, arguments)
        if reply.value is None and not any(gap["reason"] in {*LATER, "not_searched"} for gap in reply.unknown):
            # The answer stays the same. A call with a cursor must give the same reason as the call before it.
            self.cache(handle).setdefault("refused", {})[key] = reply
        return Reply(reply.value, [self.miss(**gap, program=label) for gap in reply.unknown])

    def refused(self, handle):
        """Return the reads of one program that gave nothing for a reason that stays, by route and arguments."""
        return self.cache(handle).get("refused", {})

    async def fresh(self, handle, route, where=None, /, **arguments):
        """Read what is not in cache() yet: read() after may_start(). `where` is what may_start() says about it."""
        label = await self.program(handle)
        if (route, json.dumps(arguments, sort_keys=True)) not in self.refused(handle) and not self.may_start(
                route, program=label, **(about(arguments) if where is None else where)):
            return Reply(None, self.unknown[-1:])
        return await self.read(handle, route, **arguments)

    async def _ask(self, handle, route, arguments):
        if route == "search_byte_patterns":
            # Upstream copies each whole block into its heap, also those that are not loaded.
            blocks = await self.blocks(handle)
            if blocks is None:
                return missing(route, arguments, "not_searched")
            if any(block["initialized"] and 8 * block["size"] > self.upstream.heap_mb << 20 for block in blocks.rows):
                return missing(route, arguments, "block_too_large")
        reason = self._stopped(route)
        if reason is not None:
            return missing(route, arguments, reason)
        start = clock()
        self.past.watch(self.upstream, self.opened)
        try:
            reply = await self.upstream.read(route, program=self.opened[handle]["program_path"], **arguments)
        finally:
            self.past.watch(self.upstream, self.opened)
        reasons = {gap["reason"] for gap in reply.unknown}
        if "bridge_gave_up" in reasons:
            self.past.rests[route] = start + REST_SECONDS
            self.past.gave_up += 1
            # Upstream has few workers, and nothing shows when one is free again.
            require(self.past.gave_up < 2, "BRIDGE_GAVE_UP")
        if not whole(route, arguments) or reply.value is None:
            return reply
        short = handle in self.past.low
        if route == "search_instructions" and "upstream_cap" not in reasons:
            # A full scan reads every instruction, so its count never changes.
            scanned, most = reply.value["instructions_scanned"], self.past.scans.get(handle, 0)
            self.past.scans[handle] = max(scanned, most)
            short = short or scanned < most
        return Reply(reply.value, reply.unknown + (missing(route, arguments, "short_scan").unknown if short else []))

    async def all_rows(self, handle, route, size, /, **arguments):
        """Read a whole upstream list, `size` rows at a time. Return a Reply as read() does.

        The value is None while a page is missing. The next call then goes on after the last page.
        Once the list is whole it is no longer kept here, so keep what you need of it in cache().
        """
        await self.program(handle)
        key = (route, *sorted(arguments.items()))
        kept = self.cache(handle).setdefault(key, {"rows": [], "total": None, "size": size})
        rows = kept["rows"]
        while kept["total"] is None or len(rows) < kept["total"]:
            reply = await self.fresh(handle, route, about(arguments), offset=len(rows), limit=kept["size"], **arguments)
            if reply.value is None:
                if kept["size"] == 1 or reply.unknown[0]["reason"] != "response_too_large":
                    return reply
                # Some programs have very long names. Fewer rows may fit into one reply.
                self.unknown.remove(reply.unknown[0])
                kept["size"] //= 2
                continue
            require(kept["total"] in (None, reply.value["total"]), "INCONSISTENT_RESULT")
            kept["total"] = reply.value["total"]
            rows += reply.value["rows"]
        del self.cache(handle)[key]
        # Only short_scan can come with rows. It stays until the program is closed, so the last page has it too.
        return Reply(rows, reply.unknown)

    async def blocks(self, handle):
        """Return the Blocks of one program, or None if they are not known. `unknown` then says why."""
        kept = self.cache(handle)
        if "blocks" not in kept:
            rows = (await self.all_rows(handle, "list_program_items", BLOCK_PAGE, kind="segments")).value
            if rows is None:
                return None
            kept["blocks"] = Blocks(rows, self.opened[handle]["import_count"])
        return kept["blocks"]

    async def functions(self, handle):
        """Return the Functions of one program, or None if the list is not whole yet. `unknown` then says why."""
        kept = self.cache(handle)
        if "functions" not in kept:
            blocks = await self.blocks(handle)
            if blocks is None:
                return None
            rows = (await self.all_rows(handle, "find_functions", FUNCTION_PAGE, sort_by="address")).value
            if rows is None:
                return None
            entries = [int(row["address"], 16) for row in rows if "address_space" not in row]
            require(len(rows) == self.opened[handle]["listed_function_count"] and entries == sorted(set(entries)),
                    "INCONSISTENT_RESULT")
            kept["functions"] = Functions(rows, blocks)
        return kept["functions"]

    async def resolve(self, handle, text, expect_name=None):
        """Return the one function that an id, an address or an exact name stands for, and the candidates.

        The function is a row, or None. Only without it there can be candidates, for a text that does not say
        which one it means. Show them and never use one as the answer, also if it is the only one. If both
        are empty and `unknown` has no gap for it, there is no such function.
        C names a function with its classes and namespaces, but its row mostly has only the last part. So for
        A::run the functions called run are candidates.
        Only the reader's own list is searched. Never send the text upstream, where add is also an address.
        """
        require(not _OTHER_ID.fullmatch(text), "INVALID_ARGUMENTS")
        label = await self.program(handle)
        if _IMPORT_ID.fullmatch(text):
            self.miss("function", "external_library", subject=text, program=label)
            return None, []
        functions = await self.functions(handle)
        if functions is None:
            return None, []
        match = _PLACE.fullmatch(text)
        prefix, entry = (match[1], int(match[2], 16)) if match else (None, None)
        found = [] if prefix else list(functions.names.get(text, ()))
        if entry in functions.entries and functions.entries[entry] not in found:
            found.append(functions.entries[entry])
        if len(found) == 1 and "address_space" in found[0]:
            self.miss("function", "ambiguous_space", subject=found[0]["address_full"], program=label)
            return None, []
        if len(found) == 1:
            name = found[0]["name"]
            require(expect_name in (None, name, escape(name)), "NAME_MISMATCH")
            return found[0], []
        texts = [text]
        if not found and not prefix:
            parts = text.split("::")
            texts = ["::".join(parts[start:]) for start in range(len(parts))]
            found = [row for name in texts for row in functions.names.get(name, ())]
        if found:
            self.miss("function", "ambiguous_name", subject=text, program=label)
        elif not functions.imports.isdisjoint(texts):
            # Only a placeholder has this name, so the code is in another library.
            self.miss("function", "external_library", subject=text, program=label)
        elif match:
            self.miss("function", "no_function_at_address", address=f"0x{entry:x}", program=label)
        return None, sorted(found, key=lambda row: int(row["address"], 16))

    async def finish(self, name, query, rows, size, add):
        """Page the rows like page(), with what `await add(row)` returns in place of each row of the page.

        `add` can read what only the rows of the page need, such as a signature, also in a call with a cursor.
        The page ends before a row that there was no time or no room for, and the next page begins with it.
        If that is the first row, all rows stay as they are, `unknown` says why, and `next` is the same call.
        A row for which the bridge gave up is not tried again, because a second give-up ends the session.
        """
        unfinished = self.unfinished
        shown, more = page(name, query, rows, size, unfinished)
        self.paged = True
        done, room = [], PAGE_BYTES
        for item in shown:
            before = len(self.unknown)
            item = await add(deepcopy(item))
            # A read that the bridge gave up on was made. The next read on that route finds it at rest.
            stopped = any(gap["reason"] in LATER - {"bridge_gave_up"} for gap in self.unknown[before:])
            if stopped and not done:
                return shown, {"total": None, "returned": len(shown), "next": {"tool": name, "arguments": dict(query)}}
            room -= _bytes(item)
            if stopped or done and room < 0:
                # The next page has this row, and says what is not known about it.
                del self.unknown[before:]
                return done, page(name, query, rows, len(done), unfinished)[1]
            done.append(item)
        return done, more

    def identity(self, handle, kind, row):
        """Return {"id": ...} for a function, global, string or data_type row, as the verbose export names it.

        An address outside the default space gives no id, and `unknown` says so. Ask only for rows of the page,
        in finish().
        A row of data_items gets an id only after blocks(). The export calls a data item with text string, not
        global.
        """
        blocks = self.cache(handle).get("blocks")
        if "address_space" in row or "block" in row and not (blocks and blocks.default_space(row)):
            self.miss("id", "ambiguous_space", subject=row.get("address_full") or f"{row['block']}::{row['address']}",
                      program=basename(self.opened[handle]["program_path"]))
            return {}
        return {"id": f"{kind}:{row['path' if kind == 'data_type' else 'address']}"}


def response(name, call, query, *, rows, searched, more=None, **lists):
    """Build the checked result of one call. `answer` follows from the rows and from what is unknown."""
    unknown = list({json.dumps(gap, sort_keys=True): gap for gap in call.unknown}.values())
    programs = [{"program": basename(program["program_path"]), "program_id": handle, **call.place.source(program)}
                for handle, program in call.touched.items()]
    record = {"query": query, "basis": "live", "answer": "found" if rows else "unknown" if unknown else "none",
              # An agent that sees no rows yet must not take that for the answer.
              **({"unfinished": True} if more is not None and more["total"] is None else {}), "programs": programs}
    shared = {"rows": rows, "searched": searched, "unknown": unknown}
    if not (record.keys() | shared.keys()).isdisjoint(lists):
        raise ValueError("a tool cannot replace a shared key")
    record.update({key: [_marked(item) for item in items] for key, items in {**shared, **lists}.items()})
    if more is not None:
        record["more"] = more
    source = call.place.source(next(iter(call.touched.values()))) if len(programs) == 1 else None
    return _checked(name, status="ok", source=source, records=[record], error=None, local=call.place.local)


def failure(name, *, error, reason=None, session=None, **about):
    detail = {"code": error, "reason": reason, "session": session, **about}
    return _checked(name, status="error", source=None, records=[],
                    error={key: value for key, value in detail.items() if value is not None})


def _checked(name, *, status, source, records, error, local=False):
    result = {"schema": "spt.tool-result/2", "tool": name, "kind": TOOLS[name].kind, "status": status,
              "source": source, "records": records, "page": None, "error": error}
    validate_result(name, result, local)
    return deepcopy(result)


def validate_result(name, result, local=False):
    """Check the strict schema and the rules it cannot express."""
    if not _Validator(strict_schema(name, local)).is_valid(result):
        raise ValueError("invalid reader result")
    if not result["records"]:
        return
    record, = result["records"]
    own, unknown, more = TOOLS[name].lists, record["unknown"], record.get("more")
    if record["answer"] == "none" and any(record[key] for key in own):
        raise ValueError("a list of the tool is not empty, so something was found or is not known")
    if any(gap["reason"] == "time_budget" for gap in unknown) and (more is None or more["total"] is not None):
        raise ValueError("the time ran out, but no next call goes on with the work")
    labels = [program["program"] for program in record["programs"]]
    # Any key that ends in program names one, such as the other end of a call.
    named = {value for key in ("rows", "unknown", *own) for item in record[key]
             for field, value in item.items() if field.endswith("program")}
    if not named <= set(labels) or sorted(item["program"] for item in record["searched"]) != sorted(labels):
        raise ValueError("a program is not listed or was not searched")
    if more is not None:
        # Both numbers count what the tool pages: its rows, or for example the lines of one long row.
        total, returned = more["total"], more["returned"]
        # Work that is not done yet has no total. `unknown` must then say so too.
        if not unknown if total is None else not 0 < returned < total:
            raise ValueError("inconsistent rest of the answer")
