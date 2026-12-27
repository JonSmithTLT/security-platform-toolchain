"""Upstream read routes for the research tools, as the pinned GhidraMCP 7.1.0 answers them.

Each route pins the digest of its advertised input schema and the exact
argument shapes the reader may send. Its decoder names every key of the
reply. A key nobody expects may be a new mark, so that reply is refused.

Upstream often answers a cut or failed read as a success. A decoder reports
each part that upstream marks, as a fact and a reason beside the value. These
cases leave no sign in the reply, so the caller must know them:

- get_xrefs_to with many addresses answers [] for one it cannot resolve;
- an incomplete mnemonic matches nothing;
- find_type_users answers no functions for a field it cannot find;
- a byte search skips the blocks it could not read;
- callers and callees of get_functions can be short or empty after an
  exception in upstream;
- P-code can stop early if upstream's exception had no message.
"""

import hashlib
import json
import re
from posixpath import basename
from typing import NamedTuple

from . import wire
from .config import require


# Most items upstream answers in one call. It drops the rest.
MAX_FUNCTIONS = 20
MAX_BYTE_MATCHES = 1000
# The most addresses the reader sends to get_xrefs_to at once.
MAX_ADDRESSES = 8000
MAX_BYTES = 4096
TYPE_USERS_SECONDS = 20
KINDS = ("imports", "exports", "segments", "data_items")
TYPE_KINDS = ("struct", "union", "enum", "typedef", "pointer", "array", "function", "primitive")


class Reply(NamedTuple):
    # None if upstream refused the item asked for, or if its reply was too large.
    value: object
    # What is missing: a fact and a reason, and the address or the subject it is about.
    unknown: list


class Route(NamedTuple):
    digest: str
    shapes: tuple
    decode: object
    # What is missing if the whole reply is. Without it, a failed call always raises.
    fact: str = None
    # The seconds of a tool call in which this route may start. Nothing can cancel it later.
    starts: int = 20


def _expect(condition, code="UNEXPECTED_REPLY"):
    if not condition:
        raise wire.ProtocolError(code)


# Checks for one value, used for arguments and for reply keys.

def _matches(pattern):
    compiled = re.compile(pattern)
    return lambda value: type(value) is str and compiled.fullmatch(value) is not None


def _text(value):
    return type(value) is str


def _name(value):
    return type(value) is str and value.strip() != ""


def _integer(value):
    return type(value) is int


def _count(value):
    return type(value) is int and value >= 0


def _positive(value):
    return type(value) is int and value > 0


def _flag(value):
    return type(value) is bool


def _true(value):
    return value is True


def _texts(value):
    return type(value) is list and all(type(item) is str for item in value)


def _is_list(value):
    return type(value) is list


def _is_object(value):
    return type(value) is dict


_address = _matches("0x[0-9a-f]{1,16}")
_hex = _matches("[0-9a-f]{1,16}")
# An address outside the default space carries the name of its space.
_place = _matches(r"(?:.+:)?[0-9a-f]{1,16}")
_path = _matches("/.+")


def _addresses(maximum):
    def check(value):
        items = value.split(",") if type(value) is str else []
        return 0 < len(items) <= maximum and all(map(_address, items)) and len(set(items)) == len(items)
    return check


def _up_to(maximum):
    return lambda value: _positive(value) and value <= maximum


def _one_of(values):
    return lambda value: type(value) is str and value in values


def _keys(row, required, optional=None):
    optional = optional or {}
    _expect(type(row) is dict and required.keys() <= row.keys())
    for key, value in row.items():
        check = required.get(key) or optional.get(key)
        _expect(check is not None and check(value))
    return row


def _rows(value, required, optional=None):
    _expect(type(value) is list)
    for row in value:
        _keys(row, required, optional)
    return value


def _each(required, optional=None):
    return lambda value: _rows(value, required, optional)


def _gap(fact, reason, address=None):
    """decode() adds the address or the name that was asked for. Addresses have the form 0x400d60."""
    return {"fact": fact, "reason": reason, **({} if address is None else {"address": address})}


def _same(address, asked):
    return int(address, 16) == int(asked, 16)


def _from(arguments, name):
    """An answer about another program ends the session, as in the default tools."""
    require(name == basename(arguments["program"]), "PROGRAM_MISMATCH")


def _body(arguments, reply, required, optional=None):
    """Check the top level of a reply that names its program."""
    _keys(reply, {"program": _name, **required}, optional)
    _from(arguments, reply["program"])


# An address outside the default space also brings these two keys.
_SPACE = {"address_full": _name, "address_space": _name}
_PAGE = {"count": _count, "total": _count, "offset": _count, "limit": _count}
_FUNCTION = {"name": _name, "address": _place}


def _page(arguments, reply, key, read, **extra):
    """Check one page against the request and the total. A short page would look like the end."""
    # Only search_strings sends no count.
    names = {name: check for name, check in _PAGE.items() if name != "count" or key != "matches"}
    _body(arguments, reply, {key: _is_list, **names, **extra})
    size = min(arguments["limit"], max(0, reply["total"] - arguments["offset"]))
    _expect(reply["offset"] == arguments["offset"] and reply["limit"] == arguments["limit"]
            and len(reply[key]) == size == reply.get("count", size), "INCOMPLETE_PAGE")
    return Reply({"rows": read(reply[key]), "total": reply["total"]}, [])


def _resolved(reply, asked):
    """Upstream also accepts an address inside a function. Refuse an answer about another entry."""
    found = _keys(reply["resolved_function"], _FUNCTION)
    _expect(_hex(found["address"]) and _same(found["address"], asked)
            and reply.get("address", found["address"]) == found["address"], "IDENTITY_MISMATCH")
    return found["name"]


_REVISION = {"token": _name, "epoch": _name, "modification_number": _count, "saved_time": _integer,
             "unsaved_changes": _flag}


def _unchanged(revision, **required):
    # Upstream adds file_version when Ghidra calls the open file versioned.
    _keys(revision, {**_REVISION, **required}, {"file_version": _positive})
    require(revision["unsaved_changes"] is False, "UNSAFE_WORKING_COPY")
    _expect(revision["token"] == "{saved_time}:{epoch}:{modification_number}".format(**revision))


# The get_functions fields the reader may ask for. A list field can be cut at a cap.
_PLAIN = {"signature": _name, "entry_point": _place, "body_start": _place, "body_end": _place}
_LISTS = {
    "callers": (_FUNCTION, _SPACE),
    "callees": (_FUNCTION, _SPACE),
    "xrefs": ({"from": _name, "type": _name}, {"from_function": _name}),
    "comments": ({"address": _hex, "relative_offset": _integer, "kind": _name, "text": _name}, _SPACE),
    "parameters": ({"ordinal": _count, "name": _text, "type": _text, "storage": _text}, {"comment": _text}),
    "locals": ({"name": _text, "type": _text, "is_phantom": _flag, "in_decompiled_code": _flag},
               {"storage": _text}),
    "disassembly": ({"address": _place, "mnemonic": _name, "operands": _text}, None),
}
_COUNTED = {"callers": "caller_count", "callees": "callee_count"}
FIELDS = frozenset({*_PLAIN, *_LISTS, "plate_comment", "decompiled_code"})
_LATE = r"(?:Exception while decompiling \S+: process: timeout|timed out)"
_TIMED_OUT = _matches(_LATE)
# Upstream's marks on C that may be for another variant of the processor.
_VARIANT = {"variant_ambiguous", "variant_enumeration_failed", "variant_notice"}
# Upstream's own notes on a bundle. The reader checks them and does not pass them on.
_NOTES = {"revision", "truncation", "decompiled_code_note", "decompile_failed", "decompile_error",
          "plate_comment_issues", *_VARIANT}


def _fields(value):
    """Refuse two fields that upstream answers wrongly without a word.

    The bulk shape leaves disassembly out. Without a decompile, locals are other variables, often none.
    """
    items = value.split(",") if type(value) is str else []
    return (set(items) <= FIELDS - {"disassembly"} and len(set(items)) == len(items)
            and ("locals" not in items or "decompiled_code" in items))


def _bundle(row, fields, unknown, address, **extra):
    """Check one function against the fields that were asked for."""
    required = {"name": _name, "size": _count, "address": _hex, "revision": _is_object, **extra}
    optional = {"truncation": _is_object, **_SPACE}
    for field in fields:
        if field in _PLAIN:
            required[field] = _PLAIN[field]
        elif field in _LISTS:
            required[field] = _is_list
            if field in _COUNTED:
                required[_COUNTED[field]] = _count
    if "plate_comment" in fields:
        optional.update(plate_comment=_text, plate_comment_issues=_texts)
    if "decompiled_code" in fields:
        required.update(language_id=_name, variant=_name)
        optional.update(decompiled_code=_text, decompiled_code_note=_text, decompile_failed=_true,
                        decompile_error=_text, variant_ambiguous=_true, variant_candidates=_texts,
                        variant_notice=_text, variant_enumeration_failed=_true)
    _keys(row, required, optional)
    _unchanged(row["revision"], decompiled=_flag)
    cut = _keys(row.get("truncation", {}), {}, dict.fromkeys(fields, _true))
    unknown += [_gap(field, "upstream_cap", address) for field in fields if field in cut]
    for field in fields:
        if field in _LISTS:
            items = _rows(row[field], *_LISTS[field])
            total = row.get(_COUNTED.get(field), len(items))
            _expect((len(items) < total) if field in cut and field in _COUNTED else len(items) == total,
                    "COUNTER_MISMATCH")
    value = {key: item for key, item in row.items() if key not in _NOTES}
    if "plate_comment" in fields:
        # Upstream leaves the key out when there is no comment.
        value.setdefault("plate_comment", None)
    if "decompiled_code" in fields:
        # A failed decompile arrives as a success without C, and once in a while without the mark.
        code, done = value.pop("decompiled_code", ""), row["revision"]["decompiled"]
        _expect(not code or done and "decompile_failed" not in row)
        reason = "timed_out" if _TIMED_OUT(row.get("decompile_error")) else "decompile_failed"
        if code.strip():
            value["decompiled_code"] = code
        else:
            unknown.append(_gap("decompiled_code", reason, address))
        if "locals" in fields and not done:
            del value["locals"]
            unknown.append(_gap("locals", reason, address))
        if _VARIANT & row.keys():
            unknown.append(_gap("variant", "not_reported_by_bridge", address))
    return value


def _functions(arguments, reply):
    """Return functions by the address asked for, and apart from them those that only contain it."""
    fields = arguments["fields"].split(",")
    if "function" in arguments:
        asked, unknown = arguments["function"], []
        value = _bundle(reply, fields, unknown, asked, program=_name, resolved_function=_is_object)
        _from(arguments, value.pop("program"))
        _resolved(value, asked)
        del value["resolved_function"]
        if not value["disassembly"]:
            # An import placeholder has no instructions of its own.
            unknown.append(_gap("disassembly", "not_reported_by_bridge"))
        return Reply(value, unknown)
    addresses = arguments["functions"].split(",")
    _body(arguments, reply, {"functions": _is_object, "count": _count, "requested": _count},
          {"truncated": _true, "max_functions": _count})
    items, unknown = reply["functions"], []
    value = {"functions": {}, "containing": {}}
    _expect(items.keys() <= set(addresses), "IDENTITY_MISMATCH")
    # Upstream drops what is over its cap. Only this mark says so, and not which.
    _expect(("truncated" in reply) == (len(items) < len(addresses)), "INCOMPLETE_BATCH")
    answered = 0
    for address in addresses:
        row = items.get(address)
        if address not in items:
            unknown.append(_gap("function", "upstream_cap", address))
        elif type(row) is dict and row.keys() == {"error"}:
            _expect(_name(row["error"]))
            missing = row["error"].startswith("Function not found: ")
            unknown.append(_gap("function", "no_function_at_address" if missing else "lookup_failed", address))
        else:
            answered += 1
            found = _bundle(row, fields, unknown, address)
            exact = "address_space" not in found and _same(found["address"], address)
            value["functions" if exact else "containing"][address] = found
    _expect(reply["requested"] == len(items) and reply["count"] == answered, "COUNTER_MISMATCH")
    return Reply(value, unknown)


_VARNODE = {"space": _name, "offset": _hex, "size": _count, "merge_group": _integer, **dict.fromkeys(
    ("is_register", "is_constant", "is_unique", "is_addrtied", "is_hash", "is_persistent"), _flag)}
_OPERATION = {"mnemonic": _name, "opcode": _count, "seq": _is_object, "inputs": _is_list}


def _pcode(arguments, reply):
    _body(arguments, reply, {"name": _name, "address": _hex, "basic_blocks": _is_list,
                             "resolved_function": _is_object}, {"basic_blocks_error": _text})
    _resolved(reply, arguments["function"])
    for block in _rows(reply["basic_blocks"], {"start": _is_object, "stop": _is_object, "pcodes": _is_list}):
        for end in ("start", "stop"):
            _keys(block[end], {"address": _hex}, _SPACE)
        for operation in _rows(block["pcodes"], _OPERATION, {"output": _is_object}):
            _keys(operation["seq"], {"address": _hex}, _SPACE)
            _rows(operation["inputs"], _VARNODE)
            if "output" in operation:
                _keys(operation["output"], _VARNODE)
    # Some of the blocks would look like all of them, so none are passed on.
    if "basic_blocks_error" in reply:
        return Reply({"name": reply["name"]}, [_gap("basic_blocks", "upstream_error")])
    if not any(block["pcodes"] for block in reply["basic_blocks"]):
        return Reply({"name": reply["name"]}, [_gap("basic_blocks", "not_reported_by_bridge")])
    return Reply({"name": reply["name"], "basic_blocks": reply["basic_blocks"]}, [])


def _disassembly(arguments, reply):
    marks = {"body_degenerate": _true, "bounded_by": _name, "warning": _text}
    _body(arguments, reply, {"instructions": _is_list, "count": _count, "resolved_function": _is_object}, marks)
    name = _resolved(reply, arguments["address"])
    rows = _rows(reply["instructions"], {"address": _hex, "instruction": _name}, {"comment": _text})
    _expect(len(rows) == reply["count"], "COUNTER_MISMATCH")
    # The saved body is one address long. Upstream then guessed where the function ends.
    unsure = not rows or marks.keys() & reply.keys()
    return Reply({"name": name, "instructions": rows},
                 [_gap("body", "not_reported_by_bridge")] if unsure else [])


def _references(rows):
    for row in _rows(rows, {"from_address": _name, "type": _name}, {"from_function": _name}):
        # Ghidra lists an entry point as a reference from no address.
        _expect(_hex(row["from_address"]) or (row["from_address"], row["type"]) == ("Entry Point", "EXTERNAL"))
    return rows


def _xrefs_to(arguments, reply):
    if "address" in arguments:
        return _page(arguments, reply, "references", _references)
    _body(arguments, reply, {"references_by_address": _is_object, "count": _count})
    found, asked = reply["references_by_address"], arguments["addresses"].split(",")
    _expect(found.keys() == set(asked) and reply["count"] == len(asked), "INCOMPLETE_BATCH")
    return Reply({address: _references(found[address]) for address in asked}, [])


_TARGET = re.compile(r"To (Stack\[-?0x[0-9a-f]+\]|(?:\S+:)?[0-9a-f]{1,16})"
                     r"(?: to (function|data) (.+))? \[([A-Z_0-9]+)\]", re.DOTALL)


def _targets(rows):
    """These rows are text, such as: To 001006f0 to function read_all [COMPUTED_JUMP]"""
    found = []
    for text in rows:
        match = _TARGET.fullmatch(text) if type(text) is str else None
        _expect(match is not None)
        address, kind, name, reference = match.groups()
        found.append({"to_address": address, "type": reference, **({f"to_{kind}": name} if kind else {})})
    return found


def _xrefs_from(arguments, reply):
    return _page(arguments, reply, "references", _targets)


def _strings(arguments, reply):
    return _page(arguments, reply, "matches",
                 _each({"address": _hex, "value": _text, "encoding": _name}, _SPACE))


_MATCH = {"address": _is_object, "mnemonic": _name, "operands": _text, "length": _positive, "bytes": _text}


def _instructions(arguments, reply):
    scoped = "function" in arguments
    _body(arguments, reply, {"matches": _is_list, "match_count": _count, "instructions_scanned": _count,
                             "truncated": _flag, "scope": _name, "mnemonic_filter": _text, "operand_filter": _text,
                             **({"resolved_function": _is_object} if scoped else {})})
    # The bridge drops an empty argument, which would turn a function scope into the whole program.
    scope = "function:" + _resolved(reply, arguments["function"]) if scoped else "program"
    _expect(reply["scope"] == scope, "IDENTITY_MISMATCH")
    mnemonic, operand = (arguments.get(key, "").strip().lower() for key in ("mnemonic", "operand_pattern"))
    _expect(reply["mnemonic_filter"].strip().lower() == mnemonic
            and reply["operand_filter"].strip().lower() == operand, "IDENTITY_MISMATCH")
    rows, unknown, seen = [], [], set()
    for row in _rows(reply["matches"], _MATCH, {"function": _name}):
        # Upstream compares the whole mnemonic and any part of the operands, both in any case.
        _expect(mnemonic in ("", row["mnemonic"].lower()) and operand in row["operands"].lower(), "IDENTITY_MISMATCH")
        rows.append({**row, **_keys(row["address"], {"address": _hex}, _SPACE)})
        seen.add((rows[-1].get("address_space"), rows[-1]["address"]))
        if len(row["bytes"]) != 2 * row["length"]:
            unknown.append(_gap("bytes", "lookup_failed", f"0x{int(row['address']['address'], 16):x}"))
    _expect(len(seen) == len(rows), "DUPLICATE_ADDRESS")
    # Upstream sets the mark when it reaches the limit, also if nothing was left.
    scanned = reply["instructions_scanned"]
    _expect(len(rows) == reply["match_count"] <= min(arguments["limit"], scanned)
            and reply["truncated"] == (len(rows) == arguments["limit"]), "COUNTER_MISMATCH")
    if reply["truncated"]:
        unknown.append(_gap("matches", "upstream_cap"))
    if not scanned:
        # As in an import placeholder. No instruction was looked at.
        unknown.append(_gap("matches", "not_searched"))
    return Reply({"matches": rows, "instructions_scanned": scanned}, unknown)


def _byte_matches(arguments, reply):
    """A bare list that does not name its program. "No matches" and the cap arrive as a last row."""
    _expect(type(reply) is list and reply)
    if reply == [{"note": "No matches found"}]:
        return Reply({"matches": []}, [])
    noted = reply[-1] == {"note": "Limited to 1000 matches"}
    rows = _rows(reply[:-1] if noted else reply, {"address": _hex}, _SPACE)
    capped = len(rows) >= MAX_BYTE_MATCHES
    _expect(capped or not noted, "COUNTER_MISMATCH")
    return Reply({"matches": rows}, [_gap("matches", "upstream_cap")] if capped else [])


_ITEMS = {
    "imports": _each({"name": _name, "address": _place}, {"original_imported_name": _name}),
    "exports": _each({"name": _name, "address": _place}),
    "segments": _each({"name": _name, "start": _hex, "end": _hex, "size": _positive, "readable": _flag,
                       "writable": _flag, "executable": _flag, "initialized": _flag}),
    "data_items": _each({"block": _name, "address": _hex, "label": _name, "type": _name, "size": _positive}),
}


def _items(arguments, reply):
    kind = arguments["kind"]
    return _page(arguments, reply, "items", _ITEMS[kind], kind=_one_of((kind,)))


def _in_order(value):
    rows = _rows(value, {"name": _name, "address": _hex, "xref_count": _count, "is_external": _flag,
                         "is_thunk": _flag, "tags": _texts}, _SPACE)
    order = [int(row["address"], 16) for row in rows if "address_space" not in row]
    _expect(order == sorted(set(order)), "ADDRESS_ORDER")
    return rows


def _listed(arguments, reply):
    return _page(arguments, reply, "functions", _in_order)


def _type_users(arguments, reply):
    asked, field = arguments["type_name"], arguments.get("field")
    _body(arguments, reply, {
        "type_name": _name, "type_path": _name, "functions": _is_list, "count": _count, "total_functions": _count,
        "total_refs": _count, "truncated": _flag, "timed_out": _flag, "timeout_seconds": _count,
        "elapsed_ms": _count, **({} if field is None else {"field": _name})})
    # Upstream takes the first type of that name and ignores case.
    _expect(reply["type_name"] == asked and reply.get("field") == field, "IDENTITY_MISMATCH")
    _expect(reply["timeout_seconds"] == arguments["timeout_seconds"], "IDENTITY_MISMATCH")
    rows, late = reply["functions"], reply["timed_out"]
    _expect(len(rows) == reply["count"] and (len(rows) < reply["total_functions"] if reply["truncated"]
                                             else len(rows) == reply["total_functions"]), "COUNTER_MISMATCH")
    if late:
        # Without SptDataTypeReferenceFinder, a stopped search could still add a function. That row is null.
        rows = [row for row in rows if row is not None]
    _rows(rows, {"name": _name, "address": _hex}, {"sample_address": _hex, "sample_line": _text})
    _expect(len({row["address"] for row in rows}) == len(rows), "DUPLICATE_ADDRESS")
    # The two marks are separate: a search that ran out of time says truncated false.
    unknown = [_gap("functions", reason) for reason, cut in
               (("timed_out", late), ("upstream_cap", reply["truncated"])) if cut]
    # Upstream's order changes from call to call.
    rows = sorted(rows, key=lambda row: int(row["address"], 16))
    return Reply({"type_path": reply["type_path"], "functions": rows, "total": reply["total_functions"]}, unknown)


def _memory(arguments, reply):
    """Return the bytes. Near the end of a block upstream sends fewer than asked, without a mark."""
    _body(arguments, reply, {"address": _hex, "length": _count, "data": _is_list, "hex": _matches("(?:[0-9a-f]{2})*")})
    _expect(_same(reply["address"], arguments["address"]), "IDENTITY_MISMATCH")
    data = bytes.fromhex(reply["hex"])
    _expect(len(data) == reply["length"] <= arguments["length"] and all(map(_integer, reply["data"]))
            and list(data) == reply["data"], "COUNTER_MISMATCH")
    short = len(data) < arguments["length"]
    end = f"0x{int(reply['address'], 16) + len(data):x}"
    return Reply(data, [_gap("data", "not_read", end)] if short else [])


def _named_type(arguments, reply, key, name, **required):
    # These routes take a name only, use the first match and ignore case.
    _body(arguments, reply, {name: _name, "size": _integer, **required})
    _expect(reply[name] == arguments[key], "IDENTITY_MISMATCH")
    return {item: value for item, value in reply.items() if item != "program"}


def _enum(arguments, reply):
    """The reply has no type path, so get_type_size must say which type answered."""
    value = _named_type(arguments, reply, "enum_name", "name", values=_is_list)
    for row in _rows(value["values"], {"name": _name, "value": _integer, "hex": _text}):
        _expect(row["hex"] == f"0x{row['value'] & 0xffffffffffffffff:X}")
    return Reply(value, [])


def _type_size(arguments, reply):
    value = _named_type(arguments, reply, "type_name", "type_name", alignment=_integer, path=_path)
    _expect(value["path"].endswith("/" + value["type_name"]), "IDENTITY_MISMATCH")
    return Reply(value, [])


def _layout(arguments, reply):
    value = _named_type(arguments, reply, "struct_name", "name", alignment=_integer, fields=_is_list)
    _rows(value["fields"], {"offset": _count, "size": _count, "type": _name}, {"name": _text})
    return Reply(value, [])


def _types(arguments, reply):
    kinds = (arguments["kind"],) if "kind" in arguments else TYPE_KINDS
    return _page(arguments, reply, "data_types", _each({
        "name": _name, "kind": _one_of(kinds), "category": _matches("/.*"), "size": _integer, "path": _path}))


def _metadata(arguments, reply):
    _keys(reply, {**dict.fromkeys(("program_name", "architecture", "compiler", "language", "endian"), _name),
                  "base_address": _hex, **dict.fromkeys(
                      ("address_size_bits", "memory_blocks", "total_memory_size", "function_count", "symbol_count"),
                      _count)}, {"executable_path": _text})
    _from(arguments, reply["program_name"])
    # The path names a place on the machine that imported the program.
    return Reply({key: value for key, value in reply.items() if key not in ("program_name", "executable_path")}, [])


def _change_token(arguments, reply):
    _expect(type(reply) is dict)
    revision = dict(reply)
    _from(arguments, revision.pop("program", None))
    _unchanged(revision)
    return Reply({key: revision[key] for key in ("token", "file_version") if key in revision}, [])


_SHA256 = _matches("[0-9a-f]{64}")


def _program_options(arguments, reply):
    """Keep two of the options: if Ghidra finished an analysis, and the hash of the file that was imported."""
    _body(arguments, reply, {"group": _name, "count": _count, "options": _each(
        {**dict.fromkeys(("name", "type", "value", "default_value"), _text),
         "is_default": _flag, "registered": _flag}, {"description": _text})})
    _expect(reply["group"] == arguments["group"] and reply["count"] == len(reply["options"]))
    values = {row["name"]: row["value"] for row in reply["options"]}
    digest = values.get("Executable SHA256")
    # Only an analysis that finished sets the flag to true.
    return Reply({"binary_sha256": digest if _SHA256(digest) else None,
                  "analyzed": values.get("Analyzed") == "true"}, [])


_OFFSETS = {"offset": _count, "limit": _positive}
_PATTERN = {"operand_pattern": _name, "limit": _up_to(50000)}
# The digests are of the input schemas that the pinned bridge advertises.
# Every shape also takes `program`. The bridge drops an empty argument and
# upstream ignores an unknown value, so options have one fixed value here.
ROUTES = {
    "get_functions": Route(
        "cfeb325104b92e30dfd58147437c714c4cab8eefbd0177a9e684ff2d619e358d",
        ({"functions": _addresses(MAX_FUNCTIONS), "fields": _fields, "include_call_context": False,
          "include_disasm": False},
         {"function": _address, "fields": "disassembly", "include_disasm": True}), _functions, "function"),
    "get_function_pcode": Route(
        "162ad0289d6f96ae8d881e551e9d784f98229e12f6d194a1e63ff7231f769729",
        ({"function": _address, "granularity": "basic"},), _pcode, "basic_blocks"),
    "disassemble_function": Route(
        "241a5dcffd0f5ab46f64e0dffa9f71666cb071ed7daa489810d32aefb9d1336d",
        ({"address": _address},), _disassembly, "instructions"),
    "get_xrefs_to": Route(
        "fd5ac28a86e8bd934db0c209729560632813558bbcd681343450e3a19878e497",
        ({"address": _address, **_OFFSETS}, {"addresses": _addresses(MAX_ADDRESSES)}), _xrefs_to, "references"),
    "get_xrefs_from": Route(
        "9504c3b37f7bf6f6417209d2d5c3d01035106cb1a8794f36e114accf84a5dfe6",
        ({"address": _address, **_OFFSETS},), _xrefs_from, "references"),
    "search_strings": Route(
        "25f0dba563b902701fea864ab5fb8bae7162d73a2c984022d4d0b389184a572c",
        ({"search_term": ".*", "min_length": 1, **_OFFSETS},), _strings, "strings"),
    "search_instructions": Route(
        "1644c211713b4556022b07e8142fe8443bf4d7ca1bcaa964d9852e448969f636",
        (_PATTERN, {**_PATTERN, "function": _address},
         {"mnemonic": _name, "function": _address, "limit": _PATTERN["limit"]}), _instructions, "matches"),
    "search_byte_patterns": Route(
        "a89fdd039f57682ab3604790bd54a2873987aec2865093bc05e2bef4bd69a830",
        ({"pattern": _matches("(?:[0-9a-f]{2}|[?]{2})+")},), _byte_matches, "matches"),
    "list_program_items": Route(
        "43788e3993f17b523da76397769567d88fe55a0cb5778e5b51267af506549785",
        ({"kind": _one_of(KINDS), **_OFFSETS},), _items, "items"),
    "find_type_users": Route(
        "0b047c23d60fe70db1faae6f7d107ec896494be5a4960cc346eb6d04e61179ee",
        ({"type_name": _name, "timeout_seconds": TYPE_USERS_SECONDS},
         {"type_name": _name, "field": _name, "timeout_seconds": TYPE_USERS_SECONDS}), _type_users, "functions", 10),
    "find_functions": Route(
        "1082d7f605a74eb42491dea9ee922d315f9b3ef9222ee8993c73855d08662956",
        ({**_OFFSETS, "sort_by": "address"},), _listed, "functions"),
    "read_memory": Route(
        "92346583c8a91a51845e582d7a79f34f09ba6502e2c20fc0b1f05c5ed26520e0",
        ({"address": _address, "length": _up_to(MAX_BYTES)},), _memory, "data"),
    "get_enum_values": Route(
        "597f4b2308afecb105c6711c8254e032a7040ade2ff588891177d7e3b5a1cf9d",
        ({"enum_name": _name},), _enum, "values"),
    "get_type_size": Route(
        "228e8fd7efb325c76286eca32ab091ced91f3954907bbacbbfa304221e93a712",
        ({"type_name": _name},), _type_size, "size"),
    "get_change_token": Route(
        "761c0001a379f970d99ddc312b843f90bec414b565321512951816f1d0ff026b", ({},), _change_token),
    "get_metadata": Route(
        "8865f7c28f7e05e26cb6aa9cd08976091516ae90f4f34d828b6740a11b2079cf", ({},), _metadata, "metadata"),
    # Only a local project is asked for its options. A server program is known by its revision.
    "get_program_options": Route(
        "c52b8db9bcc9e85e1b8557eb6fb6730e69815e0e2bc0ee02ac0918192df27e2e",
        ({"group": "Program Information"},), _program_options, "options"),
    "get_struct_layout": Route(
        "711aadb32bdc79d3ce480cafe6dcd9602da1204e3778679d90ebf203deb35e90",
        ({"struct_name": _name},), _layout, "fields"),
    "find_data_types": Route(
        "5a88ddf863cb906500d498f86b383c3ae1551c83e7f476493f6682bc0ffe7403",
        (_OFFSETS, {"kind": _one_of(TYPE_KINDS), **_OFFSETS}), _types, "data_types"),
}


# How upstream refuses the one item that a call asked for: its text, where a group holds the item, and
# the reason. Any other failed call raises. After a full disk, for example, other answers may be short too.
_NO_FUNCTION = (r"Function not found: '(.+)' \(no function at or containing that address, .+", "no_function_at_address")
_NO_TYPE = (r"Data type not found: (.+)", "lookup_failed")
_REFUSED = {
    "get_functions": (_NO_FUNCTION,),
    "disassemble_function": (_NO_FUNCTION,),
    "search_instructions": (_NO_FUNCTION,),
    "get_function_pcode": (_NO_FUNCTION, (rf"Decompilation failed for .+: {_LATE}", "timed_out"),
                           (r"(?:Decompilation failed|No HighFunction available) for .+", "decompile_failed")),
    # The same text comes for memory without saved bytes and for an address outside the program.
    "read_memory": ((r"read memory failed: Unable to read bytes at .+:([0-9a-f]+)", "not_read"),),
    "find_type_users": (_NO_TYPE,),
    "get_type_size": (_NO_TYPE,),
    "get_struct_layout": ((r"Structure not found: (.+)", "lookup_failed"),
                          (r"Data type '(.+)' is not a structure", "lookup_failed")),
    "get_enum_values": ((r"Enumeration not found: (.+)", "lookup_failed"),
                        (r"Data type '(.+)' is not an enumeration", "lookup_failed")),
}
# The fixed parts of what the bridge says when it stops waiting for upstream. The work may still run there.
# Between them stands the request, which can be long.
_GAVE_UP = ("No complete response for GET /", ". The request may still be running in Ghidra and was not retried.")


def pinned(tool):
    """True if an advertised route is still the read-only route this module was written for."""
    schema, hints = tool.inputSchema, getattr(tool, "annotations", None)
    # A changed default changes the digest. dry_run is named because it hints at a write.
    return (getattr(hints, "readOnlyHint", None) is True and getattr(hints, "destructiveHint", None) is False
            and "dry_run" not in schema.get("properties", {})
            and hashlib.sha256(json.dumps(schema, sort_keys=True).encode()).hexdigest() == ROUTES[tool.name].digest)


def _fits(check, value):
    return check(value) if callable(check) else type(value) is type(check) and value == check


def allowed(name, arguments):
    """True if a call has exactly one of the route's argument shapes."""
    return name in ROUTES and any(
        arguments.keys() == {"program", *shape} and _path(arguments["program"])
        and all(_fits(check, arguments[key]) for key, check in shape.items())
        for shape in ROUTES[name].shapes)


def about(arguments):
    """Return the one address and the name or pattern that a call asked for, if it has them."""
    address = arguments.get("function", arguments.get("address"))
    subject = next((arguments[key] for key in (
        "type_name", "enum_name", "struct_name", "operand_pattern", "mnemonic", "pattern", "kind")
        if key in arguments), None)
    if "field" in arguments:
        subject += "." + arguments["field"]
    return {key: value for key, value in (("address", address), ("subject", subject)) if value is not None}


def _refusal(name, arguments, text):
    """Return the reason if upstream refused the item asked for, or None for every other failure."""
    start = f"Error executing tool {name}: "
    if text.startswith(start + _GAVE_UP[0]) and text.endswith(_GAVE_UP[1]):
        return "bridge_gave_up"
    for pattern, reason in _REFUSED.get(name, ()) if len(text) <= 10000 else ():
        match = re.fullmatch(re.escape(start) + pattern, text, re.DOTALL)
        if match and (not match.groups() or match[1] in arguments.values()
                      or name == "read_memory" and _same(match[1], arguments["address"])):
            return reason
    return None


def missing(name, arguments, reason):
    """Return the Reply of a call that gave nothing, or that was not made."""
    return Reply(None, [{**_gap(ROUTES[name].fact, reason), **about(arguments)}])


def whole(name, arguments):
    """True for a search through a whole program. If its disk is full, upstream leaves out matches without a mark."""
    return (name in ("search_strings", "search_byte_patterns", "find_type_users")
            or name == "search_instructions" and "function" not in arguments)


def _as_converted(value):
    """The reply about a program that Ghidra converted in memory when it opened it, without the mark for that.

    What changes after the open still shows: the reader compares the change token of every call.
    """
    if type(value) is dict:
        rows = value.get("functions")
        for revision in (value, *(row.get("revision") for row in (rows.values() if type(rows) is dict else ()) if type(row) is dict)):
            if type(revision) is dict and revision.get("unsaved_changes") is True:
                revision["unsaved_changes"] = False
    return value


def decode(name, arguments, result, converted=False):
    """Check one reply against its request. Return a Reply, or raise if it cannot be used at all."""
    route = ROUTES[name]
    try:
        value = wire.decode_value(result)
    except wire.ProtocolError as exc:
        large = str(exc) == "RESPONSE_TOO_LARGE"
        reason = "response_too_large" if large else _refusal(name, arguments, wire.error_text(result))
        if route.fact is None or reason is None:
            raise
        return missing(name, arguments, reason)
    if converted and name in ("get_functions", "get_change_token"):
        value = _as_converted(value)
    reply, asked = route.decode(arguments, value), about(arguments)
    # The gap's own address wins, such as the first byte that is missing.
    return Reply(reply.value, [{**gap, **asked, **gap} for gap in reply.unknown])
