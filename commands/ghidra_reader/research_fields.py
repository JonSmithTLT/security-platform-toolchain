"""field_accesses: which function reads, writes or hands on one field of a global struct.

The p-code of a function gives each access as a base and an offset. This module names the struct behind the base:

- direct: the address of the global itself;
- global-alias: a pointer that is saved in a global;
- type: a parameter or a result whose declared type is a pointer to the struct;
- alias: a pointer that is saved in a field with such a type;
- join: a parameter for which a caller passed the address.

A pointer to a struct type can point to every place of that type. If there is only one in the globals, the
access is to that one. Otherwise the row is marked possible and lists them.
"""

import re
from collections import Counter, defaultdict

from . import pcode
from .config import require
from .research import CURSOR, Tool, page, row
from .research_data import FIELDS, Field, Found, _find_path, _inside, _is_text, _layout, _place_in, _roots, _split, _types
from .research_find import _asked, _ground, _left_out, _text
from .research_read import (_CANDIDATES, _COUNTS, _FLAG, _ONE, _TEXTS, _behind, _data, _entry, _facts, _item_at, _kind, _refs,
                            _resolved, _useful, _users)
from .research_routes import TYPE_USERS_SECONDS
from .responses import _NUMBER, _POSITIVE, _TEXT
from .routes import HANDLE
from .wire import ProtocolError


ROWS = 50
# The most functions whose p-code one question reads.
FUNCTIONS = 400
# The parts of the argument registers, by their number.
_REGISTERS = {name: number for number, names in enumerate((
    ("RDI", "EDI", "DI", "DIL"), ("RSI", "ESI", "SI", "SIL"), ("RDX", "EDX", "DX", "DL"), ("RCX", "ECX", "CX", "CL"),
    ("R8", "R8D", "R8W", "R8B"), ("R9", "R9D", "R9W", "R9B"))) for name in names}
_METHODS = ("direct", "global-alias", "type", "alias", "join")
_KINDS = ("read", "write", "rmw", "addr", "escape")
# The widest single access of an instruction.
_WIDEST = 64
# How far the start of a struct without a type can be from its field.
_NEAR = 4096
_ADDRESS = re.compile("0x[0-9a-fA-F]{1,16}")


# What some functions of the C library do with the pointers that they get, by the number of the argument.
_LIBRARY = {name: kinds for names, kinds in (
    ("memset bzero gets sprintf snprintf vsnprintf __memset_chk __sprintf_chk __snprintf_chk", ("write",)),
    ("memcpy memmove strcpy strncpy strcat strncat strlcpy strlcat stpcpy __memcpy_chk __memmove_chk __strcpy_chk "
     "__strncpy_chk", ("write", "read")),
    ("memcmp bcmp strcmp strncmp strcasecmp strncasecmp", ("read", "read")),
    ("strlen strnlen strdup strchr strrchr memchr puts atoi atol strtol strtoul", ("read",))) for name in names.split()}


def _handed(one, callee):
    """Return the kind of a row for an address that a function hands on."""
    if one.use != "passed":
        return "escape"
    kinds = _LIBRARY.get(callee["name"], ()) if callee is not None and callee["is_thunk"] else ()
    return kinds[one.argument] if one.argument < len(kinds) else "addr"


def _pointed(name):
    """Return the type that a pointer type points to, or None."""
    match = re.fullmatch(r"(?:const )?(.+?) ?\*(?: ?const)?", name)
    return match and match[1]


def _hits(offset, dims, size, at, width):
    """True if the bytes at `at` touch the field in one of the elements that dims allows."""
    if not dims:
        return at < offset + size and offset < at + width
    (step, count), *rest = dims
    if step <= 0:
        return False
    nearest = (at - offset) // step
    return any(_hits(offset + step * index, rest, size, at, width)
               for index in range(max(0, nearest - 1), min(count, nearest + width // step + 2)))


# What one function does

async def _code(call, handle, entry):
    """Return the pcode.Result of one function, or None. `unknown` then says why."""
    kept, label, asked = call.cache(handle).setdefault("pcode", {}), await call.program(handle), f"0x{entry:x}"
    if entry not in kept:
        functions = await call.functions(handle)
        facts = await _facts(call, handle, functions.entries[entry], False)
        if facts is None or not call.may_start("get_function_pcode", address=asked, program=label):
            return None
        before = len(call.unknown)
        reply = await call.read(handle, "get_function_pcode", function=asked, granularity="basic")
        if reply.value is None and call.unfinished:
            return None
        result = None
        if reply.value is not None and "basic_blocks" in reply.value:
            memory = [(int(block["start"], 16), int(block["end"], 16)) for block in (await call.blocks(handle)).loaded]
            used = [number for one in facts["parameters"] for number in _numbers(one["storage"])]
            try:
                result = pcode.read(reply.value, memory, max(used, default=-1) + 1)
            except ProtocolError:
                call.miss("basic_blocks", "match_limit", address=asked, program=label)
        kept[entry] = result, call.unknown[before:]
        return result
    result, gaps = kept[entry]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return result


def _numbers(storage):
    return [_REGISTERS[part] for part in re.findall(r"[A-Z][A-Z0-9]+", storage) if part in _REGISTERS]


class _Bases:
    """Names the struct behind each base in the p-code of one function."""

    def __init__(self, call, handle, entry, given=None):
        # `given` has the address that a caller passed, by the number of the register.
        self.call, self.handle, self.entry, self.given = call, handle, entry, given or {}
        self.known = {}

    async def of(self, base):
        """Return (method, root), or None. root is an address in a global or the name of a type."""
        if base not in self.known:
            self.known[base] = None
            self.known[base] = await self._of(base)
        return self.known[base]

    async def _of(self, base):
        call, handle = self.call, self.handle
        if base == ("global",):
            return "direct", 0
        if base[0] == "register":
            if base[1] in self.given:
                return "join", self.given[base[1]]
            functions = await call.functions(handle)
            facts = await _facts(call, handle, functions.entries[self.entry], False)
            name = next((one["type"] for one in (facts or {}).get("parameters", ()) if base[1] in _numbers(one["storage"])),
                        None)
            target = name and _pointed(name)
            return target and ("type", target)
        if base[0] == "loaded" and type(base[1]) is tuple:
            inner, offset = base[1]
            place = None if offset is None else await self.field(inner, offset)
            target = place and _pointed(place[1].type)
            return target and ("global-alias" if inner == ("global",) else "alias", target)
        if base[0] == "result" and base[1] is not None:
            functions = await call.functions(handle)
            callee = functions.entries.get(base[1])
            facts = callee and await _facts(call, handle, callee, False)
            # The signature is written as C: gs_net * gs_find(int id)
            match = facts and re.fullmatch(r"(.*?)\s*(?:__\w+ )?" + re.escape(callee["name"]) + r"\(.*", facts["signature"],
                                           re.DOTALL)
            target = match and _pointed(match[1])
            return target and ("type", target)
        return None

    async def is_struct(self, base):
        """False if this is a parameter that is declared as a pointer to something else than a struct."""
        other = _Bases(self.call, self.handle, self.entry)
        known, types = await other.of(base), await _types(self.call, self.handle)
        return known is None or known[1] == "void" or types.struct(known[1]) is not None

    async def field(self, base, offset):
        """Return the method and the field at an offset from this base. Its path starts with a global or a type."""
        known = await self.of(base)
        if known is None:
            return None
        method, root = known
        if type(root) is int:
            place = await _place_in(self.call, self.handle, root + offset)
            return place and (method, place[1]._replace(offset=_entry(place[0]) + place[1].offset))
        types = await _types(self.call, self.handle)
        name = types and types.struct(root)
        size = types.get(name)[0]["size"] if name else 0
        if size <= 0:
            return None
        # A pointer can walk over an array of structs.
        found = await _inside(self.call, self.handle, Field(name, 0, size, name, (), ()), offset % size)
        return found and (method, found)


# Which functions to look at

async def _around(call, handle, start, length, keep):
    """Return the entries of the functions with a reference to these addresses, if keep(address, kind) is true."""
    found, blocks = await _refs(call, handle, range(start, start + length)), await call.blocks(handle)
    rows = [one for address, all_ in found.items() for one in all_
            if "from_function" in one and _useful(blocks, one) and keep(address, _kind(one["type"]))]
    return {_entry(user) for user in (await _users(call, handle, rows)).values() if type(user) is dict}


async def _type_users(call, handle, name, field):
    """Return the entries of the functions whose C uses the field of this type, or any field if it is None."""
    kept, label = call.cache(handle).setdefault("type_users", {}), await call.program(handle)
    if (name, field) not in kept:
        if not call.may_start("find_type_users", subject=name, program=label):
            return set()
        before = len(call.unknown)
        reply = await call.read(handle, "find_type_users", type_name=name, timeout_seconds=TYPE_USERS_SECONDS,
                                **({} if field is None else {"field": field}))
        if reply.value is None:
            return set()
        kept[name, field] = {_entry(item) for item in reply.value["functions"]}, call.unknown[before:]
        return kept[name, field][0]
    found, gaps = kept[name, field]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return found


async def _looked_at(call, handle, found):
    """Return the entries of the functions that can touch the field."""
    field, data, functions = found.field, await _data(call, handle), await call.functions(handle)
    if data is None or functions is None:
        return []
    entries = set()
    if found.item is not None:
        start = _entry(found.item)
        low = found.address - _WIDEST
        high = found.address + field.size + sum(step * (count - 1) for step, count in field.dims)
        # Code that takes an address in the global can reach the field from there.
        entries |= await _around(call, handle, start, found.item["size"], lambda address, kind:
                                 kind == "address" or low < address < high)
    names = {level[0] for level in field.levels}
    for item in data[1]:
        target = _pointed(_split(item["type"])[0])
        if target in names:
            entries |= await _around(call, handle, _entry(item), item["size"], lambda *_: True)
    if field.levels:
        owner, last = field.levels[-1][0], re.sub(r"\[[0-9]*\]", "", field.path).rpartition(".")[2]
        # Upstream finds no user of a bit field by its name.
        entries |= await _type_users(call, handle, owner, None if ":" in field.type else last)
    return sorted(entries & functions.entries.keys())


async def _instances(call, handle, field):
    """Return the paths of the places in globals where each struct around the field lies, by its name."""
    roots, found = await _roots(call, handle), defaultdict(list)
    for item, name, dims in roots or ():
        found[name].append(item["label"] + "[]" * len(dims))
    wanted = {level[0] for level in field.levels}
    types = await _types(call, handle)

    async def walk(name, path, seen):
        for one in await _layout(call, handle, name) or ():
            base, counts = _split(one["type"])
            inner = types.struct(base)
            if inner is None or inner in seen or len(found) > FIELDS:
                continue
            below = f"{path}.{one.get('name') or 'field_0x%x' % one['offset']}{'[]' * len(counts)}"
            if inner in wanted:
                found[inner].append(below)
            await walk(inner, below, (*seen, inner))
    for item, name, dims in roots or ():
        await walk(name, item["label"] + "[]" * len(dims), (name,))
    return {name: found[name] for name in wanted}


# The rows

class _Rows:
    """Collects one row for each function, path, method and base."""

    def __init__(self):
        self.rows = {}

    def add(self, entry, path, method, base, site, kind, **more):
        key = entry, path, method, str(base), more.get("passed_to")
        kept = self.rows.setdefault(key, {"entry": entry, "path": path, "method": method, "sites": {}, "kinds": set(), **more})
        kept["kinds"].add(kind)
        kept["sites"].setdefault(site, set()).add(kind)
        for name in ("possible", "wide", "shares_bytes"):
            # One sure access is enough for the row.
            if name in kept and not more.get(name):
                del kept[name]

    def settle(self):
        """Keep one row for the same instructions: a known address is better than the type of the pointer."""
        same = defaultdict(list)
        for key, one in self.rows.items():
            same[one["entry"], one["path"], frozenset(one["sites"])].append(key)
        for keys in same.values():
            best = min(keys, key=lambda key: ("possible" in self.rows[key], self.rows[key]["method"] == "join"))
            for key in keys:
                if key != best and "passed_to" not in self.rows[key]:
                    del self.rows[key]


def _join_kinds(kinds):
    if {"read", "write"} <= kinds:
        return "rmw"
    return next(kind for kind in _KINDS if kind in kinds)


async def _field_rows(call, handle, found, opened, rows):
    """Look for accesses to one field. `opened` is the field with every element of its arrays."""
    field, waiting, done = found.field, await _looked_at(call, handle, found), set()
    instances = await _instances(call, handle, field)
    waiting = [(entry, None) for entry in waiting]
    label, functions = await call.program(handle), await call.functions(handle)
    if functions is None:
        return 0
    levels = {name: (offset, dims) for name, offset, dims in field.levels}
    wide = {name: (offset, dims) for name, offset, dims in opened.field.levels}
    # The addresses of the structs around the field, the innermost last.
    arounds, parts = {}, field.path.split(".")
    for up, (_, offset, _) in enumerate(field.levels if found.item is not None else ()):
        arounds[found.address - offset] = ".".join(parts[:len(parts) - len(field.levels) + up])
    while waiting:
        entry, passed = waiting.pop(0)
        key = entry, str(passed)
        if key in done:
            continue
        if len({one for one, _ in done} | {entry}) > FUNCTIONS:
            call.miss("functions", "match_limit", subject=f"more than {FUNCTIONS} functions", program=label)
            break
        done.add(key)
        code = await _code(call, handle, entry)
        if code is None:
            if call.unfinished:
                break
            continue
        bases = _Bases(call, handle, entry, passed)
        types = await _types(call, handle)

        async def touched(base, offset, width, varying):
            """Return (method, path, more) if these bytes are bytes of the field, else None."""
            known = await bases.of(base)
            if known is None or offset is None:
                return None
            method, root = known
            if type(root) is int:
                if found.address is None or not _hits(opened.address if varying else found.address,
                                                      opened.field.dims if varying else field.dims, field.size,
                                                      root + offset, width):
                    return None
                return method, field.path, {}
            name = types.struct(root)
            if name not in levels:
                return None
            size = types.get(name)[0]["size"]
            at, dims = wide[name] if varying else levels[name]
            if not _hits(at, dims, field.size, offset % size if size > 0 else offset, width):
                return None
            places = instances.get(name, [])
            if found.address is None or len(places) == 1:
                return method, field.path, {}
            return method, field.path, {"possible": True, "could_be": places[:8], "could_be_total": len(places)}

        for one in code.accesses:
            hit = await touched(one.base, one.offset, one.width, one.varying)
            if hit is None or passed and hit[0] != "join":
                continue
            method, path, more = hit
            if not one.certain:
                more = {"possible": True, **more}
            if ":" in field.type:
                more["shares_bytes"] = True
            elif one.width > field.size:
                more["wide"] = True
            rows.add(entry, path, method, one.base, one.site, one.kind, **more)
        for one in code.addresses:
            hit = await touched(one.base, one.offset, 1, one.varying)
            known = await bases.of(one.base)
            if known is None or one.offset is None or passed and known[0] != "join":
                continue
            at = known[1] + one.offset if type(known[1]) is int else None
            callee = functions.entries.get(one.callee)
            if one.use == "passed" and callee is not None and callee["is_thunk"]:
                before = len(call.unknown)
                real = await _behind(call, handle, callee["name"])
                # The row names the callee. In which library it is does not matter here.
                del call.unknown[before:]
                callee = real[1] if real is not None and real[0] == handle else callee
            named = {} if one.use != "passed" else {"passed_to": callee["name"] if callee else "(indirect)"}
            # Without a type, an address a little below the field can be the struct around it.
            low = None if found.address is None else _entry(found.item) if field.levels else found.address - _NEAR
            inside = at is not None and low is not None and low <= at < found.address + field.size
            if one.use == "passed" and inside and callee is not None and not callee["is_thunk"]:
                # The callee does the access. Its parameter now has a known address.
                registers = await _register_of(call, handle, callee, one.argument)
                if registers is not None:
                    waiting.append((_entry(callee), {registers: at}))
            start = hit is not None and await _starts(call, handle, found, one, known, callee, levels, types)
            if start is not False:
                method, path, more = hit
                if start is None:
                    more = {**more, "possible": True}
                rows.add(entry, path, method, one.base, one.site, _handed(one, callee), **more, **named)
            elif one.use == "passed" and at in arounds and (callee is None or callee["is_thunk"]) and (
                    not passed or await bases.is_struct(one.base)):
                # Such as a copy of the struct around the field with memcpy.
                rows.add(entry, arounds[at], known[0], one.base, one.site, _handed(one, callee), possible=True, **named)
    rows.settle()
    return len({entry for entry, _ in done})


async def _starts(call, handle, found, one, known, callee, levels, types):
    """Say if the address is that of the field itself: True, False, or None if it can be the struct around it."""
    field = found.field
    if type(known[1]) is int:
        first = field.levels and field.levels[-1][1] == 0
        if not _hits(found.address, field.dims, 1, known[1] + one.offset, 1):
            return False
    else:
        name = types.struct(known[1])
        first = levels[name][0] == 0 or field.levels[-1][1] == 0
        if not _hits(levels[name][0], levels[name][1], 1, one.offset, 1):
            return False
    if not first:
        return True
    # Both have this address. The type of the parameter decides.
    facts = await _facts(call, handle, callee, False) if one.use == "passed" and callee is not None else None
    if facts is None or one.argument >= len(facts["parameters"]):
        return None
    target = _pointed(facts["parameters"][one.argument]["type"])
    return None if target in (None, "void") else types.struct(target) is None or types.struct(target) == types.struct(
        _split(field.type)[0])


async def _register_of(call, handle, callee, argument):
    """Return the number of the register that holds this argument of a function, or None."""
    facts = await _facts(call, handle, callee, False)
    if facts is None:
        return None
    if argument < len(facts["parameters"]):
        numbers = _numbers(facts["parameters"][argument]["storage"])
        return numbers[0] if numbers else None
    return argument if not facts["parameters"] and argument < 6 else None


async def _function_rows(call, handle, entry, rows):
    """List every field that one function touches, by the path from a global or from a type."""
    code = await _code(call, handle, entry)
    if code is None:
        return
    bases, unnamed = _Bases(call, handle, entry), 0
    functions = await call.functions(handle)
    for one in code.accesses:
        if one.base in (("stack",),):
            continue
        place = None if one.offset is None else await bases.field(one.base, one.offset)
        if place is None:
            unnamed += one.base != ("global",)
            continue
        method, field = place
        path = re.sub(r"\[[0-9]+\]", "[]", field.path) if one.varying else field.path
        rows.add(entry, path, method, one.base, one.site, one.kind, **({} if one.certain else {"possible": True}),
                 **({"shares_bytes": True} if ":" in field.type else {"wide": True} if one.width > field.size
                    and not _is_text(*_split(field.type)) else {}))
    for one in code.addresses:
        if one.base != ("global",) or one.offset is None:
            continue
        place = await _place_in(call, handle, one.offset)
        if place is None or one.offset in functions.entries or "string" in place[0]["type"].lower():
            continue
        callee = functions.entries.get(one.callee)
        path = place[1].path if one.offset != _entry(place[0]) else place[0]["label"]
        rows.add(entry, path, "direct", one.base, one.site, _handed(one, callee),
                 **({"passed_to": callee["name"] if callee else "(indirect)"} if one.use == "passed" else {}))
    if unnamed:
        call.miss("accesses", "base_type_unclear", subject=f"{unnamed} accesses through pointers without a struct type",
                  address=f"0x{entry:x}", program=await call.program(handle))


async def _at_address(call, handle, address, length):
    """Return the bytes at an address as a field, for a struct whose type nobody knows, or None."""
    data, blocks = await _data(call, handle), await call.blocks(handle)
    if data is None or not blocks.loaded_at(address):
        if data is not None:
            call.miss("field", "outside_program", address=f"0x{address:x}", program=await call.program(handle))
        return None
    place = await _place_in(call, handle, address) if length is None else None
    size = length or (place[1].size if place and _entry(place[0]) + place[1].offset == address else 4)
    return Found(Field(f"0x{address:x}", 0, size, f"undefined1[{size}]", (), ()), _item_at(data, address), address)


async def _held(call, handle, address):
    """Return the names of the globals whose saved value is this address."""
    data, blocks, found = await _data(call, handle), await call.blocks(handle), await _refs(call, handle, [address])
    holders = [_item_at(data, int(one["from_address"], 16)) for one in found.get(address, ())
               if "from_function" not in one and _useful(blocks, one)] if data is not None else []
    return sorted({item["label"] for item in holders if item is not None})[:20]


async def _field_accesses(call, *, program_id, field=None, function=None, length=None, kind="all", cursor=None):
    require((field is None) != (function is None), "INVALID_ARGUMENT")
    label, rows, about, candidates = await call.program(program_id), _Rows(), {"program": await call.program(program_id)}, []
    ground, functions = await _ground(call, program_id), await call.functions(program_id)
    require(length is None or field is not None and _ADDRESS.fullmatch(field), "INVALID_ARGUMENT")
    if ground is not None and not ground[0]["language"].startswith("x86:LE:64"):
        call.miss("accesses", "not_searched", subject="only x86-64 programs", program=label)
    elif ground is not None and functions is not None and function is not None:
        item, candidates = await _resolved(call, program_id, function)
        if item is None or item.get("is_import"):
            about.update({"not_found": [function]} if not candidates and not call.unknown else {})
        else:
            about["functions"] = 1
            await _function_rows(call, program_id, _entry(item), rows)
    elif ground is not None and functions is not None:
        before = len(call.unknown)
        if _ADDRESS.fullmatch(field):
            found = opened = await _at_address(call, program_id, int(field, 16), length)
        else:
            found = await _find_path(call, program_id, field)
            opened = found and await _find_path(call, program_id, re.sub(r"\[[0-9]+\]", "[]", field))
        if found is None or opened is None:
            about.update({"not_found": [field]} if len(call.unknown) == before else {})
        else:
            about.update(path=found.field.path, type=found.field.type, size=found.field.size,
                         **({"address": f"{found.address:08x}"} if found.item else {}))
            if found.address is not None and (holders := await _held(call, program_id, found.address)):
                about["held_in"] = holders
            about["functions"] = await _field_rows(call, program_id, found, opened, rows)
            # A pointer without a type, or one that is computed, is not followed.
            call.miss("accesses", "pointer_accesses_not_complete", program=label)
    listed, kinds, left_out = [], Counter(), Counter()
    for one in sorted(rows.rows.values(), key=lambda one: (one.get("possible", False), one["path"] if function else "",
                                                           one["entry"], one["path"], one["method"])):
        shown_kind = _join_kinds(one["kinds"])
        kinds[shown_kind] += 1
        if kind == "read" and shown_kind not in ("read", "rmw") or kind == "write" and shown_kind not in ("write", "rmw"):
            left_out["other_kinds"] += 1
            continue
        user, sites = functions.entries[one["entry"]], sorted(one["sites"])
        listed.append({
            "program": label, "function": user["name"],
            **{f"function_{key}": known for key, known in call.identity(program_id, "function", user).items()},
            "path": one["path"], "kind": shown_kind, "method": one["method"],
            "sites": [f"{site:08x}" for site in sites[:5]], **({"site_count": len(sites)} if len(sites) > 5 else {}),
            **{key: one[key] for key in ("passed_to", "possible", "could_be", "could_be_total", "wide", "shares_bytes")
               if key in one}})
    about.update(kinds=dict(kinds), **_left_out(left_out))
    asked = _asked(cursor, program_id=program_id, kind=kind, **({"field": field} if function is None else
                                                               {"function": function}),
                   **({} if length is None else {"length": length}))
    shown, more = page("field_accesses", asked, listed, ROWS, call.unfinished)
    # A stub can lead into another program, which then was looked at too.
    others = [{"program": await call.program(handle), "kinds": {}} for handle in list(call.touched) if handle != program_id]
    return {"rows": shown, "searched": [about, *others], "more": more, "candidates": candidates}


TOOLS = {
    "field_accesses": Tool(
        "Who reads and writes one field of a global struct, also through pointers and in helpers that get its address. "
        "With function in place of field: every field that this function touches. possible: the pointer can also point "
        "to the other places in could_be. The list can miss accesses through untyped pointers.",
        "field_access", {
            "program_id": HANDLE, "field": _text(
                "Path from find_field, such as g_cfg.net.peers[].port or a_type.port, or an address"),
            "length": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes, if field is an address"},
            "function": _text(_ONE), "kind": {"enum": ["all", "read", "write"], "default": "all"}, "cursor": CURSOR},
        ("field", "function", "length", "kind", "cursor"),
        row(["function", "path", "kind", "method", "sites"], function=_TEXT, function_id=_TEXT, path=_TEXT,
            kind={"enum": list(_KINDS)}, method={"enum": list(_METHODS)}, sites=_TEXTS, site_count=_POSITIVE, passed_to=_TEXT,
            possible=_FLAG, could_be=_TEXTS, could_be_total=_POSITIVE, wide=_FLAG, shares_bytes=_FLAG),
        row(["kinds"], path=_TEXT, type=_TEXT, size=_NUMBER, address=_TEXT, functions=_NUMBER, kinds=_COUNTS, left_out=_COUNTS,
            held_in=_TEXTS, not_found=_TEXTS), _CANDIDATES, _field_accesses),
}
