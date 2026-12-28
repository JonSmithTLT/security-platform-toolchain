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
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from math import prod

from . import pcode
from .config import require
from .research import CURSOR, Tool, WrongArgument, page, row
from .research_data import (Field, Found, _find_path, _inside, _is_string, _is_text, _layout, _place_in, _roots, _split,
                            _types)
from .research_find import _asked, _block, _ground, _left_out, _text
from .research_read import (_CANDIDATES, _COUNTS, _FLAG, _ONE, _TEXTS, SPAN, _behind, _data, _entry, _facts, _item_at, _kind,
                            _refs, _resolved, _useful, _users)
from .research_routes import TYPE_USERS_SECONDS
from .responses import _NUMBER, _POSITIVE, _TEXT
from .routes import HANDLE
from .wire import ProtocolError


ROWS = 50
# The most functions whose p-code one question reads.
FUNCTIONS = 400
# The most addresses that it follows into one function.
JOINS = 32
# The most places in one row, and those in code outside functions that are named one by one.
SITES = 20
OUTSIDE = 20
# The parts of the argument registers, by their number.
_REGISTERS = {name: number for number, names in enumerate((
    ("RDI", "EDI", "DI", "DIL"), ("RSI", "ESI", "SI", "SIL"), ("RDX", "EDX", "DX", "DL"), ("RCX", "ECX", "CX", "CL"),
    ("R8", "R8D", "R8W", "R8B"), ("R9", "R9D", "R9W", "R9B"))) for name in names}
_METHODS = ("direct", "global-alias", "type", "alias", "join")
# unknown: Ghidra's C names the field, but the p-code does not show where.
_KINDS = ("read", "write", "rmw", "addr", "escape", "unknown")
# The widest single access of an instruction.
_WIDEST = 64
# How far the start of a struct without a type can be from its field.
_NEAR = 4096
_ADDRESS = re.compile("0x[0-9a-fA-F]{1,16}")
# A place behind a saved pointer, such as g_state->0x390 or 0x161c48->0x10->0x8.
_BEHIND = re.compile("(.+?)((?:->-?0x[0-9a-fA-F]{1,8})+)")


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


def _hex(offset):
    return f"0x{offset:x}" if offset >= 0 else f"-0x{-offset:x}"


def _still(code):
    """Return (site, kind, base) of the accesses that also have an address from this base without a step.

    That is the real one, and the one with a step is what a loop left in the same register before.
    """
    return {(one.site, one.kind, one.base) for one in code.accesses
            if one.offset is not None and not code.steps.get((one.site, one.base, one.offset))}


def _behind_it(offset):
    """An offset behind a pointer, such as +0x40. Without the sign, starts_at is an address."""
    return f"{'+' * (offset >= 0)}{_hex(offset)}"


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
            # Without types, "undefined f(void)" does not mean that the function has no parameters.
            guessed = not facts["parameters"] and facts["signature"].startswith("undefined")
            try:
                result = pcode.read(reply.value, memory, 6 if guessed else max(used, default=-1) + 1)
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
        # `given` has the address that a caller passed, by the number of the register, and if an index adds to it.
        self.call, self.handle, self.entry, self.given = call, handle, entry, given or {}
        self.known = {}

    async def of(self, base):
        """Return (method, root), or None. root is an address in a global or the name of a type."""
        if base not in self.known:
            self.known[base] = None
            self.known[base] = await self._of(base) or None
        return self.known[base]

    async def _of(self, base):
        call, handle = self.call, self.handle
        if base == ("global",):
            return "direct", 0
        if base[0] == "register":
            if base[1] in self.given:
                return "join", self.given[base[1]][0]
            functions = await call.functions(handle)
            facts = await _facts(call, handle, functions.entries[self.entry], False)
            name = next((one["type"] for one in (facts or {}).get("parameters", ()) if base[1] in _numbers(one["storage"])),
                        None)
            target = name and _pointed(name)
            return target and ("type", target)
        if base[0] == "loaded" and type(base[1]) is tuple:
            inner, offset = base[1]
            place = None if offset is None else await self.field(inner, offset)
            target = place and not place[2] and _pointed(place[1].type)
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

    def moves(self, base):
        """True if the caller added an index to the address in this register."""
        return base[0] == "register" and base[1] in self.given and self.given[base[1]][1]

    async def is_struct(self, base):
        """False if this is a parameter that is declared as a pointer to something else than a struct."""
        other = _Bases(self.call, self.handle, self.entry)
        known, types = await other.of(base), await _types(self.call, self.handle)
        return known is None or known[1] == "void" or types.struct(known[1]) is not None

    async def field(self, base, offset, varying=False):
        """Return the method and the field at an offset from this base, and if that is only possible.

        The path starts with a global or a type. The offset of the field counts as `offset` does.
        """
        known = await self.of(base)
        if known is None:
            return None
        method, root = known
        if type(root) is int:
            place = await _place_in(self.call, self.handle, root + offset)
            return place and (method, place[1]._replace(offset=_entry(place[0]) + place[1].offset - root), False)
        types = await _types(self.call, self.handle)
        name = types and types.struct(root)
        size = types.get(name)[0]["size"] if name else 0
        if size <= 0:
            return None
        whole = Field(name, 0, size, name, (), ())
        if 0 <= offset < size or offset >= size and await _open_ended(self.call, self.handle, name):
            found = await _inside(self.call, self.handle, whole, offset)
            return found and (method, found, False)
        if not varying and offset < 0:
            # This is before the struct, such as the struct around it.
            return None
        # A pointer can walk over an array of structs. Without an index, it can also be what follows the struct.
        found = await _inside(self.call, self.handle, whole, offset % size)
        return found and (method, found._replace(offset=found.offset + offset - offset % size), not varying)


async def _open_ended(call, handle, name):
    """True if the last member of this struct is an array without a number of elements."""
    fields = await _layout(call, handle, name)
    return bool(fields) and 0 in _split(fields[-1]["type"])[1]


# Which functions to look at

async def _around(call, handle, start, length, keep):
    """Return the entries of the functions with a reference to these addresses, if keep(address, kind) is true."""
    if length > SPAN:
        call.miss("references", "match_limit", address=f"0x{start + SPAN:x}", program=await call.program(handle))
    blocks = await call.blocks(handle)
    found = await _refs(call, handle, range(start, min(start + min(length, SPAN), 1 << 64)))
    used = [(address, one) for address, all_ in found.items() for one in all_
            if _useful(blocks, one) and keep(address, _kind(one["type"]))]
    rows = [one for _, one in used]
    # Code that Ghidra did not put into a function has no p-code. There can be thousands of such places.
    outside = sorted({site for one in rows if "from_function" not in one
                      and _block(blocks, site := int(one["from_address"], 16)).get("executable")})
    named = len(outside) if len(outside) <= OUTSIDE else OUTSIDE - 1
    for site in outside[:named]:
        call.miss("functions", "no_function_at_address", address=f"0x{site:x}", program=await call.program(handle))
    if rest := outside[named:]:
        places = [address for address, one in used if "from_function" not in one]
        call.miss("functions", "no_function_at_address", program=await call.program(handle), count=len(rest),
                  subject=f"{len(rest):,} more places up to 0x{rest[-1]:x}, references with target 0x{min(places):x} "
                          f"and length {max(places) - min(places) + 1} lists all")
    rows = [one for one in rows if "from_function" in one]
    return {_entry(user) for user in (await _users(call, handle, rows)).values() if type(user) is dict}


async def _type_users(call, handle, name, field):
    """Return the entries of the functions whose C uses the field of this type, or any field if it is None."""
    kept = call.cache(handle).setdefault("type_users", {})
    if (name, field) not in kept:
        before = len(call.unknown)
        reply = await call.fresh(handle, "find_type_users", {"subject": name}, type_name=name,
                                 timeout_seconds=TYPE_USERS_SECONDS, **({} if field is None else {"field": field}))
        # Nobody knows which functions a stopped search did not reach.
        call.unknown[before:] = [
            {**gap, "subject": f"the search for functions that use {name if field is None else f'{name}.{field}'} stopped after "
             f"{TYPE_USERS_SECONDS} seconds, and each function that has no row can use it too"}
            if gap["reason"] == "timed_out" else gap for gap in call.unknown[before:]]
        if reply.value is None:
            return set()
        kept[name, field] = {_entry(item) for item in reply.value["functions"]}, call.unknown[before:]
        return kept[name, field][0]
    found, gaps = kept[name, field]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return found


async def _looked_at(call, handle, found):
    """Return the entries of the functions that can touch the field, and of those whose C names it."""
    field, data, functions = found.field, await _data(call, handle), await call.functions(handle)
    if data is None or functions is None:
        return [], set()
    entries, named = set(), set()
    low = found.address and found.address - _WIDEST
    if found.address is not None and (found.item is None or found.item["type"].startswith("undefined")):
        # Nobody knows where the struct around this address starts. It does not go over other data.
        start = max(0, found.address - _NEAR)
        for item in data[1][bisect_left(data[0], start):bisect_left(data[0], found.address)]:
            if not item["type"].startswith("undefined"):
                start = max(start, min(found.address, _entry(item) + item["size"]))
        entries |= await _around(call, handle, start, found.address + field.size - start, lambda address, kind:
                                 kind == "address" or low < address)
    elif found.item is not None:
        start = _entry(found.item)
        high = found.address + field.size + sum(step * (count - 1) for step, count in field.dims)
        if found.item["size"] > SPAN:
            # What follows stops before the end of the global, so first look close to the field.
            near = max(start, low)
            entries |= await _around(call, handle, near, min(high, start + found.item["size"]) - near, lambda *_: True)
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
        users = await _type_users(call, handle, owner, None if ":" in field.type else last)
        entries |= users
        named = set() if ":" in field.type else users & functions.entries.keys()
    return sorted(entries & functions.entries.keys()), named


async def _instances(call, handle, field):
    """Return the places in globals where each struct around the field lies: their number and the first paths."""
    roots, types, below = await _roots(call, handle), await _types(call, handle), {}
    wanted = {level[0] for level in field.levels}

    async def inside(name):
        """Return the same for one struct, with the paths from there on."""
        if name not in below:
            below[name] = {}
            found = {name: (1, [""])} if name in wanted else {}
            for one in await _layout(call, handle, name) or ():
                base, counts = _split(one["type"])
                inner = types.struct(base)
                if inner is not None:
                    step = f".{one.get('name') or 'field_0x%x' % one['offset']}{'[]' * len(counts)}"
                    _more(found, await inside(inner), step)
            below[name] = found
        return below[name]

    places = {}
    for item, name, dims in roots or ():
        _more(places, await inside(name), item["label"] + "[]" * len(dims))
    return places


def _more(places, others, start):
    for name, (count, paths) in others.items():
        known, first = places.get(name, (0, []))
        places[name] = known + count, [*first, *(start + path for path in paths)][:8]


# The rows

class _Rows:
    """Collects one row for each function, path, method and base."""

    def __init__(self):
        self.rows = {}

    def add(self, entry, path, method, base, site, kind, **more):
        key = entry, path, method, str(base), more.get("passed_to"), more.get("starts_at"), more.get("possible", False)
        kept = self.rows.setdefault(key, {"entry": entry, "path": path, "method": method, "sites": {}, "kinds": set(), **more})
        kept["kinds"].add(kind)
        if site is not None:
            kept["sites"].setdefault(site, set()).add(kind)
        for name in ("wide", "shares_bytes"):
            # One access to this field alone is enough for the row.
            if name in kept and not more.get(name):
                del kept[name]

    def settle(self):
        """Keep one row for the same instructions: a known address is better than the type of the pointer."""
        for key, one in list(self.rows.items()):
            sure = self.rows.get((*key[:-1], False)) if key[-1] else None
            if sure is not None:
                # What is sure for one instruction needs no second row for another.
                for site, kinds in one["sites"].items():
                    if kinds & sure["kinds"]:
                        sure["sites"].setdefault(site, set()).update(kinds & sure["kinds"])
                        kinds -= sure["kinds"]
                one["sites"] = {site: kinds for site, kinds in one["sites"].items() if kinds}
                one["kinds"] -= sure["kinds"]
                if not one["kinds"]:
                    del self.rows[key]
        same = defaultdict(list)
        for key, one in self.rows.items():
            # An instruction can read one place and write another.
            same[one["entry"], one["path"], frozenset(one["sites"]), frozenset(one["kinds"])].append(key)
        for keys in same.values():
            best = min(keys, key=lambda key: ("possible" in self.rows[key], self.rows[key]["method"] == "join",
                                                 int(self.rows[key].get("starts_at", "0"), 16)))
            for key in keys:
                if key != best and "passed_to" not in self.rows[key]:
                    del self.rows[key]


def _join_kinds(kinds):
    if {"read", "write"} <= kinds:
        return "rmw"
    return next(kind for kind in _KINDS if kind in kinds)


async def _field_rows(call, handle, found, opened, rows):
    """Look for accesses to one field. `opened` is the field with every element of its arrays."""
    field, label = found.field, await call.program(handle)
    entries, users = await _looked_at(call, handle, opened)
    waiting, ended, others = deque((entry, None) for entry in entries), set(), set()
    instances, functions = await _instances(call, handle, field), await call.functions(handle)
    if functions is None:
        return 0
    types, done, looked, joins, unclear = await _types(call, handle), set(), set(), Counter(), set()
    levels = {name: (offset, dims) for name, offset, dims in field.levels}
    wide = {name: (offset, dims) for name, offset, dims in opened.field.levels}
    # The paths of the structs around the field, the outermost first, and the addresses of those in a global.
    parts = field.path.split(".")
    arounds = {name: ".".join(parts[:len(parts) - len(field.levels) + up]) for up, (name, *_) in enumerate(field.levels)}
    starts = {found.address - offset: arounds[name] for name, offset, _ in field.levels} if found.item is not None else {}
    # The start of the global, or how far before the field a struct without a type can start.
    lowest = None if found.address is None else _entry(found.item) if field.levels else max(0, found.address - _NEAR)
    open_ended = {name: await _open_ended(call, handle, name) for name in levels}

    def places(name):
        """Return the marks of a row for a pointer to this struct."""
        count, paths = instances.get(name, (0, []))
        if found.address is None and name == field.levels[0][0]:
            return {}
        # The pointer can also point to another place, to another element of the table, to the heap or the stack.
        return {"possible": True, "could_be": paths, "could_be_total": count} if count else {"possible": True}

    while waiting:
        entry, passed = waiting.popleft()
        key = entry, str(passed)
        if key in done:
            continue
        if entry not in looked and len(looked) == FUNCTIONS:
            call.miss("functions", "match_limit", subject=f"more than {FUNCTIONS} functions", program=label)
            ended |= users
            break
        done.add(key)
        looked.add(entry)
        code = await _code(call, handle, entry)
        if code is None and call.unfinished:
            break
        ended.add(entry)
        if code is None:
            continue
        bases, still = _Bases(call, handle, entry, passed), _still(code)

        async def touched(base, offset, width, varying):
            """Return (method, path, marks) if these bytes are bytes of the field, else None."""
            known = await bases.of(base)
            if known is None or offset is None:
                return None
            method, root = known
            varying = varying or bases.moves(base)
            # An index can lead to the element that was asked for, or to another one.
            loose = {"possible": True} if varying and field.dims != opened.field.dims else {}
            if type(root) is int:
                if found.address is None or not _hits(opened.address if varying else found.address,
                                                      opened.field.dims if varying else field.dims, field.size,
                                                      root + offset, width):
                    return None
                return method, field.path, loose
            name = types.struct(root)
            if name not in levels:
                return None
            size, (at, dims) = types.get(name)[0]["size"], wide[name] if varying else levels[name]
            if not _hits(at, dims, field.size, offset, width):
                # A pointer can walk over an array of structs. Without an index, that is only possible.
                if size <= 0 or 0 <= offset < size or open_ended[name] or offset < 0 and not varying or not _hits(
                        at, dims, field.size, offset % size, width):
                    return None
                loose = loose if varying else {"possible": True}
            return method, field.path, {**loose, **places(name)}

        async def sweeps(one):
            """Return (method, marks) if this can be a loop that starts before the field and goes over it, else None.

            Such a loop clears or copies a whole struct. What starts in an array only goes over that array,
            unless it goes over words from the start of a struct on.
            """
            step, known = code.steps.get((one.site, one.base, one.offset)), await bases.of(one.base)
            if not step or known is None:
                return None
            method, root = known
            if type(root) is int:
                low, at, goal, marks = lowest, root + one.offset, found.address, {}
            else:
                name = types.struct(root)
                low, at, (goal, _), marks = 0, one.offset, levels.get(name, (None, ())), places(name)
            if goal is None or at < low:
                return None
            if not (reaches := _reaches(at, step, one.width, goal, field.size)) and not _unclear(
                    at, step, one.width, goal, field.size):
                return None
            place = await bases.field(one.base, one.offset, True)
            if place and (place[1].path.endswith("]") or _split(place[1].type)[1]) and (
                    one.width <= _one_of(place[1]) or at not in (starts if type(root) is int else (0,))):
                return None
            if not reaches or (one.site, one.kind, one.base) in still:
                unclear.add((entry, one.site))
                return None
            return method, {**marks, "starts_at": f"0x{at:x}" if type(root) is int else _behind_it(at)}

        if not passed and entry in users and found.address is not None and await _elsewhere(bases, types, code, field):
            others.add(entry)
        for one in code.accesses:
            hit = await touched(one.base, one.offset, one.width, one.varying)
            if hit is None and (hit := await sweeps(one)) is not None and (not passed or hit[0] == "join"):
                rows.add(entry, field.path, hit[0], one.base, one.site, one.kind, **{"possible": True, **hit[1]})
                continue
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
            varying = one.varying or bases.moves(one.base)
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
            inside = at is not None and lowest is not None and lowest <= at < found.address + field.size
            library = callee is None or callee["is_thunk"]
            if one.use == "passed" and inside and not library:
                # The callee does the access. Its parameter now has a known address.
                register = await _register_of(call, handle, callee, one.argument)
                if register is not None and joins[_entry(callee)] < JOINS:
                    joins[_entry(callee)] += 1
                    waiting.append((_entry(callee), {register: (at, varying)}))
                elif register is not None:
                    call.miss("accesses", "match_limit", subject=f"more than {JOINS} addresses passed to {callee['name']}",
                              program=label)
            start = hit is not None and await _starts(call, handle, opened if varying else found, one, known, callee,
                                                      wide if varying else levels, types)
            around = None
            if start is False or hit is None:
                around = starts.get(at) if at is not None else next(
                    (path for name, path in arounds.items() if types.struct(known[1]) in levels
                     and levels[types.struct(known[1])][0] - levels[name][0] == one.offset), None)
            if start is not False:
                method, path, more = hit
                if start is None:
                    more = {**more, "possible": True}
                rows.add(entry, path, method, one.base, one.site, _handed(one, callee), **more, **named)
            elif one.use == "passed" and around and library and (not passed or await bases.is_struct(one.base)):
                # Such as a copy of the struct around the field with memcpy.
                rows.add(entry, around, known[0], one.base, one.site, _handed(one, callee), possible=True, **named)
    if found.item is not None and not call.unfinished:
        await _instructions(call, handle, found, looked, rows)
    # Such as a pointer from an allocator, or a struct in the function's own frame: no base has the type of the struct.
    # The function must not be left out for that.
    shown = {one["entry"] for one in rows.rows.values()}
    for entry in (users & ended) - shown - others:
        rows.add(entry, field.path, "type", None, None, "unknown", **{"possible": True, **places(field.levels[-1][0])})
    if ":" in field.type and (left := (ended & set(entries)) - shown):
        call.miss("accesses", "not_read", program=label, subject=f"{len(left)} functions that were looked at: "
                  "Ghidra does not say which of them use a bit field")
    _missed(call, label, functions, rows, unclear)
    rows.settle()
    return len(looked)


async def _elsewhere(bases, types, code, field):
    """True if a function uses a field with this name at another place, and nothing in it can be the place of this one.

    So the C can name the field, although the function has nothing to do with the global that was asked about.
    """
    name, other = re.sub(r"\[[0-9]*\]", "", field.path).rpartition(".")[2], False
    for one in (*code.accesses, *code.addresses):
        if one.base == ("stack",):
            continue
        known = await bases.of(one.base)
        if known is None or one.offset is None:
            return False
        if type(known[1]) is str:
            # C often casts a pointer to a header to the larger struct around it. An access behind the header shows that.
            inside = types.struct(known[1])
            if inside is None or not 0 <= one.offset < types.get(inside)[0]["size"]:
                return False
        place = await bases.field(one.base, one.offset, one.varying)
        other = other or place is not None and name in re.sub(r"\[[0-9]*\]", "", place[1].path).split(".")[1:]
    return other


async def _instructions(call, handle, found, looked, rows):
    """Add the instructions that read or write the field, for functions whose p-code doesn't show it.

    Ghidra leaves out code that it takes for unreachable, such as what depends on a local variable that a call fills.
    It also leaves out a read whose value it takes from a join of older values of the field.
    """
    reads = {one["entry"] for one in rows.rows.values() if "read" in one["kinds"] and "possible" not in one}
    writes = {one["entry"] for one in rows.rows.values() if "write" in one["kinds"]}
    refs = await _refs(call, handle, range(found.address, found.address + min(found.field.size, SPAN)))
    direct = [one for all_ in refs.values() for one in all_
              if _kind(one["type"]) in ("read", "write", "rmw") and "from_function" in one]
    kinds = defaultdict(set)
    for one in direct:
        kind = _kind(one["type"])
        # One instruction can have a reference for its read and another for its write.
        kinds[int(one["from_address"], 16)].update(("read", "write") if kind == "rmw" else (kind,))
    more = {"shares_bytes": True} if ":" in found.field.type else {}
    for site, user in (await _users(call, handle, direct)).items():
        entry = _entry(user) if type(user) is dict else None
        if entry not in looked:
            continue
        if "write" in kinds[site] and entry not in writes:
            for kind in kinds[site]:
                rows.add(entry, found.field.path, "direct", ("global",), site, kind, possible=True, **more)
        elif "read" in kinds[site] and entry not in reads:
            rows.add(entry, found.field.path, "direct", ("global",), site, "read", **more)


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


def _reaches(at, step, width, offset, size):
    """True if an access can use the bytes at an offset behind its own, when it goes on in such steps.

    So a loop over all words of a struct does, and an index that chooses the element of an array does not.
    """
    step = abs(step)
    rest = (offset - at) % step if step else 0
    return bool(step) and at + width <= offset and (rest < width or rest + size > step)


def _one_of(field):
    """The size of one element, if this field is an array."""
    return field.size // max(1, prod(_split(field.type)[1]))


def _missed(call, label, functions, rows, unclear):
    """Say how many accesses may go over the field, although the code does not show it. They are no rows."""
    shown = {(one["entry"], site) for one in rows.rows.values() for site in one["sites"]}
    if left := unclear - shown:
        names = [functions.entries[entry]["name"] for entry in sorted({entry for entry, _ in left})]
        more = f" and {len(names) - 5} more functions" if len(names) > 5 else ""
        times = "once" if len(left) == 1 else f"{len(left)} times"
        call.miss("accesses", "not_read", program=label, subject=f"{times}, a loop or an index starts before the field, "
                  f"and it is not clear if it reaches the field: in {', '.join(names[:5])}{more}")


def _unclear(at, step, width, offset, size):
    """True if it only seems not to reach them, because a part of its step is not known."""
    return step < 0 and not _reaches(at, step, width, offset, size) and _reaches(at, 1, width, offset, size)


def _way(base, given):
    """Return the saved pointers that lead to a base, as places: in the program, then in each struct. Or None.

    `given` has the way and the offset that a caller passed, by the number of the register, and those of the other
    bases that this function saves in a pointer. The result also says how far the base is behind the last pointer,
    the step of an index that was added or 0, and if it is certain. The way to the program itself is empty.
    """
    if base == ("global",):
        return (), 0, 0, True
    if base[0] == "register":
        return given.get(base[1])
    if base in given:
        return given[base]
    if base[0] != "loaded" or type(base[1]) is not tuple or base[1][1] is None:
        return None
    inner, offset = base[1]
    way = _way(inner, given)
    return way and not way[2] and ((*way[0], way[1] + offset), 0, 0, way[3]) or None


def _saved(code, given, way):
    """Return `given` with what this function saves in one of the pointers of a way.

    That is new memory, an argument, or a struct in its own frame. The function can fill that memory before it saves
    the pointer, or give it to a helper. It is probably the same memory: nothing here says that the function always
    saves the pointer, or how large a struct in the frame is.
    """
    given, stored = dict(given), {}
    for one in code.addresses:
        if one.use == "stored" and one.offset is not None and not one.varying and one.base[0] in (
                "stack", "result", "register"):
            stored.setdefault(one.site, []).append(one)
    # Each turn can name the memory that the next one needs, as in p->next = q; g_state = p;
    for _ in way:
        before = len(given)
        for one in code.accesses:
            if one.kind != "write" or one.width != 8 or one.varying or one.offset is None or one.site not in stored:
                continue
            place = _way(one.base, given)
            if place and not place[2] and (full := (*place[0], place[1] + one.offset)) == way[:len(full)]:
                for value in stored[one.site]:
                    key = value.base[1] if value.base[0] == "register" else value.base
                    given.setdefault(key, (full, -value.offset, 0, False))
        if len(given) == before:
            break
    return given


def _root(base):
    while base[0] == "loaded" and type(base[1]) is tuple:
        base = base[1][0]
    return base


async def _behind_rows(call, handle, way, offset, size, text, rows, sized):
    """Look for uses of the bytes at an offset behind saved pointers. No type is needed for it."""
    label, functions, data = await call.program(handle), await call.functions(handle), await _data(call, handle)
    # A function can also get the address of the first pointer, or of the struct that has it.
    item = data and _item_at(data, way[0])
    first = _entry(item) if item and way[0] - _entry(item) < _NEAR else way[0]
    starts = await _around(call, handle, first, way[0] + 8 - first, lambda *_: True)
    # Addresses behind the next pointer rarely lead back to it. They come last and have a limit of their own.
    waiting, later = deque((entry, ()) for entry in sorted(starts)), deque()
    done, looked, joins, outside, unclear, targets = set(waiting), set(), Counter(), set(), set(), (*way, offset)
    while waiting or later:
        entry, passed = (waiting or later).popleft()
        if entry not in functions.entries:
            continue
        if entry not in looked and len(looked) == FUNCTIONS:
            call.miss("functions", "match_limit", subject=f"more than {FUNCTIONS} functions", program=label)
            break
        looked.add(entry)
        code = await _code(call, handle, entry)
        if code is None:
            if call.unfinished:
                break
            continue
        given, still = _saved(code, dict(passed), way), _still(code)
        method = "join" if passed else "global-alias"

        def place_of(one):
            """Where an access or an address is: its way, the offset, the step or 0, and if it is certain. Or None."""
            # In a function that got an address, only what comes from that address counts.
            place = None if one.offset is None or passed and _root(one.base) == ("global",) else _way(one.base, given)
            if not place or place[0] != way[:len(place[0])]:
                return None
            at = place[1] + one.offset
            # Before the struct in the frame there is another variable.
            return None if at < 0 and _root(one.base) == ("stack",) else (
                place[0], at, pcode.join_steps(code.steps.get((one.site, one.base, one.offset), 0), place[2]), one.certain and place[3])

        for one in code.accesses:
            place = place_of(one)
            if not place or place[0] != way:
                continue
            _, at, varying, certain = place
            reaches = _reaches(at, varying, one.width, offset, size)
            if _unclear(at, varying, one.width, offset, size) or reaches and (one.site, one.kind, one.base) in still:
                unclear.add((entry, one.site))
            elif reaches:
                # Where the loop ends is not looked at.
                rows.add(entry, text, method, one.base, one.site, one.kind, possible=True, starts_at=_behind_it(at))
            elif at < offset + size and offset < at + one.width:
                rows.add(entry, text, method, one.base, one.site, one.kind,
                         **({} if certain and not varying else {"possible": True}),
                         **({"wide": True} if sized and one.width > size else {}))
        for one in code.addresses:
            place = place_of(one)
            if not place:
                continue
            to, at, varying, certain = place
            # The next pointer of the way, or the field itself. What starts behind it does not reach it, but a helper
            # can go back from a list node to the struct around it.
            target, callee = targets[len(to)], functions.entries.get(one.callee)
            if at > target and to in ((), way) or not to and at < first:
                continue
            kind = _handed(one, callee)
            if to == way and at < offset and kind in ("read", "write"):
                # Such as a memset whose length is not looked at.
                rows.add(entry, text, method, one.base, one.site, kind, possible=True, starts_at=_behind_it(at),
                         passed_to=callee["name"])
            elif to == way and at == offset and (offset or kind in ("read", "write")):
                rows.add(entry, text, method, one.base, one.site, kind,
                         **({} if certain and not varying else {"possible": True}),
                         **({"passed_to": callee["name"] if callee else "(indirect)"} if one.use == "passed" else {}))
            if one.use != "passed":
                continue
            if callee is not None and callee["is_thunk"]:
                gaps = len(call.unknown)
                real = await _behind(call, handle, callee["name"])
                del call.unknown[gaps:]
                callee = real[1] if real is not None and real[0] == handle else callee
            if callee is None or callee["is_thunk"]:
                if kind == "addr" and at <= target and (to != way or at < offset or not offset):
                    outside.add(one.site)
                continue
            register = await _register_of(call, handle, callee, one.argument)
            if register is None:
                continue
            step = _entry(callee), ((register, (to, at, varying, certain)),)
            if step in done:
                continue
            back = at > target
            if joins[step[0], back] == JOINS:
                call.miss("accesses", "match_limit", program=label,
                          subject=f"more than {JOINS} different addresses passed to {callee['name']}")
                continue
            joins[step[0], back] += 1
            done.add(step)
            (later if back else waiting).append(step)
    _missed(call, label, functions, rows, unclear)
    rows.settle()
    if outside:
        call.miss("accesses", "helper_accesses_not_included", program=label,
                  subject=f"{len(outside)} indirect or library calls get the pointer or an address before this offset")
    return len(looked)


async def _pointer(call, handle, text):
    """Return the address of a saved pointer, given by its address or by its path. Or None."""
    if _ADDRESS.fullmatch(text):
        blocks, address = await call.blocks(handle), int(text, 16)
        if blocks is not None and not blocks.loaded_at(address):
            call.miss("field", "outside_program", address=f"0x{address:x}", program=await call.program(handle))
            return None
        return address
    if "[]" in text:
        call.miss("field", "not_searched", program=await call.program(handle),
                  subject="which element: ask for one pointer, such as " + text.replace("[]", "[0]"))
        return None
    found = await _find_path(call, handle, text)
    return found and found.address


async def _function_rows(call, handle, entry, rows):
    """List every field that one function touches, by the path from a global or from a type."""
    code = await _code(call, handle, entry)
    if code is None:
        return
    bases, unnamed, handed = _Bases(call, handle, entry), 0, 0
    functions, blocks, types = await call.functions(handle), await call.blocks(handle), await _types(call, handle)

    def path_of(field, varying):
        return re.sub(r"\[[0-9]+\]", "[]", field.path) if varying else field.path

    async def behind(way, offset):
        """Name the memory behind a saved pointer that has no type. This is also how to ask for it."""
        data = await _data(call, handle)
        item = data and _item_at(data, way[0])
        start = item["label"] if item and _entry(item) == way[0] else f"0x{way[0]:x}"
        return "->".join([start, *map(_hex, (*way[1:], offset))])

    for one in code.accesses:
        if one.base == ("stack",):
            continue
        at, end, named = one.offset, None if one.offset is None else one.offset + one.width, False
        while at is not None and at < end:
            place = await bases.field(one.base, at, one.varying)
            if place is None:
                break
            method, field, loose = place
            whole = _split(field.type)
            if types is not None and types.struct(whole[0]) is not None and named:
                # The bytes between two members.
                at += 1
                continue
            named = True
            rows.add(entry, path_of(field, one.varying), method, one.base, one.site, one.kind,
                     **({} if one.certain and not loose else {"possible": True}),
                     **({"shares_bytes": True} if ":" in field.type else {"wide": True} if one.width > field.size
                        and not _is_text(*whole) else {}))
            at = max(at + 1, field.offset + field.size)
        if not named and one.base == ("global",) and one.offset is not None:
            # Ghidra has no data there, so nobody gave it a name or a type.
            rows.add(entry, f"0x{one.offset:x}", "direct", one.base, one.site, one.kind,
                     **({} if one.certain else {"possible": True}))
        elif not named and one.offset is not None and one.base != ("global",) and (place := _way(one.base, {})):
            rows.add(entry, await behind(place[0], one.offset), "global-alias" if len(place[0]) == 1 else "alias", one.base, one.site, one.kind,
                     **({} if one.certain and not one.varying else {"possible": True}))
        elif not named:
            unnamed += 1
    for one in code.addresses:
        if one.offset is None or one.base == ("stack",):
            continue
        callee, marks = functions.entries.get(one.callee), {}
        kind = _handed(one, callee)
        if one.use == "passed":
            marks["passed_to"] = callee["name"] if callee else "(indirect)"
        if one.base == ("global",):
            if one.offset in functions.entries:
                continue
            place = await _place_in(call, handle, one.offset)
            if place is not None:
                if _is_string(place[0]):
                    continue
                path = path_of(place[1], one.varying) if one.offset != _entry(place[0]) else (
                    place[0]["label"] + "[]" * (one.varying and bool(_split(place[0]["type"])[1])))
            elif blocks is None or not blocks.loaded_at(one.offset) or _block(blocks, one.offset).get("executable"):
                continue
            else:
                path = f"0x{one.offset:x}"
                marks.update({} if one.certain else {"possible": True})
            rows.add(entry, path, "direct", one.base, one.site, kind, **marks)
        else:
            known = await bases.of(one.base)
            if known is None or types is None or types.struct(known[1]) is None:
                place = _way(one.base, {})
                if place and kind in ("read", "write") or place and one.offset:
                    rows.add(entry, await behind(place[0], one.offset), "global-alias" if len(place[0]) == 1 else "alias",
                             one.base, one.site, kind, **({} if one.certain and not one.varying else {"possible": True}),
                             **marks)
                handed += bool(place) and kind == "addr"
                continue
            if one.offset == 0 and kind in ("addr", "escape"):
                # The pointer itself goes on, and no field of it.
                handed += kind == "addr"
                continue
            place = await bases.field(one.base, one.offset, one.varying)
            if place is None:
                continue
            path = place[1].path if one.offset else types.struct(known[1])
            rows.add(entry, re.sub(r"\[[0-9]+\]", "[]", path) if one.varying else path, known[0], one.base, one.site, kind,
                     **({} if one.certain and not place[2] else {"possible": True}), **marks)
        handed += kind == "addr"
    rows.settle()
    if handed:
        call.miss("accesses", "helper_accesses_not_included", subject=f"{handed} addresses passed to other functions",
                  address=f"0x{entry:x}", program=await call.program(handle))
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
    whole = place and _entry(place[0]) + place[1].offset == address
    size = min(length or 0, (1 << 64) - address) or (place[1].size if whole else 4)
    return Found(Field(f"0x{address:x}", 0, size, f"undefined1[{size}]", (), ()), _item_at(data, address), address)


async def _held(call, handle, address):
    """Return the names of the globals whose saved value is this address."""
    data, blocks, found = await _data(call, handle), await call.blocks(handle), await _refs(call, handle, [address])
    holders = [_item_at(data, int(one["from_address"], 16)) for one in found.get(address, ())
               if "from_function" not in one and _useful(blocks, one)] if data is not None else []
    return call.first(sorted({item["label"] for item in holders if item is not None}), 20, "held_in", f"0x{address:x}",
                      await call.program(handle))


async def _field_accesses(call, *, program_id, field=None, function=None, length=None, kind="all", cursor=None):
    require((field is None) != (function is None), "INVALID_ARGUMENTS")
    behind = field and _BEHIND.fullmatch(field)
    if length is not None and not (field and (behind or _ADDRESS.fullmatch(field))):
        # A field with a name has the size of its type. An arrow needs offsets such as 0x390.
        raise WrongArgument("field" if field and "->" in field else "length")
    label, rows, about, candidates = await call.program(program_id), _Rows(), {"program": await call.program(program_id)}, []
    ground, functions = await _ground(call, program_id), await call.functions(program_id)
    if ground is not None and not ground[0]["language"].startswith("x86:LE:64"):
        call.miss("accesses", "not_searched", subject="only x86-64 programs", program=label)
    elif ground is not None and functions is not None and function is not None:
        item, candidates = await _resolved(call, program_id, function)
        if item is not None and item.get("is_import"):
            call.miss("function", "external_library", subject=function, program=label)
        elif item is None:
            about.update({"not_found": [function]} if not candidates and not call.unknown else {})
        else:
            about["functions"] = 1
            await _function_rows(call, program_id, _entry(item), rows)
    elif ground is not None and functions is not None and behind:
        before, start = len(call.unknown), await _pointer(call, program_id, behind[1])
        if start is None:
            about.update({"not_found": [behind[1]]} if len(call.unknown) == before else {})
        else:
            hops, size = [int(one, 16) for one in behind[2].split("->")[1:]], length or 1
            about.update(path=field, size=size, address=f"{start:08x}")
            about["functions"] = await _behind_rows(call, program_id, (start, *hops[:-1]), hops[-1], size, field, rows,
                                                    length is not None)
            # Such as a pointer that a function returns, or that is kept in another struct.
            call.miss("accesses", "pointer_accesses_not_complete", program=label)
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
        if kind != "all" and shown_kind not in (kind, "rmw", "unknown"):
            left_out["other_kinds"] += 1
            continue
        user, sites = functions.entries[one["entry"]], sorted(one["sites"])
        listed.append({
            "program": label, "function": user["name"],
            **{f"function_{key}": known for key, known in call.identity(program_id, "function", user).items()},
            "path": one["path"], "kind": shown_kind, "method": one["method"],
            "sites": [f"{site:08x}" for site in sites[:SITES]], **({"site_count": len(sites)} if len(sites) > SITES else {}),
            **{key: one[key] for key in ("passed_to", "starts_at", "possible", "could_be", "could_be_total", "wide", "shares_bytes")
               if key in one}})
    about.update(kinds=dict(kinds), **_left_out(left_out))
    asked = _asked(cursor, program_id=program_id, kind=kind, **({"field": field} if function is None else
                                                               {"function": function}),
                   **({} if length is None else {"length": length}))
    shown, more = page("field_accesses", asked, listed, ROWS, call.unfinished)
    for one in shown:
        call.shortened("access_sites", len(one["sites"]), one.get("site_count", 0), f"{one['path']} in {one['function']}", label)
        if one.get("could_be"):
            call.shortened("could_be", len(one["could_be"]), one["could_be_total"], f"places such as {one['could_be'][0]}", label)
    # A stub can lead into another program, which then was looked at too.
    others = [{"program": await call.program(handle), "kinds": {}} for handle in list(call.touched) if handle != program_id]
    return {"rows": shown, "searched": [about, *others], "more": more, "candidates": candidates}


TOOLS = {
    "field_accesses": Tool(
        "Who reads and writes one field of a global struct, also through pointers and in helpers that get its address. "
        "With function in place of field: every field that this function touches. possible: the pointer can also point "
        "to the other places in could_be. kind unknown: Ghidra's C of the function names the field, so read it. starts_at: a loop, or "
        "a call such as memset, starts at this address, or so many bytes behind the pointer, and can go over the field, so check "
        "where it ends. For memory behind a saved pointer without a type, give the byte offset: "
        "g_state->0x390. The list can miss accesses through untyped pointers.",
        "field_access", {
            "program_id": HANDLE, "field": _text(
                "Path from find_field, such as g_cfg.net.peers[].port or a_type.port, an address, or 0x161c48->0x390"),
            "length": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes, if field is an address or an offset"},
            "function": _text(_ONE), "kind": {"enum": ["all", "read", "write"], "default": "all"}, "cursor": CURSOR},
        ("field", "function", "length", "kind", "cursor"),
        row(["function", "path", "kind", "method", "sites"], function=_TEXT, function_id=_TEXT, path=_TEXT,
            kind={"enum": list(_KINDS)}, method={"enum": list(_METHODS)}, sites=_TEXTS, site_count=_POSITIVE, passed_to=_TEXT,
            starts_at=_TEXT,
            possible=_FLAG, could_be=_TEXTS, could_be_total=_POSITIVE, wide=_FLAG, shares_bytes=_FLAG),
        row(["kinds"], path=_TEXT, type=_TEXT, size=_NUMBER, address=_TEXT, functions=_NUMBER, kinds=_COUNTS, left_out=_COUNTS,
            held_in=_TEXTS, not_found=_TEXTS), _CANDIDATES, _field_accesses),
}
