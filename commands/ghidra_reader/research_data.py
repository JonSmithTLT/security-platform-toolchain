"""The research tools about saved data and types: find_global, find_field, find_type, find_number and read_data.

A field has a path such as g_cfg.net.peers[].timeout_ms. It starts with a global, or with a struct type for a
struct that no global holds. [] stands for every element of an array.
"""

import re
import struct
from collections import Counter, namedtuple
from itertools import product
from math import prod

from .config import require
from .research import CANDIDATES, CURSOR, PROGRAMS, Tool, page, row
from .research_find import _asked, _ground, _left_out, _look_up, _named, _text
from .research_read import (_CANDIDATES, _COUNTS, _FLAG, _ONE, _block, _data, _entry, _item_at, _new, SHOWN)
from .research_routes import MAX_BYTES, MAX_FUNCTIONS
from .responses import _NUMBER, _POSITIVE, _TEXT, _optional
from .routes import HANDLE
from .wire import ProtocolError


ROWS = 50
TYPE_PAGE = 10000
# The most fields kept for one struct with everything inside it.
FIELDS = 20000
MATCHES = 50000
# The most values that read_data shows of one item, and the most bytes it reads for them.
VALUES = 5000
READ = 1 << 18
# The number of elements of an array that has none in its type, such as body[] at the end of a struct.
OPEN = 1 << 24
# The most bytes shown of one value without a type.
RAW = 64
_TABLES = (".eh_frame", ".gcc_except_table")
_BITS = re.compile(r"(.+):([0-9]+)")
_DIMENSIONS = re.compile(r"(?:\[[0-9]+\])+$")
_STEP = re.compile(r"([^\[\]]+)((?:\[[0-9]*\])*)")

# dims has the distance and the number of elements for each array on the way. levels has each struct around
# the field, the outermost first, with the offset of the field in it and the dims from there on.
Field = namedtuple("Field", "path offset size type dims levels")
# `item` is the global that holds the field, or None for a field of a type.
Found = namedtuple("Found", "field item address")


# Types

class Types:
    """The data types of one program."""

    def __init__(self, rows):
        self.rows, self.named, self.behind = rows, {}, {}
        for item in rows:
            self.named.setdefault(item["name"], []).append(item)
        # How many structs have one name, in any case.
        self.alike = Counter(item["name"].casefold() for item in rows if item["kind"] == "struct")
        self.sizes = {item["size"] for item in rows if item["kind"] == "struct" and "/ELF/" not in item["path"]}

    def get(self, name):
        return self.named.get(name, ())

    def is_a(self, name, kind):
        return any(item["kind"] == kind for item in self.get(name))

    def hidden(self, name):
        """True if a typedef can stand for a struct or a number with a sign and nobody says so."""
        sizes = {item["size"] for item in self.get(name) if item["kind"] == "typedef"}
        return bool(sizes) and not _KNOWN.fullmatch(name) and self.struct(name) is None

    def unclear(self, name):
        """True if a typedef can stand for a struct and nobody says for which."""
        return self.hidden(name) and any(item["size"] in self.sizes for item in self.get(name))

    def struct(self, name):
        """Return the name of the struct behind this type name, or None.

        Upstream does not say what a typedef stands for. A struct of the same size and nearly the same name is it.
        """
        if self.is_a(name, "struct"):
            return name
        if name not in self.behind:
            sizes = {item["size"] for item in self.get(name) if item["kind"] == "typedef"}
            alike = {item["name"] for item in self.rows if item["kind"] == "struct" and item["size"] in sizes
                     and _plain(item["name"]) == _plain(name)} if len(sizes) == 1 and max(sizes) > 1 else ()
            self.behind[name] = min(alike) if len(alike) == 1 else None
        return self.behind[name]


# Typedefs of plain numbers whose name says what they are.
_KNOWN = re.compile(r"_*(?:u?int(?:_fast|_least)?(?:8|16|32|64|ptr|max)_t|u_?(?:char|short|int|long)|u?quad_t|s?size_t|wchar_t"
                    r"|(?:off|off64|time|ptrdiff|pid|uid|gid|mode|dev|ino|ino64|nlink|socklen|clock|suseconds|useconds"
                    r"|blksize|blkcnt|in_addr|in_port|sa_family)_t|(?:Q?WORD|DWORD|BYTE|BOOL|[Bb]ool))")


async def _types(call, handle):
    """Return the Types of one program, or None. `unknown` then says why."""
    kept = call.cache(handle)
    if "types" not in kept:
        rows = (await call.all_rows(handle, "find_data_types", TYPE_PAGE)).value
        if rows is None:
            return None
        kept["types"] = Types(rows)
    return kept["types"]


def _split(name):
    """Return the type of one element and the numbers of elements: gs_rule[2][3] gives gs_rule and [2, 3]."""
    match = _DIMENSIONS.search(name)
    if match is None:
        return name, []
    return name[:match.start()].rstrip(), [int(count) for count in re.findall("[0-9]+", match[0])]


def _element(types, size, base, counts):
    """Return the size of one element of an array of this size, and the numbers of elements.

    An array at the end of a struct can have the size 0: struct message { int length; char body[]; }.
    """
    if 0 not in counts:
        return size // max(1, prod(counts)), counts
    known = types.get(types.struct(base) or base)
    size = known[0]["size"] if known else 8 if "*" in base else _SIZES.get(base, 1)
    return max(0, size), [count or OPEN for count in counts]


_SIZES = {name: size for size, names in (
    (2, "short ushort word sword int16_t uint16_t"), (4, "int uint dword sdword float int32_t uint32_t undefined4"),
    (8, "long ulong longlong ulonglong qword sqword double int64_t uint64_t size_t undefined8 pointer"))
    for name in names.split()}


def _is_text(base, counts):
    """True for an array of bytes, which is one value and not a list of them."""
    return len(counts) == 1 and base in ("char", "uchar", "byte", "undefined1", "undefined", "uint8_t")


def _plain(name):
    return re.sub(r"^_+|(?:_(?:t|s|st|tag|struct))+$", "", name).casefold()


async def _layout(call, handle, name):
    """Return the fields of one struct, or None. `unknown` then says why."""
    kept, label = call.cache(handle).setdefault("layouts", {}), await call.program(handle)
    if name not in kept:
        try:
            reply = await call.fresh(handle, "get_struct_layout", {"subject": name}, struct_name=name)
        except ProtocolError as exc:
            if str(exc) != "IDENTITY_MISMATCH" or call.cache(handle)["types"].alike[name.casefold()] < 2:
                raise
            kept[name] = None
        else:
            if reply.value is None:
                return None
            kept[name] = reply.value["fields"]
    # Upstream answers for the first struct that has this name in any case.
    if call.cache(handle)["types"].alike[name.casefold()] > 1:
        call.miss("fields", "ambiguous_name", subject=name, program=label)
    return kept[name]


async def _flat(call, handle, name, seen=()):
    """Return every field of a struct with the fields of the structs in it, or None if one was not read."""
    kept, cut = (call.cache(handle).setdefault(key, start) for key, start in (("flat", {}), ("cut", set())))
    if name in kept:
        if name in cut:
            call.miss("fields", "match_limit", subject=name, program=await call.program(handle))
        return kept[name]
    fields = await _layout(call, handle, name)
    if fields is None or name in seen:
        return None
    types, found = call.cache(handle)["types"], []
    for item in fields:
        base, counts = _split(item["type"])
        size, counts = _element(types, item["size"], base, counts)
        # Ghidra shows an unnamed member without a name.
        shown = item.get("name") or f"field_0x{item['offset']:x}"
        dims = tuple((size * prod(counts[at + 1:]), count) for at, count in enumerate(counts))
        found.append(Field(shown, item["offset"], item["size"], item["type"], (), ((name, item["offset"], ()),)))
        inner = types.struct(base)
        if inner is None:
            if types.unclear(base):
                call.cache(handle).setdefault("unclear", {})[base] = f"{name}.{shown}"
            continue
        if len(found) > FIELDS:
            break
        below = await _flat(call, handle, inner, (*seen, name))
        if below is None:
            return None
        if inner in cut:
            cut.add(name)
        found += [Field(f"{shown}{'[]' * len(dims)}.{one.path}", item["offset"] + one.offset, one.size, one.type,
                        dims + one.dims, ((name, item["offset"] + one.offset, dims + one.dims), *one.levels)) for one in below]
    if len(found) > FIELDS:
        cut.add(name)
    if name in cut:
        call.miss("fields", "match_limit", subject=name, program=await call.program(handle))
    kept[name] = found[:FIELDS]
    return kept[name]


async def _roots(call, handle):
    """Return the globals that hold a struct, as (item, struct, dims), or None."""
    types, data = await _types(call, handle), await _data(call, handle)
    if types is None or data is None:
        return None
    kept = call.cache(handle)
    if "roots" not in kept:
        kept["roots"], structs = [], {}
        for item in data[1]:
            base, counts = _split(item["type"])
            if base not in structs:
                structs[base] = types.struct(base)
                if structs[base] is None and types.unclear(base):
                    kept.setdefault("unclear", {})[base] = item["label"]
            if structs[base] is not None and "/ELF/" not in types.get(structs[base])[0]["path"]:
                size = item["size"] // max(1, prod(counts))
                kept["roots"].append((item, structs[base], tuple(
                    (size * prod(counts[at + 1:]), count) for at, count in enumerate(counts))))
    return kept["roots"]


def _under(item, dims, field):
    """Return a field of a struct as a field of the global that holds it."""
    return Found(field._replace(path=f"{item['label']}{'[]' * len(dims)}.{field.path}", dims=dims + field.dims), item,
                 _entry(item) + field.offset)


async def _find_path(call, handle, text):
    """Return the field, or the whole global, that a path names, or None. Steps without a number mean all elements.

    A global can have a dot in its name, so the longest name that fits is the first step.
    """
    roots, steps = await _roots(call, handle), re.split(r"\.|->", text)
    if roots is None:
        return None
    label, types, data = await call.program(handle), await _types(call, handle), await _data(call, handle)
    for cut in range(len(steps), 0, -1):
        match = _STEP.fullmatch(".".join(steps[:cut]))
        if match is None:
            continue
        name, rest = match[1], steps[cut:]
        items = [item for item in data[1] if item["label"] == name or name == f"global:{item['address']}"]
        if len(items) > 1:
            call.miss("field", "ambiguous_name", subject=name, program=label)
            return None
        item = items[0] if items else None
        base, counts = _split(item["type"]) if item else (name, [])
        inside = types.struct(base)
        if item is None and inside is None:
            continue
        size, counts = _element(types, item["size"], base, counts) if item else (0, counts)
        found = Field(name, 0, item["size"] if item else types.get(inside)[0]["size"], item["type"] if item else inside,
                      (), ())
        found = _indexed(found, counts, size, match[2])
        for step in rest:
            part = _STEP.fullmatch(step)
            fields = None if inside is None or found is None or part is None else await _layout(call, handle, inside)
            if fields is None:
                break
            one = next((one for one in fields if (one.get("name") or f"field_0x{one['offset']:x}") == part[1]), None)
            if one is None:
                call.miss("field", "lookup_failed", subject=f"{part[1]} in {inside}", program=label)
                return None
            base, counts = _split(one["type"])
            # A step without its number means every element.
            open_ = _opened(types, found)
            levels = (*((name, at + one["offset"], dims) for name, at, dims in open_.levels), (inside, one["offset"], ()))
            found = Field(f"{open_.path}.{part[1]}", open_.offset + one["offset"], one["size"], one["type"], open_.dims,
                          levels)
            size, counts = _element(types, one["size"], base, counts)
            found = _indexed(found, counts, size, part[2])
            inside = types.struct(base)
        else:
            if found is not None:
                return Found(found, item, item and _entry(item) + found.offset)
        if found is not None and types.is_a(_split(found.type)[0], "union"):
            # Upstream does not list the members of a union. They share their bytes, so take all of it.
            call.miss("union_members", "not_reported_by_bridge", subject=text[:200], program=label)
            return Found(found, item, item and _entry(item) + found.offset)
        call.miss("field", "target_not_reported", subject=text[:200], program=label)
        return None
    return None


def _opened(types, field):
    """Return a field that is an array as each of its elements."""
    base, counts = _split(field.type)
    if not counts:
        return field
    size, counts = _element(types, field.size, base, counts)
    return _indexed(field, counts, size, "[]" * len(counts))


def _indexed(field, counts, size, text):
    """Apply the indexes that a path has after a name. Return None if there are too many or one is too large."""
    indexes = re.findall(r"\[([0-9]*)\]", text)
    if len(indexes) > len(counts):
        return None
    for at, index in enumerate(indexes):
        step = size * prod(counts[at + 1:])
        if index and int(index) >= counts[at]:
            return None
        move, dims = (step * int(index), ()) if index else (0, ((step, counts[at]),))
        field = Field(f"{field.path}[{index}]", field.offset + move, step,
                      _split(field.type)[0] + "".join(f"[{count}]" for count in counts[at + 1:]), field.dims + dims,
                      tuple((name, offset + move, more + dims) for name, offset, more in field.levels))
    return field


async def _inside(call, handle, field, offset):
    """Return the innermost field at an offset in this one, with its own offset, or None if a layout was not read."""
    types = await _types(call, handle)
    while types is not None:
        base, counts = _split(field.type)
        if counts and not _is_text(base, counts):
            size = field.size // max(1, prod(counts))
            rest, text = offset - field.offset, ""
            for at in range(len(counts)):
                step = max(1, size * prod(counts[at + 1:]))
                text, rest = f"{text}[{rest // step}]", rest % step
            indexed = _indexed(field, counts, size, text)
            if indexed is None:
                break
            field = indexed
        inside = types.struct(base)
        if inside is None or _is_text(base, counts):
            break
        fields = await _layout(call, handle, inside)
        if fields is None:
            return None
        rest = offset - field.offset
        one = next((one for one in fields if one["offset"] <= rest < one["offset"] + one["size"]), None)
        if one is None:
            one = next((one for one in fields if 0 in _split(one["type"])[1] and one["offset"] <= rest), None)
            size, counts = _element(types, 0, *_split(one["type"])) if one else (0, ())
            if len(counts) != 1 or size == 0:
                break
            # Behind the struct lies its last member, an array without a number of elements.
            at = (rest - one["offset"]) // size
            field = Field(f"{field.path}.{one.get('name') or 'field_0x%x' % one['offset']}[{at}]",
                          field.offset + one["offset"] + at * size, size, _split(one["type"])[0], (), ())
            continue
        field = Field(f"{field.path}.{one.get('name') or 'field_0x%x' % one['offset']}", field.offset + one["offset"],
                      one["size"], one["type"], (), ())
    return field


async def _place_in(call, handle, address):
    """Return the item at an address and the innermost field there, or None."""
    data = await _data(call, handle)
    item = None if data is None else _item_at(data, address)
    if item is None:
        return None
    field = await _inside(call, handle, Field(item["label"], 0, item["size"], item["type"], (), ()), address - _entry(item))
    return field and (item, field)


# find_global

async def _find_global(call, *, program_ids, query="", type=None, sort="size", cursor=None):
    rows, searched, wanted = [], [], query.casefold()
    for handle in program_ids:
        label, data = await call.program(handle), await call.attempt(handle, _data)
        left_out, found = Counter(), []
        for item in () if data is None else data[1]:
            if _is_string(item):
                # find_string has them.
                left_out["strings"] += 1
            elif re.match("Elf(?:32|64)_", item["type"]) or item["block"].startswith(_TABLES):
                left_out["file_and_unwind_tables"] += 1
            elif wanted in item["label"].casefold() and type in (None, item["type"], _split(item["type"])[0]):
                found.append({"program": label, **call.identity(handle, "global", item), "name": item["label"],
                              "type": item["type"], "size": item["size"], "block": item["block"],
                              **({} if not item["type"].startswith("undefined") else {"typed": False})})
        call.miss("globals", "undefined_addresses_not_listed", program=label)
        searched.append({"program": label, "globals": len(data[1]) if data else 0, "matches": len(found),
                         **_left_out(left_out)})
        # The list of a program is in the order of its addresses.
        rows += found
    if sort != "address":
        rows.sort(key=lambda item: -item["size"] if sort == "size" else item["name"].casefold())
    asked = _asked(cursor, program_ids=program_ids, query=query, sort=sort, **({} if type is None else {"type": type}))
    shown, more = page("find_global", asked, rows, ROWS, call.unfinished)
    return {"rows": shown, "searched": searched, "more": more}


def _is_string(item):
    """True for a text that Ghidra found. A type of the program can have string in its name, and std::string is one."""
    return _STRING.fullmatch(item["type"]) is not None and not item["block"].startswith((".bss", ".tbss"))


_STRING = re.compile(r"string(?:-utf\w+)?|(?:Terminated|Pascal)(?:C?String|Unicode)\w*|unicode(?:32)?")


# find_field

async def _find_field(call, *, program_ids, query, cursor=None):
    rows, searched = [], []
    wanted = re.sub(r"\[[0-9]*\]", "", query.replace("->", ".")).casefold()
    for handle in program_ids:
        label = await call.program(handle)
        about = await call.attempt(handle, _fields_like, wanted)
        found, count, method = about or ([], 0, None)
        searched.append({"program": label, "structs": count, "matches": len(found)})
        for one in found:
            field = one.field
            rows.append({"program": label, "path": field.path, "offset": field.offset, "size": field.size,
                         "type": field.type, "struct": field.levels[-1][0], "struct_offset": field.levels[-1][1],
                         **({"address": f"{one.address:08x}"} if one.item else {}),
                         **({"elements": prod(count for _, count in field.dims)} if field.dims and all(
                             0 < count < OPEN for _, count in field.dims) else {}),
                         **({"method": method} if method else {})})
    asked = _asked(cursor, program_ids=program_ids, query=query)
    shown, more = page("find_field", asked, rows, ROWS, call.unfinished)
    return {"rows": shown, "searched": searched, "more": more}


async def _fields_like(call, handle, wanted):
    """Return the fields whose path ends with the text, or else those with a name that holds it."""
    label, roots = await call.program(handle), await _roots(call, handle)
    if roots is None:
        return None
    types, everything, held = await _types(call, handle), [], set()
    for item, name, dims in roots:
        fields = await _flat(call, handle, name)
        if fields is None:
            if call.unfinished:
                break
            continue
        held |= {name} | {level[0] for field in fields for level in field.levels}
        everything += [_under(item, dims, field) for field in fields]
    others = [name for name, rows in types.named.items() if name not in held and any(
        one["kind"] == "struct" and "/ELF/" not in one["path"] for one in rows)]
    for name in others:
        if call.unfinished:
            break
        if (fields := await _flat(call, handle, name)) is not None:
            # The structs in it are listed by their own name, but a path can start further out.
            everything += [Found(field._replace(path=f"{name}.{field.path}"), None, None) for field in fields
                           if len(field.levels) == 1 or "." in wanted]
    paths = [(re.sub(r"\[\]", "", one.field.path).casefold(), one) for one in everything]
    found, method = [one for path, one in paths if path == wanted or path.endswith("." + wanted)], None
    first, _, rest = wanted.partition(".")
    if rest and not found:
        # A path can also start with a type that a global has.
        for name in sorted(one for one in held if one.casefold() == first):
            found += [Found(field._replace(path=f"{name}.{field.path}"), None, None)
                      for field in await _flat(call, handle, name) or ()
                      if re.sub(r"\[\]", "", field.path).casefold() == rest]
    if not found:
        found = [one for path, one in paths if wanted.rpartition(".")[2] in path.rpartition(".")[2]
                 and wanted.rpartition(".")[0] in path]
        method = "contains"
    if unclear := call.cache(handle).get("unclear"):
        name, place = min(unclear.items())
        call.miss("typedef", "target_not_reported", program=label,
                  subject=f"{len(unclear)} typedefs that can be structs, such as {name} of {place}")
    if any(one["kind"] == "union" for one in types.rows):
        call.miss("union_members", "not_reported_by_bridge", program=label)
    return found, len(held) + len(others), method


# find_type

async def _find_type(call, *, program_ids, query=None, value=None, cursor=None):
    require(query is not None or value is not None, "INVALID_ARGUMENTS")
    number, rows, searched = None if value is None else int(value, 0), [], []
    for handle in program_ids:
        label = await call.program(handle)
        found, about = await call.attempt(handle, _types_like, query, number) or ([], {"types": 0, "enums": 0})
        searched.append({"program": label, **about})
        rows += [{"program": label, **item} for item in found]
    asked = _asked(cursor, program_ids=program_ids, **({} if query is None else {"query": query}),
                   **({} if value is None else {"value": value}))
    shown, more = page("find_type", asked, rows, ROWS, call.unfinished)
    for item in shown:
        for fact in ("members", "globals"):
            call.shortened(fact, len(item.get(fact, ())), item.get(f"{fact[:-1]}_total", 0), item["name"], item["program"])
    return {"rows": shown, "searched": searched, "more": more}


async def _enum(call, handle, item):
    """Return the members of one enum, or None. Two enums with one name but other paths are told apart."""
    kept, label = call.cache(handle).setdefault("enums", {}), await call.program(handle)
    if item["name"] not in kept:
        reply = await call.fresh(handle, "get_enum_values", {"subject": item["name"]}, enum_name=item["name"])
        if reply.value is None:
            return None
        path = item["path"]
        same = [one for one in call.cache(handle)["types"].rows if one["name"].casefold() == item["name"].casefold()]
        if len(same) > 1:
            size = await call.fresh(handle, "get_type_size", {"subject": item["name"]}, type_name=item["name"])
            if size.value is None and call.unfinished:
                return None
            path = None if size.value is None else size.value["path"]
        kept[item["name"]] = path, reply.value["values"]
    path, members = kept[item["name"]]
    if path != item["path"]:
        call.miss("values", "ambiguous_name", subject=item["path"], program=label)
        return None
    return members


def _member(item, member):
    size = max(1, item["size"])
    return {"name": member["name"], "value": member["value"], "hex": f"0x{member['value'] & (1 << 8 * size) - 1:x}"}


async def _types_like(call, handle, query, number):
    types = await _types(call, handle)
    if types is None:
        return None
    enums = [item for item in types.rows if item["kind"] == "enum"]
    wanted, found, left_out = None if query is None else query.casefold(), [], Counter()
    named = [] if wanted is None else [item for item in types.rows if item["name"].casefold() == wanted]
    if number is not None:
        # Only an enum gives a name to a number.
        named = [item for item in named if item["kind"] == "enum"]
    exact = bool(named)
    if wanted is not None and not named and number is None:
        named = [item for item in types.rows if wanted in item["name"].casefold()
                 and item["kind"] in ("struct", "union", "enum", "typedef")]
    # The list of the data can take minutes in a large program.
    data = await _data(call, handle) if any(item["kind"] in ("struct", "union", "typedef") for item in named) else None
    for item in named:
        shown = {"name": item["name"], "kind": item["kind"], "size": item["size"], **call.identity(handle, "data_type", item)}
        if item["kind"] == "enum":
            members = await _enum(call, handle, item) or []
            if number is not None:
                members = _with_value(item, members, number)
            shown.update(members=[_member(item, one) for one in members[:200]], member_total=len(members))
        elif item["kind"] == "typedef":
            base = types.struct(item["name"])
            shown.update({"struct": base} if base else {})
            if base is None:
                call.miss("typedef", "target_not_reported", subject=item["name"], program=await call.program(handle))
        if data is not None and item["kind"] in ("struct", "union", "typedef"):
            users = [one["label"] for one in data[1] if _split(one["type"])[0] == item["name"]]
            shown.update({"globals": users[:20], "global_total": len(users)} if users else {})
        found.append(shown)
    if not exact:
        for item in enums:
            if any(item is one for one in named):
                continue
            if "/ELF/" in item["path"]:
                left_out["file_format_enums"] += 1
                continue
            members = await _enum(call, handle, item) or []
            if call.unfinished:
                break
            if number is not None:
                members = [one for one in members if _same(item, one["value"], number)]
            if wanted is not None:
                members = [one for one in members if wanted in one["name"].casefold()]
            if members:
                found.append({"name": item["name"], "kind": "enum", "size": item["size"],
                              **call.identity(handle, "data_type", item),
                              "members": [_member(item, one) for one in members[:20]], "member_total": len(members)})
    return found, {"types": len(types.rows), "enums": len(enums), **_left_out(left_out)}


def _same(item, value, number):
    mask = (1 << 8 * max(1, item["size"])) - 1
    return value & mask == number & mask and -(mask + 1) // 2 <= number <= mask


def _with_value(item, members, number):
    """Return the members of this value, or the flags that together make it."""
    exact = [one for one in members if _same(item, one["value"], number)]
    if exact or number <= 0:
        return exact
    flags = [one for one in members if one["value"] > 0 and one["value"] & number == one["value"]
             and one["value"].bit_count() == 1]
    return flags if sum(one["value"] for one in flags) == number else []


# find_number

_TOKEN = re.compile(r"(\*)?(-|\+ -|\+ |- )?\b0x([0-9a-f]+)\b(\])?")
_WIDTHS = {**{name: 8 for one in "abcd" for name in (one + "l", one + "h")}, **{f"r{number}b": 8 for number in range(8, 16)},
           **{f"{one}x": 16 for one in "abcd"}, **{f"r{number}w": 16 for number in range(8, 16)},
           **{name: 16 for name in ("si", "di", "bp", "sp")}, **{name: 8 for name in ("sil", "dil", "bpl", "spl")}}


_HOW = ("immediate", "displacement", "address")
_ENCODINGS = ("value", "negated", "swapped_16", "swapped_32")


def _forms(number):
    """Return the texts to search for in instructions, each with what it mostly means."""
    size, texts = abs(number), {}
    texts[f"0x{size:x}"] = "value" if number >= 0 else "negated"
    for bits in (8, 16, 32):
        if 0 < size <= 1 << bits - 1:
            # Those of 64 bits end like those of 32 bits.
            texts[f"{'0x' if bits < 32 else ''}{(1 << bits) - size:x}"] = "negated" if number > 0 else "value"
    if 1 << 31 < size <= 1 << 63:
        texts[f"{(1 << 64) - size:x}"] = "negated" if number > 0 else "value"
    for bits in (8, 16, 32, 64):
        if 1 << bits - 1 <= number < 1 << bits:
            # Ghidra shows such a number with a sign.
            texts.setdefault(f"-0x{(1 << bits) - number:x}", "value")
    for bits, kind in ((16, "swapped_16"), (32, "swapped_32")):
        if (swapped := _swapped(number, bits)) is not None:
            texts.setdefault(f"0x{swapped:x}", kind)
            if swapped >> bits - 1:
                texts.setdefault(f"-0x{(1 << bits) - swapped:x}", kind)
    return texts


def _swapped(number, bits):
    """Return the number with its bytes in the other order, or None if that is nothing else."""
    if not 0 < number < 1 << bits:
        return None
    swapped = int.from_bytes(number.to_bytes(bits // 8, "big"), "little")
    return None if swapped == number else swapped


def _uses(operands, number):
    """Return how the operands hold the number and in which form, or None.

    How is immediate, displacement or address. If they hold it twice, the number itself goes before another form of it.
    """
    found = []
    goal = operands.split(",")[0]
    width = 8 if goal.startswith("byte ptr") else 16 if goal.startswith("word ptr") else _WIDTHS.get(goal.strip(), 32)
    for scale, sign, digits, end in _TOKEN.findall(operands):
        if scale:
            continue
        size, minus = int(digits, 16), "-" in sign
        use = "immediate" if not end else "displacement" if sign.strip() else "address"
        shown = -size if minus else size
        # A short negative number only fills a short operand.
        widths = (width,) if width < 32 else (32, 64)
        if shown == number or use == "immediate" and any(
                shown == number + sign_ * (1 << bits) for bits in widths for sign_ in (1, -1)
                if (number < 0) == (sign_ > 0) and (sign_ > 0 or number >> bits - 1 == 1)):
            found.append((use, "value"))
        elif shown == -number or number > 0 and any(size == (1 << bits) - number for bits in widths
                                                  if number <= 1 << bits - 1) and not minus:
            found.append((use, "negated"))
        else:
            found += [(use, f"swapped_{bits}") for bits in (16, 32)
                      if (swapped := _swapped(number, bits)) is not None and (
                          shown == swapped or shown == swapped - (1 << bits) and use == "immediate" and swapped >> bits - 1
                          and (width == bits or width > bits == 32))]
    return min(found, key=lambda one: (_ENCODINGS.index(one[1]), _HOW.index(one[0])), default=None)


async def _find_number(call, *, program_id, value, function=None, scope="all", cursor=None):
    label, number, rows = await call.program(program_id), int(value, 0), []
    require(-(1 << 63) <= number < 1 << 64, "INVALID_ARGUMENTS")
    kept, entry, candidates = call.cache(program_id).setdefault("numbers", {}), None, []
    searched, seen = {"program": label, "forms": []}, set()
    if function is not None:
        item, others = await call.resolve(program_id, function)
        candidates = [{"program": label, **call.identity(program_id, "function", one), "name": one["name"]}
                      for one in call.first([one for one in others if "address_space" not in one], CANDIDATES, "candidates",
                                            function, label)]
        entry = item and _entry(item)
    for text, form in _forms(number).items() if scope != "data" and (function is None or entry is not None) else ():
        key = text, entry
        if key not in kept:
            reply = await call.fresh(program_id, "search_instructions", {"subject": text}, operand_pattern=text,
                                     limit=MATCHES, **({} if entry is None else {"function": f"0x{entry:x}"}))
            if reply.value is None:
                continue
            kept[key] = [(_entry(one), f"{one['mnemonic']} {one['operands']}", *use) for one in reply.value["matches"]
                         if "address_space" not in one and (use := _uses(one["operands"].lower(), number))], reply.unknown
        found, gaps = kept[key]
        call.unknown += [gap for gap in gaps if gap not in call.unknown]
        searched["forms"].append(form)
        rows += [{"program": label, "address": f"{at:08x}", "kind": use, "encoding": encoding, "instruction": line}
                 for at, line, use, encoding in found if at not in seen]
        seen |= {at for at, *_ in found}
    if scope != "code" and function is None:
        tries = [(number, 4 if -(1 << 31) <= number < 1 << 32 else 8, "value"), (_swapped(number, 32), 4, "swapped_32")]
        if -(1 << 15) <= number < 1 << 16:
            if scope == "data":
                tries += [(number, 2, "value"), (_swapped(number, 16), 2, "swapped_16")]
            else:
                # Two bytes are found by chance too often to list them unasked.
                call.miss("data", "not_searched", subject="values of 2 bytes, use scope data", program=label)
        if -128 <= number < 256:
            call.miss("data", "not_searched", subject="values of 1 byte", program=label)
        loose, places = 0, set()
        for wanted, width, encoding in tries:
            found, others = ((), 0) if wanted is None else await _in_data(call, program_id, wanted, width)
            loose += others
            searched["forms"] += [encoding] if wanted is not None else []
            rows += [{"program": label, "address": f"{at:08x}", "kind": "data", "encoding": encoding}
                     for at in found if at not in places]
            places |= set(found)
        if loose:
            call.miss("data", "not_searched", program=label,
                      subject=f"{loose} matches at addresses that are not a multiple of the size, as in a packed struct")
    searched.update(forms=list(dict.fromkeys(searched["forms"])), kinds=dict(Counter(one["kind"] for one in rows)))
    functions = await call.functions(program_id)
    places = [f"0x{int(one['address'], 16):x}" for one in rows if "instruction" in one]

    async def add(shown):
        at = int(shown["address"], 16)
        if "instruction" in shown and functions is not None:
            asked = places.index(f"0x{at:x}")
            user = (await _look_up(call, program_id, places[asked:asked + MAX_FUNCTIONS], True))[places[asked]]
            user = functions.entries.get(_entry(user), "lookup_failed") if type(user) is dict else user
            if type(user) is str and user != "no_function_at_address":
                # Without a word there is no function, such as in a stub of the linker.
                call.miss("function", user, address=places[asked], program=label)
            if type(user) is dict:
                shown.update(function=user["name"], **{f"function_{key}": known for key, known in
                                                       call.identity(program_id, "function", user).items()})
        elif "instruction" not in shown and (inside := await _place_in(call, program_id, at)):
            shown["path"] = inside[1].path
        return shown

    asked = _asked(cursor, program_id=program_id, value=value, scope=scope,
                   **({} if function is None else {"function": function}))
    shown, more = await call.finish("find_number", asked, rows, ROWS, add)
    return {"rows": shown, "searched": [searched], "more": more, "candidates": candidates}


async def _in_data(call, handle, number, width):
    """Search the loaded data for the value in `width` bytes. Return its addresses, and how many more do not fit.

    A short number is at an odd address mostly by chance, so those are only counted.
    """
    kept, blocks = call.cache(handle).setdefault("data_numbers", {}), await call.blocks(handle)
    key, ground = (number, width), await _ground(call, handle)
    if ground is None or blocks is None:
        return [], 0
    if key not in kept:
        saved = (number & (1 << 8 * width) - 1).to_bytes(width, ground[0]["endian"])
        reply = await _new(call, handle, "search_byte_patterns", "data", None, pattern=saved.hex())
        if reply.value is None:
            return [], 0
        found = [_entry(item) for item in reply.value["matches"] if blocks.holds(item)
                 and not _block(blocks, _entry(item)).get("executable")
                 and not _block(blocks, _entry(item))["name"].startswith((".eh_frame", ".gcc_except", ".rela", ".dyn",
                                                                          ".gnu", ".hash"))]
        rare = sum(byte not in (0, 255) for byte in saved) > 2
        fits = [at for at in found if rare or at % width == 0]
        kept[key] = fits, len(found) - len(fits), reply.unknown
    fits, others, gaps = kept[key]
    call.unknown += [gap for gap in gaps if gap not in call.unknown]
    return fits, others


# read_data

_SIGNED = re.compile(r"_*(?:s(?:igned)?\s*)?(?:char|short|int|long|longlong|sbyte|sword|sdword|sqword|int[0-9]+(?:_t)?"
                     r"|int(?:_fast|_least)(?:8|16|32|64)_t|(?:intptr|intmax|quad|wchar|ssize|off|off64|time|ptrdiff|pid|clock"
                     r"|suseconds|blksize|blkcnt)_t|s(?:8|16|32|64)|BOOL)")
_REAL = {("float", 4): "f", ("double", 8): "d", ("float4", 4): "f", ("float8", 8): "d"}


def _number(name, data, order):
    """Return one saved number as text: a signed one as it is, others with their hexadecimal form."""
    if (name, len(data)) in _REAL:
        return repr(struct.unpack((">" if order == "big" else "<") + _REAL[name, len(data)], data)[0])
    if name in ("bool", "_Bool") and data in (b"\0", b"\1"):
        return "true" if data[0] else "false"
    # Ghidra can call every int wchar_t. One of 2 bytes, as on Windows, has no sign.
    signed = _SIGNED.fullmatch(name) is not None and (name, len(data)) != ("wchar_t", 2)
    value = int.from_bytes(data, order, signed=signed)
    return str(value) if abs(value) < 10 else f"{value} (0x{value & (1 << 8 * len(data)) - 1:x})"


async def _bytes(call, handle, start, length, ahead=False):
    """Return the saved bytes from here on, as many as there are, or None. With `ahead` they are for a row of the page."""
    kept, found, length = call.cache(handle).setdefault("bytes", {}), b"", min(length, (1 << 64) - start)
    while len(found) < length:
        at, size = start + len(found), min(MAX_BYTES, length - len(found))
        if (at, size) not in kept:
            given = {"address": f"0x{at:x}", "length": size}
            reply = await (call.read(handle, "read_memory", **given) if ahead else
                           _new(call, handle, "read_memory", "data", f"0x{at:x}", **given))
            if reply.value is None:
                return found or None
            kept[at, size] = reply.value
        found += kept[at, size]
        if len(kept[at, size]) < size:
            break
    return found


async def _values(call, handle, field, start, data, order, rows, bit=None):
    """Add one row for each value of a field: its path, offset, type and what is saved there.

    `bit` is where a bit field starts, counted from the first byte of `field`.
    """
    types, (base, counts) = await _types(call, handle), _split(field.type)
    if types is None or len(rows) >= VALUES:
        return
    if counts and not _is_text(base, counts):
        if 0 in counts:
            # The type does not say how many elements there are.
            call.miss("data", "layout_incomplete", subject=f"the number of elements of {field.path}",
                      program=await call.program(handle))
            return
        step = field.size // counts[0]
        rest = base + "".join(f"[{count}]" for count in counts[1:])
        for at in range(counts[0]):
            if len(rows) >= VALUES:
                break
            before = len(rows)
            await _values(call, handle, Field(f"{field.path}[{at}]", field.offset + at * step, step, rest, (), ()), start,
                          data, order, rows)
            if len(rows) == before:
                # One element without a value, such as an open array, means that no other has one.
                break
        return
    inside = None if counts else types.struct(base)
    fields = None if inside is None else await _layout(call, handle, inside)
    if fields:
        end = 0
        if _loose(fields, field.size):
            call.miss("bit_offset", "not_reported_by_bridge", program=await call.program(handle),
                      subject=f"{inside}: an unnamed or missing bit field moves those after it")
        for one in fields:
            # The reply gives the first byte of a bit field and not its first bit. The next one follows at once,
            # unless that is another byte.
            bits, first = _BITS.fullmatch(one["type"]), max(end, 8 * one["offset"])
            end = first + int(bits[2]) if bits else 8 * (one["offset"] + one["size"])
            await _values(call, handle, Field(f"{field.path}.{one.get('name') or 'field_0x%x' % one['offset']}",
                                              field.offset + one["offset"], one["size"], one["type"], (), ()),
                          start, data, order, rows, first - 8 * one["offset"] if bits else None)
        return
    raw = data[field.offset - start:field.offset - start + field.size]
    shown = {"path": field.path, "offset": field.offset, "type": field.type}
    if len(raw) == field.size:
        bits = _BITS.fullmatch(base)
        if counts:
            text, _, rest = raw.partition(b"\0")
            printable = all(32 <= byte < 127 or byte in b"\t\r\n" for byte in text)
            is_text = printable and not rest.strip(b"\0")
            shown["value"] = repr(text[:SHOWN].decode("ascii"))[1:-1] if is_text else raw[:RAW].hex()
            if len(text if is_text else raw) > (SHOWN if is_text else RAW):
                shown["length"] = len(text if is_text else raw)
        elif bits:
            width = int(bits[2])
            if order == "little" and bit is not None and bit < 8 and bit + width <= 8 * len(raw):
                number = int.from_bytes(raw, order) >> bit & (1 << width) - 1
                if width and _SIGNED.fullmatch(bits[1]) and number >> width - 1:
                    number -= 1 << width
                shown.update(value=str(number), bitfield=True)
            else:
                shown.update(value=f"0x{raw.hex()}", bitfield=True)
                call.miss("bit_offset", "not_reported_by_bridge", subject=field.path, program=await call.program(handle))
        elif types.is_a(base, "enum"):
            item = next(item for item in types.get(base) if item["kind"] == "enum")
            number = int.from_bytes(raw, order)
            members = await _enum(call, handle, item) or []
            if any(one["value"] < 0 for one in members):
                number = int.from_bytes(raw, order, signed=True)
            names = _with_value(item, members, number)
            # Flags make the value together. Several names of one value are only other names.
            mark = ", " if names and _same(item, names[0]["value"], number) else " | "
            shown["value"] = f"{number}" + (f" ({mark.join(one['name'] for one in names)})" if names else "")
        elif types.is_a(base, "union") or field.size not in (1, 2, 4, 8):
            shown.update(value=raw[:RAW].hex(), **({"length": len(raw)} if len(raw) > RAW else {}))
        elif "*" in base or base == "pointer" or field.size == 8 and base not in ("double", "float8") and _aims(
                call, handle, int.from_bytes(raw, order)):
            shown["pointer"] = int.from_bytes(raw, order)
            shown["value"] = f"0x{shown['pointer']:x}" if shown["pointer"] else "0"
        else:
            shown["value"] = _number(base, raw, order)
        if not counts and not bits and "*" not in base and "pointer" not in shown and types.hidden(base) and (
                types.unclear(base) or field.size not in (1, 2, 4, 8) or raw[-1 if order == "little" else 0] > (0 if field.size > 2 else 0x7F)):
            # It can be a struct, a negative number or a fraction.
            gap = {"fact": "typedef", "reason": "target_not_reported", "subject": base, "program": await call.program(handle)}
            if gap not in call.unknown:
                call.unknown.append(gap)
    rows.append(shown)


def _loose(fields, size):
    """True if the bit fields of a struct leave bits free, so that one of them can be at another place."""
    end = 0
    for one in [*fields, {"type": "", "offset": size}]:
        bits, first = _BITS.fullmatch(one["type"]), 8 * one["offset"]
        if end and (not bits or first > end) and end < first:
            return True
        end = max(end, first) + int(bits[2]) if bits else 0
    return False


def _aims(call, handle, value):
    """True if an 8-byte value is the start of a function, such as in a table with a typedef for its type."""
    functions = call.cache(handle).get("functions")
    return functions is not None and value in functions.entries


async def _read_data(call, *, program_id, target, length=None, cursor=None):
    label, rows, about = await call.program(program_id), [], {}
    blocks, functions = await call.blocks(program_id), await call.functions(program_id)
    data, start, field = await _data(call, program_id), None, None
    match = re.fullmatch(r"(?:(?:global|string):|0x)([0-9a-fA-F]{1,16})", target)
    if match and data is not None and blocks is not None:
        start = int(match[1], 16)
        inside = await _place_in(call, program_id, start) if length is None else None
        if inside is not None:
            item, field = inside
            if start == _entry(item):
                # The whole item, and not only its first field.
                field = Field(item["label"], 0, item["size"], item["type"], (), ())
            start = _entry(item) + field.offset
        else:
            length = length or 64
            # No address is behind the last one.
            size = min(length, (1 << 64) - start)
            field = Field(f"0x{start:x}", 0, size, f"undefined1[{size}]", (), ())
    elif data is not None and blocks is not None:
        found = await _find_path(call, program_id, target)
        if found is not None and found.item is None:
            call.miss("data", "not_read", subject=f"{target} is a type and not a global", program=label)
        elif found is not None:
            start, field = found.address, found.field
        elif not call.unknown:
            about["not_found"] = [target]
    if field is not None:
        block = _block(blocks, start)
        # A path with [] means every element.
        open_ = [(step, 1 if count == OPEN else count) for step, count in field.dims]
        if any(count == OPEN for _, count in field.dims):
            call.miss("data", "layout_incomplete", subject=f"the number of elements of {field.path}", program=label)
        span = field.size + sum(step * (count - 1) for step, count in open_)
        about.update(address=f"{start:08x}", size=span, type=field.type, block=block.get("name", "?"))
        if not block:
            call.miss("data", "outside_program", address=f"0x{start:x}", program=label)
        elif not block.get("initialized") or block["name"].startswith((".bss", ".tbss")):
            # Upstream gives zeros for one such block and an error for another.
            call.miss("data", "uninitialized", address=f"0x{start:x}", program=label)
        else:
            ground = await _ground(call, program_id)
            if ground is not None:
                saved = await _bytes(call, program_id, start, min(span, READ))
                if saved is not None and len(saved) < span:
                    call.miss("data", "match_limit" if len(saved) == READ else "not_read", address=f"0x{start + len(saved):x}",
                              program=label)
                for indexes in product(*(range(count) for _, count in open_)) if saved or not span else ():
                    if len(rows) >= VALUES:
                        break
                    at, path = sum(index * step for index, (step, _) in zip(indexes, open_)), field.path
                    for index in indexes:
                        path = path.replace("[]", f"[{index}]", 1)
                    before = len(rows)
                    await _values(call, program_id, field._replace(path=path, offset=at), 0, saved or b"",
                                  ground[0]["endian"], rows)
                    if len(rows) == before:
                        break
                    if length is not None and match and saved and len(rows) == before + 1:
                        # These bytes were asked for, so show all of them. A text such as "beef" looks like bytes.
                        shown = rows[before].pop("value", "")
                        rows[before].pop("length", None)
                        is_text = shown and (not saved.hex().startswith(shown) or saved.startswith(shown.encode()))
                        rows[before].update({"value": saved.hex()} | ({"text": shown} if is_text else {}))
                if saved:
                    if len(rows) >= VALUES:
                        call.miss("data", "match_limit", subject=f"more than {VALUES} values", program=label)
    rows = [{"program": label, **one} for one in rows]

    async def add(shown):
        pointer = shown.pop("pointer", 0)
        return {**shown, **(await _aim(call, program_id, pointer, functions, data) if pointer and functions else {})}

    if length is not None and not match:
        call.miss("length", "not_read", subject="length works only with an address", program=label)
    asked = _asked(cursor, program_id=program_id, target=target, **({} if length is None else {"length": length}))
    shown, more = await call.finish("read_data", asked, rows, 200, add)
    for item in shown:
        # finish() returns the rows as they are if there was no time for the first one.
        item.pop("pointer", None)
    return {"rows": shown, "searched": [{"program": label, **about}], "more": more}


async def _aim(call, handle, value, functions, data):
    """Return what a saved pointer points to."""
    if value in functions.entries:
        return {"to": _named(call, handle, functions.entries[value])}
    if value in functions.placeholders:
        return {"to": {"name": functions.placeholders[value], "is_import": True}}
    item = _item_at(data, value)
    if item is None:
        return {}
    if _is_string(item):
        saved = await _bytes(call, handle, value, min(120, _entry(item) + item["size"] - value), True)
        return {"to": {**call.identity(handle, "string", item), "text": (saved or b"").split(b"\0")[0].decode("latin-1")}}
    return {"to": {**call.identity(handle, "global", item), "name": item["label"],
                   **({"offset": value - _entry(item)} if value > _entry(item) else {})}}


_PROGRAM_LIST = {"type": "array", "items": HANDLE, "minItems": 1, "maxItems": PROGRAMS, "uniqueItems": True}
_VALUE = {"type": "string", "pattern": "^-?(0x[0-9a-fA-F]{1,16}|(0|[1-9][0-9]{0,19}))$"}
TOOLS = {
    "find_global": Tool(
        "Find global variables and tables by name or type, the largest first. An empty query lists all.",
        "global", {
            "program_ids": _PROGRAM_LIST, "query": _text("Part of the name, in any case"),
            "type": _text("Exact type name, also of the elements of an array"),
            "sort": {"enum": ["size", "name", "address"], "default": "size"}, "cursor": CURSOR},
        ("query", "type", "sort", "cursor"),
        row(["name", "type", "size", "block"], id=_TEXT, name=_TEXT, type=_TEXT, size=_POSITIVE, block=_TEXT,
            typed={"const": False}),
        row(["globals", "matches"], globals=_NUMBER, matches=_NUMBER, left_out=_COUNTS), {}, _find_global),
    "find_field": Tool(
        "Find a struct field by its name or the end of its path, such as timeout_ms or backup.timeout_ms. Gives the "
        "whole path from each global that holds it, for field_accesses and read_data.",
        "field", {"program_ids": _PROGRAM_LIST, "query": {**_text("Field name or path"), "minLength": 1}, "cursor": CURSOR},
        ("cursor",),
        row(["path", "offset", "size", "type", "struct", "struct_offset"], path=_TEXT, offset=_NUMBER, size=_NUMBER, type=_TEXT,
            struct=_TEXT, struct_offset=_NUMBER, address=_TEXT, elements=_POSITIVE, method={"const": "contains"}),
        row(["structs", "matches"], structs=_NUMBER, matches=_NUMBER), {}, _find_field),
    "find_type": Tool(
        "Look up a type, an enum member or a number. value 7 lists the enum members that are 7. query with value "
        "names that value in one enum, flags too. A match by value alone is only a candidate.",
        "type", {"program_ids": _PROGRAM_LIST, "query": {**_text("Type or enum member name"), "minLength": 1}, "value": _VALUE,
                 "cursor": CURSOR}, ("query", "value", "cursor"),
        row(["name", "kind", "size"], id=_TEXT, name=_TEXT, kind=_TEXT, size={"type": "integer"}, struct=_TEXT,
            member_total=_NUMBER, globals={"type": "array", "items": _TEXT}, global_total=_POSITIVE,
            members={"type": "array", "items": _optional(["name", "value", "hex"], name=_TEXT, value={"type": "integer"},
                                                         hex=_TEXT)}),
        row(["types", "enums"], types=_NUMBER, enums=_NUMBER, left_out=_COUNTS), {}, _find_type),
    "find_number": Tool(
        "Find where a number is used in instructions and saved data, such as an error code, a size or a port. Also "
        "searches the negated and the byte-swapped form.",
        "number", {"program_id": HANDLE, "value": _VALUE, "function": _text("Only here. " + _ONE),
                   "scope": {"enum": ["all", "code", "data"], "default": "all"}, "cursor": CURSOR},
        ("function", "scope", "cursor"),
        row(["address", "kind", "encoding"], address=_TEXT, instruction=_TEXT, function=_TEXT, function_id=_TEXT, path=_TEXT,
            kind={"enum": [*_HOW, "data"]}, encoding={"enum": list(_ENCODINGS)}),
        row([], forms={"type": "array", "items": _TEXT}, kinds=_COUNTS), _CANDIDATES, _find_number),
    "read_data": Tool(
        "Read the saved value of a global, a field, a table or an address, by its type. A pointer shows what it "
        "points to. These are the values in the file, not at run time.",
        "data", {"program_id": HANDLE, "target": _text("Path such as g_cfg.net.mtu or table[3], an id or 0x address"),
                 "length": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Raw bytes from an address"},
                 "cursor": CURSOR}, ("length", "cursor"),
        row(["path", "offset", "type"], path=_TEXT, offset=_NUMBER, type=_TEXT, value={"type": "string"},
            text={"type": "string"}, length=_POSITIVE, bitfield=_FLAG,
            to=_optional([], id=_TEXT, name=_TEXT, text={"type": "string"}, offset=_POSITIVE, is_import=_FLAG)),
        row([], address=_TEXT, size=_NUMBER, type=_TEXT, block=_TEXT, not_found={"type": "array", "items": _TEXT}), {},
        _read_data),
}
