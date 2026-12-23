"""List the uses of the structs that a global points to, such as daemon->port.

Many programs keep their state in allocated memory and only a pointer to it in a global. That memory
has no address in the export, so the rows of global_access can't name it. A row here names it by the
global that holds the pointer, or by the field that does, as in config->servers->port. Pointers are
followed from function to function. It reads only the records of the export.
"""

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace

from .global_access import LIBRARY, Flow, Join, field_path, number

FORMAT = "spt.ghidra-pointer-access/1-draft"
PATH = "derived/pointer_access-00001.jsonl"
# How many pointers in a row are followed, as in config->servers->address->port.
MAX_DEPTH = 3
# A value that can be more structs than this is cut, and its rows have `others`.
MAX_TARGETS = 64
# A pointer that goes through memory byte by byte from more offsets than this can be anywhere in it.
MAX_PLACES = 4
# The most fields of one instruction or copy that get their own row.
MAX_WIDTH = 1 << 40
MAX_FIELDS = 64
# The types whose elements get a number: text, and bytes.
_SCALARS = {name: 1 for name in ("char", "uchar", "schar", "byte", "sbyte", "void", "undefined", "undefined1",
                                 "int8_t", "uint8_t", "bool")}
_LOOP = "A loop starts here. It can go on to every field after this one."
_ARRAY = re.compile(r"^(.*?)((?:\[\d+\])+)$")


@dataclass(frozen=True, order=True)
class _Struct:
    """What a pointer points to: each step is a pointer, by its place in the global or in the struct before it."""

    start: int
    way: tuple[tuple[int, tuple], ...]


@dataclass(frozen=True, order=True)
class _Value:
    """A place in such a struct."""

    struct: _Struct
    offset: int
    steps: tuple = ()


@dataclass
class _Found:
    """What an expression can be. `others` is true if it can also be something that is not in `values`."""

    values: set = field(default_factory=set)
    others: bool = False


class _Behind:
    """The structs behind global pointers that each parameter and each result can have."""

    def __init__(self, join: Join, flow: Flow, tick):
        self.join, self.flow, self.tick = join, flow, tick
        self.values: dict[tuple, set] = defaultdict(set)
        self.others: set[tuple] = set()
        self._read: set[tuple] = set()
        # Memory that a value goes through byte by byte, from more places than are worth a row each.
        self._wide: set[tuple] = set()
        # How far a function moves a parameter for its own next call.
        self._moves: dict[tuple, set] = defaultdict(set)
        edges = []
        for entry, function in join.functions.items():
            memory = function["memory"] or {}
            for item in memory.get("addresses", ()):
                if item["use"] == "returned":
                    edges.append((entry, item, ("result", entry)))
                elif item["use"] == "passed" and flow.callee(item["callee"]) in join.functions:
                    node = "parameter", flow.callee(item["callee"]), item["argument"]
                    base = item["base"]
                    if base["kind"] == "parameter" and node == ("parameter", entry, base["index"]):
                        # A function that calls itself for the next element, or for a later part of a text.
                        self._moves[node].update({abs(item["offset"]), *item["steps"]} - {0})
                    else:
                        edges.append((entry, item, node))
            self.others.update(("parameter", flow.callee(callee), argument)
                               for callee, argument in memory.get("open_arguments", ()))
            if memory.get("open_result"):
                self.others.add(("result", entry))
        used_by: dict[tuple, set] = defaultdict(set)
        queue, waiting = deque(range(len(edges))), set(range(len(edges)))
        while queue:
            index = queue.popleft()
            waiting.discard(index)
            tick()
            entry, item, node = edges[index]
            self._read.clear()
            found = self.resolve(entry, item["base"], item)
            for read in self._read:
                used_by[read].add(index)
            before = self.values[node], node in self.others
            self.values[node] = self._few(node, before[0] | found.values)
            if found.others or item["others"] or not found.values:
                self.others.add(node)
            if len(self.values[node]) > MAX_TARGETS:
                self.values[node] = set(sorted(self.values[node])[:MAX_TARGETS])
                self.others.add(node)
            if (self.values[node], node in self.others) != before:
                for other in sorted(used_by[node] - waiting):
                    waiting.add(other)
                    queue.append(other)

    def _few(self, node: tuple, values: set) -> set:
        """Keep one value for a pointer that code moves through a buffer, as when it reads the parts of a packet."""
        moves = self._moves.get(node)
        if moves:
            values = {replace(value, steps=tuple(sorted({*value.steps, *moves}))) for value in values}
        places = defaultdict(set)
        for value in values:
            if 1 in value.steps:
                places[value.struct, value.steps].add(value.offset)
        self._wide.update((node, *key) for key, offsets in places.items() if len(offsets) > MAX_PLACES)
        return {replace(value, offset=0) if (node, value.struct, value.steps) in self._wide else value
                for value in values}

    def resolve(self, entry: str, base: dict, at: dict) -> _Found:
        """Return the places that a base plus an offset can be."""
        kind = base["kind"]
        if base.get("next"):
            return self._list(entry, base, at)
        if kind in ("parameter", "result"):
            node = (kind, entry, base["index"]) if kind == "parameter" else (kind, self.flow.callee(base["function"]))
            self._read.add(node)
            found = _Found(self.values.get(node, set()), node in self.others or kind == "parameter"
                           and ("function", entry) in self.flow.open)
        elif kind == "loaded" and "from" in base:
            found = self._loaded(entry, base["from"])
        else:
            return _Found(others=True)
        return _Found({_Value(value.struct, value.offset + at["offset"], tuple(sorted({*value.steps, *at["steps"]})))
                       for value in found.values}, found.others)

    def _list(self, entry: str, base: dict, at: dict) -> _Found:
        """Return the places of a pointer that a loop moves along a list."""
        start = base["next"]["at"]
        found = self.resolve(entry, {**base, "next": None}, {"offset": start, "steps": []})
        waiting = sorted(found.values)
        while waiting and len(found.values) <= MAX_TARGETS:
            value = waiting.pop()
            for place, by in base["next"]["links"]:
                struct = self._inside(replace(value, offset=value.offset + place))
                after = struct and _Value(struct, by)
                if after is None:
                    found.others = True
                elif by != value.offset and after not in found.values:
                    # With the same offset it is the same field of the next element, which gets no row of its own.
                    found.values.add(after)
                    waiting.append(after)
        return _Found({_Value(value.struct, value.offset + at["offset"] - start,
                              tuple(sorted({*value.steps, *at["steps"]}))) for value in found.values}, found.others)

    @staticmethod
    def _inside(value: _Value) -> _Struct | None:
        """Return what the pointer at this place in a struct points to."""
        way, last = value.struct.way, (value.offset, value.steps)
        if last in way[1:]:
            # The link of a list: the next element is what the same pointer leads to.
            return _Struct(value.struct.start, way[:way.index(last, 1) + 1])
        return replace(value.struct, way=(*way, last)) if len(way) < MAX_DEPTH else None

    def _loaded(self, entry: str, place: dict) -> _Found:
        """Return the structs that the pointer at this place can point to."""
        self.flow.forget()
        result = _Found()
        addresses, others = self.flow.resolve(entry, place, place)
        for address, steps, anchor in addresses:
            known, open_ = self.flow.loaded(address, steps, anchor)
            if known and not open_:
                # It points at a global. The rows of global_access have it.
                result.others = True
                continue
            located = self.join.place(address, steps, anchor, self.join.pointer_size)
            if located is None or located[0].id is None:
                result.others = True
                continue
            result.others |= bool(known)
            result.values.add(_Value(_Struct(located[0].start, ((located[1], steps),)), 0))
        inner = self.resolve(entry, place, place)
        for value in inner.values:
            struct = self._inside(value)
            if struct is None:
                result.others = True
            else:
                result.values.add(_Value(struct, 0))
        if not addresses and not inner.values or addresses and others or inner.values and inner.others:
            result.others = True
        return result


class _Types:
    """The names of the members of each struct type."""

    def __init__(self, records: dict[str, tuple[int, list]]):
        self.records = records

    def known(self, kind: str) -> bool:
        return kind in self.records

    @staticmethod
    def element(kind: str, text: str, value: _Value) -> str | None:
        """Return the name of an element of a buffer, such as config->name[3]."""
        size = _SCALARS.get(kind.rpartition("/")[2], 0) if not kind.endswith("*") else 0
        if not size or value.offset % size:
            return None
        return f"{text}[*]" if value.steps else f"{text}[{value.offset // size}]"

    def member(self, kind: str | None, offset: int, steps: tuple = ()) -> tuple[str, str] | None:
        """Return the member that has this byte, such as net.port or slots[2].count, and its type."""
        size, members = self.records.get(kind, (0, []))
        if not size or not 0 <= offset and not steps:
            return None
        # With an index, the pointer goes through an array of these structs.
        offset = offset % size if size in steps else offset
        for member in members:
            begin, length = member["offset"], member["size"]
            if member["name"] and begin <= offset < begin + max(1, length):
                text, kind = self._inside(member["type"]["path"], length, offset - begin, steps)
                return member["name"] + text, kind
        return None

    def sweeps(self, kind: str | None, offset: int, steps: tuple) -> bool:
        """True for a loop that is not over the elements of an array, such as a copy of the whole struct."""
        size = self.records.get(kind, (0, []))[0]
        found = self.member(kind, offset, steps)
        return bool(steps) and 0 <= offset < size and size not in steps and found is not None and "[*]" not in found[0]

    def members(self, kind: str | None, offset: int, width: int, steps: tuple = ()) -> list[tuple]:
        """Return (start, bytes, path, shared) for each member that these bytes are in.

        One instruction often clears or copies several. `shared` is true for bit fields in the same bytes.
        """
        size, members = self.records.get(kind, (0, []))
        if not size or not 0 <= offset and not steps:
            return []
        begin = offset % size if size in steps else offset
        if begin >= size:
            return []
        by, end = offset - begin, min(begin + max(1, width), size)
        found = []
        for member in members:
            start, last = member["offset"], member["offset"] + max(1, member["size"])
            if not member["name"] or last <= begin or start >= end:
                continue
            first, stop = max(begin, start), min(end, last)
            if member.get("bitfield"):
                shared = sum(other["offset"] < last and start < other["offset"] + max(1, other["size"])
                             for other in members if other.get("bitfield")) > 1
                found.append((by + first, stop - first, member["name"], shared))
                continue
            found.extend((by + start + at, long, member["name"] + path, shared) for at, long, path, shared in
                         self._leaves(member["type"]["path"], member["size"], first - start, stop - first, steps))
        return found

    def _leaves(self, kind: str, length: int, offset: int, width: int, steps: tuple) -> list[tuple]:
        """Return the same for the inside of one member. An array of numbers stays one."""
        array = _ARRAY.match(kind)
        if array and self.known(array[1]):
            one = self.records[array[1]][0]
            found = []
            for index in range(offset // one, (offset + width - 1) // one + 1):
                at = max(offset, index * one)
                text = self._element(kind, length, at, steps)[0]
                found.extend((index * one + start, long, text + "." + path, shared) for start, long, path, shared in
                             self.members(array[1], at % one, min(offset + width, (index + 1) * one) - at, steps))
            return found
        if not array and self.known(kind):
            return [(start, long, "." + path, shared)
                    for start, long, path, shared in self.members(kind, offset, width, steps)]
        return [(offset, width, self._inside(kind, length, offset, steps)[0], False)]

    def _inside(self, kind: str, length: int, offset: int, steps: tuple) -> tuple[str, str]:
        text, kind, offset = self._element(kind, length, offset, steps)
        inner = self.member(kind, offset, steps)
        return (text, kind) if inner is None else (f"{text}.{inner[0]}", inner[1])

    @staticmethod
    def _element(kind: str, length: int, offset: int, steps: tuple) -> tuple[str, str, int]:
        """Return the index of the element that has this byte, the type of an element, and the offset in it."""
        array, text = _ARRAY.match(kind), ""
        if array:
            kind = array[1]
            for count in map(int, re.findall(r"\d+", array[2])):
                length //= max(1, count)
                if not length:
                    break
                text += "[*]" if length in steps else f"[{offset // length}]"
                offset %= length
        return text, kind, offset


def rows(join: Join, tick=lambda: None) -> list[dict]:
    """Return a row for each use of a struct behind a global pointer, in a fixed order. Call join.rows() before."""
    flow = join.flow
    if flow is None:
        raise ValueError("The uses of the globals come first.")
    behind, types, found = _Behind(join, flow, tick), _Types(join.structs), {}
    ways: dict[_Struct, tuple] = {}

    def add(entry, item, kind, width, passed_to=None, note=None, far_at_most=None):
        result = behind.resolve(entry, item["base"], item)
        used, inner, at = item["base"].get("type"), None, 0
        if used:
            at = item["offset"] - item["base"]["type_offset"]
            inner = types.member(used, at, tuple(item["steps"]))
            inner = inner and inner[0]
        for value in sorted(result.values):
            pointer, struct, text = ways.get(value.struct) or ways.setdefault(
                value.struct, _way(join, types, value.struct))
            # Only the start of an address counts, not how far it is used.
            far, steps, about = 1 if kind == "addr" else width, value.steps, note
            if kind != "addr" and item.get("loop") and types.sweeps(struct, value.offset, steps):
                far, steps, about = min(types.records[struct][0] - value.offset, far_at_most or MAX_WIDTH), (), _LOOP
            fields = types.members(struct, value.offset, far, steps)
            named = [(start, long, struct, path, f"{text}->{path}", shared)
                     for start, long, path, shared in fields[:MAX_FIELDS]]
            if len(fields) > MAX_FIELDS:
                start = fields[MAX_FIELDS][0]
                named.append((start, value.offset + far - start, struct, None, None, True))
            if not fields:
                name = types.element(struct, text, value) if struct and not types.known(struct) else None
                if inner:
                    # The code gives the memory a type that the pointer does not have, such as a packet in a buffer.
                    name = f"{text}->{inner}" if value.offset == at else None
                named = [(value.offset, width, used if inner else struct, inner, name, False)]
            for start, long, of, path, name, shared in named:
                key = value.struct, start, value.steps, path, entry, kind, passed_to, about
                row = found.get(key)
                if row is None:
                    row = found[key] = {
                        "format": FORMAT, "kind": "pointer_access", "function": f"function:{entry}",
                        "function_name": join.functions[entry]["name"], **pointer,
                        "offset": start, "width": long, "steps": list(value.steps), "access_kind": kind,
                        "struct": of, "path": path, "name": name, "possible": True, "others": True,
                        "instructions": [],
                    }
                    row.update({label: words for label, words in (("passed_to", passed_to), ("note", about))
                                if words})
                others = result.others or item["others"]
                row["width"] = max(row["width"], long)
                row["others"] &= others
                row["possible"] &= others or shared or about == _LOOP or len(result.values) > 1 or not item["certain"]
                if item["instruction"] not in row["instructions"]:
                    row["instructions"].append(item["instruction"])

    for entry, function in join.functions.items():
        tick()
        memory = function["memory"] or {}
        # The rows of its callers say what a library function does with what they pass.
        accesses = memory.get("accesses", ()) if function["name"] not in LIBRARY else ()
        for item in accesses:
            add(entry, item, item["kind"], item["width"], far_at_most=item["loop"] and _filled(item, accesses))
        for item in memory.get("addresses", ()):
            name = join.functions.get(flow.callee(item.get("callee")), {}).get("name")
            if item["offset"] or item["steps"]:
                # Without an offset it is only the pointer itself, which global_access has.
                add(entry, item, "addr", 1, name)
            kinds, size = LIBRARY.get(name, ((), None))
            if item["use"] == "passed" and item["argument"] < len(kinds) and kinds[item["argument"]]:
                known = item["constant_arguments"].get(str(size)) if size is not None else None
                add(entry, item, kinds[item["argument"]], known or 1, name,
                    None if known else "The length is not known. Later bytes and fields can be used too.")
    return sorted(found.values(), key=lambda row: (
        number(row["pointer"]["address"]), row["pointer"]["steps"],
        [(one["offset"], one["steps"]) for one in row["way"]],
        row["offset"], row["steps"], row["function"], row["access_kind"], row.get("passed_to") or "", row["path"] or "",
        row.get("note") or ""))


def _filled(loop: dict, accesses: list) -> int | None:
    """Return how many bytes a loop can cover, if it is the middle of a clear or a copy that GCC wrote out.

    GCC does the first and the last word on their own. Another write after the loop makes the answer larger, not wrong.
    """
    alone = [item for item in accesses if not item["steps"] and item["kind"] == loop["kind"]
             and item["base"] == loop["base"]]
    if not any(item["offset"] < loop["offset"] <= item["offset"] + item["width"] for item in alone):
        return None
    end = max(item["offset"] + item["width"] for item in alone)
    return end - loop["offset"] if end > loop["offset"] + loop["width"] else None


def _way(join: Join, types: _Types, struct: _Struct) -> tuple[dict, str | None, str]:
    """Describe the pointers that lead to a struct, and return its type and its name in C, if they are known."""
    one, (offset, steps) = join.globals[struct.start], struct.way[0]
    fields = one.at(offset, 1) if one.typed else []
    path = field_path(one, fields[0], fields[0][4][0], offset, steps) if fields else ""
    text = one.name + ("." if path[:1] not in ("", "[") else "") + path
    kind = one.kinds.get(fields[0][3]) if fields else None
    more = []
    for place, by in struct.way[1:]:
        member = types.member(_target(kind), place, by)
        text += f"->{member[0]}" if member else f"->0x{place:x}"
        kind = member and member[1]
        more.append({"offset": place, "steps": list(by)})
    digits = len(one.address.rpartition(":")[2])
    return {
        "pointer": {"global": one.id, "global_name": one.name, "address": f"{one.start + offset:0{digits}x}",
                    "offset": offset, "steps": list(steps), "path": path or None},
        # More pointers to follow from there: where each one is in the struct before.
        "way": more,
    }, _target(kind), text


def _target(kind: str | None) -> str | None:
    """Return what a pointer type points to."""
    return kind[:-1].rstrip() if kind and kind.endswith("*") else None
