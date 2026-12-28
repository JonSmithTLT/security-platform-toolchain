"""List the uses of the structs that a global points to, such as daemon->port.

Many programs keep their state in allocated memory and only a pointer to it in a global. That memory
has no address in the export, so the rows of global_access can't name it. A row here names it by the
global that holds the pointer, or by the field that does, as in config->servers->port. Pointers are
followed from function to function. It reads only the records of the export.
"""

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
from itertools import islice

from .global_access import LIBRARY, Flow, Join, field_path, number

FORMAT = "spt.ghidra-pointer-access/1-draft"
PATH = "derived/pointer_access-00001.jsonl"
# How many pointers in a row are followed, as in config->servers->address->port.
MAX_DEPTH = 4
# A value that can be more structs than this is cut, and its rows have `others`.
MAX_TARGETS = 128
# A pointer that goes through memory byte by byte from more offsets than this can be anywhere in it.
MAX_PLACES = 4
# How far before a list an index can start, in elements, as in list[i - 3].
MAX_BEFORE = 8
# The most members that are looked at for one use.
MAX_LOOKED = 20_000
# The most levels of structs in structs.
MAX_NESTING = 50
# More bytes than any program has.
MAX_WIDTH = 1 << 40
# The most fields of one instruction or copy that get their own row.
MAX_FIELDS = 64
# The types whose elements get a number: text, and bytes.
_SCALARS = {name: 1 for name in ("char", "uchar", "schar", "byte", "sbyte", "void", "undefined", "undefined1",
                                 "int8_t", "uint8_t", "bool")}
_LOOP = "A loop starts here. It can go on to every field after this one."
_INDEX = "An index counts from here. It can choose every field after this one."
_BEFORE = "An index counts from here. It can mean this field, or the array after it."
# How many of the pointers in which a function saves the same address name what is there.
MAX_SAVED = 4
_LATER = "This is after the end of the struct. It can be a later element, or other data."
_ARRAY = re.compile(r"^(.*?)((?:\[\d{1,15}\]){1,8})$")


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
    # True if this is only known because a function saves the pointer. Nothing says that it always does.
    saved: bool = False


@dataclass
class _Found:
    """What an expression can be. `others` is true if it can also be something that is not in `values`."""

    values: set = field(default_factory=set)
    others: bool = False


def _own(base: dict) -> tuple | None:
    """Return which value of its function this is: a parameter, what one call returned, or a struct in the frame."""
    kind = base["kind"]
    of = {"parameter": "index", "result": "call", "stack": "start"}.get(kind)
    return (kind, base[of]) if of in base else None


class _Behind:
    """The structs behind global pointers that each parameter and each result can have."""

    def __init__(self, join: Join, flow: Flow, tick):
        self.join, self.flow, self.tick = join, flow, tick
        self.values: dict[tuple, set] = defaultdict(set)
        self.others: set[tuple] = set()
        # Values that reached the limit. They stay as they are, or two functions that call each other could go on forever.
        self._full: set[tuple] = set()
        self._read: set[tuple] = set()
        # Memory that a value goes through byte by byte, from more places than are worth a row each.
        self._wide: set[tuple] = set()
        # How far a function moves a parameter for its own next call.
        self._moves: dict[tuple, set] = defaultdict(set)
        # What a function saves in a pointer: the places where it saves each parameter, new memory or local struct.
        self._saved: dict[str, dict] = defaultdict(lambda: defaultdict(list))
        # What was found for a function, with the values that this needed, and the function that is looked at now.
        self._kept: dict[str, tuple] = {}
        self._busy, self._named = None, {}
        edges = []
        for entry, function in join.functions.items():
            memory = function["memory"] or {}
            for item in memory.get("addresses", ()):
                if item["use"] == "stored" and not item["steps"] and not item["base"].get("next"):
                    self._saved[entry][_own(item["base"])].extend((place, item["offset"]) for place in item["to"])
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
        self._settled = False
        self._follow(edges, used_by, range(len(edges)))
        # A value that nothing was found for is something else. Say so only now, when all have been looked at.
        empty = [node for node in used_by if not self.values.get(node) and node not in self.others]
        self.others.update(empty)
        self._settled = True
        self._follow(edges, used_by, range(len(edges)))

    def _follow(self, edges: list, used_by: dict, first) -> None:
        """Bring the values along the edges until nothing changes."""
        queue, waiting = deque(first), set(first)
        while queue:
            index = queue.popleft()
            waiting.discard(index)
            self.tick()
            entry, item, node = edges[index]
            self._read.clear()
            found = self.resolve(entry, item["base"], item)
            for read in self._read:
                used_by[read].add(index)
            before = self.values[node], node in self.others
            if node not in self._full:
                self.values[node] = self._few(node, before[0] | found.values)
            if found.others or item["others"]:
                self.others.add(node)
            if len(self.values[node]) > MAX_TARGETS:
                self.values[node] = set(sorted(self.values[node], key=lambda one: (one.saved, one))[:MAX_TARGETS])
                self.others.add(node)
                self._full.add(node)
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
        if kind in ("parameter", "result", "stack"):
            found = _Found(others=True)
            if kind != "stack":
                node = (kind, entry, base["index"]) if kind == "parameter" else (kind, self.flow.callee(base["function"]))
                self._read.add(node)
                found = _Found(self.values.get(node, set()), node in self.others or kind == "parameter"
                               and ("function", entry) in self.flow.open)
            found = _Found(found.values | self._where_saved(entry, _own(base)), found.others)
        elif kind == "loaded" and "from" in base:
            found = self._loaded(entry, base["from"])
        else:
            return _Found(others=True)
        return _Found({_Value(value.struct, value.offset + at["offset"], tuple(sorted({*value.steps, *at["steps"]})), value.saved)
                       for value in found.values}, found.others)

    def _where_saved(self, entry: str, own: tuple | None) -> set:
        """Return the structs whose pointer gets this value in the same function. It is then the same memory.

        So a function that fills new memory and saves its address in a global has uses of what that global points to.
        """
        if own is None or own not in self._saved.get(entry, ()):
            return set()
        if entry == self._busy:
            return self._named.get(own, set())
        read, found = self._kept.get(entry, (None, None))
        if read is None or any(self.values.get(node) != values or (node in self.others) != others
                               for node, values, others in read):
            before, self._read, self._busy, self._named = self._read, set(), entry, {}
            # Each turn can name the memory that the next one needs, as in first->next = second.
            for _ in range(MAX_DEPTH):
                more = {}
                for value, places in self._saved[entry].items():
                    if value not in self._named:
                        self.tick()
                        near = self._near(entry, places)
                        more.update({value: near} if near else {})
                if not more:
                    break
                self._named.update(more)
            found = self._named
            read = [(node, self.values.get(node), node in self.others) for node in self._read]
            self._read, self._busy, self._named = before, None, {}
            self._kept[entry] = read, found
        self._read.update(node for node, _, _ in read)
        return found.get(own, set())

    def _near(self, entry: str, places: list) -> set:
        """Return what the pointers at these places point to, or the start of it if they get a later address.

        New memory that goes into a list or a hash table is saved in many places. The nearest ones name it.
        """
        found = {replace(value, offset=-offset, saved=True) for place, offset in places
                 for value in self._loaded(entry, place).values}
        near = min((len(value.struct.way) for value in found), default=0)
        return set(sorted(value for value in found if len(value.struct.way) == near)[:MAX_SAVED])

    def _list(self, entry: str, base: dict, at: dict) -> _Found:
        """Return the places of a pointer that a loop moves along a list."""
        start = base["next"]["at"]
        found = self.resolve(entry, {**base, "next": None}, {"offset": start, "steps": []})
        # With each value, how many pointers led to where the loop started.
        waiting = [(value, len(value.struct.way)) for value in sorted(found.values)]
        while waiting and len(found.values) <= MAX_TARGETS:
            value, first = waiting.pop()
            for place, by in base["next"]["links"]:
                struct = self._inside(replace(value, offset=value.offset + place), first)
                after = struct and _Value(struct, by, saved=value.saved)
                if after is None:
                    found.others = True
                elif by != value.offset and after not in found.values:
                    # With the same offset it is the same field of the next element, which gets no row of its own.
                    found.values.add(after)
                    waiting.append((after, first))
        found.others |= bool(waiting)
        return _Found({_Value(value.struct, value.offset + at["offset"] - start,
                              tuple(sorted({*value.steps, *at["steps"]})), value.saved)
                       for value in found.values}, found.others)

    @staticmethod
    def _inside(value: _Value, first: int | None = None) -> _Struct | None:
        """Return what the pointer at this place in a struct points to.

        In a loop that started after `first` pointers, following the same link again leads to one more element of the
        same list. It gets no name of its own.
        """
        way, last = value.struct.way, (value.offset, value.steps)
        since = max(1, first - 1) if first is not None else len(way)
        if last in way[since:]:
            return _Struct(value.struct.start, way[:way.index(last, since) + 1])
        return replace(value.struct, way=(*way, last)) if len(way) < MAX_DEPTH else None

    def _loaded(self, entry: str, place: dict) -> _Found:
        """Return the structs that the pointer at this place can point to."""
        self.flow.forget()
        result = _Found()
        addresses, others = self.flow.resolve(entry, place, place)
        for address, steps, anchor in addresses:
            known, open_ = self.flow.loaded([(address, steps, anchor)])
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
                result.values.add(_Value(struct, 0, saved=value.saved))
        if self._settled and not addresses and not inner.values or addresses and others or inner.values and inner.others:
            result.others = True
        return result


class _Types:
    """The names of the members of each struct type."""

    def __init__(self, records: dict[str, tuple[int, list]]):
        self.records = {}
        waiting = dict(records)
        # Only types that end within a few levels. One that has itself inside does not come from a compiler.
        for _ in range(MAX_NESTING):
            ready = [kind for kind, (_, members) in waiting.items() if not any(
                _ARRAY.sub(r"\1", member["type"]["path"]) in waiting for member in members)]
            if not ready:
                break
            for kind in ready:
                self.records[kind] = waiting.pop(kind)
        self._overlaps: dict[str, set[int]] = {}
        # How many members were looked at for one use. Unions in unions could otherwise take forever.
        self.looked = 0

    def known(self, kind: str) -> bool:
        return kind in self.records

    @staticmethod
    def element(kind: str, text: str, value: _Value) -> str | None:
        """Return the name of an element of a buffer, such as config->name[3]."""
        size = _SCALARS.get(kind.rpartition("/")[2], 0) if not kind.endswith("*") else 0
        if not size or value.offset % size:
            return None
        return f"{text}[*]" if value.steps else f"{text}[{value.offset // size}]"

    def _open_end(self, kind: str | None, offset: int) -> tuple[int, str, int] | None:
        """Return where the array without a length at the end of a struct starts, its name, and the size of an element."""
        members = self.records.get(kind, (0, []))[1]
        last = members[-1] if members else None
        array = _ARRAY.match(last["type"]["path"]) if last and last["name"] and not last["size"] else None
        if array is None or array[2] != "[0]" or offset < last["offset"]:
            return None
        size = self.records.get(array[1], (0,))[0] or _SCALARS.get(array[1].rpartition("/")[2], 0)
        return last["offset"], last["name"], size

    @staticmethod
    def _index(offset: int, size: int, steps: tuple) -> str:
        return "[*]" if steps or not size else f"[{offset // size}]"

    def member(self, kind: str | None, offset: int, steps: tuple = ()) -> tuple[str, str] | None:
        """Return the member that has this byte, such as net.port or slots[2].count, and its type."""
        size, members = self.records.get(kind, (0, []))
        if not size or not 0 <= offset and not steps:
            return None
        flexible = self._open_end(kind, offset) if size not in steps else None
        if flexible:
            start, name, one = flexible
            of = _ARRAY.match(members[-1]["type"]["path"])[1]
            inner = self.member(of, (offset - start) % one, steps) if one else None
            text = name + self._index(offset - start, one, steps)
            return (f"{text}.{inner[0]}", inner[1]) if inner else (text, of)
        # With an index, the pointer goes through an array of these structs.
        offset = offset % size if size in steps else offset
        for member in members:
            begin, length = member["offset"], member["size"]
            if member["name"] and begin <= offset < begin + length:
                text, kind = self._inside(member["type"]["path"], length, offset - begin, steps)
                return member["name"] + text, kind
        return None

    def reach(self, kind: str | None, offset: int, steps: tuple) -> tuple[int, int] | None:
        """Return the bytes that an index can choose if it is not over the elements of an array of this type.

        Code that takes the struct for an array of numbers can use every member from here on.
        """
        size, members = self.records.get(kind, (0, []))
        # An index over these structs themselves only chooses which one.
        steps, base = tuple(step for step in steps if step != size), offset - offset % size if size in steps else 0
        offset -= base
        if not steps or not 0 <= offset < size:
            return None
        begin, inner = 0, kind
        while inner is not None:
            member = next((one for one in self.records.get(inner, (0, []))[1]
                           if one["name"] and one["offset"] <= offset - begin < one["offset"] + one["size"]), None)
            if member is None:
                break
            begin, length, inner = begin + member["offset"], member["size"], member["type"]["path"]
            array = _ARRAY.match(inner)
            if array:
                sizes = []
                each = length
                for count in map(int, re.findall(r"\d+", array[2])):
                    each //= max(1, count)
                    sizes.append(max(1, each))
                if set(sizes) & set(steps):
                    return None
                if any(not step % sizes[-1] for step in steps):
                    return base + offset, base + begin + length
                break
        return base + offset, base + size

    def after(self, kind: str | None, offset: int, steps: tuple) -> int | None:
        """Return the first place in an array that starts after the offset, if an index can mean that array.

        For list[i - 1] the sum starts before the list, in the member before it.
        """
        size = self.records.get(kind, (0, []))[0]
        if not size:
            return None
        base = offset - offset % size if size in steps else 0
        offset -= base
        for step, turn in sorted((turn * step, step) for step in steps if step != size for turn in range(1, MAX_BEFORE + 1)):
            place, begin, inner = offset + step, 0, kind
            while inner is not None and place >= 0:
                member = next((one for one in self.records.get(inner, (0, []))[1]
                               if one["name"] and one["offset"] <= place - begin < one["offset"] + one["size"]), None)
                if member is None:
                    break
                begin, length, inner = begin + member["offset"], member["size"], member["type"]["path"]
                array = _ARRAY.match(inner)
                if array:
                    for count in map(int, re.findall(r"\d+", array[2])):
                        length //= max(1, count)
                        if length == turn and begin > offset:
                            return base + place
                    inner, begin = array[1], begin + (place - begin) // max(1, length) * max(1, length)
        return None

    def members(self, kind: str | None, offset: int, width: int, steps: tuple = ()):
        """Yield (start, bytes, path, shared) for each member that these bytes are in.

        One instruction often clears or copies several. `shared` is true for bit fields in the same bytes and for the
        members of a union.
        """
        size, members = self.records.get(kind, (0, []))
        if not size or not 0 <= offset and not steps:
            return
        flexible = self._open_end(kind, offset) if size not in steps else None
        if flexible:
            start, name, one = flexible
            text, inner = name + self._index(offset - start, one, steps), _ARRAY.match(members[-1]["type"]["path"])[1]
            if self.known(inner):
                at = (offset - start) % one
                for first, long, path, shared in self.members(inner, at, min(width, one - at), steps):
                    yield offset - at + first, long, f"{text}.{path}", shared
            else:
                yield offset, width, text, False
            return
        begin = offset % size if size in steps else offset
        if begin >= size:
            return
        by, end = offset - begin, min(begin + max(1, width), size)
        for index, member in enumerate(members):
            start, last = member["offset"], member["offset"] + member["size"]
            if last <= begin or start >= end:
                continue
            self.looked += 1
            if self.looked > MAX_LOOKED:
                return
            if not member["name"]:
                continue
            first, stop = max(begin, start), min(end, last)
            shared = index in self._shared(kind)
            if member.get("bitfield"):
                yield by + first, stop - first, member["name"], shared
                continue
            for at, long, path, more in self._leaves(member["type"]["path"], member["size"], first - start,
                                                     stop - first, steps):
                yield by + start + at, long, member["name"] + path, shared or more

    def _shared(self, kind: str) -> set[int]:
        """Return the numbers of the members that have bytes of another one."""
        if kind not in self._overlaps:
            ends, found = [], set()
            for index, member in sorted(enumerate(self.records[kind][1]), key=lambda one: one[1]["offset"]):
                if not member["size"]:
                    continue
                # The earlier members that go on into this one.
                ends = [(end, other) for end, other in ends if end > member["offset"]]
                if ends:
                    found.update({index, *(other for _, other in ends)})
                    # One is enough to find the next.
                    ends = [max(ends)]
                ends.append((member["offset"] + member["size"], index))
            self._overlaps[kind] = found
        return self._overlaps[kind]

    def _leaves(self, kind: str, length: int, offset: int, width: int, steps: tuple):
        """Yield the same for the inside of one member. An array of numbers stays one."""
        array = _ARRAY.match(kind)
        one = self.records.get(array[1], (0,))[0] if array else 0
        if one:
            for index in range(offset // one, (offset + width - 1) // one + 1):
                self.looked += 1
                if self.looked > MAX_LOOKED:
                    return
                at = max(offset, index * one)
                text = self._element(kind, length, at, steps)[0]
                for start, long, path, shared in self.members(array[1], at % one,
                                                              min(offset + width, (index + 1) * one) - at, steps):
                    yield index * one + start, long, f"{text}.{path}", shared
        elif not array and self.known(kind):
            for start, long, path, shared in self.members(kind, offset, width, steps):
                yield start, long, "." + path, shared
        else:
            yield offset, width, self._inside(kind, length, offset, steps)[0], False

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


def rows(join: Join, tick=lambda *_: None) -> list[dict]:
    """Return a row for each use of a struct behind a global pointer, in a fixed order. Call join.rows() before."""
    flow = join.flow
    if flow is None:
        raise ValueError("The uses of the globals come first.")
    types, found = _Types(join.structs), {}
    behind = _Behind(join, flow, tick)
    ways: dict[_Struct, tuple] = {}

    def add(entry, item, kind, width, passed_to=None, note=None, far_at_most=None):
        result = behind.resolve(entry, item["base"], item)
        used, inner, at = item["base"].get("type"), None, 0
        if used:
            at = item["offset"] - item["base"]["type_offset"]
            inner = types.member(used, at, tuple(item["steps"]))
            inner = inner and inner[0]
        sure = sum(not value.saved for value in result.values)
        for value in sorted(result.values):
            pointer, struct, text, _ = ways.get(value.struct) or ways.setdefault(
                value.struct, _way(join, types, value.struct))
            types.looked = 0
            # Only the start of an address counts, not how far it is used.
            far, steps, about = 1 if kind == "addr" else width, value.steps, note
            span = types.reach(struct, value.offset, steps) if kind != "addr" else None
            if span and item.get("loop"):
                far, steps, about = min(types.records[struct][0] - value.offset, far_at_most or MAX_WIDTH), (), _LOOP
            elif span:
                far, about = span[1] - value.offset, _INDEX
                steps = value.steps if types.records[struct][0] in value.steps else ()
            # A loop starts at a known element.
            known = item.get("exact") or item.get("loop") and len(value.steps) < 2
            beside = types.after(struct, value.offset, value.steps) if value.steps and not known else None
            if beside is not None:
                # What the index can reach from here on stays possible too.
                about, fields = about if span else _BEFORE, list(islice(types.members(
                    struct, value.offset, far, steps if span else value.steps if
                    types.records[struct][0] in value.steps else ()), MAX_FIELDS + 1))
                first = [one for one in islice(types.members(
                    struct, beside, 1 if kind == "addr" else width, value.steps), MAX_FIELDS) if one not in fields]
                fields = first + fields if len(fields) + len(first) > MAX_FIELDS else fields + first
            else:
                fields = list(islice(types.members(struct, value.offset, far, steps), MAX_FIELDS + 1))
            size = types.records.get(struct, (0,))[0]
            element = value.offset // size if size and not fields and not value.steps else 0
            if element > 0:
                # The pointer is to the first of several structs, or something else follows the struct.
                about, fields = _LATER, [
                    (element * size + start, long, path, True) for start, long, path, _ in
                    islice(types.members(struct, value.offset % size, far), MAX_FIELDS)]
            arrow = f"[{element}]." if element > 0 else "->"
            named = [(start, long, struct, path, f"{text}{arrow}{path}", shared)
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
                row["possible"] &= others or shared or about in (_LOOP, _INDEX, _BEFORE) or sure > 1 or value.saved or not item["certain"]
                if item["instruction"] not in row["instructions"]:
                    row["instructions"].append(item["instruction"])

    for at, (entry, function) in enumerate(join.functions.items()):
        tick(at, len(join.functions))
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
    return sorted(_sure(join, types, found), key=lambda row: (
        number(row["pointer"]["address"]), row["pointer"]["steps"],
        [(one["offset"], one["steps"]) for one in row["way"]],
        row["offset"], row["steps"], row["function"], row["access_kind"], row.get("passed_to") or "", row["path"] or "",
        row.get("note") or ""))


def _sure(join: Join, types: _Types, found: dict) -> list[dict]:
    """Return the rows without the sums of plain numbers, which look like addresses that are handed on."""
    used = {key[0] for key, row in found.items() if row["access_kind"] != "addr"}
    result = []
    for (struct, *_), row in found.items():
        if row["access_kind"] == "addr" and struct not in used:
            holder = _way(join, types, struct)[3]
            if holder is not None and not holder.endswith("*") and not types.known(holder):
                # A counter. Nothing uses it as a pointer.
                continue
            if holder is None:
                row["possible"] = True
        result.append(row)
    return result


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


def _way(join: Join, types: _Types, struct: _Struct) -> tuple:
    """Describe the pointers that lead to a struct.

    Return also the type of the struct, its name in C, and the type of the last pointer, if they are known.
    """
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
    }, _target(kind), text, kind


def _target(kind: str | None) -> str | None:
    """Return what a pointer type points to."""
    return kind[:-1].rstrip() if kind and kind.endswith("*") else None
