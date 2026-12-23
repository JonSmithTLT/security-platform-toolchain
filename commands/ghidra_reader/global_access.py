"""Join what each function does with memory to the fields of the global structs.

The Ghidra script records, per function, the reads and writes through a base (a global, a
parameter, a pointer that was read from somewhere, the result of a call) and the addresses that
the function passes, stores or returns. This module follows those addresses from function to
function, so that a write through a parameter is listed at the field of the global that the
callers pass. It reads only the records of the export.
"""

import bisect
import re
from collections import defaultdict, deque
from dataclasses import dataclass, replace

FORMAT = "spt.ghidra-global-access/1-draft"
PATH = "derived/global_access-00001.jsonl"
# A value that can point at more places than this is treated as not known.
MAX_TARGETS = 64
# A pointer that is read with an index can come from each of these many elements of an array.
MAX_ELEMENTS = 1024
MAX_FIELDS = 64
# What the arguments of a library function are used for, and which argument gives the length.
_LIBRARY = {name: (kinds, length) for names, kinds, length in (
    ("memset bzero", ("write",), None),
    ("gets sprintf snprintf vsnprintf __sprintf_chk __snprintf_chk", ("write",), None),
    ("strcpy strcat stpcpy strncpy strncat strlcpy strlcat __strcpy_chk __strncpy_chk __strcat_chk",
     ("write", "read"), None),
    ("memcpy memmove __memcpy_chk __memmove_chk", ("write", "read"), 2),
    ("memcmp bcmp", ("read", "read"), 2),
    ("strcmp strncmp strcasecmp strncasecmp", ("read", "read"), None),
    ("strlen strnlen strdup strchr strrchr memchr puts atoi atol strtol strtoul", ("read",), None),
) for name in names.split()}
_LIBRARY["memset"] = _LIBRARY["__memset_chk"] = (("write",), 2)
_LIBRARY["bzero"] = (("write",), 1)
_ELEMENT = re.compile(r"\[(\d+)\]")


def number(address: str) -> int | None:
    """Return an address of the program's own memory as a number."""
    try:
        return int(address.rpartition(":")[2], 16)
    except ValueError:
        return None


class Global:
    """One global: its fields in the order of their offsets."""

    def __init__(self, record: dict):
        self.address = record["address"]
        self.start = number(record["address"])
        self.length = record["length"]
        self.name = record["label"] or record["address"]
        self.type = (record["data_type"] or {}).get("path")
        self.structs = record.get("structs", [])
        self.typed = record.get("typed", False)
        # Large arrays of structs without initial values, of which only the first element is listed.
        self.folded = record.get("folded_arrays", [])
        self.fields: list[tuple] = []
        self._starts: list[int] = []
        self._longest = 0

    def add(self, rows: list) -> None:
        for row in rows:
            # Only what the join needs: a large export has millions of fields.
            bits = None if row["bit_offset"] is None else (row["bit_offset"], row["bit_size"])
            self.fields.append((row["offset"], row["length"], bits, row["key"],
                                tuple((view["path"], _slice(view)) for view in row["views"])))

    def ready(self) -> None:
        self.fields.sort(key=lambda field: (field[0], field[1]))
        self._starts = [field[0] for field in self.fields]
        self._longest = max((field[1] for field in self.fields), default=0)

    def at(self, offset: int, width: int) -> list[tuple]:
        """Return the fields that have any of these bytes."""
        for fold in self.folded:
            index = (offset - fold["offset"]) // fold["element_length"]
            if 0 < index < fold["elements"]:
                by = index * fold["element_length"]
                return [self._moved(field, by, fold["path"], index) for field in self.at(offset - by, width)]
        first = bisect.bisect_left(self._starts, offset - self._longest + 1)
        last = bisect.bisect_left(self._starts, offset + width)
        return [field for field in self.fields[first:last] if field[0] + field[1] > offset]


    def _moved(self, field: tuple, by: int, path: str, index: int) -> tuple:
        """Return the same field in a later element."""
        place, length, bits, key, views = field
        first = f"{path}[0]"
        views = tuple((f"{path}[{index}]{name[len(first):]}" if name.startswith(first) else name, of)
                      for name, of in views)
        return place + by, length, bits, f"{self.address}+0x{place + by:x}/{key.partition('/')[2]}", views


class Join:
    """The records of one export, and the rows that follow from them."""

    def __init__(self, big_endian: bool = False) -> None:
        self.big_endian = big_endian
        self.globals: dict[int, Global] = {}
        self.functions: dict[str, dict] = {}
        self.references: list[tuple] = []
        # Where a pointer is stored in the program itself: its address and the address in it.
        self.pointers: dict[int, int] = {}
        self._rows: dict[str, list] = defaultdict(list)
        self.ordered: list[int] = []

    def add(self, record: dict) -> None:
        """Keep what the join needs of one record. Records can come in any order."""
        kind = record["kind"]
        if kind == "function":
            complete = record["status"] == "complete"
            self.functions[record["id"].partition(":")[2]] = {
                "name": record["name"],
                "memory": record.get("memory") if complete else None,
                "target": (record.get("thunk_final_target") or {}).get("address") if complete else None,
                "called": bool(record.get("callers")) if complete else False,
            }
        elif record["status"] != "complete":
            return
        elif kind == "global":
            start = number(record["address"])
            # Data in a longer global that has no type is a part of that global.
            if start is not None and not record.get("inside"):
                self.globals[start] = Global(record)
        elif kind == "global_fields":
            base = number(record["address"])
            if base is None:
                return
            self._rows[base].append(record["rows"])
            for reference in record["references"]:
                self.references.append((base + reference["offset"], reference["function"], reference["from"],
                                        reference["type"]))
            for row in record["rows"]:
                for place, value in _values(row):
                    self.pointers[base + place] = value
            for item in record.get("pointers", ()):
                value = number(item["address"])
                if value is not None:
                    self.pointers[base + item["offset"]] = value

    def locate(self, address: int) -> tuple[Global, int] | None:
        """Return the global that has this byte, and the offset in it."""
        index = bisect.bisect_right(self.ordered, address) - 1
        if index >= 0:
            found = self.globals[self.ordered[index]]
            if address < found.start + max(1, found.length):
                return found, address - found.start
        return None

    def rows(self) -> list[dict]:
        """Return every row, in a fixed order."""
        for start, chunks in self._rows.items():
            for chunk in chunks:
                if start in self.globals:
                    self.globals[start].add(chunk)
        self._rows.clear()
        for item in self.globals.values():
            item.ready()
        self.ordered = sorted(self.globals)
        flow = _Flow(self)
        return _Rows(self, flow).all()


def _slice(view: dict) -> tuple | None:
    """Return the number of the first element and the bytes of one, for an array of numbers."""
    array = view.get("array")
    return (array["first"], array["element_length"]) if array else None


def _values(row: dict):
    """Yield each pointer in a field: its offset in the global, and the address."""
    for view in row["views"]:
        value, array = view.get("value"), view.get("array")
        for index, item in enumerate(value if isinstance(value, list) else [value]):
            if isinstance(item, dict) and "address" in item:
                address = number(item["address"])
                if address:
                    yield row["offset"] + (index * array["element_length"] if array else 0), address


class _Flow:
    """Which addresses each parameter, each result and each stored pointer can have.

    A value is a set of (address, steps). `open` has the values that can also be something else:
    a parameter of a function that nobody is seen to call, or a pointer from unknown memory.
    """

    def __init__(self, join: Join):
        self.join = join
        self.values: dict[tuple, set] = defaultdict(set)
        self.open: set[tuple] = set()
        # The values that the edge at hand has read, and for each value the edges to look at again.
        self._read: set[tuple] = set()
        self._used_by: dict[tuple, set] = defaultdict(set)
        self._start()

    def forget(self) -> None:
        """Drop the notes on what was read. They serve only while values can still change."""
        self._read.clear()

    def callee(self, address: str | None) -> str | None:
        function = self.join.functions.get(address) if address else None
        return function["target"] if function and function["target"] else address

    def _start(self) -> None:
        functions = self.join.functions
        # A function that is stored as a pointer can be called from anywhere.
        stored = set(self.join.pointers.values())
        # Follow only what can end in a global: seed with the edges of all functions.
        edges = []
        for entry, function in functions.items():
            for item in (function["memory"] or {}).get("addresses", ()):
                edges.extend((entry, item, node) for node in self._nodes(entry, item))
            if not function["called"] or number(entry) in stored:
                self.open.add(("function", entry))
        queue, waiting = deque(range(len(edges))), set(range(len(edges)))
        while queue:
            index = queue.popleft()
            waiting.discard(index)
            entry, item, node = edges[index]
            self._read.clear()
            found, unknown = self.resolve(entry, item["base"], item["offset"], item["steps"])
            # A store through a pointer goes to each place that the pointer can have.
            targets = [node] if node[0] != "store" else self._cells(entry, node[1])
            for value in self._read:
                self._used_by[value].add(index)
            for target in targets:
                before = len(self.values[target]), target in self.open
                self.values[target] |= found
                if unknown or len(self.values[target]) > MAX_TARGETS:
                    self.open.add(target)
                if len(self.values[target]) > MAX_TARGETS:
                    self.values[target] = set(sorted(self.values[target])[:MAX_TARGETS])
                if (len(self.values[target]), target in self.open) != before:
                    for other in sorted(self._used_by[target] - waiting):
                        waiting.add(other)
                        queue.append(other)

    def _nodes(self, entry: str, item: dict):
        if item["use"] == "returned":
            yield "result", entry
        elif item["use"] == "passed":
            callee = self.callee(item["callee"])
            if callee in self.join.functions:
                yield "parameter", callee, item["argument"]
        else:
            for place in item["to"]:
                yield "store", _Hashable(place)

    def _cells(self, entry: str, place: dict) -> list[tuple]:
        found, _ = self.resolve(entry, place, place["offset"], place["steps"])
        return [("cell", address) for address, _ in sorted(found)]

    def resolve(self, entry: str, base: dict, offset: int, steps) -> tuple[set, bool]:
        """Return the addresses of a base plus an offset, and whether there can be others."""
        kind, steps = base["kind"], frozenset(steps)
        if kind == "global":
            return {(offset, tuple(sorted(steps)))}, False
        if kind in ("parameter", "result"):
            node = (kind, entry, base["index"]) if kind == "parameter" else (kind, self.callee(base["function"]))
            self._read.add(node)
            found = self.values.get(node, set())
            unknown = node in self.open or (("function", entry) in self.open if kind == "parameter"
                                            else node[1] not in self.join.functions)
        elif kind == "loaded" and "from" in base:
            origin = base["from"]
            places, unknown = self.resolve(entry, origin, origin["offset"], origin["steps"])
            found = set()
            for address, by in places:
                for cell in self._elements(address, by):
                    self._read.add(("cell", cell))
                    if cell in self.join.pointers:
                        found.add((self.join.pointers[cell], ()))
                    found |= self.values.get(("cell", cell), set())
                    unknown |= ("cell", cell) in self.open
            if len(found) > MAX_TARGETS:
                found, unknown = set(sorted(found)[:MAX_TARGETS]), True
        else:
            return set(), True
        return {(address + offset, tuple(sorted(steps | set(by)))) for address, by in found}, unknown

    def _elements(self, address: int, steps) -> list[int]:
        if not steps:
            return [address]
        located = self.join.locate(address)
        step = max(steps)
        if located is None or step < 1:
            return [address]
        item, offset = located
        return [item.start + at for at in range(offset % step, item.length, step)][:MAX_ELEMENTS]


class _Hashable(dict):
    """A place in memory, used as a part of a key."""

    def __hash__(self):
        return id(self)

    def __eq__(self, other):
        return self is other


@dataclass
class _Use:
    """One access or address of a function, and how it was tied to a global."""

    function: str | None
    item: dict
    kind: str
    method: str
    steps: tuple = ()
    possible: bool = False
    # True if the pointer can also point at something that is not known.
    others: bool = False
    passed_to: str | None = None
    note: str | None = None
    could_be: tuple = ()


class _Rows:
    def __init__(self, join: Join, flow: _Flow):
        self.join, self.flow = join, flow
        self.found: dict[tuple, dict] = {}
        self.touched: set[tuple] = set()
        # The instructions whose use of a global the decompiled code shows.
        self.explained: set[tuple] = set()
        self.strides: dict[tuple, set] = defaultdict(set)
        # Where each struct type is in the globals.
        self.types: dict[str, list] = defaultdict(list)
        for start in join.ordered:
            for struct in join.globals[start].structs:
                self.types[struct["type"]].append((join.globals[start], struct))

    def all(self) -> list[dict]:
        for entry, function in self.join.functions.items():
            for item in (function["memory"] or {}).get("accesses", ()):
                self.access(entry, item, item["kind"], item["width"])
            for item in (function["memory"] or {}).get("addresses", ()):
                self.handed(entry, item)
        self.unseen()
        for place, address in sorted(self.join.pointers.items()):
            self.data(place, address)
        rows = _combine(self.found.values())
        rows.sort(key=lambda row: (number(row["global"].partition(":")[2]), row["offset"], row["function"] or "",
                                   row["access_kind"], row["method"], row["path"] or "", row["instructions"]))
        return rows

    def handed(self, entry, item) -> None:
        """Add the address that a function hands on, and what a library function does with it."""
        callee = self.flow.callee(item.get("callee"))
        function = self.join.functions.get(callee) or {"name": None, "memory": None}
        name = function["name"]
        self.access(entry, item, "addr", 1, name)
        if item["use"] != "passed" or (function["memory"] or {}).get("status") != "external":
            return
        kinds, size = _LIBRARY.get(name, ((), None))
        if item["argument"] < len(kinds):
            known = item["constant_arguments"].get(str(size)) if size is not None else None
            self.access(entry, item, kinds[item["argument"]], known or 1, name,
                        None if known else "The length is not known. Later bytes and fields can be used too.")

    def access(self, entry, item, kind, width, passed_to=None, note=None) -> None:
        base = item["base"]
        self.flow.forget()
        places, others = self.flow.resolve(entry, base, item["offset"], item["steps"])
        method = {"global": "direct", "loaded": "global-alias"}.get(base["kind"], "alias")
        if method == "direct" and not item["certain"]:
            method = "join"
        hit = False
        for address, steps in sorted(places):
            located = self.join.locate(address)
            if located is not None:
                hit = True
                self.row(_Use(entry, item, kind, method, steps, not item["certain"] or len(places) > 1, others,
                              passed_to, note), *located, width)
        # The type of the pointer says which globals it could be in, if nothing better is known.
        # A pointer that is only handed on says nothing about a field.
        if hit or "type" not in base or places and not others or (
                kind == "addr" and item["offset"] == base["type_offset"]):
            return
        inner = item["offset"] - base["type_offset"]
        homes = [(one, struct) for one, struct in self.types.get(base["type"], ()) if 0 <= inner < struct["length"]]
        if homes:
            one, struct = homes[0]
            names = tuple(f"{other.name}{'.' if part['path'][:1] not in ('', '[') else ''}{part['path']}"
                          for other, part in homes[1:])
            steps = tuple(sorted(set(item["steps"]) | {step for step, _ in struct["arrays"]}))
            self.row(_Use(entry, item, kind, "type", steps, True, True, passed_to, note, names),
                     one, struct["offset"] + inner, width)

    def row(self, use: _Use, one: Global, offset: int, width: int) -> None:
        """Add a row for each field of the global that these bytes are in."""
        width = max(1, min(width, one.length - offset))
        here = use.function, one.start
        self.touched.add((*here, None))
        self.explained.add((*here, use.item["instruction"]))
        struct = self.pointed(one, offset, use.item) if use.kind == "addr" else None
        if struct is not None:
            self.add(use, one, _starred(_numbered(struct, offset), struct["arrays"], use.steps),
                     [f"{one.address}+0x{offset:x}/{struct['length']}"], offset, struct["length"])
            return
        fields = one.at(offset, width)
        if not one.typed:
            self.strides[here].update((offset, width, step) for step in use.steps if step > 1)
            self.touched.update((*here, at) for at in range(offset, offset + min(width, 64)))
            self.add(use, one, None, [f"{one.address}+0x{offset:x}/{width}"], offset, width)
            return
        self.touched.update((*here, field[3]) for field in fields)
        # Members of a union lie over each other. Take those that have just these bytes, if there are any.
        just = [field for field in fields if field[:2] == (offset, width) and field[2] is None]
        over = [view[0] for field in fields if just and field not in just for view in field[4]]
        fields = just or fields
        if use.kind == "addr":
            fields = [field for field in fields if field[0] == offset or any(view[1] for view in field[4])] or fields
        if any(use.steps):
            self.touched.update((*here, _plain(view[0])) for field in fields for view in field[4])
        if use.kind != "addr" and "bits" in use.item:
            # Machine code reads and writes the bytes that hold a bit field. The code says which bits it means.
            mask = int(use.item["bits"], 16)
            named = [field for field in fields if field[2] is None or mask & self.mask(field, offset, width)]
            if fields and not named:
                return
            fields = named
        for field in fields[:MAX_FIELDS]:
            paths = [self.path(one, field, view, offset, use.steps) for view in field[4]]
            self.add(use, one, paths[0], [field[3]], field[0], width, paths if len(paths) > 1 else [], over)
        if len(fields) > MAX_FIELDS:
            rest = fields[MAX_FIELDS][0]
            self.add(replace(use, note="This also covers every field from this offset on."), one, None, [], rest,
                     offset + width - rest)
        elif not fields:
            # Bytes between two fields.
            self.add(use, one, None, [], offset, width)

    def mask(self, field, offset, width) -> int:
        """Return the bits of an access that a bit field has."""
        first, size = field[2]
        before = offset + width - field[0] - field[1] if self.join.big_endian else field[0] - offset
        mask = ((1 << size) - 1) << first
        return mask << 8 * before if before >= 0 else mask >> -8 * before

    def pointed(self, one, offset, item):
        """Return the struct that an address is the start of, if the pointer has that type."""
        wanted = (item.get("points_to") or {}).get("path")
        for struct in one.structs:
            at = offset - struct["offset"]
            if struct["type"] == wanted and at >= 0:
                for step, count in struct["arrays"]:
                    at -= min(at // step, count - 1) * step
                if at == 0:
                    return struct
        return None

    def path(self, one, field, view, offset, steps) -> str:
        """Return the path, with * for an index that the code chooses."""
        path, array = view
        if array:
            first, size = array
            path += "[*]" if size in steps else f"[{first + max(0, offset - field[0]) // size}]"
        if not steps or "[" not in path:
            return path
        # The struct that has the field says how far apart the elements of each array are.
        best = None
        for struct in one.structs:
            if struct["arrays"] and _plain(path).startswith(struct["path"].replace("[*]", "[]")):
                if best is None or len(struct["path"]) > len(best["path"]):
                    best = struct
        return path if best is None else _starred(path, best["arrays"], steps)

    def add(self, use: _Use, one: Global, path, keys, offset, width, paths=(), over=()) -> None:
        item, handed = use.item, use.item.get("use")
        key = (use.function, one.start, path, offset, tuple(keys), use.kind, use.method, use.steps, use.passed_to,
               handed)
        row = self.found.get(key)
        if row is None:
            function = self.join.functions.get(use.function)
            row = self.found[key] = {
                "format": FORMAT, "kind": "global_access",
                "function": f"function:{use.function}" if use.function else None,
                "function_name": function and function["name"],
                "global": f"global:{one.address}", "global_name": one.name, "path": path, "keys": keys,
                "offset": offset, "width": width, "access_kind": use.kind, "method": use.method,
                "indexed": bool(use.steps), "steps": list(use.steps), "possible": use.possible, "others": use.others,
                "instructions": [],
            }
            for label, value in (("use", handed if use.kind == "addr" else None), ("passed_to", use.passed_to),
                                 ("note", use.note), ("could_be", list(use.could_be)), ("paths", list(paths)),
                                 ("overlaps", list(over)), ("stored_value", item.get("stored_value"))):
                if value not in (None, []):
                    row[label] = value
        elif row.get("stored_value") != item.get("stored_value"):
            row.pop("stored_value", None)
        row["width"] = max(row["width"], width)
        row["possible"] = row["possible"] and use.possible
        row["others"] = row["others"] or use.others
        if item["instruction"] not in row["instructions"]:
            row["instructions"].append(item["instruction"])

    def unseen(self) -> None:
        """Add the references that the decompiled code does not show."""
        for address, entry, source, kind in self.join.references:
            located, function = self.join.locate(address), self.join.functions.get(entry)
            if located is None or function is None or function["target"]:
                continue
            one, offset = located
            here = entry, one.start
            use = _Use(entry, {"instruction": source},
                       {"READ": "read", "WRITE": "write", "READ_WRITE": "rmw"}.get(kind, "addr"), "reference")
            if (*here, source) in self.explained or use.kind == "addr" and (*here, None) in self.touched:
                continue
            if not one.typed:
                if (*here, offset) not in self.touched and not any(
                        (offset - at) % step < width for at, width, step in self.strides[here]):
                    self.add(use, one, None, [f"{one.address}+0x{offset:x}/1"], offset, 1)
                continue
            for field in one.at(offset, 1)[:1]:
                path = field[4][0][0]
                if (*here, field[3]) not in self.touched and (*here, _plain(path)) not in self.touched:
                    self.add(use, one, self.path(one, field, field[4][0], offset, ()), [field[3]], field[0], field[1])

    def data(self, place: int, address: int) -> None:
        """Add a pointer that the program itself stores in one global and that points at another."""
        located = self.join.locate(address)
        if located is None or self.join.locate(place) is None:
            return
        one, offset = located
        fields = one.at(offset, 1)[:1]
        use = _Use(None, {"instruction": f"{place:0{len(one.address.rpartition(':')[2])}x}"}, "addr", "data")
        self.add(use, one, self.path(one, fields[0], fields[0][4][0], offset, ()) if fields else None,
                 [fields[0][3] if fields else f"{one.address}+0x{offset:x}/1"], offset, 1)


def _plain(path: str) -> str:
    return _ELEMENT.sub("[]", path)


def _starred(path: str, arrays, steps) -> str:
    """Put * for each index whose elements are as far apart as a step of the code."""
    if not steps:
        return path
    chosen = [step in steps for step, _ in arrays]
    if not any(chosen):
        # An index can go by a part or a multiple of an element.
        chosen = [any(by % step == 0 or step % by == 0 and by > 1 for by in steps if by) for step, _ in arrays]
        # Or by a sum of elements of more than one array.
        chosen = chosen if any(chosen) else [True] * len(arrays)
    order = iter(chosen)
    return _ELEMENT.sub(lambda match: "[*]" if next(order) else match[0], path, count=len(arrays))


def _numbered(struct: dict, offset: int) -> str:
    """Return the path of a struct with the numbers of the elements that this offset is in."""
    path, at = struct["path"], offset - struct["offset"]
    for step, count in struct["arrays"]:
        index = min(at // step, count - 1)
        at -= index * step
        path = path.replace("[*]", f"[{index}]", 1)
    return path


def _combine(rows) -> list[dict]:
    """Make one row of a read and a write of the same field in one function."""
    result, pairs = [], {}
    for row in rows:
        if row["access_kind"] in ("read", "write") and row["function"]:
            key = (row["function"], row["global"], row["path"], tuple(row["keys"]), row["offset"], row["method"],
                   row["indexed"], row.get("passed_to"), row.get("note"))
            other = pairs.setdefault(key, row)
            if other is not row and other["access_kind"] != row["access_kind"]:
                other["access_kind"] = "rmw"
                other["width"] = max(other["width"], row["width"])
                other["possible"] = other["possible"] or row["possible"]
                other["steps"] = sorted(set(other["steps"]) | set(row["steps"]))
                other["instructions"] = sorted(set(other["instructions"]) | set(row["instructions"]))
                if "stored_value" in row:
                    other["stored_value"] = row["stored_value"]
                continue
        result.append(row)
    return result
