"""Join what each function does with memory to the fields of the global structs.

The Ghidra script records, per function, the reads and writes through a base (a global, a
parameter, a pointer that was read from somewhere, the result of a call) and the addresses that
the function passes, stores or returns. This module follows those addresses from function to
function, so that a write through a parameter is listed at the field of the global that the
callers pass. It reads only the records of the export.
"""

import bisect
import math
import re
from collections import defaultdict, deque
from dataclasses import dataclass, replace

from .elf_symbols import CONSTANTS

FORMAT = "spt.ghidra-global-access/1-draft"
PATH = "derived/global_access-00001.jsonl"
# A value that can point at more places than this is treated as not known. It keeps the first ones.
MAX_TARGETS = 64
# A pointer that is read with an index can come from each of these many elements of an array.
MAX_ELEMENTS = 1024
MAX_FIELDS = 64
# Globals with the same struct type that one access by type is listed for.
MAX_HOMES = 8
# The most bytes that one instruction reads or writes.
MAX_WIDTH = 64
# The most unused bytes between two globals that are next to each other.
MAX_GAP = 32
# What the arguments of a library function are used for, and which argument gives the length.
LIBRARY = {name: (kinds, length) for names, kinds, length in (
    ("memset __memset_chk", ("write",), 2),
    ("bzero __aeabi_memset __aeabi_memset4 __aeabi_memset8 __aeabi_memclr __aeabi_memclr4 __aeabi_memclr8",
     ("write",), 1),
    ("gets sprintf snprintf vsnprintf __sprintf_chk __snprintf_chk", ("write",), None),
    ("strcpy strcat stpcpy strncpy strncat strlcpy strlcat __strcpy_chk __strncpy_chk __strcat_chk",
     ("write", "read"), None),
    ("memcpy memmove __memcpy_chk __memmove_chk __aeabi_memcpy __aeabi_memcpy4 __aeabi_memcpy8 __aeabi_memmove "
     "__aeabi_memmove4 __aeabi_memmove8", ("write", "read"), 2),
    ("memcmp bcmp", ("read", "read"), 2),
    ("strcmp strncmp strcasecmp strncasecmp", ("read", "read"), None),
    ("read recv pread recvfrom __read_chk", (None, "write"), 2),
    ("write send pwrite sendto", (None, "read"), 2),
    ("fgets", ("write",), 1),
    ("fread", ("write",), None),
    ("fwrite", ("read",), None),
    ("strlen strnlen strdup strchr strrchr memchr puts atoi atol strtol strtoul", ("read",), None),
) for name in names.split()}
_ELEMENT = re.compile(r"\[(\d+)\]")


def number(address: str) -> int | None:
    """Return an address of the program's own memory as a number."""
    try:
        return int(address.rpartition(":")[2], 16)
    except ValueError:
        return None


def _unsigned(item, low: int, high: int) -> None:
    """Make the signed addresses of globals in a function's memory the ones that the globals have.

    What is negative and not between low and high is a distance, such as the start of an index before the first element.
    The offset can be an address beside an anchor that is only the first value of an index.
    """
    def fixed(value: int) -> int:
        return value + (1 << 64) if value < 0 and low <= value + (1 << 64) <= high else value

    if isinstance(item, list):
        for one in item:
            _unsigned(one, low, high)
    elif isinstance(item, dict):
        if item.get("kind") == "global" or (item.get("base") or {}).get("kind") == "global" or "values" in item:
            anchored = item.get("anchor", 0) < 0 <= fixed(item.get("anchor", 0))
            item.update({key: fixed(item[key]) for key in ("offset", "anchor") if key in item})
            if anchored and item["offset"] < 0:
                # An index that starts far before the list. It counts from the same address.
                item["offset"] += 1 << 64
            if walk := item.get("next"):
                walk["at"] = fixed(walk["at"])
        for one in item.values():
            _unsigned(one, low, high)


@dataclass(eq=False)
class _Array:
    """An array of structs or of rows in a global. Its start counts in the first element of each array around it."""

    start: int
    stride: int
    count: int
    parent: "_Array | None" = None

    def fold(self, position: int) -> int | None:
        """Return the same place in the first element, or None if it is not in this array."""
        if self.parent is not None:
            position = self.parent.fold(position)
        if position is None or not self.start <= position < self.start + self.stride * self.count:
            return None
        return self.start + (position - self.start) % self.stride

    def begin(self, position: int) -> int:
        """Return where this array starts, in the element of the arrays around it that has this position."""
        return self.start + (position - self.parent.fold(position) if self.parent is not None else 0)


class Global:
    """One global: its fields in the order of their offsets."""

    def __init__(self, record: dict):
        self.address = record["address"]
        self.id = record["id"]
        self.start = number(record["address"])
        self.length = record["length"]
        self.name = record["label"] or record["address"]
        self.structs = record.get("structs", [])
        self.typed = record.get("typed", False)
        # True if the program says how long it is. Other globals are only the data that Ghidra found.
        self.sized = self.typed or record.get("length_from") == "symbol"
        # Long arrays of structs. Every element has the same fields, so only those of the first are kept.
        self.long = record.get("long_arrays", [])
        self.fields: list[tuple] = []
        # The type of each field, by its key.
        self.kinds: dict[str, str | None] = {}
        self._starts: list[int] = []
        self._longest = 0
        self._kept: dict[tuple, object] = {}
        self._by_path = {_plain(struct["path"].replace("[*]", "[]")): struct
                         for struct in self.structs if struct["arrays"]}
        self.arrays: dict[str, _Array] = {}
        for struct in self.structs:
            path = struct["path"]
            if path.endswith("[*]") and path not in self.arrays:
                around = path[:-3].rfind("[*]")
                parent = self.arrays.get(path[:around + 3]) if around >= 0 else None
                self.arrays[path] = _Array(struct["offset"], max(1, struct["arrays"][-1][0]), struct["arrays"][-1][1],
                                           parent)

    def add(self, rows: list) -> None:
        for row in rows:
            if any(one["offset"] + one["element_length"] <= row["offset"]
                   < one["offset"] + one["element_length"] * one["elements"] for one in self.long):
                continue
            bits = None if row["bit_offset"] is None else (row["bit_offset"], row["bit_size"])
            self.kinds[row["key"]] = _ELEMENT.sub("", row["views"][0].get("type", "")) if row["views"] else None
            self.fields.append((row["offset"], row["length"], bits, row["key"],
                                tuple((view["path"], _slice(view)) for view in row["views"])))

    def ready(self) -> None:
        self.fields.sort(key=lambda field: (field[0], field[1]))
        self._starts = [field[0] for field in self.fields]
        self._longest = max((field[1] for field in self.fields), default=0)

    def _once(self, make, *key):
        """Answer the same question only once. Many functions use the same fields."""
        key = (make.__name__, *key)
        if key not in self._kept:
            if len(self._kept) > 100_000:
                self._kept.clear()
            self._kept[key] = make(*key[1:])
        return self._kept[key]

    def at(self, offset: int, width: int) -> list[tuple]:
        """Return the fields that have any of these bytes."""
        return self._once(self._at, offset, width)

    def _at(self, offset: int, width: int) -> list[tuple]:
        for one in self.long:
            begin, size = one["offset"], one["element_length"]
            end = begin + size * one["elements"]
            first, last = max(offset, begin), min(offset + width, end)
            if first < last and (first - begin) // size != (last - 1 - begin) // size:
                # More than one element. One field stands for the same field in all of them.
                before = self.at(offset, begin - offset) if offset < begin else []
                after = self.at(end, offset + width - end) if offset + width > end else []
                return before + [field for field in (self._across(each, one, first, last)
                                                     for each in self.at(begin, size)) if field] + after
            index = (offset - begin) // size
            if 0 < index < one["elements"]:
                by = index * one["element_length"]
                return [self._moved(field, by, one["path"], index) for field in self.at(offset - by, width)]
        first = bisect.bisect_left(self._starts, offset - self._longest + 1)
        last = bisect.bisect_left(self._starts, offset + width)
        return [field for field in self.fields[first:last] if field[0] + field[1] > offset]

    def _across(self, field: tuple, one: dict, first: int, last: int) -> tuple | None:
        """Return a field of the first element for all elements that have it in the bytes from first to last."""
        place, length, bits, key, views = field
        begin, size = one["offset"], one["element_length"]
        place += (first - begin) // size * size
        place += size if place + length <= first else 0
        if place >= last:
            return None
        count = (last - 1 - place) // size
        start = f"{one['path']}[0]"
        return place, count * size + length, bits, key, tuple(
            (f"{one['path']}[*]{path[len(start):]}" if path.startswith(start) else path, slice_)
            for path, slice_ in views)

    def _moved(self, field: tuple, by: int, path: str, index: int) -> tuple:
        """Return the same field in a later element."""
        place, length, bits, key, views = field
        first = f"{path}[0]"
        views = tuple((f"{path}[{index}]{name[len(first):]}" if name.startswith(first) else name, of)
                      for name, of in views)
        return place + by, length, bits, f"{self.address}+0x{place + by:x}/{key.partition('/')[2]}", views

    def around(self, position: int) -> list[_Array]:
        """Return the arrays that have this position, the outer ones first."""
        return self._once(self._around, position)

    def _around(self, position: int) -> list[_Array]:
        return [array for array in self.arrays.values() if array.fold(position) is not None]

    def starting(self, position: int) -> list[dict]:
        """Return the structs that start here, the longest first."""
        return self._once(self._starting, position)

    def _starting(self, position: int) -> list[dict]:
        found = []
        for struct in self.structs:
            at = position - struct["offset"]
            if at >= 0:
                for step, count in struct["arrays"]:
                    at -= min(at // step, count - 1) * step
                if at == 0:
                    found.append(struct)
        return sorted(found, key=lambda struct: -struct["length"])

    def scalars(self, position: int) -> list[tuple]:
        """Return (start, bytes, bytes of one element) of each array of numbers that has this position."""
        return [(field[0], field[1], view[1][1]) for field in self.at(position, 1) for view in field[4] if view[1]]

    def settle(self, anchor: int, position: int, steps: tuple, width: int, loop: bool) -> tuple[int, bool]:
        """Return an offset in the array that an index chooses from, and whether that array is certain.

        The compiler adds a constant to an index: for list[i - 1].high the sum starts before the list.
        """
        position, certain = self._settle(anchor, position, steps, width)
        if not certain and self.typed and not loop:
            # No array is where the sum starts. If only one array has such elements, the code means that one.
            fitting = self._once(self._fitting, steps, width)
            if len(fitting) == 1:
                begin, size = fitting[0]
                position = begin + (position - begin) % size
        return position, certain

    def after(self, position: int, steps: tuple) -> tuple[int, int] | None:
        """Return the end of the array that an index can already have left, and the bytes of one element.

        For next[i - 3] the sum starts near the end of the array before it. The code does not say which one it means.
        """
        for begin, length, size in self.scalars(position):
            if size in steps:
                return (begin + length, size) if position - begin >= max(size, length / 2) else None
        for array in self.around(position):
            begin = array.begin(position)
            if array.stride in steps and position - begin >= array.stride * max(1, array.count / 2):
                return begin + array.stride * array.count, array.stride
        return None

    def begins(self, position: int, size: int) -> bool:
        """True if an array with elements of this size starts here."""
        return any(start == position and of == size for start, _, of in self.scalars(position)) or any(
            array.stride == size and array.begin(position) == position for array in self.around(position))

    def _fitting(self, steps: tuple, width: int) -> list[tuple]:
        """Return (start, bytes of one element) of each array that these steps can go through."""
        found = {(array.start, array.stride) for array in self.arrays.values() if array.stride >= width}
        found.update((field[0], view[1][1]) for field in self.fields for view in field[4]
                     if view[1] and view[1][1] >= width)
        return sorted(one for one in found if one[1] in steps) or sorted(
            one for one in found if any(step > 1 and step % one[1] == 0 for step in steps))

    def _settle(self, anchor: int, position: int, steps: tuple, width: int) -> tuple[int, bool]:
        if not steps or not self.typed:
            return position, not steps or self.typed
        chosen = [array for array in self.around(anchor) if array.stride in steps]
        if chosen:
            begin, array = chosen[0].begin(anchor), chosen[0]
            if not begin <= position < begin + array.stride * array.count:
                position = begin + (position - begin) % array.stride
        elif any(size in steps and position < begin == anchor for begin, _, size in self.scalars(anchor)):
            # For list[i - 1] the sum starts before the list, but the code names the list.
            size = next(size for _, _, size in self.scalars(anchor) if size in steps)
            position = anchor + (position - anchor) % size
        elif not any(size in steps for _, _, size in self.scalars(position)) and not any(
                array.stride in steps for array in self.around(position)):
            for begin, length, size in self.scalars(anchor):
                if size in steps and not begin <= position < begin + length:
                    position = begin + (position - begin) % size
        sizes = {array.stride for array in self.around(position)} | {size for _, _, size in self.scalars(position)}
        whole = [array.stride for array in self.around(position) if array.stride > width]
        # Some code gives only the number of the element, not how far apart they are. A loop can take more than one.
        return position, all(step in sizes or step == 1 and width in sizes or any(step % size == 0 for size in whole)
                             for step in steps)

    def named(self, path: str) -> dict | None:
        """Return the innermost struct in an array that has this path."""
        plain = _plain(path)
        while plain:
            if plain in self._by_path:
                return self._by_path[plain]
            cut = max(plain.rfind("."), plain.rfind("["))
            if cut <= 0 and not plain.startswith("["):
                return None
            # "a[]" ends with an element, "a[].b" with a member.
            plain = plain[:cut] if cut > 0 else ""
        return None


class Join:
    """The records of one export, and the rows that follow from them."""

    def __init__(self, big_endian: bool = False, blocks: list | None = None, pointer_size: int = 8) -> None:
        self.big_endian, self.pointer_size = big_endian, pointer_size
        # Tables of pointers where Ghidra has no array: the address, the bytes of an element, and their number.
        self.tables: dict[int, tuple[int, int]] = {}
        self.blocks = [(number(block["start"]), number(block["end"]), block["execute"]) for block in blocks or ()
                       if block["loaded"]]
        # Memory that the running program cannot write. An export from before `write` was in it has none.
        self.constant = [(start, end) for start, end in ((number(block["start"]), number(block["end"])) for block in blocks or ()
                                                        if block["loaded"] and block.get("write") is False) if start is not None]
        self._writable: dict[int, bool] = {}
        # Sections for constants that can be executed. rows() takes them for data if no function is in them.
        self.constants = {number(block["start"]) for block in blocks or () if CONSTANTS.fullmatch(block.get("name", ""))}
        # The export gives the place of a global as a signed number of 64 bits. A kernel is in the upper half.
        # The part of the upper half that the program uses, with room for an index that starts before or ends after it.
        upper = [(start, end) for start, end, _ in self.blocks if start is not None and end is not None and end >> 63 == 1]
        self.high = (max(1 << 63, min(start for start, _ in upper) - (1 << 16)),
                     max(end for _, end in upper) + (1 << 16)) if upper else None
        self.globals: dict[int, Global] = {}
        self.functions: dict[str, dict] = {}
        self.references: list[tuple] = []
        # Where a pointer is stored in the program itself: its address and the address in it.
        self.pointers: dict[int, int] = {}
        # The size and the members of each struct type.
        self.structs: dict[str, tuple[int, list]] = {}
        # Which addresses each pointer can have. rows() makes it.
        self.flow: Flow | None = None
        self._rows: dict[str, list] = defaultdict(list)
        self.ordered: list[int] = []

    def add(self, record: dict) -> None:
        """Keep what the join needs of one record. Records can come in any order."""
        kind = record["kind"]
        if kind == "function":
            complete = record["status"] == "complete"
            if self.high and complete and record.get("memory"):
                _unsigned(record["memory"], *self.high)
            self.functions[record["id"].partition(":")[2]] = {
                "name": record["name"],
                "memory": record.get("memory") if complete else None,
                "target": (record.get("thunk_final_target") or {}).get("address") if complete else None,
                "called": bool(record.get("callers")) if complete else False,
            }
        elif record["status"] != "complete":
            return
        elif kind == "data_type":
            if record.get("members"):
                self.structs[record["path"]] = record["size"], record["members"]
        elif kind == "global":
            start = number(record["address"])
            # Data in a longer global that has no type is a part of that global.
            # Nobody's code uses the tables that the loader reads.
            if start is not None and not record.get("inside") and not record.get("fields_left_out"):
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

    def writable(self, address: int) -> bool:
        """False if the program cannot write there, such as to a constant text."""
        if address not in self._writable:
            self._writable[address] = not any(start <= address <= end for start, end in self.constant)
        return self._writable[address]

    def unlisted(self, address: int, width: int, outside: bool = False) -> Global | None:
        """Return a place in the program where Ghidra has no data, or a place outside of the program."""
        code = next((code for start, end, code in self.blocks if start is not None and start <= address <= end), None)
        if code or (code is None) != outside:
            return None
        return Global({"address": f"{address:08x}", "id": None, "length": width, "label": None})

    def place(self, address: int, steps: tuple, anchor: int, width: int = 1,
              loop: bool = False) -> tuple[Global, int, bool] | None:
        """Return the global that an address is in, the offset, and whether the global is certain.

        The anchor says which global the code means: with an index, the address alone can be in another one.
        """
        meant = self.locate(anchor)
        if meant is not None and meant[0].sized:
            one, start = meant
            offset, certain = one.settle(start, start + address - anchor, steps, width, loop)
            if 0 <= offset < max(1, one.length):
                return one, offset, certain
            if offset == one.length and not steps:
                # The end of an array, to compare with.
                return None
            if steps and not one.typed:
                return one, start + (address - anchor) % max(1, min(steps)), False
        before = meant is not None and not meant[0].sized and bool(steps) and address < anchor
        if before:
            # For list[i - 1] the sum starts before the list. The use is in the list.
            address = anchor + (address - anchor) % max(1, min(steps))
        found = self.locate(address)
        index = bisect.bisect_right(self.ordered, address)
        if found is None and steps and index < len(self.ordered):
            # The sum starts in the unused bytes before a list.
            one, size = self.globals[self.ordered[index]], min(steps)
            if one.sized and size > 1 and one.start - address <= max(size, MAX_GAP) and (
                    not one.typed or one.begins(0, size)):
                return one, (address - one.start) % size, False
        if found is None:
            one = self.unlisted(address, width)
            return None if one is None else (one, 0, not steps)
        return *found, not before and (meant is None or not meant[0].sized)

    def neighbour(self, one: Global, offset: int, steps: tuple) -> tuple[Global, int] | None:
        """Return the place in the next array, if an index near the end of an array can mean that one."""
        left = one.after(offset, steps) if one.typed else None
        if left is None:
            return None
        end, size = left
        into = (offset - end) % size
        if end < one.length:
            return (one, end + into) if one.begins(end, size) else None
        index = bisect.bisect_right(self.ordered, one.start)
        if index < len(self.ordered):
            other = self.globals[self.ordered[index]]
            gap = other.start - one.start - end
            if other.typed and 0 <= gap < MAX_GAP and other.begins(0, size):
                return other, (offset - end - gap) % size
        return None

    def unbounded(self, address: int) -> bool:
        """True for a table of pointers of which the program does not say how long it is."""
        if address not in self.tables:
            return False
        found = self.locate(address)
        # Ghidra can show only the first pointer of a table.
        return found is None or not found[0].sized or found[0].length <= self.tables[address][0]

    def locate(self, address: int) -> tuple[Global, int] | None:
        """Return the global that has this byte, and the offset in it."""
        index = bisect.bisect_right(self.ordered, address) - 1
        if index >= 0:
            found = self.globals[self.ordered[index]]
            if address < found.start + max(1, found.length):
                return found, address - found.start
        return None

    def rows(self, tick=lambda *_: None) -> list[dict]:
        """Return every row, in a fixed order. It calls tick again and again, to show that it goes on.

        Where it goes through the functions, tick gets the number of those done and of all.
        """
        for start, chunks in self._rows.items():
            for chunk in chunks:
                if start in self.globals:
                    self.globals[start].add(chunk)
        self._rows.clear()
        for item in self.globals.values():
            item.ready()
        self.ordered = sorted(self.globals)
        # The rows must not depend on the order of the records.
        self.functions = dict(sorted(self.functions.items()))
        for function in self.functions.values():
            for table in (function["memory"] or {}).get("tables", ()):
                start, step = table["offset"], table["step"]
                self.tables[start] = step, len(table["values"])
                for index, value in enumerate(table["values"]):
                    if value:
                        self.pointers.setdefault(start + index * step, value)
        entries = sorted(at for entry in self.functions if "::" not in entry and (at := number(entry)) is not None)
        self.blocks = [(start, end, code and not (start in self.constants
                                                  and bisect.bisect_left(entries, start) == bisect.bisect_right(entries, end)))
                       for start, end, code in self.blocks]
        self.stored = sorted(self.pointers)
        self.flow = Flow(self, tick)
        return _Rows(self, self.flow, tick).all()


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


def _first(values):
    """Return what a pointer keeps of its values."""
    return values if len(values) <= MAX_TARGETS else frozenset(sorted(values)[:MAX_TARGETS])


class Flow:
    """Which addresses each parameter, each result and each stored pointer can have.

    A value is a set of (address, steps, anchor), see Join.place. `open` has the values that can also be something else:
    a parameter of a function that nobody is seen to call, or a pointer from unknown memory.
    """

    def __init__(self, join: Join, tick):
        self.join, self.tick = join, tick
        self.values: dict[tuple, frozenset] = {}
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
        # A function whose address is used can be called from anywhere.
        used = set(self.join.pointers.values())
        for function in functions.values():
            used.update(item["offset"] for item in (function["memory"] or {}).get("addresses", ())
                        if item["base"]["kind"] == "global")
        # The lowest bit of an Arm address can choose the instruction set.
        used |= {address - 1 for address in used if address & 1}
        # Follow only what can end in a global: seed with the edges of all functions.
        edges = []
        for entry, function in functions.items():
            memory = function["memory"] or {}
            for item in memory.get("addresses", ()):
                edges.extend((entry, item, node) for node in self._nodes(entry, item))
            for callee, argument in memory.get("open_arguments", ()):
                self.open.add(("parameter", self.callee(callee), argument))
            if memory.get("open_result"):
                self.open.add(("result", entry))
            # A pointer that is stored and of which nothing is known, such as new memory.
            known = {item["instruction"] for item in memory.get("addresses", ())
                     if item["use"] == "stored" and not item["others"]}
            edges.extend((entry, _NOWHERE, ("store", _Hashable({**item["base"], **{
                key: item[key] for key in ("offset", "steps", "anchor")}}))) for item in memory.get("accesses", ())
                if item["kind"] == "write" and item["width"] == self.join.pointer_size
                and "stored_value" not in item and item["instruction"] not in known)
            if not function["called"] or number(entry) in used:
                self.open.add(("function", entry))
        queue, waiting = deque(range(len(edges))), set(range(len(edges)))
        while queue:
            index = queue.popleft()
            waiting.discard(index)
            self.tick()
            entry, item, node = edges[index]
            self._read.clear()
            found, unknown = self.resolve(entry, item["base"], item)
            # A store through a pointer goes to each place that the pointer can have.
            targets = [node] if node[0] != "store" else self._cells(entry, node[1])
            for value in self._read:
                self._used_by[value].add(index)
            # The elements of an array mostly have the same values. They share one set, which gets the new ones once.
            done: dict[int, tuple] = {}
            for target in targets:
                kept, before = self.values.get(target, _NO_VALUES), target in self.open
                if id(kept) not in done:
                    every = kept | found
                    first = _first(every)
                    done[id(kept)] = kept, first, len(first) < len(every)
                _, self.values[target], cut = done[id(kept)]
                if unknown or cut:
                    self.open.add(target)
                # A full node can still get earlier places. Following each of those took a large program many times as long.
                if len(self.values[target]) != len(kept) or (target in self.open) != before:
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
        # When the program stores, the pointer is not a place that it cannot write.
        found, _ = self.resolve(entry, place, place)
        ranges = dict.fromkeys(self._elements(*value) for value in sorted(found))
        return [("cell", cell) for cells in ranges if cells and self.join.writable(cells[0]) for cell in cells[:MAX_ELEMENTS]]

    def _shown(self, entry: str) -> bool:
        """False for a function whose code the export does not have, such as malloc."""
        memory = (self.join.functions.get(entry) or {}).get("memory")
        return memory is not None and memory.get("status") != "external"

    def resolve(self, entry: str, base: dict, at: dict) -> tuple[set, bool]:
        """Return the values of a base plus an offset, and whether there can be others."""
        kind, offset, steps = base["kind"], at["offset"], tuple(sorted(at["steps"]))
        if base.get("next"):
            return self._list(entry, base, at)
        if kind == "global":
            return {(offset, steps, at["anchor"])}, False
        if kind in ("parameter", "result"):
            node = (kind, entry, base["index"]) if kind == "parameter" else (kind, self.callee(base["function"]))
            self._read.add(node)
            found = self.values.get(node, _NO_VALUES)
            unknown = node in self.open or (("function", entry) in self.open if kind == "parameter"
                                            else not self._shown(node[1]))
        elif kind == "loaded" and "from" in base:
            places, unknown = self.resolve(entry, base["from"], base["from"])
            found, others = self.loaded(places)
            unknown |= others
            if len(found) > MAX_TARGETS:
                found, unknown = _first(found), True
        else:
            return set(), True
        result = set()
        for address, by, anchor in found:
            value = (address + offset, tuple(sorted({*steps, *by})),
                     address + at["anchor"] if steps and not by else anchor)
            if self._inside(*value):
                result.add(value)
        return result, unknown

    def loaded(self, places) -> tuple[set, bool]:
        """Return the addresses that the program or a function stores at these places, and if there can be others."""
        found, unknown, seen = set(), False, set()
        ranges = set()
        for value in places:
            cells = self._elements(*value)
            # Nothing says how long a table is that Ghidra did not find.
            unknown |= len(cells) > MAX_ELEMENTS or bool(value[1]) and self.join.unbounded(value[0])
            ranges.add(cells)
        # Many places can lead to the elements of one array.
        for cells in ranges:
            for cell in cells[:MAX_ELEMENTS]:
                node = "cell", cell
                self._read.add(node)
                values = self.values.get(node, _NO_VALUES)
                if id(values) not in seen:
                    seen.add(id(values))
                    found |= values
                unknown |= node in self.open
            if cells:
                stored = self.join.stored
                for index in range(bisect.bisect_left(stored, cells[0]), bisect.bisect_right(stored, cells[-1])):
                    if stored[index] in cells:
                        value = self.join.pointers[stored[index]]
                        found.add((value, (), value))
        return found, unknown

    def _list(self, entry: str, base: dict, at: dict) -> tuple[set, bool]:
        """Return the values of a pointer that a loop moves along a list."""
        start = base["next"]["at"]
        first = {**base, "next": None}
        found, unknown = self.resolve(entry, first, {"offset": start, "steps": [], "anchor": start})
        waiting = sorted(found)
        while waiting:
            address, steps, anchor = waiting.pop()
            for place, by in base["next"]["links"]:
                addresses, others = self.loaded([(address + place, steps, anchor)])
                unknown |= others
                for value, more, of in sorted(addresses):
                    value = value + by, more, of
                    if value not in found and self._inside(*value):
                        found.add(value)
                        waiting.append(value)
            if len(found) > MAX_TARGETS:
                found, unknown = _first(found), True
                break
        more = at["offset"] - start
        steps = tuple(sorted(at["steps"]))
        return {(address + more, tuple(sorted({*steps, *by})), anchor) for address, by, anchor in found}, unknown

    def _inside(self, address: int, steps: tuple, anchor: int) -> bool:
        """False for a pointer that left its global, as in a function that calls itself for the next element."""
        meant = self.join.locate(anchor)
        return steps or meant is None or not meant[0].sized or (
            0 <= meant[1] + address - anchor <= meant[0].length)

    def _elements(self, address: int, steps: tuple, anchor: int):
        """Return the place of each element that the steps can lead to."""
        if not steps:
            return range(address, address + 1)
        if self.join.unbounded(address):
            step, count = self.join.tables[address]
            return range(address, address + step * count, step)
        located = self.join.place(address, steps, anchor)
        if located is None:
            return range(0)
        item, offset, _ = located
        step = max(1, math.gcd(*steps))
        return range(item.start + offset % step, item.start + max(1, item.length), step)


_NO_VALUES: frozenset = frozenset()
# Where a pointer comes from of which nothing is known.
_NOWHERE = {"base": {"kind": "unknown"}, "offset": 0, "steps": [], "anchor": 0}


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
    could_be_count: int = 0
    # The struct that the pointer has, and the offset in it.
    struct: tuple | None = None


class _Rows:
    def __init__(self, join: Join, flow: Flow, tick):
        self.join, self.flow, self.tick = join, flow, tick
        self.found: dict[tuple, dict] = {}
        self.touched: set[tuple] = set()
        # The fields that each function is known to read, and those that it is known to write.
        self.seen: dict[str, set] = {"read": set(), "write": set()}
        # The instructions whose use of a global the decompiled code shows.
        self.explained: set[tuple] = set()
        self.strides: dict[tuple, set] = defaultdict(set)
        # The references of each function to the address of something.
        self.referenced: dict[str, set] = defaultdict(set)
        for address, entry, _, kind in join.references:
            if kind == "DATA":
                self.referenced[entry].add(address)
        self.named: dict[str, set] = {}
        self.ends: dict[str, set] = {}
        self.found_homes: dict[tuple, tuple] = {}
        # Where each struct type is in the globals.
        self.types: dict[str, list] = defaultdict(list)
        for start in join.ordered:
            for struct in join.globals[start].structs:
                self.types[struct["type"]].append((join.globals[start], struct))

    def all(self) -> list[dict]:
        for at, (entry, function) in enumerate(self.join.functions.items()):
            self.tick(at, len(self.join.functions))
            for item in (function["memory"] or {}).get("accesses", ()):
                if function["name"] in LIBRARY and item["base"]["kind"] != "global":
                    # The rows of its callers say what it does with what they pass.
                    continue
                self.access(entry, item, item["kind"], item["width"])
            for item in (function["memory"] or {}).get("addresses", ()):
                self.handed(entry, item)
        self.unseen()
        for place, address in sorted(self.join.pointers.items()):
            self.data(place, address)
        rows = _combine(self.found.values())
        rows.sort(key=lambda row: (number(row["address"]), row["global"] or "", row["function"] or "",
                                   row["access_kind"], row["method"], row["path"] or "", row["instructions"]))
        return rows

    def handed(self, entry, item) -> None:
        """Add the address that a function hands on, and what a library function does with it."""
        callee = self.flow.callee(item.get("callee"))
        function = self.join.functions.get(callee) or {"name": None, "memory": None}
        name = function["name"]
        self.access(entry, item, "addr", 1, name)
        if item["use"] != "passed":
            return
        kinds, size = LIBRARY.get(name, ((), None))
        if item["argument"] < len(kinds) and kinds[item["argument"]]:
            known = item["constant_arguments"].get(str(size)) if size is not None else None
            self.access(entry, item, kinds[item["argument"]], known or 1, name,
                        None if known else "The length is not known. Later bytes and fields can be used too.")

    def access(self, entry, item, kind, width, passed_to=None, note=None) -> None:
        base = item["base"]
        self.flow.forget()
        values, others = self.flow.resolve(entry, base, item)
        others |= item["others"]
        method = {"global": "direct", "loaded": "global-alias"}.get(base["kind"], "alias")
        if method == "direct" and not item["certain"]:
            method = "join"
        hit = False
        for address, steps, anchor in sorted(values):
            located = self.join.place(address, steps, anchor, width, item.get("loop", False))
            if method in ("direct", "join") and steps and (located is None or not located[2]):
                other = self.elsewhere(entry, address, steps, width)
                if other is not None and other[1] is None:
                    hit, one = True, other[0]
                    self.touched.add((entry, one.start, None))
                    self.add(_Use(entry, item, kind, method, steps, True, others, passed_to,
                                  "The code uses this global, but it does not show which field."),
                             one, None, [], 0, one.length)
                elif other is not None:
                    hit = True
                    self.row(_Use(entry, item, kind, method, steps, True, others, passed_to, note), *other[:2], width)
                if other is not None and (located is None or other[2]):
                    continue
                if located is None and self.join.blocks:
                    nowhere = self.join.unlisted(address, width, outside=True)
                    if nowhere is not None:
                        self.add(_Use(entry, item, kind, method, steps, True, others, passed_to,
                                      "An index counts from here, outside the program. Which global it means is not "
                                      "known."), nowhere, None, [], 0, width)
                        continue
            if located is not None and kind in ("write", "rmw") and (len(values) > 1 or others) and not self.join.writable(
                    located[0].start + located[1]):
                # The pointer has another value when the program gets here, because it cannot write this one.
                continue
            if located is not None:
                hit = True
                one, offset, certain = located
                # A loop that moves a pointer starts at a known element.
                known = item.get("exact") or item.get("loop") and len(steps) < 2
                beside = self.join.neighbour(one, offset, steps) if steps and not known else None
                possible = not item["certain"] or len(values) > 1 or not certain or others or beside is not None
                use = _Use(entry, item, kind, method, steps, possible, others, passed_to, note)
                self.touched.add((entry, one.start, "from", anchor - one.start))
                if steps:
                    # An index often counts from the start of the array or of the global.
                    self.touched.update((entry, one.start, "from", start) for start in (
                        0, *(array.begin(offset) for array in one.around(offset))))
                self.row(use, one, offset, width)
                if beside is not None:
                    self.row(replace(use, note="An index near the end of the array before this one can mean this one."),
                             *beside, width)
                rest = offset + width - max(1, one.length)
                while rest > 0 and not steps and kind != "addr" and width <= MAX_WIDTH:
                    # One instruction can use two globals that are next to each other.
                    after = one.start + max(1, one.length)
                    following = self.join.place(after, (), after, 1)
                    if following is None:
                        break
                    one = following[0] if following[0].id else self.join.unlisted(after, rest)
                    self.row(use, one, 0, rest)
                    rest -= max(1, one.length)
                if rest > 0 and not steps and kind != "addr" and width > MAX_WIDTH and not one.sized:
                    # Ghidra has no global of this length. One row stands for the rest of the bytes.
                    after = self.join.unlisted(one.start + max(1, one.length), rest)
                    if after is not None:
                        self.row(use, after, 0, rest)
        # The type of the pointer says which globals it could be in, if nothing better is known.
        # A pointer that is only handed on says nothing about a field.
        if hit or "type" not in base or values and not others or (
                kind == "addr" and item["offset"] == base["type_offset"]):
            return
        inner = item["offset"] - base["type_offset"]
        homes, count, inner = self.homes(base["type"], inner)
        names = tuple(f"{one.name}{'.' if struct['path'][:1] not in ('', '[') else ''}{struct['path']}"
                      for one, struct in homes)
        for index, (one, struct) in enumerate(homes):
            steps = tuple(sorted({*item["steps"], *(step for step, _ in struct["arrays"])}))
            self.row(_Use(entry, item, kind, "type", steps, True, True, passed_to, note,
                          names[:index] + names[index + 1:], count - 1, (base["type"], inner)),
                     one, struct["offset"] + inner, width)

    def homes(self, kind, inner) -> tuple[list, int, int]:
        """Return the first globals that have a struct of this type, how many there are, and the offset in it."""
        key = kind, inner
        if key not in self.found_homes:
            homes = [(one, struct) for one, struct in self.types.get(kind, ())
                     if 0 <= inner < struct["length"] or struct["arrays"] and struct["length"]]
            # The code can go from one element to the next, as in p[1].speed.
            self.found_homes[key] = (homes[:MAX_HOMES], len(homes),
                                     inner % homes[0][1]["length"] if homes else inner)
        return self.found_homes[key]

    def elsewhere(self, entry, address, steps, width):
        """Return the global that an index counts from, the offset, and if it has such elements there, when the compiler took a constant from its address.

        The sum is then before the global. Ghidra still has a reference to the global, and nothing else uses it.
        """
        if entry not in self.named:
            memory = self.join.functions[entry]["memory"]
            places = (self.join.locate(at) for item in memory["accesses"] + memory["addresses"]
                      for value in self.flow.resolve(entry, item["base"], item)[0] for at in (value[0], value[2]))
            named = {place[0].start: place[0] for place in places if place is not None}
            self.named[entry] = named.keys()
            self.ends[entry] = {one.start + one.length for one in named.values()}
        found = []
        for reference in sorted(self.referenced[entry]):
            meant = self.join.locate(reference)
            if meant is not None and meant[0].sized and meant[0].start not in self.named[entry]:
                one, start = meant
                fits = one.typed and any(one.begins(start, step) for step in steps)
                if reference in self.ends[entry] and not fits:
                    # A loop can compare with the end of an array, where the next global starts.
                    continue
                offset, _ = one.settle(start, start + address - reference, steps, width, False)
                # Which array it is can be unknown. Then only the global is known.
                found.append((one, offset if 0 <= offset < one.length else None, fits))
        return found[0] if len(found) == 1 else None

    def see(self, use: _Use, fields) -> None:
        """Note that a function uses these fields. What it does with an address is not known."""
        fields = list(fields)
        for kind, seen in self.seen.items():
            if use.kind != ("write" if kind == "read" else "read"):
                seen.update(fields)

    def row(self, use: _Use, one: Global, offset: int, width: int) -> None:
        """Add a row for each field of the global that these bytes are in."""
        here = use.function, one.start
        self.touched.update(((*here, None), (*here, "from", offset)))
        self.explained.add((*here, use.item["instruction"]))
        struct = self.pointed(one, offset, use.item) if use.kind == "addr" else None
        if struct is not None:
            self.add(use, one, _starred(_numbered(struct, offset), struct["arrays"], use.steps),
                     [f"{one.address}+0x{offset:x}/{struct['length']}"], offset, struct["length"])
            return
        if not one.typed:
            width = max(1, min(width, one.length - offset))
            self.strides[here].update((offset, width, step) for step in use.steps if step > 1)
            self.see(use, ((*here, at) for at in range(offset, offset + min(width, 64))))
            self.add(use, one, None, [f"{one.address}+0x{offset:x}/{width}"], offset, width)
            return
        sweep = use.kind != "addr" and self.sweeps(one, offset, width, use)
        if sweep:
            # A loop that is not over the elements of an array: a copy, or a sum of all bytes.
            width = sweep[0]
            use = replace(use, possible=True, note="A loop starts here. It can go on to every field after this one.")
        width = max(1, min(width, one.length - offset))
        fields = one.at(offset, width)
        self.see(use, ((*here, field[3]) for field in fields))
        # Members of a union lie over each other. Take those that have just these bytes, if there are any.
        just = [field for field in fields if field[:2] == (offset, width) and field[2] is None]
        over = [view[0] for field in fields if just and field not in just for view in field[4]]
        fields = just or fields
        if use.kind == "addr":
            fields = [field for field in fields if field[0] == offset or any(view[1] for view in field[4])] or fields
        if any(use.steps) and not sweep:
            self.see(use, ((*here, _plain(view[0])) for field in fields for view in field[4]))
        if use.kind != "addr" and "bits" in use.item and not sweep:
            # Machine code reads and writes the bytes that hold a bit field. The code says which bits it means.
            mask = int(use.item["bits"], 16)
            named = [field for field in fields if field[2] is None or mask & self.mask(field, offset, width)]
            if fields and not named:
                return
            fields = named
        for field in fields[:MAX_FIELDS]:
            if sweep:
                paths = [field_path(one, field, (view[0], None), offset, sweep[1]) + ("[*]" if view[1] else "")
                         for view in field[4]]
            else:
                paths = [field_path(one, field, view, offset, use.steps) for view in field[4]]
            first, last = max(field[0], offset), min(field[0] + field[1], offset + width)
            self.add(use, one, paths[0], [field[3]], first, max(1, last - first), paths if len(paths) > 1 else [],
                     over)
        if len(fields) > MAX_FIELDS:
            rest = fields[MAX_FIELDS][0]
            self.add(replace(use, note="This row stands for every field in these bytes."), one, None, [], rest,
                     offset + width - rest)
        elif not fields:
            # Bytes between two fields.
            self.add(use, one, None, [], offset, width)

    @staticmethod
    def sweeps(one, offset, width, use) -> tuple[int, tuple] | None:
        """Return how far a loop can go that is not over the elements of an array, and the steps that are."""
        steps, loop = use.steps, use.item.get("loop")
        if not steps:
            return None
        sizes = {array.stride for array in one.around(offset)} | {size for _, _, size in one.scalars(offset)}
        # A loop can take more than one struct in each turn.
        whole = [array.stride for array in one.around(offset) if array.stride > width]
        known = tuple(step for step in steps if step in sizes or any(step % stride == 0 for stride in whole))
        others = [step for step in steps if step not in known]
        # Without a loop, an index in steps as wide as what is used is one too.
        if not others or not loop and (known or min(steps) > width or min(steps) == 1 != width):
            return None
        if not known:
            return one.length - offset, ()
        # A copy of one element of an array.
        around = [array for array in one.around(offset) if array.stride > min(others) and array.stride in known]
        if not around or others == [1] and width != 1:
            return None
        return around[-1].stride - (offset - around[-1].begin(offset)) % around[-1].stride, known

    def mask(self, field, offset, width) -> int:
        """Return the bits of an access that a bit field has."""
        first, size = field[2]
        before = offset + width - field[0] - field[1] if self.join.big_endian else field[0] - offset
        mask = ((1 << size) - 1) << first
        return mask << 8 * before if before >= 0 else mask >> -8 * before

    def pointed(self, one, offset, item):
        """Return the struct that an address is the start of, if the pointer has that type."""
        wanted = (item.get("points_to") or {}).get("path")
        return next((struct for struct in one.starting(offset) if struct["type"] == wanted), None)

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
                "global": one.id, "global_name": one.name if one.id else None,
                "address": f"{one.start + offset:0{len(one.address.rpartition(':')[2])}x}", "path": path, "keys": keys,
                "offset": offset, "width": width, "access_kind": use.kind, "method": use.method,
                "indexed": bool(use.steps), "steps": list(use.steps), "possible": use.possible, "others": use.others,
                "instructions": [],
            }
            for label, value in (("use", handed if use.kind == "addr" else None), ("passed_to", use.passed_to),
                                 ("note", use.note), ("could_be", list(use.could_be)),
                                 ("could_be_count", use.could_be_count or None),
                                 ("struct", use.struct and use.struct[0]),
                                 ("struct_offset", use.struct and use.struct[1]), ("paths", list(paths)),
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
            if (*here, source) in self.explained:
                continue
            if use.kind == "addr" and (*here, None) in self.touched:
                if (*here, "from", offset) in self.touched:
                    continue
                # The code has this address too. A use that is known can start from it.
                use = replace(use, possible=True, note="The code has this address. It can be only a step to another "
                                                       "field that it uses.")
            # The decompiled code can leave out a read whose value it does not follow.
            seen = [self.seen[use.kind]] if use.kind in self.seen else list(self.seen.values())
            if not one.typed:
                if not any((*here, offset) in each for each in seen) and not any(
                        (offset - at) % step < width for at, width, step in self.strides[here]):
                    self.add(use, one, None, [f"{one.address}+0x{offset:x}/1"], offset, 1)
                continue
            for field in one.at(offset, 1)[:1]:
                path = field[4][0][0]
                if not any((*here, key) in each for each in seen for key in (field[3], _plain(path))):
                    self.add(use, one, field_path(one, field, field[4][0], offset, ()), [field[3]], field[0], field[1])

    def data(self, place: int, address: int) -> None:
        """Add a pointer that the program itself stores in one global and that points at another."""
        located = self.join.locate(address)
        if located is None or self.join.locate(place) is None:
            return
        one, offset = located
        fields = one.at(offset, 1)[:1]
        use = _Use(None, {"instruction": f"{place:0{len(one.address.rpartition(':')[2])}x}"}, "addr", "data")
        self.add(use, one, field_path(one, fields[0], fields[0][4][0], offset, ()) if fields else None,
                 [fields[0][3] if fields else f"{one.address}+0x{offset:x}/1"], offset, 1)


def field_path(one: "Global", field, view, offset, steps) -> str:
    """Return the path, with * for an index that the code chooses."""
    path, array = view
    if array:
        first, size = array
        near = any(size in {array.stride for array in one.around(offset)} for size in steps)
        chosen = size in steps or not near and any(by % size == 0 or size % by == 0 for by in steps if by)
        path += "[*]" if chosen else f"[{first + max(0, offset - field[0]) // size}]"
        # What chooses the number does not choose the row or the struct that it is in.
        steps = tuple(step for step in steps if step != size)
    if not steps or "[" not in path:
        return path
    # The struct that has the field says how far apart the elements of each array are.
    struct = one.named(path)
    return path if struct is None else _starred(path, struct["arrays"], steps)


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
                   row["indexed"], row["possible"], row.get("passed_to"), row.get("note"))
            other = pairs.setdefault(key, row)
            if other is not row and other["access_kind"] != row["access_kind"]:
                other["access_kind"] = "rmw"
                other["width"] = max(other["width"], row["width"])
                other["others"] = other["others"] or row["others"]
                other["steps"] = sorted(set(other["steps"]) | set(row["steps"]))
                other["instructions"] = sorted(set(other["instructions"]) | set(row["instructions"]))
                if "stored_value" in row:
                    other["stored_value"] = row["stored_value"]
                continue
        result.append(row)
    return result
