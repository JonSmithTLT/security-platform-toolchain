"""Keep a full Ghidra export in one SQLite file, and write the JSON export back from it (experimental).

The file answers questions in SQL: who calls what, where a member of a struct is written, cleared or added to, where a text is
used, what is missing. `ghidra_sqlite.sql` has its tables. It also holds every line of the export, compressed, and all other
tables are made from those lines. So nothing is lost, also of a later export with fields that no table knows.

A newer export makes a new file beside the old one, which then takes its place. What it changes stays in the file with its old
value. A kill at any moment leaves the old file or the new one, whole, and no second file that belongs to it.
"""

import argparse
import bisect
import contextlib
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
import zlib
from pathlib import Path

from commands import command_help, search_index
from commands.ghidra_reader import export_check, export_source, trust
from commands.ghidra_reader.export_source import APPLICATION, CHECKSUM, SourceError
from commands.ghidra_reader.global_access import LIBRARY


FORMAT = search_index.FORMAT
VERSION = export_source.VERSIONS[-1]    # 100 * major + minor. Below 100 the tables can change without notice.
RULES = 2       # Version of the rules that say what a use of memory means.
TABLES = Path(__file__).with_suffix(".sql")
PARTS = {"records": "parts", "derived": "derived"}
KINDS = ("memory", "data_type", "string", "global", "global_fields", "function")
DERIVED = ("global_access", "pointer_access")
STRUCTS = ("structure", "union")
DEPTH = 7           # How deep a struct in a struct in a struct is followed.
# What someone sets in Ghidra. Every other field follows from the program, or from the names of other records.
MARKUP = {
    "function": ("name", "namespace", "name_source", "signature_source", "parameters", "return_type", "calling_convention", "comments", "no_return",
                 "has_varargs", "tags"),
    "global": ("name", "namespace", "symbol_source", "data_type", "comments"),
    "string": ("name", "namespace", "symbol_source", "data_type", "comments"),
}
# Names that Ghidra gives by itself.
UNNAMED = re.compile(r"(thunk_)*(EXT_)?(FUN|SUB)_(\w*_)?[0-9a-f]{4,}")
COUNTS = ("added", "updated", "kept", "removed", "markup", "replaced", "renamed", "unsourced", "failed", "lost")


class Problem(Exception):
    """Something that the person who started the command can act on."""


class Busy(Problem):
    """The disk, the memory or somebody who uses the file is in the way. Another try can work."""


class NotOurs(Problem):
    """The old file is no database, a damaged one, or not one that this export can bring up to date. Without it a save can work."""


def require(condition, message, kind=Problem):
    if not condition:
        raise kind(message)


class Progress:
    """Say how far a save is: as JSON lines for the exporter, or in one line of a terminal. Not more often than each second."""

    def __init__(self, stream, *, lines):
        self.stream, self.lines, self.part, self.next = stream, lines, None, 0.0

    def __call__(self, part, done=None, total=None):
        now = time.monotonic()
        if part == self.part and now < self.next:
            return
        self.part, self.next = part, now + 1
        # Whoever reads this may be gone. That is no reason to end.
        with contextlib.suppress(OSError):
            if self.lines:
                self.stream.write(canonical({"part": part, "done": done, "total": total}) + "\n")
            else:
                self.stream.write(f"\r\x1b[K{part}" + (f": {done:,} of {total:,} records ({100 * done // total}%)" if total else ""))
            self.stream.flush()

    def moved(self, name):
        """Tell the exporter the new name of a file that made room."""
        self.stream.write(canonical({"moved": name}) + "\n")
        self.stream.flush()

    def end(self):
        """Clear the line of a terminal."""
        if not self.lines and self.part:
            with contextlib.suppress(OSError):
                self.stream.write("\r\x1b[K")
                self.stream.flush()


def _silent(part, done=None, total=None):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


# --- Lines ---

def _path(part, group):
    path = Path(part["path"])
    require(len(path.parts) == 2 and path.parts[0] == group and ".." not in path.parts, "The manifest names a file outside the export.")
    return path


def _lines(folder, manifest, group):
    """Yield the lines of each part with its kind. Every part must have the digest that the manifest names."""
    for part in manifest.get(PARTS[group]) or ():
        path = _path(part, group)
        data = (Path(folder) / path).read_bytes()
        lines = data.splitlines(keepends=True) if b"\r" not in data else [line + b"\n" for line in data.split(b"\n")[:-1]]
        require(hashlib.sha256(data).hexdigest() == part["sha256"] and len(lines) == part["records"], f"{path} differs from the manifest.")
        yield part["kind"], lines


def _dictionary(lines):
    """Text that many records of a kind share. A small record compresses to a seventh with it."""
    return b"".join(line[-2500:] if len(line) > 4000 else line[:600] for line in lines[::max(1, len(lines) // 60)])[-32000:]


def _pack(line, dictionary):
    packer = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=dictionary)
    return packer.compress(line) + packer.flush()


def record(db, key):
    """One record, by the id that the export gave it, or None."""
    row = db.execute("SELECT r.line, d.bytes FROM record r JOIN dictionary d USING (kind) WHERE r.key = ?", (key,)).fetchone()
    return row and json.loads(export_source.unpack(*row))


# --- Values ---

def _number(value):
    """A whole number as SQLite can hold it. One from 2**63 to 2**64 becomes the negative number with the same bits."""
    if type(value) is not int or not -1 << 63 <= value < 1 << 64:
        return None
    return value - (1 << 64) if value >> 63 > 0 else value


def _place(address):
    """The space and the number of an address. The program's own memory has the space ''. None is no place in memory."""
    space, _, digits = address.rpartition(":") if isinstance(address, str) else ("", "", "")
    try:
        return space.rstrip(":"), _number(int(digits, 16))
    except ValueError:
        return None


def _at(address):
    return (_place(address) or ("", None))[1]


def _get(value, *names):
    for name in names:
        value = value.get(name) if isinstance(value, dict) else None
    return value


def _insert(db, table, rows, *, ignore=False):
    rows = iter(rows)
    if first := next(rows, None):
        command = f"INSERT {'OR IGNORE ' if ignore else ''}INTO {table} VALUES ({', '.join('?' * len(first))})"
        db.execute(command, first)
        db.executemany(command, rows)


# --- Additions, as x86 writes them ---

_IMMEDIATE = re.compile(r"(-?)0x([0-9a-f]+)")
_IN_MEMORY = re.compile(r"(ADD|SUB|INC|DEC|XADD)(?:\.\w+)? .*\](?:,(.*))?")
_TO_REGISTER = re.compile(r"(\w+) (\w+)(?:,(.*))?")
_NAME = re.compile(r"[A-Z][A-Z0-9]*")
# These write a register that their text does not name, or two at once.
_HIDDEN = {"MUL": "AX DX", "DIV": "AX DX", "IDIV": "AX DX", "CWD": "DX", "CDQ": "DX", "CQO": "DX", "CPUID": "AX BX CX DX", "RDTSC": "AX DX",
           "RDTSCP": "AX CX DX", "CMPXCHG": "AX", "CMPXCHG8B": "AX DX", "CMPXCHG16B": "AX DX", "XLAT": "AX", "LAHF": "AX", "XGETBV": "AX DX"}
_STRINGS = re.compile(r"(LODS|STOS|MOVS|CMPS|SCAS)[BWDQ]?")
_COPIES = ("MOV", "MOVZX", "MOVSX", "MOVSXD")


def _constant(text):
    found = _IMMEDIATE.fullmatch(text or "")
    return found and int(found[2], 16) * (-1 if found[1] else 1)


def _signed(number, width):
    """An addition of 0xff to one byte takes one away."""
    if number is None:
        return None
    bits = 8 * (width or 8)
    number &= (1 << bits) - 1
    return number - (1 << bits) if number >> (bits - 1) else number


def _register(name):
    """The same name for each width of a register."""
    if found := re.fullmatch(r"([A-D])[HLX]|[ER]([A-D]X)", name):
        return found[2] or f"{found[1]}X"
    if found := re.fullmatch(r"[ER]?(SI|DI|BP|SP)L?|(R\d+)[DWB]?", name):
        return found[1] or found[2]
    return name


def _registers(text):
    return {_register(name) for name in _NAME.findall(text)}


def _written(text):
    """The registers that an instruction changes, also those that its text does not name."""
    name, _, operands = text.partition(" ")
    name, _, suffix = name.partition(".")
    first = operands.partition(",")[0]
    found = set(_HIDDEN.get(name, "").split())
    if name in ("MUL", "DIV", "IDIV", "IMUL") and "," not in operands:
        return {"AX", "DX"}         # They only read the register that they name.
    elif name in ("CDQE", "CWDE", "CBW"):
        found.add("AX")
    elif (string := _STRINGS.fullmatch(name)) and "XMM" not in operands:
        return {"LODS": {"AX", "SI"}, "MOVS": {"SI", "DI"}, "CMPS": {"SI", "DI"}}.get(string[1], {"DI"}) | ({"CX"} if "REP" in suffix else set())
    elif name in ("XCHG", "XADD"):
        found |= _registers(operands)
    if name not in ("CMP", "TEST", "PUSH") and _NAME.fullmatch(first):
        found.add(_register(first))
    return found


def _addition(code, at, width=None):
    """If the instruction writes an old value plus or minus something: where the old value was read, and the number, or None for one
    that is not known. `code` is a list of (address, text)."""
    text = code[at][1].replace("LOCK ", "")
    if found := _IN_MEMORY.fullmatch(text):
        number = 1 if found[1] in ("INC", "DEC") else _constant(found[2])
        return code[at][0], _signed(-number if number is not None and found[1] in ("SUB", "DEC") else number, width)
    if not (found := re.fullmatch(r"MOV [^,]*\],(\w+)", text)):
        return None
    register, total, changed = _register(found[1]), 0, False
    for site, text in reversed(code[max(0, at - 8):at]):
        name = text.partition(" ")[0].partition(".")[0]
        if name.startswith(("J", "CALL", "RET")):
            return None
        if register not in _written(text) or name in ("CDQE", "CWDE"):      # These two only make the same number wider.
            continue
        found = _TO_REGISTER.fullmatch(text)
        if not found or _register(found[2]) != register or name in _HIDDEN or _STRINGS.fullmatch(name):
            return None
        source = found[3] or ""
        if name in ("ADD", "SUB", "INC", "DEC"):
            if "[" in source:
                return (site, None) if name == "ADD" else None
            number, changed = 1 if name in ("INC", "DEC") else _constant(source), True
            total = None if number is None or total is None else total + (-number if name in ("SUB", "DEC") else number)
        elif name in ("XCHG", "XADD"):
            return None
        elif name == "LEA":
            moved = re.fullmatch(r"\[(\w+) ([+-]) (-?0x[0-9a-f]+)\]", source)
            if not moved:
                return None
            register, changed, number = _register(moved[1]), True, _constant(moved[3])
            total = None if total is None else total + (-number if moved[2] == "-" else number)
        elif name in _COPIES and "[" in source:
            return (site, _signed(total, width)) if changed else None
        elif name in _COPIES and _NAME.fullmatch(source):
            register = _register(source)
        else:
            return None
    return None


def _same_text(code, first, last):
    """Whether two instructions name the same address, with nothing between them that changes one of its registers."""
    places = [re.search(r"\[.*\]", code[n][1]) for n in (first, last)]
    if not all(places) or places[0][0] != places[1][0]:
        return False
    used = _registers(places[0][0])
    return not any(_written(text) & used for _, text in code[first:last])


# --- From JSON to tables ---

class _Objects:
    """Which global or text holds an address."""

    def __init__(self, db):
        self.spaces = {}
        for space, address, size, number, struct in db.execute(
                "SELECT o.space, o.address, max(coalesce(o.size, 1), 1), o.id, o.type FROM object o WHERE o.address IS NOT NULL "
                "ORDER BY o.space, o.address, 3 DESC, o.id"):
            starts, items = self.spaces.setdefault(space, ([], []))
            # A name can stand inside of a larger variable. Each item knows the one around it.
            around = len(items) - 1
            while around >= 0 and items[around][0] + items[around][1] <= address:
                around = items[around][4]
            starts.append(address)
            items.append((address, size, number, struct, around))

    def find(self, space, address, struct=lambda kind: None):
        """The id, the distance from its start and the struct that it holds, if any. The struct around a name goes first."""
        starts, items = self.spaces.get(space, ((), ()))
        at, best = bisect.bisect_right(starts, address) - 1 if address is not None else -1, None
        while at >= 0:
            start, size, number, kind, at = items[at]
            if address < start + size:
                if found := struct(kind):
                    return number, address - start, found
                best = best or (number, address - start, None)
        return best or (None, None, None)


class _Builder:
    """Fill the tables of a new file from the lines of an export, and keep what differs from the file before."""

    def __init__(self, db, folder, manifest, before=None, tell=_silent):
        self.db, self.folder, self.manifest, self.before, self.tell = db, folder, manifest, before, tell
        self.kinds = manifest.get("kinds") or [kind for kind, _ in _lines(folder, manifest, "records")]
        self.types, self.functions, self.names, self.keys, self.thunks = {}, {}, {}, {}, {}
        self.data_types, self.linked, self.held = [], set(), []
        self.x86 = str(_get(manifest, "program", "language") or "").startswith("x86")
        self.changes = dict.fromkeys(COUNTS, 0)

    def type(self, value):
        """The id of a type by its path. A type without a record of its own gets a row too."""
        path = _get(value, "path")
        if not isinstance(path, str):
            return None
        if path not in self.types:
            self.types[path] = len(self.types) + 1
            self.db.execute("INSERT INTO type (id, path, name, size) VALUES (?, ?, ?, ?)",
                            (self.types[path], path, _get(value, "name"), _number(_get(value, "size"))))
        return self.types[path]

    # --- Records ---

    def records(self):
        old, dictionaries = {}, {}
        number = run = 0
        if self.before:
            old = {key: (known, digest) for key, known, digest in self.before.execute("SELECT key, id, digest FROM record")}
            number = self.before.execute("SELECT max(id) FROM record").fetchone()[0] or 0
            dictionaries = export_source.dictionaries(self.before)
            run = self.db.execute("SELECT max(id) FROM export_run").fetchone()[0]
        position, dictionary, total = 0, {}, sum(part["records"] for part in self.manifest["parts"])
        for kind, lines in _lines(self.folder, self.manifest, "records"):
            require(kind in KINDS, "The export has another format.")
            if kind not in dictionary:
                dictionary[kind] = _dictionary(lines)
                self.db.execute("INSERT INTO dictionary VALUES (?, ?)", (kind, dictionary[kind]))
            for line in lines:
                self.tell("reading the records", position, total)
                value, digest = search_index.load(line), hashlib.sha256(line).digest()
                require(value["format"] == FORMAT and value["kind"] == kind, "The export has another format.")
                key = value["id"]
                known, same = old.pop(key, (None, None))
                if known is None:
                    number += 1
                address = None if kind == "data_type" else value.get("address") or key.partition(":")[2]
                error = value.get("error") if isinstance(value.get("error"), dict) else {}
                self.db.execute("INSERT INTO record VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                    known or number, kind, key, value["name"], address, value["status"], position, digest, value.get("stage"),
                    error.get("type"), error.get("message"), _pack(line, dictionary[kind])))
                position += 1
                self.keys[key] = known or number
                self.add(known or number, value, address)
                if known is None:
                    self.changes["added"] += 1
                    if run:
                        self.change(run, key, None, value)
                elif same == digest:
                    self.changes["kept"] += 1
                else:
                    self.changes["updated"] += 1
                    self.change(run, key, self.old(key, dictionaries), value)
        for key in old:
            self.changes["removed"] += 1
            # A text that gets another type becomes a global at the same address, and the other way around.
            kind, _, address = key.partition(":")
            moved = {"string": "global", "global": "string"}.get(kind)
            moved = moved and record(self.db, f"{moved}:{address}")
            self.change(run, key, self.old(key, dictionaries), None, moved if moved and moved["status"] == "complete" else None)

    def old(self, key, dictionaries):
        kind, line, digest = self.before.execute("SELECT kind, line, digest FROM record WHERE key = ?", (key,)).fetchone()
        text = export_source.unpack(line, dictionaries[kind])
        # Damage most often unpacks to other text, and that must not enter the history.
        require(hashlib.sha256(text).digest() == digest, "The old file is damaged. Save to a new file.", NotOurs)
        return text

    def change(self, run, key, line, value, moved=None):
        """Keep the old record, and say whether someone set something in it or it only follows from another change."""
        old = search_index.load(line) if line else {}
        new, kind, before = value or {}, (value or old)["kind"], old
        what = "added" if not old else "changed" if new else "removed"
        new = new or moved or {}
        if old and old["status"] != "complete":
            # It failed in between. The last whole one says what somebody had set.
            for text, in self.db.execute("SELECT old FROM change WHERE key = ? AND old IS NOT NULL ORDER BY run DESC", (key,)):
                if (last := search_index.load(export_source.inflate(text)))["status"] == "complete":
                    before = last
                    break
        whole = all(item.get("status") == "complete" for item in (before, new) if item)
        written = before, new
        if before and new and ("name_source" in before) != ("name_source" in new):
            # An export from before this field. That says nothing about the name.
            before, new = ({name: item[name] for name in item if name != "name_source"} for item in (before, new))
        # What a person had set is now set by something else, or gone.
        gone = _person(before) - _person(new) if whole else set()
        replaced = bool(gone)
        markup = whole and (replaced or bool(moved) or (kind in ("function", "data_type") if what != "changed" else kind == "data_type"
                            or any(before.get(name) != new.get(name) for name in MARKUP.get(kind, ())) or _variables(before) != _variables(new)))
        # First what a person had set, then the name if that changed, and otherwise the signature.
        named = kind == "function" and any(before.get(name) != new.get(name) for name in ("name", "name_source"))
        about = next((name for name in ("name_source", "signature_source") if name in gone), "name_source" if named else "signature_source")
        sources = [item.get(about, item.get("symbol_source")) for item in written]
        grade = line and self.before.execute("SELECT t.grade FROM trust t JOIN record r ON r.id = t.function WHERE r.key = ?", (key,)).fetchone()
        self.db.execute("INSERT INTO change VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
            run, kind, key, what, markup, replaced, before.get("name"), new.get("name"), *sources, zlib.compress(line) if line else None,
            grade[0] if grade else None))
        self.changes["markup"] += markup
        self.changes["replaced"] += replaced
        renamed = (markup and what == "changed" and kind == "function" and before["name"] != new["name"]
                   and not UNNAMED.fullmatch(before["name"]))
        self.changes["renamed"] += renamed
        self.changes["unsourced"] += renamed and "name_source" not in before
        self.changes["failed"] += what == "changed" and old["status"] == "complete" != new["status"]
        self.changes["lost"] += what != "added" and bool(_get(old, "decompiled", "c")) and not _get(new, "decompiled", "c")

    def add(self, number, value, address):
        """What a record says about itself. Links to others wait until all records are there."""
        kind, whole = value["kind"], value["status"] == "complete"
        space, at = _place(address) or (address, None)
        if kind == "function":
            self.functions[space, at] = number
            self.names[address] = (_get(value, "thunk_final_target", "name") or value["name"])
            self.thunks[number] = _place(_get(value, "thunk_final_target", "address"))
            external, c = value.get("external"), value.get("decompiled")
            self.db.execute(f"INSERT INTO function VALUES ({', '.join('?' * 19)})", (
                number, at, space, value["name"], value.get("namespace"), value.get("signature"), value.get("signature_source"),
                value.get("name_source"),
                _get(value, "comments", "function"), _get(c, "c"), _get(c, "error"), _number(value.get("body_size")),
                _number(value.get("instruction_count")), _number(value.get("cyclomatic_complexity")),
                _number(_get(value, "stack_frame", "frame_size")), bool(value.get("is_external")), _get(external, "library"),
                _get(value, "thunk_final_target", "name"), self.type(value.get("return_type"))))
        elif kind in ("global", "string"):
            text = value.get("value")
            self.db.execute("INSERT INTO object VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                number, kind, at, space, value["name"], _get(value, "block", "name"), self.type(value.get("data_type")),
                _number(value.get("length")), text if text is None or isinstance(text, str) else canonical(text)))
        elif kind == "data_type" and whole:
            self.data_types.append(value)
        if kind in search_index.KINDS:
            self.db.execute("INSERT INTO words (rowid, name, signature, comment, string, number, code) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (number, *search_index._row(value)))

    # --- Types ---

    def layouts(self):
        members, bases = {}, {}
        for value in self.data_types:
            own = self.type({"path": value["path"], "name": value["name"]})
            base = _get(value, "base_type")
            self.db.execute("UPDATE type SET name = ?, class = ?, size = ?, base = ? WHERE id = ?", (
                value["name"], value.get("class"), _number(value.get("size")), self.type(base), own))
            rows = value.get("members") or []
            _insert(self.db, "member", ((own, n, _number(row["offset"]), _number(row["size"]), row["name"], self.type(row["type"]), row["comment"])
                                        for n, row in enumerate(rows)))
            _insert(self.db, "enum_value", ((own, row["name"], _number(row["value"]), row["comment"]) for row in value.get("values") or ()),
                    ignore=True)
            if value.get("class") in STRUCTS:
                members[own] = [(_number(row["offset"]), _number(row["size"]), row["name"], self.type(row["type"])) for row in rows]
            elif base:
                bases[own] = self.type(base)
        self.bases, self.structs = bases, members
        self.paths = {number: path for path, number in self.types.items()}
        self.sizes = {self.type(value): _number(value.get("size")) for value in self.data_types}

        def flat(top, own, start, prefix, depth):
            for n, (offset, size, name, kind) in enumerate(members[own]):
                if offset is None or size is None:
                    continue
                path = prefix + (name or f"field_{n}_{offset:x}")
                yield top, start + offset, size, path, own, name
                inner, stride = self.element(kind)
                if inner and depth < DEPTH:
                    yield from flat(top, inner, start + offset, path + ("[]." if stride else "."), depth + 1)

        for own in members:
            _insert(self.db, "layout", flat(own, own, 0, "", 1), ignore=True)
        self.data_types = None

    def element(self, kind):
        """The struct that a type stands for, through typedefs and arrays, and the size of one if it is an array. An array has no record
        of its own, but its path names what it holds: `/node[4]`."""
        seen, stride = set(), None
        while kind is not None and kind not in self.structs and kind not in seen:
            seen.add(kind)
            array = re.fullmatch(r"(.*?)(?:\[\d+\])+", self.paths.get(kind, ""))
            kind, stride = (self.types.get(array[1]), 1) if array else (self.bases.get(kind), stride)
        return (kind, stride and self.sizes.get(kind)) if kind in self.structs else (None, None)

    def meant(self, kind):
        """The path of a type, or of what a typedef stands for."""
        seen = set()
        while kind in self.bases and kind not in seen:
            seen.add(kind)
            kind = self.bases[kind]
        return self.paths.get(kind, "")

    def inside(self, struct, offset, steps, stride=None):
        """The offset in a struct, with every place in an array of structs moved into its first element, whose members `layout` has."""
        size = self.sizes.get(struct)
        # What comes after a struct with an array of no fixed length is that array, not the next struct.
        placed = [(at, length or 0, self.meant(kind)) for at, length, _, kind in self.structs.get(struct, ()) if at is not None]
        end = max((at + length for at, length, _ in placed if length), default=0)  # The size of the struct can have unused bytes after that.
        open_end = any(at >= end and not length and path.endswith("]") for at, length, path in placed)
        if size and (stride or not open_end and any(step and step % size == 0 for step in steps)):
            offset %= size
        start, seen = 0, 0
        while struct and seen < DEPTH:
            seen += 1
            for at, length, _, kind in self.structs[struct]:
                if at is None or not length or not start + at <= offset < start + at + length:
                    continue
                struct, stride = self.element(kind)
                if struct:
                    start += at
                    offset = start + (offset - start) % stride if stride else offset
                    break
            else:
                break
        return offset

    # --- Links ---

    def links(self):
        """Read the records with links again, now that everything they can name has an id."""
        self.objects = _Objects(self.db)
        self.lengths = dict(self.db.execute("SELECT id, size FROM object"))
        groups = ((self.object_links, ("string", "global", "global_fields")), (self.function_links, ("function",)))
        done, total = 0, sum(part["records"] for part in self.manifest["parts"] if any(part["kind"] in kinds for _, kinds in groups))
        for group, kinds in groups:
            for kind, lines in _lines(self.folder, {"parts": [part for part in self.manifest["parts"] if part["kind"] in kinds]}, "records"):
                for line in lines:
                    self.tell("linking them with each other", done, total)
                    done += 1
                    value = search_index.load(line)
                    if value["status"] == "complete":
                        group(self.keys[value["id"]], value)

    def object_links(self, number, value):
        if value["kind"] == "global_fields":
            number, space = self.keys.get(value["global"]), (_place(value["address"]) or ("",))[0]
            if number is None:
                return
            fields, pointers = [], []
            for row in value.get("rows") or ():
                for view in row.get("views") or ():
                    found = view.get("value")
                    text = found if found is None or isinstance(found, str) else _get(found, "address") or canonical(found)
                    fields.append((number, _number(row["offset"]), view.get("path") or "", view.get("type"), _number(row["length"]), text))
                    for path, address in _pointers(found, view.get("path") or ""):
                        target = _place(address)
                        function = self.functions.get(target)
                        pointers.append((number, path, function, None if function or not target else self.objects.find(*target)[0]))
            _insert(self.db, "field", (row for row in fields if row[1] is not None), ignore=True)
            # Data without a type has no rows, only the addresses that were found in it.
            for item in value.get("pointers") or ():
                target = _place(item.get("function_address") or item["address"])
                function = self.functions.get(target)
                pointers.append((number, f"+0x{item['offset']:x}", function, None if function or not target else self.objects.find(*target)[0]))
            _insert(self.db, "pointer", (row for row in pointers if row[2] or row[3]), ignore=True)
            # The global itself lists only the references to its first byte.
            rows = []
            for row in value.get("references") or ():
                offset, site, (_, address) = _number(row.get("offset")), _place(row["from"]), _place(value["address"]) or ("", None)
                if offset and address is not None and (site, space, address + offset) not in self.linked:
                    rows.append((_at(row["from"]), self.functions.get(_place(row["function"])), row["type"], number, None, address + offset, space, offset, "linked"))
                    self.linked.add((site, space, address + offset))
            _insert(self.db, "reference", rows)
            return
        space, address = _place(value.get("address")) or (None, None)
        rows = []
        for row in value.get("references") or ():
            site = _place(row["from"])      # With its space: two overlays can have code at one address.
            rows.append((_at(row["from"]), self.functions.get(_place(row["function"])), row["type"], number, None, address, space, _number(row.get("offset")), "linked"))
            self.linked.add((site, space, address + (_number(row.get("offset")) or 0) if address is not None else None))
            self.linked.add((site, space, address))
        _insert(self.db, "reference", rows)

    def function_links(self, number, value):
        code = [(row["address"], row["text"]) for row in value.get("disassembly") or ()]
        self.code(number, value, code)
        self.calls(number, value, code)
        rows = []
        reason = "no_record" if {"global", "string"} <= set(self.kinds) else "not_exported"
        for row in value.get("data_references") or ():
            space, address = _place(row["to"]) or ("", None)
            if address is None or row["to"].startswith("Stack") or (_place(row["from"]), space, address) in self.linked:
                continue
            function = self.functions.get((space, address))
            held, inside, _ = (None, None, None) if function else self.objects.find(space, address)
            rows.append((_at(row["from"]), number, row["type"], held, function, address, space, inside, "linked" if function or held else reason))
        _insert(self.db, "reference", rows)
        for role, items in (("parameter", value.get("parameters")), ("local", value.get("locals"))):
            _insert(self.db, "variable", ((number, role, n, row["name"], self.type(row["type"]), row.get("storage"), row.get("source"),
                                           row.get("comment")) for n, row in enumerate(items or ())))
        _insert(self.db, "constant", ((number, _number(row["signed"]), _number(int(row["hex"], 16)), row["count"]) for row in value.get("constants") or ()), ignore=True)
        _insert(self.db, "comment", ((number, _at(row["address"]), row["type"], row["text"]) for row in _get(value, "comments", "listing") or ()))
        if value.get("memory"):
            self.memory(number, value["memory"], code)

    def code(self, number, value, code):
        _insert(self.db, "function_range", ((number, (_place(row["start"]) or ("",))[0], _at(row["start"]), _at(row["end"]))
                                            for row in value.get("body") or () if _at(row["start"]) is not None), ignore=True)
        _insert(self.db, "instruction_text (mnemonic, text)", ((text.partition(" ")[0], text) for _, text in code), ignore=True)
        self.db.executemany("INSERT OR IGNORE INTO instruction SELECT ?, ?, ?, ?, id FROM instruction_text WHERE text = ?", (
            (_at(row["address"]), (_place(row["address"]) or ("",))[0], number, len(row["bytes"] or "") // 2, row["text"])
            for row in value.get("disassembly") or () if _at(row["address"]) is not None))

    def calls(self, number, value, code):
        rows, sites = {}, set()
        for row in value.get("callees") or ():
            target, site = _place(row["target"]) or (row["target"], None), _at(row["call_site"])
            callee = self.functions.get(target)
            rows[site, target] = (site, callee, *target, None if callee else row["name"], "linked" if callee else "no_record")
            sites.add(site)
        for row in value.get("imported_calls") or ():
            if (site := _at(row["call_site"])) not in sites:
                rows[site, row["name"]] = (site, None, None, None, row["name"], "no_record")
        sites.update(site for site, _ in rows)
        for address, text in code:
            if self.x86 and text.startswith("CALL") and _at(address) not in sites:
                rows[address] = (_at(address), None, None, None, None, "unknown")
        _insert(self.db, "call", ((number, n, *row) for n, row in enumerate(rows.values())))

    # --- What the code does with memory ---

    def memory(self, function, memory, code):
        self.db.execute("INSERT INTO memory_cover VALUES (?, ?, ?)", (
            function, memory.get("status") or "not_collected", _number(memory.get("unknown_bases")) or 0))
        at = {address: n for n, (address, _) in enumerate(code)}
        pointers, reads, seen = {}, {}, {}

        def place(item):
            """Where a use is: the base, a number for the pointer, and the struct or variable with the offset in it."""
            base, offset, steps = item["base"], _number(item.get("offset")), item.get("steps") or ()
            kind = base.get("kind")
            if kind == "global":
                # With an index, the address alone can be in another variable. The anchor is in the one that the code means.
                anchor = _number(item.get("anchor")) if steps else None
                number, inside, held = self.objects.find("", offset if anchor is None else anchor, lambda kind: self.element(kind)[0] and kind)
                struct, stride = self.element(held)
                if number and anchor is not None:
                    start, size = anchor - inside, self.lengths.get(number) or 1
                    inside += offset - anchor
                    if not 0 <= inside < size:      # For list[i - 1] the sum starts before the list.
                        inside = anchor - start + (offset - anchor) % max(1, min(steps))
                    offset = start + inside
                return kind, None, None, struct, number, offset, self.inside(struct, inside, steps, stride) if struct else inside, None
            name = [kind, base.get("index"), base.get("call"), base.get("from")]
            pointer = None if name[1:] == [None] * 3 else pointers.setdefault(canonical(name), (function << 20) + len(pointers))
            struct, stride = self.element(self.types.get(base.get("type")))
            inside = offset
            if struct and offset is not None:
                inside = self.inside(struct, offset - (_number(base.get("type_offset")) or 0), steps, stride)
            return kind, pointer, base.get("index") if kind == "parameter" else None, struct, None, None, inside, offset

        def adds(where, indexed):
            """The old value must come from the same place. `to->n = from->n + 1` is no addition, and neither is `a[i] = a[j] + 1`."""
            found = _addition(code, at[where[0]], where[-1])
            if not found or where[1:] not in reads.get(found[0], ()):
                return None
            known = where[1] == "global" or where[2] is not None
            return found if found[0] == where[0] or known and not indexed or _same_text(code, at[found[0]], at[where[0]]) else None

        for item in memory.get("accesses") or ():
            if _get(item, "base", "kind") in ("stack", None):
                continue        # A local variable. Its struct would need more than the base says.
            where = (item["instruction"], *place(item), _number(item["width"]))
            use = seen.setdefault(where, {"reads": 0, "writes": 0, "value": None, "certain": 1, "others": 0, "indexed": 0})
            use["reads" if item["kind"] == "read" else "writes"] = 1
            if item["kind"] == "read":
                reads.setdefault(where[0], set()).add(where[1:])
            else:
                use["value"] = _number(item.get("stored_value"))
            use["certain"] &= bool(item["certain"])
            use["others"] |= bool(item["others"])
            use["indexed"] |= bool(item.get("steps") or item.get("loop"))
        rows = []
        for where, use in seen.items():
            site, *common = where
            operation = delta = None
            if use["writes"] and use["value"] == 0:
                operation = "clear"
            elif use["writes"] and use["value"] is None and use["certain"] and self.x86 and site in at:
                if found := adds(where, use["indexed"]):
                    operation, delta = "add", found[1]
            rows.append((None, function, _at(site), *common, use["indexed"],
                         use["reads"], use["writes"], None, operation, delta, use["value"], None, None, use["certain"], use["others"]))
        for item in memory.get("addresses") or ():
            if _get(item, "base", "kind") in ("stack", None) or item["use"] not in ("passed", "stored", "returned"):
                continue
            where, argument, given = place(item), item.get("argument"), item["use"]
            callee = self.functions.get(_place(item.get("callee")))
            callee = self.functions.get(self.thunks.get(callee)) or callee      # The function behind a thunk uses the memory.
            common = (_at(item["instruction"]), *where)
            tail = (callee, argument, bool(item["certain"]), bool(item["others"]))
            indexed = bool(item.get("steps") or item.get("loop"))
            rows.append((None, function, *common, None, indexed, 0, 0, given, None, None, None, *tail))
            if given == "passed" and (known := _library(self.names.get(item.get("callee")), argument, item.get("constant_arguments") or {})):
                width, read, operation = known
                rows.append((None, function, *common, width, indexed, read, not read, None, operation, None, None, *tail))
        _insert(self.db, "memory_use", (row for row in rows if row[2] is not None))

    def shared_code(self):
        """A function can jump into the code of another one, whose instructions it does not list. What is an addition there is one here."""
        self.db.execute("CREATE TEMP TABLE addition AS SELECT DISTINCT f.space, u.site, u.offset, u.width, u.delta FROM memory_use u "
                        "JOIN function f ON f.id = u.function WHERE u.operation = 'add'")
        self.db.execute("CREATE INDEX temp.addition_site ON addition (site)")
        # Two overlays can have other code at the same address.
        same = ("FROM addition a WHERE a.site = memory_use.site AND a.space = (SELECT space FROM function WHERE id = memory_use.function) AND a.offset IS memory_use.offset "
                "AND a.width IS memory_use.width")
        self.db.execute(f"UPDATE memory_use SET delta = (SELECT a.delta {same}), operation = 'add' "
                        f"WHERE operation IS NULL AND writes AND certain AND value IS NULL AND EXISTS (SELECT 1 {same}) "
                        "AND EXISTS (SELECT 1 FROM memory_use r WHERE r.function = memory_use.function AND r.reads AND r.base = memory_use.base "
                        "AND r.pointer IS memory_use.pointer AND r.offset IS memory_use.offset AND r.width IS memory_use.width)")
        self.db.execute("DROP TABLE addition")

    def derived(self):
        """Keep the rows on the use of globals, and link each use through a pointer with the globals it can touch."""
        counts, waiting = dict.fromkeys(DERIVED, 0), {kind: [] for kind in DERIVED}
        self.db.execute("CREATE TEMP TABLE possible (function INTEGER, site INTEGER, object INTEGER, how TEXT, certain INTEGER, path TEXT, writes INTEGER)")

        def flush(kind):
            if waiting[kind]:
                self.db.execute("INSERT INTO derived VALUES (?, ?, ?)", (kind, counts[kind], zlib.compress(b"".join(waiting[kind]))))
                counts[kind] += 1
                waiting[kind] = []

        for kind, lines in _lines(self.folder, self.manifest, "derived"):
            require(kind in DERIVED, "The export has another format.")
            rows = []
            for line in lines:
                waiting[kind].append(line)
                if len(waiting[kind]) == 200:
                    flush(kind)
                value = json.loads(line)
                pointer = value.get("pointer")
                number = self.keys.get(_get(value, "pointer", "global") if pointer else value.get("global"))
                # Code that only takes the address of a variable does not touch it.
                if number and value["function"] and value["access_kind"] != "addr":
                    path = pointer and (pointer.get("path") or "") + "".join(f"->{hop['offset']:+#x}" for hop in value.get("way") or ())
                    rows += ((self.keys.get(value["function"]), _at(site), number, value.get("method"), not value["possible"], path, kind)
                             for site in value["instructions"] for kind in {"read": (0,), "write": (1,)}.get(value["access_kind"], (0, 1)))
            _insert(self.db, "possible", rows)
        for kind in DERIVED:
            flush(kind)
        self.db.execute("CREATE INDEX temp.possible_site ON possible (function, site)")
        same = ("possible p JOIN memory_use u ON u.function = p.function AND u.site = p.site AND u.given IS NULL AND u.base <> 'global' "
                "AND CASE p.writes WHEN 1 THEN u.writes ELSE u.reads END")
        self.db.execute(f"INSERT INTO pointer_object SELECT u.id, p.object, min(p.how), max(p.certain) FROM {same} WHERE p.path IS NULL GROUP BY 1, 2")
        self.db.execute(f"INSERT INTO behind_object SELECT u.id, p.object, p.path, max(p.certain) FROM {same} WHERE p.path IS NOT NULL GROUP BY 1, 2, 3")
        self.db.execute("DROP TABLE possible")


def _where(row):
    """Where a local variable is, whatever its size: one register can hold several, one after another."""
    return _register((row.get("storage") or "").partition(":")[0]), row.get("first_use_offset")


def _variables(value):
    """The local variables that somebody set. The analysis finds and loses the others by itself."""
    return {(_where(row), row["name"], _get(row, "type", "path"), row.get("comment"), row["source"])
            for row in value.get("locals") or () if row.get("source") not in (None, "DEFAULT", "ANALYSIS")}


def _person(value):
    """What the export says that a person set: the signature or the symbol, the name of a function, and each variable."""
    found = {n for n, row in enumerate(value.get("parameters") or ()) if row.get("source") == "USER_DEFINED"}
    found |= {_where(row) for row in value.get("locals") or () if row.get("source") == "USER_DEFINED"}
    return found | {name for name in ("signature_source", "name_source", "symbol_source") if value.get(name) == "USER_DEFINED"}


def _pointers(value, path):
    """Each address in the value of a field, with the path to it."""
    if isinstance(value, dict):
        if "address" in value:
            yield path, value.get("function_address") or value["address"]     # ARM marks the address of a Thumb function with a bit.
        else:
            for name, item in value.items():
                yield from _pointers(item, f"{path}.{name}")
    elif isinstance(value, list):
        for n, item in enumerate(value):
            yield from _pointers(item, f"{path}[{n}]")


def _library(name, argument, constants):
    """What a function of the C library does with an argument: how many bytes, whether it reads, and the operation."""
    kinds, length = LIBRARY.get(name, ((), None))
    if argument is None or argument >= len(kinds) or not kinds[argument]:
        return None
    width = _number(constants.get(str(length)))
    if kinds[argument] == "read":
        return width, True, None
    clears = name == "bzero" or "memclr" in name or "memset" in name and constants.get("2" if "aeabi" in name else "1") == 0
    return width, False, "clear" if clears else None if "memset" in name else "copy"


# --- What the check says ---

# What the check says about a function besides its grade, as `export_check.for_search` names it.
DETAILS = ("missing_bytes", "missing_from", "after_call_of", "holds", "goes_to", "behind_calls", "behind_from", "caught_bytes", "caught_from")


def _check(folder):
    """What the check of the export says: the report, each function that it graded, and the functions that Ghidra did not find."""
    try:
        # Only the JSON, which the file is made from. A file that is there still has the export before.
        found = export_check.Check(folder, json_only=True)
        report = found.report()
    except Exception as exc:
        # The records are right, so the file is of use without it. But it must say that nobody checked them.
        return {"verdict": "not_checked", "headline": f"This export was not checked as a whole ({type(exc).__name__}), so nothing "
                                                      "here says which C can be trusted."}, [], []
    report.pop("folder", None)   # A path of this machine says nothing to who gets the file.
    return report, found.all_functions(), found.absent


def _judge(db, folder):
    report, functions, absent = _check(folder)
    for entry in functions:
        more = {name: entry[name] for name in DETAILS if name in entry}
        reasons = entry["reasons"] or ["after_exception"] * ("caught_bytes" in entry) or ["after_no_return"] * ("behind_calls" in entry)
        db.execute("INSERT INTO trust SELECT id, ?, ?, ?, ?, ? FROM record WHERE kind = 'function' AND key = ?", (
            entry["grade"], canonical(reasons) if reasons else None, entry.get("lost"), entry.get("bytes"),
            canonical(more) if more else None, entry["id"]))
    _insert(db, "not_found", ((_at(entry["address"]), entry.get("bytes"), entry.get("missing_bytes"), canonical(entry)) for entry in absent))
    db.executemany("INSERT OR REPLACE INTO finding VALUES (:code, :level, :count, :text)", report.get("findings") or ())
    _insert(db, "field_fill", ((kind, name, *(fill.get(state) for state in (
        "filled", "empty", "does_not_apply", "failed", "not_exported", "null_without_reason")))
        for kind, fields in (report.get("fields") or {}).items() for name, fill in fields.items()))
    return report


# --- Save ---

def _manifest(folder):
    try:
        data = (folder / "manifest.json").read_bytes()
        manifest = json.loads(data)
        require(manifest["format"] == FORMAT and manifest["state"] == "complete", "The export has another format.")
        return data, manifest
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Problem(f"{folder} is not a finished export: {type(exc).__name__}") from None


def _identity(manifest):
    """What makes two exports ones of the same program. A Ghidra Server or project may not know the digest of the binary.

    The path in a project is not a part of this, because a program can be moved there. _allowed() looks at it."""
    source, project = manifest.get("source"), manifest.get("project")
    if source:
        return tuple(source[name] for name in ("server", "repository", "program_path"))
    return manifest["program"]["sha256"] or project and (project["name"],)


def _allowed(file, old, new, path, moved):
    """Refuse an export that would take something away from the file."""
    def allow(condition, message):
        require(condition, f"{message} Save it to a new file instead. {file} stays as it is.", NotOurs)

    allow(_identity(old) == _identity(new), f"{file} holds another program or another build of it.")
    here = _get(new, "project", "program_path")
    allow(moved or None in (path, here) or path == here, f"{file} holds the program at {path} of a Ghidra project, and this export is of "
            f"the one at {here}. If it was only moved, add --moved.")
    digests = {manifest["program"].get("sha256") for manifest in (old, new)} - {None}
    allow(len(digests) < 2, f"{file} holds another build of this program.")
    kinds = [{part["kind"] for part in manifest["parts"]} | set(manifest.get("kinds") or ()) for manifest in (old, new)]
    allow(kinds[0] <= kinds[1], f"This export has no {', '.join(sorted(kinds[0] - kinds[1]))}, which {file} has.")
    derived = [{part["kind"] for part in manifest.get("derived") or ()} for manifest in (old, new)]
    allow(derived[0] <= derived[1] or not new.get("derived_errors"),
            f"The rows on the use of globals ({', '.join(sorted(derived[0] - derived[1]))}) failed in this export, but not in the one in {file}.")
    revisions = [_get(manifest, "source", "revision") or 0 for manifest in (old, new)]
    allow(revisions[0] <= revisions[1] and (revisions[0] < revisions[1] or old["created"] <= new["created"]),
            f"This export is older than the one in {file}.")
    done = [search_index.analyzed(manifest["program"]) for manifest in (old, new)]
    allow(done[0] <= done[1], f"Ghidra's analysis was {'cut short' if done[1] else 'left out'} in this export, but not in the one in {file}.")


def _build(db, folder, data, manifest, before, label, tell, changed=False):
    schema, indexes = _schema()
    for statement in schema:
        db.execute(statement)
    db.execute(f"PRAGMA user_version = {VERSION}")
    db.execute(f"PRAGMA application_id = {APPLICATION}")
    snapshot = hashlib.sha256(data).hexdigest()
    if before:
        _insert(db, "export_run", before.execute("SELECT * FROM export_run ORDER BY id"))
        # Tables of version 3 do not have the grade.
        grade = "" if before.execute("PRAGMA user_version").fetchone()[0] > 3 else ", NULL"
        _insert(db, "change", before.execute(f"SELECT *{grade} FROM change ORDER BY run, key"))
    last = db.execute("SELECT snapshot FROM export_run ORDER BY id DESC LIMIT 1").fetchone()
    if last != (snapshot,):     # The same export again is only checked again.
        db.execute("INSERT INTO export_run (snapshot, created, label, path) VALUES (?, ?, ?, ?)", (
            snapshot, manifest["created"], label, _get(manifest, "project", "program_path")))
    builder = _Builder(db, folder, manifest, before, tell)
    _insert(db, "exported", ((kind,) for kind in sorted(set(builder.kinds))))
    builder.records()
    builder.layouts()
    builder.links()
    tell("making the indexes")
    builder.shared_code()
    for index in indexes:
        db.execute(index)
    tell("linking the uses of globals")
    builder.derived()
    tell("checking what the export really has")
    report, program, source = _judge(db, folder), manifest["program"], manifest.get("source") or {}
    db.execute(f"INSERT INTO program VALUES ({', '.join('?' * 22)})", (
        program.get("name"), program.get("file_name"), program.get("language"), program.get("compiler"), program.get("image_base"),
        manifest["created"], manifest["tools"]["ghidra"], data.decode(), snapshot, program.get("sha256"), program.get("size"),
        source.get("server"), source.get("repository"), source.get("program_path"), source.get("revision"), program.get("analysis_timed_out"),
        "collected" if builder.x86 else "not_collected", RULES, report["verdict"], report["headline"], canonical(report),
        _checkpoint(folder, manifest)))
    _earlier_c(db)
    if before and (changed or before.execute("SELECT 1 FROM finding WHERE code = ?", UNPROVEN[:1]).fetchone()):
        db.execute("INSERT INTO finding VALUES (?, ?, ?, ?)", UNPROVEN)
    return builder.changes


UNPROVEN = ("history_unproven", "doubts", 1, "Another program changed this file after SPT wrote it. Everything that is made from the records "
                                             "was made again, but nobody can say whether its history is as SPT wrote it.")


def _checkpoint(folder, manifest):
    """The checkpoint of a finished export. A copy of the JSON can come without it, and then only filling gaps does not work."""
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
        text = (folder / "checkpoint.json").read_bytes().decode()
        found = json.loads(text)
        if found["state"] == "complete" and found["parts"] == manifest["parts"]:
            return text
    return None


def _earlier_c(db):
    """For each function without usable C, note the export that took usable C away. The old C stays in the history."""
    rows = db.execute("SELECT f.id, r.key FROM function f JOIN record r ON r.id = f.id LEFT JOIN trust t ON t.function = f.id "
                      "WHERE NOT f.external AND (f.c IS NULL OR t.grade IN ('unusable', 'none')) AND EXISTS (SELECT 1 FROM change)").fetchall()
    for number, key in rows:
        for run, old in db.execute("SELECT run, old FROM change WHERE key = ? AND old IS NOT NULL AND ifnull(old_grade, '') NOT IN ('unusable', 'none') "
                                   "ORDER BY run DESC", (key,)).fetchall():
            if trust.usable_c(search_index.load(export_source.inflate(old))):
                db.execute("INSERT INTO earlier_c VALUES (?, ?)", (number, run))
                break


def _schema():
    """The statements that make the tables and views, and those that make the indexes, which go faster with all rows there."""
    statements, text = [], ""
    for line in TABLES.read_text().splitlines(keepends=True):
        text += line
        while part := next((text[:n + 1] for n, char in enumerate(text) if char == ";" and sqlite3.complete_statement(text[:n + 1])), None):
            statements.append(part.strip())
            text = text[len(part):]
    return ([item for item in statements if "CREATE INDEX" not in item], [item for item in statements if "CREATE INDEX" in item])


def save(file, folder, label=None, moved=False, tell=_silent, *, beside=False):
    """Write a finished export to a new file, or bring the file of an earlier export up to date. Say what changed.

    With `beside`, what has the name of the file is not read. It gets another name when the new file is whole."""
    file, folder = Path(file).absolute() if beside else Path(file).resolve(), Path(folder)      # A link stays a link.
    data, manifest = _manifest(folder)
    # From here on nobody else replaces the file, so what is checked and copied is what this run replaces.
    with _locked(file) as (new, lock), contextlib.ExitStack() as stack:
        before, changed = None, False
        _closed(file)       # Now, because the rest can take minutes.
        if file.exists() and not beside:
            before = stack.enter_context(opened(file, export_source.VERSIONS))   # It must be one of ours before anything replaces it.
            try:
                row = before.execute("SELECT manifest, verdict, rules FROM program").fetchone()
                require(row, f"{file} holds no export. Save to a new file.", NotOurs)
                text, verdict, rules = row
                tell("checking the file that is there")
                # A record that was lost to damage must not enter the history as one that this export added.
                _sound(file, json.loads(text), NotOurs, f"{file} is damaged. Save to a new file.")
                # With another checksum, a table that is made from the records can have changed, so they are all made again.
                changed = not export_source.checksum_holds(file)
                if (text == data.decode() and not changed and verdict != "not_checked" and rules == RULES
                        and before.execute("PRAGMA user_version").fetchone()[0] == VERSION and (not _checkpoint(folder, manifest)
                                                                                                  or before.execute("SELECT checkpoint FROM program").fetchone()[0])):
                    _note_checksum(file)
                    return {**dict.fromkeys(COUNTS, 0), "kept": before.execute("SELECT count(*) FROM record").fetchone()[0]}
                # An export of the plain binary in between has no path.
                path = before.execute("SELECT path FROM export_run WHERE path IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
                _allowed(file, json.loads(text), manifest, path and path[0], moved)
            except (KeyError, TypeError, ValueError, AttributeError):
                raise NotOurs(f"{file} is damaged. Save to a new file.") from None
        return _replace(file, new, lock, manifest, lambda db: _build(db, folder, data, manifest, before, label, tell, changed), tell, beside, changed)


@contextlib.contextmanager
def _locked(file):
    """The new file beside the old one, for this run alone. What is left of it at the end goes away."""
    new = file.with_name(file.name + ".new")
    # Whoever made this folder can have put a link there. What it leads to must not be overwritten.
    with open(os.open(new, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "ab") as lock:
        info = os.fstat(lock.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink < 2, f"{new} is no ordinary file, or has a second name elsewhere. Delete it first.")
        def mine():
            return new.exists() and os.fstat(lock.fileno()).st_ino == new.stat().st_ino

        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Problem(f"Another run is writing {file}.") from None
        # The run before may have renamed the file that is open here.
        require(mine(), f"Another run is writing {file}.")
        try:
            yield new, lock
        finally:
            if mine():
                new.unlink()


def _replace(file, new, lock, manifest, build, tell, beside, changed=False):
    """Fill the new file and swap it with the old one when it is whole."""
    lock.truncate(0)
    # An export can be private, so nobody else reads it until its owner says so.
    os.fchmod(lock.fileno(), 0o600)
    # With an old file, nobody knows whether that or the export is at fault. A save without it shows it.
    old = file.exists() and not beside
    kind, which = (NotOurs, f"The export or {file}") if old else (Problem, "The export")
    try:
        with contextlib.closing(sqlite3.connect(new, isolation_level=None)) as db:
            # Nobody reads this file yet, and a broken one is thrown away.
            # Temporary tables have a memory of their own. With the 2 MB that SQLite gives them, a large one was read dozens of times.
            for pragma in ("journal_mode = OFF", "synchronous = OFF", "cache_size = -200000", "temp.cache_size = -200000"):
                db.execute(f"PRAGMA {pragma}")
            db.execute("BEGIN")
            changes = build(db)
            db.execute("COMMIT")
            tell("checking the new file")
            broken = db.execute("PRAGMA foreign_key_check").fetchone()
            require(not broken, f"The new file is not sound, so {file} was not changed. Is the disk damaged? Details: {broken}", kind)
        _sound(new, manifest, kind, f"The new file is not sound, so {file} was not changed. Is the disk damaged?")
    except sqlite3.IntegrityError as exc:
        raise kind(f"{which} has two records with the same id, or a record without a name. SQLite says: {exc}") from None
    except zlib.error as exc:       # Only lines of the old file are unpacked here.
        raise NotOurs(f"{file} is damaged: {exc}") from None
    except sqlite3.Error as exc:
        if old and export_source.broken(exc):
            raise NotOurs(f"{file} cannot be read: {exc}") from None
        raise Problem(f"The new file {new} could not be written, so {file} was not changed. Is the disk full? SQLite says: {exc}") from None
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise kind(f"{which} has a record that this version cannot read: {type(exc).__name__} {exc}") from exc
    mode = file.stat().st_mode & 0o777 if old else None
    os.fsync(lock.fileno())
    checksum = export_source.file_sha256(new)
    _closed(file)
    # Gone before the swap: a kill may leave a file without a checksum, but never one with the checksum of another.
    # If another program changed the old file, its proof stays: the next run must not take that file for one that SPT wrote.
    if not (changed and _note_checksum(file, checksum)):
        file.with_name(file.name + CHECKSUM).unlink(missing_ok=True)
    with _another_name(file, tell) if beside and os.path.lexists(file) else contextlib.nullcontext():
        os.replace(new, file)
    if old:     # Not before: the next run could not open what a kill left of a read-only file.
        with contextlib.suppress(OSError):
            os.fchmod(lock.fileno(), mode)
    _note_checksum(file, checksum)
    # The new file is in its place now. Some network folders can't do this.
    with contextlib.suppress(OSError):
        folder = os.open(file.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    return changes


def _sound(file, manifest, kind, message):
    """Read all of a file back. SQLite's own check does not see a changed value, nor a changed dictionary, which spoils every record of a kind."""
    try:
        source = export_source.File(file)
        # Not the checksum of the whole file: a program that only opened it for writing changes that.
        found = source.damage(checksum=False) or [export_source.verify(source, manifest)]
    except export_source.Trouble as exc:
        raise Busy(f"{exc}. Nothing was changed. Try again.") from None
    except SourceError as exc:
        found = [str(exc)]
    require(not found[0], f"{message} Details: {found[0]}", kind)


def _note_checksum(file, checksum=None):
    """Write the checksum of the whole file beside it, so that `sha256sum -c` finds damage after a copy. The file is of use without it.

    Return whether this wrote it."""
    place = file.with_name(file.name + CHECKSUM)
    if checksum is None and os.path.lexists(place):
        return False
    with contextlib.suppress(OSError):
        new = file.with_name(f"{place.name}.new")
        new.unlink(missing_ok=True)
        with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, file.stat().st_mode & 0o777), "w", encoding="utf-8", errors="surrogateescape") as stream:
            stream.write(f"{checksum or export_source.file_sha256(file)}  {file.name}\n")
        os.replace(new, place)
        return True
    return False


def _closed(file):
    """Refuse to swap a file that another program has open, where that shows. SQLite would put its changes into the new file, and so break it."""
    # Whoever has a file in WAL mode open keeps a -wal beside it, also an empty one. A -journal can stay, but then it starts with zeros.
    side = next((side for end in ("-wal", "-journal") if os.path.lexists(side := file.with_name(file.name + end))
                 and (end == "-wal" or export_source.starts(side, 4) == b"\xd9\xd5\x05\xf9")), None)
    require(side is None, f"Another program has {file} open, or was ended while it had: {side and side.name} is there. Close the file in that "
            "program, or open it once in one that can write it and close it again. Then save again.")


@contextlib.contextmanager
def _another_name(file, tell):
    """Keep an old file under another name while a new one takes its place, or leave it as it was if that fails."""
    name = next(name for number in range(1, 10_000) if not os.path.lexists(file.with_name(name := f"export-old-{number}.sqlite")))
    kept = file.with_name(name)
    try:
        os.link(file, kept, follow_symlinks=False)      # So a kill never leaves the folder without it.
    except OSError:
        os.rename(file, kept)       # Not every disk can give a file two names.
    try:
        tell.moved(name)
        yield
    except BaseException:
        os.replace(kept, file)
        kept.unlink(missing_ok=True)        # Two names of one file stay after a rename.
        with contextlib.suppress(OSError):
            tell.moved(None)
        raise


def _save_beside(file, folder, tell):
    """For the exporter: like save(), but an old file that can't be used gets another name, because it can have a history."""
    if not file.is_symlink():       # Writing through it would change a file outside of the export.
        with contextlib.suppress(NotOurs):
            return save(file, folder, tell=tell)
    return save(file, folder, tell=tell, beside=True)


# --- Reading ---

@contextlib.contextmanager
def opened(file, versions=(VERSION,)):
    """Open a file for reading only. It needs no write access to the folder."""
    require(Path(file).is_file(), f"There is no file {file}.")
    db = None
    try:
        file = Path(file).resolve()
        try:
            db = export_source.connect(file)
        except OSError as exc:
            raise Busy(f"{file} cannot be read: {exc.strerror}") from None
        application, version = (db.execute(f"PRAGMA {name}").fetchone()[0] for name in ("application_id", "user_version"))
        require(application == APPLICATION and version in versions,
                f"{file} is not a Ghidra export in SQLite, or was made by another version of SPT. Save to a new file.", NotOurs)
        yield db
    except sqlite3.DatabaseError as exc:
        raise (NotOurs if export_source.broken(exc) else Busy)(f"{file} cannot be read: {exc}") from None
    finally:
        if db:
            db.close()


def holds(file, folder):
    """Whether the file has exactly this export."""
    try:
        with opened(file) as db:
            return db.execute("SELECT manifest FROM program").fetchone()[0] == (Path(folder) / "manifest.json").read_text()
    except (Problem, OSError, ValueError, TypeError):
        return False


def write_json(file, folder):
    """Write the JSON export back: the manifest, the records and the derived rows, byte for byte."""
    folder = Path(folder)
    with opened(file, export_source.VERSIONS) as db:
        folder.mkdir(mode=0o700)
        text = db.execute("SELECT manifest FROM program").fetchone()[0]
        manifest, dictionaries = json.loads(text), export_source.dictionaries(db)
        records = (export_source.unpack(line, dictionaries[kind]) for kind, line in db.execute("SELECT kind, line FROM record ORDER BY position"))
        # The rows of each derived kind have an order of their own, whatever the order of the parts.
        lines = {"records": records, **{kind: _derived_lines(db, kind) for kind in DERIVED}}
        for group, field in PARTS.items():
            for part in manifest.get(field) or ():
                path = folder / _path(part, group)
                path.parent.mkdir(mode=0o700, exist_ok=True)
                digest = hashlib.sha256()
                with path.open("xb") as stream:
                    for _ in range(part["records"]):
                        line = next(lines.get(part["kind"], records), b"")
                        digest.update(line)
                        stream.write(line)
                require(digest.hexdigest() == part["sha256"], f"{part['path']} differs from what the export had.")
        require(all(next(rows, None) is None for rows in lines.values()), "The file has more records than its manifest says.")
        if db.execute("PRAGMA user_version").fetchone()[0] > 3 and (checkpoint := db.execute("SELECT checkpoint FROM program").fetchone()[0]):
            (folder / "checkpoint.json").write_bytes(checkpoint.encode())
        # Last, as in the export itself: a folder with a manifest is complete.
        (folder / "manifest.json").write_bytes(text.encode())
    return manifest


def _derived_lines(db, kind):
    for lines, in db.execute("SELECT lines FROM derived WHERE kind = ? ORDER BY n", (kind,)):
        yield from (line + b"\n" for line in export_source.inflate(lines).split(b"\n")[:-1])


def search(db, words, limit=20):
    """Find records by words, best first: kind, address, name, and the signature or the text."""
    return db.execute(
        "SELECT r.kind, r.address, r.name, coalesce(f.signature, o.value) FROM words JOIN record r ON r.id = words.rowid "
        "LEFT JOIN function f ON f.id = r.id LEFT JOIN object o ON o.id = r.id AND o.kind = 'string' "
        f"WHERE words MATCH ? ORDER BY bm25(words, {', '.join(map(str, search_index.WEIGHTS))}) * ({search_index.IMPORTANCE}), r.id LIMIT ?",
        (words, limit)).fetchall()


def history(db, name):
    """Every old value of the records with this name or address, newest first: when, the label, the record, and the fields that changed."""
    keys = [key for key, in db.execute("SELECT key FROM record WHERE name = :name OR address = :name OR key = :name "
                                       "UNION SELECT key FROM change WHERE old_name = :name OR key = :name "
                                       "OR substr(key, instr(key, ':') + 1) = :name", {"name": name})]
    for key in keys:
        newer = record(db, key)
        for created, label, what, old in db.execute(
                "SELECT r.created, r.label, c.what, c.old FROM change c JOIN export_run r ON r.id = c.run WHERE c.key = ? ORDER BY c.run DESC", (key,)):
            value = json.loads(export_source.inflate(old)) if old else {}
            yield {"key": key, "until": created, "label": label, "what": what,
                   "old": {field: cell for field, cell in value.items() if field not in (newer or {}) or newer[field] != cell}}
            newer = value


def main(argv=None):
    me, guide = "python3.12 -m commands.ghidra_sqlite", "docs/tasks/ghidra-sqlite.md"
    parser = command_help.Parser(
        prog=me, description="Keeps a full Ghidra export in one SQLite file, with what each new export changed (experimental).", allow_abbrev=False, guide=guide,
        then="Any program that reads SQLite can use the file. The guide has its tables.",
        calls=[(f"{me} save exports/reader reader.sqlite", "Write an export to a file, or bring the file up to date"),
               (f"{me} show reader.sqlite main", "The C of a function"), (f"{me} changes reader.sqlite", "What the exports changed")],
        parts={"Write": ["save", "json"], "Look": ["search", "show", "changes"]})
    commands = parser.add_subparsers(dest="command", required=True)
    about = {"save": ("save exports/reader reader.sqlite --label 'first look'", "Keep an export, with a name for what was done", "Look: show FILE main"),
             "json": ("json reader.sqlite reader-json", "Make the JSON files again, in a new folder", "Use the folder like any export."),
             "search": ("search reader.sqlite sensor", "Find all that has this word", "Open one: show FILE NAME"),
             "show": ("show reader.sqlite main", "The C of the function main", "See its older versions: changes FILE NAME"),
             "changes": ("changes reader.sqlite", "What each export changed", "For one record, give its name too: changes FILE NAME")}
    command = commands.add_parser("save", help="write an export to a file, or update the file with a newer export", allow_abbrev=False)
    command.add_argument("export", type=Path, help="folder that export-verbose wrote")
    command.add_argument("file", type=Path, help="the SQLite file")
    command.add_argument("--label", help="a name for what was done in Ghidra since the last export, such as 'agent pass 1' (default: none)")
    command.add_argument("--moved", action="store_true", help="the program has another path in its Ghidra project than at the last export")
    command.add_argument("--progress", action="store_true", help=argparse.SUPPRESS)     # For the exporter: JSON lines, and room for a new file.
    command = commands.add_parser("json", help="write the JSON export back into a new folder", allow_abbrev=False)
    command.add_argument("file", type=Path, help="the SQLite file")
    command.add_argument("folder", type=Path, help="the new folder")
    command = commands.add_parser("search", help="find functions, types, strings and globals by words", allow_abbrev=False)
    command.add_argument("file", type=Path, help="the SQLite file")
    command.add_argument("words", help="words, or a query of SQLite's FTS5")
    command.add_argument("--limit", type=int, default=20, help="the most results")
    command = commands.add_parser("show", help="print the decompiled C of a function, or another record as JSON", allow_abbrev=False)
    command.add_argument("file", type=Path, help="the SQLite file")
    command.add_argument("name", help="a name or an address")
    command = commands.add_parser("changes", help="list what the exports changed, or the old values of one record", allow_abbrev=False)
    command.add_argument("file", type=Path, help="the SQLite file")
    command.add_argument("name", nargs="?", help="a name or an address, for its old values as JSON")
    for name, (call, what, then) in about.items():
        commands.choices[name].about(calls=[(f"{me} {call}", what)], guide=guide, then=then)
    args = parser.parse_args(argv)
    try:
        if args.command == "save":
            tell = Progress(sys.stdout, lines=True) if args.progress else Progress(sys.stderr, lines=False) if sys.stderr.isatty() else None
            try:
                changes = (_save_beside(args.file, args.export, tell) if args.progress
                           else save(args.file, args.export, args.label, args.moved, tell or _silent))
            finally:
                if tell:
                    tell.end()
            print(f"{args.file}: " + ", ".join(f"{changes[what]:,} {what}" for what in ("added", "updated", "kept", "removed")))
            with opened(args.file) as db:
                print(_shown(db.execute("SELECT headline FROM program").fetchone()[0]))
                first = db.execute("SELECT count(*) FROM export_run").fetchone()[0] == 1
                for text, in db.execute("SELECT text FROM finding WHERE code = ?", UNPROVEN[:1]):
                    print(_shown(text))
            print("".join(f"{line}\n" for line in _news(args.file, changes, first)), end="")
        elif args.command == "json":
            write_json(args.file, args.folder)
            print(f"{args.folder}: every file has the checksum of the first export.")
        else:
            with opened(args.file) as db:
                return _answer(db, args)
    except FileExistsError as exc:
        print(f"{exc.filename} exists already. Give a new name.", file=sys.stderr)
        return 1
    except (Problem, OSError, SourceError) as exc:
        print(_shown(str(exc)), file=sys.stderr)
        return 1
    return 0


def _news(file, changes, first):
    """What the owner must hear about an update."""
    if first or not changes["added"] + changes["updated"] + changes["removed"]:
        return
    follow = changes["added"] + changes["updated"] + changes["removed"] - changes["markup"]
    yield f"{changes['markup']:,} of these have a new name, type, signature or comment. {follow:,} only follow from that or from the program."
    if changes["replaced"]:
        yield f"Look at these: {changes['replaced']:,} replace or drop what a person had set."
    if changes["renamed"]:
        yield f"Functions that had a real name and have another one now: {changes['renamed']:,}."
        if changes["unsourced"]:
            yield f"Of {changes['unsourced']:,} of these, the older export does not say who gave the old name."
    if changes["failed"]:
        yield f"Look at these: {changes['failed']:,} were whole before and failed in this export. `SELECT * FROM gap` says why."
    if changes["lost"]:
        yield f"Look at these: {changes['lost']:,} had C before and have none now."
    yield (f"The old values are kept. `changes {file}` lists them. A mistake must be corrected in Ghidra, or the next export brings it back.\n"
           "Copy the Ghidra project before a person or an agent makes many changes in it.")


def _answer(db, args):
    if args.command == "search":
        try:
            rows = search(db, args.words, args.limit)
        except sqlite3.OperationalError as exc:
            raise Problem(f"SQLite cannot read this query: {exc}. Put a name with other signs in double quotes.") from None
        for kind, address, name, signature in rows:
            print(_shown(f"{kind:9}  {address or '':16}  {signature or name}"))
        require(rows, "No record has all of these words.")
        return 0
    if args.command == "changes":
        for text, in db.execute("SELECT text FROM finding WHERE code = ?", UNPROVEN[:1]):
            print(_shown(text), file=sys.stderr)
        if args.name:
            rows = list(history(db, args.name))
            require(rows, f"Nothing with the name or address {args.name} has changed.")
            print(json.dumps(rows, indent=2))
            return 0
        if not db.execute("SELECT 1 FROM changes LIMIT 1").fetchone():
            print("Nothing has changed since the first export. The next save into this file says what is new.", file=sys.stderr)
        for created, label, key, what, before, after, old, new, person in db.execute("SELECT created, label, key, what, old_name, new_name, "
                                                                                    "old_source, new_source, replaces_a_person FROM changes ORDER BY run, key"):
            names = " -> ".join(dict.fromkeys(name for name in (before, after) if name))
            if what == "changed" and key.startswith("function:"):
                old, new = old or "unknown", new or "unknown"
            sources = " -> ".join(dict.fromkeys(source for source in (old, new) if source))
            print(_shown(f"{created}  {label or '-'}  {what:7}  {key}  {names}  {sources}{'  REPLACES A PERSON' if person else ''}"))
        return 0
    rows = db.execute("SELECT key FROM record WHERE name = ? OR address = ? ORDER BY kind <> 'function', position LIMIT 20",
                      (args.name, args.name)).fetchall()
    require(rows, f"Nothing has the name or address {args.name}.")
    first = record(db, rows[0][0])
    text = first["kind"] == "function" and (first.get("decompiled") or {}).get("c")
    print(_shown(text) if text else json.dumps(first, indent=2))
    doubt = db.execute("SELECT t.grade, t.reasons FROM trust t JOIN record r ON r.id = t.function WHERE r.key = ? AND t.grade <> 'good'", (rows[0][0],)).fetchone()
    if text and doubt:
        print(f"Do not rely on this C alone. It is {doubt[0]}: {', '.join(json.loads(doubt[1] or '[]'))}", file=sys.stderr)
    if kept := db.execute("SELECT until FROM kept_c WHERE key = ?", (rows[0][0],)).fetchone():
        print(_shown(f"An earlier export had C that could be used, until the one of {kept[0]}. `changes {args.file} {rows[0][0]}` has it."), file=sys.stderr)
    if len(rows) > 1:
        print(_shown("Also: " + ", ".join(key for key, in rows[1:])), file=sys.stderr)
    return 0


def _shown(text):
    """A binary can hold any text. Control characters must not reach a terminal."""
    return "".join(char if char.isprintable() or char in "\n\t" else f"\\x{ord(char):02x}" for char in text)


if __name__ == "__main__":
    raise SystemExit(main())
