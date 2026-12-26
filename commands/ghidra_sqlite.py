"""Keep a full Ghidra export in one SQLite file, and write the JSON export back from it (experimental).

The file has plain tables, so that a site or a person can ask it questions in SQL. It holds all that
the records and the derived rows of `export-verbose` say. A field that no column can hold exactly stays
as JSON in `rest`, so nothing is lost when the export gets new fields. A line that Python would write in
another way, such as one with the number 1.0E-5, stays there as it is.

An update writes a new copy of the file beside the old one and then swaps them. A kill at any moment
leaves the old file or the new one, whole, and no second file that belongs to it.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

from commands import search_index
from commands.ghidra_reader import export_check


FORMAT = search_index.FORMAT
VERSION = 1
# "SPTg" in the header of the file, so that other programs can tell what it is.
APPLICATION = 0x53505467
PARTS = {"records": "parts", "derived": "derived"}
ALWAYS = ("base", "comments", "decompiled", "memory", "range", "stack_frame")
BASE = ("format", "id", "kind", "name", "status")
MISSING = object()


class Problem(Exception):
    """Something that the person who started the command can act on."""


def require(condition, message):
    if not condition:
        raise Problem(message)


def canonical(value):
    """The one way in which an export writes a value, as text without its line end."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


# --- Columns ---

# How each type of column writes a value and reads it back. A value of another type becomes NULL. The record then
# differs from what the columns give back, and the field is kept in `rest` too.

def _text(value):
    if type(value) is not str:
        return None
    try:
        value.encode()
        return value
    except UnicodeEncodeError:   # Half of a surrogate pair is no text for SQLite.
        return value.encode("utf-8", "backslashreplace").decode()


def _hex(value):
    try:
        return bytes.fromhex(value)
    except (TypeError, ValueError):
        return None


def _unsigned(value):
    # SQLite has no whole number of 2**63 and more. As text it stays exact.
    return None if type(value) is not int or not -1 << 63 <= value < 1 << 64 else value if value < 1 << 63 else str(value)


TYPES = {
    "text": ("TEXT", _text, lambda value: value),
    "integer": ("INTEGER", lambda value: value if type(value) is int and -1 << 63 <= value < 1 << 63 else None, lambda value: value),
    "unsigned": ("", _unsigned, lambda value: None if value is None else int(value)),
    "boolean": ("INTEGER", lambda value: int(value) if type(value) is bool else None, lambda value: None if value is None else bool(value)),
    "bytes": ("BLOB", _hex, lambda value: None if value is None else value.hex()),
    "json": ("TEXT", lambda value: None if value is None else canonical(value), lambda value: None if value is None else json.loads(value)),
    # Empty lists and objects are common, and NULL takes no room.
    "list": ("TEXT", lambda value: canonical(value) if value else None, lambda value: [] if value is None else json.loads(value)),
    "object": ("TEXT", lambda value: canonical(value) if value else None, lambda value: {} if value is None else json.loads(value)),
}


class Columns:
    """Columns of one table, written as `name type path`. Without a path, the name is the field. `?` marks a field that can be
    absent, which is NULL. In such a column, an empty text stands for a null in the export."""

    def __init__(self, text):
        self.names, self.sql, self._plan = [], [], []
        for line in text.strip().splitlines():
            name, kind, *path = line.split()
            optional = kind.endswith("?")
            sql, write, read = TYPES[kind.rstrip("?")]
            group, _, field = (path[0] if path else name).rpartition(".")
            self.names.append(name)
            self.sql.append(f"{name} {sql}".rstrip())
            self._plan.append((group, field, optional, write, read))
        self._groups = {group for group, *_ in self._plan if group}

    def write(self, value):
        row = []
        for group, field, optional, write, _ in self._plan:
            place = value.get(group) if group else value
            cell = place.get(field, MISSING) if isinstance(place, dict) else MISSING
            row.append(None if cell is MISSING else "" if optional and cell is None else write(cell))
        return row

    def read(self, row):
        value = {group: {} for group in self._groups}
        known = {group for group in self._groups if group in ALWAYS}
        for (group, field, optional, _, read), cell in zip(self._plan, row):
            if cell is None and optional:
                continue
            (value[group] if group else value)[field] = None if optional and cell == "" else read(cell)
            if group and cell is not None:
                known.add(group)
        for group in self._groups - known:
            value[group] = None
        return value


class List:
    """A list in a record that has a table of its own, with one row for each item."""

    def __init__(self, path, table, columns, *, optional=False, role=None):
        self.path, self.table, self.optional, self.role = path.split("."), table, optional, role
        self.columns = Columns(columns)
        fixed = ("record", "role", "n") if role else ("record", "n")
        self.fixed = ("record", "role") if role else ("record",)
        self.create = (f"CREATE TABLE IF NOT EXISTS {table} (record INTEGER NOT NULL, " + ("role TEXT NOT NULL, " if role else "")
                       + f"n INTEGER NOT NULL, {', '.join(self.columns.sql)}, PRIMARY KEY ({', '.join(fixed)})) WITHOUT ROWID")
        self.insert = f"INSERT INTO {table} ({', '.join((*fixed, *self.columns.names))}) VALUES ({', '.join('?' * (len(fixed) + len(self.columns.names)))})"
        self.select = (f"SELECT {', '.join(self.columns.names)} FROM {table} WHERE "
                       + " AND ".join(f"{name} = ?" for name in self.fixed) + " ORDER BY n")

    def key(self, number):
        return (number, self.role) if self.role else (number,)

    def items(self, record):
        for name in self.path:
            record = record.get(name) if isinstance(record, dict) else None
        return record if isinstance(record, list) and all(isinstance(item, dict) for item in record) else []


REFERENCE = "from_address text from\ntype text\nfunction text\nfunction_name text"
VARIABLE = """name text\ntype text type.name\ntype_path text type.path\ntype_size integer type.size
storage text\nstack_offset integer\nsource text\ncomment text\nordinal integer?\nfirst_use_offset integer?"""
# Where a pointer starts, and how far the code goes from there.
PLACE = """instruction text\nbase_kind text base.kind\nbase_index integer? base.index\nbase_function text? base.function
base_call text? base.call\nbase_start integer? base.start\nbase_from json? base.from\nbase_type text? base.type
base_type_offset integer? base.type_offset\nbase_next json? base.next\noffset unsigned\nsteps list\nanchor unsigned?\nloop boolean?
exact boolean?\ncertain boolean\nothers boolean
"""
DATA = """label text\nsymbol_source text\ntype text data_type.name\ntype_path text data_type.path\ntype_size integer data_type.size
length integer\nvalue text\ncomments object"""

# The tables of each kind of record. Every table in here also has the record's number, name, address and status.
KINDS = {
    "function": (Columns("""
        qualified_name text
        namespace text
        signature text
        c text decompiled.c
        c_signature text decompiled.signature
        c_error text decompiled.error
        entry text
        body_size integer
        instruction_count integer
        cyclomatic_complexity integer
        is_external boolean
        is_thunk boolean
        is_inline boolean
        no_return boolean
        has_varargs boolean
        custom_storage boolean
        signature_source text
        calling_convention text
        return_type text return_type.name
        return_type_path text return_type.path
        return_type_size integer return_type.size
        comment text comments.function
        repeatable_comment text comments.repeatable
        frame_size integer stack_frame.frame_size
        local_size integer stack_frame.local_size
        parameter_size integer stack_frame.parameter_size
        parameter_offset integer stack_frame.parameter_offset
        return_address_offset integer stack_frame.return_address_offset
        thunk_target text thunk_target.address
        thunk_target_name text thunk_target.name
        thunk_target_external boolean thunk_target.is_external
        thunk_final_target text thunk_final_target.address
        thunk_final_target_name text thunk_final_target.name
        thunk_final_target_external boolean thunk_final_target.is_external
        external_library text external.library
        external_label text external.label
        external_original_name text external.original_name
        external_address text external.address
        tags list
        memory_status text memory.status
        unknown_bases integer? memory.unknown_bases
        open_arguments json? memory.open_arguments
        open_result boolean? memory.open_result
        tables json? memory.tables
        """), (
        List("body", "function_range", "first text start\nlast text end"),
        List("parameters", "variable", VARIABLE, role="parameter"),
        List("locals", "variable", VARIABLE, role="local"),
        List("comments.listing", "comment", "address text\ntype text\ntext text"),
        List("disassembly", "instruction", "address text\nbytes bytes\ntext text"),
        List("callees", "call", "call_site text\ntarget text\nname text\nis_thunk boolean\nis_external boolean"),
        List("callers", "caller", "call_site text\nfunction text\nname text"),
        List("imported_calls", "imported_call", "call_site text\nname text\nlibrary text external.library\nlabel text external.label\n"
             "original_name text external.original_name\naddress text external.address"),
        List("strings", "function_string", "from_address text from\naddress text\nvalue text"),
        List("data_references", "data_reference", "from_address text from\nto_address text to\ntype text\nsymbol text"),
        List("constants", "constant", "hex text\nsigned integer\ncount integer"),
        List("memory.accesses", "memory_access", PLACE + "kind text\nwidth integer\nbits text?\nstored_value unsigned?"),
        List("memory.addresses", "memory_address", PLACE + "use text\ncallee text?\nargument integer?\npoints_to text points_to.name\n"
             "points_to_path text points_to.path\npoints_to_size integer points_to.size\nconstant_arguments json?\nto_places json? to"),
    )),
    "data_type": (Columns("""
        path text
        category text
        class text
        size integer
        alignment integer
        description text
        source_archive text
        packed boolean?
        base_type json?
        prototype text?
        return_type json?
        arguments json?
        calling_convention text?
        has_varargs boolean?
        """), (
        List("members", "member", "offset integer\nordinal integer\nname text\ntype text type.name\ntype_path text type.path\n"
             "type_size integer type.size\nsize integer\nbitfield boolean\ncomment text", optional=True),
        List("values", "enum_value", "name text\nvalue integer\ncomment text", optional=True),
    )),
    "string": (Columns(DATA + "\nnamespace text?"), (List("references", "reference", REFERENCE + "\noffset integer?"),)),
    "global": (Columns(DATA + """
        namespace text
        block text block.name
        block_write boolean block.write
        block_execute boolean block.execute
        block_initialized boolean block.initialized
        typed boolean
        inside text
        symbol_length integer
        length_from text
        leaf_count integer
        fields_left_out text
        bytes_sha256 text
        chunk_ids list
        structs list
        long_arrays list
        """), (List("references", "reference", REFERENCE + "\noffset integer?"),)),
    "global_fields": (Columns("""
        global text
        first integer range.start
        last integer range.end
        typed boolean
        bytes bytes? bytes_hex
        pointers json?
        """), (
        List("rows", "field", "key text\noffset integer\nlength integer\nbit_offset integer\nbit_size integer\nviews list"),
        List("references", "reference", REFERENCE + "\noffset integer?"),
    )),
    "memory": (Columns("block text\nlength integer\nbytes bytes bytes_hex"), ()),
}
# The names of a field, one row for each. `field.views` has them only if these columns cannot hold them exactly.
FIELD_NAME = Columns("path text\ntype text\ntype_class text\nvalue json?\narray json?")
DERIVED = {
    "global_access": Columns("""
        function text
        function_name text
        global text
        global_name text
        address text
        path text
        paths json?
        overlaps json?
        keys list
        offset integer
        width integer
        access_kind text
        method text
        indexed boolean
        steps list
        possible boolean
        others boolean
        instructions list
        use text?
        passed_to text?
        note text?
        could_be_count integer?
        struct text?
        struct_offset integer?
        could_be json?
        stored_value unsigned?
        """),
    "pointer_access": Columns("""
        function text
        function_name text
        global text pointer.global
        global_name text pointer.global_name
        address text pointer.address
        pointer_offset integer pointer.offset
        pointer_steps list pointer.steps
        pointer_path text pointer.path
        way list
        offset integer
        width integer
        steps list
        access_kind text
        struct text
        path text
        name text
        passed_to text?
        note text?
        possible boolean
        others boolean
        instructions list
        """),
}
VIEWS = -1   # The last column of `field`.
LISTS = {table.table: table for _, lists in KINDS.values() for table in lists}
INDEXES = ("record (address)", "function (address)", "function (name)", "call (target)", "function_string (address)",
           "constant (signed)", "global (address)", "field_name (path)", "global_access (global, offset)",
           "global_access (address)", "global_access (function)",
           "pointer_access (address, offset)", "pointer_access (function)")


def _tables():
    yield ("CREATE TABLE export (name TEXT, file_name TEXT, sha256 TEXT, size INTEGER, language TEXT, compiler TEXT, image_base TEXT, "
           "function_count INTEGER, analysis_timed_out INTEGER, server TEXT, repository TEXT, program_path TEXT, revision INTEGER, "
           "created TEXT, ghidra TEXT, manifest TEXT NOT NULL, verdict TEXT, headline TEXT, report TEXT)")
    yield ("CREATE TABLE record (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, address TEXT, "
           "status TEXT NOT NULL, position INTEGER NOT NULL, digest BLOB NOT NULL, rest TEXT, UNIQUE (kind, key))")
    for kind, (columns, lists) in KINDS.items():
        yield (f"CREATE TABLE {kind} (id INTEGER PRIMARY KEY REFERENCES record, name TEXT NOT NULL, address TEXT, status TEXT NOT NULL, "
               f"{', '.join(columns.sql)})")
        for table in lists:
            yield table.create
    yield (f"CREATE TABLE field_name (record INTEGER NOT NULL, n INTEGER NOT NULL, view INTEGER NOT NULL, {', '.join(FIELD_NAME.sql)}, "
           "PRIMARY KEY (record, n, view)) WITHOUT ROWID")
    for kind, columns in DERIVED.items():
        yield f"CREATE TABLE {kind} (id INTEGER PRIMARY KEY, {', '.join(columns.sql)}, rest TEXT)"
    # What the check of the export says. It is not a part of the JSON export.
    yield ("CREATE TABLE trust (id INTEGER PRIMARY KEY REFERENCES record, grade TEXT NOT NULL, reasons TEXT, lost REAL, size INTEGER, "
           "details TEXT)")
    yield "CREATE TABLE not_found (address TEXT PRIMARY KEY, size INTEGER, missing_bytes INTEGER, details TEXT NOT NULL)"
    for index in INDEXES:
        yield f"CREATE INDEX {index.replace(' (', '_').replace(', ', '_').rstrip(')')} ON {index}"
    yield ("CREATE VIEW gap AS SELECT kind, key, name, address, status, json_extract(rest, '$.fields.stage') AS stage, "
           "json_extract(rest, '$.fields.error.type') AS error, json_extract(rest, '$.fields.error.message') AS message FROM record "
           "WHERE status <> 'complete' UNION ALL SELECT 'function', r.key, f.name, f.address, 'not_decompiled', 'decompile', NULL, f.c_error "
           "FROM function f JOIN record r ON r.id = f.id WHERE f.status = 'complete' AND f.c IS NULL AND NOT f.is_external")
    yield f"CREATE VIRTUAL TABLE words USING fts5({', '.join(search_index.FIELDS)}, content='', tokenize='unicode61')"


# --- One record ---

def _rows(record):
    """The cells of a record: its own row, and the rows of each of its lists."""
    columns, lists = KINDS[record["kind"]]
    return columns.write(record), [[table.columns.write(item) for item in table.items(record)] for table in lists]


def _join(kind, row, listed):
    """Make the fields of a complete record from its cells."""
    columns, lists = KINDS[kind]
    record = columns.read(row)
    for table, rows in zip(lists, listed):
        place = record
        for name in table.path[:-1]:
            place = place[name]
        if rows or not table.optional:
            place[table.path[-1]] = [table.columns.read(item) for item in rows]
    return record


def _views(names):
    return canonical([FIELD_NAME.read(cells) for cells in names]) if names else None


def _rest(record, joined):
    """What the cells do not give back: fields that differ, and fields that the record does not have."""
    fields = {name: value for name, value in record.items() if name not in BASE and joined.get(name, MISSING) != value}
    absent = sorted(name for name in joined if name not in record)
    return canonical({**({"fields": fields} if fields else {}), **({"absent": absent} if absent else {})}) if fields or absent else None


def _spelled(value, line):
    """The line itself, if the usual way to write JSON does not give it back byte for byte."""
    text = line.decode().rstrip("\n")
    return {} if canonical(value) == text else {"line": text}


def _address(record):
    if record["kind"] == "data_type":
        return None
    return _text(record.get("address")) or _text(record["id"].partition(":")[2])


def _insert(db, number, position, record, line, digest):
    kind, complete = record["kind"], record["status"] == "complete"
    row, listed = _rows(record)
    joined = {"address": _address(record)} if kind != "data_type" else {}
    if complete:
        joined.update(_join(kind, row, listed))
    name, address = _text(record["name"]), _address(record)
    rest = _rest(record, joined if complete else {})
    more = {**({"name": record["name"]} if name != record["name"] else {}), **_spelled(record, line)}
    if more:
        rest = canonical({**json.loads(rest or "{}"), **more})
    db.execute("INSERT INTO record VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
               (number, kind, record["id"], name, address, record["status"], position, digest, rest))
    db.execute(f"INSERT INTO {kind} VALUES ({', '.join('?' * (len(row) + 4))})", (number, name, address, record["status"], *row))
    if kind == "global_fields":
        names = [[FIELD_NAME.write(item) for item in field.get("views") or ()] for field in LISTS["field"].items(record)]
        db.executemany(f"INSERT INTO field_name VALUES ({', '.join('?' * (len(FIELD_NAME.names) + 3))})", (
            (number, n, view, *cells) for n, field in enumerate(names) for view, cells in enumerate(field)))
        for field, cells in zip(listed[0], names):
            if _views(cells) == field[VIEWS]:
                field[VIEWS] = None
    for table, rows in zip(KINDS[kind][1], listed):
        db.executemany(table.insert, ((*table.key(number), n, *item) for n, item in enumerate(rows)))
    if kind in search_index.KINDS:
        db.execute(f"INSERT INTO words (rowid, {', '.join(search_index.FIELDS)}) VALUES (?, ?, ?, ?, ?, ?, ?)", (number, *_words(record)))


def _words(record):
    # Cleaning takes long, and only half of a surrogate pair needs it.
    return search_index._row(search_index._clean(record) if "\\ud" in canonical(record) else record)


def _read(db, number, kind, key, name, address, status, rest):
    """Make one record as the export wrote it."""
    rest = json.loads(rest) if rest else {}
    record = {}
    if status == "complete":
        columns, lists = KINDS[kind]
        row = db.execute(f"SELECT {', '.join(columns.names)} FROM {kind} WHERE id = ?", (number,)).fetchone()
        listed = [db.execute(table.select, table.key(number)).fetchall() for table in lists]
        if kind == "global_fields":
            names = {}
            for n, *cells in db.execute(f"SELECT n, {', '.join(FIELD_NAME.names)} FROM field_name WHERE record = ? ORDER BY n, view", (number,)):
                names.setdefault(n, []).append(cells)
            listed[0] = [(*field[:VIEWS], field[VIEWS] or _views(names.get(n, ()))) for n, field in enumerate(listed[0])]
        record = _join(kind, row, listed)
        if kind != "data_type":
            record["address"] = address
    record.update(rest.get("fields", {}))
    for field in rest.get("absent", ()):
        del record[field]
    return {**record, "format": FORMAT, "id": key, "kind": kind, "name": rest.get("name", name), "status": status}


COLUMNS = "id, kind, key, name, address, status, rest"


def record(db, key):
    """One record, by the id that the export gave it, or None."""
    row = db.execute(f"SELECT {COLUMNS} FROM record WHERE key = ? AND kind = ?", (key, key.partition(":")[0])).fetchone()
    return row and _read(db, *row)


def records(db):
    """Every record as the line that the export has, in the order of the export."""
    for row in db.execute(f"SELECT {COLUMNS} FROM record ORDER BY position"):
        yield _line(row[-1]) or canonical(_read(db, *row))


def _line(rest):
    return json.loads(rest).get("line") if rest else None


def _forget(db, row):
    number, kind = row[0], row[1]
    if kind in search_index.KINDS:
        # The word index needs the old text to take it out.
        db.execute(f"INSERT INTO words (words, rowid, {', '.join(search_index.FIELDS)}) VALUES ('delete', ?, ?, ?, ?, ?, ?, ?)",
                   (number, *_words(_read(db, *row))))
    tables = {table.table for table in KINDS[kind][1]}
    if kind == "global_fields":
        tables.add("field_name")
    for table in tables:
        db.execute(f"DELETE FROM {table} WHERE record = ?", (number,))
    db.execute(f"DELETE FROM {kind} WHERE id = ?", (number,))
    db.execute("DELETE FROM record WHERE id = ?", (number,))


# --- From JSON ---

def _lines(folder, manifest, group):
    """Yield each line of the parts with its kind. Every part must have the digest that the manifest names."""
    for part in manifest.get(PARTS[group]) or ():
        path = Path(part["path"])
        require(len(path.parts) == 2 and path.parts[0] == group and ".." not in path.parts, "The manifest names a file outside the export.")
        digest, count = hashlib.sha256(), 0
        with (Path(folder) / path).open("rb") as stream:
            for line in stream:
                digest.update(line)
                count += 1
                yield part["kind"], line
        require(digest.hexdigest() == part["sha256"] and count == part["records"], f"{path} differs from the manifest.")


def _derived(line, kind):
    row = json.loads(line)
    cells = DERIVED[kind].write(row)
    joined = DERIVED[kind].read(cells)
    fields = {name: value for name, value in row.items() if name not in ("kind", "format") and joined.get(name, MISSING) != value}
    absent = sorted(name for name in joined if name not in row)
    rest = {**({"fields": fields} if fields else {}), **({"absent": absent} if absent else {}), **_spelled(row, line)}
    return (*cells, canonical(rest) if rest else None)


# What the check says about a function besides its grade, as `export_check.for_search` names it.
DETAILS = ("missing_bytes", "missing_from", "after_call_of", "holds", "goes_to", "behind_calls", "behind_from", "caught_bytes", "caught_from")


def _check(folder):
    """What the check of the export says: the report, each function that it graded, and the functions that Ghidra did not find."""
    try:
        found = export_check.Check(folder)
        report = found.report()
    except Exception as exc:
        # The records are right, so the file is of use without it. But it must say that nobody checked them.
        return {"verdict": "not_checked", "headline": f"This export was not checked as a whole ({type(exc).__name__}), so nothing "
                                                      "here says which C can be trusted."}, [], []
    report.pop("folder", None)   # A path of this machine says nothing to who gets the file.
    return report, found.all_functions(), found.absent


def _judge(db, folder):
    report, functions, absent = _check(folder)
    for table in ("trust", "not_found"):
        db.execute(f"DELETE FROM {table}")
    for entry in functions:
        more = {name: entry[name] for name in DETAILS if name in entry}
        reasons = entry["reasons"] or ["after_exception"] * ("caught_bytes" in entry) or ["after_no_return"] * ("behind_calls" in entry)
        db.execute("INSERT INTO trust SELECT id, ?, ?, ?, ?, ? FROM record WHERE kind = 'function' AND key = ?", (
            entry["grade"], canonical(reasons) if reasons else None, entry.get("lost"), entry.get("bytes"),
            canonical(more) if more else None, entry["id"]))
    db.executemany("INSERT INTO not_found VALUES (?, ?, ?, ?)", (
        (entry["address"], entry.get("bytes"), entry.get("missing_bytes"), canonical(entry)) for entry in absent))
    return report["verdict"], report["headline"], canonical(report)


def _fill(db, folder, manifest, data):
    known = {(row[1], row[2]): row for row in db.execute(f"SELECT {COLUMNS}, position, digest FROM record")}
    old = db.execute("SELECT manifest, verdict, headline, report FROM export").fetchone()
    number = db.execute("SELECT coalesce(max(id), 0) FROM record").fetchone()[0]
    changes = dict.fromkeys(("added", "updated", "kept", "removed"), 0)
    same = {row[-1]: row for row in known.values()}
    for position, (kind, line) in enumerate(_lines(folder, manifest, "records")):
        digest = hashlib.sha256(line).digest()
        # Most records of an update are the same. They need no reading.
        if (before := same.pop(digest, None)) and before[1] == kind:
            del known[kind, before[2]]
            changes["kept"] += 1
            if before[-2] != position:
                db.execute("UPDATE record SET position = ? WHERE id = ?", (position, before[0]))
            continue
        value = json.loads(line)
        require(value["format"] == FORMAT and value["kind"] == kind and kind in KINDS, "The export has another format.")
        before = known.pop((kind, value["id"]), None)
        if before:
            _forget(db, before[:-2])
        else:
            number += 1
        _insert(db, before[0] if before else number, position, value, line, digest)
        changes["updated" if before else "added"] += 1
    for row in known.values():
        _forget(db, row[:-2])
        changes["removed"] += 1
    parts = manifest.get("derived") or []
    # The rows on globals follow from all functions together, so they are written again as a whole if they changed.
    if not old or [part["sha256"] for part in json.loads(old[0]).get("derived") or ()] != [part["sha256"] for part in parts]:
        for kind in DERIVED:
            db.execute(f"DELETE FROM {kind}")
        for kind, line in _lines(folder, manifest, "derived"):
            require(kind in DERIVED, "The export has another format.")
            row = _derived(line, kind)
            db.execute(f"INSERT INTO {kind} VALUES ({', '.join('?' * (len(row) + 1))})", (None, *row))
    program, source = manifest["program"], manifest.get("source") or {}
    row = (*(program.get(name) for name in ("name", "file_name", "sha256", "size", "language", "compiler", "image_base", "function_count",
                                            "analysis_timed_out")),
           *(source.get(name) for name in ("server", "repository", "program_path", "revision")),
           manifest["created"], manifest["tools"]["ghidra"], data.decode(),
           *(old[1:] if old and old[0] == data.decode() and old[1] != "not_checked" else _judge(db, folder)))
    db.execute("DELETE FROM export")
    db.execute(f"INSERT INTO export VALUES ({', '.join('?' * len(row))})", row)
    return changes


def save(file, folder):
    """Write a finished export to a new file, or bring the file of an earlier export up to date. Say what changed."""
    file, folder = Path(file), Path(folder)
    try:
        data = (folder / "manifest.json").read_bytes()
        manifest = json.loads(data)
        require(manifest["format"] == FORMAT and manifest["state"] == "complete", "The export has another format.")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Problem(f"{folder} is not a finished export: {type(exc).__name__}") from None
    if file.exists():
        with opened(file):
            pass   # It must be one of ours before anything replaces it.
    new = file.with_name(file.name + ".new")
    with new.open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Problem(f"Another run is writing {file}.") from None
        # The run before may have renamed the file that is open here.
        require(new.exists() and os.fstat(lock.fileno()).st_ino == new.stat().st_ino, f"Another run is writing {file}.")
        try:
            lock.truncate(0)
            # An export can be private, so nobody else reads it until its owner says so.
            os.fchmod(lock.fileno(), file.stat().st_mode & 0o777 if file.exists() else 0o600)
            if file.exists():
                shutil.copyfile(file, new)
            db = sqlite3.connect(new, isolation_level=None)
            with contextlib.closing(db):
                # Nobody reads this copy yet, and a broken one is thrown away.
                for pragma in ("journal_mode = OFF", "synchronous = OFF", "cache_size = -200000"):
                    db.execute(f"PRAGMA {pragma}")
                db.execute("BEGIN")
                if not db.execute("PRAGMA user_version").fetchone()[0]:
                    for statement in _tables():
                        db.execute(statement)
                    db.execute(f"PRAGMA user_version = {VERSION}")
                    db.execute(f"PRAGMA application_id = {APPLICATION}")
                changes = _fill(db, folder, manifest, data)
                db.execute("COMMIT")
            os.fsync(lock.fileno())
            os.replace(new, file)
            folder_fd = os.open(file.parent, os.O_RDONLY)
            try:
                os.fsync(folder_fd)
            finally:
                os.close(folder_fd)
        except BaseException as exc:
            new.unlink(missing_ok=True)
            if isinstance(exc, sqlite3.IntegrityError):
                raise Problem("The export has two records with the same id, or a record without a name.") from None
            raise
    return changes


# --- Reading ---

@contextlib.contextmanager
def opened(file):
    """Open a file for reading only. It needs no write access to the folder."""
    require(Path(file).is_file(), f"There is no file {file}.")
    db = sqlite3.connect(f"{Path(file).resolve().as_uri()}?mode=ro", uri=True)
    try:
        found = [db.execute(f"PRAGMA {name}").fetchone()[0] for name in ("application_id", "user_version")]
        require(found == [APPLICATION, VERSION], f"{file} is not a Ghidra export in SQLite, or has another version.")
        yield db
    except sqlite3.DatabaseError as exc:
        raise Problem(f"{file} cannot be read: {exc}") from None
    finally:
        db.close()


def write_json(file, folder):
    """Write the JSON export back: the manifest, the records and the derived rows, byte for byte."""
    folder = Path(folder)
    folder.mkdir(mode=0o700)
    with opened(file) as db:
        text = db.execute("SELECT manifest FROM export").fetchone()[0]
        manifest = json.loads(text)
        # The rows of each derived kind have an order of their own, whatever the order of the parts.
        lines = {"records": records(db), **{kind: _derived_lines(db, kind) for kind in DERIVED}}
        for group, field in PARTS.items():
            for part in manifest.get(field) or ():
                path = folder / part["path"]
                path.parent.mkdir(mode=0o700, exist_ok=True)
                digest = hashlib.sha256()
                with path.open("xb") as stream:
                    for _ in range(part["records"]):
                        line = next(lines.get(part["kind"], lines["records"]), "").encode() + b"\n"
                        digest.update(line)
                        stream.write(line)
                require(digest.hexdigest() == part["sha256"], f"{part['path']} differs from what the export had.")
        require(all(next(rows, None) is None for rows in lines.values()), "The file has more records than its manifest says.")
        # Last, as in the export itself: a folder with a manifest is complete.
        (folder / "manifest.json").write_bytes(text.encode())
    return manifest


def _derived_lines(db, kind):
    columns = DERIVED[kind]
    for *cells, rest in db.execute(f"SELECT {', '.join(columns.names)}, rest FROM {kind} ORDER BY id"):
        if line := _line(rest):
            yield line
            continue
        rest = json.loads(rest) if rest else {}
        row = {**columns.read(cells), "format": f"spt.ghidra-{kind.replace('_', '-')}/1-draft", "kind": kind, **rest.get("fields", {})}
        for field in rest.get("absent", ()):
            del row[field]
        yield canonical(row)


def search(db, words, limit=20):
    """Find records by words, best first: kind, address, name, and the signature or the text."""
    return db.execute(
        "SELECT r.kind, r.address, r.name, coalesce(f.signature, s.value) FROM words JOIN record r ON r.id = words.rowid "
        "LEFT JOIN function f ON f.id = r.id LEFT JOIN string s ON s.id = r.id "
        f"WHERE words MATCH ? ORDER BY bm25(words, {', '.join(map(str, search_index.WEIGHTS))}) * ({search_index.IMPORTANCE}), r.id LIMIT ?",
        (words, limit)).fetchall()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Keep a full Ghidra export in one SQLite file (experimental).", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("save", help="write an export to a file, or update the file with a newer export", allow_abbrev=False)
    command.add_argument("export", type=Path, help="folder that export-verbose wrote")
    command.add_argument("file", type=Path)
    command = commands.add_parser("json", help="write the JSON export back into a new folder", allow_abbrev=False)
    command.add_argument("file", type=Path)
    command.add_argument("folder", type=Path)
    command = commands.add_parser("search", help="find functions, types, strings and globals by words", allow_abbrev=False)
    command.add_argument("file", type=Path)
    command.add_argument("words", help="words, or a query of SQLite's FTS5")
    command.add_argument("--limit", type=int, default=20)
    command = commands.add_parser("show", help="print the decompiled C of a function, or another record as JSON", allow_abbrev=False)
    command.add_argument("file", type=Path)
    command.add_argument("name", help="a name or an address")
    args = parser.parse_args(argv)
    try:
        if args.command == "save":
            changes = save(args.file, args.export)
            print(f"{args.file}: " + ", ".join(f"{count:,} {what}" for what, count in changes.items()))
            with opened(args.file) as db:
                print(_shown(db.execute("SELECT headline FROM export").fetchone()[0]))
        elif args.command == "json":
            write_json(args.file, args.folder)
            print(f"{args.folder}: every file has the checksum of the first export.")
        else:
            with opened(args.file) as db:
                return _answer(db, args)
    except FileExistsError as exc:
        print(f"{exc.filename} exists already. Give a new name.", file=sys.stderr)
        return 1
    except (Problem, OSError) as exc:
        print(_shown(str(exc)), file=sys.stderr)
        return 1
    return 0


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
    rows = db.execute("SELECT key FROM record WHERE name = ? OR address = ? ORDER BY kind <> 'function', position LIMIT 20",
                      (args.name, args.name)).fetchall()
    require(rows, f"Nothing has the name or address {args.name}.")
    first = record(db, rows[0][0])
    text = first["kind"] == "function" and (first.get("decompiled") or {}).get("c")
    print(_shown(text) if text else json.dumps(first, indent=2))
    doubt = db.execute("SELECT t.grade, t.reasons FROM trust t JOIN record r USING (id) WHERE r.key = ? AND t.grade <> 'good'", (rows[0][0],)).fetchone()
    if text and doubt:
        print(f"Do not rely on this C alone. It is {doubt[0]}: {', '.join(json.loads(doubt[1] or '[]'))}", file=sys.stderr)
    if len(rows) > 1:
        print(_shown("Also: " + ", ".join(key for key, in rows[1:])), file=sys.stderr)
    return 0


def _shown(text):
    """A binary can hold any text. Control characters must not reach a terminal."""
    return "".join(char if char.isprintable() or char in "\n\t" else f"\\x{ord(char):02x}" for char in text)


if __name__ == "__main__":
    raise SystemExit(main())
