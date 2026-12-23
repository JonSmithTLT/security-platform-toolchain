"""Keep one keyword index over the full Ghidra exports of several programs.

The index is one SQLite file. It holds a copy of every exported record, so a
search and its evidence need neither the export folder nor Ghidra. Only one
process may add to it at a time. Searches go on meanwhile and see the last
complete state.
"""

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import stat
import time
import zlib
from pathlib import Path


FORMAT = "spt.ghidra-verbose/1-draft"
KINDS = ("function", "data_type", "string", "global")
FIELDS = ("name", "signature", "comment", "string", "number", "code")
# A hit in a name says more than one in the decompiled code.
WEIGHTS = (10.0, 4.0, 5.0, 4.0, 3.0, 1.0)
# A short record scores high, so names and strings would push out the function that uses them. Strings such as
# .strtab::0010 come from sections that only repeat the names of the symbols.
IMPORTANCE = ("CASE r.kind WHEN 'function' THEN 1.0 WHEN 'global' THEN 0.6 WHEN 'data_type' THEN 0.6 "
              "ELSE CASE WHEN instr(r.address, '::') THEN 0.1 ELSE 0.8 END END")
VERSION = 1
SEARCH_SECONDS = 15
WRITE_SECONDS = 60
MAX_QUERY = 500
MAX_TERMS = 16
MAX_LIMIT = 50
MAX_OFFSET = 10_000
MAX_NAMES = 1_000
MAX_WORD = 200
MAX_RECORD = 256 << 20
PAGE_CHARS = 40_000
LINE_CHARS = 200
LINES = 3
MESSAGES = {
    "INVALID_QUERY": "Give up to 16 words, numbers or \"quoted phrases\", at least one with a letter or digit.",
    "INVALID_ARGUMENTS": "Check the arguments against the tool's schema.",
    "INVALID_CURSOR": "Repeat the search without cursor.",
    "INDEX_CHANGED": "A program was added or updated since that page. Repeat the search without cursor.",
    "PROGRAM_UNKNOWN": "No indexed program matches. See collection_status for the names.",
    "PROGRAM_AMBIGUOUS": "Several programs match. Give one of the names in choices.",
    "EVIDENCE_UNKNOWN": "The index does not hold this record any more. Search again.",
    "FIELD_UNKNOWN": "This record has no such field. fields and omitted name the ones it has.",
    "SEARCH_TIMEOUT": "The search took too long. Name a program, a kind or a field, or use rarer words.",
    "INDEX_UNAVAILABLE": "The index is missing or cannot be read.",
    "INDEX_BUSY": "Another import is writing to the index. Try again when it has finished.",
    "EXPORT_INCOMPLETE": "The export is not finished, or not copied in full.",
    "EXPORT_UNREADABLE": "The server may not read this export. Check the owner and the permissions of its files.",
    "EXPORT_INVALID": "The export differs from its manifest, or it has another format. Export the program again.",
    "EXPORT_UNKNOWN": "There is no such folder in the exports folder.",
    "JOB_UNKNOWN": "There is no such import job.",
    "EXPORT_OLDER": "The index already holds a later revision or export of this program.",
}
TABLES = """
CREATE TABLE state (generation INTEGER NOT NULL, identity TEXT NOT NULL);
INSERT INTO state VALUES (1, lower(hex(randomblob(16))));
CREATE TABLE program (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, revision INTEGER, created TEXT NOT NULL,
    manifest TEXT NOT NULL, details TEXT NOT NULL);
CREATE TABLE record (
    id INTEGER PRIMARY KEY, program INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL,
    folded TEXT NOT NULL, address TEXT, digest BLOB NOT NULL, body BLOB NOT NULL, UNIQUE (program, kind, key));
CREATE INDEX record_name ON record (folded, program, kind);
CREATE INDEX record_address ON record (address);
CREATE INDEX record_digest ON record (digest);
CREATE TABLE span (record INTEGER NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL);
CREATE INDEX span_record ON span (record);
CREATE INDEX span_first ON span (first, last, record);
CREATE VIRTUAL TABLE words USING fts5(name, signature, comment, string, number, code, content='', tokenize='unicode61');
"""


class Problem(Exception):
    """A stable code, with details that are safe to show."""

    def __init__(self, code, **details):
        super().__init__(code)
        self.code, self.details = code, details


def require(condition, code, **details):
    if not condition:
        raise Problem(code, **details)


# --- What a record says ---

def load(data):
    """Read one record. Half of a surrogate pair is no text for SQLite or for a client, so write it as an escape."""
    record = json.loads(data.decode("utf-8", "surrogatepass"))
    # The second one is the first byte of half a pair in UTF-8, and of some Korean letters.
    return _clean(record) if b"\\ud" in data.lower() or b"\xed" in data else record


def _clean(value):
    if isinstance(value, str):
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(value, list):
        return [_clean(item) for item in value]
    return {_clean(key): _clean(item) for key, item in value.items()} if isinstance(value, dict) else value


def _camel(text):
    """Add the parts of camelCase names, so that "sensor value" also finds readSensorValue and readSensor2Value."""
    found = []
    # Each step takes time in proportion to the text, which can be anything that a binary holds.
    for name in dict.fromkeys(re.findall(r"[A-Za-z0-9]+", text)):
        if len(name) > MAX_WORD:
            continue
        parts = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name)
        if parts != name and re.search("[a-z]", name):
            found += dict.fromkeys((parts, re.sub(r"(?<=[A-Za-z])[0-9]+", "", parts)))
    return "\n".join((text, *found))


def _number(value):
    # A minus sign would be lost as punctuation.
    return f"n{value}" if value >= 0 else f"nm{-value}"


def _texts(*values):
    return [value for value in values if isinstance(value, str) and value]


def lines(record):
    """Return the searchable text of a record per field, as lists of lines or short values."""
    name = _texts(record["name"], record.get("qualified_name"), record.get("label"))
    signature, comment, string, number, code = [], [], [], [], []
    if record["status"] != "complete":
        return dict(zip(FIELDS, (list(dict.fromkeys(name)), [], [], [], [], [])))
    if record["kind"] == "function":
        signature += _texts(record["signature"], record["namespace"], *record["tags"])
        signature += [row["name"] for row in (*record["parameters"], *record["locals"])]
        comments = record["comments"]
        comment += _texts(comments["function"], comments["repeatable"], *(row["text"] for row in comments["listing"]),
                          *(row["comment"] for row in (*record["parameters"], *record["locals"])))
        string += [row["value"] for row in record["strings"]]
        number += [value for row in record["constants"] for value in (int(row["hex"], 16), row["signed"])]
        # The calls also stand in the C text. Without that text they are all there is.
        code += (record["decompiled"]["c"] or "").splitlines() or _texts(*(row["name"] for row in record["callees"]))
        external = record["external"] or {}
        name += _texts(external.get("label"), external.get("original_name"))
        signature += _texts(external.get("library"))
    elif record["kind"] == "data_type":
        signature += _texts(record["path"], record.get("prototype"))
        comment += _texts(record["description"])
        for row in record.get("members", ()):
            signature += _texts(f"{(row['type'] or {}).get('name', '')} {row['name'] or ''}".strip())
            comment += _texts(row["comment"])
        for row in record.get("values", ()):
            signature.append(row["name"])
            number.append(int(row["value"]))
            comment += _texts(row["comment"])
    else:
        signature += _texts((record["data_type"] or {}).get("name"), record.get("namespace"))
        comment += record["comments"].values()
        value = record["value"] or ""
        string += _texts(value)
        if re.fullmatch(r"-?[0-9A-Fa-f]{1,16}h", value):
            number.append(int(value[:-1], 16))
    return dict(zip(FIELDS, (list(dict.fromkeys(name)), signature, comment, string, sorted(set(number)), code)))


def _row(record):
    """The six columns of the word index. The same record always gives the same text."""
    found = lines(record)
    return [" ".join(map(_number, found[field])) if field == "number" else _camel("\n".join(found[field]))
            for field in FIELDS]


def address(text):
    """Write a plain address in one form that also sorts, or return None."""
    match = re.fullmatch(r"(?:0x)?([0-9a-f]{1,16})", text or "", re.IGNORECASE)
    return match[1].lower().zfill(16) if match else None


# --- The database ---

@contextlib.contextmanager
def opened(path, *, write=False):
    path = Path(path)
    require(write or path.is_file(), "INDEX_UNAVAILABLE")
    db = None
    try:
        # A reader also needs write access to the folder, for the lock file of SQLite's write-ahead log.
        db = sqlite3.connect(path, timeout=WRITE_SECONDS if write else 5, isolation_level=None)
        if write:
            path.chmod(0o600)
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA cache_size = -200000")
            with transaction(db):
                if not _version(db):
                    for statement in TABLES.split(";\n"):
                        db.execute(statement)
                    db.execute(f"PRAGMA user_version = {VERSION}")
        else:
            db.execute("PRAGMA query_only = ON")
        require(_version(db) == VERSION, "INDEX_UNAVAILABLE")
        yield db
    except sqlite3.Error as exc:
        if "interrupted" in str(exc):
            raise Problem("SEARCH_TIMEOUT") from None
        if "locked" in str(exc):
            raise Problem("INDEX_BUSY") from None
        raise Problem("INDEX_UNAVAILABLE") from exc
    finally:
        if db is not None:
            db.close()


def _version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


@contextlib.contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


# --- Import ---

def read_manifest(folder):
    """Return the manifest of a finished export, its digest, and the program that it describes."""
    path = Path(folder) / "manifest.json"
    try:
        require(path.is_file(), "EXPORT_INCOMPLETE")
        data = path.read_bytes()
        manifest = load(data)
        require(manifest["format"] == FORMAT and manifest["state"] == "complete", "EXPORT_INVALID")
        program, source = manifest["program"], manifest.get("source")
        if source:
            name = f"{source['server']}/{source['repository']}{source['program_path']}"
            revision = source["revision"]
        else:
            # Another build of a program is another product, so its digest is part of the name.
            name, revision = f"{program['name']}@{program['sha256'][:12]}", None
        require((revision is None or type(revision) is int and 0 <= revision < 1 << 53)
                and type(manifest["created"]) is str, "EXPORT_INVALID")
        for part in manifest["parts"]:
            require(re.fullmatch(r"(records|derived)/[a-z_]+-[0-9]{5}\.jsonl", part["path"])
                    and type(part["bytes"]) is int and type(part["records"]) is int and type(part["sha256"]) is str,
                    "EXPORT_INVALID")
            require((part["kind"] in KINDS) == part["path"].startswith(tuple(f"records/{kind}-" for kind in KINDS)), "EXPORT_INVALID")
        require(all(re.fullmatch("[a-z_]{1,50}", kind) for kind in manifest["kinds"]), "EXPORT_INVALID")
        # A later export can have kinds that this index does not know. The others are of use without them.
        manifest["parts"] = [part for part in manifest["parts"] if part["kind"] in KINDS]
        counts = {kind: {key: int(manifest["counts"][kind][key]) for key in ("total", "timed_out", "error")}
                  for kind in manifest["kinds"] if kind in KINDS}
        require(all(0 <= number < 1 << 53 for count in counts.values() for number in count.values()), "EXPORT_INVALID")
        for kind in KINDS:
            found = sum(part["records"] for part in manifest["parts"] if part["kind"] == kind)
            require(found == counts.get(kind, {"total": 0})["total"], "EXPORT_INVALID")
        details = {
            "program": name, "revision": revision, "source": source, "file": program["file_name"],
            "sha256": program["sha256"], "language": program["language"], "compiler": program["compiler"],
            "analyzed": program.get("analyzed"), "analysis_timed_out": program["analysis_timed_out"],
            "exported": manifest["created"], "ghidra": manifest["tools"]["ghidra"],
            "records": {kind: count["total"] for kind, count in counts.items()},
            "missing": {
                "kinds": [kind for kind in KINDS if kind not in counts],
                "not_indexed": [kind for kind in manifest["kinds"] if kind not in KINDS],
                "timed_out": sum(count["timed_out"] for count in counts.values()),
                "failed": sum(count["error"] for count in counts.values()),
                "not_decompiled": len(manifest["decompile_errors"]),
            },
        }
        json.dumps(details, allow_nan=False)   # A client could not read NaN.
        return manifest, hashlib.sha256(data).hexdigest(), details
    except PermissionError:
        raise Problem("EXPORT_UNREADABLE") from None
    except (OSError, ValueError, OverflowError, KeyError, TypeError, AttributeError, RecursionError):
        raise Problem("EXPORT_INVALID") from None


def complete(folder, manifest):
    """Whether every part is there in full. A folder that is still being copied can already have its manifest."""
    try:
        for part in manifest["parts"]:
            path = Path(folder) / part["path"]
            status = path.stat()
            if not stat.S_ISREG(status.st_mode) or status.st_size != part["bytes"]:
                return False
            require(os.access(path, os.R_OK), "EXPORT_UNREADABLE")
        return True
    except PermissionError:
        raise Problem("EXPORT_UNREADABLE") from None
    except OSError:
        return False


def _records(folder, manifest):
    """Yield each record with its digest. Every part must have the digest that the manifest names."""
    for part in manifest["parts"]:
        digest, count = hashlib.sha256(), 0
        with (Path(folder) / part["path"]).open("rb") as stream:
            while line := stream.readline(MAX_RECORD):
                digest.update(line)
                count += 1
                record = load(line)
                require(record["format"] == FORMAT and record["kind"] == part["kind"], "EXPORT_INVALID")
                yield record, line, hashlib.sha256(line).digest()
        require(digest.hexdigest() == part["sha256"] and count == part["records"], "EXPORT_INVALID")


def _forget(db, rows):
    """Take records out of the word index, which needs their old text, and then out of the tables."""
    for number, body in rows:
        db.execute(f"INSERT INTO words (words, rowid, {', '.join(FIELDS)}) VALUES ('delete', ?, ?, ?, ?, ?, ?, ?)",
                   (number, *_row(load(zlib.decompress(body)))))
        db.execute("DELETE FROM span WHERE record = ?", (number,))
        db.execute("DELETE FROM record WHERE id = ?", (number,))


def _add(db, program, record, line, digest):
    where = record.get("address") or (record["id"] if record["kind"] != "data_type" else None)
    number = db.execute(
        "INSERT INTO record (program, kind, key, name, folded, address, digest, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (program, record["kind"], record["id"], record["name"], record["name"].lower(), address(where) or where, digest,
         zlib.compress(line, 6))).lastrowid
    db.execute(f"INSERT INTO words (rowid, {', '.join(FIELDS)}) VALUES (?, ?, ?, ?, ?, ?, ?)", (number, *_row(record)))
    if record["kind"] == "function" and record["status"] == "complete":
        for row in record["body"]:
            first, last = address(row["start"]), address(row["end"])
            if first and last:
                db.execute("INSERT INTO span VALUES (?, ?, ?)", (number, first, last))


def add(path, folder, progress=lambda done: None):
    """Add or update the program of one finished export. Nothing changes unless every record is right."""
    manifest, digest, details = read_manifest(folder)
    require(complete(folder, manifest), "EXPORT_INVALID")
    with opened(path, write=True) as db, transaction(db):
        old = db.execute("SELECT id, revision, created, manifest FROM program WHERE name = ?",
                         (details["program"],)).fetchone()
        if old and old[3] == digest:
            return {"program": details["program"], "revision": details["revision"], "state": "unchanged",
                    "added": 0, "updated": 0, "removed": 0, "kept": sum(details["records"].values())}
        if old:
            require((details["revision"] or 0, details["exported"]) >= (old[1] or 0, old[2]), "EXPORT_OLDER")
            program = old[0]
        else:
            program = db.execute("INSERT INTO program (name, created, manifest, details) VALUES (?, '', '', '')",
                                 (details["program"],)).lastrowid
        known = {(kind, key): (number, sha) for number, kind, key, sha in db.execute(
            "SELECT id, kind, key, digest FROM record WHERE program = ?", (program,))}
        changes = dict.fromkeys(("added", "updated", "kept"), 0)
        try:
            for done, (record, line, sha) in enumerate(_records(folder, manifest)):
                if done % 1000 == 0:
                    progress(done)
                before = known.pop((record["kind"], record["id"]), None)
                if before and before[1] == sha:
                    changes["kept"] += 1
                    continue
                if before:
                    _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", before[:1]).fetchall())
                _add(db, program, record, line, sha)
                changes["updated" if before else "added"] += 1
        except PermissionError:
            raise Problem("EXPORT_UNREADABLE") from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, sqlite3.IntegrityError):
            raise Problem("EXPORT_INVALID") from None
        for number, _ in known.values():
            _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", (number,)).fetchall())
        db.execute("UPDATE program SET revision = ?, created = ?, manifest = ?, details = ? WHERE id = ?",
                   (details["revision"], details["exported"], digest, json.dumps(details), program))
        db.execute("UPDATE state SET generation = generation + 1")
        return {"program": details["program"], "revision": details["revision"],
                "state": "updated" if old else "added", **changes, "removed": len(known)}


def remove(path, name):
    with opened(path, write=True) as db, transaction(db):
        row = db.execute("SELECT id FROM program WHERE name = ?", (name,)).fetchone()
        require(row, "PROGRAM_UNKNOWN")
        numbers = [number for number, in db.execute("SELECT id FROM record WHERE program = ?", row)]
        for number in numbers:
            _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", (number,)).fetchall())
        db.execute("DELETE FROM program WHERE id = ?", row)
        db.execute("UPDATE state SET generation = generation + 1")
        return {"program": name, "state": "removed", "removed": len(numbers)}


# --- Read ---

def programs(path):
    """List what is indexed, from which revision, and what each export is missing."""
    with opened(path) as db:
        return [json.loads(row) for row, in db.execute("SELECT details FROM program ORDER BY name")]


def _program(db, text):
    """Find a program by its name, or by a part of the name that only one has."""
    rows = db.execute("SELECT id, name FROM program ORDER BY name").fetchall()
    found = [row for row in rows if row[1] == text] or [row for row in rows if text.lower() in row[1].lower()]
    require(found, "PROGRAM_UNKNOWN")
    require(len(found) == 1, "PROGRAM_AMBIGUOUS", choices=[name for _, name in found[:20]])
    return found[0][0]


def _value(term):
    """Read a term as a number, in the notations of C and Ghidra."""
    match = re.fullmatch(r"(-?)(?:0x([0-9a-f]{1,16})|([0-9]{1,20}))[ul]*", term, re.IGNORECASE)
    if not match:
        return None
    value = int(match[2], 16) if match[2] else int(match[3])
    return -value if match[1] else value


def _terms(query):
    """Split a query into (text, expression, prefix) rows. A quoted part is one phrase, and a final * asks for a prefix."""
    require(isinstance(query, str) and len(query) <= MAX_QUERY and "\0" not in query
            and _clean(query) == query, "INVALID_QUERY")
    terms = []
    for quoted, plain in re.findall(r'"([^"]*)"|([^\s"]+)', query):
        text = quoted or plain
        words = re.findall(r"[^\W_]+", text)
        if not words:
            continue
        prefix = plain.endswith("*")
        expression = '"' + " ".join(words) + '"' + ("*" if prefix else "")
        value = None if quoted else _value(plain)
        if value is not None:
            # The word index has no minus sign, so "-1" would also find every 1.
            number = f'number : "{_number(value)}"'
            expression = f"({expression} OR {number})" if value >= 0 else f"({number})"
        terms.append((text.rstrip("*") if plain else text, expression, prefix))
    require(0 < len(terms) <= MAX_TERMS, "INVALID_QUERY")
    return terms


def _by_name(db, text, where, values):
    """Records whose name holds the text, or that hold this address, best first."""
    found = {}
    exact = address(text)
    order = "CASE r.kind WHEN 'function' THEN 0 WHEN 'global' THEN 1 WHEN 'data_type' THEN 2 ELSE 3 END"
    for match, sql, given in (
            ("name", "r.folded = ?", text.lower()),
            ("address", "r.address = ?", exact or text)):
        for number, in db.execute(f"SELECT r.id FROM record r WHERE {sql}{where} ORDER BY {order}, r.key LIMIT ?",
                                  (given, *values, MAX_NAMES + 1)):
            found.setdefault(number, match)
    # A short decimal number is hardly ever meant as an address.
    if exact and (text.lower().startswith("0x") or len(text) >= 5):
        for number, in db.execute(
                "SELECT r.id FROM span s JOIN record r ON r.id = s.record "
                f"WHERE s.first <= ? AND s.last >= ?{where} ORDER BY s.first DESC LIMIT ?",
                (exact, exact, *values, MAX_NAMES + 1)):
            found.setdefault(number, "address")
    if len(text) >= 3 and _value(text) is None:
        for number, in db.execute(
                f"SELECT r.id FROM record r WHERE instr(r.folded, ?){where} "
                f"ORDER BY {order}, instr(r.folded, ?) > 1, length(r.folded), r.folded, r.id LIMIT ?",
                (text.lower(), *values, text.lower(), MAX_NAMES + 1)):
            found.setdefault(number, "name")
    return found


def _excerpts(record, terms, fields):
    """Up to three lines that show why a record was found, with the line number for decompiled code."""
    wanted = [(" " + " ".join(re.findall(r"[^\W_]+", text.lower())) + ("" if prefix else " ")) for text, _, prefix in terms]
    values = {_value(text) for text, *_ in terms} - {None}
    found, texts, seen = [], lines(record), set()
    for field in fields:
        for number, line in enumerate(texts[field], 1):
            if (field, line) in seen:
                continue
            seen.add((field, line))
            if field == "number":
                hits = 1 if line in values else 0
                line = f"{line} ({line:#x})"
            else:
                words = " " + " ".join(re.findall(r"[^\W_]+", _camel(line).lower())) + " "
                hits = sum(part in words for part in wanted)
            if hits:
                line = line.strip()
                row = {"field": field, "text": line if len(line) <= LINE_CHARS else line[:LINE_CHARS] + "…"}
                if field == "code" and record["decompiled"]["c"]:
                    row["line"] = number
                found.append((-hits, FIELDS.index(field), number, row))
    return [row for *_, row in sorted(found, key=lambda item: item[:3])[:LINES]]


def _deadline(db, seconds):
    end = time.monotonic() + seconds
    db.set_progress_handler(lambda: time.monotonic() > end, 20_000)


def search(path, query, *, program=None, kind=None, field=None, limit=10, cursor=None):
    """Find records, best first. Every word must match. If no record has them all, any word may match."""
    terms = _terms(query)
    require(kind in (None, *KINDS) and field in (None, *FIELDS) and type(limit) is int and 1 <= limit <= MAX_LIMIT,
            "INVALID_ARGUMENTS")
    with opened(path) as db:
        _deadline(db, SEARCH_SECONDS)
        db.execute("BEGIN")   # One state for the whole search.
        generation = db.execute("SELECT generation FROM state").fetchone()[0]
        offset, ways = 0, [("all_words", " AND "), ("any_word", " OR ")]
        if cursor is not None:
            match = re.fullmatch(r"([0-9]{1,12})-(all|any)-([0-9]{1,5})", cursor) if isinstance(cursor, str) else None
            require(match and int(match[3]) <= MAX_OFFSET, "INVALID_CURSOR")
            require(int(match[1]) == generation, "INDEX_CHANGED")
            # The next page goes on in the way that the first one was found.
            offset, ways = int(match[3]), [way for way in ways if way[0].startswith(match[2])]
        where, values = "", []
        if program is not None:
            require(isinstance(program, str) and program, "INVALID_ARGUMENTS")
            where, values = " AND r.program = ?", [_program(db, program)]
        if kind:
            where, values = where + " AND r.kind = ?", [*values, kind]
        named = _by_name(db, terms[0][0], where, values) if len(terms) == 1 and field in (None, "name") else {}
        # So many names contain the text that the rest is left out. The answer says so.
        cut = len(named) > MAX_NAMES
        named = dict(list(named.items())[:MAX_NAMES])
        rows = list(named.items())[offset:offset + limit + 1]
        skip = max(0, offset - len(named))
        for matched, joint in ways:
            expression = joint.join(expression for _, expression, _ in terms)
            if field:
                expression = f"{{{field}}} : ({expression})"
            more = db.execute(
                f"SELECT r.id FROM words JOIN record r ON r.id = words.rowid WHERE words MATCH ?{where} "
                "AND r.id NOT IN (SELECT value FROM json_each(?)) "
                f"ORDER BY bm25(words, {', '.join(map(str, WEIGHTS))}) * {IMPORTANCE}, r.id LIMIT ? OFFSET ?",
                (expression, *values, json.dumps(list(named)), limit + 1 - len(rows), skip)).fetchall() if len(rows) <= limit else []
            if more or rows or len(terms) == 1:
                break
        rows += [(number, "words") for number, in more]
        hits = []
        for number, match in rows[:limit]:
            name, details, key, where_, digest, body = db.execute(
                "SELECT p.name, p.details, r.key, r.address, r.digest, r.body FROM record r "
                "JOIN program p ON p.id = r.program WHERE r.id = ?", (number,)).fetchone()
            record = load(zlib.decompress(body))
            hits.append({
                "program": name, "revision": json.loads(details)["revision"], "kind": record["kind"],
                "name": record.get("qualified_name") or record["name"] or key, "address": record.get("address"),
                "match": match, "excerpts": _excerpts(record, terms, [field] if field else FIELDS),
                "evidence": f"{name}#{digest.hex()[:16]}"})
        following = offset + limit
        more = len(rows) > limit
        return {"matched": matched, "hits": hits,
                "next_cursor": f"{generation}-{matched[:3]}-{following}" if more and following <= MAX_OFFSET else None,
                "incomplete": cut or more and following > MAX_OFFSET}


def evidence(path, reference, *, field=None, offset=0):
    """Open one record. Long fields are named in omitted, and can be read one at a time."""
    match = re.fullmatch(r"(.+)#([0-9a-f]{16})", reference, re.DOTALL) if isinstance(reference, str) else None
    require(match and type(offset) is int and offset >= 0 and (field is None or isinstance(field, str)),
            "INVALID_ARGUMENTS")
    first = bytes.fromhex(match[2])
    with opened(path) as db:
        row = db.execute(
            "SELECT p.details, r.body, r.digest FROM record r JOIN program p ON p.id = r.program "
            "WHERE p.name = ? AND r.digest >= ? AND r.digest <= ?",
            (match[1], first, first + b"\xff" * 24)).fetchone()
    require(row, "EVIDENCE_UNKNOWN")
    details, record = json.loads(row[0]), load(zlib.decompress(row[1]))
    source = {key: details[key] for key in ("program", "revision", "source", "file", "sha256", "exported", "ghidra")}
    source["record_sha256"] = row[2].hex()
    if record.get("decompiled"):
        # Lines can be counted, cited and read in parts.
        record["decompiled"]["c"] = (record["decompiled"]["c"] or "").splitlines()
    parts = {key: value for key, value in record.items() if key not in ("format", "decompiled")}
    parts |= {f"decompiled.{key}": value for key, value in (record.get("decompiled") or {}).items()}
    for key, value in list(parts.items()):
        # Only texts and lists can be read in parts, so take a long object apart.
        if isinstance(value, dict) and len(json.dumps(value)) > PAGE_CHARS:
            parts |= {f"{key}.{name}": item for name, item in parts.pop(key).items()}
    if field is not None:
        require(field in parts, "FIELD_UNKNOWN")
        return {"source": source, "record": {field: (page := _page(parts[field], offset))[0]}, "omitted": {},
                "offset": offset, "next_offset": page[1]}
    require(offset == 0, "INVALID_ARGUMENTS")
    # Short fields first, but the code before the instructions, which repeat it.
    size = {key: len(json.dumps(value)) for key, value in parts.items()}
    kept, room = {}, PAGE_CHARS
    for key in sorted(parts, key=lambda key: (key == "disassembly", key != "decompiled.c" and size[key] > 2000, size[key])):
        if size[key] <= room:
            kept[key], room = parts[key], room - size[key]
    return {"source": source, "record": {key: kept[key] for key in parts if key in kept},
            "omitted": {key: size[key] for key in parts if key not in kept}, "offset": 0, "next_offset": None}


def _page(value, offset):
    """Return the part of a text or list that starts at offset and fits in one reply, and where the next one starts."""
    if not isinstance(value, (str, list)):
        require(offset == 0, "INVALID_ARGUMENTS")
        return value, None
    if isinstance(value, str):
        end = offset + PAGE_CHARS
    else:
        end, room = offset, PAGE_CHARS
        while end < len(value) and (end == offset or len(json.dumps(value[end])) <= room):
            room -= len(json.dumps(value[end]))
            end += 1
    return value[offset:end], end if end < len(value) else None
