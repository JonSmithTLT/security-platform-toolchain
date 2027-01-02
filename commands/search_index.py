"""Keep one keyword index over Ghidra exports, source code and text documents.

Each program, repository and folder of documents is one collection. The index is
one SQLite file. It holds a copy of every record, so a search and its evidence
need neither the export folder nor Ghidra. Only one process may add to it at a
time. Searches go on meanwhile and see the last complete state.
"""

import array
import bisect
import contextlib
import hashlib
import itertools
import json
import os
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import threading
import time
import zlib
from collections import Counter
from pathlib import Path

from commands import search_links, search_text
from commands.ghidra_reader import export_check, export_source, trust


FORMAT = "spt.ghidra-verbose/1-draft"
KINDS = ("function", "data_type", "string", "global")
SOURCE = search_text.SOURCE
ALL_KINDS = (*KINDS, *SOURCE, search_text.DOCUMENT)
# What a search can be limited to: one kind, or all kinds from one side.
GROUPS = {"program": KINDS, "source": SOURCE, **{kind: (kind,) for kind in ALL_KINDS}}
FIELDS = ("name", "signature", "comment", "string", "number", "code")
# A hit in a name says more than one in the decompiled code.
WEIGHTS = (10.0, 4.0, 5.0, 4.0, 3.0, 1.0)
# A short record scores high, so names and strings would push out the function that uses them. Strings such as
# .strtab::0010 come from sections that only repeat the names of the symbols.
IMPORTANCE = ("CASE r.kind WHEN 'function' THEN 1.0 WHEN 'global' THEN 0.6 WHEN 'data_type' THEN 0.6 "
              "WHEN 'string' THEN CASE WHEN instr(r.address, '::') THEN 0.1 ELSE 0.8 END "
              "WHEN 'source_function' THEN 1.0 WHEN 'source_type' THEN 0.8 WHEN 'document' THEN 1.0 ELSE 0.5 END")
# A search shows results from each side in turn, because their scores cannot be compared.
SIDE = "CASE WHEN r.kind = 'document' THEN 2 WHEN r.kind LIKE 'source_%' THEN 1 ELSE 0 END"
SIDES = 3
VERSION = 3
SEARCH_SECONDS = 15
# An import of something new is saved this often, so that a restart loses little of it. Then it lets others write for a moment.
SAVE_SECONDS, YIELD_SECONDS = 30, 0.2
# What the write-ahead log may keep on the disk after a large import.
MAX_WAL = 64 << 20
# One question may take this long in all. Its parts have limits of their own, and on a slow drive several can be reached.
WHOLE_SECONDS = 35
# Links are an addition. A search shows its hits without them rather than late.
LINK_SECONDS = 4
# So are the notes on what a search left out.
NOTE_SECONDS = 4
FILE_SECONDS = 20
WRITE_SECONDS = 60
MIN_FREE = 1 << 20
MAX_QUERY = 500
MAX_TERMS = 16
MAX_LIMIT = 50
MAX_OFFSET = 10_000
MAX_NAMES = 1_000
# Looking for a part of a name reads every name. The words of a search don't wait longer for that.
NAMES_SECONDS = 5
MAX_WORD = 200
MAX_UNREAD = 5
UNREAD_LATE = ("Search does not read files of every kind. Whether one of the others has the words took too long to find out. Name a collection "
               "or use rarer words.")
NEARLY_LATE = ("The hits have every word. Whether other records have all words but one took too long to find out. Search again without one of the "
               "words to see.")
# Of two words, a record with one of them has not most of them.
MIN_NEARLY = 3
MAX_RECORD = 256 << 20
PAGE_CHARS = 40_000
LINE_CHARS = 200
LINES = 3
# Links that a hit in a search shows. The evidence has them all.
HIT_LINKS = 3
BRIEF_LINKS = 5
LINK_KEYS = ("evidence", "kind", "name", "where", "certainty")
# Fields of a program record that few questions need, and fields of a source record that repeat its text.
BRIEF_HIDDEN = {
    "body", "body_size", "calling_convention", "constants", "custom_storage", "data_references", "decompiled.signature", "disassembly",
    "entry", "external", "has_varargs", "id", "imported_calls", "instruction_count", "label", "length", "locals", "memory", "parameters",
    "qualified_name", "return_type", "signature_source", "stack_frame", "symbol_source", "tags", "thunk_target"}
TEXT_HIDDEN = {"calls", "members", "numbers", "signature", "strings"}
MESSAGES = {
    "INVALID_QUERY": "Give up to 16 words, numbers or \"quoted phrases\", at least one with a letter or digit.",
    "INVALID_ARGUMENTS": "Check the arguments against the tool's schema.",
    "SOURCE_CHANGED": "Another import of the same program or repository goes on in the place of this one, or somebody took it out of the index.",
    "INVALID_CURSOR": "The cursor is not from this search. Repeat the search without cursor, or with the same arguments as the page before.",
    "INDEX_CHANGED": "A collection was added or updated since that page, or somebody edited a file. Repeat the search without cursor.",
    "COLLECTION_UNKNOWN": "No indexed collection matches. See collection_status for the names.",
    "COLLECTION_AMBIGUOUS": "Several collections match. Give one of the names in choices.",
    "VERSION_UNKNOWN": "This checkout has no such branch, tag or commit. list_repositories of spt-source names the newest branches.",
    "VERSION_NOT_INDEXED": "This version is not in the index any more. Search again with commit.",
    "EVIDENCE_UNKNOWN": "The index does not hold this record any more. Search again.",
    "FIELD_UNKNOWN": "This record has no such field. Give one of the names in choices.",
    "SEARCH_TIMEOUT": "The search took too long. Name a collection, a kind or a field, or use rarer words.",
    "INDEX_UNAVAILABLE": "The index is missing, damaged or cannot be read. If it is damaged, delete its files index.sqlite* and import again. The "
                         "always-running server imports again by itself; its index is in ~/.config/spt-mcp/index unless the setup got another "
                         "--home. Programs whose export is gone do not come back.",
    "INDEX_DAMAGED": "The index is damaged. The always-running server notices that, makes a new index by itself and says in collection_status how far it is, so ask "
                     "again later. For an index of your own, delete its files index.sqlite* and import again. Programs whose export is gone do not come back.",
    "JOBS_UNAVAILABLE": "The list of imports is damaged or cannot be read. If it is damaged, delete the files jobs.sqlite* in the folder of the index, "
                        "which is ~/.config/spt-mcp/index for the always-running server unless the setup got another --home. The server then "
                        "makes a new list. Leave the index itself in place. Programs that you took out with remove come back if their export is still there.",
    "INDEX_FULL": "There is no space left for the index. Make room on its disk. The always-running server then goes on by itself.",
    "INDEX_UPGRADING": "The index is being brought up to date for this version of the server. Try again in a few minutes. If it says so for more than ten "
                       "minutes, the update failed: see the log of spt-search, or delete the index, and it is built again. Without the "
                       "server, any import brings the index up to date.",
    "INDEX_BUSY": "Another import is writing to the index. Try again when it has finished.",
    "EXPORT_INCOMPLETE": "The export is not finished, or not copied in full.",
    "EXPORT_UNREADABLE": "The server may not read this export. Check the owner and the permissions of its files. If export.sqlite-journal "
                         "is there, open export.sqlite once in a program that can write it.",
    "EXPORT_BUSY": "Another program uses export.sqlite, or the disk had an error. Try again.",
    "EXPORT_INVALID": "The export differs from its manifest, or it has another format. Export the program again.",
    "EXPORT_UNKNOWN": "There is no such folder in the exports folder.",
    "JOB_UNKNOWN": "There is no such import job.",
    "SOURCE_UNREADABLE": "The repository or folder cannot be read.",
    "SOURCE_TOO_LARGE": "The repository or folder has more files or text than the index takes.",
    "EXPORT_OLDER": "The index already holds a later revision or export of this program.",
    "EXPORT_NARROWER": "The index keeps what it has, because this export lacks kinds of record that the index holds of this program, "
                       "such as its functions. Export the program with all kinds, or take the program out with remove and import this export by name.",
    "EXPORT_LESS_ANALYZED": "The index keeps what it has, because Ghidra's analysis was cut short or left out in this export, and got further in "
                            "the one that the index holds. Export the program with more time or memory, or take the program out with remove and "
                            "import this export by name.",
    "EXPORT_NOTHING": "The export has no functions, data types, strings or globals, so there is nothing to search.",
}
TABLES = """
CREATE TABLE state (generation INTEGER NOT NULL, identity TEXT NOT NULL);
INSERT INTO state VALUES (1, lower(hex(randomblob(16))));
CREATE TABLE program (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, revision INTEGER, created TEXT NOT NULL,
    manifest TEXT NOT NULL, details TEXT NOT NULL);
CREATE TABLE record (
    id INTEGER PRIMARY KEY, program INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL,
    folded TEXT NOT NULL, address TEXT, digest BLOB NOT NULL, body BLOB NOT NULL, file INTEGER, UNIQUE (program, kind, key));
CREATE INDEX record_file ON record (file);
CREATE TABLE file (id INTEGER PRIMARY KEY, program INTEGER NOT NULL, path TEXT NOT NULL, digest TEXT NOT NULL,
    problem TEXT, UNIQUE (program, path));
CREATE TABLE term (hash INTEGER NOT NULL, record INTEGER NOT NULL, PRIMARY KEY (hash, record)) WITHOUT ROWID;
CREATE INDEX record_name ON record (folded, program, kind);
CREATE INDEX record_address ON record (address);
CREATE INDEX record_digest ON record (digest);
CREATE INDEX record_facts ON record (id, program, kind, address, file);
CREATE INDEX record_kind ON record (program, kind, digest);
CREATE TABLE span (record INTEGER NOT NULL, first TEXT NOT NULL, last TEXT NOT NULL);
CREATE INDEX span_record ON span (record);
CREATE INDEX span_first ON span (first, last, record);
CREATE TABLE doubt (program INTEGER NOT NULL, key TEXT NOT NULL, found TEXT NOT NULL, PRIMARY KEY (program, key)) WITHOUT ROWID;
CREATE VIRTUAL TABLE words USING fts5(name, signature, comment, string, number, code, content='', tokenize='unicode61');
"""


# The name and the words of each file that search does not read. A search then knows whether one of them matters. `closed` are those
# that nobody could look into. In place of a digest, two of these words say why a file has no text here.
NAME_ONLY, CLOSED = "name only", "closed"
UNREAD = ("CREATE VIRTUAL TABLE IF NOT EXISTS unread USING fts5(words, number, program UNINDEXED, path UNINDEXED, digest UNINDEXED, "
          "closed UNINDEXED, tokenize='unicode61')")


# A version of a repository beside the one that is checked out, such as a branch. It is a row in program with this type. Only files that
# differ from the repository are kept for it: `has` names them, and versions with the same file share it. `hides` has the files of the
# repository that the version does not have, or has in another form, and `hides_unread` the same for the files that search does not read.
# The records belong to the repository, so that everything that works on records finds them there. What a question must not see, seen()
# takes out.
VERSION_TYPE = "version"
VERSION_TABLES = (
    "CREATE TABLE IF NOT EXISTS has (file INTEGER NOT NULL, version INTEGER NOT NULL, PRIMARY KEY (file, version)) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS has_version ON has (version, file)",
    "CREATE TABLE IF NOT EXISTS hides (version INTEGER NOT NULL, file INTEGER NOT NULL, PRIMARY KEY (version, file)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS hides_unread (version INTEGER NOT NULL, place INTEGER NOT NULL, PRIMARY KEY (version, place)) WITHOUT ROWID")
MAX_VERSIONS = 20


# An import of something new is saved while it runs. Until it is whole, its row in program has no digest in `manifest`, and no question
# sees its records. The details already say so, for an older version of SPT that reads this index.
WHOLE = "manifest != ''"
# The file beside the index of a server that says that somebody doubts the index.
DOUBTED = "doubted"
UNFINISHED = {"verdict": "gaps", "headline": "The import of this collection has not ended, so most of it can be missing.", "findings": []}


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
    if record["format"] == search_text.FORMAT:
        # The text comes last. A name or a string that also stands in it then counts for more.
        signature += _texts(record.get("signature"), record["path"], *record.get("members", ()))
        string += record.get("strings", ())
        number += record.get("numbers", ())
        code += record["text"]
    elif record["kind"] == "function":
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

# What SQLite says of a damaged file. It also calls a question malformed.
DAMAGE = "database disk image is malformed", "file is not a database", "malformed database schema"


def _file_of(path):
    """What tells this file from one that takes its name later."""
    try:
        return Path(path).stat().st_ino
    except OSError:
        return None


def doubt(path, why, file=None):
    """Ask the process that fills the index of a server to look whether it is damaged: "damaged", "record" if the text of one is, or
    "stopped" after the machine stopped suddenly. An index of your own has no such process. `file` is the one that was read: a search can end
    after a new index took its place."""
    path, now = Path(path), _file_of(path)
    if path.with_name("jobs.sqlite").exists() and doubted(path) is None and file in (None, now):
        with contextlib.suppress(OSError):
            path.with_name(DOUBTED).write_text(f"{why} {now}", encoding="ascii")


def doubted(path):
    """Why the index is being checked, or None."""
    try:
        why, _, file = Path(path).with_name(DOUBTED).read_text(encoding="ascii").partition(" ")
    except OSError:
        return None
    return (why or "damaged") if file in ("", str(_file_of(path))) else None


def _varints(data):
    """The numbers in bytes that SQLite wrote: 7 bits of each byte, the first ones first, and 8 of a ninth."""
    numbers, value, size = [], 0, 0
    for byte in data:
        size += 1
        value = value << 8 | byte if size == 9 else value << 7 | byte & 127
        if size == 9 or byte < 128:
            numbers.append(value)
            value = size = 0
    return numbers


def fault(path):
    """Read the whole index and return what is wrong with it, or None. This takes minutes for a large one."""
    db = None
    try:
        db = sqlite3.connect(path, timeout=WRITE_SECONDS, isolation_level=None)
        db.execute("PRAGMA cache_size = -200000")
        # SQLite reads one page after the other from all over the file, and on a network drive each one is a trip. From its start to its end the
        # file comes far quicker, and the system keeps it, but only what it read after the lock that this first question sets. In another
        # program, because closing the file here would end SQLite's locks.
        db.execute("SELECT 1 FROM sqlite_master").fetchall()
        with contextlib.suppress(OSError):
            subprocess.run(["cat", "--", str(path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if (said := db.execute("PRAGMA integrity_check(1)").fetchone()[0]) != "ok":
            return said
        # A stop can leave a file without any table. The next one who writes to it makes them.
        tables = {name for name, in db.execute("SELECT name FROM sqlite_master")}
        if "unread" in tables:
            db.execute("INSERT INTO unread (unread) VALUES ('integrity-check')")
        if "words" in tables:
            # The check of SQLite 3.26 itself calls every table without content damaged, so this reads all of its terms instead.
            db.execute("CREATE VIRTUAL TABLE temp.terms USING fts5vocab(main, words, row)")
            # In one transaction, because a server can write to the index meanwhile.
            db.execute("BEGIN")
            records, sizes, found, totals = db.execute(
                "SELECT (SELECT count(*) FROM record), (SELECT count(*) FROM words_docsize), (SELECT sum(cnt) FROM temp.terms), "
                "(SELECT block FROM words_data WHERE id = 1)").fetchone()
            db.execute("COMMIT")
            # FTS5 keeps how many records it has, and then how many words in each column.
            totals = _varints(totals or b"")
            if sizes != records or records and (totals[:1] != [records] or sum(totals[1:]) != (found or 0)):
                return "The words of some records are missing"
        # SQLite does not know what a record says.
        for body, in db.execute("SELECT body FROM record") if "record" in tables else ():
            zlib.decompress(body)
        return None
    except zlib.error:
        return "The text of a record cannot be read"
    except sqlite3.DatabaseError as exc:
        if isinstance(exc, sqlite3.OperationalError) and not any(words in str(exc) for words in DAMAGE):
            raise broken(path, exc) from exc     # Such as a lock or a drive that is away. That says nothing about the index.
        return str(exc)
    finally:
        if db is not None:
            db.close()


def put_away(path):
    """Give a damaged index another name, so that a new one takes its place. The first one stays: later ones have less of what cannot be
    imported again. Of those only the last one is kept. Return the name."""
    path = Path(path)
    name = "damaged-index.sqlite" if not path.with_name("damaged-index.sqlite").exists() else "damaged-again-index.sqlite"
    for end in ("-wal", "-shm", ""):
        old = path.with_name(path.name + end)
        with contextlib.suppress(FileNotFoundError):
            old.replace(path.with_name(name + end))
    return name


_held = {}
_holding = threading.Lock()


# To rank its hits, a search needs these of each one. In the table they lie beside the text, so a common word would read gigabytes.
FACTS = "CREATE INDEX IF NOT EXISTS record_facts ON record (id, program, kind, address, file)"
# Whether a program belongs to a repository is judged by a sample of its records, the first ones by digest. Without this, picking 400
# functions reads every function.
SAMPLE = "CREATE INDEX IF NOT EXISTS record_kind ON record (program, kind, digest)"


def _with_records(db):
    """The words with their records, for a FROM. An index from before has the facts only when prepare() is done."""
    if db.execute("SELECT 1 FROM main.sqlite_master WHERE name = 'record_facts'").fetchone() is None:
        return "words JOIN record r ON r.id = words.rowid"
    hides = db.execute("SELECT 1 FROM temp.sqlite_master WHERE name = 'facts'").fetchone()       # See seen().
    return f"words CROSS JOIN {'facts r' if hides else 'record r INDEXED BY record_facts'} ON r.id = words.rowid"


def prepare(path):
    """Give an index from before what makes a search quick. That takes minutes for a large one, and searches go on meanwhile."""
    with opened(path, write=True) as db:
        db.execute(FACTS)
        db.execute(SAMPLE)


def warm(path):
    """Read every name once, so that the first search on a network drive finds them in the memory of this machine."""
    with contextlib.suppress(sqlite3.Error), contextlib.closing(sqlite3.connect(f"{Path(path).absolute().as_uri()}?mode=ro", uri=True)) as db:
        db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE)
        db.execute("SELECT count(*) FROM record INDEXED BY record_name WHERE instr(folded, '\n')").fetchone()


def hold(path):
    """Keep this index open for as long as this process lives.

    A network drive throws away what this machine has read of a file whenever a program locks it again. Each question opens the index and so
    locks it, unless this process has it open already."""
    with _holding:
        _held.setdefault(str(path), (None, None))


def _hold(path):
    """Open the file that has the name now, if it is one to keep open."""
    if str(path) not in _held:
        return
    with _holding, contextlib.suppress(OSError, sqlite3.Error):
        db, inode = _held[str(path)]
        if (now := path.stat().st_ino) != inode:
            if db is not None:
                db.close()
            _held[str(path)] = None, None
            db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
            db.execute("SELECT 1 FROM sqlite_master").fetchall()      # Until the first question, it is not really open.
            _held[str(path)] = db, now


def broken(path, error, code="INDEX_UNAVAILABLE", file=None):
    """The problem behind an error of SQLite. With no room at all, it only speaks of a disk I/O error, as for a damaged disk."""
    full = "is full" in str(error)
    with contextlib.suppress(OSError):
        full = full or shutil.disk_usage(Path(path).parent).free < MIN_FREE
    if not full and code == "INDEX_UNAVAILABLE" and any(words in str(error) for words in DAMAGE):
        doubt(path, "damaged", file)
        return Problem("INDEX_DAMAGED")
    return Problem("INDEX_BUSY" if "locked" in str(error) else "INDEX_FULL" if full else code)


@contextlib.contextmanager
def opened(path, *, write=False, patience=WRITE_SECONDS):
    path = Path(path)
    require(write or path.is_file(), "INDEX_UNAVAILABLE")
    _hold(path)
    db, file = None, _file_of(path)
    try:
        # A reader also needs write access to the folder, for the lock file of SQLite's write-ahead log.
        db = sqlite3.connect(path, timeout=patience if write else 5, isolation_level=None)
        if write:
            path.chmod(0o600)
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA cache_size = -200000")
            db.execute(f"PRAGMA journal_size_limit = {MAX_WAL}")
            with transaction(db):
                if _version(db) == 1:
                    _upgrade(db)
                if _version(db):
                    # An index from before the check of exports gets it with the next import.
                    db.execute("CREATE TABLE IF NOT EXISTS doubt (program INTEGER NOT NULL, key TEXT NOT NULL, found TEXT NOT NULL, "
                               "PRIMARY KEY (program, key)) WITHOUT ROWID")
                if not _version(db):
                    for statement in TABLES.split(";\n"):
                        db.execute(statement)
                    db.execute(f"PRAGMA user_version = {VERSION}")
                db.execute(UNREAD)
                for statement in VERSION_TABLES:
                    db.execute(statement)
                if _version(db) == 2:   # Only the tables above are new.
                    db.execute(f"PRAGMA user_version = {VERSION}")
        else:
            _watch.begin(db)
            db.execute("PRAGMA query_only = ON")
            if str(path) in _held:
                # At its end it would try to lock the file for itself, which has the same effect as opening it.
                db.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE)
        require(_version(db) == VERSION, "INDEX_UPGRADING" if 0 < _version(db) < VERSION else "INDEX_UNAVAILABLE")
        yield db
    except sqlite3.Error as exc:
        if "interrupted" in str(exc):
            raise Problem("SEARCH_TIMEOUT") from None
        raise broken(path, exc, file=file) from exc
    except zlib.error:
        # The text of a record. SQLite does not notice when that is damaged.
        doubt(path, "record", file)
        raise Problem("INDEX_DAMAGED") from None
    finally:
        if db is not None:
            _watch.end(db)
            db.close()


def _upgrade(db):
    """Bring an index of the first version, which had only programs, up to date. Their exports can be gone."""
    db.execute("ALTER TABLE program ADD COLUMN type TEXT NOT NULL DEFAULT 'program'")
    db.execute("ALTER TABLE record ADD COLUMN file INTEGER")
    for statement in TABLES.split(";\n"):
        if re.match(r"\s*CREATE (?:TABLE (?:file|term)|INDEX record_file)\b", statement):
            db.execute(statement)
    for number, details in db.execute("SELECT id, details FROM program").fetchall():
        details = json.loads(details)
        details = {"collection": details.pop("program"), "type": "program", **details}
        db.execute("UPDATE program SET details = ? WHERE id = ?", (json.dumps(details), number))
    for number, body in db.execute("SELECT id, body FROM record"):
        db.executemany("INSERT INTO term VALUES (?, ?)", ((value, number) for value in search_links.terms(load(zlib.decompress(body)))))
    db.execute("PRAGMA user_version = 2")


def _version(db):
    return db.execute("PRAGMA user_version").fetchone()[0]


@contextlib.contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        # On a full disk SQLite has already rolled back. A second one would hide the reason.
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    db.execute("COMMIT")


class _Saver:
    """Ends the transaction of a long import now and then and begins the next one.

    An import of something new is saved every SAVE_SECONDS, so that a restart loses little. What is changed in a collection that a search
    shows appears all at once, so `new` is false for that."""

    def __init__(self, db, program, new, progress):
        self._db, self._program, self._new, self._progress, self._saved = db, program, new, progress, time.monotonic()
        self._manifest, self._changes = self._now(), db.total_changes

    def _now(self):
        return self._db.execute("SELECT manifest, created FROM program WHERE id = ?", (self._program,)).fetchone()

    def look(self):
        """Call this between two records or files."""
        if self._new and time.monotonic() - self._saved >= SAVE_SECONDS:
            self.apart(lambda: time.sleep(YIELD_SECONDS))

    def apart(self, function):
        """Save, and call this without holding up others who write to the index. In a collection that a search shows, nothing may be changed yet."""
        self._db.execute("COMMIT")
        if self._new and self._db.total_changes > self._changes:
            self._progress(None, saved=True)
            self._changes = self._db.total_changes
        result = function()
        self._db.execute("BEGIN IMMEDIATE")
        # Somebody can have taken it out meanwhile, or go on with it in this one's place.
        require(self._now() == self._manifest, "SOURCE_CHANGED")
        self._saved = time.monotonic()
        return result


def _begin(db, details):
    """The number of a program that is new, or of which an import was cut off. From here on it belongs to this import: another one that still
    works on it ends when it looks the next time."""
    old = db.execute("SELECT id FROM program WHERE name = ?", (details["collection"],)).fetchone()
    number = old[0] if old else db.execute(
        "INSERT INTO program (name, type, created, manifest, details) VALUES (?, ?, '', '', ?)",
        (details["collection"], details["type"], json.dumps({**details, "records": {}, "check": UNFINISHED}))).lastrowid
    _own(db, number)
    return number


def _own(db, program):
    """Take over a program that is not whole. _Saver sees by this mark that somebody else has it now."""
    db.execute(f"UPDATE program SET created = ? WHERE id = ? AND NOT {WHOLE}", (f"import {secrets.token_hex(8)}", program))


def drop_unfinished(path, wanted=()):
    """Take out what is left of imports that nobody will finish. `wanted` are the names of those that go on later."""
    with opened(path, write=True) as db:
        rows = db.execute(f"SELECT id, name FROM program WHERE NOT {WHOLE}").fetchall()
        for program, name in rows:
            if name not in wanted:
                with transaction(db):
                    # Its import can have ended while this waited.
                    if db.execute(f"SELECT 1 FROM program WHERE id = ? AND NOT {WHOLE}", (program,)).fetchone():
                        _own(db, program)
                        _take_out(db, program, _Saver(db, program, True, _nothing))


def _nothing(done, **more):
    """Tell nobody how far an import is.

    A function in its place gets `done`, or None if that is as before, and by name: `step`, what is done now, with `total`, and `saved`
    when the index has kept what was done so far."""


# --- Import ---

def server_name(source):
    """The name of the collection with a program of a Ghidra Server."""
    return f"{source['server']}/{source['repository']}{source['program_path']}"


def local_name(program, project=None):
    """The name of the collection with a local program. Another build is another product, so its digest is part of the name.

    Ghidra has no digest of a program that was not made from a file, so the one of `project` tells such programs apart."""
    digest = program["sha256"] or project and hashlib.sha256(f"{project['name']}{project['program_path']}".encode()).hexdigest()
    return f"{program['name']}@{digest[:12]}"


def _unread(exc):
    return Problem("EXPORT_BUSY" if type(exc) is export_source.Trouble else "EXPORT_UNREADABLE")


NOT_RECORDED = "not recorded"


def program_facts(facts):
    """What the program file says about itself, in short. An export from before 2.1.2 doesn't have it."""
    if not isinstance(facts, dict):
        return NOT_RECORDED
    debug, languages = facts["debug_info"], facts["languages"]
    said = None if debug["in_file"] is None else "none"
    if debug["in_file"]:
        used = {True: ", used by Ghidra", False: ", not used by Ghidra"}.get(debug.get("used"), "")
        said = " and ".join(f"DWARF {version}" for version in debug["versions"]) or "DWARF"
        said += (", most of it in other files" if debug["elsewhere"] else "") + used
    return {"build_id": facts["build_id"], "version": facts["version"], "languages": languages["names"], "probably_languages": languages["likely"],
            "debug_info": said, "stripped": facts["stripped"], "compilers": facts["compilers"]}


def read_manifest(folder, source=None):
    """Return the manifest of a finished export, its digest, and the program that it describes."""
    try:
        data = (source or export_source.find(folder)).data
        manifest = load(data)
        require(manifest["format"] == FORMAT and manifest["state"] == "complete", "EXPORT_INVALID")
        program, source = manifest["program"], manifest.get("source")
        if source:
            name = server_name(source)
            revision = source["revision"]
        else:
            name, revision = local_name(program, manifest.get("project")), None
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
            "collection": name, "type": "program", "revision": revision, "source": source, "file": program["file_name"],
            "sha256": program["sha256"], "language": program["language"], "compiler": program["compiler"],
            "facts": program_facts(program.get("facts")), "spt": manifest["tools"].get("spt") or NOT_RECORDED,
            "analyzed": program.get("analyzed"), "analysis_timed_out": program["analysis_timed_out"],
            # Which export this is: the checksum of its manifest. The SQLite file and check-export give the same.
            "snapshot": hashlib.sha256(data).hexdigest(), "exported": manifest["created"], "ghidra": manifest["tools"]["ghidra"],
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
    except (FileNotFoundError, export_source.Partial):
        raise Problem("EXPORT_INCOMPLETE") from None
    except (PermissionError, export_source.Trouble) as exc:
        raise _unread(exc) from None
    except (OSError, ValueError, OverflowError, KeyError, TypeError, AttributeError, RecursionError):
        raise Problem("EXPORT_INVALID") from None


def complete(folder, manifest):
    """Whether every part is there in full. A folder that is still being copied can already have its manifest."""
    try:
        return export_source.find(folder).whole(manifest["parts"])
    except (PermissionError, export_source.Trouble) as exc:
        raise _unread(exc) from None
    except export_source.SourceError:
        return False
    except OSError:
        return False


def analyzed(details):
    """How far Ghidra's analysis of an export came: 0 without one, 1 if it was cut short, 2 to its end."""
    return 1 if details.get("analysis_timed_out") else 0 if details.get("analyzed") is False else 2


def fuller(details, held):
    """Whether an export has more than the one that the index holds of the same revision: more kinds, or as many and more analysis."""
    had, has = set(held["records"]), set(details["records"])
    return had < has or had == has and analyzed(held) < analyzed(details)


def outdated(details, held):
    """Whether the index, which holds a later export of this program, lacks nothing without this one. A checkpoint has no records yet."""
    order = (details["revision"] or 0) - (held["revision"] or 0)
    return order < 0 or order == 0 and "records" in details and details["exported"] <= held["exported"] and not fuller(details, held)


class _Known:
    """The records of a program that the index has. Millions fit: it is about 50 bytes for each one, and a dict would take 400."""

    def __init__(self, db, program):
        self._shas, self._starts, self._ids = bytearray(), array.array("Q"), array.array("q")
        for sha, number in db.execute("SELECT digest, id FROM record WHERE program = ? ORDER BY digest", (program,)):
            self._shas += sha
            self._starts.append(int.from_bytes(sha[:8], "big"))
            self._ids.append(number)
        self._seen = bytearray(len(self._ids))

    def take(self, sha):
        """Whether the index has this record. A second one like it counts as another one."""
        start = int.from_bytes(sha[:8], "big")
        place = bisect.bisect_left(self._starts, start)
        while place < len(self._ids) and self._starts[place] == start:
            if not self._seen[place] and self._shas[32 * place:32 * place + 32] == sha:
                self._seen[place] = 1
                return True
            place += 1
        return False

    def left(self):
        """The numbers of the records that nobody took."""
        return [number for number, seen in zip(self._ids, self._seen, strict=True) if not seen]


def _records(source, manifest, known):
    """Yield each record with its digest, or None for one that the index has. To read such a one again would take most of the time.

    Every part must have the digest that the manifest names."""
    for part in manifest["parts"]:
        digest, count = hashlib.sha256(), 0
        for line in source.lines(part, MAX_RECORD):
            digest.update(line)
            count += 1
            sha = hashlib.sha256(line).digest()
            record = None
            if not known.take(sha):
                record = load(line)
                require(record["format"] == FORMAT and record["kind"] == part["kind"], "EXPORT_INVALID")
            yield record, line, sha
        require(digest.hexdigest() == part["sha256"] and count == part["records"], "EXPORT_INVALID")


def _forget(db, rows):
    """Take records out of the word index, which needs their old text, and then out of the tables."""
    for number, body in rows:
        db.execute(f"INSERT INTO words (words, rowid, {', '.join(FIELDS)}) VALUES ('delete', ?, ?, ?, ?, ?, ?, ?)",
                   (number, *_row(load(zlib.decompress(body)))))
        db.execute("DELETE FROM span WHERE record = ?", (number,))
        db.executemany("DELETE FROM term WHERE hash = ? AND record = ?",
                       ((value, number) for value in search_links.terms(load(zlib.decompress(body)))))
        db.execute("DELETE FROM record WHERE id = ?", (number,))


def _add(db, program, record, line, digest, file=None, mark=""):
    where = record.get("address") or (record["id"] if record["kind"] not in ("data_type", *SOURCE, search_text.DOCUMENT) else None)
    number = db.execute(
        "INSERT INTO record (program, kind, key, name, folded, address, digest, body, file) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (program, record["kind"], mark + record["id"], record["name"], record["name"].lower(), address(where) or where, digest,
         zlib.compress(line, 6), file)).lastrowid
    db.execute(f"INSERT INTO words (rowid, {', '.join(FIELDS)}) VALUES (?, ?, ?, ?, ?, ?, ?)", (number, *_row(record)))
    db.executemany("INSERT INTO term VALUES (?, ?)", ((value, number) for value in search_links.terms(record)))
    if record["kind"] == "function" and record["status"] == "complete":
        for row in record["body"]:
            first, last = address(row["start"]), address(row["end"])
            if first and last:
                db.execute("INSERT INTO span VALUES (?, ?, ?)", (number, first, last))


def _usable(record, doubt):
    """Whether a function has C that can be used, as its record and the check of the whole export say."""
    return trust.usable_c(record) and (doubt or {}).get("grade") not in (trust.UNUSABLE, trust.NONE)


def _doubt(db, program, key):
    row = db.execute("SELECT found FROM doubt WHERE program = ? AND key = ?", (program, key)).fetchone()
    return row and json.loads(row[0])


def _keep_c(db, program, number, record, exported, doubt):
    """If a function loses its usable C with this export, keep that C, because the index has no history."""
    if record["kind"] != "function" or _usable(record, doubt):
        return
    old = load(zlib.decompress(db.execute("SELECT body FROM record WHERE id = ?", (number,)).fetchone()[0]))
    if _usable(old, _doubt(db, program, record["id"])):
        db.execute("INSERT OR REPLACE INTO doubt VALUES (?, ?, ?)", (program, f"earlier:{record['id']}", json.dumps(
            {"exported": exported, "c": old["decompiled"]["c"]})))


def _file(source):
    """The SQLite file that has this export, if there is one."""
    return source if source.form == "sqlite" else source.copy


def file_is_new(path, folder, digest):
    """Whether the SQLite file came after the index had read the JSON of this export. It can know more of the time before."""
    with contextlib.suppress(OSError, ValueError, Problem), opened(path) as db:
        row = db.execute("SELECT details FROM program WHERE manifest = ?", (digest,)).fetchone()
        if row and (held := json.loads(row[0]).get("sqlite") or 0) < export_source.VERSIONS[-1]:
            source = export_source.find(folder)
            return source.snapshot == digest and _file(source) is not None and _file(source).version > held
    return False


def _kept_c(db, program, source, details):
    """The same for what the SQLite file of the export remembers from before the index knew this program. Return the version of
    the tables that this read, or 0 if there is no file or the disk or somebody who uses it got in the way."""
    file = _file(source)
    seen = file.version if file else 0
    try:
        for key, exported, c in file.earlier_c() if file else ():
            db.execute("INSERT OR IGNORE INTO doubt VALUES (?, ?, ?)", (program, f"earlier:{key}", json.dumps({"exported": exported, "c": _clean(c)})))
    except OSError:
        seen = 0
    except (ValueError, KeyError, TypeError, AttributeError):
        pass        # A damaged history gives no more when it is read again.
    # What is gone from the program or whole again needs no note.
    db.execute("DELETE FROM doubt WHERE program = ? AND key GLOB 'earlier:*' AND substr(key, 9) NOT IN "
               "(SELECT key FROM record WHERE program = ?)", (program, program))
    if _unchecked(details):
        return seen     # Nobody has said that the C of a function is whole again.
    for key, body in db.execute("SELECT r.key, r.body FROM doubt d JOIN record r ON r.program = d.program AND r.kind = 'function' AND r.key = substr(d.key, 9) "
                                "WHERE d.program = ? AND d.key GLOB 'earlier:*'", (program,)).fetchall():
        if _usable(load(zlib.decompress(body)), _doubt(db, program, key)):
            db.execute("DELETE FROM doubt WHERE program = ? AND key = ?", (program, f"earlier:{key}"))
    return seen


CHECKING = "Checking the whole export"
NOT_CHECKED = {"verdict": "not_checked", "headline": "This export was not checked as a whole. Each answer judges only its own record, "
                                                     "so a function that ends too early has no warning.", "findings": []}


def _checked(folder, progress=_nothing, check=True):
    """What the check of the whole export says: its summary, the functions whose C can't be trusted, and those that are not there."""
    if not check:
        return dict(NOT_CHECKED), {}, []
    try:
        return export_check.for_search(Path(folder), lambda done, total: progress(done, step=CHECKING, total=total))
    except Exception as exc:
        # Nothing would ask for the check again later, so the import has to wait. Too little memory for the check can last.
        cause = exc.__cause__ if isinstance(exc, export_check.CheckError) else exc
        if type(cause) is export_source.Trouble and not cause.lacks_room:
            raise Problem("EXPORT_BUSY") from None
        # The records are right, so the search is of use without it. Each answer still judges its own record.
        return dict(NOT_CHECKED), {}, []


def _doubts(db, program, checked, details):
    """Keep what the check says."""
    db.execute("DELETE FROM doubt WHERE program = ? AND key NOT GLOB 'earlier:*'", (program,))
    details["check"], found, absent = checked
    db.executemany("INSERT INTO doubt VALUES (?, ?, ?)", ((program, key, json.dumps(row)) for key, row in found.items()))
    db.executemany("INSERT INTO doubt VALUES (?, ?, ?)", (
        (program, f"absent:{row['address'].zfill(16)}", json.dumps(row)) for row in absent))


def _absent(db, terms, collection):
    """The functions around an address that somebody looks for, of which Ghidra found nothing."""
    text = terms[0][0].lower() if len(terms) == 1 else ""
    # Words such as add and decade are hardly ever meant as an address, and neither is a short decimal number.
    meant = text.startswith("0x") or len(text) >= 8 or len(text) >= 5 and any(map(str.isdigit, text))
    where = address(text) if meant else None
    if where is None or not _has_doubts(db):
        return []
    found = []
    for program, name in db.execute("SELECT id, name FROM program WHERE type = 'program' AND (? IS NULL OR id = ?)", (collection, collection)):
        row = db.execute("SELECT found FROM doubt WHERE program = ? AND key >= 'absent:' AND key <= ? ORDER BY key DESC LIMIT 1",
                         (program, f"absent:{where}")).fetchone()
        if row and int((row := json.loads(row[0]))["address"], 16) + max(1, row["bytes"]) > int(where, 16):
            found.append({"collection": name, "address": row["address"], "bytes": row["bytes"], "text":
                          "The program has a function here that Ghidra did not find, so there is no record of it."})
    return found


def _unchecked(details):
    """Whether this is a program that nobody checked as a whole, for example because an older version indexed it."""
    return details["type"] == "program" and details.get("check", NOT_CHECKED)["verdict"] == "not_checked"


def _has_doubts(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE name = 'doubt'").fetchone() is not None


# The record lacks what the check looks at, for example because an older version exported it.
NOT_JUDGED = {"not_judged": "Whether the C of this function can be relied on could not be checked, because its record lacks what the check looks at."}


def _told(db, program, record, details):
    """What to tell whoever gets this record about its C, None if nothing speaks against it, or NOT_JUDGED."""
    if record["kind"] != "function":
        return None
    row = None
    if _has_doubts(db):
        row = db.execute("SELECT found FROM doubt WHERE program = ? AND key = ?", (program, record["id"])).fetchone()
    try:
        return trust.told(record, json.loads(row[0]) if row else None, notes=_unchecked(details))
    except (KeyError, TypeError, ValueError, AttributeError):
        return NOT_JUDGED


def add(path, folder, progress=_nothing, check=True):
    """Add or update the program of one finished export. A search sees nothing of it unless every record is right.

    A new program is saved while this runs. If it is cut off, the next call goes on: it reads the export from its start, and keeps the
    records that the index has already. Without `check` nobody looks at the export as a whole, and the answers say so."""
    manifest, digest, details = read_manifest(folder)
    require(complete(folder, manifest), "EXPORT_INVALID")
    try:
        source = export_source.find(folder)
    except (PermissionError, export_source.Trouble) as exc:
        raise _unread(exc) from None
    except (OSError, ValueError):
        raise Problem("EXPORT_INVALID") from None
    # Another run can put a newer export into the folder at any moment.
    require(source.snapshot == digest, "EXPORT_INVALID")
    source.links = True
    with opened(path, write=True) as db, transaction(db):
        old = db.execute("SELECT id, revision, created, manifest, details FROM program WHERE name = ?",
                         (details["collection"],)).fetchone()
        if old and old[3] == digest:
            held = json.loads(old[4])
            unchecked = held.get("check", NOT_CHECKED)["verdict"] == "not_checked"
            if unchecked:       # First, because it says which C cannot be used.
                _doubts(db, old[0], _Saver(db, old[0], False, progress).apart(lambda: _checked(folder, progress, check)), details)
                held = {**details, **{key: held[key] for key in ("sqlite",) if key in held}}
            late = _file(source) and _file(source).version > (held.get("sqlite") or 0) and _kept_c(db, old[0], source, held)
            if unchecked or late:
                held["sqlite"] = late or held.get("sqlite") or 0
                db.execute("UPDATE program SET details = ? WHERE id = ?", (json.dumps(held), old[0]))
            return {"collection": details["collection"], "revision": details["revision"], "state": "unchanged",
                    "added": 0, "updated": 0, "removed": 0, "kept": sum(details["records"].values())}
        require(details["records"], "EXPORT_NOTHING")
        old = old if old and old[3] else None
        if old:
            held = json.loads(old[4])
            order = (details["revision"] or 0) - (old[1] or 0)
            # A fuller export of the same revision is better, also when it was made first.
            require(order > 0 or order == 0 and (details["exported"] >= old[2] or fuller(details, held)), "EXPORT_OLDER")
            # Someone exported only the strings, for example. That must not take the functions away.
            require(set(held["records"]) <= set(details["records"]), "EXPORT_NARROWER")
            # An analysis that was cut short finds fewer functions.
            require(order > 0 or not fuller(held, details), "EXPORT_LESS_ANALYZED")
            program = old[0]
        else:
            program = _begin(db, details)
        saver, total = _Saver(db, program, not old, progress), sum(details["records"].values())
        # First, because it can take the C of a function for cut although its record alone looks whole. For a new program nothing asks for that,
        # so it comes last: what it takes minutes to find out cannot be saved.
        checked = saver.apart(lambda: _checked(folder, progress, check)) if old else None
        known = _Known(db, program)
        changes = dict.fromkeys(("added", "updated", "kept"), 0)
        try:
            for done, (record, line, sha) in enumerate(_records(source, manifest, known)):
                if done % 100 == 0:
                    progress(done, step="Reading the records", total=total)
                    saver.look()
                if record is None:
                    changes["kept"] += 1
                    continue
                before = db.execute("SELECT id, digest FROM record WHERE program = ? AND kind = ? AND key = ?",
                                    (program, record["kind"], record["id"])).fetchone()
                # An export that has one thing twice is damaged.
                require(before is None or known.take(before[1]), "EXPORT_INVALID")
                if before and old:
                    _keep_c(db, program, before[0], record, held["exported"], checked[1].get(record["id"]))
                if before:
                    _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", before[:1]).fetchall())
                _add(db, program, record, line, sha)
                changes["updated" if before else "added"] += 1
        except (PermissionError, export_source.Trouble) as exc:
            raise _unread(exc) from None
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, sqlite3.IntegrityError):
            raise Problem("EXPORT_INVALID") from None
        gone = known.left()
        for number in gone:
            _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", (number,)).fetchall())
        if checked is None:
            checked = saver.apart(lambda: _checked(folder, progress, check))
        progress(total, step="Finishing", total=total)
        _doubts(db, program, checked, details)
        details["sqlite"] = _kept_c(db, program, source, details)        # Now, so that nothing stays of a function that is gone or whole again.
        db.execute("UPDATE program SET revision = ?, created = ?, manifest = ?, details = ? WHERE id = ?",
                   (details["revision"], details["exported"], digest, json.dumps(details), program))
        db.execute("UPDATE state SET generation = generation + 1")
        return {"collection": details["collection"], "revision": details["revision"],
                "state": "updated" if old else "added", **changes, "removed": len(gone)}


class _Late(Exception):
    """Reading one file took too long."""


class _Blank(Exception):
    """The file has content, but no text that a person would see, such as a web page that a script fills."""


@contextlib.contextmanager
def _limited(seconds):
    """Stop work on one file that takes far longer than any real one."""
    if threading.current_thread() is not threading.main_thread():
        yield   # Only the main thread can be interrupted. The server indexes in one.
        return

    def late(*_):
        raise _Late

    # Time of the processor, so that a busy machine leaves out nothing.
    before = signal.signal(signal.SIGPROF, late)
    signal.setitimer(signal.ITIMER_PROF, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        signal.signal(signal.SIGPROF, before)


def _add_file(db, program, name, place, digest, raw, documents, version=None):
    """Add the records of one file, or note why it has none. One odd file must not keep out the others."""
    owner = program if version is None else version
    db.execute("SAVEPOINT file")
    try:
        with _limited(FILE_SECONDS):
            file = db.execute("INSERT INTO file (program, path, digest) VALUES (?, ?, ?)", (owner, place, digest)).lastrowid
            # The repository can have a record with the same key, from its own form of the file.
            mark = "" if version is None else f"{file}:"
            added = 0
            for record in search_text.records(place, raw, documents=documents):
                line = json.dumps(_clean(record), ensure_ascii=False, separators=(",", ":")).encode()
                _add(db, program, load(line), line, hashlib.sha256(name.encode() + b"\0" + line).digest(), file, mark)
                added += 1
            if not added and b"\0" in raw:
                raise ValueError
            if not added and raw.strip():
                raise _Blank
    except (_Late, _Blank, *search_text.ODD, sqlite3.IntegrityError) as exc:
        db.execute("ROLLBACK TO file")
        db.execute("INSERT INTO file (program, path, digest, problem) VALUES (?, ?, ?, ?)", (
            owner, place, digest, {_Late: "too slow to read", _Blank: "no text in it", search_text.TooMuch: "too many parts"}.get(
                type(exc), "SPT failed to cut it into parts" if isinstance(exc, search_text.OWN) else "not readable as text")))
        added = 0
    db.execute("RELEASE file")
    return added


def _add_unread(db, program, others, peek, progress, saver=None):
    """Note the words of the files that search does not read. Return those that nobody could look into."""
    known = {place: (number, digest) for number, place, digest in db.execute("SELECT rowid, path, digest FROM unread WHERE program = ?", (program,))}
    db.executemany("DELETE FROM unread WHERE rowid = ?", [(number,) for place, (number, digest) in known.items() if others.get(place) != digest])
    new = [place for place in others if place not in known or known[place][1] != others[place]]
    plain = [place for place in new if others[place] in (NAME_ONLY, CLOSED)]
    for done, (place, raw) in enumerate(itertools.chain(((place, None) for place in plain), peek([place for place in new if others[place] not in (NAME_ONLY, CLOSED)]))):
        if done % 50 == 0:
            progress(done, step="Looking into files of other kinds", total=len(new))
        if saver:
            saver.look()
        words, numbers, closed = _camel(place.rstrip("/").rpartition("/")[2]), "", others[place] != NAME_ONLY
        if raw is not None:
            with contextlib.suppress(_Late), _limited(FILE_SECONDS):
                text, whole = search_text.seen(raw)
                found = {(-1 if text[max(0, match.start() - 1):match.start()] == "-" else 1) * search_text.value_of(match[1]) for match in search_text.NUMBER.finditer(text)}
                numbers = " ".join(map(_number, sorted(found | {abs(value) for value in found})))
                words, closed = f"{words}\n{_camel(text)}", not whole and Path(place).suffix.lower() not in search_text.HARMLESS
        db.execute("INSERT INTO unread VALUES (?, ?, ?, ?, ?, ?)", (_clean(words).lower(), numbers, program, place, others[place], int(closed)))
    return [place for place, in db.execute("SELECT path FROM unread WHERE program = ? AND closed ORDER BY path", (program,))]


def files_check(listed, missing):
    """Say what a repository or folder really gave, in the form of the check of an export."""
    count = {key: missing.get(key, 0) for key in ("not_understood_count", "too_large_count", "unreadable_count", "unreadable_names",
                                                  "other_files", "links")}
    lost, apart = len(missing.get("submodules", ())), count["other_files"]
    types = ", ".join(f"{name} {number:,}" for name, number in list(missing.get("other_types", {}).items())[:8])
    rows = [("gaps", count["not_understood_count"], "that gave no text"), ("gaps", count["too_large_count"], "too large to read"),
            ("gaps", count["unreadable_count"] + count["unreadable_names"], "that could not be opened"),
            ("gaps", lost, "in submodules that are not checked out"),
            ("doubts", apart, "of kinds that search does not read" + (f": {types}" if types else ""))]
    findings = [f"{number:,} {'submodule that is' if number == 1 else 'submodules that are'} not checked out." if "submodules" in words
                else f"{number:,} {'file' if number == 1 else 'files'} {words}." for _, number, words in rows if number]
    verdict = next((level for level, number, _ in rows if number), "nothing_found")
    whole = listed + count["too_large_count"] + count["unreadable_count"] + count["unreadable_names"] + apart
    start = {"gaps": "This collection has gaps.", "doubts": "Some files are of kinds that search does not read.",
             "nothing_found": "No gap found in what this check can see."}[verdict]
    return {"verdict": verdict, "headline": f"{start} {listed - count['not_understood_count']:,} of {whole:,} files can be searched.",
            "findings": findings}


def add_files(path, details, digest, listed, read, progress=_nothing, others=None, peek=None):
    """Add or update a repository or folder. Only files that changed are read. A new one is saved while this runs, as in add().

    `listed` maps each path to the digest of the file, and `read(paths)` yields (path, bytes) for some of them. `others` and
    `peek` are the same for files of other kinds. They give no records, and the index only notes their words.
    """
    name = details["collection"]
    with opened(path, write=True) as db, transaction(db):
        old = db.execute("SELECT id, manifest FROM program WHERE name = ?", (name,)).fetchone()
        number = _begin(db, details)
        old = old if old and old[1] else None
        saver = _Saver(db, number, not old, progress)
        known = {row[1]: (row[0], row[2]) for row in db.execute("SELECT id, path, digest FROM file WHERE program = ?", (number,))}
        gone = [place for place, (_, sha) in known.items() if listed.get(place) != sha]
        removed = added = 0
        progress(0, step="Reading the files", total=len(listed) - len(known) + len(gone))
        for place in gone:
            rows = db.execute("SELECT id, body FROM record WHERE file = ?", known[place][:1]).fetchall()
            _forget(db, rows)
            removed += len(rows)
            db.execute("DELETE FROM file WHERE id = ?", known[place][:1])
        new = [place for place in listed if place not in known or known[place][1] != listed[place]]
        for done, (place, raw) in enumerate(read(new)):
            if done % 50 == 0:
                progress(done, step="Reading the files", total=len(new))
            saver.look()
            added += _add_file(db, number, name, place, listed[place], raw, details["type"] == "documents")
        left_out = db.execute("SELECT path, problem FROM file WHERE program = ? AND problem IS NOT NULL ORDER BY path", (number,)).fetchall()
        details["missing"] = dict(details["missing"], not_understood=[f"{place}: {problem}" for place, problem in left_out[:20]],
                                  not_understood_count=len(left_out))
        closed = _add_unread(db, number, others or {}, peek or read, progress, saver)
        details["missing"] |= {"closed": closed[:20], "closed_count": len(closed)}
        details["check"] = files_check(len(listed), details["missing"])
        counts = dict(db.execute("SELECT kind, count(*) FROM record WHERE program = ? AND file IN (SELECT id FROM file WHERE program = ?) GROUP BY kind", (number, number)))
        db.execute("UPDATE program SET created = '', manifest = ?, details = ? WHERE id = ?",
                   (digest, json.dumps(dict(details, records=counts)), number))
        db.execute("UPDATE state SET generation = generation + 1")
        return {"collection": name, "state": "updated" if old else "added", "files_read": len(new), "files_kept": len(listed) - len(new),
                "added": added, "removed": removed, "kept": sum(counts.values()) - added}


def _drop_files(db, version, files):
    """Take files out of a version. One that another version has too stays, and then belongs to that one."""
    for file in files:
        db.execute("DELETE FROM has WHERE file = ? AND version = ?", (file, version))
        if other := db.execute("SELECT version FROM has WHERE file = ? LIMIT 1", (file,)).fetchone():
            db.execute("UPDATE file SET program = ? WHERE id = ? AND program = ?", (*other, file, version))
            continue
        _forget(db, db.execute("SELECT id, body FROM record WHERE file = ?", (file,)).fetchall())
        db.execute("DELETE FROM file WHERE id = ?", (file,))


def _drop_version(db, version):
    """Take out what only this version has."""
    _drop_files(db, version, [file for file, in db.execute("SELECT file FROM has WHERE version = ?", (version,)).fetchall()])
    for table, column in (("file", "program"), ("unread", "program"), ("hides", "version"), ("hides_unread", "version"), ("program", "id")):
        db.execute(f"DELETE FROM {table} WHERE {column} = ?", (version,))


def version_name(name, label):
    return f"{name}@{label}"      # No repository has this sign in its name.


def add_version(path, name, label, details, listed, others, read, peek, progress=_nothing, most=None, patience=WRITE_SECONDS):
    """Add or update one version of a repository that is in the index. Only the files that differ from it are read and kept.

    `listed`, `others`, `read` and `peek` are those of add_files(). `label` is what the version is called: the next commit of the same
    branch takes the place of this one. With more than `most` files to read, or if another import takes longer than `patience`, nothing changes
    and there is a problem."""
    with opened(path, write=True, patience=patience) as db, transaction(db):
        base = db.execute(f"SELECT id, manifest FROM program WHERE name = ? AND type = 'repository' AND {WHOLE}", (name,)).fetchone()
        require(base, "COLLECTION_UNKNOWN")
        old = db.execute("SELECT id, details FROM program WHERE name = ?", (version_name(name, label),)).fetchone()
        if old and json.loads(old[1] or "{}").get("state") == [details["commit"], base[1]]:
            return {"read": 0, "kept": 0}
        version = old[0] if old else db.execute("INSERT INTO program (name, type, created, manifest, details) VALUES (?, ?, '', '', '')",
                                                (version_name(name, label), VERSION_TYPE)).lastrowid
        for number, in db.execute("SELECT id FROM program WHERE type = ? AND substr(name, 1, ?) = ? AND id != ? ORDER BY created DESC LIMIT -1 OFFSET ?",
                                  (VERSION_TYPE, len(name) + 1, f"{name}@", version, MAX_VERSIONS - 1)).fetchall():
            _drop_version(db, number)
        there = {row[1]: (row[0], row[2]) for row in db.execute("SELECT id, path, digest FROM file WHERE program = ?", base[:1])}
        mine = {row[1]: (row[0], row[2]) for row in db.execute("SELECT f.id, f.path, f.digest FROM has h JOIN file f ON f.id = h.file WHERE h.version = ?", (version,))}
        wanted = {place: digest for place, digest in listed.items() if there.get(place, (0, None))[1] != digest}
        _drop_files(db, version, [file for place, (file, digest) in mine.items() if wanted.get(place) != digest])
        new = [place for place, digest in wanted.items() if mine.get(place, (0, None))[1] != digest]
        # Another version of this repository can have the same file.
        known = {row[1:]: row[0] for row in db.execute(
            "SELECT DISTINCT f.id, f.path, f.digest FROM has h JOIN file f ON f.id = h.file JOIN program p ON p.id = h.version WHERE substr(p.name, 1, ?) = ?",
            (len(name) + 1, f"{name}@"))} if new else {}
        shared = [known[place, wanted[place]] for place in new if (place, wanted[place]) in known]
        new = [place for place in new if (place, wanted[place]) not in known]
        require(most is None or len(new) <= most, "VERSION_NOT_INDEXED")
        for done, (place, raw) in enumerate(read(new)):
            progress(done, step="Reading the files that differ", total=len(new))
            _add_file(db, base[0], name, place, wanted[place], raw, False, version)
        db.executemany("INSERT INTO has VALUES (?, ?)", [(file, version) for file in shared])
        db.execute("INSERT OR IGNORE INTO has SELECT id, program FROM file WHERE program = ?", (version,))
        db.execute("DELETE FROM hides WHERE version = ?", (version,))
        db.executemany("INSERT INTO hides VALUES (?, ?)", [(version, file) for place, (file, digest) in there.items() if listed.get(place) != digest])
        unread = {row[1]: (row[0], row[2]) for row in db.execute("SELECT rowid, path, digest FROM unread WHERE program = ?", base[:1])}
        _add_unread(db, version, {place: digest for place, digest in others.items() if unread.get(place, (0, None))[1] != digest}, peek, progress)
        db.execute("DELETE FROM hides_unread WHERE version = ?", (version,))
        db.executemany("INSERT INTO hides_unread VALUES (?, ?)", [(version, place) for name_, (place, digest) in unread.items() if others.get(name_) != digest])
        db.execute("UPDATE program SET created = strftime('%Y-%m-%dT%H:%M:%f'), manifest = ?, details = ? WHERE id = ?",
                   (details["commit"], json.dumps(dict(details, state=[details["commit"], base[1]])), version))
        db.execute("UPDATE state SET generation = generation + 1")
        return {"read": len(new), "shared": len(shared), "kept": len(wanted) - len(new) - len(shared)}


def require_version(path, name, commit):
    """Raise a problem unless the index has this version of the repository as it is now."""
    with opened(path) as db:
        db.execute("BEGIN")
        base = db.execute(f"SELECT manifest FROM program WHERE name = ? AND type = 'repository' AND {WHOLE}", (name,)).fetchone()
        require(base, "COLLECTION_UNKNOWN")
        rows = db.execute("SELECT details FROM program WHERE type = ? AND manifest = ?", (VERSION_TYPE, commit)).fetchall()
        require(any((row := json.loads(text))["collection"] == name and row["state"] == [commit, base[0]] for text, in rows), "VERSION_NOT_INDEXED")


def seen(db, versions=()):
    """Hide from this connection the records of all versions but these, as (repository, commit), one for each repository. The others are as they
    were checked out when they were indexed. It also hides what an import has not finished.

    A name without a schema finds a temporary view first, so whatever asks for records from now on gets only those of one version."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'has'").fetchone() is None:
        require(not versions, "VERSION_NOT_INDEXED")
        return
    others = [number for number, in db.execute("SELECT id FROM program WHERE type = ?", (VERSION_TYPE,))]
    require(others or not versions, "VERSION_NOT_INDEXED")
    halves = [number for number, in db.execute(f"SELECT id FROM program WHERE NOT {WHOLE}")]
    if not others and not halves:
        return
    db.execute("PRAGMA query_only = OFF")      # For views that only this connection has.
    mine = []
    for version in versions:
        base = db.execute(f"SELECT id, manifest, details FROM program WHERE name = ? AND type = 'repository' AND {WHOLE}", version[:1]).fetchone()
        rows = db.execute("SELECT id, details FROM program WHERE type = ? AND manifest = ?", (VERSION_TYPE, version[1])).fetchall()
        # What is checked out can have changed since. Then the two parts do not belong together.
        rows = [(number, row) for number, text in rows if base and (row := json.loads(text))["state"] == [version[1], base[1]] and row["collection"] == version[0]]
        require(rows, "VERSION_NOT_INDEXED")
        number, details = rows[0]
        mine.append((number, base[0], json.dumps({**json.loads(base[2]), **{key: value for key, value in details.items() if key != "state"}})))
    these = f"({', '.join(str(row[0]) for row in mine)})"

    def visible(file):
        """Whether a file belongs to this version. One without an entry in `has` is of a repository as it is checked out."""
        return (f"CASE WHEN EXISTS (SELECT 1 FROM main.has WHERE file = {file}) THEN EXISTS (SELECT 1 FROM main.has WHERE file = {file} AND version IN {these}) "
                f"ELSE NOT EXISTS (SELECT 1 FROM main.hides WHERE version IN {these} AND file = {file}) END")

    rest = "".join(f" AND +r.program != {number}" for number in halves)
    shows = f"WHERE {'(r.file IS NULL OR ' + visible('r.file') + ')' if others else 'true'}{rest}"
    db.execute(f"CREATE TEMP VIEW record AS SELECT * FROM main.record r {shows}")
    if db.execute("SELECT 1 FROM main.sqlite_master WHERE name = 'record_facts'").fetchone():
        db.execute(f"CREATE TEMP VIEW facts AS SELECT r.id, r.program, r.kind, r.address FROM main.record r INDEXED BY record_facts {shows}")
    shown = "CASE id " + " ".join(f"WHEN {base} THEN '" + details.replace("'", "''") + "'" for _, base, details in mine) + " ELSE details END" if mine else "details"
    db.execute("CREATE TEMP VIEW program AS SELECT id, name, type, revision, created, manifest, "
               f"{shown} AS details FROM main.program WHERE type != '{VERSION_TYPE}' AND {WHOLE}")
    db.execute(f"CREATE TEMP VIEW file AS SELECT f.id AS id, COALESCE((SELECT o.program FROM own o JOIN main.has h ON h.version = o.version WHERE h.file = f.id), f.program) AS program, "
               f"f.path AS path, f.digest AS digest, f.problem AS problem FROM main.file f WHERE {visible('f.id')}")
    db.execute(f"CREATE TEMP VIEW unseen AS SELECT place FROM main.hides_unread WHERE version IN {these}")
    db.execute("CREATE TEMP TABLE own (version INTEGER PRIMARY KEY, program INTEGER)")
    db.executemany("INSERT INTO own VALUES (?, ?)", [row[:2] for row in mine])
    db.execute("PRAGMA query_only = ON")


def _take_out(db, program, saver=None):
    """Take a collection out with all that belongs to it. Return how many records it had."""
    numbers = [number for number, in db.execute("SELECT id FROM record WHERE program = ?", (program,))]
    for number in numbers:
        _forget(db, db.execute("SELECT id, body FROM record WHERE id = ?", (number,)).fetchall())
        if saver:
            saver.look()
    for table, column in (("file", "program"), ("unread", "program"), ("doubt", "program"), ("program", "id")):
        db.execute(f"DELETE FROM {table} WHERE {column} = ?", (program,))
    return len(numbers)


def remove(path, name):
    with opened(path, write=True) as db, transaction(db):
        row = db.execute("SELECT id FROM program WHERE name = ?", (name,)).fetchone()
        require(row, "COLLECTION_UNKNOWN")
        for version, in db.execute("SELECT id FROM program WHERE type = ? AND substr(name, 1, ?) = ?", (VERSION_TYPE, len(name) + 1, f"{name}@")).fetchall():
            _drop_version(db, version)
        removed = _take_out(db, row[0])
        db.execute("UPDATE state SET generation = generation + 1")
        return {"collection": name, "state": "removed", "removed": removed}


# --- Read ---

def bears(row, kind, more):
    """Whether what a search did not read of this collection can matter to its answer. The files whose words the index noted are
    not meant: the search looks at them itself. With `more`, there are hits on another page."""
    if row["type"] == "program" or row["check"]["verdict"] != "doubts" or "closed_count" not in row["missing"]:
        return True   # An older version indexed it if the number of closed files is not there.
    return row["missing"]["closed_count"] > 0 and not more and kind in (None, search_text.DOCUMENT)


def collections(path):
    """List what is indexed, from which revision or commit, and what each one is missing."""
    with opened(path) as db:
        rows = [json.loads(row) for row, in db.execute(f"SELECT details FROM program WHERE type != ? AND {WHOLE} ORDER BY type, name", (VERSION_TYPE,))]
    # Whether the index has read the SQLite file is only for the index.
    # Of what an older version indexed, nobody knows more than that.
    return [{**({"facts": NOT_RECORDED, "spt": NOT_RECORDED} if row["type"] == "program" else {}),
             **{key: value for key, value in row.items() if key != "sqlite"}} for row in rows]


def _collection(db, text):
    """Find a collection by its name, or by a part of the name that only one has."""
    rows = db.execute("SELECT id, name FROM program ORDER BY name").fetchall()
    found = [row for row in rows if row[1] == text] or [row for row in rows if text.lower() in row[1].lower()]
    require(found, "COLLECTION_UNKNOWN")
    require(len(found) == 1, "COLLECTION_AMBIGUOUS", choices=[name for _, name in found[:20]])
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
    """Records whose name holds the text, or that hold this address, best first, as {record: how it matches}, and whether
    looking for a part of a name took too long."""
    found, late = {}, False
    exact = address(text)
    order = "CASE r.kind WHEN 'function' THEN 0 WHEN 'global' THEN 1 WHEN 'data_type' THEN 2 "
    order += "WHEN 'source_function' THEN 0 WHEN 'source_variable' THEN 1 WHEN 'source_macro' THEN 2 WHEN 'source_type' THEN 2 ELSE 3 END"
    # The plus keeps SQLite from the indexes of a program, which would read every record of it.
    beside = where.replace("r.program", "+r.program").replace("r.kind", "+r.kind")
    for match, sql, given in (
            ("name", f"r.folded = ?{where}", text.lower()),
            ("address", f"r.address = ?{beside}", exact or text)):
        for number, in db.execute(f"SELECT r.id FROM record r WHERE {sql} ORDER BY {order}, r.key LIMIT ?",
                                  (given, *values, MAX_NAMES + 1)):
            found.setdefault(number, match)
    # A short decimal number is hardly ever meant as an address.
    if exact and (text.lower().startswith("0x") or len(text) >= 5):
        for number, in db.execute(
                "SELECT r.id FROM span s JOIN record r ON r.id = s.record "
                f"WHERE s.first <= ? AND s.last >= ?{beside} ORDER BY s.first DESC LIMIT ?",
                (exact, exact, *values, MAX_NAMES + 1)):
            found.setdefault(number, "address")
    if len(text) >= 3 and _value(text) is None:
        # Beside versions of a repository, what may be shown depends on the file, which the index of names does not have. The one of facts has it.
        source, shown = "record r", ""
        if db.execute("SELECT 1 FROM temp.sqlite_master WHERE name = 'facts'").fetchone():
            source, shown = "main.record r INDEXED BY record_name", " AND EXISTS (SELECT 1 FROM facts f WHERE f.id = r.id)"
        _deadline(db, NAMES_SECONDS)
        try:
            for number, in db.execute(
                    f"SELECT r.id FROM {source} WHERE instr(r.folded, ?){beside}{shown} "
                    f"ORDER BY {order}, instr(r.folded, ?) > 1, length(r.folded), r.folded, r.id LIMIT ?",
                    (text.lower(), *values, text.lower(), MAX_NAMES + 1)).fetchall():
                found.setdefault(number, "name")
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
            late = True
        _deadline(db, SEARCH_SECONDS)
    return found, late


def _part(line, terms):
    """The part of a long line that shows the most of the words that were found."""
    if len(line) <= LINE_CHARS:
        return line
    places = []
    for text, _, prefix in terms:
        words = [re.escape(word) for word in re.findall(r"[^\W_]+", text)]
        # The second form is for a word inside a name such as readSensorValue.
        match = (re.search(r"(?<![^\W_])" + r"[\W_]+".join(words) + ("" if prefix else r"(?![^\W_])"), line, re.IGNORECASE)
                 or re.search(r"[\W_]*".join(words), line, re.IGNORECASE))
        if match:
            # Of a very long match, the beginning is enough.
            places.append((match.start(), min(match.end(), match.start() + LINE_CHARS // 2)))
    starts = [0, *sorted(max(0, first - LINE_CHARS // 4) for first, _ in places)]
    start = max(starts, key=lambda start: sum(start <= first and last <= start + LINE_CHARS for first, last in places))
    return ("…" if start else "") + line[start:start + LINE_CHARS] + ("…" if start + LINE_CHARS < len(line) else "")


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
                row = {"field": field, "text": line}
                if field == "code" and record["format"] == search_text.FORMAT:
                    row["line"] = record["text_lines"][number - 1] if "text_lines" in record else record["first"] + number - 1
                elif field == "code" and record["decompiled"]["c"]:
                    row["line"] = number
                found.append((-hits, FIELDS.index(field), number, row))
    return [{**row, "text": _part(row["text"], terms)} for *_, row in sorted(found, key=lambda item: item[:3])[:LINES]]


def _in_unread(db, terms, program, found, lost):
    """The files that search does not read but that have these words, or one of the words that are `lost`, because no record has
    them. If nothing was `found`, a single word counts also as a part of a longer one."""
    if db.execute("SELECT 1 FROM sqlite_master WHERE name = 'unread'").fetchone() is None:
        return None
    owner, hidden = "unread.program", ""
    if db.execute("SELECT 1 FROM sqlite_temp_master WHERE name = 'own'").fetchone():
        owner = "COALESCE((SELECT o.program FROM own o WHERE o.version = unread.program), unread.program)"
        hidden = " AND unread.rowid NOT IN (SELECT place FROM unseen)"
    where, values = ("", ()) if program is None else (f" AND {owner} = ?", (program,))
    asked = [("unread MATCH ?", " AND ".join(expression for _, expression, _ in terms), "the words")]
    if lost and len(terms) > 1:
        words = ", ".join(text for text, *_ in lost)
        asked.append(("unread MATCH ?", " OR ".join(expression for _, expression, _ in lost), f"what no record has ({words})" if found else "at least one of the words"))
    if not found and len(terms) == 1 and len(terms[0][0]) >= 3:
        asked.append(("instr(lower(unread.words), ?)", terms[0][0].lower(), "the words"))
    for condition, value, some in asked:
        rows = db.execute(f"SELECT p.name, unread.path FROM unread JOIN program p ON p.id = {owner} WHERE {condition}{where}{hidden} ORDER BY p.name, unread.path",
                          (value, *values)).fetchall()
        if rows:
            return {"text": f"Search does not read files of these kinds, but they have {some} in their name or text. Open them to see what they say.",
                    "count": len(rows), "files": [f"{name.rstrip('/')}/{path}" for name, path in rows[:MAX_UNREAD]]}
    return None


def _has_none(db, expression, field, where, values):
    """Whether no record has this word."""
    return db.execute(f"SELECT 1 FROM {_with_records(db)} WHERE words MATCH ?{where} LIMIT 1",
                      (f"{{{field}}} : ({expression})" if field else expression, *values)).fetchone() is None


def _nearly(db, terms, field, where, values):
    """How many records have all words but one, for each word that keeps some out. A number stops at MAX_NAMES."""
    found = []
    for left, (text, expression, _) in enumerate(terms):
        others = " AND ".join(row[1] for place, row in enumerate(terms) if place != left)
        asked = f"({others}) NOT {expression}"
        count, = db.execute(f"SELECT count(*) FROM (SELECT 1 FROM {_with_records(db)} WHERE words MATCH ?{where} LIMIT ?)",
                            (f"{{{field}}} : ({asked})" if field else asked, *values, MAX_NAMES)).fetchone()
        if count:
            found.append({"word": text, "records": count})
    more = f" A number of {MAX_NAMES:,} means that many or more." if any(row["records"] == MAX_NAMES for row in found) else ""
    return found and {"text": "The hits have every word. Other records have all words but one and are not shown. To see them, search again without that word." + more,
                      "without": sorted(found, key=lambda row: row["records"])}


class _Watch:
    """Interrupts the questions to SQLite whose time is up, from a thread of its own.

    SQLite can also call a function after a number of steps. On a slow drive a few steps take a minute, so that counts nothing.
    """

    def __init__(self):
        self._ends, self._changed, self._thread = {}, threading.Condition(), None

    def begin(self, db):
        """From now on, this connection has a limit for all that it does."""
        with self._changed:
            self._ends[db] = [time.monotonic() + WHOLE_SECONDS] * 2
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, daemon=True)
                self._thread.start()
            self._changed.notify()

    def limit(self, db, seconds):
        with self._changed:
            if db in self._ends:
                self._ends[db][0] = time.monotonic() + seconds
                self._changed.notify()

    def end(self, db):
        """Call it before the connection is closed. After it, nothing interrupts it any more."""
        with self._changed:
            self._ends.pop(db, None)

    def _run(self):
        with self._changed:
            while True:
                now, soonest = time.monotonic(), None
                for db, ends in self._ends.items():
                    left = min(ends) - now
                    if left <= 0:
                        # Without a question that runs this does nothing, so it comes again for the next one.
                        db.interrupt()
                        left = 0.1
                    soonest = left if soonest is None else min(soonest, left)
                self._changed.wait(soonest)


_watch = _Watch()


def _deadline(db, seconds):
    """Interrupt what this connection asks after so many seconds."""
    _watch.limit(db, seconds)


def search(path, query, *, collection=None, kind=None, field=None, limit=10, cursor=None, versions=()):
    """Find records, best first. Every word must match. If no record has them all, any word may match."""
    terms = _terms(query)
    require(kind in (None, *GROUPS) and field in (None, *FIELDS) and type(limit) is int and 1 <= limit <= MAX_LIMIT,
            "INVALID_ARGUMENTS")
    with opened(path) as db:
        _deadline(db, SEARCH_SECONDS)
        db.execute("BEGIN")   # One state for the whole search.
        seen(db, versions)
        generation, identity = db.execute("SELECT generation, identity FROM state").fetchone()
        # A cursor counts hits, so it means nothing for another question or another index.
        question = hashlib.sha256(json.dumps([identity, query, collection, kind, field]).encode()).hexdigest()[:12]
        state = hashlib.sha256(json.dumps(sorted(versions)).encode()).hexdigest()[:4]
        offset, ways = 0, [("all_words", " AND "), ("any_word", " OR ")]
        if cursor is not None:
            match = re.fullmatch(r"([0-9]{1,12})-(all|any)-([0-9]{1,5})-([0-9a-f]{12})-([0-9a-f]{4})", cursor) if isinstance(cursor, str) else None
            require(match and int(match[3]) <= MAX_OFFSET, "INVALID_CURSOR")
            require(match[4] == question, "INVALID_CURSOR")
            require(int(match[1]) == generation and match[5] == state, "INDEX_CHANGED")
            # The next page goes on in the way that the first one was found.
            offset, ways = int(match[3]), [way for way in ways if way[0].startswith(match[2])]
        where, values = "", []
        if collection is not None:
            require(isinstance(collection, str) and collection, "INVALID_ARGUMENTS")
            where, values = " AND r.program = ?", [_collection(db, collection)]
        if kind:
            where += f" AND r.kind IN ({', '.join('?' * len(GROUPS[kind]))})"
            values += GROUPS[kind]
        named, names_late = _by_name(db, terms[0][0], where, values) if len(terms) == 1 and field in (None, "name") else ({}, False)
        # So many names contain the text that the rest is left out. The answer says so.
        cut = len(named) > MAX_NAMES
        named = dict(list(named.items())[:MAX_NAMES])
        sides = dict(db.execute(f"SELECT r.id, {SIDE} FROM record r WHERE r.id IN (SELECT value FROM json_each(?))", (json.dumps(list(named)),)))
        first = [[number for number in named if sides[number] == side] for side in range(SIDES)]
        wanted = offset + limit + 1
        repositories = dict(db.execute("SELECT id, name FROM program WHERE type = 'repository'")) if collection is None else {}

        def ranked(expression, most):
            """The records of all sides in their order, at most so many words hits of each side. True if there are no others."""
            more = db.execute(
                "SELECT id, side FROM (SELECT id, score, row_number() OVER (PARTITION BY side ORDER BY score, id) AS place, side FROM ("
                f"SELECT r.id AS id, {SIDE} AS side, bm25(words, {', '.join(map(str, WEIGHTS))}) * {IMPORTANCE} AS score "
                f"FROM {_with_records(db)} WHERE words MATCH ?{where} "
                "AND r.id NOT IN (SELECT value FROM json_each(?)))) WHERE place <= ? ORDER BY place, score, id",
                (expression, *values, json.dumps(list(named)), most)).fetchall()
            # The names of each side come before its other hits, and the sides take turns.
            sides_ = [[number for number, where_ in more if where_ == side] for side in range(SIDES)]
            turns = itertools.zip_longest(*(first[side] + sides_[side] for side in range(SIDES)))
            return [number for turn in turns for number in turn if number is not None], max(map(len, sides_)) < most

        for matched, joint in ways:
            expression = joint.join(expression for _, expression, _ in terms)
            if field:
                expression = f"{{{field}}} : ({expression})"
            most = wanted
            while True:
                rows, all_ = ranked(expression, most)
                rows = _once(db, rows, repositories) if len(repositories) > 1 else rows
                if len(rows) >= wanted or all_:
                    break
                most *= 4       # The first ones were mostly copies.
            if rows or len(terms) == 1:
                break
        rows = rows[offset:wanted]
        hits, links = [], search_links.Links(db, load, LINK_SECONDS)
        late, unchecked = False, set()
        # The hits are there. Nothing after this may take them away again.
        _deadline(db, SEARCH_SECONDS)
        for number in rows[:limit]:
            name, details, key, where_, digest, body, program = db.execute(
                "SELECT p.name, p.details, r.key, r.address, r.digest, r.body, p.id FROM record r "
                "JOIN program p ON p.id = r.program WHERE r.id = ?", (number,)).fetchone()
            record = load(zlib.decompress(body))
            found, details = None, json.loads(details)
            doubt = _told(db, program, record, details)
            doubt = None if doubt is NOT_JUDGED else doubt   # The evidence says it.
            if doubt and doubt["reasons"] in (["after_no_return"], ["after_exception"]):
                doubt = None  # So common, and so often without a meaning, that only the evidence has it.
            if _unchecked(details):
                unchecked.add(name)
            if not late:
                try:
                    found = links.of(number)
                except search_links.Late:
                    late = True
                except sqlite3.OperationalError as exc:
                    if "interrupted" not in str(exc):
                        raise
                    late = True
                    _deadline(db, SEARCH_SECONDS)
            hits.append({
                "collection": name, **{part: details[part] for part in ("revision", "commit") if part in details}, "kind": record["kind"],
                "name": record.get("qualified_name") or record["name"] or key,
                **({"path": record["path"], "line": record["line"]} if "path" in record and "line" in record else {"address": record.get("address")}),
                # Whoever only reads the hits must not take a function for understood that Ghidra did not understand.
                **({"trust": {part: doubt[part] for part in ("grade", "text")}} if doubt else {}),
                "match": named.get(number, "words"), "links": _best(found or []), "links_total": None if found is None else len(found), "excerpts": _excerpts(record, terms, [field] if field else FIELDS),
                "evidence": f"{name}#{digest.hex()[:16]}", **({"also_in": same} if program in repositories and (same := _also_in(db, name, body, repositories)) else {})})
        following = offset + limit
        more = len(rows) > limit
        # Without the check of the whole program, a hit without a warning says less.
        alone = sorted({hit["collection"] for hit in hits if hit["kind"] == "function" and hit["collection"] in unchecked})
        program = values[0] if collection is not None else None
        # A mention in another kind of file is no function or type, so for these it matters only if nothing was found.
        looks = kind not in ("program", *KINDS) and (not hits or kind in (None, "source", "source_text", search_text.DOCUMENT))
        # Pages follow each other, so only the last one ends the list of records with every word.
        compares = matched == "all_words" and hits and not more and len(terms) >= MIN_NEARLY
        unread, nearly = {"text": UNREAD_LATE} if looks else None, {"text": NEARLY_LATE} if compares else None
        _deadline(db, NOTE_SECONDS)
        try:
            lost = [row for row in terms if matched == "any_word" and _has_none(db, row[1], field, where, values)] if looks else []
            unread = looks and _in_unread(db, terms, program, bool(hits), lost)
            nearly = compares and _nearly(db, terms, field, where, values)
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
        _deadline(db, SEARCH_SECONDS)
        absent = _absent(db, terms, program) if kind in (None, "function", "program") and field in (None, "name") else []
        return {"matched": matched, "hits": hits, "links_incomplete": late, **({"not_found_by_ghidra": absent} if absent else {}),
                **({"files_not_read": unread} if unread else {}), **({"nearly": nearly} if nearly else {}),
                **({"not_checked": {"collections": alone, "text": NOT_CHECKED["headline"]}} if alone else {}),
                "next_cursor": f"{generation}-{matched[:3]}-{following}-{question}-{state}" if more and following <= MAX_OFFSET else None,
                "names_incomplete": names_late, "incomplete": cut or more and following > MAX_OFFSET,
                # The order depends on how often a word is in the whole index, also in what an import has saved but not finished.
                "shifting": cursor is not None and db.execute(f"SELECT 1 FROM main.program WHERE NOT {WHOLE}").fetchone() is not None}


def _once(db, rows, repositories):
    """Leave out records of a checkout that are in the same place with the same text in one before it."""
    seen, kept = set(), []
    for number in rows:
        program, body = db.execute("SELECT program, body FROM record WHERE id = ?", (number,)).fetchone()
        same = hashlib.sha256(body).digest() if program in repositories else number
        if same not in seen:
            seen.add(same)
            kept.append(number)
    return kept


def _also_in(db, name, body, repositories):
    """The other checkouts that have this record too."""
    line = zlib.decompress(body)
    return sorted(other for other in repositories.values() if other != name and db.execute(
        "SELECT 1 FROM record WHERE digest = ?", (hashlib.sha256(other.encode() + b"\0" + line).digest(),)).fetchone())


def _best(links):
    """The first link to each kind of thing, then the next ones. All of them are in the evidence."""
    seen, first, rest = set(), [], []
    for row in [row for row in links if row["certainty"] != "possible"] or links[:1]:
        (rest if row["kind"] in seen else first).append(row)
        seen.add(row["kind"])
    short = ("evidence", "collection", "kind", "name", "where", "certainty", "because")
    return [{key: row[key] for key in short} for row in (first + rest)[:HIT_LINKS]]


def brief_hits(reply):
    """The answer to a search without what the evidence says again."""
    hits = []
    for hit in reply["hits"]:
        rows = [row for row in hit["excerpts"] if (row["field"], row["text"]) != ("name", hit["name"])]
        links = [{key: row[key] for key in LINK_KEYS} for row in hit["links"]]
        hits.append({key: value for key, value in dict(hit, excerpts=rows, links=links).items() if value is not None or key == "links_total"})
    return dict(reply, hits=hits)


def _blank(value):
    """Whether a field says nothing. A zero does say something."""
    if isinstance(value, dict):
        return all(_blank(item) for item in value.values())
    return value is None or value is False or isinstance(value, (str, list)) and not value


def _who(row, name, function, place):
    """`name address` of a function, or the place itself where Ghidra knows no function. A reference also has its type."""
    who = [row.get(name) or "(no name)", row.get(function)] if row.get(function) or row.get(name) else ["(outside a function)", row.get(place)]
    return " ".join(filter(None, [*who, row.get("type")]))


def _brief(parts):
    """What answers most questions about a record. The caller names the rest."""
    hidden = BRIEF_HIDDEN | (TEXT_HIDDEN if parts.get("text") else set()) | ({"signature"} if parts.get("decompiled.c") else set())
    short = {key: value for key, value in parts.items() if key not in hidden and (not _blank(value) or key in ("callers", "callees"))}
    for key, plain in (("status", "complete"), ("namespace", "Global")):
        if short.get(key) == plain:
            del short[key]
    if isinstance(short.get("comments"), dict):
        short["comments"] = {key: value for key, value in short["comments"].items() if not _blank(value)}
    # A line for each function, not for each place in it.
    for key, name, function, place in (("callers", "name", "function", "call_site"), ("callees", "name", "target", "call_site"),
                                       ("references", "function_name", "function", "from")):
        if isinstance(short.get(key), list):
            lines = Counter(_who(row, name, function, place) for row in short[key])
            short[key] = [f"{line} ({count} times)" if count > 1 else line for line, count in lines.items()]
    if "strings" in short:
        short["strings"] = list(dict.fromkeys(row["value"] if isinstance(row, dict) else row for row in short["strings"]))
    links = parts["links"]
    if links:
        links = [row for row in links if row["certainty"] != "possible"] or links
        links = [{key: row[key] for key in (*LINK_KEYS, "because", "through") if key in row} for row in links[:BRIEF_LINKS]]
        short["links_total"] = len(parts["links"])
    short["links"] = links
    return short


def evidence(path, reference, *, field=None, offset=0, brief=False, versions=()):
    """Open one record. Long fields are named in omitted, and can be read one at a time.

    brief keeps to the code, the names of what calls and is called, the strings and the links, and names the rest in omitted."""
    match = re.fullmatch(r"(.+)#([0-9a-f]{16})", reference, re.DOTALL) if isinstance(reference, str) else None
    require(match and type(offset) is int and offset >= 0 and (field is None or isinstance(field, str)),
            "INVALID_ARGUMENTS")
    first = bytes.fromhex(match[2])
    with opened(path) as db:
        _deadline(db, SEARCH_SECONDS)
        db.execute("BEGIN")
        seen(db, versions)
        # The plus keeps SQLite from using the index of the programs. It would read every record of this one to find one digest.
        row = db.execute(
            "SELECT p.details, r.body, r.digest, r.id, p.id FROM record r JOIN program p ON p.id = +r.program "
            "WHERE p.name = ? AND r.digest >= ? AND r.digest <= ?",
            (match[1], first, first + b"\xff" * 24)).fetchone()
        require(row, "EVIDENCE_UNKNOWN")
        # The record is there. The links are an addition, so they may be late.
        _deadline(db, SEARCH_SECONDS / 2)
        try:
            links = search_links.Links(db, load, SEARCH_SECONDS / 2).of(row[3])
        except search_links.Late:
            links = None
        except sqlite3.OperationalError as exc:
            if "interrupted" not in str(exc):
                raise
            links = None
        _deadline(db, SEARCH_SECONDS)
        record = load(zlib.decompress(row[1]))
        details = json.loads(row[0])
        doubt = _told(db, row[4], record, details)
        earlier = _has_doubts(db) and db.execute("SELECT found FROM doubt WHERE program = ? AND key = ?", (row[4], f"earlier:{record['id']}")).fetchone()
    # It stands before the record, so that nobody reads the C without it.
    doubt = dict(doubt) if doubt is NOT_JUDGED else {"trust": doubt} if doubt else {}
    if record["kind"] == "function" and _unchecked(details):
        doubt["not_checked"] = NOT_CHECKED["headline"]
    if earlier:
        earlier = json.loads(earlier[0])
        doubt["earlier_c"] = {"exported": earlier["exported"], "field": "earlier.c", "text":
                              "An earlier export of this program had C of this function that could be used. The field earlier.c has it. Names and types "
                              "in it can be out of date."}
    if record.get("status", "complete") != "complete":
        doubt["unfinished"] = record["status"]
    source = {key: details[key] for key in ("collection", "type", "revision", "commit", "source", "file", "sha256", "snapshot", "exported", "ghidra")
              if key in details}
    source["record_sha256"] = row[2].hex()
    if record.get("decompiled"):
        # Lines can be counted, cited and read in parts.
        record["decompiled"]["c"] = (record["decompiled"]["c"] or "").splitlines()
    parts = {key: value for key, value in record.items() if key not in ("format", "decompiled")}
    parts |= {f"decompiled.{key}": value for key, value in (record.get("decompiled") or {}).items()}
    if earlier:
        parts["earlier.c"] = earlier["c"].splitlines()
    # null: it took too long to work them out.
    parts["links"] = links
    for key, value in list(parts.items()):
        # Only texts and lists can be read in parts, so take a long object apart.
        if isinstance(value, dict) and len(json.dumps(value)) > PAGE_CHARS:
            parts |= {f"{key}.{name}": item for name, item in parts.pop(key).items()}
    if field is not None:
        require(field in parts, "FIELD_UNKNOWN", choices=[key for key, value in parts.items() if not _blank(value)])
        return {"source": source, **doubt, "record": {field: (page := _page(parts[field], offset))[0]}, "omitted": {},
                "offset": offset, "next_offset": page[1]}
    require(offset == 0, "INVALID_ARGUMENTS")
    size = room_for = {key: len(json.dumps(value)) for key, value in parts.items()}
    if brief:
        whole, parts = parts, _brief(parts)
        # What says nothing, or what the answer says elsewhere, is not worth a name.
        same = {"entry": whole.get("address"), "qualified_name": whole.get("name"), "namespace": "Global", "status": "complete"}
        size = {key: size[key] for key in whole if not _blank(whole[key]) and key != "id" and same.get(key, _blank) != whole[key]}
        room_for = {key: len(json.dumps(value)) for key, value in parts.items()}
        source = {key: value for key, value in source.items() if value is not None and key != "record_sha256"}
    # Short fields first, but the code before the instructions, which repeat it.
    kept, room = {}, PAGE_CHARS
    for key in sorted(parts, key=lambda key: (key == "disassembly", key != "links" or room_for[key] > PAGE_CHARS // 2, key != "decompiled.c" and room_for[key] > 2000, room_for[key])):
        if room_for[key] <= room:
            kept[key], room = parts[key], room - room_for[key]
    return {"source": source, **doubt, "record": {key: kept[key] for key in parts if key in kept},
            "omitted": {key: size[key] for key in size if key not in kept}, "offset": 0, "next_offset": None}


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
