"""Read a finished export from its JSON files or from its SQLite file, and say which export that is.

Both have the same lines. A folder can have both, and then they can differ: a gap fill gives new JSON, and the step that writes
the SQLite file can fail after it. The checksum of the manifest, the snapshot, names an export. No reader may show one export
under the name of another, so whatever reads a folder asks find() first. It needs only Python.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
import zlib
from pathlib import Path


SQLITE = "export.sqlite"
# The checksum of the whole file, in the form of sha256sum. It is what finds damage after a copy.
CHECKSUM = ".sha256"
# "SPTg" in the header of the file, so that other programs can tell what it is.
APPLICATION = 0x53505467
# The versions of the tables whose lines and history this can read. The newest is what ghidra_sqlite.py writes.
VERSIONS = (3, 4)
PART = re.compile(r"(records|derived)/[a-z_]+-[0-9]+\.jsonl")


# No line of a real export is longer, and no packed block larger. A small file could otherwise fill the memory.
MOST = 1 << 30


CUT = "it is not there in full"


class SourceError(ValueError):
    """The export cannot be read from here."""


class Trouble(OSError):
    """The export cannot be read now: the disk, the memory, or somebody who uses the file. That says nothing about the file."""
    lacks_room = False      # Too little memory or temporary space, which can last. A smaller question can still work.


class Stuck(Trouble):
    """The same, but it stays like this until somebody does something."""


class Partial(SourceError):
    """The file is still being copied, or its copy stopped."""


def trouble(path, exc) -> Trouble:
    """What to say about a file that cannot be read, although nothing may be wrong with what it holds."""
    code = getattr(exc, "sqlite_errorcode", None)
    if code in (sqlite3.SQLITE_READONLY_ROLLBACK, sqlite3.SQLITE_READONLY_RECOVERY):
        return Stuck(f"another program was ended while it wrote to {path.name}; open the file once in a program that can write it, and close it again")
    if code == sqlite3.SQLITE_CANTOPEN and not os.access(path.parent, os.W_OK):
        with contextlib.suppress(OSError):
            if starts(path, 19)[18:] == b"\2":
                return Stuck(f"{path.name} is in SQLite's WAL mode, which cannot be read in a folder that may not be written; as a user who may write "
                             "there, open the file and run PRAGMA journal_mode = DELETE")
    found = Trouble(f"{path.name} cannot be read now: {getattr(exc, 'strerror', None) or exc}")
    found.lacks_room = (code in (sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR_NOMEM, sqlite3.SQLITE_IOERR_GETTEMPPATH)
                        or getattr(exc, "errno", None) in (errno.ENOMEM, errno.ENOSPC, errno.EDQUOT))
    return found


def broken(exc) -> bool:
    """Whether what a SQLite file holds is wrong, and not the disk, the memory, or somebody who uses the file."""
    return getattr(exc, "sqlite_errorcode", sqlite3.SQLITE_ERROR) & 0xff not in (
        sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_NOMEM, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL,
        sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_PERM, sqlite3.SQLITE_AUTH, sqlite3.SQLITE_INTERRUPT)


def dictionaries(db) -> dict:
    return dict(db.execute("SELECT kind, bytes FROM dictionary"))


def _all(unpacker, data: bytes, limit: int) -> bytes:
    try:
        text = unpacker.decompress(data, limit)
    except (zlib.error, TypeError) as exc:
        raise SourceError(f"something in it is damaged: {exc}") from None
    if unpacker.unconsumed_tail or not unpacker.eof:
        raise SourceError("something in it is cut, or far larger than any record")
    return text


def unpack(data: bytes, dictionary: bytes, limit: int = MOST) -> bytes:
    """A line of a record."""
    return _all(zlib.decompressobj(-15, zdict=dictionary), data, limit)


def inflate(data: bytes, limit: int = MOST) -> bytes:
    """An old record, or a block of derived rows."""
    return _all(zlib.decompressobj(), data, limit)


def sound(db) -> bool:
    """What SQLite's own check says. From 3.44.0 to 3.45.0 it fails for a word index in a file that is open for reading only."""
    tables = [""]
    if (3, 44, 0) <= sqlite3.sqlite_version_info < (3, 45, 1):
        tables = ["('" + name.replace("'", "''") + "')" for name, in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND sql NOT LIKE 'CREATE VIRTUAL %'")]
    return all(db.execute(f"PRAGMA integrity_check{table}").fetchone() == ("ok",) for table in tables)


def starts(file, size: int) -> bytes:
    with open(os.open(file, os.O_RDONLY | os.O_NONBLOCK), "rb") as stream:
        return stream.read(size)


def connect(file) -> sqlite3.Connection:
    """Open a SQLite file for reading only. It needs no write access to the folder."""
    file = Path(file).resolve()
    # In WAL mode SQLite makes files beside this one, and leaves them there after reading. It needs none if nobody has the file open.
    alone = starts(file, 20)[18:] == b"\2\2" and not os.path.lexists(f"{file}-wal")
    return sqlite3.connect(f"{file.as_uri()}?mode=ro{'&immutable=1' if alone else ''}", uri=True)


def is_file(path) -> bool:
    """Whether this is a SQLite file of an export, by its header."""
    try:
        head = starts(path, 100) if stat.S_ISREG(os.stat(path).st_mode) else b""
    except OSError:
        return False
    return head[:16] == b"SQLite format 3\0" and head[68:72] == APPLICATION.to_bytes(4, "big")


def in_full(path) -> bool:
    """Whether a SQLite file has the length that its header says. One that is still being copied has not."""
    head = starts(path, 32)
    page = int.from_bytes(head[16:18], "big")
    return Path(path).stat().st_size >= (65536 if page == 1 else page) * int.from_bytes(head[28:32], "big") > 0


def file_sha256(path) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Files:
    """The JSON files of an export, finished or not."""

    form = "json"

    def __init__(self, folder):
        self.folder, self.other, self.copy = Path(folder), None, None
        # Whether a part may be a link to a file, as a store without duplicates makes them.
        self.links = False

    def lines(self, part: dict, limit: int = -1):
        path = self.folder / part["path"]
        if not PART.fullmatch(part["path"]) or path.is_symlink() and not self.links or not path.is_file():
            raise SourceError(f"{part['path']} is no part of an export")
        with path.open("rb") as stream:
            while line := stream.readline(limit):
                yield line


class Json(Files):
    """A finished export as its JSON files."""

    def __init__(self, folder):
        super().__init__(folder)
        self.data = (self.folder / "manifest.json").read_bytes()
        self.snapshot = hashlib.sha256(self.data).hexdigest()

    def readable(self) -> bool:
        """Whether the manifest is one. A copy that stopped can leave half of it."""
        try:
            manifest = json.loads(self.data)
            return isinstance(manifest["parts"], list) and isinstance(manifest["created"], str)
        except (ValueError, KeyError, TypeError, RecursionError):
            return False

    def whole(self, parts) -> bool:
        """Whether every part is there in full. A folder that is still being copied can already have its manifest."""
        try:
            for part in parts:
                path = self.folder / part["path"]
                status = path.stat()
                if not stat.S_ISREG(status.st_mode) or status.st_size != part["bytes"]:
                    return False
                if not os.access(path, os.R_OK):
                    raise PermissionError(path)
            return True
        except PermissionError:
            raise
        except OSError:
            return False


class File:
    """An export in its SQLite file."""

    form = "sqlite"

    def __init__(self, path):
        self.path, self.other, self.copy = Path(path), None, None
        with self.opened() as db:
            data, self.snapshot = db.execute("SELECT manifest, snapshot FROM program").fetchone() or (None, None)
            if not isinstance(data, str):
                raise SourceError(f"{self.path.name} holds no export")
            self.data = data.encode()
            self.runs = [snapshot for snapshot, in db.execute("SELECT snapshot FROM export_run ORDER BY id")]
            self.checkpoint = db.execute("SELECT checkpoint FROM program").fetchone()[0] if self.version > 3 else None
        self.manifest = json.loads(self.data)

    @contextlib.contextmanager
    def opened(self):
        """The file as it was when this began to read it. Another run can have put a new one in its place."""
        try:
            with contextlib.closing(connect(self.path)) as db:
                application, self.version = (db.execute(f"PRAGMA {name}").fetchone()[0] for name in ("application_id", "user_version"))
                if application != APPLICATION or self.version not in VERSIONS:
                    raise SourceError(f"{self.path.name} is no export that this version of SPT can read")
                if hasattr(self, "data") and db.execute("SELECT manifest FROM program").fetchone() != (self.data.decode(),):
                    raise SourceError(f"{self.path.name} holds another export than a moment ago")
                yield db
        except (Trouble, FileNotFoundError, PermissionError):
            raise
        except OSError as exc:
            raise trouble(self.path, exc) from exc
        except (sqlite3.Error, zlib.error, KeyError, UnicodeError) as exc:
            if isinstance(exc, sqlite3.Error) and not broken(exc):
                raise trouble(self.path, exc) from exc
            raise SourceError(f"{self.path.name} cannot be read: {exc}") from exc

    def whole(self, parts=None) -> bool:
        return in_full(self.path)

    def _before(self, part: dict) -> tuple[int, int]:
        """How many lines come before a part: of all records, or of this kind of derived rows."""
        records = part["path"].startswith("records/")
        count = 0
        for other in self.manifest["parts"] if records else self.manifest.get("derived") or ():
            if other["path"] == part["path"]:
                return count, other["records"]
            if records or other["kind"] == part["kind"]:
                count += other["records"]
        raise SourceError(f"{part['path']} is no part of this export")

    def lines(self, part: dict, limit: int = -1):
        first, count = self._before(part)
        with self.opened() as db:
            if part["path"].startswith("records/"):
                known = dictionaries(db)
                for kind, line in db.execute("SELECT kind, line FROM record WHERE position >= ? AND position < ? ORDER BY position",
                                             (first, first + count)):
                    yield unpack(line, known[kind], limit if limit > 0 else MOST)
                return
            at = 0
            for block, in db.execute("SELECT lines FROM derived WHERE kind = ? ORDER BY n", (part["kind"],)):
                for line in inflate(block).split(b"\n")[:-1]:
                    if first <= at < first + count:
                        yield line + b"\n"
                    at += 1

    def unproven(self) -> str | None:
        """What the file says about its history, if another program changed it once."""
        with self.opened() as db:
            return (db.execute("SELECT text FROM finding WHERE code = 'history_unproven'").fetchone() or (None,))[0]

    def said(self) -> dict:
        """The report of the check when the file was made."""
        with contextlib.suppress(ValueError), self.opened() as db:
            return json.loads(db.execute("SELECT report FROM program").fetchone()[0])
        return {}

    def earlier_c(self):
        """Yield the id of each function that has no usable C now but had some, the date of the last export with it, and that C."""
        if self.version < 4:
            return
        with self.opened() as db:
            for key, exported, old in db.execute("SELECT r.key, x.created, c.old FROM earlier_c e JOIN record r ON r.id = e.function "
                                              "JOIN export_run x ON x.id = (SELECT max(id) FROM export_run WHERE id < e.run) "
                                              "JOIN change c ON c.run = e.run AND c.key = r.key"):
                yield key, exported, json.loads(inflate(old))["decompiled"]["c"]

    def damage(self, *, checksum: bool = True) -> list[str]:
        """What is wrong with the file besides the lines of its parts. Those have a checksum each, which SQLite's own check does not see."""
        found = []
        if hashlib.sha256(self.data).hexdigest() != self.snapshot or not self.runs or self.runs[-1] != self.snapshot:
            found.append("manifest_changed")
        try:
            with self.opened() as db:
                if not sound(db):
                    found.append("file_not_sound")
                if db.execute("SELECT count(*) FROM record").fetchone()[0] != sum(part["records"] for part in self.manifest["parts"]):
                    found.append("records_differ")
        except SourceError:
            found.append("file_not_sound")
        try:
            with self.opened() as db:
                for old, in db.execute("SELECT old FROM change WHERE old IS NOT NULL"):
                    json.loads(inflate(old))
        except ValueError:
            found.append("history_changed")
        if checksum and not checksum_holds(self.path):
            found.append("file_checksum_differs")
        return found


def checksum_holds(path) -> bool:
    """Whether the file has the checksum that is noted beside it. None is as good as one that this may not read."""
    said = noted(path)
    return said is None or said == file_sha256(path)


def noted(path) -> str | None:
    """The checksum beside the file, or None if nobody can say."""
    try:
        return (Path(f"{path}{CHECKSUM}").read_text(encoding="utf-8", errors="replace").split() or [""])[0]
    except OSError:
        return None


def verify(source, manifest: dict) -> str | None:
    """Read every line back and compare it with the manifest. Return the first part that differs."""
    for part in (*manifest["parts"], *(manifest.get("derived") or ())):
        digest, count = hashlib.sha256(), 0
        try:
            for line in source.lines(part):
                digest.update(line)
                count += 1
        except Trouble:
            raise
        except (OSError, SourceError):
            return part["path"]
        if digest.hexdigest() != part["sha256"] or count != part["records"]:
            return part["path"]
    return None


def _created(source) -> str | None:
    with contextlib.suppress(ValueError, KeyError, TypeError):
        return json.loads(source.data)["created"]
    return None


def find(folder):
    """The export that an answer about this folder comes from, or about a SQLite file alone.

    It is the newest one. `other` is None, or says what else the folder has: an older export, a form of this one that cannot be
    used, a file that could not be read (`not_read`, and `again` says whether another try can help), so that it can have a newer export, JSON whose manifest is damaged,
    so that nobody can say which export it is (`unclear`), or a run that did not end. `copy` is the SQLite file if it has the same export. FileNotFoundError: there is no
    finished export."""
    folder = Path(folder)
    if folder.is_file():
        return File(folder)
    path, made = folder / SQLITE, None
    problem = failed = None
    if path.is_file():
        try:
            made = File(path)
            if not made.whole():
                made, problem = None, CUT
        except PermissionError:
            problem = "it may not be read"
            failed = PermissionError(f"{SQLITE} may not be read")
        except Trouble as exc:
            problem, failed = str(exc), exc
        except OSError as exc:
            failed = trouble(path, exc)
            problem = str(failed)
        except (ValueError, TypeError) as exc:
            problem = str(exc)
            # Not asked first: SQLite says whether another program is writing the file, which can look the same.
            with contextlib.suppress(OSError):
                if is_file(path) and not in_full(path):
                    problem = CUT
    try:
        written = Json(folder)
    except FileNotFoundError:
        if made is None:
            if failed:
                raise failed from None
            if problem:
                raise (Partial if problem == CUT else SourceError)(f"{SQLITE}: {problem}") from None
            raise
        if (folder / "checkpoint.json").exists() or (folder / "gaps").exists():
            made.other = {"state": "unfinished"}
        return made
    if problem:
        written.other = {"state": "not_read" if failed else "unreadable", "form": "sqlite", "message": problem}
        if failed:
            written.other["again"] = type(failed) is Trouble
    if made is None:
        return written
    if made.snapshot == written.snapshot:
        with contextlib.suppress(OSError):
            if written.whole((*made.manifest["parts"], *(made.manifest.get("derived") or ()))):
                written.copy = made
                return written
        made.other = {"state": "incomplete", "form": "json"}
        return made
    if not written.readable():
        # The checkpoint of a finished export names it too.
        try:
            same = made.checkpoint is not None and (folder / "checkpoint.json").read_bytes() == made.checkpoint.encode()
        except OSError:
            same = False
        made.other = {"state": "incomplete" if same else "unclear", "form": "json"}
        return made
    # The file knows each export that it ever held. JSON that it does not know came after it.
    first, second = (made, written) if written.snapshot in made.runs else (written, made)
    first.other = {"state": "older", "form": second.form, "snapshot": second.snapshot, "created": _created(second)}
    return first
