"""Index finished Ghidra exports, Git repositories and documents, one after another.

Each export is one job, named after its manifest, and so is each commit of a
repository and each state of the documents folder. So a repeated request gives
the same job and does no work twice. Jobs are kept in their own small file,
because an import can hold the index for minutes.
"""

import contextlib
import datetime
import functools
import json
import os
import sqlite3
import time
from pathlib import Path

from commands import index_owner, search_files, search_index, server_state
from commands.ghidra_reader import export_source
from commands.search_index import Problem, require


STATES = ("queued", "running", "done", "skipped", "failed")
MAX_DEPTH = 4
MAX_FOLDERS = 10_000
# How many folders below MAX_DEPTH it looks into, only to name the exports that lie too deep.
DEEP_FOLDERS = 2_000
MAX_JOBS = 200
# In the file about missing folders, this says that nobody knows what is new in the projects and documents.
LOOK_FAILED = "look failed"
NO_EXPORTS = "no exports"
PAUSE = 15
# A run that makes or fills an export writes its heartbeat every 30 seconds, unless someone set another time. An import moves every second.
SILENT_SECONDS, STILL_SECONDS = 600, 60
# A failure can have a cause that goes away, such as a full disk. An export that takes the process down must not
# keep the others waiting.
ATTEMPTS = 3
# Skipped for what the export lacks, and not because the index has something later. Someone has to know.
REFUSED = ("EXPORT_NARROWER", "EXPORT_LESS_ANALYZED", "EXPORT_NOTHING")
RETRY_SECONDS = 300
# A new number makes the server look at everything again. 3: every export, because the analysis counts, and a full export that an earlier
# version skipped or replaced comes back. 4: only new columns, for what an import does and when it was interrupted.
VERSION = 4
NEW = {"step": "TEXT", "began": "TEXT", "interrupted": "INTEGER NOT NULL DEFAULT 0", "interrupted_at": "TEXT", "saved": "INTEGER NOT NULL DEFAULT 0"}
# How often an import notes how far it is.
NOTE_SECONDS = 1
TABLE = """CREATE TABLE IF NOT EXISTS job (
    id TEXT PRIMARY KEY, type TEXT NOT NULL, source TEXT NOT NULL, collection TEXT, revision INTEGER, exported TEXT NOT NULL, state TEXT NOT NULL,
    done INTEGER NOT NULL, total INTEGER NOT NULL, result TEXT, error TEXT, updated TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0""" + "".join(f", {name} {kind}" for name, kind in NEW.items()) + ")"
COLUMNS = ("id", "type", "source", "collection", "revision", "exported", "state", "done", "total", "result", "error", "updated", "attempts", *NEW)


@contextlib.contextmanager
def _opened(index):
    path = Path(index).with_name("jobs.sqlite")
    db = None
    try:
        if not path.exists():
            # A new list says nothing until somebody looked at the folders.
            path.with_name("looked").unlink(missing_ok=True)
        db = sqlite3.connect(path, timeout=10, isolation_level=None)
        path.chmod(0o600)
        if (version := db.execute("PRAGMA user_version").fetchone()[0]) != VERSION:
            with search_index.transaction(db):
                # An older list has other columns or other rules. The folders say what there is to do.
                if version in (2, 3):
                    db.execute(TABLE)
                    for name in NEW.keys() - {row[1] for row in db.execute("PRAGMA table_info(job)")}:
                        db.execute(f"ALTER TABLE job ADD COLUMN {name} {NEW[name]}")
                    if version == 2:   # The rules for programs changed.
                        db.execute("DELETE FROM job WHERE type = 'program'")
                else:
                    db.execute("DROP TABLE IF EXISTS job")
                db.execute(f"PRAGMA user_version = {VERSION}")
        db.execute(TABLE)
        db.execute("CREATE TABLE IF NOT EXISTS belongs (identity TEXT NOT NULL, generation INTEGER NOT NULL)")
        yield db
    except sqlite3.Error as exc:
        raise search_index.broken(path, exc, "JOBS_UNAVAILABLE") from exc
    finally:
        if db is not None:
            db.close()


def _now(seconds=0):
    return (datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class _ForNow(Exception):
    """An answer that can be another one the next time, although no file changes."""


@functools.lru_cache(maxsize=4096)
def _described(folder, changed):
    """Read a manifest once for each time that it changes."""
    source = None
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):      # read_manifest() says what is wrong.
        source = export_source.find(folder)
    found = search_index.read_manifest(folder, source)
    if source and (source.other or {}).get("state") == "not_read":
        raise _ForNow(found)
    return found


def _describe(folder):
    changed = []
    for name in ("manifest.json", export_source.SQLITE):
        with contextlib.suppress(FileNotFoundError):
            status = (Path(folder) / name).stat()
            changed.append((name, status.st_mtime_ns, status.st_ctime_ns, status.st_size, status.st_ino))
    try:
        return _described(str(folder), tuple(changed))
    except _ForNow as exc:
        return exc.args[0]


def _shown(row):
    job = dict(zip(COLUMNS, row))
    job["job"] = job.pop("id")
    del job["attempts"], job["saved"]
    times, when = job.pop("interrupted"), job.pop("interrupted_at")
    job["interrupted"] = {"times": times, "last": when} if times else None
    job["result"] = json.loads(job["result"]) if job["result"] else None
    code = job["error"]
    job["error"] = {"code": code, "message": search_index.MESSAGES.get(code, "The import failed. See the log of the server.")} if code else None
    return job


def _has_file(folder, files):
    """Whether a folder has the SQLite file of an export."""
    return export_source.SQLITE in files and export_source.is_file(Path(folder) / export_source.SQLITE)


def _is_export(folder, names, files):
    """Whether a folder has an export, finished or not. Other programs also call a file manifest.json."""
    if "checkpoint.json" in files or "manifest.json" in files and "records" in names or _has_file(folder, files):
        return True
    if "manifest.json" not in files:
        return False
    try:
        with open(Path(folder) / "manifest.json", "rb") as file:
            return b'"spt.ghidra-verbose/' in file.read()   # The list of failures can stand before it.
    except OSError:
        return True   # Nobody can say that it is something else.


def too_deep(root, cut=None):
    """The exports that are not indexed by themselves, because they lie more than MAX_DEPTH folders below root, each with
    the number that a job for it has, or None.

    `cut` is a list that gets an entry if there were too many folders to look at them all."""
    cut = [] if cut is None else cut
    found, seen, all_ = [], 0, 0
    for folder, names, files in os.walk(root):
        depth = len(Path(folder).relative_to(root).parts)
        seen, all_ = seen + (depth > MAX_DEPTH), all_ + 1
        if all_ > MAX_FOLDERS + DEEP_FOLDERS:
            cut.append(folder)
            break
        if depth and _is_export(folder, names, files):
            if depth > MAX_DEPTH:
                found.append(folder)
            names.clear()
        elif seen > DEEP_FOLDERS:
            cut += names[:1]
            names.clear()
        names.sort()
    result = {}
    for folder in found:
        number = None
        with contextlib.suppress(Exception):   # Whatever is wrong with it, it is not in the index.
            number = _describe(folder)[1]
        result[os.path.relpath(folder, root).encode("utf-8", "replace").decode()] = number
    return result


def exports(root, cut=None):
    """Return the folders below root with a finished export, with one that is not finished, and those it cannot read.

    An export in root itself has no name to index it by. `cut` is a list that gets an entry if there were too many folders
    to look at them all."""
    finished, waiting, closed, seen = [], [], [], 0
    for folder, names, files in os.walk(root, onerror=lambda exc: closed.append(exc.filename)):
        seen += 1
        depth = len(Path(folder).relative_to(root).parts)
        found = _is_export(folder, names, files)
        if found:
            (closed if not depth else finished if "manifest.json" in files and "records" in names or _has_file(folder, files) else waiting).append(folder)
        if found and depth or depth >= MAX_DEPTH:
            names.clear()
        elif seen > MAX_FOLDERS:
            if cut is not None:
                cut += names[:1]
            names.clear()
        names.sort()
    return finished, waiting, closed


def problems(root, cut=None):
    """Name the exports that cannot be indexed: not finished or not copied in full, and not readable."""
    finished, waiting, broken = exports(root, cut)
    for folder in finished:
        try:
            folder.encode("utf-8")
            if not search_index.complete(folder, _describe(folder)[0]):
                waiting.append(folder)
        except Exception as exc:   # Whatever is wrong with one export, the others count.
            (waiting if getattr(exc, "code", None) == "EXPORT_INCOMPLETE" else broken).append(folder)
    return tuple([os.path.relpath(folder, root).encode("utf-8", "replace").decode() for folder in folders]
                 for folders in (waiting, broken))


@functools.lru_cache(maxsize=4096)
def _begun(path, changed):
    """The program of an export that is not finished, from its checkpoint."""
    data = json.loads(Path(path).read_bytes())
    if source := data["identity"]["program"].get("source"):
        require(type(source["revision"]) is int and source["revision"] >= 0, "EXPORT_INVALID")
        return {"collection": search_index.server_name(source), "revision": source["revision"]}
    # Before the first record, only the digest of a local file is known.
    return {"collection": search_index.local_name(data["program"], data["identity"]["program"].get("project")), "revision": None} if data["program"] else None


def program_of(root, export):
    """What an export says about its program, at least `collection` and `revision`, or None if nobody can read that."""
    folder = Path(root) / export
    with contextlib.suppress(Exception):
        return _describe(folder)[2]
    with contextlib.suppress(Exception):
        path = folder / "checkpoint.json"
        status = path.stat()
        return _begun(str(path), (status.st_mtime_ns, status.st_size, status.st_ino))


def _told(path):
    """What a file that another program writes says, or nothing if it is not there or not whole."""
    with contextlib.suppress(OSError, ValueError, RecursionError):
        told = json.loads(path.read_bytes())
        return told if isinstance(told, dict) else {}
    return {}


def stopped(root, export):
    """Whether the run that made or filled this export, which is not finished, has ended or gave no sign for SILENT_SECONDS, or for three
    heartbeats if it was asked to write fewer of them.

    Not if the export was whole, unless a fill was at work: then somebody copies it, or copied only a part."""
    folder = Path(root) / export
    try:
        if (folder / "manifest.json").exists():
            return False
        fill = (folder / "gaps").exists()
    except OSError:
        # A folder that nobody may enter, or a drive with an error, must not take the answer about the other exports.
        return False
    beat, checkpoint = _told(folder / "heartbeat.json"), _told(folder / "checkpoint.json")
    # 1.0 wrote only the phase.
    end = beat.get("status") or {"finished": "ok", "failed": "error", "stopped": "error"}.get(str(beat.get("phase")))
    # A fill that was cut off can leave the good end of the run before it.
    if not fill and (end in ("ok", "partial") or not beat and checkpoint.get("state") == "complete"):
        return False
    signs = []
    for name in ("checkpoint.json", "heartbeat.json"):
        with contextlib.suppress(OSError):
            signs.append((folder / name).stat().st_mtime)
    if not signs:
        return False
    # A checkpoint after the error is from a run that goes on.
    if end == "error" and signs[-1] == max(signs):
        return True
    seconds = 0
    with contextlib.suppress(KeyError, IndexError, TypeError, ValueError, OverflowError):
        seconds = 3 * int(checkpoint["runs"][-1]["options"]["heartbeat_seconds"])
    return time.time() - max(signs) > max(SILENT_SECONDS, seconds)


def submit(index, root, export, *, again=True):
    """Queue one export and return its job. An export that is queued, running or done keeps its job."""
    root = Path(root).resolve()
    require(isinstance(export, str) and export and "\0" not in export, "INVALID_ARGUMENTS")
    try:
        export.encode("utf-8")
    except UnicodeEncodeError:
        raise Problem("EXPORT_UNKNOWN") from None
    try:
        folder = (root / export).resolve()
        require(folder != root and folder.is_relative_to(root) and folder.is_dir(), "EXPORT_UNKNOWN")
        manifest, digest, details = _describe(folder)
    except PermissionError:
        raise Problem("EXPORT_UNREADABLE") from None
    except OSError:   # Such as a name that is too long.
        raise Problem("EXPORT_UNKNOWN") from None
    require(search_index.complete(folder, manifest), "EXPORT_INCOMPLETE")
    with _opened(index) as db, search_index.transaction(db):
        old = db.execute("SELECT state, attempts, updated FROM job WHERE id = ?", (digest,)).fetchone()
        attempts = 0
        if old and old[0] == "failed":
            wanted = again or old[1] < ATTEMPTS and old[2] < _now(-RETRY_SECONDS)
            attempts = 0 if again else old[1]
        else:
            # Asked for by name, an export comes back after its program was removed. A skipped one does not come back by
            # itself: a fuller one than the index has would undo that the user chose the other.
            wanted = (not old
                      or again and old[0] == "done" and not _indexed(index, "manifest", digest)
                      or old[0] == "done" and search_index.file_is_new(index, folder, digest)
                      or again and old[0] == "skipped" and (_fuller(index, details) or not _indexed(index, "name", details["collection"])))
        if wanted:
            db.execute(f"REPLACE INTO job ({', '.join(COLUMNS[:-len(NEW)])}) VALUES ({', '.join('?' * (len(COLUMNS) - len(NEW)))})",
                       (digest, "program", str(folder.relative_to(root)), details["collection"], details["revision"], details["exported"],
                        "queued", 0, sum(details["records"].values()), None, None, _now(), attempts))
        return _shown(db.execute(f"SELECT {', '.join(COLUMNS)} FROM job WHERE id = ?", (digest,)).fetchone())


def _offer(index, source):
    """Queue a repository or the documents folder, unless the index has it as it is now."""
    with _opened(index) as db, search_index.transaction(db):
        # Only the latest state of it counts.
        db.execute("DELETE FROM job WHERE type = ? AND source = ? AND id != ? AND state != 'running'", (source.type, source.name, source.digest))
        old = db.execute("SELECT state, attempts, updated FROM job WHERE id = ?", (source.digest,)).fetchone()
        retry = old and old[0] == "failed" and old[1] < ATTEMPTS and old[2] < _now(-RETRY_SECONDS)
        if not old and not _indexed(index, "manifest", source.digest) or retry:
            db.execute(f"REPLACE INTO job ({', '.join(COLUMNS[:-len(NEW)])}) VALUES ({', '.join('?' * (len(COLUMNS) - len(NEW)))})",
                       (source.digest, source.type, source.name, source.name, None, _now(), "queued", 0, 0, None, None, _now(),
                        old[1] if old else 0))


def _indexed(index, column, value):
    try:
        with search_index.opened(index) as db:
            return db.execute(f"SELECT 1 FROM program WHERE {column} = ?", (value,)).fetchone() is not None
    except Problem:
        return False


def _fuller(index, details):
    """Whether an export has more than the index has of the same revision."""
    try:
        with search_index.opened(index) as db:
            row = db.execute("SELECT revision, details FROM program WHERE name = ?", (details["collection"],)).fetchone()
    except Problem:
        return False
    return row is not None and row[0] == details["revision"] and search_index.fuller(details, json.loads(row[1]))


def job(index, number):
    with _opened(index) as db:
        row = db.execute(f"SELECT {', '.join(COLUMNS)} FROM job WHERE id = ?", (number,)).fetchone()
    require(row, "JOB_UNKNOWN")
    return _shown(row)


def jobs(index):
    """The latest jobs, those that still need work or were refused first."""
    with _opened(index) as db:
        return [_shown(row) for row in db.execute(
            f"SELECT {', '.join(COLUMNS)} FROM job ORDER BY state IN ('done', 'skipped') AND ifnull(error, '') NOT IN (?, ?, ?), updated DESC, id LIMIT ?",
            (*REFUSED, MAX_JOBS))]


def pending(index, collection=None, types=None):
    """The exports, repositories and folders that a search does not cover: those that wait for the index, those that could not
    be read, and those of which the index kept something older. `imported` has the numbers of all exports that the index took
    or did not need, `running` says how far the import is that runs, and `still` for how many seconds it did not move, if that is long.

    `collection` is a name or a part of one, and `types` are those of the collections in question. Others are left out."""
    rows = search_index.collections(index) if Path(index).exists() else []
    # A search looks only at the collection with exactly this name, if there is one.
    exact = any(row["collection"] == collection for row in rows)
    held = {row["collection"]: row["revision"] or 0 for row in rows if row["type"] == "program"}
    found = {"waiting": [], "broken": [], "refused": [], "imported": [], "running": None, "still": None}
    with _opened(index) as db:
        jobs_ = db.execute("SELECT id, source, type, collection, revision, state, error, step, done, total, updated FROM job ORDER BY updated DESC, id").fetchall()
    # The list of jobs can be younger than the index.
    if Path(index).exists():
        with search_index.opened(index) as db:
            found["imported"] += [number for number, in db.execute("SELECT manifest FROM program WHERE type = 'program'")]
    found["imported"] += [number for number, _, type_, _, _, state, *_ in jobs_ if type_ == "program" and state in ("done", "skipped")]
    for number, source, type_, name, revision, state, code, step, done, total, updated in jobs_:
        if types is not None and type_ not in types:
            continue
        if collection is not None and name is not None and (name != collection if exact else collection.lower() not in name.lower()):
            continue
        if state in ("queued", "running"):
            found["waiting"].append(source)
            if state == "running":
                found["running"] = f"{source}: {step or 'Starting'}" + (f", {done:,} of {total:,}" if total else "")
                found["still"] = seconds if (seconds := _ago(updated)) >= STILL_SECONDS else None
        elif state == "failed":
            found["broken"].append(source)
        # The index lacks nothing if it has more of the same revision.
        elif code == "EXPORT_NOTHING" or code in REFUSED and (revision or 0) > held.get(name, -1):
            found["refused"].append(source)
    return found


def scan(index, root):
    """Queue every finished export that has no job yet. problems() names the ones that cannot be used."""
    root = Path(root).resolve()
    for folder in exports(root)[0]:
        with contextlib.suppress(Exception):
            submit(index, root, os.path.relpath(folder, root), again=False)
    # A failure or a refusal of an export that is gone, or that was made again, is of no use to anyone.
    with _opened(index) as db:
        for number, export in db.execute("SELECT id, source FROM job WHERE (state = 'failed' OR error IN (?, ?, ?)) AND type = 'program'", REFUSED).fetchall():
            now = None
            with contextlib.suppress(Exception):
                now = _describe(root / export)[1]
            if now != number:
                db.execute("DELETE FROM job WHERE id = ?", (number,))


def looked(index):
    """When the indexing process last looked at the folders and had nothing left to do, in seconds since 1970, or None."""
    try:
        return Path(index).with_name("looked").stat().st_mtime
    except OSError:
        return None


def _last_look(index):
    try:
        return json.loads(Path(index).with_name("missing").read_text(encoding="ascii") or "[]")
    except (OSError, ValueError):
        return []


def missing(index):
    """Which folders the indexing process could not use when it last looked: projects, documents or exports."""
    found = _last_look(index)
    return [name for name in ("projects", "documents", "exports") if name in found]


def look_failed(index):
    """Whether the indexing process could not look at the projects and the documents the last time."""
    return LOOK_FAILED in _last_look(index)


def no_exports(index):
    """Whether the folder for exports was empty at the last look, and the index has no program either."""
    return NO_EXPORTS in _last_look(index)


def overview(index):
    """How many jobs are in each state, the one that runs, and when something was last added to the index."""
    with _opened(index) as db:
        counts = dict(db.execute("SELECT state, count(*) FROM job GROUP BY state").fetchall())
        running = db.execute("SELECT type, done, total, step, began, updated, interrupted, interrupted_at, collection FROM job WHERE state = 'running'").fetchone()
        added = db.execute("SELECT max(updated) FROM job WHERE state = 'done'").fetchone()[0]
    return {"queued": counts.get("queued", 0), "failed": counts.get("failed", 0), "last_added": added,
            "indexing": _indexing(*running) if running else None}


def _ago(moment):
    """How many seconds ago this was, as _now() writes it."""
    then = datetime.datetime.strptime(moment, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)
    return max(0, round((datetime.datetime.now(datetime.UTC) - then).total_seconds()))


def _indexing(type_, done, total, step, began, updated, times, when, collection):
    """What the import that runs does, and whether it moves."""
    return {"type": type_, "collection": collection, "done": done, "total": total, "step": step, "began": began,
            "moved_seconds_ago": _ago(updated),
            "interrupted": {"times": times, "last": when} if times else None}


def cut_off(index, crashed=False):
    """Note that a restart cut off the import that ran, which then waits for its turn again. After a crash, and not a stop of the
    server, it counts as an attempt, unless that one got further."""
    with _opened(index) as db:
        for number, type_, done, total, saved in db.execute("SELECT id, type, done, total, saved FROM job WHERE state = 'running'").fetchall():
            db.execute("UPDATE job SET state = 'queued', interrupted = interrupted + 1, interrupted_at = ?, attempts = CASE WHEN saved THEN 0 ELSE attempts + ? END, "
                       "saved = 0 WHERE id = ?", (_now(), int(crashed), number))
            server_state.log("warn", f"The import of a {type_} was cut off at {done:,} of {total:,}. It begins again, and " + (
                "keeps what was saved, at most half a minute before." if saved else "nothing new was saved yet."), "import")


def look(index, projects=None, documents=None):
    """Queue what is new in the repositories and the documents, and take out what is gone.

    A checkout that cannot be read for now stays in the index. Return the folders that are missing: what the index
    has from them stays too, and gets old.
    """
    if projects is None and documents is None:
        return []
    sources, skipped = search_files.found(projects, documents)
    for source in sources:
        _offer(index, source)
    kept = {type_: {source.name for source in sources if source.type == type_} for type_ in ("repository", "documents")}
    kept["repository"] |= {row["folder"] for row in skipped or ()}
    # An empty folder is more likely a drive that is missing.
    known = {"repository": projects is not None and skipped is not None and kept["repository"],
             "documents": documents is not None and Path(documents).is_dir() and kept["documents"]}
    collections = search_index.collections(index)
    lost = []
    if projects is not None and (skipped is None or not kept["repository"] and any(
            row["type"] == "repository" for row in collections)):
        lost.append("projects")
    if documents is not None and (not Path(documents).is_dir() or not known["documents"] and any(
            row["type"] == "documents" for row in collections)):
        lost.append("documents")
    # What lies in a folder that nobody can look into now is not gone.
    closed = tuple(f"{row['folder']}/" for row in skipped or ())
    for row in collections:
        if known.get(row["type"]) and row["collection"] not in kept[row["type"]] and not (row["type"] == "repository" and row["collection"].startswith(closed)):
            search_index.remove(index, row["collection"])
    with _opened(index) as db:
        for number, type_, name in db.execute("SELECT id, type, source FROM job WHERE type != 'program'").fetchall():
            if known[type_] and name not in kept[type_] and not (type_ == "repository" and name.startswith(closed)):
                db.execute("DELETE FROM job WHERE id = ?", (number,))
    return lost


def _import(index, root, projects, documents, number, type_, source, progress, check=True):
    """Do the work of one job."""
    if type_ == "program":
        folder = Path(root) / source
        require(folder.is_dir(), "EXPORT_UNKNOWN")
        # The folder can hold another export by now. That one has a job of its own.
        require(search_index.read_manifest(folder)[1] == number, "EXPORT_INVALID")
        return search_index.add(index, folder, progress, check)
    for found in search_files.found(projects, documents, source)[0]:
        if (found.type, found.name) == (type_, source) and found.digest == number:
            listed, details = found.list()
            return search_index.add_files(index, details, number, listed, found.read, progress, found.others, found.peek)
    raise Problem("SOURCE_CHANGED")


def settle(index):
    """Forget the jobs when somebody deleted the index or put back an older copy. They would say that all is done."""
    with search_index.opened(index, write=True) as db:
        identity, generation = db.execute("SELECT identity, generation FROM state").fetchone()
    with _opened(index) as jobs_:
        before = jobs_.execute("SELECT identity, generation FROM belongs").fetchone()
        if before == (identity, generation):
            return
        with search_index.transaction(jobs_):
            if not before or before[0] != identity or before[1] > generation:
                Path(index).with_name("looked").unlink(missing_ok=True)
                jobs_.execute("DELETE FROM job")
            jobs_.execute("DELETE FROM belongs")
            jobs_.execute("INSERT INTO belongs VALUES (?, ?)", (identity, generation))


def tidy(index):
    """Take out what is left of imports that will not go on, such as of an export that is gone. One that failed can have another try."""
    with _opened(index) as db:
        wanted = {name for name, in db.execute("SELECT collection FROM job WHERE state IN ('queued', 'running') OR state = 'failed' AND attempts < ?", (ATTEMPTS,))}
    search_index.drop_unfinished(index, wanted)


def _widest(db, root, first):
    """Of the waiting exports of the same program, the one with the most kinds of record, or else the first.

    Of the exports of one revision with the same kinds, one with a whole analysis comes first."""
    rows = db.execute("SELECT id, source, attempts, type FROM job WHERE state IN ('queued', 'running') AND type = 'program' "
                      "AND collection = (SELECT collection FROM job WHERE id = ?) ORDER BY revision DESC, exported DESC, id", first[:1]).fetchall()

    def worth(row):
        with contextlib.suppress(Exception):   # The import says what is wrong with it.
            details = _describe(Path(root) / row[1])[2]
            return len(details["records"]), details["revision"] or 0, search_index.analyzed(details)
        return 0, 0, 0

    return max(rows, key=worth) if len(rows) > 1 else first


def work(index, root, projects=None, documents=None):
    """Run the queued jobs until none is left, repositories and documents first. Of the exports of one
    program the one with the most kinds of record goes first, then the latest revision. The others are skipped."""
    ran = []
    looked = time.monotonic()
    while True:
        with _opened(index) as db:
            row = db.execute("SELECT id, source, attempts, type FROM job WHERE state IN ('queued', 'running') "
                             # Repositories go by name, not by the second in which they were found: of the same text in two, the first one is shown.
                             "ORDER BY type = 'program', revision DESC, CASE type WHEN 'program' THEN exported END DESC, "
                             "CASE type WHEN 'program' THEN id ELSE source END LIMIT 1").fetchone()
            if not row:
                return ran
            if row[3] == "program":
                row = _widest(db, root, row)

            def note(**values):
                db.execute(f"UPDATE job SET {', '.join(f'{name} = ?' for name in values)}, updated = ? WHERE id = ?",
                           (*values.values(), _now(), row[0]))

            noted, now, said = 0, {}, {}

            def progress(done, **more):
                nonlocal looked, noted
                if done is not None:
                    now["done"] = done
                now.update(more)
                if time.monotonic() - noted >= NOTE_SECONDS or more.get("saved") or more.get("step") != said.get("step"):
                    note(**now)
                    noted = time.monotonic()
                if more.get("step") and more["step"] != said.get("step"):
                    said["step"] = more["step"]
                    server_state.log("info", f"Import of a {row[3]}: {more['step']}" + (f", {more['total']:,}" if more.get("total") else ""), "import")
                # A long import must not hide what arrives meanwhile.
                if time.monotonic() - looked > PAUSE:
                    with contextlib.suppress(Exception):
                        scan(index, root)
                    looked = time.monotonic()

            if row[2] >= ATTEMPTS:
                # The process can also have ended between the import and the note about it.
                note(**dict(state="done") if _indexed(index, "manifest", row[0]) else dict(state="failed", error="IMPORT_FAILED"))
                continue
            # The check of a very large export can need more memory than the server may have. Without it, all but its warnings is there.
            step, = db.execute("SELECT step FROM job WHERE id = ?", row[:1]).fetchone()
            check = not (row[2] and step == search_index.CHECKING)
            if not check:
                server_state.log("warn", "The check of a whole export ended this process before, probably for want of memory. It is left out now, and "
                                 "the answers say so.", "import")
            note(state="running", done=0, began=_now(), step="Starting", saved=0)
            began = time.monotonic()
            try:
                result = _import(index, root, projects, documents, row[0], row[3], row[1], progress, check)
                note(state="done", done=result["added"] + result.get("updated", 0) + result["kept"], result=json.dumps(result), step=None)
                server_state.log("info", f"The import of a {row[3]} ended after {server_state.seconds_text(time.monotonic() - began)}: "
                                 f"{result['added'] + result.get('updated', 0):,} records added, {result['kept']:,} kept", "import")
            except Problem as exc:
                if exc.code == "SOURCE_CHANGED":
                    # The next look finds what is there now.
                    db.execute("DELETE FROM job WHERE id = ?", row[:1])
                    continue
                server_state.log("warn", f"The import of a {row[3]} ended: {exc.code}", "import")
                note(step=None, state="skipped" if exc.code in ("EXPORT_OLDER", *REFUSED) else "failed", error=exc.code,
                     # A full disk is not the fault of the export, however long it lasts.
                     attempts=row[2] + (exc.code != "INDEX_FULL"))
            except Exception as exc:
                server_state.log("error", f"An import failed: {server_state.failure(exc)}", "failure")
                note(step=None, state="failed", error="IMPORT_FAILED", attempts=row[2] + 1)
        ran.append(row[0])


def examine(index):
    """Check an index that somebody doubts, and put a damaged one away. Everything is then imported again into a new one."""
    if (why := search_index.doubted(index)) is None:
        return
    began = time.monotonic()
    server_state.log("warn", "The index is checked, because " + ("the machine stopped suddenly." if why == "stopped" else "an answer found it damaged."), "index_check")
    if not (said := search_index.fault(index)):
        server_state.log("info", f"The index is whole. The check took {server_state.seconds_text(time.monotonic() - began)}.", "index_check")
    else:
        Path(index).with_name("looked").unlink(missing_ok=True)
        name = search_index.put_away(index)
        server_state.log("error", f"The index is damaged ({said}). A new one is made now from the exports, repositories and documents. The old one stays beside it as "
                                  f"{name} until you delete it. Programs whose export is gone are only in that one.", "index_damaged")
        settle(index)       # The new one has another identity, so the list of imports begins again too.
        Path(index).with_name("made-again").write_text(_now(), encoding="ascii")
    Path(index).with_name(search_index.DOUBTED).unlink(missing_ok=True)


def made_again(index):
    """When a damaged index was replaced by a new one, or None."""
    try:
        return Path(index).with_name("made-again").read_text(encoding="ascii") or None
    except OSError:
        return None


def _prepare(index):
    """Make searches quick in an index from before. They work without it, so a failure stops nothing."""
    try:
        search_index.prepare(index)
    except Problem as exc:
        server_state.log("warn", f"The index could not get what makes some searches quick: {exc.code}. The next start tries it again.", "failure")


def watch(index, root, pause=PAUSE, projects=None, documents=None, parent=None):
    """Index what appears in the folders, for as long as the process that started this one lives."""
    # The parent can be gone before this line, so it gives its number.
    parent = parent or os.getppid()
    if index_owner.shared(Path(index).parent):
        search_index.hold(index)
    # SQLite sorts large things in files. In the container /tmp is small, and the drive of the index has room.
    os.environ["SQLITE_TMPDIR"] = str(Path(index).parent)
    # These were true for the process before.
    for name in ("looked", "missing"):
        Path(index).with_name(name).unlink(missing_ok=True)
    # A job that a stop cut off waits again. Only the one that really runs may then be blamed for a crash.
    cut_off(index)
    prepared = False
    while os.getppid() == parent:
        try:
            examine(index)
            settle(index)
            if not prepared:
                _prepare(index)
                prepared = True
            lost = []
            try:
                lost += look(index, projects, documents)
            except Problem as exc:   # The exports go on when the documents cannot be read.
                server_state.log("error", f"A look at the projects and documents failed: {exc.code}", "failure")
                lost.append(LOOK_FAILED)
            if not os.access(root, os.R_OK | os.X_OK):
                lost.append("exports")
            elif not os.listdir(root):   # As after a start without the drive. Perhaps there never was an export.
                lost.append("exports" if any(row["type"] == "program" for row in search_index.collections(index)) else NO_EXPORTS)
            Path(index).with_name("missing").write_text(json.dumps(lost), encoding="ascii")
            scan(index, root)
            work(index, root, projects, documents)
            tidy(index)
            settle(index)
            Path(index).with_name("looked").touch(0o600)
        except Exception as exc:
            server_state.log("error", f"A look at the folders failed: {server_state.failure(exc)}", "failure")
            with contextlib.suppress(Problem, OSError):
                cut_off(index, crashed=True)
        time.sleep(pause)
