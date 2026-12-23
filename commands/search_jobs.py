"""Index the finished Ghidra exports of one folder, one after another.

Each export is one job, named after its manifest. So a repeated request gives
the same job and does no work twice. Jobs are kept in their own small file,
because an import can hold the index for minutes.
"""

import contextlib
import datetime
import functools
import json
import os
import sqlite3
import sys
import time
import traceback
from pathlib import Path

from commands import search_index
from commands.search_index import Problem, require


STATES = ("queued", "running", "done", "skipped", "failed")
MAX_DEPTH = 4
MAX_FOLDERS = 10_000
MAX_JOBS = 200
PAUSE = 15
# A failure can have a cause that goes away, such as a full disk. An export that takes the process down must not
# keep the others waiting.
ATTEMPTS = 3
RETRY_SECONDS = 300
TABLE = """CREATE TABLE IF NOT EXISTS job (
    id TEXT PRIMARY KEY, export TEXT NOT NULL, program TEXT, revision INTEGER, exported TEXT NOT NULL, state TEXT NOT NULL,
    done INTEGER NOT NULL, total INTEGER NOT NULL, result TEXT, error TEXT, updated TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0)"""
COLUMNS = ("id", "export", "program", "revision", "exported", "state", "done", "total", "result", "error", "updated", "attempts")


@contextlib.contextmanager
def _opened(index):
    path = Path(index).with_name("jobs.sqlite")
    db = None
    try:
        db = sqlite3.connect(path, timeout=10, isolation_level=None)
        path.chmod(0o600)
        db.execute(TABLE)
        db.execute("CREATE TABLE IF NOT EXISTS belongs (identity TEXT NOT NULL, generation INTEGER NOT NULL)")
        yield db
    except sqlite3.Error as exc:
        raise Problem("INDEX_UNAVAILABLE") from exc
    finally:
        if db is not None:
            db.close()


def _now(seconds=0):
    return (datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


@functools.lru_cache(maxsize=4096)
def _described(folder, changed):
    """Read a manifest once for each time that it changes."""
    return search_index.read_manifest(folder)


def _describe(folder):
    status = (Path(folder) / "manifest.json").stat()
    return _described(str(folder), (status.st_mtime_ns, status.st_size, status.st_ino))


def _shown(row):
    job = dict(zip(COLUMNS, row))
    job["job"] = job.pop("id")
    del job["attempts"]
    job["result"] = json.loads(job["result"]) if job["result"] else None
    code = job["error"]
    job["error"] = {"code": code, "message": search_index.MESSAGES.get(code, "The import failed. See the log of the server.")} if code else None
    return job


def exports(root):
    """Return the folders below root with a finished export, with one that is not finished, and those it cannot read."""
    finished, waiting, closed, seen = [], [], [], 0
    for folder, names, files in os.walk(root, onerror=lambda exc: closed.append(exc.filename)):
        seen += 1
        if "manifest.json" in files and "records" in names:
            finished.append(folder)
        elif "checkpoint.json" in files:
            waiting.append(folder)
        if "manifest.json" in files or "checkpoint.json" in files or seen > MAX_FOLDERS or (
                len(Path(folder).relative_to(root).parts) >= MAX_DEPTH):
            names.clear()
        names.sort()
    return finished, waiting, closed


def problems(root):
    """Name the exports that cannot be indexed: not finished or not copied in full, and not readable."""
    finished, waiting, broken = exports(root)
    for folder in finished:
        try:
            folder.encode("utf-8")
            if not search_index.complete(folder, _describe(folder)[0]):
                waiting.append(folder)
        except Exception:   # Whatever is wrong with one export, the others count.
            broken.append(folder)
    return tuple([os.path.relpath(folder, root).encode("utf-8", "replace").decode() for folder in folders[:100]]
                 for folders in (waiting, broken))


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
        require((folder / "manifest.json").is_file(), "EXPORT_INCOMPLETE")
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
            # Asked for by name, an export comes back after its program was removed.
            wanted = not old or again and (old[0] == "done" and not _indexed(index, "manifest", digest)
                                           or old[0] == "skipped" and not _indexed(index, "name", details["program"]))
        if wanted:
            db.execute(f"REPLACE INTO job VALUES ({', '.join('?' * len(COLUMNS))})",
                       (digest, str(folder.relative_to(root)), details["program"], details["revision"], details["exported"],
                        "queued", 0, sum(details["records"].values()), None, None, _now(), attempts))
        return _shown(db.execute("SELECT * FROM job WHERE id = ?", (digest,)).fetchone())


def _indexed(index, column, value):
    try:
        with search_index.opened(index) as db:
            return db.execute(f"SELECT 1 FROM program WHERE {column} = ?", (value,)).fetchone() is not None
    except Problem:
        return False


def job(index, number):
    with _opened(index) as db:
        row = db.execute("SELECT * FROM job WHERE id = ?", (number,)).fetchone()
    require(row, "JOB_UNKNOWN")
    return _shown(row)


def jobs(index):
    """The latest jobs, those that still need work first."""
    with _opened(index) as db:
        return [_shown(row) for row in db.execute(
            "SELECT * FROM job ORDER BY state IN ('done', 'skipped'), updated DESC, id LIMIT ?", (MAX_JOBS,))]


def pending(index):
    """How many exports still wait for the index."""
    with _opened(index) as db:
        return db.execute("SELECT count(*) FROM job WHERE state IN ('queued', 'running')").fetchone()[0]


def scan(index, root):
    """Queue every finished export that has no job yet. problems() names the ones that cannot be used."""
    root = Path(root).resolve()
    for folder in exports(root)[0]:
        with contextlib.suppress(Exception):
            submit(index, root, os.path.relpath(folder, root), again=False)
    # A failure of an export that is gone, or that was made again, is of no use to anyone.
    with _opened(index) as db:
        for number, export in db.execute("SELECT id, export FROM job WHERE state = 'failed'").fetchall():
            now = None
            with contextlib.suppress(Exception):
                now = _describe(root / export)[1]
            if now != number:
                db.execute("DELETE FROM job WHERE id = ?", (number,))


def crashed(index):
    """Count that the process ended in the middle of an import. A normal stop of the server does not count."""
    with _opened(index) as db:
        db.execute("UPDATE job SET attempts = attempts + 1, state = 'queued' WHERE state = 'running'")


def settle(index):
    """Forget the jobs when somebody deleted the index or put back an older copy. They would say that all is done."""
    with search_index.opened(index, write=True) as db, _opened(index) as jobs_:
        identity, generation = db.execute("SELECT identity, generation FROM state").fetchone()
        before = jobs_.execute("SELECT identity, generation FROM belongs").fetchone()
        if before == (identity, generation):
            return
        with search_index.transaction(jobs_):
            if not before or before[0] != identity or before[1] > generation:
                jobs_.execute("DELETE FROM job")
            jobs_.execute("DELETE FROM belongs")
            jobs_.execute("INSERT INTO belongs VALUES (?, ?)", (identity, generation))


def work(index, root):
    """Run the queued jobs until none is left. Of two revisions the later one goes first, and the other is skipped."""
    ran = []
    looked = time.monotonic()
    while True:
        with _opened(index) as db:
            row = db.execute("SELECT id, export, attempts FROM job WHERE state IN ('queued', 'running') "
                             "ORDER BY revision DESC, exported DESC, id LIMIT 1").fetchone()
            if not row:
                return ran

            def note(**values):
                db.execute(f"UPDATE job SET {', '.join(f'{name} = ?' for name in values)}, updated = ? WHERE id = ?",
                           (*values.values(), _now(), row[0]))

            def progress(done):
                nonlocal looked
                note(done=done)
                # A long import must not hide what arrives meanwhile.
                if time.monotonic() - looked > PAUSE:
                    with contextlib.suppress(Exception):
                        scan(index, root)
                    looked = time.monotonic()

            if row[2] >= ATTEMPTS:
                # The process can also have ended between the import and the note about it.
                note(**dict(state="done") if _indexed(index, "manifest", row[0]) else dict(state="failed", error="IMPORT_FAILED"))
                continue
            note(state="running", done=0)
            try:
                folder = Path(root) / row[1]
                require(folder.is_dir(), "EXPORT_UNKNOWN")
                # The folder can hold another export by now. That one has a job of its own.
                require(search_index.read_manifest(folder)[1] == row[0], "EXPORT_INVALID")
                result = search_index.add(index, folder, progress)
                note(state="done", done=result["added"] + result["updated"] + result["kept"], result=json.dumps(result))
            except Problem as exc:
                note(state="skipped" if exc.code == "EXPORT_OLDER" else "failed", error=exc.code, attempts=row[2] + 1)
            except Exception:
                traceback.print_exc()
                note(state="failed", error="IMPORT_FAILED", attempts=row[2] + 1)
        ran.append(row[0])


def watch(index, root, pause=PAUSE):
    """Index what appears in the folder, for as long as the process that started this one lives."""
    parent = os.getppid()
    # A job that a stop cut off waits again. Only the one that really runs may then be blamed for a crash.
    with _opened(index) as db:
        db.execute("UPDATE job SET state = 'queued' WHERE state = 'running'")
    while os.getppid() == parent:
        try:
            settle(index)
            scan(index, root)
            work(index, root)
            settle(index)
        except Exception:
            traceback.print_exc()
            with contextlib.suppress(Problem, OSError):
                crashed(index)
        time.sleep(pause)
