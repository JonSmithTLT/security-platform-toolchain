"""Index one approved saved listing with a supplied encoder on a private Linux filesystem."""

import fcntl
import os
import re
import sqlite3
import stat
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

from commands import saved_changes, saved_search
from commands.ghidra_reader import profile as reader
from commands.vector_recovery import Recovery, SQLitePoints, SQLiteSharedPoints, fingerprint, member_batches, reopen, sha
from common import spt_export as export
from common.spt_export import InvalidExport, require
from common.write_export import encode


SCHEMA = """
CREATE TABLE IF NOT EXISTS binding (scope TEXT, destination TEXT, backend TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS jobs (
    job TEXT PRIMARY KEY, request TEXT, meta BLOB, base INTEGER, attempt INTEGER,
    state TEXT, progress BLOB, checked TEXT
);
CREATE TABLE IF NOT EXISTS members (
    job TEXT, n INTEGER, id TEXT, start INTEGER, raw BLOB, sha TEXT, input_sha TEXT,
    PRIMARY KEY(job, n), UNIQUE(job, id)
);
CREATE TABLE IF NOT EXISTS digests (key TEXT PRIMARY KEY, sha TEXT);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, vector BLOB);
CREATE TABLE IF NOT EXISTS links (job TEXT, id TEXT, point TEXT, sha TEXT, PRIMARY KEY(job, id));
CREATE TABLE IF NOT EXISTS publications (revision INTEGER PRIMARY KEY, job TEXT);
"""


def _approved(snapshot, store, receipt):
    """Bind both immutable inputs to the independently retained import or refresh receipt."""
    require(type(receipt) is dict and type(receipt["listed_function_count"]) is int, "invalid receipt")
    source = receipt["source"]
    args = SimpleNamespace(directory=snapshot, server=source["server"], repository=source["repository"],
                           path=source["program_path"], revision=source["revision"],
                           listed_functions=receipt["listed_function_count"],
                           manifest_sha256=receipt["manifest_sha256"],
                           reader_build_sha256=receipt["producer"]["version"].rpartition("+")[-1],
                           reader_profile_sha256=receipt["reader_profile_sha256"])
    selected = saved_search.selection(args)
    parts, meta = saved_search.check_header(args, selected)
    manifest = export.decode(export.read_small(snapshot / "manifest.json"))
    evidence, = (item for item in manifest["artifacts"] if item["path"] == saved_changes.EVIDENCE)
    index = store / (args.manifest_sha256 + ".sqlite")
    require(store.is_dir() and not store.is_symlink() and index.is_file() and not index.is_symlink()
            and reader.digest(index) == receipt["index_sha256"], "wrong listing index digest")
    with saved_search.read_only(index) as db:
        require(saved_search.metadata(db, meta) == meta, "wrong listing metadata")
        expected = {**meta, "index_sha256": receipt["index_sha256"]}
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='refresh' AND type='table'").fetchone():
            (report,), = db.execute("SELECT value FROM refresh")
            expected["refresh"] = export.decode(report)
        require(reader.profile_id(receipt) == reader.profile_id(expected), "wrong listing receipt")
    return index, parts, {**meta, "index_sha256": receipt["index_sha256"], "source_sha256": evidence["sha256"]}


def _members(snapshot, index, parts, meta, maximum):
    # Never use the text delta as an inventory. An unchanged input may have lost its point.
    with saved_search.read_only(index) as db:
        entries = db.execute("SELECT n, id, start, raw, sha FROM functions ORDER BY n")
        for row, _, text in saved_search.listing(snapshot, parts, meta):
            require(row == entries.fetchone(), "listing and export disagree")
            raw = text.encode("utf-8")
            require(len(raw) <= maximum, "encoder input exceeds profile limit")
            yield (*row, sha(raw))
        require(entries.fetchone() is None, "unexpected listing rows")
    export.check_manifest(export.inventory(snapshot), meta["manifest_sha256"])
    require(reader.digest(index) == meta["index_sha256"], "listing changed during verification")


class WriterBusy(InvalidExport):
    """Another process owns the worker lock."""


class Collection:
    """One private program and one writer. Supply a fetch/put adapter or use SQLite."""

    def __init__(self, state_dir, profile, *, points=None, shared_vectors=False):
        require(type(shared_vectors) is bool and not (shared_vectors and points is not None)
                and not isinstance(points, SQLiteSharedPoints), "shared vectors require local storage")
        self.root = Path(state_dir)
        self.profile_sha256 = fingerprint(profile)
        self.dimensions = profile["dimensions"]
        self.maximum = profile["max_input_bytes"]
        self.local = points is None
        self.shared_vectors = shared_vectors
        backend = "sqlite-shared-v1" if shared_vectors else ("sqlite" if self.local else "adapter")
        self.boundary = (profile["scope"], profile["destination"], backend)
        self.points = points
        self.db = None
        self.fd = None
        self.busy = False

    def _progress(self, total):
        stats = dict(pending=total, verified=0, document_inputs=0, cache_hits=0,
                     point_writes=0, receipt_writes=0, receipt_repairs=0)
        if self.shared_vectors:
            stats.update(vector_writes=0, vector_reuses=0)
        return stats

    def __enter__(self):
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        if os.fstat(self.fd).st_mode & 0o077:
            os.close(self.fd)
            self.fd = None
            raise InvalidExport("expected a private state directory with mode 0700")
        return self

    def __exit__(self, *args):
        try:
            if self.db is not None:
                self.db.close()
                self.db = None
            if self.local and self.points is not None:
                self.points.close()
                self.points = None
        finally:
            os.close(self.fd)
            self.fd = None

    @contextmanager
    def _writer(self):
        require(self.fd is not None and not self.busy, "collection is closed or busy")
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WriterBusy("another writer is active") from None
        self.busy = True
        try:
            yield
        finally:
            self.busy = False
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def _check_binding(self, db, source):
        binding = db.execute("SELECT scope, destination, backend, source FROM binding").fetchall()
        require(len(binding) == 1 and binding[0][3], "missing collection binding")
        require(binding[0][:3] == self.boundary, "wrong collection scope, destination or storage mode")
        require(source is None or binding[0][3] == source, "use a separate collection for this program")

    def _open(self, *, source=None, allow_empty=False):
        require(self.fd is not None, "collection is closed")
        state = self.root / "state.sqlite"
        points = self.root / "points.sqlite"
        paths = (state, points) if self.local else (state,)
        names = set(os.listdir(self.fd))
        # A surviving database or journal rules out a fresh collection.
        fresh = not any(path.name + suffix in names for path in paths
                        for suffix in ("", "-journal", "-wal", "-shm"))
        if fresh:
            require(self.db is None, "missing collection files")
            require(not self.shared_vectors or not names, "expected an empty shared vector directory")
            if allow_empty:
                return False
            require(source is not None, "missing collection files")
            db = sqlite3.connect(state)
        else:
            for path in paths:
                require(path.name in names, "incomplete collection files")
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "invalid state file")
                require(info.st_size > 0, "empty collection file")
            if self.db is not None:
                self._check_binding(self.db, source)
                return True
            db = reopen(state, {"binding", "jobs", "members", "digests", "cache", "links", "publications"})
        try:
            if fresh:
                # Bind before staging so a rejected listing can be retried without an unbound ledger.
                with db:
                    db.executescript("BEGIN;\n" + SCHEMA)
                    db.execute("INSERT INTO binding VALUES (?, ?, ?, ?)", (*self.boundary, source))
                    if self.shared_vectors:
                        db.execute("CREATE TABLE point_set (id BLOB NOT NULL)")
                        db.execute("INSERT INTO point_set VALUES (randomblob(16))")
            self._check_binding(db, source)
            if self.shared_vectors:
                # Two valid databases from different collections can have the same
                # program, scope and destination. Do not combine their histories.
                ids = db.execute("SELECT id FROM point_set").fetchall()
                require(len(ids) == 1 and type(ids[0][0]) is bytes and len(ids[0][0]) == 16,
                        "invalid shared store identity")
                self.points = SQLiteSharedPoints(points, ids[0][0], create=fresh)
            elif self.local:
                self.points = SQLitePoints(points, create=fresh)
        except Exception:
            db.close()
            raise
        self.db = db
        return True

    def _stage(self, job, snapshot, store, receipt, *, checkpoint=None):
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", job), "invalid job ID")
        require(not any(self.root.resolve().is_relative_to(path.resolve()) for path in (snapshot, store)),
                "state must be outside the export and index directories")
        index, parts, meta = _approved(snapshot, store, receipt)
        meta["profile_sha256"] = self.profile_sha256
        key = reader.profile_id([receipt, self.profile_sha256])
        self._open(source=meta["source_id"])
        with self.db:
            old = self.db.execute("SELECT request, meta FROM jobs WHERE job=?", (job,)).fetchone()
            entries = _members(snapshot, index, parts, meta, self.maximum)
            if old is None:
                self.db.execute("INSERT INTO jobs VALUES (?, ?, ?, ?, 0, 'prepared', ?, NULL)",
                                (job, key, encode(meta), self.active()["revision"],
                                 encode(self._progress(meta["listed_function_count"]))))
                self.db.executemany("INSERT INTO members VALUES (?, ?, ?, ?, ?, ?, ?)",
                                    ((job, *entry) for entry in entries))
            else:
                require(old[0] == key and export.decode(old[1]) == meta, "job belongs to another request")
                for group in member_batches(self.db, job):
                    if checkpoint:
                        checkpoint()
                    for row in group:
                        require(row == next(entries, None), "damaged stored member")
                require(next(entries, None) is None, "unexpected listing member")
        return Recovery(self.db, self.points, job, meta, self.dimensions)

    def inputs(self, job, snapshot, store, receipt, output):
        """Write a new JSONL file containing only missing encoder inputs."""
        require(not any(output.resolve().is_relative_to(path.resolve()) for path in (self.root, snapshot, store)),
                "choose an output outside the collection, export and index directories")
        with self._writer():
            recovery = self._stage(job, snapshot, store, receipt)
            count = 0
            with tempfile.NamedTemporaryFile(dir=output.parent) as stage:
                for record in recovery.inputs():
                    stage.write(encode(record))
                    count += 1
                stage.flush()
                os.link(stage.name, output)
            return {"job_id": job, "profile_sha256": self.profile_sha256, "missing_inputs": count}

    def sync(self, job, snapshot, store, receipt, embed):
        """Recheck all points. Only send confirmed misses without cached vectors to embed."""
        with self._writer():
            recovery = self._stage(job, snapshot, store, receipt)
            stats = self._progress(recovery.meta["listed_function_count"])
            with self.db:
                self.db.execute("UPDATE jobs SET attempt=attempt+1, state='pending', progress=?, checked=NULL "
                                "WHERE job=?", (encode(stats), job))
            try:
                recovery.reconcile(embed, stats)
                require(stats["pending"] == 0, "incomplete verification")
            except Exception:
                with self.db:
                    self.db.execute("UPDATE jobs SET state='incomplete', progress=? WHERE job=?", (encode(stats), job))
                raise
            with self.db:
                self.db.execute("UPDATE jobs SET state='ready' WHERE job=?", (job,))
            return self.status(job)

    def active(self):
        if not self._open(allow_empty=True):
            return {"revision": 0, "job_id": None}
        row = self.db.execute("SELECT revision, job FROM publications ORDER BY revision DESC LIMIT 1").fetchone()
        return {"revision": row[0] if row else 0, "job_id": row[1] if row else None}

    def _record(self, job):
        self._open()
        row = self.db.execute("SELECT meta, base, attempt, state, progress, checked FROM jobs WHERE job=?",
                              (job,)).fetchone()
        require(row is not None, "unknown job")
        meta = export.decode(row[0])
        require(meta["profile_sha256"] == self.profile_sha256, "wrong encoder profile")
        return meta, {"job_id": job, "base_revision": row[1], "attempt": row[2], "state": row[3],
                      "checked_record_id": row[5], **export.decode(row[4])}

    def status(self, job):
        meta, status = self._record(job)
        return {**meta, **status}

    def _measure(self, job, queries, *, limit):
        """Read only the named ready job. The active publication can change independently."""
        meta, status = self._record(job)
        require(status["state"] == "ready", "job is not ready")
        recovery = Recovery(self.db, self.points, job, meta, self.dimensions)
        for hits in recovery.ranked(queries, limit):
            yield {**meta, "job_id": job, "records": hits}

    def query(self, job, query_vector, *, limit=5, expected_record_id=None):
        """Require a unique first hit for a control query. Pass None for the active job."""
        with (self._writer() if expected_record_id is not None else nullcontext()):
            current = self.active()
            if job is None:
                job = current["job_id"]
            meta, status = self._record(job)
            require(status["state"] == "ready" or current["job_id"] == job, "job is not ready")
            if expected_record_id is not None:
                with self.db:
                    self.db.execute("UPDATE jobs SET checked=NULL WHERE job=?", (job,))
            recovery = Recovery(self.db, self.points, job, meta, self.dimensions)
            # A one-hit control still needs the runner-up. Preserve the original limit
            # validation for non-integer inputs and rank ordinary searches as before.
            check_one = expected_record_id is not None and type(limit) is int and limit == 1
            hits = recovery.search(query_vector, 2 if check_one else limit)
            if expected_record_id is not None:
                require(hits and hits[0]["record_id"] == expected_record_id, "unexpected first hit")
                require(len(hits) == 1 or hits[0]["score"] > hits[1]["score"], "ambiguous first hit")
                hits = hits[:limit]
                with self.db:
                    self.db.execute("UPDATE jobs SET checked=? WHERE job=?", (expected_record_id, job))
            return {**meta, "job_id": job, "records": hits, "query_vectors": 1, "document_inputs": 0}

    def activate(self, job, *, expected_revision, rollback=False):
        """Compare and advance the local publication revision, including on rollback."""
        with self._writer():
            meta, status = self._record(job)
            current = self.active()
            require(type(expected_revision) is int and expected_revision >= 0 and type(rollback) is bool,
                    "invalid activation")
            if current == {"revision": expected_revision + 1, "job_id": job}:
                return current
            require(status["state"] == "ready" and status["checked_record_id"], "verify a known hit first")
            require(current["revision"] == expected_revision and current["job_id"] != job, "stale publication")
            if rollback:
                require(self.db.execute("SELECT 1 FROM publications WHERE job=?", (job,)).fetchone(),
                        "rollback requires a previous publication")
            else:
                require(status["base_revision"] == expected_revision, "stale candidate")
                if current["job_id"] is not None:
                    raw, = self.db.execute("SELECT meta FROM jobs WHERE job=?", (current["job_id"],)).fetchone()
                    require(meta["source"]["revision"] >= export.decode(raw)["source"]["revision"],
                            "select an explicit rollback for an older revision")
            recovery = Recovery(self.db, self.points, job, meta, self.dimensions)
            for _ in recovery.verified():
                pass
            with self.db:
                self.db.execute("INSERT INTO publications VALUES (?, ?)", (expected_revision + 1, job))
            return self.active()


if __name__ == "__main__":
    from commands.vector_cli import main

    os.umask(0o077)
    raise SystemExit(main(Collection))
