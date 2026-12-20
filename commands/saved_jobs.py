"""Local job control for one authorized saved program and encoder profile."""

import re
import sqlite3
from copy import deepcopy
from functools import wraps
from pathlib import Path

from commands.ghidra_reader.config import ReaderError
from commands.ghidra_reader.profile import profile_id
from commands.saved_vectors import Collection, WriterBusy
from commands.vector_recovery import fingerprint
from common.spt_export import InvalidExport, require
from common.write_export import encode


class _Conflict(Exception):
    pass


class _Cancelled(Exception):
    pass


def _match(condition):
    if not condition:
        raise _Conflict


def _counter(value):
    require(type(value) is int and 0 <= value < 2**63 - 1, "invalid counter")


def _operation(method):
    """Never expose adapter diagnostics, credentials, or filesystem paths in replies."""
    @wraps(method)
    def call(*args, **kwargs):
        try:
            result = method(*args, **kwargs)
        except WriterBusy:
            code = "WRITER_BUSY"
        except _Conflict:
            code = "JOB_CONFLICT"
        except (InvalidExport, ValueError, KeyError, TypeError, AttributeError, ReaderError,
                RecursionError, OverflowError):
            code = "INVALID_REQUEST_OR_DATA"
        except (OSError, sqlite3.Error):
            code = "STORAGE_UNAVAILABLE"
        except Exception:
            code = "OPERATION_FAILED"
        else:
            return {"status": "ok", "result": result, "error": None}
        return {"status": "error", "result": None, "error": {"code": code}}
    return call


def _job_id(job):
    require(type(job) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", job), "invalid job ID")


def _status(collection, job):
    _job_id(job)
    report = collection.status(job)
    report["failure"] = report.get("failure") if report["state"] == "incomplete" else None
    return report


def _request(collection, job):
    if collection._open(allow_empty=True):
        row = collection.db.execute("SELECT request FROM jobs WHERE job=?", (job,)).fetchone()
        if row:
            return row[0]
    return None


def _acknowledge(db, job, attempt):
    with db:
        db.execute("UPDATE jobs SET state='cancelled' WHERE job=? AND attempt=? AND state='cancelling'",
                   (job, attempt))


def _run(collection, job, snapshot, store, receipt, embed, attempt, stats):
    """Caller holds the worker lock. The controller can only request a stop."""
    db = collection.db

    def checkpoint():
        row = db.execute("SELECT state FROM jobs WHERE job=? AND attempt=?", (job, attempt)).fetchone()
        if row == ("cancelling",):
            raise _Cancelled
        require(row == ("pending",), "unexpected worker state")

    failure = "CHECK_LISTING"
    try:
        checkpoint()
        recovery = collection._stage(job, snapshot, store, receipt, checkpoint=checkpoint)
        failure = "CHECK_ENCODER_OR_POINTS"
        recovery.reconcile(embed, stats, checkpoint=checkpoint)
        require(stats["pending"] == 0, "incomplete verification")
    except _Cancelled:
        _acknowledge(db, job, attempt)
    except Exception:
        # A failed operation can have durable effects. Reconcile uncertain writes on resume.
        with db:
            db.execute("UPDATE jobs SET state='incomplete', progress=? WHERE job=?",
                       (encode({**stats, "failure": {"code": failure}}), job))
    else:
        # A cancellation can also win between the last checkpoint and this transaction.
        with db:
            db.execute("UPDATE jobs SET state=CASE WHEN state='cancelling' THEN 'cancelled' ELSE 'ready' END "
                       "WHERE job=? AND attempt=? AND state IN ('pending', 'cancelling')", (job, attempt))
    return _status(collection, job)


class SavedJobs:
    """A synchronous local API. The application owns dispatch, identity and access checks."""

    def __init__(self, state, profile, *, points=None, shared_vectors=False):
        self._state = Path(state)
        self._profile = deepcopy(profile)
        self.profile_sha256 = fingerprint(self._profile)
        self._points = points
        self._shared_vectors = shared_vectors

    def _open(self):
        return Collection(self._state, self._profile, points=self._points, shared_vectors=self._shared_vectors)

    @_operation
    def submit(self, job, snapshot, store, receipt, selection, *, expected_revision):
        """Verify and stage a listing without calling a model. The occurrence ID is the job ID."""
        _job_id(job)
        _counter(expected_revision)
        require(type(selection) is dict and set(selection) == {"server", "repository", "program_path", "revision"}
                and type(selection["revision"]) is int and selection == receipt["source"], "wrong selection")
        key = profile_id([receipt, self.profile_sha256])
        with self._open() as c:
            def replay():
                old = _request(c, job)
                if old is not None:
                    _match(old == key)
                    report = _status(c, job)
                    _match(report["base_revision"] == expected_revision)
                    return report

            existing = replay()
            if existing:
                return existing
            with c._writer():
                existing = replay()
                if existing:
                    return existing
                _match(c.active()["revision"] == expected_revision)
                c._stage(job, Path(snapshot), Path(store), receipt)
                return _status(c, job)

    @_operation
    def status(self, job):
        with self._open() as c:
            return _status(c, job)

    @_operation
    def resume(self, job, snapshot, store, receipt, embed, *, expected_attempt, expected_state):
        """Start one attempt, including after a crash. Replaying the last start is read-only."""
        _job_id(job)
        _counter(expected_attempt)
        require(callable(embed) and expected_state in ("prepared", "pending", "cancelled", "incomplete"),
                "expected runnable state and encoder")
        with self._open() as c, c._writer():
            _match(_request(c, job) == profile_id([receipt, self.profile_sha256]))
            report = _status(c, job)
            if report["attempt"] == expected_attempt + 1:
                return report
            _match(c.active()["revision"] == report["base_revision"])
            snapshot, store = Path(snapshot), Path(store)
            stats = c._progress(report["listed_function_count"])
            with c.db:
                changed = c.db.execute(
                    "UPDATE jobs SET attempt=attempt+1, state='pending', progress=?, checked=NULL "
                    "WHERE job=? AND attempt=? AND state=?",
                    (encode(stats), job, expected_attempt, expected_state))
                _match(changed.rowcount == 1)
            return _run(c, job, snapshot, store, receipt, embed, expected_attempt + 1, stats)

    @_operation
    def cancel(self, job, *, expected_attempt):
        """Request cancellation. A terminal job returns its actual state."""
        _counter(expected_attempt)
        with self._open() as c:
            _match(_status(c, job)["attempt"] == expected_attempt)
            # Serialize only this state transition with SQLite. The worker retains
            # exclusive ownership of the member, point, receipt and publication data.
            with c.db:
                c.db.execute(
                    "UPDATE jobs SET state=CASE WHEN state='pending' THEN 'cancelling' ELSE 'cancelled' END "
                    "WHERE job=? AND attempt=? AND state IN ('prepared', 'pending', 'incomplete')",
                    (job, expected_attempt))
            try:
                with c._writer():
                    # A dead worker cannot acknowledge its own cancellation.
                    _acknowledge(c.db, job, expected_attempt)
            except WriterBusy:
                pass
            report = _status(c, job)
            _match(report["attempt"] == expected_attempt)
            return report

    def _vector(self, query):
        require(type(query) is dict and set(query) == {"profile_sha256", "embedding"}
                and query["profile_sha256"] == self.profile_sha256, "wrong query profile")
        return query["embedding"]

    @_operation
    def verify(self, job, query, *, expected_record_id):
        """Check a known first hit against the candidate. The caller inspects the evidence."""
        _job_id(job)
        require(type(expected_record_id) is str and expected_record_id, "missing expected record")
        with self._open() as c:
            return c.query(job, self._vector(query), limit=1, expected_record_id=expected_record_id)

    @_operation
    def activate(self, job, *, expected_revision, rollback=False):
        _job_id(job)
        with self._open() as c:
            return c.activate(job, expected_revision=expected_revision, rollback=rollback)

    @_operation
    def active(self):
        with self._open() as c:
            return c.active()

    @_operation
    def search(self, query, *, limit=5):
        """Pin the published job once, including if a different job is activated during the read."""
        with self._open() as c:
            publication = c.active()
            _match(publication["job_id"] is not None)
            result = c.query(publication["job_id"], self._vector(query), limit=limit)
            return {**result, "publication": publication}
