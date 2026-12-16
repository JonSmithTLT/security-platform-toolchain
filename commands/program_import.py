"""Hand off one approved Ghidra export to local keyword and vector storage."""

import os
import re
import sqlite3
import tempfile
from functools import wraps
from pathlib import Path
from types import SimpleNamespace

from commands import saved_changes, saved_search
from commands.ghidra_reader import profile as reader
from commands.ghidra_reader.config import ReaderError
from commands.saved_jobs import SavedJobs, _counter, _job_id, _request
from commands.saved_vectors import _approved
from commands.vector_recovery import sha
from common import spt_export as export
from common.spt_export import require
from common.write_export import encode


class _Rejected(Exception):
    pass


def _expect(condition, code):
    if not condition:
        raise _Rejected(code)


def _value(reply):
    if reply["status"] != "ok":
        raise _Rejected(reply["error"]["code"])
    return reply["result"]


def _operation(method):
    @wraps(method)
    def call(*args, **kwargs):
        try:
            return {"status": "ok", "result": method(*args, **kwargs), "error": None}
        except _Rejected as error:
            code = error.args[0]
        except (OSError, sqlite3.Error):
            code = "STORAGE_UNAVAILABLE"
        except (ReaderError, ValueError, TypeError, AttributeError, OverflowError, KeyError, RecursionError):
            code = "INVALID_REQUEST_OR_DATA"
        except Exception:
            code = "OPERATION_FAILED"
        return {"status": "error", "result": None, "error": {"code": code}}
    return call


def _retained(path, digest):
    """Read only an immutable index pinned by the prior receipt or the job ledger."""
    require(re.fullmatch(reader.DIGEST, digest), "invalid index identity")
    _expect(path.is_file() and not path.is_symlink() and reader.digest(path) == digest, "INDEX_CONFLICT")
    with saved_search.read_only(path) as db:
        meta = saved_search.metadata(db, {})
        receipt = {**meta, "index_sha256": digest}
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='refresh'").fetchone():
            (raw,), = db.execute("SELECT value FROM refresh")
            receipt["refresh"] = export.decode(raw)
        return receipt


def _previous(args, selected, previous):
    if previous is None:
        return None
    args.previous_revision = previous["source"]["revision"]
    args.previous_index_sha256 = previous["index_sha256"]
    args.previous_manifest_sha256 = previous["manifest_sha256"]
    require(type(args.previous_revision) is int, "invalid prior revision")
    expected = saved_changes.previous_selection(args, selected)
    path = args.store / (args.previous_manifest_sha256 + ".sqlite")
    actual = _retained(path, args.previous_index_sha256)
    _expect(reader.profile_id(actual) == reader.profile_id(previous)
            and all(actual[key] == value for key, value in expected.items()), "INDEX_CONFLICT")
    # Each change list refers to its immediate predecessor, without nesting its history.
    return {key: value for key, value in actual.items() if key != "refresh"}


def _build(args, selected, path):
    # The standalone plain import can replace an existing index. Keep every
    # generation immutable here, including if a prior process died before submit.
    with tempfile.TemporaryDirectory(dir=args.store) as tmp:
        staged = Path(tmp) / "listing.sqlite"
        receipt = saved_search.publish(args, selected, staged)
        try:
            os.link(staged, path)
        except FileExistsError:
            _expect(path.is_file() and not path.is_symlink()
                    and reader.digest(path) == receipt["index_sha256"], "INDEX_CONFLICT")
        return receipt


def _cite(job, snapshot, receipt, result):
    meta = {key: value for key, value in receipt.items() if key != "refresh"}
    _expect(result["job_id"] == job and reader.profile_id({key: result[key] for key in meta})
            == reader.profile_id(meta), "JOB_CONFLICT")
    files = export.inventory(Path(snapshot))
    _expect(reader.digest(files["manifest.json"]) == result["manifest_sha256"], "CITATION_MISMATCH")
    with files[saved_changes.EVIDENCE].open("rb") as stream:
        for hit in result["records"]:
            span = hit["evidence"]
            _expect(span["path"] == saved_changes.EVIDENCE and 0 < span["length"] <= export.MAX_JSON,
                    "CITATION_MISMATCH")
            stream.seek(span["offset"])
            raw = stream.read(span["length"])
            _expect(len(raw) == span["length"] and sha(raw) == span["sha256"] and raw == encode(hit["data"])
                    and hit["record_id"] == f"function-{int(hit['data']['address'], 16):x}", "CITATION_MISMATCH")
    return result


class ProgramImport:
    """One authorized program. The caller owns model dispatch and the publication decision."""

    def __init__(self, state, store, profile, *, shared_vectors=False):
        self.state = Path(state).absolute()
        self.store = Path(store).absolute()
        self.jobs = SavedJobs(self.state, profile, shared_vectors=shared_vectors)

    def _key(self, job, source_id=None):
        """Read the submit key without submitting, creating a ledger or confusing a bad state with a new job."""
        _job_id(job)
        with self.jobs._open() as collection:
            if source_id is not None:
                collection._open(source=source_id, allow_empty=True)
            return _request(collection, job)

    def _bound(self, job, receipt):
        _expect(self._key(job) == reader.profile_id([receipt, self.jobs.profile_sha256]), "JOB_CONFLICT")

    @_operation
    def prepare(self, job, snapshot, selection, *, manifest_sha256, reader_build_sha256,
                reader_profile_sha256, listed_functions, expected_revision, previous=None):
        """Validate one export, build or refresh its index, then submit without embedding."""
        _job_id(job)
        _counter(expected_revision)
        require(type(selection) is dict and set(selection) == {"server", "repository", "program_path", "revision"}
                and type(listed_functions) is int, "invalid selection or count")
        args = SimpleNamespace(
            server=selection["server"], repository=selection["repository"], path=selection["program_path"],
            revision=selection["revision"], directory=Path(snapshot), store=self.store,
            manifest_sha256=manifest_sha256, reader_build_sha256=reader_build_sha256,
            reader_profile_sha256=reader_profile_sha256, listed_functions=listed_functions,
            action="import" if previous is None else "refresh", with_index_sha256=True)
        selected = saved_search.selection(args)
        require(self.store.is_dir() and not self.store.is_symlink() and not self.store.stat().st_mode & 0o077,
                "expected a private keyword store")
        roots = [path.resolve() for path in (self.state, self.store, args.directory)]
        require(not any(left.is_relative_to(right) for i, left in enumerate(roots)
                        for j, right in enumerate(roots) if i != j), "overlapping storage")
        path = self.store / (manifest_sha256 + ".sqlite")
        active = _value(self.jobs.active())
        existing = self._key(job, selected["source_id"])
        prior = _previous(args, selected, previous)
        if existing is not None:
            # A lost acknowledgement may arrive after this occurrence was published.
            report = _value(self.jobs.status(job))
            _expect(report["base_revision"] == expected_revision
                    and report["manifest_sha256"] == manifest_sha256, "JOB_CONFLICT")
            _, meta = saved_search.check_header(args, selected)
            receipt = _retained(path, report["index_sha256"])
            _expect(all(receipt[key] == value for key, value in meta.items())
                    and receipt.get("refresh", {}).get("previous") == prior, "JOB_CONFLICT")
        else:
            _expect(active["revision"] == expected_revision, "JOB_CONFLICT")
            if active["job_id"] is not None:
                current = _value(self.jobs.status(active["job_id"]))
                _expect(current["source_id"] == selected["source_id"]
                        and current["source"]["revision"] <= args.revision, "JOB_CONFLICT")
                if prior is not None:
                    _expect(all(current[key] == value for key, value in prior.items()), "JOB_CONFLICT")
            receipt = _build(args, selected, path)
        report = _value(self.jobs.submit(job, args.directory, self.store, receipt, selection,
                                         expected_revision=expected_revision))
        return {"receipt": receipt, "job": report}

    @_operation
    def verify(self, job, snapshot, receipt, query, *, expected_record):
        """Check one independent function control against the candidate and the approved bytes."""
        require(saved_search.FUNCTION.is_valid(expected_record), "invalid function control")
        self._bound(job, receipt)
        index, _, _ = _approved(Path(snapshot), self.store, receipt)
        identifier = f"function-{int(expected_record['address'], 16):x}"
        # Check the entire independent control before SavedJobs records a successful ID check.
        with saved_search.read_only(index) as db:
            row = db.execute("SELECT raw FROM functions WHERE id=?", (identifier,)).fetchone()
            _expect(row and export.decode(row[0]) == expected_record, "CITATION_MISMATCH")
        result = _value(self.jobs.verify(job, query, expected_record_id=identifier))
        _expect(result["records"][0]["data"] == expected_record, "CITATION_MISMATCH")
        return _cite(job, snapshot, receipt, result)

    @_operation
    def publish(self, job, snapshot, receipt, query, *, expected_record, expected_revision, rollback=False):
        """Recheck the control immediately before the conditional publication or rollback."""
        _value(self.verify(job, snapshot, receipt, query, expected_record=expected_record))
        return _value(self.jobs.activate(job, expected_revision=expected_revision, rollback=rollback))

    @_operation
    def search(self, job, snapshot, receipt, query, *, limit=5):
        """Require the selected active job and reopen every cited span before returning results."""
        self._bound(job, receipt)
        result = _value(self.jobs.search(query, limit=limit))
        return _cite(job, snapshot, receipt, result)
