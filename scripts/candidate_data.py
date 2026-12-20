#!/usr/bin/env -S python3.11 -I -B
"""Prepare an independent, dated candidate index or verify it without writing to it."""

import argparse
from contextlib import closing, contextmanager
from datetime import datetime, date, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import sys
import tempfile


FORMAT = "spt.candidate-data/1"
VERSION = "1.0.0"
INDEX = "index.sqlite"
MANIFEST = "snapshot.json"
COLUMNS = {
    "metadata": "key value",
    "packages": "ecosystem name cve source ranges_json",
    "aliases": "alias cve",
    "vulnerabilities": "cve summary published modified cvss_score cvss_severity cvss_vector "
                       "source_nvd source_osv source_ghsa source_kev",
    "epss": "cve epss percentile",
    "kev": "cve vendor_project product vulnerability_name date_added",
}


class SnapshotError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def require(condition, code, message):
    if not condition:
        raise SnapshotError(code, message)


def age(as_of, source):
    require(isinstance(source, str) and source.isprintable() and 0 < len(source) <= 160
            and source.strip() == source, "DATA_INVALID", "Give the snapshot a short source identifier.")
    try:
        issued = date.fromisoformat(as_of)
    except (TypeError, ValueError) as exc:
        raise SnapshotError("DATA_INVALID", "Supply the source date as YYYY-MM-DD in UTC.") from exc
    require(issued.isoformat() == as_of, "DATA_INVALID", "Supply the source date as YYYY-MM-DD in UTC.")
    days = (datetime.now(timezone.utc).date() - issued).days
    require(days >= 0, "DATA_FUTURE", "Check the source date and the receiver's UTC clock.")
    return days


def stamp(path):
    require(not path.is_symlink() and path.absolute() == path.resolve(), "DATA_INVALID",
            "Use a regular file in a direct path without links or '..'.")
    require(path.exists(), "DATA_MISSING", f"Restore the missing {path.name}.")
    require(path.is_file(), "DATA_INVALID", "Use regular snapshot files.")
    st = path.stat()
    require(st.st_nlink == 1, "DATA_INVALID", "Use independent, single-link snapshot files.")
    return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns


def stamp_snapshot(folder):
    require(not folder.is_symlink(), "DATA_INVALID", "Use a snapshot without links.")
    require(folder.exists(), "DATA_MISSING", "Provide the approved candidate data directory.")
    require(folder.is_dir(), "DATA_INVALID", "Select the complete candidate data directory.")
    manifest, index = stamp(folder / MANIFEST), stamp(folder / INDEX)
    require({path.name for path in folder.iterdir()} == {INDEX, MANIFEST} and 0 < manifest[2] <= 4096,
            "DATA_INVALID", "Transfer only the index and its small snapshot manifest.")
    return manifest, index


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def reader(index, *, preparing=False):
    uri = index.absolute().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        tables = {name for name, in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table, names in COLUMNS.items():
            fields = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")} if table in tables else set()
            require(set(names.split()) <= fields, "DATA_INCOMPATIBLE", f"Restore the {VERSION} {table} table.")
        versions = conn.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchmany(2)
        require(versions == [(VERSION,)], "DATA_INCOMPATIBLE", f"Use index schema {VERSION}.")
        require(conn.execute("SELECT 1 FROM packages WHERE length(trim(name))>0 LIMIT 1").fetchone(),
                "DATA_INVALID", "Use an index with package data.")
        if preparing:
            require(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], "DATA_INVALID",
                    "Rebuild a complete SQLite index.")
        yield conn


@contextmanager
def open_snapshot(data: Path, data_sha256: str, max_age_days: int):
    """Authenticate the manifest and every index byte before executing a lookup."""
    require(type(max_age_days) is int and max_age_days >= 0, "DATA_POLICY",
            "Set --max-age-days to a nonnegative whole number of UTC days.")
    require(isinstance(data_sha256, str) and re.fullmatch("[0-9a-f]{64}", data_sha256),
            "DATA_MISMATCH", "Supply the independent lower-case manifest SHA-256.")
    try:
        previous = stamp_snapshot(data)
        raw = (data / MANIFEST).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == data_sha256, "DATA_MISMATCH",
                "Check the approved digest and transfer the complete snapshot again.")
        meta = json.loads(raw)
        require(isinstance(meta, dict) and set(meta) == {
            "format", "as_of", "source", "schema_version", "index_bytes", "index_sha256",
        } and raw == encode(meta), "DATA_INVALID", "Use the sender's original snapshot manifest.")
        require(meta["format"] == FORMAT and meta["schema_version"] == VERSION, "DATA_INCOMPATIBLE",
                f"Select {FORMAT} with index schema {VERSION}.")
        days = age(meta["as_of"], meta["source"])
        require(days <= max_age_days, "DATA_STALE", f"Index age is {days} days. Select a current snapshot.")
        require(type(meta["index_bytes"]) is int and meta["index_bytes"] == previous[1][2]
                and meta["index_sha256"] == sha(data / INDEX), "DATA_MISMATCH",
                "Restore the original index and its matching manifest.")
        with reader(data / INDEX) as conn:
            yield conn, dict(meta, age_days=days, max_age_days=max_age_days, data_sha256=data_sha256)
        require(previous == stamp_snapshot(data), "DATA_MISMATCH", "Use a stable, read-only data directory.")
    except (OSError, RuntimeError, sqlite3.Error, ValueError, RecursionError) as exc:
        raise SnapshotError("DATA_INVALID", "Inspect the approved SQLite index and manifest.") from exc


def encode(meta):
    return (json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n").encode()


def closed_index(index):
    state = stamp(index)
    require(not any(os.path.lexists(str(index) + suffix) for suffix in ("-wal", "-shm", "-journal")),
            "DATA_INVALID", "Close all writers and checkpoint the index before preparing it.")
    return state


def prepare(index: Path, output: Path, as_of: str, source: str):
    """Publish a complete snapshot into a new directory on a Linux sender."""
    # Only a checkout sender needs the publication helper. Readers use the standard library alone.
    if __name__ == "__main__":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.research_delivery import publish

    age(as_of, source)
    try:
        require(output.absolute() == output.resolve() and output.parent.is_dir() and not os.path.lexists(output),
                "NEW_DIRECTORY", "Choose an unused directory name in an existing, unlinked parent.")
        state = closed_index(index)
        with tempfile.TemporaryDirectory(dir=output.parent) as staging:
            folder = Path(staging) / "snapshot"
            folder.mkdir(mode=0o700)
            copy = folder / INDEX
            shutil.copyfile(index, copy)
            require(state == closed_index(index) and copy.stat().st_size == state[2], "DATA_MISMATCH",
                    "Prepare a snapshot only from a stable, closed database.")
            with reader(copy, preparing=True):
                pass
            raw = encode(dict(format=FORMAT, schema_version=VERSION, source=source, as_of=as_of,
                              index_bytes=state[2], index_sha256=sha(copy)))
            (folder / MANIFEST).write_bytes(raw)
            publish(folder, output)
            return hashlib.sha256(raw).hexdigest()
    except (OSError, RuntimeError, sqlite3.Error) as exc:
        raise SnapshotError("DATA_INVALID", "Check disk space, output access and the SQLite index.") from exc


def fixture(output):
    """Create a self-contained sender example with one synthetic package name."""
    init = runpy.run_path(str(Path(__file__).with_name("build-cve-index.py")))["init_db"]
    with tempfile.TemporaryDirectory() as temp:
        index = Path(temp) / INDEX
        with closing(sqlite3.connect(index)) as conn:
            init(conn)
            conn.execute("INSERT INTO packages VALUES ('PyPI','spt-sample','demo-1','fixture','[]')")
            conn.commit()
        return prepare(index, output, datetime.now(timezone.utc).date().isoformat(), "fixture")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    send = sub.add_parser("prepare", help="copy a closed index from the checkout sender", allow_abbrev=False)
    send.add_argument("--index", type=Path, required=True)
    send.add_argument("--as-of", required=True, help="source date, YYYY-MM-DD UTC")
    send.add_argument("--source", required=True, help="public source identifier")
    send.add_argument("--output", type=Path, required=True)
    sample = sub.add_parser("fixture", help="send a synthetic example from a checkout", allow_abbrev=False)
    sample.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("verify", help="check a received index without changing it", allow_abbrev=False)
    check.add_argument("--data", type=Path, required=True)
    check.add_argument("--data-sha256", required=True)
    check.add_argument("--max-age-days", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            with open_snapshot(args.data, args.data_sha256, args.max_age_days) as (_, result):
                pass
        else:
            digest = (fixture(args.output) if args.command == "fixture" else
                      prepare(args.index, args.output, args.as_of, args.source))
            result = dict(data_sha256=digest, snapshot=str(args.output))
    except (SnapshotError, OSError, sqlite3.Error, ImportError) as exc:
        error = dict(code=getattr(exc, "code", "DATA_INVALID"), message=str(exc))
        print(json.dumps(dict(status="error", result=None, error=error)))
        return 1
    print(json.dumps(dict(status="ok", result=result, error=None)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
