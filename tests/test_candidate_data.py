"""The independently approved index can change without any software update."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys

import pytest

from scripts import candidate_data as data


ROOT = Path(__file__).resolve().parents[1]


def day(offset=0):
    return (datetime.now(timezone.utc).date() + timedelta(days=offset)).isoformat()


def index_file(home, sql=None):
    path = home / "source #1.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        runpy.run_path(str(ROOT / "scripts/build-cve-index.py"))["init_db"](conn)
        conn.execute("INSERT INTO packages VALUES ('PyPI', 'spt-sample', 'demo-1', 'fixture', '[]')")
        if sql:
            conn.execute(sql)
        conn.commit()
    return path


def expect(code):
    return pytest.raises(data.SnapshotError, check=lambda exc: exc.code == code)


def read(folder, digest, days=30):
    with data.open_snapshot(folder, digest, days) as (conn, evidence):
        assert conn.execute("SELECT name FROM packages WHERE name='spt-sample'").fetchone() == ("spt-sample",)
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("UPDATE metadata SET value='other'")
        return evidence


def test_snapshot_replacement_has_independent_approval_and_rollback(tmp_path):
    path = index_file(tmp_path)
    first, second = tmp_path / "first ?", tmp_path / "second #2"
    old_sha = data.sha(path)
    old = data.prepare(path, first, day(-20), "previous")
    assert data.sha(path) == data.sha(first / data.INDEX) == old_sha
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("INSERT INTO packages VALUES ('PyPI', 'spt-extra', 'demo-2', 'fixture', '[]')")
        conn.commit()
    new = data.prepare(path, second, day(), "current")
    assert old != new
    assert data.sha(path) == data.sha(second / data.INDEX) != old_sha
    with data.open_snapshot(second, new, 1) as (conn, _):
        assert conn.execute("SELECT COUNT(*) FROM packages").fetchone() == (2,)
    with data.open_snapshot(first, old, 30) as (conn, _):
        assert conn.execute("SELECT COUNT(*) FROM packages").fetchone() == (1,)
    assert read(first, old)["source"] == "previous"
    with expect("DATA_MISMATCH"):
        read(second, old)
    with expect("DATA_STALE"):
        read(first, old, days=7)
    assert read(second, new, days=1)["data_sha256"] == new
    assert read(first, old)["index_sha256"] == old_sha
    with expect("NEW_DIRECTORY"):
        data.prepare(path, first, day(), "changed")
    assert data.sha(first / data.MANIFEST) == old


@pytest.mark.parametrize("sql,code", [
    ("UPDATE metadata SET value='2'", "DATA_INCOMPATIBLE"),
    ("DELETE FROM metadata", "DATA_INCOMPATIBLE"),
    ("DROP TABLE epss", "DATA_INCOMPATIBLE"),
    ("ALTER TABLE packages RENAME COLUMN source TO other", "DATA_INCOMPATIBLE"),
    ("DELETE FROM packages", "DATA_INVALID"),
])
def test_incompatible_sender_publishes_nothing(tmp_path, sql, code):
    path = index_file(tmp_path, sql)
    with expect(code):
        data.prepare(path, tmp_path / "output", day(), "fixture")
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("fault,code", [
    ("-wal", "DATA_INVALID"), ("-shm", "DATA_INVALID"), ("-journal", "DATA_INVALID"),
    ("corrupt", "DATA_INVALID"), ("missing", "DATA_MISSING"), ("linked", "DATA_INVALID"),
    ("hardlink", "DATA_INVALID"),
    ("future", "DATA_FUTURE"), ("source", "DATA_INVALID"), ("date", "DATA_INVALID"),
])
def test_prepare_requires_a_closed_stable_source(tmp_path, fault, code):
    path = index_file(tmp_path)
    if fault.startswith("-"):
        Path(str(path) + fault).touch()
    elif fault == "missing":
        path = tmp_path / "absent"
    elif fault == "hardlink":
        (tmp_path / "other").hardlink_to(path)
    elif fault == "linked":
        link = tmp_path / "link"
        link.symlink_to(path)
        path = link
    elif fault == "corrupt":
        path.write_bytes(b"invalid")
    as_of = "20261201" if fault == "date" else day(2 if fault == "future" else 0)
    with expect(code):
        data.prepare(path, tmp_path / "output", as_of, "" if fault == "source" else "fixture")
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("fault,code", [
    ("extra", "DATA_INVALID"), ("moved", "DATA_MISSING"), ("truncated", "DATA_MISMATCH"),
    ("index-link", "DATA_INVALID"), ("manifest-link", "DATA_INVALID"),
    ("swapped", "DATA_MISMATCH"), ("changed", "DATA_MISMATCH"), ("link", "DATA_INVALID"),
    ("format", "DATA_INCOMPATIBLE"), ("duplicate", "DATA_INVALID"), ("future", "DATA_FUTURE"),
    ("unsupported", "DATA_INCOMPATIBLE"), ("active", "DATA_MISMATCH"),
])
def test_receiver_rejects_mixed_or_incompatible_snapshots(tmp_path, fault, code):
    folder = tmp_path / "snapshot"
    source = index_file(tmp_path)
    digest = data.prepare(source, folder, day(), "example")
    index, manifest = folder / data.INDEX, folder / data.MANIFEST
    if fault == "extra":
        (folder / "index.sqlite-wal").touch()
    elif fault in ("index-link", "manifest-link"):
        (tmp_path / "other").hardlink_to(index if fault == "index-link" else manifest)
    elif fault == "moved":
        index.rename(folder / "other.sqlite")
    elif fault == "link":
        index.rename(folder / "original")
        index.symlink_to(source)
    elif fault == "changed":
        manifest.write_bytes(manifest.read_bytes() + b"\n")
    elif fault in ("swapped", "truncated"):
        index.write_bytes(b"X" * (index.stat().st_size if fault == "swapped" else 1))
    elif fault != "active":
        meta = json.loads(manifest.read_bytes())
        if fault == "format":
            meta["format"] += ".new"
        elif fault == "future":
            meta["as_of"] = day(2)
        elif fault == "unsupported":
            with closing(sqlite3.connect(index)) as conn:
                conn.execute("DROP TABLE aliases")
                conn.commit()
            meta.update(index_sha256=data.sha(index), index_bytes=index.stat().st_size)
        raw = data.encode(meta)
        manifest.write_bytes(b'{"source":"untrusted",' + raw[1:] if fault == "duplicate" else raw)
        digest = data.sha(manifest)
    with expect(code):
        with data.open_snapshot(folder, digest, 7):
            assert fault == "active"
            manifest.write_bytes(b"replaced")


def test_cli_offline_verification_and_policy(tmp_path):
    command = [sys.executable, "-I", "-B", ROOT / "scripts/candidate_data.py"]
    dest = tmp_path / "snapshot"
    result = subprocess.run([*command, "fixture", "--output", dest], check=True, capture_output=True)
    approved = json.loads(result.stdout)["result"]["data_sha256"]
    before = {p: p.stat().st_mtime_ns for p in dest.iterdir()}
    verify = [*command, "verify", "--data", dest, "--data-sha256", approved, "--max-age-days"]
    for age in (1, -1):
        outcome = subprocess.run([*verify, str(age)], capture_output=True)
        value = json.loads(outcome.stdout)
        if age < 0:
            assert outcome.returncode and value["error"]["code"] == "DATA_POLICY"
        else:
            assert outcome.returncode == 0 and value["result"]["source"] == "fixture"
    assert before == {p: p.stat().st_mtime_ns for p in dest.iterdir()}
