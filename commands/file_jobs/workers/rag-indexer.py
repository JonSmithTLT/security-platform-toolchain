#!/usr/bin/env python3
"""Build a small offline SQLite FTS index from JSONL chunks."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def add_chunk(db: sqlite3.Connection, row: dict, line: int) -> None:
    fields = ("id", "dataset", "source_path", "text")
    if not isinstance(row, dict) or any(
        not isinstance(row.get(k), str) or not row[k].strip() for k in fields
    ):
        raise ValueError(f"missing or invalid chunk data on line {line}")
    version, ordinal = row.get("dataset_version"), row.get("chunk_index")
    if "dataset_version" in row and (not isinstance(version, str) or not version.strip()):
        raise ValueError(f"invalid dataset version on line {line}")
    if "chunk_index" in row and (type(ordinal) is not int or ordinal < 1):
        raise ValueError(f"invalid chunk index on line {line}")
    sha = hashlib.sha256(row["text"].encode("utf-8")).hexdigest()
    if "sha256" in row and row["sha256"] != sha:
        raise ValueError(f"incorrect chunk digest on line {line}")
    db.execute("insert into metadata values (?, ?, ?, ?)", (row["id"], version, ordinal, sha))
    db.execute("insert into docs values (?, ?, ?, ?)", tuple(row[k] for k in fields))


def build(source: Path, target: Path) -> tuple[int, str]:
    count = 0
    digest = hashlib.sha256()
    with source.open("rb") as stream, closing(sqlite3.connect(target)) as db, db:
        # Keep the original docs table and put provenance beside it for indexed joins.
        db.execute("create virtual table docs using fts5(id, dataset, source_path, text)")
        db.execute("create table metadata (id text primary key, dataset_version text, "
                   "chunk_index integer, sha256 text not null)")
        for line, raw in enumerate(stream, 1):
            digest.update(raw)
            if raw.strip():
                add_chunk(db, json.loads(raw.decode("utf-8")), line)
                count += 1
        if not count:
            raise ValueError("the selected input contains no chunks")
        db.execute("create table receipt (input_sha256 text not null)")
        db.execute("insert into receipt values (?)", (digest.hexdigest(),))
        db.execute("pragma user_version = 1")
    return count, digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--sqlite-out", required=True)
    parser.add_argument("--manifest-out", required=True)
    args = parser.parse_args()

    input_path = Path(args.input)
    sqlite_out = Path(args.sqlite_out)
    manifest_out = Path(args.manifest_out)
    sqlite_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=sqlite_out.parent) as directory:
        staged = Path(directory) / "index.sqlite"
        count, sha = build(input_path, staged)
        manifest = {
            "schema_version": "1.0.0",
            "generated_at": utc_now(),
            "input": str(input_path),
            "input_sha256": sha,
            "index": str(sqlite_out),
            "document_count": count,
        }
        receipt = Path(directory) / "manifest.json"
        receipt.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        staged.replace(sqlite_out)
        receipt.replace(manifest_out)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, OverflowError, sqlite3.Error) as exc:
        print(f"rag-indexer: {exc}", file=sys.stderr)
        raise SystemExit(1)
