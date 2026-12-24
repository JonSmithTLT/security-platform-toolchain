#!/usr/bin/env python3
"""Read one page of literal phrase matches from a completed document index."""

import argparse
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path


class SearchError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SearchError("INVALID_ARGUMENTS", message)


def query(db, args):
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise SearchError("REBUILD_REQUIRED", "Rebuild the index from the retained chunks.")
    if db.execute("SELECT input_sha256 FROM receipt").fetchall() != [(args.chunks_sha256,)]:
        raise SearchError("WRONG_INPUT", "Check the index and the selected chunk file digest.")

    # Restrict FTS to the text column. A word in a filename alone is not a match.
    phrase = '"' + args.query.replace('"', '""') + '"'
    total, = db.execute("SELECT count(*) FROM docs WHERE text MATCH ?", (phrase,)).fetchone()
    rows = db.execute(
        "SELECT docs.id, dataset, dataset_version, source_path, chunk_index, text, sha256 "
        "FROM docs LEFT JOIN metadata ON docs.id = metadata.id WHERE docs.text MATCH ? "
        "ORDER BY docs.rowid LIMIT ? OFFSET ?", (phrase, args.limit, args.offset),
    )
    hits = []
    for key, dataset, version, path, ordinal, text, digest in rows:
        if not isinstance(text, str) or hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
            raise SearchError("INVALID_EVIDENCE", "A matched chunk has missing or inconsistent evidence.")
        hits.append({"id": key, "dataset": dataset, "dataset_version": version,
                     "source_path": path, "chunk_index": ordinal, "text": text, "sha256": digest})
    end = args.offset + len(hits)
    return {"input_sha256": args.chunks_sha256, "records": hits, "page": {
        "offset": args.offset, "limit": args.limit, "total": total,
        "next_offset": end if end < total else None,
    }}


def search():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--index", type=Path, required=True, help="completed rag-index.sqlite file")
    parser.add_argument("--chunks-sha256", required=True, help="SHA-256 of the selected chunks.jsonl")
    parser.add_argument("--query", required=True, help="literal word or phrase")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.chunks_sha256):
        parser.error("expected a lowercase 64-digit SHA-256")
    if not args.query.strip() or len(args.query) > 256 or "\x00" in args.query:
        parser.error("use a nonblank phrase of up to 256 characters")
    if not 1 <= args.limit <= 20 or not 0 <= args.offset < 2**63:
        parser.error("limit must be 1 to 20 and offset a nonnegative SQLite integer")
    uri = args.index.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return query(db, args)


def main():
    try:
        result = search()
    except SearchError as exc:
        error = {"code": exc.code, "message": str(exc)}
    except (OSError, sqlite3.Error):
        error = {"code": "INDEX_UNAVAILABLE", "message": "Cannot read the selected index."}
    else:
        print(json.dumps({"status": "ok" if result["records"] else "empty",
                          "result": result, "error": None}))
        return 0
    print(json.dumps({"status": "error", "result": None, "error": error}))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
