"""Import or search one verified Ghidra function listing on a private Linux filesystem."""

import argparse
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from jsonschema import Draft7Validator

from commands.ghidra_reader import config, profile, responses, routes, runtime, snapshot
from common import spt_export as export
from common.spt_export import InvalidExport, require
from common.write_export import encode


FORMAT = "spt.saved-search/1"
FUNCTION = Draft7Validator(responses.output_schema("functions")["properties"]["records"]["items"])
EVIDENCE = "evidence/source.bin"


def selection(args):
    program = {"repository": args.repository, "program_path": args.path, "revision": args.revision}
    routes.validate("open_program", program)
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", args.server), "invalid server ID")
    require(re.fullmatch(profile.DIGEST, args.manifest_sha256), "invalid manifest digest")
    identity = [args.server, args.repository, args.path]
    return {
        "format": FORMAT, "profile": snapshot.PROFILE,
        "manifest_sha256": args.manifest_sha256,
        "source": {"server": args.server, **program},
        "source_id": "ghidra/" + hashlib.sha256(encode(identity)).hexdigest(),
    }


def check_header(args, selected):
    require(0 < args.listed_functions < export.MAX_RECORDS, "expected a nonempty function listing")
    require(all(re.fullmatch(profile.DIGEST, digest) for digest in
                (args.reader_build_sha256, args.reader_profile_sha256)), "invalid reader identity")
    export.verify(args.directory, args.manifest_sha256)
    header = export.decode(export.read_small(args.directory / "spt-export.json"))
    producer = {"id": "ghidra-reader", "version": runtime.VERSION + "+" + args.reader_build_sha256}
    require(header["producer"] == producer and header["profile"] == snapshot.PROFILE,
            "unexpected reader or profile")
    require(header["source"] == {
        "id": selected["source_id"], "revision": str(args.revision), "declared_release": None,
    }, "unexpected source or revision")
    require(header["coverage"]["expected"] == {
        "ghidra.program": 1, "ghidra.function": args.listed_functions,
    }, "unexpected inventory")
    return header["parts"], {
        **selected, "producer": producer, "reader_profile_sha256": args.reader_profile_sha256,
        "listed_function_count": args.listed_functions,
    }


def overview(row, raw, meta):
    require(row["record_type"] == "ghidra.program" and row["record_id"] == "program",
            "missing program overview")
    data = row["data"]
    require(data["scope"] == snapshot.PROFILE and data["source"] == meta["source"]
            and data["reader_profile_sha256"] == meta["reader_profile_sha256"],
            "overview does not match selection")
    program = data["program"]
    require("program_id" not in program and program["listed_function_count"] == meta["listed_function_count"],
            "unexpected program inventory")
    responses.response("open_program", [{**program, "program_id": "offline"}], source=data["source"])
    require(raw == encode({"source": data["source"], "program": program}), "overview evidence mismatch")


def keywords(data):
    fields = [data["address"] + " " + data["name"], data["signature"], data["plate_comment"]]
    return "\n".join(filter(None, fields))


def populate(db, root, parts, meta):
    """Validate the profile semantics beyond generic manifest and span checks."""
    db.execute("CREATE TABLE metadata (value BLOB)")
    db.execute("INSERT INTO metadata VALUES (?)", (encode(meta),))
    db.execute("CREATE TABLE functions (n INTEGER PRIMARY KEY, id TEXT UNIQUE, start INTEGER, raw BLOB, sha TEXT)")
    db.execute("CREATE TABLE terms (term TEXT, n INTEGER, PRIMARY KEY(term, n)) WITHOUT ROWID")
    records = (row for part in parts for row in export.rows(root / part))
    previous = -1
    with (root / EVIDENCE).open("rb") as evidence:
        for n, row in enumerate(records):
            span = row["evidence"]
            require(row["basis"] == "derived" and row["method"] == snapshot.PROFILE
                    and span["path"] == EVIDENCE and span["offset"] == evidence.tell(),
                    "unexpected transformation or evidence span")
            raw = evidence.read(span["length"])
            if n == 0:
                overview(row, raw, meta)
                continue
            data = row["data"]
            require(row["record_type"] == "ghidra.function" and FUNCTION.is_valid(data),
                    "invalid function data")
            address = int(data["address"], 16)
            require(address > previous and row["record_id"] == f"function-{address:x}",
                    "unordered or inconsistent function identity")
            previous = address
            text = keywords(data)
            require(raw == encode(data) and text == row["text"], "function evidence mismatch")
            db.execute("INSERT INTO functions VALUES (?, ?, ?, ?, ?)",
                       (n, row["record_id"], span["offset"], raw, hashlib.sha256(raw).hexdigest()))
            db.executemany("INSERT INTO terms VALUES (?, ?)",
                           ((term, n) for term in set(re.findall(r"\w+", text.casefold()))))
        require(not evidence.read(1), "unclaimed evidence bytes")


def read_only(path):
    require(path.is_file() and not path.is_symlink(), "selected index unavailable")
    return closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro&immutable=1", uri=True))


def metadata(db, expected):
    row, = db.execute("SELECT value FROM metadata")
    require(type(row[0]) is bytes, "invalid index metadata")
    meta = export.decode(row[0])
    require(all(meta[key] == value for key, value in expected.items()), "wrong index selection")
    count, = db.execute("SELECT count(*) FROM functions").fetchone()
    require(count == meta["listed_function_count"] > 0, "incomplete index")
    return meta


def publish(args, selected, target):
    require(not args.store.resolve().is_relative_to(args.directory.resolve()),
            "index store must be outside the export")
    parts, meta = check_header(args, selected)
    with tempfile.TemporaryDirectory(dir=args.store) as temporary:
        staged = Path(temporary) / "listing.sqlite"
        with closing(sqlite3.connect(staged)) as db, db:
            populate(db, args.directory, parts, meta)
        # Catch accidental input changes before publication. Keep the source stable throughout.
        export.check_manifest(export.inventory(args.directory), args.manifest_sha256)
        with read_only(staged) as db:
            metadata(db, meta)
            require(db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",), "invalid staged index")
        if target.exists() or target.is_symlink():
            with read_only(target) as db:
                metadata(db, meta)
        # A retry replaces only the same approved generation, after a successful rebuild.
        staged.replace(target)
    return meta


def search(db, args, selected):
    meta = metadata(db, selected)
    term = args.keyword.casefold()
    require(re.fullmatch(r"\w+", term), "expected one keyword")
    require(0 <= args.offset <= export.MAX_RECORDS and 1 <= args.limit <= 20, "invalid page")
    total, = db.execute("SELECT count(*) FROM terms WHERE term = ?", (term,)).fetchone()
    hits = []
    for identifier, start, raw, digest in db.execute(
        "SELECT id, start, raw, sha FROM terms JOIN functions USING (n) "
        "WHERE term = ? ORDER BY n LIMIT ? OFFSET ?", (term, args.limit, args.offset),
    ):
        require(hashlib.sha256(raw).hexdigest() == digest, "damaged index evidence")
        data = export.decode(raw)
        require(identifier == f"function-{int(data['address'], 16):x}"
                and term in re.findall(r"\w+", keywords(data).casefold()), "inconsistent index hit")
        hits.append({"record_id": identifier, "data": data, "evidence": {
            "path": EVIDENCE, "offset": start, "length": len(raw), "sha256": digest,
        }})
    require(len(hits) == min(args.limit, max(0, total - args.offset)), "incomplete page")
    end = args.offset + len(hits)
    return {**meta, "records": hits, "page": {"offset": args.offset, "limit": args.limit,
                                              "total": total, "next_offset": end if end < total else None}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    ingest = commands.add_parser("import", help="verify a listing and publish its keyword index")
    ingest.add_argument("directory", type=Path)
    ingest.add_argument("--reader-build-sha256", required=True)
    ingest.add_argument("--reader-profile-sha256", required=True)
    ingest.add_argument("--listed-functions", type=int, required=True, help="expected page.total from a live read")
    query = commands.add_parser("query", help="read a page of matches from an exact saved generation")
    query.add_argument("keyword")
    query.add_argument("--offset", type=int, default=0)
    query.add_argument("--limit", type=int, default=10)
    for task in (ingest, query):
        task.add_argument("--store", type=Path, required=True, help="existing private index directory")
        task.add_argument("--manifest-sha256", required=True)
        task.add_argument("--server", required=True, help="stable reader server ID")
        task.add_argument("--repository", required=True)
        task.add_argument("--path", required=True, help="full program path")
        task.add_argument("--revision", type=int, required=True)
    args = parser.parse_args()
    try:
        selected = selection(args)
        require(args.store.is_dir() and not args.store.is_symlink(), "expected private store directory")
        target = args.store / (args.manifest_sha256 + ".sqlite")
        if args.action == "import":
            result = publish(args, selected, target)
        else:
            with read_only(target) as db:
                result = search(db, args, selected)
    except InvalidExport as exc:
        message = str(exc)
    except (KeyError, TypeError, ValueError, config.ReaderError, RecursionError):
        message = "invalid selection or listing data"
    except (OSError, sqlite3.Error):
        message = "cannot read snapshot or access index"
    else:
        status = "empty" if result.get("records") == [] else "ok"
        print(json.dumps({"status": status, "result": result, "error": None}, allow_nan=False))
        return 0
    print(json.dumps({"status": "error", "result": None,
                      "error": {"code": "SAVED_SEARCH_FAILED", "message": message}}))
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
