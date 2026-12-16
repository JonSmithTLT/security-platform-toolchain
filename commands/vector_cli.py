"""File exchange for a trusted offline encoder. No network or model client required."""

import argparse
import json
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from commands.ghidra_reader.config import ReaderError
from commands.vector_recovery import sha
from common.spt_export import MAX_JSON, MAX_RECORDS, InvalidExport, decode, read_small, require


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise InvalidExport("invalid arguments, see --help")


def storage_option(parser):
    parser.add_argument("--shared-vectors", action="store_true",
                        help="use the shared vector format in a separate state directory on every open")


def arguments():
    parser = Parser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("inputs", "write missing inputs to a new private JSONL file"),
        ("sync", "reconcile the selected generation with an optional JSONL response"),
        ("status", "show one job and its latest attempt"),
        ("query", "search by a supplied query vector"),
        ("activate", "publish a checked candidate or roll back explicitly"),
        ("active", "show the selected job and publication revision"),
    ):
        task = commands.add_parser(name, help=help_text)
        task.add_argument("--state", type=Path, required=True)
        storage_option(task)
        task.add_argument("--profile", type=Path, required=True)
        if name != "active":
            task.add_argument("--job", required=name != "query", help="omit on query for the active job")
        if name in ("inputs", "sync"):
            task.add_argument("snapshot", type=Path)
            task.add_argument("--store", type=Path, required=True, help="immutable keyword index directory")
            task.add_argument("--receipt", type=Path, required=True, help="saved import or refresh JSON reply")
        if name == "inputs":
            task.add_argument("--out", type=Path, required=True)
        elif name == "sync":
            task.add_argument("--vectors", type=Path, help="embedding responses for missing inputs")
        elif name == "query":
            task.add_argument("--vector", type=Path, required=True)
            task.add_argument("--expect", help="required first record ID before activation")
            task.add_argument("--limit", type=int, default=5)
        elif name == "activate":
            task.add_argument("--expected-revision", type=int, required=True, help="publication revision")
            task.add_argument("--rollback", action="store_true")
    return parser.parse_args()


def _response(line, profile):
    require(len(line) <= MAX_JSON and line.endswith(b"\n"), "invalid encoder line")
    row = decode(line)
    require(type(row) is dict and set(row) == {"profile_sha256", "input_sha256", "embedding"}
            and row["profile_sha256"] == profile and re.fullmatch("[0-9a-f]{64}", row["input_sha256"]),
            "invalid encoder response identity")
    return row


@contextmanager
def responses(path, profile):
    """Keep offsets in memory, reading only one vector batch at a time."""
    if path is None:
        def missing(texts):
            raise InvalidExport("missing vectors, export inputs first")
        yield missing
        return

    with path.open("rb") as stream:
        offsets = {}
        while True:
            start = stream.tell()
            line = stream.readline(MAX_JSON + 1)
            if not line:
                break
            key = _response(line, profile)["input_sha256"]
            require(len(offsets) < MAX_RECORDS and key not in offsets, "large or duplicate encoder response")
            offsets[key] = start

        def embed(texts):
            batch = []
            for index, text in enumerate(texts):
                key = sha(text.encode("utf-8"))
                require(key in offsets, "missing encoder response")
                stream.seek(offsets[key])
                row = _response(stream.readline(MAX_JSON + 1), profile)
                require(key == row["input_sha256"], "encoder response changed")
                batch.append({"index": index, "embedding": row["embedding"]})
            return batch

        yield embed


def run(collection, args):
    if args.action == "active":
        return collection.active()
    if args.action == "status":
        return collection.status(args.job)
    if args.action == "activate":
        return collection.activate(args.job, expected_revision=args.expected_revision, rollback=args.rollback)
    if args.action == "query":
        row = decode(read_small(args.vector))
        require(set(row) == {"profile_sha256", "embedding"} and row["profile_sha256"] == collection.profile_sha256,
                "wrong query profile")
        return collection.query(args.job, row["embedding"], limit=args.limit, expected_record_id=args.expect)
    reply = decode(read_small(args.receipt))
    require(reply["status"] == "ok" and reply["error"] is None, "expected a successful listing receipt")
    request = args.job, args.snapshot, args.store, reply["result"]
    if args.action == "inputs":
        return collection.inputs(*request, args.out)
    with responses(args.vectors, collection.profile_sha256) as embed:
        return collection.sync(*request, embed)


def main(collection_type):
    try:
        args = arguments()
        with collection_type(args.state, decode(read_small(args.profile)),
                             shared_vectors=args.shared_vectors) as collection:
            result = run(collection, args)
    except InvalidExport as exc:
        message = str(exc)
    except FileExistsError:
        message = "select a new output file"
    except (KeyError, TypeError, ValueError, AttributeError, ReaderError, RecursionError, OverflowError):
        message = "invalid selection or input data"
    except (OSError, sqlite3.Error):
        message = "cannot access snapshot, collection or vector files"
    else:
        print(json.dumps({"status": "ok", "result": result, "error": None}, allow_nan=False))
        return 0
    print(json.dumps({"status": "error", "result": None,
                      "error": {"code": "SAVED_VECTORS_FAILED", "message": message}}))
    return 1
