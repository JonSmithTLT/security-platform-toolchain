"""Run the existing document workers against private, local files."""

import hashlib
import json
import re
import stat
import tempfile
from contextlib import closing
from pathlib import Path


# The report lists this many files that an export left out. The ingest manifest lists all of them.
MAX_SKIPPED = 100

def configure(parser, command):
    if command in ("export", "index"):
        parser.add_argument("--input", type=Path, required=True)
    if command == "export":
        parser.add_argument("--dataset", required=True)
        parser.add_argument("--version", required=True)
    else:
        parser.add_argument("--chunks-sha256", required=True, help="Approved digest of chunks.jsonl")
    if command == "query":
        parser.add_argument("--index", type=Path, required=True)
        parser.add_argument("--index-sha256", required=True, help="Database digest from the successful index job")
        parser.add_argument("--query", required=True, help="Literal word or phrase")
        # Keep validation and pagination in the shipped query worker.
        parser.add_argument("--limit", default="10", help="1–20 matches per page")
        parser.add_argument("--offset", default="0", help="Use the last page's non-null next_offset")


def has_fts5():
    # Allow a host without SQLite to export its files for another machine.
    try:
        import sqlite3
    except ImportError:
        return False
    try:
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE VIRTUAL TABLE probe USING fts5(text)")
        return True
    except sqlite3.Error:
        return False


def digest(path):
    if any(parent.is_symlink() for parent in path.parents) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"Expected a regular file without symbolic links: {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def manifest(path, source, key):
    data = json.loads(path.read_bytes())
    if (not isinstance(data, dict) or data.get("input") != str(source)
            or type(data.get(key)) is not int or data[key] < 1):
        raise ValueError("Incomplete worker receipt. Retry in a fresh directory.")
    return data


def export(args, job, raw):
    chunks = raw / "chunks.jsonl"
    receipt = raw / "ingest-manifest.json"
    worker = job.run(
        "commands/file_jobs/workers/intel-ingest.py", f"--input={args.input}",
        f"--dataset={args.dataset}", f"--version={args.version}",
        "--chunks-out", str(chunks), "--manifest-out", str(receipt),
    )
    if worker.returncode:
        raise ValueError("Document export failed. Check logs/intel-ingest.log.")
    data = manifest(receipt, args.input, "chunk_count")
    sha = digest(chunks)
    if (data.get("dataset") != args.dataset or data.get("dataset_version") != args.version
            or data.get("chunks_sha256") != sha):
        raise ValueError("Exported chunks and ingest receipt disagree.")
    return {"chunk_count": data["chunk_count"], "chunks_sha256": sha, "file_count": data["file_count"],
            "skipped_count": data["skipped_count"], "skipped_types": data["skipped_types"],
            "skipped_files": data["skipped_files"][:MAX_SKIPPED]}


def check_index(path, count, sha):
    import sqlite3

    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            if (db.execute("PRAGMA quick_check").fetchall() != [("ok",)]
                    or db.execute("SELECT input_sha256 FROM receipt").fetchall() != [(sha,)]
                    or db.execute("SELECT count(*) FROM docs").fetchone() != (count,)
                    or db.execute("SELECT count(*) FROM metadata").fetchone() != (count,)):
                raise ValueError("Index does not match its receipt.")
    except sqlite3.Error as exc:
        raise ValueError("The completed index did not reopen. Check local SQLite support.") from exc


def index(args, job, raw):
    if not has_fts5():
        raise ValueError("Indexing requires Python SQLite with FTS5. Keep the portable chunks.")
    if digest(args.input) != args.chunks_sha256:
        raise ValueError("Chunk digest mismatch. Select the approved export.")

    database = raw / "rag-index.sqlite"
    receipt = raw / "rag-index-manifest.json"
    worker = job.run(
        "commands/file_jobs/workers/rag-indexer.py", f"--input={args.input}",
        "--sqlite-out", str(database), "--manifest-out", str(receipt),
    )
    if worker.returncode:
        raise ValueError("Index creation failed. Check logs/rag-indexer.log.")
    data = manifest(receipt, args.input, "document_count")
    if data.get("input_sha256") != args.chunks_sha256 or data.get("index") != str(database):
        raise ValueError("Index receipt does not describe the selected input and database.")
    check_index(database, data["document_count"], args.chunks_sha256)

    # The worker records its temporary location. Retain the public path after publication.
    data["index"] = str(job.raw / database.name)
    receipt.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return {"document_count": data["document_count"], "input_sha256": args.chunks_sha256,
            "index_sha256": digest(database)}


def query(args, job):
    def error(code, message):
        return 1, {"status": "error", "result": None, "error": {"code": code, "message": message}}

    if not has_fts5():
        return error("FTS5_UNAVAILABLE", "Use Python SQLite with FTS5 to search.")
    if not re.fullmatch(r"[a-f0-9]{64}", args.index_sha256):
        return error("INVALID_ARGUMENTS", "Use the lowercase index_sha256 from the successful index job.")
    try:
        before = args.index.lstat()
        if digest(args.index) != args.index_sha256:
            return error("INDEX_MISMATCH", "Select the approved database or rebuild it from verified chunks.")
        worker = job.run(
            "commands/file_jobs/workers/search-documents.py", f"--index={args.index}",
            f"--chunks-sha256={args.chunks_sha256}", f"--query={args.query}",
            f"--limit={args.limit}", f"--offset={args.offset}",
        )
        after = args.index.lstat()
        if before.st_ino != after.st_ino or before.st_ctime_ns != after.st_ctime_ns:
            return error("INDEX_MISMATCH", "Index changed during the search. Use a stable copy.")
        return worker.returncode, json.loads(worker.stdout)
    except (OSError, ValueError):
        return error("INDEX_UNAVAILABLE", "Check the selected database and installed query worker.")


def execute(args, job):
    if args.command == "query":
        return query(args, job)
    if args.command == "export":
        task = export
        fields = {"chunk_count": 0, "dataset": args.dataset, "dataset_version": args.version}
    else:
        task = index
        fields = {"document_count": 0}
    try:
        # Publish data and receipt together only after both survived verification.
        with tempfile.TemporaryDirectory(dir=job.results) as stage:
            raw = Path(stage) / "raw"
            raw.mkdir()
            verified = task(args, job, raw)
            raw.replace(job.raw)
    except (OSError, ValueError) as exc:
        return job.finish(1, str(args.input), message=str(exc), **fields)
    fields.update(verified)
    code, reply = job.finish(0, str(args.input), **fields)
    if fields.get("skipped_count"):
        # The export is complete for what it can read. Say on the screen what it is missing.
        reply["result"]["warning"] = (
            f"{fields['skipped_count']} files are not in the export: {fields['skipped_types']}. "
            f"See skipped_files in {job.raw / 'ingest-manifest.json'}.")
    return code, reply
