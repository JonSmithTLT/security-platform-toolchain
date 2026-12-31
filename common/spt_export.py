"""Verify one immutable, local SPT evidence snapshot on Linux with Python 3.11+."""

import argparse
import hashlib
import json
import re
import stat
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from jsonschema import Draft7Validator


SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
MIB = 1024 * 1024
MAX_FILES = 4096
MAX_BYTES = 256 * MIB
MAX_JSON = 4 * MIB
MAX_RECORDS = 50_000


class InvalidExport(ValueError):
    """A fixed diagnostic safe to return without echoing evidence."""


def require(condition, message):
    if not condition:
        raise InvalidExport(message)


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def decode(raw):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
        # Also rejects overflowing floats and unpaired escaped surrogates.
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return value
    except InvalidExport:
        raise
    except (ValueError, RecursionError) as exc:
        raise InvalidExport("invalid UTF-8 JSON") from exc


def inventory(root):
    """Enumerate actual files without resolving paths supplied by a manifest."""
    require(stat.S_ISDIR(root.lstat().st_mode), "expected a snapshot directory")
    files = {}
    total = 0
    for directory in (root, root / "records", root / "evidence"):
        try:
            mode = directory.lstat().st_mode
        except FileNotFoundError as exc:
            raise InvalidExport("missing directory") from exc
        require(stat.S_ISDIR(mode), "linked directory")
        for path in directory.iterdir():
            name = path.relative_to(root).as_posix()
            info = path.lstat()
            if name in ("records", "evidence"):
                require(stat.S_ISDIR(info.st_mode), "expected an ordinary directory")
                continue
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unexpected file or link")
            total += info.st_size
            require(total <= MAX_BYTES and len(files) < MAX_FILES, "snapshot exceeds local budget")
            files[name] = path
    require("manifest.json" in files and "spt-export.json" in files, "missing metadata")
    return files


def read_small(path):
    require(path.stat().st_size <= MAX_JSON, "metadata exceeds local budget")
    return path.read_bytes()


def check_manifest(files, expected_digest):
    raw = read_small(files["manifest.json"])
    digest = hashlib.sha256(raw).hexdigest()
    if expected_digest is not None:
        require(digest == expected_digest, "unexpected manifest digest")
    manifest = decode(raw)
    schema = decode((SCHEMAS / "artifact-manifest.schema.json").read_bytes())
    require(Draft7Validator(schema).is_valid(manifest), "invalid artifact manifest")
    require(manifest["schema_version"] == "1.0.0", "unsupported manifest version")
    timestamp = manifest["generated_at"]
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", timestamp),
            "invalid manifest timestamp")
    try:
        datetime.fromisoformat(timestamp)
    except ValueError as exc:
        raise InvalidExport("invalid manifest timestamp") from exc
    pending = set(files) - {"manifest.json"}
    for item in manifest["artifacts"]:
        name = item["path"]
        require(name in pending, "duplicate or unexpected manifest path")
        pending.remove(name)
        path = files[name]
        size = item["size_bytes"]
        require(type(size) is int and size == path.stat().st_size, "artifact size mismatch")
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == item["sha256"], "artifact digest mismatch")
    require(not pending, "file missing from manifest")
    return manifest["job_id"], digest


def rows(path):
    with path.open("rb") as stream:
        line = stream.readline(MAX_JSON + 1)
        require(line, "empty record part")
        while line:
            require(len(line) <= MAX_JSON, "record exceeds local budget")
            require(line.endswith(b"\n") and line.strip(), "blank or unfinished record")
            yield decode(line)
            line = stream.readline(MAX_JSON + 1)


def check_span(files, row):
    span = row["evidence"]
    path = files.get(span["path"])
    require(path is not None, "missing evidence")
    start, length = span["offset"], span["length"]
    require(type(start) is int and type(length) is int, "expected integer byte coordinates")
    require(start + length <= path.stat().st_size, "evidence span out of range")
    if row["basis"] == "verbatim":
        text = row["text"].encode("utf-8")
        require(len(text) == length, "verbatim length mismatch")
        with path.open("rb") as stream:
            stream.seek(start)
            require(stream.read(length) == text, "verbatim text mismatch")
    return span["path"]


def verify(root, expected_digest=None):
    """Return a summary only after the entire package passes."""
    files = inventory(Path(root))
    job_id, digest = check_manifest(files, expected_digest)
    export = decode(read_small(files["spt-export.json"]))
    schema = decode((SCHEMAS / "spt-export.schema.json").read_bytes())
    require(Draft7Validator(schema).is_valid(export), "invalid export header")
    require(job_id == export["job_id"], "job ID mismatch")
    coverage = export["coverage"]
    require(coverage["state"] == "complete", "partial coverage")
    expected = coverage["expected"]
    require(all(type(value) is int for value in expected.values()), "expected integer counts")
    require(0 < sum(expected.values()) <= MAX_RECORDS, "empty or oversized snapshot")

    validator = Draft7Validator({"definitions": schema["definitions"], "$ref": "#/definitions/record"})
    used = {"manifest.json", "spt-export.json"}
    seen = set()
    counts = Counter()
    for part in export["parts"]:
        require(part in files, "missing record part")
        used.add(part)
        for row in rows(files[part]):
            require(validator.is_valid(row), "invalid record")
            identity = row["record_id"]
            require(identity not in seen, "duplicate record ID")
            seen.add(identity)
            kind = row["record_type"]
            counts[kind] += 1
            require(counts[kind] <= expected.get(kind, 0), "unexpected record count or type")
            used.add(check_span(files, row))
    require(used == set(files), "unreferenced file")
    require(counts == Counter(expected), "missing records")
    return {
        "contract": export["contract"],
        "manifest_sha256": digest,
        "record_count": len(seen),
        "part_count": len(export["parts"]),
    }


def answer(data=None, error=None):
    """The one form of every SPT answer, as in commands/answer.py."""
    return {"schema": "spt.answer/1", "data_schema": "spt.snapshot/1" if data else None, "status": "error" if error else "ok",
            "gaps": [], "next": None, "data": data, "error": error}


def run_cli(operation, *args, **kwargs):
    """Keep the writer example and verifier on the same output contract."""
    try:
        result = operation(*args, **kwargs)
    except InvalidExport as exc:
        error = {"code": "INVALID_EXPORT", "message": str(exc)}
    except FileExistsError:
        error = {"code": "TARGET_EXISTS", "message": "select a new output directory"}
    except (OSError, RecursionError, subprocess.SubprocessError):
        error = {"code": "OPERATION_FAILED", "message": "could not process snapshot"}
    else:
        print(json.dumps(answer(result)))
        return 0
    print(json.dumps(answer(error={**error, "retry": "no"})))
    return 1


class Parser(argparse.ArgumentParser):
    """Wrong options give a program an answer too, as in commands/answer.py."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(json.dumps(answer(error={"code": "INVALID_ARGUMENTS", "message": f"{self.prog}: {message}", "retry": "no"})))
        self.exit(2)


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", help="Expected digest supplied independently")
    args = parser.parse_args()
    return run_cli(verify, args.directory, args.manifest_sha256)


if __name__ == "__main__":
    sys.exit(main())
