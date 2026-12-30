"""A complete snapshot of the reader's listed-function profile for one saved program."""

import hashlib
import json
import os
import re
import secrets
from pathlib import Path

from common.spt_export import MAX_BYTES, MAX_RECORDS, InvalidExport
from common.write_export import encode, write_export

from . import profile, runtime
from .config import ReaderError, require


PROFILE = "ghidra.listed-functions.v1"
ROOT = Path("/artifacts")
LIMIT = 20


def destination(path, *, new):
    if path.parent != ROOT or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", path.name):
        raise ReaderError("INVALID_DESTINATION")
    if new and (not ROOT.is_dir() or not os.access(ROOT, os.W_OK | os.X_OK)):
        raise ReaderError("OUTPUT_UNWRITABLE")
    if path.is_symlink() or (new and path.exists()):
        raise ReaderError("TARGET_EXISTS")
    return path


def _expect(result):
    if result["status"] not in ("ok", "empty"):
        raise ReaderError(result["error"]["code"])


async def capture(reader, selection, spool, *, on_page=None):
    """Spool only complete typed rows. Do not publish while a connection is open."""
    opened = await reader.dispatch("open_program", selection)
    _expect(opened)
    source = opened["source"]
    require(source == {"server": reader.server, "revision": source["revision"], **selection})
    program, = opened["records"]
    handle = program["program_id"]
    total = program["listed_function_count"]
    require(type(total) is int and 0 <= total < MAX_RECORDS, "EXPORT_LIMIT")
    previous = -1
    # Pin the request schedule to the opened program. Even a bad continuation
    # cannot drive another request. Verify a zero-row listing exactly once.
    for offset in range(0, max(1, total), LIMIT):
        result = await reader.dispatch("functions", {"program_id": handle, "offset": offset, "limit": LIMIT})
        _expect(result)
        require(result["source"] == source)
        rows, page = result["records"], result["page"]
        end = offset + len(rows)
        require(len(rows) == min(LIMIT, total - offset))
        require(page == {
            "total": total, "offset": offset, "limit": LIMIT,
            "next_offset": end if end < total else None,
            "function_count": program["function_count"], "import_count": program["import_count"],
        })
        for row in rows:
            address = int(row["address"], 16)
            require(address > previous)
            previous = address
            line = encode(row)
            require(spool.tell() + len(line) <= MAX_BYTES, "EXPORT_LIMIT")
            spool.write(line)
        if on_page is not None:
            on_page(end)
    closed = await reader.dispatch("close_program", {"program_id": handle})
    _expect(closed)
    require(closed["source"] is None or closed["source"] == source)
    require(closed["records"] == [{"program_id": handle}])
    return source, {k: v for k, v in program.items() if k != "program_id"}


def _record(identifier, kind, data, text):
    return {
        "record_id": identifier, "record_type": "ghidra." + kind,
        "text": text, "basis": "derived", "method": PROFILE, "data": data,
    }


def _records(source, program, spool):
    overview = {
        "source": source, "program": program,
        "reader_profile_sha256": profile.profile_id(profile.load(profile.DEFAULT)),
        "scope": PROFILE,
        "excluded": ["unlisted functions", "import details", "decompilation", "type layouts",
                     "globals", "call relationships", "other comments"],
    }
    description = (f"Saved program {source['program_path']} in {source['repository']} "
                   f"at revision {source['revision']}. "
                   f"Listed functions {program['listed_function_count']}, metadata functions "
                   f"{program['function_count']}, imports {program['import_count']}.")
    yield _record("program", "program", overview, description), encode({"source": source, "program": program})
    spool.seek(0)
    for line in spool:
        row = json.loads(line)
        text = "\n".join(filter(None, [row["address"] + " " + row["name"], row["signature"], row["plate_comment"]]))
        identifier = f"function-{int(row['address'], 16):x}"
        yield _record(identifier, "function", row, text), line


def publish(target, selection, spool):
    """Write a new snapshot only after cleanup and independent coverage checks."""
    source, program = selection
    identity = [source[k] for k in ("server", "repository", "program_path")]
    header = {
        "contract": "spt.export/1-draft", "job_id": secrets.token_hex(16),
        "producer": {"id": "ghidra-reader", "version": runtime.VERSION + "+" + runtime.build_id()},
        "profile": PROFILE,
        "source": {"id": "ghidra/" + hashlib.sha256(encode(identity)).hexdigest(),
                   "revision": str(source["revision"]), "declared_release": None},
        "coverage": {"state": "complete", "omissions": [],
                     "expected": {"ghidra.program": 1, "ghidra.function": program["listed_function_count"]}},
    }
    try:
        return write_export(target, header, _records(source, program, spool))
    except InvalidExport:
        raise ReaderError("INVALID_EXPORT") from None
    except FileExistsError:
        raise ReaderError("TARGET_EXISTS") from None
