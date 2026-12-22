"""The traffic records and the campaign state of qa-protocol, for commands/qa_protocol.py.

What was really sent to and received from the target is written to part files as it happens, so that a failure
keeps the exact bytes that led to it. A segment is everything from one start of the target to the next.

    STATE_DIR/
      protocol-state.json                 identity, progress and the index of segments, replaced as a whole
      protocol-state.lock                 held while a job uses the directory
      segments/seg-000001/part-000001.spr

A part is a row of frames that only ever grows: a 64-byte header, then a body (see encode_frame). One frame is
one write, so a killed process loses at most the frame it was writing. The session child writes the parts and,
while it runs, the state file. The run command writes the state file before and after that, recovers what a
killed job left, and copies the evidence into the job's artifacts.

Records hold everything exchanged, credentials included. Nothing here prints or logs their bytes.
"""

from __future__ import annotations

import errno
import hashlib
import json
import mmap
import os
import re
import stat
import struct
import sys
import tempfile
import threading
import time
import zlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

import qa_protocol_findings
import qa_tools

FORMAT = 1
STATE_VERSION = 2
STATE_NAME = "protocol-state.json"
LOCK_NAME = "protocol-state.lock"
SEGMENTS_NAME = "segments"
CASES_NAME = "cases.spr"
INDEX_NAME = "index.json"

# Limits. --record-max-bytes covers the state directory, --record-artifact-max-bytes one job's copies.
DEFAULT_MAX_BYTES = 8 << 30
MAX_BYTES_RANGE = (64 << 20, 1 << 40)
DEFAULT_ARTIFACT_MAX_BYTES = 256 << 20
ARTIFACT_MAX_BYTES_RANGE = (16 << 20, 64 << 30)
# A new part starts at the first case after part_bytes(), at most this and an eighth of a small limit, or inside
# a case at twice that. With no room for another part, the case in flight may still fill the current one up to
# four times that.
MAX_PART_BYTES = 16 << 20
MESSAGE_BYTES = 16 << 20
COMPRESS_FROM_BYTES = 256
WINDOW_BYTES = 256 << 20
FREE_FLOOR_BYTES = 256 << 20
# The least that recording leaves free next to a job's own reports, when it has no state directory.
ARTIFACT_FREE_FLOOR_BYTES = 16 << 20
CHECKPOINT_SECONDS = 5.0
FAILURE_CHECKPOINT_SECONDS = 1.0
FOLD_SECONDS = 10.0
MAX_CLEAN_SEGMENTS = 100
MAX_SEGMENTS = 4096
MAX_FAILING_CASES = 1000
MAX_UNREPORTED_JOBS = 50
# After a cancel, copying evidence stops after this long: the job must end within its stop grace.
CANCEL_COPY_SECONDS = 4.0

MAGIC = b"SPR1"
_HEAD = struct.Struct("<4sII")
_TAIL = struct.Struct("<BBHQQIIIIqQ")
HEADER_BYTES = _HEAD.size + _TAIL.size
_U32 = 0xFFFFFFFF

FILE_HEADER, SEGMENT_START, SEGMENT_END, CASE_BEGIN, CASE_END = 1, 2, 3, 4, 5
OPEN, OPEN_FAILED, CLOSE, SEND, RECV, IO_ERROR = 6, 7, 8, 9, 10, 11
FAIL, ERROR, GAP, PART_END = 12, 13, 14, 15
KIND_NAMES = {
    FILE_HEADER: "file-header", SEGMENT_START: "segment-start", SEGMENT_END: "segment-end",
    CASE_BEGIN: "case-begin", CASE_END: "case-end", OPEN: "open", OPEN_FAILED: "open-failed", CLOSE: "close",
    SEND: "send", RECV: "recv", IO_ERROR: "io-error", FAIL: "fail", ERROR: "error", GAP: "gap", PART_END: "part-end",
}
# Whose traffic a record is: a case's unfuzzed message, its fuzzed message, a script callback, SPT's own probe.
NO_TRAFFIC, PREP, FUZZ, CALLBACK, PROBE = 0, 1, 2, 3, 4
TRAFFIC_NAMES = {NO_TRAFFIC: "", PREP: "fuzz", FUZZ: "fuzz", CALLBACK: "probe", PROBE: "probe"}

FLAG_ZLIB, FLAG_TRUNCATED, FLAG_UNKNOWN, FLAG_CONTINUED, FLAG_INTERRUPTED = 1, 2, 4, 8, 16
FLAG_NAMES = {
    FLAG_TRUNCATED: "truncated", FLAG_UNKNOWN: "outcome-unknown", FLAG_CONTINUED: "continued",
    FLAG_INTERRUPTED: "interrupted",
}
# Records whose body is a text or bytes that can quote the target.
_RAW_BODIES = {SEND, RECV, FAIL, ERROR}

EXTERNAL = "external_target"
START_REASONS = ("started_by_spt", EXTERNAL, "port_already_open", "exited_before_ready")

_SEGMENT_DIR_RE = re.compile(r"seg-([0-9]{6,})")
_PART_FILE_RE = re.compile(r"part-([0-9]{6,})\.spr")
_STATE_TMP_RE = re.compile(re.escape(f".{STATE_NAME}.") + r"[A-Za-z0-9_]+\.tmp")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
# What a file system answers to a call that it does not have.
_NOT_SUPPORTED = {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, getattr(errno, "ENOTSUP", errno.EINVAL)}


# --------------------------------------------------------------------------------------------------
# Frames.
# --------------------------------------------------------------------------------------------------


class Frame(NamedTuple):
    kind: int
    traffic: int
    flags: int
    seq: int
    case: int
    conn: int
    transferred: int
    requested: int
    elapsed_us: int
    utc_ns: int
    mono_ns: int
    stored: bytes
    offset: int
    size: int

    def body(self) -> bytes:
        if not self.flags & FLAG_ZLIB:
            return self.stored
        inflate = zlib.decompressobj()
        try:
            body = inflate.decompress(self.stored, MESSAGE_BYTES + 1)
        except zlib.error as exc:
            raise ValueError(f"record {self.seq} does not decompress") from exc
        if len(body) > MESSAGE_BYTES or not inflate.eof:
            raise ValueError(f"record {self.seq} is larger than any message SPT writes")
        return body

    def info(self) -> dict[str, Any]:
        """The JSON body of a record that is not a message or a text."""
        body = self.body()
        if self.kind == IO_ERROR:
            body = body.partition(b"\n")[0]
        try:
            value = json.loads(body)
        except ValueError as exc:
            raise ValueError(f"record {self.seq} has a malformed body") from exc
        if not isinstance(value, dict):
            raise ValueError(f"record {self.seq} has a malformed body")
        return value

    def text(self) -> str:
        return self.body().decode("utf-8", "replace")


def encode_frame(kind: int, seq: int, body: bytes = b"", *, traffic: int = 0, flags: int = 0, case: int = 0,
                 conn: int = 0, transferred: int = 0, requested: int = 0, elapsed_us: int = 0) -> bytes:
    """One frame, little-endian:

        magic "SPR1" | body length u32 | CRC-32 u32 of all that follows
        kind u8 | traffic u8 | flags u16 | seq u64 | case u64 | connection u32
        transferred u32 | requested u32 | elapsed microseconds u32 | UTC ns i64 | monotonic ns u64
        body

    A body longer than any message SPT keeps is cut and marked; transferred and requested keep the true sizes.
    """
    if len(body) > MESSAGE_BYTES:
        body, flags = body[:MESSAGE_BYTES], flags | FLAG_TRUNCATED
    if len(body) >= COMPRESS_FROM_BYTES:
        packed = zlib.compress(body, 1)
        if len(packed) < len(body):
            body, flags = packed, flags | FLAG_ZLIB
    tail = _TAIL.pack(kind, traffic, flags, seq, case, conn, min(transferred, _U32), min(requested, _U32),
                      min(max(elapsed_us, 0), _U32), time.time_ns(), time.monotonic_ns())
    return _HEAD.pack(MAGIC, len(body), zlib.crc32(body, zlib.crc32(tail))) + tail + body


def _json_body(**fields: Any) -> bytes:
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def _text_body(text: Any) -> bytes:
    return str(text).encode("utf-8", "replace")


class ReadReport:
    """What a read of a part found besides its records."""

    def __init__(self) -> None:
        self.size = 0
        # Bytes after the last whole record, at the end of the file: a write that a kill cut short.
        self.torn_bytes = 0
        # Records that cannot be read although good ones follow, and their bytes.
        self.damaged_records = 0
        self.damaged_bytes = 0


def _frame_at(view: Any, at: int, size: int) -> Frame | None:
    if at + HEADER_BYTES > size:
        return None
    magic, length, crc = _HEAD.unpack_from(view, at)
    end = at + HEADER_BYTES + length
    if magic != MAGIC or length > MESSAGE_BYTES or end > size:
        return None
    if zlib.crc32(view[at + _HEAD.size:end]) != crc:
        return None
    return Frame(*_TAIL.unpack_from(view, at + _HEAD.size), bytes(view[at + HEADER_BYTES:end]), at, end - at)


def open_regular(path: Path) -> int:
    """A read descriptor of a regular file that is not a symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {path}") from exc
        raise
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise qa_tools.QAToolError("NOT_REGULAR_FILE", f"Expected regular file: {path}")
    return fd


def read_frames(path: Path, start: int = 0, report: ReadReport | None = None) -> Iterator[Frame]:
    """The records of a part from a byte offset on. A torn end and damage are counted in report, not raised."""
    report = report if report is not None else ReadReport()
    fd = open_regular(path)
    try:
        size = report.size = os.fstat(fd).st_size
        if start >= size:
            return
        with mmap.mmap(fd, size, access=mmap.ACCESS_READ) as view:
            at, last = start, 0
            while at < size:
                frame = _frame_at(view, at, size)
                if frame is None:
                    found = view.find(MAGIC, at + 1)
                    while found >= 0:
                        frame = _frame_at(view, found, size)
                        if frame is not None and frame.seq > last:
                            break
                        found = view.find(MAGIC, found + 1)
                    if found < 0:
                        report.torn_bytes += size - at
                        return
                    report.damaged_records += max(1, frame.seq - last - 1) if last else 1
                    report.damaged_bytes += found - at
                last = frame.seq
                at = frame.offset + frame.size
                yield frame
    finally:
        os.close(fd)


def describe_frame(frame: Frame, case_name: str, show_bytes: bool) -> dict[str, Any]:
    """A record as JSON for a reader. Bytes and texts, which can quote the target, only when asked for."""
    line: dict[str, Any] = {
        "seq": frame.seq,
        "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(frame.utc_ns // 10**9)) + f".{frame.utc_ns % 10**9 // 1000:06d}Z",
        "kind": KIND_NAMES.get(frame.kind, f"unknown-{frame.kind}"),
    }
    if frame.case:
        line.update(case=frame.case, case_name=case_name)
    if frame.conn:
        line["connection"] = frame.conn
    if TRAFFIC_NAMES.get(frame.traffic):
        line["traffic"] = TRAFFIC_NAMES[frame.traffic]
    if frame.kind in (SEND, RECV, IO_ERROR):
        line.update(transferred=frame.transferred, requested=frame.requested)
    if frame.kind in (OPEN, OPEN_FAILED, SEND, RECV, IO_ERROR):
        line["elapsed_us"] = frame.elapsed_us
    flags = [name for bit, name in FLAG_NAMES.items() if frame.flags & bit]
    if frame.kind == SEND and frame.transferred < frame.requested and not frame.flags & FLAG_UNKNOWN:
        flags.append("partial")
    if flags:
        line["flags"] = flags
    if frame.kind in _RAW_BODIES:
        body = frame.body()
        line["stored_bytes"] = len(body)
        if show_bytes:
            line.update({"text": body.decode("utf-8", "replace")} if frame.kind in (FAIL, ERROR) else {"hex": body.hex()})
    else:
        line.update({key: value for key, value in frame.info().items() if key not in line and frame.kind != CASE_BEGIN})
        if frame.kind == IO_ERROR and show_bytes:
            line["hex"] = frame.body().partition(b"\n")[2].hex()
    return line


def print_records(path: Path, case: int | None, show_bytes: bool, out: Any) -> int:
    """The records subcommand: one JSON object a line, then a summary line."""
    report, shown, name, header = ReadReport(), 0, "", False
    for frame in read_frames(path, 0, report):
        if frame.kind == FILE_HEADER:
            header = True
            if frame.info().get("format") != FORMAT:
                raise qa_tools.QAToolError("RECORD_FORMAT_UNSUPPORTED", f"{path} has format {frame.info().get('format')}")
        if not header:
            break
        if frame.kind == CASE_BEGIN:
            name = str(frame.info().get("name", ""))
        if case is None or frame.case == case:
            shown += 1
            print(json.dumps(describe_frame(frame, name, show_bytes)), file=out)
    if not header:
        raise qa_tools.QAToolError("NOT_A_RECORD_FILE", f"{path} does not start with a record file header")
    print(json.dumps({"summary": {"records": shown, "torn_bytes": report.torn_bytes,
                                  "damaged_records": report.damaged_records, "damaged_bytes": report.damaged_bytes}}),
          file=out)
    return 0


# --------------------------------------------------------------------------------------------------
# Files.
# --------------------------------------------------------------------------------------------------


def part_path(segments_dir: Path, segment: int, part: int) -> Path:
    return segments_dir / f"seg-{segment:06d}" / f"part-{part:06d}.spr"


def _sync_dir(path: Path) -> None:
    """Make new and replaced names in a directory last, where its file system can do that."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    except OSError as exc:
        # Some network and FUSE file systems have no fsync for a directory. The files themselves are synced.
        if exc.errno not in _NOT_SUPPORTED:
            raise
    finally:
        os.close(fd)


def _own_dir(path: Path) -> None:
    """Create a directory for the owner only, or accept one that is there and is not a symlink."""
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        if path.is_symlink() or not path.is_dir():
            raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing {path}: not a directory") from None
    else:
        _sync_dir(path.parent)


def replace_json(path: Path, data: Any) -> None:
    """Replace a JSON file as a whole, and make the replacement last through a host crash."""
    if path.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {path}")
    # One dumps call uses json's C encoder: a checkpoint can hold a thousand failing cases.
    text = json.dumps(data, separators=(",", ":")) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    _sync_dir(path.parent)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with os.fdopen(open_regular(path), "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _free_space(path: Path, least: int = 0) -> tuple[int, int]:
    """(free bytes, the floor): the floor is 256 MiB, or a twentieth of a small file system, but not below least."""
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize, min(FREE_FLOOR_BYTES, max(least, info.f_blocks * info.f_frsize // 20))


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


# --------------------------------------------------------------------------------------------------
# The state document and its index of segments. These functions change the document, never a file.
# --------------------------------------------------------------------------------------------------


def _utc_iso() -> str:
    return qa_tools.utc_now()


def new_job_block(job_id: str) -> dict[str, Any]:
    return {
        "job_id": job_id, "started_at": _utc_iso(), "opened": 0, "counted": True, "test_case_count": 0,
        "failure_count": 0, "failure_groups": {"failed_checks": 0, "beyond_limit": 0, "groups": []},
        "failing_cases": [], "case_keys": [],
    }


def new_state(identity: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": qa_tools.SCHEMA_VERSION,
        "state_version": STATE_VERSION,
        "protocol": identity["protocol"],
        "mode": identity["mode"],
        "script_sha256": identity["script_sha256"],
        "identity": identity,
        "last_case_index": 0,
        "case_numbers": "exact",
        "run_count": 0,
        "last_job_id": "",
        "last_stop_reason": "completed",
        "exhausted": False,
        "known_failures": [],
        "known_failures_dropped": 0,
        "updated_at": _utc_iso(),
        "job": None,
        "checkpoint": None,
        "unreported": [],
        "unreported_dropped": {"jobs": 0, "failing_cases": 0},
        "unrecorded_jobs": 0,
        "segments": [],
        "next_segment": 1,
        "retention": {"segments_dropped": 0, "parts_dropped": 0, "records_dropped": 0, "bytes_dropped": 0},
    }


def _new_segment_entry(segment_id: int, start: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": segment_id, "start": start, "ended": None, "failures": 0, "last_record": 0, "last_connection": 0,
        "last_ns": 0, "gaps": 0, "unrecorded": False, "tail_uncertain": 0, "torn_bytes": 0, "damaged_records": 0,
        "missing_parts": 0, "short_parts": 0, "next_part": 1, "parts": [],
        "dropped": {"parts": 0, "records": 0, "bytes": 0, "ranges": []},
    }


def _new_part_entry(number: int) -> dict[str, Any]:
    return {"n": number, "bytes": 0, "first": 0, "last": 0, "first_case": 0, "last_case": 0, "failures": 0,
            "sha256": "", "pinned": False}


def _is_int(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def _ints(data: Any, *names: str) -> bool:
    return isinstance(data, dict) and all(_is_int(data.get(name)) for name in names)


def _check_block(block: Any, what: str) -> None:
    if not _ints(block, "test_case_count", "failure_count") or not isinstance(block.get("job_id"), str):
        raise ValueError(f"{what} is malformed")
    qa_protocol_findings.checked_groups(block.get("failure_groups"), block["failure_count"])
    cases = block.get("failing_cases")
    if not isinstance(cases, list) or len(cases) > MAX_FAILING_CASES:
        raise ValueError(f"{what} has no list of failing cases")
    for case in cases:
        if not (isinstance(case, dict) and isinstance(case.get("id"), str) and isinstance(case.get("name"), str)):
            raise ValueError(f"{what} has a malformed failing case")
        error = qa_protocol_findings.evidence_error(case["evidence"]) if "evidence" in case else ""
        if error:
            raise ValueError(f"{what}: {error}")


def _check_segment(segment: Any, next_segment: int) -> None:
    if not _ints(segment, "id", "failures", "last_record", "last_connection", "last_ns", "gaps", "tail_uncertain",
                 "torn_bytes", "damaged_records", "missing_parts", "short_parts", "next_part"):
        raise ValueError("a segment is malformed")
    start, ended, dropped = segment.get("start"), segment.get("ended"), segment.get("dropped")
    if not (1 <= segment["id"] < next_segment and isinstance(segment.get("unrecorded"), bool)
            and isinstance(start, dict) and start.get("state") in qa_protocol_findings.START_STATES
            and start.get("reason") in START_REASONS and (ended is None or isinstance(ended, dict))
            and _ints(dropped, "parts", "records", "bytes") and isinstance(dropped.get("ranges"), list)
            and isinstance(segment.get("parts"), list)):
        raise ValueError(f"segment {segment['id']} is malformed")
    last = 0
    for part in segment["parts"]:
        if not (_ints(part, "n", "bytes", "first", "last", "first_case", "last_case", "failures")
                and isinstance(part.get("sha256"), str) and isinstance(part.get("pinned"), bool)
                and last < part["n"] < segment["next_part"] and part["first"] <= part["last"]):
            raise ValueError(f"a part of segment {segment['id']} is malformed")
        last = part["n"]


def check_state(doc: dict[str, Any]) -> None:
    """ValueError when a state of this version is not one that SPT wrote."""
    identity = doc.get("identity")
    if not isinstance(identity, dict) or not all(isinstance(value, (str, int)) for value in identity.values()):
        raise ValueError("no campaign identity")
    if not _ints(doc, "last_case_index", "run_count", "known_failures_dropped", "unrecorded_jobs", "next_segment"):
        raise ValueError("a count is missing or negative")
    if doc.get("case_numbers") not in ("exact", "approximate") or not isinstance(doc.get("exhausted"), bool):
        raise ValueError("case_numbers or exhausted is malformed")
    if doc.get("last_stop_reason") not in ("running", "completed", "cancelled", "error"):
        raise ValueError("last_stop_reason is malformed")
    if not _ints(doc.get("retention"), "segments_dropped", "parts_dropped", "records_dropped", "bytes_dropped"):
        raise ValueError("retention is malformed")
    if not _ints(doc.get("unreported_dropped"), "jobs", "failing_cases"):
        raise ValueError("unreported_dropped is malformed")
    segments, unreported = doc.get("segments"), doc.get("unreported")
    if not isinstance(segments, list) or not isinstance(unreported, list):
        raise ValueError("segments or unreported is not a list")
    last = 0
    for segment in segments:
        _check_segment(segment, doc["next_segment"])
        if segment["id"] <= last:
            raise ValueError("the segments are out of order")
        last = segment["id"]
    for block in unreported:
        _check_block(block, "an unreported job")
        if block.get("reason") not in qa_protocol_findings.CARRIED_REASONS or not _ints(block, "torn_bytes", "damaged_records"):
            raise ValueError("an unreported job is malformed")
    job, checkpoint = doc.get("job"), doc.get("checkpoint")
    if job is not None:
        _check_block(job, "the job")
        if not _is_int(job.get("opened")) or not isinstance(job.get("counted"), bool):
            raise ValueError("the job is malformed")
        qa_protocol_findings.checked_known_keys(job.get("case_keys"))
    elif doc["last_stop_reason"] == "running":
        raise ValueError("a running job is not described")
    if checkpoint is not None:
        case = checkpoint.get("case") if isinstance(checkpoint, dict) else None
        if not _ints(checkpoint, "segment", "part", "bytes") or not (case is None or (
                _ints(case, "index", "segment", "first", "part", "offset") and isinstance(case.get("name"), str)
                and all(isinstance(case.get(name), bool) for name in ("sent", "failed")))):
            raise ValueError("the checkpoint is malformed")


def _open_segment(doc: dict[str, Any]) -> dict[str, Any] | None:
    segment = doc["segments"][-1] if doc["segments"] else None
    return segment if segment is not None and segment["ended"] is None else None


def stored_bytes(doc: dict[str, Any]) -> int:
    return sum(part["bytes"] for segment in doc["segments"] for part in segment["parts"])


def _count_drop(doc: dict[str, Any], segment: dict[str, Any], parts: list[dict[str, Any]]) -> None:
    records = sum(part["last"] - part["first"] + 1 for part in parts if part["last"])
    size = sum(part["bytes"] for part in parts)
    for target, names in ((segment["dropped"], ("parts", "records", "bytes")),
                          (doc["retention"], ("parts_dropped", "records_dropped", "bytes_dropped"))):
        for name, value in zip(names, (len(parts), records, size), strict=True):
            target[name] += value
    ranges = segment["dropped"]["ranges"]
    for part in parts:
        if part["last"]:
            ranges.append([part["first"], part["last"]])
    ranges.sort()
    merged: list[list[int]] = []
    for first, last in ranges:
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
        else:
            merged.append([first, last])
    segment["dropped"]["ranges"] = merged


def drop_next(doc: dict[str, Any], window: int) -> list[tuple[int, int]]:
    """Take the next parts that may go out of the index, and return them. Empty when nothing may go.

    1. Ended segments without a failure, oldest first.
    2. In the current segment, the oldest parts that no failure needs, outside the last window of bytes.
    3. In ended segments with a failure, the oldest parts that no failure needs.
    """
    current = _open_segment(doc)
    for segment in doc["segments"]:
        if segment["ended"] is not None and not segment["failures"]:
            parts = segment["parts"]
            _count_drop(doc, segment, parts)
            doc["retention"]["segments_dropped"] += 1
            doc["segments"].remove(segment)
            # A segment without parts frees nothing, so look on.
            return [(segment["id"], part["n"]) for part in parts] or drop_next(doc, window)
    if current is not None:
        behind = sum(part["bytes"] for part in current["parts"])
        for part in current["parts"][:-1]:
            behind -= part["bytes"]
            if behind < window:
                break
            if not part["pinned"]:
                return _drop_part(doc, current, part)
    for segment in doc["segments"]:
        if segment is not current:
            for part in segment["parts"]:
                if not part["pinned"]:
                    return _drop_part(doc, segment, part)
    return []


def _drop_part(doc: dict[str, Any], segment: dict[str, Any], part: dict[str, Any]) -> list[tuple[int, int]]:
    segment["parts"].remove(part)
    _count_drop(doc, segment, [part])
    return [(segment["id"], part["n"])]


def part_bytes(max_bytes: int) -> int:
    return min(MAX_PART_BYTES, max_bytes // 8)


def _window_bytes(max_bytes: int) -> int:
    return min(WINDOW_BYTES, max_bytes // 8)


def has_room(doc: dict[str, Any], max_bytes: int, *, ends_open_segment: bool) -> bool:
    """Whether another part fits once everything that may go is dropped. Changes nothing."""
    trial = json.loads(json.dumps({key: doc[key] for key in ("segments", "retention")}))
    current = _open_segment(trial)
    if current is not None and ends_open_segment:
        current["ended"] = {}
    while stored_bytes(trial) + 2 * part_bytes(max_bytes) > max_bytes or len(trial["segments"]) >= MAX_SEGMENTS:
        if not drop_next(trial, _window_bytes(max_bytes)):
            return False
    return True


def _segment_gaps(segment: dict[str, Any]) -> int:
    return sum(segment[name] for name in ("gaps", "tail_uncertain", "damaged_records", "missing_parts", "short_parts"))


def case_evidence(segment: dict[str, Any], case: dict[str, Any], last: int) -> dict[str, Any]:
    """Where a failing case's records are. settle_evidence fills in the rest when the case ends."""
    return {
        "segment": segment["id"], "part": case["part"], "offset": case["offset"], "records": [case["first"], last],
        "sequence_from": case["first"], "sequence": "case_only", "clean_start": segment["start"]["state"],
        "gaps": _segment_gaps(segment),
    }


def settle_evidence(doc: dict[str, Any], segment: dict[str, Any], refs: list[dict[str, Any]], last: int,
                    max_bytes: int) -> None:
    """Pin the parts that a failing case needs, and say in its references how much of the sequence that is."""
    first = refs[0]["records"][0]
    parts = [part for part in segment["parts"] if part["first"] <= last or not part["last"]]
    own = [part for part in parts if part["last"] >= first]
    half, full_part = max_bytes // 2, part_bytes(max_bytes)
    pinned = sum(max(part["bytes"], full_part) if part is segment["parts"][-1] else part["bytes"]
                 for other in doc["segments"] for part in other["parts"] if part["pinned"])

    def _fits(chosen: list[dict[str, Any]]) -> bool:
        more = sum(max(part["bytes"], full_part) if part is segment["parts"][-1] else part["bytes"]
                   for part in chosen if not part["pinned"])
        return pinned + more <= half

    whole = not (segment["dropped"]["parts"] or segment["unrecorded"] or segment["damaged_records"]
                 or segment["missing_parts"] or segment["short_parts"])
    recent: list[dict[str, Any]] = []
    for part in reversed(parts):
        # Up to the first hole, and no further than the window.
        if recent and (recent[-1]["n"] != part["n"] + 1 or (
                part["last"] < first and sum(item["bytes"] for item in recent) >= _window_bytes(max_bytes))):
            break
        recent.append(part)
    level, chosen = "case_only", own
    if whole and _fits(parts):
        level, chosen = "complete", parts
    elif _fits(recent):
        level, chosen = "window", recent
    for part in chosen:
        part["pinned"] = True
    start = min([part["first"] for part in chosen if part["first"]] or [first])
    for ref in refs:
        ref.update(records=[first, max(last, first)], sequence=level, gaps=_segment_gaps(segment),
                   sequence_from=first if level == "case_only" else min(start, first))


# --------------------------------------------------------------------------------------------------
# The session child's side: the store and the connection around the target.
# --------------------------------------------------------------------------------------------------


def _as_bytes(data: Any) -> bytes:
    try:
        return bytes(memoryview(data))
    except TypeError:
        return str(data).encode("utf-8", "replace")


class CampaignStore:
    """Writes the records and, while the session child runs, the state file.

    No method raises: a failure of the recorder sets error, and stop asks for the end of the campaign. When
    there is no more room, a campaign with a state directory (required) stops too, because a resume must be able
    to rely on its records; a single job goes on without records, and full says why. The
    methods that boofuzz reaches keep busy above 0 while they work in the main thread, so that a forced stop,
    which is a KeyboardInterrupt from a signal handler, can wait until no record is half written.
    """

    def __init__(self, doc: dict[str, Any], state_file: Path, segments_dir: Path, *, recording: bool, max_bytes: int,
                 start: dict[str, Any], job_id: str, required: bool = True, facts: Callable[[], dict[str, Any]] | None = None) -> None:
        self.doc = doc
        self.recording = recording
        self.facts = facts
        self.busy = 0
        self.error = ""
        self.required = required
        # Why the campaign must end: "limit", "free_space" or "write_failed".
        self.stop = ""
        # Why there are no more parts: "limit" or "free_space".
        self.full = ""
        self.traffic = CALLBACK
        self.connection_class = ""
        self.counts = {"records": 0, "bytes": 0, "records_lost": 0, "messages_truncated": 0, "sends_partial": 0,
                       "outcomes_unknown": 0}
        self._state_file = state_file
        self._segments_dir = segments_dir
        self._max_bytes = max_bytes
        self._part_bytes = part_bytes(max_bytes)
        self._start = start
        self._job_id = job_id
        self._lock = threading.RLock()
        self._main = threading.get_ident()
        self._fd = -1
        self._segment: dict[str, Any] | None = None
        self._part: dict[str, Any] | None = None
        self._digest = hashlib.sha256()
        self._case: dict[str, Any] | None = None
        self._pending: dict[int, tuple[int, int, Any]] = {}
        self._open: dict[int, str] = {}
        self._fold: dict[str, Any] | None = None
        self._last_checkpoint = time.monotonic()
        self._want_checkpoint = False

    # Every public method runs through here.
    def _op(self, work: Callable[..., Any], *args: Any) -> Any:
        main = threading.get_ident() == self._main
        if main:
            self.busy += 1
        try:
            with self._lock:
                return work(*args)
        except Exception as exc:  # noqa: BLE001 - boofuzz must never see an error of the recorder
            self._failed(exc)
            return None
        finally:
            if main:
                self.busy -= 1

    def _failed(self, exc: BaseException) -> None:
        if not self.error:
            text = exc.strerror if isinstance(exc, OSError) and exc.strerror else ""
            self.error = f"{type(exc).__name__}{f': {text}' if text else ''}"
        self.stop = self.stop or "write_failed"
        if self._part is not None:
            self._part["sha256"] = self._digest.hexdigest()
        if self._fd >= 0:
            fd, self._fd = self._fd, -1
            try:
                os.close(fd)
            except OSError:
                pass

    def _no_room(self, why: str) -> None:
        self.full = self.full or why
        if self.required:
            self.stop = self.stop or why

    # ---- frames and parts ----

    def _frame(self, kind: int, body: bytes = b"", **fields: Any) -> int:
        """Write one record and return its seq, or 0 when nothing is written."""
        segment, part = self._segment, self._part
        if segment is None or part is None or self._fd < 0:
            self.counts["records_lost"] += self.recording
            return 0
        if (self.stop or self.full) and part["bytes"] >= 4 * self._part_bytes:
            self.counts["records_lost"] += 1
            return 0
        seq = segment["last_record"] + 1
        case = self._case["index"] if self._case is not None else 0
        data = encode_frame(kind, seq, body, case=case, **fields)
        written, failure = 0, None
        try:
            written = os.write(self._fd, data)
        except OSError as exc:
            failure = exc
        if written != len(data):
            self.counts["records_lost"] += 1
            try:
                os.ftruncate(self._fd, part["bytes"])
            except OSError:
                # The torn end stays. It is counted, and the next reader finds it.
                segment["torn_bytes"] += written
                part["bytes"] += written
                self._digest.update(data[:written])
            self._failed(failure or OSError(errno.ENOSPC, os.strerror(errno.ENOSPC)))
            return 0
        self._digest.update(data)
        segment["last_record"] = part["last"] = seq
        part["first"] = part["first"] or seq
        part["bytes"] += len(data)
        if case:
            part["first_case"] = part["first_case"] or case
            part["last_case"] = max(part["last_case"], case)
        self.counts["records"] += 1
        self.counts["bytes"] += len(data)
        return seq

    def _new_part(self) -> None:
        segment = self._segment
        assert segment is not None
        path = part_path(self._segments_dir, segment["id"], segment["next_part"])
        _own_dir(self._segments_dir)
        _own_dir(path.parent)
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | _NOFOLLOW, 0o600)
        self._part, self._digest = _new_part_entry(segment["next_part"]), hashlib.sha256()
        segment["parts"].append(self._part)
        segment["next_part"] += 1
        self._frame(FILE_HEADER, _json_body(
            format=FORMAT, segment=segment["id"], part=self._part["n"], job_id=self._job_id,
            identity=self.doc["identity"], start=segment["start"]))
        if self._case is not None and self._case["begun"]:
            self._frame(CASE_BEGIN, _json_body(name=self._case["name"]), flags=FLAG_CONTINUED)
        if self._fd >= 0:
            os.fsync(self._fd)
        _sync_dir(path.parent)

    def _close_part(self) -> None:
        part = self._part
        if part is None:
            return
        if self._fd >= 0:
            self._frame(PART_END, _json_body(records=part["last"] - part["first"] + 2))
        if self._fd >= 0:
            os.fsync(self._fd)
            os.close(self._fd)
            self._fd = -1
        part["sha256"] = self._digest.hexdigest()
        self._part = None

    def _new_segment(self, start: dict[str, Any]) -> None:
        segment = _new_segment_entry(self.doc["next_segment"], start)
        self.doc["next_segment"] += 1
        self.doc["segments"].append(segment)
        self._segment = segment
        self._new_part()
        self._frame(SEGMENT_START, _json_body(**start))
        # SPT's own connects to the new target, made by the run command before this process existed.
        for probe in start.get("probes", []):
            segment["last_connection"] += 1
            for kind in (OPEN, CLOSE):
                self._frame(kind, _json_body(connection="probe", purpose=str(probe.get("purpose", "")),
                                             at=str(probe.get("at", ""))),
                            traffic=PROBE, conn=segment["last_connection"])

    def _make_room(self) -> bool:
        """Drop what retention allows until another part fits, with the case that ends it.

        The state says so before a file goes.
        """
        gone: list[tuple[int, int]] = []
        while stored_bytes(self.doc) + 2 * self._part_bytes > self._max_bytes or len(self.doc["segments"]) >= MAX_SEGMENTS:
            dropped = drop_next(self.doc, _window_bytes(self._max_bytes))
            if not dropped:
                self._no_room("limit")
                break
            gone += dropped
        while sum(1 for item in self.doc["segments"] if item["ended"] is not None and not item["failures"]) > MAX_CLEAN_SEGMENTS:
            gone += drop_next(self.doc, _window_bytes(self._max_bytes))
        self._delete(gone)
        return not (self.stop or self.full)

    def _delete(self, gone: list[tuple[int, int]]) -> None:
        if gone:
            self._save_state()
            if not self.error:
                delete_parts(self._segments_dir, gone)

    def _rotate(self) -> None:
        if self.stop or self._part is None:
            return
        if self._make_room():
            self._close_part()
            self._new_part()
        elif self.required:
            return
        else:
            self._close_part()
        self._checkpoint()

    # ---- the state file ----

    def _checkpoint(self) -> None:
        self._save_state()
        self._check_free_space()

    def _save_state(self) -> None:
        """Make the records so far and the state last, in that order."""
        if self._fd >= 0:
            os.fsync(self._fd)
        doc, segment, part = self.doc, self._segment, self._part
        if self.facts is not None:
            facts = self.facts()
            doc["last_case_index"] = max(doc["last_case_index"], facts.pop("last_case_index"))
            if facts.pop("approximate"):
                doc["case_numbers"] = "approximate"
            doc["job"].update(facts)
        if segment is not None and segment["parts"]:
            latest = part or segment["parts"][-1]
            case = self._case
            segment["last_ns"] = time.time_ns()
            doc["checkpoint"] = {
                "segment": segment["id"], "part": latest["n"], "bytes": latest["bytes"], "seq": segment["last_record"],
                "case": {key: case[key] for key in ("index", "name", "segment", "first", "part", "offset", "sent", "failed")}
                if case is not None else None,
            }
        doc["updated_at"] = _utc_iso()
        try:
            replace_json(self._state_file, doc)
        finally:
            self._last_checkpoint, self._want_checkpoint = time.monotonic(), False

    def _check_free_space(self) -> None:
        if not self.recording or self.stop or self.full:
            return
        free, floor = _free_space(self._segments_dir, 0 if self.required else ARTIFACT_FREE_FLOOR_BYTES)
        gone: list[tuple[int, int]] = []
        while free < floor:
            sizes = stored_bytes(self.doc)
            dropped = drop_next(self.doc, _window_bytes(self._max_bytes))
            if not dropped:
                self._no_room("free_space")
                break
            gone += dropped
            free += sizes - stored_bytes(self.doc)
        self._delete(gone)
        if self.full and not self.required:
            self._close_part()

    def _tick(self) -> None:
        # Only the main thread: between a failure's record and its count, another thread's checkpoint would
        # name the record as handled and lose the failure at a kill.
        if self.error or threading.get_ident() != self._main:
            return
        waited = time.monotonic() - self._last_checkpoint
        if waited >= CHECKPOINT_SECONDS or (self._want_checkpoint and waited >= FAILURE_CHECKPOINT_SECONDS):
            self._checkpoint()

    # ---- life cycle ----

    def begin(self) -> None:
        """Continue the open segment of an external target, or start a new one. QAToolError when it fails."""
        self._op(self._begin)
        if self.error:
            raise qa_tools.QAToolError("RECORD_WRITE_FAILED", f"Cannot write the traffic records: {self.error}")
        if self.stop:
            raise qa_tools.QAToolError("RECORD_NO_SPACE" if self.stop == "free_space" else "RECORD_LIMIT",
                                       "No room for more traffic records")

    def _begin(self) -> None:
        doc, start = self.doc, self._start
        if not self.recording:
            doc["unrecorded_jobs"] += 1
            self._checkpoint()
            return
        segment = _open_segment(doc)
        external = start["reason"] == EXTERNAL
        if segment is not None and not (external and segment["start"]["reason"] == EXTERNAL):
            segment["ended"] = {"reason": "new_target_start", "at": _utc_iso()}
            segment = None
        _own_dir(self._segments_dir)
        if not self._make_room():
            self._checkpoint()
            return
        continued = segment is not None
        if segment is None:
            self._new_segment(start)
        else:
            self._segment = segment
            self._new_part()
        segment = self._segment
        assert segment is not None
        missed, doc["unrecorded_jobs"] = doc["unrecorded_jobs"], 0
        if external and missed:
            segment["unrecorded"] = True
            self._gap("not_recorded", jobs=missed)
        elif continued:
            self._gap("between_jobs", seconds=round(max(0, time.time_ns() - segment["last_ns"]) / 1e9, 3))
        self._checkpoint()

    def _gap(self, reason: str, **fields: Any) -> None:
        assert self._segment is not None
        self._segment["gaps"] += 1
        self._frame(GAP, _json_body(reason=reason, **fields))

    def next_segment(self, reason: str, start: dict[str, Any]) -> None:
        """End the current segment and start the next one.

        For whatever restarts the target: call it right after the new target process exists, before anything
        connects to it. It may come inside an open case, because boofuzz restarts targets there. The case then
        ends in the old segment, with any failure it already had. If it sends more, it continues in the new one.
        """
        self._op(self._next_segment, reason, start)

    def _next_segment(self, reason: str, start: dict[str, Any]) -> None:
        if not self.recording or self._segment is None or self.error:
            return
        self._settle_traffic()
        self._close_connections("segment_end")
        case = self._case
        if case is not None and case["begun"]:
            self._end_case_records("continued", case["index"] + (1 if case["failed"] else 0), case["failed"], FLAG_CONTINUED)
            case.update(begun=False, evidence=None)
        self._end_segment(reason)
        if self._make_room():
            self._new_segment(start)
            self._checkpoint()
        else:
            self._segment = None

    def _end_segment(self, reason: str) -> None:
        assert self._segment is not None
        self._frame(SEGMENT_END, _json_body(reason=reason))
        self._segment["ended"] = {"reason": reason, "at": _utc_iso()}
        self._close_part()

    def finish(self) -> None:
        """The end of the session: close the part and write the last checkpoint."""
        self._op(self._finish)

    def _finish(self) -> None:
        self._settle_traffic()
        self._close_connections("job_end")
        self._case = None
        if self._segment is not None and self._fd >= 0:
            if self._segment["start"]["reason"] == EXTERNAL:
                self._close_part()
            else:
                # The run command stops the target that it started.
                self._end_segment("job_end")
        self._checkpoint()

    def progress(self) -> dict[str, int]:
        return {"segment": self._segment["id"] if self._segment is not None else 0,
                "record_bytes": stored_bytes(self.doc), "records_dropped": self.doc["retention"]["records_dropped"]}

    # ---- cases, from the fuzz logger ----

    def case_begin(self, index: int, name: str) -> None:
        self._op(self._case_begin, index, name)

    def _case_begin(self, index: int, name: str) -> None:
        self._settle_traffic()
        self._case = None
        if self._part is not None and self._part["bytes"] >= self._part_bytes:
            self._rotate()
        self._case = {"index": index, "name": name, "segment": 0, "first": 0, "part": 0, "offset": 0, "begun": False,
                      "sent": False, "failed": False, "evidence": None, "keep": False}
        # No checkpoint here: the case logger counts the case only after this.
        self._begin_case_records(0)

    def _begin_case_records(self, flags: int) -> None:
        case, segment = self._case, self._segment
        if case is None or segment is None or self._part is None:
            return
        part, offset = self._part["n"], self._part["bytes"]
        seq = self._frame(CASE_BEGIN, _json_body(name=case["name"]), flags=flags)
        if seq:
            case.update(segment=segment["id"], first=seq, part=part, offset=offset, begun=True)

    def fail(self, text: Any) -> dict[str, Any] | None:
        """Record a failed check. Returns the reference to the case's records, which case_end completes."""
        return self._op(self._fail, text)

    def keep_case(self) -> None:
        """Say that a list names the open case as failed. Only such a case keeps its records from being dropped:
        otherwise a target that fails everywhere would fill the limit with cases that no list names."""
        if self._case is not None:
            self._case["keep"] = True

    def _fail(self, text: Any) -> dict[str, Any] | None:
        case = self._case
        self._want_checkpoint = True
        if case is None:
            return None
        self._settle_traffic()
        self._before_record()
        seq = self._frame(FAIL, _text_body(text))
        case["failed"] = True
        segment, part = self._segment, self._part
        if not case["begun"] or segment is None:
            return None
        if case["evidence"] is None:
            segment["failures"] += 1
            if part is not None:
                part["failures"] += 1
            case["evidence"] = case_evidence(segment, case, segment["last_record"])
        elif seq:
            case["evidence"]["records"][1] = seq
        return case["evidence"]

    def log_error(self, text: Any) -> int:
        """Record an error text and return its seq, 0 when it is not recorded."""
        return self._op(self._log_error, text) or 0

    def _log_error(self, text: Any) -> int:
        self._settle_traffic()
        return self._frame(ERROR, _text_body(text))

    def case_end(self, verdict: str, next_index: int, counted: bool) -> None:
        self._op(self._case_end, verdict, next_index, counted)

    def _case_end(self, verdict: str, next_index: int, counted: bool) -> None:
        self._settle_traffic()
        case = self._case
        if case is None:
            return
        if case["begun"]:
            self._end_case_records(verdict, next_index, counted, FLAG_INTERRUPTED if verdict == "interrupted" else 0)
        self._case = None
        self._want_checkpoint = self._want_checkpoint or case["failed"]
        self._tick()

    def _end_case_records(self, verdict: str, next_index: int, counted: bool, flags: int) -> None:
        case, segment = self._case, self._segment
        assert case is not None and segment is not None
        self._frame(CASE_END, _json_body(verdict=verdict, next=next_index, counted=counted), flags=flags)
        if case["evidence"] is not None and case["keep"]:
            settle_evidence(self.doc, segment, [case["evidence"]], segment["last_record"], self._max_bytes)

    # ---- traffic, from the connection ----

    def _label(self) -> int:
        return self.traffic if threading.get_ident() == self._main else CALLBACK

    def before(self, kind: int, conn: int, data: Any = b"") -> None:
        """Remember a call that is about to be made: a stop can end it before its outcome is recorded."""
        self._pending[threading.get_ident()] = (kind, conn, data)

    def _settle_traffic(self) -> None:
        """Write what is still held back: a call without a known outcome, and repeated failed opens."""
        pending = self._pending.pop(threading.get_ident(), None)
        if pending is not None:
            kind, conn, data = pending
            self._before_record()
            body = _as_bytes(data) if kind == SEND else b"" if kind == RECV else _json_body()
            self.counts["outcomes_unknown"] += 1
            self._frame(kind, body, traffic=self._label() if kind in (SEND, RECV) else NO_TRAFFIC, conn=conn,
                        flags=FLAG_UNKNOWN, requested=len(body) if kind == SEND else 0)
            if kind == SEND and self._case is not None:
                self._case["sent"] = True
        self._write_fold()
        self._fold = None

    def _write_fold(self) -> None:
        fold = self._fold
        if fold is not None and fold["count"]:
            self._frame(OPEN_FAILED, _json_body(error=fold["error"], errno=fold["errno"], repeated=fold["count"]))
            fold.update(count=0, written=time.monotonic())

    def _before_record(self) -> None:
        if self._fold is not None:
            self._write_fold()
            self._fold = None
        # Only the main thread, for the reason that _tick gives.
        if (self._part is not None and self._part["bytes"] >= 2 * self._part_bytes
                and threading.get_ident() == self._main):
            self._rotate()
        if self._case is not None and not self._case["begun"] and self._part is not None:
            # The case went on after the target was restarted: the new segment names it again.
            self._begin_case_records(FLAG_CONTINUED)

    def opened(self, connection: str, local: bool, elapsed_us: int) -> int:
        """Record a new connection and return its number."""
        return self._op(self._opened, connection, local, elapsed_us) or 0

    def _opened(self, connection: str, local: bool, elapsed_us: int) -> int:
        self._pending.pop(threading.get_ident(), None)
        self._before_record()
        if self._segment is None:
            return 0
        self._segment["last_connection"] += 1
        conn = self._segment["last_connection"]
        self._open[conn] = connection
        self._frame(OPEN, _json_body(connection=connection, local=local), conn=conn, elapsed_us=elapsed_us)
        self._tick()
        return conn

    def open_failed(self, exc: BaseException, elapsed_us: int) -> None:
        self._op(self._open_failed, exc, elapsed_us)

    def _open_failed(self, exc: BaseException, elapsed_us: int) -> None:
        self._pending.pop(threading.get_ident(), None)
        code = exc.errno if isinstance(exc, OSError) and exc.errno else 0
        fold = self._fold
        if fold is not None and (fold["error"], fold["errno"], fold["text"]) == (type(exc).__name__, code, str(exc)):
            # A dead target is retried twice a second for hours: count it, and write the count now and then.
            fold["count"] += 1
            if time.monotonic() - fold["written"] >= FOLD_SECONDS:
                self._write_fold()
        else:
            self._before_record()
            self._frame(OPEN_FAILED, _json_body(error=type(exc).__name__, errno=code, repeated=1), elapsed_us=elapsed_us)
            self._fold = {"error": type(exc).__name__, "errno": code, "text": str(exc), "count": 0,
                          "written": time.monotonic()}
        self._tick()

    def closed(self, conn: int) -> None:
        self._op(self._closed, conn)

    def _closed(self, conn: int) -> None:
        self._pending.pop(threading.get_ident(), None)
        # boofuzz closes again after every failure, and after a restart: when nothing is open, that is no event.
        if self._open.pop(conn, None) is not None:
            self._before_record()
            self._frame(CLOSE, _json_body(), conn=conn)

    def _close_connections(self, reason: str) -> None:
        for conn in sorted(self._open):
            self._frame(CLOSE, _json_body(implied_by=reason), conn=conn)
        self._open.clear()

    def sent(self, conn: int, data: Any, count: Any, elapsed_us: int) -> None:
        """Record a send that returned: count bytes were accepted. A count that is no number is no outcome."""
        self._op(self._sent, conn, data, count, elapsed_us)

    def _sent(self, conn: int, data: Any, count: Any, elapsed_us: int) -> None:
        self._pending.pop(threading.get_ident(), None)
        self._before_record()
        body = _as_bytes(data)
        known = _is_int(count) and count <= len(body)
        if self._case is not None:
            self._case["sent"] = True
        self.counts["sends_partial"] += known and count < len(body)
        self.counts["outcomes_unknown"] += not known
        self._message(SEND, body[:count] if known else body, conn, count if known else 0, len(body), elapsed_us,
                      0 if known else FLAG_UNKNOWN)

    def received(self, conn: int, data: Any, asked: Any, elapsed_us: int) -> None:
        self._op(self._received, conn, data, asked, elapsed_us)

    def _received(self, conn: int, data: Any, asked: Any, elapsed_us: int) -> None:
        self._pending.pop(threading.get_ident(), None)
        self._before_record()
        body = _as_bytes(data) if data is not None else b""
        self._message(RECV, body, conn, len(body), asked if _is_int(asked) else 0, elapsed_us, 0)

    def _message(self, kind: int, body: bytes, conn: int, transferred: int, requested: int, elapsed_us: int,
                 flags: int) -> None:
        self.counts["messages_truncated"] += len(body) > MESSAGE_BYTES
        self._frame(kind, body, traffic=self._label(), conn=conn, transferred=transferred, requested=requested,
                    elapsed_us=elapsed_us, flags=flags)
        self._tick()

    def io_error(self, conn: int, operation: str, exc: BaseException, data: Any, asked: Any, elapsed_us: int) -> None:
        self._op(self._io_error, conn, operation, exc, data, asked, elapsed_us)

    def _io_error(self, conn: int, operation: str, exc: BaseException, data: Any, asked: Any, elapsed_us: int) -> None:
        self._pending.pop(threading.get_ident(), None)
        self._before_record()
        attempted = _as_bytes(data) if data is not None else b""
        code = getattr(exc, "errno", None) or getattr(exc, "socket_errno", None)
        body = _json_body(operation=operation, error=type(exc).__name__, errno=code if _is_int(code) else 0)
        self.counts["messages_truncated"] += len(body) + 1 + len(attempted) > MESSAGE_BYTES
        self._frame(IO_ERROR, body + b"\n" + attempted, traffic=self._label(), conn=conn, elapsed_us=elapsed_us,
                    requested=len(attempted) if data is not None else asked if _is_int(asked) else 0)
        self._tick()


class RecordingConnection:
    """A boofuzz connection that records what really went through the one it stands for.

    Everything else, attributes included, goes to the inner connection. Errors are recorded and raised again
    unchanged. "Sent" means accepted by this host's kernel, not read by the target.
    """

    _OWN = frozenset({"_spt_inner", "_spt_store", "_spt_conn"})

    def __init__(self, inner: Any, store: CampaignStore) -> None:
        self._spt_inner = inner
        self._spt_store = store
        self._spt_conn = 0
        store.connection_class = type(inner).__name__

    def __getattr__(self, name: str) -> Any:
        if name in RecordingConnection._OWN:
            raise AttributeError(name)
        return getattr(self._spt_inner, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in RecordingConnection._OWN:
            object.__setattr__(self, name, value)
        else:
            setattr(self._spt_inner, name, value)

    def open(self, *args: Any, **kwargs: Any) -> Any:
        store = self._spt_store
        if self._spt_conn:
            store.closed(self._spt_conn)
            self._spt_conn = 0
        store.before(OPEN, 0)
        started = time.monotonic_ns()
        try:
            result = self._spt_inner.open(*args, **kwargs)
        except Exception as exc:
            store.open_failed(exc, (time.monotonic_ns() - started) // 1000)
            raise
        # Opening a UDP socket sends nothing: the target does not see it.
        sock_type = getattr(getattr(self._spt_inner, "_sock", None), "type", None)
        local = getattr(sock_type, "name", "") == "SOCK_DGRAM"
        self._spt_conn = store.opened(type(self._spt_inner).__name__, local, (time.monotonic_ns() - started) // 1000)
        return result

    def close(self, *args: Any, **kwargs: Any) -> Any:
        conn, self._spt_conn = self._spt_conn, 0
        try:
            return self._spt_inner.close(*args, **kwargs)
        finally:
            if conn:
                self._spt_store.closed(conn)

    def send(self, *args: Any, **kwargs: Any) -> Any:
        store, conn = self._spt_store, self._spt_conn
        data = args[0] if args else next(iter(kwargs.values()), b"")
        store.before(SEND, conn, data)
        started = time.monotonic_ns()
        try:
            count = self._spt_inner.send(*args, **kwargs)
        except Exception as exc:
            store.io_error(conn, "send", exc, data, None, (time.monotonic_ns() - started) // 1000)
            raise
        store.sent(conn, data, count, (time.monotonic_ns() - started) // 1000)
        return count

    def recv(self, *args: Any, **kwargs: Any) -> Any:
        store, conn = self._spt_store, self._spt_conn
        asked = args[0] if args else next(iter(kwargs.values()), None)
        store.before(RECV, conn)
        started = time.monotonic_ns()
        try:
            data = self._spt_inner.recv(*args, **kwargs)
        except Exception as exc:
            store.io_error(conn, "recv", exc, None, asked, (time.monotonic_ns() - started) // 1000)
            raise
        store.received(conn, data, asked, (time.monotonic_ns() - started) // 1000)
        return data


def wrap_target(session: Any, store: CampaignStore) -> None:
    """Record the connection of the session's target. Called again and again: a script may replace it."""
    targets = getattr(session, "targets", None) or []
    connection = getattr(targets[0], "_target_connection", None) if targets else None
    if connection is not None and type(connection) is not RecordingConnection:
        targets[0]._target_connection = RecordingConnection(connection, store)


def label_traffic(session: Any, store: CampaignStore) -> None:
    """Tell a case's own messages, unfuzzed and fuzzed, from what the script's callbacks send."""

    def _labelled(fn: Any, label: int) -> Any:
        def _call(*args: Any, **kwargs: Any) -> Any:
            before, store.traffic = store.traffic, label
            try:
                return fn(*args, **kwargs)
            finally:
                store.traffic = before

        return _call

    for name, label in (("transmit_normal", PREP), ("transmit_fuzz", FUZZ)):
        if callable(getattr(session, name, None)):
            setattr(session, name, _labelled(getattr(session, name), label))


def store_from_plan(path: Path) -> CampaignStore:
    """The session child's store, from the plan that the run command wrote (CampaignState.plan)."""
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
        state_file = Path(plan["state_file"])
        doc = json.loads(state_file.read_text(encoding="utf-8"))
        check_state(doc)
        return CampaignStore(doc, state_file, Path(plan["segments_dir"]), recording=plan["recording"] is True,
                             max_bytes=int(plan["max_bytes"]), start=plan["start"], job_id=str(plan["job_id"]),
                             required=plan["required"] is True)
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise qa_tools.QAToolError("RECORD_PLAN_INVALID", f"{path.name}: {type(exc).__name__}: {exc}") from exc


# --------------------------------------------------------------------------------------------------
# The run command's side: the lock, the state file, recovery and the evidence of a job.
# --------------------------------------------------------------------------------------------------


def delete_parts(segments_dir: Path, parts: Iterable[tuple[int, int]]) -> None:
    """Delete part files by number, and their directory once it is empty."""
    for segment, number in parts:
        path = part_path(segments_dir, segment, number)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        try:
            path.parent.rmdir()
        except OSError:
            pass


def _parts_on_disk(segments_dir: Path) -> list[tuple[int, int]]:
    """(segment, part) of every part file. Refuses a symlink where SPT keeps its own files."""
    found: list[tuple[int, int]] = []
    if segments_dir.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {segments_dir}")
    if not segments_dir.is_dir():
        return found
    for directory in sorted(segments_dir.iterdir()):
        match = _SEGMENT_DIR_RE.fullmatch(directory.name)
        if match is None:
            continue
        if directory.is_symlink():
            raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {directory}")
        if not directory.is_dir():
            continue
        for path in sorted(directory.iterdir()):
            part = _PART_FILE_RE.fullmatch(path.name)
            if part is None:
                continue
            if path.is_symlink():
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {path}")
            found.append((int(match[1]), int(part[1])))
    return sorted(found)


class _Recovery:
    """Reads what a killed job wrote after its last checkpoint, and brings the state document up to date."""

    def __init__(self, doc: dict[str, Any], segments_dir: Path, groups: qa_protocol_findings.FailureGroups,
                 max_bytes: int) -> None:
        self.doc = doc
        self.torn_bytes = 0
        self.damaged_records = 0
        self.tail_uncertain = False
        self._dir = segments_dir
        self._groups = groups
        self._max_bytes = max_bytes
        self._job = doc["job"]
        checkpoint = doc["checkpoint"] or {"segment": 0, "part": 0, "bytes": 0, "case": None}
        self._at = (checkpoint["segment"], checkpoint["part"], checkpoint["bytes"])
        self._case = dict(checkpoint["case"]) if checkpoint["case"] else None
        self._next = 0
        # The session numbers the cases that it opened, and so does this.
        groups.restore(self._job["failure_groups"], self._job["opened"], self._job["case_keys"])

    def run(self) -> None:
        on_disk = set(_parts_on_disk(self._dir))
        segment_id, number, start = self._at
        # The checkpoint can name a segment that retention has dropped since. It is then only a position.
        segment = next((item for item in self.doc["segments"] if item["id"] == segment_id), None)
        part = next((item for item in segment["parts"] if item["n"] == number), None) if segment is not None else None
        if segment is not None and part is not None:
            if (segment_id, number) in on_disk:
                self._read(segment, part, start)
            else:
                self.tail_uncertain = True
        while True:
            if (segment_id, number + 1) in on_disk and any(item["id"] == segment_id for item in self.doc["segments"]):
                number += 1
            elif (segment_id + 1, 1) in on_disk and segment_id + 1 >= self.doc["next_segment"]:
                segment_id, number = segment_id + 1, 1
            else:
                break
            self._adopt(segment_id, number)
        self._end()

    def _segment(self, segment_id: int) -> dict[str, Any]:
        for segment in self.doc["segments"]:
            if segment["id"] == segment_id:
                return segment
        raise ValueError(f"segment {segment_id} is not in the state")

    def _adopt(self, segment_id: int, number: int) -> None:
        """Take in a part that was created after the last checkpoint."""
        path = part_path(self._dir, segment_id, number)
        frames = read_frames(path)
        first = next(frames, None)
        frames.close()
        info = first.info() if first is not None and first.kind == FILE_HEADER else {}
        if first is not None and not (
            info.get("format") == FORMAT and info.get("segment") == segment_id and info.get("part") == number
            and info.get("job_id") == self._job["job_id"] and info.get("identity") == self.doc["identity"]
        ):
            raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{path} was not written by the job that the state names; "
                                       "use an empty --state-dir")
        if segment_id >= self.doc["next_segment"]:
            previous = _open_segment(self.doc)
            if previous is not None:
                previous["ended"] = {"reason": "new_target_start", "at": _utc_iso()}
            start = info.get("start") or {"state": "unknown", "reason": "exited_before_ready"}
            entry = _new_segment_entry(segment_id, start)
            self.doc["segments"].append(entry)
            self.doc["next_segment"] = segment_id + 1
            _check_segment(entry, self.doc["next_segment"])
        segment = self._segment(segment_id)
        part = _new_part_entry(number)
        segment["parts"].append(part)
        segment["next_part"] = number + 1
        self._read(segment, part, 0)

    def _read(self, segment: dict[str, Any], part: dict[str, Any], start: int) -> None:
        path, report = part_path(self._dir, segment["id"], part["n"]), ReadReport()
        for frame in read_frames(path, start, report):
            self._take(segment, part, frame)
        if report.size < start:
            segment["short_parts"] += 1
            self.tail_uncertain = True
            for _frame in read_frames(path, 0, report):
                pass  # only to count what its end lost
        segment["torn_bytes"] += report.torn_bytes
        segment["damaged_records"] += report.damaged_records
        self.torn_bytes += report.torn_bytes
        self.damaged_records += report.damaged_records
        part["bytes"] = report.size
        part["sha256"] = _file_sha256(path)

    def _take(self, segment: dict[str, Any], part: dict[str, Any], frame: Frame) -> None:
        segment["last_record"] = part["last"] = max(segment["last_record"], frame.seq)
        part["first"] = part["first"] or frame.seq
        segment["last_connection"] = max(segment["last_connection"], frame.conn)
        segment["last_ns"] = max(segment["last_ns"], frame.utc_ns)
        if frame.case:
            part["first_case"] = part["first_case"] or frame.case
            part["last_case"] = max(part["last_case"], frame.case)
        case = self._case
        if frame.kind == CASE_BEGIN:
            here = {"segment": segment["id"], "first": frame.seq, "part": part["n"], "offset": frame.offset}
            if case is not None and case["index"] == frame.case and frame.flags & FLAG_CONTINUED:
                if case["segment"] != segment["id"]:
                    case.update(here)  # the target was restarted inside the case
                return
            self._job["opened"] += 1
            self._job["counted"] = False
            self._case = {"index": frame.case, "name": str(frame.info().get("name", "")), "sent": False, "failed": False, **here}
        elif frame.kind == SEND and case is not None:
            case["sent"] = True
        elif frame.kind == FAIL and case is not None:
            self._failure(segment, part, case, frame)
        elif frame.kind == CASE_END and case is not None:
            info = frame.info()
            next_index = info.get("next")
            if not _is_int(next_index) or not isinstance(info.get("counted"), bool):
                raise qa_tools.QAToolError("STATE_CORRUPT", f"Record {frame.seq} of segment {segment['id']} is malformed")
            self._settle(segment, case, frame.seq)
            self._next = max(self._next, next_index)
            self._job["counted"] = info["counted"]
            if next_index > frame.case + 1:
                self.doc["case_numbers"] = "approximate"
            if not frame.flags & FLAG_CONTINUED:
                self._case = None
        elif frame.kind == GAP:
            segment["gaps"] += 1
            segment["unrecorded"] = segment["unrecorded"] or frame.info().get("reason") == "not_recorded"
            self.doc["unrecorded_jobs"] = 0
        elif frame.kind == SEGMENT_END:
            segment["ended"] = {"reason": str(frame.info().get("reason", "")), "at": _utc_iso()}

    def _refs(self, segment: dict[str, Any], case: dict[str, Any]) -> list[dict[str, Any]]:
        """Every reference to this case's records among the job's failures."""
        examples = [example for group in self._groups.export()["groups"] for example in group["example_cases"]]
        refs = [item["evidence"] for item in [*examples, *self._job["failing_cases"]] if "evidence" in item]
        return [ref for ref in refs if ref["segment"] == segment["id"] and ref["records"][0] == case["first"]]

    def _failure(self, segment: dict[str, Any], part: dict[str, Any], case: dict[str, Any], frame: Frame) -> None:
        refs = self._refs(segment, case)
        evidence = refs[0] if refs else case_evidence(segment, case, frame.seq)
        evidence["records"][1] = frame.seq
        if not refs:
            segment["failures"] += 1
            part["failures"] += 1
        if not case["failed"]:
            self._job["failure_count"] += 1
            if len(self._job["failing_cases"]) < MAX_FAILING_CASES:
                self._job["failing_cases"].append({
                    "id": f"case-{frame.case:04d}", "name": case["name"][:qa_protocol_findings.NAME_CHARS],
                    "evidence": evidence})
        case["failed"] = True
        self._groups.add(frame.text(), self._job["opened"], frame.case, case["name"], evidence)

    def _settle(self, segment: dict[str, Any], case: dict[str, Any], last: int) -> None:
        refs = self._refs(segment, case)
        if refs:
            settle_evidence(self.doc, segment, refs, last, self._max_bytes)

    def _end(self) -> None:
        """The case that was open at the kill, and where the campaign goes on."""
        job, case = self._job, self._case
        job["failure_groups"] = self._groups.export()
        last = self.doc["last_case_index"]
        if case is not None and case["failed"]:
            # boofuzz pauses after a failure, so a kill there is likely. The case did run.
            segment = next((item for item in self.doc["segments"] if item["id"] == case["segment"]), None)
            if segment is not None:
                self._settle(segment, case, segment["last_record"])
            job["counted"] = True
            last = max(last, case["index"])
        elif case is not None:
            job["counted"] = False
            self.tail_uncertain = True
        if self.tail_uncertain:
            current = _open_segment(self.doc)
            if current is not None:
                current["tail_uncertain"] += 1
        self.doc["last_case_index"] = max(last, self._next - 1)
        job["test_case_count"] = max(0, job["opened"] - (0 if job["counted"] else 1))


class CampaignState:
    """What the run command does with a state directory, or with the records of a single job."""

    def __init__(self, *, state_dir: Path | None, work_dir: Path, artifact_dir: Path, recording: bool, max_bytes: int,
                 artifact_max_bytes: int, job_id: str) -> None:
        self.stateful = state_dir is not None
        self.recording = recording
        self.active = self.stateful or recording
        self.artifact_dir = artifact_dir
        self.artifact_max_bytes = artifact_max_bytes
        # Without a state directory the parts are the artifacts. A quarter is left for cases.spr.
        self.max_bytes = max_bytes if self.stateful else artifact_max_bytes * 3 // 4
        self.job_id = job_id
        self.state_file = (state_dir / STATE_NAME) if state_dir is not None else work_dir / "recording-state.json"
        self.segments_dir = (state_dir / SEGMENTS_NAME) if state_dir is not None else artifact_dir
        self._lock_file = (state_dir / LOCK_NAME) if state_dir is not None else None
        self.lock_fd: int | None = None
        self.lock = "none"
        self.doc: dict[str, Any] = {}
        self.fresh = True
        self.upgraded = False
        # Jobs whose failures this one reports for them, and this job's own block once it is known.
        self.carried: list[dict[str, Any]] = []
        self.block: dict[str, Any] | None = None
        # What ended() added to the unreported jobs.
        self._unreported: dict[str, Any] | None = None
        self.started = False

    # ---- before the campaign ----

    def acquire(self) -> None:
        """Hold the state directory for this job. The session child keeps the lock if the run command dies."""
        if self._lock_file is None:
            return
        try:
            import fcntl  # noqa: PLC0415 - POSIX only
        except ImportError:
            self.lock = "unavailable"
            return
        try:
            fd = os.open(self._lock_file, os.O_RDWR | os.O_CREAT | _NOFOLLOW, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {self._lock_file}") from exc
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EWOULDBLOCK, errno.EACCES):
                raise qa_tools.QAToolError(
                    "STATE_BUSY", f"Another job, or the session of a job that was killed, still uses {self._lock_file.parent}"
                ) from exc
            if exc.errno != errno.ENOLCK and exc.errno not in _NOT_SUPPORTED:
                raise
            self.lock = "unavailable"
        else:
            self.lock_fd, self.lock = fd, "held"

    def release(self) -> None:
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None

    def load(self, identity: dict[str, Any], *, resume: bool) -> None:
        """Read the state, or start a new one, and refuse a campaign that is not this one."""
        if not self.stateful:
            self.doc = new_state(identity)
            return
        if self.state_file.is_symlink():
            raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink state file: {self.state_file}")
        parts = _parts_on_disk(self.segments_dir)
        if not self.state_file.is_file():
            if parts:
                raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{self.segments_dir} holds records without {STATE_NAME}, "
                                           "so their campaign cannot be verified; use an empty --state-dir")
            self.doc = new_state(identity)
            return
        try:
            doc = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            raise qa_tools.QAToolError("STATE_CORRUPT", f"Cannot parse {self.state_file}: {exc}") from exc
        if not isinstance(doc, dict):
            raise qa_tools.QAToolError("STATE_CORRUPT", f"Expected JSON object in {self.state_file}")
        if not resume:
            raise qa_tools.QAToolError("STATE_EXISTS", f"{self.state_file} already holds a campaign; pass --resume to "
                                       "continue it or use an empty --state-dir")
        self.fresh = False
        if "state_version" not in doc:
            self.doc = self._upgraded(doc, identity, parts)
            return
        version = doc["state_version"]
        if not _is_int(version, 1):
            raise qa_tools.QAToolError("STATE_CORRUPT", f"{self.state_file}: state_version is not a number")
        if version != STATE_VERSION:
            raise qa_tools.QAToolError("STATE_VERSION_UNSUPPORTED", f"{self.state_file} has state version {version}; "
                                       f"this SPT reads version {STATE_VERSION}")
        try:
            check_state(doc)
            qa_protocol_findings.checked_known_keys(doc.get("known_failures"))
        except (ValueError, KeyError, TypeError) as exc:
            raise qa_tools.QAToolError("STATE_CORRUPT", f"{self.state_file}: {exc}") from exc
        self._same_campaign(doc["identity"], identity)
        self.doc = doc

    def _same_campaign(self, saved: dict[str, Any], identity: dict[str, Any]) -> None:
        different = [f"{name} was {saved.get(name)!r} and is now {identity.get(name)!r}"
                     for name in sorted({*saved, *identity}) if saved.get(name) != identity.get(name)]
        if different:
            raise qa_tools.QAToolError("RESUME_MISMATCH", f"{self.state_file} belongs to another campaign: "
                                       + "; ".join(different))

    def _upgraded(self, old: dict[str, Any], identity: dict[str, Any], parts: list[tuple[int, int]]) -> dict[str, Any]:
        """A state from before the records: taken over when its script is known, else refused."""
        if parts:
            raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{self.state_file} was written by an SPT that keeps no records, "
                                       f"but {self.segments_dir} holds some; use an empty --state-dir")
        known = {name: old[name] for name in ("protocol", "mode", "script_sha256") if name in old}
        self._same_campaign({**identity, **known}, identity)
        if not {"protocol", "mode", "script_sha256"} <= known.keys():
            raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{self.state_file} does not say which campaign script its case "
                                       "numbers belong to; use an empty --state-dir")
        doc = new_state(identity)
        try:
            for name in ("last_case_index", "run_count", "known_failures_dropped"):
                value = old.get(name, 0)
                if not _is_int(value):
                    raise ValueError(f"{name} is not a count")
                doc[name] = value
            doc["known_failures"] = qa_protocol_findings.checked_known_keys(old.get("known_failures", []))
        except ValueError as exc:
            raise qa_tools.QAToolError("STATE_CORRUPT", f"{self.state_file}: {exc}") from exc
        doc.update(exhausted=old.get("exhausted") is True, last_job_id=str(old.get("last_job_id", "")),
                   last_stop_reason="cancelled" if old.get("last_stop_reason") == "cancelled" else "completed",
                   # The jobs so far sent messages that no record has.
                   unrecorded_jobs=doc["run_count"])
        self.upgraded = True
        return doc

    def recover(self, groups: qa_protocol_findings.FailureGroups) -> None:
        """Take in what a killed job left, and collect the failures that no job has reported yet."""
        doc = self.doc
        if self.fresh:
            return
        if doc["last_stop_reason"] == "running":
            block = self._recovered_block(groups, "killed")
            doc["unreported"].append(block)
            doc["last_stop_reason"] = "error"
            doc["known_failures"], dropped = qa_protocol_findings.merged_known_keys(doc["known_failures"], block["failure_groups"])
            doc["known_failures_dropped"] += dropped
        self._check_files()
        self.carried = json.loads(json.dumps(doc["unreported"]))
        if self.lock == "held":
            for path in self.state_file.parent.iterdir():
                if _STATE_TMP_RE.fullmatch(path.name) and not path.is_symlink() and path.is_file():
                    path.unlink()

    def _recovered_block(self, groups: qa_protocol_findings.FailureGroups, reason: str) -> dict[str, Any]:
        found = _Recovery(self.doc, self.segments_dir, groups, self.max_bytes)
        try:
            found.run()
        except ValueError as exc:
            if isinstance(exc, qa_tools.QAToolError):
                raise
            raise qa_tools.QAToolError("STATE_CORRUPT", f"{self.segments_dir}: {exc}") from exc
        block = self._block(self.doc["job"], reason)
        block.update(torn_bytes=found.torn_bytes, damaged_records=found.damaged_records,
                     tail_uncertain=found.tail_uncertain)
        self.doc["job"], self.doc["checkpoint"] = None, None
        return block

    @staticmethod
    def _block(job: dict[str, Any], reason: str) -> dict[str, Any]:
        return {**{name: job[name] for name in ("job_id", "test_case_count", "failure_count", "failure_groups", "failing_cases")},
                "started_at": str(job.get("started_at", "")), "reason": reason, "torn_bytes": 0, "damaged_records": 0,
                "tail_uncertain": False}

    def _check_files(self) -> None:
        """Count indexed parts that are gone or too short, and delete parts whose drop a kill cut short."""
        on_disk = set(_parts_on_disk(self.segments_dir))
        indexed = set()
        for segment in self.doc["segments"]:
            for part in list(segment["parts"]):
                if (segment["id"], part["n"]) not in on_disk:
                    segment["parts"].remove(part)
                    segment["missing_parts"] += 1
                    continue
                indexed.add((segment["id"], part["n"]))
                size = part_path(self.segments_dir, segment["id"], part["n"]).stat().st_size
                if size < part["bytes"]:
                    segment["short_parts"] += 1
                    part["bytes"] = size
        next_part = {segment["id"]: segment["next_part"] for segment in self.doc["segments"]}
        left = [(segment, number) for segment, number in sorted(on_disk - indexed)
                if segment < self.doc["next_segment"] and number < next_part.get(segment, number + 1)]
        strange = on_disk - indexed - set(left)
        if strange:
            raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{part_path(self.segments_dir, *min(strange))} is not in "
                                       f"{STATE_NAME}; use an empty --state-dir")
        delete_parts(self.segments_dir, left)

    def check_room(self, external: bool) -> None:
        """Refuse a job whose records could not be kept, before the target starts."""
        if not self.recording or not self.stateful:
            return
        if not has_room(self.doc, self.max_bytes, ends_open_segment=not external):
            raise qa_tools.QAToolError(
                "RECORD_LIMIT", f"The records of failing cases in {self.segments_dir} leave no room for more within "
                f"{self.max_bytes} bytes; raise --record-max-bytes or use an empty --state-dir")
        free, floor = _free_space(self.state_file.parent)
        if free < floor:
            raise qa_tools.QAToolError("RECORD_NO_SPACE", f"{self.state_file.parent} has {free} bytes free, and traffic "
                                       f"records need at least {floor}; free some space or pass --record off")

    def begin(self) -> None:
        """Say that this job runs, before it touches the target."""
        # Where a scan after a kill starts: whatever comes after the last part so far is this job's.
        at = self.doc["next_segment"] - 1
        latest = self.doc["segments"][-1] if self.doc["segments"] and self.doc["segments"][-1]["id"] == at else None
        parts = latest["parts"] if latest is not None else []
        self.doc.update(
            job=new_job_block(self.job_id), last_stop_reason="running", exhausted=False, updated_at=_utc_iso(),
            checkpoint={"segment": at, "part": latest["next_part"] - 1 if latest is not None else 0,
                        "bytes": parts[-1]["bytes"] if parts and parts[-1]["n"] == latest["next_part"] - 1 else 0,
                        "seq": latest["last_record"] if latest is not None else 0, "case": None})
        # Before the write: it can put the file in place and then fail, and this job must then end what it says.
        self.started = True
        replace_json(self.state_file, self.doc)

    def plan(self, path: Path, start: dict[str, Any]) -> None:
        """What the session child needs to write the records and the state."""
        qa_tools.write_json(path, {
            "state_file": str(self.state_file), "segments_dir": str(self.segments_dir), "recording": self.recording,
            "max_bytes": self.max_bytes, "job_id": self.job_id, "start": start, "required": self.stateful,
        })

    # ---- after the session child ----

    def reload(self) -> None:
        """Take over from the session child, which wrote the state while it ran."""
        try:
            doc = json.loads(self.state_file.read_text(encoding="utf-8"))
            check_state(doc)
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise qa_tools.QAToolError("STATE_CORRUPT", f"{self.state_file} after the session: {exc}") from exc
        self.doc = doc

    def after_session(self, finished: bool, groups: qa_protocol_findings.FailureGroups) -> None:
        """Read the state that the session child left. Unless it finished it, the records say what it lacks."""
        try:
            self.reload()
            if not finished and self.doc["job"] is not None:
                self.block = self._recovered_block(groups, "error")
        except BaseException:
            # What is on disk is not understood, so this job must not write over it.
            self.started = False
            raise

    def session_counts(self) -> dict[str, Any]:
        """The counts and failures of a session that ended without a summary, from its state and records."""
        block = self.block
        if block is None or not (block["test_case_count"] or block["failure_count"]):
            raise ValueError("no case in the records")
        return {
            "test_case_count": block["test_case_count"],
            "failure_count": block["failure_count"],
            "last_case_index": self.doc["last_case_index"],
            "failing_case_ids": [case["id"] for case in block["failing_cases"]],
            "failing_cases": block["failing_cases"],
            "failure_groups": block["failure_groups"],
        }

    def ended(self, stop_reason: str, counts: dict[str, Any] | None, **fields: Any) -> None:
        """Write the state after the session, with everything that no job has reported yet.

        The failures stay unreported until reported() is called: if this job is killed before its reports are
        written, or ends in an error, the next one reports them.
        """
        doc = self.doc
        if counts is not None:
            doc["last_case_index"] = max(doc["last_case_index"], counts["last_case_index"])
            block = {**(self.block or self._block({**new_job_block(self.job_id), **(doc["job"] or {})}, "killed")),
                     **{name: counts[name] for name in ("test_case_count", "failure_count", "failure_groups", "failing_cases")}}
            block["reason"] = "error" if stop_reason == "error" else "killed"
            block["failing_cases"] = block["failing_cases"][:MAX_FAILING_CASES]
            self._unreported = block if block["test_case_count"] or block["failure_count"] else None
            doc["unreported"] = [*self.carried, *([block] if self._unreported is not None else [])]
        else:
            doc["unreported"] = list(self.carried)
        while len(doc["unreported"]) > MAX_UNREPORTED_JOBS:
            oldest = doc["unreported"].pop(0)
            doc["unreported_dropped"]["jobs"] += 1
            doc["unreported_dropped"]["failing_cases"] += oldest["failure_count"]
        doc.update(job=None, checkpoint=None, last_stop_reason=stop_reason, updated_at=_utc_iso(), **fields)
        self._save()

    def _save(self) -> None:
        if self.stateful:
            qa_tools.write_json_atomic(self.state_file, self.doc)
        elif self.state_file.is_file():
            # Without a state directory the state was only the session child's. index.json has what matters.
            self.state_file.unlink()

    def reported(self) -> None:
        """The reports and the manifest are written: nothing is left to carry over."""
        self.doc["unreported"] = []
        self._save()

    def failed_late(self) -> None:
        """This job ended in an error after its session was saved as ended well: it did not report its failures."""
        if self._unreported is not None:
            self._unreported["reason"] = "error"
        self.doc["last_stop_reason"] = "error"
        self._save()

    def discard(self) -> None:
        """Forget a campaign that ended in an error before its first case, so that it can start again."""
        delete_parts(self.segments_dir, [(segment["id"], part["n"]) for segment in self.doc["segments"]
                                         for part in segment["parts"]])
        for path in (self.segments_dir.rmdir, self.state_file.unlink):
            try:
                path()
            except OSError:
                pass

    # ---- evidence ----

    def export_evidence(self, refs: list[dict[str, Any]], *, deadline: float | None = None,
                        reserve: int = 0) -> dict[str, Any]:
        """Copy the records of failing cases into the job's artifacts, first the cases, then what led to them.

        refs are references in order of importance. Each gets the file that holds its records, or the reason why
        there is none. The copies leave reserve bytes of the disk to the reports: a job must not lose its results
        to them, so a disk that fills up ends the copying and is no error. Returns what the campaign record says.
        """
        return _EvidenceCopier(self, deadline, reserve).run(refs)


class _EvidenceCopier:
    def __init__(self, state: CampaignState, deadline: float | None, reserve: int) -> None:
        self._state = state
        self._deadline = deadline
        self._dest = state.artifact_dir
        self._segments = {segment["id"]: segment for segment in state.doc["segments"]}
        # Why copying ended before its time: "stopped", "no_space" or "copy_failed".
        self._cut = ""
        # The bytes that may still be copied, why no more than that, and whether that left out anything for
        # want of space on the disk.
        self._budget, self._over = state.artifact_max_bytes, "artifact_limit"
        self._too_full = False
        if not state.stateful:
            self._budget -= stored_bytes(state.doc)
        room = _free_space(self._dest.parent)[0] - reserve
        if room < self._budget:
            self._budget, self._over = max(0, room), "no_space"

    def _ended(self) -> bool:
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self._cut = self._cut or "stopped"
        return bool(self._cut)

    def _why(self) -> str:
        """What a reference says when its case was not copied because copying had ended."""
        return "copy_cut" if self._cut == "stopped" else self._cut

    def _failed(self, exc: OSError) -> None:
        self._cut = self._cut or ("no_space" if exc.errno in (errno.ENOSPC, errno.EDQUOT) else "copy_failed")

    def _no_budget(self) -> str:
        self._too_full = self._too_full or self._over == "no_space"
        return self._over

    def run(self, refs: list[dict[str, Any]]) -> dict[str, Any]:
        cases: dict[tuple[int, int], list[dict[str, Any]]] = {}
        for ref in refs:
            cases.setdefault((ref["segment"], ref["records"][0]), []).append(ref)
        try:
            _own_dir(self._dest)
        except OSError as exc:
            self._failed(exc)
        files = self._copy_cases(list(cases.values()))
        copied: dict[tuple[int, int], dict[str, Any]] = {}
        failures = [self._sequence(same[0], copied) for same in cases.values()]
        cut = self._cut or ("no_space" if self._too_full else "")
        result = {
            "index_file": f"raw/segments/{INDEX_NAME}", "cases_file": f"raw/segments/{CASES_NAME}" if files else "",
            "copy_cut": bool(cut), "copy_cut_reason": cut,
            "failing_cases_without_records": sum(1 for item in failures if item["omitted"]),
            "sequences_not_copied": sum(1 for item in failures if item["copied_from"] != item["sequence_from"]),
        }
        doc = self._state.doc
        index = {
            "schema_version": qa_tools.SCHEMA_VERSION, "format": FORMAT, "job_id": self._state.job_id,
            "source": "state-directory" if self._state.stateful else "job",
            "files": [*files, *copied.values()], "failures": failures, "copy_cut": bool(cut), "copy_cut_reason": cut,
            "artifact_limit_bytes": self._state.artifact_max_bytes, "state_limit_bytes": self._state.max_bytes,
            "retention": doc["retention"], "unreported_dropped": doc["unreported_dropped"], "segments": doc["segments"],
        }
        try:
            qa_tools.write_json(self._dest / INDEX_NAME, index)
        except OSError as exc:
            self._failed(exc)
            (self._dest / INDEX_NAME).unlink(missing_ok=True)
            result.update(index_file="", copy_cut=True, copy_cut_reason=self._cut)
        return result

    def _copy_cases(self, cases: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        """Write cases.spr, and into every reference where its case is or why it is not there."""
        path, fd = self._dest / CASES_NAME, -1
        digest, size, header = hashlib.sha256(), 0, (0, 0)
        if cases and not self._cut:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
            except OSError as exc:
                self._failed(exc)
        try:
            for same in cases:
                reason, chunks, after = self._case_bytes(same[0], header)
                if not reason and sum(map(len, chunks)) > self._budget:
                    reason = self._no_budget()
                if not reason:
                    try:
                        for chunk in chunks:
                            _write_all(fd, chunk)
                    except OSError as exc:
                        self._failed(exc)
                        reason = self._why()
                        os.ftruncate(fd, size)  # a case is there as a whole or not at all
                        os.lseek(fd, size, os.SEEK_SET)
                for ref in same:
                    ref.update(file="" if reason else f"raw/segments/{CASES_NAME}", file_omitted=reason)
                if reason:
                    continue
                header = after
                for chunk in chunks:
                    digest.update(chunk)
                    size += len(chunk)
                    self._budget -= len(chunk)
        finally:
            if fd >= 0:
                os.close(fd)
        for same in cases:
            for ref in same:
                ref["file_sha256"] = "" if ref["file_omitted"] else digest.hexdigest()
        if not size:
            path.unlink(missing_ok=True)
            return []
        return [{"file": CASES_NAME, "bytes": size, "sha256": digest.hexdigest()}]

    def _case_bytes(self, ref: dict[str, Any], header: tuple[int, int]) -> tuple[str, list[bytes], tuple[int, int]]:
        """(why not, the case's frames, the part they come from). A part's header goes before its first frames."""
        if self._ended():
            return self._why(), [], header
        segment = self._segments.get(ref["segment"])
        numbers = [part["n"] for part in segment["parts"] if part["n"] >= ref["part"]] if segment is not None else []
        if ref["part"] not in numbers:
            return "missing", [], header
        first, last = ref["records"]
        chunks: list[bytes] = []
        reached, size, start = 0, 0, ref["offset"]
        try:
            for number in numbers:
                path = part_path(self._state.segments_dir, ref["segment"], number)
                if header != (ref["segment"], number):
                    head = next(read_frames(path), None)
                    if head is None or head.kind != FILE_HEADER:
                        return "damaged", [], header
                    chunks.append(_raw(path, head.offset, head.size))
                    header = (ref["segment"], number)
                for frame in read_frames(path, start):
                    if frame.seq > last:
                        break
                    if frame.kind == FILE_HEADER:
                        reached = frame.seq
                        continue  # written above
                    if frame.seq != (reached + 1 if reached else first):
                        return "damaged", [], header
                    chunks.append(encode_again(frame))
                    size += frame.size
                    reached = frame.seq
                    if size > self._budget:
                        return self._no_budget(), [], header
                if reached >= last:
                    return "", chunks, header
                start = 0
        except (OSError, ValueError):
            return "damaged", [], header
        return "damaged", [], header

    def _sequence(self, ref: dict[str, Any], copied: dict[tuple[int, int], dict[str, Any]]) -> dict[str, Any]:
        """Copy the parts that led to a failure, the latest first, and say how far back the copies go."""
        segment = self._segments.get(ref["segment"])
        entry = {name: ref[name] for name in ("segment", "records", "sequence", "sequence_from", "clean_start", "gaps")}
        entry.update(omitted=ref.get("file_omitted", ""), copied_from=0)
        parts = [] if segment is None else [
            part for part in segment["parts"] if part["last"] >= ref["sequence_from"] and part["first"] <= ref["records"][1]]
        for part in reversed(parts):
            key = (ref["segment"], part["n"])
            if key not in copied:
                record = self._copy_part(*key, part)
                if record is None:
                    break
                copied[key] = record
            entry["copied_from"] = max(part["first"], ref["sequence_from"])
        return entry

    def _copy_part(self, segment: int, number: int, part: dict[str, Any]) -> dict[str, Any] | None:
        source = part_path(self._state.segments_dir, segment, number)
        relative = f"seg-{segment:06d}/part-{number:06d}.spr"
        if not self._state.stateful:
            return {"file": relative, "segment": segment, "part": number, "bytes": part["bytes"], "sha256": part["sha256"]}
        if self._ended():
            return None
        if part["bytes"] > self._budget:
            self._no_budget()
            return None
        target = part_path(self._dest, segment, number)
        digest, size = hashlib.sha256(), 0
        try:
            _own_dir(target.parent)
            with os.fdopen(open_regular(source), "rb") as src:
                out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
                try:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        if self._ended():
                            break
                        _write_all(out, chunk)
                        digest.update(chunk)
                        size += len(chunk)
                finally:
                    os.close(out)
        except OSError as exc:
            self._failed(exc)
        if self._cut:
            target.unlink(missing_ok=True)
            return None
        self._budget -= size
        return {"file": relative, "segment": segment, "part": number, "bytes": size, "sha256": digest.hexdigest(),
                "matches_state": digest.hexdigest() == part["sha256"]}


def _raw(path: Path, offset: int, size: int) -> bytes:
    with os.fdopen(open_regular(path), "rb") as handle:
        handle.seek(offset)
        return handle.read(size)


def encode_again(frame: Frame) -> bytes:
    """The frame's bytes as they are in the part."""
    tail = _TAIL.pack(*frame[:11])
    return _HEAD.pack(MAGIC, len(frame.stored), zlib.crc32(frame.stored, zlib.crc32(tail))) + tail + frame.stored


def stop_with_parent(parent_pid: int) -> None:
    """Get SIGTERM when the process that started this one dies, which would leave it without a time budget."""
    import ctypes  # noqa: PLC0415
    import signal  # noqa: PLC0415

    if sys.platform != "linux":
        return
    pr_set_pdeathsig = 1
    try:
        ctypes.CDLL(None, use_errno=True).prctl(pr_set_pdeathsig, signal.SIGTERM, 0, 0, 0)
    except (OSError, AttributeError):
        pass
    if os.getppid() != parent_pid:
        os.kill(os.getpid(), signal.SIGTERM)
