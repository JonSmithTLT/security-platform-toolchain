"""The traffic records and the campaign state of qa-protocol, for commands/qa_protocol.py.

What was really sent to and received from the target is written to part files as it happens, so that a failure
keeps the exact bytes that led to it. A segment is everything from one start of the target to the next.

    STATE_DIR/
      protocol-state.json                 identity, progress and the index of segments, replaced as a whole
      protocol-state.lock                 held while a job uses the directory
      segments/seg-000001/part-000001.spr
      segments/cases-000001.spr           one job's failing cases, copied from the parts

A part is a row of frames that only ever grows: a 64-byte header, then a body (see encode_frame). One frame is
one write, so a killed process loses at most the frame it was writing. The session child writes the parts and,
while it runs, the state file. The run command writes the state file before and after that, recovers what a
killed job left, and copies the evidence into the job's artifacts.

When room runs out, whole parts go, the least needed first (drop_order). A failing case that a list names is
copied as it ends, so its parts are only needed for what led to it.

Records hold everything exchanged, credentials included. Nothing here prints or logs their bytes.
"""

from __future__ import annotations

import bisect
import errno
import hashlib
import itertools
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
import qa_protocol_hangs
import qa_tools

FORMAT = 1
STATE_VERSION = 2
# Versions of Python with which every case is the same, byte for byte: the image of 1.0.0-rc.1 had 3.11. Add one only
# after a comparison of the messages.
SAME_CASES_PYTHON = {"3.11", "3.12"}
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
FAIL, ERROR, GAP, PART_END, TARGET_END = 12, 13, 14, 15, 16
KIND_NAMES = {
    FILE_HEADER: "file-header", SEGMENT_START: "segment-start", SEGMENT_END: "segment-end",
    CASE_BEGIN: "case-begin", CASE_END: "case-end", OPEN: "open", OPEN_FAILED: "open-failed", CLOSE: "close",
    SEND: "send", RECV: "recv", IO_ERROR: "io-error", FAIL: "fail", ERROR: "error", GAP: "gap", PART_END: "part-end",
    TARGET_END: "target-end",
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
# The last two are for a target container: a new one, and one with data that outlives it.
START_REASONS = ("started_by_spt", EXTERNAL, "port_already_open", "exited_before_ready", "container_started_by_spt",
                 "container_with_kept_data")

_SEGMENT_DIR_RE = re.compile(r"seg-([0-9]{6,})")
_PART_FILE_RE = re.compile(r"part-([0-9]{6,})\.spr")
_CASE_FILE_RE = re.compile(r"cases-([0-9]{6,})\.spr")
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
    """The file of a part. Segment 0 stands for the files with copies of failing cases, one for each job."""
    if not segment:
        return segments_dir / f"cases-{part:06d}.spr"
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


def _hash_of(path: Path) -> Any:
    digest = hashlib.sha256()
    with os.fdopen(open_regular(path), "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest


def _free_space(path: Path, least: int = 0) -> tuple[int, int]:
    """(free bytes, the floor): the floor is 256 MiB, or a twentieth of a small file system, but not below least."""
    info = os.statvfs(path)
    return info.f_bavail * info.f_frsize, min(FREE_FLOOR_BYTES, max(least, info.f_blocks * info.f_frsize // 20))


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


class CaseRecords(NamedTuple):
    """The records of one failing case, as they are in the file, or the problem that keeps them from being read."""

    problem: str = ""
    # The header of the part that the first record is in, and which part that is.
    header: bytes = b""
    source: tuple[int, int] = (0, 0)
    chunks: tuple[bytes, ...] = ()
    # The part that the last record is in.
    last: tuple[int, int] = (0, 0)

    @property
    def size(self) -> int:
        return len(self.header) + sum(map(len, self.chunks))


def case_from_parts(segments_dir: Path, segment: dict[str, Any] | None, ref: dict[str, Any], limit: int) -> CaseRecords:
    """A failing case's records from the parts, when they have no more than limit bytes."""
    numbers = [part["n"] for part in segment["parts"] if part["n"] >= ref["part"]] if segment is not None else []
    if ref["part"] not in numbers:
        return CaseRecords("missing")
    first, last = ref["records"]
    chunks: list[bytes] = []
    size, reached, start = 0, first - 1, ref["offset"]
    try:
        head = next(read_frames(part_path(segments_dir, ref["segment"], ref["part"])), None)
        if head is None or head.kind != FILE_HEADER:
            return CaseRecords("damaged")
        for number in numbers:
            for frame in read_frames(part_path(segments_dir, ref["segment"], number), start):
                if frame.seq > last:
                    break
                if frame.seq != reached + 1:
                    return CaseRecords("damaged")
                chunks.append(encode_again(frame))
                size, reached = size + frame.size, frame.seq
                if size > limit:
                    return CaseRecords("too_large")
            if reached >= last:
                return CaseRecords("", encode_again(head), (ref["segment"], ref["part"]), tuple(chunks),
                                   (ref["segment"], number))
            start = 0
    except (OSError, ValueError):
        pass
    return CaseRecords("damaged")


def case_from_copy(segments_dir: Path, ref: dict[str, Any]) -> CaseRecords:
    """The same from the copy that was made when the case ended."""
    first, last = ref["records"]
    chunks: list[bytes] = []
    at, reached, header, part = 0, first - 1, b"", ref["part"]
    try:
        data = _raw(part_path(segments_dir, 0, ref["copy_file"]), ref["copy_offset"], ref["copy_bytes"])
        while at < len(data):
            frame = _frame_at(data, at, len(data))
            if frame is None or (frame.kind != FILE_HEADER if not at else frame.seq != reached + 1):
                return CaseRecords("damaged")
            if frame.kind == FILE_HEADER:
                part = int(frame.info()["part"])
            if at:
                chunks.append(data[at:at + frame.size])
                reached = frame.seq
            else:
                header = data[:frame.size]
            at += frame.size
    except (OSError, ValueError, KeyError, TypeError):
        return CaseRecords("damaged")
    if reached != last:
        return CaseRecords("damaged")
    return CaseRecords("", header, (ref["segment"], ref["part"]), tuple(chunks), (ref["segment"], part))


class CaseCopies:
    """The file with a copy of each failing case that one job lists, each with the header of its part."""

    def __init__(self, segments_dir: Path, entry: dict[str, Any]) -> None:
        self._path = part_path(segments_dir, 0, entry["n"])
        self._entry = entry
        self._fd = -1
        # The case that was copied last, as (segment, first record), and where its copy begins.
        self._latest: tuple[tuple[int, int], int] | None = None
        self._unsynced = False

    def add(self, refs: list[dict[str, Any]], records: CaseRecords) -> None:
        """Append a case and say so in its references. When the disk does not take it, they stay as they are.

        A case that failed a check and then turns out to have killed the target comes twice, with more records the
        second time. Only those are appended then.
        """
        entry, data = self._entry, b"".join((records.header, *records.chunks))
        case, start = (refs[0]["segment"], refs[0]["records"][0]), entry["bytes"]
        if self._latest is not None and self._latest[0] == case:
            start = self._latest[1]
        size, data = len(data), data[entry["bytes"] - start:]
        try:
            if self._fd < 0:
                self._fd = os.open(self._path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
                os.ftruncate(self._fd, entry["bytes"])  # what a killed job wrote after its last checkpoint
                _sync_dir(self._path.parent)
            self._unsynced = True
            _write_all(self._fd, data)
        except OSError:
            if self._fd >= 0:
                os.ftruncate(self._fd, entry["bytes"])
            return
        for ref in refs:
            ref.update(copy_file=entry["n"], copy_offset=start, copy_bytes=size)
        entry["cases"] += start == entry["bytes"]
        entry["bytes"] = start + size
        self._latest = (case, start)

    def sync(self) -> None:
        if self._unsynced:
            os.fsync(self._fd)
            self._unsynced = False

    def close(self) -> None:
        if self._fd >= 0:
            self.sync()
            fd, self._fd = self._fd, -1
            os.close(fd)


# --------------------------------------------------------------------------------------------------
# The state document and its index of segments. These functions change the document, never a file.
# --------------------------------------------------------------------------------------------------


def _utc_iso() -> str:
    return qa_tools.utc_now()


def new_job_block(job_id: str, target: str = "") -> dict[str, Any]:
    # target_lost: what qa_protocol_findings.checked_target_lost describes.
    return {
        "job_id": job_id, "started_at": _utc_iso(), "opened": 0, "counted": True, "test_case_count": 0,
        "failure_count": 0, "failure_groups": {"failed_checks": 0, "beyond_limit": 0, "groups": []},
        "failing_cases": [], "case_keys": [], "case_file": 0, "target": target, "target_lost": None,
    }


def _new_case_file(number: int, job_id: str) -> dict[str, Any]:
    # in_artifacts: None until the job's failures are reported, then whether the report had every case.
    return {"n": number, "job_id": job_id, "bytes": 0, "cases": 0, "in_artifacts": None}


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
        "case_files": [],
        "next_case_file": 1,
        "retention": {"segments_dropped": 0, "parts_dropped": 0, "case_files_dropped": 0, "records_dropped": 0,
                      "bytes_dropped": 0},
    }


def _new_segment_entry(segment_id: int, start: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": segment_id, "start": start, "ended": None, "failures": 0, "last_record": 0, "last_connection": 0,
        "last_ns": 0, "gaps": 0, "unrecorded": False, "tail_uncertain": 0, "torn_bytes": 0, "damaged_records": 0,
        "missing_parts": 0, "short_parts": 0, "next_part": 1, "parts": [],
        "dropped": {"parts": 0, "records": 0, "bytes": 0, "ranges": []},
        # The last case that sent data to this target: when the target dies, this is the one to look at.
        "last_sent": None,
    }


def _new_part_entry(number: int) -> dict[str, Any]:
    return {"n": number, "bytes": 0, "first": 0, "last": 0, "first_case": 0, "last_case": 0, "failures": 0,
            "sha256": ""}


def _is_int(value: Any, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def _ints(data: Any, *names: str) -> bool:
    return isinstance(data, dict) and all(_is_int(data.get(name)) for name in names)


def _check_block(block: Any, what: str) -> None:
    if not (_ints(block, "test_case_count", "failure_count") and isinstance(block.get("job_id"), str)
            and isinstance(block.get("target"), str)):
        raise ValueError(f"{what} is malformed")
    qa_protocol_findings.checked_target_lost(block.get("target_lost", ""))
    qa_protocol_findings.checked_groups(block.get("failure_groups"), block["failure_count"])
    cases = block.get("failing_cases")
    if not isinstance(cases, list) or len(cases) > MAX_FAILING_CASES:
        raise ValueError(f"{what} has no list of failing cases")
    for case in cases:
        if not (isinstance(case, dict) and isinstance(case.get("id"), str) and isinstance(case.get("name"), str)
                and case.get("target_end", "later") in qa_protocol_findings.END_BASES):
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
    sent = segment.get("last_sent", "")
    if sent is not None and not (_ints(sent, "index", "first", "part", "offset") and sent["first"] and sent["part"]
                                 and isinstance(sent.get("name"), str)):
        raise ValueError(f"segment {segment['id']} does not say which case sent data last")
    last = 0
    for part in segment["parts"]:
        if not (_ints(part, "n", "bytes", "first", "last", "first_case", "last_case", "failures")
                and isinstance(part.get("sha256"), str)
                and last < part["n"] < segment["next_part"] and part["first"] <= part["last"]):
            raise ValueError(f"a part of segment {segment['id']} is malformed")
        last = part["n"]


def check_state(doc: dict[str, Any]) -> None:
    """ValueError when a state of this version is not one that SPT wrote."""
    identity = doc.get("identity")
    if not isinstance(identity, dict) or not all(isinstance(value, (str, int)) for value in identity.values()):
        raise ValueError("no campaign identity")
    if not _ints(doc, "last_case_index", "run_count", "known_failures_dropped", "unrecorded_jobs", "next_segment",
                 "next_case_file"):
        raise ValueError("a count is missing or negative")
    if doc.get("case_numbers") not in ("exact", "approximate") or not isinstance(doc.get("exhausted"), bool):
        raise ValueError("case_numbers or exhausted is malformed")
    if doc.get("last_stop_reason") not in ("running", "completed", "cancelled", "error"):
        raise ValueError("last_stop_reason is malformed")
    if not _ints(doc.get("retention"), "segments_dropped", "parts_dropped", "case_files_dropped", "records_dropped",
                 "bytes_dropped"):
        raise ValueError("retention is malformed")
    if not _ints(doc.get("unreported_dropped"), "jobs", "failing_cases"):
        raise ValueError("unreported_dropped is malformed")
    words = doc.get("log_words", {})
    if not isinstance(words, dict) or not all(name in qa_protocol_findings.WORD_NAMES and _is_int(count) for name, count in words.items()):
        raise ValueError("log_words is malformed")
    if "hangs" in doc:
        qa_protocol_hangs.checked(doc["hangs"])
    segments, unreported = doc.get("segments"), doc.get("unreported")
    if not isinstance(segments, list) or not isinstance(unreported, list):
        raise ValueError("segments or unreported is not a list")
    last = 0
    for segment in segments:
        _check_segment(segment, doc["next_segment"])
        if segment["id"] <= last:
            raise ValueError("the segments are out of order")
        last = segment["id"]
    last = 0
    for entry in doc["case_files"] if isinstance(doc.get("case_files"), list) else [None]:
        if not (_ints(entry, "n", "bytes", "cases") and last < entry["n"] < doc["next_case_file"]
                and isinstance(entry.get("job_id"), str) and entry.get("in_artifacts", "") in (None, True, False)):
            raise ValueError("the list of case copies is malformed")
        last = entry["n"]
    for block in unreported:
        _check_block(block, "an unreported job")
        if block.get("reason") not in qa_protocol_findings.CARRIED_REASONS or not _ints(block, "torn_bytes", "damaged_records"):
            raise ValueError("an unreported job is malformed")
    job, checkpoint = doc.get("job"), doc.get("checkpoint")
    if job is not None:
        _check_block(job, "the job")
        if not _ints(job, "opened", "case_file") or not isinstance(job.get("counted"), bool):
            raise ValueError("the job is malformed")
        qa_protocol_findings.checked_known_keys(job.get("case_keys"))
    elif doc["last_stop_reason"] == "running":
        raise ValueError("a running job is not described")
    if checkpoint is not None:
        case = checkpoint.get("case") if isinstance(checkpoint, dict) else None
        if not _ints(checkpoint, "segment", "part", "bytes") or not (case is None or (
                _ints(case, "index", "segment", "first", "part", "offset", "failed_opens") and isinstance(case.get("name"), str)
                and all(isinstance(case.get(name), bool) for name in ("sent", "failed")))):
            raise ValueError("the checkpoint is malformed")


def _mark_sent(segment: dict[str, Any], case: dict[str, Any]) -> None:
    """Note that a case sent data to the target of this segment."""
    case["sent"] = True
    if segment["last_sent"] is None or segment["last_sent"]["first"] != case["first"]:
        segment["last_sent"] = {"name": case["name"][:qa_protocol_findings.NAME_CHARS],
                                **{name: case[name] for name in ("index", "first", "part", "offset")}}


def found_something(block: dict[str, Any]) -> bool:
    """Whether a job ran a case, or saw that its target is gone and which case reached it last."""
    lost = block["target_lost"]
    return bool(block["test_case_count"] or block["failure_count"] or (lost is not None and lost["last_case"]))


def _says_more(block: dict[str, Any], others: list[dict[str, Any]]) -> bool:
    """Whether a job found something that the unreported jobs before it do not say already.

    A chain that goes on against a dead target adds nothing with each job, and must not push out older failures.
    """
    if block["test_case_count"] or block["failure_count"] or not found_something(block):
        return found_something(block)
    return not any(other["target_lost"] is not None and other["target_lost"]["last_case"] is not None
                   and other["target_lost"]["last_case"]["index"] == block["target_lost"]["last_case"]["index"]
                   for other in others)


def _open_segment(doc: dict[str, Any]) -> dict[str, Any] | None:
    segment = doc["segments"][-1] if doc["segments"] else None
    return segment if segment is not None and segment["ended"] is None else None


def stored_bytes(doc: dict[str, Any]) -> int:
    return (sum(part["bytes"] for segment in doc["segments"] for part in segment["parts"])
            + sum(entry["bytes"] for entry in doc["case_files"]))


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


# How much the campaign still needs a part, the least first. The oldest parts of a level go first, so a failure
# loses the start of what led to it before the end, and an older finding loses its lead-up before a new one.
CLEAN = 0           # ended segments without a failure
BEHIND = 1          # the current segment, before its last window of bytes
REPORTED = 2        # ended segments with failures, where no failure still waits for a report
REPEAT_FAR = 3      # what led to a further case of a finding that waits for a report, before the last window
FIRST_FAR = 4       # the same for the first case of a finding
COPIED = 5          # copies of failing cases that a report has too
REPEAT_NEAR = 6     # the last window before a further case
FIRST_NEAR = 7      # the last window before the first case of a finding, or before now
FIRST_LAST = 8      # the parts of a finding's first case and the one before them, and the case in flight
KEPT = 9            # the part being written, and the parts of a failing case that has no copy


def _failing_refs(doc: dict[str, Any]) -> list[tuple[dict[str, Any], bool]]:
    """Every reference that waits for a report, and whether it is the first case of a finding."""
    found: list[tuple[dict[str, Any], bool]] = []
    for block in [*doc["unreported"], *([doc["job"]] if doc["job"] is not None else [])]:
        for group in block["failure_groups"]["groups"]:
            found += [(case["evidence"], at == 0) for at, case in enumerate(group["example_cases"]) if "evidence" in case]
        found += [(case["evidence"], False) for case in block["failing_cases"] if "evidence" in case]
        lost = block["target_lost"]
        if lost is not None and "evidence" in (lost["last_case"] or {}):
            found.append((lost["last_case"]["evidence"], True))
    return found


def _part_levels(doc: dict[str, Any], window: int, keep_from: int) -> dict[tuple[int, int], int]:
    """How much each part is needed, by (segment, part). keep_from: the first record of the case in flight."""
    levels: dict[tuple[int, int], int] = {}
    places: dict[int, tuple[list[dict[str, Any]], list[int], list[int]]] = {}
    current = _open_segment(doc)
    for segment in doc["segments"]:
        parts = [part for part in segment["parts"] if part["last"]]
        places[segment["id"]] = (parts, [part["first"] for part in parts], [part["last"] for part in parts])
        # The target can turn out to be dead at the next connect, and then the last case that sent data is a finding.
        last_sent = segment["last_sent"]["first"] if segment["last_sent"] is not None else 0
        keep = min(filter(None, (keep_from, last_sent)), default=0)
        behind = 0
        for part in reversed(segment["parts"]):
            if segment is not current:
                level = REPORTED if segment["failures"] else CLEAN
            elif part is segment["parts"][-1]:
                level = KEPT
            elif keep and part["last"] >= keep:
                level = FIRST_LAST
            else:
                level = FIRST_NEAR if behind < window else BEHIND
            behind += part["bytes"]
            levels[segment["id"], part["n"]] = level

    def _need(segment_id: int, part: dict[str, Any], level: int) -> None:
        key = (segment_id, part["n"])
        levels[key] = max(levels[key], level)

    cases: dict[tuple[int, int, int], tuple[int, bool, bool]] = {}
    for ref, is_first in _failing_refs(doc):
        key = (ref["segment"], *ref["records"])
        cases[key] = (ref["sequence_from"], is_first or (key in cases and cases[key][1]), "copy_file" in ref)
    # A long sequence is a range of parts, marked at its two ends: a thousand cases can share a thousand parts.
    far: dict[tuple[int, int], list[int]] = {}
    for (segment_id, first, last), (start, is_first, copied) in cases.items():
        if copied and start == first:
            continue  # the copy is all that is left of it
        parts, firsts, lasts = places.get(segment_id, ([], [], []))
        at, behind = bisect.bisect_right(firsts, last) - 1, 0
        while at >= 0 and lasts[at] >= start:
            if lasts[at] >= first:
                level = (FIRST_LAST if is_first else REPEAT_NEAR) if copied else KEPT
            elif behind >= window:
                break
            else:
                level = (FIRST_NEAR if behind else FIRST_LAST) if is_first else REPEAT_NEAR
                behind += parts[at]["bytes"]
            _need(segment_id, parts[at], level)
            at -= 1
        low = bisect.bisect_left(lasts, start)
        if low <= at:
            ends = far.setdefault((segment_id, FIRST_FAR if is_first else REPEAT_FAR), [0] * (len(parts) + 1))
            ends[low] += 1
            ends[at + 1] -= 1
    for (segment_id, level), ends in far.items():
        for part, cases_here in zip(places[segment_id][0], itertools.accumulate(ends), strict=False):
            if cases_here:
                _need(segment_id, part, level)
    return levels


def _drop_order(doc: dict[str, Any], window: int, keep_from: int) -> list[tuple[int, dict[str, Any] | None, dict[str, Any]]]:
    """What may go, in the order in which it goes: (level, segment, part), or (level, None, file of case copies)."""
    levels = _part_levels(doc, window, keep_from)
    order: list[tuple[int, dict[str, Any] | None, dict[str, Any]]] = [
        (levels[segment["id"], part["n"]], segment, part) for segment in doc["segments"] for part in segment["parts"]]
    order += [(COPIED, None, entry) for entry in doc["case_files"] if entry["in_artifacts"]]
    return sorted((item for item in order if item[0] < KEPT), key=lambda item: item[0])


def _shorten(refs: Iterable[dict[str, Any]], part: dict[str, Any]) -> None:
    """Say in the references to a segment that this part, and so everything before it, leads to no case any more."""
    for ref in refs:
        first, last = ref["records"]
        if ref["sequence_from"] <= part["last"] and part["first"] <= last:
            start = min(part["last"] + 1, first)
            # One record before the case is only the header of its part.
            near = first - start > 1
            ref.update(sequence="window" if near else "case_only", sequence_from=start if near else first)


def _drop(doc: dict[str, Any], segment: dict[str, Any] | None, item: dict[str, Any],
          refs: dict[int, list[dict[str, Any]]]) -> tuple[int, int]:
    if segment is None:
        doc["case_files"].remove(item)
        doc["retention"]["case_files_dropped"] += 1
        doc["retention"]["bytes_dropped"] += item["bytes"]
        return 0, item["n"]
    segment["parts"].remove(item)
    _count_drop(doc, segment, [item])
    _shorten(refs.get(segment["id"], ()), item)
    _forget_empty(doc, segment)
    return segment["id"], item["n"]


def _forget_empty(doc: dict[str, Any], segment: dict[str, Any]) -> None:
    """An ended segment without parts says nothing that a count does not."""
    if segment["ended"] is not None and not segment["parts"]:
        doc["segments"].remove(segment)
        doc["retention"]["segments_dropped"] += 1


def make_room(doc: dict[str, Any], max_bytes: int, need: int, *, free: int, floor: int,
              keep_from: int = 0) -> tuple[str, list[tuple[int, int]]]:
    """Take out of the index what has to go so that need more bytes fit: within max_bytes, and on the disk.

    The disk, with free bytes now, should keep floor bytes besides. Below the floor there is no room. What a
    finding's first case needs most goes only for the limit: a disk that is full of other files must not cost it.

    Returns why there is no room ("limit" or "free_space", "" when there is), and the files to delete: (segment,
    part), or (0, number) for a file of case copies. When enough cannot go, nothing does.
    """
    window, before = _window_bytes(max_bytes), stored_bytes(doc)
    surplus = _surplus_segments(doc, MAX_SEGMENTS - (need > 0), window, keep_from)
    if surplus is None:
        return "limit", []
    if not surplus and before + need <= max_bytes and free >= floor + need:
        return "", []
    refs: dict[int, list[dict[str, Any]]] = {}
    for ref, _is_first in _failing_refs(doc):
        refs.setdefault(ref["segment"], []).append(ref)
    gone = [_drop(doc, segment, part, refs) for segment in surplus for part in list(segment["parts"])]
    order = _drop_order(doc, window, keep_from)
    left = stored_bytes(doc)
    over, short = left + need - max_bytes, floor + need - free - (before - left)
    if over > sum(item["bytes"] for _level, _segment, item in order):
        return "limit", gone
    if short - need > sum(item["bytes"] for level, _segment, item in order if level < FIRST_LAST):
        return "free_space", gone
    for level, segment, item in order:
        if over <= 0 and (short <= 0 or level >= FIRST_LAST):
            break
        gone.append(_drop(doc, segment, item, refs))
        over, short = over - item["bytes"], short - item["bytes"]
    return "", gone


def _surplus_segments(doc: dict[str, Any], most: int, window: int, keep_from: int) -> list[dict[str, Any]] | None:
    """The ended segments that go because there are more than most, or too many clean ones. None when they may not."""
    ended = [segment for segment in doc["segments"] if segment["ended"] is not None]
    clean = [segment for segment in ended if not segment["failures"]]
    surplus = clean[:max(0, len(clean) - MAX_CLEAN_SEGMENTS)]
    more = len(doc["segments"]) - len(surplus) - most
    if more <= 0:
        return surplus
    levels, chosen = _part_levels(doc, window, keep_from), {segment["id"] for segment in surplus}
    needed = [(max(levels[segment["id"], part["n"]] for part in segment["parts"]), segment)
              for segment in ended if segment["parts"] and segment["id"] not in chosen]
    needed.sort(key=lambda item: item[0])
    if len(needed) < more or needed[more - 1][0] >= KEPT:
        return None
    return [*surplus, *(segment for _level, segment in needed[:more])]


def part_bytes(max_bytes: int) -> int:
    return min(MAX_PART_BYTES, max_bytes // 8)


def _window_bytes(max_bytes: int) -> int:
    return min(WINDOW_BYTES, max_bytes // 8)


def _segment_gaps(segment: dict[str, Any]) -> int:
    return sum(segment[name] for name in ("gaps", "tail_uncertain", "damaged_records", "missing_parts", "short_parts"))


def case_evidence(segment: dict[str, Any], case: dict[str, Any], last: int) -> dict[str, Any]:
    """Where a failing case's records are. settle_evidence fills in the rest when the case ends."""
    return {
        "segment": segment["id"], "part": case["part"], "offset": case["offset"], "records": [case["first"], last],
        "sequence_from": case["first"], "sequence": "case_only", "clean_start": segment["start"]["state"],
        "gaps": _segment_gaps(segment),
    }


def last_sent_evidence(segment: dict[str, Any] | None) -> dict[str, Any] | None:
    """The reference to the last case that sent this segment's target data, up to the last record. The segment then
    counts one more failure."""
    if segment is None or segment["last_sent"] is None:
        return None
    segment["failures"] += 1
    return case_evidence(segment, segment["last_sent"], segment["last_record"])


def count_end(block: dict[str, Any], groups: qa_protocol_findings.FailureGroups, end: dict[str, Any],
              evidence: dict[str, Any] | None) -> None:
    """Count the end of a target that names no case (FailureGroups.add), in a job's counts and list of failing cases."""
    block["failure_count"] += 1
    if len(block["failing_cases"]) < MAX_FAILING_CASES:
        block["failing_cases"].append(ended_case(end, evidence))
    groups.add(qa_protocol_findings.end_text(end), None, end["last_case"], end["last_name"], evidence, end)


def ended_case(end: dict[str, Any], evidence: dict[str, Any] | None) -> dict[str, Any]:
    """How the list of failing cases shows a target's end that names no case: by the last case that it got."""
    return {"id": f"case-{end['last_case']:04d}", "name": end["last_name"][:qa_protocol_findings.NAME_CHARS],
            "target_end": end["basis"], **({"evidence": evidence} if evidence is not None else {})}


def settle_evidence(segment: dict[str, Any], refs: list[dict[str, Any]], last: int) -> None:
    """Say in a failing case's references how much of what led to it is there: all of it back to the first hole.

    Retention shortens that again when it takes a part of it (_shorten).
    """
    first = refs[0]["records"][0]
    start, after = first, None
    for part in reversed(segment["parts"]):
        if not part["last"] or part["first"] > last:
            continue
        if part["last"] < first if after is None else (part["n"], part["last"]) != (after["n"] - 1, after["first"] - 1):
            break
        start, after = min(start, part["first"]), part
    level = "window" if first - start > 1 else "case_only"
    if start == 1 and not (segment["unrecorded"] or segment["damaged_records"] or segment["short_parts"]):
        level = "complete"
    for ref in refs:
        ref.update(records=[first, max(last, first)], sequence=level, gaps=_segment_gaps(segment),
                   sequence_from=first if level == "case_only" else start)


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
        entry = next((item for item in doc["case_files"] if item["n"] == doc["job"]["case_file"]), None)
        self._copies = CaseCopies(segments_dir, entry) if entry is not None else None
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

    def _make_room(self, need: int) -> bool:
        """Drop what retention allows until need more bytes fit. The state says so before a file goes."""
        self._take_facts()  # the failures so far decide what is needed
        free, floor = _free_space(self._segments_dir, 0 if self.required else ARTIFACT_FREE_FLOOR_BYTES)
        why, gone = make_room(self.doc, self._max_bytes, need, free=free, floor=floor,
                              keep_from=self._case["first"] if self._case is not None else 0)
        if why:
            self._no_room(why)
        if gone:
            self._save_state()
            if not self.error:
                delete_files(self._segments_dir, gone)
        return not (self.stop or self.full)

    def _rotate(self) -> None:
        if self.stop or self._part is None:
            return
        if self._make_room(2 * self._part_bytes):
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

    def _take_facts(self) -> None:
        if self.facts is not None:
            facts = self.facts()
            self.doc["last_case_index"] = max(self.doc["last_case_index"], facts.pop("last_case_index"))
            if "hangs" in facts:
                self.doc["hangs"] = facts.pop("hangs")
            if facts.pop("approximate"):
                self.doc["case_numbers"] = "approximate"
            self.doc["job"].update(facts)

    def _save_state(self) -> None:
        """Make the records so far and the state last, in that order."""
        if self._fd >= 0:
            os.fsync(self._fd)
        if self._copies is not None:
            self._copies.sync()
        doc, segment, part = self.doc, self._segment, self._part
        self._take_facts()
        if segment is not None and segment["parts"]:
            latest = part or segment["parts"][-1]
            case = self._case
            segment["last_ns"] = time.time_ns()
            doc["checkpoint"] = {
                "segment": segment["id"], "part": latest["n"], "bytes": latest["bytes"], "seq": segment["last_record"],
                "case": {key: case[key] for key in (
                    "index", "name", "segment", "first", "part", "offset", "sent", "failed", "failed_opens")}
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
        self._make_room(0)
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
        if not self._make_room(2 * self._part_bytes):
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
        if self._make_room(2 * self._part_bytes):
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
        if self._copies is not None:
            self._copies.close()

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
                      "sent": False, "failed": False, "failed_opens": 0, "evidence": None, "keep": False}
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

    def fail(self, text: Any, end: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Record a failed check. Returns the reference to the case's records, which case_end completes.

        end: the case's failure is the end of the target (qa_protocol_findings.checked_end)."""
        return self._op(self._fail, FAIL if end is None else TARGET_END, _text_body(text) if end is None else _json_body(**end))

    def target_end(self, end: dict[str, Any]) -> dict[str, Any] | None:
        """Record the end of a target that names no case. Returns the reference to the last case that it got. Call
        settle_end once the end is counted."""
        return self._op(self._target_end, end)

    def _target_end(self, end: dict[str, Any]) -> dict[str, Any] | None:
        self._settle_traffic()
        self._frame(TARGET_END, _json_body(**end))
        return last_sent_evidence(self._segment)

    def settle_end(self, ref: dict[str, Any]) -> None:
        self._op(self._settle_last_sent, ref)

    def _settle_last_sent(self, ref: dict[str, Any]) -> None:
        segment = self._segment
        assert segment is not None
        self._settle_case(segment, ref)
        # Once more: making room for the copy can have taken a part of what led to it.
        settle_evidence(segment, [ref], segment["last_record"])

    def keep_case(self) -> None:
        """Say that a list names the open case as failed. Only such a case is copied and keeps what led to it:
        otherwise a target that fails everywhere would fill the limit with cases that no list names."""
        if self._case is not None:
            self._case["keep"] = True

    def _fail(self, kind: int, body: bytes) -> dict[str, Any] | None:
        case = self._case
        self._want_checkpoint = True
        if case is None:
            return None
        self._settle_traffic()
        self._before_record()
        seq = self._frame(kind, body)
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
            self._settle_case(segment, case["evidence"])

    def _settle_case(self, segment: dict[str, Any], ref: dict[str, Any]) -> None:
        """Complete the reference to a failing case, and copy the case, so that its parts may go."""
        settle_evidence(segment, [ref], segment["last_record"])
        if self._copies is None:
            return
        records = case_from_parts(self._segments_dir, segment, ref, self._part_bytes)
        if records.problem:
            return  # too large to have twice: it keeps its parts instead
        part = self._part
        need = records.size + (max(0, 2 * self._part_bytes - part["bytes"]) if part is not None else 0)
        if stored_bytes(self.doc) + need <= self._max_bytes or self._make_room(need):
            self._copies.add([ref], records)

    def target_lost(self) -> dict[str, Any] | None:
        """The target was gone when the session ended: treat the last case that sent it data as a failing case.

        Call it before finish. Returns that case with the reference to its records, up to the last one, or None
        when the records do not say which case it was.
        """
        return self._op(self._target_lost)

    def _target_lost(self) -> dict[str, Any] | None:
        self._settle_traffic()
        segment, ref = self._segment, None if self.error else last_sent_evidence(self._segment)
        if ref is None:
            return None
        self._settle_last_sent(ref)
        return {"index": segment["last_sent"]["index"], "name": segment["last_sent"]["name"], "evidence": ref}

    # ---- traffic, from the connection ----

    def _mark_sent(self) -> None:
        case = self._case
        if case is not None and case["begun"] and self._segment is not None:
            _mark_sent(self._segment, case)
        elif case is not None:
            case["sent"] = True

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
            if kind == SEND and self._label() != PROBE:
                self._mark_sent()
        self._write_fold()
        self._fold = None

    def _write_fold(self) -> None:
        fold = self._fold
        if fold is not None and fold["count"]:
            self._frame(OPEN_FAILED, _json_body(error=fold["error"], errno=fold["errno"], repeated=fold["count"]))
            self._count_failed_opens(fold["count"])
            fold.update(count=0, written=time.monotonic())

    def _count_failed_opens(self, count: int) -> None:
        # Only what is written: recovery adds the records after the checkpoint to this.
        if self._case is not None:
            self._case["failed_opens"] += count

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
        if self._case is not None:
            self._case["failed_opens"] = 0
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
            self._count_failed_opens(1)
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
        if self._label() != PROBE:
            self._mark_sent()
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


def delete_files(segments_dir: Path, files: Iterable[tuple[int, int]]) -> None:
    """Delete parts by number (part_path), and the directory of a segment once it is empty."""
    for segment, number in files:
        path = part_path(segments_dir, segment, number)
        path.unlink(missing_ok=True)
        if segment:
            try:
                path.parent.rmdir()
            except OSError:
                pass


def _files_on_disk(segments_dir: Path) -> list[tuple[int, int]]:
    """(segment, part) of every part, and (0, number) of every file of case copies (part_path).

    Refuses a symlink where SPT keeps its own files.
    """
    found: list[tuple[int, int]] = []
    if segments_dir.is_symlink():
        raise qa_tools.QAToolError("SYMLINK_REJECTED", f"Refusing symlink: {segments_dir}")
    if not segments_dir.is_dir():
        return found
    for directory in sorted(segments_dir.iterdir()):
        match, copies = _SEGMENT_DIR_RE.fullmatch(directory.name), _CASE_FILE_RE.fullmatch(directory.name)
        if copies is not None and not directory.is_symlink():
            found.append((0, int(copies[1])))
            continue
        if match is None and copies is None:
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
        entry = next((item for item in doc["case_files"] if item["n"] == self._job["case_file"]), None)
        self._copies = CaseCopies(segments_dir, entry) if entry is not None else None
        checkpoint = doc["checkpoint"] or {"segment": 0, "part": 0, "bytes": 0, "case": None}
        self._at = (checkpoint["segment"], checkpoint["part"], checkpoint["bytes"])
        self._case = dict(checkpoint["case"]) if checkpoint["case"] else None
        # How often the last case that ended failed to connect without sending anything, when the records say so.
        self._unsent: int | None = None
        self._next = 0
        # The session numbers the cases that it opened, and so does this.
        groups.restore(self._job["failure_groups"], self._job["opened"], self._job["case_keys"])

    def run(self) -> None:
        on_disk = set(_files_on_disk(self._dir))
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
        if self._copies is not None:
            self._copies.close()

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
                                       "move it away to resume the campaign, or use an empty --state-dir")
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
        part["sha256"] = _hash_of(path).hexdigest()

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
            self._case = {"index": frame.case, "name": str(frame.info().get("name", "")), "sent": False, "failed": False,
                          "failed_opens": 0, **here}
        elif frame.kind == SEND and frame.traffic != PROBE and case is not None:
            _mark_sent(segment, case)
        elif frame.kind == OPEN and case is not None:
            case["failed_opens"] = 0
        elif frame.kind == OPEN_FAILED and case is not None:
            repeated = frame.info().get("repeated")
            case["failed_opens"] += repeated if _is_int(repeated) else 1
        elif frame.kind == FAIL and case is not None:
            self._failure(segment, part, case, frame)
        elif frame.kind == TARGET_END:
            self._target_end(segment, part, case, frame)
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
                self._case, self._unsent = None, 0 if case["sent"] else case["failed_opens"]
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

    def _target_end(self, segment: dict[str, Any], part: dict[str, Any], case: dict[str, Any] | None, frame: Frame) -> None:
        try:
            end = qa_protocol_findings.checked_end(frame.info())
        except ValueError as exc:
            raise qa_tools.QAToolError("STATE_CORRUPT", f"Record {frame.seq} of segment {segment['id']}: {exc}") from exc
        if not end["rule_id"].startswith(qa_protocol_findings.LIVE_RULES):  # that target still ran
            self._job["ended_start"] = end["start"]
        if end["basis"] == "in_flight" and case is not None:
            self._failure(segment, part, case, frame, end)
        else:
            evidence = last_sent_evidence(segment)
            count_end(self._job, self._groups, end, evidence)
            if evidence is not None:
                self._settle_refs(segment, [evidence], frame.seq)
        # It is why the connects before it failed, so the job did not also lose its target.
        self._unsent = 0
        if case is not None:
            case["failed_opens"] = 0

    def _failure(self, segment: dict[str, Any], part: dict[str, Any], case: dict[str, Any], frame: Frame,
                 end: dict[str, Any] | None = None) -> None:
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
        text = frame.text() if end is None else qa_protocol_findings.end_text(end)
        self._groups.add(text, self._job["opened"], frame.case, case["name"], evidence, end)

    def _settle(self, segment: dict[str, Any], case: dict[str, Any], last: int) -> None:
        refs = self._refs(segment, case)
        if refs and "copy_file" not in refs[0]:
            self._settle_refs(segment, refs, last)

    def _settle_refs(self, segment: dict[str, Any], refs: list[dict[str, Any]], last: int) -> None:
        settle_evidence(segment, refs, last)
        if self._copies is not None:
            records = case_from_parts(self._dir, segment, refs[0], part_bytes(self._max_bytes))
            if not records.problem:
                self._copies.add(refs, records)

    def _settle_loss(self) -> None:
        """Whether the target was gone at the kill: the last case could not connect and sent nothing."""
        job, case = self._job, self._case
        lost = job["target_lost"]
        named = lost["last_case"] if lost is not None else None
        if case is not None or self._unsent is not None:
            opens = self._unsent if case is None else 0 if case["sent"] else case["failed_opens"]
            if not opens:
                job["target_lost"] = None
                return
            if lost is not None:
                # The checkpoint also counts the failed connects that no record has yet.
                opens = max(opens, lost["connect_retries"])
        elif lost is None or "evidence" in (named or {}):
            return  # the records after the checkpoint do not say more than it does
        else:
            opens = lost["connect_retries"]
        # Only a job that kept records has a segment of its own, and it is the last one then.
        segment = self.doc["segments"][-1] if job["case_file"] and self.doc["segments"] else None
        ref = last_sent_evidence(segment)
        if segment is not None and ref is not None:
            last = segment["last_sent"]
            self._settle_refs(segment, [ref], segment["last_record"])
            named = {"index": last["index"], "name": last["name"], "evidence": ref}
        job["target_lost"] = {"connect_retries": opens, "last_case": named}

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
        self._settle_loss()
        if self.tail_uncertain:
            current = _open_segment(self.doc)
            if current is not None:
                current["tail_uncertain"] += 1
        self.doc["last_case_index"] = max(last, self._next - 1)
        job["test_case_count"] = max(0, job["opened"] - (0 if job["counted"] else 1))


def failures_of(blocks: list[dict[str, Any]]) -> str:
    """What jobs found, for a message."""
    lost = sum(block["target_lost"] is not None for block in blocks)
    return (f"{sum(block['failure_count'] for block in blocks)} failing cases"
            + (f" and {lost} lost target{'s' if lost > 1 else ''}" if lost else ""))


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
        # The same jobs as soon as the state is read, for the error that a refused resume ends in. The last one can
        # be a killed job, whose records after its last checkpoint are not read yet.
        self._waiting: list[dict[str, Any]] = []
        self._unread = ""
        self.block: dict[str, Any] | None = None
        # What ended() added to the unreported jobs.
        self._unreported: dict[str, Any] | None = None
        # Whether the artifacts have every failing case that this job reports.
        self.all_copied = True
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
        parts = _files_on_disk(self.segments_dir)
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
        self._see_waiting(doc)
        if not resume:
            raise qa_tools.QAToolError("STATE_EXISTS", f"{self.state_file} already holds a campaign; pass --resume to "
                                       "continue it" + ("" if self.waiting_note() else " or use an empty --state-dir"))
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

    def _see_waiting(self, doc: dict[str, Any]) -> None:
        try:
            if doc.get("state_version") == STATE_VERSION:
                check_state(doc)
                self._waiting = list(doc["unreported"])
                if doc["last_stop_reason"] == "running":
                    self._waiting.append(doc["job"])
                    self._unread = doc["job"]["job_id"]
        except (ValueError, KeyError, TypeError):
            pass  # load says what is wrong with it

    def waiting_note(self) -> str:
        """What every error must say while earlier jobs found failures that no job has reported: a campaign that
        is given up, or started again elsewhere, would lose them."""
        blocks = [block for block in self._waiting if block["failure_count"] or block["target_lost"] is not None]
        notes = []
        if blocks:
            names = [qa_protocol_findings.plain_text(block["job_id"], 80) for block in blocks]
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            notes.append(f"{failures_of(blocks)} of earlier jobs ({', '.join(names[:5])}{more}) are still unreported in "
                         f"{self.state_file.parent}")
        if self._unread:
            notes.append(f"what the killed job {qa_protocol_findings.plain_text(self._unread, 80)} recorded last is not read yet")
        return ("; ".join(notes) + "; to report them, resume the campaign with the image and the options that it had"
                if notes else "")

    def _same_campaign(self, saved: dict[str, Any], identity: dict[str, Any]) -> None:
        if {saved.get("python"), identity.get("python")} <= SAME_CASES_PYTHON:
            identity = {**identity, "python": saved["python"]}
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
        else:
            self._check_copies()
        self._check_files()
        self.carried = json.loads(json.dumps(doc["unreported"]))
        self._waiting, self._unread = self.carried, ""
        if self.lock == "held":
            for path in self.state_file.parent.iterdir():
                if _STATE_TMP_RE.fullmatch(path.name) and not path.is_symlink() and path.is_file():
                    path.unlink()

    def _check_copies(self) -> None:
        """Bring the files of case copies to what the state says about them.

        A longer one has cases that a killed job copied after its last checkpoint: they are copied again from its
        records. A case whose copy is gone is read from its parts, as long as they are there.
        """
        for entry in self.doc["case_files"]:
            path = part_path(self.segments_dir, 0, entry["n"])
            size = path.stat().st_size if path.is_file() else 0
            if size > entry["bytes"]:
                os.truncate(path, entry["bytes"])
            elif size < entry["bytes"]:
                entry["bytes"] = size
                for ref, _is_first in _failing_refs(self.doc):
                    if ref.get("copy_file") == entry["n"] and ref["copy_offset"] + ref["copy_bytes"] > size:
                        for name in qa_protocol_findings.COPY_KEYS:
                            del ref[name]

    def _prune_copies(self) -> None:
        """Forget the files of jobs that copied no case."""
        empty = [entry for entry in self.doc["case_files"] if not entry["bytes"]]
        self.doc["case_files"] = [entry for entry in self.doc["case_files"] if entry["bytes"]]
        delete_files(self.segments_dir, [(0, entry["n"]) for entry in empty])

    def _recovered_block(self, groups: qa_protocol_findings.FailureGroups, reason: str) -> dict[str, Any]:
        self._check_copies()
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
        return {**{name: job[name] for name in (
                    "job_id", "target", "test_case_count", "failure_count", "failure_groups", "failing_cases", "target_lost")},
                **({"ended_start": job["ended_start"]} if "ended_start" in job else {}),
                "started_at": str(job.get("started_at", "")), "reason": reason, "torn_bytes": 0, "damaged_records": 0,
                "tail_uncertain": False}

    def _check_files(self) -> None:
        """Count indexed parts that are gone or too short, and delete files whose drop a kill cut short."""
        self._prune_copies()
        on_disk = set(_files_on_disk(self.segments_dir))
        indexed = {(0, entry["n"]) for entry in self.doc["case_files"]}
        for segment in list(self.doc["segments"]):
            for part in list(segment["parts"]):
                if (segment["id"], part["n"]) not in on_disk:
                    segment["parts"].remove(part)
                    segment["missing_parts"] += 1
                    _shorten((ref for ref, _is_first in _failing_refs(self.doc) if ref["segment"] == segment["id"]), part)
                    continue
                indexed.add((segment["id"], part["n"]))
                size = part_path(self.segments_dir, segment["id"], part["n"]).stat().st_size
                if size < part["bytes"]:
                    segment["short_parts"] += 1
                    part["bytes"] = size
            _forget_empty(self.doc, segment)
        next_part = {0: self.doc["next_case_file"],
                     **{segment["id"]: segment["next_part"] for segment in self.doc["segments"]}}
        left = [(segment, number) for segment, number in sorted(on_disk - indexed)
                if segment < self.doc["next_segment"] and number < next_part.get(segment, number + 1)]
        strange = on_disk - indexed - set(left)
        if strange:
            raise qa_tools.QAToolError("STATE_UNVERIFIED", f"{part_path(self.segments_dir, *min(strange))} is not in "
                                       f"{STATE_NAME}; move it away to resume the campaign, or use an empty --state-dir")
        delete_files(self.segments_dir, left)

    def check_room(self, external: bool) -> None:
        """Refuse a job whose records could not be kept, before the target starts."""
        if not self.recording or not self.stateful:
            return
        trial = json.loads(json.dumps({key: self.doc[key] for key in (
            "segments", "case_files", "retention", "job", "unreported")}))
        current = _open_segment(trial)
        if current is not None and not external:
            current["ended"] = {}
        free, floor = _free_space(self.state_file.parent)
        why, _gone = make_room(trial, self.max_bytes, 2 * part_bytes(self.max_bytes), free=free, floor=floor)
        if why == "limit":
            raise qa_tools.QAToolError(
                "RECORD_LIMIT", f"The records of failing cases in {self.segments_dir} leave no room for more within "
                f"{self.max_bytes} bytes; raise --record-max-bytes")
        if why:
            raise qa_tools.QAToolError("RECORD_NO_SPACE", f"{self.state_file.parent} has {free} bytes free, and traffic "
                                       f"records need at least {floor}; free some space or pass --record off")

    def begin(self, target: str = "") -> None:
        """Say that this job runs, before it touches the target, which is a host and port."""
        # Where a scan after a kill starts: whatever comes after the last part so far is this job's.
        at = self.doc["next_segment"] - 1
        latest = self.doc["segments"][-1] if self.doc["segments"] and self.doc["segments"][-1]["id"] == at else None
        parts = latest["parts"] if latest is not None else []
        job = new_job_block(self.job_id, target)
        if self.recording:
            job["case_file"] = self.doc["next_case_file"]
            self.doc["case_files"].append(_new_case_file(job["case_file"], self.job_id))
            self.doc["next_case_file"] += 1
        self.doc.update(
            job=job, last_stop_reason="running", exhausted=False, updated_at=_utc_iso(),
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
        # The session can have dropped records of these.
        self.carried = json.loads(json.dumps(doc["unreported"]))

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
            "target_lost": block["target_lost"],
            **({"ended_start": block["ended_start"]} if "ended_start" in block else {}),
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
                     **{name: counts[name] for name in (
                         "test_case_count", "failure_count", "failure_groups", "failing_cases", "target_lost")}}
            block["reason"] = "error" if stop_reason == "error" else "killed"
            block["failing_cases"] = block["failing_cases"][:MAX_FAILING_CASES]
            ran = _says_more(block, self.carried)
            # A copy: the reports fill in where their own copies are.
            doc["unreported"] = json.loads(json.dumps([*self.carried, *([block] if ran else [])]))
            self._unreported = doc["unreported"][-1] if ran else None
        else:
            doc["unreported"] = json.loads(json.dumps(self.carried))
        while len(doc["unreported"]) > MAX_UNREPORTED_JOBS:
            oldest = doc["unreported"].pop(0)
            doc["unreported_dropped"]["jobs"] += 1
            doc["unreported_dropped"]["failing_cases"] += oldest["failure_count"]
            for entry in doc["case_files"]:
                if entry["job_id"] == oldest["job_id"] and entry["in_artifacts"] is None:
                    entry["in_artifacts"] = False
        self._prune_copies()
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
        for entry in self.doc["case_files"]:
            if entry["in_artifacts"] is None:
                entry["in_artifacts"] = self.all_copied
        self._save()

    def failed_late(self) -> None:
        """This job ended in an error after its session was saved as ended well: it did not report its failures."""
        if self._unreported is not None:
            self._unreported["reason"] = "error"
        self.doc["last_stop_reason"] = "error"
        self._save()

    def discard(self) -> None:
        """Forget a campaign that ended in an error before its first case, so that it can start again."""
        delete_files(self.segments_dir, [
            *((segment["id"], part["n"]) for segment in self.doc["segments"] for part in segment["parts"]),
            *((0, entry["n"]) for entry in self.doc["case_files"])])
        for path in (self.segments_dir.rmdir, self.state_file.unlink):
            try:
                path()
            except OSError:
                pass
        self.doc.update(segments=[], case_files=[])

    # ---- evidence ----

    def export_evidence(self, refs: list[dict[str, Any]], *, deadline: float | None = None, reserve: int = 0,
                        last_part: bool = False) -> dict[str, Any]:
        """Copy the records of failing cases into the job's artifacts, first the cases, then what led to them.

        refs are references in order of importance. Each gets the file that holds its records, or the reason why
        there is none. The copies leave reserve bytes of the disk to the reports: a job must not lose its results
        to them, so a disk that fills up ends the copying and is no error. Returns what the campaign record says.

        last_part: copy the part that the job wrote last too. It has the text of the error that ended the job.
        """
        return _EvidenceCopier(self, deadline, reserve).run(refs, last_part)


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

    def run(self, refs: list[dict[str, Any]], last_part: bool) -> dict[str, Any]:
        cases: dict[tuple[int, int, int], list[dict[str, Any]]] = {}
        for ref in refs:
            cases.setdefault((ref["segment"], *ref["records"]), []).append(ref)
        try:
            _own_dir(self._dest)
        except OSError as exc:
            self._failed(exc)
        files = self._copy_cases(list(cases.values()))
        self._state.all_copied = not any(same[0]["file_omitted"] for same in cases.values())
        copied: dict[tuple[int, int], dict[str, Any]] = {}
        # The last of what led to each case first, and all of it then, as long as the limit allows.
        for same in cases.values():
            self._sequence(same[0], copied, parts_before=1)
        latest = self._state.doc["segments"][-1] if self._state.doc["segments"] else None
        if last_part and latest is not None and latest["parts"]:
            self._copy_once(latest["id"], latest["parts"][-1], copied)
        failures = [self._sequence(same[0], copied) for same in cases.values()]
        for ref in refs:
            for name in qa_protocol_findings.COPY_KEYS:
                ref.pop(name, None)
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
        digest, size, header, there = hashlib.sha256(), 0, (0, 0), False
        # The same case can be there with more records, up to the end of its target. That copy serves both.
        ranges: dict[tuple[int, int], list[list[dict[str, Any]]]] = {}
        for same in cases:
            ranges.setdefault((same[0]["segment"], same[0]["records"][0]), []).append(same)
        if cases and not self._cut:
            try:
                there = self._take_own_copies(path)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
                if there:
                    size, digest = os.fstat(fd).st_size, _hash_of(path)
            except OSError as exc:
                self._failed(exc)
        try:
            longer: tuple[int, int] | None = None
            for case, same in ((case, same) for case, all_of_it in ranges.items()
                               for same in sorted(all_of_it, key=lambda same: -same[0]["records"][1])):
                if case == longer or (there and "copy_file" in same[0]):
                    reason = ""
                else:
                    records = self._case(same[0])
                    data = b"".join(((records.header if records.source != header else b""), *records.chunks))
                    reason = records.problem or (self._no_budget() if len(data) > self._budget else "")
                    if not reason:
                        reason = self._append(fd, data, size)
                    if not reason:
                        header = records.last
                        digest.update(data)
                        size, self._budget = size + len(data), self._budget - len(data)
                longer = longer if reason else case
                for ref in same:
                    ref.update(file="" if reason else f"raw/segments/{CASES_NAME}", file_omitted=reason)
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

    def _take_own_copies(self, path: Path) -> bool:
        """Without a state directory the job's copies are in its artifacts already: they become cases.spr."""
        if self._state.stateful or not self._state.doc["case_files"]:
            return False
        entry = self._state.doc["case_files"].pop()
        os.rename(part_path(self._dest, 0, entry["n"]), path)
        return True

    def _append(self, fd: int, data: bytes, size: int) -> str:
        """Append a case to a file of this size: as a whole or, with the reason returned, not at all."""
        try:
            _write_all(fd, data)
        except OSError as exc:
            self._failed(exc)
            os.ftruncate(fd, size)
            return self._why()
        return ""

    def _case(self, ref: dict[str, Any]) -> CaseRecords:
        if self._ended():
            return CaseRecords(self._why())
        if "copy_file" in ref:
            records = case_from_copy(self._state.segments_dir, ref)
            if not records.problem:
                return records
        records = case_from_parts(self._state.segments_dir, self._segments.get(ref["segment"]), ref, self._budget)
        return CaseRecords(self._no_budget()) if records.problem == "too_large" else records

    def _sequence(self, ref: dict[str, Any], copied: dict[tuple[int, int], dict[str, Any]],
                  parts_before: int = 1 << 62) -> dict[str, Any]:
        """Copy the parts that led to a failure, the latest first, and say how far back the copies go.

        parts_before: at most so many parts besides those that the case itself is in.
        """
        segment = self._segments.get(ref["segment"])
        entry = {name: ref[name] for name in ("segment", "records", "sequence", "sequence_from", "clean_start", "gaps")}
        entry.update(omitted=ref.get("file_omitted", ""), copied_from=0)
        if ref["sequence"] == "case_only" and not entry["omitted"]:
            # Nothing else is left of what led to it, and the case is in cases.spr.
            entry["copied_from"] = ref["sequence_from"]
            return entry
        parts = [] if segment is None else [
            part for part in segment["parts"] if part["last"] >= ref["sequence_from"] and part["first"] <= ref["records"][1]]
        for part in reversed(parts):
            parts_before -= part["last"] < ref["records"][0]
            if parts_before < 0:
                break
            if not self._copy_once(ref["segment"], part, copied):
                break
            entry["copied_from"] = max(part["first"], ref["sequence_from"])
        return entry

    def _copy_once(self, segment_id: int, part: dict[str, Any], copied: dict[tuple[int, int], dict[str, Any]]) -> bool:
        key = (segment_id, part["n"])
        if key not in copied:
            record = self._copy_part(*key, part)
            if record is None:
                return False
            copied[key] = record
        return True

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
    """Get SIGTERM when the process that started this one dies, which would leave it running for ever."""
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
