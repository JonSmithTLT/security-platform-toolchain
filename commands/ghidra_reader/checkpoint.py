"""Private, digest-addressed checkpoints for one saved-program export."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar

from common.spt_export import MAX_BYTES, MAX_JSON, MAX_RECORDS
from common.write_export import encode

from . import diagnostics, rebatch, runtime, snapshot
from .responses import response
from .config import ReaderError, require


FORMAT = "spt.reader-checkpoint/1"
DIGEST = re.compile(r"[0-9a-f]{64}")
INVALID = "INVALID_CHECKPOINT"
MISMATCH = "CHECKPOINT_MISMATCH"
current = ContextVar("capture_progress", default=None)


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def track(method):
    """Only observe fixed, validated method names. Never log arguments or results."""
    journal = current.get()
    if journal is None:
        yield
        return
    started = time.monotonic()
    journal.note(method)
    try:
        yield
    except BaseException as exc:
        # A reply asked again in smaller pieces, or a cut list the reader can
        # still use, is not a failed call. If the read fails on it, `failed` says so.
        if not (rebatch.will_split(exc) or rebatch.will_keep(exc)):
            journal.event("call_failed", operation=method, duration_ms=int(1000 * (time.monotonic() - started)))
        raise
    finally:
        journal.note(None)
    elapsed = time.monotonic() - started
    if elapsed >= 5:
        journal.event("slow_call", operation=method, duration_ms=int(1000 * elapsed))


@contextmanager
def locked(directory, resume):
    """Require a fresh directory unless a trusted receipt was explicitly supplied."""
    if resume is None:
        directory.mkdir(mode=0o700)
        parent = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    else:
        require(DIGEST.fullmatch(resume), INVALID)
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise ReaderError(INVALID) from None
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, INVALID)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReaderError("CHECKPOINT_BUSY") from None
        yield Journal(fd, resume)
    finally:
        os.close(fd)


class Journal:
    def __init__(self, fd, resume):
        self.fd = fd
        self.resume = resume
        # During replay the previous file name is provisional until the caller's
        # entire chain and the current server boundary have both been checked.
        self.previous = None
        self.replayed = 0
        self.receipt = None
        self.verified = 0
        self.total = None
        self.offset = None
        self.started = time.monotonic()
        self.progress = None

    def note(self, method):
        # Two slots keep the previous complete record readable during an abrupt worker exit.
        if self.progress is None:
            return
        data = encode(dict(operation=method, offset=self.offset, verified=self.verified,
                           total=self.total, resume_sha256=self.receipt))
        require(len(data) < 512, INVALID)
        index = 1 - self.progress[0]
        start = 1 + index * 512
        self.progress[start:start + len(data)] = data
        self.progress[0] = index

    def last_call(self):
        start = 1 + self.progress[0] * 512
        record = self.progress[start:start + 512].partition(b"\n")[0]
        if record[:1] != b"{":
            return None
        data = json.loads(record)
        self.offset, self.verified, self.total = data["offset"], data["verified"], data["total"]
        self.receipt = data["resume_sha256"]
        return data["operation"]

    def event(self, stage, **fields):
        data = dict(schema="spt.capture-progress/1", stage=stage,
                    elapsed_ms=int((time.monotonic() - self.started) * 1000),
                    offset=self.offset, verified=self.verified, total=self.total,
                    resume_sha256=self.receipt, **fields)
        print(json.dumps(data, separators=(",", ":")), file=sys.stderr, flush=True)

    def bind(self, settings):
        ca = None
        if settings.ca:
            with settings.ca.open("rb") as stream:
                ca = hashlib.file_digest(stream, "sha256").hexdigest()
        self.endpoint = digest(encode([settings.id, settings.host, settings.port, settings.username, ca]))

    def _header(self, start, previous):
        return encode(dict(format=FORMAT, identity=self.identity, start=start, previous=previous))

    @contextmanager
    def _open(self, name):
        require(isinstance(name, str) and DIGEST.fullmatch(name), INVALID)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                        info.st_uid == os.geteuid() and not info.st_mode & 0o077, INVALID)
                yield stream
        except (OSError, ValueError, TypeError, RecursionError, KeyError):
            raise ReaderError(INVALID) from None

    def _chain(self):
        # Follow the caller's digest only. Ignore interrupted writes and later unacknowledged pages.
        chain = []
        name = self.resume
        while name is not None:
            require(len(chain) < (MAX_RECORDS + self.limit - 1) // self.limit, INVALID)
            with self._open(name) as stream:
                header = stream.readline(1024)
                record = json.loads(header)
                start, previous = record["start"], record["previous"]
                require(type(start) is int and 0 <= start < max(1, self.total)
                        and start % self.limit == 0, INVALID)
                require(record["identity"] == self.identity, MISMATCH)
                require(header == self._header(start, previous), INVALID)
                require((start == 0) == (previous is None), INVALID)
                require(not chain or chain[-1][0] == start + self.limit, INVALID)
                chain.append((start, name, header))
                name = previous
        return reversed(chain)

    async def capture(self, reader, selection, spool):
        """Feed verified prefix pages and live pages through the same snapshot checks."""
        self.reader, self.server, self.spool = reader, reader.server, spool
        self.limit = snapshot.LIMIT
        self.pages = None
        report = diagnostics.current.get()
        if report is not None:
            report.update(phase="capture", last_success="connected")
        try:
            return await snapshot.capture(self, selection, spool, on_page=self._accepted)
        except BaseException as exc:
            if report is not None:
                report.failure(exc, "storage" if isinstance(exc, OSError) else "validation")
            raise
        finally:
            if report is not None:
                report.update(phase="cleanup", page_offset=None, page_limit=None)

    async def dispatch(self, tool, args):
        if tool == "open_program":
            result = await self.reader.dispatch(tool, args)
            if result["status"] == "ok":
                self.source = result["source"]
                self.program = {k: v for k, v in result["records"][0].items() if k != "program_id"}
            return result
        if tool == "close_program":
            if report := diagnostics.current.get():
                report.update(phase="cleanup", page_offset=None, page_limit=None)
            self.event("closing")
            return await self.reader.dispatch(tool, args)
        require(tool == "functions" and args["limit"] == self.limit, INVALID)
        if report := diagnostics.current.get():
            report.update(page_offset=args["offset"], page_limit=self.limit)
        if self.pages is None:
            # The loop has already checked this session's identity and opening count.
            self.total = self.program["listed_function_count"]
            if report := diagnostics.current.get():
                report.update(last_success="opened", total=self.total)
            self.identity = digest(encode([self.endpoint, runtime.build_id(), snapshot.PROFILE,
                                           self.limit, self.source, self.program]))
            self.pages = {start: (name, header) for start, name, header in self._chain()}
        self.offset = args["offset"]
        self.position = self.spool.tell()
        require(self.offset == self.replayed, INVALID)
        if self.offset in self.pages:
            name, header = self.pages[self.offset]
            rows = self._rows(name, header)
            if name != self.resume:
                end = self.offset + len(rows)
                page = dict(offset=self.offset, limit=self.limit, total=self.total,
                            next_offset=end if end < self.total else None,
                            function_count=self.program["function_count"], import_count=self.program["import_count"])
                return response("functions", rows, page=page, source=self.source)
            # Always reread the last saved page, including a short or empty final page.
            self.event("checking_boundary")
        return await self.reader.dispatch(tool, args)

    def _rows(self, name, header):
        with self._open(name) as stream:
            require(stream.read(len(header)) == header, INVALID)
            checksum = hashlib.sha256(header)
            rows, size = [], self.position
            for _ in range(min(self.limit, self.total - self.offset)):
                line = stream.readline(MAX_JSON + 1)
                size += len(line)
                require(0 < len(line) <= MAX_JSON and size <= MAX_BYTES, INVALID)
                checksum.update(line)
                row = json.loads(line)
                require(encode(row) == line, INVALID)
                rows.append(row)
            require(not stream.read(1) and checksum.hexdigest() == name, INVALID)
            return rows

    def _copy(self, stream=None):
        header = self._header(self.offset, self.previous)
        checksum = hashlib.sha256(header)
        if stream is not None:
            stream.write(header)
        self.spool.seek(self.position)
        while block := self.spool.read(65536):
            checksum.update(block)
            if stream is not None:
                stream.write(block)
        return checksum.hexdigest()

    def _store(self):
        temporary = ".page-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                name = self._copy(stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            os.fsync(self.fd)
            return name
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=self.fd)

    def _accepted(self, end):
        """The snapshot loop has checked row count, continuation and increasing addresses."""
        if self.offset in self.pages:
            name, _ = self.pages[self.offset]
            require(self._copy() == name, MISMATCH)
        else:
            name = self._store()
        self.previous = name
        self.replayed = end
        if self.offset in self.pages and name != self.resume:
            return
        self.receipt = name
        self.verified = end
        if report := diagnostics.current.get():
            report.update(last_success="checkpoint", verified=end, page_offset=None, page_limit=None)
        self.note(None)
        self.event("checkpoint")
