"""Bound remote capture independently of the event loop, even during provider cleanup."""

import asyncio
import json
import mmap
import multiprocessing
import os
import select
import signal
import tempfile
import time
from contextlib import suppress

from common.write_export import encode

from . import checkpoint, diagnostics, service
from .config import ReaderError, require


def _worker(home, args, spool, journal, reply):
    # Only used by the single-threaded Linux CLI, before the bridge or JVM exists.
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    checkpoint.current.set(journal)
    try:
        journal.event("connecting")
        selected = asyncio.run(service.run(home, args, spool, journal=journal))
        spool.flush()
        result = {"selected": selected}
    except BaseException as exc:
        if report := diagnostics.current.get():
            report.failure(exc, "session")
        code = service.error_code(exc)
        journal.event("failed", code=code)
        result = {"error": code}
    reply.write(encode(result))
    reply.flush()


def _finished(worker, seconds):
    # Keep the PID reserved until the group is cleaned up, even if the leader has already exited.
    return bool(select.select([worker.sentinel], [], [], seconds)[0])


def _stop(worker):
    with suppress(ProcessLookupError):
        os.killpg(worker.pid, signal.SIGKILL)
    if not _finished(worker, 0):
        # A failure before setsid() cannot have started a provider.
        with suppress(ProcessLookupError):
            worker.kill()
    worker.join(5)
    require(worker.exitcode is not None, "SESSION_FAILED")


def _supervise(worker, journal, seconds):
    cancelled = False
    code = operation = None

    def cancel(*_):
        nonlocal cancelled
        cancelled = True

    # Never raise asynchronously between forking the worker and saving its PID.
    term = signal.signal(signal.SIGTERM, cancel)
    interrupt = signal.signal(signal.SIGINT, cancel)
    try:
        deadline = time.monotonic() + seconds
        worker.start()
        while not cancelled:
            left = deadline - time.monotonic()
            if left <= 0 or _finished(worker, min(left, 0.1)):
                break
        if cancelled or time.monotonic() >= deadline:
            code = "CANCELLED" if cancelled else "CAPTURE_TIMEOUT"
            if report := diagnostics.current.get():
                report.interrupted("cancelled" if cancelled else "capture_timeout",
                                   None if cancelled else seconds * 1000)
            # Capture which operation stalled but refresh counters only once
            # the child can no longer advance or write progress to stderr.
            with suppress(ValueError, KeyError, TypeError):
                operation = journal.last_call()
            with suppress(ProcessLookupError):
                os.kill(worker.pid, signal.SIGTERM)
            _finished(worker, 5)  # Bounded grace for close, disconnect and transport cleanup.
            raise ReaderError(code)
    finally:
        try:
            if worker.pid is not None:
                _stop(worker)
                if worker.exitcode and code is None and (report := diagnostics.current.get()):
                    report.interrupted("worker_exit")
                if code is not None:
                    with suppress(OSError, ValueError):
                        journal.last_call()
                        if select.select([], [2], [], 0)[1]:
                            journal.event("interrupted", code=code, operation=operation)
        finally:
            signal.signal(signal.SIGTERM, term)
            signal.signal(signal.SIGINT, interrupt)
    require(not cancelled, "CANCELLED")
    require(worker.exitcode == 0, "SESSION_FAILED")


def collect(home, args, spool, directory, seconds):
    """Only the supervisor may publish, and only after a confirmed successful disconnect."""
    with (checkpoint.locked(directory, args.resume_sha256) as journal, tempfile.TemporaryFile(dir=home) as reply,
          mmap.mmap(-1, 1025) as journal.progress):
        # The supported Linux image invokes the CLI once, before starting any SDK threads.
        worker = multiprocessing.get_context("fork").Process(
            target=_worker, args=(home, args, spool, journal, reply))
        try:
            _supervise(worker, journal, seconds)
        finally:
            if worker.pid is not None and worker.exitcode is not None:
                worker.close()
        reply.seek(0)
        result = json.load(reply)
        if "error" in result:
            raise ReaderError(result["error"])
        return result["selected"]
