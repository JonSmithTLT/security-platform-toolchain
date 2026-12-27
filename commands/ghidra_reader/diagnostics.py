"""A bounded local report for one explicitly selected checkpointed export."""

import asyncio
import json
import mmap
import os
import re
import secrets
import tempfile
import time
from builtins import BaseExceptionGroup
from collections import deque
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from datetime import datetime, timezone

from . import rebatch, runtime, waiting, wire
from .config import ReaderError


SCHEMA = "spt.capture-diagnostic/1"
MAX_BYTES = 16384
MAX_EVENTS = 8
current = ContextVar("capture_diagnostic", default=None)
# Only these exact public codes may pass through to terminal_code. A
# dispatch or SDK observation can still be more specific than the code.
READER_KINDS = {
    "INVALID_ARGUMENTS": "invalid_arguments",
    "INVALID_DESTINATION": "invalid_destination",
    "OUTPUT_UNWRITABLE": "output_unwritable",
    "INVALID_CHECKPOINT": "invalid_checkpoint",
    "CHECKPOINT_MISMATCH": "checkpoint_mismatch",
    "CHECKPOINT_BUSY": "checkpoint_busy",
    "REPOSITORY_NOT_FOUND": "repository_not_found",
    "UNSUPPORTED_ADDRESS_SPACE": "unsupported_address_space",
    "UNEXPECTED_SESSION": "unexpected_session",
    "SESSION_ENDED": "session_ended",
    "SESSION_FAILED": "session_failed",
    "OTHER_REPOSITORY": "other_repository",
    "DUPLICATE_NAME": "duplicate_name",
    "PROGRAM_LIMIT": "program_limit",
    "UNKNOWN_PROGRAM": "unknown_program",
    "UNKNOWN_TOOL": "unknown_tool",
    "CANCELLED": "cancelled",
    "CAPTURE_TIMEOUT": "capture_timeout",
    "TIMEOUT": "timeout_unknown",
    "REVISION_MISMATCH": "revision_mismatch",
    "UNSAFE_WORKING_COPY": "unsafe_working_copy",
    "PROGRAM_MISMATCH": "program_mismatch",
    "CONFIG_INVALID": "configuration_invalid",
    "PASSWORD_EXPOSED": "configuration_invalid",
    "BRIDGE_INCOMPATIBLE": "bridge_incompatible",
    "INCONSISTENT_RESULT": "validation_failed",
    "DISCONNECT_FAILED": "disconnect_failed",
    "CLOSE_FAILED": "close_failed",
    "BACKEND_FAILED": "backend_failed",
    "CONNECTION_FAILED": "connection_failed",
    "CERTIFICATE_NOT_TRUSTED": "connection_failed",
    "LOGIN_REFUSED": "connection_failed",
    "SERVER_NOT_FOUND": "connection_failed",
    "SERVER_VERSION_UNSUPPORTED": "connection_failed",
    "UPSTREAM_FAILED": "upstream_unknown",
    "INVALID_EXPORT": "invalid_export",
    "EXPORT_LIMIT": "export_limit",
    "TARGET_EXISTS": "target_exists",
}


def _ms(start):
    return int((time.monotonic() - start) * 1000)


def _encode(data):
    return (json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _write(path, data):
    # Publish a complete private file without replacing an existing entry, even
    # if two attempts race. A broken diagnostic sink must not fail the export.
    content = _encode(data)
    if len(content) <= MAX_BYTES:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".diagnostic-") as stream:
            stream.write(content)
            stream.flush()
            os.link(stream.name, path, follow_symlinks=False)


def _kind(exc):
    if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt)):
        return "cancelled"
    if isinstance(exc, TimeoutError):
        # A raised exception alone cannot establish which timer expired.
        return "timeout_exception"
    if isinstance(exc, ConnectionResetError):
        return "connection_reset"
    if isinstance(exc, ConnectionError):
        return "connection_error"
    if isinstance(exc, ReaderError):
        return READER_KINDS.get(str(exc), "reader_error")
    if isinstance(exc, wire.ProtocolError):
        return "validation_failed"
    if isinstance(exc, OSError):
        return "io_error"
    return "unexpected_exception"


def _decode_kind(exc):
    # Keep the public protocol codes intact. No arbitrary status, exception
    # name, upstream text, payload or request parameters belong in the report.
    if isinstance(exc, wire.ProtocolError):
        if exc.reason in ("provider_timeout", "provider_status", "mcp_tool_error", "invalid_envelope",
                          "invalid_response", "nested_marker", "upstream_truncated"):
            return exc.reason
        return {"UPSTREAM_ERROR": "provider_error", "INVALID_JSON": "invalid_json",
                "RESPONSE_TOO_LARGE": "response_too_large"}.get(str(exc), "invalid_response")
    return _kind(exc)


def reason(exc):
    """Return a fixed sub-code for a reply. Never text taken from the exception."""
    if isinstance(exc, (wire.ProtocolError, TimeoutError, ConnectionError, OSError)):
        return _decode_kind(exc)
    if isinstance(exc, (ValueError, KeyError, IndexError, TypeError, AttributeError, ReaderError)):
        return "validation_failed"
    return "unexpected_exception"


class Attempt:
    def __init__(self, operation_id):
        self.started = time.monotonic()
        self.ids = dict(operation_id=operation_id or secrets.token_hex(16), attempt_id=secrets.token_hex(16),
                        started_utc=datetime.now(timezone.utc).isoformat())
        # asked_again counts replies cut short or over the size limit that the
        # reader asked again in smaller pieces. cut_lists counts repository or
        # folder lists that upstream cut short. Neither is a failure event by
        # itself: a cut list becomes one only if the reader then fails on it.
        self.state = dict(phase="startup", last_success="started", active=None,
                          verified=0, total=None, events=[], omitted=0, asked_again=0, cut_lists=0)
        self.calls = 0
        self.decoded = None
        self.publication = "not_attempted"
        self.stop = None
        self.handled = deque(maxlen=MAX_EVENTS)
        # Decode events for cut lists in use. Recorded only if that same error fails the read.
        self.kept = deque(maxlen=MAX_EVENTS)
        # The forked worker is the only writer. Swap slots after a complete
        # update, so a killed or blocked worker cannot strand the supervisor.
        self.slots = mmap.mmap(-1, 1 + 2 * MAX_BYTES)
        self.update()

    def update(self, **fields):
        self.state.update(fields)
        data = _encode(self.state)
        if len(data) <= MAX_BYTES:
            index = 1 - self.slots[0]
            start = 1 + index * MAX_BYTES
            self.slots[start:start + len(data)] = data
            self.slots[0] = index

    def _read(self):
        start = 1 + self.slots[0] * MAX_BYTES
        return json.loads(self.slots[start:start + MAX_BYTES].partition(b"\n")[0])

    def _event(self, state, layer, kind, timeout_ms=None, decoded=None):
        active = state["active"] or decoded or {}
        answer = active.get("answered_ms")
        elapsed = _ms(self.started)
        return dict(phase=state["phase"], layer=layer, kind=kind, elapsed_ms=elapsed,
                    verified=state["verified"], operation=active.get("operation"), call_id=active.get("call_id"),
                    page_offset=state.get("page_offset"), page_limit=state.get("page_limit"),
                    offset=active.get("offset"), limit=active.get("limit"),
                    request_state=("answered" if answer is not None else "unknown") if active else "none",
                    wait_ms=(elapsed if answer is None else answer) - active["start_ms"] if active else None,
                    decode_ms=active.get("decoded_ms", elapsed) - answer if answer is not None else None,
                    timeout_ms=timeout_ms)

    def _append(self, event):
        events = self.state["events"]
        if len(events) == MAX_EVENTS:
            # Preserve the original failure and the most recent cleanup.
            del events[1]
            self.state["omitted"] += 1
        events.append(event)

    def failure(self, exc, layer, kind=None, timeout_ms=None, *, decoded=None):
        if any(exc is saved for saved in self.handled):
            return
        kept = next((event for saved, event in self.kept if saved is exc), None)
        if kept is not None:
            # A cut list the reader could not use after all. Keep its decode detail.
            self.handled.append(exc)
            self._append(kept)
            self.update()
            return
        if isinstance(exc, BaseExceptionGroup):
            for error in exc.exceptions:
                self.failure(error, layer)
            self.handled.append(exc)
            return
        self.handled.append(exc)
        # Session dispatch converts an observed fault into a ReaderError.
        # Do not double-count that same error as it crosses the capture API.
        if isinstance(exc, ReaderError) and self.state["events"] and decoded is None:
            last = self.state["events"][-1]
            if (last["phase"] == self.state["phase"] and last["layer"] in ("reader", "sdk", "decode", "validation")
                    and (last["kind"] == _kind(exc) or
                         str(exc) in ("UPSTREAM_FAILED", "TIMEOUT", "INCONSISTENT_RESULT", "CONNECTION_FAILED"))):
                return
        self._append(self._event(self.state, layer, kind or _kind(exc), timeout_ms, decoded))
        self.update()

    async def wait(self, invoke, seconds, layer, deadline):
        # Preserve wait_for semantics, including cancellation and task isolation.
        # An SDK-raised timeout does not identify which inner timer fired.
        sdk_timeout = False

        async def request():
            nonlocal sdk_timeout
            try:
                return await invoke()
            except TimeoutError:
                sdk_timeout = True
                raise

        try:
            return await waiting.wait(request(), seconds)
        except BaseException as exc:
            if isinstance(exc, TimeoutError) and not sdk_timeout:
                self.failure(exc, "reader", deadline, int(seconds * 1000))
            else:
                self.failure(exc, layer)
            raise

    async def call(self, client, name, arguments, seconds):
        # Called only after the reader has verified its fixed route allowlist.
        self.calls += 1
        self.decoded = None
        active = dict(operation=name, call_id=self.calls, start_ms=_ms(self.started))
        if name in ("find_functions", "list_program_items"):
            for key in ("offset", "limit"):
                value = arguments[key]
                if type(value) is int and 0 <= value < 2**31:
                    active[key] = value
        self.update(active=active)
        try:
            result = await self.wait(lambda: client.call_tool(name, arguments=arguments),
                                     seconds, "sdk", "reader_call_timeout")
            active["answered_ms"] = _ms(self.started)
            self.update()
            try:
                value = wire.decode_result(result)
            except BaseException as exc:
                if rebatch.will_split(exc):
                    # Asked again in smaller pieces. A piece that still fails is recorded then.
                    self.update(asked_again=self.state["asked_again"] + 1)
                elif rebatch.will_keep(exc):
                    self.kept.append((exc, self._event(self.state, "decode", _decode_kind(exc))))
                    self.update(cut_lists=self.state["cut_lists"] + 1)
                else:
                    self.failure(exc, "decode", _decode_kind(exc))
                raise
            self.decoded = dict(active, decoded_ms=_ms(self.started))
            return value
        finally:
            self.update(active=None)

    def interrupted(self, kind, timeout_ms=None):
        # Snapshot before sending TERM. Cleanup can advance progress or
        # issue a different tool call during the grace period.
        state = self.state
        with suppress(ValueError):
            state = self._read()
        self.prior = state["omitted"] + len(state["events"])
        self.stop = self._event(state, "supervisor", kind, timeout_ms)

    def finish(self, path, exc, code):
        self.state = self._read()
        if self.stop is not None:
            events = self.state["events"]
            # An earlier observed fault retains priority even within the same millisecond.
            index = max(1, self.prior - self.state["omitted"]) if self.prior else 0
            events.insert(index, self.stop)
            events.sort(key=lambda e: e["elapsed_ms"])
            if len(events) > MAX_EVENTS:
                events.pop(next(i for i in range(1, len(events)) if events[i] is not self.stop))
                self.state["omitted"] += 1
        elif exc is not None and not self.state["events"]:
            if self.publication == "unconfirmed":
                self.state["phase"] = "publication"
                self.state["last_success"] = "disconnected"
                self.failure(exc, "storage")
            else:
                self.failure(exc, "supervisor")
        if exc is None:
            self.publication = "confirmed"
            self.state["last_success"] = "published"
        for seq, event in enumerate(self.state["events"], 1):
            event["seq"] = seq
        build = None
        with suppress(OSError, ValueError):
            identity = runtime.build_id()
            if re.fullmatch(r"[0-9a-f]{64}", identity):
                build = identity
        if code is not None and code not in READER_KINDS:
            code = "unknown"
        _write(path, dict(schema=SCHEMA, component="ghidra-reader", route="export", build_sha256=build, **self.ids,
                          terminal_code=code,
                          publication=self.publication, elapsed_ms=_ms(self.started),
                          **{k: self.state[k] for k in ("last_success", "verified", "total", "events", "omitted",
                                                        "asked_again", "cut_lists")}))


@contextmanager
def validating():
    """Keep the last decoded call in scope only during this dispatch and its checks."""
    report = current.get()
    if report is not None:
        report.decoded = None
    try:
        yield
    except (ReaderError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        if report is not None:
            kind = _kind(exc) if isinstance(exc, ReaderError) else "validation_failed"
            report.failure(exc, "validation", kind, decoded=report.decoded)
        raise


@contextmanager
def recording(path, operation_id, error_code):
    if path is None:
        yield None
        return
    try:
        report = Attempt(operation_id)
    except OSError:
        yield None
        return
    token = current.set(report)
    error = None
    try:
        yield report
    except BaseException as exc:
        error = exc
        raise
    finally:
        current.reset(token)
        try:
            with suppress(Exception):
                report.finish(path, error, error_code(error) if error is not None else None)
        finally:
            report.slots.close()
