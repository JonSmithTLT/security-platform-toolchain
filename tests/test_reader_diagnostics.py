"""Observe one private checkpointed session without changing its ordinary result."""

import asyncio
import json
import os
import re
from builtins import ExceptionGroup
from contextlib import asynccontextmanager
from datetime import datetime
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import checkpoint, config, diagnostics, rebatch, saved, service, snapshot, transport
from commands.ghidra_reader.session import Reader
from test_reader_checkpoint import events, mock_session, request
from test_reader_checkpoint import site as site
from test_reader_snapshot import Listing


MARKER = "private-text-that-must-not-appear"


def envelope(data):
    return SimpleNamespace(isError=False, content=[], structuredContent=data)


class Fault(Listing):
    """Use genuine transport, decoding and dispatch on the second page only."""

    def __init__(self, injected, path):
        super().__init__(45)
        self.injected = injected
        self.path = path

    async def dispatch(self, tool, arguments):
        if tool == "functions" and arguments["offset"] == 20:
            reader = Reader(transport.Upstream(self, None), self.server)
            reader.opened[arguments["program_id"]] = dict(program_path="/Indoor", function_count=46,
                                                           listed_function_count=45)
            return await reader.dispatch(tool, arguments)
        return await super().dispatch(tool, arguments)

    async def call_tool(self, method, arguments):
        if method == "list_open_programs":
            return envelope({"count": 1, "programs": [dict(path="/Indoor", name="Indoor", function_count=46)]})
        # Verify the injected request outside dispatch. A failed test assertion
        # inside an SDK call could itself turn into an upstream error.
        self.path.write_text(json.dumps([method, arguments]))
        if self.injected == "tool":
            return SimpleNamespace(isError=True, content=[SimpleNamespace(type="text", text=MARKER)])
        if self.injected == "object":
            return envelope({"error": MARKER})
        if self.injected == "provider":
            return envelope({"status": "failed", "detail": MARKER})
        if self.injected == "nested":
            return envelope({"functions": [{"status": "timeout", "detail": MARKER}]})
        if self.injected == "flag":
            return SimpleNamespace(isError="true", content=[], structuredContent={"error": MARKER})
        if self.injected == "status":
            return SimpleNamespace(isError=False, content=[SimpleNamespace(
                type="text", text=json.dumps({"status": "Timeout", "detail": MARKER}))])
        if self.injected == "reset":
            raise ConnectionResetError(MARKER)
        if self.injected == "exception":
            raise RuntimeError(MARKER)
        if self.injected == "sdk_timeout":
            raise TimeoutError(MARKER)
        if self.injected == "wait":
            await asyncio.sleep(5)
        if self.injected == "json":
            return SimpleNamespace(isError=False, content=[SimpleNamespace(type="text", text="{" + MARKER)])
        if self.injected == "counter":
            return envelope({"program": "Indoor", "offset": 0, "limit": 20, "total": 45, "count": 20})
        if self.injected == "absent":
            return envelope({"message": MARKER})
        if self.injected == "mismatch":
            return envelope({"program": MARKER})
        raise AssertionError("unknown fixture")


def read(args):
    raw = args.diagnostics.read_text()
    for private in (MARKER, "Indoor", "example", "Weather", "station_", "session-specific",
                    "viewer", "temperature", "resume_sha256", "Traceback"):
        assert private not in raw
    assert args.diagnostics.stat().st_mode & 0o777 == 0o600
    assert len(raw.encode()) <= diagnostics.MAX_BYTES
    data = json.loads(raw)
    assert data["schema"] == diagnostics.SCHEMA and data["component"] == "ghidra-reader"
    assert data["build_sha256"] == "a" * 64
    assert datetime.fromisoformat(data["started_utc"]).utcoffset().total_seconds() == 0
    assert all(re.fullmatch("[a-f0-9]{32}", data[k]) for k in ("operation_id", "attempt_id"))
    assert len(data["events"]) <= diagnostics.MAX_EVENTS
    elapsed = 0
    for i, event in enumerate(data["events"], 1):
        assert event["seq"] == i and elapsed <= event["elapsed_ms"] <= data["elapsed_ms"]
        elapsed = event["elapsed_ms"]
    return data


@pytest.mark.parametrize("fault,legacy,layer,kind", [
    ("tool", "UPSTREAM_FAILED", "decode", "mcp_tool_error"),
    ("object", "UPSTREAM_FAILED", "decode", "provider_error"),
    ("provider", "UPSTREAM_FAILED", "decode", "provider_status"),
    ("nested", "UPSTREAM_FAILED", "decode", "nested_marker"),
    ("flag", "UPSTREAM_FAILED", "decode", "invalid_envelope"),
    ("status", "UPSTREAM_FAILED", "decode", "provider_timeout"),
    ("reset", "UPSTREAM_FAILED", "sdk", "connection_reset"),
    ("exception", "UPSTREAM_FAILED", "sdk", "unexpected_exception"),
    ("sdk_timeout", "TIMEOUT", "sdk", "timeout_exception"),
    ("wait", "TIMEOUT", "reader", "reader_call_timeout"),
    ("json", "INCONSISTENT_RESULT", "decode", "invalid_json"),
    ("counter", "INCONSISTENT_RESULT", "validation", "validation_failed"),
    ("absent", "INCONSISTENT_RESULT", "validation", "validation_failed"),
    ("mismatch", "PROGRAM_MISMATCH", "validation", "program_mismatch"),
])
def test_precise_fault_with_legacy_output(tmp_path, site, monkeypatch, capfd, fault, legacy, layer, kind):
    if fault == "wait":
        monkeypatch.setattr(transport, "CALL_SECONDS", 0.1)
    injected = tmp_path / "observed"
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    mock_session(monkeypatch, Fault(fault, injected))
    with pytest.raises(config.ReaderError, match=f"^{legacy}$"):
        service.execute(tmp_path, args)
    assert not args.output.exists()
    assert json.loads(injected.read_text()) == [
        "find_functions", dict(program="/Indoor", offset=20, limit=20, sort_by="address")]
    progress = events(capfd)
    assert progress[-1]["code"] == legacy and progress[-1]["verified"] == 20
    assert all(set(e) <= {"schema", "stage", "elapsed_ms", "offset", "verified", "total",
                          "resume_sha256", "operation", "duration_ms", "code"} for e in progress)
    report = read(args)
    assert report["terminal_code"] == legacy
    assert report["last_success"] == "checkpoint" and report["publication"] == "not_attempted"
    assert report["verified"] == 20 and report["total"] == 45 and not report["omitted"]
    event, = report["events"]
    assert (event["phase"], event["layer"], event["kind"]) == ("capture", layer, kind)
    assert event["operation"] == "find_functions" and event["call_id"] == 2
    assert event["offset"] == event["limit"] == event["verified"] == 20
    assert event["page_offset"] == event["page_limit"] == 20
    assert event["wait_ms"] >= 0
    answered = layer in ("decode", "validation")
    assert event["request_state"] == ("answered" if answered else "unknown")
    assert (event["decode_ms"] is not None) == answered
    assert event["timeout_ms"] == (100 if fault == "wait" else None)


@pytest.mark.parametrize("code", [
    "REPOSITORY_NOT_FOUND", "UNSUPPORTED_ADDRESS_SPACE", "UNEXPECTED_SESSION", "INVALID_ARGUMENTS",
    "SESSION_FAILED", "SESSION_ENDED", "UNKNOWN_PROGRAM", "OTHER_REPOSITORY", "PROGRAM_LIMIT",
    "DUPLICATE_NAME", "UNKNOWN_TOOL", "INVALID_DESTINATION", "OUTPUT_UNWRITABLE", "CAPTURE_TIMEOUT",
    "CANCELLED", "TIMEOUT",
])
def test_fixed_reader_error_reports_both_code_and_kind(tmp_path, site, code):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    with pytest.raises(config.ReaderError), diagnostics.recording(args.diagnostics, None, service.error_code):
        raise config.ReaderError(code)
    data = read(args)
    assert data["terminal_code"] == code
    event, = data["events"]
    assert event["kind"] == ("timeout_unknown" if code == "TIMEOUT" else code.lower())
    assert event["timeout_ms"] is None


@pytest.mark.parametrize("text", [MARKER, "REPOSITORY_NOT_FOUND\n" + MARKER, "UNRECOGNIZED_PUBLIC_LOOKALIKE"])
def test_arbitrary_reader_error_is_never_copied_to_diagnostics(tmp_path, site, text):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    with pytest.raises(config.ReaderError), diagnostics.recording(args.diagnostics, None, service.error_code):
        raise config.ReaderError(text)
    data = read(args)
    assert data["terminal_code"] == "unknown" and data["events"][0]["kind"] == "reader_error"
    assert text not in args.diagnostics.read_text()


def test_missing_repository_survives_dispatch_and_checkpoint(tmp_path, site, monkeypatch, capfd):
    class NoRepositories:
        async def call_tool(self, method, arguments):
            return envelope({"count": 0, "repositories": []})

    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    mock_session(monkeypatch, Reader(transport.Upstream(NoRepositories(), site), site.id))
    with pytest.raises(config.ReaderError, match="^REPOSITORY_NOT_FOUND$"):
        service.execute(tmp_path, args)
    data = read(args)
    assert events(capfd)[-1]["code"] == data["terminal_code"] == "REPOSITORY_NOT_FOUND"
    event, = data["events"]
    assert (event["operation"], event["kind"]) == ("server_repositories", "repository_not_found")
    assert event["request_state"] == "answered" and not args.output.exists()


def test_preserve_primary_and_cleanup_fault(tmp_path, site, monkeypatch):
    mock_session(monkeypatch, Fault("reset", tmp_path / "observed"))

    @asynccontextmanager
    async def disconnect_failure(*_):
        try:
            yield None
        finally:
            raise config.ReaderError("DISCONNECT_FAILED")

    monkeypatch.setattr(transport, "connected", disconnect_failure)
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    with pytest.raises(config.ReaderError, match="DISCONNECT_FAILED"):
        service.execute(tmp_path, args)
    data = read(args)
    assert data["terminal_code"] == "DISCONNECT_FAILED"
    assert [(e["phase"], e["kind"]) for e in data["events"]] == [
        ("capture", "connection_reset"), ("cleanup", "disconnect_failed")]
    assert data["publication"] == "not_attempted" and not args.output.exists()


def test_close_and_disconnect_keep_distinct_evidence_in_cleanup(tmp_path, site, monkeypatch):
    class BadClose(Listing):
        async def call_tool(self, method, arguments):
            if method == "close_program":
                return envelope({"closed_count": 0, "name": MARKER})
            if method == "server_disconnect":
                return envelope({"status": MARKER})
            raise AssertionError("unexpected method")

        async def dispatch(self, tool, arguments):
            if tool == "close_program":
                reader = Reader(transport.Upstream(self, None), self.server)
                reader.opened[arguments["program_id"]] = dict(program_path="/Indoor")
                return await reader.dispatch(tool, arguments)
            return await super().dispatch(tool, arguments)

    bad = BadClose(1)
    mock_session(monkeypatch, bad)

    @asynccontextmanager
    async def disconnect(*_):
        try:
            yield None
        finally:
            with diagnostics.validating():
                await transport.Upstream(bad, None).disconnect()

    monkeypatch.setattr(transport, "connected", disconnect)
    args = request(tmp_path, diagnostics=tmp_path / "report")
    with pytest.raises(config.ReaderError, match="DISCONNECT_FAILED"):
        service.execute(tmp_path, args)
    data = read(args)
    assert data["terminal_code"] == "DISCONNECT_FAILED" and data["publication"] == "not_attempted"
    assert [(e["kind"], e["operation"], e["call_id"]) for e in data["events"]] == [
        ("close_failed", "close_program", 1), ("disconnect_failed", "server_disconnect", 2)]
    assert all(e["phase"] == "cleanup" and e["request_state"] == "answered" for e in data["events"])
    assert not args.output.exists()


@pytest.mark.parametrize("fault,layer,kind", [
    ("ready", "reader", "readiness_timeout"),
    ("discover", "reader", "discovery_timeout"),
    ("sdk", "discovery", "timeout_exception"),
])
def test_startup_deadlines(tmp_path, site, monkeypatch, fault, layer, kind):
    async def delay(*_):
        if fault == "sdk":
            raise TimeoutError(MARKER)
        await asyncio.sleep(5)

    async def startup(*_, **kwargs):
        if fault == "ready":
            await transport._ready(SimpleNamespace(returncode=None), 1234)
        else:
            await transport._discover(SimpleNamespace(discover=delay))

    monkeypatch.setattr(asyncio, "open_connection", delay)
    monkeypatch.setattr(transport, "READY_SECONDS", 0.1)
    monkeypatch.setattr(transport, "DISCOVERY_SECONDS", 0.1)
    monkeypatch.setattr(service, "run", startup)
    args = request(tmp_path, diagnostics=tmp_path / "report")
    with pytest.raises(config.ReaderError, match="TIMEOUT"):
        service.execute(tmp_path, args)
    data = read(args)
    event, = data["events"]
    assert data["terminal_code"] == "TIMEOUT" and data["publication"] == "not_attempted"
    assert event["phase"] == "startup" and event["request_state"] == "none"
    assert event["kind"] == kind and event["layer"] == layer
    assert event["timeout_ms"] == (None if fault == "sdk" else 100)


def test_explicit_operation_groups_retries_without_trusting_the_report(tmp_path, site, monkeypatch, capfd):
    args = request(tmp_path, diagnostics=tmp_path / "one.json", operation_id="b" * 32)
    mock_session(monkeypatch, Fault("tool", tmp_path / "observed"))
    with pytest.raises(config.ReaderError, match="UPSTREAM_FAILED"):
        service.execute(tmp_path, args)
    first = read(args)
    receipt = [e["resume_sha256"] for e in events(capfd) if e["stage"] == "checkpoint"][-1]
    assert receipt not in args.diagnostics.read_text()
    args.diagnostics.write_text(MARKER)
    args.diagnostics = tmp_path / "two.json"
    args.resume_sha256 = receipt
    mock_session(monkeypatch, Listing(45))
    assert service.execute(tmp_path, args)["record_count"] == 46
    second = read(args)
    assert first["operation_id"] == second["operation_id"] == "b" * 32
    assert first["attempt_id"] != second["attempt_id"]
    assert second["verified"] == second["total"] == 45 and second["publication"] == "confirmed"
    assert second["events"] == [] and second["last_success"] == "published"
    assert second["terminal_code"] is None
    assert diagnostics.current.get() is None


@pytest.mark.parametrize("failure", ["full", "competing"])
def test_unavailable_report_does_not_change_publication(tmp_path, site, monkeypatch, failure):
    args = request(tmp_path, diagnostics=tmp_path / "report")
    mock_session(monkeypatch, Listing(2))
    original = diagnostics._write

    def disrupted(path, data):
        if failure == "full":
            raise OSError(MARKER)
        path.write_text("other attempt")
        original(path, data)

    monkeypatch.setattr(diagnostics, "_write", disrupted)
    assert service.execute(tmp_path, args)["record_count"] == 3
    if failure == "full":
        assert not args.diagnostics.exists()
    else:
        assert args.diagnostics.read_text() == "other attempt"
    assert not list(tmp_path.glob(".diagnostic-*"))


def test_publication_error_and_unavailable_sink_preserve_original_error(tmp_path, site, monkeypatch):
    mock_session(monkeypatch, Listing(3))
    args = request(tmp_path, diagnostics=tmp_path / "report")
    monkeypatch.setattr(snapshot, "publish", lambda *_: config.require(False, "INVALID_EXPORT"))
    with pytest.raises(config.ReaderError, match="INVALID_EXPORT"):
        service.execute(tmp_path, args)
    data = read(args)
    assert data["publication"] == "unconfirmed" and data["last_success"] == "disconnected"
    assert data["events"][0]["phase"] == "publication"
    args.diagnostics = tmp_path / "second"
    args.checkpoint = tmp_path / "other-state"
    monkeypatch.setattr(diagnostics, "_write", lambda *_: config.require(False, MARKER))
    with pytest.raises(config.ReaderError, match="INVALID_EXPORT"):
        service.execute(tmp_path, args)
    assert not args.diagnostics.exists()


@pytest.mark.parametrize("invalid", ["ordinary", "missing", "input", "alias", "output", "existing", "symlink", "outside"])
def test_report_validated_before_connection(tmp_path, site, monkeypatch, invalid):
    args = request(tmp_path, diagnostics=tmp_path / "report", operation_id="c" * 32)
    if invalid == "ordinary":
        args.checkpoint = None
    elif invalid == "missing":
        args.diagnostics = None
    elif invalid == "input":
        args.operation_id = MARKER
    elif invalid == "alias":
        args.diagnostics = args.checkpoint
    elif invalid == "output":
        args.diagnostics = args.output
    elif invalid == "existing":
        args.diagnostics.write_text(MARKER)
    elif invalid == "symlink":
        args.diagnostics.symlink_to(tmp_path / "other")
    elif invalid == "outside":
        args.diagnostics = tmp_path / "sub" / "file"
    monkeypatch.setattr(config, "load", lambda: pytest.fail("unexpected login"))
    with pytest.raises(config.ReaderError, match="INVALID_ARGUMENTS|INVALID_DESTINATION|TARGET_EXISTS"):
        service.execute(tmp_path, args)
    assert not (tmp_path / "state").exists() and not args.output.exists()
    if invalid == "existing":
        assert args.diagnostics.read_text() == MARKER
    assert not (tmp_path / "other").exists()


class Cutting:
    """Upstream cuts every find_functions reply above a row limit."""

    def __init__(self, above):
        self.above = above
        self.limits = []

    async def call_tool(self, method, arguments):
        offset, limit = arguments["offset"], arguments["limit"]
        self.limits.append(limit)
        rows = [dict(name=f"station_{i}", address=f"{i + 1:08x}", is_thunk=False, is_external=False)
                for i in range(offset, min(45, offset + limit))]
        body = dict(program="Indoor", offset=offset, limit=limit, total=45, count=len(rows), functions=rows)
        return envelope({**body, "truncated": True} if limit > self.above else body)


class Journal:
    def __init__(self):
        self.stages = []

    def note(self, method):
        pass

    def event(self, stage, **fields):
        self.stages.append(stage)


def split_read(args, client, then=None):
    """Read one page of 20 through the splitter while a report and a journal are recording."""
    journal = Journal()
    token = checkpoint.current.set(journal)
    try:
        with diagnostics.recording(args.diagnostics, None, service.error_code) as report:
            page = asyncio.run(rebatch.Smaller(transport.Upstream(client, None)).call(
                "find_functions", program="/Indoor", offset=0, limit=20, sort_by="address"))
            if then is not None:
                then(report)
    finally:
        checkpoint.current.reset(token)
    return page, journal.stages


def test_a_reply_asked_again_is_not_a_failure_and_keeps_the_real_cause(tmp_path, site):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    client = Cutting(above=5)

    def fail_publication(report):
        report.publication = "unconfirmed"
        raise OSError(MARKER)

    with pytest.raises(OSError):
        split_read(args, client, fail_publication)
    assert client.limits == [20, 10, 5, 5, 10, 5, 5]
    data = read(args)
    # The three cut replies were asked again. The storage failure is the cause.
    assert data["asked_again"] == 3
    assert [(e["phase"], e["layer"], e["kind"]) for e in data["events"]] == [("publication", "storage", "io_error")]
    assert data["terminal_code"] == "SESSION_FAILED" and data["publication"] == "unconfirmed"


def test_a_successful_split_read_leaves_no_failure_behind(tmp_path, site):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    page, stages = split_read(args, Cutting(above=5))
    assert page["count"] == 20 and len(page["functions"]) == 20
    assert "call_failed" not in stages
    data = read(args)
    assert data["events"] == [] and data["asked_again"] == 3 and data["terminal_code"] is None


def test_a_piece_that_cannot_be_split_is_the_recorded_failure(tmp_path, site):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    client = Cutting(above=0)
    with pytest.raises(ValueError):
        split_read(args, client)
    assert client.limits == [20, 10, 5, 2, 1]
    data = read(args)
    assert data["asked_again"] == 4
    event, = data["events"]
    assert (event["layer"], event["kind"], event["operation"]) == ("decode", "upstream_truncated", "find_functions")
    assert (event["offset"], event["limit"], event["request_state"]) == (0, 1, "answered")


class CutRepositories:
    """Upstream cuts the repository list short."""

    def __init__(self, names):
        self.names = names

    async def call_tool(self, method, arguments):
        assert method == "server_repositories"
        return envelope({"repositories": self.names, "count": 99, "truncated": True})


def test_a_cut_list_the_reader_can_use_is_not_a_failure(tmp_path, site):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    journal = Journal()
    token = checkpoint.current.set(journal)
    try:
        with pytest.raises(OSError), diagnostics.recording(args.diagnostics, None, service.error_code) as report:
            # The selected repository is in the part of the list that came back.
            client = rebatch.Smaller(transport.Upstream(CutRepositories(["Weather"]), None))
            with diagnostics.validating():
                asyncio.run(saved.visible(client, "Weather"))
            report.publication = "unconfirmed"
            raise OSError(MARKER)
    finally:
        checkpoint.current.reset(token)
    assert "call_failed" not in journal.stages
    data = read(args)
    assert data["cut_lists"] == 1 and data["asked_again"] == 0
    assert [(e["phase"], e["layer"], e["kind"]) for e in data["events"]] == [("publication", "storage", "io_error")]


def test_a_cut_list_that_fails_the_read_keeps_its_decode_detail(tmp_path, site, monkeypatch, capfd):
    args = request(tmp_path, diagnostics=tmp_path / "attempt.json")
    mock_session(monkeypatch, Reader(transport.Upstream(CutRepositories([]), site), site.id))
    with pytest.raises(config.ReaderError, match="^INCONSISTENT_RESULT$"):
        service.execute(tmp_path, args)
    progress = events(capfd)
    assert progress[-1]["code"] == "INCONSISTENT_RESULT"
    data = read(args)
    assert data["terminal_code"] == "INCONSISTENT_RESULT" and data["cut_lists"] == 1
    event, = data["events"]
    assert (event["layer"], event["kind"], event["operation"]) == ("decode", "upstream_truncated", "server_repositories")
    assert event["request_state"] == "answered" and not args.output.exists()


def test_abrupt_exit_and_grouped_failure_are_bounded(tmp_path, site, monkeypatch):
    async def crash(*_, **kwargs):
        os._exit(42)

    async def grouped(*_, **kwargs):
        raise ExceptionGroup(MARKER, [ConnectionResetError(MARKER)] +
                             [RuntimeError(MARKER) for _ in range(14)] + [TimeoutError(MARKER)])

    for name, fail in (("crash", crash), ("group", grouped)):
        args = request(tmp_path, diagnostics=tmp_path / (name + ".json"), checkpoint=tmp_path / name)
        monkeypatch.setattr(service, "run", fail)
        with pytest.raises(config.ReaderError, match="SESSION_FAILED"):
            service.execute(tmp_path, args)
        data = read(args)
        assert data["publication"] == "not_attempted"
        if name == "crash":
            assert [e["kind"] for e in data["events"]] == ["worker_exit"]
        else:
            assert data["omitted"] == 16 - diagnostics.MAX_EVENTS
            assert data["events"][0]["kind"] == "connection_reset"
            assert data["events"][-1]["kind"] == "timeout_exception"
