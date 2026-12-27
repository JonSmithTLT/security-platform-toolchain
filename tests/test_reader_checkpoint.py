"""Private working pages, verified continuation and a deadline outside the provider event loop."""

import asyncio
import io
import json
import os
import select
import signal
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import checkpoint, config, runtime, service, snapshot, supervisor
from common.spt_export import verify
from test_reader_snapshot import CHOICE, Listing, stage
from test_reader_transport import settings


@pytest.fixture
def site(tmp_path, monkeypatch):
    options = settings(tmp_path)
    monkeypatch.setattr(runtime, "build_id", lambda: "a" * 64)
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    monkeypatch.setattr(config, "load", lambda: options)
    monkeypatch.setattr(service.logging, "disable", lambda *_: None)
    return options


def collect(path, reader, site, resume=None, *, stop=None):
    spool = io.BytesIO()

    def interrupt(end):
        if end == stop:
            raise config.ReaderError("CANCELLED")

    with checkpoint.locked(path, resume) as journal:
        journal.bind(site)
        accepted = journal._accepted

        def checked(end):
            accepted(end)
            interrupt(end)

        journal._accepted = checked
        selected = asyncio.run(journal.capture(reader, CHOICE, spool))
        return journal.receipt, selected, spool


def events(capture):
    output = capture.readouterr()
    assert not output.out
    for term in ("Weather", "temperature", "Indoor", "example", "station", "viewer", "session-specific"):
        assert term not in output.err
    events = [json.loads(line) for line in output.err.splitlines()]
    assert all(e["schema"] == "spt.capture-progress/1" and e["elapsed_ms"] >= 0 for e in events)
    return events


def interrupted(root, site, capfd):
    with pytest.raises(config.ReaderError, match="CANCELLED"):
        collect(root, Listing(81), site, stop=60)
    saved = events(capfd)
    assert [e["verified"] for e in saved] == [20, 40, 60]
    assert [e["offset"] for e in saved] == [0, 20, 40]
    return [e["resume_sha256"] for e in saved]


def test_resume_checks_boundary_and_skips_earlier_pages(tmp_path, site, capfd):
    root = tmp_path / "state"
    receipts = interrupted(root, site, capfd)
    # An interrupted write did not deliver a trusted receipt. Ignore it, even if it looks newer.
    (root / "partial").write_bytes(b"incomplete")
    reader = Listing(81)
    result, selected, spool = collect(root, reader, site, receipts[-1])
    assert reader.offsets == [40, 60, 80]
    expected, original = stage(Listing(81))
    assert selected == expected and spool.getvalue() == original.getvalue()
    assert result != receipts[-1]
    seen = events(capfd)
    assert [e["verified"] for e in seen if e["stage"] == "checkpoint"] == [60, 80, 81]
    assert not any(b"session-specific" in file.read_bytes() for file in root.iterdir())
    # An older trusted receipt can replay a prefix even after new files reached disk.
    again, _, other = collect(root, Listing(81), site, receipts[0])
    assert again == result and other.getvalue() == original.getvalue()


@pytest.mark.parametrize("total,last", [(0, 0), (20, 0), (21, 20), (40, 20), (61, 60)])
def test_resume_after_last_page_rechecks_count_and_close(tmp_path, site, total, last):
    root = tmp_path / "state"
    receipt, _, original = collect(root, Listing(total), site)
    reader = Listing(total)
    repeated, _, spool = collect(root, reader, site, receipt)
    assert receipt == repeated and spool.getvalue() == original.getvalue()
    assert reader.offsets == [last] and reader.events[-1] == "close_program"
    with pytest.raises(config.ReaderError, match="CLOSE_FAILED"):
        collect(root, Listing(total, "close"), site, receipt)


@pytest.mark.parametrize("problem", ["first", "middle", "last", "removed", "extra", "link", "pipe", "wrong"])
def test_corrupt_prefix_is_never_accepted(tmp_path, site, capfd, problem):
    root = tmp_path / "state"
    receipts = interrupted(root, site, capfd)
    target = root / receipts[{"first": 0, "last": 2}.get(problem, 1)]
    if problem in ("first", "middle", "last"):
        target.write_bytes(target.read_bytes().replace(b"station_", b"edited__"))
    elif problem == "extra":
        with target.open("ab") as stream:
            stream.write(b"{}\n")
    elif problem == "wrong":
        receipts[-1] = "0" * 64
    else:
        target.unlink()
        if problem == "link":
            target.symlink_to(root / receipts[0])
        if problem == "pipe":
            os.mkfifo(target)
    reader = Listing(81)
    with pytest.raises(config.ReaderError, match="INVALID_CHECKPOINT"):
        collect(root, reader, site, receipts[-1])
    assert reader.offsets == []
    assert all(e["resume_sha256"] is None and e["verified"] == 0 for e in events(capfd))


@pytest.mark.parametrize("change", ["build", "host", "username", "ca", "server", "revision", "count", "boundary"])
def test_receipt_binds_site_build_and_saved_selection(tmp_path, site, capfd, monkeypatch, change):
    root = tmp_path / "state"
    receipt = interrupted(root, site, capfd)[-1]
    if change == "build":
        monkeypatch.setattr(runtime, "build_id", lambda: "b" * 64)
    if change in ("host", "username"):
        site = replace(site, **{change: "different"})
    if change == "ca":
        site.ca.write_text("other authority")

    class Drift(Listing):
        async def dispatch(self, tool, args):
            result = await super().dispatch(tool, args)
            if tool == "open_program" and change in ("revision", "server"):
                # Avoid changing the template shared by the synthetic reader.
                result["source"] = {**result["source"], change: 5 if change == "revision" else "other"}
            if tool == "functions" and change == "boundary":
                result["records"][0]["name"] = "different"
            return result

    reader = Drift(82 if change == "count" else 81)
    with pytest.raises(config.ReaderError, match="CHECKPOINT_MISMATCH|INCONSISTENT_RESULT"):
        collect(root, reader, site, receipt)
    assert reader.offsets == ([40] if change == "boundary" else [])
    assert all(e["resume_sha256"] is None and e["verified"] == 0 for e in events(capfd))


@pytest.mark.parametrize("fault", ["partial", "repeat", "drift", "skip", "wrong_echo", "short", "stalled"])
def test_bad_second_page_never_generates_a_receipt(tmp_path, site, capfd, fault):
    root = tmp_path / "state"
    with pytest.raises(config.ReaderError):
        collect(root, Listing(40, fault), site)
    sent = events(capfd)
    assert len(sent) == 1 and sent[0]["verified"] == 20
    assert len(list(root.iterdir())) == 1


def test_exclusive_private_state(tmp_path, site):
    root = tmp_path / "state"
    receipt = collect(root, Listing(), site)[0]
    with checkpoint.locked(root, receipt):
        with pytest.raises(config.ReaderError, match="CHECKPOINT_BUSY"):
            collect(root, Listing(), site, receipt)
    root.chmod(0o755)
    with pytest.raises(config.ReaderError, match="INVALID_CHECKPOINT"):
        collect(root, Listing(), site, receipt)


def request(tmp_path, **overrides):
    options = dict(task="export", repository=CHOICE["repository"], path=CHOICE["program_path"],
                   revision=CHOICE["revision"], output=tmp_path / "export", checkpoint=tmp_path / "state",
                   resume_sha256=None, timeout_seconds=15)
    return SimpleNamespace(**{**options, **overrides})


def mock_session(monkeypatch, reader, *, disconnect=False):
    @asynccontextmanager
    async def connection(settings, home):
        yield None
        if disconnect:
            raise config.ReaderError("DISCONNECT_FAILED")

    @asynccontextmanager
    async def session(client, server):
        yield reader

    monkeypatch.setattr(service.transport, "connected", connection)
    monkeypatch.setattr(service, "Reader", session)


def test_detached_session_after_disconnect_failure(tmp_path, site, monkeypatch, capfd):
    args = request(tmp_path)
    mock_session(monkeypatch, Listing(81), disconnect=True)
    with pytest.raises(config.ReaderError, match="DISCONNECT_FAILED"):
        service.execute(tmp_path, args)
    assert not args.output.exists()
    saved = events(capfd)
    assert saved[-1]["stage"] == "failed" and saved[-1]["code"] == "DISCONNECT_FAILED"
    args.resume_sha256 = saved[-1]["resume_sha256"]
    mock_session(monkeypatch, Listing(81))
    proof = service.execute(tmp_path, args)
    assert verify(args.output, proof["manifest_sha256"]) == proof
    assert proof["record_count"] == 82
    assert [e["offset"] for e in events(capfd) if e["stage"] == "checkpoint"] == [80]
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):
        service.execute(tmp_path, args)
    assert verify(args.output) == proof


def test_blocked_provider_cannot_publish_or_advance(tmp_path, site, monkeypatch, capfd):
    class Blocked(Listing):
        async def call_tool(self, name, arguments):
            time.sleep(25)

        async def dispatch(self, tool, args):
            if tool == "functions" and args["offset"] == 20:
                # An unresponsive provider cannot defeat the outer deadline by blocking asyncio.
                await service.transport.Upstream(self, None).call(
                    "find_functions", program="/Indoor", offset=20, limit=20, sort_by="address")
            return await super().dispatch(tool, args)

    args = request(tmp_path, timeout_seconds=1, diagnostics=tmp_path / "deadline.json")
    mock_session(monkeypatch, Blocked(41))
    started = time.monotonic()
    with pytest.raises(config.ReaderError, match="CAPTURE_TIMEOUT"):
        service.execute(tmp_path, args)
    assert time.monotonic() - started < 10
    assert not args.output.exists()
    evidence = events(capfd)
    saved = [e for e in evidence if e["stage"] == "checkpoint"]
    assert [e["verified"] for e in saved] == [20]
    last = evidence[-1]
    assert last["stage"] == "interrupted" and last["code"] == "CAPTURE_TIMEOUT"
    assert last["operation"] == "find_functions" and last["offset"] == last["verified"] == 20
    assert last["resume_sha256"] == saved[0]["resume_sha256"]
    report = json.loads(args.diagnostics.read_text())
    event, = report["events"]
    assert event["kind"] == "capture_timeout" and event["layer"] == "supervisor"
    assert event["timeout_ms"] == 1000 and event["operation"] == "find_functions"
    assert event["request_state"] == "unknown" and event["verified"] == report["verified"] == 20
    assert event["wait_ms"] >= 0 and event["decode_ms"] is None and event["call_id"] == 1
    args.diagnostics = None
    args.resume_sha256 = saved[0]["resume_sha256"]
    args.timeout_seconds = 15
    mock_session(monkeypatch, Listing(41))
    assert service.execute(tmp_path, args)["record_count"] == 42


def test_cancel_during_store_waits_for_final_progress(tmp_path, site, monkeypatch, capfd):
    # Trigger only the currently installed supervisor callback in the parent.
    # The worker receives a real SIGTERM while persisting the second page.
    args = request(tmp_path, diagnostics=tmp_path / "cancel.json")
    ready = tmp_path / "storing"
    original, finished = checkpoint.Journal._store, supervisor._finished
    sent = False

    def store(journal):
        if journal.offset == 20:
            ready.touch()
            time.sleep(0.7)
        return original(journal)

    def poll(worker, seconds):
        nonlocal sent
        if not sent and ready.exists():
            sent = True
            handler = signal.getsignal(signal.SIGTERM)
            assert handler.__name__ == "cancel"
            handler()
        return finished(worker, seconds)

    class Saving(Listing):
        async def dispatch(self, tool, args):
            if tool == "functions" and args["offset"] == 40:
                await asyncio.sleep(2)
            return await super().dispatch(tool, args)

    monkeypatch.setattr(checkpoint.Journal, "_store", store)
    monkeypatch.setattr(supervisor, "_finished", poll)
    mock_session(monkeypatch, Saving(61))
    with pytest.raises(config.ReaderError, match="CANCELLED"):
        service.execute(tmp_path, args)
    assert sent and not args.output.exists()
    evidence = events(capfd)
    saved = [e for e in evidence if e["stage"] == "checkpoint"]
    assert [e["verified"] for e in saved] == [20, 40]
    last = evidence[-1]
    assert last["stage"] == "interrupted" and last["code"] == "CANCELLED"
    assert last["resume_sha256"] == saved[-1]["resume_sha256"] and last["verified"] == 40
    report = json.loads(args.diagnostics.read_text())
    event = report["events"][0]
    assert event["layer"] == "supervisor" and event["kind"] == "cancelled"
    assert event["request_state"] == "none" and event["timeout_ms"] is None
    assert event["verified"] == 20 and report["verified"] == 40


def test_worker_crash_cleans_up_same_group_child(tmp_path, site, monkeypatch):
    read_end, write_end = os.pipe()
    args = request(tmp_path, timeout_seconds=5)

    async def crash(*_, **kwargs):
        # The helper holds a pipe open until it exits. No polling by a possibly reused PID.
        helper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(15)"],
                                  pass_fds=(write_end,))
        os.write(write_end, b"1")
        os._exit(54 if helper.pid else 55)

    monkeypatch.setattr(service, "run", crash)
    try:
        with pytest.raises(config.ReaderError, match="SESSION_FAILED"):
            service.execute(tmp_path, args)
    finally:
        os.close(write_end)
        with os.fdopen(read_end, "rb", buffering=0) as pipe:
            assert pipe.read(1) == b"1"
            assert select.select([pipe], [], [], 3)[0] and pipe.read(1) == b""
    assert not args.output.exists()


@pytest.mark.parametrize("fault", ["flush", "rename", "directory"])
def test_failed_page_commit_never_supplies_a_new_receipt(tmp_path, site, monkeypatch, capfd, fault):
    root = tmp_path / "state"
    first = interrupted(root, site, capfd)[0]
    real_sync = os.fsync
    calls = 0

    def fail(*args, **kwargs):
        raise OSError("synthetic storage failure")

    def sync(fd):
        nonlocal calls
        calls += 1
        if calls == (1 if fault == "flush" else 2):
            fail()
        real_sync(fd)

    with monkeypatch.context() as patch:
        if fault == "rename":
            patch.setattr(os, "replace", fail)
        else:
            patch.setattr(os, "fsync", sync)
        with pytest.raises(OSError, match="storage failure"):
            collect(root, Listing(81), site, first)
    evidence = events(capfd)
    assert [e["resume_sha256"] for e in evidence if e["stage"] == "checkpoint"] == [first]
    assert not list(root.glob(".page-*"))
    assert collect(root, Listing(81), site, first)[2].getvalue() == stage(Listing(81))[1].getvalue()


def test_failed_call_reports_only_fixed_method_and_latest_checked_page(tmp_path, site, monkeypatch, capfd):
    class Lost(Listing):
        async def dispatch(self, tool, args):
            if tool == "functions" and args["offset"] == 40:
                with checkpoint.track("get_functions"):
                    raise TimeoutError("Indoor station")
            return await super().dispatch(tool, args)

    args = request(tmp_path)
    mock_session(monkeypatch, Lost(61))
    with pytest.raises(config.ReaderError, match="TIMEOUT"):
        service.execute(tmp_path, args)
    evidence = events(capfd)
    failed, terminal = evidence[-2:]
    assert failed["stage"] == "call_failed" and failed["operation"] == "get_functions"
    assert failed["offset"] == failed["verified"] == 40
    assert terminal["code"] == "TIMEOUT" and terminal["resume_sha256"] == evidence[2]["resume_sha256"]
    assert not args.output.exists()


@pytest.mark.parametrize("bad", [
    {"checkpoint": None}, {"timeout_seconds": 0}, {"timeout_seconds": 1209601},
    {"resume_sha256": "../state"}, {"checkpoint": None, "timeout_seconds": None, "resume_sha256": "a"*64},
])
def test_invalid_settings_do_not_open_a_session(tmp_path, site, monkeypatch, bad):
    monkeypatch.setattr(config, "load", lambda: pytest.fail("unexpected session"))
    with pytest.raises(config.ReaderError, match="INVALID_ARGUMENTS|INVALID_CHECKPOINT"):
        service.execute(tmp_path, request(tmp_path, **bad))
    assert not (tmp_path / "state").exists()


def test_no_alias_with_output(tmp_path, site):
    with pytest.raises(config.ReaderError, match="INVALID_DESTINATION"):
        service.execute(tmp_path, request(tmp_path, checkpoint=tmp_path / "export"))
    assert not (tmp_path / "export").exists()
