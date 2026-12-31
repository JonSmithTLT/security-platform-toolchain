"""Offline snapshot checks with no installed reader or running Ghidra Server."""

import asyncio
import io
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from commands.listing_client import ListingError, complete_listing
from commands.ghidra_reader import answers, config, runtime, service, snapshot
from commands.ghidra_reader.responses import response
from common.spt_export import InvalidExport, verify


CHOICE = {"repository": "Weather", "program_path": "/v1/temperature", "revision": 4}
SOURCE = {"server": "example", **CHOICE}


class Listing:
    server = SOURCE["server"]

    def __init__(self, count=21, fault=None):
        self.total = count
        self.fault = fault
        self.events = []
        self.offsets = []

    async def dispatch(self, tool, arguments):
        self.events.append(tool)
        if tool == "open_program":
            assert arguments == CHOICE
            row = dict(**CHOICE, program_id="session-specific", function_count=self.total + 1,
                       import_count=1, listed_function_count=self.total, read_only=True)
            return response(tool, [row], source=SOURCE)
        assert arguments["program_id"] == "session-specific"
        if tool == "close_program":
            if self.fault == "close":
                return response(tool, error="CLOSE_FAILED")
            if self.fault == "close_drift":
                return response(tool, [arguments], source={**SOURCE, "revision": 5})
            return response(tool, [arguments])
        assert tool == "functions" and arguments["limit"] == 20
        offset = arguments["offset"]
        # Terminate on a loop even if the consumer stops detecting a stalled page.
        assert not self.offsets or offset > self.offsets[-1]
        self.offsets.append(offset)
        end = min(self.total, offset + 20)
        rows = [dict(name=f"station_{i}", address=f"{i+1:08x}", signature=None, is_thunk=False,
                     is_external=False, plate_comment="Indoor °C" if i == 0 else None) for i in range(offset, end)]
        page = dict(offset=offset, total=self.total, function_count=self.total + 1,
                    import_count=1, limit=20, next_offset=end if end < self.total else None)
        result = response(tool, rows, source=SOURCE, page=page)
        if offset == 20:
            if self.fault == "partial":
                return response(tool, error="READ_FAILED", partial=True)
            if self.fault == "repeat":
                result["records"][0]["address"] = "00000014"
            if self.fault == "drift":
                result["source"]["revision"] += 1
            if self.fault == "skip":
                result["page"]["next_offset"] = 40
            if self.fault == "stalled":
                result["page"]["next_offset"] = offset
            if self.fault == "wrong_echo":
                result["page"]["offset"] = 0
            if self.fault == "short":
                result["records"].clear()
        return result


def stage(reader):
    spool = io.BytesIO()
    captured = asyncio.run(snapshot.capture(reader, CHOICE, spool))
    return captured, spool


@pytest.mark.parametrize("total", [0, 20, 21])
def test_publish_and_follow_evidence(tmp_path, monkeypatch, total):
    reader = Listing(total)
    monkeypatch.setattr(runtime, "build_id", lambda: "a" * 64)
    selection, spool = stage(reader)
    assert reader.events == ["open_program"] + ["functions"] * (2 if total == 21 else 1) + ["close_program"]
    target = tmp_path / "saved"
    proof = snapshot.publish(target, selection, spool)
    assert proof == verify(target, proof["manifest_sha256"]) and proof["record_count"] == 1 + total
    header = json.loads((target / "spt-export.json").read_bytes())
    assert header["source"]["revision"] == "4" and header["source"]["declared_release"] is None
    assert header["profile"] == snapshot.PROFILE and header["producer"]["version"].endswith("a" * 64)
    assert header["coverage"]["expected"] == {"ghidra.program": 1, "ghidra.function": total}
    records = [json.loads(line) for line in (target / header["parts"][0]).read_bytes().splitlines()]
    assert records[0]["data"]["source"] == SOURCE and "session-specific" not in json.dumps(records)
    for i, row in enumerate(records):
        ref = row["evidence"]
        with (target / ref["path"]).open("rb") as file:
            file.seek(ref["offset"])
            evidence = json.loads(file.read(ref["length"]))
        if i == 0:
            assert evidence["source"] == SOURCE and evidence["program"] == records[0]["data"]["program"]
        else:
            assert row["record_id"] == f"function-{i:x}" and row["data"] == evidence
            assert row["basis"] == "derived" and row["method"] == snapshot.PROFILE
            if i == 1:
                assert "Indoor °C" in row["text"]
    with pytest.raises(config.ReaderError, match="TARGET_EXISTS"):
        snapshot.publish(target, selection, spool)
    assert verify(target) == proof
    (target / "evidence/source.bin").write_bytes(b"changed")
    with pytest.raises(InvalidExport):
        verify(target, proof["manifest_sha256"])


@pytest.mark.parametrize("fault", ["partial", "repeat", "drift", "skip", "short", "close"])
def test_failed_read_cannot_complete(fault):
    with pytest.raises(config.ReaderError):
        stage(Listing(fault=fault))


@pytest.mark.parametrize("fault", ["stalled", "wrong_echo"])
def test_capture_stops_on_an_inconsistent_middle_page(fault):
    reader = Listing(41, fault=fault)
    with pytest.raises(config.ReaderError):
        stage(reader)
    assert reader.offsets == [0, 20]


@pytest.mark.parametrize("total, offsets", [(40, [0, 20]), (41, [0, 20, 40])])
def test_capture_stops_at_the_last_full_or_short_page(total, offsets):
    reader = Listing(total)
    _, spool = stage(reader)
    assert reader.offsets == offsets
    assert [json.loads(row)["name"] for row in spool.getvalue().splitlines()] == [
        f"station_{i}" for i in range(total)
    ]


def test_reject_oversized_snapshot_before_paging():
    reader = Listing(snapshot.MAX_RECORDS)
    with pytest.raises(config.ReaderError, match="EXPORT_LIMIT"):
        stage(reader)
    assert reader.events == ["open_program"]


class Replies:
    """Record every outbound call, including those whose response never arrives."""

    def __init__(self, count=41, fault=None, lost=()):
        self.reader = Listing(count, fault)
        self.calls = []
        self.requests = []
        self.lost = set(lost)
        self.fault = fault

    async def call_tool(self, tool, arguments):
        self.calls.append(tool)
        if tool == "open_program" and self.fault == "unavailable":
            raise ConnectionError("transport details")
        if tool == "functions":
            self.requests.append(arguments["offset"])
            assert len(self.requests) <= 6, "outbound call budget exceeded"
            if len(self.requests) in self.lost:
                raise TimeoutError
        reply = answers.told(tool, arguments, await self.reader.dispatch(tool, arguments))
        if tool == "functions" and arguments["offset"] == 20:
            data = reply["data"]
            if self.fault == "missing":
                del reply["next"]
            if self.fault == "cycle":
                reply["next"]["offset"] = 0
            if self.fault == "early":
                reply["next"] = None
            if self.fault == "jump":
                reply["next"]["offset"] = 41
            if self.fault == "other_question":
                reply["next"]["limit"] = 10
            if self.fault == "more":
                data["total"] += 1
            if self.fault == "wrong_type":
                data["total"] = 41.0
            if self.fault == "gap":
                reply.update(status="partial", gaps=[{"code": "UPSTREAM_CAP", "message": "Ghidra cut this list short."}])
            if self.fault == "large_row":
                data["rows"][-1]["plate_comment"] = "x" * (5 * 1024 * 1024)
            if self.fault == "same_count":
                # Every counter and the continuation are plausible, but it is page one again.
                for i, row in enumerate(data["rows"]):
                    row["address"] = f"{i+1:08x}"
            if self.fault == "server_timeout":
                reply = answers.told(tool, arguments, response(tool, error="TIMEOUT", partial=True))
        text = json.dumps(reply)
        if tool == "functions" and arguments["offset"] == 20 and self.fault == "conflict":
            reply["data"]["rows"][0]["name"] = "different"
        block = SimpleNamespace(type="text", text=text)
        return SimpleNamespace(isError=reply["error"] is not None, structuredContent=reply, content=[block])


async def collect(session):
    async with complete_listing(session, **SOURCE) as rows:
        assert session.calls[-1] == "close_program"
        return [int(row["address"], 16) for row in rows]


@pytest.mark.parametrize("total", [0, 19, 20, 21, 40, 41])
def test_client_uses_verified_continuations(total):
    session = Replies(total)
    assert asyncio.run(collect(session)) == list(range(1, total + 1))
    assert session.requests == list(range(0, max(1, total), 20))


@pytest.mark.parametrize("fault", [
    "stalled", "cycle", "jump", "early", "more", "drift", "short", "same_count",
    "missing", "wrong_type", "conflict", "partial", "server_timeout", "gap", "other_question",
])
def test_client_rejects_an_invalid_second_page_without_retry_or_exposure(fault):
    session = Replies(count=40 if fault == "missing" else 41, fault=fault)

    async def reject():
        async with complete_listing(session, **SOURCE):
            pytest.fail("unverified listing exposed")

    with pytest.raises(ListingError) as failed:
        asyncio.run(reject())
    assert failed.value.verified_rows == 20
    assert session.requests == [0, 20]
    assert session.calls == ["open_program", "functions", "functions", "close_program"]


def test_lost_reply_is_retried_once_and_staged_once():
    session = Replies(lost=[2])
    assert asyncio.run(collect(session)) == list(range(1, 42))
    assert session.requests == [0, 20, 20, 40]
    assert session.reader.offsets == [0, 20, 40]


@pytest.mark.parametrize("lost, expected", [
    ([1, 2, 3], [0, 0, 0]),
    ([2, 3, 4], [0, 20, 20, 20]),
    ([1, 3, 5], [0, 0, 20, 20, 40]),
])
def test_retry_budget_is_shared_by_all_pages(lost, expected):
    session = Replies(lost=lost)
    with pytest.raises(ListingError, match="TIMEOUT") as failed:
        asyncio.run(collect(session))
    assert failed.value.verified_rows == expected[-1]
    assert session.requests == expected
    assert session.calls.count("close_program") == 1


def test_client_reports_no_progress_on_open_failure():
    session = Replies(fault="unavailable")
    with pytest.raises(ListingError, match="^SESSION_FAILED$") as failed:
        asyncio.run(collect(session))
    assert failed.value.verified_rows == 0
    assert session.calls == ["open_program"]


def test_incomplete_oversize_page_does_not_advance_progress():
    session = Replies(fault="large_row")
    with pytest.raises(ListingError, match="EXPORT_LIMIT") as failed:
        asyncio.run(collect(session))
    assert failed.value.verified_rows == 20
    assert session.requests == [0, 20]
    assert session.calls.count("close_program") == 1


@pytest.mark.parametrize("step, verified", [("create", 0), ("rewind", 41)])
def test_spool_failures_preserve_position(monkeypatch, step, verified):
    class Spool(io.BytesIO):
        def __init__(self):
            if step == "create":
                raise OSError
            super().__init__()

        def seek(self, *args):
            raise OSError

    monkeypatch.setattr("commands.listing_client.tempfile.TemporaryFile", Spool)
    session = Replies()
    with pytest.raises(ListingError, match="STAGING_FAILED") as failed:
        asyncio.run(collect(session))
    assert failed.value.verified_rows == verified
    assert session.calls.count("close_program") == (step == "rewind")


@pytest.mark.parametrize("fault", ["close", "close_drift"])
def test_client_requires_a_confirmed_close_without_retry(fault):
    session = Replies(fault=fault)
    with pytest.raises(ListingError) as failed:
        asyncio.run(collect(session))
    assert failed.value.verified_rows == 41
    assert session.calls.count("close_program") == 1


def test_only_new_child_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    for path in (tmp_path, tmp_path / ".." / "x", tmp_path / "a/b", tmp_path / ".hidden"):
        with pytest.raises(config.ReaderError, match="INVALID_DESTINATION"):
            snapshot.destination(path, new=True)
    link = tmp_path / "alias"
    link.symlink_to(tmp_path / "missing")
    with pytest.raises(config.ReaderError):
        snapshot.destination(link, new=True)


def test_missing_output_mount_fails_before_login(tmp_path, monkeypatch):
    root = tmp_path / "absent"
    monkeypatch.setattr(snapshot, "ROOT", root)
    monkeypatch.setattr(config, "load", lambda: pytest.fail("unexpected login"))
    monkeypatch.setattr(service.logging, "disable", lambda level: None)
    with pytest.raises(config.ReaderError, match="OUTPUT_UNWRITABLE"):
        service.execute(tmp_path, SimpleNamespace(task="export", output=root / "record"))
    assert not root.exists()


def test_failed_disconnect_prevents_publication(tmp_path, monkeypatch):
    @asynccontextmanager
    async def session(settings, home):
        yield None
        raise config.ReaderError("DISCONNECT_FAILED")

    @asynccontextmanager
    async def fake_reader(client, server):
        yield Listing()

    monkeypatch.setattr(config, "load", lambda: SimpleNamespace(id="example"))
    monkeypatch.setattr(service.transport, "connected", session)
    monkeypatch.setattr(service, "Reader", fake_reader)
    monkeypatch.setattr(snapshot, "ROOT", tmp_path)
    monkeypatch.setattr(service.logging, "disable", lambda level: None)
    target = tmp_path / "attempt"
    args = SimpleNamespace(task="export", output=target, repository=CHOICE["repository"],
                           revision=CHOICE["revision"], path=CHOICE["program_path"])
    with pytest.raises(config.ReaderError, match="DISCONNECT_FAILED"):
        service.execute(tmp_path, args)
    assert not target.exists() and not list(tmp_path.iterdir())
