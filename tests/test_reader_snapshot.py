"""Offline snapshot checks with no installed reader or running Ghidra Server."""

import asyncio
import io
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from commands.ghidra_reader import config, runtime, service, snapshot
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
