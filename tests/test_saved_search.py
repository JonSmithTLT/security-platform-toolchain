"""Exercise the real snapshot writer and a standalone, offline consumer."""

import hashlib
import io
import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import pytest

from commands import saved_search
from commands.ghidra_reader import profile, runtime, snapshot
from common.spt_export import verify
from common.write_export import encode


ROOT = Path(__file__).resolve().parents[1]
BUILD = "a" * 64
PROFILE = profile.profile_id(profile.load(profile.DEFAULT))
SOURCE = {"server": "weather-lab", "repository": "Weather", "program_path": "/v1/A sensor"}
COMMAND = [sys.executable, "-B", "-E", "-s", "-m", "commands.saved_search"]


def listing(folder, revision=4, count=21, note="Indoor Café"):
    source = dict(SOURCE, revision=revision)
    program = dict(repository=source["repository"], program_path=source["program_path"],
                   revision=revision, listed_function_count=count, function_count=count + 1,
                   import_count=1, read_only=True)
    spool = io.BytesIO()
    for i in range(count):
        spool.write(encode(dict(name=f"station_{i}", address=f"{i+1:08x}", is_thunk=False,
                                is_external=False, signature=f"int station_{i}(int sample)",
                                plate_comment=note if i == 0 else None)))
    with patch.object(runtime, "build_id", return_value=BUILD):
        return snapshot.publish(folder, (source, program), spool)["manifest_sha256"]


def selection(store, digest, revision=4):
    return ["--store", str(store), "--manifest-sha256", digest, "--server", SOURCE["server"],
            "--repository", SOURCE["repository"], "--path", SOURCE["program_path"], "--revision", str(revision)]


def ingest(folder, selected, count=21):
    return ["import", str(folder), *selected, "--listed-functions", str(count),
            "--reader-build-sha256", BUILD, "--reader-profile-sha256", PROFILE]


@pytest.fixture
def run(monkeypatch, capsys):
    def invoke(*args, status="ok"):
        monkeypatch.setattr(sys, "argv", [COMMAND[-1], *args])
        assert saved_search.main() == (1 if status == "error" else 0)
        output = capsys.readouterr()
        assert not output.err
        reply = json.loads(output.out)
        assert reply["status"] == status
        if status == "error":
            assert reply["result"] is None and reply["error"]["code"] == "SAVED_SEARCH_FAILED"
            return reply["error"]["message"]
        assert reply["error"] is None
        return reply["result"]

    return invoke


def test_reopen_without_source_and_resolve_citation(tmp_path):
    folder = tmp_path / "snapshot"
    digest = listing(folder)
    selected = selection(tmp_path, digest)
    delivery = tmp_path / "search"
    delivery.mkdir()
    files = (ROOT / "commands/saved_search.files").read_text(encoding="utf-8").splitlines()
    assert all(name.startswith(("commands/", "common/", "schemas/")) and ".." not in name for name in files)
    subprocess.run(["cp", "--parents", "--", *files, str(delivery)], cwd=ROOT, check=True, timeout=10)

    def fresh(*args):
        reply = subprocess.run([*COMMAND, *args], cwd=delivery, capture_output=True, check=True, timeout=20)
        assert not reply.stderr
        document = json.loads(reply.stdout)
        assert document["status"] == "ok"
        return document["result"]

    meta = fresh(*ingest(folder, selected))
    assert meta["source"] == dict(SOURCE, revision=4)
    assert meta["producer"] == {"id": "ghidra-reader", "version": runtime.VERSION + "+" + BUILD}
    assert meta["listed_function_count"] == 21 and meta["reader_profile_sha256"] == PROFILE
    assert meta["manifest_sha256"] == digest and meta["profile"] == snapshot.PROFILE
    original = (folder / "evidence/source.bin").read_bytes()
    folder.rename(tmp_path / "detached")
    found = fresh("query", "CAFÉ", *selected)
    assert {key: found[key] for key in meta} == meta
    hit, = found["records"]
    assert hit["record_id"] == "function-1"
    assert hit["data"]["name"] == "station_0" and hit["data"]["address"] == "00000001"
    span = hit["evidence"]
    assert span["path"] == "evidence/source.bin"
    raw = original[span["offset"]:span["offset"] + span["length"]]
    assert raw == encode(hit["data"]) and hashlib.sha256(raw).hexdigest() == span["sha256"]


def test_page_across_parts_with_duplicate_terms(tmp_path, run):
    folder = tmp_path / "snapshot"
    selected = selection(tmp_path, listing(folder, count=501))
    run(*ingest(folder, selected, count=501))
    head = run("query", "int", *selected, "--limit", "20", "--offset", "480")
    assert head["page"] == {"total": 501, "limit": 20, "offset": 480, "next_offset": 500}
    assert [r["data"]["name"] for r in head["records"]] == [f"station_{i}" for i in range(480, 500)]
    tail = run("query", "int", *selected, "--limit", "20", "--offset", "500")
    assert tail["page"]["next_offset"] is None
    assert [r["data"]["name"] for r in tail["records"]] == ["station_500"]
    assert run("query", "station", *selected, status="empty")["records"] == []
    assert run("query", "STATION_5", *selected)["page"]["total"] == 1
    for bad in (["int", "--limit", "0"], ["int", "--offset", "-1"], ["int", "--limit", "21"], ["*"]):
        run("query", *bad, *selected, status="error")


def test_refresh_retry_and_interruption_keep_previous_evidence(tmp_path, run, monkeypatch):
    store = tmp_path / "index"
    store.mkdir()
    before = tmp_path / "before"
    old = selection(store, listing(before))
    accepted = run(*ingest(before, old))
    after = tmp_path / "after"
    new = selection(store, listing(after, revision=5, note="Outdoor Café"), revision=5)
    active, = store.iterdir()
    contents = active.read_bytes()

    def interrupt(*args):
        raise OSError("simulated interruption before publication")

    with monkeypatch.context() as stage:
        stage.setattr(Path, "replace", interrupt)
        run(*ingest(after, new), status="error")
        run(*ingest(before, old), status="error")
    assert list(store.iterdir()) == [active] and active.read_bytes() == contents
    run("query", "outdoor", *new, status="error")
    assert run("query", "indoor", *old)["source"] == accepted["source"]
    current = run(*ingest(after, new))
    assert run(*ingest(after, new)) == current
    assert len(list(store.iterdir())) == 2
    assert run("query", "outdoor", *new)["source"]["revision"] == 5
    assert run("query", "indoor", *new, status="empty")["page"]["total"] == 0
    assert run("query", "indoor", *old)["source"]["revision"] == 4


def test_wrong_selection_no_fallback_and_invalid_package(tmp_path, run):
    folder = tmp_path / "snapshot"
    digest = listing(folder)
    selected = selection(tmp_path, digest)
    run(*ingest(folder, selected))
    for flag, value in (("--path", "/v2/A sensor"), ("--revision", "5"), ("--repository", "Other"),
                        ("--server", "other"), ("--manifest-sha256", "0" * 64)):
        wrong = selected.copy()
        wrong[wrong.index(flag) + 1] = value
        run(*ingest(folder, wrong), status="error")
        run("query", "indoor", *wrong, status="error")
    for flag in ("--listed-functions", "--reader-profile-sha256", "--reader-build-sha256"):
        wrong = ingest(folder, selected)
        wrong[wrong.index(flag) + 1] = "20" if flag == "--listed-functions" else "b" * 64
        run(*wrong, status="error")
    shutil.copyfile(tmp_path / f"{digest}.sqlite", tmp_path / f"{'0' * 64}.sqlite")
    run("query", "indoor", *selection(tmp_path, "0" * 64), status="error")
    (folder / "evidence/source.bin").write_bytes(b"changed")
    run(*ingest(folder, selected), status="error")
    assert run("query", "indoor", *selected)["page"]["total"] == 1


@pytest.mark.parametrize("problem", ["text", "address", "overview", "span", "evidence", "method"])
def test_valid_inventory_does_not_prove_listing_semantics(tmp_path, run, problem):
    folder = tmp_path / "snapshot"
    listing(folder)
    path = folder / "records/000001.jsonl"
    records = [json.loads(row) for row in path.read_bytes().splitlines()]
    if problem == "text":
        records[1]["text"] = "wrong search text"
    elif problem == "address":
        records[1]["record_id"] = "function-999"
    elif problem == "overview":
        records[0]["data"]["source"]["revision"] = 5
    elif problem == "span":
        records[1]["evidence"]["offset"] -= 1
    elif problem == "evidence":
        raw = folder / "evidence/source.bin"
        raw.write_bytes(raw.read_bytes().replace(b"Indoor", b"Winter"))
    else:
        records[1]["method"] = "other"
    path.write_bytes(b"".join(map(encode, records)))
    inventory = folder / "manifest.json"
    manifest = json.loads(inventory.read_bytes())
    for item in manifest["artifacts"]:
        content = (folder / item["path"]).read_bytes()
        item.update(size_bytes=len(content), sha256=hashlib.sha256(content).hexdigest())
    inventory.write_bytes(encode(manifest))
    approved = verify(folder)["manifest_sha256"]
    run(*ingest(folder, selection(tmp_path, approved)), status="error")
    assert not list(tmp_path.glob("*.sqlite"))


def test_zero_listing_has_no_searchable_records(tmp_path, run):
    folder = tmp_path / "snapshot"
    selected = selection(tmp_path, listing(folder, count=0))
    run(*ingest(folder, selected, count=0), status="error")
    assert not list(tmp_path.glob("*.sqlite"))


def test_corrupt_hit_and_store_inside_export_are_rejected(tmp_path, run):
    folder = tmp_path / "snapshot"
    digest = listing(folder)
    run(*ingest(folder, selection(folder, digest)), status="error")
    assert verify(folder, digest)["record_count"] == 22
    selected = selection(tmp_path, digest)
    run(*ingest(folder, selected))
    with closing(sqlite3.connect(tmp_path / f"{digest}.sqlite")) as db, db:
        db.execute("UPDATE functions SET raw = ? WHERE n = 1", (b"changed",))
    assert run("query", "indoor", *selected, status="error") == "damaged index evidence"
