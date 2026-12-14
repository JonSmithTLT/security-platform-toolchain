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

from commands import saved_changes, saved_search
from commands.ghidra_reader import profile, runtime, snapshot
from common.spt_export import verify
from common.write_export import encode


ROOT = Path(__file__).resolve().parents[1]
BUILD = "a" * 64
PROFILE = profile.profile_id(profile.load(profile.DEFAULT))
SOURCE = {"server": "weather-lab", "repository": "Weather", "program_path": "/v1/A sensor"}
COMMAND = [sys.executable, "-B", "-E", "-s", "-m", "commands.saved_search"]


def listing(folder, revision=4, count=21, note="Indoor Café", *, ids=None, thunk=None):
    source = dict(SOURCE, revision=revision)
    if ids is None:
        ids = range(count)
    count = len(ids)
    program = dict(repository=source["repository"], program_path=source["program_path"],
                   revision=revision, listed_function_count=count, function_count=count + 1,
                   import_count=1, read_only=True)
    spool = io.BytesIO()
    for i in ids:
        spool.write(encode(dict(name=f"station_{i}", address=f"{i+1:08x}", is_thunk=i == thunk,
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


def previous(receipt):
    return ["--previous-revision", str(receipt["source"]["revision"]),
            "--previous-manifest-sha256", receipt["manifest_sha256"]]


def refresh(folder, selected, receipt, count=21):
    return ["refresh", *ingest(folder, selected, count)[1:], *previous(receipt),
            "--previous-index-sha256", receipt["index_sha256"]]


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
    replies = []

    def fresh(*args):
        reply = subprocess.run([*COMMAND, *args], cwd=delivery, capture_output=True, check=True, timeout=20)
        assert not reply.stderr
        replies.append(reply.stdout)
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
    # Exercise the delivered modules in fresh processes without the prior export.
    baseline = {**meta, "index_sha256": profile.digest(tmp_path / f"{digest}.sqlite")}
    new = selection(tmp_path, listing(folder, revision=5, note="Outdoor Café"), revision=5)
    args = refresh(folder, new, baseline)
    updated = fresh(*args)
    assert fresh(*args) == updated
    assert replies[-1] == replies[-2]
    folder.rename(tmp_path / "detached-again")
    result = fresh("changes", *new, *previous(baseline), "--inputs-only")
    assert result["refresh"] == updated["refresh"]
    record, = result["records"]
    assert record["input_text"].endswith("Outdoor Café") and record["previous"]["evidence"] == span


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


def test_refresh_updates_citations_and_only_tokenizes_changed_text(tmp_path, run):
    a, b = tmp_path / "first", tmp_path / "second"
    old = selection(tmp_path, listing(a, count=4))
    first = run(*ingest(a, old, 4), "--with-index-sha256")
    assert first["index_sha256"] == profile.digest(tmp_path / f"{first['manifest_sha256']}.sqlite")
    new = selection(tmp_path, listing(b, 5, note="Outside in winter", ids=[0, 2, 3, 4], thunk=3), 5)
    args = refresh(b, new, first, 4)
    with patch.object(saved_search, "terms", wraps=saved_search.terms) as tokens:
        second = run(*args)
        assert tokens.call_count == 2
    report = second["refresh"]
    assert report["previous"] == first
    assert report["counts"] == {"added": 1, "changed": 2, "unchanged": 1, "removed": 1, "inputs": 2}
    assert report["rendering"] == "ghidra.listed-functions.text.v1"
    assert second["index_sha256"] == profile.digest(tmp_path / f"{second['manifest_sha256']}.sqlite")
    page = ["changes", *new, *previous(first)]
    result = run(*page)
    assert result["source"]["revision"] == 5 and result["refresh"] == report
    rows = result["records"]
    assert [(r["record_id"], r["change"]) for r in rows] == [
        ("function-1", "changed"), ("function-3", "unchanged"), ("function-4", "changed"),
        ("function-5", "added"), ("function-2", "removed"),
    ]
    for row in rows:
        for key, root in [("previous", a), ("current", b)]:
            ref = row[key]
            if ref is None:
                assert (key, row["change"]) in {("previous", "added"), ("current", "removed")}
                continue
            span = ref["evidence"]
            raw = (root / span["path"]).read_bytes()[span["offset"]:][:span["length"]]
            assert hashlib.sha256(raw).hexdigest() == span["sha256"]
            data = json.loads(raw)
            assert row["record_id"] == f"function-{int(data['address'], 16):x}"
            text = data["address"] + " " + data["name"] + "\n" + data["signature"]
            if data["plate_comment"]:
                text += "\n" + data["plate_comment"]
            assert hashlib.sha256(text.encode()).hexdigest() == ref["input_sha256"]
            if key == "current" and row["input_text"] is not None:
                assert row["input_text"] == text
    # The retained function changed position and offset. A flag changed on the next row.
    assert rows[1]["previous"]["evidence"]["offset"] != rows[1]["current"]["evidence"]["offset"]
    assert rows[2]["previous"]["evidence"]["sha256"] != rows[2]["current"]["evidence"]["sha256"]
    for row in rows[1:3]:
        assert row["input_text"] is None and row["previous"]["input_sha256"] == row["current"]["input_sha256"]
    assert rows[-1]["input_text"] is None
    for offset, index in [(0, 0), (1, 3)]:
        chunk = run(*page, "--inputs-only", "--limit", "1", "--offset", str(offset))
        assert chunk["records"] == [rows[index]] and rows[index]["input_text"]
        assert chunk["page"] == {"total": 2, "limit": 1, "offset": offset, "next_offset": 1 if not offset else None}
    assert run("query", "station_2", *new)["records"][0]["evidence"] == rows[1]["current"]["evidence"]
    assert run("query", "outside", *new)["page"]["total"] == 1
    for term in ("station_1", "indoor"):
        run("query", term, *new, status="empty")
        assert run("query", term, *old)["page"]["total"] == 1


def test_refresh_reuses_postings_without_per_function_scans(tmp_path, run, monkeypatch):
    first, second = tmp_path / "first", tmp_path / "second"
    old = selection(tmp_path, listing(first, count=501))
    before = run(*ingest(first, old, 501), "--with-index-sha256")
    new = selection(tmp_path, listing(second, 5, count=501, note="Outside in winter"), 5)

    # Count SQLite work instead of timing a shared runner. In this fixture
    # rescanning the prior postings for every row takes millions of steps.
    finish = saved_changes.Refresh.finish
    ticks = 0

    def progress():
        nonlocal ticks
        ticks += 1
        return 0

    def measured(refresh):
        refresh.db.set_progress_handler(progress, 1000)
        try:
            return finish(refresh)
        finally:
            refresh.db.set_progress_handler(None, 0)

    monkeypatch.setattr(saved_changes.Refresh, "finish", measured)
    after = run(*refresh(second, new, before, 501))
    assert after["refresh"]["counts"]["inputs"] == 1
    assert 0 < ticks < 1000, f"unexpected refresh work in thousands of SQLite steps: {ticks}"
    assert run("query", "int", *new)["page"]["total"] == 501
    assert run("query", "station_500", *new)["records"][0]["record_id"] == "function-1f5"
    assert run("query", "outside", *new)["page"]["total"] == 1
    run("query", "indoor", *new, status="empty")


def test_refresh_retry_and_no_new_inputs_across_parts(tmp_path, run):
    store = tmp_path / "store"
    store.mkdir()
    a, b, c = tmp_path / "first", tmp_path / "second", tmp_path / "third"
    old = selection(store, listing(a, 9, count=501), 9)
    first = run(*ingest(a, old, 501), "--with-index-sha256")
    new = selection(store, listing(b, 10, count=501), 10)
    args = refresh(b, new, first, 501)
    with patch.object(Path, "replace", side_effect=OSError("interrupted")):
        run(*args, status="error")
    assert len(list(store.iterdir())) == 1
    assert run("query", "indoor", *old)["page"]["total"] == 1
    run("query", "indoor", *new, status="error")
    with patch.object(saved_search, "terms", side_effect=AssertionError("unexpected tokenization")):
        second = run(*args)
    assert second["refresh"]["counts"]["unchanged"] == 501
    assert second["refresh"]["counts"]["inputs"] == 0
    with patch.object(saved_search, "populate", side_effect=AssertionError("rebuilt on retry")):
        assert run(*args) == second
    page = ["changes", *new, *previous(first)]
    assert run(*page, "--inputs-only", status="empty")["page"]["total"] == 0
    assert run(*page, "--offset", "480", "--limit", "20")["page"]["next_offset"] == 500
    tail = run(*page, "--offset", "500")
    assert tail["page"]["next_offset"] is None and tail["records"][0]["record_id"] == "function-1f5"
    for invalid in [["--offset", "-1"], ["--limit", "0"], ["--limit", "21"]]:
        run(*page, *invalid, status="error")
    # A refreshed generation can itself provide the pinned baseline.
    latest = selection(store, listing(c, 11, count=2), 11)
    third = run(*refresh(c, latest, second, 2))
    assert third["refresh"]["counts"]["removed"] == 499
    assert run("query", "int", *latest)["page"]["total"] == 2
    run(*refresh(c, latest, first, 2), status="error")
    run("changes", *latest, *previous(first), status="error")
    run(*ingest(c, latest, 2), status="error")
    assert run("changes", *latest, *previous(second))["refresh"] == third["refresh"]


@pytest.mark.parametrize("mismatch", ["repository", "path", "server", "build", "profile"])
def test_refresh_keeps_unrelated_baselines_separate(tmp_path, run, monkeypatch, mismatch):
    a, b = tmp_path / "first", tmp_path / "second"
    with monkeypatch.context() as old:
        if mismatch == "build":
            old.setattr(sys.modules[__name__], "BUILD", "b" * 64)
        elif mismatch == "profile":
            old.setattr(sys.modules[__name__], "PROFILE", "c" * 64)
            old.setattr(profile, "profile_id", lambda _: PROFILE)
        else:
            key = "program_path" if mismatch == "path" else mismatch
            old.setitem(SOURCE, key, "/v2/sensor" if mismatch == "path" else "different")
        first = run(*ingest(a, selection(tmp_path, listing(a))), "--with-index-sha256")
    new = selection(tmp_path, listing(b, 5), 5)
    run(*refresh(b, new, first), status="error")
    assert len(list(tmp_path.glob("*.sqlite"))) == 1


def test_refresh_rejects_incorrect_pins_and_corruption(tmp_path, run):
    a, b = tmp_path / "first", tmp_path / "second"
    old = selection(tmp_path, listing(a))
    first = run(*ingest(a, old), "--with-index-sha256")
    new = selection(tmp_path, listing(b, 5), 5)
    args = refresh(b, new, first)
    for flag, value in (("--previous-revision", "3"), ("--previous-revision", "5"),
                        ("--previous-revision", "6"), ("--previous-manifest-sha256", "f" * 64),
                        ("--previous-index-sha256", "d" * 64), ("--listed-functions", "19")):
        wrong = args.copy()
        wrong[wrong.index(flag) + 1] = value
        run(*wrong, status="error")
    assert len(list(tmp_path.glob("*.sqlite"))) == 1
    second = run(*args)
    with closing(sqlite3.connect(tmp_path / f"{second['manifest_sha256']}.sqlite")) as db, db:
        db.execute("DELETE FROM terms WHERE n=2")
    assert run(*args, status="error") == "damaged refresh"
    with closing(sqlite3.connect(tmp_path / f"{first['manifest_sha256']}.sqlite")) as db, db:
        db.execute("DELETE FROM terms WHERE n=3")
    assert run(*args, status="error") == "wrong previous index digest"
