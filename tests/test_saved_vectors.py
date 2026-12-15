"""An export and its matching keyword index must agree before any calls to an encoder."""

import hashlib
import json
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands import saved_search
from commands.saved_vectors import Collection
from commands.vector_recovery import SQLitePoints
from common.spt_export import InvalidExport
from common.write_export import encode
from test_saved_search import BUILD, PROFILE, SOURCE, listing


ROOT = Path(__file__).resolve().parents[1]
MODEL = dict(scope="weather", destination="local", model="fixture", revision="one",
             normalization="none", preprocessing="plain", context="none", dimensions=3,
             max_input_bytes=4096)
INDOOR, OUTDOOR = [1, 0, 0], [0, 1, 0]


def vector(text):
    if "Indoor" in text:
        return INDOOR
    if "Outdoor" in text:
        return OUTDOOR
    return [0, 0, 1.1]


def encode_batch(texts):
    assert 1 <= len(texts) <= 32
    return [{"index": i, "embedding": vector(texts[i])} for i in reversed(range(len(texts)))]


def unexpected(*args):
    pytest.fail("unexpected call")


def generation(root, count, prior=None, **options):
    revision = 4 if prior is None else 5
    path = root / str(revision)
    store = root / "store"
    store.mkdir(exist_ok=True)
    digest = listing(path, revision, count, **options)
    args = SimpleNamespace(directory=path, store=store, manifest_sha256=digest, revision=revision,
                           path=SOURCE["program_path"], server=SOURCE["server"], repository=SOURCE["repository"],
                           action="refresh" if prior else "import", with_index_sha256=True,
                           reader_build_sha256=BUILD, reader_profile_sha256=PROFILE, listed_functions=count)
    if prior:
        args.previous_revision = 4
        args.previous_manifest_sha256 = prior["manifest_sha256"]
        args.previous_index_sha256 = prior["index_sha256"]
    receipt = saved_search.publish(args, saved_search.selection(args), store / f"{digest}.sqlite")
    return path, store, receipt


@pytest.fixture(scope="module")
def unchanged(tmp_path_factory):
    root = tmp_path_factory.mktemp("listing")
    base = generation(root, 40)
    return base, generation(root, 40, base[2], thunk=1)


@pytest.fixture
def state(tmp_path):
    path = tmp_path / "state"
    path.mkdir(mode=0o700)
    return path


def verify_hit(result, source):
    snapshot, _, receipt = source
    hit, = result["records"]
    assert result["source"] == receipt["source"]
    assert result["manifest_sha256"] == receipt["manifest_sha256"]
    assert result["index_sha256"] == receipt["index_sha256"]
    assert result["query_vectors"] == 1 and result["document_inputs"] == 0
    span = hit["evidence"]
    evidence = (snapshot / span["path"]).read_bytes()
    raw = evidence[span["offset"]:span["offset"] + span["length"]]
    assert result["source_sha256"] == hashlib.sha256(evidence).hexdigest()
    assert hit["data"] == json.loads(raw)
    assert span["sha256"] == hashlib.sha256(raw).hexdigest()
    return hit


def test_fresh_collection_and_restart(unchanged, state):
    empty = {"revision": 0, "job_id": None}
    with Collection(state, MODEL) as c:
        assert c.active() == empty
        assert not list(state.iterdir())
        assert c.sync("first", *unchanged[0], encode_batch)["base_revision"] == 0
    with Collection(state, MODEL) as c:
        assert c.active() == empty
        c.query("first", INDOOR, expected_record_id="function-1")
        c.activate("first", expected_revision=0)
    with Collection(state, MODEL) as c:
        assert c.active() == {"revision": 1, "job_id": "first"}
        assert c.sync("next", *unchanged[1], unexpected)["base_revision"] == 1


def test_lookup_cost_is_per_batch_and_late_conflicts_still_fail(unchanged, state):
    old, new = unchanged
    counts = {"digests": 0, "links": 0, "cache": 0}

    def count_reads(statement):
        sql = statement.lower()
        for table in counts:
            if sql.startswith("select") and f"from {table} " in sql:
                counts[table] += 1

    with Collection(state, MODEL) as c:
        c.sync("first", *old, encode_batch)
        c.db.set_trace_callback(count_reads)
        # These 40 unchanged inputs span a full batch and a short final one.
        assert c.sync("next", *new, unexpected)["cache_hits"] == 40
        assert counts == {"digests": 2, "links": 2, "cache": 2}
        c.query("next", INDOOR, limit=1)
        assert counts == {"digests": 4, "links": 4, "cache": 2}
        with c.db:
            c.db.execute("UPDATE links SET point='wrong' WHERE job='next' AND id='function-28'")
        with pytest.raises(InvalidExport, match="conflicting vector link"):
            c.query("next", INDOOR, limit=1)
        # The same stable record ID in another job retains its own generation.
        verify_hit(c.query("first", INDOOR, limit=1), old)


@pytest.mark.parametrize("filename,damage", [
    ("state.sqlite", "missing"), ("state.sqlite", "empty"), ("state.sqlite", "uninitialized"),
    ("state.sqlite", "unbound"), ("state.sqlite", "missing publications"),
    ("points.sqlite", "missing"), ("points.sqlite", "empty"), ("points.sqlite", "uninitialized"),
])
def test_partial_restore_cannot_reset_collection(unchanged, state, tmp_path, filename, damage):
    with Collection(state, MODEL) as c:
        c.sync("first", *unchanged[0], encode_batch)
        c.query("first", INDOOR, expected_record_id="function-1")
        c.activate("first", expected_revision=0)

    path = state / filename
    if damage == "missing":
        path.unlink()
    elif damage == "empty":
        path.write_bytes(b"")
    elif damage == "uninitialized":
        path.unlink()
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE unrelated (value TEXT)")
    else:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("DELETE FROM binding" if damage == "unbound" else "DROP TABLE publications")

    before = {file.name: file.read_bytes() for file in state.iterdir()}
    out = tmp_path / "requests.jsonl"
    with Collection(state, MODEL) as c:
        with pytest.raises(InvalidExport, match="collection"):
            c.active()
        with pytest.raises(InvalidExport, match="collection"):
            c.sync("next", *unchanged[1], unexpected)
        with pytest.raises(InvalidExport, match="collection"):
            c.inputs("next", *unchanged[1], out)
    assert not out.exists()
    assert {file.name: file.read_bytes() for file in state.iterdir()} == before


def test_orphan_journal_is_not_a_fresh_collection(unchanged, state):
    journal = state / "points.sqlite-journal"
    journal.touch()
    with Collection(state, MODEL) as c:
        with pytest.raises(InvalidExport, match="incomplete collection"):
            c.active()
        with pytest.raises(InvalidExport, match="incomplete collection"):
            c.sync("first", *unchanged[0], unexpected)
    assert list(state.iterdir()) == [journal]


def test_incremental_refresh_and_citations_across_parts(tmp_path, state):
    old = generation(tmp_path, 501)
    new = generation(tmp_path, 501, old[2], note="Outdoor temperatures", thunk=2, ids=[0, *range(2, 502)])
    with Collection(state, MODEL) as c:
        first = c.sync("first", *old, encode_batch)
        assert first["document_inputs"] == first["point_writes"] == first["verified"] == 501
        c.query("first", INDOOR, expected_record_id="function-1")
        c.activate("first", expected_revision=0)
        # One edited annotation and one new function. A flag change reuses text.
        delta = c.sync("next", *new, encode_batch)
        assert delta["document_inputs"] == 2 and delta["cache_hits"] == 499
        assert delta["point_writes"] == delta["receipt_writes"] == delta["verified"] == 501
        assert delta["pending"] == 0
        a = verify_hit(c.query(None, INDOOR, limit=1), old)
        b = verify_hit(c.query("next", OUTDOOR, expected_record_id="function-1", limit=1), new)
        assert a["record_id"] == b["record_id"] and a["point_id"] != b["point_id"]
        assert a["input_sha256"] != b["input_sha256"]
        assert c.active() == {"revision": 1, "job_id": "first"}
        assert c.activate("next", expected_revision=1) == {"revision": 2, "job_id": "next"}
        old_hits = {h["record_id"]: h for h in c.query("first", [0, 0, 1], limit=10)["records"]}
        new_hits = {h["record_id"]: h for h in c.query(None, [0, 0, 1], limit=10)["records"]}
        assert "function-2" in old_hits and "function-2" not in new_hits
        for record in ["function-3", "function-4"]:
            before, after = old_hits[record], new_hits[record]
            assert before["vector_sha256"] == after["vector_sha256"]
            assert before["input_sha256"] == after["input_sha256"]
            assert before["evidence"]["offset"] != after["evidence"]["offset"]
            assert before["data"]["is_thunk"] is False
            assert after["data"]["is_thunk"] == (record == "function-3")
    with Collection(state, MODEL) as c:
        assert c.active()["job_id"] == "next"
        again = c.sync("next", *new, unexpected)
        assert again["attempt"] == 2 and again["verified"] == 501
        assert again["document_inputs"] == again["point_writes"] == again["receipt_writes"] == 0


def test_process_exit_after_last_point_preserves_active_job(tmp_path, state):
    old = generation(tmp_path, 33)
    new = generation(tmp_path, 33, old[2], note="Outdoor")
    with Collection(state, MODEL) as c:
        c.sync("first", *old, encode_batch)
        c.query("first", INDOOR, expected_record_id="function-1")
        c.activate("first", expected_revision=0)

    # Bypass Python cleanup after the last point commit in another process.
    script = """
import json, os, sys
from pathlib import Path
from commands.saved_vectors import Collection
from commands.vector_recovery import SQLitePoints
from test_saved_vectors import MODEL, encode_batch

write = SQLitePoints.put
def stop(self, points):
    write(self, points)
    if len(points) == 1:
        os._exit(86)
SQLitePoints.put = stop
with Collection(Path(sys.argv[1]), MODEL) as c:
    c.sync("next", Path(sys.argv[2]), Path(sys.argv[3]), json.load(sys.stdin), encode_batch)
"""
    proc = subprocess.run([sys.executable, "-B", "-E", "-s", "-c",
                           "import sys; sys.path.insert(0, 'tests')\n" + script, state, new[0], new[1]],
                          input=encode(new[2]), cwd=ROOT, timeout=20)
    assert proc.returncode == 86
    with Collection(state, MODEL) as c:
        assert c.status("next")["pending"] == 1
        verify_hit(c.query(None, INDOOR, limit=1), old)
        with pytest.raises(InvalidExport):
            c.activate("next", expected_revision=1)
        replay = c.sync("next", *new, unexpected)
        assert replay["attempt"] == 2 and replay["pending"] == 0
        assert replay["point_writes"] == replay["document_inputs"] == 0
        assert replay["receipt_repairs"] == replay["receipt_writes"] == 1
        verify_hit(c.query("next", OUTDOOR, limit=1, expected_record_id="function-1"), new)
        c.activate("next", expected_revision=1)
        verify_hit(c.query(None, OUTDOOR, limit=1), new)
        assert c.activate("first", expected_revision=2, rollback=True) == {"revision": 3, "job_id": "first"}


def test_repair_an_unchanged_input_even_with_empty_delta(unchanged, state, tmp_path):
    old, new = unchanged
    assert new[2]["refresh"]["counts"]["inputs"] == 0
    with Collection(state, MODEL) as c:
        c.sync("first", *old, encode_batch)
        assert c.sync("second", *new, unexpected)["cache_hits"] == 40
        row = c.query("second", INDOOR, limit=1)["records"][0]
    with closing(sqlite3.connect(state / "state.sqlite")) as db, db:
        db.execute("DELETE FROM links WHERE point=?", (row["point_id"],))
    with Collection(state, MODEL) as c:
        resumed = c.sync("second", *new, unexpected)
        assert resumed["point_writes"] == 0 and resumed["receipt_repairs"] == 1
    for eviction in (False, True):
        with closing(sqlite3.connect(state / "points.sqlite")) as db, db:
            db.execute("DELETE FROM points WHERE id=?", (row["point_id"],))
        if eviction:
            with closing(sqlite3.connect(state / "state.sqlite")) as db, db:
                db.execute("DELETE FROM cache")
        with Collection(state, MODEL) as c:
            out = tmp_path / f"missing-{eviction}.jsonl"
            assert c.inputs("second", *new, out)["missing_inputs"] == int(eviction)
            if eviction:
                assert json.loads(out.read_bytes())["input_sha256"] == row["input_sha256"]
                with pytest.raises(InvalidExport, match="encoder changed"):
                    c.sync("second", *new, lambda texts: [{"index": 0, "embedding": OUTDOOR}])
            repaired = c.sync("second", *new, encode_batch if eviction else unexpected)
            assert repaired["point_writes"] == repaired["receipt_writes"] == 1
            assert repaired["document_inputs"] == int(eviction)
            assert repaired["cache_hits"] == int(not eviction)
            assert verify_hit(c.query("second", INDOOR, limit=1), new) == row


def test_activation_checks_and_stale_retries(unchanged, state):
    old, new = unchanged
    with Collection(state, MODEL) as c:
        c.sync("first", *old, encode_batch)
        c.sync("late", *new, unexpected)
        c.query("late", INDOOR, expected_record_id="function-1")
        with pytest.raises(InvalidExport, match="unexpected first hit"):
            c.query("first", INDOOR, expected_record_id="function-2")
        with pytest.raises(InvalidExport, match="verify a known hit"):
            c.activate("first", expected_revision=0)
        c.query("first", INDOOR, expected_record_id="function-1")
        c.activate("first", expected_revision=0)
        assert c.activate("first", expected_revision=0) == c.active()
        with pytest.raises(InvalidExport, match="stale candidate"):
            c.activate("late", expected_revision=1)
        with pytest.raises(InvalidExport, match="previous publication"):
            c.activate("late", expected_revision=1, rollback=True)
        with pytest.raises(InvalidExport, match="another request"):
            c.sync("first", *new, unexpected)
        assert c.active()["job_id"] == "first"
    with Collection(state, {**MODEL, "revision": "two"}) as c:
        with pytest.raises(InvalidExport, match="profile"):
            c.query("first", INDOOR)
        assert c.sync("fresh", *new, encode_batch)["document_inputs"] == 40
    for name in ("scope", "destination"):
        with Collection(state, {**MODEL, name: "other"}) as c, pytest.raises(InvalidExport, match="scope"):
            c.sync("other", *old, unexpected)


def test_reject_selection_or_last_row_before_encoding(unchanged, state, tmp_path):
    snapshot, store, receipt = unchanged[0]
    with Collection(state, MODEL) as c:
        for field, value in (("reader_profile_sha256", "f" * 64), ("listed_function_count", 39),
                             ("index_sha256", "e" * 64), ("manifest_sha256", "c" * 64),
                             ("source", dict(receipt["source"], revision=5))):
            with pytest.raises(InvalidExport):
                c.sync("wrong", snapshot, store, {**receipt, field: value}, unexpected)
    with Collection(state, {**MODEL, "max_input_bytes": 2}) as c:
        with pytest.raises(InvalidExport, match="profile limit"):
            c.sync("long", snapshot, store, receipt, unexpected)
    copy = shutil.copytree(store, tmp_path / "copy")
    database = copy / (receipt["manifest_sha256"] + ".sqlite")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE functions SET start=start+1 WHERE n=40")
    modified = {**receipt, "index_sha256": hashlib.sha256(database.read_bytes()).hexdigest()}
    with Collection(state, MODEL) as c, pytest.raises(InvalidExport, match="listing and export disagree"):
        c.sync("bad", snapshot, copy, modified, unexpected)


def test_unknown_lookup_wrong_point_and_busy_writer(unchanged, state, tmp_path, monkeypatch):
    old, new = unchanged
    with closing(SQLitePoints(tmp_path / "independent.sqlite")) as points:
        with Collection(state, MODEL, points=points) as c:
            def competing_encoder(texts):
                with Collection(state, MODEL, points=points) as other, pytest.raises(InvalidExport, match="writer"):
                    other.sync("race", *old, unexpected)
                return encode_batch(texts)
            c.sync("old", *old, competing_encoder)
            c.query("old", INDOOR, expected_record_id="function-1")
            c.activate("old", expected_revision=0)

            def uncertain(ids):
                raise TimeoutError()

            with monkeypatch.context() as patch:
                patch.setattr(points, "fetch", uncertain)
                patch.setattr(points, "put", unexpected)
                with pytest.raises(TimeoutError):
                    c.sync("new", *new, unexpected)
                assert c.status("new")["state"] == "incomplete"
            c.sync("new", *new, unexpected)
            row = c.query("new", INDOOR, expected_record_id="function-1")["records"][0]
            with points.db:
                points.db.execute("UPDATE points SET vector=? WHERE id=?", (b"\0\0\x80?" * 3, row["point_id"]))
            with pytest.raises(InvalidExport, match="digest"):
                c.activate("new", expected_revision=1)
            with points.db:
                points.db.execute("UPDATE points SET payload=? WHERE id=?", (b"{}", row["point_id"]))
            with pytest.raises(InvalidExport, match="identity"):
                c.sync("new", *new, unexpected)
            assert c.active() == {"revision": 1, "job_id": "old"}
            verify_hit(c.query(None, INDOOR, limit=1), old)
        assert not (state / "points.sqlite").exists()
        with Collection(state, MODEL, points=points) as c:
            assert c.active() == {"revision": 1, "job_id": "old"}


def test_incomplete_encoder_and_missing_readback_cannot_publish(unchanged, tmp_path, state, monkeypatch):
    with closing(SQLitePoints(tmp_path / "empty.sqlite")) as points, Collection(state, MODEL, points=points) as c:
        with pytest.raises(InvalidExport, match="incomplete encoder response"):
            c.sync("missing", *unchanged[0], lambda texts: encode_batch(texts)[:-1])
        assert points.db.execute("SELECT count(*) FROM points").fetchone() == (0,)
        monkeypatch.setattr(points, "put", lambda rows: None)
        with pytest.raises(InvalidExport, match="missing on readback"):
            c.sync("missing", *unchanged[0], encode_batch)
        result = c.status("missing")
        assert result["verified"] == result["receipt_writes"] == 0 and result["attempt"] == 2
        assert c.active() == {"revision": 0, "job_id": None}


def test_transferred_cli_with_no_live_encoder(unchanged, tmp_path, state):
    delivery = tmp_path / "delivery"
    for manifest in ("saved_search.files", "saved_vectors.files"):
        for path in (ROOT / "commands" / manifest).read_text(encoding="utf-8").splitlines():
            assert path.startswith(("commands/", "common/", "schemas/")) and ".." not in path
            (delivery / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, delivery / path)
    snapshot, store, result = unchanged[0]
    profile = tmp_path / "profile.json"
    profile.write_bytes(encode(MODEL))
    receipt = tmp_path / "approved.json"
    receipt.write_bytes(encode(dict(result=result, error=None, status="ok")))

    def fresh(action, *args, success=True):
        proc = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "commands.saved_vectors",
                               action, "--state", state, "--profile", profile, *args],
                              cwd=delivery, capture_output=True, timeout=20)
        assert proc.returncode == (0 if success else 1), proc.stderr
        assert proc.stderr == b""
        obj = json.loads(proc.stdout)
        if success:
            assert obj["status"] == "ok" and obj["error"] is None, obj
            return obj["result"]
        assert obj["status"] == "error" and obj["result"] is None
        assert obj["error"]["code"] == "SAVED_VECTORS_FAILED"
        return obj["error"]["message"]

    job = ["--job", "initial"]
    args = [snapshot, "--store", store, "--receipt", receipt, *job]
    inputs = tmp_path / "requests.jsonl"
    summary = fresh("inputs", *args, "--out", inputs)
    assert summary["missing_inputs"] == 40 and inputs.stat().st_mode & 0o077 == 0
    assert fresh("inputs", *args, "--out", inputs, success=False) == "select a new output file"
    assert fresh("sync", *args, success=False) == "missing vectors, export inputs first"
    entries = [json.loads(raw) for raw in inputs.read_bytes().splitlines()]
    vectors = tmp_path / "responses.jsonl"
    encoded = [encode({"profile_sha256": row["profile_sha256"], "input_sha256": row["input_sha256"],
                       "embedding": vector(row["text"])}) for row in reversed(entries)]
    vectors.write_bytes(b"".join(encoded + encoded[:1]))
    assert "duplicate" in fresh("sync", *args, "--vectors", vectors, success=False)
    vectors.write_bytes(b"".join(encoded))
    assert fresh("sync", *args, "--vectors", vectors)["verified"] == 40
    assert fresh("status", *job)["state"] == "ready"
    query = tmp_path / "query.json"
    query.write_bytes(encode({"profile_sha256": summary["profile_sha256"], "embedding": INDOOR}))
    search = ["--vector", query, "--limit", "1"]
    verify_hit(fresh("query", *job, *search, "--expect", "function-1"), unchanged[0])
    pointer = fresh("activate", *job, "--expected-revision", "0")
    assert fresh("active") == pointer
    verify_hit(fresh("query", *search), unchanged[0])
    query.write_bytes(encode({"profile_sha256": "0" * 64, "embedding": INDOOR}))
    assert fresh("query", *search, success=False) == "wrong query profile"
