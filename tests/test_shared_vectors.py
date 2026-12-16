"""Verify that revising one function shares bytes without sharing a publication or citation."""

import json
import shutil
import sqlite3
import sys
from contextlib import closing

import pytest

from commands import saved_job_demo, saved_vectors, vector_cli
from commands.saved_jobs import SavedJobs
from commands.saved_vectors import Collection
from commands.vector_recovery import SQLiteSharedPoints, pack, sha
from common.spt_export import InvalidExport
from common.write_export import encode
from test_saved_jobs import V4, V5, ok, query, resume
from test_saved_vectors import INDOOR, MODEL, OUTDOOR, encode_batch, generation, unexpected, verify_hit


@pytest.fixture(scope="module")
def listings(tmp_path_factory):
    root = tmp_path_factory.mktemp("revisions")
    old = generation(root, 33)
    return old, generation(root, 33, old[2], note="Outdoor", thunk=1)


@pytest.fixture
def state(tmp_path):
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    return folder


def row_counts(state):
    with closing(sqlite3.connect(state / "points.sqlite")) as db:
        vectors, memberships = db.execute(
            "SELECT (SELECT count(*) FROM vectors), (SELECT count(*) FROM memberships)").fetchone()
    with closing(sqlite3.connect(state / "state.sqlite")) as db:
        pending, = db.execute("SELECT count(*) FROM cache").fetchone()
    return vectors, memberships, pending


def test_one_edit_matches_existing_citations_and_changes_only_one_dense_row(state, listings, tmp_path):
    old, new = listings
    legacy = tmp_path / "legacy"
    legacy.mkdir(mode=0o700)
    with Collection(legacy, MODEL) as baseline, Collection(state, MODEL, shared_vectors=True) as c:
        for client in (baseline, c):
            initial = client.sync("first", *old, encode_batch)
            if client is c:
                assert initial["vector_writes"] == 33 and initial["vector_reuses"] == 0
                assert row_counts(state) == (33, 33, 0)
            else:
                assert "vector_writes" not in initial and "vector_reuses" not in initial
            client.query("first", INDOOR, expected_record_id="function-1")
            client.activate("first", expected_revision=0)
        prior = c.points.db.execute("SELECT * FROM vectors ORDER BY input").fetchall()
        # 32 different inputs have identical output vectors. Neither input
        # identity nor source membership can be inferred from the output bytes.
        assert len({row[2] for row in prior}) == 2
        baseline.sync("second", *new, encode_batch)
        assert c.inputs("second", *new, tmp_path / "requests.jsonl")["missing_inputs"] == 1
        changes = c.sync("second", *new, encode_batch)
        assert changes["vector_writes"] == changes["document_inputs"] == 1
        assert changes["vector_reuses"] == changes["cache_hits"] == 32
        assert changes["point_writes"] == changes["receipt_writes"] == 33
        assert row_counts(state) == (34, 66, 0)
        assert set(prior) <= set(c.points.db.execute("SELECT * FROM vectors"))
        assert c.active() == {"revision": 1, "job_id": "first"}
        old_hit = verify_hit(c.query(None, INDOOR, limit=1), old)
        new_hit = verify_hit(c.query("second", OUTDOOR, limit=1, expected_record_id="function-1"), new)
        assert old_hit["point_id"] != new_hit["point_id"]
        second_axis = [0, 0, 1]
        for job in ("first", "second"):
            assert c.query(job, second_axis) == baseline.query(job, second_axis)
        a, b = (c.query(job, second_axis)["records"][0] for job in ("first", "second"))
        assert a["input_sha256"] == b["input_sha256"] and a["point_id"] != b["point_id"]
        assert a["evidence"] != b["evidence"] and b["data"]["is_thunk"]
        c.activate("second", expected_revision=1)
    with Collection(state, MODEL, shared_vectors=True) as c:
        again = c.sync("second", *new, unexpected)
        assert again["point_writes"] == again["vector_writes"] == again["vector_reuses"] == 0
        assert c.activate("first", expected_revision=2, rollback=True)["revision"] == 3
        assert verify_hit(c.query(None, INDOOR, limit=1), old) == old_hit


@pytest.mark.parametrize("committed", [False, True])
def test_retry_at_payload_commit_boundary(state, listings, monkeypatch, committed):
    old, new = listings
    api = SavedJobs(state, MODEL, shared_vectors=True)
    first = ok(api.submit("first", *old, V4, expected_revision=0))
    assert first["vector_writes"] == first["vector_reuses"] == 0
    assert resume(api, first, old)["state"] == "ready"
    cold = query(api, INDOOR)
    ok(api.verify("first", cold, expected_record_id="function-1"))
    ok(api.activate("first", expected_revision=0))
    second = ok(api.submit("second", *new, V5, expected_revision=1))
    write = SQLiteSharedPoints.put

    def interrupt(points, rows):
        if committed:
            write(points, rows)
        raise TimeoutError()

    with monkeypatch.context() as patch:
        patch.setattr(SQLiteSharedPoints, "put", interrupt)
        failed = resume(api, second, new)
    assert failed["state"] == "incomplete" and failed["document_inputs"] == 1
    assert failed["point_writes"] == failed["vector_writes"] == failed["vector_reuses"] == 0
    assert row_counts(state) == ((34, 65, 1) if committed else (33, 33, 1))
    verify_hit(ok(api.search(cold, limit=1)), old)
    restarted = SavedJobs(state, MODEL, shared_vectors=True)
    done = resume(restarted, failed, new, unexpected)
    assert done["state"] == "ready" and done["document_inputs"] == 0
    assert done["receipt_repairs"] == (32 if committed else 0)
    assert done["point_writes"] == done["cache_hits"] == (1 if committed else 33)
    assert done["vector_writes"] == (0 if committed else 1)
    assert done["vector_reuses"] == (1 if committed else 32)
    assert row_counts(state) == (34, 66, 0)
    assert ok(restarted.active())["job_id"] == "first"
    verify_hit(ok(restarted.verify("second", query(api, OUTDOOR), expected_record_id="function-1")), new)


@pytest.mark.parametrize("shared", [False, True])
def test_rolled_back_receipts_stay_pending_until_retry(tmp_path, state, shared):
    source = generation(tmp_path, 3)
    api = SavedJobs(state, MODEL, shared_vectors=shared)
    first = ok(api.submit("first", *source, V4, expected_revision=0))
    with closing(sqlite3.connect(state / "state.sqlite")) as db:
        db.execute("""
            CREATE TRIGGER stop BEFORE UPDATE OF progress ON jobs
            WHEN OLD.state='pending' AND NEW.state='pending' AND NEW.progress != OLD.progress
            BEGIN SELECT RAISE(ABORT, 'stop'); END
        """)
        failed = resume(api, first, source)
        assert failed["document_inputs"] == failed["point_writes"] == 3
        if shared:
            assert failed["vector_writes"] == 3 and failed["vector_reuses"] == 0
        # Reject a second transaction containing only receipt repairs.
        retried = resume(api, failed, source, unexpected)
        assert retried["document_inputs"] == retried["point_writes"] == 0
        for report in (failed, retried):
            assert report["state"] == "incomplete" and report["pending"] == 3
            assert report["verified"] == report["receipt_writes"] == report["receipt_repairs"] == 0
        assert db.execute("SELECT count(*) FROM links").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM cache").fetchone() == (3,)
        with closing(sqlite3.connect(state / "points.sqlite")) as points:
            if shared:
                assert points.execute("SELECT count(*) FROM vectors").fetchone() == (3,)
                assert points.execute("SELECT count(*) FROM memberships").fetchone() == (3,)
            else:
                assert points.execute("SELECT count(*) FROM points").fetchone() == (3,)
        db.execute("DROP TRIGGER stop")
        done = resume(api, retried, source, unexpected)
        assert done["state"] == "ready" and done["pending"] == 0
        assert done["document_inputs"] == done["point_writes"] == 0
        assert done["receipt_writes"] == done["receipt_repairs"] == done["verified"] == 3
        assert db.execute("SELECT count(*) FROM links").fetchone() == (3,)
        assert db.execute("SELECT count(*) FROM cache").fetchone() == ((0,) if shared else (3,))


@pytest.mark.parametrize("shared", [False, True])
def test_formats_and_collection_pairs_do_not_mix(state, listings, tmp_path, shared):
    def files():
        return {p.name: p.read_bytes() for p in state.iterdir()}

    with Collection(state, MODEL, shared_vectors=shared) as c:
        c.sync("first", *listings[0], encode_batch)
    before = files()
    with Collection(state, MODEL, shared_vectors=not shared) as c:
        with pytest.raises(InvalidExport, match="storage mode"):
            c.active()
        with pytest.raises(InvalidExport, match="storage mode"):
            c.sync("second", *listings[1], unexpected)
    assert files() == before
    with pytest.raises(InvalidExport, match="local"):
        Collection(state, MODEL, shared_vectors=True, points=object())
    if shared:
        other = tmp_path / "other"
        other.mkdir(mode=0o700)
        with Collection(other, MODEL, shared_vectors=True) as c:
            c.sync("first", *listings[0], encode_batch)
        shutil.copyfile(other / "points.sqlite", state / "points.sqlite")
        before = files()
        with Collection(state, MODEL, shared_vectors=True) as c, pytest.raises(InvalidExport, match="wrong shared"):
            c.sync("second", *listings[1], unexpected)
        assert files() == before


def test_encoder_change_cannot_reuse_even_identical_float_bytes(state, listings):
    with Collection(state, MODEL, shared_vectors=True) as c:
        c.sync("first", *listings[0], encode_batch)
    with Collection(state, dict(MODEL, revision="next"), shared_vectors=True) as c:
        with pytest.raises(InvalidExport, match="profile"):
            c.status("first")
        report = c.sync("other", *listings[0], encode_batch)
        assert report["vector_reuses"] == 0 and report["vector_writes"] == report["document_inputs"] == 33
        assert row_counts(state) == (66, 66, 0)


def test_conflicting_duplicate_and_late_membership_collision_are_atomic(state, listings):
    with Collection(state, MODEL, shared_vectors=True) as c:
        c.sync("first", *listings[0], encode_batch)
        hit = c.query("first", INDOOR, limit=1)["records"][0]
        key = hit["point_id"]
        original = c.points.fetch([key])[key]
        changed = dict(original["payload"], vector_sha256=sha(pack(OUTDOOR, 3)))
        with pytest.raises(InvalidExport, match="conflicting shared vector"):
            c.points.put([dict(id="new", payload=changed, vector=OUTDOOR)])
        added = dict(changed, input_sha256="a" * 64)
        with pytest.raises(sqlite3.IntegrityError):
            c.points.put([dict(id="new", payload=added, vector=OUTDOOR), original])
        assert row_counts(state) == (33, 33, 0)
        assert c.points.fetch([key, "new"]) == {key: original}


@pytest.mark.parametrize("damage", ["reassigned", "missing", "modified"])
def test_wrong_membership_or_payload_outside_top_page_blocks_publication(state, listings, damage):
    old, new = listings
    with Collection(state, MODEL, shared_vectors=True) as c:
        c.sync("first", *old, encode_batch)
        c.sync("second", *new, encode_batch)
        c.query("second", OUTDOOR, expected_record_id="function-1")
        # Both functions have identical output bytes. The last one is a nonwinner.
        last, = c.db.execute("SELECT point FROM links WHERE job='second' AND id='function-21'").fetchone()
        other, = c.db.execute("SELECT point FROM links WHERE job='second' AND id='function-2'").fetchone()
    with closing(sqlite3.connect(state / "points.sqlite")) as db:
        db.execute("PRAGMA foreign_keys=OFF")
        with db:
            if damage == "reassigned":
                db.execute("UPDATE memberships SET input=(SELECT input FROM memberships WHERE id=?) WHERE id=?",
                           (other, last))
            elif damage == "missing":
                db.execute("DELETE FROM vectors WHERE input=(SELECT input FROM memberships WHERE id=?)", (last,))
            else:
                db.execute("UPDATE vectors SET vector=? WHERE input=(SELECT input FROM memberships WHERE id=?)",
                           (pack(INDOOR, 3), last))
    with Collection(state, MODEL, shared_vectors=True) as c:
        with pytest.raises(InvalidExport):
            c.query("second", OUTDOOR, limit=1)
        with pytest.raises(InvalidExport):
            c.activate("second", expected_revision=0)
        with pytest.raises(InvalidExport):
            c.sync("second", *new, unexpected)
        assert c.active()["revision"] == 0
        if damage == "reassigned":
            verify_hit(c.query("first", INDOOR, limit=1), old)
        else:
            with pytest.raises(InvalidExport):
                c.query("first", INDOOR, limit=1)


def test_lost_membership_needs_retained_digest_before_reuse(state, listings):
    with Collection(state, MODEL, shared_vectors=True) as c:
        c.sync("first", *listings[0], encode_batch)
        hit = c.query("first", INDOOR, limit=1)["records"][0]
        with c.points.db:
            c.points.db.execute("DELETE FROM memberships WHERE id=?", (hit["point_id"],))
        repair = c.sync("first", *listings[0], unexpected)
        assert repair["point_writes"] == repair["vector_reuses"] == 1
        assert repair["vector_writes"] == repair["document_inputs"] == 0
        with c.db:
            c.db.execute("DELETE FROM digests")
        with pytest.raises(InvalidExport, match="damaged vector cache"):
            c.sync("second", *listings[1], unexpected)
        assert row_counts(state) == (33, 33, 0)


def test_scheduled_demo_reports_per_invocation_totals(state, listings, tmp_path, monkeypatch, capsys):
    def invoke(source, selection, job, base):
        snapshot, store, receipt = source
        path = tmp_path / "import.json"
        path.write_bytes(encode(dict(status="ok", error=None, result=receipt)))
        monkeypatch.setattr(sys, "argv", [
            "saved_job_demo", str(snapshot), "--store", str(store), "--receipt", str(path),
            "--shared-vectors", "--state", str(state), "--server", selection["server"],
            "--repository", selection["repository"], "--path", selection["program_path"],
            "--revision", str(selection["revision"]), "--job", job, "--expected-revision", str(base),
        ])
        assert saved_job_demo.main() == 0
        return ok(json.loads(capsys.readouterr().out))

    first = invoke(listings[0], V4, "first", 0)
    second = invoke(listings[1], V5, "second", 1)
    repeated = invoke(listings[1], V5, "second", 1)
    assert first["stopped_after"] == second["stopped_after"] == 32
    assert first["vector_writes_this_run"] == second["point_writes_this_run"] == 33
    assert second["document_inputs_this_run"] == second["vector_writes_this_run"] == 1
    assert second["vector_reuses_this_run"] == 32
    assert repeated["hit"] == second["hit"]
    for name in ("document_inputs", "point_writes", "vector_writes", "vector_reuses"):
        assert repeated[name + "_this_run"] == 0

    profile = tmp_path / "profile.json"
    profile.write_bytes(encode(saved_job_demo.PROFILE))
    argv = ["saved_vectors", "active", "--profile", str(profile), "--state", str(state)]
    monkeypatch.setattr(sys, "argv", argv)
    assert vector_cli.main(saved_vectors.Collection) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "error"
    monkeypatch.setattr(sys, "argv", [*argv, "--shared-vectors"])
    assert vector_cli.main(saved_vectors.Collection) == 0
    assert ok(json.loads(capsys.readouterr().out)) == second["publication"]
