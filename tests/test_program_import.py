"""One authorized saved program, from an unindexed export to a cited local publication."""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from commands import saved_search
from commands.program_import import ProgramImport
from test_saved_jobs import EMPTY, V4, V5, error, ok, query
from test_saved_search import BUILD, PROFILE, SOURCE, listing
from test_saved_vectors import INDOOR, MODEL, OUTDOOR, encode_batch, unexpected


ROOT = Path(__file__).resolve().parents[1]
INDOOR_ROW = dict(name="station_0", address="00000001", is_thunk=False, is_external=False,
                  signature="int station_0(int sample)", plate_comment="Indoor Café")
OUTDOOR_ROW = dict(INDOOR_ROW, plate_comment="Outdoor")


@pytest.fixture
def api(tmp_path):
    for name in ("state", "store"):
        (tmp_path / name).mkdir(mode=0o700)
    return ProgramImport(tmp_path / "state", tmp_path / "store", MODEL)


def approval(snapshot, revision=4, *, note="Indoor Café", count=35):
    digest = listing(snapshot, revision, count=count, note=note)
    return dict(manifest_sha256=digest, listed_functions=count, reader_build_sha256=BUILD,
                reader_profile_sha256=PROFILE, expected_revision=revision - 4)


def dispatch(api, snapshot, receipt, observed, embed=encode_batch):
    return ok(api.jobs.resume(observed["job_id"], snapshot, api.store, receipt, embed,
                              expected_attempt=observed["attempt"], expected_state=observed["state"]))


def test_selection_before_staging_and_conflict_before_dispatch(api, tmp_path, monkeypatch):
    snapshot = tmp_path / "export"
    pins = approval(snapshot)
    for change in (dict(revision=5), dict(server="another"), dict(repository="Other"),
                   dict(program_path="/v1/B sensor"), dict(extra=True)):
        error(api.prepare("run", snapshot, {**V4, **change}, **pins))
    for change in (dict(reader_build_sha256="0" * 64), dict(reader_profile_sha256="0" * 64),
                   dict(manifest_sha256="0" * 64), dict(listed_functions=34), dict(listed_functions=True)):
        error(api.prepare("run", snapshot, V4, **{**pins, **change}))
    error(api.prepare("run", snapshot, V4, **dict(pins, expected_revision=1)), "JOB_CONFLICT")
    assert not list(api.store.iterdir()) and not list(api.state.iterdir())

    first = ok(api.prepare("run", snapshot, V4, **pins))
    with patch.object(saved_search, "publish", unexpected):
        assert ok(api.prepare("run", snapshot, V4, **pins)) == first
    error(api.prepare("run", snapshot, V4, **dict(pins, expected_revision=1)), "JOB_CONFLICT")
    error(api.prepare("run", snapshot, V4, **dict(pins, manifest_sha256="0" * 64)), "JOB_CONFLICT")
    error(api.prepare("run", snapshot, V4, **dict(pins, reader_profile_sha256="0" * 64)), "JOB_CONFLICT")

    # Even a valid export for a different program cannot claim this still-unpublished collection.
    other = tmp_path / "other"
    monkeypatch.setitem(SOURCE, "server", "other-lab")
    error(api.prepare("foreign", other, {**SOURCE, "revision": 4}, **approval(other)))
    assert len(list(api.store.iterdir())) == 1
    assert ok(api.jobs.status("run")) == first["job"]
    assert ok(api.jobs.active()) == EMPTY


def test_restart_after_index_before_submission_and_retained_damage(api, tmp_path):
    snapshot = tmp_path / "export"
    pins = approval(snapshot)
    path = api.store / (pins["manifest_sha256"] + ".sqlite")
    with patch.object(api.jobs, "submit", return_value={"status": "error", "error": {"code": "WRITER_BUSY"}}):
        error(api.prepare("run", snapshot, V4, **pins), "WRITER_BUSY")
    inode = path.stat().st_ino
    api = ProgramImport(api.state, api.store, MODEL)
    staged = ok(api.prepare("run", snapshot, V4, **pins))
    assert path.stat().st_ino == inode and staged["job"]["state"] == "prepared"
    path.write_bytes(b"other file")
    error(api.prepare("run", snapshot, V4, **pins), "INDEX_CONFLICT")
    error(api.prepare("new", snapshot, V4, **pins), "INDEX_CONFLICT")
    assert path.read_bytes() == b"other file"
    assert ok(api.jobs.active()) == EMPTY


def test_single_record_passes_and_tied_refresh_preserves_publication(api, tmp_path):
    old, new = tmp_path / "single", tmp_path / "tied"
    first = ok(api.prepare("single", old, V4, **approval(old, count=1)))
    receipt = first["receipt"]
    dispatch(api, old, receipt, first["job"])
    before = ("single", old, receipt, query(api.jobs, INDOOR))
    active = ok(api.publish(*before, expected_record=INDOOR_ROW, expected_revision=0))
    previous = ok(api.search(*before))

    second = ok(api.prepare("tied", new, V5, previous=receipt, **approval(new, 5, note="Outdoor", count=2)))

    def identical(texts):
        return [dict(index=i, embedding=OUTDOOR) for i in range(len(texts))]

    ready = dispatch(api, new, second["receipt"], second["job"], identical)
    assert ready["state"] == "ready" and ready["verified"] == 2
    # Both records achieve cosine 1.0. Address order alone would select the expected function.
    after = ("tied", new, second["receipt"], query(api.jobs, OUTDOOR))
    error(api.publish(*after, expected_record=OUTDOOR_ROW, expected_revision=1))
    assert ok(api.jobs.status("tied"))["checked_record_id"] is None
    error(api.jobs.activate("tied", expected_revision=1))
    assert ok(api.jobs.active()) == active
    assert ok(api.search(*before)) == previous


def test_hold_refresh_failure_resume_and_rollback(api, tmp_path):
    old = tmp_path / "before"
    pins = approval(old)
    first = ok(api.prepare("schedule-1", old, V4, **pins))
    receipt = first["receipt"]
    index = api.store / (receipt["manifest_sha256"] + ".sqlite")
    with saved_search.read_only(index) as db:
        page = saved_search.search(db, SimpleNamespace(keyword="Indoor", offset=0, limit=1), {"source": V4})
        hit, = page["records"]
        assert hit["data"] == INDOOR_ROW
    before = ("schedule-1", old, receipt, query(api.jobs, INDOOR))
    report = dispatch(api, old, receipt, first["job"])
    assert report["state"] == "ready" and report["verified"] == report["document_inputs"] == 35
    assert dispatch(api, old, receipt, first["job"], unexpected) == report
    error(api.verify(*before, expected_record=OUTDOOR_ROW), "CITATION_MISMATCH")
    assert ok(api.jobs.status("schedule-1"))["checked_record_id"] is None
    checked = ok(api.verify(*before, expected_record=INDOOR_ROW))
    assert len(checked["records"]) == 1 and checked["records"][0]["evidence"] == hit["evidence"]
    # A query unrelated to all 35 rows scores zero everywhere. A failed recheck revokes the prior gate.
    unrelated = ("schedule-1", old, receipt, query(api.jobs, OUTDOOR))
    error(api.verify(*unrelated, expected_record=INDOOR_ROW))
    assert ok(api.jobs.status("schedule-1"))["checked_record_id"] is None
    error(api.jobs.activate("schedule-1", expected_revision=0))
    assert ok(api.jobs.active()) == EMPTY
    error(api.search(*before), "JOB_CONFLICT")
    current = ok(api.publish(*before, expected_record=INDOOR_ROW, expected_revision=0))
    assert current == {"revision": 1, "job_id": "schedule-1"}
    tied = ok(api.search(*unrelated, limit=2))["records"]
    assert [(row["record_id"], row["score"]) for row in tied] == [("function-1", 0.0), ("function-2", 0.0)]

    api = ProgramImport(api.state, api.store, MODEL)
    assert ok(api.prepare("schedule-1", old, V4, **pins))["receipt"] == receipt
    assert ok(api.publish(*before, expected_record=INDOOR_ROW, expected_revision=0)) == current
    found = ok(api.search(*before, limit=1))
    assert found["publication"] == current and found["records"] == checked["records"]
    error(api.search("schedule-1", old, {}, before[-1]), "JOB_CONFLICT")

    new = tmp_path / "after"
    next_pins = approval(new, 5, note="Outdoor")
    error(api.prepare("schedule-2", new, V5, previous=dict(receipt, index_sha256="0" * 64),
                      **next_pins), "INDEX_CONFLICT")
    second = ok(api.prepare("schedule-2", new, V5, previous=receipt, **next_pins))
    refreshed = second["receipt"]
    assert refreshed["refresh"]["counts"] == dict(added=0, changed=1, unchanged=34, removed=0, inputs=1)
    assert ok(api.prepare("schedule-2", new, V5, previous=receipt, **next_pins)) == second
    error(api.prepare("schedule-2", new, V5, **next_pins), "JOB_CONFLICT")

    def unavailable(texts):
        assert len(texts) == 1 and "Outdoor" in texts[0]
        raise TimeoutError("private provider diagnostic")

    failed = dispatch(api, new, refreshed, second["job"], unavailable)
    assert failed["state"] == "incomplete" and failed["failure"] == {"code": "CHECK_ENCODER_OR_POINTS"}
    assert "private provider diagnostic" not in json.dumps(failed)
    after = ("schedule-2", new, refreshed, query(api.jobs, OUTDOOR))
    error(api.publish(*after, expected_record=OUTDOOR_ROW, expected_revision=1))
    assert ok(api.search(*before, limit=1)) == found

    api = ProgramImport(api.state, api.store, MODEL)
    ready = dispatch(api, new, refreshed, ok(api.jobs.status("schedule-2")))
    assert ready["state"] == "ready" and ready["verified"] == 35
    assert ready["document_inputs"] == 1 and ready["cache_hits"] == 34
    error(api.verify("schedule-2", old, refreshed, after[-1], expected_record=OUTDOOR_ROW))
    error(api.publish(*after, expected_record=INDOOR_ROW, expected_revision=1), "CITATION_MISMATCH")
    error(api.publish(*after, expected_record=OUTDOOR_ROW, expected_revision=0))
    assert ok(api.search(*before, limit=1)) == found
    assert ok(api.publish(*after, expected_record=OUTDOOR_ROW, expected_revision=1))["revision"] == 2
    error(api.search(*before), "JOB_CONFLICT")
    error(api.search("schedule-2", old, refreshed, after[-1]), "CITATION_MISMATCH")
    error(api.search("schedule-2", new, dict(refreshed, refresh={}), after[-1]), "JOB_CONFLICT")
    result = ok(api.search(*after, limit=1))
    updated, = result["records"]
    assert result["source"] == V5 and updated["data"] == OUTDOOR_ROW
    assert updated["point_id"] != found["records"][0]["point_id"]
    assert updated["chunk_id"] != found["records"][0]["chunk_id"]
    span = updated["evidence"]
    evidence = new / span["path"]
    raw = evidence.read_bytes()
    cited = raw[span["offset"]:span["offset"] + span["length"]]
    assert hashlib.sha256(cited).hexdigest() == span["sha256"] and json.loads(cited) == OUTDOOR_ROW
    evidence.write_bytes(raw.replace(b"Outdoor", b"Changed"))
    error(api.search(*after, limit=1), "CITATION_MISMATCH")
    error(api.publish(*after, expected_record=OUTDOOR_ROW, expected_revision=1))
    assert ok(api.jobs.active())["revision"] == 2

    error(api.publish(*before, expected_record=INDOOR_ROW, expected_revision=2))
    rollback = ok(api.publish(*before, expected_record=INDOOR_ROW, expected_revision=2, rollback=True))
    assert rollback == {"revision": 3, "job_id": "schedule-1"}
    assert ok(api.search(*before, limit=1)) == dict(found, publication=rollback)


def test_transferred_files_can_prepare_without_reader_image(api, tmp_path):
    receiver = tmp_path / "receiver"
    paths = ["commands/program_import.py"]
    for name in ("saved_search", "saved_vectors", "saved_jobs"):
        paths.extend((ROOT / f"commands/{name}.files").read_text().splitlines())
    for relative in paths:
        target = receiver / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    snapshot = tmp_path / "export"
    inputs = [str(api.state), str(api.store), MODEL, str(snapshot), V4, approval(snapshot)]
    script = """
import json, sys
from commands.program_import import ProgramImport
state, store, profile, snapshot, selection, approval = json.load(sys.stdin)
api = ProgramImport(state, store, profile)
print(json.dumps(api.prepare("transferred", snapshot, selection, **approval)))
"""
    cmd = [sys.executable, "-B", "-E", "-s", "-c", script]
    result = subprocess.run(cmd, cwd=receiver, capture_output=True, text=True, input=json.dumps(inputs),
                            check=True, timeout=20)
    prepared = ok(json.loads(result.stdout))
    assert prepared["job"] == ok(api.jobs.status("transferred"))
    assert prepared["job"]["state"] == "prepared" and prepared["receipt"]["source"] == V4
