"""Test pre-publication measurements independently of the encoder service."""

import json
import sqlite3
import sys
from contextlib import closing

import pytest

from commands import program_relevance as review
from commands.embedding_client import EmbeddingError
from commands.program_import import ProgramImport
from commands.vector_recovery import SQLitePoints, SQLiteSharedPoints
from test_program_import import INDOOR_ROW, OUTDOOR_ROW, V4, approval, dispatch
from test_saved_jobs import EMPTY, V5, ok, query
from test_saved_vectors import INDOOR, MODEL, OUTDOOR


class Client:
    def __init__(self, jobs):
        self.profile = MODEL.copy()
        self.profile_sha256 = jobs.profile_sha256
        self.seen = []

    def query(self, question):
        self.seen.append(question)
        if question == "interrupt":
            raise EmbeddingError("GATEWAY_TIMEOUT")
        vector = INDOOR if question == "indoor reading" else OUTDOOR
        return {"profile_sha256": self.profile_sha256, "embedding": vector}


CASES = [
    dict(id="exact", question="indoor reading", expected_record_id="function-1"),
    dict(id="miss", question="outside", expected_record_id="function-4"),
    dict(id="control", question="unrelated", expected_record_id=None),
]


@pytest.fixture
def prepared(tmp_path):
    snapshot = tmp_path / "export"
    for name in ("state", "store"):
        (tmp_path / name).mkdir(mode=0o700)
    api = ProgramImport(tmp_path / "state", tmp_path / "store", MODEL)
    result = ok(api.prepare("a", snapshot, V4, **approval(snapshot, count=5)))
    return api, "a", snapshot, result["receipt"]


@pytest.fixture
def ready(prepared):
    api, job, snapshot, receipt = prepared
    report = dispatch(api, snapshot, receipt, ok(api.jobs.status(job)))
    assert report["state"] == "ready"
    return prepared


def test_reports_rank_and_evidence_without_publication_or_verification(ready):
    api, job, snapshot, receipt = ready
    client = Client(api.jobs)
    report = ok(review.evaluate(*ready, CASES, client, limit=2))
    assert report["known"] == 2 and report["unrelated"] == 1
    assert report["unique_first"] == report["found_in_page"] == 1
    assert report["query_inputs"] == 3 and report["document_inputs"] == 0
    assert report["source"] == V4 and report["manifest_sha256"] == receipt["manifest_sha256"]
    assert client.seen == [case["question"] for case in CASES]
    first, miss, control = report["cases"]
    assert first["position"] == 1 and first["top_gap"] > 0
    assert miss["position"] is None and control["position"] is None
    assert len(control["records"]) == 2 and control["tied_first"]
    assert "indoor reading" not in json.dumps(report)
    record = first["records"][0]
    link = record["evidence"]
    raw = (snapshot / link["path"]).read_bytes()
    assert json.loads(raw[link["offset"]:link["offset"] + link["length"]]) == INDOOR_ROW
    assert ok(api.jobs.status(job))["checked_record_id"] is None
    assert ok(api.jobs.active()) == EMPTY
    assert api.jobs.activate(job, expected_revision=0)["status"] == "error"
    ok(api.verify(job, snapshot, receipt, query(api.jobs, INDOOR), expected_record=INDOOR_ROW))
    before = ok(api.jobs.status(job))
    tied = [dict(CASES[0], question="outside"), CASES[-1]]
    result = ok(review.evaluate(*ready, tied, client))
    assert result["unique_first"] == 0 and result["cases"][0]["tied_first"]
    assert ok(api.jobs.status(job)) == before


def test_case_changes_during_a_request_do_not_change_later_inputs(ready):
    cases = [row.copy() for row in CASES]

    class EditingClient(Client):
        def query(self, question):
            if not self.seen:
                cases[1]["question"] = "unreviewed"
                cases.append(dict(CASES[0], id="extra"))
            return super().query(question)

    client = EditingClient(ready[0].jobs)
    report = ok(review.evaluate(*ready, cases, client))
    assert client.seen == [case["question"] for case in CASES]
    assert report["cases_sha256"] == review.profile_id(CASES) != review.profile_id(cases)
    assert report["query_inputs"] == 3


@pytest.mark.parametrize("shared", [False, True])
def test_one_verified_scan_matches_independent_rankings(tmp_path, monkeypatch, shared):
    snapshot = tmp_path / "export"
    for name in ("state", "store"):
        (tmp_path / name).mkdir(mode=0o700)
    api = ProgramImport(tmp_path / "state", tmp_path / "store", MODEL, shared_vectors=shared)
    staged = ok(api.prepare("a", snapshot, V4, **approval(snapshot, count=65)))
    receipt = staged["receipt"]

    # Only the final record matches the second axis. Negating that axis
    # creates a tie across the batch boundary with one worse score.
    def encode(texts):
        return [dict(index=i, embedding=OUTDOOR if "station_64(" in text else INDOOR)
                for i, text in enumerate(texts)]

    assert dispatch(api, snapshot, receipt, staged["job"], encode)["state"] == "ready"
    vectors = {"first": INDOOR, "last": OUTDOOR, "tie": [0, -1, 0], "mixed": [0.25, 0.3, 0.9]}
    cases = [dict(id=str(i), question=name, expected_record_id="function-41" if name == "last" else None)
             for i, name in enumerate(list(vectors) * 8)]
    with api.jobs._open() as c:
        pages = {name: c.query("a", vector, limit=20)["records"] for name, vector in vectors.items()}

    class ReusingClient(Client):
        buffer = []

        def query(self, question):
            self.seen.append(question)
            self.buffer[:] = vectors[question]
            return query(api.jobs, self.buffer)

    reads = []
    adapter = SQLiteSharedPoints if shared else SQLitePoints
    fetch = adapter.fetch

    def counted(points, ids):
        reads.append(len(ids))
        return fetch(points, ids)

    monkeypatch.setattr(adapter, "fetch", counted)
    client = ReusingClient(api.jobs)
    report = ok(review.evaluate(api, "a", snapshot, receipt, cases, client, limit=20))
    assert reads == [32, 32, 1]
    assert client.seen == [case["question"] for case in cases]
    assert report["unique_first"] == report["known"] == 8
    assert report["cases"] == [review._measure(case, pages[case["question"]]) for case in cases]
    first = report["cases"][0]["records"][0]["evidence"]
    repeat = report["cases"][4]["records"][0]["evidence"]
    assert first == repeat and first is not repeat
    assert [row["record_id"] for row in report["cases"][2]["records"]] == [
        f"function-{i:x}" for i in range(1, 21)]
    assert ok(api.jobs.active()) == EMPTY
    assert ok(api.jobs.status("a"))["checked_record_id"] is None


def test_damage_outside_every_result_page_discards_entire_report(ready):
    api, job, snapshot, receipt = ready
    with api.jobs._open() as c:
        c.status(job)
        with c.db:
            c.db.execute("DELETE FROM links WHERE job=? AND id='function-5'", (job,))
    report = review.evaluate(*ready, CASES, Client(api.jobs), limit=2)
    assert report == {"status": "error", "result": None, "error": {"code": "INVALID_REQUEST_OR_DATA"}}
    assert ok(api.jobs.active()) == EMPTY


def test_invalid_vector_stops_before_next_question(ready):
    class BrokenClient(Client):
        def query(self, question):
            self.seen.append(question)
            return query(ready[0].jobs, [float("inf"), 0, 0])

    client = BrokenClient(ready[0].jobs)
    report = review.evaluate(*ready, CASES, client)
    assert report["status"] == "error" and report["result"] is None
    assert client.seen == ["indoor reading"]


def test_publication_change_between_questions_cannot_redirect_the_scan(ready, tmp_path):
    api, job, snapshot, receipt = ready
    ok(api.publish(job, snapshot, receipt, query(api.jobs, INDOOR),
                   expected_record=INDOOR_ROW, expected_revision=0))
    before = ok(review.evaluate(*ready, CASES, Client(api.jobs)))
    changed = tmp_path / "changed"
    second = ok(api.prepare("b", changed, V5, previous=receipt,
                            **approval(changed, 5, note="Outdoor", count=5)))
    dispatch(api, changed, second["receipt"], second["job"])

    class PublishingClient(Client):
        def query(self, question):
            if len(self.seen) == 1:
                ok(api.publish("b", changed, second["receipt"], query(api.jobs, OUTDOOR),
                               expected_record=OUTDOOR_ROW, expected_revision=1))
            return super().query(question)

    assert ok(review.evaluate(*ready, CASES, PublishingClient(api.jobs))) == before
    assert ok(api.jobs.active()) == {"job_id": "b", "revision": 2}


def test_winner_changed_after_read_cannot_be_returned(ready, monkeypatch):
    api, job, _, _ = ready
    fetch = SQLitePoints.fetch

    def change_record(points, ids):
        result = fetch(points, ids)
        with closing(sqlite3.connect(api.state / "state.sqlite")) as db, db:
            db.execute("DELETE FROM members WHERE job=? AND id='function-1'", (job,))
        return result

    monkeypatch.setattr(SQLitePoints, "fetch", change_record)
    report = review.evaluate(*ready, CASES, Client(api.jobs))
    assert report == {"status": "error", "result": None, "error": {"code": "INVALID_REQUEST_OR_DATA"}}
    assert ok(api.jobs.active()) == EMPTY


def test_hold_on_unknown_control_or_configuration_before_sending(ready):
    api, job, snapshot, receipt = ready
    client = Client(api.jobs)
    for cases in ([], CASES * 2, CASES[:2], CASES[2:], CASES * 12,
                  CASES + [dict(CASES[0], id="bad", question="")],
                  CASES + [dict(CASES[0], id="bad", expected_record_id="function-fff")],
                  CASES + [dict(CASES[0], id="bad", question="é" * 3000)]):
        assert review.evaluate(*ready, cases, client)["status"] == "error"
    for limit in (True, 1, 21):
        assert review.evaluate(*ready, CASES, client, limit=limit)["status"] == "error"
    other = dict(receipt, index_sha256="0" * 64)
    assert review.evaluate(api, job, snapshot, other, CASES, client)["status"] == "error"
    client.profile_sha256 = "a" * 64
    assert review.evaluate(*ready, CASES, client)["error"]["code"] == "PROFILE_MISMATCH"
    assert not client.seen


def test_missing_generation_does_not_dispatch(prepared):
    client = Client(prepared[0].jobs)
    assert review.evaluate(*prepared, CASES, client)["error"]["code"] == "JOB_CONFLICT"
    assert not client.seen


def test_bad_query_and_changed_source_return_no_measurement(ready):
    api, job, snapshot, receipt = ready
    client = Client(api.jobs)
    cases = [CASES[0], dict(CASES[-1], question="interrupt")]
    failed = review.evaluate(*ready, cases, client)
    assert failed == {"result": None, "status": "error", "error": {"code": "GATEWAY_TIMEOUT"}}
    assert ok(api.jobs.active()) == EMPTY
    first = ok(review.evaluate(*ready, CASES, client))["cases"][0]["records"][0]
    span = first["evidence"]
    with (snapshot / span["path"]).open("r+b") as stream:
        stream.seek(span["offset"])
        stream.write(b"!")
    client.seen.clear()
    assert review.evaluate(*ready, CASES, client)["error"]["code"] == "INVALID_REQUEST_OR_DATA"
    assert not client.seen
    assert ok(api.jobs.status(job))["checked_record_id"] is None


def test_cli_reports_json_and_preserves_controls(ready, tmp_path, monkeypatch, capsys):
    api, job, snapshot, receipt = ready
    inputs = {name: tmp_path / name for name in ("receipt", "cases")}
    inputs["receipt"].write_text(json.dumps(receipt))
    inputs["cases"].write_text(json.dumps(CASES))
    monkeypatch.setattr(review, "load_client", lambda path: Client(api.jobs))
    monkeypatch.setattr(sys, "argv", [
        "program_relevance", "--job", job, "--config", "local", "--state", str(api.state),
        "--store", str(api.store), "--snapshot", str(snapshot), "--receipt", str(inputs["receipt"]),
        "--cases", str(inputs["cases"]), "--limit", "2",
    ])
    assert review.main() == 0
    assert json.loads(capsys.readouterr().out)["result"]["unique_first"] == 1
    inputs["cases"].write_text('{"id":"confidential","id":"other"}')
    assert review.main() == 1
    assert json.loads(capsys.readouterr().out)["result"] is None
