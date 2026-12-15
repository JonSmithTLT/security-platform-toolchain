"""Test pre-publication measurements independently of the encoder service."""

import json
import sys

import pytest

from commands import program_relevance as review
from commands.embedding_client import EmbeddingError
from commands.program_import import ProgramImport
from test_program_import import INDOOR_ROW, V4, approval, dispatch
from test_saved_jobs import EMPTY, ok, query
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
