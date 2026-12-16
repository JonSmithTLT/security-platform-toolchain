"""Drive the operator commands against real exports and a local, scripted encoder transport."""

import io
import json
import sys
from unittest.mock import patch

import pytest

from commands import program_job
from commands.embedding_client import EmbeddingClient, EmbeddingError
from commands.ghidra_reader.responses import response
from commands.vector_recovery import pack
from common.spt_export import verify
from common.write_export import encode
from test_program_import import INDOOR_ROW, OUTDOOR_ROW
from test_saved_jobs import EMPTY, V4, V5, error, ok
from test_saved_search import BUILD, PROFILE, listing
from test_saved_vectors import MODEL, vector


START = dict(expected_attempt=0, expected_state="prepared")
CONTROL = dict(query_file="-", stdin="Indoor reading\n")


def capture(root, selection, record):
    revision = selection["revision"]
    snapshot = root / f"export-{revision}"
    proof = root / f"control-{revision}"
    proof.mkdir()
    listing(snapshot, revision, 3, note=record["plate_comment"])
    page = response("functions", [record], source=selection,
                    page=dict(offset=0, limit=1, total=3, function_count=4, import_count=1, next_offset=1))
    (proof / "page.json").write_bytes(encode(page))
    for name, result in [("doctor", dict(build_sha256=BUILD, profile_sha256=PROFILE)), ("export", verify(snapshot))]:
        (proof / f"{name}.json").write_bytes(encode(dict(status="ok", result=result, error=None)))
    return dict(job=f"run-{revision}", snapshot=snapshot, approval=proof, receipt=root / f"received-{revision}.json",
                server=selection["server"], repository=selection["repository"], path=selection["program_path"],
                revision=revision, expected_revision=revision - 4)


@pytest.fixture
def operator(tmp_path, monkeypatch, capsys):
    state, store, local = (tmp_path / name for name in ("state", "store", "local"))
    for path in (state, store, local):
        path.mkdir(mode=0o700)
    config = local / "client.json"
    profile = {k: v for k, v in MODEL.items() if k != "destination"}
    setup = dict(profile=profile, endpoint="https://test.invalid/v1/embeddings", ca_file=str(local / "ca.pem"),
                 client_certificate=str(local / "client.pem"), client_key=str(local / "test.key"))
    config.write_bytes(encode(setup))
    sent = []

    def transport(self, texts):
        sent.extend(texts)
        return [pack(vector(text), 3) for text in texts]

    monkeypatch.setattr(EmbeddingClient, "_post", transport)

    def run(action, args, *, stdin="", code=None, incomplete=False, shared=False, **options):
        base = dict(config=config, state=state, store=store)
        selected = dict(job=args["job"]) if action == "status" else args
        values = {**base, **selected, **options}
        argv = ["program_job", action]
        if shared:
            argv.append("--shared-vectors")
        for name, value in values.items():
            argv.extend(["--" + name.replace("_", "-"), str(value)])
        monkeypatch.setattr(sys, "argv", argv)
        stream = io.TextIOWrapper(io.BytesIO(stdin.encode())) if isinstance(stdin, str) else stdin
        monkeypatch.setattr(sys, "stdin", stream)
        status = program_job.main()
        output = capsys.readouterr()
        assert not output.err and str(tmp_path) not in output.out and "test.invalid" not in output.out
        reply = json.loads(output.out)
        if code:
            assert status == 1
            error(reply, code)
        else:
            assert status == (2 if incomplete else 0), reply
            return ok(reply)

    return run, sent, capture(tmp_path, V4, INDOOR_ROW)


def test_operator_can_choose_shared_storage_and_read_back_counters(operator, tmp_path):
    run, sent, first = operator
    run("prepare", first, shared=True)
    assert run("resume", first, shared=True, **START)["vector_writes"] == 3
    run("status", first, code="INVALID_REQUEST_OR_DATA")
    run("verify", first, shared=True, **CONTROL)
    assert run("publish", first, shared=True, **CONTROL)["revision"] == 1
    second = capture(tmp_path, V5, OUTDOOR_ROW)
    run("prepare", second, shared=True, previous=first["receipt"])
    report = run("resume", second, shared=True, **START)
    assert report["vector_writes"] == report["document_inputs"] == 1
    assert report["vector_reuses"] == 2 and report["point_writes"] == 3
    assert run("status", second, shared=True)["job"] == report
    assert len(sent) == 6


def test_recover_interrupted_receipt_at_a_new_path_without_dispatch(operator, tmp_path):
    run, sent, first = operator
    staged = run("prepare", first)
    original = first["receipt"]
    stranded = tmp_path / "receipt-temporary"
    stranded.hardlink_to(original)
    run("prepare", first, code="INVALID_REQUEST_OR_DATA")
    run("resume", first, **START, code="INVALID_REQUEST_OR_DATA")

    recovered = tmp_path / "recovered.json"
    assert run("prepare", first, receipt=recovered) == staged
    assert run("status", first) == dict(job=staged["job"], active=EMPTY)
    assert original.samefile(stranded) and original.stat().st_nlink == 2
    assert recovered.stat().st_nlink == 1 and recovered.read_bytes() == original.read_bytes()
    assert json.loads(recovered.read_bytes()) == staged["receipt"]
    assert sent == []


def test_operator_holds_checks_publishes_refreshes_and_rolls_back(operator, tmp_path):
    run, sent, first = operator
    staged = run("prepare", first)
    receipt = json.loads(first["receipt"].read_bytes())
    assert receipt == staged["receipt"] and receipt["source"] == V4
    assert run("prepare", first) == staged
    assert run("status", first) == dict(job=staged["job"], active=EMPTY)
    run("resume", first, expected_attempt=3, expected_state="prepared", code="JOB_CONFLICT")
    run("verify", first, **CONTROL, code="JOB_CONFLICT")
    assert sent == []

    report = run("resume", first, **START)
    assert report["state"] == "ready" and report["verified"] == len(sent) == 3
    assert run("resume", first, **START) == report
    assert run("prepare", first)["job"] == report
    run("publish", first, **CONTROL, code="CHECK_CONTROL")
    assert len(sent) == 3
    checked = run("verify", first, **CONTROL)
    assert checked["records"][0]["data"] == INDOOR_ROW and sent[-1] == "Indoor reading"
    run("publish", first, query_file="-", stdin="Outdoor reading", code="INVALID_REQUEST_OR_DATA")
    assert run("status", first)["active"] == EMPTY
    run("publish", first, **CONTROL, code="CHECK_CONTROL")
    assert len(sent) == 5

    question = tmp_path / "question.txt"
    question.write_text("Indoor reading\n")
    assert run("verify", first, query_file=question) == checked
    current = run("publish", first, query_file=question)
    assert current == {"job_id": first["job"], "revision": 1}
    assert run("publish", first, query_file=question) == current
    assert len(sent) == 7
    found = run("search", first, expected_revision=1, query_file=question, limit=1)
    assert found["publication"] == current and found["records"] == checked["records"]

    second = capture(tmp_path, V5, OUTDOOR_ROW)
    refresh = run("prepare", second, previous=first["receipt"])
    assert refresh["receipt"]["refresh"]["counts"]["inputs"] == 1
    assert run("resume", second, **START)["document_inputs"] == 1
    assert len(sent) == 9
    new = dict(query_file="-", stdin="Outdoor reading")
    run("search", second, **new, code="JOB_CONFLICT")
    run("rollback", second, **new, code="JOB_CONFLICT")
    assert len(sent) == 9
    run("verify", second, **new)
    assert run("publish", second, **new)["revision"] == 2
    run("search", first, expected_revision=1, **CONTROL, code="JOB_CONFLICT")
    run("publish", first, **CONTROL, code="JOB_CONFLICT")
    assert len(sent) == 11
    restored = run("rollback", first, expected_revision=2, **CONTROL)
    assert restored == {"job_id": first["job"], "revision": 3}
    assert run("rollback", first, expected_revision=2, **CONTROL) == restored
    assert len(sent) == 12
    assert run("search", first, expected_revision=3, **CONTROL, limit=1) == dict(found, publication=restored)


def test_no_dispatch_for_mismatched_approval_or_receipt(operator, tmp_path):
    run, sent, first = operator
    for change in (dict(server="different"), dict(repository="Elsewhere"), dict(path="/v2/A sensor"), dict(revision=5)):
        run("prepare", first, **change, code="INVALID_APPROVAL")
    assert not first["receipt"].exists()
    run("prepare", first)
    original = first["receipt"].read_bytes()
    first["receipt"].write_bytes(encode(dict(json.loads(original), index_sha256="0" * 64)))
    for action, options in (("prepare", {}), ("resume", START), ("verify", CONTROL)):
        run(action, first, **options, code="JOB_CONFLICT")
    assert json.loads(first["receipt"].read_bytes())["index_sha256"] == "0" * 64
    first["receipt"].write_bytes(original)
    run("resume", first, expected_revision=7, **START, code="JOB_CONFLICT")
    run("resume", first, revision=5, **START, code="INVALID_APPROVAL")
    run("resume", first, job="other", **START, code="INVALID_REQUEST_OR_DATA")
    page = first["approval"] / "page.json"
    valid = page.read_bytes()
    wide = json.loads(valid)
    wide["page"].update(limit=2, next_offset=2)
    wide["records"].append(dict(INDOOR_ROW, address="00000002", name="station_1"))
    page.write_bytes(encode(wide))
    run("resume", first, **START, code="INVALID_APPROVAL")
    page.write_bytes(valid.replace(b"Indoor", b"Altered"))
    run("resume", first, **START, code="CITATION_MISMATCH")
    page.write_bytes(valid)
    assert sent == []
    run("resume", first, **START)
    doctor = first["approval"] / "doctor.json"
    original = doctor.read_bytes()
    doctor.write_bytes(original.replace(BUILD.encode(), b"0" * 64))
    run("verify", first, **CONTROL, code="INVALID_APPROVAL")
    doctor.write_bytes(original)
    run("verify", first, expected_revision=8, **CONTROL, code="JOB_CONFLICT")
    run("verify", first, query_file="-", stdin=" ", code="INVALID_INPUT")
    run("verify", first, query_file="-", stdin="x" * 5000, code="INVALID_INPUT")
    run("verify", first, query_file=tmp_path / "local" / "client.json", code="INVALID_CONFIG")
    run("verify", first, query_file=tmp_path / "local" / "test.key", code="INVALID_CONFIG")
    with (tmp_path / "local" / "client.json").open() as redirected:
        run("verify", first, query_file="-", stdin=redirected, code="INVALID_CONFIG")
    run("verify", first, config=page, **CONTROL, code="INVALID_CONFIG")
    run("verify", first, unexpected="private argument", code="INVALID_ARGUMENT")
    evidence = first["snapshot"] / "evidence/source.bin"
    evidence.write_bytes(evidence.read_bytes().replace(b"station_2", b"changed_2"))
    run("verify", first, **CONTROL, code="INVALID_REQUEST_OR_DATA")
    assert len(sent) == 3


def test_failed_attempt_requires_explicit_retry_and_retains_status(operator):
    run, sent, first = operator
    run("prepare", first)
    with patch.object(EmbeddingClient, "_post", side_effect=TimeoutError("private detail")) as transport:
        report = run("resume", first, **START, incomplete=True)
        assert report["state"] == "incomplete" and report["failure"] == {"code": "CHECK_ENCODER_OR_POINTS"}
        assert run("resume", first, **START, incomplete=True) == report
        assert transport.call_count == 1
    assert run("status", first) == dict(job=report, active=EMPTY)
    assert run("resume", first, expected_attempt=1, expected_state="incomplete")["attempt"] == 2
    assert len(sent) == 3
    with patch.object(EmbeddingClient, "_post", side_effect=EmbeddingError("GATEWAY_TIMEOUT")) as transport:
        run("verify", first, **CONTROL, code="GATEWAY_TIMEOUT")
        assert transport.call_count == 1
    assert run("status", first)["active"] == EMPTY
