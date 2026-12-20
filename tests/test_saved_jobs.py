"""Exercise job, worker and publication boundaries with real synthetic export receipts."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from commands.saved_jobs import SavedJobs
from common.write_export import encode
from test_saved_search import SOURCE
from test_saved_vectors import INDOOR, MODEL, OUTDOOR, encode_batch, generation, unexpected, verify_hit


ROOT = Path(__file__).resolve().parents[1]
PYTHON = [sys.executable, "-B", "-E", "-s"]
EMPTY = {"revision": 0, "job_id": None}
V4 = dict(SOURCE, revision=4)
V5 = dict(SOURCE, revision=5)


def ok(reply):
    assert set(reply) == {"status", "result", "error"}
    assert reply["status"] == "ok" and reply["error"] is None, reply
    assert type(reply["result"]) is dict
    return reply["result"]


def error(reply, code="INVALID_REQUEST_OR_DATA"):
    assert reply == {"status": "error", "error": {"code": code}, "result": None}


@pytest.fixture(scope="module")
def sources(tmp_path_factory):
    root = tmp_path_factory.mktemp("sources")
    first = generation(root, 65)
    return first, generation(root, 65, first[2], note="Outdoor")


@pytest.fixture
def state(tmp_path):
    path = tmp_path / "private"
    path.mkdir(mode=0o700)
    return path


def query(api, value):
    return {"profile_sha256": api.profile_sha256, "embedding": value}


def resume(api, report, source, embed=encode_batch):
    return ok(api.resume(report["job_id"], *source, embed, expected_attempt=report["attempt"],
                         expected_state=report["state"]))


def test_selection_idempotence_and_stale_control(state, sources):
    old, new = sources
    api = SavedJobs(state, MODEL)
    assert ok(api.active()) == EMPTY
    error(api.search(query(api, INDOOR)), "JOB_CONFLICT")
    for selection in (V5, dict(V4, repository="Other"), dict(V4, server="other"), dict(V4, revision=True),
                      dict(V4, program_path="/v2/A sensor"), {**V4, "extra": 0}):
        error(api.submit("run", *old, selection, expected_revision=0))
    error(api.submit("run", *old, V4, expected_revision=False))
    error(api.submit("run", *old, V4, expected_revision=1), "JOB_CONFLICT")
    assert list(state.iterdir()) == []

    first = ok(api.submit("run", *old, V4, expected_revision=0))
    assert first["state"] == "prepared" and first["attempt"] == 0
    assert first["source"] == V4 and first["pending"] == 65 and first["failure"] is None
    # A lost submission acknowledgement can be replayed without a second export read.
    other = SavedJobs(state, MODEL)
    assert first == ok(other.submit("run", state / "absent", *old[1:], V4, expected_revision=0))
    error(api.submit("run", *new, V5, expected_revision=0), "JOB_CONFLICT")
    error(api.submit("run", *old, V4, expected_revision=1), "JOB_CONFLICT")
    error(api.resume("run", *new, unexpected, expected_state="prepared", expected_attempt=0), "JOB_CONFLICT")
    error(SavedJobs(state, dict(MODEL, revision="two")).submit("run", *old, V4, expected_revision=0),
          "JOB_CONFLICT")
    error(SavedJobs(state, dict(MODEL, scope="other")).cancel("run", expected_attempt=0))

    cancelled = ok(other.cancel("run", expected_attempt=0))
    assert cancelled["state"] == "cancelled"
    # An already queued worker must not undo a stop that arrived before dispatch.
    error(api.resume("run", *old, unexpected, expected_attempt=0, expected_state="prepared"), "JOB_CONFLICT")
    assert ok(api.status("run")) == cancelled
    ready = resume(api, cancelled, old)
    assert ready["state"] == "ready" and ready["verified"] == 65
    assert resume(other, cancelled, old, unexpected) == ready
    assert ok(api.cancel("run", expected_attempt=1)) == ready
    error(api.activate("run", expected_revision=0))
    error(api.verify("run", query(api, INDOOR), expected_record_id="function-2"))
    error(api.activate("run", expected_revision=0))
    assert ok(api.active()) == EMPTY


def test_controller_in_a_different_process_stops_at_a_commit_boundary(state, sources):
    old = sources[0]
    api = SavedJobs(state, MODEL)
    submitted = ok(api.submit("run", *old, V4, expected_revision=0))
    script = """
import json, sys
from commands.saved_jobs import SavedJobs
api = SavedJobs(sys.argv[1], json.load(sys.stdin))
before = api.status("run")
cancel = api.cancel("run", expected_attempt=1)
again = api.cancel("run", expected_attempt=1)
print(json.dumps([before, cancel, again]))
"""
    observed = []

    def stop(texts):
        error(api.resume("run", *old, unexpected, expected_attempt=1, expected_state="pending"), "WRITER_BUSY")
        proc = subprocess.run([*PYTHON, "-c", script, state], input=encode(MODEL), cwd=ROOT,
                              timeout=15, capture_output=True, check=True)
        observed.extend(json.loads(proc.stdout))
        return encode_batch(texts)

    partial = resume(api, submitted, old, stop)
    assert [ok(reply)["state"] for reply in observed] == ["pending", "cancelling", "cancelling"]
    assert partial["state"] == "cancelled"
    assert partial["verified"] == partial["receipt_writes"] == partial["document_inputs"] == 32
    assert partial["pending"] == 33 and partial["attempt"] == 1
    assert ok(api.status("run")) == partial
    assert ok(api.active()) == EMPTY
    error(api.verify("run", query(api, INDOOR), expected_record_id="function-1"))
    error(api.activate("run", expected_revision=0))

    def retry(texts):
        error(api.cancel("run", expected_attempt=1), "JOB_CONFLICT")
        return encode_batch(texts)

    ready = resume(SavedJobs(state, MODEL), partial, old, retry)
    assert ready["attempt"] == 2 and ready["state"] == "ready" and ready["verified"] == 65
    assert ready["point_writes"] == ready["document_inputs"] == 33


@pytest.mark.parametrize("during_cancel", [False, True])
def test_dead_worker_can_be_recovered_or_cancelled(state, sources, during_cancel):
    old = sources[0]
    api = SavedJobs(state, MODEL)
    ok(api.submit("worker", *old, V4, expected_revision=0))
    script = """
import json, os, sys
from commands.saved_jobs import SavedJobs
profile, receipt, cancel = json.load(sys.stdin)
api = SavedJobs(sys.argv[1], profile)
def interrupted(texts):
    if cancel:
        assert api.cancel("worker", expected_attempt=1)["result"]["state"] == "cancelling"
    os._exit(86)
api.resume("worker", *sys.argv[2:], receipt, interrupted, expected_attempt=0, expected_state="prepared")
"""
    proc = subprocess.run([*PYTHON, "-c", script, state, *old[:2]], cwd=ROOT,
                          input=encode([MODEL, old[2], during_cancel]), capture_output=True, timeout=15)
    assert proc.returncode == 86, proc.stderr
    dropped = ok(api.status("worker"))
    assert dropped["state"] == ("cancelling" if during_cancel else "pending")
    assert ok(api.active()) == EMPTY
    if during_cancel:
        dropped = ok(api.cancel("worker", expected_attempt=1))
        assert dropped["state"] == "cancelled"
    ready = resume(api, dropped, old)
    assert ready["attempt"] == 2 and ready["state"] == "ready"


def test_failed_schedule_keeps_publication_and_repaired_result_cites_new_revision(tmp_path, state, sources):
    old, new = sources
    api = SavedJobs(state, MODEL)
    assert resume(api, ok(api.submit("one", *old, V4, expected_revision=0)), old)["state"] == "ready"
    cold = query(api, INDOOR)
    warm = query(api, OUTDOOR)
    verify_hit(ok(api.verify("one", cold, expected_record_id="function-1")), old)
    current = ok(api.activate("one", expected_revision=0))
    assert current == {"job_id": "one", "revision": 1}
    assert ok(api.activate("one", expected_revision=0)) == current
    assert ok(api.submit("one", *old, V4, expected_revision=0))["checked_record_id"] == "function-1"
    before = ok(api.search(cold, limit=1))
    verify_hit(before, old)
    error(api.search(dict(cold, profile_sha256="0" * 64)))
    request = ok(api.submit("two", *new, V5, expected_revision=1))
    copy = shutil.copytree(new[0], tmp_path / "changed")
    with (copy / "evidence/source.bin").open("ab") as out:
        out.write(b"corruption")
    failed = resume(api, request, (copy, *new[1:]), unexpected)
    assert failed["state"] == "incomplete" and failed["failure"] == {"code": "CHECK_LISTING"}
    assert ok(api.search(cold, limit=1)) == before

    def timeout(texts):
        assert ok(api.search(cold, limit=1)) == before
        raise TimeoutError("adapter-private-detail")

    failed = resume(api, failed, new, timeout)
    assert failed["failure"] == {"code": "CHECK_ENCODER_OR_POINTS"}
    assert failed["state"] == "incomplete" and "adapter-private-detail" not in json.dumps(failed)
    assert ok(api.status("two")) == failed
    error(api.activate("two", expected_revision=1))
    assert ok(api.search(cold, limit=1)) == before
    stopped = ok(api.cancel("two", expected_attempt=failed["attempt"]))
    assert stopped["state"] == "cancelled" and stopped["failure"] is None
    next_job = resume(SavedJobs(state, MODEL), stopped, new)
    assert next_job["failure"] is None and next_job["state"] == "ready"
    assert next_job["document_inputs"] == 1 and next_job["point_writes"] == 65
    hit = verify_hit(ok(api.verify("two", warm, expected_record_id="function-1")), new)
    assert ok(api.search(cold, limit=1)) == before
    error(api.activate("two", expected_revision=0))
    assert ok(api.activate("two", expected_revision=1))["revision"] == 2
    after = ok(api.search(warm, limit=1))
    assert after["publication"] == {"revision": 2, "job_id": "two"}
    assert verify_hit(after, new) == hit
    assert verify_hit(before, old)["chunk_id"] != hit["chunk_id"]
    assert ok(api.activate("one", expected_revision=2, rollback=True))["revision"] == 3
    error(api.activate("two", expected_revision=1))
    assert ok(api.search(cold, limit=1))["records"] == before["records"]


def test_transferred_scheduled_example(tmp_path, state, sources):
    delivery = tmp_path / "package"
    # Check the client version and transfer the precise module lists used
    # by the documented sender without executing commands from the guide.
    guide = (ROOT / "docs/tasks/saved-job-components.md").read_text(encoding="utf-8")
    spec = json.loads(guide.split("<<'JSON'\n", 1)[1].split("\nJSON\n", 1)[0])
    assert spec["saved-jobs"]["version"] == 4
    assert spec["reporting"]["version"] == 1 and spec["saved-jobs"]["requires"] == {"reporting": 1}
    manifests = guide.split("mapfile -t files < <(cat ", 1)[1].split(")", 1)[0].split()
    assert manifests == ["commands/saved_search.files", "commands/saved_vectors.files", "commands/saved_jobs.files"]
    for manifest in manifests:
        files = (ROOT / manifest).read_text(encoding="utf-8").splitlines()
        for filename in files:
            assert filename.startswith(("commands/", "common/", "schemas/")) and ".." not in filename
            (delivery / filename).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / filename, delivery / filename)

    for module in ("program_job", "program_relevance", "embedding_client"):
        help_result = subprocess.run(
            [*PYTHON, "-m", "commands." + module, "--help"], cwd=delivery,
            capture_output=True, text=True, timeout=30,
        )
        assert help_result.returncode == 0, help_result.stderr
        assert "usage:" in help_result.stdout.lower()

    def invoke(source, job, revision, base, success=True, *, shared=None):
        snapshot, store, receipt = source
        path = tmp_path / "receipt.json"
        path.write_bytes(encode({"status": "ok", "result": receipt, "error": None}))
        proc = subprocess.run([
            *PYTHON, "-m", "commands.saved_job_demo", snapshot, "--store", store, "--receipt", path,
            "--state", shared or state, "--server", SOURCE["server"], "--repository", SOURCE["repository"],
            "--path", SOURCE["program_path"], "--revision", str(revision), "--job", job,
            "--expected-revision", str(base),
            *(["--shared-vectors"] if shared is not None else []),
        ], cwd=delivery, capture_output=True, timeout=15)
        assert proc.returncode == (0 if success else 1), (proc.stdout, proc.stderr)
        assert not proc.stderr
        return json.loads(proc.stdout)

    old, new = sources
    error(invoke(old, "run1", 5, 0, success=False))
    first = ok(invoke(old, "run1", 4, 0))
    assert first["stopped_after"] == 32 and first["document_inputs_this_run"] == first["verified"] == 65
    assert first["source"] == V4 and first["attempt"] == 2
    duplicate = ok(invoke(old, "run1", 4, 0))
    assert duplicate["document_inputs_this_run"] == 0 and duplicate["stopped_after"] is None
    assert duplicate["publication"] == first["publication"] and duplicate["hit"] == first["hit"]
    refreshed = ok(invoke(new, "run2", 5, 1))
    assert refreshed["document_inputs_this_run"] == 1 and refreshed["source"] == V5
    assert refreshed["hit"]["record_id"] == first["hit"]["record_id"] == "function-1"
    assert refreshed["hit"]["evidence"] != first["hit"]["evidence"]
    assert refreshed["publication"] == {"job_id": "run2", "revision": 2}
    error(invoke(old, "run1", 4, 0, success=False), "JOB_CONFLICT")
    previous = ok(invoke(new, "run2", 5, 1))
    assert previous["publication"] == refreshed["publication"]

    shared = tmp_path / "shared"
    shared.mkdir(mode=0o700)
    assert ok(invoke(old, "run1", 4, 0, shared=shared))["hit"] == first["hit"]
    result = ok(invoke(new, "run2", 5, 1, shared=shared))
    assert result["hit"] == refreshed["hit"] and result["point_writes_this_run"] == 65
    assert result["vector_writes_this_run"] == 1 and result["vector_reuses_this_run"] == 64
    assert ok(invoke(new, "run2", 5, 1)) == previous
