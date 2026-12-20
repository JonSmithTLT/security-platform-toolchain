"""Simulate two scheduler deliveries with a test-only encoder and one verified saved listing."""

import hashlib
import json
import os
from pathlib import Path

from commands import saved_changes
from commands.saved_jobs import SavedJobs
from commands.vector_cli import Parser, storage_option
from common.spt_export import MAX_JSON, decode, read_small, require


PROFILE = dict(scope="synthetic", destination="saved-job-demo", model="sha256-bytes", revision="1",
               normalization="byte-plus-one", preprocessing="utf8", context="single function",
               dimensions=32, max_input_bytes=1048576)


class Failed(Exception):
    pass


def result(reply):
    if reply["status"] != "ok":
        raise Failed(reply["error"]["code"])
    return reply["result"]


def vector(text):
    # This checks exact retrieval and attribution, not semantic similarity.
    return [value + 1 for value in hashlib.sha256(text.encode("utf-8")).digest()]


def control(snapshot, report):
    with (snapshot / saved_changes.EVIDENCE).open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == report["source_sha256"], "changed source")
        stream.seek(0)
        header = stream.readline(MAX_JSON + 1)
        raw = stream.readline(MAX_JSON + 1)
    require(len(header) <= MAX_JSON and len(raw) <= MAX_JSON, "invalid listing")
    require(decode(header)["source"] == report["source"], "wrong source")
    row = decode(raw)
    text = saved_changes.keywords(row)
    span = saved_changes.reference(len(header), raw, hashlib.sha256(raw).hexdigest(), text)["evidence"]
    return f"function-{int(row['address'], 16):x}", span, vector(text)


def exercise(args):
    original = decode(read_small(args.receipt))
    require(original["status"] == "ok" and original["error"] is None, "invalid import receipt")
    receipt = original["result"]
    jobs = SavedJobs(args.state, PROFILE, shared_vectors=args.shared_vectors)
    selection = dict(server=args.server, repository=args.repository, program_path=args.path, revision=args.revision)
    request = (args.job, args.snapshot, args.store, receipt)
    accepted = result(jobs.submit(*request, selection, expected_revision=args.expected_revision))
    # Lose the first acknowledgement and deliver the same occurrence again.
    report = result(jobs.submit(*request, selection, expected_revision=args.expected_revision))
    require(report == accepted, "duplicate submission changed the job")
    known, span, embedding = control(args.snapshot, report)
    query = {"profile_sha256": jobs.profile_sha256, "embedding": embedding}
    count = 0
    stopped = None
    totals = dict(point_writes=0, vector_writes=0, vector_reuses=0) if args.shared_vectors else {}

    def embed(texts):
        nonlocal count
        if count == 0 and accepted["state"] == "prepared":
            live = result(jobs.status(args.job))
            reply = result(jobs.cancel(args.job, expected_attempt=live["attempt"]))
            require(reply["state"] == "cancelling", "stop not requested")
        count += len(texts)
        return [{"index": i, "embedding": vector(text)} for i, text in enumerate(texts)]

    def run(current):
        completed = result(jobs.resume(*request, embed, expected_attempt=current["attempt"],
                                       expected_state=current["state"]))
        for field in totals:
            totals[field] += completed[field]
        return completed

    if report["state"] != "ready":
        report = run(report)
        if report["state"] == "cancelled":
            stopped = report["verified"]
            require(result(jobs.active())["revision"] == args.expected_revision, "publication changed")
            report = run(report)
        if report["state"] != "ready":
            raise Failed("WORKER_INCOMPLETE")
    target = {"revision": args.expected_revision + 1, "job_id": args.job}

    def check(reply):
        record, = reply["records"]
        require(reply["job_id"] == args.job and reply["source"] == selection
                and reply["source_sha256"] == report["source_sha256"]
                and record["record_id"] == known and record["evidence"] == span, "wrong citation")
        return record

    current = result(jobs.active())
    if current != target:
        if current["revision"] != args.expected_revision:
            raise Failed("JOB_CONFLICT")
        check(result(jobs.verify(args.job, query, expected_record_id=known)))
        require(result(jobs.activate(args.job, expected_revision=args.expected_revision)) == target,
                "publication mismatch")
    found = result(jobs.search(query, limit=1))
    require(found["publication"] == target, "stale result")
    record = check(found)
    return {"encoder": "test-only", "source": selection, "publication": target, "verified": report["verified"],
            "attempt": report["attempt"], "stopped_after": stopped, "document_inputs_this_run": count,
            **{key + "_this_run": value for key, value in totals.items()},
            "source_sha256": found["source_sha256"], "manifest_sha256": found["manifest_sha256"],
            "hit": {name: record[name] for name in ("record_id", "chunk_id", "point_id", "evidence")}}


def main():
    parser = Parser(description=__doc__)
    storage_option(parser)
    parser.add_argument("snapshot", type=Path)
    for name in ("store", "receipt", "state"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("server", "repository", "path", "job"):
        parser.add_argument("--" + name, required=True)
    for name in ("revision", "expected-revision"):
        parser.add_argument("--" + name, required=True, type=int)
    try:
        report = exercise(parser.parse_args())
    except Failed as exc:
        code = str(exc)
    except (OSError, TypeError, ValueError, KeyError, IndexError, AttributeError):
        code = "CHECK_DEMO_INPUTS"
    else:
        print(json.dumps({"status": "ok", "result": report, "error": None}, allow_nan=False))
        return 0
    print(json.dumps({"status": "error", "result": None, "error": {"code": code}}))
    return 1


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
