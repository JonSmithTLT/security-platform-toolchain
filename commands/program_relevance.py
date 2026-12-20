"""Measure cited hits for known and unrelated questions without publishing a job."""

import json
import os
from pathlib import Path
import re

from commands import saved_search
from commands.embedding_client import EmbeddingError, load_client
from commands.ghidra_reader.profile import profile_id
from commands.program_import import ProgramImport, _Rejected, _cite, _expect, _operation, _value
from commands.saved_vectors import _approved
from commands.vector_cli import Parser, storage_option
from commands.vector_recovery import pack
from common.spt_export import InvalidExport, decode, read_small, require


def _validate(cases, index, maximum):
    require(type(cases) is list and 2 <= len(cases) <= 32, "invalid case count")
    # Keep the validated text and its digest stable across slow requests.
    frozen = [row.copy() if type(row) is dict else None for row in cases.copy()]
    ids = set()
    known = 0
    with saved_search.read_only(index) as db:
        for case in frozen:
            require(type(case) is dict and set(case) == {"id", "question", "expected_record_id"},
                    "invalid control")
            label, question, target = case["id"], case["question"], case["expected_record_id"]
            require(type(label) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", label)
                    and label not in ids, "invalid label")
            ids.add(label)
            require(type(question) is str and question.strip() and len(question.encode("utf-8")) <= maximum,
                    "invalid question")
            if target is not None:
                require(type(target) is str and db.execute("SELECT 1 FROM functions WHERE id=?", (target,)).fetchone(),
                        "unknown control")
                known += 1
    require(0 < known < len(cases), "need both known and unrelated cases")
    return frozen, known


def _measure(case, hits):
    # A position is local to this returned page. Do not assign confidence to a score.
    target = case["expected_record_id"]
    position = next((i for i, row in enumerate(hits, 1) if row["record_id"] == target), None)
    gap = hits[0]["score"] - hits[1]["score"] if len(hits) > 1 else None
    keys = ("record_id", "score", "point_id", "chunk_id", "vector_sha256", "input_sha256", "evidence")
    return {
        "id": case["id"], "expected_record_id": target, "position": position,
        "top_gap": gap, "tied_first": gap == 0,
        "records": [{k: row[k] for k in keys} for row in hits],
    }


@_operation
def evaluate(api, job, snapshot, receipt, cases, client, *, limit=5):
    """Query one ready generation. Neither set nor clear the publication control."""
    require(type(limit) is int and 2 <= limit <= 20, "need at least two ranks")
    _expect(client.profile_sha256 == api.jobs.profile_sha256, "PROFILE_MISMATCH")
    api._bound(job, receipt)
    status = _value(api.jobs.status(job))
    _expect(status["state"] == "ready", "JOB_CONFLICT")
    snapshot = Path(snapshot)
    # Includes verification of every manifest artifact before sending any question.
    index, _, _ = _approved(snapshot, api.store, receipt)
    cases, known = _validate(cases, index, client.profile["max_input_bytes"])
    measured = []
    with api.jobs._open() as collection:
        queries = []
        for case in cases:
            try:
                query = client.query(case["question"])
            except EmbeddingError as exc:
                raise _Rejected(exc.code) from None
            # Validate immediately and freeze bytes before another client call.
            queries.append(pack(api.jobs._vector(query), collection.dimensions))
        pages = collection._measure(job, queries, limit=limit)
        for case, page in zip(cases, pages, strict=True):
            result = _cite(job, snapshot, receipt, page)
            measured.append(_measure(case, result["records"]))
    return {
        "job_id": job, "source": receipt["source"], "manifest_sha256": receipt["manifest_sha256"],
        "index_sha256": receipt["index_sha256"], "profile_sha256": api.jobs.profile_sha256,
        "cases_sha256": profile_id(cases), "document_inputs": 0, "query_inputs": len(cases), "limit": limit,
        "known": known, "unrelated": len(cases) - known,
        "unique_first": sum(row["position"] == 1 and not row["tied_first"] for row in measured),
        "found_in_page": sum(row["position"] is not None for row in measured),
        "cases": measured,
    }


def main():
    parser = Parser(description=__doc__)
    storage_option(parser)
    for name in ("config", "state", "store", "snapshot", "receipt", "cases"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--job", required=True)
    parser.add_argument("--limit", type=int, default=5)
    try:
        args = parser.parse_args()
        client = load_client(args.config)
        api = ProgramImport(args.state, args.store, client.profile, shared_vectors=args.shared_vectors)
        reply = evaluate(api, args.job, args.snapshot, decode(read_small(args.receipt)),
                         decode(read_small(args.cases)), client, limit=args.limit)
    except (InvalidExport, OSError, ValueError, EmbeddingError) as exc:
        reply = {"status": "error", "result": None, "error": {"code": getattr(exc, "code", "INVALID_REQUEST_OR_DATA")}}
    print(json.dumps(reply, allow_nan=False))
    return 0 if reply["status"] == "ok" else 1


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
