"""Operate one approved saved-program job with an explicitly selected mTLS encoder."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from commands.embedding_client import EmbeddingError, load_client
from commands.ghidra_reader import responses, runtime
from commands.ghidra_reader.profile import profile_id
from commands.program_import import ProgramImport, _Rejected, _expect, _operation, _retained, _value
from commands.saved_changes import EVIDENCE
from commands.saved_jobs import _counter
from commands.vector_cli import Parser, storage_option
from common.spt_export import MAX_JSON, check_manifest, decode, inventory, read_small, require
from common.write_export import encode


def arguments():
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("status", "inspect a job and its publication locally"),
        ("prepare", "index and submit locally, writing a bare receipt"),
        ("resume", "dispatch the observed attempt, sending missing document inputs"),
        ("verify", "send a control question and check the first function without publishing"),
        ("publish", "repeat the control and publish a checked job"),
        ("rollback", "repeat the control and restore a previous publication"),
        ("search", "send a question and search the active job"),
    ):
        task = commands.add_parser(action, help=help_text, allow_abbrev=False)
        storage_option(task)
        for name in ("config", "state", "store"):
            task.add_argument("--" + name, type=Path, required=True)
        task.add_argument("--job", required=True)
        if action == "status":
            continue
        for name in ("snapshot", "approval", "receipt"):
            task.add_argument("--" + name, type=Path, required=True)
        for name in ("server", "repository", "path"):
            task.add_argument("--" + name, required=True)
        task.add_argument("--revision", type=int, required=True, help="saved Ghidra revision")
        task.add_argument("--expected-revision", type=int, required=True, help="local publication revision")
        if action == "prepare":
            task.add_argument("--previous", type=Path, help="approved previous bare receipt for refresh")
        elif action == "resume":
            task.add_argument("--expected-state", required=True,
                              choices=("prepared", "pending", "cancelled", "incomplete"))
            task.add_argument("--expected-attempt", type=int, required=True)
        else:
            task.add_argument("--query-file", type=Path, required=True, help="UTF-8 text file or - for stdin")
            if action == "search":
                task.add_argument("--limit", type=int, choices=range(1, 21), default=5)
    return parser.parse_args()


def _regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "ordinary file required")


def _read(path):
    _regular(path)
    return decode(read_small(path))


def _client(args):
    roots = [args.state.resolve(), args.store.resolve()]
    if args.action != "status":
        roots += [args.snapshot.resolve(), args.approval.resolve()]
        _expect(not any(args.receipt.resolve().is_relative_to(root) for root in roots[:3]), "INVALID_RECEIPT")
    _expect(args.config.is_absolute() and not any(args.config.resolve().is_relative_to(root) for root in roots),
            "INVALID_CONFIG")
    _regular(args.config)
    client = load_client(args.config)
    # Settings and identity files never come from the evidence, receipts or questions.
    for path in (args.config, *client._files):
        resolved = path.resolve()
        _expect(not any(resolved.is_relative_to(root) for root in roots), "INVALID_CONFIG")
        for name in ("receipt", "previous", "query_file"):
            other = getattr(args, name, None)
            _expect(other is None or other == Path("-") or other.resolve() != resolved, "INVALID_CONFIG")
    return client


def _approval(args):
    def result(name):
        reply = _read(args.approval / name)
        _expect(reply["status"] == "ok" and reply["error"] is None, "INVALID_APPROVAL")
        return reply["result"]

    selection = dict(server=args.server, repository=args.repository, program_path=args.path, revision=args.revision)
    page = _read(args.approval / "page.json")
    responses.validate_result("functions", page)
    _expect(page["status"] == "ok" and page["source"] == selection and page["page"]["offset"] == 0
            and page["page"]["limit"] == 1, "INVALID_APPROVAL")
    control, = page["records"]
    count = page["page"]["total"]
    doctor, exported = result("doctor.json"), result("export.json")
    files = inventory(args.snapshot)
    header = decode(read_small(files["spt-export.json"]))
    _expect(exported["contract"] == header["contract"] and type(exported["record_count"]) is int
            and exported["record_count"] == count + 1 and type(exported["part_count"]) is int
            and exported["part_count"] == len(header["parts"]), "INVALID_APPROVAL")
    # Validate the independent control before staging or sending any inputs.
    with files[EVIDENCE].open("rb") as stream:
        overview, first = (decode(stream.readline(MAX_JSON + 1)) for _ in range(2))
    _expect(overview["source"] == selection and first == control and all(
        overview["program"][key] == page["page"][key] for key in ("function_count", "import_count")
    ), "CITATION_MISMATCH")
    pins = dict(manifest_sha256=exported["manifest_sha256"], listed_functions=count,
                reader_build_sha256=doctor["build_sha256"], reader_profile_sha256=doctor["profile_sha256"])
    return selection, control, pins, files


def _prepare(args, api, selection, pins):
    if args.receipt.exists() or args.receipt.is_symlink():
        api._bound(args.job, _read(args.receipt))
    previous = _read(args.previous) if args.previous is not None else None
    staged = _value(api.prepare(args.job, args.snapshot, selection, **pins,
                                previous=previous, expected_revision=args.expected_revision))
    # A lost acknowledgement can leave either the job alone or both job and receipt.
    with tempfile.NamedTemporaryFile(dir=args.receipt.parent) as tmp:
        tmp.write(encode(staged["receipt"]))
        tmp.flush()
        try:
            os.link(tmp.name, args.receipt)
        except FileExistsError:
            _expect(profile_id(_read(args.receipt)) == profile_id(staged["receipt"]), "INVALID_RECEIPT")
    return staged


def _question(args, client):
    path, maximum = args.query_file, client.profile["max_input_bytes"]
    if path == Path("-"):
        # A redirected file descriptor can alias the settings even when no filename was passed.
        try:
            info = os.fstat(sys.stdin.fileno())
        except OSError:  # In-memory stream.
            info = None
        if info and stat.S_ISREG(info.st_mode):
            for item in (args.config, *client._files):
                _expect(not item.exists() or not os.path.samestat(info, item.stat()), "INVALID_CONFIG")
        raw = sys.stdin.buffer.read(maximum + 3)
    else:
        _regular(path)
        with path.open("rb") as stream:
            raw = stream.read(maximum + 3)
    text = raw.decode("utf-8").removesuffix("\n").removesuffix("\r")
    _expect(text.strip() and len(text.encode("utf-8")) <= maximum, "INVALID_INPUT")
    return text


def _published(api, job, revision):
    with api.jobs._open() as collection:
        collection._open()
        return collection.db.execute("SELECT 1 FROM publications WHERE job=? AND revision<=?",
                                     (job, revision)).fetchone() is not None


def _dispatch(args, api, client):
    report = _value(api.jobs.status(args.job))
    active = _value(api.jobs.active())
    if args.action == "status":
        return {"job": report, "active": active}

    selection, control, pins, files = _approval(args)
    receipt = _read(args.receipt)
    api._bound(args.job, receipt)
    _expect(receipt["source"] == selection and receipt["manifest_sha256"] == pins["manifest_sha256"]
            and receipt["listed_function_count"] == pins["listed_functions"]
            and receipt["reader_profile_sha256"] == pins["reader_profile_sha256"]
            and receipt["producer"]["version"] == runtime.VERSION + "+" + pins["reader_build_sha256"],
            "INVALID_APPROVAL")
    check_manifest(files, receipt["manifest_sha256"])
    index = api.store / (receipt["manifest_sha256"] + ".sqlite")
    _expect(profile_id(_retained(index, receipt["index_sha256"])) == profile_id(receipt), "INVALID_RECEIPT")

    job, base = args.job, args.expected_revision
    if args.action == "resume":
        _expect(report["base_revision"] == base, "JOB_CONFLICT")
        return _value(api.jobs.resume(job, args.snapshot, api.store, receipt, client.documents_for(api.jobs),
                                      expected_attempt=args.expected_attempt, expected_state=args.expected_state))

    _expect(report["state"] == "ready", "JOB_CONFLICT")
    if args.action == "search":
        _expect(active == {"job_id": job, "revision": base}, "JOB_CONFLICT")
    else:
        if args.action == "rollback" or (args.action == "verify" and report["base_revision"] != base):
            _expect(_published(api, job, base), "JOB_CONFLICT")
        else:
            _expect(report["base_revision"] == base, "JOB_CONFLICT")
        if args.action != "verify":
            if active == {"job_id": job, "revision": base + 1}:
                return active
            _expect(report["checked_record_id"] == f"function-{int(control['address'], 16):x}", "CHECK_CONTROL")
        _expect(active["revision"] == base and active["job_id"] != job, "JOB_CONFLICT")

    text = _question(args, client)
    # Reading stdin can block. Recheck the observation immediately before sending.
    _expect(_value(api.jobs.active()) == active and _value(api.jobs.status(job)) == report, "JOB_CONFLICT")
    request = (job, args.snapshot, receipt, client.query(text))
    if args.action == "search":
        result = _value(api.search(*request, limit=args.limit))
        _expect(result["publication"] == active, "JOB_CONFLICT")
        return result
    if args.action == "verify":
        return _value(api.verify(*request, expected_record=control))
    return _value(api.publish(*request, expected_record=control, expected_revision=base,
                              rollback=args.action == "rollback"))


@_operation
def run(args):
    try:
        client = _client(args)
        api = ProgramImport(args.state, args.store, client.profile, shared_vectors=args.shared_vectors)
        if args.action != "status":
            _counter(args.expected_revision)
        if args.action == "prepare":
            selection, _, pins, _ = _approval(args)
            return _prepare(args, api, selection, pins)
        return _dispatch(args, api, client)
    except EmbeddingError as exc:
        raise _Rejected(exc.code) from None


def main():
    try:
        args = arguments()
    except ValueError:
        reply = {"status": "error", "result": None, "error": {"code": "INVALID_ARGUMENT"}}
    else:
        reply = run(args)
    print(json.dumps(reply, allow_nan=False))
    if reply["status"] != "ok":
        return 1
    return 2 if args.action == "resume" and reply["result"]["state"] != "ready" else 0


if __name__ == "__main__":
    os.umask(0o077)
    raise SystemExit(main())
