#!/usr/bin/env python3
"""Check two locally loaded document images as the Linux receiving user."""

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import uuid
from pathlib import Path


DATASET, VERSION = "bulletins", "issue-7"
SOURCES = {
    "releases/notes.md": "The cobalt ferry resumes service on Tuesday.",
    "cobalt.txt": "The ivory ferry runs on Sunday.",
}
INGEST = "results/intel-ingest/raw"
INDEX = "results/rag-indexer/raw"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink(), f"missing file: {path}")
    info = path.stat()
    require((info.st_uid, info.st_gid) == (os.getuid(), os.getgid()) and
            os.access(path, os.R_OK | os.W_OK), f"check output ownership: {path}")
    return path.read_bytes()


def expect(data, **fields):
    for key, expected in fields.items():
        actual = data[key]
        require(type(actual) is type(expected) and actual == expected, f"unexpected {key}")


def run_job(command, tool, image, source, out, count, fail=False, input_mode="ro,Z"):
    ingest = tool == "intel-ingest"
    mount = "/intel" if ingest else "/incoming"
    job = "document-" + uuid.uuid4().hex[:12]
    settings = (["-e", f"INTEL_DATASET={DATASET}", "-e", f"INTEL_VERSION={VERSION}"]
                if ingest else ["-e", "RAG_INPUT=/incoming/chunks.jsonl"])
    # For the failed retry only, exercise the wrapper against a copy of prior results.
    out.mkdir(mode=0o700, exist_ok=fail)
    proc = subprocess.run(
        [*command, "-e", f"JOB_ID={job}", *settings, "-v", f"{source}:{mount}:{input_mode}",
         "-v", f"{out}:/artifacts:rw,Z", image],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60,
    )
    report = json.loads(read(out / "job-report.json"))
    status = "failure" if fail else "success"
    key = "chunk_count" if ingest else "document_count"
    require(proc.returncode == int(fail), f"{tool} returned {proc.returncode}")
    expect(report, tool=tool, job_id=job, status=status, exit_code=proc.returncode, **{key: count})
    if ingest:
        expect(report, dataset=DATASET, dataset_version=VERSION)
    result = json.loads(read(out / "results" / tool / "tool-result.json"))
    expect(result, tool=tool, status=status)
    expect(report, results=result)


def check_unreadable_directory(command, image, root):
    source = root / "access-input"
    closed = source / "closed"
    closed.mkdir(parents=True)
    (source / "public.md").write_text("A readable sibling.")
    (closed / "other.md").write_text("A second document.")
    # Label this disposable fixture once while both files are accessible.
    # A second recursive SELinux relabel could fail before the image runs.
    run_job(command, "intel-ingest", image, source, root / "readable", 2, input_mode="ro,z")
    out = root / "unreadable"
    mode = stat.S_IMODE(closed.stat().st_mode)
    try:
        closed.chmod(0o100)
        run_job(command, "intel-ingest", image, source, out, 0, fail=True, input_mode="ro")
        log = read(out / "logs/intel-ingest.log")
        require(b"[Errno 13]" in log and b"/intel/closed" in log, "expected a traversal failure")
        require(not any((out / INGEST).iterdir()), "published a partial import")
    finally:
        closed.chmod(mode)


def verify_chunks(source, raw):
    payload = read(raw / "chunks.jsonl")
    manifest = json.loads(read(raw / "ingest-manifest.json"))
    expect(manifest, dataset=DATASET, dataset_version=VERSION, file_count=len(SOURCES),
           chunk_count=len(SOURCES), chunks_sha256=sha(payload))
    expected = {}
    for name, text in SOURCES.items():
        require((source / name).read_bytes() == (text + "\n").encode(), "unexpected source")
        path = f"/intel/{name}"
        key = sha(f"{DATASET}|{VERSION}|{path}|1|{text}".encode())[:24]
        expected[key] = {"id": key, "dataset": DATASET, "dataset_version": VERSION,
                         "source_path": path, "chunk_index": 1, "text": text, "sha256": sha(text.encode())}
    chunks = [json.loads(line) for line in payload.splitlines()]
    require(len(chunks) == len(expected) and {row["id"] for row in chunks} == expected.keys(),
            "missing, duplicate or unexpected chunks")
    for row in chunks:
        expect(row, **expected[row["id"]])
    return payload, next(row for row in chunks if row["source_path"] == "/intel/releases/notes.md")


def query(command, image, raw, digest, phrase, status, save):
    # Only mount the persisted index. No document or JSONL input is available here.
    proc = subprocess.run(
        [*command, "-e", "ARTIFACTS_DIR=/tmp", "-v", f"{raw}:/saved:ro,Z", image,
         "search-documents", "--index", "/saved/rag-index.sqlite", "--chunks-sha256", digest,
         "--query", phrase],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60,
    )
    save.write_bytes(proc.stdout)
    reply = json.loads(proc.stdout)
    expect(reply, status=status)
    if status == "error":
        require(proc.returncode == 1 and reply["result"] is None, "expected a rejected query")
        expect(reply["error"], code="WRONG_INPUT")
        return
    require(proc.returncode == 0 and reply["error"] is None, "query failed")
    result = reply["result"]
    expect(result, input_sha256=digest)
    expect(result["page"], total=int(status == "ok"), offset=0, limit=10, next_offset=None)
    return result["records"]


def qualify(command, ingest_image, index_image, root):
    source, ingest, index = root / "input", root / "ingest", root / "index"
    for name, text in SOURCES.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
    run_job(command, "intel-ingest", ingest_image, source, ingest, 2)
    payload, selected = verify_chunks(source, ingest / INGEST)
    digest = sha(payload)
    run_job(command, "rag-indexer", index_image, ingest / INGEST, index, 2)
    raw = index / INDEX
    database = read(raw / "rag-index.sqlite")
    receipt = read(raw / "rag-index-manifest.json")
    expect(json.loads(receipt), input_sha256=digest, document_count=2)
    require(read(ingest / INGEST / "chunks.jsonl") == payload, "input was modified")

    hit, = query(command, index_image, raw, digest, "cobalt", "ok", root / "hit.json")
    expect(hit, **{key: selected[key] for key in (
        "id", "dataset", "dataset_version", "source_path", "chunk_index", "text", "sha256")})
    missing = query(command, index_image, raw, digest, "saffron", "empty", root / "empty.json")
    require(missing == [], "unexpected match")
    query(command, index_image, raw, sha(b"stale"), "cobalt", "error", root / "wrong-input.json")

    empty = root / "empty-input"
    empty.mkdir()
    run_job(command, "intel-ingest", ingest_image, empty, root / "no-documents", 0, fail=True)
    check_unreadable_directory(command, ingest_image, root)
    run_job(command, "rag-indexer", index_image, empty, root / "no-chunks", 0, fail=True)
    broken = root / "bad-input"
    broken.mkdir()
    (broken / "chunks.jsonl").write_bytes(payload + b"{\n")
    retry = root / "retry"
    shutil.copytree(raw, retry / INDEX)
    run_job(command, "rag-indexer", index_image, broken, retry, 0, fail=True)
    require(read(retry / INDEX / "rag-index.sqlite") == database and
            read(retry / INDEX / "rag-index-manifest.json") == receipt, "lost the prior index")
    retained = query(command, index_image, retry / INDEX, digest, "cobalt", "ok", root / "retained.json")
    require(retained == [hit], "previous hit changed")
    print(f"Verified {hit['source_path']} ({VERSION}) | {hit['text']}")
    print(f"Checks passed. Inspect {root / 'hit.json'} and {root / 'retry/job-report.json'}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("docker", "podman"), required=True)
    parser.add_argument("--output", type=Path, required=True, help="new directory for inputs and reports")
    parser.add_argument("ingest_image")
    parser.add_argument("index_image")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("use a non-root receiving user")
    for image in (args.ingest_image, args.index_image):
        if not image or image.startswith("-") or any(c.isspace() for c in image):
            parser.error("expected a local image reference")
    identity = (["--userns=keep-id:uid=1001,gid=1001"] if args.engine == "podman" else
                ["--user", f"{os.getuid()}:{os.getgid()}"])
    command = [
        args.engine, "run", "--rm", "--pull=never", "--network=none", "--read-only", *identity,
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec",
    ]
    try:
        require(not args.output.is_symlink(), "choose a new output directory")
        output = args.output.resolve()
        require(":" not in str(output), "use an output path without a colon")
        output.mkdir(mode=0o700)
        qualify(command, args.ingest_image, args.index_image, output)
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"Document qualification failed: {exc}") from exc


if __name__ == "__main__":
    main()
