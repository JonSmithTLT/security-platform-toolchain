"""Check local file jobs against the workers they reuse and real SQLite FTS5."""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/file_jobs.py"
INGEST = Path("results/intel-ingest/raw")
INDEX = Path("results/rag-indexer/raw")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def run(*args, fail=False, no_sqlite=False):
    command = [sys.executable, "-I", "-B"]
    if no_sqlite:
        command += ["-c", "import runpy, sys; sys.modules['sqlite3'] = None; "
                    "runpy.run_path(sys.argv.pop(1), run_name='__main__')"]
    proc = subprocess.run(
        [*command, RUNNER, *args], capture_output=True, text=True, timeout=20,
        env={**os.environ, "JOB_ID": "file-example"},
    )
    assert proc.returncode == int(fail), (proc.stdout, proc.stderr)
    return proc.stdout


def job(out, source, *, sha=None, fail=False, no_sqlite=False):
    if sha is None:
        name, folder = "chunk_count", INGEST
        cmd = ["export", "--dataset", "true", "--version", "001"]
    else:
        name, folder = "document_count", INDEX
        cmd = ["index", "--chunks-sha256", sha]
    run(*cmd, "--artifacts", out, "--input", source, fail=fail, no_sqlite=no_sqlite)
    report = read(out / "job-report.json")
    assert report["job_id"] == "file-example" and report["exit_code"] == int(fail)
    assert report["status"] == report["results"]["status"] == ("failure" if fail else "success")
    assert report["results"] == read(out / folder.parent / "tool-result.json")
    if fail:
        assert report[name] == 0 and not list((out / folder).iterdir())
    else:
        assert report[name] > 0
    return report


def query(database, db_sha, sha, phrase, *options, error=None, no_sqlite=False):
    output = run("query", "--index", database, "--index-sha256", db_sha,
                 "--chunks-sha256", sha, "--query", phrase, *options,
                 fail=bool(error), no_sqlite=no_sqlite)
    reply = json.loads(output)
    if error:
        assert reply["status"] == "error" and reply["result"] is None
        assert reply["error"]["code"] == error
        return
    result = reply["result"]
    assert reply["error"] is None and result["input_sha256"] == sha
    assert reply["status"] == ("ok" if result["records"] else "empty")
    return result


def rows(path):
    result = [json.loads(line) for line in path.read_bytes().splitlines()]
    for row in result:
        del row["imported_at"]
    return result


def worker(name, *args):
    subprocess.run([sys.executable, "-I", "-B", ROOT / "commands/file_jobs/workers" / f"{name}.py", *args],
                   check=True, capture_output=True, timeout=20)


def test_transfer_and_reopen_match_the_workers(tmp_path):
    source = tmp_path / "release #1"
    source.mkdir()
    (source / "cobalt.txt").write_text("Only a filename match.", encoding="utf-8")
    note = source / "guide.md"
    sentence = "Cobalt ferry\nTuesday."
    original = ("ferry " + "Ω" * 2394) * 20 + "Cobalt ferry  \r\nTuesday.\r\n"
    note.write_bytes(original.encode())
    export, indexed = tmp_path / "export", tmp_path / "indexed"
    report = job(export, source, no_sqlite=True)
    chunks = export / INGEST / "chunks.jsonl"
    sha = digest(chunks)
    assert report["chunks_sha256"] == read(chunks.with_name("ingest-manifest.json"))["chunks_sha256"] == sha
    assert (report["dataset"], report["dataset_version"], report["chunk_count"]) == ("true", "001", 22)
    assert note.read_bytes() == original.encode()
    old = tmp_path / "worker"
    old.mkdir()
    worker("intel-ingest", f"--input={source}", "--dataset=true", "--version=001",
           "--chunks-out", old / "chunks.jsonl", "--manifest-out", old / "ingest-manifest.json")
    expected = rows(old / "chunks.jsonl")
    assert rows(chunks) == expected

    indexed_report = job(indexed, chunks, sha=sha)
    database = indexed / INDEX / "rag-index.sqlite"
    receipt = read(database.with_name("rag-index-manifest.json"))
    db_sha = digest(database)
    assert receipt["index"] == str(database)
    assert indexed_report["index_sha256"] == db_sha and indexed_report["input_sha256"] == sha
    assert receipt["input_sha256"] == sha and indexed_report["document_count"] == 22
    worker("rag-indexer", f"--input={chunks}", "--sqlite-out", old / "rag-index.sqlite",
           "--manifest-out", old / "rag-index-manifest.json")
    assert read(old / "rag-index-manifest.json")["document_count"] == indexed_report["document_count"]

    # A receiver only needs the selected database and both approved digests.
    saved = tmp_path / "read only #1.sqlite"
    shutil.copyfile(database, saved)
    saved.chmod(0o400)
    source.rename(tmp_path / "disconnected")
    export.rename(tmp_path / "detached")
    hit, = query(saved, db_sha, sha, "cobalt")["records"]
    assert hit == expected[-1]
    assert (hit["source_path"], hit["chunk_index"], hit["text"]) == (str(note), 21, sentence)
    assert hit["sha256"] == hashlib.sha256(sentence.encode()).hexdigest()
    assert query(saved, db_sha, sha, "absent")["records"] == []

    first = query(saved, db_sha, sha, "ferry", "--limit", "20")
    assert first["page"] == {"offset": 0, "limit": 20, "total": 21, "next_offset": 20}
    last = query(saved, db_sha, sha, "ferry", "--limit", "20", "--offset", str(first["page"]["next_offset"]))
    assert last["page"] == {"offset": 20, "limit": 20, "total": 21, "next_offset": None}
    assert first["records"] + last["records"] == expected[1:]
    assert digest(saved) == db_sha


@pytest.mark.parametrize("bad", [b"", b"\xff"])
def test_failed_export_publishes_no_partial_pair(tmp_path, bad):
    source = tmp_path / "source"
    source.mkdir()
    if bad:
        (source / "a.txt").write_text("readable prefix")
    (source / "z.txt").write_bytes(bad)
    job(tmp_path / "failed", source, fail=True)


def test_failure_controls_preserve_last_verified_result(tmp_path):
    source = tmp_path / "approved.jsonl"
    source.write_bytes((ROOT / "examples/index-documents/accepted/chunks.jsonl").read_bytes())
    sha = digest(source)
    out = tmp_path / "good"
    db_sha = job(out, source, sha=sha)["index_sha256"]
    database = out / INDEX / "rag-index.sqlite"
    source.write_bytes(source.read_bytes().rstrip() + b"\n{\n")
    job(tmp_path / "stale", source, sha=sha, fail=True)
    job(tmp_path / "partial", source, sha=digest(source), fail=True)
    query(database, db_sha, digest(source), "cobalt", error="WRONG_INPUT")
    query(database, db_sha, sha, "cobalt", "--limit", "21", error="INVALID_ARGUMENTS")
    query(database, db_sha, sha, "cobalt", no_sqlite=True, error="FTS5_UNAVAILABLE")
    damaged = tmp_path / "damaged.sqlite"
    shutil.copyfile(database, damaged)
    with closing(sqlite3.connect(damaged)) as db, db:
        db.execute("DELETE FROM docs")
    # A damaged index must not look like an honest zero-hit answer.
    query(damaged, db_sha, sha, "cobalt", error="INDEX_MISMATCH")
    assert query(database, db_sha, sha, "cobalt")["records"][0]["dataset_version"] == "issue-7"
    assert digest(database) == db_sha


def test_an_export_names_the_files_it_leaves_out(tmp_path):
    source = tmp_path / "mixed"
    (source / "deep").mkdir(parents=True)
    (source / "notes.md").write_text("The cobalt ferry.")
    for name in ("manual.pdf", "guide.RST", "deep/page.html", "deep/old.html", "LICENSE"):
        (source / name).write_text("text that is not exported")
    (source / "blank.txt").write_text(" \n")
    out = tmp_path / "out"
    reply = json.loads(run("export", "--dataset", "d", "--version", "1", "--artifacts", out, "--input", source))
    report = read(out / "job-report.json")
    types = "2 .html, 1 .pdf, 1 .rst, 1 .txt, 1 no extension"
    assert (report["status"], report["chunk_count"], report["file_count"]) == ("success", 1, 2)
    assert (report["skipped_count"], report["skipped_types"]) == (6, types)
    expected = [("LICENSE", "unsupported_type"), ("blank.txt", "no_text"), ("deep/old.html", "unsupported_type"),
                ("deep/page.html", "unsupported_type"), ("guide.RST", "unsupported_type"),
                ("manual.pdf", "unsupported_type")]
    listed = [(str(Path(item["path"]).relative_to(source)), item["reason"]) for item in report["skipped_files"]]
    assert listed == expected
    manifest = out / INGEST / "ingest-manifest.json"
    assert read(manifest)["skipped_files"] == report["skipped_files"]
    assert reply["result"]["warning"] == f"6 files are not in the export: {types}. See skipped_files in {manifest}."
    assert "left out 6 files" in (out / "logs/intel-ingest.log").read_text()

    for name in ("manual.pdf", "guide.RST", "deep/page.html", "deep/old.html", "LICENSE", "blank.txt"):
        (source / name).unlink()
    clean = tmp_path / "clean"
    reply = json.loads(run("export", "--dataset", "d", "--version", "1", "--artifacts", clean, "--input", source))
    assert "warning" not in reply["result"] and read(clean / "job-report.json")["skipped_count"] == 0

    (source / "notes.md").rename(source / "notes.pdf")
    job(tmp_path / "none", source, fail=True)
    assert "found only 1 .pdf" in (tmp_path / "none/logs/intel-ingest.log").read_text()


def test_the_report_lists_a_bounded_number_of_left_out_files(tmp_path):
    source = tmp_path / "many"
    source.mkdir()
    (source / "a.md").write_text("text")
    for number in range(103):
        (source / f"{number}.pdf").touch()
    report = job(tmp_path / "out", source)
    assert report["skipped_count"] == 103 and len(report["skipped_files"]) == 100
    assert len(read(tmp_path / "out" / INGEST / "ingest-manifest.json")["skipped_files"]) == 103
