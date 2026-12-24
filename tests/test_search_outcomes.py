"""Exercise the document workers through the file jobs and the query worker with real SQLite FTS5."""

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

from scripts import qualify_file_jobs as proof


ROOT = Path(__file__).resolve().parents[1]
JOBS = ROOT / "scripts/file_jobs.py"
SEARCH = ROOT / "commands/file_jobs/workers/search-documents.py"
EXAMPLES = {"ingest": ROOT / "examples/ingest-documents", "index": ROOT / "examples/index-documents"}


def read(path):
    return json.loads(path.read_bytes(), parse_constant=pytest.fail)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(name, out, source, count, dataset=proof.DATASET, version=proof.VERSION):
    tool, key = ("intel-ingest", "chunk_count") if name == "ingest" else ("rag-indexer", "document_count")
    if name == "ingest":
        command = ["export", "--dataset", dataset, "--version", version]
    else:
        command = ["index", "--chunks-sha256", digest(source) if source.is_file() else "0" * 64]
    job = f"example-{name}-{count}"
    proc = subprocess.run([sys.executable, "-I", "-B", JOBS, *command, "--input", source, "--artifacts", out],
                          capture_output=True, text=True, timeout=20, env={**os.environ, "JOB_ID": job})
    assert proc.returncode == (0 if count else 1), proc.stdout
    report = read(out / "job-report.json")
    assert (report["tool"], report["job_id"], report["exit_code"], report[key]) == (
        tool, job, proc.returncode, count,
    )
    assert report["status"] == report["results"]["status"] == ("success" if count else "failure")
    folder = out / "results" / tool
    assert read(folder / "tool-result.json") == report["results"]
    names = ("chunks.jsonl", "ingest-manifest.json") if name == "ingest" else (
        "rag-index.sqlite", "rag-index-manifest.json")
    for item in names:
        assert (folder / "raw" / item).is_file() == bool(count)
    return folder / "raw"


def query(database, sha, phrase, *options, error=None):
    result = subprocess.run(
        [sys.executable, str(SEARCH), "--index", str(database), "--chunks-sha256", sha,
         "--query", phrase, *options], capture_output=True, text=True, timeout=10,
    )
    reply = json.loads(result.stdout)
    if error:
        assert result.returncode == 1 and reply["status"] == "error"
        assert reply["result"] is None and reply["error"]["code"] == error
        return
    assert result.returncode == 0 and reply["error"] is None
    data = reply["result"]
    assert reply["status"] == ("ok" if data["records"] else "empty")
    assert data["input_sha256"] == sha
    return data


def test_real_search_returns_the_selected_text_and_source(tmp_path):
    source = tmp_path / 'input "folder"'
    source.mkdir()
    note = source / "notes.md"
    sentence = proof.SOURCES["releases/notes.md"]
    # Put the expected hit in the second chunk. The other file only has the token in its path.
    note.write_text("x" * 2400 + sentence + "\n", encoding="utf-8")
    (source / "cobalt.txt").write_text(proof.SOURCES["cobalt.txt"], encoding="utf-8")
    ingest = run("ingest", tmp_path / "ingest", source, 3)
    chunks = ingest / "chunks.jsonl"
    sha = digest(chunks)
    assert read(ingest / "ingest-manifest.json")["chunks_sha256"] == sha
    index = run("index", tmp_path / "index", chunks, 3)
    assert read(index / "rag-index-manifest.json")["input_sha256"] == digest(chunks) == sha

    # Reopen the database by itself in new processes.
    saved = tmp_path / "saved #1.sqlite"
    shutil.copyfile(index / "rag-index.sqlite", saved)
    saved.chmod(0o400)
    before = digest(saved)
    hit, = query(saved, sha, "COBALT")["records"]
    rows = map(json.loads, chunks.read_bytes().splitlines())
    row, = [item for item in rows if item["id"] == hit["id"]]
    assert hit == {key: value for key, value in row.items() if key != "imported_at"}
    assert (hit["source_path"], hit["dataset"], hit["dataset_version"]) == (str(note), "bulletins", "issue-7")
    assert hit["chunk_index"] == 2 and hit["text"] == note.read_text()[2400:].strip() == sentence
    assert hit["sha256"] == hashlib.sha256(sentence.encode()).hexdigest()
    assert query(saved, sha, "cobalt ferry")["records"] == [hit]
    assert query(saved, sha, "cobalt OR ivory")["records"] == []  # literal phrase
    assert query(saved, sha, "saffron")["records"] == []
    first = query(saved, sha, "ferry", "--limit", "1")
    assert first["page"] == {"offset": 0, "limit": 1, "next_offset": 1, "total": 2}
    assert first["records"][0]["id"] != hit["id"]
    second = query(saved, sha, "ferry", "--limit", "1", "--offset", "1")
    assert second["records"] == [hit] and second["page"]["next_offset"] is None
    query(saved, "0" * 64, "ferry", error="WRONG_INPUT")
    assert digest(saved) == before


def test_examples_pass_and_fail(tmp_path):
    for name in ("ingest", "index"):
        accept = EXAMPLES[name] / ("accepted/releases/notes.md" if name == "ingest" else "accepted/chunks.jsonl")
        reject = EXAMPLES[name] / ("rejected/empty.txt" if name == "ingest" else "rejected/chunks.jsonl")
        raw = run(name, tmp_path / name, accept, 1)
        run(name, tmp_path / f"{name}-rejected", reject, 0)
    accepted = EXAMPLES["index"] / "accepted/chunks.jsonl"
    hit, = query(raw / "rag-index.sqlite", digest(accepted), "cobalt")["records"]
    assert hit == read(accepted)
    assert hit["text"] == (EXAMPLES["ingest"] / "accepted/releases/notes.md").read_text().strip()


@pytest.mark.parametrize("dataset,version", [("true", "001"), ("NaN", "null"), ("1e2", "NaN")])
def test_dataset_labels_remain_strings_in_the_report(tmp_path, dataset, version):
    out = tmp_path / "ingest"
    raw = run("ingest", out, EXAMPLES["ingest"] / "accepted/releases/notes.md", 1, dataset, version)
    for record in (read(out / "job-report.json"), read(raw / "ingest-manifest.json"),
                   read(raw / "chunks.jsonl")):
        assert (record["dataset"], record["dataset_version"]) == (dataset, version)


@pytest.mark.parametrize("name", ["ingest", "index"])
def test_empty_or_missing_input_is_a_failed_job(tmp_path, name):
    source = tmp_path / "empty"
    if name == "ingest":
        source.mkdir()
        (source / "ignored.html").write_text("outside the selected suffixes")
        (source / "blank.md").write_text("    \n")
    else:
        source.write_bytes(b"\n  \n")
    for path in (source, tmp_path / "missing"):
        raw = run(name, tmp_path / f"out-{path.name}", path, 0)
        assert not any(raw.iterdir())


def test_bad_utf8_after_good_document_cannot_publish_a_prefix(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.md").write_text("first")
    (source / "b.txt").write_bytes(b"\xff")
    raw = run("ingest", tmp_path / "out", source, 0)
    assert not any(raw.iterdir())


@pytest.mark.parametrize("link", ["root", "ancestor", "file", "directory", "dangling"])
def test_linked_inputs_cannot_publish_a_partial_import(tmp_path, link):
    source = tmp_path / "source"
    source.mkdir()
    (source / "notes.md").write_text("readable sibling")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "other.md").write_text("outside the selection")
    if link in ("root", "ancestor"):
        alias = tmp_path / "alias"
        alias.symlink_to(outside)
        source = alias if link == "root" else alias / "other.md"
    elif link == "directory":
        (source / "more").symlink_to(outside)
    else:
        (source / "more.md").symlink_to(outside / ("other.md" if link == "file" else "missing"))

    out = tmp_path / "out"
    raw = run("ingest", out, source, 0)
    assert not any(raw.iterdir())
    assert "symbolic link" in (out / "logs/intel-ingest.log").read_text()


@pytest.mark.parametrize("invalid", [
    b"{", b"[]", {}, {"id": ""}, {"text": " "}, {"chunk_index": True},
    {"dataset_version": ""}, {"sha256": "0" * 64},
])
def test_bad_line_fails_and_leaves_the_earlier_database(tmp_path, invalid):
    accepted = EXAMPLES["index"] / "accepted/chunks.jsonl"
    raw = run("index", tmp_path / "index", accepted, 1)
    before = {file.name: digest(file) for file in raw.iterdir()}
    if isinstance(invalid, dict):
        # An unchanged copy duplicates the original ID.
        row = {**read(accepted), **({"id": "other"} if invalid else {}), **invalid}
        invalid = json.dumps(row).encode()
    chunks = tmp_path / "invalid.jsonl"
    chunks.write_bytes(accepted.read_bytes().rstrip() + b"\n" + invalid + b"\n")
    assert not any(run("index", tmp_path / "retry", chunks, 0).iterdir())
    # The file job refuses an existing folder, so run the worker itself over the earlier database.
    worker = subprocess.run(
        [sys.executable, "-I", "-B", str(ROOT / "commands/file_jobs/workers/rag-indexer.py"), f"--input={chunks}",
         "--sqlite-out", str(raw / "rag-index.sqlite"), "--manifest-out", str(raw / "rag-index-manifest.json")],
        capture_output=True, text=True, timeout=20,
    )
    assert worker.returncode == 1, worker.stderr
    assert before == {file.name: digest(file) for file in raw.iterdir()}


def test_old_or_damaged_database_cannot_return_a_hit(tmp_path):
    accepted = EXAMPLES["index"] / "accepted/chunks.jsonl"
    sha = digest(accepted)
    absent = tmp_path / "missing.sqlite"
    query(absent, sha, "ferry", error="INDEX_UNAVAILABLE")
    assert not absent.exists()
    with closing(sqlite3.connect(absent)) as old:
        old.execute("CREATE VIRTUAL TABLE docs USING fts5(id,dataset,source_path,text)")
    query(absent, sha, "ferry", error="REBUILD_REQUIRED")

    raw = run("index", tmp_path / "index", accepted, 1)
    db = raw / "rag-index.sqlite"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("DELETE FROM metadata")
    query(db, sha, "ferry", error="INVALID_EVIDENCE")


@pytest.mark.parametrize("option", [("--limit", "0"), ("--limit", "21"), ("--offset", "-1")])
def test_page_bounds_are_structured_errors(tmp_path, option):
    query(tmp_path / "missing", "a" * 64, "ferry", *option, error="INVALID_ARGUMENTS")
