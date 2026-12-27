"""Conformance checks for a portable snapshot. All examples use local, synthetic data."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import answers
import pytest

from common import spt_export
from common.spt_export import InvalidExport, verify
from common.write_export import write_export
from examples.evidence_export import sample


ROOT = Path(__file__).resolve().parents[1]
FIRST = "records/000001.jsonl"
SECOND = "records/000002.jsonl"
EVIDENCE = "evidence/source.bin"


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")


def refresh(root):
    """Isolate semantic failures by giving changed files a matching inventory."""
    manifest = load(root / "manifest.json")
    for item in manifest["artifacts"]:
        content = (root / item["path"]).read_bytes()
        item.update(sha256=hashlib.sha256(content).hexdigest(), size_bytes=len(content))
    save(root / "manifest.json", manifest)


def said(data=None, error=None):
    return answers.check({"schema": "spt.answer/1", "data_schema": "spt.snapshot/1" if data else None, "status": "error" if error else "ok",
                          "gaps": [], "next": None, "data": data, "error": error})


@pytest.fixture(scope="module")
def original(tmp_path_factory):
    path = tmp_path_factory.mktemp("example") / "snapshot"
    command = [sys.executable, "-m", "examples.evidence_export", str(path)]
    run = subprocess.run(command, cwd=ROOT, check=True, timeout=15, capture_output=True)
    expected = verify(path)
    assert json.loads(run.stdout) == said(data=expected)
    again = subprocess.run(command, cwd=ROOT, timeout=15, capture_output=True)
    assert again.returncode == 1 and not again.stderr
    assert json.loads(again.stdout) == said(error={"code": "TARGET_EXISTS", "message": "select a new output directory", "retry": "no"})
    assert verify(path) == expected
    return path


@pytest.fixture
def snapshot(original, tmp_path):
    return shutil.copytree(original, tmp_path / "snapshot")


def test_example_and_verifier_cli(snapshot):
    digest = hashlib.sha256((snapshot / "manifest.json").read_bytes()).hexdigest()
    expected = verify(snapshot, digest)
    assert expected == {
        "contract": "spt.export/1-draft", "manifest_sha256": digest,
        "record_count": 2, "part_count": 2,
    }
    first, second = load(snapshot / FIRST), load(snapshot / SECOND)
    assert first["data"]["temperature_c"] == 8
    offset = second["evidence"]["offset"]
    assert offset == len(first["text"].encode()) > len(first["text"])
    assert (snapshot / EVIDENCE).read_bytes()[offset:] == b"direction=N"
    assert second["basis"] == "derived"

    command = [sys.executable, "common/spt_export.py", str(snapshot), "--manifest-sha256"]
    for selected in [digest, "0" * 64]:
        process = subprocess.run(
            [*command, selected], cwd=ROOT, timeout=15, capture_output=True, text=True,
        )
        response = json.loads(process.stdout)
        assert process.stderr == ""
        if selected == digest:
            assert process.returncode == 0
            assert response == said(data=expected)
        else:
            assert process.returncode == 1
            assert response == said(error={"code": "INVALID_EXPORT", "message": "unexpected manifest digest", "retry": "no"})


def test_unfamiliar_producer_and_type(tmp_path):
    header, records = sample()
    header["producer"]["id"] = "bench.reader"
    header["coverage"]["expected"] = {"new.measurement": 2}
    for record, _ in records:
        record["record_type"] = "new.measurement"
    target = tmp_path / "batch"
    summary = write_export(target, header, iter(records))
    assert summary["record_count"] == 2 and summary["part_count"] == 1
    with pytest.raises(FileExistsError):
        write_export(target, header, records)
    assert verify(target) == summary


def test_last_short_part_preserves_order_and_offsets(tmp_path):
    header, _ = sample()
    header["coverage"]["expected"] = {"sample.reading": 257}
    target = tmp_path / "split"

    def readings():
        for index in range(257):
            text = f"Reading {index} °C"
            yield {
                "record_id": str(index), "record_type": "sample.reading",
                "text": text, "basis": "verbatim",
            }, text.encode()

    result = write_export(target, header, readings(), rows_per_part=128)
    assert (result["part_count"], result["record_count"]) == (3, 257)
    parts = load(target / "spt-export.json")["parts"]
    batches = [(target / path).read_bytes().splitlines() for path in parts]
    assert [len(batch) for batch in batches] == [128, 128, 1]
    assert [json.loads(line)["record_id"] for batch in batches for line in batch] == [
        str(index) for index in range(257)
    ]
    assert (target / EVIDENCE).read_bytes() == b"".join(raw for _, raw in readings())


@pytest.mark.parametrize("problem", ["partial", "empty", "incomplete"])
def test_failed_export_does_not_publish(tmp_path, problem):
    header, records = sample()
    if problem == "partial":
        header["coverage"].update(state="partial", omissions=["unavailable sensor"])
    elif problem == "empty":
        records.clear()
        header["coverage"]["expected"] = {"weather.reading": 0}
    else:
        records.pop()
    target = tmp_path / "incomplete"
    with pytest.raises(InvalidExport):
        write_export(target, header, records)
    assert not target.exists()


@pytest.mark.parametrize("problem", [
    "version", "job", "duplicate", "missing", "size", "checksum", "extra", "alias", "timestamp",
])
def test_inventory(snapshot, problem):
    path = snapshot / "manifest.json"
    manifest = load(path)
    entries = manifest["artifacts"]
    if problem == "version":
        manifest["schema_version"] = "2.0.0"
    elif problem == "job":
        manifest["job_id"] = "different"
    elif problem == "duplicate":
        entries.append(entries[0])
    elif problem == "missing":
        entries.pop()
    elif problem == "size":
        entries[0]["size_bytes"] += 1
    elif problem == "checksum":
        evidence = snapshot / EVIDENCE
        evidence.write_bytes(b"X" + evidence.read_bytes()[1:])
    elif problem == "extra":
        (snapshot / "extra.log").touch()
    elif problem == "alias":
        entries[0]["path"] = "../" + entries[0]["path"]
    else:
        manifest["generated_at"] = "20261213X12+00:00"
    save(path, manifest)
    with pytest.raises(InvalidExport):
        verify(snapshot)


@pytest.mark.parametrize("problem", ["symlink", "directory", "hardlink"])
def test_refuse_links_even_with_matching_bytes(snapshot, tmp_path, problem):
    item = snapshot / ("evidence" if problem == "directory" else EVIDENCE)
    other = item.rename(tmp_path / "other")
    if problem == "hardlink":
        os.link(other, item)
    else:
        item.symlink_to(other)
    with pytest.raises(InvalidExport, match="link|directory"):
        verify(snapshot)


@pytest.mark.parametrize("payload,reason", [
    (b"", "empty record part"),
    (b"\n", "blank or unfinished"),
    (b"{", "blank or unfinished"),
    (b"\xff\n", "invalid UTF-8"),
    (b'"{}"\n', "invalid record"),
    (b'{"a":1,"a":2}\n', "duplicate JSON key"),
])
def test_bad_encoding(snapshot, payload, reason):
    path = snapshot / FIRST
    path.write_bytes(payload)
    refresh(snapshot)
    with pytest.raises(InvalidExport, match=reason):
        verify(snapshot)


@pytest.mark.parametrize("token", [b"NaN", b"1e500", b'"\\ud800"'])
def test_invalid_values_in_optional_data(snapshot, token):
    path = snapshot / FIRST
    raw = path.read_bytes().replace(b'"temperature_c":8', b'"temperature_c":' + token)
    assert raw != path.read_bytes()
    path.write_bytes(raw)
    refresh(snapshot)
    with pytest.raises(InvalidExport, match="invalid UTF-8 JSON"):
        verify(snapshot)


def test_counts_must_use_integer_tokens(snapshot):
    path = snapshot / "spt-export.json"
    raw = path.read_bytes().replace(b'"weather.label":1', b'"weather.label":1.0000000000000001')
    assert raw != path.read_bytes()
    path.write_bytes(raw)
    refresh(snapshot)
    with pytest.raises(InvalidExport, match="integer counts"):
        verify(snapshot)


def test_size_must_use_integer_tokens(snapshot):
    path = snapshot / "manifest.json"
    manifest = load(path)
    entry = manifest["artifacts"][0]
    entry["size_bytes"] = float(entry["size_bytes"])
    save(path, manifest)
    with pytest.raises(InvalidExport, match="artifact size"):
        verify(snapshot)


def test_missing_directory(snapshot):
    (snapshot / "records").rename(snapshot.parent / "elsewhere")
    with pytest.raises(InvalidExport, match="missing directory"):
        verify(snapshot)


@pytest.mark.parametrize("job_id", [None, 123, "bad\0id"])
def test_writer_rejects_invalid_job_id(tmp_path, job_id):
    header, records = sample()
    header["job_id"] = job_id
    with pytest.raises(InvalidExport, match="invalid job ID"):
        write_export(tmp_path / "new", header, records)
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("problem,reason", [
    ("duplicate-id", "duplicate record"), ("overflow", "out of range"),
    ("changed-text", "verbatim text"), ("derived", "invalid record"),
    ("missing", "missing evidence"), ("traversal", "invalid record"),
    ("offset", "out of range"), ("multi-type", "unexpected record count"),
    ("contract", "invalid export header"), ("parts", "invalid export header"),
    ("omissions", "invalid export header"), ("unlisted", "unreferenced file"),
    ("newline", "unfinished record"), ("duplicate-key", "duplicate JSON key"),
])
def test_semantics_even_with_correct_hashes(snapshot, problem, reason):
    header = load(snapshot / "spt-export.json")
    first = load(snapshot / FIRST)
    second = load(snapshot / SECOND)
    if problem == "duplicate-id":
        second["record_id"] = first["record_id"]
    elif problem == "overflow":
        second["evidence"]["length"] += 1
    elif problem == "changed-text":
        first["text"] = first["text"].replace("8", "9")
    elif problem == "derived":
        del second["method"]
    elif problem == "missing":
        first["evidence"]["path"] = "evidence/absent.bin"
    elif problem == "traversal":
        first["evidence"]["path"] = "evidence/../source.bin"
    elif problem == "offset":
        second["evidence"]["offset"] += 1
    elif problem == "multi-type":
        header["coverage"]["expected"] = {"weather.label": 2}
    elif problem == "contract":
        header["contract"] = "spt.export/other"
    elif problem == "parts":
        header["parts"].append(FIRST)
    elif problem == "omissions":
        header["coverage"]["omissions"] = ["expected reading unavailable"]
    elif problem == "unlisted":
        header["parts"].pop()
    save(snapshot / FIRST, first)
    save(snapshot / SECOND, second)
    save(snapshot / "spt-export.json", header)
    if problem == "newline":
        path = snapshot / SECOND
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
    elif problem == "duplicate-key":
        path = snapshot / FIRST
        path.write_bytes(b'{"text":"discarded",' + path.read_bytes()[1:])
    refresh(snapshot)
    with pytest.raises(InvalidExport, match=reason):
        verify(snapshot)


def test_budget_precedes_decoding(snapshot, monkeypatch):
    monkeypatch.setattr(spt_export, "MAX_BYTES", 16)
    with pytest.raises(InvalidExport, match="budget"):
        verify(snapshot)
