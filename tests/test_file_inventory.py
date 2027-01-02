"""Exercise complete, relocatable transfer checks on synthetic files only."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

import jobs
from commands.file_jobs import inventory
from scripts.check_smoke_job import check_manifest
from scripts.file_jobs import Job


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/file_jobs.py"
RAW = Path("results/re-lightweight/raw")
INDEX = RAW / "inventory.jsonl"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, source, out, *extra, failure=None):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", RUNNER, command, "--input", source, "--artifacts", out, *extra],
        cwd=out.parent, capture_output=True, text=True, timeout=20, env={**os.environ, "JOB_ID": "files-test"},
    )
    assert proc.returncode == int(bool(failure)), (proc.stdout, proc.stderr)
    report = jobs.file_job(proc.stdout, out, proc.returncode)
    check_manifest(out, "files-test")
    assert report["job_id"] == "files-test" and report["tool"] == "re-lightweight"
    assert report["operation"] == command and report["exit_code"] == proc.returncode
    assert report["status"] == ("failure" if failure else "success")
    assert report["results"] == json.loads((out / RAW.parent / "tool-result.json").read_bytes())
    if command == "verify":
        assert report["verified"] is (not failure)
    if failure:
        assert failure in report["message"]
        assert report["file_count"] == report["total_bytes"] == 0
        assert "inventory_sha256" not in report and not list((out / RAW).iterdir())
    return report


def test_complete_tree_relocates_without_a_file_limit(tmp_path):
    source, out = tmp_path / "source", tmp_path / "sent"
    (source / "sub folder").mkdir(parents=True)
    names = [f"{i}.txt" for i in range(101)] + [".hidden", "sub folder/1.txt", "café"]
    for i, name in enumerate(names):
        (source / name).write_bytes(b"x" * i)
    report = run("inventory", source, out)
    rows = list(map(json.loads, (out / INDEX).read_bytes().splitlines()))
    assert report["file_count"] == len(names) and report["total_bytes"] == sum(range(len(names)))
    assert report["scope"] == "directory" and report["inspected"] is False
    assert report["inventory_sha256"] == sha(out / INDEX)
    assert [r["path"] for r in rows] == sorted(names)
    for row in rows:
        path = source / row["path"]
        assert row["sha256"] == sha(path) and row["size_bytes"] == path.stat().st_size
        assert row["file_count"] == len(names) and row["format"] == "spt.file-inventory/1"
        assert row["strings_path"] is row["mime_type"] is row["description"] is None
    moved = shutil.copytree(source, tmp_path / "other")
    expected = ["--inventory", out / INDEX, "--inventory-sha256", report["inventory_sha256"]]
    received = run("verify", moved, tmp_path / "verified", *expected)
    for key in ("file_count", "scope", "total_bytes", "inventory_sha256"):
        assert report[key] == received[key]
    assert run("inventory", moved, tmp_path / "again")["inventory_sha256"] == report["inventory_sha256"]
    (moved / "extra").touch()
    run("verify", moved, tmp_path / "extra", *expected, failure="Unexpected file: extra")
    (moved / "extra").unlink()
    (moved / ".hidden").unlink()
    run("verify", moved, tmp_path / "missing", *expected, failure="Missing file: .hidden")


def test_only_a_file_that_the_list_lacks_makes_a_job_incomplete(tmp_path, monkeypatch):
    (tmp_path / "source").write_bytes(b"x")
    # The loader says on stderr that there is no such library, and goes on.
    monkeypatch.setenv("LD_PRELOAD", "/nowhere/lib.so")
    run("inventory", tmp_path / "source", tmp_path / "out")
    monkeypatch.delenv("LD_PRELOAD")
    job = Job("re-lightweight", ROOT)
    job.prepare(SimpleNamespace(input=tmp_path / "source", artifacts=tmp_path / "other"), ROOT / "schemas", [])
    (job.raw / "link").symlink_to("/nowhere")
    with pytest.raises(Exception, match="Manifest incomplete"):
        job.finish(0, "x")
    assert not (tmp_path / "other/manifest.json").exists()


def test_single_file_rejects_wrong_digest_scope_name_and_changes(tmp_path):
    source, sent = tmp_path / "file.txt", tmp_path / "sent"
    source.write_text("abc")
    report = run("inventory", source, sent)
    assert report["scope"] == "file" and report["file_count"] == 1
    other = tmp_path / "copy"
    other.mkdir()
    target = other / source.name
    shutil.copyfile(source, target)
    args = ["--inventory", sent / INDEX, "--inventory-sha256", report["inventory_sha256"]]
    run("verify", target, tmp_path / "ok", *args)
    run("verify", target, tmp_path / "wrong", *args[:-1], "0" * 64, failure="Inventory digest mismatch")
    run("verify", other, tmp_path / "directory", *args, failure="input scope")
    target.write_text("ABC")
    run("verify", target, tmp_path / "changed", *args, failure="File digest mismatch")
    target.write_text("abc!")
    run("verify", target, tmp_path / "size", *args, failure="File size mismatch")
    renamed = target.rename(other / "renamed")
    run("verify", renamed, tmp_path / "name", *args, failure="Missing file")
    proc = subprocess.run([sys.executable, "-I", "-B", RUNNER, "verify", "--input", source, *args[:2],
                           "--artifacts", tmp_path / "unapproved"], capture_output=True, timeout=20)
    assert proc.returncode == 2 and json.loads(proc.stdout)["error"]["code"] == "INVALID_ARGUMENTS"
    assert not (tmp_path / "unapproved").exists()


def test_even_rehashed_malformed_or_incomplete_inventories_fail(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "one").touch()
    (source / "two").touch()
    scope, files = inventory._snapshot(source)
    inventory._create(tmp_path, scope, files, False)
    path = tmp_path / "inventory.jsonl"
    first, last = path.read_text().splitlines(keepends=True)
    invalid = ["", first, first + last.rstrip(), first * 2, first + "null\n", first + "{",
               first + last.replace("{", '{"path":"two",', 1)]
    for value in ("/root", "./two", "..", "a/../two", "a//two", "a\\two", "C:/two", "two\n", ""):
        invalid.append(first + json.dumps(dict(json.loads(last), path=value)) + "\n")
    for change in ({"file_count": 1}, {"size_bytes": True}, {"sha256": "0"},
                   {"strings_path": "../file"}, {"format": "unknown"}):
        invalid.append(first + json.dumps({**json.loads(last), **change}) + "\n")
    for text in invalid:
        path.write_text(text)
        with pytest.raises(ValueError):
            inventory._read(path, sha(path), scope)


def test_reject_unsafe_files_and_links(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    run("inventory", source, tmp_path / "empty", failure="No regular files")
    target = tmp_path / "outside"
    target.touch()
    link = source / "entry"
    link.symlink_to(target)
    run("inventory", source, tmp_path / "linked", failure="regular file without links")
    with pytest.raises(ValueError):
        inventory._read(link, sha(target), "file")
    link.unlink()
    link.hardlink_to(target)
    with pytest.raises(ValueError):
        inventory._snapshot(source)
    link.unlink()
    os.mkfifo(link)
    with pytest.raises(ValueError):
        inventory._snapshot(source)


@pytest.mark.parametrize("name,shown", [
    (b"unit\\x2dname", r"'sub/unit\\x2dname'"), (b"a\x01b", r"'sub/a\x01b'"), (b"caf\xe9", r"'sub/caf\udce9'"),
])
def test_a_refused_name_is_in_the_error(tmp_path, name, shown):
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "sub/plain").touch()
    with open(os.fsencode(source / "sub") + b"/" + name, "wb"):
        pass
    report = run("inventory", source, tmp_path / "out", failure=f"Unsupported path {shown}")
    assert report["file_count"] == 0


def test_the_guide_makes_a_plain_copy_of_a_tree_with_links(tmp_path):
    tree = tmp_path / "tree"
    (tree / "units").mkdir(parents=True)
    (tree / "one").write_text("same\n")
    (tree / "two").hardlink_to(tree / "one")
    (tree / "link").symlink_to("one")
    os.mkfifo(tree / "pipe")
    odd = ["units/a\\x2db", os.fsdecode(b"units/caf\xe9"), "units/c\x01d"]
    for name in odd:
        (tree / name).touch()
    text = (ROOT / "docs/tasks/file-inventory.md").read_text(encoding="utf-8")
    copy, = re.findall(r"^```bash\n(cp -r .*?)^```$", text, re.M | re.S)
    plain = tmp_path / "plain"
    proc = subprocess.run(["bash", "-euo", "pipefail", "-c", copy], capture_output=True, timeout=20,
                          env={"PATH": os.environ["PATH"], "tree": str(tree), "plain": str(plain)})
    assert proc.returncode == 0 and not proc.stderr, proc
    assert set(os.fsdecode(proc.stdout).splitlines()) == {f"{plain}/{name}" for name in ["link", "pipe", *odd]}
    for name in odd:
        (plain / name).unlink()
    assert run("inventory", plain, tmp_path / "out")["file_count"] == 2
    assert (tree / "link").is_symlink() and (tree / "one").stat().st_nlink == 2


def test_discard_staged_output_if_files_change(tmp_path, monkeypatch):
    source = tmp_path / "input"
    source.write_text("first")
    args = SimpleNamespace(command="inventory", input=source, inspect=False, artifacts=tmp_path / "out")
    job = Job("re-lightweight", ROOT)
    job.prepare(args, ROOT / "schemas", [])
    digest = inventory._digest

    def change_after_hash(path):
        value = digest(path)
        if path == source:
            path.write_text("second")
        return value

    monkeypatch.setattr(inventory, "_digest", change_after_hash)
    code, reply = inventory.execute(args, job)
    assert code == 1 and "Input changed" in reply["error"]["message"]
    assert not list(job.raw.iterdir())
    check_manifest(job.artifacts, job.job_id)


def test_regular_checks_work_without_inspection_utilities(tmp_path, monkeypatch):
    monkeypatch.setitem(inventory.SYSTEM, "PATH", str(tmp_path / "no-tools"))
    source = tmp_path / "example"
    source.write_text("A small sample.")
    scope, files = inventory._snapshot(source)
    with pytest.raises(ValueError, match="binutils"):
        inventory._create(tmp_path, scope, files, True)
    digest = inventory._create(tmp_path, scope, files, False)
    args = SimpleNamespace(inventory=tmp_path / "inventory.jsonl", inventory_sha256=digest)
    assert inventory._verify(args, scope, files) == digest


def test_inspect_keeps_the_image_result_for_a_single_text_sample(tmp_path):
    source, out = tmp_path / "sample.txt", tmp_path / "job"
    source.write_text("short\nThis line contains a sample.\n")
    report = run("inventory", source, out, "--inspect")
    assert report["file_count"] == 1
    row = json.loads((out / INDEX).read_bytes())
    assert row["path"] == source.name
    # The retired re-lightweight image gave these values and this text for the same file.
    before = dict(mime_type="text/plain", description="ASCII text", size_bytes=35,
                  sha256="b583a433090738ecc10e4960152ab83811dcf8c99388418b378cc4a38824f675")
    assert before == {key: row[key] for key in before}
    assert (out / RAW / row["strings_path"]).read_bytes() == b"This line contains a sample.\n"


def test_inspect_preserves_bounded_text_under_duplicate_basenames(tmp_path):
    source, out = tmp_path / "input", tmp_path / "sent"
    (source / "sub").mkdir(parents=True)
    lines = [f"Sample row {i}\n" for i in range(201)]
    (source / "note.txt").write_text("".join(lines))
    (source / "sub/note.txt").write_text("short\nA different example.\n")
    (source / "wide.txt").write_text("X" * (1024 * 1024 + 1) + "\n")
    report = run("inventory", source, out, "--inspect")
    assert report["inspected"] is True and report["file_count"] == 3
    a, b, c = map(json.loads, (out / INDEX).read_bytes().splitlines())
    assert a["mime_type"] == b["mime_type"] == "text/plain"
    assert a["description"] and b["description"] and a["strings_path"] != b["strings_path"]
    assert (out / RAW / a["strings_path"]).read_text() == "".join(lines[:200])
    assert (out / RAW / b["strings_path"]).read_text() == "A different example.\n"
    assert (out / RAW / c["strings_path"]).read_bytes() == b""
    assert [row["strings_truncated"] for row in (a, b, c)] == [True, False, True]
    assert jobs.lacks(report) == [("STRINGS_LEFT_OUT", 2)]
    run("verify", source, tmp_path / "received", "--inventory", out / INDEX,
        "--inventory-sha256", report["inventory_sha256"])
