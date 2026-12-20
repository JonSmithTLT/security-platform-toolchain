"""Offline source lookup against small local histories. No graph or server needed."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from commands import source_git, source_search
from scripts import qualify_gitnexus as sample


@pytest.fixture
def meter(tmp_path):
    first, second = sample.history(tmp_path)
    return tmp_path / "original", first, second


def lookup(repo, commit, **changes):
    args = dict(repo=repo, commit=commit, repository="spt-meter", query="meter_report")
    return source_search.search_source(**{**args, **changes})


def error(reply, code):
    assert reply == {"status": "error", "result": None,
                     "error": {"code": code, "message": source_search.MESSAGES[code]}}


def test_exact_citations_ignore_worktree_index_replace_refs_and_local_config(meter, monkeypatch):
    root, first, second = meter
    blob = sample.git(root, "rev-parse", f"{first}:src/meter.c")
    (root / "src/meter.c").write_text("meter_report is staged")
    sample.git(root, "add", "--all")
    (root / "src/meter.c").write_text("meter_report is edited")
    (root / "extra").write_text("meter_report is untracked")
    sample.git(root, "replace", first, second)
    (root / ".git/config").write_text("not a valid Git config\n")
    monkeypatch.setenv("GIT_OBJECT_DIRECTORY", str(root / "absent"))
    monkeypatch.setenv("GIT_DIR", str(root / "absent"))
    hit = lookup(root, first, query="return scale_reading(x);")
    assert hit["status"] == "ok" and hit["error"] is None
    assert hit["result"]["records"] == [
        dict(repository="spt-meter", commit=first, path="src/meter.c", blob=blob,
             line=11, text="    return scale_reading(x);")
    ]
    assert lookup(root, second, query="return scale_reading(x);")["status"] == "empty"
    assert lookup(root, second, query="return offset_reading(x);")["status"] == "ok"
    assert (root / "src/meter.c").read_text() == "meter_report is edited"


def test_same_name_and_exact_multiple_stop(meter):
    root, first, second = meter
    options = dict(path="src", limit=1)
    page = lookup(root, first, **options)["result"]
    assert page["source"] == {"repository": "spt-meter", "commit": first}
    assert page["coverage"]["complete"] and page["coverage"]["searched"] == 2
    assert page["records"][0]["path"] == "src/decoy.c" and page["records"][0]["line"] == 2
    cursor = page["page"]["next_cursor"]
    assert cursor and page["page"] == dict(offset=0, returned=1, limit=1, total=2, next_offset=1, next_cursor=cursor)
    next_page = lookup(root, first, cursor=cursor, **options)["result"]
    assert next_page["records"][0]["path"] == "src/meter.c" and next_page["records"][0]["line"] == 10
    assert next_page["page"] == dict(offset=1, returned=1, limit=1, total=2, next_offset=None, next_cursor=None)
    assert lookup(root, first, cursor=cursor, **options)["result"] == next_page
    for change in (dict(path=None), dict(repository="other"), dict(limit=5), dict(query="int"),
                   dict(cursor="2." + cursor.split(".")[1])):
        error(lookup(root, first, **{**options, "cursor": cursor, **change}), "INVALID_CURSOR")
    error(lookup(root, second, **options, cursor=cursor), "INVALID_CURSOR")
    error(lookup(root, first, path="src/missing.c"), "PATH_NOT_FOUND")
    assert lookup(root, first, path="src/meter.c")["result"]["page"]["total"] == 1


def test_literal_paths_exact_lines_and_short_final_page(meter):
    root, _, _ = meter
    name = ":(glob) β\t*\n?"
    data = "preface\r\n\tA.*β A.*β  \r\nA.*β\nA.*β\nAxyβ\na.*β".encode()
    (root / name).write_bytes(data)
    (root / "-other").write_bytes(data)
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "odd paths")
    commit = sample.git(root, "rev-parse", "HEAD")
    options = dict(path=name, query="A.*β", limit=2)
    result = lookup(root, commit, **options)["result"]
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
    assert [(r["path"], r["blob"], r["line"], r["text"]) for r in result["records"]] == [
        (name, blob, 2, "\tA.*β A.*β  "), (name, blob, 3, "A.*β")]
    assert result["page"]["total"] == 3
    last = lookup(root, commit, **options, cursor=result["page"]["next_cursor"])["result"]
    assert last["page"] == dict(offset=2, returned=1, limit=2, total=3, next_offset=None, next_cursor=None)
    assert last["records"][0]["line"] == 4
    assert lookup(root, commit, path="-other", query="Axyβ")["result"]["page"]["total"] == 1
    error(lookup(root, commit, path="src/*.c"), "PATH_NOT_FOUND")


def test_omissions_are_visible_and_never_followed(meter):
    root, first, _ = meter
    group = root / "other"
    group.mkdir()
    (group / "binary").write_bytes(b"needle\n\0")
    (group / "encoding").write_bytes(b"needle\n\xff")
    (group / os.fsdecode(b"bad-\xff")).write_text("needle")
    (group / "pointer").symlink_to("../src/meter.c")
    (group / "ok.txt").write_text("one line")
    sample.git(root, "add", "--all")
    sample.git(root, "update-index", "--add", "--cacheinfo", f"160000,{first},other/submodule")
    sample.git(root, "commit", "-qm", "additional file types")
    commit = sample.git(root, "rev-parse", "HEAD")
    for query in ("needle", "meter_report"):
        answer = lookup(root, commit, path="other", query=query)
        result = answer["result"]
        assert answer["status"] == "empty" and result["records"] == []
        assert result["page"] == dict(offset=0, returned=0, limit=5, total=0, next_offset=None, next_cursor=None)
        assert result["coverage"] == dict(
            entries=6, searched=1, complete=False, graph="not_used", bytes=24,
            skipped=dict(binary=1, non_utf8=1, path_encoding=1, symlink=1, gitlink=1))
    assert lookup(root, commit, query="one line")["result"]["coverage"]["complete"] is False
    assert lookup(root, commit, query="one line", path="other/ok.txt")["result"]["coverage"]["complete"]


def test_wrong_repository_commit_and_damaged_object(meter, tmp_path):
    root, first, _ = meter
    error(lookup(tmp_path, first), "REPOSITORY_UNAVAILABLE")
    error(lookup(root, "0" * 40), "COMMIT_UNAVAILABLE")
    oid = sample.git(root, "rev-parse", f"{first}:src/meter.c")
    error(lookup(root, oid), "COMMIT_UNAVAILABLE")
    alternates = root / ".git/objects/info/alternates"
    alternates.write_text("absent\n")
    error(lookup(root, first), "REPOSITORY_UNAVAILABLE")
    alternates.unlink()
    (root / ".git/objects" / oid[:2] / oid[2:]).unlink()
    error(lookup(root, first), "SOURCE_READ_FAILED")


def test_sha256_packed_objects(tmp_path):
    sample.git(tmp_path, "init", "-q", "--object-format=sha256")
    data = b"one\nmeter_report\n"
    (tmp_path / "demo.txt").write_bytes(data)
    sample.git(tmp_path, "add", "--all")
    sample.git(tmp_path, "commit", "-qm", "test identity")
    commit = sample.git(tmp_path, "rev-parse", "HEAD")
    sample.git(tmp_path, "repack", "-adq")
    blob = hashlib.sha256(b"blob %d\0" % len(data) + data).hexdigest()
    result = lookup(tmp_path, commit)["result"]
    assert len(commit) == 64
    assert result["records"] == [
        dict(repository="spt-meter", commit=commit, path="demo.txt", blob=blob, line=2, text="meter_report")]


def test_same_size_damaged_blob_cannot_give_a_false_miss(meter):
    root, first, _ = meter
    oid = sample.git(root, "rev-parse", f"{first}:src/meter.c")
    original = sample.SAMPLE.replace("CALLEE", "scale_reading")
    (root / "other.c").write_text(original.replace("meter_report", "METER_REPORT"))
    other = sample.git(root, "hash-object", "-w", "other.c")
    store = root / ".git/objects"
    os.replace(store / other[:2] / other[2:], store / oid[:2] / oid[2:])
    error(lookup(root, first, path="src/meter.c"), "SOURCE_READ_FAILED")


def test_bad_requests_never_launch_git(monkeypatch):
    monkeypatch.setattr(source_git, "blobs", lambda *args: pytest.fail("should reject before reading"))
    for key, values in {
        "commit": ("HEAD", "a" * 7, "A" * 40, "--help", None),
        "repository": ("", "a/b", "x" * 65),
        "limit": (0, 21, True, 1.0, "2"),
        "path": ("", "../src", "a/./b", "a//b", "/src", "src/", "a\0", "a" * 1025),
        "query": ("", "a\nb", "a\rb", "x\0", "β" * 129, "\udcff", []),
        "cursor": ("", 1, "1", "1." + "0" * 64),
    }.items():
        for value in values:
            request = dict(repo="unused", repository="test", commit="0" * 40, query="word")
            request[key] = value
            error(source_search.search_source(**request), "INVALID_CURSOR" if key == "cursor" else "INVALID_REQUEST")


def test_budgets_never_publish_a_partial_page(meter, monkeypatch):
    root, first, _ = meter
    for module, names in [(source_git, ["MAX_TREE", "MAX_BLOB", "MAX_BYTES", "MAX_ENTRIES"]),
                          (source_search, ["MAX_RESPONSE", "MAX_MATCHES", "MAX_LINE"])]:
        for name in names:
            with monkeypatch.context() as limits:
                limits.setattr(module, name, 1)
                error(lookup(root, first, limit=1), "SEARCH_LIMIT")
    monkeypatch.setattr(source_git, "SECONDS", 0)
    error(lookup(root, first), "SEARCH_TIMEOUT")


def test_transferred_cli_matches_python_and_rejects_invalid_selection(meter, tmp_path):
    root, first, _ = meter
    folder = tmp_path / "delivery"
    (folder / "commands").mkdir(parents=True)
    for module in (source_search, source_git):
        shutil.copyfile(module.__file__, folder / "commands" / Path(module.__file__).name)

    def call(*args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "-S", "-m", "commands.source_search", "--repo", str(root),
             "--repository", "spt-meter", "--commit", first, *args],
            cwd=folder, check=False, env=dict(PATH=os.defpath), capture_output=True, timeout=25,
        )
        assert result.returncode == expected and not result.stderr
        return json.loads(result.stdout)

    args = ("--query", "meter_report", "--limit", "1")
    first_page = call(*args)
    assert first_page == lookup(root, first, limit=1)
    cursor = first_page["result"]["page"]["next_cursor"]
    assert call(*args, "--cursor", cursor) == lookup(root, first, limit=1, cursor=cursor)
    assert call("--query=--absent")["status"] == "empty"
    error(call("--query", expected=1), "INVALID_REQUEST")
    error(call(*args, "--commit", first, expected=1), "INVALID_REQUEST")
    error(call(*args, "--cursor", "malformed", expected=1), "INVALID_CURSOR")
