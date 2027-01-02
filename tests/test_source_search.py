"""Offline source lookup against small local histories. No graph or server needed."""

import hashlib
import itertools
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from commands import answer, command_help, source_answer, source_git, source_search
from containers import source_sample as sample
from tests import answers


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


def told(reply, code):
    """The same error as the command line gives it. A mistake in the options themselves comes with a call that works."""
    if "This works:" in str(reply["error"]):
        assert (reply["status"], reply["error"]["code"], reply["data"]) == ("error", code, None)
        return
    assert reply == source_answer.searched(source_search._error(code), {})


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
            entries=6, searched=1, complete=False, graph="not_used", bytes=24, links_elsewhere=1,
            skipped=dict(binary=1, non_utf8=1, path_encoding=1, symlink=1, gitlink=1),
            submodules=[dict(path="other/submodule", commit=first, searched=False, reason="unavailable")])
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
    monkeypatch.setattr(source_git, "listing", lambda *args: pytest.fail("should reject before reading"))
    monkeypatch.setattr(source_git, "grep", lambda *args, **kw: pytest.fail("should reject before reading"))
    for key, values in {
        "commit": ("HEAD", "a" * 7, "A" * 40, "--help", None),
        "repository": ("", "a//b", "a/../b", "/a", "a/", "a/.b", "a/b/c/d/e", "x" * 65, "a/" + "x" * 65),
        "limit": (0, 21, True, 1.0, "2"),
        "path": ("", "../src", "a/./b", "a//b", "/src", "src/", "a\0", "a" * 1025),
        "query": ("", "a\nb", "a\rb", "x\0", "β" * 129, "\udcff", [], ("a",), ["a", "a"], ["a", ""],
                  ["a", 1], ["a", ["b"]], ["a", "x\n"], [str(n) for n in range(9)]),
        "mode": ("", "glob", "REGEX", None, 1, ["regex"]),
        "ignore_case": (1, "true", None),
        "word": (0, "false", None),
        "cursor": ("", 1, "1", "1." + "0" * 64),
    }.items():
        for value, mode in itertools.product(values, source_search.MODES):
            request = dict(repo="unused", repository="test", commit="0" * 40, query="word", mode=mode)
            request[key] = value
            error(source_search.search_source(**request), "INVALID_CURSOR" if key == "cursor" else "INVALID_ARGUMENTS")


def limit(monkeypatch, **changes):
    monkeypatch.setattr(source_search, "LIMITS", source_search.LIMITS._replace(**changes))


def test_budgets_never_publish_a_partial_page(meter, monkeypatch):
    root, first, _ = meter
    for change in (dict(entries=1), dict(tree=1), dict(bytes=1)):
        with monkeypatch.context() as limits:
            limit(limits, **change)
            error(lookup(root, first, limit=1), "SEARCH_LIMIT")
            error(lookup(root, first, limit=1, mode="regex", query=["meter_report", "x"]), "SEARCH_LIMIT")
    with monkeypatch.context() as limits:
        limits.setattr(source_search, "MAX_RESPONSE", 1)
        error(lookup(root, first, limit=1), "SEARCH_LIMIT")
    # Lines count once however many queries match them.
    several = ["meter_report", "return scale", "int x"]
    for mode in source_search.MODES:
        assert lookup(root, first, query=several, mode=mode)["result"]["page"]["total"] == 5
    monkeypatch.setattr(source_git, "SECONDS", 0)
    error(lookup(root, first), "SEARCH_TIMEOUT")
    error(lookup(root, first, mode="regex"), "SEARCH_TIMEOUT")


@pytest.fixture
def wide(tmp_path):
    """Many files in several folders, with lines and files that a small reader would refuse."""
    root, expected = tmp_path / "wide", []
    for number in range(60):
        path = root / f"{'abc'[number // 20]}/{number:02}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [f"line {line} {'needle' if line % (number + 2) == 0 else 'hay'}" for line in range(40)]
        path.write_text("\n".join(lines) + "\n" * (number % 2))
        expected += [(f"{path.parent.name}/{path.name}", line + 1, None) for line in range(0, 40, number + 2)]
    sample.git(root, "init", "-q")
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "wide")
    return root, sample.git(root, "rev-parse", "HEAD"), expected


@pytest.mark.parametrize("mode", source_search.MODES)
def test_parts_and_pages_give_every_line_once_and_in_order(wide, monkeypatch, mode):
    root, commit, expected = wide
    for files, size in ((1000, 1 << 20), (7, 1 << 20), (1, 1), (1000, 1500)):
        monkeypatch.setattr(source_search, "PART_FILES", files)
        monkeypatch.setattr(source_search, "PART", size)
        found, cursor = [], None
        while True:
            reply = lookup(root, commit, query="needle", mode=mode, limit=20, cursor=cursor)
            found += rows(reply)
            assert reply["result"]["page"]["total"] == len(expected) and reply["result"]["coverage"]["complete"]
            cursor = reply["result"]["page"]["next_cursor"]
            if cursor is None:
                break
        assert found == expected


@pytest.mark.parametrize("mode", source_search.MODES)
def test_a_search_that_runs_out_of_time_gives_what_it_has_and_names_the_rest(wide, monkeypatch, mode):
    root, commit, expected = wide
    monkeypatch.setattr(source_search, "PART_FILES", 10)
    real = source_git.read

    def slow(part, deadline):
        # The part from b/30 on has no time left. Later ones may be done already, and must not count.
        source_git.check(part[0][1] != "b/30.txt", "SEARCH_TIMEOUT")
        return real(part, deadline)

    monkeypatch.setattr(source_git, "read", slow)
    reply = lookup(root, commit, query="needle", mode=mode, limit=20)
    reached = [row for row in expected if row[0] < "b/30"]
    coverage = reply["result"]["coverage"]
    assert rows(reply) == expected[:20] and reply["result"]["page"]["total"] == len(reached)
    assert coverage["complete"] is False and coverage["skipped"]["not_reached"] == 30 and coverage["searched"] == 30
    assert coverage["not_reached"] == {"files": 30, "start": "b/30.txt"}
    assert coverage["bytes"] == sum((root / name).stat().st_size for name in sorted({f"{'abc'[n // 20]}/{n:02}.txt" for n in range(30)}))
    fine, text = source_search.plain_search(root, commit, "needle", repository="wide", mode=mode)
    assert fine and ("NOT COMPLETE: the time ran out. 30 of 60 files were not searched. To go on, send the same "
                     "search with start b/30.txt and no offset. In the files searched so far:") in text
    # A miss must not read like a complete one either.
    assert lookup(root, commit, query="absent", mode=mode)["status"] == "unknown"
    assert "NOT COMPLETE" in source_search.plain_search(root, commit, "absent", repository="wide", mode=mode)[1]
    # A page that a call with more time gave is out of reach, which is no fault of the cursor.
    offset = 20 * (len(reached) // 20 + 1)
    request = source_search._request(root, "spt-meter", commit, "needle", None, 20, mode)
    late = lookup(root, commit, query="needle", mode=mode, limit=20, cursor=source_search._cursor(request, 20, offset))
    error(late, "SEARCH_TIMEOUT")
    # Going on from there gives exactly the rest.
    monkeypatch.setattr(source_git, "read", real)
    rest = lookup(root, commit, query="needle", mode=mode, limit=20, start="b/30.txt")
    assert rows(rest) == [row for row in expected if row[0] >= "b/30"][:20]
    assert rest["result"]["page"]["total"] == len(expected) - len(reached) and rest["result"]["start"] == "b/30.txt"
    coverage = rest["result"]["coverage"]
    assert coverage["skipped"]["before_start"] == coverage["searched"] == 30 and coverage["complete"] is False
    assert coverage["bytes"] == sum(path.stat().st_size for path in root.glob("[abc]/*.txt") if path.stem >= "30")
    assert "Only from b/30.txt on." in source_search.plain_search(root, commit, "x", repository="wide", start="b/30.txt")[1]
    error(lookup(root, commit, query="needle", mode=mode, start="b/99.txt"), "PATH_NOT_FOUND")
    error(lookup(root, commit, query="needle", mode=mode, start="../b"), "INVALID_ARGUMENTS")
    monkeypatch.setattr(source_git, "read", lambda part, deadline: source_git.check(False, "SEARCH_TIMEOUT"))
    error(lookup(root, commit, query="needle", mode=mode), "SEARCH_TIMEOUT")
    monkeypatch.setattr(source_git, "read", lambda part, deadline: source_git.check(False))
    error(lookup(root, commit, query="needle", mode=mode), "SOURCE_READ_FAILED")


@pytest.mark.parametrize("mode", source_search.MODES)
def test_large_files_and_long_lines_are_searched_or_named(wide, monkeypatch, mode):
    root, _, _ = wide
    (root / "big.txt").write_bytes(b"pin\n" + b"x" * (source_git.MAX_BLOB + 1) + b"\npin " + "β".encode() * 2000 + b"\r\n")
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "large")
    commit = sample.git(root, "rev-parse", "HEAD")
    reply = lookup(root, commit, query="pin", mode=mode)
    one, two = reply["result"]["records"]
    assert (one["line"], one["text"], two["line"]) == (1, "pin", 3) and "cut" not in one
    # A cut line says so, and never ends in half a character.
    assert two["cut"] is True and two["bytes"] == 4004 and two["text"] == "pin " + "β" * 510
    limit(monkeypatch, blob=source_git.MAX_BLOB)
    reply = lookup(root, commit, query="needle", mode=mode)
    assert reply["result"]["coverage"]["too_large"] == ["big.txt"] and reply["result"]["coverage"]["complete"] is False
    assert reply["result"]["page"]["total"] > 0 and reply["result"]["coverage"]["skipped"]["too_large"] == 1
    assert "1 over 32 MiB" in source_search.plain_search(root, commit, "needle", repository="wide", mode=mode)[1]


def test_transferred_cli_matches_python_and_rejects_invalid_selection(meter, tmp_path):
    root, first, _ = meter
    folder = tmp_path / "delivery"
    (folder / "commands").mkdir(parents=True)
    for module in (source_search, source_git, source_answer, answer, command_help):
        shutil.copyfile(module.__file__, folder / "commands" / Path(module.__file__).name)

    def call(*args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "-S", "-m", "commands.source_search", "--repo", str(root),
             "--repository", "spt-meter", "--commit", first, *args],
            cwd=folder, check=False, env=dict(PATH=os.defpath), capture_output=True, timeout=25,
        )
        assert result.returncode == expected and bool(result.stderr) == (b"This works:" in result.stdout)
        return answers.check(json.loads(result.stdout))

    def same(reply, **asked):
        return reply == source_answer.searched(lookup(root, first, **asked), {"repository": "spt-meter", "commit": first, "query": "meter_report", **asked})

    args = ("--query", "meter_report", "--limit", "1")
    first_page = call(*args)
    assert same(first_page, limit=1)
    cursor = first_page["next"]["cursor"]
    assert same(call(*args, "--cursor", cursor), limit=1, cursor=cursor)
    assert call("--query=--absent")["status"] == "empty"
    told(call("--query", expected=1), "INVALID_ARGUMENTS")
    told(call(*args, "--commit", first, expected=1), "INVALID_ARGUMENTS")
    told(call(*args, "--cursor", "malformed", expected=1), "INVALID_CURSOR")
    # A repeated --query sends a list. Flags and mode map to the same Python options.
    many = ("--query", "METER_REPORT", "--query=-x", "--mode", "regex", "--ignore-case", "--word")
    assert same(call(*many), query=["METER_REPORT", "-x"], mode="regex", ignore_case=True, word=True)
    assert call(*many)["data"]["total"] == 2
    for repeated in ("--word", "--ignore-case", "--mode=regex"):
        told(call(*many, repeated, expected=1), "INVALID_ARGUMENTS")
    told(call("--query", "(", "--mode", "regex", expected=1), "INVALID_PATTERN")
    told(call(*[f"--query=q{n}" for n in range(9)], expected=1), "INVALID_ARGUMENTS")
    told(call("--query", "x", "--word=yes", expected=1), "INVALID_ARGUMENTS")


# Digests of today's exact literal answers, taken before the other modes were added.
GOLDEN = [
    (0, "meter_report", dict(limit=1), "665c9e2666fd5e93aa094560729f2c6bf8243039919d8ecc81e03c4bccea97e0"),
    (0, "meter_report", dict(limit=1, cursor="1.b7a697c0e262f70a39c399d02efacf41f2465cfc822bd727da34981d51ad1885"),
     "d31f4634081ce81b3f81a5008c9cd2f231e181a82dd050a944d8634521b4747e"),
    (0, "meter_report", {}, "84c59e196eddb2e109b87656e76f795c283e0d3913e5cf86453edd4af506b14e"),
    (1, "return scale_reading(x);", dict(path="src/meter.c"),
     "95a87371d65b7ca81a95b1c45bfb584204fc5d318be558799dfa2844e2f87b53"),
    (1, "return offset_reading(x);", {}, "fd41833075cb6683d4a5a5d3af75714481f47ee0834ad17ba62e3d6b24ee5b9a"),
    (0, "meter_report", dict(path="missing.c"), "81193249673a9b215a8609b6e5c4047901a8c8db1e86ad89834cc09e01de0b6c"),
    (0, "--absent", {}, "60316a02c1be1033d5b59d16b4f18812f38ae37f3560d8fd2606532df2160838"),
]


def test_default_literal_answers_are_unchanged_byte_for_byte(meter):
    root, *commits = meter
    for which, query, options, expected in GOLDEN:
        for extra in ({}, dict(mode="literal", ignore_case=False, word=False)):
            reply = lookup(root, commits[which], query=query, **options, **extra)
            assert hashlib.sha256(source_search._json(reply).encode()).hexdigest() == expected, (query, options)


def rows(reply):
    assert reply["error"] is None, reply
    return [(r["path"], r["line"], r.get("matched")) for r in reply["result"]["records"]]


def test_each_mode_on_the_sample_at_both_commits(meter):
    root, first, second = meter
    call = dict(path="src/meter.c", mode="regex")
    for commit, callee in ((first, "scale_reading"), (second, "offset_reading")):
        hit = lookup(root, commit, query=r"return [a-z]+_reading\(x\);", **call)
        assert hit["result"]["mode"] == "regex"
        row, = hit["result"]["records"]
        blob = sample.git(root, "rev-parse", f"{commit}:src/meter.c")
        assert row == dict(repository="spt-meter", commit=commit, path="src/meter.c", blob=blob, line=11,
                           text=f"    return {callee}(x);")
        # Literal mode treats the same characters as text.
        assert lookup(root, commit, query=r"[a-z]+_reading\(x\)", path="src/meter.c")["status"] == "empty"
        blank = lookup(root, commit, query="^$", mode="regex", path="src/meter.c")["result"]["records"]
        assert [(r["line"], r["text"]) for r in blank] == [(5, ""), (9, "")]
        assert rows(lookup(root, commit, query="^int [a-z_]+\\(int x\\)", mode="regex")) == [
            ("src/decoy.c", 2, None), ("src/meter.c", 2, None), ("src/meter.c", 6, None), ("src/meter.c", 10, None)]
        # Case and whole words, in both modes.
        for mode in source_search.MODES:
            assert lookup(root, commit, query="METER_REPORT", mode=mode)["status"] == "empty"
            assert rows(lookup(root, commit, query="METER_REPORT", mode=mode, ignore_case=True)) == [
                ("src/decoy.c", 2, None), ("src/meter.c", 10, None)]
            assert len(lookup(root, commit, query="meter", mode=mode)["result"]["records"]) == 3
            assert rows(lookup(root, commit, query="meter", mode=mode, word=True)) == [("src/meter.c", 1, None)]
            assert rows(lookup(root, commit, query="Meter", mode=mode, word=True, ignore_case=True)) == [
                ("src/meter.c", 1, None)]


def test_several_spellings_merge_by_line_and_say_which_matched(meter):
    root, first, second = meter
    guesses = ["meter_report", "meterReport", "int x", "report_count"]
    for mode in source_search.MODES:
        result = lookup(root, first, query=guesses, mode=mode)["result"]
        assert result["query"] == guesses and result["mode"] == mode
        assert rows(lookup(root, first, query=guesses, mode=mode)) == [
            ("src/decoy.c", 2, ["meter_report", "int x"]),
            ("src/meter.c", 2, ["int x"]),
            ("src/meter.c", 6, ["int x"]),
            ("src/meter.c", 10, ["meter_report", "int x"]),
        ]
        # A one-item list gives the same rows as the string, plus the matched names.
        single = lookup(root, first, query="meter_report", mode=mode)["result"]["records"]
        listed = lookup(root, first, query=["meter_report"], mode=mode)["result"]["records"]
        assert [dict(row, matched=["meter_report"]) for row in single] == listed
    # Pages walk the merged rows in order and bind every option.
    options = dict(query=guesses, limit=3, mode="regex", word=True)
    page = lookup(root, first, **options)["result"]
    assert page["word"] is True and "ignore_case" not in page
    assert page["page"]["total"] == 4 and page["page"]["returned"] == 3
    cursor = page["page"]["next_cursor"]
    last = lookup(root, first, **options, cursor=cursor)["result"]
    assert rows({"error": None, "result": last}) == [("src/meter.c", 10, ["meter_report", "int x"])]
    assert last["page"]["next_cursor"] is None
    for change in (dict(mode="literal"), dict(word=False), dict(ignore_case=True), dict(query=guesses[::-1]),
                   dict(query=guesses[:3]), dict(query="meter_report")):
        error(lookup(root, first, **{**options, **change}, cursor=cursor), "INVALID_CURSOR")
    error(lookup(root, second, **options, cursor=cursor), "INVALID_CURSOR")


def test_invalid_patterns_and_option_like_queries(meter, tmp_path):
    root, first, _ = meter
    for pattern in ("(", "a{2", "[[:alpha:]", "x\\", "[z-a]", "*)"):
        error(lookup(root, first, query=pattern, mode="regex"), "INVALID_PATTERN")
        error(lookup(root, first, query=["meter_report", pattern], mode="regex"), "INVALID_PATTERN")
        assert lookup(root, first, query=pattern)["status"] in ("ok", "empty")
    # Precedence: a bad selection is reported before a bad pattern.
    error(lookup(root, "0" * 40, query="(", mode="regex"), "COMMIT_UNAVAILABLE")
    marker = tmp_path / "pager-ran"
    for query in ("-x", "--help", "--no-index", "-e", "--", f"--open-files-in-pager=touch {marker}",
                  f"-Otouch {marker}", "--threads=0"):
        for mode in source_search.MODES:
            reply = lookup(root, first, query=[query, "meter_report"], mode=mode)
            assert reply["status"] == "ok" and all(r["matched"] == ["meter_report"]
                                                   for r in reply["result"]["records"]), (query, mode)
    assert not marker.exists()


def test_special_text_paths_and_line_endings(meter):
    root, _, _ = meter
    name = ":(glob) β\t*\n?"
    data = "preface\r\n\tA.*β A.*β  \r\nA.*β\nA.*β\nAxyβ\na.*β\r".encode()
    (root / name).write_bytes(data)
    (root / "crlf.txt").write_bytes(b"ab\r\n\r\nbc\n")
    (root / "blank").mkdir()
    for file, content in (("empty", b""), ("newline", b"\n"), ("open", b"x\n\ny")):
        (root / "blank" / file).write_bytes(content)
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "odd path")
    commit = sample.git(root, "rev-parse", "HEAD")
    literal = lookup(root, commit, path=name, query=["A.*β", "a.*β"], limit=20)
    assert rows(literal) == [(name, 2, ["A.*β"]), (name, 3, ["A.*β"]), (name, 4, ["A.*β"]), (name, 6, ["a.*β"])]
    assert [r["text"] for r in literal["result"]["records"]][::3] == ["\tA.*β A.*β  ", "a.*β\r"]
    regex = lookup(root, commit, path=name, query=["A.*β", "a.*β"], mode="regex", limit=20)
    assert rows(regex) == [(name, 2, ["A.*β"]), (name, 3, ["A.*β"]), (name, 4, ["A.*β"]), (name, 5, ["A.*β"]),
                           (name, 6, ["a.*β"])]
    assert [r["text"] for r in regex["result"]["records"]] == [
        "\tA.*β A.*β  ", "A.*β", "A.*β", "Axyβ", "a.*β\r"]
    # Matching is by bytes in the C locale: case folding skips β, and `$` stays before a CR.
    assert rows(lookup(root, commit, path=name, query="Β", mode="regex", ignore_case=True)) == []
    assert rows(lookup(root, commit, path=name, query="^preface$", mode="regex")) == []
    assert rows(lookup(root, commit, path=name, query="^preface.$", mode="regex")) == [(name, 1, None)]
    assert rows(lookup(root, commit, path=name, query="a.*β", ignore_case=True, word=True, limit=20)) == [
        (name, 2, None), (name, 3, None), (name, 4, None), (name, 6, None)]
    # An empty CRLF line is a match with empty text.
    blank = lookup(root, commit, path="crlf.txt", query="^.?$", mode="regex")
    assert [(r["line"], r["text"]) for r in blank["result"]["records"]] == [(2, "")]
    # Git also matches empty text after a final newline. That is not a line, so it is not a row.
    every = [("blank/newline", 1), ("blank/open", 1), ("blank/open", 2), ("blank/open", 3)]
    for query, expected in (("^$", [every[0], every[2]]), ("^", every), ("x*", every)):
        blank = lookup(root, commit, path="blank", query=query, mode="regex")
        assert [(r["path"], r["line"]) for r in blank["result"]["records"]] == expected, query


def test_git_text_rules_never_widen_or_hide_coverage(meter):
    root, _, _ = meter
    group = root / "other"
    group.mkdir()
    (group / "late-nul").write_bytes(b"needle\n" + b"x" * 9000 + b"\0")
    (group / "encoding").write_bytes(b"needle\n\xff")
    (group / "plain.txt").write_text("needle\n")
    # Git honours attributes in a checkout. The private view has none, so this cannot hide text.
    (root / ".gitattributes").write_text("* binary\n*.txt -diff -text\n")
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "attributes and late binary")
    commit = sample.git(root, "rev-parse", "HEAD")
    for mode in source_search.MODES:
        result = lookup(root, commit, path="other", query="needle", mode=mode)["result"]
        assert rows({"error": None, "result": result}) == [("other/plain.txt", 1, None)]
        assert result["coverage"]["skipped"]["binary"] == 1 and result["coverage"]["skipped"]["non_utf8"] == 1
        assert result["coverage"]["complete"] is False


def test_regex_reads_sha256_history(tmp_path):
    sample.git(tmp_path, "init", "-q", "--object-format=sha256")
    (tmp_path / "demo.txt").write_bytes(b"one\nrx_drop = 1\nrxDrop = 2\ndrop_count = 3\n")
    sample.git(tmp_path, "add", "--all")
    sample.git(tmp_path, "commit", "-qm", "test identity")
    commit = sample.git(tmp_path, "rev-parse", "HEAD")
    guesses = ["rx_?drop", "drop_count"]
    reply = lookup(tmp_path, commit, query=guesses, mode="regex", ignore_case=True)
    assert rows(reply) == [("demo.txt", 2, ["rx_?drop"]), ("demo.txt", 3, ["rx_?drop"]),
                           ("demo.txt", 4, ["drop_count"])]
    error(lookup(tmp_path, commit, query="(", mode="regex"), "INVALID_PATTERN")


def test_git_answer_that_disagrees_with_the_verified_blob_fails_closed(meter, monkeypatch):
    root, first, _ = meter
    blob = "a" * 40

    def read(output, raw=b"one\nx\n\nlast"):
        hits = source_git.Hits({blob: raw})
        # In blocks of every size, as a pipe gives them.
        for size in (1, 3, 7, 1000):
            hits = source_git.Hits({blob: raw})
            for start in range(0, len(output), size):
                hits.feed(output[start:start + size])
            hits.close()
        return {name: list(lines) for name, lines in hits.close().items()}

    def line(number, text, name=blob):
        return b"%s\0%d\0%s\n" % (name.encode(), number, text)

    assert read(b"") == {} and read(line(2, b"x") + line(3, b"") + line(4, b"last")) == {blob: [2, 3, 4]}
    # An empty match after the final newline is not a line of the file.
    assert read(line(1, b"x") + line(2, b""), b"x\n") == {blob: [1]} and read(line(1, b""), b"") == {blob: []}
    for output in (line(1, b"x"), line(3, b"x"), line(5, b""), line(99, b"x"), line(0, b"one"), line(2, b"x") * 2,
                   line(2, b"x") + line(1, b"one"), line(2, b"x", "b" * 40), line(2, b"x")[:-1], b"\0" + line(2, b"x"),
                   blob.encode() + b"\x002x\n", blob.encode() + b"\0\0x\n", blob.encode() + b":f\x002\0x\n"):
        with pytest.raises(source_git.SourceError, match="SOURCE_READ_FAILED"):
            read(output)
    real = source_git.Hits.feed
    monkeypatch.setattr(source_git.Hits, "feed", lambda self, block: real(self, block.replace(b"int", b"INT")))
    error(lookup(root, first, mode="regex"), "SOURCE_READ_FAILED")


def one_file(tmp_path, *texts):
    sample.git(tmp_path, "init", "-q")
    for number, text in enumerate(texts):
        (tmp_path / f"{number}.txt").write_bytes(text)
    sample.git(tmp_path, "add", "--all")
    sample.git(tmp_path, "commit", "-qm", "files")
    return sample.git(tmp_path, "rev-parse", "HEAD")


@pytest.mark.parametrize("options", [dict(query="a", word=True), dict(query="a"), dict(query="a", ignore_case=True), dict(query="^", mode="regex")])
def test_the_time_of_a_call_also_counts_inside_one_part(tmp_path, monkeypatch, options):
    # Millions of lines that match, or that only seem to. The next part is quick, but it must not hide the first one.
    commit = one_file(tmp_path, b"aa\n" * 3_000_000, b"a\n")
    monkeypatch.setattr(source_git, "SECONDS", 1)
    begin = time.monotonic()
    error(lookup(tmp_path, commit, **options), "SEARCH_TIMEOUT")
    assert time.monotonic() - begin < 4


def test_far_lines_are_found_and_counted_right():
    rng = random.Random(3)
    raw = b"".join(b"x" * rng.choice((0, 0, 1, 50, 70_000 if rng.random() < 0.01 else 3)) + b"\n" for _ in range(20_000)) + b"end"
    starts = [0, *(at + 1 for at, byte in enumerate(raw) if byte == 10)]
    for _ in range(300):
        first = rng.randrange(len(starts))
        last = rng.randrange(first, len(starts))
        assert source_git.next_line(raw, starts[first], last - first) == starts[last]
    # The block that ends the way holds exactly as many newlines as are asked for.
    assert source_git.next_line(b"\n" * 300 + b"x" * 70_000 + b"\n", 0, 300) == 300
    for count in (1, 300, 70_000):
        with pytest.raises(source_git.SourceError):
            source_git.next_line(raw, starts[-1], count)


def test_git_ends_with_a_call_that_ran_out_of_time(tmp_path, monkeypatch):
    fake = tmp_path / "git"
    fake.write_text(f"#!/bin/sh\necho $$ > {tmp_path}/pid\nexec sleep 60\n")
    fake.chmod(0o755)
    with pytest.raises(source_git.SourceError, match="SEARCH_TIMEOUT"):
        source_git._run(tmp_path, dict(PATH=f"{tmp_path}:{os.defpath}"), ["grep"], 1, time.monotonic() + 2, limits=source_git._limits())
    pid = int((tmp_path / "pid").read_text())
    for _ in range(100):
        try:
            if Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z":
                return
        except (FileNotFoundError, ProcessLookupError):  # gone, maybe while it was read
            return
        time.sleep(0.05)
    pytest.fail("Git still runs")


def test_a_pattern_on_every_line_keeps_only_their_numbers(tmp_path):
    commit = one_file(tmp_path, b"\n" * 500_000)
    script = ("import sys\nfrom commands import source_search, source_git\n"
              "reply = source_search.search_source(sys.argv[1], sys.argv[2], '^$', repository='ab', mode='regex')\n"
              "import re\nprint(reply['result']['page']['total'], re.search(r'VmHWM:\\s*(\\d+)', open('/proc/self/status').read())[1])")
    result = subprocess.run([sys.executable, "-B", "-S", "-c", script, str(tmp_path), commit], check=True, capture_output=True,
                            cwd=Path(source_search.__file__).resolve().parents[1], env=dict(PATH=os.defpath), timeout=60)
    total, peak = map(int, result.stdout.split())
    assert total == 500_000 and peak < 60 * 1024


def spy_on_grep(monkeypatch):
    seen, real = [], source_git.grep

    def spy(repo, commit, blobs, *args, **kw):
        seen.append(list(blobs))
        return real(repo, commit, blobs, *args, **kw)

    monkeypatch.setattr(source_git, "grep", spy)
    return seen


def test_regex_skips_the_same_files_as_literal_and_git_never_reads_them(meter, monkeypatch):
    root, _, _ = meter
    group = root / "skip"
    group.mkdir()
    (group / "plain.txt").write_bytes(b"a\n")
    # Each matches on every line. Literal mode skips them, so regex mode must too.
    (group / "encoding").write_bytes(b"a\n" * 2_000_000 + b"\xff")
    (group / "late-nul").write_bytes(b"a\n" * 4_100 + b"\0" + b"a\n" * 1_990_000)
    # Over the blob limit, but under a path that is not UTF-8, so never counted.
    with open(os.fsencode(group) + b"/big\xff", "wb") as big:
        big.write(b"a\n" * 2_600_000)
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "large skipped files")
    commit = sample.git(root, "rev-parse", "HEAD")
    seen = spy_on_grep(monkeypatch)
    answers = [lookup(root, commit, path="skip", query="a", mode=mode) for mode in source_search.MODES]
    assert answers[0]["status"] == "ok" and answers[0]["result"]["page"]["total"] == 1
    assert rows(answers[0]) == rows(answers[1]) == [("skip/plain.txt", 1, None)]
    assert answers[0]["result"]["coverage"] == answers[1]["result"]["coverage"]
    assert answers[0]["result"]["coverage"]["skipped"] == dict(symlink=0, gitlink=0, path_encoding=1, binary=1,
                                                              non_utf8=1)
    assert seen == [[sample.git(root, "rev-parse", f"{commit}:skip/plain.txt")]]
    # No searchable file means no Git search at all, never one of the work tree.
    seen.clear()
    reply = lookup(root, commit, path="skip/encoding", query="a", mode="regex")
    assert reply["status"] == "empty" and seen == []


def test_git_reads_each_blob_once_in_chunks(meter, monkeypatch):
    root, first, _ = meter
    (root / "dup").mkdir()
    for name in ("a", "b"):
        (root / "dup" / name).write_text("meter_report\n")
    sample.git(root, "add", "--all")
    sample.git(root, "commit", "-qm", "two paths, one blob")
    commit = sample.git(root, "rev-parse", "HEAD")
    whole = lookup(root, commit, query=["meter_report", "int x"], mode="regex", limit=20)
    seen = spy_on_grep(monkeypatch)
    monkeypatch.setattr(source_git, "CHUNK", 1)
    assert lookup(root, commit, query=["meter_report", "int x"], mode="regex", limit=20) == whole
    assert rows(lookup(root, commit, path="dup", mode="regex")) == [("dup/a", 1, None), ("dup/b", 1, None)]
    assert seen[-1] == [sample.git(root, "rev-parse", f"{commit}:dup/a")]
    assert all(len(set(blobs)) == len(blobs) for blobs in seen)


def test_pattern_errors_come_before_any_file_is_read(meter, monkeypatch):
    root, first, _ = meter
    error(lookup(root, first, query="(", mode="regex", path="missing.c"), "INVALID_PATTERN")
    error(lookup(root, first, query="(a)\\1", mode="regex", path="missing.c"), "PATTERN_TOO_COMPLEX")
    limit(monkeypatch, entries=1)
    error(lookup(root, first, query=["meter", "("], mode="regex"), "INVALID_PATTERN")
    error(lookup(root, first, query="meter", mode="regex"), "SEARCH_LIMIT")


def test_backreferences_are_refused_before_git_matches(meter):
    root, first, _ = meter
    for pattern in ("(a)\\1", "(a*)*\\1c", "(x)(y)\\2", "([a-z])\\1"):
        error(lookup(root, first, query=pattern, mode="regex"), "PATTERN_TOO_COMPLEX")
        error(lookup(root, first, query=["meter_report", pattern], mode="regex"), "PATTERN_TOO_COMPLEX")
    # A backslash in a bracket expression is literal, and \\1 is a backslash then 1.
    for pattern in ("[\\1]", "\\\\1", "[[:digit:]\\1]", "[]\\1]", "a{1}"):
        assert lookup(root, first, query=pattern, mode="regex")["status"] in ("ok", "empty"), pattern
    assert lookup(root, first, query="(a)\\1")["status"] == "empty"


def test_memory_failures_never_look_like_a_bad_pattern_or_a_miss(meter, monkeypatch):
    root, first, _ = meter
    real = source_git._run
    outcome = {}

    def fake(directory, env, args, maximum, deadline, **kw):
        changed = args[0] == "grep" and outcome.get("step") in args
        if changed:
            kw["sink"] = lambda block: None
        status, data, peak = real(directory, env, args, maximum, deadline, **kw)
        if changed:
            status, message, peak = outcome["status"], outcome["message"], outcome["peak"]
            kw["errors"].write(message)
        return status, data, peak

    monkeypatch.setattr(source_git, "_run", fake)
    small = 64 * 1024 * 1024
    cases = [
        (0, b"", source_git.MAX_MEMORY // 2, "PATTERN_TOO_COMPLEX"),
        (1, b"", source_git.MAX_MEMORY, "PATTERN_TOO_COMPLEX"),
        (-9, b"", small, "PATTERN_TOO_COMPLEX"),
        (-24, b"", small, "PATTERN_TOO_COMPLEX"),
        (128, b"fatal: -e option, 'a{1,30000}': Memory exhausted\n", small, "PATTERN_TOO_COMPLEX"),
        (128, b"fatal: -e option, 'x': Regular expression too big\n", small, "PATTERN_TOO_COMPLEX"),
        (128, b"fatal: Out of memory, malloc failed (tried to allocate 9 bytes)\n", small, "PATTERN_TOO_COMPLEX"),
    ]
    blob = sample.git(root, "rev-parse", f"{first}:src/meter.c")
    for step, compiling in ((source_git.EMPTY_TREE[40], True), (blob, False)):
        for status, message, peak, code in cases:
            outcome.update(step=step, status=status, message=message, peak=peak)
            error(lookup(root, first, path="src/meter.c", mode="regex"), code)
        # The pattern text is echoed first, so only the end of the message counts.
        outcome.update(status=128, message=b"fatal: -e option, 'Memory exhausted(': Unmatched ( or \\(\n", peak=small)
        error(lookup(root, first, path="src/meter.c", mode="regex"),
              "INVALID_PATTERN" if compiling else "SOURCE_READ_FAILED")
        outcome.update(status=1, message=b"", peak=small)
        assert lookup(root, first, path="src/meter.c", mode="regex")["status"] == ("ok" if compiling else "empty")


def test_matcher_out_of_memory_is_never_a_silent_miss(tmp_path):
    # Under a small cap, Git's matcher runs out of memory on this line and
    # reports no match with exit 1. The peak near the cap gives it away.
    rng = random.Random(1)
    line = "".join(rng.choice("ab") for _ in range(200_000)) + "a" * 21
    sample.git(tmp_path, "init", "-q")
    (tmp_path / "ab.txt").write_text(line + "\n")
    sample.git(tmp_path, "add", "--all")
    sample.git(tmp_path, "commit", "-qm", "test identity")
    commit = sample.git(tmp_path, "rev-parse", "HEAD")
    # A fresh process keeps the reader's own memory well below the small cap.
    script = ("import json, sys\nfrom commands import source_git, source_search\n"
              "source_git.MAX_MEMORY = 64 * 1024 * 1024\n"
              "print(json.dumps(source_search.search_source(sys.argv[1], sys.argv[2], sys.argv[3],"
              " repository='ab', mode='regex')))\n")

    def search(pattern):
        result = subprocess.run([sys.executable, "-B", "-S", "-c", script, str(tmp_path), commit, pattern],
                                cwd=Path(source_search.__file__).resolve().parents[1], env=dict(PATH=os.defpath),
                                check=True, capture_output=True, timeout=60)
        return json.loads(result.stdout)

    # Linux adds a parent's memory to its child's ru_maxrss. Make this test
    # process large, so the reader must measure its own peak correctly.
    ballast = b"x" * (128 * 1024 * 1024)
    error(search("(a|b)*a(a|b){20}$"), "PATTERN_TOO_COMPLEX")
    # A server that was large once must not take its own peak for Git's, nor miss Git's behind it.
    script = script.replace("print(", "big = b'x' * (200 << 20)\ndel big\nprint(")
    error(search("(a|b)*a(a|b){20}$"), "PATTERN_TOO_COMPLEX")
    # A simple pattern stays well under the same cap.
    row, = search("a{21}$")["result"]["records"]
    assert row["cut"] is True and row["bytes"] == len(line) and row["text"] == line[:source_search.MAX_LINE]
    assert search("c")["status"] == "empty" and len(ballast)


def test_a_pattern_that_exhausts_memory_is_stopped_with_a_stable_code(meter):
    root, first, _ = meter
    project = Path(source_search.__file__).resolve().parents[1]
    for pattern in ("((a{1,100}){1,100}){1,100}", "(((a{0,255}){0,255}){0,255})", "a{1,30000}"):
        process = subprocess.Popen(
            [sys.executable, "-B", "-S", "-m", "commands.source_search", "--repo", str(root),
             "--repository", "spt-meter", "--commit", first, "--mode", "regex", "--query", pattern],
            cwd=project, env=dict(PATH=os.defpath), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        with process.stdout:
            out = process.stdout.read()
        # The usage of a reaped child includes the Git processes it reaped.
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        assert process.returncode == 1, pattern
        told(json.loads(out), "PATTERN_TOO_COMPLEX")
        # Without the limit Git used most of the host's memory. Here it stays under the cap.
        assert usage.ru_maxrss * 1024 < source_git.MAX_MEMORY + 256 * 1024 * 1024, pattern


def allow(*args):
    return ("-c", "protocol.file.allow=always", *args)


@pytest.fixture
def project(tmp_path):
    """A project that pins lib/common, which pins deep/base. Each has one file with the word needle."""
    made = {}
    for name, inner in (("base", None), ("common", "base"), ("app", "common")):
        root = made[name] = tmp_path / name
        (root / "src").mkdir(parents=True)
        (root / f"src/{name}.c").write_text(f"int {name};\nint needle; /* {name} */\n")
        sample.git(root, "init", "-q", "-b", "main")
        if inner:
            where = {"base": "deep/base", "common": "lib/common"}[inner]
            sample.git(root, *allow("submodule", "add", "-q", "--name", f"the {inner}", str(made[inner]), where))
        sample.git(root, "add", "--all")
        sample.git(root, "commit", "-qm", name)
    app = made["app"]
    sample.git(app, *allow("submodule", "update", "-q", "--init", "--recursive"))
    pins = {name: sample.git(made[name], "rev-parse", "HEAD") for name in made}
    return app, pins


INNER = "lib/common/deep/base/src/base.c"
ALL = [(INNER, 2, None), ("lib/common/src/common.c", 2, None), ("src/app.c", 2, None)]


@pytest.mark.parametrize("mode", source_search.MODES)
def test_submodules_are_searched_at_the_pinned_commit(project, mode):
    app, pins = project
    # A newer commit and edits in the submodule's checkout do not count. The pin does.
    common = app / "lib/common"
    (common / "src/common.c").write_text("int moved;\n")
    sample.git(common, "commit", "-qam", "newer")
    reply = lookup(app, pins["app"], query="needle", mode=mode)
    assert rows(reply) == ALL
    deep, middle, own = reply["result"]["records"]
    assert deep["submodule"] == dict(path="lib/common/deep/base", commit=pins["base"])
    assert middle["submodule"] == dict(path="lib/common", commit=pins["common"]) and "submodule" not in own
    assert {row["commit"] for row in (deep, middle, own)} == {pins["app"]}
    # The row leads back to the bytes.
    assert middle["blob"] == sample.git(common, "rev-parse", f"{pins['common']}:src/common.c")
    coverage = reply["result"]["coverage"]
    assert coverage["complete"] and coverage["skipped"]["gitlink"] == 0
    assert coverage["entries"] == coverage["searched"] == 5
    assert coverage["submodules"] == [
        dict(path="lib/common", commit=pins["common"], searched=True),
        dict(path="lib/common/deep/base", commit=pins["base"], searched=True)]
    for path, expected in (("src", ALL[2:]), ("lib", ALL[:2]), ("lib/common", ALL[:2]), ("lib/common/src", ALL[1:2]),
                           (INNER, ALL[:1]), ("lib/common/deep/base", ALL[:1])):
        assert rows(lookup(app, pins["app"], query="needle", path=path, mode=mode)) == expected, path
    error(lookup(app, pins["app"], query="needle", path="lib/common/absent", mode=mode), "PATH_NOT_FOUND")
    error(lookup(app, pins["app"], query="needle", path="src/app.c/x", mode=mode), "PATH_NOT_FOUND")
    pages, cursor = [], None
    for _ in ALL:
        reply = lookup(app, pins["app"], query="needle", limit=1, cursor=cursor, mode=mode)
        pages += rows(reply)
        cursor = reply["result"]["page"]["next_cursor"]
    assert pages == ALL and cursor is None


def test_the_same_blob_in_two_repositories_matches_once_per_path(project):
    app, pins = project
    (app / "src/common.c").write_bytes((app / "lib/common/src/common.c").read_bytes())
    sample.git(app, "add", "--all")
    sample.git(app, "commit", "-qm", "same bytes")
    commit = sample.git(app, "rev-parse", "HEAD")
    for mode in source_search.MODES:
        reply = lookup(app, commit, query=["int needle", "common"], mode=mode, limit=20)
        found = [row for row in rows(reply) if row[0].endswith("/common.c") and row[1] == 2]
        assert found == [("lib/common/src/common.c", 2, ["int needle", "common"]),
                         ("src/common.c", 2, ["int needle", "common"])]


def test_a_submodule_without_its_objects_is_named_and_never_an_empty_answer(project, tmp_path):
    app, pins = project
    clone = tmp_path / "clone"
    sample.git(tmp_path, "clone", "-q", str(app), str(clone))
    reply = lookup(clone, pins["app"], query="needle")
    assert rows(reply) == ALL[2:]
    coverage = reply["result"]["coverage"]
    assert coverage["complete"] is False and coverage["skipped"]["gitlink"] == 1
    assert coverage["submodules"] == [dict(path="lib/common", commit=pins["common"], searched=False, reason="unavailable")]
    for path in ("lib/common", "lib/common/src", INNER):
        for mode in source_search.MODES:
            error(lookup(clone, pins["app"], query="needle", path=path, mode=mode), "SUBMODULE_UNAVAILABLE")
    # The checkout is there, but the pinned commit is not.
    sample.git(clone, "update-index", "--cacheinfo", f"160000,{'1' * 40},lib/common")
    sample.git(clone, "commit", "-qm", "a pin that nobody pushed")
    sample.git(clone, *allow("submodule", "init", "-q"))
    commit = sample.git(clone, "rev-parse", "HEAD")
    assert lookup(clone, commit, query="needle")["result"]["coverage"]["submodules"][0]["searched"] is False
    error(lookup(clone, commit, query="needle", path="lib/common/src"), "SUBMODULE_UNAVAILABLE")


def test_linked_worktrees_and_submodule_checkouts(project, tmp_path):
    app, pins = project
    linked = tmp_path / "linked"
    sample.git(app, "worktree", "add", "-q", "--detach", str(linked))
    # Git leaves the submodule folder of a new worktree empty. Its objects are in the main checkout.
    assert not list((linked / "lib/common").iterdir())
    assert rows(lookup(linked, pins["app"], query="needle")) == ALL
    sample.git(linked, *allow("submodule", "update", "-q", "--init", "--recursive"))
    assert rows(lookup(linked, pins["app"], query="needle")) == ALL
    common = app / "lib/common"
    assert (common / ".git").is_file()
    assert rows(lookup(common, pins["common"], query="needle")) == [
        ("deep/base/src/base.c", 2, None), ("src/common.c", 2, None)]
    # Sparse checkout moves core.worktree to another file.
    sample.git(common, "sparse-checkout", "set", "src")
    assert (Path(sample.git(common, "rev-parse", "--absolute-git-dir")) / "config.worktree").is_file()
    assert lookup(common, pins["common"], query="needle")["status"] == "ok"


def test_a_git_file_cannot_borrow_a_repository_that_does_not_name_the_checkout(project, tmp_path):
    app, pins = project
    linked = tmp_path / "linked"
    sample.git(app, "worktree", "add", "-q", "--detach", str(linked))
    place = (linked / ".git").read_text()
    fake = tmp_path / "fake"
    fake.mkdir()
    for text in (place, f"gitdir: {app}/.git\n", f"gitdir: {app}/.git/modules/the common\n", "gitdir: absent\n",
                 "", "gitdir: \n", "x" * 9000):
        (fake / ".git").write_text(text)
        error(lookup(fake, pins["app"], query="needle"), "REPOSITORY_UNAVAILABLE")
    (fake / ".git").unlink()
    (fake / ".git").symlink_to(app / ".git")
    error(lookup(fake, pins["app"], query="needle"), "REPOSITORY_UNAVAILABLE")
    # The same inside a project: a submodule folder that is a link, or that names another repository.
    other = tmp_path / "common"
    checkout = app / "lib/common"
    shutil.rmtree(checkout)
    shutil.rmtree(app / ".git/modules/the common")
    checkout.symlink_to(other)
    error(lookup(app, pins["app"], query="needle", path="lib/common"), "SUBMODULE_UNAVAILABLE")
    checkout.unlink()
    checkout.mkdir()
    (checkout / ".git").write_text(f"gitdir: {other}/.git\n")
    error(lookup(app, pins["app"], query="needle", path="lib/common"), "SUBMODULE_UNAVAILABLE")


def test_limits_cover_the_project_and_its_submodules_together(project, monkeypatch):
    app, pins = project
    entries = lookup(app, pins["app"], query="needle")["result"]["coverage"]
    for name, total in (("entries", entries["entries"]), ("bytes", entries["bytes"])):
        with monkeypatch.context() as limits:
            limit(limits, **{name: total})
            assert lookup(app, pins["app"], query="needle")["status"] == "ok"
            # A submodule that does not fit is named and skipped. The others are searched.
            limit(limits, **{name: total - 1})
            reply = lookup(app, pins["app"], query="needle")
            assert rows(reply) == ALL[1:] or rows(reply) == ALL[2:]
            coverage = reply["result"]["coverage"]
            assert coverage["complete"] is False and coverage["submodules"][-1]["reason"] == "limit"
            assert coverage["entries"] == coverage["searched"] + coverage["skipped"]["gitlink"]
            limit(limits, **{name: 1})
            error(lookup(app, pins["app"], query="needle"), "SEARCH_LIMIT")
            error(lookup(app, pins["app"], query="needle", path="lib/common"), "SEARCH_LIMIT")


def test_a_large_file_in_a_submodule_does_not_stop_a_search_of_the_project(project, monkeypatch):
    app, pins = project
    common = app / "lib/common"
    (common / "aaa.bin").write_bytes(b"x" * (source_git.MAX_BLOB + 1))
    sample.git(common, "add", "--all")
    sample.git(common, "commit", "-qm", "large")
    sample.git(app, "commit", "-qam", "pin the large file")
    commit = sample.git(app, "rev-parse", "HEAD")
    limit(monkeypatch, blob=source_git.MAX_BLOB)
    for mode in source_search.MODES:
        reply = lookup(app, commit, query="needle", mode=mode)
        assert rows(reply) == ALL
        assert reply["result"]["coverage"]["too_large"] == ["lib/common/aaa.bin"]
        assert rows(lookup(app, commit, query="needle", path="lib/common/src", mode=mode)) == ALL[1:2]


def test_a_submodule_that_is_left_out_leaves_no_large_files_behind(project, monkeypatch):
    app, _ = project
    common = app / "lib/common"
    (common / "aaa.bin").write_bytes(b"x" * 5000)
    (common / "aab").symlink_to("aaa.bin")
    place = common / ("d" * 200) / ("e" * 200) / ("f" * 200) / ("g" * 200) / ("h" * 200)
    place.mkdir(parents=True)
    (place / ("i" * 100)).write_text("x")
    sample.git(common, "add", "--all")
    sample.git(common, "commit", "-qm", "a large file and a very long path")
    sample.git(app, "commit", "-qam", "pin it")
    limit(monkeypatch, blob=4000)
    reply = lookup(app, sample.git(app, "rev-parse", "HEAD"), query="needle")
    assert rows(reply) == ALL[2:] and reply["result"]["coverage"]["submodules"][-1]["reason"] == "limit"
    assert "too_large" not in reply["result"]["coverage"] and reply["result"]["coverage"]["skipped"]["symlink"] == 0


def test_skipped_submodules_never_take_the_count_over_its_limit(project, monkeypatch):
    app, pins = project
    sample.git(app, *allow("submodule", "add", "-q", str(app.parent / "base"), "zzz"))
    sample.git(app, "commit", "-qm", "one more")
    commit = sample.git(app, "rev-parse", "HEAD")
    for most in range(1, 12):
        limit(monkeypatch, entries=most)
        reply = lookup(app, commit, query="needle")
        if reply["error"] is None:
            assert reply["result"]["coverage"]["entries"] <= most
    assert reply["result"]["coverage"]["complete"]
