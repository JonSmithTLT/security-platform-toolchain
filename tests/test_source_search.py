"""Offline source lookup against small local histories. No graph or server needed."""

import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from commands import source_git, source_search
from scripts import source_sample as sample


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
    monkeypatch.setattr(source_git, "grep", lambda *args, **kw: pytest.fail("should reject before reading"))
    for key, values in {
        "commit": ("HEAD", "a" * 7, "A" * 40, "--help", None),
        "repository": ("", "a/b", "x" * 65),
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
            error(source_search.search_source(**request), "INVALID_CURSOR" if key == "cursor" else "INVALID_REQUEST")


def test_budgets_never_publish_a_partial_page(meter, monkeypatch):
    root, first, _ = meter
    for module, names in [(source_git, ["MAX_TREE", "MAX_BLOB", "MAX_BYTES", "MAX_ENTRIES"]),
                          (source_search, ["MAX_RESPONSE", "MAX_MATCHES", "MAX_LINE"])]:
        for name in names:
            with monkeypatch.context() as limits:
                limits.setattr(module, name, 1)
                error(lookup(root, first, limit=1), "SEARCH_LIMIT")
                error(lookup(root, first, limit=1, mode="regex", query=["meter_report", "x"]), "SEARCH_LIMIT")
    with monkeypatch.context() as limits:
        limits.setattr(source_git, "MAX_GREP", 1)
        error(lookup(root, first, mode="regex"), "SEARCH_LIMIT")
    # Lines count once however many queries match them. The cap applies to the merged lines.
    several = ["meter_report", "return scale", "int x"]
    for mode in source_search.MODES:
        with monkeypatch.context() as limits:
            limits.setattr(source_search, "MAX_MATCHES", 5)
            assert lookup(root, first, query=several, mode=mode)["result"]["page"]["total"] == 5
            limits.setattr(source_search, "MAX_MATCHES", 4)
            error(lookup(root, first, query=several, mode=mode), "SEARCH_LIMIT")
    monkeypatch.setattr(source_git, "SECONDS", 0)
    error(lookup(root, first), "SEARCH_TIMEOUT")
    error(lookup(root, first, mode="regex"), "SEARCH_TIMEOUT")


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
    # A repeated --query sends a list. Flags and mode map to the same Python options.
    many = ("--query", "METER_REPORT", "--query=-x", "--mode", "regex", "--ignore-case", "--word")
    assert call(*many) == lookup(root, first, query=["METER_REPORT", "-x"], mode="regex", ignore_case=True, word=True)
    assert call(*many)["result"]["page"]["total"] == 2
    for repeated in ("--word", "--ignore-case", "--mode=regex"):
        error(call(*many, repeated, expected=1), "INVALID_REQUEST")
    error(call("--query", "(", "--mode", "regex", expected=1), "INVALID_PATTERN")
    error(call(*[f"--query=q{n}" for n in range(9)], expected=1), "INVALID_REQUEST")
    error(call("--query", "x", "--word=yes", expected=1), "INVALID_REQUEST")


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
    real = source_git.grep

    def shifted(*args, **kw):
        return [{(path, line + 1): text for (path, line), text in hits.items()} for hits in real(*args, **kw)]

    monkeypatch.setattr(source_git, "grep", shifted)
    error(lookup(root, first, mode="regex"), "SOURCE_READ_FAILED")
    monkeypatch.setattr(source_git, "grep", lambda *args, **kw: [{(b"src/meter.c", 99): b"x"}])
    error(lookup(root, first, mode="regex"), "SOURCE_READ_FAILED")
    assert source_git._hits(b"", "a" * 40) == {}
    for output in (b"b" * 40 + b":f\x001\x00x\n", b"a" * 40 + b":f\x00\x00x\n", b"a" * 40 + b":\x001\x00x\n",
                   b"a" * 40 + b":f\x000\x00x\n", b"a" * 40 + b":f\x001\x00x", b"a" * 40 + b":f\x001x\n"):
        with pytest.raises(source_git.SourceError):
            source_git._hits(output, "a" * 40)
    assert source_git._hits(b"a" * 40 + b":a\nb\x0012\x00x\x00y\n", "a" * 40) == {(b"a\nb", 12): b"x\x00y"}
