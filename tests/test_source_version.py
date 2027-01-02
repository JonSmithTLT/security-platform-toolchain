"""Branches, and files that nobody committed, in the search of the source, the comparison and the combined index."""

import asyncio
import concurrent.futures
import itertools
import os
import shutil
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from commands import answer, mcp_http, search_files, search_http, search_index, search_jobs, search_text, source_git, source_http, source_version
from containers.source_sample import git
from tests import answers


MAIN = "int helper(int a) { return a; }\nint user(int a) { return helper(a); }\nint other(void) { return 1; }\n"


def out(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture(autouse=True)
def frozen(tmp_path, monkeypatch):
    monkeypatch.setenv(source_git.FROZEN, str(tmp_path / "frozen"))
    for name in ("AUTHOR", "COMMITTER"):    # for the git commands of these tests that make a commit on a computer without a name
        monkeypatch.setenv(f"GIT_{name}_NAME", "test")
        monkeypatch.setenv(f"GIT_{name}_EMAIL", "test@example.com")


@pytest.fixture
def projects(tmp_path):
    """A project on main, and a branch that adds a function, changes one and takes one away."""
    root = tmp_path / "projects"
    repo = root / "demo"
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    (repo / "a.c").write_text(MAIN)
    (repo / "b.c").write_text("int helper(int a);\nint far(void) { return helper(2); }\n")
    (repo / ".gitignore").write_text("*.o\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "start")
    git(repo, "switch", "-qc", "topic/one")
    (repo / "a.c").write_text(MAIN.replace("return a;", "return a + 1;").replace("int other(void) { return 1; }\n", "int fresh(void) { return user(3); }\n"))
    git(repo, "commit", "-qam", "topic")
    git(repo, "switch", "-q", "main")
    return root


def ask(root, name, **arguments):
    service = source_http.Service(root, mcp_http.Queue(2, 30, 60), mcp_http.Queue(1, 30, 60), lambda given: source_http.search(root, given, name))
    return answers.check(asyncio.run(service.call(name, {"repository": "demo", **arguments})))


def text(root, **arguments):
    service = source_http.Service(root, mcp_http.Queue(2, 30, 60), None, None)
    return asyncio.run(service.text({"repository": "demo", **arguments}))


def found(reply):
    return [(row["path"], row["line"]) for row in reply["data"]["records"]]


# ---------------------------------------------------------------- names


def test_every_tool_takes_the_name_of_a_branch_and_says_which_commit_it_was(projects):
    repo, tip = projects / "demo", out(projects / "demo", "rev-parse", "topic/one")
    reply = ask(projects, "search_source", query="fresh", commit="topic/one")
    assert found(reply) == [("a.c", 3)]
    assert reply["data"]["source"] == {"repository": "demo", "commit": tip, "ref": "refs/heads/topic/one"}
    assert ask(projects, "search_source", query="fresh")["status"] == answer.EMPTY
    assert ask(projects, "search_source", query="other", commit=tip[:9])["status"] == answer.EMPTY
    assert text(projects, query="fresh", commit="topic/one") == (True, f"a.c:3:int fresh(void) {{ return user(3); }}\n[demo at {tip} (topic/one). 1 line.]")
    trace = ask(projects, "trace_source", function="fresh", commit="topic/one")
    assert trace["data"]["function"]["file"] == "a.c" and trace["data"]["source"]["commit"] == tip
    assert ask(projects, "source_history", at="a.c:3", commit="topic/one")["data"]["changes"][0]["title"] == "topic"
    git(repo, "tag", "v1", "topic/one")
    assert ask(projects, "search_source", query="fresh", commit="v1")["data"]["source"]["ref"] == "refs/tags/v1"


def test_a_branch_that_only_a_remote_has(projects):
    repo = projects / "demo"
    git(repo, "update-ref", "refs/remotes/origin/away", "topic/one")
    git(repo, "branch", "-qD", "topic/one")
    for name in ("away", "origin/away"):
        assert ask(projects, "search_source", query="fresh", commit=name)["data"]["source"]["ref"] == "refs/remotes/origin/away"
    listed = asyncio.run(source_http.Service(projects, mcp_http.Queue(2, 30, 60), None, None).call("list_repositories", {}))
    assert {row["branch"] for row in answers.check(listed)["data"]["repositories"][0]["branches"]} == {"main", "origin/away"}


@pytest.mark.parametrize("name", ["--all", "-x", "a..b", "main:a.c", ":/start", "main^{/start}", "a b", "x" * 251, ""])
def test_a_name_never_becomes_an_option_or_a_search(projects, name):
    # An empty one is as if there was none.
    reply = ask(projects, "search_source", query="helper", commit=name)
    assert reply["status"] == (answer.ERROR if name else answer.OK), reply


def test_an_unknown_branch_names_what_is_close(projects):
    for tool, more in (("search_source", {"query": "x"}), ("trace_source", {"function": "user"}), ("source_history", {"at": "a.c:1"}), ("list_changes", {})):
        reply = ask(projects, tool, commit="fix/one", **more)
        assert reply["error"]["code"] == "COMMIT_UNAVAILABLE" and "topic/one" in reply["error"]["message"], reply
    reply = ask(projects, "list_changes", base="fix/one")
    assert reply["error"]["code"] == "COMMIT_UNAVAILABLE" and "topic/one" in reply["error"]["message"], reply
    assert ask(projects, "list_changes", base=7)["error"]["code"] == "INVALID_ARGUMENTS"


# ---------------------------------------------------------------- files that nobody committed


def state(repo):
    """Everything below the Git directory and the files, with their content and its time. Only an object gets a new one from Git when it is needed again."""
    return {str(path.relative_to(repo)): (path.read_bytes(), "objects" in path.parts or path.stat().st_mtime_ns) for path in repo.rglob("*") if path.is_file()}


def test_uncommitted_files_are_read_and_nothing_in_the_checkout_changes(projects):
    repo, head = projects / "demo", out(projects / "demo", "rev-parse", "HEAD")
    (repo / "a.c").write_text(MAIN + "int edited(void);\n")
    (repo / "new.c").write_text("int brand_new(void);\n")
    (repo / "staged.c").write_text("int staged(void);\n")
    git(repo, "add", "staged.c")
    (repo / "junk.o").write_text("int ignored_file(void);\n")
    (repo / "b.c").unlink()
    before = state(repo)
    reply = ask(projects, "search_source", query=["edited", "brand_new", "staged", "ignored_file", "far"], commit="uncommitted")
    assert found(reply) == [("a.c", 4), ("new.c", 1), ("staged.c", 1)]
    source = reply["data"]["source"]
    assert (source["uncommitted"], source["on"]) == (4, head) and source["commit"] != head
    assert state(repo) == before
    # The same files have the same ID, so what was read of them is of use again.
    assert ask(projects, "search_source", query="edited", commit="uncommitted")["data"]["source"] == source
    assert "(main, with 4 uncommitted files on " in text(projects, query="edited", commit="uncommitted")[1]


def test_without_edits_it_is_the_commit_that_is_checked_out(projects):
    head = out(projects / "demo", "rev-parse", "HEAD")
    assert ask(projects, "search_source", query="helper", commit="uncommitted")["data"]["source"] == {"repository": "demo", "commit": head, "ref": "refs/heads/main", "uncommitted": 0, "on": head}


def test_the_process_for_traces_finds_files_that_are_frozen_later(projects, monkeypatch):
    monkeypatch.delenv(source_git.FROZEN)
    monkeypatch.setattr(source_version.atexit, "register", lambda *_: None)
    tracer = source_http.Tracer(projects)

    def trace(**arguments):
        service = source_http.Service(projects, mcp_http.Queue(2, 30, 60), mcp_http.Queue(1, 30, 60), tracer)
        end = time.monotonic() + 20
        while (reply := asyncio.run(service.call("trace_source", {"repository": "demo", "function": "helper@a.c", **arguments})))["error"]:
            assert reply["error"]["code"] == "TRACE_NOT_READY" and time.monotonic() < end, reply
            time.sleep(0.2)
        return sorted(row["function"] for row in reply["data"]["callers"])

    try:
        assert trace() == ["far", "user"]
        (projects / "demo/new.c").write_text("int helper(int a);\nint newest(void) { return helper(9); }\n")
        assert trace(commit="uncommitted") == ["far", "newest", "user"]
    finally:
        tracer._child.kill()
        shutil.rmtree(source_git.os.environ[source_git.FROZEN], ignore_errors=True)


def test_the_next_page_stays_on_the_frozen_files(projects):
    path = projects / "demo/a.c"
    path.write_text("int same;\n" * 3)
    first = ask(projects, "search_source", query="same", commit="uncommitted", limit=2)
    path.write_text("nothing\n")
    following = answers.check(ask(projects, "search_source", **first["next"]))
    assert found(following) == [("a.c", 3)] and following["data"]["total"] == 3


def test_a_linked_worktree_has_its_own_edits(projects):
    git(projects / "demo", "worktree", "add", "-q", str(projects / "linked"), "topic/one")
    (projects / "linked/a.c").write_text("int only_here;\n")
    assert found(ask(projects, "search_source", repository="linked", query="only_here", commit="uncommitted")) == [("a.c", 1)]
    assert ask(projects, "search_source", query="only_here", commit="uncommitted")["status"] == answer.EMPTY


def test_no_setting_of_the_project_starts_a_program(projects, tmp_path):
    repo, mark = projects / "demo", tmp_path / "ran"
    git(repo, "config", "filter.evil.clean", f"touch {mark}; cat")
    git(repo, "config", "core.fsmonitor", f"touch {mark}")
    (repo / ".gitattributes").write_text("*.c filter=evil diff=evil\n")
    (repo / "a.c").write_text("int edited;\n")
    (repo / "b.c").write_text("int edited;\n")
    # Without the filter nobody knows what Git would keep of these files, so their edits are left out by name.
    for reply in (ask(projects, "search_source", query="edited", commit="uncommitted"), ask(projects, "list_changes")):
        assert [gap["at"] for gap in reply["gaps"]] == [["a.c", "b.c"]]
    assert not mark.exists()


def test_no_setting_of_a_submodule_starts_a_program(projects, tmp_path):
    repo, mark, library = projects / "demo", tmp_path / "ran", tmp_path / "library"
    shutil.copytree(repo, library)
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "lib")
    (repo / ".gitattributes").write_text("*.bin filter=evil\n")
    (repo / "p.bin").write_text("before\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "library")
    (repo / "p.bin").write_text("after it\n")
    (repo / "lib/.gitattributes").write_text("*.c filter=evil\n")
    (repo / "lib/a.c").write_text("int edited;\n")
    git(repo / "lib", "config", "filter.evil.clean", f"touch {mark}; cat")
    git(repo / "lib", "config", "core.fsmonitor", f"touch {mark}")
    for name, arguments in (("search_source", {"query": "helper"}), ("list_changes", {}), ("source_history", {"at": "a.c:1"})):
        assert ask(projects, name, **arguments)["gaps"][0]["at"] == ["p.bin"], name
    assert not mark.exists()


def test_a_file_that_is_too_large_is_named(projects, monkeypatch):
    monkeypatch.setattr(source_version, "MAX_FILE", 1000)
    (projects / "demo/big.log").write_text("int big;\n" * 1000)
    reply = ask(projects, "search_source", query="big", commit="uncommitted")
    assert reply["status"] == answer.UNKNOWN and reply["gaps"][0]["code"] == "FILES_LEFT_OUT" and reply["gaps"][0]["at"] == ["big.log"]


SECRETS = (".env", ".env.local", "prod.env", "deploy/id_rsa", "server.key", "db_password.txt", "secrets.json", "aws-credentials.yml", ".netrc", "notes.txt")


def test_a_shallow_clone_is_read_with_its_edits(projects, tmp_path):
    repo = projects / "demo"
    (repo / "later.c").write_text("int later;\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "later")
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow)], check=True)
    (shallow / "later.c").write_text("int later, now;\n")
    version = source_version.current(shallow)
    assert version.missed is None and version.files == 1
    changes = ask(tmp_path, "list_changes", repository="shallow")
    assert [row["path"] for row in changes["data"]["files"]] == ["later.c"]


def test_a_new_file_that_looks_secret_is_not_read(projects, tmp_path):
    repo = projects / "demo"
    (repo / "deploy").mkdir()
    for name in SECRETS:
        (repo / name).write_text(f"hunter2 {name}\n" if name != "notes.txt" else "-----BEGIN RSA PRIVATE KEY-----\nhunter2\n")
    git(repo, "add", "-f", "server.key", ".env")    # Staged is not committed.
    # These only sound like it.
    kept = [".env.example", "token.c", "password_reset.c", "secret_sharing.h", "tokenizer.txt", "keyboard.txt"]
    for name in kept:
        (repo / name).write_text("hunter2\n")
    reply = ask(projects, "search_source", query="hunter2")
    assert sorted({path for path, _ in found(reply)}) == sorted(kept)
    gap, = reply["gaps"]
    assert (gap["code"], sorted(gap["at"]), gap["count"]) == ("SECRETS_LEFT_OUT", sorted(SECRETS), len(SECRETS))
    assert "10 left out that may hold a password or key" in text(projects, query="hunter2")[1]
    # Not by its commit either, in no tool, and not from the store of frozen files.
    commit = reply["data"]["source"]["commit"]
    assert ask(projects, "search_source", query="hunter2", commit=commit, path="deploy")["status"] == answer.ERROR
    assert not {row["path"] for row in ask(projects, "list_changes")["data"]["files"]} & set(SECRETS)
    stored = {path.parent.name + path.name for path in (tmp_path / "frozen").rglob("*") if path.is_file()}
    assert out(repo, "hash-object", "token.c") in stored and not {out(repo, "hash-object", name) for name in SECRETS} & stored
    index = tmp_path / "index.sqlite"
    fill(index, projects)
    reply = answers.check(asyncio.run(search_http.Service(index, tmp_path, projects=projects).call("search", {"query": "hunter2", "limit": 50})))
    assert sorted({hit["path"] for hit in reply["data"]["hits"]}) == sorted(kept[1:])   # It does not read files of the first kind.
    assert sorted(next(gap["at"] for gap in reply["gaps"] if gap["code"] == "SECRETS_LEFT_OUT")) == sorted(f"demo/{name}" for name in SECRETS)
    # One that is committed is no secret any more.
    git(repo, "add", "-f", ".env")
    git(repo, "commit", "-qm", "oops", "--", ".env")
    (repo / ".env").write_text("hunter3\n")
    assert found(ask(projects, "search_source", query="hunter3")) == [(".env", 1)]


def test_an_answer_never_mixes_two_moments(projects):
    """Somebody writes a number into a.c and then the same one into b.c, again and again. b.c is never ahead at any moment."""
    repo, stop = projects / "demo", threading.Event()
    (repo / "a.c").write_text("step 0\n")
    (repo / "b.c").write_text("step 0\n")

    def edit():
        number = 0
        while not stop.is_set():
            number += 1
            (repo / "a.c.tmp").write_text(f"step {number}\n")
            (repo / "a.c.tmp").rename(repo / "a.c")
            (repo / "b.c.tmp").write_text(f"step {number}\n")
            (repo / "b.c.tmp").rename(repo / "b.c")
            time.sleep(0.05)

    writer = threading.Thread(target=edit)
    writer.start()
    try:
        seen = 0
        for _ in range(25):
            reply = ask(projects, "search_source", query="step", commit="uncommitted", path="a.c")
            if reply["status"] == answer.ERROR:
                assert (reply["error"]["code"], reply["error"]["retry"]) == ("SEARCH_BUSY", "same")
                continue
            commit = reply["data"]["source"]["commit"]
            both = ask(projects, "search_source", query="step", commit=commit)
            one, other = (next(int(row["text"].split()[1]) for row in both["data"]["records"] if row["path"] == name) for name in ("a.c", "b.c"))
            assert one - other in (0, 1), (one, other)
            seen += 1
    finally:
        stop.set()
        writer.join()
    assert seen >= 5


# ---------------------------------------------------------------- without being told


def test_a_question_that_names_no_version_is_about_the_files_as_they_are(projects):
    """Nobody has to know that there is a choice."""
    repo = projects / "demo"
    git(repo, "switch", "-q", "topic/one")
    (repo / "a.c").write_text((repo / "a.c").read_text() + "int newest(void) { return fresh(); }\n")
    (repo / "b.c").write_text("// another file\n")
    head = out(repo, "rev-parse", "HEAD")
    known = {"repository": "demo", "ref": "refs/heads/topic/one", "uncommitted": 2, "on": head}
    for name, more in (("search_source", {"query": "newest"}), ("trace_source", {"function": "newest"}), ("source_history", {"at": "a.c:4"}), ("list_changes", {})):
        reply = ask(projects, name, **more)
        assert {**known, "commit": reply["data"]["source"]["commit"]} == reply["data"]["source"], reply
    assert {part["name"] for part in reply["data"]["parts"]} == {"helper", "other", "fresh", "newest", "far"}
    # The branch by its name is the same work. HEAD and an ID are what is committed, and a base always is.
    assert found(ask(projects, "search_source", query="newest", commit="topic/one")) == [("a.c", 4)]
    for commit in ("HEAD", head):
        assert ask(projects, "search_source", query="newest", commit=commit)["status"] == answer.EMPTY
    assert ask(projects, "list_changes", base="topic/one")["data"]["base"] == {"commit": head, "ref": "refs/heads/topic/one"}


def test_head_is_not_the_main_branch_of_a_remote(projects):
    repo = projects / "demo"
    git(repo, "update-ref", "refs/remotes/origin/main", "main")
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
    git(repo, "switch", "-q", "topic/one")
    assert found(ask(projects, "search_source", query="fresh", commit="HEAD")) == [("a.c", 3)]


@pytest.mark.parametrize("place", ["projects/demo/.agent/worktrees/one", "projects/one", "elsewhere/one"])
def test_a_branch_in_a_worktree_has_the_edits_there(projects, tmp_path, place):
    git(projects / "demo", "worktree", "add", "-q", str(tmp_path / place), "topic/one")
    (tmp_path / place / "a.c").write_text("int in_worktree;\n")
    reply = ask(projects, "search_source", query="in_worktree", commit="topic/one")
    if place.startswith("elsewhere"):
        # That folder is not one that the server may read. The answer must not look as if there was nothing.
        assert reply["status"] == answer.UNKNOWN and reply["gaps"][0]["code"] == "EDITS_NOT_READ", reply
        assert "WITHOUT uncommitted edits" in text(projects, query="helper", commit="topic/one")[1]
    else:
        assert found(reply) == [("a.c", 1)] and reply["data"]["source"]["uncommitted"] == 1
    reply = ask(projects, "search_source", query="in_worktree")
    assert reply["status"] == answer.EMPTY and reply["data"]["source"]["uncommitted"] == 0 and not reply["gaps"], reply


def looks(monkeypatch):
    """The Git commands that look at every file of a checkout, as they run."""
    seen, real = [], source_git._git

    def spy(directory, env, args, *rest, **options):
        if args[0] == "status":
            seen.append(args)
        return real(directory, env, args, *rest, **options)
    monkeypatch.setattr(source_git, "_git", spy)
    return seen


def test_a_question_looks_at_every_file_no_more_than_it_has_to(projects, monkeypatch):
    """On a network drive, each look at every file takes seconds in a large project."""
    seen = looks(monkeypatch)
    assert found(ask(projects, "search_source", query="helper")) and len(seen) == 1
    seen.clear()
    (projects / "demo/a.c").write_text("int edited;\n")
    assert found(ask(projects, "search_source", query="edited")) == [("a.c", 1)] and len(seen) == 2
    # Nothing is read of an edit that Git was told to overlook.
    git(projects / "demo", "update-index", "--skip-worktree", "a.c")
    seen.clear()
    assert found(ask(projects, "search_source", query="helper")) and len(seen) == 1


@pytest.mark.parametrize("tool, wrong", [("search_source", {"query": "x", "regex": True}), ("search_source", {}), ("trace_source", {"function": "x", "deep": True}),
                                         ("source_history", {"at": "a.c:1", "deep": True})])
def test_a_call_with_wrong_arguments_looks_at_no_file(projects, monkeypatch, tool, wrong):
    seen = looks(monkeypatch)
    reply = ask(projects, tool, **wrong)
    assert reply["error"]["code"] == "INVALID_ARGUMENTS" and not seen, reply


def test_when_the_edits_cannot_be_read_the_answer_says_so(projects, monkeypatch):
    def changing(*_):
        raise source_version.Changing
    monkeypatch.setattr(source_version, "freeze", changing)
    (projects / "demo/a.c").write_text("int edited;\n")
    reply = ask(projects, "search_source", query="helper")
    assert reply["status"] == answer.PARTIAL and [gap["code"] for gap in reply["gaps"]] == ["EDITS_NOT_READ"]
    assert "WITHOUT uncommitted edits: files are being changed right now" in text(projects, query="helper")[1]


def test_a_slow_trace_answers_from_the_last_version_and_names_what_changed(projects):
    """Somebody saves a file more often than a large project can be read."""
    repo, read, asked = projects / "demo", set(), []

    def trace(given, wait=None):
        asked.append(given["commit"])
        if given["commit"] not in read:
            return source_http._error("TRACE_NOT_READY", source_http.source_trace)
        return source_http.search(projects, given, "trace_source")

    service = source_http.Service(projects, mcp_http.Queue(2, 30, 60), mcp_http.Queue(1, 30, 60), trace)

    def ask_():
        reply = answers.check(asyncio.run(service.call("trace_source", {"repository": "demo", "function": "helper@a.c"})))
        gap = next((gap["at"] for gap in reply["gaps"] if gap["code"] == "EDITS_NOT_READ"), None)
        return (reply["error"] or {}).get("code"), reply["data"] and sorted(row["function"] for row in reply["data"]["callers"]), gap

    assert ask_() == ("TRACE_NOT_READY", None, None)
    read.add(asked[-1])
    assert ask_() == (None, ["far", "user"], None)
    # A file that no trace reads changes nothing.
    (repo / "notes.md").write_text("text\n")
    assert ask_() == (None, ["far", "user"], None)
    (repo / "one.c").write_text("int helper(int a);\nint first(void) { return helper(1); }\n")
    assert ask_() == (None, ["far", "user"], ["one.c"])
    first = asked[-2]
    # The next edit does not start again from the beginning.
    (repo / "two.c").write_text("int helper(int a);\nint second(void) { return helper(1); }\n")
    assert ask_() == (None, ["far", "user"], ["one.c", "two.c"]) and asked[-2] == first
    read.add(first)
    assert ask_() == (None, ["far", "first", "user"], ["two.c"])
    read.add(asked[-2])
    assert ask_() == (None, ["far", "first", "second", "user"], None)
    # Another branch never answers for this one.
    git(repo, "stash", "-qu")
    git(repo, "switch", "-q", "topic/one")
    assert ask_()[0] == "TRACE_NOT_READY"


# ---------------------------------------------------------------- what changed


def test_what_a_branch_changed_and_who_calls_it(projects):
    # Work on main since then is not a change of the branch.
    (projects / "demo/late.c").write_text("int late;\n")
    git(projects / "demo", "add", ".")
    git(projects / "demo", "commit", "-qm", "late")
    data = ask(projects, "list_changes", commit="topic/one")["data"]
    assert data["base"]["ref"] == "refs/heads/main" and (data["commits"], data["behind"]) == (1, 1)
    assert data["files"] == [{"status": "changed", "path": "a.c", "added": 2, "removed": 2}]
    parts = {part["name"]: part for part in data["parts"]}
    assert {name: part["change"] for name, part in parts.items()} == {"helper": "changed", "other": "removed", "fresh": "added"}
    assert parts["helper"]["callers"] == [{"function": "user", "at": "a.c:2"}, {"function": "far", "at": "b.c:2"}]
    assert parts["fresh"]["callers"] == [] and parts["other"]["callers_total"] == 0


@pytest.mark.parametrize("error", [IndexError("pop from empty list"), search_text.TooMuch(), ValueError()])
def test_a_file_that_nobody_can_cut_is_named_and_not_taken_for_empty(projects, monkeypatch, error):
    """All functions of its other version looked removed, and no caller in such a file was missed."""
    records = search_text.records

    def odd(path, raw, *more):
        if b"ODD" in raw:
            raise error
        return records(path, raw, *more)
    monkeypatch.setattr(search_text, "records", odd)
    (projects / "demo/b.c").write_text("int helper(int a);\nint far(void) { return helper(2); } // ODD\n")
    (projects / "demo/a.c").write_text(MAIN.replace("return a;", "return a + 1;"))
    reply = ask(projects, "list_changes", base="HEAD")
    assert [(part["name"], part["change"], part["callers"]) for part in reply["data"]["parts"]] == [("helper", "changed", [{"function": "user", "at": "a.c:2"}])]
    assert {gap["code"]: gap.get("at") for gap in reply["gaps"]} == {"FILES_NOT_COMPARED": ["b.c"], "CALLERS_NOT_COMPLETE": None} and reply["status"] == answer.PARTIAL


def test_a_function_that_is_gone_but_still_called(projects):
    (projects / "demo/a.c").write_text("int nothing;\n")
    data = ask(projects, "list_changes", base="HEAD")["data"]
    helper = next(part for part in data["parts"] if part["name"] == "helper")
    assert helper["change"] == "removed" and helper["callers"] == [{"function": "far", "at": "b.c:2"}]
    assert data["commits"] == 0 and data["source"]["uncommitted"] == 1


def test_the_changes_of_one_file_have_its_diff(projects):
    data = ask(projects, "list_changes", commit="topic/one", path="a.c")["data"]
    assert "-int helper(int a) { return a; }" in data["diff"] and "+int helper(int a) { return a + 1; }" in data["diff"]
    assert ask(projects, "list_changes", commit="topic/one", path="b.c")["error"]["code"] == "PATH_NOT_FOUND"


def test_a_moved_function_is_not_gone(projects):
    repo = projects / "demo"
    (repo / "a.c").write_text(MAIN.replace("int helper(int a) { return a; }\n", ""))
    (repo / "c.c").write_text("int helper(int a) { return a; }\n")
    data = ask(projects, "list_changes")["data"]
    assert [(part["name"], part["change"], part["at"]) for part in data["parts"]] == [("helper", "moved", "c.c:1")]


# ---------------------------------------------------------------- the combined index


def hits(reply):
    return [(hit["collection"], hit["commit"], hit["kind"], hit["name"], hit["path"], hit["line"], hit["excerpts"], hit["evidence"]) for hit in reply["hits"]]


def fill(index, root):
    """What the process of the index does when it looks."""
    with search_index.opened(index, write=True):
        pass
    search_jobs.look(index, root)
    search_jobs.work(index, index.parent, root)


def bring(index, root, name):
    version = source_version.resolve(root / "demo", name)
    source = search_files.Repository(root / "demo", "demo", version.commit)
    listed, details = source.list()
    done = search_index.add_version(index, "demo", version.ref or name, details | version.told(), listed, source.others, source.read, source.peek)
    return ("demo", version.commit), done


def test_a_version_in_the_index_answers_like_a_whole_index_of_it(projects, tmp_path):
    repo, index = projects / "demo", tmp_path / "one/index.sqlite"
    (repo / "notes.md").write_text("# Notes\n\nhelper is explained here.\n")
    (repo / "x.unknown").write_text("strange_word\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "more")
    index.parent.mkdir()
    fill(index, projects)
    for name in ("topic/one", "uncommitted"):
        if name == "uncommitted":
            (repo / "a.c").write_text("int helper(int b) { return b * 2; }\nint edited_now(void) { return helper(1); }\n")
            (repo / "x.unknown").unlink()
        version, done = bring(index, projects, name)
        assert done["read"] == 1
        # The same commit alone, in a project and an index of its own.
        alone = tmp_path / f"alone-{done['read']}-{name[:3]}"
        shutil.copytree(repo, alone / "projects/demo")
        if name == "uncommitted":
            git(alone / "projects/demo", "add", "-A")
            git(alone / "projects/demo", "commit", "-qm", "now")
        else:
            git(alone / "projects/demo", "checkout", "-qf", name)
        (alone / "index").mkdir()
        whole = alone / "index/index.sqlite"
        fill(whole, alone / "projects")
        for query in ("helper", "user", "other", "fresh", "far", "edited_now", "return helper", "explained", "strange_word", "nowhere"):
            one, other = search_index.search(index, query, versions=[version]), search_index.search(whole, query)
            assert [row[2:] for row in hits(one)] == [row[2:] for row in hits(other)], query
            assert [hit["links"] for hit in one["hits"]] == [
                [{**link, **({"commit": version[1]} if "commit" in link else {})} for link in hit["links"]] for hit in other["hits"]], query
            assert (one.get("files_not_read") or {}).get("count") == (other.get("files_not_read") or {}).get("count"), query
            assert {row[1] for row in hits(one)} <= {version[1]}
    # Without a version, only what is checked out is there.
    assert [row[4] for row in hits(search_index.search(index, "helper", kind="function"))] == [
        row[4] for row in hits(search_index.search(index, "helper", kind="function", collection="demo"))]
    assert not search_index.search(index, "edited_now")["hits"] and not search_index.search(index, "fresh")["hits"]
    assert [row["collection"] for row in search_index.collections(index)] == ["demo"]


def rows(index):
    with search_index.opened(index) as db:
        return {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("record", "term", "file", "unread", "words_docsize", "program", "has", "hides")}


def test_versions_share_files_and_leave_nothing_behind(projects, tmp_path, monkeypatch):
    repo, index = projects / "demo", tmp_path / "index.sqlite"
    fill(index, projects)
    clean = rows(index)
    first, done = bring(index, projects, "topic/one")
    assert done == {"read": 1, "shared": 0, "kept": 0}
    git(repo, "branch", "topic/two", "topic/one")
    git(repo, "commit-tree", "-m", "x", "topic/one^{tree}")
    second = out(repo, "commit-tree", "-p", "topic/one", "-m", "x", "topic/one^{tree}")
    git(repo, "branch", "-f", "topic/two", second)
    two, done = bring(index, projects, "topic/two")
    assert done == {"read": 0, "shared": 1, "kept": 0}
    monkeypatch.setattr(search_index, "MAX_VERSIONS", 1)
    # The first one goes, and the file that both had stays with the other.
    bring(index, projects, "topic/two")
    git(repo, "branch", "topic/three", "main")
    three, _ = bring(index, projects, "topic/three")
    with pytest.raises(search_index.Problem, match="VERSION_NOT_INDEXED"):
        search_index.search(index, "fresh", versions=[first])
    assert not search_index.search(index, "fresh", versions=[three])["hits"]
    assert {**rows(index), "program": 1} == clean
    search_index.remove(index, "demo")
    assert not any(rows(index).values())


def test_a_checkout_that_moves_on_never_mixes_with_an_old_version(projects, tmp_path):
    repo, index = projects / "demo", tmp_path / "index.sqlite"
    fill(index, projects)
    version, _ = bring(index, projects, "topic/one")
    (repo / "b.c").write_text("int helper(int a);\nint nearer(void) { return helper(2); }\n")
    git(repo, "commit", "-qam", "on")
    fill(index, projects)
    with pytest.raises(search_index.Problem, match="VERSION_NOT_INDEXED"):
        search_index.search(index, "far", versions=[version])
    version, done = bring(index, projects, "topic/one")
    assert done["read"] == 1
    assert [hit["name"] for hit in search_index.search(index, "far", versions=[version])["hits"]] == ["far"]
    assert not search_index.search(index, "nearer", versions=[version])["hits"]


def test_the_combined_search_reads_the_edits_of_every_repository(projects, tmp_path):
    shutil.copytree(projects / "demo", projects / "twin")
    index = tmp_path / "index.sqlite"
    fill(index, projects)
    service = search_http.Service(index, tmp_path, projects=projects)

    def look(**arguments):
        return answers.check(asyncio.run(service.call("search", {"kind": "source_function", **arguments})))

    def where(reply):
        return sorted((name, hit["name"]) for hit in reply["data"]["hits"] for name in (hit["collection"], *hit.get("also_in", ())))

    assert where(look(query="far")) == [("demo", "far"), ("twin", "far")] and "versions" not in look(query="far")["data"]
    (projects / "demo/new.c").write_text("int brand_new(void) { return 1; }\n")
    (projects / "twin/b.c").write_text("int twin_only(void) { return 1; }\n")
    reply = look(query="brand_new")
    assert where(reply) == [("demo", "brand_new")] and [row["uncommitted"] for row in reply["data"]["versions"]] == [1, 1]
    assert where(look(query="far")) == [("demo", "far")] and where(look(query="twin_only")) == [("twin", "twin_only")]
    evidence = reply["data"]["hits"][0]["evidence"]
    assert re.fullmatch(r"demo@[0-9a-f]{40}#[0-9a-f]{16}", evidence)
    (projects / "demo/new.c").write_text("int renamed(void) { return 1; }\n")
    assert where(look(query="renamed")) == [("demo", "renamed")] and where(look(query="brand_new")) == []
    # A branch that is only committed, by its name.
    assert where(look(query="fresh", collection="demo", commit="topic/one")) == [("demo", "fresh")] and where(look(query="fresh")) == []
    # While an import holds the index, the answer says what it lacks.
    (projects / "demo/new.c").write_text("int later(void) { return 1; }\n")
    with search_index.opened(index, write=True) as db, search_index.transaction(db):
        reply = look(query="later")
    assert reply["status"] == answer.UNKNOWN and {tuple(gap["at"]) for gap in reply["gaps"] if gap["code"] == "EDITS_NOT_READ"} == {("demo",)}, reply
    assert where(look(query="later")) == [("demo", "later")]


# ---------------------------------------------------------------- what a review found


def test_an_edit_in_the_second_of_the_commit_is_seen(projects):
    repo = projects / "demo"
    for number in range(4):
        (repo / "quick.c").write_text(f"int v = {number};\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "quick")
        (repo / "quick.c").write_text(f"int w = {number};\n")
        assert found(ask(projects, "search_source", query=f"int w = {number}")) == [("quick.c", 1)]


def frozen_text(repo, version):
    env = {**os.environ, "GIT_ALTERNATE_OBJECT_DIRECTORIES": ":".join(map(str, source_git.frozen(repo / ".git/objects")))}
    return subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-z", "--name-only", version.commit], env=env, capture_output=True, check=True).stdout


def test_a_secret_stays_out_however_git_knows_of_it(projects):
    repo = projects / "demo"
    (repo / ".env").write_text("old\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "oops")
    git(repo, "rm", "-q", "--cached", ".env")
    (repo / ".env").write_text("hunter2\n")
    reply = ask(projects, "search_source", query="hunter2")
    assert found(reply) == [] and [gap["at"] for gap in reply["gaps"] if gap["code"] == "SECRETS_LEFT_OUT"] == [[".env"]]
    (repo / ".gitignore").write_text(".env\n")
    assert ask(projects, "search_source", query="hunter2")["status"] == answer.EMPTY
    (repo / "secrets.json").write_text("hunter2\n")
    git(repo, "add", "-N", "secrets.json")
    # No name moves the cursor of whoever reads the answer.
    (strange := repo / "x\x1b[2K.key").write_text("hunter2\n")
    assert "2 left out that may hold a password or key: secrets.json, x\\u001b[2K.key)" in text(projects, query="hunter2")[1]
    strange.unlink()
    with open(os.fsencode(repo) + b"/k\xff.key", "w") as stream:
        stream.write("hunter2\n")
    subprocess.run([b"git", b"-C", os.fsencode(repo), b"add", b"k\xff.key"], check=True)
    assert found(ask(projects, "search_source", query="hunter2")) == []
    version = source_version.current(repo)
    assert len(version.secrets) == 2 and not {b"secrets.json", b"k\xff.key", b".env"} & set(frozen_text(repo, version).split(b"\0"))


def test_a_folder_that_became_a_link_and_a_file_with_a_filter(projects):
    repo = projects / "demo"
    (repo / "d").mkdir()
    (repo / "d/x.c").write_text("int moved;\n")
    (repo / ".gitattributes").write_text("*.bin filter=crypt\n")
    (repo / "p.bin").write_text("sealed\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "more")
    (repo / "d").rename(repo / "e")
    (repo / "d").symlink_to("e")
    (repo / "p.bin").write_text("plain\n")
    reply = ask(projects, "search_source", query="moved")
    assert found(reply) == [("e/x.c", 1)] and [gap["at"] for gap in reply["gaps"] if gap["code"] == "FILES_LEFT_OUT"] == [["p.bin"]]
    assert found(ask(projects, "search_source", query="plain")) == [] and found(ask(projects, "search_source", query="sealed")) == [("p.bin", 1)]


def test_the_store_has_one_limit_for_all_repositories(projects, monkeypatch):
    monkeypatch.setattr(source_version, "MAX_STORES", 200_000)
    shutil.copytree(projects / "demo", projects / "other")
    root = Path(os.environ[source_git.FROZEN])
    for name in ("demo", "other", "demo"):
        (projects / name / "large.bin").write_bytes(os.urandom(150_000))
        assert source_version.current(projects / name).missed is None
    # A question can still need the files of the last minute.
    assert len(list(root.iterdir())) == 2
    os.utime(source_git.frozen_at(projects / "other/.git/objects"), (0, 0))
    assert source_version.current(projects / "demo").missed is None
    assert [path.name for path in root.iterdir()] == [source_git.frozen_at(projects / "demo/.git/objects").name]


def test_files_that_made_room_for_others_are_frozen_again(projects, monkeypatch):
    (projects / "demo/new.c").write_text("int back_again;\n")
    service, real, lost = source_http.Service(projects, mcp_http.Queue(2, 30, 60), None, None), source_http.pinned, []

    def pinned(*args):
        done = real(*args)
        if len(lost) % 2 == 0:
            shutil.rmtree(source_git.frozen_at(projects / "demo/.git/objects"))
        lost.append(1)
        return done
    monkeypatch.setattr(source_http, "pinned", pinned)
    assert found(asyncio.run(service.call("search_source", {"query": "back_again"}))) == [("new.c", 1)]
    fine, words = asyncio.run(service.text({"query": "back_again"}))
    assert fine and words.startswith("new.c:1:") and len(lost) == 4


def test_a_file_with_a_filter_counts_only_if_somebody_changed_it(projects):
    repo = projects / "demo"
    git(repo, "config", "filter.crypt.clean", "tr a-z n-za-m")
    (repo / ".gitattributes").write_text("*.bin filter=crypt\n")
    (repo / "p.bin").write_text("plain\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "more")
    assert ask(projects, "search_source", query="helper")["status"] == answer.OK
    # A conflict in it, and an edit somewhere else.
    git(repo, "switch", "-qc", "one")
    (repo / "p.bin").write_text("one here\n")
    git(repo, "commit", "-qam", "one")
    git(repo, "switch", "-q", "main")
    (repo / "p.bin").write_text("two two\n")
    git(repo, "commit", "-qam", "two")
    subprocess.run(["git", "-C", str(repo), "merge", "-q", "one"], capture_output=True)
    (repo / "new.c").write_text("int beside;\n")
    reply = ask(projects, "search_source", query="beside")
    assert found(reply) == [("new.c", 1)] and [gap["at"] for gap in reply["gaps"] if gap["code"] == "FILES_LEFT_OUT"] == [["p.bin"]]
    assert b"p.bin" in frozen_text(repo, source_version.current(repo))


def test_many_first_questions_at_once_all_have_the_edits(projects):
    (projects / "demo/new.c").write_text("int at_once;\n")
    for number in range(8):
        shutil.rmtree(os.environ[source_git.FROZEN], True)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            assert {pool.submit(source_version.current, projects / "demo").result().missed for _ in range(4)} == {None}


def test_a_trace_sees_a_commit_in_a_submodule(projects, tmp_path):
    library = tmp_path / "library"
    library.mkdir()
    git(library, "init", "-q")
    (library / "l.c").write_text("int helper(int);\nint older(void) { return helper(1); }\n")
    git(library, "add", ".")
    git(library, "commit", "-qm", "library")
    repo = projects / "demo"
    git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "lib")
    git(repo, "commit", "-qm", "library")
    (repo / "notes.txt").write_text("uncommitted\n")
    service = source_http.Service(projects, mcp_http.Queue(2, 30, 60), mcp_http.Queue(1, 30, 60), lambda given, **more: source_http.search(projects, given, "trace_source"))

    def callers():
        reply = asyncio.run(service.call("trace_source", {"repository": "demo", "function": "helper@a.c"}))
        return {row["function"] for row in reply["data"]["callers"]}
    assert "older" in callers()
    (repo / "lib/l.c").write_text("int helper(int);\nint newer(void) { return helper(1); }\n")
    git(repo / "lib", "commit", "-qam", "newer")
    assert "newer" in callers() and "older" not in callers()


def test_no_name_of_a_branch_comes_from_outside(projects, tmp_path):
    outside = tmp_path / "outside"
    shutil.copytree(projects / "demo", outside)
    git(outside, "branch", "not-for-you")
    (projects / "demo/.git/commondir").write_text(f"{outside}/.git\n")
    shutil.copytree(outside, projects / "linked")
    shutil.rmtree(projects / "linked/.git/refs")
    (projects / "linked/.git/refs").symlink_to(outside / ".git/refs")
    shutil.copytree(outside, projects / "deeper")
    (projects / "deeper/.git/refs/heads/x").symlink_to(outside / ".git/refs/heads")
    reply = source_http.list_repositories(projects, branches=True)
    assert not reply["repositories"] and {row["folder"] for row in reply["skipped"]} == {"demo", "linked", "deeper"}
    assert "not-for-you" not in str(ask(projects, "search_source", repository="deeper", query="x", commit="not-for"))


def test_the_full_name_of_a_branch_has_its_edits_too(projects):
    (projects / "demo/new.c").write_text("int by_name;\n")
    for name in ("main", "heads/main", "refs/heads/main"):
        assert found(ask(projects, "search_source", query="by_name", commit=name)) == [("new.c", 1)], name
    for name in ("HEAD", "@", "main~0"):
        assert found(ask(projects, "search_source", query="by_name", commit=name)) == [], name


def test_another_repository_in_the_place_of_a_worktree_is_not_read(projects):
    repo = projects / "demo"
    git(repo, "branch", "side")
    git(repo, "worktree", "add", "-q", str(projects / "tree"), "side")
    shutil.rmtree(projects / "tree")
    shutil.copytree(repo, projects / "tree")
    (projects / "tree/a.c").write_text("int foreign;\n")
    reply = ask(projects, "search_source", query="helper", commit="side")
    assert reply["status"] == answer.OK and reply["data"]["source"]["commit"] == out(repo, "rev-parse", "side")


def test_a_search_of_a_version_says_what_is_wrong_or_missing(projects, tmp_path, monkeypatch):
    repo = projects / "demo"
    git(repo, "branch", "side")
    git(repo, "worktree", "add", "-q", str(tmp_path / "elsewhere"), "side")
    fill(index := tmp_path / "index.sqlite", projects)
    service = search_http.Service(index, tmp_path, projects=projects)

    def look(tool="search", **arguments):
        return answers.check(asyncio.run(service.call(tool, arguments)))
    reply = look(query="far", collection="demo", commit="side")
    assert reply["data"]["hits"] and {"EDITS_NOT_READ"} <= {gap["code"] for gap in reply["gaps"]}
    assert look(query="far", collection="demo", commit="1" * 40)["error"]["code"] == "VERSION_UNKNOWN"
    # A hit can be opened after later edits, and the next page after one asks to begin again.
    (repo / "new.c").write_text("int first_form(void) { return 1; }\n")
    first = look(query="first_form")
    page = look(query="int", limit=1)
    (repo / "new.c").write_text("int second_form(void) { return 1; }\n")
    assert look(query="second_form")["data"]["hits"]
    assert "first_form" in str(look("get_evidence", evidence=first["data"]["hits"][0]["evidence"])["data"])
    assert look(**page["next"])["error"]["code"] == "INDEX_CHANGED"
    # While an import holds the index, nobody waits for a minute.
    monkeypatch.setattr(search_http, "PATIENCE", 0.1)
    (repo / "new.c").write_text("int third_form(void) { return 1; }\n")
    third = look(query="third_form")["data"]["hits"][0]["evidence"]
    (repo / "new.c").write_text("int second_form(void) { return 1; }\n")
    assert look(query="second_form")["data"]["hits"]
    with search_index.opened(index, write=True) as db, search_index.transaction(db):
        assert look("get_evidence", evidence=third)["error"]["code"] == "INDEX_BUSY"
    real = search_index.search

    def overtaken(*args, **options):
        monkeypatch.setattr(search_index, "search", real)
        raise search_index.Problem("VERSION_NOT_INDEXED")
    monkeypatch.setattr(search_index, "search", overtaken)
    assert look(query="second_form")["data"]["hits"]
    monkeypatch.setattr(source_version, "resolve", lambda *args, **options: source_git.check(False, "SEARCH_TIMEOUT"))
    assert look(query="far", collection="demo", commit="side")["error"]["code"] == "SEARCH_BUSY"


def test_a_drive_with_many_checkouts_that_is_away_removes_none(projects, tmp_path):
    drive, team = tmp_path / "drive", projects / "team"
    team.mkdir()
    for number in range(source_http.MAX_CLOSED + 3):
        shutil.copytree(projects / "demo", drive / f"c{number:02}")
        (team / f"c{number:02}").symlink_to(drive / f"c{number:02}")
    fill(index := tmp_path / "index.sqlite", projects)
    before = len(search_index.collections(index))
    drive.rename(tmp_path / "away")
    search_jobs.look(index, projects)
    assert len(search_index.collections(index)) == before == source_http.MAX_CLOSED + 4
    assert len(source_http.list_repositories(projects)["skipped"]) == source_http.MAX_CLOSED + 1


# ---------------------------------------------------------------- edits that Git was told to overlook


def commit(repo, files):
    for name, content in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(content)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "more")


def overlook(repo, marks, *paths):
    for mark in marks:      # Git takes only the first one of a command.
        git(repo, "update-index", f"--{mark}", *paths)
    return overlooked(repo)


def overlooked(repo):
    return [row for row in out(repo, "ls-files", "-v").splitlines() if row[0] != "H"]


def kept_back(reply):
    """The files that an answer names because it has them only as they were committed."""
    return [gap["at"] for gap in reply["gaps"] if gap["code"] == "SECRETS_LEFT_OUT"]


def edited(repo):
    """The files with edits for the record of a run. A build reads those that Git was told to overlook, too."""
    version = source_version.freeze(repo, time.monotonic() + 30, overlooked=True)
    return sorted(source_version.between(repo, version.on, version.commit, time.monotonic() + 30))


@pytest.mark.parametrize("marks", [["skip-worktree"], ["assume-unchanged"], ["skip-worktree", "assume-unchanged"]], ids=" ".join)
def test_an_edit_that_git_was_told_to_overlook_is_named_and_counts_for_a_run(projects, marks):
    repo, once = projects / "demo", (1_700_000_000, 1_700_000_000)
    os.utime(repo / "a.c", once)
    commit(repo, {"gone.c": "int gone;\n"})
    marked = overlook(repo, marks, "a.c", "b.c", "gone.c")
    reply = ask(projects, "search_source", query="helper")
    assert len(marked) == 3 and reply["data"]["source"]["uncommitted"] == 0 and not reply["gaps"] and edited(repo) == []
    # An edit as long as the old text, in the second in which Git wrote its index.
    (repo / "a.c").write_text(MAIN.replace("return 1", "return 7"))
    os.utime(repo / "a.c", once)
    os.utime(repo / ".git/index", once)
    (repo / "gone.c").unlink()
    assert out(repo, "--no-optional-locks", "status", "--short") == ""
    before = state(repo)
    reply = ask(projects, "search_source", query=["return 1", "return 7", "gone"])
    assert [(row["path"], row["text"]) for row in reply["data"]["records"]] == [("a.c", "int other(void) { return 1; }"), ("gone.c", "int gone;")]
    assert reply["data"]["source"]["uncommitted"] == 0 and kept_back(reply) == [["a.c"]]   # Nobody can have hidden anything in the other one.
    assert "1 left out that may hold a password or key: a.c). 1 line.]" in text(projects, query="return 1")[1]
    for more in ({}, {"path": "a.c"}):
        reply = ask(projects, "list_changes", **more)
        assert (reply["status"], reply["data"]["files"], kept_back(reply)) == (answer.UNKNOWN, [], [["a.c"]])
    assert ask(projects, "list_changes", path="b.c")["error"]["code"] == "PATH_NOT_FOUND"
    assert edited(repo) == ["a.c", "gone.c"]
    assert state(repo) == before and overlooked(repo) == marked


@pytest.mark.parametrize("way", [["--cone", "near"], ["--cone", "--sparse-index", "near"], ["--no-cone", "/near/"]], ids=" ".join)
def test_what_a_sparse_checkout_lacks_is_not_deleted_and_an_edit_there_is_named(projects, way):
    repo, linked = projects / "demo", projects / "linked"
    commit(repo, dict.fromkeys(("near/x.c", "near/y.c", "away/x.c", "away/z.c", "away/deep/y.c", "far/y.c"), "int as_committed;\n"))
    # Only this folder of the project is sparse.
    git(repo, "worktree", "add", "-q", str(linked))
    git(linked, "sparse-checkout", "set", *way)
    assert sorted(path.name for path in linked.iterdir() if path.is_dir()) == ["near"]
    every = [("away/deep/y.c", 1), ("away/x.c", 1), ("away/z.c", 1), ("far/y.c", 1), ("near/x.c", 1), ("near/y.c", 1)]
    reply = ask(projects, "search_source", repository="linked", query="as_committed")
    assert found(reply) == every and reply["data"]["source"]["uncommitted"] == 0 and not reply["gaps"] and edited(linked) == []
    overlook(linked, ["assume-unchanged"], "away/z.c", "near/x.c", "near/y.c")
    (linked / "near/x.c").write_text("int edited;\n")
    (linked / "near/y.c").unlink()
    (linked / "away").mkdir()
    (linked / "away/x.c").write_text("int edited;\n")
    before = state(projects)
    reply = ask(projects, "search_source", repository="linked", query=["as_committed", "edited"])
    assert found(reply) == every and "edited" not in str(reply["data"]["records"]) and reply["data"]["source"]["uncommitted"] == 0
    assert kept_back(reply) == [["away/x.c", "near/x.c"]] and edited(linked) == ["away/x.c", "near/x.c", "near/y.c"]
    assert state(projects) == before


@pytest.mark.parametrize("kind", ["--no-sparse-index", "--sparse-index"])
def test_a_merge_deletes_nothing_that_a_sparse_checkout_lacks(projects, kind):
    """Git notes what the other branch has in such a file, and does not write it. So it differs from the commit, and is not there."""
    repo = projects / "demo"
    commit(repo, dict.fromkeys(("near/x.c", "away/x.c", "away/y.c", "away/.env", "away/z.c"), "int old;\n"))
    git(repo, "switch", "-qc", "other")
    (repo / "away/z.c").unlink()
    commit(repo, dict.fromkeys(("away/x.c", "away/.env", "away/new.c"), "int merged;\n"))
    git(repo, "switch", "-q", "main")
    git(repo, "sparse-checkout", "set", "--cone", kind, "near")
    git(repo, "merge", "-q", "--no-commit", "--no-ff", "other")
    assert not (repo / "away").exists() and out(repo, "status", "--short").splitlines() == ["M  away/.env", "A  away/new.c", "M  away/x.c", "D  away/z.c"]
    before = state(repo)
    reply = ask(projects, "search_source", query=["old", "merged"])
    assert [(row["path"], row["text"]) for row in reply["data"]["records"]] == [
        ("away/.env", "int merged;"), ("away/new.c", "int merged;"), ("away/x.c", "int merged;"), ("away/y.c", "int old;"), ("near/x.c", "int old;")]
    assert reply["data"]["source"]["uncommitted"] == 4 and not reply["gaps"] and state(repo) == before


def test_a_clone_without_the_files_that_its_sparse_checkout_lacks_has_its_edits_too(projects):
    """Only the server has the other files, and Git takes the objects of a folder for lost when it writes the folder again."""
    repo = projects / "demo"
    commit(repo, {"near/x.c": "int x;\n", "away/x.c": "int away_x;\n", "away/z.c": "int away_z;\n"})
    git(repo, "config", "uploadpack.allowFilter", "true")
    subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--sparse", f"file://{repo}", str(projects / "part")], check=True, capture_output=True)
    (projects / "part/away").mkdir()
    (projects / "part/away/x.c").write_text("int away_x;\n")
    version = source_version.freeze(projects / "part", time.monotonic() + 30)
    assert (version.files, version.commit, version.secrets) == (0, version.on, ()) and edited(projects / "part") == []
    (projects / "part/away/x.c").write_text("int edited;\n")
    version = source_version.freeze(projects / "part", time.monotonic() + 30)
    assert (version.files, version.commit, version.secrets) == (0, version.on, ("away/x.c",)) and edited(projects / "part") == ["away/x.c"]


@pytest.mark.parametrize("kind", ["split", "version 4", "conflict", "new", "sha256"])
def test_an_index_of_any_kind_says_what_it_overlooks(projects, kind):
    repo = projects / "demo"
    if kind == "sha256":
        shutil.rmtree(repo / ".git")
        git(repo, "init", "-q", "-b", "main", "--object-format=sha256")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "start")
    elif kind == "conflict":
        commit(repo, {"b.c": "int ours;\n"})
        git(repo, "switch", "-qc", "other", "HEAD~")
        commit(repo, {"b.c": "int theirs;\n"})
        subprocess.run(["git", "-C", str(repo), "merge", "-q", "main"], capture_output=True)
        assert "UU b.c" in out(repo, "status", "--short")
    elif kind != "new":
        git(repo, "update-index", *(["--split-index"] if kind == "split" else ["--index-version", "4"]))
    else:
        (repo / "new.c").write_text("int fresh;\n")
        git(repo, "add", "new.c")
        overlook(repo, ["skip-worktree"], "new.c")
        (repo / "new.c").write_text("int new_edit;\n")
    overlook(repo, ["assume-unchanged"], "a.c")
    (repo / "a.c").write_text("int edited;\n")
    before = state(repo)
    reply = ask(projects, "search_source", query=["edited", "new_edit", "theirs", "other"])
    # Nobody committed the new file, so there is nothing of it.
    assert found(reply) == [("a.c", 3), *([("b.c", 2)] if kind == "conflict" else [])] and "edit" not in str(reply["data"]["records"])
    assert kept_back(reply) == [["a.c", *(["new.c"] if kind == "new" else [])]]
    assert edited(repo) == ["a.c", *(["b.c"] if kind == "conflict" else []), *(["new.c"] if kind == "new" else [])]
    assert state(repo) == before


def test_a_mark_makes_no_edit_of_a_file_that_git_converts(projects):
    """Git keeps other line ends of such a file, or what a filter made of it."""
    repo = projects / "demo"
    git(repo, "config", "filter.crypt.clean", "tr a-z n-za-m")
    (repo / ".gitattributes").write_text("*.bin filter=crypt\nw.c text eol=crlf\n")
    (repo / "w.c").write_bytes(b"int windows;\r\nint line;\r\n")
    for name in ("p.bin", "q.bin", "r.bin"):
        (repo / name).write_text("plain\n")
    # The clock of a drive can be ahead. Then Git compares what is in the file whenever it writes its index.
    os.utime(repo / "p.bin", (time.time() + 600, time.time() + 600))
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "converted")
    overlook(repo, ["skip-worktree", "assume-unchanged"], "a.c", "w.c", "q.bin", "r.bin")
    reply = ask(projects, "search_source", query="line")
    assert found(reply) == [("w.c", 2)] and reply["data"]["source"]["uncommitted"] == 0 and not reply["gaps"] and edited(repo) == []
    (repo / "w.c").write_bytes(b"int windows;\r\nint other_line;\r\n")
    (repo / "q.bin").write_text("something else\n")
    reply = ask(projects, "search_source", query="line")
    assert [(row["path"], row["text"]) for row in reply["data"]["records"]] == [("w.c", "int line;")] and reply["data"]["source"]["uncommitted"] == 0
    assert [(gap["code"], gap["at"]) for gap in reply["gaps"]] == [("SECRETS_LEFT_OUT", ["w.c"]), ("FILES_LEFT_OUT", ["q.bin"])]
    assert edited(repo) == ["w.c"]


def test_a_password_that_git_was_told_to_overlook_is_not_read(projects, tmp_path):
    """Everybody has the file, each writes their own password into it, and the mark keeps that out of every commit."""
    repo = projects / "demo"
    # Only some of these names say what is in there.
    names = [".env", "settings.py", "staged.env", "staged.ini"]
    commit(repo, {**dict.fromkeys((*names, "other.env"), "LOGIN = choose_one\n"), "login.c": 'char *login(void) { return "choose_one"; }\n'})
    names.insert(1, "login.c")
    overlook(repo, ["skip-worktree"], ".env", "login.c", "other.env", "settings.py")
    assert not ask(projects, "search_source", query="choose_one")["gaps"]
    for name in names:
        (repo / name).write_text("LOGIN = hunter2!\n" if name != "login.c" else 'char *login(void) { return "hunter2!"; }\nvoid own(void) {}\n')
    git(repo, "add", "staged.env", "staged.ini")
    overlook(repo, ["skip-worktree"], "staged.env", "staged.ini")
    (repo / "b.c").write_text("int plain_edit;\n")
    # They count as they were committed, and every answer says so.
    reply = ask(projects, "search_source", query=["hunter2", "choose_one", "plain_edit"])
    assert found(reply) == [(name, 1) for name in sorted([*names, "b.c", "other.env"])]
    words = text(projects, query="plain_edit")[1]
    assert "with 1 uncommitted file on" in words and "5 left out that may hold a password or key: .env, login.c, settings.py and others)" in words
    replies = [reply, ask(projects, "list_changes"), ask(projects, "trace_source", function="login"), ask(projects, "source_history", at="settings.py:1")]
    for name in names:
        replies.append(ask(projects, "search_source", query="LOGIN", ignore_case=True, path=name, commit=reply["data"]["source"]["commit"]))
        assert found(replies[-1]) == [(name, 1)]
    assert [kept_back(given) for given in replies[:4]] == [[names]] * 4 and [row["path"] for row in replies[1]["data"]["files"]] == ["b.c"]
    # Neither does the combined search have them, nor what stays on the disk for it.
    fill(index := tmp_path / "index.sqlite", projects)
    service = search_http.Service(index, tmp_path, projects=projects)
    for query in ("hunter2", "choose_one", "plain_edit"):
        replies.append(answers.check(asyncio.run(service.call("search", {"query": query, "limit": 50}))))
        assert kept_back(replies[-1]) == [[f"demo/{name}" for name in names]]
        assert sorted({hit["path"] for hit in replies[-1]["data"]["hits"]}) == {"hunter2": [], "choose_one": ["login.c", "settings.py", "staged.ini"], "plain_edit": ["b.c"]}[query], query
    assert "hunter2!" not in str(replies)   # An answer also has the words that were asked.
    stored = {path.parent.name + path.name for path in (tmp_path / "frozen").rglob("*") if path.is_file()}
    assert out(repo, "hash-object", "b.c") in stored and not {out(repo, "hash-object", name) for name in names} & stored


def test_what_takes_the_place_of_a_file_that_git_was_told_to_overlook(projects, tmp_path):
    repo = projects / "demo"
    (tmp_path / "private.txt").write_text("int word_outside;\n")
    commit(repo, dict.fromkeys(("d/x.c", "link.c", "staged.c"), "int word_old;\n"))
    (repo / "staged.c").write_text("int word_staged;\n")
    git(repo, "add", "staged.c")
    overlook(repo, ["skip-worktree"], "a.c", "d/x.c", "link.c", "staged.c")
    for name in ("a.c", "link.c", "staged.c"):
        (repo / name).unlink()
    shutil.rmtree(repo / "d")
    (repo / "a.c").mkdir()
    (repo / "a.c/new.c").write_text("int word_new;\n")
    (repo / "d").write_text("int word_file;\n")
    (repo / "link.c").symlink_to(tmp_path / "private.txt")
    reply = ask(projects, "search_source", query="word_")
    assert [(row["path"], row["text"]) for row in reply["data"]["records"]] == [
        ("a.c/new.c", "int word_new;"), ("d", "int word_file;"), ("link.c", "int word_old;"), ("staged.c", "int word_old;")]
    assert [(gap["code"], gap["at"]) for gap in reply["gaps"]] == [("SECRETS_LEFT_OUT", ["link.c"])]


def test_nobody_looks_for_each_file_that_a_sparse_checkout_lacks(projects, monkeypatch):
    """There can be very many of them, and on a network drive each look takes long."""
    repo, asked = projects / "demo", []
    commit(repo, {f"away/{number % 7}/{number}.c": "int x;\n" for number in range(100)})
    git(repo, "sparse-checkout", "set", "near")

    def spy(real):
        def look(path, *rest, **more):
            asked.append(str(path))
            return real(path, *rest, **more)
        return look
    with monkeypatch.context() as patch:
        for name in ("stat", "lstat"):
            patch.setattr(os, name, spy(getattr(os, name)))
        assert source_version.freeze(repo, time.monotonic() + 30).files == 0
    assert len([path for path in asked if "away" in path]) == 1


# ---------------------------------------------------------------- checkouts in folders of their own


@pytest.fixture
def deep(projects, tmp_path):
    """The same project in a folder for each branch, one of them as a git worktree."""
    root, repo = tmp_path / "deep", projects / "demo"
    shutil.copytree(repo, root / "meter/main/demo")
    shutil.copytree(repo, root / "meter/feature/x/demo")
    git(root / "meter/feature/x/demo", "switch", "-q", "topic/one")
    git(root / "meter/main/demo", "branch", "side")
    git(root / "meter/main/demo", "worktree", "add", "-q", str(root / "meter/side/tree"), "side")
    shutil.copytree(repo, root / "gauge")
    git(root / "gauge", "commit", "-q", "--allow-empty", "-m", "gauge")
    # None of these is a place to look in.
    (root / "meter/main/demo/vendor/lib/.git").mkdir(parents=True)
    (root / "meter/.cache/demo/.git").mkdir(parents=True)
    (root / "meter/loop").symlink_to(root)
    (root / "a/b/c/d/demo/.git").mkdir(parents=True)
    (root / "meter/my branch/demo/.git").mkdir(parents=True)
    return root


NAMES = ["gauge", "meter/feature/x/demo", "meter/main/demo", "meter/side/tree"]


def test_checkouts_are_found_in_folders_for_projects_and_branches(deep):
    reply = source_http.list_repositories(deep)
    assert [row["repository"] for row in reply["repositories"]] == NAMES == source_http.names(deep)
    assert {row["repository"]: row["branch"] for row in reply["repositories"]}["meter/feature/x/demo"] == "topic/one"
    assert [(row["folder"], row["reason"][:6]) for row in reply["skipped"]] == [("meter/my branch/demo", "Rename")]
    for name in (*NAMES, "gauge/.git", "meter/main/demo/vendor/lib", "meter/loop/gauge", "meter", "a/b/c/d/demo", "../deep/gauge", "/gauge", "gauge/"):
        assert (source_http.place(deep, name) is not None) == (name in NAMES), name
    sys.path.insert(0, str(Path(__file__).parents[1] / "common"))
    import git_checkouts
    assert sorted(name for name, _ in git_checkouts.find(deep)) == sorted([*NAMES, "meter/my branch/demo"])


def test_every_tool_takes_the_path_or_a_last_part_that_only_one_has(deep):
    for name in ("meter/feature/x/demo", "x/demo"):
        assert found(ask(deep, "search_source", repository=name, query="fresh")) == [("a.c", 3)]
        reply = ask(deep, "list_changes", repository=name, base="main")
        assert reply["data"]["repository"] == "meter/feature/x/demo" if "repository" in reply["data"] else reply["data"]["source"]["repository"] == "meter/feature/x/demo"
    assert ask(deep, "trace_source", repository="x/demo", function="fresh")["data"]["function"]["file"] == "a.c"
    assert ask(deep, "source_history", repository="tree", at="a.c:3")["data"]["changes"][0]["title"] == "start"
    good, words = text(deep, repository="demo", query="fresh")
    assert not good and "REPOSITORY_UNAVAILABLE" in words and "meter/main/demo" in words      # Two have this last part.


def test_a_branch_in_a_worktree_in_another_folder_of_the_project_has_its_edits(deep):
    (deep / "meter/side/tree/a.c").write_text(MAIN + "int beside;\n")
    assert found(ask(deep, "search_source", repository="meter/main/demo", commit="side", query="beside")) == [("a.c", 4)]


def test_the_same_text_in_several_checkouts_is_one_hit(deep, tmp_path, monkeypatch):
    # The clock moves on between two checkouts.
    clock = itertools.count(10)
    monkeypatch.setattr(search_jobs, "_now", lambda seconds=0: f"2026-01-01T00:00:{next(clock):02}Z" if not seconds else "2025-01-01T00:00:00Z")
    fill(index := tmp_path / "index.sqlite", deep)
    service = search_http.Service(index, None, projects=deep)
    def hits(**arguments):
        reply = answers.check(asyncio.run(service.call("search", arguments)))
        return [(hit["collection"], hit["path"], hit.get("also_in")) for hit in reply["data"]["hits"]], reply
    assert hits(query="far")[0] == [("gauge", "b.c", NAMES[1:])]
    # The branch has another form of it, and that is another hit.
    assert sorted(hits(query="helper", field="name")[0]) == sorted([("gauge", "a.c", NAMES[2:]), ("meter/feature/x/demo", "a.c", None)])
    assert hits(query="far", collection="meter/main/demo")[0] == [("meter/main/demo", "b.c", None)]
    whole = [hit["evidence"] for hit in hits(query="int", limit=20)[1]["data"]["hits"]]
    pages, reply = [], hits(query="int", limit=1)[1]
    while reply:
        pages += [hit["evidence"] for hit in reply["data"]["hits"]]
        reply = reply["next"] and hits(**reply["next"])[1]
    assert pages == whole and len(set(whole)) == len(whole) == 7


def test_the_check_of_an_upgrade_asks_only_what_the_servers_know(projects, tmp_path, monkeypatch):
    from scripts import spt_version
    root, settings = tmp_path / "layered", tmp_path / "settings"
    for place, name in ((".cache/tool", "hidden_words"), ("team/main/demo", "known_words"), ("team/main/demo/vendor/lib", "vendor_words")):
        repo = root / place
        repo.mkdir(parents=True)
        (repo / "a.c").write_text(f"int {name}(void) {{ return 1; }}\n")
        git(repo, "init", "-q")
        git(repo, "add", "a.c")
        git(repo, "commit", "-qm", "start")
    settings.mkdir()
    fill(settings / "index.sqlite", root)
    # An edit that the index has as another version, and that the files do not have any more.
    text_ = (root / "team/main/demo/a.c").read_text()
    (root / "team/main/demo/a.c").write_text("int aaa_only_once(void) { return 1; }\n" + text_)
    service = search_http.Service(settings / "index.sqlite", tmp_path, projects=root)
    assert asyncio.run(service.call("search", {"query": "aaa_only_once"}))["data"]["hits"]
    (root / "team/main/demo/a.c").write_text(text_)
    monkeypatch.setattr(spt_version, "settings", lambda: {"SPT_PROJECTS": str(root), "SPT_SOURCE_PORT": "1", "SPT_SEARCH_PORT": "2"})
    first, second = spt_version.questions(settings)
    assert first["arguments"] == {"repository": "team/main/demo", "query": "known_words"}
    assert second["arguments"]["query"] == "known_words"
