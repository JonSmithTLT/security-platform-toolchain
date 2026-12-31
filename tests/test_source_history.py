"""The Git history tool on small repositories whose history is known."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from commands import source_answer, source_git, source_history, source_http
from tests import answers

ROOT = Path(__file__).resolve().parents[1]
FIRST = "int read(int n)\n{\n    return table[n];\n}\n\nint other(void)\n{\n    return 1;\n}\n"


class Repository:
    def __init__(self, folder):
        self.folder, self.clock = folder, 1_700_000_000
        folder.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *command):
        self.clock += 60
        who = {f"GIT_{role}_{what}": value for role, name in (("AUTHOR", "Ada"), ("COMMITTER", "Bo"))
               for what, value in (("NAME", name), ("EMAIL", "nobody@localhost"), ("DATE", f"{self.clock} +0000"))}
        return subprocess.run(["git", "-C", str(self.folder), "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *command], check=True,
                              capture_output=True, text=True, env={**os.environ, **who, "GIT_CONFIG_GLOBAL": os.devnull}).stdout.strip()

    def commit(self, message, tag=None, **files):
        for name, text in files.items():
            path = self.folder / name.replace("_c", ".c")
            path.write_text(text) if text is not None else path.unlink()
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        if tag:
            self.git("tag", tag)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def project(tmp_path):
    """Two releases, a fix with a copy on the old branch, and a move of the file."""
    repo = Repository(tmp_path / "meter")
    repo.start = repo.commit("Start", "v1", read_c=FIRST)
    repo.git("branch", "old")
    repo.fix = repo.commit("Check n\n\nIt came from the network.", read_c=FIRST.replace("return table[n];", "return n < 4 ? table[n] : 0;"))
    repo.indent = repo.commit("Indent", "v2", read_c=(repo.folder / "read.c").read_text().replace("    return n", "        return n"))
    repo.git("mv", "read.c", "parse.c")
    repo.moved = repo.commit("Move it", "v3")
    repo.git("checkout", "-q", "old")
    repo.commit("Beside it", "v1.1", old_c="int old;\n")
    repo.git("cherry-pick", repo.fix)
    repo.copy = repo.git("rev-parse", "HEAD")
    repo.git("tag", "v1.2")
    repo.git("checkout", "-q", "main")
    return repo


def ask(repo, commit=None, **asked):
    return answers.check(source_answer.history(source_history.source_history(repo.folder, commit or repo.moved, **asked), asked))


def test_a_line_gives_its_commit_its_tags_and_its_copies(project):
    reply = ask(project, at="parse.c:3")
    assert reply["status"] == "ok" and reply["data"]["line"] == {"at": "parse.c:3", "code": "        return n < 4 ? table[n] : 0;"}
    change, = reply["data"]["changes"]
    # Not the commit that only indented the line, and not the one that moved the file.
    assert (change["commit"], change["author"], change["title"], change["message"]) == (project.fix, "Ada", "Check n", "It came from the network.")
    assert change["hunks"] == [{"path": "read.c", "old_line": 3, "new_line": 3, "function": "int read(int n)",
                                "removed": ["    return table[n];"], "added": ["    return n < 4 ? table[n] : 0;"]}]
    assert change["tags"] == ["v2", "v3"] and change["copies"] == [{"commit": project.copy, "same_lines": True, "tags": ["v1.2"]}]
    assert change["earlier"] == {"commit": project.start, "at": "read.c:3"}
    before = ask(project, **{"commit": change["earlier"]["commit"], "at": change["earlier"]["at"]})["data"]
    assert before["line"]["code"] == "    return table[n];" and before["changes"][0]["commit"] == project.start
    assert "earlier" not in before["changes"][0] and before["changes"][0]["tags"][0] == "v1"


def test_a_commit_by_a_short_id_and_only_one_of_its_files(project):
    both = project.commit("Two files", a_c="int a;\n", b_c="int b;\n")
    data = ask(project, change=both[:9])["data"]
    assert [file["path"] for file in data["changes"][0]["files"]] == ["a.c", "b.c"] and data["changes"][0]["tags"] == []
    one = ask(project, change=both[:9], path="b.c")["data"]["changes"][0]
    assert one["files"] == [{"path": "b.c", "added": 1, "removed": 0}] and [hunk["added"] for hunk in one["hunks"]] == [["int b;"]]
    move = ask(project, change=project.moved)["data"]["changes"][0]
    assert move["files"] == [{"old_path": "read.c", "path": "parse.c", "added": 0, "removed": 0}] and move["hunks"] == []


def test_a_text_gives_the_commits_that_added_and_removed_it_with_pages(project):
    end = project.commit("Take it out", parse_c="int nothing;\n")
    first = ask(project, commit=end, text="table[n]", limit=1)
    assert [change["commit"] for change in first["data"]["changes"]] == [end]
    assert first["next"] == {"text": "table[n]", "limit": 1, "skip": 1}
    last = ask(project, commit=end, text="return table[n]", path="read.c", limit=20)
    assert [change["commit"] for change in last["data"]["changes"]][-1] == project.start and last["next"] is None
    assert ask(project, text="never there", path="parse.c")["status"] == "empty"
    # A file that is gone now still has its history.
    assert ask(project, text="table[n]", path="read.c")["status"] == "ok"


def test_code_that_looks_like_a_header_is_code(project):
    odd = "-- a/x\n++ b/y\n@@ -1 +1 @@\n"
    project.commit("Add", odd_c=odd)
    gone = project.commit("Change", odd_c="new\n")
    hunk, = ask(project, change=gone)["data"]["changes"][0]["hunks"]
    assert hunk["removed"] == odd.splitlines() and hunk["added"] == ["new"] and hunk["path"] == "odd.c"


def test_long_things_are_cut_and_said(project):
    big = project.commit("Big", big_c="".join(f"int x{n};{'y' * 400 if n == 0 else ''}\n" for n in range(100)))
    reply = ask(project, change=big)
    hunk, = reply["data"]["changes"][0]["hunks"]
    assert len(hunk["added"]) == source_history.MAX_LINES and hunk["added_total"] == 100 and len(hunk["added"][0]) == source_history.MAX_LINE + 1
    assert reply["status"] == "partial" and [gap["code"] for gap in reply["gaps"]] == ["LISTS_CUT"]


def test_a_shallow_checkout_says_that_its_history_is_cut(project, tmp_path):
    subprocess.run(["git", "clone", "-q", "--depth=1", f"file://{project.folder}", str(tmp_path / "shallow")], check=True)
    project.folder = tmp_path / "shallow"
    reply = ask(project, at="parse.c:3")
    assert reply["status"] == "partial" and reply["gaps"][0]["code"] == "HISTORY_CUT"
    assert reply["data"]["changes"][0]["commit"] == project.moved


@pytest.mark.parametrize("asked, code", [
    ({}, "INVALID_ARGUMENTS"), ({"at": "parse.c"}, "INVALID_ARGUMENTS"), ({"at": "parse.c:0"}, "INVALID_ARGUMENTS"),
    ({"at": "../x:1"}, "INVALID_ARGUMENTS"), ({"at": "parse.c:1", "text": "x"}, "INVALID_ARGUMENTS"), ({"change": "HEAD~1"}, "INVALID_ARGUMENTS"),
    ({"change": "--all"}, "INVALID_ARGUMENTS"), ({"text": "a\nb"}, "INVALID_ARGUMENTS"), ({"text": "x", "limit": 21}, "INVALID_ARGUMENTS"),
    ({"text": "x", "limit": True}, "INVALID_ARGUMENTS"), ({"at": 3}, "INVALID_ARGUMENTS"),
    ({"at": "parse.c:900"}, "LINE_NOT_FOUND"), ({"at": "gone.c:1"}, "PATH_NOT_FOUND"), ({"text": "x", "path": "never.c"}, "PATH_NOT_FOUND"),
    ({"change": "0123456789"}, "CHANGE_NOT_FOUND")])
def test_mistakes_have_a_code(project, asked, code):
    reply = ask(project, **asked)
    assert (reply["status"], reply["error"]["code"]) == ("error", code)


def test_settings_and_attributes_of_the_repository_start_nothing(project, tmp_path):
    trap = tmp_path / "trap"
    trap.write_text(f"#!/bin/sh\ntouch {tmp_path}/sprung\ncat \"$1\"\n")
    trap.chmod(0o755)
    for name, value in (("log.showSignature", "true"), ("gpg.program", trap), ("diff.external", trap), ("diff.c.textconv", trap), ("diff.c.command", trap),
                        ("core.pager", trap), ("core.fsmonitor", trap), ("core.sshCommand", trap), ("blame.ignoreRevsFile", "/etc/passwd")):
        project.git("config", name, str(value))
    (project.folder / ".gitattributes").write_text("*.c diff=c\n")
    project.commit("Attributes")
    head = project.git("rev-parse", "HEAD")
    # The commit above went through some of them, which shows that the trap works.
    (tmp_path / "sprung").unlink()
    for asked in ({"at": "parse.c:3"}, {"change": project.fix}, {"text": "table[n]"}):
        assert ask(project, commit=head, **asked)["status"] == "ok"
    assert not (tmp_path / "sprung").exists()


def test_the_change_is_there_when_the_time_ends_before_the_tags(project, monkeypatch):
    def late(*_):
        raise source_git.SourceError("SEARCH_TIMEOUT")
    monkeypatch.setattr(source_history._History, "tags", late)
    reply = ask(project, at="parse.c:3")
    assert reply["data"]["changes"][0]["commit"] == project.fix and [gap["code"] for gap in reply["gaps"]] == ["TAGS_NOT_KNOWN"]


def test_too_little_time_is_an_error(project, monkeypatch):
    monkeypatch.setattr(source_git, "SECONDS", 0)
    began = time.monotonic()
    assert ask(project, text="table")["error"]["code"] == "HISTORY_TIMEOUT" and time.monotonic() - began < 2


def test_through_the_server_and_on_the_command_line(project):
    root = project.folder.parent
    reply = source_http.search(root, {"repository": "meter", "at": "parse.c:3"}, "source_history")
    assert reply["result"]["source"] == {"repository": "meter", "commit": project.moved} and reply["result"]["changes"][0]["commit"] == project.fix
    assert source_http.search(root, {"repository": "gone", "at": "parse.c:3"}, "source_history")["error"]["code"] == "REPOSITORY_UNAVAILABLE"
    assert source_http.search(root, {"repository": "meter", "at": "parse.c:3", "nothing": 1}, "source_history")["error"]["code"] == "INVALID_ARGUMENTS"
    done = subprocess.run([sys.executable, "-m", "commands.source_history", "--repo", str(project.folder), "--commit", project.moved, "--at", "parse.c:3"],
                          cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 0 and answers.check(json.loads(done.stdout))["data"]["changes"][0]["commit"] == project.fix


def command(*options, code=0):
    done = subprocess.run([sys.executable, "-m", "commands.source_history", *map(str, options)], cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == code and not done.stderr, done
    return answers.check(json.loads(done.stdout))


def test_the_command_goes_on_with_next_as_it_is(project):
    # The history moves on between the two calls. The second page is still about the commit of the first.
    page = command("--repo", project.folder, "--commit", project.moved, "--text", "table[n]", "--path", "read.c", "--limit", 1)
    assert [change["commit"] for change in page["data"]["changes"]] == [project.moved]
    project.commit("Later", parse_c="int table[n];\n")
    seen = []
    while page["next"]:
        options = [part for name, value in page["next"].items() for part in (f"--{name}", value)]
        page = command("--repo", project.folder, *options)
        assert page["data"]["source"]["commit"] == project.moved
        seen += [change["commit"] for change in page["data"]["changes"]]
    assert seen == [project.start]


@pytest.mark.parametrize("wrong", [["--limit", "many"], ["--skip", "x"], ["--nothing", "1"], ["--limit", "1", "--limit", "2"], ["--text"], ["--limit", "0"]])
def test_wrong_options_of_the_command_give_one_answer(project, wrong):
    reply = command("--repo", project.folder, "--commit", project.moved, "--text", "table", *wrong, code=1)
    assert (reply["status"], reply["error"]["code"], reply["data"], reply["next"]) == ("error", "INVALID_ARGUMENTS", None, None)


def test_the_command_says_that_it_needs_a_commit(project):
    reply = command("--repo", project.folder, "--text", "table", code=1)
    assert reply["error"]["code"] == "INVALID_ARGUMENTS" and "--commit" in reply["error"]["message"]


LONG = "".join(f"int v{n};\n" for n in range(30))


def gaps(reply):
    return [gap["code"] for gap in reply["gaps"]]


def test_a_file_that_moved_and_changed_in_one_commit(project):
    before = project.commit("Add", long_c=LONG)
    project.git("mv", "long.c", "moved.c")
    both = project.commit("Move and change", moved_c=LONG.replace("v3;", "v3x;"))
    change, = ask(project, commit=both, at="moved.c:4")["data"]["changes"]
    assert change["files"] == [{"old_path": "long.c", "path": "moved.c", "added": 1, "removed": 1}]
    assert (change["hunks"][0]["removed"], change["earlier"]) == (["int v3;"], {"commit": before, "at": "long.c:4"})
    assert ask(project, change=both, path="moved.c")["data"]["changes"][0]["hunks"] == change["hunks"]
    project.git("mv", "moved.c", "again.c")
    end = project.commit("Only move")
    moved = ask(project, commit=end, text="int v7;", path="again.c")["data"]["changes"][0]
    assert moved["files"] == [{"old_path": "moved.c", "path": "again.c", "added": 0, "removed": 0}] and moved["hunks"] == []


def test_the_place_that_was_asked_for_is_shown_among_many(project):
    project.commit("Add", long_c=LONG)
    many = project.commit("Every second line", long_c="".join(f"int {'w' if n % 2 else 'v'}{n};\n" for n in range(30)))
    reply = ask(project, commit=many, at="long.c:30")
    change, = reply["data"]["changes"]
    assert (change["hunks"][-1]["added"], change["hunks_total"], change["earlier"]["at"], gaps(reply)) == (["int w29;"], 15, "long.c:30", ["LISTS_CUT"])
    reply = ask(project, commit=many, text="w27")
    change, = reply["data"]["changes"]
    assert [hunk["added"] for hunk in change["hunks"]] == [["int w27;"]] and change["hunks_without_text"] == 14 and reply["status"] == "ok"


def test_many_tags_are_cut_and_said(project):
    for number in range(source_history.MAX_TAGS):
        project.git("tag", f"n{number}")
    reply = ask(project, at="parse.c:3")
    change, = reply["data"]["changes"]
    assert (len(change["tags"]), change["tags_total"], gaps(reply)) == (source_history.MAX_TAGS, source_history.MAX_TAGS + 2, ["LISTS_CUT"])


def test_a_text_that_only_a_merge_has_and_one_that_a_merge_dropped(project):
    project.git("checkout", "-q", "-b", "side")
    side = project.commit("On the side", parse_c=(project.folder / "parse.c").read_text() + "int dropped;\n")
    project.git("checkout", "-q", "main")
    project.commit("On main", m_c="int m;\n")
    project.git("merge", "-q", "--no-commit", "--no-ff", "side")
    text = subprocess.run(["git", "-C", str(project.folder), "show", "main:parse.c"], check=True, capture_output=True, text=True).stdout
    merge = project.commit("Merge", parse_c=text.replace("return 1;", "return evil;"))
    for path in ({}, {"path": "parse.c"}):
        assert [change["commit"] for change in ask(project, commit=merge, text="evil", **path)["data"]["changes"]] == [merge]
        reply = ask(project, commit=merge, text="int dropped", **path)
        assert [change["commit"] for change in reply["data"]["changes"]] == [side] and gaps(reply) == ["TEXT_STATE_DIFFERS"] and reply["data"]["has_text"] is False


def test_copies_are_found_by_long_titles_and_compared(project):
    for title in ("L" * 400, "Fix the\nfolded title"):
        project.git("checkout", "-q", "main")
        fix = project.commit(title, parse_c=(project.folder / "parse.c").read_text().replace("return ", "return 1 + ", 1))
        project.git("checkout", "-q", "old")
        project.git("cherry-pick", "-X", "theirs", fix)
        copy, = ask(project, change=fix)["data"]["changes"][0]["copies"]
        assert copy["commit"] == project.git("rev-parse", "HEAD")
    project.git("checkout", "-q", "main")
    when = ["--date", "2024-01-01T00:00:00+00:00"]
    found = []
    for name in ("one", "two"):
        (project.folder / name).write_text(name)
        project.git("add", "-A")
        project.git("commit", "-q", "-m", "Update", *when)
        found.append(project.git("rev-parse", "HEAD"))
    assert ask(project, change=found[1])["data"]["changes"][0]["copies"] == [{"commit": found[0], "same_lines": False, "tags": []}]


def test_tags_are_read_from_this_repository_only(project, tmp_path):
    other = Repository(tmp_path / "private")
    other.git("fetch", "-q", str(project.folder), "main:taken")
    other.git("tag", "secret", project.moved)
    git = project.folder / ".git"
    # A link in the folder of the tags, a second place for all of it, and parents that nobody committed.
    assert gaps(ask(project, change=project.fix)) == []
    (git / "refs/tags/x").symlink_to(other.folder / ".git/refs/tags")
    (git / "refs/tags/y").symlink_to(other.folder / ".git/refs/tags/secret")
    (git / "info").mkdir(exist_ok=True)
    (git / "info/grafts").write_text(f"{project.start} {project.fix}\n")
    reply = ask(project, change=project.fix)
    assert reply["data"]["changes"][0]["tags"] == ["v2", "v3"] and gaps(reply) == ["TAGS_NOT_KNOWN"]
    (git / "refs/tags/x").unlink()
    (git / "refs/tags/y").unlink()
    (git / "commondir").write_text(str(other.folder / ".git"))
    assert "secret" not in json.dumps(ask(project, change=project.fix))
    (git / "commondir").unlink()
    (git / "refs/tags/broken").write_text("1" * 40 + "\n")
    reply = ask(project, change=project.fix)
    assert reply["data"]["changes"][0]["tags"] == ["v2", "v3"] and gaps(reply) == ["TAGS_NOT_KNOWN"]


def test_packed_and_annotated_tags(project):
    project.git("tag", "-a", "-m", "Signed off", "v4", project.moved)
    project.git("tag", "a-file", project.git("rev-parse", "main:parse.c"))
    project.git("pack-refs", "--all")
    assert ask(project, change=project.moved)["data"]["changes"][0]["tags"] == ["v3", "v4"]


def test_a_submodule_is_named(project, tmp_path):
    inner = Repository(tmp_path / "inner")
    inner.commit("Inner", x_c="int needle;\n")
    project.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner.folder), "sub")
    head = project.commit("Use it")
    assert ask(project, commit=head, at="sub/x.c:1")["error"]["code"] == "IN_SUBMODULE"
    assert ask(project, commit=head, text="needle", path="sub")["error"]["code"] == "IN_SUBMODULE"
    (project.folder / "around").mkdir()
    project.git("mv", "sub", "around/sub")
    assert gaps(ask(project, commit=project.commit("Move it"), text="needle", path="around")) == ["SUBMODULES_NOT_READ"]
    reply = ask(project, commit=head, text="needle")
    assert reply["status"] != "empty" and gaps(reply) == ["SUBMODULES_NOT_READ"]


@pytest.mark.parametrize("name", ['a"b.c', "größe.c", "tab\tin.c", "back\\slash.c"])
def test_odd_names(project, name):
    (project.folder / name).write_text(LONG)
    first = project.commit("Odd name")
    assert [hunk["path"] for hunk in ask(project, change=first)["data"]["changes"][0]["hunks"]] == [name]
    project.git("mv", name, "plain.c")
    end = project.commit("Move")
    change, = ask(project, commit=end, at="plain.c:3")["data"]["changes"]
    assert (change["commit"], change["hunks"][0]["path"]) == (first, name)


def test_a_change_that_is_too_large_is_still_named(project, monkeypatch):
    big = project.commit("Big", big_c="int x;\n" * 3000)
    monkeypatch.setattr(source_history, "MAX_OUTPUT", 20_000)
    reply = ask(project, change=big)
    assert reply["data"]["changes"][0]["files"] == [{"path": "big.c", "added": 3000, "removed": 0}] and gaps(reply) == ["CHANGE_NOT_SHOWN"]


def test_the_code_of_one_answer_has_a_limit(project, monkeypatch):
    big = project.commit("Big", big_c=f"int {'x' * 200};\n" * 10)
    monkeypatch.setattr(source_history, "MAX_CODE", 1000)
    reply = ask(project, change=big)
    hunk, = reply["data"]["changes"][0]["hunks"]
    assert (len(hunk["added"]), hunk["added_total"], gaps(reply)) == (4, 10, ["LISTS_CUT"])


def test_an_old_file_that_is_missing_is_not_a_short_file(project):
    blob = project.git("rev-parse", f"{project.start}:read.c")
    (project.folder / ".git/objects" / blob[:2] / blob[2:]).unlink()
    assert ask(project, at="parse.c:3")["error"]["code"] == "SOURCE_READ_FAILED"


def test_what_was_found_stays_when_the_time_ends(project, monkeypatch):
    run = source_git._run

    def late(directory, env, args, maximum, deadline, **more):
        if any(one.startswith("-S") for one in args):
            more["sink"](f"\0{project.fix}\n\nread.c\n\0{project.start}".encode())
            raise source_git.SourceError("SEARCH_TIMEOUT")
        return run(directory, env, args, maximum, deadline, **more)
    monkeypatch.setattr(source_git, "_run", late)
    reply = ask(project, text="table[n]")
    assert [change["commit"] for change in reply["data"]["changes"]] == [project.fix] and gaps(reply) == ["HISTORY_NOT_READ_TO_THE_END"]
    assert ask(project, text="table[n]", skip=1)["error"]["code"] == "HISTORY_TIMEOUT"


def test_tags_on_tags_and_a_tag_whose_commit_is_missing(project):
    for name, on in (("one", project.moved), ("two", "one"), ("three", "two")):
        project.git("tag", "-a", "-m", name, name, on)
    assert ask(project, change=project.moved)["data"]["changes"][0]["tags"] == ["v3", "one", "two", "three"]
    lost = project.commit("Lost")
    project.git("tag", "-a", "-m", "x", "lost")
    project.git("reset", "-q", "--hard", project.moved)
    (project.folder / ".git/objects" / lost[:2] / lost[2:]).unlink()
    assert gaps(ask(project, change=project.moved)) == ["TAGS_NOT_KNOWN"]


def test_tags_that_git_packs_during_the_call(project, monkeypatch):
    small, packed = source_history._small, []

    def pack(path, most):
        if not packed:
            packed.append(project.git("pack-refs", "--all"))
        return small(path, most)
    monkeypatch.setattr(source_history, "_small", pack)
    reply = ask(project, change=project.fix)
    assert reply["data"]["changes"][0]["tags"] == ["v2", "v3"] and gaps(reply) == [] and packed


def test_binary_files_are_not_called_the_same(project):
    found = []
    for data in (b"\0one", b"\0two", b"\0three"):
        (project.folder / "b.bin").write_bytes(data)
        project.git("add", "-A")
        project.git("commit", "-q", "-m", "Update", "--date", "2024-01-01T00:00:00+00:00")
        found.append(project.git("rev-parse", "HEAD"))
    assert {copy["same_lines"] for copy in ask(project, change=found[2])["data"]["changes"][0]["copies"]} == {False}


def test_a_large_folder_that_moved(project):
    (project.folder / "old").mkdir()
    for number in range(230):
        (project.folder / f"old/{number}.c").write_text(f"int first{number};\n" + LONG)
    project.commit("Many")
    project.git("mv", "old", "new")
    (project.folder / "new/7.c").write_text("int other;\n" + LONG)
    end = project.commit("Move all")
    change, = ask(project, change=end, path="new")["data"]["changes"]
    assert [hunk["added"] for hunk in change["hunks"]] == [["int other;"]] and change["files_total"] == 230


def test_the_line_with_the_text_is_there_in_a_large_change(project):
    for number in range(100):
        (project.folder / f"{number}.c").write_text(f"int {'x' * 250};\n" * 30 + ("int needle;\n" if number == 90 else ""))
    end = project.commit("Import")
    change, = ask(project, commit=end, text="needle")["data"]["changes"]
    hunk, = change["hunks"]
    long = project.commit("Long line", long_c="x" * 5000 + "thorn" + "y" * 5000 + "\n")
    reply = ask(project, commit=long, text="thorn")
    assert "thorn" in reply["data"]["changes"][0]["hunks"][0]["match"]["code"] and reply["data"]["has_text"] is True
    assert hunk["match"] == {"side": "added", "line": 31, "code": "int needle;"} and hunk["added_total"] == 31 and change["hunks_without_text"] == 99


def test_a_file_that_cannot_be_read_does_not_mean_that_the_text_is_gone(project):
    end = project.commit("Only one has it", a_c="int needle;\nint more;\n", z_c="int z;\n")
    blob = project.git("rev-parse", f"{end}:a.c")
    for number in range(3):
        project.commit("Beside it", z_c="int needle;\n")
        last = project.commit("And out", z_c="int z;\n")
    (project.folder / ".git/objects" / blob[:2] / blob[2:]).unlink()
    reply = ask(project, commit=last, text="needle", limit=1)
    assert [change["commit"] for change in reply["data"]["changes"]] == [last]
    assert "has_text" not in reply["data"] and "TEXT_STATE_NOT_KNOWN" in gaps(reply)


def test_a_long_text_in_a_long_line_is_whole(project):
    text = "ab" * 128
    end = project.commit("Long", l_c="x" * 900 + text + "y" * 900 + "\n")
    match = ask(project, commit=end, text=text)["data"]["changes"][0]["hunks"][0]["match"]
    assert text in match["code"] and match["code"].startswith("…") and match["code"].endswith("…")


def raw_commit(project, message, tree, parent, when=1_700_000_000):
    """A commit whose message Git does not change to UTF-8."""
    data = f"tree {tree}\nparent {parent}\nauthor Ada <nobody@localhost> {when} +0000\ncommitter Bo <nobody@localhost> {when} +0000\n\n".encode() + message
    return subprocess.run(["git", "-C", str(project.folder), "hash-object", "-t", "commit", "-w", "--stdin"], input=data, check=True,
                          capture_output=True).stdout.decode().strip()


def test_a_copy_with_a_title_that_is_not_utf8(project):
    title = "Größe prüfen\n".encode("latin-1")
    fix = raw_commit(project, title, project.git("rev-parse", f"{project.fix}^{{tree}}"), project.start)
    copy = raw_commit(project, title, project.git("rev-parse", f"{project.copy}^{{tree}}"), project.git("rev-parse", f"{project.copy}^"))
    project.git("tag", "old-release", copy)
    assert ask(project, change=fix)["data"]["changes"][0]["copies"] == [{"commit": copy, "same_lines": True, "tags": ["old-release"]}]


@pytest.mark.parametrize("title", ["Größe prüfen", "üß"])
def test_a_copy_whose_title_git_changed_to_utf8(project, title):
    fix = raw_commit(project, title.encode("latin-1") + b"\n", project.git("rev-parse", f"{project.fix}^{{tree}}"), project.start)
    project.git("checkout", "-q", "-b", "older", project.start)
    project.git("cherry-pick", fix)
    copy = project.git("rev-parse", "HEAD")
    assert project.git("log", "-1", "--format=%s") == title
    for one, other in ((fix, copy), (copy, fix)):
        project.git("tag", "-f", "here", other)
        assert ask(project, change=one)["data"]["changes"][0]["copies"] == [{"commit": other, "same_lines": True, "tags": ["here"]}]


def test_very_many_files_that_moved_and_changed(project, monkeypatch):
    (project.folder / "old").mkdir()
    (project.folder / "new").mkdir()
    for number in range(1100):
        (project.folder / f"old/{number}.c").write_text(f"int first{number};\n" + LONG)
    before = project.commit("Many")
    for number in range(1100):
        (project.folder / f"old/{number}.c").unlink()
        (project.folder / f"new/q{number}x.c").write_text(f"int first{number};\n" + LONG.replace("v3;", "v3x;"))
    end = project.commit("Move and change all")
    reply = ask(project, commit=end, at="new/q7x.c:5")
    change, = reply["data"]["changes"]
    assert change["files"] == [{"old_path": "old/7.c", "path": "new/q7x.c", "added": 1, "removed": 1}] and gaps(reply) == []
    assert change["earlier"] == {"commit": before, "at": "old/7.c:5"}
    whole, = ask(project, change=end)["data"]["changes"]
    assert whole["hunks"][0]["removed"] == ["int v3;"] and whole["files"][0]["removed"] == 1
    monkeypatch.setattr(source_history, "SECONDS_FOR_MOVES", 0)
    # Nothing can have moved in the first commit.
    assert "MOVES_NOT_KNOWN" not in gaps(ask(project, commit=end, change=project.start))
    reply = ask(project, commit=end, at="new/q7x.c:5")
    assert reply["data"]["changes"][0]["files"] == [{"path": "new/q7x.c", "added": 31, "removed": 0}] and "MOVES_NOT_KNOWN" in gaps(reply)


def test_a_commit_graph_with_a_false_parent_is_not_used(project):
    alone = project.start
    for _ in range(3):      # Later and longer than the fix, or Git does not look.
        alone = raw_commit(project, b"Alone\n", project.git("rev-parse", f"{project.start}^{{tree}}"), alone, 1_800_000_000)
    project.git("tag", "alone", alone)
    project.git("commit-graph", "write", "--reachable")
    path = project.folder / ".git/objects/info/commit-graph"
    data = bytearray(path.read_bytes())
    chunks = {}
    for place in range(8, 8 + 12 * data[6], 12):
        chunks[bytes(data[place:place + 4])] = int.from_bytes(data[place + 4:place + 12], "big")
    names = [bytes(data[at:at + 20]).hex() for at in range(chunks[b"OIDL"], chunks[b"CDAT"], 20)]
    place = chunks[b"CDAT"] + 36 * names.index(alone) + 20
    data[place:place + 4] = names.index(project.fix).to_bytes(4, "big")
    path.chmod(0o644)
    path.write_bytes(data)
    # Git itself believes it.
    assert project.fix in project.git("rev-list", "alone").split()
    assert ask(project, change=project.fix)["data"]["changes"][0]["tags"] == ["v2", "v3"]


def test_a_text_that_no_shown_place_has(project):
    (project.folder / "b.bin").write_bytes(b"\0needle")
    end = project.commit("Binary", u_c="int u;\n")
    change, = ask(project, commit=end, text="needle")["data"]["changes"]
    assert change["hunks"] == [] and change["hunks_without_text"] == 1


def test_the_time_before_a_folder_was_a_submodule(project, tmp_path):
    (project.folder / "sub").mkdir()
    (project.folder / "sub/x.c").write_text("int needle;\n")
    before = project.commit("In the project")
    project.git("rm", "-q", "-r", "sub")
    gone = project.commit("Out")
    inner = Repository(tmp_path / "inner")
    inner.commit("Inner", y_c="int y;\n")
    project.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner.folder), "sub")
    head = project.commit("Use it")
    assert [file["path"] for file in ask(project, commit=head, change=before, path="sub")["data"]["changes"][0]["files"]] == ["sub/x.c"]
    reply = ask(project, commit=head, text="needle", path="sub")
    assert [change["commit"] for change in reply["data"]["changes"]] == [gone, before] and gaps(reply) == ["SUBMODULES_NOT_READ"]
    reply = ask(project, commit=head, text="needle", path="sub/x.c")
    assert [change["commit"] for change in reply["data"]["changes"]] == [gone, before] and gaps(reply) == ["SUBMODULES_NOT_READ"]
    assert ask(project, commit=head, change=head, path="sub/y.c")["error"]["code"] == "IN_SUBMODULE"


def test_a_path_that_the_commit_does_not_have(project):
    assert ask(project, change=project.fix, path="raed.c")["error"]["code"] == "PATH_NOT_FOUND"
    # This one is there, and the commit did not change it.
    reply = ask(project, change=project.git("rev-parse", "v1.2"), path="old.c")
    assert reply["status"] == "ok" and reply["data"]["changes"][0]["files"] == []


def test_files_that_are_too_large(project, monkeypatch):
    big = project.commit("Big", big_c="int x;\n" * 3000)
    read = source_history._History.read

    def small(self, *args, **more):
        if "--numstat" in args:
            raise source_git.SourceError("SEARCH_LIMIT")
        return read(self, *args, **more)
    monkeypatch.setattr(source_history._History, "read", small)
    reply = ask(project, change=big)
    assert reply["data"]["changes"][0]["title"] == "Big" and reply["data"]["changes"][0]["files"] == [] and gaps(reply) == ["CHANGE_NOT_SHOWN"]
    monkeypatch.setattr(source_history, "MAX_OUTPUT", 20_000)
    assert ask(project, commit=big, at="big.c:2")["error"]["code"] == "FILE_TOO_LARGE"


def test_a_side_branch_whose_change_a_merge_threw_away(project):
    project.git("checkout", "-q", "-b", "side")
    side = project.commit("On the side", parse_c="int needle;\n")
    project.git("checkout", "-q", "main")
    project.commit("On main", m_c="int m;\n")
    project.git("merge", "-q", "--no-ff", "-s", "ours", "-m", "Merge", "side")
    reply = ask(project, commit=project.git("rev-parse", "HEAD"), text="needle", path="parse.c")
    assert [change["commit"] for change in reply["data"]["changes"]] == [side] and gaps(reply) == ["TEXT_STATE_DIFFERS"]


def test_many_copies_are_cut_and_said(project):
    tree = project.git("rev-parse", f"{project.start}^{{tree}}")
    parent = project.start
    for _ in range(source_history.MAX_COPIES + 3):
        parent = raw_commit(project, b"Again\n", tree, parent)
    project.git("tag", "again", parent)
    reply = ask(project, change=parent)
    change, = reply["data"]["changes"]
    assert (len(change["copies"]), change["copies_total"]) == (source_history.MAX_COPIES, source_history.MAX_COPIES + 2) and "LISTS_CUT" in gaps(reply)


def test_a_history_too_long_for_one_walk_still_gives_the_tags(project, monkeypatch):
    read = source_history._History.read

    def small(self, *args, **more):
        if args[:2] == ("rev-list", "--tags"):
            raise source_git.SourceError("SEARCH_LIMIT")
        return read(self, *args, **more)
    monkeypatch.setattr(source_history._History, "read", small)
    reply = ask(project, at="parse.c:3")
    assert reply["data"]["changes"][0]["tags"] == ["v2", "v3"] and reply["data"]["changes"][0]["copies"][0]["tags"] == ["v1.2"] and gaps(reply) == []


def test_a_commit_that_needs_too_much_memory_is_still_named_with_its_tags(project, monkeypatch):
    tree = {}
    for name, text in (("before", "int x;\n"), ("after", "\n" * 3_000_000)):
        tree[name] = project.git("rev-parse", f"{project.commit(name, big_c=text)}^{{tree}}")
    old = raw_commit(project, b"Old\n", tree["before"], project.start)
    big, copy = (raw_commit(project, b"Big\n", tree["after"], parent) for parent in (old, raw_commit(project, b"Older\n", tree["before"], old)))
    project.git("tag", "big", big)
    project.git("tag", "copy", copy)
    monkeypatch.setattr(source_git, "MAX_MEMORY", 60 << 20)
    reply = ask(project, change=big)
    change, = reply["data"]["changes"]
    assert (change["title"], change["tags"], change["copies"]) == ("Big", ["big"], [{"commit": copy, "tags": ["copy"]}]) and gaps(reply) == ["CHANGE_NOT_SHOWN"]


def test_commits_that_were_not_shown_in_time_come_next(project, monkeypatch):
    end = project.commit("Take it out", parse_c="int nothing;\n")
    whole = [change["commit"] for change in ask(project, commit=end, text="table[n]")["data"]["changes"]]
    hunks, seen = source_history._History.hunks, []

    def late(self, *args):
        seen.append(1)
        if len(seen) == 2:
            raise source_git.SourceError("SEARCH_TIMEOUT")
        return hunks(self, *args)
    monkeypatch.setattr(source_history._History, "hunks", late)
    first = ask(project, commit=end, text="table[n]")
    assert [change["commit"] for change in first["data"]["changes"]] == whole[:1] and first["next"] == {"text": "table[n]", "skip": 1}
    assert [change["commit"] for change in ask(project, commit=end, **first["next"])["data"]["changes"]] == whole[1:]


def test_the_time_for_moves_is_for_all_commits_together(project, monkeypatch):
    commits = [project.commit(str(number), **{f"n{number}_c": "int needle;\n"}) for number in range(3)]
    run, tried = source_history._History.run, []

    def slow(self, *args, **more):
        if "-l0" in args and "--numstat" in args:
            tried.append(1)
            time.sleep(0.3)
        return run(self, *args, **more)
    monkeypatch.setattr(source_history._History, "run", slow)
    monkeypatch.setattr(source_history, "SECONDS_FOR_MOVES", 0.5)
    reply = ask(project, commit=commits[-1], text="needle")
    assert len(reply["data"]["changes"]) == 3 and len(tried) == 1 and gaps(reply) == ["MOVES_NOT_KNOWN"]


def test_a_search_for_copies_that_gives_too_much_does_not_cost_the_tags(project, monkeypatch):
    title = "修复 错误"
    fix = raw_commit(project, title.encode() + b"\n", project.git("rev-parse", f"{project.fix}^{{tree}}"), project.start)
    project.git("checkout", "-q", "-b", "older", project.start)
    project.git("cherry-pick", fix)
    project.git("tag", "here")
    read, searched = source_history._History.read, []

    def small(self, *args, **more):
        if args[:2] == ("rev-list", "--all"):
            searched.extend(one for one in args if type(one) is bytes)
            if len(searched) > 1:
                raise source_git.SourceError("SEARCH_LIMIT")
        return read(self, *args, **more)
    monkeypatch.setattr(source_history._History, "read", small)
    copy, = ask(project, change=fix)["data"]["changes"][0]["copies"]
    # For the whole title. A part of it, such as the space, is in nearly every commit of a large project.
    assert copy["tags"] == ["here"] and searched == [b"--grep=" + title.encode()]
    reply = ask(project, change=project.fix)
    assert reply["data"]["changes"][0]["tags"] == ["v2", "v3"] and gaps(reply) == ["TAGS_NOT_KNOWN"]


def test_a_small_move_after_the_time_for_moves_is_over(project, monkeypatch):
    project.commit("Add", long_c=LONG)
    project.git("mv", "long.c", "moved.c")
    both = project.commit("Move and change", moved_c=LONG.replace("v3;", "v3x;"))
    monkeypatch.setattr(source_history, "SECONDS_FOR_MOVES", 0)
    change, = ask(project, change=both)["data"]["changes"]
    assert change["files"] == [{"old_path": "long.c", "path": "moved.c", "added": 1, "removed": 1}]
