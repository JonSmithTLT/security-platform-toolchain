"""Run the text check with a stand-in for the reader of C, so the texts that it gets are known."""

import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import jobs
import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux" or not shutil.which("jq"), reason="runs the wrapper with Linux bash and jq")
STAND_IN = Path(__file__).resolve().parent / "fixtures/repository-checks/stand_in_reader.py"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always"]


class Check:
    def __init__(self, installed, tmp_path):
        self.installed, self.tmp_path = installed, tmp_path
        self.project, self.out = tmp_path / "project", tmp_path / "out"
        self.project.mkdir()
        shutil.copy(STAND_IN, tmp_path / "runtime/text_c.py")

    def write(self, **files):
        """Each name is a path with __ for / and _ for a dot before the ending."""
        for name, text in files.items():
            self.file("/".join(name.split("__")).replace("_", "."), text)

    def file(self, path, text):
        place = Path(os.fsdecode(os.path.join(os.fsencode(self.project), os.fsencode(path))))
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(text if isinstance(text, bytes) else text.encode())

    def git(self, *words, folder=None):
        subprocess.run([*GIT, *words], cwd=folder or self.project, check=True, capture_output=True)

    def raw(self, *words, **settings):
        return self.installed("run-text", self.out, "text-test", *words, check=False, **{"TARGET_REPO": str(self.project), **settings})

    def run(self, code=0, **settings):
        """(the report of the job, the data of text.json, the lines of text.txt)"""
        proc = self.raw(**settings)
        assert proc.returncode == code, proc.stdout + proc.stderr
        job = jobs.scanned(proc, self.out / "job-report.json")
        if code == 20:
            assert not list(self.out.glob("*text*")) and not list(self.out.glob(".*text*"))
            return job, None, None
        told = jobs.told(self.out / "text.json")
        assert told["gaps"] == job["gaps"] and told["data"]["count"] == len(told["data"]["items"]) == job["text_count"]
        assert job["file_count"] == told["data"]["files"]["read"]
        return job, told["data"], (self.out / "text.txt").read_bytes().decode("utf-8").split("\n")

    def read(self, **settings):
        """The files with a text, when each file has the text of its own name."""
        return [item["file"] for item in self.run(**settings)[1]["items"]]


@pytest.fixture
def check(installed, tmp_path):
    return Check(installed, tmp_path)


def test_both_files_lead_to_each_other_and_to_the_source(check):
    written, lines = [], ['#include "box.h"', "/* no text */"]
    picked = random.Random(3)
    for number in range(200):
        # Some have empty lines in them, or begin or end with one
        text = picked.choice(["Parcel {}", "first {}\n\nthird", "\nafter a line {}", "{} and two at the end\n\n", "tab\t{} é 箱", "\r{} of windows", "{}\u2028{}"]).replace("{}", str(number))
        lines += [""] * picked.randrange(3)
        written.append((len(lines) + 1, text))
        lines.append('say("' + text.replace("\n", "\\n").replace("\t", "\\t") + '");' if "\r" not in text else f'say("{text}");')
    check.write(depot__a_c="\n".join(lines) + "\n", b_c='say("last");\nsay("  ");\n')
    job, data, txt = check.run()
    assert [(item["line"], item["text"]) for item in data["items"] if item["file"] == "depot/a.c"] == written
    assert [item["file"] for item in data["items"]][-201:-200] + [data["items"][0]["file"]] == ["b.c", "b.c"]
    after = 1
    for item in data["items"]:
        assert item["txt_line"] == after and "\n".join(txt[item["txt_line"] - 1:item["txt_end_line"]]) == item["text"]
        assert txt[item["txt_end_line"]] == ""
        after = item["txt_end_line"] + 2
        assert (item["language"], item["kind"], item["used_in"], item["words"]) == ("c", "string", "say", [])
    assert txt[after - 1:] == [""]
    assert data["left_out"] == {"comment": 1, "import": 1, "syntax": 0, "empty": 1}
    assert job["message"] == "201 texts in 2 files" and job["marked_count"] == 0 and job["tool"] == "text"


def test_a_project_without_a_text_is_no_error(check):
    check.write(notes_xyz="nothing")
    _, data, txt = check.run()
    assert data["items"] == [] and txt == [""] and data["files"]["unknown"] == {".xyz": 1}
    assert json.loads((check.out / "text.json").read_text())["status"] == "empty"


def test_each_file_is_read_as_its_bytes_say(check):
    check.file("bom.c", b'\xef\xbb\xbfsay("bom");')
    check.file("crlf.c", b'\r\nsay("line");\r\nsay("next");\r\n')
    check.file("mac.c", b'// one\rsay("two");\r')
    check.file("old.c", b'say("Stra\xdfe \x80 \xe2\x82 \xc3\xa9");')
    check.file("half.c", 'say("half \\ud800");')
    check.file("broken.c", 'say("text"); BROKEN')
    for name, text in (("wide.c", 'say("a");'.encode("utf-16")), ("wide-le.c", 'say("a");'.encode("utf-16-le")), ("program.c", b"\x7fELF\0\0")):
        check.file(name, text)
    check.file("fails.c", "RAISE")
    job, data, _ = check.run(30)
    assert {(item["file"], item["line"]): item["text"] for item in data["items"]} == {
        ("bom.c", 1): "bom", ("crlf.c", 2): "line", ("crlf.c", 3): "next", ("mac.c", 2): "two", ("old.c", 1): "Straße € â‚ é", ("half.c", 1): "half \\ud800", ("broken.c", 1): "text"}
    assert data["files"] == {"read": 6, "parse_errors": 1, "not_utf8": 1, "unknown": {}, "git_ignored": None}
    assert jobs.lacks(job) == [("FILE_NOT_READ", 4)] and job["gaps"][0]["at"] == ["fails.c", "program.c", "wide-le.c", "wide.c"]
    assert "RecursionError" in (check.out / "results/text/not-scanned.jsonl").read_text()


def test_a_file_that_is_too_large_is_a_gap_and_does_not_end_the_run(check):
    check.write(a_c='say("a");')
    for name, size in (("most.c", 20_000_000), ("more.c", 20_000_001), ("tool", 10**12), ("image.iso", 10**12)):  # They take no space on the disk
        check.file(name, 'say("b");' + "\n" * 9000)
        os.truncate(check.project / name, size)
    (check.project / "most.c").write_bytes(b'say("b");'.ljust(20_000_000))
    job, data, _ = check.run(30)
    assert [item["file"] for item in data["items"]] == ["a.c", "most.c"] and job["gaps"][0]["at"] == ["more.c"]
    assert "larger than 20 MB" in (check.out / "results/text/not-scanned.jsonl").read_text() and data["files"]["unknown"] == {"": 1, ".iso": 1}


def test_an_unknown_language_is_counted_by_its_ending(check):
    check.write(a_c='say("a");', b_H='say("b");')
    for name in ("x.YML", "y.yml", "LICENSE", ".profile", "later.py"):
        check.file(name, "x")
    check.file("tool", "#!/usr/bin/env python3\n")
    check.file(b"name.\xff", "x")
    assert check.run()[1]["files"]["unknown"] == {"": 3, ".py": 1, ".yml": 2, ".\ufffd": 1}


def test_a_file_without_an_ending_goes_by_its_first_line(check, monkeypatch):
    monkeypatch.syspath_prepend(check.tmp_path / "runtime")
    import text_files
    for line, reader in {b"#!/bin/bash": "text_shell", b"#! /bin/sh -e\n": "text_shell", b"#!/usr/bin/env -S python3.12 -u": "text_python", b"#!/usr/bin/env A=b node": "text_web",
                         b"#!/usr/bin/perl": None, b"#!/opt/bash/perl": None, b"#!": None, b"": None, b"plain": None, b"\n#!/bin/sh": None, b"#!/bin/shutdown": None}.items():
        assert text_files.reader_of("bin/tool", line) == reader, line
        assert text_files.reader_of("notes.txt", line) is None
    sys.modules.pop("text_files")


# ---- Which files

def own_names(check, *names):
    for name in names:
        check.file(name, 'say("x");')


def test_tracked_and_new_files_are_read_and_ignored_ones_counted(check):
    check.git("init", "-q")
    own_names(check, "tracked.c", "kept/forced.c", "kept/made.c", "made/a.c", "made/deep/b.c", "new.c", "gone.c", "private.c")
    check.file(".gitignore", "made/\nkept/*\n")
    check.git("add", "tracked.c", "gone.c", ".gitignore")
    check.git("add", "-f", "kept/forced.c")
    (check.project / "gone.c").unlink()
    (check.project / ".git/info/exclude").write_text("private.c\n")
    _, data, _ = check.run()
    assert [item["file"] for item in data["items"]] == ["kept/forced.c", "new.c", "tracked.c"]
    assert data["files"]["git_ignored"] == 3 and data["files"]["unknown"] == {"": 1}


@pytest.mark.parametrize("kind", ["sha256", "damaged", "away", "pipe"])
def test_the_list_of_tracked_files(check, kind):
    """In another form it is read. If it can't be read, that is a gap, because an ignored file can be a tracked one."""
    check.git("init", "-q", "--object-format", "sha256" if kind == "sha256" else "sha1")
    own_names(check, "a.c", "forced.c")
    check.file(".gitignore", "forced.c\n")
    check.git("add", "-f", ".")
    if kind == "damaged":
        (check.project / ".git/index").write_bytes(b"DIRC damaged")
    if kind == "pipe":
        (check.project / ".git/index").unlink()
        os.mkfifo(check.project / ".git/index")
    if kind == "away":  # as in a worktree, whose .git names a folder that isn't mounted
        (check.project / ".git").rename(check.tmp_path / "elsewhere")
        (check.project / ".git").write_text(f"gitdir: {check.tmp_path / 'elsewhere'}\n")
    if kind == "sha256":
        assert check.read() == ["a.c", "forced.c"]
        return
    job, data, _ = check.run(30)
    assert [item["file"] for item in data["items"]] == ["a.c"] and job["gaps"][0]["at"] == [".git"]
    (check.project / ".gitignore").write_text("")  # Then nothing can be missing
    assert check.read() == ["a.c", "forced.c"]


def test_a_pipe_in_place_of_gitignore_ends_with_a_reason(check):
    check.git("init", "-q")
    own_names(check, "deep/a.c")
    os.mkfifo(check.project / "deep/.gitignore")
    module = check.tmp_path / "runtime/text_files.py"
    module.write_text(module.read_text().replace("GIT_SECONDS = 600", "GIT_SECONDS = 1"))
    assert "Git did not say in 1 seconds what it ignores" in check.run(20)[0]["reason"]


def test_a_link_is_not_followed(check):
    outside = check.tmp_path / "outside"
    outside.mkdir()
    (outside / "b.c").write_text('say("outside");')
    check.git("init", "-q")
    own_names(check, "a.c", "sub/b.c")
    check.git("add", ".")
    shutil.rmtree(check.project / "sub")
    (check.project / "sub").symlink_to(outside)  # Git still lists sub/b.c
    (check.project / "link.c").symlink_to(outside / "b.c")
    os.mkfifo(check.project / "pipe.c")
    assert check.read() == ["a.c"]


def test_a_setting_of_the_project_starts_nothing_and_points_nowhere(check):
    """Settings that git takes from .git/config, where a copied project can have anything."""
    check.git("init", "-q")
    own_names(check, "a.c", "b.c")
    check.git("add", ".")
    trap = check.tmp_path / "trap"
    trap.write_text(f"#!/bin/sh\necho ran >> {check.tmp_path}/ran\n")
    trap.chmod(0o755)
    (check.tmp_path / "hide").write_text("b.c\n")
    for name, value in {"core.fsmonitor": trap, "core.hooksPath": check.tmp_path, "core.worktree": "/etc", "core.excludesFile": check.tmp_path / "hide",
                        "filter.x.clean": trap, "filter.x.process": trap, "include.path": check.tmp_path / "hide"}.items():
        with (check.project / ".git/config").open("a") as config:
            section, _, key = name.rpartition(".")
            first, _, second = section.partition(".")
            config.write(f'[{first}{f" {json.dumps(second)}" if second else ""}]\n\t{key} = {value}\n')
    check.file(".gitattributes", "*.c filter=x\n")
    assert check.read() == ["a.c", "b.c"] and not (check.tmp_path / "ran").exists()


@pytest.mark.skipif(sys.platform != "linux" or os.geteuid() == 0, reason="needs paths the test user cannot read")
def test_what_this_user_cannot_read_is_a_gap(check):
    check.git("init", "-q")
    own_names(check, "a.c", "closed.c", "closed/b.c", "ignored.c")
    check.file(".gitignore", "ignored.c\n")
    for name in ("closed.c", "closed", ".git"):
        (check.project / name).chmod(0)
    try:
        job, data, _ = check.run(30)
    finally:
        (check.project / "closed").chmod(0o700)
        (check.project / ".git").chmod(0o700)
    assert [item["file"] for item in data["items"]] == ["a.c"] and jobs.lacks(job) == [("NOT_READABLE", 2), ("FILE_NOT_READ", 1)]


# ---- The words of the project's list

WORDS = {"blacklist": "blocklist", "Parcel Portal": "Parcel Desk", "utilize": "", "Portal key": "key", "C++": "Cpp", "größe": "size", "a": "b", "slave": "helper"}


def toml(words):
    return "[text]\nwords = { " + ", ".join(f"{json.dumps(word, ensure_ascii=False)} = {json.dumps(use)}" for word, use in words.items()) + " }\n"


def test_each_word_of_the_list_is_marked_and_nothing_else_changes(check):
    check.write(a_c=r"""
say("Blacklist, blacklist and BLACKLIST.");
say("blacklists, myblacklist, blacklist_2, 2blacklist, ablacklisted, blacklist́ and \"utilized\"".");
say("black-list, non-blacklist and blacklist-entry {}blacklist{}");
say("one\n\n  two Parcel\n Portal key");
say("parcel portal");
say("Use C++, not C++11, to utilize the GRÖSSE or Größe");
// blacklist
#include "blacklist.h"
""".replace("\\u0301", "\u0301").replace('\"".', '\".'))
    _, before, plain = check.run()
    check.file("spt.toml", toml(WORDS))
    job, data, txt = check.run()
    found = [[(mark["found"], mark["use"]) for mark in item["words"]] for item in data["items"]]
    assert found == [[("Blacklist", "blocklist"), ("blacklist", "blocklist"), ("BLACKLIST", "blocklist")], [],
                     [("blacklist", "blocklist")] * 3, [("Parcel\n Portal", "Parcel Desk"), ("Portal key", "key")], [("parcel portal", "Parcel Desk")],
                     [("C++", "Cpp"), ("utilize", None), ("GRÖSSE", "size"), ("Größe", "size")]]
    for item in data["items"]:
        for mark in item["words"]:
            assert "\n".join(txt[mark["txt_line"] - 1:])[mark["column"] - 1:].startswith(mark["found"])
    assert job["marked_count"] == 5 and job["message"].endswith("5 with a word of the list") and job["exit_code"] == 0
    assert txt == plain and [{**item, "words": []} for item in data["items"]] == before["items"]
    # Another list changes the marks and nothing else
    check.file("spt.toml", toml({"key": ""}))
    _, other, again = check.run()
    assert again == plain and [len(item["words"]) for item in other["items"]] == [0, 0, 0, 1, 0, 0]
    assert {**other, "items": []} == {**data, "items": []}


def test_a_long_list_and_a_long_text_take_no_time_and_every_script_matches_itself(check):
    """The run has 20 seconds. With a search for each word it took minutes."""
    words = {**{f"word{number}": "x" for number in range(3000)}, "İstanbul": "", "ταΐζω": "", "ss+": ""}
    lines = [f"see word{number} here" for number in range(7500)]
    check.write(a_c=f"say({json.dumps(chr(10).join(lines))});\n" + "".join(f'say("{text}");' for text in ("İstanbul", "ΤΑΐΖΩ ταΐζω", "İstanbullu", "ß+")))
    check.file("spt.toml", toml(words))
    _, data, _ = check.run()
    assert [(mark["found"], mark["txt_line"], mark["column"]) for mark in data["items"][0]["words"]] == [(f"word{number}", number + 1, 5) for number in range(3000)]
    assert [[mark["found"] for mark in item["words"]] for item in data["items"][1:]] == [["İstanbul"], ["ΤΑΐΖΩ", "ταΐζω"], [], ["ß+"]]


# ---- How it ends

def test_only_this_user_can_read_the_texts(check):
    own_names(check, "a.c")
    before = os.umask(0)
    try:
        check.run()
    finally:
        os.umask(before)
    assert [(check.out / name).stat().st_mode & 0o777 for name in ("text.txt", "text.json")] == [0o600, 0o600]
    assert sorted(path.name for path in check.out.iterdir()) == ["job-report.json", "logs", "results", "text.json", "text.txt"]


@pytest.mark.parametrize("kind, said", [("none", "there is no folder"), ("empty", "target folder is empty"), ("option", "unknown word"), ("reader", "No module named"),
                                        ("no-temp", "mount a tmpfs"), ("list", "needs a word and a text"), ("long", "A word can have 200 at most"), ("link", "spt.toml is a link")])
def test_what_it_cannot_do_is_an_error(check, kind, said):
    own_names(check, "a.c")
    check.run()  # Its texts must not stand in for the next run
    settings = {"none": {"TARGET_REPO": "/nonexistent"}, "no-temp": {"TMPDIR": "/nonexistent"}}.get(kind, {})
    if kind == "empty":
        (check.project / "a.c").unlink()
    if kind == "reader":  # It is there, but what it needs is not
        (check.tmp_path / "runtime/text_c.py").write_text("import no_such_parser\n")
    if kind in ("list", "link"):
        check.file("list.toml" if kind == "link" else "spt.toml", "[text]\nwords = { a = 1 }\n")
    if kind == "long":
        check.file("spt.toml", toml({"a" * 200: "", "b" * 201: ""}))
    if kind == "link":
        (check.project / "spt.toml").symlink_to("list.toml")
    if kind == "option":
        proc = check.raw("--fast")
        assert proc.returncode == 20 and said in jobs.scanned(proc, check.out / "job-report.json")["reason"]
    else:
        assert said in check.run(20, **settings)[0]["reason"]


def test_a_stopped_run_leaves_no_text(check):
    own_names(check, "a.c")
    (check.tmp_path / "runtime/text_c.py").write_text("import os, signal, time\nos.killpg(0, signal.SIGTERM)\ntime.sleep(20)\n")
    job, _, _ = check.run(20)
    assert "was stopped" in job["reason"] and job["error_code"] == "STOPPED"
