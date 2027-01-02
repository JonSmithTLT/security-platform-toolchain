"""What `spt run` removes before or after a job by itself, with a yes, or never. tests/containers/qualify_runs.py repairs does the large ones for real."""

import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_run_jobs import Place, place  # noqa: F401 - the stand-in for Docker

from scripts import run

repairs, jobs, records = run.repairs, run.jobs, run.records
Problem = records.Problem
CMAKE = "CMake Error at CMakeLists.txt:3 (find_library):\n"


class Job:
    """A job with a person who gives these answers, or with nobody."""

    def __init__(self, project, *answers):
        self.project, self.answers, self.asked, self.said, self.gaps = project, list(answers), [], [], []
        self.log, self.tried, self.looked, self.reached = None, {}, {}, False

    def pick(self, question, choices):
        self.asked.append(question)
        return self.answers.pop(0) if self.answers else None

    def say(self, text):
        self.said.append(text)

    def lacks(self, code, message, **more):
        self.gaps.append((code, message, more.get("at")))


@pytest.mark.parametrize(("text", "found"), [
    ("a.c:1:10: fatal error: zlib.h: No such file or directory\n", [("header", "zlib.h")]),
    ("a.c:1:10: fatal error: openssl/ssl.h: No such file or directory\na.c:1:10: fatal error: openssl/ssl.h: No such file or directory\n", [("header", "openssl/ssl.h")]),
    ("a.c:1:10: fatal error: 'zlib.h' file not found\n", [("header", "zlib.h")]),
    ("a.c:1:10: fatal error: own.h: No such file or directory\n", []),   # It is in the project, so the path is wrong.
    ("make: nasm: Command not found\nmake: *** [Makefile:2: all] Error 127\n", [("program", "nasm")]),
    ("make[2]: nasm: No such file or directory\n", [("program", "nasm")]),
    ("bash: nasm: command not found\nenv: 'yasm': No such file or directory\nenv: ‘bison’: No such file or directory\n", [("program", "nasm"), ("program", "yasm"), ("program", "bison")]),
    ("./build.sh: line 3: nasm: command not found\n", [("program", "nasm")]),
    ("/bin/sh: line 1: nasm: command not found\n/bin/sh: 1: flex: not found\n", [("program", "nasm"), ("program", "flex")]),
    ("bash: ./generate: No such file or directory\nsh: ./tool: command not found\nsh: bin/tool: command not found\n", []),
    ("/usr/bin/ld: cannot find -lpcap\ncollect2: error: ld returned 1 exit status\n", [("library", "pcap")]),
    ("cc: error: /opt/acme/lib/libacme.a: No such file or directory\n", [("file", "/opt/acme/lib/libacme.a")]),
    ("ninja: error: '/opt/acme/lib/libacme.a', needed by 'main', missing and no known rule to make it\n", [("file", "/opt/acme/lib/libacme.a")]),
    ("make: *** No rule to make target '/opt/acme/include/acme.h', needed by 'main'.  Stop.\n", [("file", "/opt/acme/include/acme.h")]),
    ("-- Checking for module 'libevent'\n--   Package 'libevent', required by 'virtual:world', not found\n", [("pkgconfig", "libevent")]),
    ("--   No package 'libevent' found\n", [("pkgconfig", "libevent")]),
    ("Package libevent was not found in the pkg-config search path.\n", [("pkgconfig", "libevent")]),
    (f"{CMAKE}  Could NOT find CURL (missing: CURL_LIBRARY CURL_INCLUDE_DIR)\n", [("cmake", "CURL")]),
    ("-- Could NOT find Doxygen (missing: DOXYGEN_EXECUTABLE)\n", []),   # The project goes on without it.
    (f'{CMAKE}  Could not find a package configuration file provided by "Acme" with any of\n', [("cmake", "Acme")]),
    (f"{CMAKE}  Could not find ACME using the following names: acme\n", [("either", "acme")]),
    ("./gen: error while loading shared libraries: libfoo.so.1: cannot open shared object file\n", [("loaded", "libfoo.so.1")]),
    ("a.c:1:10: fatal error: openssl/own.h: No such file or directory\n", [("header", "openssl/own.h")]),   # Another one of this name is in the project.
    ("/usr/bin/ld: cannot find -lACME-NOTFOUND\n", []),
    ("cc: error: /opt/\x1b[2Jlibacme.a: No such file or directory\n", []),
    ("main.c:3: error: expected ';'\nmake: *** [a.o] Error 1\n", []),
])
def test_it_knows_what_a_build_lacks_from_what_the_tools_print(tmp_path, text, found):
    (tmp_path / "include").mkdir()
    (tmp_path / "include/own.h").write_text("")
    assert repairs.missing(text, tmp_path) == found
    for kind, name in found:
        assert repairs.words(kind, name) and all(jobs.project_image.PACKAGE.fullmatch(spec) for spec in repairs.packages(kind, name)) and repairs.files(kind, name)


def failed(tmp_path, *answers, text="make: nasm: Command not found\n"):
    job = Job(tmp_path, *answers)
    job.log = tmp_path / "log"
    job.log.write_text(text)
    return job


def test_without_a_person_it_changes_nothing_and_says_the_line(tmp_path, monkeypatch):
    monkeypatch.setattr(repairs, "add", lambda *_: pytest.fail("made an image"))
    for answers in ((), ("No",)):
        job = failed(tmp_path, *answers)
        assert repairs.complete(job) is False
        (code, text, at), = job.gaps
        assert code == "MISSING_IN_IMAGE" and at == ["nasm"] and "project-image --dnf /usr/bin/nasm" in text


def test_it_takes_a_library_from_another_image_before_it_asks_for_a_package(tmp_path, monkeypatch):
    added, images = [], {"team:1": [["package", "bash"], ["loose", "/opt/acme/lib/libacme.a"]], "other:1": [["loose", "/srv/x/libacme.a"]], "empty:1": []}
    monkeypatch.setattr(repairs, "other_images", lambda: list(images))
    monkeypatch.setattr(repairs.project_image, "inside", lambda name, _: "\n".join("\t".join(row) for row in images[name]))
    monkeypatch.setattr(repairs.project_image, "inspect", lambda name, what: ["PATH=/opt/acme/bin", "ACME_ROOT=/opt/acme", "HOME=/"])
    monkeypatch.setattr(repairs, "add", lambda job, options, mark: added.append(options) or True)
    job = failed(tmp_path, "Yes", "team:1: /opt/acme", text="ld: cannot find -lacme\nmake: nasm: Command not found\n")
    assert repairs.complete(job) and added == [["--copy", "team:1:/opt/acme", "--env", "ACME_ROOT=/opt/acme", "--dnf", "/usr/bin/nasm"]]
    # The same error again has one more way, and then it ends.
    job.answers = ["Yes", "Yes"]
    job.log.write_text("make: nasm: Command not found\n")
    assert repairs.complete(job) and added[1:] == [["--dnf", "/usr/sbin/nasm"]]
    assert repairs.complete(job) is False and len(added) == 2 and "still does not find the program nasm" in job.gaps[-1][1]


def test_an_image_without_rpm_gives_no_part_of_its_system(tmp_path, monkeypatch):
    """Its zlib.h is made for another system. What it has in /opt belongs to somebody's work."""
    monkeypatch.setattr(repairs, "other_images", lambda: ["debian:1"])
    monkeypatch.setattr(repairs.project_image, "inspect", lambda *_: [])
    monkeypatch.setattr(repairs.project_image, "inside", lambda *_: "loose\t/usr/include/zlib.h\nloose\t/usr/local/include/zlib.h\nloose\t/usr/lib/x86_64-linux-gnu/libz.so\nloose\t/opt/acme/acme.h\n")
    job = Job(tmp_path)
    assert repairs.in_images(job, "header", "zlib.h") == [] and repairs.in_images(job, "library", "z") == []
    assert repairs.in_images(job, "header", "acme.h") == [("debian:1", "/opt/acme", [])]


def test_one_that_no_source_has_does_not_keep_the_others_out(tmp_path, monkeypatch):
    tried = []
    monkeypatch.setattr(repairs, "add", lambda job, options, mark: tried.append(options) or options == ["--dnf", "/usr/bin/nasm"])
    job = failed(tmp_path, "Yes", text="make: nasm: Command not found\nmake: nowhere: Command not found\n")
    assert repairs.complete(job) and len(tried) == 4
    assert repairs.complete(job) is False and [(at, "could not add" in text) for _, text, at in job.gaps] == [(["nowhere"], True), (["nasm"], False)]


def test_a_static_program_gets_the_static_library(tmp_path, monkeypatch):
    monkeypatch.setattr(repairs, "other_images", list)
    added = []
    monkeypatch.setattr(repairs, "add", lambda job, options, mark: added.append(options[-1]) or True)
    assert repairs.complete(failed(tmp_path, "Yes", text="gcc -static -o main main.c\nld: cannot find -lc\n")) and added == ["/usr/lib64/libc.a"]
    # If nothing says so, what helped nothing is followed by the other way.
    job, added[:] = failed(tmp_path, "Yes", "Yes", text="ld: cannot find -lc\n"), []
    assert repairs.complete(job) and repairs.complete(job) and added == ["/usr/lib64/libc.so", "/usr/lib64/libc.a"] and "did not help" in job.asked[1]
    assert repairs.complete(job) is False and "libc.so and /usr/lib64/libc.a" in job.gaps[0][1]


def test_a_log_that_is_a_pipe_or_a_link_is_not_read(tmp_path, monkeypatch):
    job = failed(tmp_path, "Yes")
    job.log.rename(tmp_path / "other")
    job.log.symlink_to(tmp_path / "other")
    assert repairs.complete(job) is False
    job.log.unlink()
    os.mkfifo(job.log)
    assert repairs.complete(job) is False and not job.asked


def test_the_question_says_what_the_file_of_the_project_takes_from_outside(tmp_path, monkeypatch):
    """Whoever wrote the project wrote the file, and a yes to a missing program is no yes to a copy of the home folder."""
    app = tmp_path / "app"
    app.mkdir()
    (tmp_path / "private").mkdir()
    (app / "vendor").mkdir()
    (tmp_path / "my.key").write_text("x")
    (app / "x.repo").write_text(f"[a]\nbaseurl=https://me:word@other.example/r\n  https://second.example/r\ngpgkey=https://second.example/key\nsslclientkey={tmp_path}/my.key\n")
    (app / "repos").mkdir()
    for name, text, place in (("note.txt", "x", "repos/note.txt"), ("x.rpm", "x", "x.rpm"), ("linked.repo", "[b]\nname=b\n", "repos/b.repo")):   # A link leads outside too.
        (tmp_path / name).write_text(text)
        (app / place).symlink_to(tmp_path / name)
    (app / "spt-image.toml").write_text('base = "theirs:1"\ndnf = ["x.rpm"]\nrepo = ["./x.repo", "./repos", "https://mirror.example/8"]\ncopy = ["../private:/opt/a", "./vendor:/opt/b", "team:1:/opt/c"]\nallow-unsigned = true\n')
    mark, outside = repairs.chosen(app)
    assert outside == ["the image theirs:1 to start from", "packages from https://mirror.example/8", "packages from https://other.example/r", "packages from https://second.example/r", "the key https://second.example/key", "/opt/c of the image team:1",
                       *(f"a copy of {tmp_path}/{name}" for name in ("linked.repo", "my.key", "note.txt", "private", "x.rpm")), "packages without a signature"]
    job, marks = Job(app, "Yes"), []
    monkeypatch.setattr(repairs, "add", lambda job, options, mark: marks.append(mark) or True)
    assert repairs.project_image_of(job, "app-build") and marks == [mark] and f"a copy of {tmp_path}/private" in job.asked[0]
    (app / "spt-image.toml").rename(tmp_path / "file")
    (app / "spt-image.toml").symlink_to(tmp_path / "file")
    with pytest.raises(Problem) as caught:
        repairs.chosen(app)
    assert caught.value.code == "BAD_PROJECT_IMAGE"


@pytest.mark.parametrize("text", ['repo = ["~/not-here.repo"]\n', None])
def test_a_file_that_cannot_be_read_takes_nothing_from_the_result_of_the_build(tmp_path, text):
    """An agent has to hear why the build failed. A pipe there never answers."""
    path = tmp_path / "spt-image.toml"
    path.write_text(text) if text else os.mkfifo(path)
    for log, gaps in (("main.c:3: error: expected ';'\n", []), ("make: nasm: Command not found\n", ["MISSING_IN_IMAGE"] * bool(text))):
        job = failed(tmp_path, "Yes", text=log)
        assert repairs.complete(job) is False and [code for code, _, _ in job.gaps] == gaps and not job.asked


def test_without_a_person_no_other_image_is_started(tmp_path, monkeypatch):
    monkeypatch.setattr(repairs, "in_images", lambda *_: pytest.fail("looked into another image"))
    job = failed(tmp_path, text="ld: cannot find -lacme\n")
    assert repairs.complete(job) is False and "spt project-image --copy" in job.gaps[0][1]


def test_ctrl_c_at_the_question_ends_the_job_and_keeps_the_reason(place, monkeypatch):   # noqa: F811
    (place.app / "build.sh").write_text("")
    place.acts(**{"build.sh": "echo 'make: nasm: Command not found'; exit 2"})

    def stop(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr(run, "pick", stop)
    said = []
    job, code = jobs.start("build", place.app, {"compiler": "gcc", "command": None}, say=said.append, pick=stop, quiet=True)
    # It failed once in a full check, and not in 124 tries after that. So it says what the job did.
    assert code == 130 and [gap["code"] for gap in job.gaps] == ["MISSING_IN_IMAGE"], (said, job.run and job.run.data)


def test_a_package_gets_a_second_way_and_then_the_person_hears_it(tmp_path, monkeypatch):
    tried = []
    monkeypatch.setattr(repairs, "other_images", list)
    monkeypatch.setattr(repairs, "add", lambda job, options, mark: tried.append(list(options)) or "*" in options[-1])
    assert repairs.complete(failed(tmp_path, "Yes", text="fatal error: sub.h: No such file or directory\n"))
    assert tried == [["--dnf", "/usr/include/sub.h"], ["--dnf", "/usr/include/*/sub.h"]]
    monkeypatch.setattr(repairs, "add", lambda *_: False)
    job = failed(tmp_path, "Yes")
    assert repairs.complete(job) is False and "could not add" in job.gaps[0][1]   # And a person is not asked for it again.
    assert repairs.complete(job) is False and len(job.asked) == 1


def test_an_image_for_another_job_gets_nothing(tmp_path):
    (tmp_path / "spt-image.toml").write_text('base = "qa-protocol"\n')
    job = failed(tmp_path, "Yes")
    assert repairs.complete(job) is False and not job.asked


def test_the_build_runs_again_with_the_new_image(place, monkeypatch):   # noqa: F811
    (place.app / "build.sh").write_text("")
    place.acts(**{"build.sh": "echo 'make: nasm: Command not found'; exit 2"})

    def add(job, options, mark):
        place.acts(**{"build.sh": "true"}, id="b")
        return True
    monkeypatch.setattr(repairs, "add", add)
    monkeypatch.setattr(repairs, "other_images", list)
    monkeypatch.setattr(run, "pick", lambda question, choices: "Yes")
    assert run.main(["build"]) == 0
    runs = place.ask("list")["data"]["runs"]
    assert [(one["state"], one["record"]["images"][0]["id"][7]) for one in runs] == [("failed", "a"), ("finished", "b")]


def test_the_earlier_image_keeps_a_name(tmp_path, monkeypatch):
    ids, calls = ["a" * 7 + "1" * 64, "a" * 7 + "2" * 64], []
    monkeypatch.setattr(repairs.spt_version, "attempt", lambda *_: ids.pop(0))
    monkeypatch.setattr(repairs.subprocess, "run", lambda words, **_: calls.append([str(word) for word in words]) or subprocess.CompletedProcess(words, 0, "", ""))
    job = Job(tmp_path / "app")
    assert repairs.add(job, ["--dnf", "nasm"], "none")
    assert calls[0][:2] == ["docker", "tag"] and calls[0][3] == "app-build:before-111111111111" and calls[1][-2:] == ["--dnf", "nasm"] and len(calls) == 2
    assert "app-build:before-111111111111" in job.said[0]


@pytest.mark.parametrize("need", [os.W_OK, os.R_OK])
@pytest.mark.parametrize(("answers", "stays"), [(("Yes",), False), (("No",), True), ((), True)])
def test_files_of_root_in_the_project(tmp_path, monkeypatch, need, answers, stays):
    """With a yes, root gives away what the question names, and nothing else of its own: a program of root that anybody may run would lose its rights."""
    folder, real, given = tmp_path / "app", subprocess.run, []
    for name in ("closed/deep/a", "open/b\nc", "open/theirs", "-R", "last"):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("")
    named = [str(folder / name) for name in ("closed", "-R", "closed/deep", "closed/deep/a", "open/b\nc")]
    found = [named, named if stays else []]
    monkeypatch.setattr(repairs, "owned_by_root", lambda *_: found.pop(0))
    monkeypatch.setattr(repairs.spt_version, "attempt", lambda *words: "ours")
    (tmp_path / "chown").write_text(f'#!/bin/sh\nshift 2; printf "%s\\0" "$@" >> {tmp_path}/given\n')
    (tmp_path / "chown").chmod(0o755)

    def docker(words, *, input, **_):
        """What the container does, with this user in the place of root."""
        at = words.index("ours")
        assert "--cap-drop=ALL" in words and words[at - 1] == "xargs" and f'"source={folder}","target=/folder"' in " ".join(words)
        line = [word.replace("-uid 0 ", f"-uid {os.getuid()} ") for word in words[at + 1:]]
        done = real(["xargs", *line], input=input.replace(b"/folder", os.fsencode(folder)), env={"PATH": f"{tmp_path}:{os.environ['PATH']}"})
        given.extend((tmp_path / "given").read_text().split("\0")[:-1])
        return done
    monkeypatch.setattr(repairs.subprocess, "run", docker)
    job = Job(folder, *answers)
    repairs.project(job, {"id": "x", "name": "app-build:latest"}, need)
    assert sorted(given) == (sorted(named) if answers == ("Yes",) else [])
    assert job.asked == [f"5 files and folders in {folder} belong to root, such as closed, and {'that can stop the job' if need == os.W_OK else chr(121) + 'ou can' + chr(39) + 't read them'}. Give them to you, with what is in the folders?"]
    assert [code for code, _, _ in job.gaps] == ["FILES_OF_ROOT"] * stays


@pytest.mark.parametrize(("names", "what", "line"), [
    (["key"], "{}/key belongs to root. You can't read it. If it matters here, this gives it to you: ", "{}/key"),
    (["old", "old/a", "old/b"], "3 files and folders in {} belong to root, such as old. You can't read them. If they matter here, this gives them to you: ", "{}/old"),
    ([f"{number}.key" for number in range(9)], "9 files and folders in {} belong to root, such as 0.key. You can't read them. If they matter here, this gives you all that root owns there: ", "{}")])
def test_the_line_for_files_of_root_names_what_it_gives(tmp_path, monkeypatch, names, what, line):
    monkeypatch.setattr(repairs, "owned_by_root", lambda *_: [str(tmp_path / name) for name in names])
    monkeypatch.setattr(repairs, "own_image", lambda _: None)
    job = Job(tmp_path)
    repairs.project(job, None, os.R_OK)
    (code, said, at), = job.gaps
    assert (code, said) == ("FILES_OF_ROOT", f"{what.format(tmp_path)}sudo chown -R --from=root {os.getuid()}:{os.getgid()} {line.format(tmp_path)}") and len(at) == len(names)


@pytest.mark.skipif(os.getuid() == 0, reason="root may read and write everything")
def test_a_job_that_only_reads_needs_only_that():
    assert [repairs.owned_by_root(name) for name in ("/etc/passwd", "/etc/shadow")] == [["/etc/passwd"], ["/etc/shadow"]]
    assert [repairs.owned_by_root(name, os.R_OK) for name in ("/etc/passwd", "/etc/shadow")] == [[], ["/etc/shadow"]]


def test_a_closed_folder_for_the_results_names_the_line(place):   # noqa: F811
    if os.getuid() == 0:
        pytest.skip("root may write everywhere")
    (place.app / "build.sh").write_text("")
    (place.spt / "results").mkdir()
    (place.spt / "results").chmod(0o500)
    error = place.ask("build", code=2)["error"]
    assert error["code"] == "RESULTS_CLOSED" and f"chmod u+rwx {place.spt}/results" in error["message"] and "sudo" not in error["message"] and place.calls() == []


def test_a_line_for_the_administrator_names_only_spts_own_folders(tmp_path, monkeypatch):
    """The folder above can be /opt or a colleague's, with files of others in it."""
    if os.getuid() == 0:
        pytest.skip("root may write everywhere")
    who = f"{os.getuid()}:{os.getgid()}"
    app, closed = tmp_path / "app", tmp_path / "opt"
    app.mkdir()
    closed.mkdir(mode=0o500)
    monkeypatch.setattr(repairs, "give_back", lambda job, folder, of: [str(folder)])
    monkeypatch.setattr(repairs.records, "results", lambda: closed / "my data/results")

    def told(owner=None):
        real = type(app).stat
        with monkeypatch.context() as patch:
            if owner is not None:
                patch.setattr(type(app), "stat", lambda path, **more: os.stat_result([*real(path, **more)[:4], owner, *real(path, **more)[5:]]) if path.name in ("results", "opt") else real(path, **more))
            with pytest.raises(Problem) as caught:
                repairs.results(Job(app), None)
        assert caught.value.code == "RESULTS_CLOSED"
        return str(caught.value)
    assert f"sudo install -d -o {os.getuid()} -g {os.getgid()} '{closed}/my data' '{closed}/my data/results'" in told()
    closed.chmod(0o700)
    (closed / "my data/results").mkdir(parents=True)
    (closed / "my data/results").chmod(0o500)
    assert f"sudo chown {who} '{closed}/my data/results'" in told(0) and "sudo" not in told(12345) and "user 12345" in told(12345)
    job = Job(app, "Yes")
    repairs.results(job, None)   # Their own folder opens with a yes.
    assert os.access(closed / "my data/results", os.W_OK)


@pytest.mark.parametrize(("kind", "said", "words"), [
    ("fuse.sshfs", 'error while creating mount source path "{}": permission denied', "allow_other"),
    ("nfs4", 'invalid mount config for type "bind": bind source path does not exist: {}', "chmod o+x"),
    ("xfs", "invalid mount config: bind source path does not exist: {}", "Docker Desktop"),
    ("xfs", "no space left on device", ""),
])
def test_a_folder_that_docker_cannot_open_is_explained(tmp_path, monkeypatch, kind, said, words):
    monkeypatch.setattr(repairs.first_run, "filesystem", lambda _: kind)
    tmp_path.chmod(0o700)
    found = repairs.closed(repairs.bind(tmp_path, "/x"), said.format(tmp_path))
    assert found == (tmp_path if words else None) and words in repairs.why_closed(tmp_path)


def test_the_line_for_a_closed_drive_names_each_folder_on_the_way(tmp_path, monkeypatch):
    monkeypatch.setattr(repairs.first_run, "filesystem", lambda _: "nfs4")
    folder = tmp_path / "my code/app"
    folder.mkdir(parents=True)
    (folder / "tool").write_text("")
    for one, mode in ((folder, 0o700), (folder.parent, 0o711), (tmp_path, 0o700)):
        one.chmod(mode)
    assert f"chmod o+x '{folder}' {tmp_path}" in repairs.why_closed(folder) and "Or copy app to" in repairs.why_closed(folder)
    assert f"chmod o+x '{folder}' {tmp_path}" in repairs.why_closed(folder / "tool"), "a file needs no such right"
    monkeypatch.setattr(repairs.spt_folder, "current", lambda: folder)
    assert "init --work" in repairs.why_closed(folder)


@pytest.mark.parametrize(("shares", "said", "found"), [
    ((), None, None), (("app",), "true", None), (("app",), "docker: stat /app: permission denied", "app"), (("app", "spt-data"), "docker: stat /spt-data: permission denied", "spt-data"),
    (("app",), "docker: no space left on device", None)])   # What is wrong besides, the job itself says.
def test_folders_on_a_network_drive_are_tried_before_a_job(place, monkeypatch, shares, said, found):   # noqa: F811
    monkeypatch.setattr(repairs.first_run, "on_share", lambda folder: folder.name in shares)
    place.acts(true="true" if said in (None, "true") else f"echo '{said.replace(' /', f' {place.folder}/')}' >&2; exit 126")
    assert repairs.refused([place.app, place.spt]) == (found and place.folder / found)
    tried = [words for words in map(json.loads, (place.folder / "calls").read_text().splitlines()) if words[0] == "run"] if shares else []
    assert len(tried) == bool(shares) and sum(word == "--mount" for words in tried for word in words) == len(shares)


@pytest.mark.parametrize("command", ["build", "scan"])
def test_a_job_in_a_closed_project_does_not_start(place, monkeypatch, command):   # noqa: F811
    (place.app / "build.sh").write_text("")
    monkeypatch.setattr(repairs, "refused", lambda folders, of=None: folders[0])
    monkeypatch.setattr(repairs.first_run, "filesystem", lambda _: "nfs4")
    error = place.ask(command, code=2)["error"]
    assert error["code"] == "PROJECT_CLOSED" and "gives root no access" in error["message"] and not place.calls() and not (place.spt / "results").exists()


# What Docker says where root is nobody: it gets through a folder only if everybody does. That counts for what it mounts, and for a place in something else that it mounted.
SQUASHED = """#!{python}
import os, re, sys
drive = os.environ["DRIVE"]
def through(folder, path):
    while folder.startswith(drive):
        if not os.stat(folder).st_mode & 1:
            sys.exit(print('docker: Error response from daemon: invalid mount config for type "bind": stat ' + path + ": permission denied", file=sys.stderr) or 126)
        folder = os.path.dirname(folder)
mounts = re.findall(r'type=bind,"source=([^"]*)","target=([^"]*)"', "\\n".join(sys.argv))
for source, target in mounts:
    through(os.path.dirname(source), source)
    for outer, place in mounts:
        if target.startswith(place + "/"):
            through(os.path.dirname(outer + target[len(place):]), target)
os.execv({docker!r}, [{docker!r}, *sys.argv[1:]])
"""


@pytest.fixture
def squashed(place, monkeypatch):   # noqa: F811
    """The project and SPT's folder on a drive that takes root for nobody."""
    for name in ("on_share", "filesystem"):
        monkeypatch.setattr(repairs.first_run, name, lambda folder: "nfs4")
    (place.folder / "drive").mkdir()
    (place.folder / "drive/docker").write_text(SQUASHED.format(python=sys.executable, docker=str(place.folder / "bin/docker")))
    monkeypatch.setenv("DRIVE", f"{place.folder}/")
    (place.folder / "drive/docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{place.folder / 'drive'}:{os.environ['PATH']}")
    before = os.umask(0o077)
    yield place
    os.umask(before)


def opens(place, code, *words):   # noqa: F811
    """Do the line that the refusal of a job names, and give back its folders."""
    runs = len(list(place.spt.glob("results/*/*-*")))
    error = place.ask(*words, code=2)["error"]
    assert error["code"] == code and len(list(place.spt.glob("results/*/*-*"))) == runs, "the job started"
    line = next(text.strip() for text in error["message"].splitlines() if "chmod o+x" in text)
    subprocess.run(line, shell=True, check=True)
    return {os.path.relpath(one, place.folder) for one in shlex.split(line)[2:] if one.startswith(f"{place.folder}/")}   # And not those of pytest.


@pytest.mark.parametrize("mask", [0o022, 0o027, 0o077])
def test_one_line_lets_docker_in_on_a_drive_that_takes_root_for_nobody(squashed, monkeypatch, mask):
    """A mask closes new folders, and the person opens SPT's folder once. Those that SPT makes in it for the next projects and runs are then no wall."""
    (squashed.app / "build.sh").write_text("")
    other = squashed.folder / "other"
    for one in (squashed.app / ".git", other, other / ".git"):
        one.mkdir()
        one.chmod(0o755)
    (other / "build.sh").write_text("")
    squashed.spt.rmdir()
    os.umask(mask)
    if mask & 1:
        assert opens(squashed, "RESULTS_CLOSED", "build") == {"spt-data"} and os.umask(mask) == mask
    for folder in (squashed.app, other):
        monkeypatch.chdir(folder)
        squashed.ask("build")
        squashed.ask("build", "--compiler", "gcc16")
        assert len(squashed.ask("scan", code=20)["data"]["record"]["steps"]) == 2, "the other two need data"
    assert os.umask(mask) == mask and (squashed.spt / "results/app/scan-1/output").stat().st_mode & 0o777 == 0o777 & ~mask | 1
    assert not any(one.stat().st_mode & mask for one in squashed.spt.rglob("*") if one.is_file() and one.name != "run.json"), "a file is more open than the mask says"


@pytest.mark.parametrize("mask", [0o022, 0o027, 0o077])
def test_a_closed_project_on_a_disk_is_built_in_a_copy_on_such_a_drive(squashed, monkeypatch, mask):
    """No root is stopped by a closed clone on a disk of this machine. Its copy in SPT's folder was as closed, and there Docker could not mount the history of the project in it."""
    monkeypatch.setenv("DRIVE", str(squashed.spt))
    monkeypatch.setattr(repairs.first_run, "on_share", lambda folder: "nfs4" if Path(folder).is_relative_to(squashed.spt) else None)
    (squashed.app / "src").mkdir()
    for name in ("build.sh", "key", "src/a.c"):
        (squashed.app / name).write_text("x")
        (squashed.app / name).chmod(0o644)
    for folder in (".git", "src"):
        (squashed.app / folder).mkdir(exist_ok=True)
        (squashed.app / folder).chmod(0o755)
    squashed.spt.chmod(0o711)
    squashed.app.chmod(0o700)
    os.umask(mask)
    squashed.ask("build", "--compiler", "gcc16")
    copy = squashed.spt / "results/app/build-1/tree"
    assert stat.S_IMODE(copy.stat().st_mode) == 0o701 and stat.S_IMODE((copy / "src/a.c").stat().st_mode) == 0o644
    assert {name: stat.S_IMODE((copy / name).stat().st_mode) for name in ("build.sh", "key", "src")} == {"build.sh": 0o640, "key": 0o640, "src": 0o750}, "others can read what the closed folder kept from them"
    assert stat.S_IMODE(squashed.app.stat().st_mode) == 0o700 and stat.S_IMODE((squashed.app / "key").stat().st_mode) == 0o644


@pytest.mark.parametrize("share", [True, False])
def test_the_folders_of_a_copy_above_what_an_agent_may_not_write_let_docker_through_too(squashed, monkeypatch, share):
    jobs, copy = run.jobs, squashed.spt / "copy"
    monkeypatch.setattr(repairs.first_run, "on_share", lambda folder: "nfs4" if share else None)
    monkeypatch.setattr(jobs.run_guard, "guard", SimpleNamespace(strict=True))
    monkeypatch.setattr(jobs.run_guard, "protected", lambda project: ["tools/deep/.vscode"])
    for folder in (squashed.app, copy):
        (folder / "tools/deep/.vscode").mkdir(parents=True)
        (folder / "tools/other").mkdir()
        (folder / "link").symlink_to("/nowhere")
        for one in (folder, folder / "tools", folder / "tools/deep"):
            one.chmod(0o700)
    jobs.project_mounts(squashed.app, copy)
    assert [stat.S_IMODE((copy / one).stat().st_mode) for one in (".", "tools", "tools/deep", "tools/other")] == [0o701 if share else 0o700] * 3 + [0o700]


def test_what_was_closed_before_is_named_before_a_job(squashed):
    (squashed.app / "build.sh").write_text("")
    (squashed.app / ".git").mkdir()
    squashed.app.chmod(0o700)
    squashed.spt.chmod(0o711)
    assert opens(squashed, "PROJECT_CLOSED", "build") == {"app"}
    squashed.ask("build")
    for one in (squashed.spt / "results", squashed.spt / "results/app"):
        one.chmod(0o700)
    assert opens(squashed, "RESULTS_CLOSED", "scan") == {"spt-data/results", "spt-data/results/app"}
    squashed.ask("build")


def test_spts_folder_in_another_place_is_as_closed_as_other_new_ones(squashed, monkeypatch):
    drive, moved = squashed.spt, squashed.folder / "disk/spt-data"
    monkeypatch.setattr(repairs.first_run, "on_share", lambda folder: folder.is_relative_to(drive))
    monkeypatch.setattr(repairs.first_run, "another_folder", lambda: moved.mkdir(parents=True) or monkeypatch.setattr(squashed, "spt", moved))
    squashed.spt.chmod(0o700)
    job = Job(squashed.app, "Yes")
    repairs.reach(job, None)
    assert job.reached and moved.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(("answers", "used", "moves"), [(("Yes",), None, True), (("No",), None, False), ((), None, False), (("Yes",), "finished", False), (("Yes",), "stopped", False), (("Yes",), "failed", True), (("Yes",), "servers", False)])
def test_spts_own_folder_goes_elsewhere_with_a_yes_if_nothing_depends_on_it(tmp_path, monkeypatch, capsys, answers, used, moves):
    closed, job, moved = tmp_path / "home/spt-data", Job(tmp_path, *answers), []
    here = [closed]
    monkeypatch.setattr(repairs.spt_folder, "current", lambda: here[0])
    monkeypatch.setattr(repairs, "refused", lambda folders, of: closed if closed in folders else None)
    monkeypatch.setattr(repairs.first_run, "filesystem", lambda _: "nfs4")
    monkeypatch.setattr(repairs.first_run, "make", lambda _: None)
    monkeypatch.setattr(repairs.first_run, "unmake", lambda: None)
    monkeypatch.setattr(repairs.first_run, "server_settings", lambda: used == "servers")
    monkeypatch.setattr(repairs.records, "every", lambda: [SimpleNamespace(problem=None, data={"ended": {"how": used}})] if used not in (None, "servers") else [])
    monkeypatch.setattr(repairs.first_run, "another_folder", lambda: print("Which one?") or moved.append(1) or here.__setitem__(0, tmp_path / "disk"))
    if moves:
        repairs.reach(job, None)
        assert job.reached and moved == [1]
        said = capsys.readouterr()
        assert (said.out, said.err) == ("", "Which one?\n"), "the question went where the output of the job goes"
        return
    with pytest.raises(Problem) as refused:
        repairs.reach(job, None)
    assert refused.value.code == "RESULTS_CLOSED" and "init --work" in str(refused.value) and not moved and len(job.asked) == (used is None)


def test_an_image_comes_from_the_pack_without_a_question(tmp_path, monkeypatch):
    pack, job = tmp_path / "pack", Job(tmp_path)
    (pack / "images").mkdir(parents=True)
    (pack / "images.tsv").write_text("scanners\tx:1\n")
    (pack / "images/scanners.tar.gz").write_text("")
    (pack / "spt-pack.sh").write_text('echo "$@" >> "$(dirname "$0")/said"\n')
    monkeypatch.setattr(repairs.first_run, "recall", lambda: {"pack": str(pack)})
    monkeypatch.setattr(repairs.testing_pack, "needed", lambda _: {})
    monkeypatch.setattr(repairs, "shown", lambda command, job, **_: subprocess.run([str(word) for word in command]).returncode == 0)
    assert repairs.image(job, jobs.own("scanners")) and (pack / "said").read_text() == "check --once\nload scanners\n" and not job.asked
    # Another one is not in it, so a person decides whether it is built.
    built = []
    monkeypatch.setattr(repairs.first_run, "build_image", built.append)
    assert not repairs.image(job, jobs.own("qa-native")) and not built
    job.answers = ["Yes"]
    assert repairs.image(job, jobs.own("qa-native")) and built == ["qa-native"]
    assert not repairs.image(job, "someone/else:1")


def test_a_missing_image_that_comes_is_used(place, monkeypatch):   # noqa: F811
    (place.app / "build.sh").write_text("")
    place.acts(no_image="native")
    monkeypatch.setattr(repairs, "image", lambda *_: place.acts() or True)
    assert place.ask("build")["data"]["state"] == "finished"
    place.acts(no_image="native")
    monkeypatch.setattr(repairs, "image", lambda *_: True)
    assert place.ask("build", code=2)["error"]["code"] == "NO_IMAGE"   # It is still not there, and that ends it.


def test_data_is_unpacked_only_with_a_yes(tmp_path, monkeypatch):
    home, pack, ran = tmp_path / "spt-data", tmp_path / "pack", []
    data = pack / repairs.testing_pack.DATA
    data.parent.mkdir(parents=True)
    data.with_name(f"{data.name}.tar.gz").write_text("")
    (pack / "spt-pack.sh").write_text("")
    home.mkdir()
    monkeypatch.setattr(repairs.spt_folder, "current", lambda: home)
    monkeypatch.setattr(repairs.first_run, "recall", lambda: {"pack": str(pack)})

    def shown(command, job, **_):
        ran.append([str(word) for word in command][2:])
        (home / "vulnerability-data/osv").mkdir(parents=True, exist_ok=True)
        (home / "vulnerability-data/grype-db").mkdir(exist_ok=True)
        (home / "vulnerability-data/grype-db/grype-db-manifest.json").write_text("{}")
        return True
    monkeypatch.setattr(repairs, "shown", shown)
    job = Job(tmp_path)
    job.step = lambda *words, **_: ran.append(words[2]) or 0
    assert repairs.data(job, "libraries", {}) is False and not ran and "antivirus" in job.asked[0]
    job.answers = ["Yes"]
    assert repairs.data(job, "libraries", {}) and ran == [["check", "--once"], ["unpack", str(home), repairs.testing_pack.DATA]]
    # It is unpacked now, so the other one needs no question.
    job.asked.clear()
    assert repairs.data(job, "packages", {}) and ran[-1] == ["import-grype-db", "/in"] and not job.asked


@pytest.mark.parametrize(("said", "settings", "more"), [("Ghidra ran out of its 2048 MiB of memory; rerun with", {}, True), ("Ghidra ran out of its 99999999 MiB of memory", {}, False),
                                                       ("Ghidra ran out of its 2048 MiB of memory", {"heap-mb": 2048}, False), (None, {}, False)])
def test_ghidra_gets_more_memory_if_there_is_more(said, settings, more):
    assert bool(repairs.more_memory(said, settings)) == more


def test_an_export_without_enough_memory_goes_on_with_more(place):   # noqa: F811
    program = place.app / "prog"
    program.write_bytes(b"\x7fELF")
    report = json.dumps({"error": {"code": "ANALYSIS_FAILED", "message": "Ghidra ran out of its 100 MiB of memory; rerun with a higher --heap-mb"}})
    place.acts(**{"--heap-mb": "exit 0", "export-verbose": f"d=$(ls -d \"$IN\"); mkdir -p \"$d/$(sha256sum {program} | cut -c1-12)\"; echo '{report}' > \"$d/$(sha256sum {program} | cut -c1-12)/heartbeat.json\"; exit 1"})
    place.ask("export", "prog")
    first, second = place.calls()
    assert "--heap-mb" not in first and "--resume" not in first and second[-3:-1] == ["--resume", "--heap-mb"] and int(second[-1]) > 100


def test_sudo_goes_on_as_the_person(monkeypatch):
    steps = []
    monkeypatch.setattr(repairs.os, "geteuid", lambda: 0)
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(repairs.os, name, lambda value, name=name: steps.append(name))
    monkeypatch.setattr(repairs.subprocess, "run", lambda *_, **given: steps.append(given["user"]) or subprocess.CompletedProcess([], 1, "", answer[0]))
    for name, value in (("SUDO_UID", str(os.getuid() or 1)), ("HOME", "/root")):
        monkeypatch.setenv(name, value)
    answer = ["permission denied while trying to connect"]
    with pytest.raises(Problem, match="usermod -aG docker"):
        repairs.leave_root()
    steps.clear()
    answer[0] = ""
    repairs.leave_root()
    assert steps == [os.getuid() or 1, "setgroups", "setgid", "setuid"] and os.environ["HOME"] != "/root" and "SUDO_UID" not in os.environ


def test_root_itself_stays_root(monkeypatch):
    monkeypatch.setattr(repairs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(repairs.os, "setuid", lambda _: pytest.fail("changed the user"))
    monkeypatch.delenv("SUDO_UID", raising=False)
    repairs.leave_root()
