"""What `spt run` removes before or after a job by itself, with a yes, or never. tests/containers/qualify_runs.py repairs does the large ones for real."""

import json
import os
import subprocess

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
        self.log, self.tried, self.looked = None, [], {}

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
    added, images = [], {"team:1": [["loose", "/opt/acme/lib/libacme.a"]], "other:1": [["loose", "/srv/x/libacme.a"]], "empty:1": []}
    monkeypatch.setattr(repairs, "other_images", lambda: list(images))
    monkeypatch.setattr(repairs.project_image, "inside", lambda name, _: "\n".join("\t".join(row) for row in images[name]))
    monkeypatch.setattr(repairs.project_image, "inspect", lambda name, what: ["PATH=/opt/acme/bin", "ACME_ROOT=/opt/acme", "HOME=/"])
    monkeypatch.setattr(repairs, "add", lambda job, options: added.append(options) or True)
    job = failed(tmp_path, "Yes", "team:1: /opt/acme", text="ld: cannot find -lacme\nmake: nasm: Command not found\n")
    assert repairs.complete(job) and added == [["--copy", "team:1:/opt/acme", "--env", "ACME_ROOT=/opt/acme", "--dnf", "/usr/bin/nasm"]]
    # The same error again is not repaired again, or this would never end.
    job.answers = ["Yes"]
    assert repairs.complete(job) is False and len(added) == 1


def test_a_package_gets_a_second_way_and_then_the_person_hears_it(tmp_path, monkeypatch):
    tried = []
    monkeypatch.setattr(repairs, "other_images", list)
    monkeypatch.setattr(repairs, "add", lambda job, options: tried.append(list(options)) or "*" in options[-1])
    assert repairs.complete(failed(tmp_path, "Yes", text="fatal error: sub.h: No such file or directory\n"))
    assert tried == [["--dnf", "/usr/include/sub.h"], ["--dnf", "/usr/include/*/sub.h"]]
    monkeypatch.setattr(repairs, "add", lambda *_: False)
    job = failed(tmp_path, "Yes")
    assert repairs.complete(job) is False and "could not add" in job.gaps[0][1]


def test_an_image_for_another_job_gets_nothing(tmp_path):
    (tmp_path / "spt-image.toml").write_text('base = "qa-protocol"\n')
    job = failed(tmp_path, "Yes")
    assert repairs.complete(job) is False and not job.asked


def test_the_build_runs_again_with_the_new_image(place, monkeypatch):   # noqa: F811
    (place.app / "build.sh").write_text("")
    place.acts(**{"build.sh": "echo 'make: nasm: Command not found'; exit 2"})

    def add(job, options):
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
    monkeypatch.setattr(repairs.project_image.spt_version, "attempt", lambda *_: ids.pop(0))
    monkeypatch.setattr(repairs.subprocess, "run", lambda words, **_: calls.append([str(word) for word in words]) or subprocess.CompletedProcess(words, 0, "", ""))
    job = Job(tmp_path / "app")
    assert repairs.add(job, ["--dnf", "nasm"])
    assert calls[0][:2] == ["docker", "tag"] and calls[0][3] == "app-build:before-111111111111" and calls[1][-2:] == ["--dnf", "nasm"] and len(calls) == 2
    assert "app-build:before-111111111111" in job.said[0]


@pytest.mark.parametrize(("answers", "left", "gap"), [(("Yes",), [], None), (("No",), ["/app/old"], "FILES_OF_ROOT"), ((), ["/app/old"], "FILES_OF_ROOT")])
def test_files_of_root_in_the_project(tmp_path, monkeypatch, answers, left, gap):
    found, calls = [["/app/old"], left], []
    monkeypatch.setattr(repairs, "owned_by_root", lambda _: found.pop(0))
    monkeypatch.setattr(repairs.subprocess, "run", lambda words, **_: calls.append(words))
    job = Job(tmp_path, *answers)
    repairs.project(job, {"id": "x"})
    assert [code for code, _, _ in job.gaps] == [gap] * bool(gap) and len(calls) == (answers == ("Yes",))
    for words in calls:
        assert "--cap-drop=ALL" in words and words[-6:] == ["-exec", "chown", "-h", f"{os.getuid()}:{os.getgid()}", "{}", "+"]


def test_a_closed_folder_for_the_results_names_the_line(place):   # noqa: F811
    if os.getuid() == 0:
        pytest.skip("root may write everywhere")
    (place.app / "build.sh").write_text("")
    (place.spt / "results").mkdir()
    (place.spt / "results").chmod(0o500)
    error = place.ask("build", code=2)["error"]
    assert error["code"] == "RESULTS_CLOSED" and f"sudo chown -R {os.getuid()}:{os.getgid()} {place.spt}/results" in error["message"] and place.calls() == []


@pytest.mark.parametrize(("kind", "said", "words"), [
    ("fuse.sshfs", 'error while creating mount source path "{}": permission denied', "allow_other"),
    ("nfs4", 'invalid mount config for type "bind": bind source path does not exist: {}', "chmod o+x"),
    ("xfs", "invalid mount config: bind source path does not exist: {}", "Docker Desktop"),
    ("xfs", "no space left on device", ""),
])
def test_a_folder_that_docker_cannot_open_is_explained(tmp_path, monkeypatch, kind, said, words):
    monkeypatch.setattr(repairs.first_run, "filesystem", lambda _: kind)
    tmp_path.chmod(0o700)
    told = repairs.why_not_mounted(repairs.bind(tmp_path, "/x"), said.format(tmp_path))
    assert words in told and bool(told) == bool(words)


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
