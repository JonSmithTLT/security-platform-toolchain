"""The compiler of a run in the place of one that the project names. tests/containers/qualify_runs.py compiler builds such projects for real."""

import os
import subprocess

import pytest

from scripts import run

named = run.jobs.run_compiler


@pytest.fixture
def machine(tmp_path):
    """A stand-in script whose compilers only say who they are."""
    def make(plain=None):
        for name in ("gcc", "g++", "chosen", "chosen++"):
            (tmp_path / f"real-{name}").write_text(f'#!/bin/sh\necho {name} "$@"\n')
            (tmp_path / f"real-{name}").chmod(0o755)
        mounts, log = named.stand_in(tmp_path, str(tmp_path / "real-chosen"), str(tmp_path / "real-chosen++"), plain)
        text = (tmp_path / ".compiler").read_text().replace(named.GCC, str(tmp_path / "real-gcc")).replace(named.GXX, str(tmp_path / "real-g++"))
        for name in ("gcc", "g++", "cc"):
            (tmp_path / name).write_text(text)
            (tmp_path / name).chmod(0o755)
        return mounts, log, lambda name, *words: subprocess.run([tmp_path / name, *words], capture_output=True, text=True).stdout.strip()
    return make


def test_it_compiles_links_and_answers_with_the_chosen_one(machine):
    mounts, log, call = machine()
    assert call("gcc", "-c", "a b.c") == "chosen -c a b.c" and call("g++", "-o", "x", "x.o") == "chosen++ -o x x.o" and call("cc", "b.c") == "chosen b.c"
    for words in (["--version"], ["-dumpversion"], ["-E", "a.c"], ["-print-prog-name=ld"], ["-v"], []):
        assert call("gcc", *words) == " ".join(["chosen", *words])   # Or a header would be read for one compiler and compiled by the other.
    assert call("gcc", "-fplugin=/opt/afl.so", "-c", "a.c").startswith("gcc ")   # AFL++ calls the real one, or this would never end.
    assert [files for _, files in named.compiled_by(log)] == [["a b.c"], ["b.c"]]
    assert all("readonly" in mount for _, mount in mounts) and len(mounts) == len(named.NAMES)
    named.forget(log)
    assert not log.exists() and not log.with_name(".compiler").exists()


def test_the_fuzzers_own_wrapper_is_passed_over(tmp_path):
    """It names /usr/bin/gcc as the real compiler, which is the stand-in now."""
    bins = "/opt/spt/afl/gcc8/bin"
    named.stand_in(tmp_path, f"{bins}/afl-gcc-fast", f"{bins}/afl-g++-fast", ("/usr/bin/gcc", "/usr/bin/g++"))
    text = (tmp_path / ".compiler").read_text()
    assert "/opt/spt/afl/gcc8/lib/afl/afl-gcc-fast" in text and bins not in text and f"AFL_CC={named.GCC}" in text


def test_a_drive_from_which_nothing_starts_gets_no_stand_in(tmp_path, monkeypatch):
    monkeypatch.setattr(named.os, "statvfs", lambda _: os.statvfs_result((1,) * 8 + (os.ST_NOEXEC, 255)))
    assert named.stand_in(tmp_path, "a", "b")[0] == [] and not (tmp_path / ".compiler").exists()


@pytest.mark.parametrize(("files", "places"), [
    ({"CMakeLists.txt": "project(a)\nset(CMAKE_C_COMPILER /usr/bin/gcc)\n", "Makefile": "a:\n\tgcc a.c\n"}, ["CMakeLists.txt:2"]),
    ({"Makefile": "CC ?= cc\nall:\n\tgcc -c a.c\n\t$(CC) b.c\n\t./gcc x\n"}, ["Makefile:1", "Makefile:3"]),
    ({"build.sh": "# gcc is not here\n$CC a.c\nmake CC=/usr/bin/gcc-ar\n"}, []),
    ({"sub/build.sh": "g++ a.cpp\n", "notes.txt": "gcc a.c\n", ".git/x.sh": "gcc a.c\n", "build-spt/x.cmake": "/usr/bin/cc\n"}, ["sub/build.sh:1"]),
])
def test_it_names_the_line(tmp_path, files, places):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert named.named_in(tmp_path, ("build-spt",)) == places


def test_a_question_goes_past_the_fuzzers_compiler_to_the_one_below_it(tmp_path):
    bins = "/opt/spt/afl/gcc16/bin"
    named.stand_in(tmp_path, f"{bins}/afl-gcc-fast", f"{bins}/afl-g++-fast", ("/new/gcc", "/new/g++"))
    text = (tmp_path / ".compiler").read_text()
    assert f"chosen={bins}/afl-gcc-fast" in text and "plain=/new/gcc" in text and "AFL_CC=/new/gcc" in text


def test_a_pipe_or_a_link_of_the_project_stops_nothing(tmp_path):
    """A build can put them where SPT reads a file, and a pipe would never answer."""
    (tmp_path / "secret").write_text("gcc\n")
    os.mkfifo(tmp_path / "Makefile.pipe")
    os.mkfifo(tmp_path / ".compiler-used")
    (tmp_path / "Makefile").symlink_to(tmp_path / "secret")
    assert named.named_in(tmp_path) == [] and named.compiled_by(tmp_path / ".compiler-used") == []


@pytest.mark.parametrize("line", ["clang -c a.c", "/usr/bin/clang++ a.cpp", "/opt/rh/gcc-toolset-16/root/usr/bin/gcc a.c"])
def test_it_names_the_line_of_a_compiler_that_nothing_replaces(tmp_path, line):
    (tmp_path / "build.sh").write_text(f"{line}\n")
    assert named.named_in(tmp_path, (), named.ANY) == ["build.sh:1"]
