"""Recording the compiler commands of a build that has no compile database of its own."""

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

import pytest

from commands import compile_db


ROOT = Path(__file__).resolve().parents[1]
NEEDS_BUILD = pytest.mark.skipif(sys.platform != "linux" or not shutil.which("gcc") or not shutil.which("make"),
                                 reason="needs Linux, gcc and make")


@pytest.fixture(scope="module")
def library(tmp_path_factory):
    path = tmp_path_factory.mktemp("library") / "record-compile.so"
    subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", path,
                    ROOT / "images/c-cpp-analysis/record-compile.c"], check=True)
    return path


def record(library, folder, *args, **kwargs):
    code = f"import sys; from pathlib import Path; from commands import compile_db; " \
           f"raise SystemExit(compile_db.main(sys.argv[1:], Path({str(library)!r})))"
    return subprocess.run([sys.executable, "-c", code, *args], cwd=folder, capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(ROOT)}, **kwargs)


def database(folder):
    return json.loads((folder / "compile_commands.json").read_text(encoding="utf-8"))


@pytest.fixture
def project(tmp_path):
    (tmp_path / "sub dir").mkdir()
    (tmp_path / "main.c").write_text("int part(void); int main(void) { return part() - VALUE; }\n")
    (tmp_path / "sub dir/part.c").write_text("int part(void) { return 3; }\n")
    (tmp_path / "Makefile").write_text(
        f"CC := {shutil.which('gcc')}\n"
        "app: main.o part.o\n\t$(CC) -o $@ $^\n"
        "main.o: main.c\n\t$(CC) -DVALUE=3 '-DTEXT=\"a b\"' -c -o $@ $<\n"
        "part.o: sub\\ dir/part.c\n\tcd 'sub dir' && gcc -c part.c -o ../part.o\n"
        "clean:\n\trm -f app *.o\n")
    return tmp_path


@NEEDS_BUILD
def test_make_build_with_a_compiler_named_by_its_full_path(project, library):
    result = record(library, project, "make", "-j2")
    assert result.returncode == 0, result.stderr
    assert "2 entries in compile_commands.json" in result.stderr
    rows = {row["file"]: row for row in database(project)}
    assert rows == {
        "main.c": {"directory": str(project), "file": "main.c", "output": "main.o", "arguments": [
            shutil.which("gcc"), "-DVALUE=3", '-DTEXT="a b"', "-c", "-o", "main.o", "main.c"]},
        "part.c": {"directory": str(project / "sub dir"), "file": "part.c", "output": "../part.o",
                   "arguments": ["gcc", "-c", "part.c", "-o", "../part.o"]},
    }


@NEEDS_BUILD
def test_only_append_keeps_sources_that_were_not_built_again(project, library):
    assert record(library, project, "make").returncode == 0
    nothing = record(library, project, "make")
    assert nothing.returncode == 0 and "Start from a clean tree" in nothing.stderr
    assert len(database(project)) == 2
    (project / "main.o").unlink()
    assert record(library, project, "--append", "--", "make").returncode == 0
    assert {row["file"] for row in database(project)} == {"main.c", "part.c"} and len(database(project)) == 2
    (project / "main.o").unlink()
    assert record(library, project, "make").returncode == 0
    assert [row["file"] for row in database(project)] == ["main.c"]


@NEEDS_BUILD
def test_exit_code_of_the_build_and_what_it_compiled_are_kept(project, library):
    (project / "sub dir/part.c").write_text("broken\n")
    result = record(library, project, "make")
    assert result.returncode == 2 and {row["file"] for row in database(project)} == {"main.c", "part.c"}
    assert record(library, project, "no-such-command").returncode == 127
    assert record(library, project, "sh", "-c", "kill -TERM $$").returncode == 128 + signal.SIGTERM


@NEEDS_BUILD
def test_a_stop_reaches_the_build(project, library):
    script = "gcc -DVALUE=1 -c main.c; trap 'echo stopped; exit 7' TERM; touch ready; while :; do sleep 0.1; done"
    code = f"import sys; from pathlib import Path; from commands import compile_db; " \
           f"raise SystemExit(compile_db.main(sys.argv[1:], Path({str(library)!r})))"
    build = subprocess.Popen([sys.executable, "-c", code, "sh", "-c", script], cwd=project, stdout=subprocess.PIPE,
                             text=True, env={**os.environ, "PYTHONPATH": str(ROOT)})
    deadline = time.monotonic() + 30
    while not (project / "ready").exists():
        assert time.monotonic() < deadline and build.poll() is None
        time.sleep(0.05)
    build.terminate()
    assert build.communicate(timeout=30)[0] == "stopped\n" and build.returncode == 7
    assert [row["file"] for row in database(project)] == ["main.c"]


@NEEDS_BUILD
def test_a_program_with_address_sanitizer_still_runs(tmp_path, library):
    (tmp_path / "tool.c").write_text("int main(void) { return 0; }\n")
    build = "gcc -fsanitize=address tool.c -o tool"
    if subprocess.run(["sh", "-c", build + " && ./tool"], cwd=tmp_path, capture_output=True).returncode:
        pytest.skip("needs AddressSanitizer")
    result = record(library, tmp_path, "sh", "-c", build + " && ./tool")
    assert result.returncode == 0, result.stderr


@NEEDS_BUILD
@pytest.mark.parametrize("name,compiler", [
    ("cc", True), ("x86_64-linux-gnu-gcc-13", True), ("clang++-19", True), ("g++", True), ("afl-gcc-fast", True),
    ("afl-clang-lto", True), ("ccache", True), ("gcc-ar", False), ("clang-format", False), ("clang-tidy-19", False),
    ("cc1", False), ("build-gcc-release", False), ("mycc", False),
])
def test_only_compilers_are_recorded(tmp_path, library, name, compiler):
    os.symlink(shutil.which("true"), tmp_path / name)
    (tmp_path / "log").touch()
    subprocess.run([tmp_path / name, "", "a.c"], check=True, cwd=tmp_path,
                   env={"LD_PRELOAD": str(library), "SPT_COMPILE_LOG": str(tmp_path / "log")})
    rows = compile_db.read_log((tmp_path / "log").read_bytes())
    assert rows == ([(str(tmp_path), [str(tmp_path / name), "", "a.c"])] if compiler else [])


@pytest.mark.parametrize("command,files", [
    ("gcc -c a.c", ["a.c"]),
    ("gcc a.c b.cpp -o app", ["a.c", "b.cpp"]),
    ("ccache gcc -c a.c", ["a.c"]),
    ("ccache -s", []),
    ("gcc -x c data.in -x none b.o", ["data.in"]),
    ("gcc -xc++ data.in", ["data.in"]),
    ("gcc -include first.c -c a.c", ["a.c"]),
    ("gcc -MMD -MF a.c.d -c a.c", ["a.c"]),
    ("gcc -E a.c", []),
    ("gcc -MM a.c", []),
    ("gcc -o app a.o", []),
    ("gcc --version", []),
    ("gcc @args", ["b.c"]),
    ("gcc @missing -c a.c", ["a.c"]),
])
def test_sources_of_a_command(tmp_path, command, files):
    (tmp_path / "args").write_text("-c 'b.c' -DX='1 2'\n")
    found = compile_db.entries(str(tmp_path), command.split())
    assert [row["file"] for row in found] == files
    for row in found:
        assert row["arguments"][0] == "gcc" and not (set(files) - {row["file"]}) & set(row["arguments"])
    if command == "gcc @args":
        assert found[0]["arguments"] == ["gcc", "-c", "b.c", "-DX=1 2"]


def test_deleted_sources_and_repeated_commands_are_left_out(tmp_path):
    (tmp_path / "a.c").touch()
    folder = str(tmp_path)
    rows = [(folder, ["gcc", "-c", "conftest.c"]), (folder, ["gcc", "-c", "a.c"]), (folder, ["gcc", "-c", "a.c"]),
            (folder, ["gcc", "-fPIC", "-c", "a.c"])]
    assert [row["arguments"][1] for row in compile_db.database(rows)] == ["-c", "-fPIC"]


@pytest.mark.parametrize("text", ["{}", "[1]", "not json"])
def test_append_refuses_another_file(tmp_path, monkeypatch, text):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "compile_commands.json").write_text(text)
    with pytest.raises(SystemExit) as stop:
        compile_db.main(["--append", "make"])
    assert stop.value.code == 2 and (tmp_path / "compile_commands.json").read_text() == text


@NEEDS_BUILD
def test_the_build_sees_the_same_locale(tmp_path, library):
    (tmp_path / "a.c").write_text("int a;\n")
    env = {key: value for key, value in os.environ.items() if key != "LANG" and not key.startswith("LC_")}
    code = f"import sys; from pathlib import Path; from commands import compile_db; " \
           f"raise SystemExit(compile_db.main(sys.argv[1:], Path({str(library)!r})))"
    subprocess.run([sys.executable, "-c", code, "sh", "-c", "env > seen; gcc -c a.c"], cwd=tmp_path, check=True,
                   env={**env, "PYTHONPATH": str(ROOT)})
    assert "LC_CTYPE" not in (tmp_path / "seen").read_text()


@NEEDS_BUILD
@pytest.mark.parametrize("ending,code", [("", 1), ("; exit 7", 7)])
def test_a_build_that_deletes_the_output_folder_keeps_its_exit_code(tmp_path, library, ending, code):
    (tmp_path / "a.c").write_text("int a;\n")
    (tmp_path / "out").mkdir()
    result = record(library, tmp_path, "--output", "out/db.json", "sh", "-c", "gcc -c a.c; rm -r out" + ending)
    assert result.returncode == code
    assert "cannot write out/db.json" in result.stderr and "Traceback" not in result.stderr


@NEEDS_BUILD
def test_an_output_that_is_a_folder_is_refused_before_the_build(tmp_path, library):
    result = record(library, tmp_path, "--output", ".", "touch", "ran")
    assert result.returncode == 2 and not (tmp_path / "ran").exists()


def test_long_options_and_long_at_arguments(tmp_path):
    (row,) = compile_db.entries(str(tmp_path), ["gcc", "-c", "a.c", "--include", "a.cc", "--output", "a.o",
                                               "@" + "x" * 300])
    assert row["file"] == "a.c" and row["output"] == "a.o" and "a.cc" in row["arguments"]
