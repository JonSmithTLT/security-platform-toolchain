"""Unit tests for commands/native_tools.py and P6 native_ci subcommands."""

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from xml.etree import ElementTree

import pytest
from jsonschema import Draft7Validator

from commands import native_ci, native_tools


SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"


GCC8_GCDA = b"adcgR58A"
GCC16_GCDA = b"adcg 26B"
GCOV_TOOLS = {"A8": ("/usr/bin/gcov", "8.5.0"), "B6": ("/toolset-16/gcov", "16.2.1")}


def _validate(schema_name: str, data: dict) -> None:
    schema = json.loads((SCHEMAS / f"{schema_name}.schema.json").read_text(encoding="utf-8"))
    Draft7Validator(schema).validate(data)


def gcov_json(directory, files):
    """What gcov -i of GCC 9 and later writes."""
    return gzip.compress(json.dumps({"format_version": "2", "current_working_directory": str(directory), "files": [
        {"file": str(name), "lines": [{"line_number": line, "count": count} for line, count in rows]}
        for name, rows in files.items()]}).encode())


def test_both_gcov_formats_add_up_the_instances_of_a_template():
    text = (b"version:8.5.0\nfile:src/t.cc\nfunction:1,5,1,_Z1gIdET_S0_\nlcount:1,1,0\nlcount:4,0,1\n"
            b"lcount:1,5,0\nlcount:4,4,0\nfile:src/a:b.h\nlcount:3,0,1\n")
    lines = {"src/t.cc": {1: 6, 4: 4}, "src/a:b.h": {3: 0}}
    assert native_tools.parse_gcov(text, False) == (None, lines)
    data = gcov_json("/work", {"src/t.cc": [(1, 1), (4, 0), (1, 5), (4, 4)], "src/a:b.h": [(3, 0)]})
    assert native_tools.parse_gcov(data, True) == ("/work", lines)


def test_relative_sources_are_found_where_the_compiler_ran(tmp_path):
    root = tmp_path / "project"
    for name, lines in (("c.c", 9), ("src/c.c", 1), ("lib/c.c", 5), ("lib/deep/x.c", 1), ("tests/c.c", 5),
                        ("build/x", 1), ("../outside.c", 1)):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("int x;\n" * lines)

    def find(*compiled):
        records = [(root / gcda, directory and str(directory), name, {last: 1})
                   for directory, name, gcda, last in compiled]
        found = [native_tools._find_covered_source(name, directory, gcda, root, max(lines))
                 for gcda, directory, name, lines in records]
        return [path and str(path.relative_to(root)) for path in found]

    # GCC 16 names the folder.
    assert find((root / "lib", "c.c", "obj/c.gcda", 1), (root / "lib", "gone.c", "obj/g.gcda", 1)) == ["lib/c.c", None]
    # A project that moved, and a part of it that was built at the path of the whole.
    assert find(("/elsewhere", "c.c", "lib/c.gcda", 1), (root, "c.c", "lib/c.gcda", 10)) == [None, None]
    # GCC 8, or -ffile-prefix-map: a separate object folder, a recursive make, and a build folder with ../ paths.
    for directory in (None, "."):
        assert find((directory, "src/c.c", "obj/c.gcda", 1), (directory, "c.c", "lib/c.gcda", 1),
                    (directory, "../src/c.c", "build/c.gcda", 1), (directory, "gone.c", "build/c.gcda", 1),
                    (directory, "../outside.c", "../outside.gcda", 1)) == ["src/c.c", "lib/c.c", "src/c.c", None, None]
        # A nearer file that is too short is another one.
        assert find((directory, "c.c", "lib/c.gcda", 9)) == ["c.c"]
    assert find(("./lib", "c.c", "obj/lib/c.gcda", 1), ("./lib", "gone.c", "obj/g.gcda", 1)) == ["lib/c.c", None]


def test_only_a_compile_database_of_this_project_is_used(tmp_path):
    (tmp_path / "a.c").write_text("int a;\n")

    def find(text, folder="."):
        (tmp_path / folder).mkdir(exist_ok=True)
        (tmp_path / folder / "compile_commands.json").write_text(text, encoding="utf-8")
        found, state = native_tools._find_compile_commands(tmp_path, None)
        return found and str(found.relative_to(tmp_path)), state

    def rows(directory, file):
        return json.dumps([{"directory": str(directory), "file": str(file), "arguments": ["cc", str(file)]}])

    assert native_tools._find_compile_commands(tmp_path, None) == (None, "missing")
    assert find("[]") == find("") == (None, "empty")
    assert find(rows(tmp_path, "/etc/passwd")) == (None, "other_paths")
    assert find(rows("/elsewhere", "a.c")) == (None, "other_paths")
    assert find(rows(tmp_path, "a.c"), "out") == ("out", "present")
    assert find(rows("/", tmp_path / "a.c")) == (".", "present")
    # clang-tidy also reads these.
    assert find("\ufeff" + rows(tmp_path, "a.c")) == (".", "present")
    assert find(rows(tmp_path, "a.c")[:-1] + ",]") == (".", "present")
    # Any other damage counts only when there is no better file.
    assert find("<<<<<<< HEAD") == ("out", "present")
    (tmp_path / "out/compile_commands.json").unlink()
    assert find("<<<<<<< HEAD") == (".", "present")


def _analysis_tools(folder, monkeypatch, *, slow_at, reports=""):
    """Put a cppcheck and a clang-tidy on the PATH that find one problem in each file, and hang at file slow_at."""
    folder.mkdir()
    (folder / "cppcheck").write_text(f"""#!{sys.executable}
import json, sys, time
given = dict(a.split("=", 1) for a in sys.argv if "=" in a)
out = given["--output-file"]
names = (list(dict.fromkeys(entry["file"] for entry in json.load(open(given["--project"])))) if "--project" in given else
         open(given["--file-list"]).read().split())
with open(out, "w") as xml:
    xml.write('<?xml version="1.0" encoding="UTF-8"?>\\n<results version="2">\\n<errors>\\n')
    for number, name in enumerate(names, 1):
        xml.write(f'<error id="zerodiv" severity="error" msg="m"><location file="{{name}}" line="2" column="1"/></error>\\n')
        if name.endswith("/f{slow_at[0]}.c"):
            xml.write('<error id="cut" severity="err')
            xml.flush()
            time.sleep(60)
        print(f"{{number}}/{{len(names)}} files checked {{number * 100 // len(names)}}% done", flush=True)
    xml.write("</errors>\\n</results>\\n")
""")
    (folder / "clang-tidy").write_text(f"""#!{sys.executable}
import os, sys, time
name = os.path.basename(sys.argv[-1])
if name == "f{slow_at[1]}.c":
    time.sleep(60)
print("2 warnings generated.")
print(f"{{sys.argv[-1]}}:3:1: warning: own [bugprone-own]")
print("/src/h.h:9:1: warning: shared [bugprone-shared]\\n    9 | code of the header")
print("/src/h.h:8:1: note: from here")
print("Suppressed 1 warnings (1 with check filters).")
sys.exit({{"f2.c": 1}}.get(name, 0) if {reports == "broken"} else 0)
""")
    for tool in folder.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}:{os.environ['PATH']}")


def _fake_tools(monkeypatch, fake_run):
    """Let fake_run stand in for cppcheck and clang-tidy."""
    def side_by_side(commands, *_args, **_options):
        for number, command in enumerate(commands):
            output = io.StringIO()
            yield number, fake_run(command, stdout=output).returncode, output.getvalue()

    monkeypatch.setattr(native_tools, "run_step", lambda command, **options: fake_run(command, **options).returncode)
    monkeypatch.setattr(native_tools, "run_side_by_side", side_by_side)


def _made(folder):
    folder.mkdir()
    return folder


def _project(folder, count):
    folder.mkdir()
    for number in range(1, count + 1):
        (folder / f"f{number}.c").write_text("int a;\n")
    (folder / "compile_commands.json").write_text(
        json.dumps([{"directory": str(folder), "file": "f1.c", "command": "cc -c f1.c"}]))
    return folder


@pytest.mark.parametrize("slow_at, cppcheck, clang_tidy", [
    ((0, 4), ("ran", 0, 5, 5), ("timeout", None, 3, 4)),
    ((3, 0), ("timeout", None, 2, 3), ("ran", 0, 5, 6)),
    ((3, 1), ("timeout", None, 2, 3), ("timeout", None, 0, 0)),
])
def test_the_time_limit_keeps_what_the_tools_found(tmp_path, monkeypatch, slow_at, cppcheck, clang_tidy):
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=slow_at)
    project = _project(tmp_path / "src", 5)
    log = io.StringIO()
    with pytest.raises(native_tools.AnalysisFailedError, match="--analysis-timeout SECONDS") as caught:
        native_tools.run_source_analysis(project, None, tmp_path / "raw", log, timeout=3)
    summary, findings = caught.value.summary, caught.value.findings
    names = ("", "_exit_code", "_files")
    assert tuple(summary[f"cppcheck{name}"] for name in (*names, "_findings")) == cppcheck
    assert tuple(summary[f"clang_tidy{name}"] for name in (*names, "_diagnostics")) == clang_tidy
    assert (summary["completeness"], summary["sources_truncated"], summary["sources_total"]) == ("partial", True, 5)
    assert [item["location"]["file"] for item in findings] == [f"f{number}.c" for number in range(1, cppcheck[3] + 1)]
    assert ("cppcheck after 2 of 5 files" in str(caught.value)) == (cppcheck[0] == "timeout")
    assert (f"clang-tidy after {clang_tidy[2]} of 5 files" in str(caught.value)) == (clang_tidy[0] == "timeout")
    assert json.loads((tmp_path / "raw/analysis-summary.json").read_text()) == {
        **summary, "cppcheck_names_without_flags": ["f2.c", "f3.c", "f4.c", "f5.c"]}
    # A problem in a header is there once, with its note, and not again for each file that includes it.
    text = (tmp_path / "raw/clang-tidy.txt").read_text()
    once = 1 if clang_tidy[2] else 0
    assert [text.count(part) for part in ("shared [", "code of the header", "note: from here")] == [once] * 3
    assert (text.count("own ["), text.count("Suppressed")) == (clang_tidy[2], clang_tidy[2])


def test_every_file_is_analyzed_and_one_that_fails_does_not_hide_the_others(tmp_path, monkeypatch):
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=(0, 0), reports="broken")
    project = _project(tmp_path / "src", 230)
    with pytest.raises(native_tools.AnalysisFailedError, match="clang-tidy failed with exit code 1") as caught:
        native_tools.run_source_analysis(project, None, tmp_path / "raw", io.StringIO())
    summary = caught.value.summary
    assert (summary["sources_scanned"], summary["clang_tidy_files"], summary["clang_tidy_diagnostics"]) == (230, 230, 231)
    assert (summary["clang_tidy"], summary["completeness"], len(caught.value.findings)) == ("exit_1", "partial", 230)


def test_files_of_one_name_in_two_folders_keep_their_own_diagnostics(tmp_path):
    """clang-tidy names a file as the compile database does, here from the folder where it is compiled."""
    project = tmp_path / "src"
    for folder in ("a", "b"):
        (project / folder).mkdir(parents=True)
        (project / folder / "main.c").write_text("int a;\n")
    (project / "compile_commands.json").write_text(json.dumps([
        {"directory": str(project / folder), "file": "main.c", "command": "cc -c main.c"} for folder in ("a", "b")]))
    folders = native_tools._compile_folders(project)
    seen = set()
    text = "main.c:2:3: warning: own [x]\n    2 | code\n../h.h:1:1: warning: shared [x]\n    1 | header\n"
    kept = [native_tools._new_clang_tidy_lines(text, seen, *folders[str((project / folder / "main.c").resolve())])
            for folder in ("a", "b")]
    assert kept == [text, text[:text.index("../h.h")]] and len(seen) == 3


def test_a_cppcheck_that_dies_keeps_its_findings_and_clang_tidy_still_runs(tmp_path, monkeypatch):
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=(3, 0))
    tool = tmp_path / "bin/cppcheck"
    tool.write_text(tool.read_text().replace("time.sleep(60)", "os.kill(os.getpid(), 9)").replace("import json, sys", "import json, os, sys"))
    with pytest.raises(native_tools.AnalysisFailedError, match="cppcheck failed with exit code -9") as caught:
        native_tools.run_source_analysis(_project(tmp_path / "src", 5), None, tmp_path / "raw", io.StringIO())
    summary = caught.value.summary
    assert (summary["cppcheck"], summary["cppcheck_files"], summary["sources_truncated"]) == ("exit_-9", 2, True)
    assert (len(caught.value.findings), summary["clang_tidy_files"]) == (3, 5)


def test_without_a_readable_compile_database_every_file_is_checked_if_that_is_allowed(tmp_path, monkeypatch):
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=(0, 0))
    tool = tmp_path / "bin/clang-tidy"
    tool.write_text(tool.read_text().replace('print("2 warn', 'print("Error while trying to load a compilation database:")\nprint("2 warn'))
    project = _project(tmp_path / "src", 5)
    (project / "compile_commands.json").write_text("<<<<<<< HEAD\n[]\n")
    summary, _ = native_tools.run_source_analysis(project, None, tmp_path / "raw", io.StringIO(), require_compile_commands=False)
    assert (summary["clang_tidy"], summary["clang_tidy_files"], summary["clang_tidy_diagnostics"]) == ("bad_compile_commands", 5, 6)
    assert summary["completeness"] == "partial"


def test_cppcheck_gets_the_compile_flags_and_the_report_names_what_it_gave_up_on(tmp_path, monkeypatch):
    """Without the flags of the project cppcheck does not know a macro. It then skips the rest of the file and exits 0."""
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "cppcheck").write_text(f"""#!{sys.executable}
import json, sys
given = dict(a.split("=", 1) for a in sys.argv if "=" in a)
if "--project" in given:
    rows = [(entry["file"], "nullPointer") for entry in json.load(open(given["--project"])) if "-DAPI=" in entry["command"]]
else:
    rows = [(name, "unknownMacro") for name in open(given["--file-list"]).read().split()]
with open(given["--output-file"], "w") as xml:
    xml.write('<results version="2"><errors>')
    for name, rule in rows:
        xml.write(f'<error id="{{rule}}" severity="error" msg="m"><location file="{{name}}" line="7"/></error>')
    xml.write("</errors></results>")
""")
    (tools / "clang-tidy").write_text("#!/bin/sh\n")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    project = tmp_path / "src"
    (project / "build").mkdir(parents=True)
    for name in ("a.c", "b.c", "own.c"):
        (project / name).write_text("int a;\n")
    entries = [{"directory": "build", "file": f"../{name}", "command": "cc -DAPI= -c x"} for name in ("a.c", "b.c")]
    (project / "compile_commands.json").write_text(json.dumps([*entries, {"directory": "/", "file": "/etc/passwd", "command": "cc -DAPI="}]))

    summary, findings = native_tools.run_source_analysis(project, None, tmp_path / "raw", io.StringIO(), jobs=3)
    assert [(item["rule_id"], item["location"]["file"]) for item in findings] == [
        ("nullPointer", "a.c"), ("nullPointer", "b.c"), ("unknownMacro", "own.c")]
    assert len(native_tools.parse_cppcheck_xml(tmp_path / "raw/cppcheck.xml")) == 3
    assert summary["cppcheck_not_in_full"] == [{"file": "own.c", "line": 7, "rule_id": "unknownMacro"}]
    assert (summary["cppcheck_files"], summary["cppcheck_files_without_flags"], summary["completeness"]) == (3, 1, "partial")
    assert native_tools.not_in_full(summary) == "cppcheck gave up in 1 file: own.c"

    (project / "own.c").unlink()
    summary, _ = native_tools.run_source_analysis(project, None, tmp_path / "raw2", io.StringIO())
    assert (summary["cppcheck_not_in_full"], summary["completeness"], native_tools.not_in_full(summary)) == ([], "complete", "")


def test_a_compile_command_is_written_so_that_cppcheck_reads_it(tmp_path, monkeypatch):
    """cppcheck 2.4 knows only -I, -D and -U, and stops at a macro in the quotes of a shell. qualify_native.py runs it."""
    monkeypatch.setattr(native_tools, "_own_macros", lambda words, language, env: {"__linux__": "1", "OWN": "1", language: "", "OFF": "1"})
    for name in ("a.c", "b.cpp", "c.c", "gone.c", "caf\u00e9.c", os.fsdecode(b"bad\xff.c")):
        (tmp_path / name).write_text("int a;\n")
    sources = sorted(path for path in tmp_path.iterdir() if path.name != "gone.c")
    (_made(tmp_path / "inc") / "forced.h").write_text("")
    (tmp_path / "flags").write_text("-DFROM_FILE")
    (tmp_path / "compile_commands.json").write_text(json.dumps([
        {"directory": "/x", "file": str(tmp_path / "a.c"),
         "command": f"env LANG=C ccache /usr/bin/cc @{tmp_path}/flags -DV='\"1 0\"' -D N=2 -UOFF -DOWN=3 -I 'a b' -isystem /sys -iquote/q -std=c99 --target=x -DE= -o a.o -c a.c"},
        {"directory": ".", "file": "b.cpp", "arguments": ["c++", "-DV=\"1 0\"", "-I/a b", "-Iinc", "-include", "forced.h", "-include", "gone.h", "-Xclang", "-include-pch",
                                                           "-Xclang", "a.pch", "-mllvm", "-Ino", "-DMAX(a, b)=a", "-DPATHS=\"a\\\";b\"", "-DEND=';'", "b.cpp"]},
        {"directory": ".", "file": "c.c", "command": "cc -DBROKEN='"}, {"directory": ".", "file": "c.c"},
        {"directory": ".", "file": "c.c", "command": 5}, {"directory": ".", "file": "c.c", "arguments": [1]},
        {"directory": ".", "file": "c\0.c", "command": "cc"},
        {"directory": ".", "file": "caf\u00e9.c", "command": "cc"},
        {"directory": ".", "file": os.fsdecode(b"bad\xff.c"), "command": "cc"}]))
    runs, without = native_tools._cppcheck_runs(tmp_path, sources, _made(tmp_path / "scratch"), {})
    read = lambda run: json.loads(Path(run[2][0].partition("=")[2]).read_text())   # noqa: E731
    first, accent = read(runs[0])
    assert first["command"] == ('cc -std=c99 -D__linux__="1" -Dc= -DFROM_FILE="1" -DV="\\"1 0\\"" -DN="2" -UOFF -DOWN="3" -DE= '
                                '-I"/x/a b" -I"/sys" -I"/q" -c file')
    assert Path(accent["file"]).name == "caf\u00e9.c" and runs[1][2][1:] == [f"--include={tmp_path}/inc/forced.h"]
    assert '-DV="\\"1 0\\""' in read(runs[1])[0]["command"] and read(runs[1])[0]["command"].endswith(f' -I"/a b" -I"{tmp_path}/inc" -c file')
    assert r'''-DPATHS="\"a\\\"\\073b\"" -DEND="'\\073'"''' in read(runs[1])[0]["command"]
    assert sorted(Path(path).name for path in without) == [os.fsdecode(b"bad\xff.c"), "c.c"]
    assert (tmp_path / "scratch/sources.txt").read_bytes().count(b"\n") == 2 and len(runs) == 3


def test_the_macros_of_a_compiler_that_is_not_here_come_from_another(tmp_path):
    env = dict(os.environ)
    for words in (("/gone/g++", "-mcpu=cortex-m4"), ("gcc", "-std=c++99999")):
        assert "__linux__" in native_tools._own_macros(words, "c++", env)


def test_a_file_that_cppcheck_only_says_it_left_is_named_too(tmp_path):
    said = f"Checking {tmp_path}/a b.c ...\nBailing out from checking {tmp_path}/a b.c since there was an internal error: bad macro\n"
    assert native_tools._gave_up([], said, tmp_path) == [{"file": "a b.c", "line": 0, "rule_id": "internalError"}]


def test_no_program_of_the_project_runs_to_learn_its_macros(tmp_path, monkeypatch):
    compiler = tmp_path / "cc"
    compiler.write_text(f"#!/bin/sh\ntouch {tmp_path}/ran\n")
    compiler.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    for name in ("cc", str(compiler)):
        native_tools._own_macros((name,), "c", dict(os.environ))
    assert not (tmp_path / "ran").exists()


def test_files_are_checked_side_by_side_and_reported_in_order(tmp_path, monkeypatch):
    """The first file ends last. The report must not depend on that."""
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=(0, 0))
    tool = tmp_path / "bin/clang-tidy"
    busy = tmp_path / "busy"
    busy.mkdir()
    tool.write_text(tool.read_text().replace("print(", f"""import pathlib
mine = pathlib.Path("{busy}") / name
mine.touch()
until = time.monotonic() + 10
while name == "f1.c" and len(os.listdir("{busy}")) < 4 and time.monotonic() < until:
    time.sleep(0.01)
print(""", 1))
    project = _project(tmp_path / "src", 6)
    texts = []
    for jobs in (3, 1):
        for left in busy.iterdir():
            left.unlink()
        if jobs == 1:
            for number in range(4):
                (busy / f"free{number}").touch()
        summary, _ = native_tools.run_source_analysis(project, None, tmp_path / f"raw{jobs}", io.StringIO(), jobs=jobs)
        assert (summary["clang_tidy"], summary["clang_tidy_files"], summary["jobs"]) == ("ran", 6, jobs)
        texts.append((tmp_path / f"raw{jobs}/clang-tidy.txt").read_text())
    assert texts[0] == texts[1]
    assert re.findall(r"^\[(\d)/6\]", texts[0], re.M) == list("123456")


@pytest.mark.parametrize("usable, free, asked, jobs", [
    (8, 64, "all", 8), (8, 64, "half", 4), (1, 64, "half", 1), (8, 3, "all", 3), (8, 0, "all", 1), (8, None, "all", 8),
    (8, 3, "12", 12),   # A number is what the user wants.
])
def test_the_jobs_follow_the_cores_and_the_memory(monkeypatch, usable, free, asked, jobs):
    monkeypatch.setattr(native_tools.cores, "usable_cpus", lambda: (usable, 16))
    monkeypatch.setattr(native_tools.cores, "memory", lambda: {} if free is None else {"free": (free << 30) + 5})
    assert native_tools.usable_jobs(asked) == jobs


@pytest.mark.parametrize("written, ids", [
    (None, []), ("", []), ('<?xml version="1.0"', []),
    ('<?xml version="1.0"?>\n<results version="2">\n<errors>\n', []),
    ('<?xml version="1.0"?>\n<results version="2">\n<errors>\n<error id="a"></error>\n<error id="b"><loc', ["cppcheck-a-1"]),
])
def test_a_report_that_cppcheck_did_not_finish_can_be_read(tmp_path, written, ids):
    report = tmp_path / "cppcheck.xml"
    if written is not None:
        report.write_text(written)
    native_tools._close_cppcheck_xml(report)
    assert [item["id"] for item in native_tools.parse_cppcheck_xml(report)] == ids


def test_a_failure_of_clang_tidy_counts_also_without_a_readable_compile_database(tmp_path, monkeypatch):
    _analysis_tools(tmp_path / "bin", monkeypatch, slow_at=(0, 0))
    (tmp_path / "bin/clang-tidy").write_text(
        f"#!{sys.executable}\nprint('Error while trying to load a compilation database:')\nraise SystemExit(1)\n")
    with pytest.raises(native_tools.AnalysisFailedError, match="clang-tidy failed with exit code 1"):
        native_tools.run_source_analysis(_project(tmp_path / "src", 2), None, tmp_path / "raw", io.StringIO(),
                                         require_compile_commands=False)


@pytest.mark.parametrize("tool", ["own group", "ignores the signal", "ninja"])
def test_a_stopped_step_leaves_nothing_running(tmp_path, tool):
    # What writes on is not the program that was started. Ninja starts it in a process group of its own.
    seen = tmp_path / "seen"
    loop = f"while :; do echo x >> {seen}; sleep 0.05; done"
    command = {"own group": ["bash", "-mc", f"({loop}) & wait"],
               "ignores the signal": ["bash", "-c", f"trap '' TERM; ({loop}) & sleep 0.1; exit 0 & wait"],
               "ninja": ["ninja", "-C", str(tmp_path)]}[tool]
    if tool == "ninja" and shutil.which("ninja") is None:
        pytest.skip("no ninja")
    (tmp_path / "loop.sh").write_text(loop)
    (tmp_path / "build.ninja").write_text("rule r\n  command = bash loop.sh\nbuild x: r\n")

    def stop(*_):
        raise native_tools.Stopped

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, 1)
    try:
        with pytest.raises(native_tools.Stopped):
            native_tools.run_step(command)
    finally:
        signal.signal(signal.SIGALRM, before)
    size = seen.stat().st_size
    time.sleep(0.3)
    assert size > 0 and seen.stat().st_size == size
    assert native_tools.run_step(["bash", "-c", "exit 7"]) == 7


@pytest.mark.parametrize("name, says, status", [
    ("mips.c", "error", "ran"), ("mips.c", "strict", "exit_1"), ("mips.c", "crash", "exit_-11"), ("own.c", "error", "exit_1"),
    ("mips.c", "quoted", "exit_1"), ("mips.c", "no database", "bad_compile_commands"), ("other/b.c", "error", "exit_1"),
    ("caf\udce9.c", "error", "ran"), ("own.c", "option", "exit_1"),
])
def test_only_code_that_the_build_leaves_out_may_be_unreadable_for_clang(tmp_path, monkeypatch, name, says, status):
    """Code for another system does not fail the job, but it is named. A file of a build, a rule of the project and a crash do."""
    (tmp_path / "other").mkdir()
    (tmp_path / "other/compile_commands.json").write_text('[{"directory": ".", "file": "b.c", "command": "cc -c b.c"}]')
    for file in {"own.c", "mips.c", "port.c", name}:
        (tmp_path / file).write_text("int a;\n")
    (tmp_path / "compile_commands.json").write_text(json.dumps([{"directory": ".", "file": "own.c", "command": "cc -c own.c"}]))
    texts = {"error": f"1 warning and 2 errors generated.\nError while processing {name}.\n{name}:1:2: warning: w [bugprone-a]\n"
                      f"{name}:3:4: fatal error: 'asm/sgidefs.h' file not found [clang-diagnostic-error]\nFound compiler error(s).\n",
             "strict": f"{name}:1:2: error: w [bugprone-a,-warnings-as-errors]\n1 warning treated as error\n", "crash": "Stack dump:\n",
             "option": "error: unknown argument: '-fgone' [clang-diagnostic-error]\nFound compiler error(s).\n"}
    texts["quoted"] = texts["strict"] + '    1 | Found compiler error(s).\n    2 | Error while trying to load a compilation database\n'
    texts["no database"] = "Error while trying to load a compilation database:\n" + texts["error"]

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            path = next(arg for arg in cmd if arg.startswith("--output-file=")).partition("=")[2]
            Path(path).write_text('<results version="2"><errors/></results>')
        elif Path(cmd[-1]) == tmp_path / name:
            kwargs["stdout"].write(texts[says])
            return subprocess.CompletedProcess(cmd, -11 if says == "crash" else 1)
        return subprocess.CompletedProcess(cmd, 0)

    _fake_tools(monkeypatch, fake_run)
    shown = name.replace("\udce9", "\\xe9")
    reason = {"crash": "exit code -11", "strict": "exit code 1", "quoted": "exit code 1", "option": "unknown argument: '-fgone'"}
    found = [{"file": shown, "reason": reason.get(says, "'asm/sgidefs.h' file not found")}]
    if status == "ran":
        summary, _ = native_tools.run_source_analysis(tmp_path, None, tmp_path / "raw", io.StringIO())
        assert (summary["clang_tidy_not_in_full"], summary["clang_tidy_failed"]) == (found, [])
        assert native_tools.not_in_full(summary) == (
            f"clang-tidy could not read 1 file outside compile_commands.json: {shown}")
    else:
        with pytest.raises(native_tools.AnalysisFailedError, match=rf"in 1 file: {name}$|cannot read .*compile_commands.json$") as caught:
            native_tools.run_source_analysis(tmp_path, None, tmp_path / "raw", io.StringIO())
        summary = caught.value.summary
        assert (summary["clang_tidy_failed"], summary["clang_tidy_not_in_full"]) == (found, [])
        assert native_tools.clang_tidy_failed(summary, str(caught.value)) == ("" if says != "no database" else f"clang-tidy failed in 1 file: {name}")
    assert (summary["clang_tidy"], summary["completeness"]) == (status, "partial")


def test_a_compile_database_that_clang_tidy_cannot_read_fails(tmp_path, monkeypatch):
    (tmp_path / "a.c").write_text("int a;\n")
    (tmp_path / "compile_commands.json").write_text("<<<<<<< HEAD\n[]\n")

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            path = next(arg for arg in cmd if arg.startswith("--output-file=")).partition("=")[2]
            Path(path).write_text('<results version="2"><errors/></results>')
        else:
            kwargs["stdout"].write("Error while trying to load a compilation database:\nRunning without flags.\n")
        return subprocess.CompletedProcess(cmd, 0)

    _fake_tools(monkeypatch, fake_run)
    with pytest.raises(ValueError, match="cannot read .*compile_commands.json"):
        native_tools.run_source_analysis(tmp_path, None, tmp_path / "raw", io.StringIO())
    summary = json.loads((tmp_path / "raw/analysis-summary.json").read_text())
    assert (summary["clang_tidy"], summary["completeness"]) == ("bad_compile_commands", "partial")
    native_tools.run_source_analysis(tmp_path, None, tmp_path / "raw", io.StringIO(), require_compile_commands=False)


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs a user who is not root")
def test_a_folder_that_cannot_be_read_is_never_left_out_unseen(tmp_path, monkeypatch):
    (tmp_path / "locked").mkdir(mode=0)
    try:
        with pytest.raises(PermissionError):
            native_tools._collect_source_files(tmp_path)
        (tmp_path / "locked").rename(tmp_path / "build")  # Not analyzed, so it does not matter.
        assert native_tools._collect_source_files(tmp_path) == []
        (tmp_path / "build").rename(tmp_path / "locked")
        (tmp_path / "x.c").write_text("int x;\n", encoding="utf-8")
        (tmp_path / "x.gcda").write_bytes(GCC8_GCDA)

        def fake_run(cmd, cwd, **kwargs):
            (Path(cwd) / "x.gcov").write_text(f"file:{tmp_path / 'x.c'}\nlcount:1,1,0\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0)

        monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
        monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
        log = io.StringIO()
        summary = native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", log)
        assert summary["folders_not_read"] == 1 and f"cannot read {tmp_path / 'locked'}" in log.getvalue()
        # A folder that can be listed and not entered is named too, also when it has only notes.
        (tmp_path / "locked").chmod(0o700)
        (tmp_path / "locked/a.gcno").write_bytes(b"oncgR58A")
        (tmp_path / "locked").chmod(0o444)
        summary = native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", log)
        assert (summary["folders_not_read"], summary["objects_never_run"]) == (1, 0)
        absolute = str(tmp_path / "locked/a.h")
        assert native_tools._find_covered_source(absolute, None, tmp_path / "a.gcda", tmp_path, 1) is None
    finally:
        (tmp_path / "locked").chmod(0o700)


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("gcc") or not shutil.which("gcov"),
                    reason="needs Linux, gcc and gcov")
def test_coverage_of_a_make_style_build(tmp_path, monkeypatch):
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "obj").mkdir()
    (project / "src/c.c").write_text("int f(int a) {\n  if (a > 2)\n    return 1;\n  return 0;\n}\n")
    (project / "main.c").write_text("int f(int);\nint main(void) { return f(1); }\n")
    (project / "gone.c").write_text("int g(void) { return 1; }\n")
    for command in ("gcc --coverage -c src/c.c -o obj/c.o", "gcc --coverage -c main.c -o obj/main.o",
                    "gcc --coverage -c gone.c -o obj/gone.o",
                    "gcc --coverage obj/c.o obj/main.o obj/gone.o -o obj/app", "obj/app", "rm gone.c"):
        subprocess.run(command.split(), cwd=project, check=True)
    gcov = (shutil.which("gcov"), "0")
    monkeypatch.setattr(native_tools, "_gcov_tools", dict)
    monkeypatch.setattr(native_tools, "_select_gcov", lambda gcda, tools: gcov)
    with (tmp_path / "log").open("w") as log:
        summary = native_tools.collect_gcov_coverage(project, project, tmp_path / "raw", log)
    assert (summary["lines_hit"], summary["lines_missed"], summary["sources_not_found"]) == (4, 1, 1)
    document = json.loads((tmp_path / "raw/coverage.json").read_text(encoding="utf-8"))
    assert {row["path"]: row["missed_lines"] for row in document["files"]} == {"main.c": [], "src/c.c": [3]}
    assert [Path(name).name for name in document["sources_not_found"]] == ["gone.c"]


def test_sources_are_analyzed_at_the_paths_in_the_compile_database(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(native_ci, "_check_rocky8", lambda report, raw: None)
    monkeypatch.setattr(native_ci.native_tools, "run_source_analysis", lambda source, *args, **kwargs: (
        seen.append(source), ({"completeness": "complete"}, []))[1])
    monkeypatch.setenv("JOB_ID", "analysis")
    report = {}
    native_ci.execute_analyze_source(native_ci.parse_args(["analyze-source"]), tmp_path, io.StringIO(), report, {}, None)
    assert seen == [native_ci.WORKSPACE] and report["status"] == "success"


def test_collect_gcov_coverage_missing_gcda_errors(tmp_path):
    log = io.StringIO()
    with pytest.raises(native_tools.CoverageMissingError, match="no .gcda"):
        native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", log)


def test_collect_gcov_coverage_aggregates_and_writes_reports(tmp_path, monkeypatch):
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "sum.c").write_text("int sum(int a, int b) {\n    return a + b;\n}\n", encoding="utf-8")
    build_root = source_root / "build"
    build_root.mkdir()
    (build_root / "sum.gcda").write_bytes(GCC8_GCDA)
    raw_dir = tmp_path / "raw"

    def fake_run(cmd, cwd, **kwargs):
        assert cmd[0] == "/usr/bin/gcov"
        (Path(cwd) / "sum.gcda.gcov").write_text(
            f"file:{source_root / 'sum.c'}\nlcount:1,2,0\nlcount:2,0,1\nlcount:3,2,0\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(build_root, source_root, raw_dir, io.StringIO())
    assert summary == {
        "gcov_versions": ["8.5.0"],
        "gcda_count": 1,
        "lines_hit": 2,
        "lines_missed": 1,
        "lines_total": 3,
        "line_rate": round(2 / 3, 4),
        "files": 1,
        "sources_not_found": 0,
        "folders_not_read": 0,
        "objects_never_run": 0,
    }
    cov_doc = json.loads((raw_dir / "coverage.json").read_text(encoding="utf-8"))
    assert cov_doc["files"][0]["path"] == "sum.c"
    assert cov_doc["files"][0]["hit_lines"] == [1, 3]
    assert cov_doc["files"][0]["missed_lines"] == [2]
    assert ElementTree.parse(raw_dir / "coverage.xml").getroot().get("lines-covered") == "2"
    lcov = (raw_dir / "coverage.info").read_text(encoding="utf-8")
    assert "SF:sum.c" in lcov and "DA:1,2" in lcov and "DA:2,0" in lcov and "LH:2" in lcov and "LF:3" in lcov


def test_cobertura_report_groups_files_by_folder(tmp_path):
    counts = {"main.c": {1: 1}, "lib/a/sum.c": {3: 0, 1: 2}, "lib/a/<odd> \x01&.c": {7: 0}}
    native_tools._write_cobertura(tmp_path / "coverage.xml", counts)
    root = ElementTree.parse(tmp_path / "coverage.xml").getroot()
    assert root.tag == "coverage" and root.get("line-rate") == "0.5000"
    assert (root.get("lines-covered"), root.get("lines-valid")) == ("2", "4")
    assert [source.text for source in root.iter("source")] == ["."]
    assert [(package.get("name"), package.get("line-rate")) for package in root.iter("package")] == [
        ("", "1.0000"), ("lib.a", "0.3333")]
    lines = {item.get("filename"): [(line.get("number"), line.get("hits")) for line in item.iter("line")]
             for item in root.iter("class")}
    assert lines == {"main.c": [("1", "1")], "lib/a/sum.c": [("1", "2"), ("3", "0")],
                     "lib/a/<odd> \ufffd&.c": [("7", "0")]}


def test_parse_cppcheck_xml_normalizes_findings(tmp_path):
    xml_file = tmp_path / "cppcheck.xml"
    src_root = tmp_path / "src"
    src_root.mkdir()
    src_file = src_root / "main.c"
    src_file.write_text("int main(){}\n", encoding="utf-8")
    xml_file.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<results version="2"><errors>'
        f'<error id="nullPointer" severity="error" msg="Possible null deref">'
        f'<location file="{src_file}" line="10" column="4"/></error>'
        f'<error id="unusedVariable" severity="style" msg="Unused variable x"/>'
        f'</errors></results>',
        encoding="utf-8",
    )
    findings = native_tools.parse_cppcheck_xml(xml_file, src_root)
    assert len(findings) == 2
    assert findings[0]["severity"] == "high"
    assert findings[0]["location"] == {"file": "main.c", "line_start": 10, "col_start": 4}
    assert findings[1]["severity"] == "info"
    _validate("tool-result", {"schema_version": "1.0.0", "tool": "native-ci", "findings": findings})


def test_run_source_analysis_incomplete_and_partial(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    src_root.mkdir()
    (src_root / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
    raw_dir = tmp_path / "raw"

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            out_arg = next(a for a in cmd if a.startswith("--output-file="))
            Path(out_arg.split("=", 1)[1]).write_text(
                '<?xml version="1.0"?><results version="2"><errors/></results>',
                encoding="utf-8",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="")

    _fake_tools(monkeypatch, fake_run)
    with pytest.raises(native_tools.AnalysisIncompleteError):
        native_tools.run_source_analysis(src_root, None, raw_dir, io.StringIO(), require_compile_commands=True)
    summary = json.loads((raw_dir / "analysis-summary.json").read_text(encoding="utf-8"))
    assert summary["completeness"] == "incomplete"

    summary, findings = native_tools.run_source_analysis(
        src_root, None, raw_dir, io.StringIO(), require_compile_commands=False,
    )
    assert summary["completeness"] == "partial"
    assert summary["clang_tidy"] == "skipped_missing_compile_commands"
    assert findings == []


def test_run_source_analysis_runs_clang_tidy_and_skips_build_dir(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    (src_root / "build").mkdir(parents=True)
    (src_root / "app.c").write_text("int main(void){return 0;}\n", encoding="utf-8")
    (src_root / "build/generated.c").write_text("int g(void){return 0;}\n", encoding="utf-8")
    (src_root / "build/compile_commands.json").write_text('[{"directory": "..", "file": "app.c", "command": "cc -DA=1 -c app.c"}]', encoding="utf-8")
    seen_tidy = []
    headers = Path("/opt/rh/gcc-toolset-16/root/usr/lib/gcc/x86_64-redhat-linux/16")

    def fake_run(cmd, **kwargs):
        if cmd[0] == "cppcheck":
            listed = json.loads(Path(next(a for a in cmd if a.startswith("--project=")).split("=", 1)[1]).read_text())
            assert [entry["file"] for entry in listed] == [str((src_root / "app.c").resolve())]
            assert '-DA="1"' in listed[0]["command"] and not any(a.startswith("--file-list=") for a in cmd)
            out_arg = next(a for a in cmd if a.startswith("--output-file="))
            Path(out_arg.split("=", 1)[1]).write_text(
                '<?xml version="1.0"?><results version="2"><errors/></results>',
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0)
        if cmd[0] == "clang-tidy":
            seen_tidy.extend(cmd)
            kwargs["stdout"].write("app.c:1:5: warning: sample [bugprone-foo]\napp.c:2:1: fatal error: missing.h\n")
            return subprocess.CompletedProcess(cmd, 0)
        return subprocess.CompletedProcess(cmd, 0)

    _fake_tools(monkeypatch, fake_run)
    summary, _ = native_tools.run_source_analysis(
        src_root, src_root / "build", tmp_path / "raw", io.StringIO(),
        exclude_dirs=(src_root / "build",),
    )
    assert not any("gcc-install-dir" in arg for arg in seen_tidy)
    seen_tidy.clear()
    summary, _ = native_tools.run_source_analysis(
        src_root, src_root / "build", tmp_path / "raw16", io.StringIO(),
        exclude_dirs=(src_root / "build",), gcc_install_dir=headers,
    )
    assert f"--extra-arg=--gcc-install-dir={headers}" in seen_tidy
    assert summary["completeness"] == "complete"
    assert summary["clang_tidy"] == "ran"
    assert summary["clang_tidy_diagnostics"] == 2
    assert summary["sources_scanned"] == 1
    assert summary["sources_truncated"] is False
    assert any(a.endswith("app.c") for a in seen_tidy)
    assert not any("generated.c" in a for a in seen_tidy)


def test_run_source_analysis_rejects_bad_checks_and_nonzero_exits(tmp_path, monkeypatch):
    src_root = tmp_path / "src"
    src_root.mkdir()
    (src_root / "a.c").write_text("int a(void){return 0;}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid --checks"):
        native_tools.run_source_analysis(src_root, None, tmp_path / "raw", io.StringIO(), checks="bad value!")

    _fake_tools(monkeypatch, lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2))
    with pytest.raises(ValueError, match="cppcheck failed"):
        native_tools.run_source_analysis(src_root, None, tmp_path / "raw2", io.StringIO(), require_compile_commands=False)


def test_collect_gcov_coverage_isolates_shared_headers_and_fails_on_error(tmp_path, monkeypatch):
    source_root = tmp_path / "src"
    source_root.mkdir()
    (source_root / "common.h").write_text("static inline int f(int x){return x?1:0;}\n", encoding="utf-8")
    build_root = source_root / "build"
    build_root.mkdir()
    (build_root / "a.gcda").write_bytes(GCC8_GCDA)
    (build_root / "b.gcda").write_bytes(GCC8_GCDA)
    monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
    cwds = []

    def fake_run(cmd, cwd, **kwargs):
        cwds.append(Path(cwd))
        hits = 1 if "a.gcda" in cmd[-1] else 0
        (Path(cwd) / "common.gcda.gcov").write_text(f"file:{source_root / 'common.h'}\nlcount:1,{hits},0\n",
                                                    encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(build_root, source_root, tmp_path / "raw", io.StringIO())
    assert len(set(cwds)) == 2
    assert summary["lines_hit"] == 1 and summary["lines_missed"] == 0

    monkeypatch.setattr(native_tools.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1))
    with pytest.raises(native_tools.CoverageMissingError, match="gcov failed"):
        native_tools.collect_gcov_coverage(build_root, source_root, tmp_path / "raw2", io.StringIO())


def test_gcov_follows_the_compiler_that_wrote_each_file(tmp_path, monkeypatch):
    (tmp_path / "old.gcda").write_bytes(GCC8_GCDA)
    (tmp_path / "new.gcda").write_bytes(GCC16_GCDA)
    (tmp_path / "new.gcno").write_bytes(b"oncg 26B")
    (tmp_path / "x.c").write_text("int x;\n", encoding="utf-8")
    used = {}

    def fake_run(cmd, cwd, **kwargs):
        used[Path(cmd[-1]).name] = cmd[0]
        (Path(cwd) / "x.gcov").write_text(f"file:{tmp_path / 'x.c'}\nlcount:1,1,0\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", io.StringIO())
    assert used == {"old.gcda": "/usr/bin/gcov", "new.gcda": "/toolset-16/gcov"}
    assert summary["gcov_versions"] == ["16.2.1", "8.5.0"]


@pytest.mark.parametrize("gcda,gcno,reason", [
    (b"adcg*11B", b"oncg*11B", "no matching gcov for a.gcda .*B11.*available gcov versions: 8.5.0, 16.2.1"),
    (GCC16_GCDA, b"oncgR58A", "different compiler versions"),
])
def test_unmatched_coverage_fails_before_gcov_runs(tmp_path, monkeypatch, gcda, gcno, reason):
    (tmp_path / "a.gcda").write_bytes(gcda)
    if gcno:
        (tmp_path / "a.gcno").write_bytes(gcno)
    monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
    monkeypatch.setattr(native_tools.subprocess, "run", lambda *a, **k: pytest.fail("gcov must not run"))
    with pytest.raises(native_tools.CoverageMissingError, match=reason):
        native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", io.StringIO())


def test_gcov_tools_are_indexed_by_their_reported_version(tmp_path, monkeypatch):
    system = tmp_path / "gcov"
    toolset = tmp_path / "rh/gcc-toolset-16/root/usr/bin/gcov"
    toolset.parent.mkdir(parents=True)
    for path, version in ((system, "8.5.0 20210514 (Red Hat 8.5.0-31)"), (toolset, "16.2.1 20260807 (Red Hat 16.2.1-1)")):
        path.write_text(f"#!/bin/sh\necho 'gcov (GCC) {version}'\n", encoding="utf-8")
        path.chmod(0o755)
    monkeypatch.setattr(native_tools, "SYSTEM_GCOV", system)
    monkeypatch.setattr(native_tools, "TOOLSETS_DIR", tmp_path / "rh")
    assert native_tools._gcov_tools() == {"A8": (str(system), "8.5.0"), "B6": (str(toolset), "16.2.1")}


def test_compiler_evidence_and_matching_headers(tmp_path, monkeypatch):
    assert native_tools.detect_compilers(tmp_path) == {}
    cmake = tmp_path / "CMakeFiles/3.26.5"
    cmake.mkdir(parents=True)
    toolset = "/usr/local"  # A wrapper: the version decides, not the path.
    install_dir = tmp_path / "rh/gcc-toolset-16/root/usr/lib/gcc/x86_64-redhat-linux/16"
    install_dir.mkdir(parents=True)
    monkeypatch.setattr(native_tools, "TOOLSETS_DIR", tmp_path / "rh")
    for language, path, version in (("C", "/usr/bin/cc", "8.5.0"), ("CXX", f"{toolset}/bin/g++", "16.2.1")):
        (cmake / f"CMake{language}Compiler.cmake").write_text(
            f'set(CMAKE_{language}_COMPILER "{path}")\nset(CMAKE_{language}_COMPILER_ARG1 "")\n'
            f'set(CMAKE_{language}_COMPILER_ID "GNU")\nset(CMAKE_{language}_COMPILER_VERSION "{version}")\n',
            encoding="utf-8",
        )
    found = native_tools.detect_compilers(tmp_path)
    assert found == {
        "C": {"path": "/usr/bin/cc", "id": "GNU", "version": "8.5.0"},
        "CXX": {"path": f"{toolset}/bin/g++", "id": "GNU", "version": "16.2.1"},
    }
    assert native_tools.toolset_install_dir(found) == install_dir
    # The default compiler keeps clang-tidy's own header choice.
    assert native_tools.toolset_install_dir({"C": found["C"]}) is None
    assert native_tools.toolset_install_dir({"CXX": {"id": "Clang", "version": "16.0.6"}}) is None
    assert native_tools.toolset_install_dir({}) is None


def test_object_compilers_come_from_the_objects(tmp_path, monkeypatch):
    assert native_tools.count_object_compilers(tmp_path) == {}
    for name in ("a.o", "b.o", "c.o"):
        (tmp_path / name).touch()
    dump = "\n".join([
        "File: a.o", "String dump of section '.comment':", "  [     1]  GCC: (GNU) 16.2.1 20260807 (Red Hat 16.2.1-1)",
        "File: b.o", "  [     1]  GCC: (GNU) 16.2.1 20260807 (Red Hat 16.2.1-1)",
        "File: c.o", "  [     0]  clang version 22.1.8 (RESF 22.1.8-2)",
    ])
    monkeypatch.setattr(native_tools.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, dump))
    assert native_tools.count_object_compilers(tmp_path) == {"Clang 22.1.8": 1, "GNU 16.2.1": 2}


def test_unmeasured_notes_do_not_fail_a_single_compiler_build(tmp_path, monkeypatch):
    for name, data in (("a.gcda", GCC8_GCDA), ("a.gcno", b"oncgR58A"), ("never-run.gcno", b"oncgR58A"),
                       ("cmake_pch.hxx.gcno", b""), ("garbage.gcno", b"x"), ("empty.gcda", b"")):
        (tmp_path / name).write_bytes(data)
    probe = tmp_path / "CMakeFiles/3.26.5/CompilerIdC"
    probe.mkdir(parents=True)
    (probe / "CMakeCCompilerId.gcno").write_bytes(b"oncg 26B")
    native_tools.require_one_compiler(tmp_path)
    (tmp_path / "x.c").write_text("int x;\n", encoding="utf-8")

    def fake_run(cmd, cwd, **kwargs):
        (Path(cwd) / "x.gcov").write_text(f"file:{tmp_path / 'x.c'}\nlcount:1,1,0\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(native_tools, "_gcov_tools", lambda: GCOV_TOOLS)
    monkeypatch.setattr(native_tools.subprocess, "run", fake_run)
    summary = native_tools.collect_gcov_coverage(tmp_path, tmp_path, tmp_path / "raw", io.StringIO())
    assert summary["gcov_versions"] == ["8.5.0"] and summary["gcda_count"] == 2
    assert summary["objects_never_run"] == 1
    assert json.loads((tmp_path / "raw/coverage.json").read_text())["objects_never_run"] == ["never-run.gcno"]
    # Measured or not, a second compiler version in the same build can lose counts.
    (tmp_path / "new.gcno").write_bytes(b"oncg 26B")
    (tmp_path / "new.gcda").write_bytes(GCC16_GCDA)
    with pytest.raises(native_tools.CoverageMissingError, match="mixes compiler versions .*a.gcno, new.gcno"):
        native_tools.require_one_compiler(tmp_path)


def test_package_fixture_deterministic_and_smoke(tmp_path):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cat > \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\" <<'SH'\n"
        "#!/usr/bin/env bash\n"
        "[ -z \"${ASAN_OPTIONS:-}${UBSAN_OPTIONS:-}\" ] || exit 9\n"
        "echo spt-unit-fixture:ok\n"
        "SH\n"
        "chmod 0755 \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\"\n",
        encoding="utf-8",
    )
    (unit / "harness.c").write_text("/* placeholder */\n", encoding="utf-8")

    raw_dir = tmp_path / "raw"
    norm_dir = tmp_path / "normalized"
    log_path = tmp_path / "fixture.log"
    with log_path.open("w", encoding="utf-8") as log_handle:
        result = native_tools.package_fixture(
            "unit-derived", "my_fixture", raw_dir, norm_dir, log_handle,
            smoke=True, templates_dir=templates,
        )
    assert result["status"] == "smoked"
    assert result["engine"] == "unit"
    manifest = json.loads((norm_dir / "harness-manifest.json").read_text(encoding="utf-8"))
    _validate("harness-manifest", manifest)
    assert manifest["binary_sha256"] == result["binary_sha256"]
    assert manifest["sanitizers"] == [] and result["sanitizers"] == []

    pkg = raw_dir / "harness-package.tar.gz"
    first_sha = hashlib.sha256(pkg.read_bytes()).hexdigest()
    with tarfile.open(pkg, "r:gz") as tar:
        names = tar.getnames()
        assert "harness-manifest.json" in names
        assert "build/my_fixture" in names
        for member in tar.getmembers():
            assert member.mtime == 0 and member.uid == 0 and member.gid == 0
        bin_info = tar.getmember("build/my_fixture")
        assert bin_info.mode == 0o755
        binary_bytes = tar.extractfile(bin_info).read()
        assert hashlib.sha256(binary_bytes).hexdigest() == result["binary_sha256"]

    raw_dir2 = tmp_path / "raw2"
    norm_dir2 = tmp_path / "normalized2"
    with (tmp_path / "fixture2.log").open("w", encoding="utf-8") as log_handle2:
        native_tools.package_fixture(
            "unit-derived", "my_fixture", raw_dir2, norm_dir2, log_handle2,
            smoke=True, templates_dir=templates,
        )
    assert hashlib.sha256((raw_dir2 / "harness-package.tar.gz").read_bytes()).hexdigest() == first_sha


def test_package_fixture_sanitized_template_records_sanitizers_and_skips_leak_check(tmp_path):
    templates = tmp_path / "templates"
    sanitized = templates / "unit-sanitized"
    sanitized.mkdir(parents=True)
    # The fake fixture fails its smoke unless LeakSanitizer is switched off, as on a host that forbids ptrace.
    (sanitized / "build.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "cat > \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\" <<'SH'\n"
        "#!/usr/bin/env bash\n"
        "case \"${ASAN_OPTIONS:-}\" in *detect_leaks=0*) ;; *) exit 9;; esac\n"
        "case \"${UBSAN_OPTIONS:-}\" in *halt_on_error=1*) echo spt-unit-sanitized:ok;; *) exit 8;; esac\n"
        "SH\n"
        "chmod 0755 \"${HARNESS_BUILD_DIR}/${HARNESS_NAME}\"\n",
        encoding="utf-8",
    )
    (sanitized / "harness.c").write_text("/* placeholder */\n", encoding="utf-8")
    with (tmp_path / "fixture.log").open("w", encoding="utf-8") as log_handle:
        result = native_tools.package_fixture(
            "unit-sanitized", "san_fixture", tmp_path / "raw", tmp_path / "norm", log_handle,
            smoke=True, templates_dir=templates,
        )
    assert result["status"] == "smoked" and result["engine"] == "unit"
    assert result["sanitizers"] == ["address", "undefined"]
    manifest = json.loads((tmp_path / "norm" / "harness-manifest.json").read_text(encoding="utf-8"))
    _validate("harness-manifest", manifest)
    assert manifest["sanitizers"] == ["address", "undefined"]
    with tarfile.open(tmp_path / "raw" / "harness-package.tar.gz", "r:gz") as tar:
        packed = json.loads(tar.extractfile("harness-manifest.json").read())
    assert packed == manifest


def test_unit_sanitized_template_ships_in_the_image():
    root = SCHEMAS.parent
    template = root / "images/native-rocky8/templates/unit-sanitized"
    build = (template / "build.sh").read_text(encoding="utf-8")
    assert "-fsanitize=address,undefined" in build and "sanitize-recover" not in build
    assert "-Werror" in build and (template / "harness.c").is_file()
    rocky8 = (root / "images/native-rocky8/Dockerfile").read_text(encoding="utf-8")
    assert "COPY images/native-rocky8/templates/ /opt/spt/harness-templates/" in rocky8
    assert native_tools.TEMPLATE_SANITIZERS.keys() <= native_tools.SUPPORTED_ROCKY8_TEMPLATES


# The digest of the multi-platform index, which Dependabot also writes. One for a single platform would look
# out of date to it for ever.
ROCKY_BASE = ("docker.io/library/rockylinux:8.10@sha256:"
              "bb506c7fb739275cb4af329f8ff21c558af43b4398bf1bb3d93ae417dac92732")
SITE_OPTIONS = ("set -- --setopt=reposdir=/run/site-repos '--setopt=*.gpgcheck=1' \\\n"
                "            --setopt=cachedir=/run/site-dnf/cache --setopt=logdir=/run/site-dnf/log;")


def _recipes():
    root = SCHEMAS.parent
    return {name: (root / name).read_text(encoding="utf-8")
            for name in ("images/native-rocky8/Dockerfile", "examples/native-project-image/Dockerfile")}


MOUNTS = ("--mount=type=bind,from=site-repos,target=/run/site-repos --mount=type=tmpfs,target=/run/site-dnf \\\n")
# Each recipe that installs Rocky packages, what it starts from, and the lists that it writes.
PACKAGE_RECIPES = {
    # own-name is a stage that stays out of the image, and so is afl.
    "images/tools-base/Dockerfile": (ROCKY_BASE, ["tools-base", "own-name"]),
    "images/tools-base/Dockerfile.compilers": ("${BASE_IMAGE}", ["compilers"]),
    "images/tools-base/Dockerfile.node": ("${BASE_IMAGE}", ["node"]),
    "images/native-rocky8/Dockerfile": ("${COMPILERS_IMAGE}", ["native", "afl"]),
    "images/qa-native/Dockerfile": ("${COMPILERS_IMAGE}", ["qa-native"]),
    "images/qa-protocol/Dockerfile": ("${BASE_IMAGE}", ["qa-protocol"]),
    "images/frontend-browser/Dockerfile": ("${TOOLCHAIN_IMAGE}", ["frontend-browser"]),
}


def test_commands_inside_the_rocky8_images_name_the_installed_python():
    root = SCHEMAS.parent
    text = {name: (root / name).read_text(encoding="utf-8") for name in (
        "images/native-rocky8/Dockerfile", "images/qa-native/Dockerfile",
        # These start Python only inside native-rocky8, or in an image built on it.
        "examples/native-project-image/Dockerfile", "examples/sample-multimodule-project/docker/new/Dockerfile",
        "tests/containers/qualify_native_build.py", "tests/containers/trace_bench.py", "docs/tasks/source-census.md",
        "docs/tasks/offline-image-maintenance.md", "docs/tasks/native-build.md")}
    # In the build guide, a command that starts a script of the checkout runs on the host.
    text["docs/tasks/native-build.md"] = re.sub(r"(?m)^python3\.\d+ tests/containers/", "", text["docs/tasks/native-build.md"])
    python = re.search(r'\nENTRYPOINT \["/usr/bin/(python3\.\d+)"', text["images/native-rocky8/Dockerfile"])[1]
    base = (root / "images/tools-base/Dockerfile").read_text(encoding="utf-8")
    assert f"\n        {python} \\\n" in base, f"the base of both images does not install {python}"
    for name, content in text.items():
        assert set(re.findall(r"python3\.\d+", content)) == {python}, name
    version = python.removeprefix("python")
    assert f"Python {version} in the image has no `pip` module" in text["docs/tasks/native-build.md"]
    assert f"must suit CPython {version} on Linux" in text["docs/tasks/offline-image-maintenance.md"]


def test_the_project_template_reads_only_the_site_repositories_when_given():
    recipe = _recipes()["examples/native-project-image/Dockerfile"]
    # A syntax line makes BuildKit fetch a frontend image, which an offline builder cannot.
    assert not any(line.replace(" ", "").lower().startswith("#syntax=") for line in recipe.splitlines())
    assert "\nFROM scratch AS site-repos\n" in recipe
    run, = [run for run in _runs(recipe) if "dnf " in run]
    assert run.startswith("--mount=type=bind,from=site-repos,target=/run/site-repos \\\n"
                          "    --mount=type=tmpfs,target=/run/site-dnf \\\n"
                          "    set -- --enablerepo=powertools \\\n"
                          "    && found=$(ls -A /run/site-repos) \\\n"
                          '    && if [ -n "$found" ]; then \\\n')
    assert SITE_OPTIONS in run and "ls /run/site-repos/*.repo > /dev/null" in run
    # Every dnf call but the cleanup takes the options chosen above.
    calls = re.findall(r"\bdnf (\S+ \S+)", run)
    assert calls and all(call == "clean all" or call.split()[1] == '"$@"' for call in calls), calls


def test_every_image_starts_from_the_one_base_and_installs_packages_one_way():
    root = SCHEMAS.parent
    found = {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8").replace("\r\n", "\n")
             for path in (root / "images").glob("*/Dockerfile*")}
    public = re.compile(r"^(?:FROM |COPY --from=|ARG \w+=)docker\.io/", re.M)
    assert {name for name, text in found.items() if public.search(text)} == {"images/tools-base/Dockerfile"}
    assert {name for name, text in found.items() if re.search(r"^[^#]*\b(dnf|spt-packages) ", text, re.M)} == set(PACKAGE_RECIPES)
    for name, (base, lists) in PACKAGE_RECIPES.items():
        recipe = found[name]
        assert not any(line.replace(" ", "").lower().startswith("#syntax=") for line in recipe.splitlines()), name
        froms = [line.split()[1] for line in recipe.splitlines() if line.startswith("FROM ")]
        stages = re.findall(r"^FROM \S+ AS (\S+)$", recipe, re.M)
        assert froms[0] == "scratch" and set(froms) - {"scratch", *stages} == {base}, name
        assert "\nFROM scratch AS site-repos\n" in recipe, name
        runs = [run for run in _runs(recipe) if "spt-packages install " in run]
        assert [re.search(r"spt-packages install (\S+) ", run)[1] for run in runs] == lists, name
        assert all(run.startswith(MOUNTS) for run in runs), name
        # The only other use of dnf takes no repository.
        assert set(re.findall(r"^    && dnf (.*?) \\$", recipe, re.M)) <= {
            "-y --disablerepo='*' remove llvm-devel", "clean all"}, name
    # What nobody can take away again from an image that starts from it.
    assert "\nVOLUME" not in "".join(text for name, text in found.items() if name.startswith("images/tools-base/"))
    # The upgraded system is one layer.
    assert "\nFROM scratch\nCOPY --from=updated / /\n" in found["images/tools-base/Dockerfile"]


def _runs(recipe):
    """The text of each RUN instruction, up to its last continued line."""
    runs = []
    for part in recipe.split("\nRUN ")[1:]:
        lines = part.splitlines()
        end = next(index for index, line in enumerate(lines) if not line.endswith("\\"))
        runs.append("\n".join(lines[:end + 1]))
    return runs


def _choice(run):
    """The shell lines of a RUN that choose the options, followed by a line that prints them."""
    start = run.index("set -- --enablerepo=powertools") if "set -- --enablerepo" in run else run.index("found=")
    body = run[start:].split("\n    && dnf ")[0].split("\n    && python3.12 ")[0].removesuffix(" \\")
    return body.replace("\\\n", "") + ' && printf "%s\\n" "$@"'


def _run_choice(script, mount, folder):
    return subprocess.run(["bash", "-c", script.replace(mount, str(folder))], capture_output=True, text=True)


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("ls") is None, reason="needs bash and ls")
def test_the_project_template_stops_when_a_mount_cannot_be_listed(tmp_path):
    runs = _runs(_recipes()["examples/native-project-image/Dockerfile"])
    choices = [(_choice(run), "/run/site-repos") for run in runs if "from=site-repos" in run]
    choices += [(_choice(run), "/run/wheels") for run in runs if "from=wheels" in run]
    assert len(choices) == 2
    empty, given = tmp_path / "empty", tmp_path / "given"
    empty.mkdir()
    given.mkdir()
    (given / "site.repo").write_text("[site]\n")
    for script, mount in choices:
        # A listing that fails must not fall back to the public mirrors or PyPI.
        failed = _run_choice(script, mount, tmp_path / "missing")
        assert failed.returncode != 0 and not failed.stdout and failed.stderr.startswith("ls: "), failed.stderr
        default = _run_choice(script, mount, empty)
        assert default.returncode == 0, default.stderr
        assert default.stdout == ("--enablerepo=powertools\n" if "site-repos" in mount else "\n"), default.stdout
        chosen = _run_choice(script, mount, given)
        assert chosen.returncode == 0, chosen.stderr
        assert (f"--setopt=reposdir={given}\n" if "site-repos" in mount else "--no-index\n") in chosen.stdout


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("ls") is None, reason="needs bash and ls")
def test_recipes_take_the_aflpp_source_from_a_local_archive(tmp_path):
    root = SCHEMAS.parent
    recipes = [(root / name).read_text(encoding="utf-8")
               for name in ("images/native-rocky8/Dockerfile", "images/qa-native/Dockerfile")]
    # A fuzz build and the fuzzer that runs it must come from the same AFL++.
    pins = [set(re.findall(r"^ARG (AFLPP_(?:COMMIT|SHA256)=\S+)$", recipe, re.M)) for recipe in recipes]
    assert len(pins[0]) == 2 and pins[0] == pins[1]
    given = tmp_path / "given"
    given.mkdir()
    (given / "aflpp.tar.gz").write_text("archive\n")
    for recipe in recipes:
        assert "\nFROM scratch AS aflpp-source\n" in recipe
        run, = [run for run in _runs(recipe) if "from=aflpp-source" in run]
        script = run[run.index("found=$(ls -A /run/aflpp-source)"):]
        script, rest = script.replace("\\\n", "").split("; fi", 1)[0] + "; fi", script
        script = re.sub(r" +", " ", script).replace("/tmp/aflpp.tar.gz", str(tmp_path / "copied"))
        script = re.sub(r"else .*; fi", "else echo download; fi", script)
        assert "sha256sum --check" in rest
        # A listing that fails must not fall back to the download.
        failed = _run_choice(script, "/run/aflpp-source", tmp_path / "missing")
        assert failed.returncode != 0 and not failed.stdout, failed.stdout
        (tmp_path / "empty").mkdir(exist_ok=True)
        assert _run_choice(script, "/run/aflpp-source", tmp_path / "empty").stdout == "download\n"
        (tmp_path / "copied").unlink(missing_ok=True)
        local = _run_choice(script, "/run/aflpp-source", given)
        assert local.returncode == 0 and not local.stdout and (tmp_path / "copied").is_file(), local.stderr


def test_the_compilers_image_is_a_build_argument_and_recorded():
    recipe = _recipes()["images/native-rocky8/Dockerfile"]
    assert "\nARG COMPILERS_IMAGE=registry.internal/security-platform/spt-compilers:latest\n" in recipe
    assert [line.split()[1] for line in recipe.splitlines() if line.startswith("FROM ")] == [
        "scratch", "scratch", "${COMPILERS_IMAGE}", "${COMPILERS_IMAGE}", "native", "native", "native"]
    # AFL++'s wrappers are built in a stage of their own, so what only their build needs stays out of the image.
    assert "\nFROM native AS afl\n" in recipe and "gcc-plugin-devel" not in recipe.split("\nFROM native AS afl\n")[0]
    assert "printf '%s\\n' \"$COMPILERS_IMAGE\" > /opt/spt/native-base.txt" in recipe


def test_project_template_takes_local_wheels_with_hashes():
    recipe = _recipes()["examples/native-project-image/Dockerfile"]
    assert "\nFROM scratch AS wheels\n" in recipe
    assert "RUN --mount=type=bind,from=wheels,target=/run/wheels \\\n" in recipe
    assert "set -- --no-index --find-links /run/wheels" in recipe
    assert "--require-hashes --only-binary=:all: -r /src/tools.txt" in recipe


REPOLIST = """Loaded plugins: builddep
Repo-id            : site
Repo-name          : Site BaseOS
Repo-baseurl       : https://user:pass@mirror.example.internal/rocky/BaseOS/os/?token=t, https://other/
Repo-id            : appstream
Repo-mirrors       : https://mirrors.rockylinux.org/mirrorlist?arch=x86_64&repo=AppStream-8
Repo-baseurl       : http://mirror.example.org/rocky/8.10/AppStream/x86_64/os/ (33 more)
Repo-id            : local
Repo-baseurl       : file:///run/site-repos/packages
Repo-id            : dated
Repo-baseurl       : file:///srv/repo@2026/os/
Repo-id            : at
Repo-baseurl       : https://user:p@ss@mirror.example.internal/a@b/#part
"""


@pytest.fixture
def packages(tmp_path):
    """spt-packages with its two folders in a temporary one, and stand-ins for dnf and rpm that write down their calls."""
    site, made, tools = tmp_path / "site", tmp_path / "made", tmp_path / "bin"
    tools.mkdir()
    script = (SCHEMAS.parent / "common/spt-packages.sh").read_text(encoding="utf-8")
    script = script.replace("/run/site-repos", str(site)).replace("/opt/spt", str(made))
    (tmp_path / "repolist").write_text(REPOLIST)
    (tools / "rpm").write_text("#!/bin/sh\nprintf 'zlib-1\\nbash-4\\n'\n")
    (tools / "dnf").write_text(f"#!/bin/sh\nprintf '%s ' \"$@\" >> {tmp_path}/calls\necho >> {tmp_path}/calls\n"
                               f"case \"$*\" in *\"$BROKEN\"*) exit 1;; *repolist*) cat {tmp_path}/repolist;; esac\n")
    for path in tools.iterdir():
        path.chmod(0o755)

    def run(*arguments, broken="nothing"):
        (tmp_path / "calls").write_text("")
        done = subprocess.run(["bash", "-c", script, "spt-packages", *arguments], capture_output=True, text=True,
                              env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "BROKEN": broken})
        return done, [line.split() for line in (tmp_path / "calls").read_text().splitlines()]

    run.site, run.made, run.tools = site, made, tools
    return run


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("awk") is None, reason="needs bash and awk")
def test_packages_are_upgraded_first_and_listed_without_credentials(packages):
    done, calls = packages("install", "native", "--module", "nodejs:22", "--enablerepo=powertools", "gcc", "make")
    assert done.returncode == 0, done.stderr
    weak = "--setopt=install_weak_deps=False"
    options = ["--setopt=minrate=20k", "--setopt=timeout=15", "--enablerepo=powertools"]
    assert calls == [["-y", *options, weak, "upgrade"], ["-y", *options, "module", "enable", "nodejs:22"],
                     ["-y", *options, weak, "install", "gcc", "make"], ["-q", *options, "repolist", "--enabled", "-v"],
                     ["clean", "all"]]
    assert (packages.made / "native-rpms.txt").read_text() == "bash-4\nzlib-1\n"
    assert (packages.made / "native-repos.txt").read_text().splitlines() == [
        "appstream https://mirrors.rockylinux.org/mirrorlist",
        "at https://mirror.example.internal/a@b/",
        "dated file:///srv/repo@2026/os/",
        "local file:///run/site-repos/packages",
        "site https://mirror.example.internal/rocky/BaseOS/os/",
    ]
    assert {path.stat().st_mode & 0o777 for path in packages.made.iterdir()} == {0o644}
    (packages.made / "native-rpms.txt").unlink()
    done, calls = packages("list", "native")
    assert done.returncode == 0 and calls == [] and (packages.made / "native-rpms.txt").is_file()


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("awk") is None, reason="needs bash and awk")
def test_packages_come_only_from_the_site_when_it_gives_repositories(packages):
    packages.site.mkdir()
    done, calls = packages("install", "one", "--enablerepo=powertools", "gcc")
    assert done.returncode == 0 and "--enablerepo=powertools" in calls[0]
    # A file that is not a repository, such as a certificate alone, must not mean the public mirrors.
    (packages.site / "site-ca.pem").write_text("")
    done, calls = packages("install", "one", "gcc")
    assert done.returncode != 0 and calls == []
    (packages.site / "site.repo").write_text("[site]\n")
    done, calls = packages("install", "one", "--module", "nodejs:22", "--enablerepo=powertools", "gcc")
    assert done.returncode == 0 and len(calls) == 5
    for call in calls[:-1]:
        assert {f"--setopt=reposdir={packages.site}", "--setopt=*.gpgcheck=1", "--setopt=cachedir=/run/site-dnf/cache",
                "--setopt=logdir=/run/site-dnf/log"} <= set(call), call
        assert not {"--enablerepo=powertools", "--setopt=minrate=20k", "--setopt=timeout=15"} & set(call), call
    # Neither may a folder that cannot be listed.
    (packages.tools / "ls").write_text("#!/bin/sh\nexit 2\n")
    (packages.tools / "ls").chmod(0o755)
    done, calls = packages("install", "one", "gcc")
    assert done.returncode != 0 and calls == []


@pytest.mark.skipif(shutil.which("bash") is None or shutil.which("awk") is None, reason="needs bash and awk")
@pytest.mark.parametrize("broken", ["upgrade", "module enable", " install", "repolist", "clean all"])
def test_a_failed_step_of_the_packages_stops_the_build(packages, broken):
    done, calls = packages("install", "one", "--module", "nodejs:22", "gcc", broken=broken)
    assert done.returncode != 0 and broken.strip() in " ".join(calls[-1])
    assert not (packages.made / "one-rpms.txt").exists()


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("words", [[], ["install"], ["install", "../x", "gcc"], ["install", "one"], ["list", "one", "gcc"],
                                   ["remove", "one", "gcc"], ["install", "one", "--nogpgcheck", "gcc"]])
def test_packages_refuses_what_it_does_not_know(packages, words):
    done, calls = packages(*words)
    assert done.returncode == 2 and "Usage" in done.stderr and calls == []


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
def test_make_passes_the_site_repositories_to_the_rocky_base():
    def plan(*args):
        return subprocess.run(["make", "-n", "tools-base", *args], cwd=SCHEMAS.parent, capture_output=True, text=True,
                              check=True).stdout
    assert "site-repos=" not in plan()
    assert plan("SITE_REPOS=/srv/site repos").count('--build-context site-repos="/srv/site repos"') == 1


def test_native_qualification_rebuilds_offline_and_keeps_the_public_update_check():
    workflow = (SCHEMAS.parent / ".github/workflows/native-qualification.yml").read_text(encoding="utf-8")
    assert "python\" tests/containers/qualify_native_build.py --engine docker --offline-rebuild" in workflow
    assert "--enablerepo=powertools --quiet check-update" in workflow


@pytest.mark.parametrize("bad_name", ["file.txt", "smoke.log", "../evil"])
def test_package_fixture_rejects_reserved_or_bad_names(tmp_path, bad_name):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    with pytest.raises(ValueError):
        native_tools.package_fixture(
            "unit-derived", bad_name, tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


def test_package_fixture_rejects_unsupported_template(tmp_path):
    templates = tmp_path / "templates"
    afl = templates / "afl-c"
    afl.mkdir(parents=True)
    (afl / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported template"):
        native_tools.package_fixture(
            "afl-c", "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


@pytest.mark.parametrize("bad_template", ["../escape", "sub/dir", ".hidden", "missing"])
def test_package_fixture_rejects_bad_templates(tmp_path, bad_template):
    templates = tmp_path / "templates"
    templates.mkdir()
    with pytest.raises(ValueError):
        native_tools.package_fixture(
            bad_template, "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), templates_dir=templates,
        )


def test_package_fixture_rejects_symlink_workspace_source(tmp_path):
    templates = tmp_path / "templates"
    unit = templates / "unit-derived"
    unit.mkdir(parents=True)
    (unit / "build.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    outside = tmp_path / "secret.c"
    outside.write_text("int main(){}\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "harness.c").symlink_to(outside)
    with pytest.raises(ValueError, match="regular"):
        native_tools.package_fixture(
            "unit-derived", "ok_name", tmp_path / "raw", tmp_path / "norm",
            io.StringIO(), from_workspace=True, workspace=ws, templates_dir=templates,
        )


def test_native_ci_parse_args_subcommands_and_legacy(monkeypatch):
    monkeypatch.setenv("JOB_ID", "p6-test")
    legacy = native_ci.parse_args(["debug", "--expect-tests", "2"])
    assert legacy.mode == "preset" and legacy.preset == "debug"
    assert legacy.with_coverage is False and legacy.with_analysis is False

    cov = native_ci.parse_args(["coverage", "--with-coverage", "--with-analysis"])
    assert cov.mode == "preset" and cov.with_coverage is True and cov.with_analysis is True

    ana = native_ci.parse_args(["analyze-source", "--allow-missing-compile-commands"])
    assert ana.mode == "analyze-source" and ana.allow_missing_compile_commands is True

    col = native_ci.parse_args(["collect-coverage", "--coverage-root", "build/cov"])
    assert col.mode == "collect-coverage" and col.coverage_root == Path("build/cov")

    fix = native_ci.parse_args(["package-fixture", "--template", "unit-derived", "--name", "f1", "--smoke"])
    assert fix.mode == "package-fixture" and fix.template == "unit-derived" and fix.smoke is True
