"""The source census counts field-write forms in a synthetic C tree and prints counts only."""

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import types

import pytest

from scripts import source_census as census


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/source_census.py"
HAS_GCC = shutil.which("gcc") is not None
needs_gcc = pytest.mark.skipif(not HAS_GCC, reason="needs gcc for -E")

HEADER = """\
#ifndef QZ_COUNTERS_H
#define QZ_COUNTERS_H
struct qz_rx { unsigned frames; unsigned dropped; };
struct qz_stats { struct qz_rx rx; unsigned errors; unsigned bursts[4]; };
struct qz_pool { unsigned used; };
typedef struct { unsigned opens; unsigned closes; } qz_session_t;
extern struct qz_stats qz_link;
#define QZ_INC(field) (qz_link.field++)
#define QZ_ZERO(rx) ((rx)->frames = 0)
#ifdef QZ_TRACE
#define QZ_TRACE_INC(f) QZ_INC(f)
extern unsigned qz_trace_hits;
#else
#define QZ_TRACE_INC(f)
#endif
static inline void qz_note(void) { qz_link.errors += 1; }
#endif
"""

LINK = """\
#include <stddef.h>
#include <stdio.h>
#include "qz_counters.h"

struct qz_stats qz_link;
static struct qz_pool qz_pools[3];
qz_session_t qz_session;
struct qz_stats *qz_current = &qz_link;

static void qz_bump(unsigned *c) { (*c)++; }
static void qz_set(unsigned *out) { *out = 7; }
static void qz_len(unsigned *n) { *n = 0; }

void qz_rx_frame(struct qz_stats *st, int bad)
{
    qz_link.rx.frames++;
    QZ_INC(errors);
    qz_link.bursts[bad] += 2;
    st->rx.dropped++;
    if (bad) ++st->errors;
    qz_bump(&qz_link.rx.dropped);
    qz_set(&qz_link.errors);
    QZ_TRACE_INC(errors);
    qz_note();
}

void qz_pool_take(int i)
{
    struct qz_pool *p = &qz_pools[i];
    p->used++;
    qz_pools[i].used--;
    qz_current->errors = 0;
    qz_session.opens++;
    QZ_ZERO(&qz_link.rx);
}

void qz_shadow(void)
{
    struct qz_stats qz_link;
    qz_link.errors = 1;
#if QZ_SHADOW_TWICE
    qz_link.errors = 2;
#endif
    (void)qz_link;
}

struct qz_heap { int refs; };
void qz_heap_ref(struct qz_heap *h) { h->refs++; }

void qz_dump(void)
{
    printf("frames=%u\\n", qz_link.rx.frames);
    printf("%s %u\\n", "errors", qz_link.errors);
    printf("{\\"bursts\\":%u}\\n", qz_link.bursts[0]);
    printf("\\"opens\\": %u,\\n", qz_session.opens);
}

struct qz_label { const char *name; size_t offset; };
static const struct qz_label qz_labels[] = {
    { "dropped", offsetof(struct qz_rx, dropped) },
};
"""

OTHER = """\
#include "qz_counters.h"
void qz_other(void) { qz_note(); qz_link.rx.dropped = 0; }
"""

LIB = """\
#include "qz_counters.h"
void qz_lib_tick(void) { qz_link.rx.frames += 1; }
"""

BROKEN = '#include "qz_missing.h"\nint qz_broken;\n'

SECRET_WORDS = ("qz", "vendor", "fixture-tree")
NO_FAILURES = {name: 0 for name in (
    "missing_header", "error_directive", "unknown_option", "compiler_not_found", "directory_missing",
    "source_missing", "response_file", "empty_output", "timeout", "other")}


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def make_tree(base, database=True):
    root = base / "fixture-tree"
    write(root / "include/qz_counters.h", HEADER)
    write(root / "src/link.c", LINK)
    write(root / "src/other.c", OTHER)
    write(root / "src/broken.c", BROKEN)
    write(root / "src/extra.cpp", "int qz_extra;\n")
    write(root / "vendor/qzlib/qz_lib.c", LIB)
    write(root / ".gitmodules", '[submodule "qzlib"]\n\tpath = vendor/qzlib\n\turl = ../qzlib\n')
    (root / "build").mkdir()
    if database:
        build = str(root / "build")
        rows = [
            {"directory": build, "file": "../src/link.c",
             "arguments": ["gcc", "-I../include", "-O2", "-MD", "-MF", "link.d", "-o", "link.o",
                           "-c", "../src/link.c"]},
            {"directory": build, "file": "../src/other.c",
             "command": "/usr/bin/ccache gcc -I../include -MMD -Wp,-MD,other.dep -c ../src/other.c -oother.o"},
            {"directory": build, "file": "../src/other.c",
             "command": "gcc -I../include -c ../src/other.c -o other2.o"},
            {"directory": build, "file": "../src/broken.c",
             "command": "gcc -I../include -c ../src/broken.c -o broken.o"},
            {"directory": build, "file": "../src/extra.cpp",
             "command": "g++ -c ../src/extra.cpp -o extra.o"},
            {"directory": build, "file": "../vendor/qzlib/qz_lib.c",
             "arguments": ["gcc", "-I../include", "-c", "../vendor/qzlib/qz_lib.c", "-o", "lib.o"]},
        ]
        write(root / "compile_commands.json", json.dumps(rows, indent=1))
    return root


def snapshot(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def run_cli(*args, cwd=None):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *args], cwd=cwd, capture_output=True,
                          text=True, timeout=120, check=False)


@needs_gcc
def test_counts_match_the_hand_written_key(tmp_path):
    root = make_tree(tmp_path)
    before = snapshot(root)
    result = run_cli("--root", str(root), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    # Read-only: dependency, object and save-temps flags were dropped, so nothing was written.
    assert snapshot(root) == before

    assert report["compile_database"] == {
        "loaded": True, "problem": None, "entries": 6, "invalid_entries": 0, "units": 5, "units_in_scope": 4,
        "duplicate_entries": 1, "missing_sources": 0, "outside_root": 0, "excluded": 0,
        "cpp_units_skipped": 1, "other_language_skipped": 0, "with_arguments": 2, "with_command": 4,
    }

    pre = report["preprocess"]
    assert (pre["attempted"], pre["ok"], pre["failed"], pre["analysis_failed"]) == (4, 3, 1, 0)
    assert pre["failure_classes"] == {**NO_FAILURES, "missing_header": 1}
    assert isinstance(pre["compiler_version"], list) and pre["compiler_version"][0] > 0
    assert pre["output_megabytes"] >= 0

    structs = report["structs"]
    assert structs == {
        "struct_types": 6, "union_types": 0, "anonymous_types": 1,
        "file_scope_struct_globals": 4, "of_which_static": 2, "of_which_arrays": 2, "of_which_unions": 0,
        "file_scope_struct_pointer_globals": 1, "types_with_file_scope_instance": 5,
    }

    writes = report["field_writes"]
    assert writes["total"] == 15
    # The header's inline function is included by three units and counted once.
    # `(&qz_link.rx)->frames = 0` from a macro is a direct write, not a pointer hop.
    assert writes["direct"] == {"sites": 9, "via_macro": 2, "indexed": 2}
    assert writes["pointer"] == {
        "sites": 5, "via_macro": 0, "from_parameter": 3, "from_local": 1, "from_global": 1,
        "from_member": 0, "from_call": 0, "from_cast": 0, "from_unknown": 0, "type_unknown": 0,
    }
    assert writes["local_struct"] == {"sites": 1, "via_macro": 0}
    assert writes["unresolved"] == {"sites": 0, "via_macro": 0}
    assert writes["by_operation"] == {"assign": 4, "compound": 3, "increment": 7, "decrement": 1}
    assert sum(writes["by_operation"].values()) == writes["total"]
    assert writes["field_address_passed"] == 2
    # `(*c)++`, `*out = 7` and `*n = 0`: not in `total`. Only qz_bump and qz_set are
    # named in an `f(&global.field)` call; qz_len stores an output parameter.
    assert writes["scalar_pointer_param_writes"] == {
        "sites": 3, "via_macro": 0, "read_modify_write": 1, "in_field_address_callee": 2}

    assert report["pointer_struct_types"] == {
        "types": 3, "one_instance": 1, "several_instances": 1, "no_instance": 1,
        "sites_one_instance": 3, "sites_several_instances": 1, "sites_no_instance": 1, "type_unknown": 0,
    }
    # frames= (format), "errors" (equals), {"bursts": and "opens": (JSON), "dropped" (offsetof).
    assert report["labels"] == {"string_equals_field_read": 1, "format_label_field_read": 1,
                                "json_label_field_read": 2, "string_with_offsetof": 1, "fields_labelled": 5}

    # Five files: four units and the header. `#ifdef QZ_TRACE` in the header and
    # `#if QZ_SHADOW_TWICE` inside a function body; one code line inside each.
    lines = sum(len(text.split("\n")) for text in (HEADER, LINK, OTHER, LIB, BROKEN))
    assert report["conditionals"] == {
        "files": 5, "lines": lines, "directives": 2, "per_kloc": round(2000 / lines, 2),
        "files_with_conditionals": 2, "include_guards": 1, "inside_braces": 1, "max_depth": 1,
        "lines_inside_share": round(2 / lines, 4), "unreadable_files": 0,
    }
    lib_lines = len(LIB.split("\n"))
    assert report["submodules"] == {"declared": 1, "units": 1, "unit_share": 0.25, "files": 1,
                                    "lines": lib_lines, "line_share": round(lib_lines / lines, 4)}
    assert report["raw_parse"]["status"] in ("ok", "skipped")
    assert report["census_version"] == 1
    assert report["status"] == "partial"
    assert report["self_check"] == "passed"
    assert set(report["wall_seconds"]) == {"total", "compiler_summed", "analysis", "raw_parse"}


@needs_gcc
def test_output_holds_no_project_words(tmp_path):
    root = make_tree(tmp_path)
    result = run_cli("--root", str(root))
    assert result.returncode == 0, result.stderr
    for stream in (result.stdout, result.stderr):
        lowered = stream.lower()
        for word in SECRET_WORDS + (str(tmp_path),):
            assert word.lower() not in lowered
    census.check_counts_only(json.loads(result.stdout))


@needs_gcc
def test_component_filter_and_compiler_prefix(tmp_path):
    root = make_tree(tmp_path)
    config = tmp_path / "census.json"
    config.write_text(json.dumps({"component": ["vendor"], "compiler": "env QZ_DIR={directory} gcc"}))
    result = run_cli("--root", str(root), "--config", str(config), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["compile_database"]["units_in_scope"] == 1
    assert report["preprocess"]["ok"] == 1
    assert report["field_writes"]["direct"]["sites"] == 2
    assert report["submodules"]["unit_share"] == 1.0
    assert report["status"] == "ok"


@needs_gcc
def test_missing_compiler_is_a_failure_class(tmp_path):
    root = make_tree(tmp_path)
    result = run_cli("--root", str(root), "--compiler", str(tmp_path / "no-such-cc"), "--quiet")
    assert result.returncode == 0, result.stderr
    pre = json.loads(result.stdout)["preprocess"]
    assert pre["failure_classes"]["compiler_not_found"] == 4
    assert pre["ok"] == 0 and pre["compiler_version"] is None


def test_without_a_database_raw_counts_still_come_back(tmp_path):
    root = make_tree(tmp_path, database=False)
    result = run_cli("--root", str(root), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["compile_database"]["loaded"] is False
    assert report["compile_database"]["problem"] == "not_found"
    assert report["preprocess"]["attempted"] == 0
    assert report["conditionals"]["files"] == 5
    assert report["status"] == "partial"


def test_an_unwritable_output_prints_only_a_code(tmp_path):
    root = make_tree(tmp_path, database=False)
    result = run_cli("--root", str(root), "--quiet", "--output", str(tmp_path / "missing-dir" / "out.json"))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.strip() == "census: output_unwritable"


def test_bad_configuration_fails_with_a_code_only(tmp_path):
    root = make_tree(tmp_path, database=False)
    config = tmp_path / "census.json"
    config.write_text(json.dumps({"component": "src"}))
    result = run_cli("--root", str(root), "--config", str(config))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.strip() == "census: bad_config"


def test_a_planted_leak_prints_nothing(tmp_path, monkeypatch, capsys):
    def leaky(options, log):
        return {"census_version": 1, "status": "ok", "units": "qz_link"}

    monkeypatch.setattr(census, "census", leaky)
    assert census.main(["--root", str(tmp_path), "--quiet"]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert out.err.strip() == "census: self_check_failed"


def test_an_unknown_key_or_value_fails_closed():
    good = {"census_version": 1, "status": "ok", "structs": {"struct_types": 2}}
    census.check_counts_only(good)
    for bad in ({"qz_field": 1}, {"status": "qz_field"}, {"structs": {"struct_types": "2"}},
                {"compiler_version": ["8"]}, {"total": float("nan")}, {"total": object()}):
        with pytest.raises(census.CensusError):
            census.check_counts_only(bad)


def test_a_bad_argument_prints_only_a_code(capsys):
    assert census.main(["--jobs", "qz_secret"]) == 2
    assert census.main(["--qz-secret"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "qz" not in out.err
    assert out.err.count("census: bad_arguments\n") == 2 and "--root . --output census.json" in out.err


def test_an_unexpected_error_prints_only_a_code(tmp_path, monkeypatch, capsys):
    def broken(options, log):
        raise RuntimeError(str(tmp_path / "qz_secret.c"))

    monkeypatch.setattr(census, "census", broken)
    assert census.main(["--root", str(tmp_path)]) == 2
    out = capsys.readouterr()
    assert out.out == "" and "qz" not in out.err and out.err.strip() == "census: internal_error"


PREPROCESSED = """\
# 1 "fake.c"
struct qz_a { int n; struct qz_a *next; };
struct qz_a qz_one;
struct qz_a qz_many[2];
static int qz_get(struct qz_a *a, int (*cb)(int)) {
  struct qz_a *(*pick)(void) = 0;
  a->next->n = 1;
  qz_many[1].n++;
  ((struct qz_a *)a)->n -= 2;
  (*a).n = 3;
  (*(&qz_one)).n = 4;
  ((&qz_many[0]))->n = 5;
  qz_many->n = 6;
  return cb(qz_one.n);
}
"""


def test_the_reader_follows_pointer_hops_without_a_compiler(tmp_path):
    reg = census.Registry(str(tmp_path), [], [])
    (tmp_path / "fake.c").write_text(PREPROCESSED)
    census.Unit(reg, PREPROCESSED, str(tmp_path)).run()
    forms = sorted((key[2], value[0][1]) for key, value in reg.sites.items())
    assert forms == [("direct", None)] * 4 +[("pointer", "cast"), ("pointer", "member"), ("pointer", "param")]
    assert reg.globals[("e", "qz_many")][0][2:] == (True, 2)


def test_tree_sitter_is_reported_as_skipped_or_used(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "tree_sitter", None)
    assert census.load_tree_sitter() == (None, "not_importable")
    skipped = census.raw_parse_report(census.Registry(str(tmp_path), [], []), [], [], False)
    assert skipped == {"status": "skipped", "reason": "not_importable", "files": 0, "files_with_errors": 0,
                       "error_regions": 0, "error_line_share": 0.0, "sites_checked": 0, "sites_in_error": 0,
                       "sites_without_function": 0}

    class Node:
        def __init__(self, kind, first, last, children=()):
            self.type, self.start_point, self.end_point, self.children = kind, (first, 0), (last, 0), list(children)

    class Parser:
        def __init__(self, language):
            pass

        def parse(self, data):
            body = Node("function_definition", 0, 2, [Node("ERROR", 1, 1)])
            return types.SimpleNamespace(root_node=Node("translation_unit", 0, 5, [body, Node("ERROR", 4, 5)]))

    fake = types.SimpleNamespace(Language=lambda handle: handle, Parser=Parser)
    monkeypatch.setitem(sys.modules, "tree_sitter", fake)
    monkeypatch.setitem(sys.modules, "tree_sitter_c", types.SimpleNamespace(language=lambda: object()))
    parser, reason = census.load_tree_sitter()
    assert reason is None
    errors, functions = census.raw_regions(parser, b"x")
    assert sorted(errors) == [(1, 1), (4, 5)] and functions == [(0, 2)]

    source = tmp_path / "a.c"
    source.write_bytes(b"\n" * 6)
    reg = census.Registry(str(tmp_path), [], [])
    gid = reg.file_id(str(tmp_path), "a.c")
    reg.sites[(gid, 2, "direct", "assign", "f", 1)] = None
    reg.sites[(gid, 5, "direct", "assign", "g", 1)] = None
    report = census.raw_parse_report(reg, [str(source)], [], False)
    # Seven lines (six newlines); the ERROR regions cover rows 1, 4 and 5.
    assert report == {"status": "ok", "reason": None, "files": 1, "files_with_errors": 1, "error_regions": 2,
                      "error_line_share": round(3 / 7, 4), "sites_checked": 2, "sites_in_error": 2,
                      "sites_without_function": 1}


def test_include_guards_are_not_counted_as_conditionals():
    counts = census.conditional_counts(
        "#ifndef G\n#define G\nint a;\n#if X\nint b;\n#endif\nvoid f(void) {\n#ifdef Y\n}\n#endif\n#endif\n", True)
    assert (counts["directives"], counts["guards"], counts["inside_braces"], counts["max_depth"]) == (2, 1, 1, 1)
    plain = census.conditional_counts("#ifndef G\nint a;\n#endif\n", True)
    assert (plain["directives"], plain["guards"]) == (1, 0)


def test_braces_in_alternative_arms_and_extern_c_are_not_double_counted():
    text = (
        '#ifdef __cplusplus\nextern "C" {\n#endif\n'
        "#if A\nvoid f(void) {\n#else\nvoid f(int x) {\n#endif\n"
        "#ifdef B\n  x = 1;\n#endif\n}\n"
        "#if C\nint c;\n#endif\n"
        "#if defined(__cplusplus)\n}\n#endif\n"
    )
    counts = census.conditional_counts(text, False)
    # Only `#ifdef B` sits between braces.
    assert (counts["directives"], counts["inside_braces"]) == (5, 1)


def test_dependency_and_output_flags_are_dropped():
    command = census.preprocess_command(
        ["ccache", "gcc", "-Iinc", "-MD", "-MF", "x.d", "-Wp,-MD,y.d", "-ox.o", "-o", "z.o", "-c",
         "-save-temps", "-fdump-tree-all", "--output=a.o", "--output", "b.o", "-MJ", "c.json", "-MJd.json",
         "--write-dependencies", "--write-user-dependencies", "-P", "-dM", "-C",
         "-Xpreprocessor", "-MD", "-Xpreprocessor", "-MF", "-Xpreprocessor", "e.d", "-Xpreprocessor", "-DQ",
         "-fdiagnostics-format=sarif-file", "-ftime-trace", "-DX=1", "src/a.c"],
        os.path.normpath("/w/src/a.c"), "/w", None)
    assert command == ["gcc", "-Iinc", "-Xpreprocessor", "-DQ", "-DX=1", "-E", os.path.normpath("/w/src/a.c")]


def test_response_files_are_expanded_before_the_filter(tmp_path):
    (tmp_path / "outer.rsp").write_text('-o a.o "-DQ=1 2" @inner.rsp\n')
    (tmp_path / "inner.rsp").write_text("-MD -c src/a.c\n")
    args = census.expand_response_files(["gcc", "@outer.rsp", "-Iinc"], str(tmp_path))
    assert args == ["gcc", "-o", "a.o", "-DQ=1 2", "-MD", "-c", "src/a.c", "-Iinc"]
    with pytest.raises(census.ResponseFileError):
        census.expand_response_files(["gcc", "@missing.rsp"], str(tmp_path))
    (tmp_path / "loop.rsp").write_text("@loop.rsp\n")
    with pytest.raises(census.ResponseFileError):
        census.expand_response_files(["gcc", "@loop.rsp"], str(tmp_path))


@needs_gcc
def test_output_flags_in_a_response_file_write_nothing(tmp_path):
    root = tmp_path / "tree"
    write(root / "src/a.c", "struct qz_t { int n; };\nstruct qz_t qz_g;\nvoid qz_f(void) { qz_g.n = 1; }\n")
    write(root / "build/flags.rsp", "-o a.o -MD -MJ a.json --output=b.o --write-dependencies\n")
    rows = [{"directory": str(root / "build"), "file": "../src/a.c",
             "arguments": ["gcc", "@flags.rsp", "--output", "c.o", "-c", "../src/a.c"]}]
    write(root / "compile_commands.json", json.dumps(rows))
    before = snapshot(root)
    result = run_cli("--root", str(root), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert snapshot(root) == before
    assert report["preprocess"]["ok"] == 1 and report["status"] == "ok"
    assert report["field_writes"]["direct"]["sites"] == 1


@needs_gcc
def test_set_aside_entries_and_failure_classes(tmp_path):
    root = tmp_path / "tree"
    write(root / "src/ok.c", "struct qz_t { int n; };\nstruct qz_t qz_g;\nvoid qz_f(void) { qz_g.n = 1; }\n")
    write(root / "src/skip/x.c", "int qz_x;\n")
    write(root / "src/err.c", "#error qz stop\n")
    write(root / "src/opt.c", "int qz_o;\n")
    write(root / "src/rsp.c", "int qz_r;\n")
    write(root / "src/dirless.c", "int qz_d;\n")
    (root / "build").mkdir()
    build = str(root / "build")

    def row(name, *extra, directory=build):
        return {"directory": directory, "file": name, "arguments": ["gcc", *extra, "-c", name]}

    rows = [
        row("../src/ok.c"),
        row("../src/skip/x.c"),
        row("../../outside.c"),
        row("../src/gone.c"),
        row("../src/err.c"),
        row("../src/opt.c", "-fqz-no-such-option"),
        row("../src/rsp.c", "@qz-missing.rsp"),
        row(str(root / "src/dirless.c"), directory=str(root / "no-build-dir")),
    ]
    write(root / "compile_commands.json", json.dumps(rows))
    config = tmp_path / "census.json"
    config.write_text(json.dumps({"exclude": ["src/skip/*"]}))
    result = run_cli("--root", str(root), "--config", str(config), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["compile_database"] == {
        "loaded": True, "problem": None, "entries": 8, "invalid_entries": 0, "units": 6, "units_in_scope": 6,
        "duplicate_entries": 0, "missing_sources": 1, "outside_root": 1, "excluded": 1,
        "cpp_units_skipped": 0, "other_language_skipped": 0, "with_arguments": 8, "with_command": 0,
    }
    pre = report["preprocess"]
    assert (pre["attempted"], pre["ok"], pre["failed"]) == (6, 1, 5)
    assert pre["failure_classes"] == {**NO_FAILURES, "source_missing": 1, "error_directive": 1,
                                      "unknown_option": 1, "response_file": 1, "directory_missing": 1}
    assert report["status"] == "partial"


def test_a_compiler_that_prints_nothing_makes_the_run_partial(tmp_path):
    root = make_tree(tmp_path)
    # The census splits --compiler with shlex, so a quoted interpreter path works anywhere.
    result = run_cli("--root", str(root), "--compiler", shlex.join([sys.executable, "-c", "pass"]), "--quiet")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    pre = report["preprocess"]
    assert (pre["ok"], pre["failed"]) == (0, 4)
    assert pre["failure_classes"] == {**NO_FAILURES, "empty_output": 4}
    assert report["field_writes"]["total"] == 0 and report["status"] == "partial"


def test_run_unit_classes_without_a_compiler(tmp_path):
    source = tmp_path / "a.c"
    source.write_text("int a;\n")

    def run(code, timeout=30):
        unit = {"command": [sys.executable, "-c", code], "directory": str(tmp_path), "source": str(source)}
        return census.run_unit(unit, timeout)[1:]

    output, failure = run("print('# 1 \"a.c\"'); print('int a;')")
    assert failure is None and output.startswith(b'# 1 "a.c"')
    # Exit 0 with no line markers is not a pass: the output went elsewhere or is empty.
    assert run("pass") == (None, "empty_output")
    assert run("print('int a;')") == (None, "empty_output")
    assert run("import sys; sys.exit(1)") == (None, "other")
    assert run("import sys; sys.stderr.write('a.c:1:2: error: #error stop'); sys.exit(1)") == (None, "error_directive")
    assert run("import time; time.sleep(5)", timeout=0.5) == (None, "timeout")
    missing = {"command": ["gcc"], "directory": str(tmp_path / "gone"), "source": str(source)}
    assert census.run_unit(missing, 5)[2] == "directory_missing"
    refused = {"command": ["gcc"], "directory": str(tmp_path), "source": str(source), "refused": "response_file"}
    assert census.run_unit(refused, 5)[2] == "response_file"
    nothing = {"command": [str(tmp_path / "no-such-cc")], "directory": str(tmp_path), "source": str(source)}
    assert census.run_unit(nothing, 5)[2] == "compiler_not_found"
    assert census.failure_class(b"cc1: fatal error: qz.h: No such file or directory") == "missing_header"
    assert census.failure_class(b"gcc: error: unrecognized command-line option '-fqz'") == "unknown_option"


A_UNIT = """\
# 1 "a.c"
# 1 "s.h" 1
struct qz_shared { int n; };
# 2 "a.c" 2
struct qz_ctx { int a; int b; };
static struct qz_ctx qz_one;
struct qz_shared qz_sh;
void qz_fa(struct qz_ctx *p, struct qz_shared *s) { p->b = 1; s->n++; }
"""

B_UNIT = """\
# 1 "b.c"
typedef struct qz_ctx qz_ctx_t;
# 1 "s.h" 1
struct qz_shared { int n; };
# 3 "b.c" 2
struct qz_ctx { int c; struct qz_ctx *next; };
static struct qz_ctx qz_two[2];
void qz_fb(qz_ctx_t *p) { p->c++; p->next->c = 0; }
"""


def test_one_tag_defined_differently_in_two_units_is_two_types(tmp_path):
    reg = census.Registry(str(tmp_path), [], [])
    for text in (A_UNIT, B_UNIT):
        census.Unit(reg, text, str(tmp_path)).run()
    structs = census.struct_counts(reg)
    # The header struct is one type in both units; each unit's own `struct qz_ctx` is another.
    assert (structs["struct_types"], structs["types_with_file_scope_instance"]) == (3, 3)
    assert structs["file_scope_struct_globals"] == 3
    writes, pointer_sites = census.write_counts(reg, census.split_param_writes(reg))
    assert writes["pointer"]["sites"] == 4 and writes["pointer"]["type_unknown"] == 0
    # a.c's qz_ctx has one instance and b.c's has an array of two. Keyed by tag, they
    # would merge into one type with three instances.
    assert census.pointer_counts(reg, pointer_sites) == {
        "types": 3, "one_instance": 2, "several_instances": 1, "no_instance": 0,
        "sites_one_instance": 2, "sites_several_instances": 2, "sites_no_instance": 0, "type_unknown": 0,
    }


LABELS = r"""
# 1 "d.c"
struct qz_g { unsigned rx_drop, tx_ok, crc_err, len_err; } qz_g;
int printf(const char *, ...);
void qz_add(void *o, const char *k, unsigned v);
void qz_dump(void *o) {
  printf("{\"rx_drop\":%u}", qz_g.rx_drop);
  printf("\"tx_ok\": %u,", qz_g.tx_ok);
  qz_add(o, "crc_err", qz_g.crc_err);
  printf("len_err = %u\n", qz_g.len_err);
}
"""


def test_json_and_format_labels_are_counted(tmp_path):
    reg = census.Registry(str(tmp_path), [], [])
    census.Unit(reg, LABELS, str(tmp_path)).run()
    kinds = sorted(key[2] for key in reg.labels)
    assert kinds == ["format_label_field_read", "json_label_field_read", "json_label_field_read",
                     "string_equals_field_read"]
    assert reg.labelled == {"rx_drop", "tx_ok", "crc_err", "len_err"}
    assert census.string_text(r'"a\"b\n"') == 'a"b '
