"""The source census counts field-write forms in a synthetic C tree and prints counts only."""

import hashlib
import json
import os
from pathlib import Path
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
    (void)qz_link;
}

struct qz_heap { int refs; };
void qz_heap_ref(struct qz_heap *h) { h->refs++; }

void qz_dump(void)
{
    printf("frames=%u\\n", qz_link.rx.frames);
    printf("%s %u\\n", "errors", qz_link.errors);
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

SECRET_WORDS = ("qz", "vendor", "fixture-tree")


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def make_tree(base, database=True):
    root = base / "fixture-tree"
    write(root / "include/qz_counters.h", HEADER)
    write(root / "src/link.c", LINK)
    write(root / "src/other.c", OTHER)
    write(root / "src/broken.c", '#include "qz_missing.h"\nint qz_broken;\n')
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

    db = report["compile_database"]
    assert db["loaded"] is True and db["problem"] is None
    assert (db["entries"], db["units"], db["units_in_scope"]) == (6, 5, 4)
    assert (db["duplicate_entries"], db["cpp_units_skipped"], db["with_arguments"], db["with_command"]) == (1, 1, 2, 4)

    pre = report["preprocess"]
    assert (pre["attempted"], pre["ok"], pre["failed"], pre["analysis_failed"]) == (4, 3, 1, 0)
    assert pre["failure_classes"]["missing_header"] == 1
    assert isinstance(pre["compiler_version"], list) and pre["compiler_version"][0] > 0

    structs = report["structs"]
    assert structs == {
        "struct_types": 6, "union_types": 0, "anonymous_types": 1,
        "file_scope_struct_globals": 4, "of_which_static": 2, "of_which_arrays": 2, "of_which_unions": 0,
        "file_scope_struct_pointer_globals": 1, "types_with_file_scope_instance": 5,
    }

    writes = report["field_writes"]
    assert writes["total"] == 17
    # The header's inline function is included by three units and counted once.
    # `(&qz_link.rx)->frames = 0` from a macro is a direct write, not a pointer hop.
    assert writes["direct"] == {"sites": 9, "via_macro": 2, "indexed": 2}
    assert writes["pointer"] == {
        "sites": 5, "via_macro": 0, "from_parameter": 3, "from_local": 1, "from_global": 1,
        "from_member": 0, "from_call": 0, "from_cast": 0, "from_unknown": 0, "type_unknown": 0,
    }
    assert writes["passed_pointer"] == {"sites": 2, "via_macro": 0, "read_modify_write": 1}
    assert writes["local_struct"] == {"sites": 1, "via_macro": 0}
    assert writes["unresolved"] == {"sites": 0, "via_macro": 0}
    assert writes["by_operation"] == {"assign": 5, "compound": 3, "increment": 8, "decrement": 1}
    assert writes["field_address_passed"] == 2

    assert report["pointer_struct_types"] == {
        "types": 3, "one_instance": 1, "several_instances": 1, "no_instance": 1,
        "sites_one_instance": 3, "sites_several_instances": 1, "sites_no_instance": 1, "type_unknown": 0,
    }
    assert report["labels"] == {"string_equals_field_read": 1, "format_label_field_read": 1,
                                "string_with_offsetof": 1, "fields_labelled": 3}

    cond = report["conditionals"]
    assert (cond["directives"], cond["include_guards"], cond["files_with_conditionals"]) == (1, 1, 1)
    sub = report["submodules"]
    assert (sub["declared"], sub["units"], sub["unit_share"], sub["files"]) == (1, 1, 0.25, 1)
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
        return {"census_version": 1, "status": "ok", "units": "qz_link"}, {"qz_link"}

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
    # A project word that is also one of the tool's own words does not fail the run.
    census.check_counts_only(good, observed={"structs", "status", "qz_field"})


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
    assert report["status"] == "ok"
    assert (report["files"], report["files_with_errors"], report["error_regions"]) == (1, 1, 2)
    assert (report["sites_checked"], report["sites_in_error"], report["sites_without_function"]) == (2, 2, 1)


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
         "-save-temps", "-fdump-tree-all", "src/a.c"], os.path.normpath("/w/src/a.c"), "/w", None)
    assert command == ["gcc", "-Iinc", "-E", os.path.normpath("/w/src/a.c")]
