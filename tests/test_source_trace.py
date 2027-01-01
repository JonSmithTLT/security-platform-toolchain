"""Trace C fields without a build: the fixture's answer key, small projects with one trap each, and the call itself."""

import gc
import json
import os
import shutil
import subprocess
import sys
import time
import weakref
from collections import Counter
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from commands import source_answer, source_c, source_index, source_mcp, source_read, source_trace
from containers import source_sample as sample
from tests import answers
from tests.test_source_graph_fixture import KEY, builder, compile_db, evaluate


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Draft7Validator(source_mcp.TRACE_OUTPUT)
INPUT = Draft7Validator(source_mcp.TRACE_INPUT)


@pytest.fixture(autouse=True)
def forget():
    source_trace._projects.clear()
    yield
    source_trace._projects.clear()


@pytest.fixture(scope="module")
def fixture(tmp_path_factory):
    root = tmp_path_factory.mktemp("graph") / "fx"
    return root, builder.build(root)["main"][-1]


def project(folder, files):
    """Commit a small project. Return its root and commit."""
    folder.mkdir()
    sample.git(folder, "init", "-q", "-b", "main")
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if type(text) is bytes else text.encode())
    sample.git(folder, "add", "-A")
    sample.git(folder, "commit", "-qm", "one")
    return folder, sample.git(folder, "rev-parse", "HEAD")


def trace(where, **request):
    """Ask once, and check that the answer has the shape the agent server promises."""
    root, commit = where
    reply = source_trace.trace_source(root, commit, repository="app", **request)
    OUTPUT.validate(reply)
    return reply


def result(where, **request):
    reply = trace(where, **request)
    assert reply["error"] is None, reply["error"]
    return reply["result"]


def places(answer):
    return [site["at"] for site in answer["sites"]]


# ---------------------------------------------------------------- the answer key


def score(index, config="all"):
    rows, labels, paths = [], [], []
    for path, found in index.rows.items():
        for row in found:
            if not row.sure or path.replace("[", ".").split(".")[0] not in KEY["globals"]:
                continue
            access, guards = row.access, row.access.guards
            entry = {"file": row.path, "line": row.line, "path": path, "kind": row.kind, "method": row.method,
                     "function": row.function.name}
            if row.kind == "rmw":
                entry["op"] = {"++": "inc", "--": "dec"}.get(access.op, "compound")
            guards = [guard for guard in guards if row.function.guards[guard][0] not in ("may-exit", "join", "scope")]
            if guards:
                kind, text, line, *_ = row.function.guards[guards[-1]]
                entry["guard"] = {"kind": kind, "text": text, "line": line}
            rows.append(entry)
    for key, fields in index.keys.items():
        labels += [{"key": key, "path": path} for path in fields]
    for wanted in KEY["call_paths"]:
        site = wanted["site"]
        name = next(row.function.name for row in index.rows[site["path"]] if row.line == site["line"])
        for chain in index.routes((name, site["file"]))[0]:
            hops = [{"function": hop[0]} if at is None else
                    {"function": hop[0], "edge": "indirect" if pointer else "direct", "line": int(at.split(":")[1])}
                    for hop, at, pointer, _ in chain]
            paths.append({"site": site, "chain": hops})
    return rows, labels, paths


def test_every_row_of_the_answer_key_without_a_build(fixture, tmp_path):
    trace(fixture, name="g_link")
    index = next(iter(source_trace._projects.values())).index
    assert index.build is None
    rows, labels, paths = score(index)
    assert len(rows) == len(KEY["rows"])
    sites = {(row["file"], row["line"], row["path"]): row for row in KEY["rows"]}
    for row in rows:
        known = sites[row["file"], row["line"], row["path"]]
        assert {name: row.get(name) for name in ("kind", "op", "method", "function", "guard")} == {
            name: known.get(name) for name in ("kind", "op", "method", "function", "guard")}, known
    assert {(item["key"], item["path"]) for item in labels} == {(item["key"], item["path"]) for item in KEY["labels"]}
    for wanted in KEY["call_paths"]:
        assert any(path["site"] == wanted["site"] and
                   [hop["function"] for hop in path["chain"]] == [hop["function"] for hop in wanted["chain"]]
                   for path in paths), wanted
    # The fixture's own evaluator agrees.
    (tmp_path / "rows.json").write_text(json.dumps({"rows": rows, "labels": labels}))
    done = subprocess.run([sys.executable, evaluate.__file__, str(tmp_path / "rows.json")], capture_output=True,
                          text=True, check=True, timeout=60)
    marks = json.loads(done.stdout)
    assert marks["precision"] == marks["recall"] == 1.0


def test_a_counter_in_a_submodule_is_followed_to_the_pinned_commit(fixture):
    answer = result(fixture, name="TALLY.misses", kinds="changes")
    field, = answer["fields"]
    assert field["name"] == "g_tally.cache.misses" and field["declared"].startswith("lib/tally/include/")
    assert answer["sites"] and all(site["kind"] == "rmw" for site in answer["sites"])
    module, = answer["coverage"]["submodules"]
    assert module["searched"] and module["path"] == "lib/tally"
    inside = result(fixture, name="g_tally.calls", kinds="all")
    assert any(site.get("submodule") == "lib/tally" for site in inside["sites"])


def test_a_missing_submodule_is_a_gap_and_is_looked_for_again(fixture, tmp_path, monkeypatch):
    root, commit = fixture
    alone = tmp_path / "alone"
    subprocess.run(["git", "clone", "-q", str(root), str(alone)], check=True, timeout=60)
    reply = trace((alone, commit), name="g_link.stats.errors")
    assert reply["status"] == "ok"
    assert {"why": "this submodule could not be read", "at": ["lib/tally"]} in reply["result"]["gaps"]
    # Once it is there, the same call sees it, without a restart.
    monkeypatch.setattr(source_trace, "RECHECK", 0)
    source_trace._projects.clear()
    trace((alone, commit), name="g_link.stats.errors")
    shutil.copytree(root / "lib/tally", alone / "lib/tally", dirs_exist_ok=True)
    if (alone / "lib/tally/.git").is_file():
        shutil.rmtree(alone / "lib/tally")
        subprocess.run(["git", "clone", "-q", str(root / "lib/tally"), str(alone / "lib/tally")], check=True, timeout=60)
    time.sleep(0.01)
    assert trace((alone, commit), name="g_link.stats.errors")["result"]["gaps"] == []


def test_a_compile_database_only_adds_to_the_answer(fixture, tmp_path):
    root, commit = fixture
    before = result(fixture, name="g_link.stats.traced", kinds="all")
    assert before["coverage"]["build"] == "not used" and not any("built" in site for site in before["sites"])
    copied = tmp_path / "copy"
    shutil.copytree(root, copied, symlinks=True)
    for config, built in (("base", False), ("trace", True)):
        compile_db.main([str(copied), "--config", config])
        after = result((copied, commit), name="g_link.stats.traced", kinds="all")
        assert after["coverage"]["build"] == "used"
        assert places(after) == places(before)
        assert {site["built"] for site in after["sites"] if site["kind"] == "rmw"} == {built}
    for bad in (b"{", b"[1]", b"[]", b"\xff", b"[" * 100_000):
        (copied / "compile_commands.json").write_bytes(bad)
        after = result((copied, commit), name="g_link.stats.traced", kinds="all")
        assert after["coverage"]["build"] == "not used" and places(after) == places(before)
        assert "compile_commands.json" in after["coverage"]["build_problem"] and after["gaps"] == before["gaps"]


# ---------------------------------------------------------------- the questions people ask


STATS = """\
struct rx_stats { unsigned long seen, dropped, bad_len; };
struct port { int up; struct rx_stats rx; };
extern struct port g_port;
void rx(struct port *p, const unsigned char *data, int len);
#define COUNT(field) (g_port.rx.field++)
"""
CODE = """\
#include <stdio.h>
#include <string.h>
#include "stats.h"

struct port g_port;

static int check(int len)
{
    if (len > 1500)
        return -2;
    return 0;
}

void rx(struct port *p, const unsigned char *data, int len)
{
    int err;

    p->rx.seen++;
    if (!p->up)
        goto drop;
    err = check(len);
    if (err != 0) {
        COUNT(bad_len);
        goto drop;
    }
    return;
drop:
    p->rx.dropped++;
}

void reset(void)
{
    memset(&g_port, 0, sizeof(g_port));
}

void dump(void)
{
    printf("{\\"RX\\": {\\"drops\\": %lu}}", g_port.rx.dropped);
}

int main(int argc, char **argv)
{
    unsigned char data[64];
    reset();
    rx(&g_port, data, argc * 700);
    dump();
    return 0;
}
"""


@pytest.fixture
def port(tmp_path):
    return project(tmp_path / "app", {"src/stats.h": STATS, "src/port.c": CODE})


def line(text):
    return next(number for number, row in enumerate(CODE.split("\n"), 1) if text in row)


@pytest.mark.parametrize("name", ["g_port.rx.dropped", "g_port->rx.dropped", "dropped", "rx.Dropped", "RX.drops", "drops",
                                  "struct rx_stats.dropped", "rx_stats.dropped", "&g_port.rx.dropped"])
def test_one_counter_by_every_name_people_use(port, name):
    assert INPUT.is_valid({"name": name})
    answer = result(port, name=name)
    field, = answer["fields"]
    assert field["name"] == "g_port.rx.dropped" and field["type"] == "unsigned long"
    assert field["printed_as"] == [{"key": "drops", "at": f"src/port.c:{line('drops')}"}]
    assert places(answer) == [f"src/port.c:{line('p->rx.dropped++')}", f"src/port.c:{line('memset')}"]
    assert answer["counts"] == {"changes": 2, "reads": 1, "not_sure": 0} and answer["gaps"] == []
    count, clear = answer["sites"]
    # Through a pointer to the whole struct, at a label that two gotos reach.
    assert (count["kind"], count["op"], count["step"], count["function"]) == ("rmw", "++", 1, "rx")
    first, second = count["from_goto"]
    assert first["when"][0]["text"] == "!p->up"
    assert second["when"][0]["text"] == "err != 0" and second["also_changes"] == ["g_port.rx.bad_len"]
    assert clear["kind"] == "clear" and clear["fields"] == ["g_port"]
    chain, = answer["paths"][0]["chains"]
    assert [hop["function"] for hop in chain] == ["main", "rx"]
    assert chain[0]["calls_at"] == f"src/port.c:{line('rx(&g_port')}"


LEAVES = """struct s { int n, d; } g;
int f(int a, int b, int c) {
    if (a) {
        if (b == 0) return 1;
        else if (c < 2) return 2;
        g.d += 2;
    }
    for (int i = 0; i < c; i++) {
        if (i == b) continue;
        while (a) {
            if (b) break;
            if (c) return 3;
        }
        g.d += 3;
    }
    switch (c) {
    case 1: break;
    case 2: if (a) return 4; break;
    default: g.d--;
    }
    if (a) g.d = 1;
    else if (b) return 5;
    else { if (c) goto out; }
    do {
        if (a) break;
        if (b) abort();
    } while (0);
    g.n++;
out:
    g.n--;
    return 0;
}
int only_inner(int a) {
    while (a) { if (g.d) break; if (g.n) continue; }
    if (a) { switch (g.d) { case 1: break; } do { if (a) break; } while (0); goto in; in: a++; }
    g.n = 7;
    return a;
}
"""


def test_an_exit_from_inside_a_statement_is_never_left_out_silently(tmp_path):
    """Found on Redis: a `return` in an `if` in an `if` was missing from the conditions of the code after both."""
    where = project(tmp_path / "leaves", {"a.c": LEAVES})
    rows = LEAVES.split("\n")

    def leaving(text):
        answer = result(where, at=f"a.c:{next(n for n, row in enumerate(rows, 1) if text in row)}")
        point = next(point for point in answer["points"] if point.get("fields"))
        return point.get("when", []), {(entry["text"], rows[at["line"] - 1].split(") ")[-1].strip()): at.get("when")
                                       for entry in point.get("may_exit", []) for at in entry["exits"]}

    first = {("a", "return 1;"): ["b == 0"], ("a", "return 2;"): ["!(b == 0)", "c < 2"]}
    assert leaving("g.d += 2")[1] == {}         # both exits always leave here, so they are conditions
    when, may = leaving("g.d += 3")
    assert [entry["text"] for entry in when] == ["!(i == b)", "i < c"]
    assert may == {**first, ("while (a)", "return 3;"): ["a", "c"]}
    when, may = leaving("g.n++")
    assert when == [] and may == {
        **first, ("for (i < c)", "return 3;"): ["i < c", "a", "c"],
        ("switch (c)", "return 4; break;"): ["switch (c) case 2", "a"], ("b", "return 5;"): ["!(a)"],
        ("!(b)", "goto out; }"): ["!(a)", "c"], ("do (0)", "abort();"): ["b"]}
    # At the label, the goto to it is no exit. All others still are.
    del may["!(b)", "goto out; }"]
    assert leaving("g.n--")[1] == may
    # What only leaves an inner loop or switch, or jumps within the arm, still arrives here.
    assert leaving("g.n = 7") == ([], {})
    # A list of places shows only the nearest ones, and how many there are.
    site = next(site for site in result(where, name="g.n")["sites"] if site.get("op") == "++")
    assert [entry["text"] for entry in site["may_exit"]] == ["do (0)", "!(b)"] and site["may_exit_total"] == 6


def test_where_a_value_in_a_condition_comes_from(port):
    answer = result(port, at=f"port.c:{line('COUNT(bad_len)')}")
    point = next(point for point in answer["points"] if point["kind"] == "rmw")
    assert point["macro"] == "COUNT" and point["fields"] == ["g_port.rx.bad_len"]
    near, early = point["when"]
    assert (near["text"], early["text"]) == ("err != 0", "!(!p->up)")
    assert near["reads"] == [{"name": "err", "set_by": [{"at": f"src/port.c:{line('err = check')}", "text": "check(len)"}]}]
    assert early["reads"] == [{"name": "p->up", "fields": ["g_port.up"]}]
    # One step further back: the call, its argument and what the callee returns.
    answer = result(port, at=f"src/port.c:{line('err = check')}")
    value = next(point for point in answer["points"] if point["kind"] == "sets a local")
    called, passed = value["reads"]
    assert [item["text"] for item in called["returns"]] == ["-2", "0"]
    assert passed["name"] == "len" and passed["passed_by"][0]["text"] == "argc * 700"


def test_a_function_lists_callers_calls_returns_and_uses(port):
    answer = result(port, function="rx")
    assert answer["function"]["line"] == line("void rx(") and not answer["function"]["static"]
    caller, = answer["callers"]
    assert caller["function"] == "main" and caller["arguments"] == ["&g_port", "data", "argc * 700"]
    assert [call["function"] for call in answer["calls"]] == ["check"]
    assert {field for site in answer["sites"] for field in site["fields"]} == {
        "g_port.rx.seen", "g_port.up", "g_port.rx.bad_len", "g_port.rx.dropped"}
    assert [item["text"] for item in result(port, function="check")["returns"]] == ["-2", "0"]


def test_pages_cover_every_site_once(port):
    seen, cursor = [], None
    for _ in range(9):
        more = {} if cursor is None else {"cursor": cursor}
        page = result(port, name="g_port.rx", kinds="all", limit=1, **more)
        seen += places(page)
        cursor = page["page"]["next_cursor"]
        if cursor is None:
            break
    assert seen == places(result(port, name="g_port.rx", kinds="all", limit=20)) and page["page"]["total"] == len(seen)
    first = result(port, function="rx", limit=1)["page"]["next_cursor"]
    for request in (dict(function="rx", limit=2), dict(function="main", limit=1), dict(name="dropped", limit=1)):
        assert trace(port, cursor=first, **request)["error"]["code"] == "INVALID_CURSOR"


def test_a_name_with_several_meanings_lists_them_and_each_one_works(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": "struct s { int hits; } g_a, g_b;\nstatic int n;\nvoid f(void) { g_a.hits++; n++; }\n",
        "b.c": "static int n;\nvoid g(void) { n--; }\nstatic void same(void) { }\n", "c.c": "static void same(void) { }\n"})
    for name, names in (("hits", {"g_a.hits", "g_b.hits"}), ("n", {"n@a.c", "n@b.c"})):
        reply = trace(where, name=name)
        assert reply["status"] == "ambiguous" and {item["name"] for item in reply["result"]["candidates"]} == names
        for item in reply["result"]["candidates"]:
            assert result(where, name=item["name"])["fields"][0]["name"] == item["name"]
    # The whole type is one question, not several.
    assert len(result(where, name="struct s.hits")["fields"]) == 2
    reply = trace(where, function="same")
    assert reply["status"] == "ambiguous"
    for item in reply["result"]["candidates"]:
        assert trace(where, function=item["name"])["status"] == "ok"


# ---------------------------------------------------------------- never claiming more than was read


def test_no_use_is_empty_only_if_nothing_could_hide_one(tmp_path):
    header = "struct s { int hits, idle; };\nextern struct s g;\n"
    code = '#include "s.h"\nstruct s g;\nint f(void) { return g.hits; }\n'
    clean = project(tmp_path / "clean", {"s.h": header, "a.c": code})
    assert trace(clean, name="g.idle")["status"] == "empty"
    assert trace(clean, name="g.hits")["status"] == "empty"
    assert places(result(clean, name="g.hits", kinds="reads")) == ["a.c:3"]
    traps = {
        "cpp": {"b.cpp": '#include "s.h"\nvoid k() { g.idle++; }\n'},
        "owner": {"b.c": "void k(void) { unknown()->idle = 1; }\n"},
    }
    for name, more in traps.items():
        reply = trace(project(tmp_path / name, {"s.h": header, "a.c": code, **more}), name="g.idle")
        place, = [at for gap in reply["result"]["gaps"] for at in gap["at"]]
        assert reply["status"] == "unknown" and place in ("b.cpp:2", "b.c:1")
    missing = trace(clean, name="g.hist")
    assert missing["status"] == "unknown" and "g.hits" in missing["result"]["similar"]
    assert trace(clean, name="f")["result"]["note"].startswith("This is a function")
    assert trace(clean, function="nope")["status"] == trace(clean, at="nope.c:1")["status"] == "unknown"


def test_an_address_kept_in_a_table_is_a_gap_and_a_symbolic_link_elsewhere_is_not(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "struct s { int hits, idle; } g;\nstruct row { const char *name; int *at; };\n"
        'struct row rows[] = { { "hits", &g.hits } };\nvoid zero(void *any) { *((int **)any)[1] = 0; }\n')})
    (where[0] / "docs").symlink_to("a.c")
    sample.git(where[0], "add", "-A")
    sample.git(where[0], "commit", "-qm", "link")
    where = where[0], sample.git(where[0], "rev-parse", "HEAD")
    reply = trace(where, name="g.hits")
    assert reply["status"] == "unknown" and reply["result"]["gaps"][-1]["at"] == ["a.c:3"]
    assert trace(where, name="g.idle")["status"] == "empty"
    # A link whose file was read hides nothing. One that leads out of the project can.
    (where[0] / "here").symlink_to(".")
    for name, target, status, complete in (("o.c", "a.c", "empty", True), ("o.c", "here/a.c", "empty", True), ("o.c", "../../out/o.c", "unknown", False),
                                           ("notes.txt", "../notes.txt", "empty", True), ("text", "gone", "empty", True),
                                           ("lib-1.1", "../../out", "unknown", False)):
        for old in ("o.c", "notes.txt"):
            (where[0] / old).unlink(missing_ok=True)
        (where[0] / name).symlink_to(target)
        sample.git(where[0], "add", "-A")
        sample.git(where[0], "commit", "-qm", "another link")
        where = where[0], sample.git(where[0], "rev-parse", "HEAD")
        assert trace(where, name="g.idle")["status"] == status
        assert trace(where, function="zero")["result"]["paths"][0]["complete"] is complete
    # Nor does a folder that nobody could look at count as harmless.
    blob = sample.git(where[0], "rev-parse", "HEAD:lib-1.1")
    (where[0] / ".git/objects" / blob[:2] / blob[2:]).unlink()
    source_trace._projects.clear()
    assert trace(where, name="g.idle")["status"] == "unknown"


def test_a_failed_read_is_an_error_and_does_not_stick(port, monkeypatch):
    def fail(index):
        raise RecursionError

    with monkeypatch.context() as patch:
        patch.setattr(source_index.Index, "_callers", fail)
        assert trace(port, name="dropped")["error"]["code"] == "SOURCE_READ_FAILED"
    assert trace(port, name="dropped")["status"] == "ok"
    # One file that cannot be read leaves the others.
    real = source_trace.source_index.source_c.read

    def read(source, *rest):
        if source.path == "src/port.c":
            raise RecursionError
        return real(source, *rest)

    source_trace._projects.clear()
    monkeypatch.setattr(source_trace.source_index.source_c, "read", read)
    reply = trace(port, name="struct rx_stats.dropped")
    assert any(gap["at"] == ["src/port.c"] for gap in reply["result"]["gaps"])


def test_a_pointer_that_could_be_several_objects_is_not_sure(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "struct s { int hits; } g_a, g_b;\nstruct s *pick(int);\n"
        "void f(int i) { struct s *p = pick(i); p->hits++; g_a.hits = 0; }\n")})
    sure, maybe = result(where, name="g_a.hits")["sites"]
    assert "sure" not in sure and maybe["sure"] is False and "2 globals" in maybe["why"]


def test_a_variable_never_hides_a_field_of_the_same_name(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": "struct s { int hits; } g_s;\nint hits;\nvoid f(struct s *p) { hits++; p->hits++; g_s.hits = 0; }\n",
        "b.c": "static int many;\nvoid b(void) { many++; }\n",
        "c.c": "static int many;\nstruct t { int many; };\nvoid c(struct t *p) { p->many++; many = 0; }\n"})
    answer = result(where, name="hits")
    assert places(answer) == ["a.c:3"] and answer["counts"]["changes"] == 1
    assert answer["gaps"][0]["at"] == ["g_s.hits"] and "same name" in answer["gaps"][0]["why"]
    assert not any("same name" in gap["why"] for gap in result(where, name="g_s.hits")["gaps"])
    names = [option["name"] for option in trace(where, name="many")["result"]["candidates"]]
    assert sorted(names) == ["many@b.c", "many@c.c", "struct t.many"]


def test_uses_on_the_heap_are_found_by_type(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "#include <stdlib.h>\ntypedef struct { int state; } conn_t;\nstruct job { int left; };\n"
        "conn_t *open_it(void) { conn_t *c = malloc(sizeof(*c)); c->state = 1; return c; }\n"
        "void run(struct job *j) { while (j->left > 0) j->left--; }\n")})
    site, = result(where, name="conn_t.state")["sites"]
    assert (site["at"], site["value"]) == ("a.c:4", "1") and "sure" not in site
    site, = result(where, name="struct job.left")["sites"]
    assert site["when"][0]["kind"] == "loop"


def test_both_sides_of_an_if_and_old_encodings_are_read(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": b"/* caf\xe9 */\nint g;\nvoid f(void) {\n#ifdef FAST\n  g = 1;\n#else\n  g = 2;\n#endif\n}\n",
        "logo.h": b"\0\1", "data.bin": b"\0" * 1000, "notes.txt": "g = 3;\n"})
    answer = result(where, name="g")
    assert [(site["value"], site["if"]) for site in answer["sites"]] == [
        ("1", ["defined(FAST)"]), ("2", ["!(defined(FAST))"])]
    assert answer["coverage"]["files"] == 1 and answer["gaps"] == [{"why": "not text", "at": ["logo.h"]}]


def test_names_that_mean_something_else_elsewhere(tmp_path):
    where = project(tmp_path / "app", {
        # Only plugin.h leaves the type open. Another .c file has its own type of this name.
        "plugin.h": "typedef struct obj obj;\n",
        "obj.h": "struct object { int refs; };\ntypedef struct object obj;\n#define FIELD(name) *name\n"
                 "struct ask { int FIELD(port); void (*close)(int); };\n#define NOTHING(x)\n",
        "bench.c": "typedef struct { int other; } *obj;\n", "sockets.h": "#define close(fd) sock_close(fd)\n",
        "a.c": ('#include "plugin.h"\n#include "obj.h"\nvoid f(obj *o) { o->refs++; }\n'
                "void g(struct ask *a) { *a->port = 5; a->close(1); if (!NOTHING(a) && a->port) a->close(2); }\n"
                "#if 0\nvoid old(void) { gone->refs++; }\n#endif\nint size(void) { return sizeof(nobody->refs); }\n"
                "struct object g_first = { .refs = 4 };\n")})
    refs = result(where, name="struct object.refs", kinds="all")
    assert "a.c:3" in places(refs) and refs["gaps"] == [] and refs["initializers"] == ["a.c:9"]
    assert set(places(result(where, name="struct ask.port", kinds="all"))) == {"a.c:4"}
    close = result(where, name="struct ask.close", kinds="all")
    assert set(places(close)) == {"a.c:4"} and close["gaps"] == []


def test_product_callers_come_before_tests(tmp_path):
    where = project(tmp_path / "app", {
        "src/a.c": "int g;\nvoid hit(void) { g++; }\nvoid only(void) { g--; }\nvoid task(void) { hit(); }\n",
        "tests/t.c": "void hit(void);\nvoid only(void);\nvoid t1(void) { hit(); only(); }\n"})
    hit, only = result(where, name="g")["paths"]
    assert [[hop["function"] for hop in chain] for chain in hit["chains"]] == [["task", "hit"]] and not hit["complete"]
    assert only["only_from_tests"] and only["chains"][0][0]["function"] == "t1"


PROGRAMS = {
    # Two programs share lib/, where read_one() calls the handle() of the program that it is linked into.
    "lib/read.c": "#include \"all.h\"\nint read_one(void) { return handle(); }\n",
    "lib/handle.c": "#include \"all.h\"\nint handle(void) { return 1; }\n",
    "lib/loop.c": "#include \"all.h\"\nint loop(void) { return read_one(); }\n",
    "lib/all.h": "int handle(void);\nint read_one(void);\nint loop(void);\nint wait_all(void);\nint login(void);\n",
    "client/client.c": "#include \"../lib/all.h\"\nint main(void) { return loop(); }\n",
    "src/server.c": ("#include \"../lib/all.h\"\nint on_web(void), on_web_too(void), on_web_again(void);\nint clients;\nint main(void)\n{\n"
                     "#ifdef WITH_WEB\n  web_register(on_web, on_web_too, on_web_again);\n#endif\n  return wait_all();\n}\n"),
    "src/wait.c": ("#include \"../lib/all.h\"\nstatic int each(void) { return read_one(); }\n"
                   "static int some(void) { return each(); }\n"
                   "#ifdef WITH_POLL\nint wait_all(void) { return some(); }\n#endif\n"),
    "src/handle.c": "#include \"../lib/all.h\"\nint handle(void) { if (clients) return login(); return login() + again(); }\n",
    "src/login.c": "extern int clients;\nint login(void) { clients++; return 0; }\nint again(void) { return login(); }\n",
    "src/web.c": ("#include \"../lib/all.h\"\n#ifdef WITH_WEB\nint on_web(void) { return handle(); }\n"
                  "int on_web_too(void) { return handle(); }\nint on_web_again(void) { return handle(); }\n#endif\n"),
    "tests/t.c": "int login(void);\nint main(void) { return login(); }\n"}


def test_a_path_starts_at_the_main_of_the_right_program(tmp_path):
    where = project(tmp_path / "app", PROGRAMS)

    def chains(name):
        path, = result(where, function=name)["paths"]
        return [[(hop["function"], hop["file"], hop.get("if")) for hop in chain] for chain in path["chains"]]

    # The callbacks in web.c are nearer, but only some builds have them.
    first = [("main", "src/server.c", None), ("wait_all", "src/wait.c", ["defined(WITH_POLL)"]), ("some", "src/wait.c", None),
             ("each", "src/wait.c", None), ("read_one", "lib/read.c", None), ("handle", "src/handle.c", None)]
    found = chains("login")
    assert found[0] == [*first, ("login", "src/login.c", None)]
    assert found[1] == [*first, ("again", "src/login.c", None), ("login", "src/login.c", None)]
    assert [(name, needs) for name, _, needs in found[2]][:1] == [("on_web", ["defined(WITH_WEB)"])]
    # The client has a handle() of its own, so it never gets to the one of the server, and the other way round.
    assert not any(hop[1].startswith(("client/", "tests/")) for name in ("login", "handle@src/handle.c") for chain in chains(name) for hop in chain)
    assert chains("handle@lib/handle.c") == [[("main", "client/client.c", None), ("loop", "lib/loop.c", None),
                                              ("read_one", "lib/read.c", None), ("handle", "lib/handle.c", None)]]
    assert {chain[0][1] for chain in chains("read_one")} == {"client/client.c", "src/server.c"}


def test_a_path_says_its_program_and_one_program_can_be_chosen(tmp_path):
    # Both clients are nearer and come first in the alphabet. The server is the largest.
    nearer = {f"{name}/{name}.c": "#include \"../lib/all.h\"\nint main(void) { return read_one(); }\n" for name in ("app", "bench", "tests")}
    where = project(tmp_path / "app", {**PROGRAMS, **nearer})

    def starts(**request):
        answer = result(where, **request)
        return [chain[0]["file"] for path in answer["paths"] for chain in path["chains"]], answer

    shown, answer = starts(function="read_one")
    assert shown[0] == "src/server.c" and len(set(shown)) == 3
    assert answer["paths"][0]["programs"] == ["src/server.c", "client/client.c", "app/app.c", "bench/bench.c"] and "program" not in answer
    for program in ("src/server.c", "bench/bench.c"):
        shown, answer = starts(function="read_one", program=program)
        assert set(shown) == {program} and answer["program"] == program
    # The client has no login(), so there is no path in it, and the answer says which program has one.
    shown, answer = starts(function="login", program="client/client.c")
    assert shown == [] and answer["paths"][0]["programs"] == ["src/server.c"]
    assert set(starts(name="clients", program="src/server.c")[0]) <= {"src/server.c", "src/web.c"}
    # A test is no product, but it can be asked for.
    assert set(starts(function="read_one", program="tests/tests.c")[0]) == {"tests/tests.c"}


def test_the_largest_program_comes_first_also_if_all_paths_fit(tmp_path):
    where = project(tmp_path / "app", {
        "a/viewer.c": "int go(void);\nint main(void) { return go(); }\n", "go.c": GO,
        "src/station.c": "int run(void);\nint main(void) { return run(); }\n", "src/run.c": "int go(void);\nint run(void) { return go(); }\n"})
    path, = result(where, function="go")["paths"]
    assert path["complete"] and [chain[0]["file"] for chain in path["chains"]] == path["programs"] == ["src/station.c", "a/viewer.c"]


@pytest.mark.parametrize("folder, count", [("tests", 4), ("part", 60)], ids=["tests", "more programs than are worked out"])
def test_a_chosen_program_never_shows_a_path_of_another_one(tmp_path, folder, count):
    names = [f"{folder}/p{number:02}.c" for number in range(count)]
    where = project(tmp_path / "app", {"go.c": GO, **{name: CALL_GO for name in names}})
    before = {}
    for name in (names[2], names[-1], names[0], names[2]):
        path, = result(where, function="go", program=name)["paths"]
        assert [chain[0]["file"] for chain in path["chains"]] == [name] and name in path["programs"]
        # What was asked before changes nothing.
        assert before.setdefault(name, path) == path


def test_a_program_that_is_not_there_or_not_asked_for_is_refused(tmp_path):
    where = project(tmp_path / "app", PROGRAMS)
    for program in ("src/none.c", "lib/read.c"):
        assert trace(where, function="login", program=program)["error"]["code"] == "PROGRAM_NOT_FOUND"
    for wrong in ({"function": "login", "program": ""}, {"function": "login", "program": 3}, {"at": "src/login.c:2", "program": "src/server.c"}):
        assert trace(where, **wrong)["error"]["code"] == "INVALID_ARGUMENTS"


def test_the_next_page_stays_in_the_program(tmp_path):
    where = project(tmp_path / "app", PROGRAMS)
    first = result(where, name="clients", kinds="all", limit=1, program="src/server.c")
    cursor = first["page"]["next_cursor"]
    assert result(where, name="clients", kinds="all", limit=1, program="src/server.c", cursor=cursor)["program"] == "src/server.c"
    assert trace(where, name="clients", kinds="all", limit=1, cursor=cursor)["error"]["code"] == "INVALID_CURSOR"


def begins(where, name):
    path, = result(where, function=name)["paths"]
    return sorted({chain[0]["file"] for chain in path["chains"]}), path


def test_a_static_function_of_another_file_is_never_the_one_that_is_called(tmp_path):
    # fence() that the board calls is in assembly. The only one in C belongs to one file of the tool.
    files = {
        "io.h": "void put(void);\nvoid work(void);\nvoid fence(void);\nstatic inline void sync(void) { fence(); }\n",
        "board/start.S": "fence:\n  ret\n", "board/main.c": "#include \"../io.h\"\nint main(void) { sync(); return 0; }\n",
        "tool/tool.c": "void work(void);\nint main(void) { work(); return 0; }\n",
        "tool/put.c": "int written;\nvoid put(void) { written++; }\n"}
    fence = "static void fence(void) { put(); }\nvoid work(void) { fence(); }\n"
    where = project(tmp_path / "app", {**files, "tool/work.c": "void put(void);\n" + fence})
    for name in ("put", "fence"):
        found, path = begins(where, name)
        assert found == path["programs"] == ["tool/tool.c"]
    # A header can call what the file that includes it brings along.
    where = project(tmp_path / "two", {"io.h": files["io.h"], "tool/tool.c": files["tool/tool.c"], "tool/work.c": (
        "#include \"../io.h\"\nstatic void fence(void) { }\nvoid work(void) { sync(); }\n")})
    path, = result(where, function="fence")["paths"]
    assert [hop["function"] for hop in path["chains"][0]] == ["main", "work", "sync", "fence"]


def test_a_product_is_not_linked_with_the_stand_in_of_a_test(tmp_path):
    # The product gets note() from a library outside this repository.
    where = project(tmp_path / "app", {
        "src/main.c": "#include <note.h>\nint main(void) { note(1); return 0; }\n",
        "tests/note.c": "void deep(void);\nvoid note(int x) { deep(); }\n", "lib/deep.c": "int g;\nvoid deep(void) { g++; }\n",
        "tests/t.c": "void note(int);\nint main(void) { note(2); return 0; }\n"})
    found, path = begins(where, "deep")
    assert found == ["tests/t.c"] and path["only_from_tests"] and "programs" not in path
    # A folder with such a name can also have the program's own code. Then the program declares what it uses.
    where = project(tmp_path / "two", {
        "src/main.c": "void run(void);\nint main(void) { run(); return 0; }\n", "src/test/run.c": "void deep(void);\nvoid run(void) { deep(); }\n",
        "src/deep.c": "int g;\nvoid deep(void) { g++; }\n"})
    assert begins(where, "deep")[1]["programs"] == ["src/main.c"]


@pytest.mark.parametrize("before, word", [
    ("#ifdef ONE_FILE\n#define API static\n#else\n#define API\n#endif\n", "API "), ("", "#ifdef ONE_FILE\nstatic\n#endif\n"),
    ("#define API static\n", "API ")])
def test_a_function_that_is_static_in_some_builds_keeps_its_callers(tmp_path, before, word):
    where = project(tmp_path / "app", {"src/main.c": "int low(int);\nint main(void) { return low(3); }\n",
                                       "lib/u.c": f"{before}{word}int low(int x) {{ return x; }}\n"})
    found, path = begins(where, "low")
    assert found == path["programs"] == ["src/main.c"]


@pytest.mark.parametrize("include", ["#define IMPL \"../core/impl.c\"\n#include IMPL\n", "#define IMPL <core/impl.c>\n#include IMPL\n",
                                     "#include \"made/impl.c\"\n", "#include <made/impl.c>\n"])
def test_a_file_included_in_a_way_that_is_not_followed_shares_its_static_functions(tmp_path, include):
    where = project(tmp_path / "app", {"src/main.c": f"{include}int main(void) {{ return low(3); }}\n",
                                       "core/impl.c": "static int low(int x) { return x; }\n"})
    assert begins(where, "low")[0] == ["src/main.c"]


def test_a_path_starts_at_main_and_not_at_what_calls_it(tmp_path):
    where = project(tmp_path / "app", {"app.c": (
        "static int run(void) { return 1; }\nint main(void) { return run(); }\n"
        "#ifdef WIN32\nint WinMain(void) { return main(); }\n#endif\n")})

    def chains(name):
        path, = result(where, function=name)["paths"]
        return [[hop["function"] for hop in chain] for chain in path["chains"]]

    assert chains("run") == [["main", "run"]]
    assert chains("main") == [["WinMain", "main"]]


@pytest.mark.parametrize("text", [
    "#define A(x) x x\nvoid f(void) { g = " + "A(" * 40 + "1" + ")" * 40 + "; }\n",
    "#define B0 g\n" + "".join(f"#define B{n} B{n - 1} B{n - 1}\n" for n in range(1, 60)) + "void f(void) { B59; }\n",
    "void f(void) { " + "(" * 5000 + "g" + ")" * 5000 + "++; }\n",
    "void f(void) { " + "if (g) { " * 3000 + "g++;" + "}" * 3000 + " }\n",
    "void f(void) { " + "g = \"" + "\\" * 50_001 + "\n/*" + "*" * 100_000,
    "#if " + "(" * 3000 + "X" + ")" * 3000 + "\n#endif\n#if " + " && ".join(["X"] * 5000) + "\nvoid f(void) { g++; }\n#endif\n",
    "#define R R2\n#define R2 R\n#if R\nvoid f(void) { R; }\n#endif\n#include \"a.c\"\n",
    "void f(void) { g++; }\n" + "#if X\n" * 3000,
    'void f(void) { printf("' + "a" * 400_000 + '%d", g); }\n',
], ids=["doubling-arguments", "doubling-names", "parentheses", "blocks", "open-text", "condition", "circular", "open-ifs",
        "long-text"])
def test_hostile_text_ends_quickly_and_does_not_hide_other_files(tmp_path, text):
    where = project(tmp_path / "app", {"a.c": "extern int g;\n" + text, "b.c": "int g;\nvoid h(void) { g = 7; }\n"})
    began = time.monotonic()
    assert "b.c:2" in places(result(where, name="g"))
    assert time.monotonic() - began < source_trace.SECONDS


# ---------------------------------------------------------------- one trap each

START = "struct s { int x; int y; };\nstruct s g;\nint n;\n"     # so a trap begins on line 4


def seen(site):
    """A site in short: line, what it does, and its conditions. `?` marks one that is not sure."""
    when = [("~" if part.get("bypassed") else "") + part["text"] + (" #" + "&".join(part["if"]) if "if" in part else "")
            for part in site.get("when", ())]
    return (site["at"].split(":")[1] + ("" if site.get("sure", True) else "?"), site.get("op") or site["kind"], when)


@pytest.mark.parametrize("name,text,expected", [
    # Conditions: what still holds at the line, and what a jump can go around.
    ("g.x", "void f(int a, int b) {\n if (a) return;\n if (b) {\nL: g.y++;\n }\n g.x++;\n if (b == 2) goto L;\n}\n",
     [("9", "++", ["!(a)"])]),
    ("g.x", "void f(int a, int b) {\n if (a) goto L;\n if (b) {\nL: g.x++;\n }\n}\n", [("7", "++", ["L", "~b"])]),
    ("g.x", "void f(int a) {\n do { if (a) continue; g.y++; } while (0);\n g.x++;\n}\n", [("6", "++", [])]),
    ("g.x", "void f(int a, int b) {\n switch (a) { case 1: if (b) {\n case 2: g.x++; } }\n}\n",
     [("6", "++", ["~switch (a) case 2", "~b", "~switch (a) case 1"])]),
    ("n", "void f(int a) {\n switch (a) {\n case 1: g.y++;\n __attribute__((fallthrough));\n case 2: n++;\n }\n}\n",
     [("8", "++", ["switch (a) case 1, case 2"])]),
    ("n", "void f(int a, int b) {\n switch (a) {\n case 1: if (b) { break; } else { break; }\n case 2: n++;\n }\n}\n",
     [("7", "++", ["switch (a) case 2"])]),
    ("g.x", "void f(int a) {\n#ifdef Q\n if (a)\n#endif\n g.x++;\n}\n", [("8", "++", ["a #defined(Q)"])]),
    ("g.x", "void f(int a) {\n#ifdef Q\n if (a) return;\n#endif\n g.x++;\n}\n", [("8", "++", ["!(a) #defined(Q)"])]),
    # Every #if branch that can be built is read.
    ("n", "#if A || B\n#if A\nvoid f(void) { g.y++; }\n#else\nvoid f(void) { n++; }\n#endif\n#endif\n", [("8", "++", [])]),
    ("n", "#ifndef FOO\n#define FOO 3\n#if FOO\nvoid f(void) { n++; }\n#endif\n#endif\n", [("7", "++", [])]),
    ("n", "#ifdef Q\n#undef Q\n#ifndef Q\nvoid f(void) { n++; }\n#endif\n#endif\n", [("7", "++", [])]),
    # A step is only a step.
    ("g.x", "void f(void) { g.x = g.x - 5 + 1; }\n", [("4", "write", [])]),
    ("g.x", "void f(void) { g.x = (g.x + 1) * 2; }\n", [("4", "write", [])]),
    # A pointer is only sure if nothing else can be behind it.
    ("g.x", "void f(unsigned char *p) { struct s *q = (struct s *)p; q->x = 1; }\n", [("4?", "write", [])]),
    ("g.x", "void *get(int);\nvoid f(void) { struct s *q = get(3); q->x = 1; }\n", [("5?", "write", [])]),
    ("g.x", "struct s h;\nvoid pick(struct s **p) { *p = &h; }\nvoid f(void) { struct s *q = &g; pick(&q); q->x++; }\n",
     [("6?", "++", [])]),
    ("n", "void f(int a) { int *p = &g.x; if (a) p = &n; *p = 1; }\n", [("4?", "write", [])]),
    ("n", "void f(int n) { n++; }\nvoid k(void) { int n = 0; n++; { extern int n; n--; } }\n", [("5", "--", [])]),
    # A use of the whole object, of an array and of the other half of a union changes the field too.
    ("g.x", "void f(void) { g = (struct s){ .x = 1 }; }\n", [("4", "write", [])]),
    ("u.b", "union { int a; int b; } u;\nvoid f(void) { u.a = 1; }\n", [("5", "write", [])]),
    ("t", "int t[4];\nvoid f(int i) { t[i]++; }\nvoid z(void) { memset(t, 0, sizeof t); }\n",
     [("5", "++", []), ("6", "clear", [])]),
    ("g", "void f(void) { g.x++; }\n", [("4", "++", [])]),
    # Code that is not understood is a possible use, not silence.
    ("n", 'void f(void) { __asm__("incl %0" : "+m"(n)); }\n', [("4?", "other", [])]),
    ("n", "void f(void) { n++ @ 3; }\n", [("4?", "other", [])]),
    ("n", "void f(int x) { _Generic(x, int: n++, default: 0); }\n", [("4?", "other", [])]),
    ("g.x", "void f(void) {\u00a0g.x++; }\n", [("4", "++", [])]),
    ("n", "int \u00e9 = 1;\n#if 0\n l\u2019\u00e9t\u00e9\n#endif\nvoid f(void) { n++; }\n", [("8", "++", [])]),
])
def test_one_trap(tmp_path, name, text, expected):
    answer = result(project(tmp_path / "app", {"a.c": START + text}), name=name)
    assert [seen(site) for site in answer["sites"]] == expected


CONN = "struct st { int drop; };\nstruct conn { int state; int cnt; char nm[8]; struct st st; };\n"     # lines 4 and 5


@pytest.mark.parametrize("name,text,expected", [
    # A change of what a pointer points at, by a library function or as a whole.
    ("g.x", "void reset(struct s *p) { memset(p, 0, sizeof *p); }\nvoid f(void) { reset(&g); }\n", [("6", "clear")]),
    ("g.x", "void f(int fd) { struct s *p = &g; read(fd, p, sizeof *p); }\n", [("6", "escape")]),
    ("struct conn.state", "void f(struct conn *c) { memset(c, 0, sizeof *c); }\n", [("6", "clear")]),
    ("struct conn.state", "void f(struct conn *a, struct conn *b) {\n *a = *b;\n memcpy(a, b, sizeof *a);\n}\n",
     [("7", "write"), ("8", "overwrite")]),
    ("struct conn.nm", "void f(struct conn *c) { char *q = c->nm; q[0] = 1; }\n", [("6", "write")]),
    ("struct conn.nm", "void f(struct conn *c) { char *q = strchr(c->nm, 10); if (q) *q = 0; }\n", [("6", "write")]),
    ("struct conn.cnt", "void inc(int *p) { (*p)++; }\nvoid f(struct conn *c) { inc(&c->cnt); }\n", [("6", "++")]),
    ("struct conn.st.drop", "void f(struct st *p) { p->drop++; }\n", [("6?", "++")]),
    ("struct st.drop", "void f(struct conn *c) { c->st.drop++; }\n", [("6", "++")]),
    ("n", "void f(int *p) { if (!p) p = &n; (*p)++; }\n", [("6?", "++")]),
    # A pointer that walks.
    ("tx", "char tx[8];\nvoid put(char *p) { *p++ = 1; }\nvoid f(void) { char *p = tx + 8; put(tx); *--p = 2; }\n",
     [("7", "write"), ("8", "write")]),
    # A nameless object is another object of the type.
    ("g.x", "void h(struct s *p) { p->x++; }\nvoid f(void) { h(&(struct s){ .y = 1 }); }\n", []),
    # The answer for memory that code uses as another type has both names.
    ("struct st.drop", "void f(struct conn *c) { ((struct st *)c->nm)->drop = 1; }\n", [("6", "write")]),
])
def test_one_trap_behind_a_pointer(tmp_path, name, text, expected):
    answer = result(project(tmp_path / "app", {"a.c": START + CONN + text}), name=name)
    assert [seen(site)[:2] for site in answer["sites"]] == expected


PACKET = CONN + """struct pkt { int len; unsigned char data[64]; void *load; };
#define PUT32(p, v) (*(unsigned *)(p) = (v))
unsigned char raw[64];
void *cur;
"""         # the next line is 10


@pytest.mark.parametrize("name,text,expected", [
    # A buffer that is used as a struct.
    ("struct st.drop", "void f(void) { char b[9]; struct st *h = (struct st *)b; h->drop = 1; }\n", [("10", "write")]),
    ("struct st.drop", "void f(void) { static char b[9]; ((struct st *)&b[4])->drop = 1; }\n", [("10", "write")]),
    ("struct st.drop", "void g(char *b) { struct st *h = (void *)b; h->drop = 1; }\nvoid f(void) { char b[9]; g(b + 4); }\n",
     [("10", "write")]),
    # A pointer to the first part of an object that is used as the whole.
    ("gd.cnt", "struct der { struct st b; int cnt; } gd;\nvoid f(struct st *b) { ((struct der *)b)->cnt++; }\n"
               "void g(void) { f(&gd.b); }\n", [("11", "++")]),
    ("gd.cnt", "struct der { int cnt; struct st b; } gd;\nvoid g(void) { f(&gd.b); }\nvoid f(struct st *p) {\n"
               " ((struct der *)((char *)p - offsetof(struct der, b)))->cnt++;\n}\n", [("13?", "++")]),
    # Bytes that are written through a cast.
    ("struct pkt.data", "void f(struct pkt *p, int i) {\n ((unsigned *)p->data)[i] = 1;\n *(unsigned *)p->data = 1;\n"
                        " PUT32(p->data + 4, 1);\n ((struct st *)p->data)->drop = 1;\n ((struct lib *)p->data)->q = 1;\n}\n",
     [("11", "write"), ("12", "write"), ("13", "write"), ("14", "write"), ("15?", "write")]),
    ("raw", "void f(void) {\n ((unsigned *)raw)[2] = 1;\n PUT32(raw, 1);\n}\n", [("11", "write"), ("12", "write")]),
    ("struct pkt.len", "void f(struct pkt *p, char *s) {\n *(int *)p = 1;\n memcpy((char *)p + 4, s, 4);\n}\n",
     [("11?", "write"), ("12?", "overwrite")]),
    # Behind an object, or some bytes of it.
    ("struct st.drop", "void f(struct st *h, void *d) {\n memcpy(h + 1, d, 8);\n *(void **)h = d;\n"
                       " char *p = (char *)(h + 1); p[0] = 1;\n memcpy(p, d, 8);\n memset((char *)h, 0, sizeof *h);\n}\n",
     [("15", "clear"), ("11?", "overwrite"), ("12?", "write"), ("13?", "write"), ("14?", "overwrite")]),
    ("raw", "void f(int v) { *(raw + v) = 1; }\nvoid g(int v) { *(v + raw) = 1; }\n", [("10", "write"), ("11", "addr")]),
    # Two objects in one macro are two uses.
    ("struct st.drop", "struct st a, b;\n#define RST(p, q) do { memset(p, 0, 4); memset(q, 0, 4); } while (0)\n"
                       "void f(void) { RST(&a, &b); }\n", [("12", "clear"), ("12", "clear")]),
    # An empty stand-in for a function that other builds have.
    ("struct st.drop", "#if OFF\n#define report(v)\n#else\nvoid report(int v);\n#endif\n"
                       "void f(struct st *p) { report(p->drop++); }\n", [("15", "++")]),
    ("struct st.drop", "#if OFF\n#define wait_on(p, t)\n#define W(p)\n#else\nint wait_on(int *p, int t);\n"
                       "#define W(p) wait_on(p, 0)\n#endif\nvoid f(struct st *p) { W(&p->drop); }\n", [("17", "escape")]),
    # A whole object of its own, although a global of the type exists.
    ("struct st.drop", "struct st gs;\nvoid f(void) { struct st h; memset(&h, 0, sizeof h); }\n", [("11", "clear")]),
    ("struct st.drop", "void f(void) { struct st h = { 1 }; }\n", [("10", "write")]),
])
def test_one_trap_with_casts(tmp_path, name, text, expected):
    answer = result(project(tmp_path / "app", {"a.c": START + PACKET + text}), name=name,
                    kinds="all" if name == "raw" else "changes")
    assert [seen(site)[:2] for site in answer["sites"]] == expected


def test_a_pointer_under_a_cast_is_read(tmp_path):
    where = project(tmp_path / "app", {"a.c": START + PACKET + (
        "void f(struct pkt *p) {\n ((struct st *)p->load)->drop = 1;\n *(int *)p->load = 1;\n ((char *)p->load)[0] = 1;\n"
        " *(int *)cur = 1;\n}\n")})
    assert places(result(where, name="struct pkt.load", kinds="reads")) == ["a.c:11", "a.c:12", "a.c:13"]
    assert places(result(where, name="cur", kinds="reads")) == ["a.c:14"]


def test_an_index_behind_a_known_pointer_is_no_gap(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "struct v { int n; int *d; };\nint *gp;\nint f(struct v *p, int i) { gp[i] = 1; return p->d[i]; }\n"
        "void g(struct v *p) { *(volatile int *)&p->n = 0; }\n")})
    for name, line in (("struct v.d", "a.c:3"), ("gp", "a.c:3"), ("struct v.n", "a.c:4")):
        answer = result(where, name=name, kinds="all")
        assert places(answer) == [line] and not answer["gaps"], name


@pytest.mark.parametrize("name,text,expected", [
    ("n", "void b(int *p, int k);\nvoid a(int *p, int k) { if (*p < 9) b(p, k - 1); }\n"
          "void b(int *p, int k) { ++*p; if (k) a(p, k - 1); }\nvoid r(void) { a(&n, 3); }\n", ["6"]),
    ("n", "void b(int *p, int k);\nvoid a(int *p, int k) { b(p, k); }\nvoid b(int *p, int k) { ++*p; a(p, k); other(); }\n"
          "void r(void) { a(&n, 3); }\nvoid q(int *p) { a(p, 1); }\n", ["6"]),
    ("n", "void a(int *p, int k);\nvoid b(int *p, int k) { ++*p; if (k) a(p, k - 1); }\n"
          "void a(int *p, int k) { if (*p < 9) b(p, k - 1); }\nvoid r(void) { a(&n, 3); }\n", ["5"]),
    ("n", "void f(int k) {\n int *a = &n, *b, *c;\n while (*a < 4) { b = a; if (k) a = c; ++*b; c = b; --*c; }\n}\n", ["6", "6"]),
    ("n", "void f(int k) {\n int *r, *a, *b, *c, *e, *x;\n while (k--) { r = a; a = b; a = x; b = c; c = e; c = r; e = c;"
          " x = e; r = &n; }\n if (*r) return;\n *x = 2;\n}\n", ["8"]),
    ("buf", "char buf[9];\nvoid f(void) { char *a = buf, *b; while (*a) { b = a + 1; *b = 1; a = b; } }\n", ["5"]),
])
def test_pointers_that_are_set_from_each_other(tmp_path, name, text, expected):
    answer = result(project(tmp_path / "app", {"a.c": START + text}), name=name)
    assert [seen(site)[0].rstrip("?") for site in answer["sites"]] == expected


def test_a_helper_for_the_bytes_of_many_objects_is_one_hint(tmp_path):
    text = "void put(char *p) { p[0] = 1; }\n" + "".join(f"struct t{k} {{ int x; }} g{k};\n" for k in range(6))
    text += "void f(void) {" + "".join(f" put((char *)&g{k});" for k in range(6)) + " }\nint q(int k) { char *p = (char *)&g1; "
    text += "if (k) p = (char *)&g2; p[0] = 1; return 0; }\n"
    where = project(tmp_path / "app", {"a.c": text})
    answer = result(where, name="g1.x")
    assert [seen(site)[0] for site in answer["sites"]] == ["1?", "9?"]
    many = text.replace("put(char *p) {", "put(char *p) { p = p ? p : other();")
    answer = result(project(tmp_path / "many", {"a.c": many}), name="g1.x")
    assert [seen(site)[0] for site in answer["sites"]] == ["9?"]
    assert ["a.c:1"] in [gap["at"] for gap in answer["gaps"]]


def test_a_neighbour_in_an_array_is_a_whole_object(tmp_path):
    where = project(tmp_path / "app", {"a.c": START + "struct s t[4];\nvoid f(int i) { struct s *a = &t[i], *b = a + 1; *b = g; }\n"})
    assert [seen(site)[0] for site in result(where, name="t.x")["sites"]] == ["5"]


def test_one_moved_pointer_leaves_the_other_objects_sure(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "struct m { int n; int p; };\nstruct m g1, g2;\nvoid *pool;\nvoid init(struct m *m) { m->n = 0; }\n"
        "void wipe(void *p) { memset(p, 0, 4); }\nvoid f(int i, struct m *b) {\n init((struct m *)pool + i); init(&g1);\n"
        " wipe(&g1); wipe((char *)&g2 + 4);\n memset((struct m *)pool + i, 0, sizeof *b);\n}\n")})
    assert [seen(site)[0] for site in result(where, name="g1.n")["sites"]] == ["4", "5", "9?"]
    assert [seen(site)[0] for site in result(where, name="g2.n")["sites"]] == ["4?", "5?", "9?"]
    assert [seen(site)[0] for site in result(where, name="struct m.n")["sites"]] == ["4", "5", "9"]


def test_a_table_of_a_type_is_a_first_value(tmp_path):
    where = project(tmp_path / "app", {"a.c": "struct cmd { char *n; int ar; };\nstruct cmd cmds[] = {\n { \"a\", 1 } };\n"})
    answer = trace(where, name="struct cmd.ar")
    assert answer["status"] == "empty" and answer["result"]["initializers"] == ["a.c:2"]


def test_a_macro_that_is_read_in_two_ways_gives_one_site(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "struct s { int n; };\n#ifdef PTR\n#define REF(p) (*(p))\n#else\n#define REF(p) (p)[0]\n#endif\n"
        "void f(struct s *p) { REF(p).n = 1; }\n")})
    assert result(where, name="struct s.n")["counts"] == {"changes": 1, "reads": 0, "not_sure": 0}


def test_a_name_that_two_types_share_is_ambiguous(tmp_path):
    where = project(tmp_path / "app", {
        "srv.c": "struct opt { int port, n; } opt;\nstruct ctx { int n, a; };\n"
                 "void f(struct ctx *c) { opt.port = 1; opt.n = 2; c->n = 3; }\n",
        "cli.c": "struct copt { int host, port; } opt;\nstruct ctx { int n, b; };\nvoid g(struct ctx *c) { opt.port = 4; c->n = 5; }\n"})
    for name in ("opt.port", "struct ctx.n"):
        reply = trace(where, name=name)
        assert reply["status"] == "ambiguous" and len(reply["result"]["candidates"]) == 2
        for option in reply["result"]["candidates"]:
            assert option["changes"] == 1 and len(result(where, name=option["name"])["sites"]) == 1
    assert places(result(where, name="opt.n")) == ["srv.c:3"]


HOOKS = "int n;\ntypedef void (*fn)(int);\nstruct ops { fn x, y; };\nvoid a(int k) { n++; }\nvoid b(int k) { n--; }\n"


@pytest.mark.parametrize("text,callers,complete", [
    ("void run(int i) { static const fn t[] = { a, b }; t[i](1); }\n", ["run"], True),
    ("void run(void) { struct ops o = { a, b }; o.x(1); }\n", ["run"], True),
    ("void run(void) { struct ops o = { b, a }; o.x(1); }\n", [], False),
    ("void in(fn p) { p(1); }\nvoid mid(fn p) { in(p); }\nvoid run(void) { mid(a); }\n", ["in"], True),
    ("fn pick(void) { return a; }\nvoid run(void) { fn p = pick(); p(1); }\n", ["run"], True),
    ("fn pick(void) { return a; }\n", [], False),
    ("void run(int i) { (i ? a : b)(1); }\n", [], False),
    ("void run(struct ops *o) { o->x = a; o->x(1); }\nvoid m(void) { signal(2, a); }\n", ["run"], False),
    ("void z(int) __attribute__((alias(\"a\")));\n", [], False),
    ("void m(void *h) { dlsym(h, \"a\"); }\n", [], False),
    ("void m(void) { __asm__(\"bl a\"); }\n", [], False),
])
def test_callers_through_a_pointer_and_what_hides_one(tmp_path, text, callers, complete):
    answer = result(project(tmp_path / "app", {"a.c": HOOKS + text}), function="a")
    assert [caller["function"] for caller in answer.get("callers", ())] == callers
    assert answer["paths"][0]["complete"] is complete and bool(answer["gaps"]) is not complete


@pytest.mark.parametrize("files,name,callers,complete", [
    ({"hal.c": "__weak void cb(int x) {}\nvoid irq(void) { cb(1); }\n", "main.c": "void cb(int x) {}\n"}, "cb@main.c",
     ["irq"], True),
    ({"a.c": "void a(void) {}\n", "b.cpp": "extern \"C\" void a();\nvoid g() { a(); }\n"}, "a", [], False),
    ({"a.c": "void a(void) {}\n", "start.S": "  bl a\n"}, "a", [], False),
    # Another program's table has the same name.
    ({"a.c": "struct cmd { void (*p)(int); } tbl[] = { { a } };\nvoid a(int x) {}\n"
             "struct cl { struct cmd *c; };\nvoid run(struct cl *c) { c->c->p(1); }\n",
      "b.c": "struct doc { char *t; int k; } tbl[] = { { \"a\", 1 } };\n"}, "a", ["run"], True),
], ids=["weak", "c++", "assembler", "two-tables"])
def test_callers_in_other_files(tmp_path, files, name, callers, complete):
    answer = result(project(tmp_path / "app", files), function=name)
    assert [caller["function"] for caller in answer.get("callers", ())] == callers
    assert answer["paths"][0]["complete"] is complete


def test_a_goto_to_a_label_above_arrives_too(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": "int n;\nvoid f(int a) {\n if (a == 1) goto one;\n if (a == 2) goto two;\n return;\none: done();\ntwo: n++;\n}\n"})
    assert [jump["line"] for jump in result(where, name="n")["sites"][0]["from_goto"]] == [3, 4]


def test_first_values_and_second_definitions_are_named(tmp_path):
    where = project(tmp_path / "app", {"a.c": "int n = 5;\nvoid f(void) { n++; }\n", "b.c": "int n;\n"})
    answer = result(where, name="n")
    assert answer["initializers"] == ["a.c:1"] and "b.c:1" in answer["fields"][0]["note"]


def test_a_huge_file_does_not_hide_the_others(tmp_path):
    where = project(tmp_path / "app", {"a.c": "int n;\nvoid f(void) { n++; }\n", "big.c": "/*" + "x" * (4 << 20) + "*/\n"})
    answer = result(where, name="n")
    assert places(answer) == ["a.c:2"] and answer["gaps"][0]["at"] == ["big.c"]


def test_many_objects_of_one_type_stay_cheap(tmp_path):
    text = "struct s { int x; };\n" + "".join(f"struct s g{k};\n" for k in range(3000))
    text += "".join(f"void f{k}(struct s *p) {{ p->x = {k}; }}\n" for k in range(1000)) + "void run(void) { f1(&g1); }\n"
    where = project(tmp_path / "app", {"a.c": text})
    answer = result(where, name="g7.x")
    assert answer["counts"]["not_sure"] == answer["counts"]["changes"] == 999
    assert "3000 globals have this type" in answer["sites"][0]["why"]
    assert result(where, name="g1.x")["counts"] == {"changes": 1000, "reads": 0, "not_sure": 999}


@pytest.mark.parametrize("name,files", [
    ("g.x", {"a.c": "int *t[2] = { &g.x, &g.y };\nvoid f(int i) { (*t[i])++; }\n"}),
    ("n", {"a.c": "void z(void *b) { struct w { void *p; } w; w.p = b; *(int *)w.p = 1; }\nvoid f(void) { z(&n); }\n"}),
    ("n", {"a.c": "void f(int a) { n++; " + "if (a) { " * 160 + "g.y++;" + " }" * 160 + " }\n"}),
    ("n", {"a.c": "void f(int a) { n++; " + "a @ 1;\n" * 60 + "}\n"}),
    ("g.x", {"a.c": "#if Q == 0\n" + "".join(f"#elif Q == {k}\nvoid f{k}(void) {{ {'g.x' if k == 11 else 'n'}++; }}\n"
                                               for k in range(1, 12)) + "#endif\n"}),
    ("n", {"a.c": "", "b.y": "%%\nrule: { n++; }\n"}),
    ("n", {"a.c": "", "port.S": "  ldr r0, =n\n"}),
    ("n", {"a.c": "void f(void) { __asm__(\"ldr r3, =n\"); }\n"}),
    ("g.x", {"a.c": "void f(int fd) { struct s *p = &g; struct iovec v = { p, 4 }; readv(fd, &v, 1); }\n"}),
    ("g.x", {"a.c": "void f(struct s *p) { lib_fill(p); }\n"}),
    ("n", {"a.c": "", "b.C": "extern int n;\nvoid f() { n++; }\n"}),
    ("n", {"a.c": "", "b.c": "extern int n; void f(void) { n++; }".encode("utf-16")}),
    ("struct s.x", {"a.c": "#define MAX(a, b) ((a) > (b) ? (a) : (b))\nvoid f(lib_t *q, int i) { q->x = MAX(i, 1); }\n"}),
    ("struct s.x", {"a.c": "#define SET(o, f, v) (o)->f = v\nvoid f(lib_t *q) { SET(q, x, 1); }\n"}),
    ("struct s.x", {"a.c": 'struct { char *n; int at; } opts[] = { { "x", offsetof(struct s, x) } };\n'}),
    ("struct s.x", {"a.c": "void f(void *k, struct s *p) { FreeRTOS_recv(k, p, sizeof *p, 0); }\n"}),
    ("struct s.x", {"a.c": "void f(void *q) { lib(((struct s *)q)); }\n", "b.c": "void f(struct s *p) { p->#x = 1; }\n"}),
    ("ev", {"a.c": "struct epoll_event ev[4];\nvoid f(int i) { ev[i].data.fd = 1; }\n"}),
    ("struct loop.ev", {"a.c": "struct loop { struct epoll_event ev[4]; };\nvoid f(struct loop *l, int i) { l->ev[i].data.fd = 1; }\n"}),
    ("id", {"a.c": "static uuid_t id;\nvoid f(void) { id[0] |= 1; }\n"}),
], ids=["table", "lost", "deep", "unreadable", "branches", "grammar", "assembler", "asm", "iovec", "library", "c++", "utf-16",
        "macro", "made-up", "offset", "freertos", "damaged",
        "library array", "library field", "library typedef"])
def test_a_use_that_was_not_followed_is_never_empty(tmp_path, name, files):
    answer = trace(project(tmp_path / "app", {**files, "a.c": START + files["a.c"]}), name=name)
    assert answer["status"] in ("ok", "unknown") and answer["result"]["gaps"], answer


def test_a_use_of_a_function_that_was_not_followed_is_a_gap(tmp_path):
    where = project(tmp_path / "app", {"a.c": "int n;\nvoid f(int a) { n++; }\nvoid reg(void *);\nvoid m(void) { reg(f); }\n"})
    answer = result(where, function="f")
    assert answer["gaps"][0]["at"] == ["a.c:4"] and answer["paths"][0]["complete"] is False


def test_a_table_that_a_library_gets_can_be_called_from_there(tmp_path):
    text = ("struct ops { void (*x)(int); };\nvoid a(int v) {}\nstruct ops o = { a };\nvoid run(void) { o.x(1); }\n"
            "void m(void) { lib_register(&o); }\n")
    behind = text.replace("lib_register(&o)", "struct { int n; struct ops *p; } d = { 1, &o }; lib_register(&d)")
    for name, given in (("one", text), ("two", text.replace("lib_register(&o)", "run()")), ("three", behind)):
        answer = result(project(tmp_path / name, {"a.c": given}), function="a")
        assert [caller["function"] for caller in answer["callers"]] == ["run"]
        assert answer["paths"][0]["complete"] is (name == "two")
        assert [at for gap in answer["gaps"] for at in gap["at"]] == ([] if name == "two" else ["a.c:5"])


def test_every_change_of_a_local_variable_is_listed(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": "int n, get(int *);\nvoid f(void) {\n int i = 0, st = 0;\n i++;\n get(&st);\n { int st = 5; n = st; }\n"
               " if (i && st) n++;\n}\n"})
    reads = {read["name"]: [step["at"] for step in read["set_by"]]
             for read in result(where, at="a.c:7")["points"][0]["when"][0]["reads"]}
    assert reads == {"i": ["a.c:3", "a.c:4"], "st": ["a.c:3", "a.c:5"]}


@pytest.mark.parametrize("text,command,built", [
    ("#ifdef HAVE\nvoid f(void) { n++; }\n#endif\n", "gcc -include config.h -c a.c", [None]),
    ("#ifdef HAVE\nvoid f(void) { n++; }\n#endif\n", "gcc @flags -c a.c", [None]),
    ("#ifdef linux\nvoid f(void) { n++; }\n#endif\n", "gcc -c a.c", [None]),
    ("#if -1 > 0u\nvoid f(void) { n++; }\n#endif\n", "gcc -c a.c", [None]),
    ("#define Q (0-1)\n#if Q/2 == 0\nvoid f(void) { n++; }\n#endif\n", "gcc -c a.c", [True]),
    ("#define Q 1\n#undef Q\n#ifdef Q\nvoid f(void) { n++; }\n#endif\n", "gcc -c a.c", [None]),
    ('#include "c.h"\nvoid f(void) { INC(); }\n', "gcc -Itwo -c a.c", [True]),
    ('#include "c.h"\nvoid f(void) {\n#ifdef ON\n n++;\n#else\n n--;\n#endif\n}\n', "gcc -Itwo -c a.c", [False, True]),
])
def test_a_build_adds_detail_and_never_a_wrong_no(tmp_path, text, command, built):
    root, commit = project(tmp_path / "app", {
        "a.c": START + text, "one/c.h": "#define ON 1\n#define INC() n++\n", "two/c.h": "#define INC()\n"})
    without = result((root, commit), name="n")
    (root / "compile_commands.json").write_text(
        json.dumps([{"directory": str(root), "file": "a.c", "command": command}]))
    source_trace._projects.clear()
    answer = result((root, commit), name="n")
    assert places(answer) == places(without) and [site.get("built") for site in answer["sites"]] == built


def test_two_half_read_projects_both_finish(port, tmp_path, monkeypatch):
    other = project(tmp_path / "other", {f"{n}.c": f"int g{n};\n" for n in range(9)})
    monkeypatch.setattr(source_trace, "SECONDS", 0)
    waiting = {"seen": port, "g1": other}
    for _ in range(100):
        waiting = {name: where for name, where in waiting.items() if trace(where, name=name)["error"]}
    assert not waiting


@pytest.mark.parametrize("text", [
    "#define A(x) x x x x x x x x\n" + "void f(void) { " + "A(" * 9 + "g;" + ")" * 9 + " }\n",
    "void f(int a) {\n" + "if (a) goto L; else return;\nL: g++;\n" * 3000 + "}\n",
    "void f(int a) { switch (a) {\n" + "".join(f"case {n}: g++;\n" for n in range(9000)) + "} }\n",
    "void f(int a) {\n" + "if (a) return;\ng++;\n" * 9000 + "}\n",
    "void f(int a) { if (" + "&&".join(["a"] * 5000) + ") g++; }\n",
], ids=["macro", "labels", "cases", "exits", "ands"])
def test_a_file_that_is_too_complex_ends_quickly(tmp_path, text):
    where = project(tmp_path / "app", {"a.c": "extern int g;\n" + text, "b.c": "int g;\nvoid h(void) { g = 7; }\n"})
    began = time.monotonic()
    answer = result(where, name="g")
    assert "b.c:2" in places(answer) or answer["page"]["next_cursor"]
    assert len(places(answer)) > 1 or answer["gaps"]
    assert time.monotonic() - began < source_trace.SECONDS


# ---------------------------------------------------------------- the call itself


def test_bad_requests_and_limits_have_stable_codes(port, tmp_path, monkeypatch):
    for request in ({}, dict(name="a", at="b.c:1"), dict(name=""), dict(name=" "), dict(name="x" * 257), dict(name=1),
                    dict(name="a\nb"), dict(at="a.c"), dict(at="a.c:0"), dict(at="a.c:1", kinds="all"),
                    dict(function="f", kinds="all"), dict(name="a", kinds="writes"), dict(name="a", limit=0),
                    dict(name="a", limit=21), dict(name="a", limit=True), dict(name="a", path="../x"),
                    dict(name="a", compile_commands=str(tmp_path / "none.json"))):
        assert trace(port, **request) == source_trace._error("INVALID_ARGUMENTS"), request
    root, commit = port
    assert trace((root, "0" * 40), name="g")["error"]["code"] == "COMMIT_UNAVAILABLE"
    assert trace((tmp_path / "no", commit), name="g")["error"]["code"] == "REPOSITORY_UNAVAILABLE"
    assert trace(port, name="g", path="docs")["error"]["code"] == "PATH_NOT_FOUND"
    assert trace(port, name="g", cursor="1.x")["error"]["code"] == "INVALID_CURSOR"
    monkeypatch.setattr(source_trace, "MAX_BYTES", 100)
    assert trace(port, name="g_port", path="src/stats.h")["error"]["code"] == "TRACE_LIMIT"
    assert not source_trace._projects


def test_too_much_code_names_the_directories_that_fit(tmp_path, monkeypatch):
    size = 1 << 20
    where = project(tmp_path / "app", {
        "big/one/a.c": "int a;" + " " * 2 * size, "big/two/deep/b.c": "int b;" + " " * 3 * size,
        "big/c.c": "int c;" + " " * size, "small/d.c": "int d;" + " " * size, "e.c": "int e;", "notes.txt": "x" * 4 * size})
    monkeypatch.setattr(source_trace, "MAX_BYTES", 4 * size + 100)
    message = trace(where, name="a")["error"]["message"]
    assert "7 MiB of C code here, and one trace reads at most 4 MiB" in message
    assert "such as big/two (3 MiB), big/one (2 MiB), small (1 MiB). " in message
    assert result(where, name="a", path="big/one")["fields"][0]["name"] == "a"
    # Two directories that do not fit together: the older one goes, when it is not in use any more.
    monkeypatch.setattr(source_trace, "STAYS", 0)
    result(where, name="b", path="big/two")
    assert [item.path for item in source_trace._projects.values()] == ["big/two"]
    result(where, name="d", path="small")
    assert [item.path for item in source_trace._projects.values()] == ["big/two", "small"]
    # One that is still being read stays, and the next one waits for it.
    source_trace._projects.clear()
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        assert trace(where, name="b", path="big/two")["error"]["code"] == "TRACE_NOT_READY"
        time.sleep(0.01)
        assert trace(where, name="a", path="big/one")["error"]["code"] == "TRACE_NOT_READY"
    assert {item.path: item.index is not None for item in source_trace._projects.values()} == {"big/two": True, "big/one": False}
    # Also when one step of it takes longer than such a project may be idle.
    two, one = source_trace._projects.values()
    two.used -= 2 * source_trace.WAITING
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        ready = source_trace.Project.ready

        def slow_step(self, deadline):
            self.used -= 2 * source_trace.WAITING
            return ready(self, deadline)

        patch.setattr(source_trace.Project, "ready", slow_step)
        trace(where, name="b", path="big/two")
        patch.setattr(source_trace.Project, "ready", ready)
        assert trace(where, name="a", path="big/one")["error"]["code"] == "TRACE_NOT_READY"
        assert two in source_trace._projects.values()
    # One that was read while nobody waited stays until somebody asks, or for some time.
    result(where, name="b", path="big/two")
    source_trace.keep_last(60)
    assert trace(where, name="a", path="big/one")["error"]["code"] == "TRACE_NOT_READY"
    result(where, name="b", path="big/two")
    result(where, name="a", path="big/one")
    assert [item.path for item in source_trace._projects.values()] == ["big/one"]


@pytest.fixture
def three(tmp_path, monkeypatch):
    """Two large projects that do not fit in memory together, and a small one that fits with each. The clock can be set."""
    size, ahead = 1 << 10, [0]
    clock = time.monotonic
    monkeypatch.setattr(source_trace.time, "monotonic", lambda: clock() + ahead[0])
    monkeypatch.setattr(source_trace, "MAX_BYTES", 80 * size)
    monkeypatch.setattr(source_trace, "ROOM", 100 << 10)
    source_trace._gone.clear()
    where = {name: project(tmp_path / name, {"a.c": f"int {name}_x;\nvoid f(void) {{ {name}_x++; }}\n" + " " * size * large})
             for name, large in (("one", 50), ("two", 50), ("small", 1))}

    def ask(name):
        reply = source_trace.trace_source(*where[name], repository=name, name=f"{name}_x")
        return "ok" if reply["error"] is None else reply["error"]["message"]

    def wait(seconds):
        ahead[0] += seconds

    return where, ask, wait


def test_a_project_in_use_keeps_its_place_for_a_turn(three):
    _, ask, wait = three
    assert ask("one") == "ok"
    said = ask("two")
    assert "It waits for room in memory: one is in use. It makes room in about 10 min, or in 2 min if nobody asks" in said
    assert "needs about 10 GiB of memory and has 8. " in said and "--source-memory-mb" in said
    # A small one finds room next to it, also while another one waits.
    assert ask("small") == ask("one") == "ok"
    # Someone who asks again and again keeps it, but not for ever.
    for _ in range(5):
        wait(100)
        assert ask("one") == "ok" and "one is in use" in ask("two")
    wait(101)
    assert ask("two") == ask("small") == "ok"
    said = ask("one")
    assert "two is in use" in said and "in about 10 min" in said
    # Nobody asks about it: it goes sooner.
    wait(119)
    assert "two is in use" in ask("one")
    wait(121)
    assert ask("one") == "ok"


def test_a_project_that_made_room_says_so_while_it_is_read_again(three, monkeypatch):
    _, ask, wait = three
    assert ask("one") == "ok"
    wait(121)
    assert ask("two") == "ok"
    wait(121)
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        said = ask("one")
        assert "It was read before, but had to make room for two. To keep them together, this server needs about 10 GiB" in said
        assert "one is being read. To keep" in ask("two")
    assert ask("one") == "ok" and not [key for key in source_trace._gone if "one" in key[0]]


def test_waiting_drops_nothing_and_a_new_commit_does_not_wait_long(three):
    where, ask, wait = three
    assert ask("small") == "ok"
    wait(300)
    assert ask("one") == "ok" and "one is in use" in ask("two")
    assert sorted(item.label for item in source_trace._projects.values() if item.names) == ["one", "small"]
    # The next commit takes the place of the one before after a short time.
    root, old = where["one"]
    (root / "b.c").write_text("int b;\n")
    sample.git(root, "add", "-A")
    sample.git(root, "commit", "-qm", "two")
    where["one"] = root, sample.git(root, "rev-parse", "HEAD")
    assert "one, at another commit or with another build, is in use." in ask("one")
    wait(source_trace.WAITING + 1)
    assert ask("one") == "ok"
    # But not one that nobody has had an answer from, and no commit keeps its place for ever.
    source_trace.keep_last(300)
    new, where["one"] = where["one"], (root, old)
    wait(200)
    assert "in about 7 min, or in 2 min if" in ask("one")
    for _ in range(18):
        where["one"] = new
        assert ask("one") == "ok"
        where["one"] = root, old
        assert "is in use" in ask("one")
        wait(20)
    wait(41)
    assert ask("one") == "ok"


def test_no_more_projects_are_read_at_once_than_allowed(three, tmp_path, monkeypatch):
    where, ask, wait = three
    assert ask("one") == "ok"
    names = [f"n{number}" for number in range(5)]
    for name in names:
        where[name] = project(tmp_path / name, {"a.c": f"int {name}_x;\n" + " " * (35 << 10)})
        assert "one is in use" in ask(name)
    wait(121)
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        patch.setattr(source_trace, "MAX_BYTES", 1 << 30)
        said = [ask(name) for name in names]
    assert sum("until other projects are read" in text for text in said) == 3
    assert sum(item.index is not None and item.names is None for item in source_trace._projects.values()) == 2


@pytest.mark.parametrize("bisect", [False, True])
def test_a_large_project_gets_its_turn_among_smaller_ones(three, tmp_path, bisect):
    where, ask, wait = three
    for name, large in (("a", 38), ("b", 38), ("c", 38), ("large", 70)):
        where[name] = project(tmp_path / name, {"a.c": f"int {name}_x;\n" + " " * (large << 10)})
    others, got, said = ["small"] if bisect else ["a", "b", "c"], [], []
    for turn in range(200 if bisect else 270):
        if bisect:      # Each commit is a new project that fits next to the one before.
            root = where["small"][0]
            (root / "b.c").write_text(f"int b{turn};\n" + " " * (9 << 10))
            sample.git(root, "commit", "-aqm", "next") if turn else sample.git(root, "add", "-A")
            where["small"] = root, sample.git(root, "rev-parse", "HEAD")
        said += [ask(name) for name in others]
        if ask("large") == "ok":
            got.append(turn)
        wait(20)
    assert got and got[0] <= 2 * source_trace.TURN / 20 + 5, got
    assert any("It waits until large is read, which has waited for a long time." in text for text in said)
    assert said.count("ok") > len(said) / 3


def test_a_project_that_was_given_up_waits_anew(three):
    _, ask, wait = three
    assert ask("one") == "ok" and "one is in use" in ask("two")
    waits, = [item for item in source_trace._projects.values() if item.waits]
    before = waits.began
    wait(100)
    assert ask("one") == "ok" and "one is in use" in ask("two") and waits.began == before
    wait(source_trace.STAYS + 1)
    source_trace.keep_last(0)
    for item in source_trace._projects.values():
        item.since, item.kept = source_trace.time.monotonic(), source_trace.time.monotonic() + 60
    assert "one is in use" in ask("two") and waits.began > before + 200


@pytest.mark.parametrize("same", [2, 3])
def test_several_commits_of_one_project_leave_a_turn_for_another(three, same):
    where, ask, wait = three
    root, first = where["one"]
    commits = [first]
    for number in range(1, same):
        (root / "b.c").write_text(f"int b{number};\n")
        sample.git(root, "add", "-A")
        sample.git(root, "commit", "-qm", "next")
        commits.append(sample.git(root, "rev-parse", "HEAD"))
    got = Counter()
    for _ in range(400):
        for commit in commits:
            where["one"] = root, commit
            got[commit] += ask("one") == "ok"
        got["two"] += ask("two") == "ok"
        wait(20)
    assert min(got[name] for name in (*commits, "two")) > 20, got


def test_a_long_step_of_one_project_does_not_make_the_others_look_unused(three, monkeypatch):
    _, ask, wait = three
    monkeypatch.setattr(source_trace, "MAX_BYTES", 1 << 30)
    monkeypatch.setattr(source_trace, "SECONDS", 0)
    ask("one"), ask("two")
    one, two = source_trace._projects.values()
    load = source_trace.Project.load
    one.index = None

    def slow(self):
        wait(45)
        load(self)

    monkeypatch.setattr(source_trace.Project, "load", slow)
    assert ask("one") != "ok"
    assert two.until(one) > source_trace.time.monotonic()
    monkeypatch.setattr(source_trace.Project, "load", load)
    assert "until other projects are read" in ask("small")


def test_the_time_in_the_message_counts_all_that_have_to_go(three, tmp_path):
    where, ask, wait = three
    for name, large in (("m", 25), ("large", 75)):
        where[name] = project(tmp_path / name, {"a.c": f"int {name}_x;\n" + " " * (large << 10)})
    assert ask("one") == "ok"
    for _ in range(5):
        wait(110)
        ask("one")
    assert ask("m") == "ok"
    assert "m is in use. It makes room in about 10 min, or in 2 min if" in ask("large")
    wait(400)
    assert ask("large") == "ok"


def test_a_project_that_waits_drops_nothing_however_many_there_are(three, tmp_path):
    where, ask, wait = three
    for number in range(source_trace.MAX_PROJECTS - 1):
        where[f"n{number}"] = project(tmp_path / f"n{number}", {"a.c": f"int n{number}_x;\n"})
    assert ask("one") == "ok"
    for number in range(source_trace.MAX_PROJECTS - 1):
        assert ask(f"n{number}") == "ok"
    assert "one is in use" in ask("two")
    ready = [item.label for item in source_trace._projects.values() if item.names]
    assert len(ready) == source_trace.MAX_PROJECTS
    # A small one that fits takes the place of a small one, and not of the large one.
    assert ask("small") == ask("one") == "ok" and "n0" not in [item.label for item in source_trace._projects.values()]


def test_a_function_from_outside_the_project_has_callers(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "#include <lib.h>\nint lib_read(void *p, int n);\nstatic int (*g_reader)(void *, int) = lib_read;\n"
        "int get(void *p) {\n    if (p)\n        return lib_read(p, 4);\n    return 0;\n}\n")})
    found = trace(where, function="lib_read")
    assert found["status"] == "ok"
    caller, = found["result"]["callers"]
    assert (caller["at"], caller["function"], caller["arguments"]) == ("a.c:6", "get", ["p", "4"])
    assert caller["when"][0]["text"] == "p"
    assert found["result"]["gaps"][0]["at"] == ["a.c:3"]
    assert trace(where, function="lib_write")["status"] == "unknown"


def test_callers_of_an_outside_function_that_were_not_read_are_named(tmp_path):
    call = "int one{0}(void) {{ return lib_go({0}); }}\n"
    where = project(tmp_path / "app", {"a.c": call.format(1), "sub/c.c": call.format(2), "b.cc": call.format(3)})
    found = result(where, function="lib_go")
    assert [row["at"] for row in found["callers"]] == ["a.c:1", "sub/c.c:1"]
    assert [gap["at"] for gap in found["gaps"]] == [["b.cc:1"]]
    for name in ("lib_go", "one2"):
        found = result(where, function=name, path="sub")
        assert {"why": "only this directory was read, so uses outside it are missing", "at": ["sub"]} in found["gaps"]


def test_lines_about_the_same_field_of_another_object_are_named(tmp_path):
    # PostgreSQL: a table of compiled expressions, and one that is compiled on the stack first.
    where = project(tmp_path / "app", {"a.c": (
        "struct re { int magic; };\nstruct slot { struct re re; };\nstatic struct slot table[4];\n"
        "static void compile(struct re *re) {\n    re->magic = 7;\n}\n"
        "void add(int at) {\n    struct slot made;\n    compile(&made.re);\n    table[at] = made;\n}\n")})
    found = result(where, name="magic")
    assert places(found) == ["a.c:10"]
    gap, = [gap for gap in found["gaps"] if "other objects" in gap["why"]]
    assert gap["at"] == ["a.c:5"] and gap["why"].endswith("ask for struct slot.re.magic"), gap
    assert "a.c:5" in places(result(where, name="struct slot.re.magic"))
    assert not [gap for gap in result(where, name="table.re.magic")["gaps"] if "other objects" in gap["why"]]
    # Two fields fit, and an object on the stack is a third one.
    where = project(tmp_path / "three", {"a.c": (
        "struct count { int sent; };\nstatic struct count g_count;\nstruct other { int sent; };\nvoid a(struct other *o) {\n"
        "    struct count here;\n    here.sent = 1;\n    g_count.sent = 2;\n    o->sent = 3;\n}\n")})
    found = trace(where, name="sent")
    assert found["status"] == "ambiguous"
    assert [row["name"] for row in found["result"]["candidates"]] == ["struct count.sent", "g_count.sent", "struct other.sent"]
    where = project(tmp_path / "guess", {"a.c": (
        "struct re { int magic; };\nstatic struct re g_re;\nvoid use(struct re *re) {\n    re->magic = 7;\n    g_re.magic = 1;\n}\n")})
    found = result(where, name="magic")
    assert sorted(places(found)) == ["a.c:4", "a.c:5"] and not [gap for gap in found["gaps"] if "other objects" in gap["why"]]
    # Capitals make another field, and a file in the name makes it the variable alone.
    where = project(tmp_path / "two", {"a.c": (
        "struct load { int Z; } g_load;\nstruct parse { int z; int count; };\nstatic int count;\n"
        "void f(struct parse *p) {\n    g_load.Z = 1;\n    p->z = 2;\n    p->count = 3;\n    count = 4;\n}\n")})
    assert places(result(where, name="Z")) == ["a.c:5"] and not result(where, name="Z")["gaps"]
    assert "struct parse.count" in result(where, name="count")["gaps"][0]["at"]
    assert not result(where, name="count@a.c")["gaps"]


def test_a_pointer_to_a_function_that_returns_a_type_from_outside_is_followed(tmp_path):
    # Mosquitto: a header of its tests makes ssize_t a type that no file here declares.
    where = project(tmp_path / "app", {"a.c": (
        "intptr_t net_read(int n) { return n; }\nintptr_t web_read(int n) { return n; }\n"
        "static intptr_t one(intptr_t (*via)(int)) { return via(1); }\n"
        "int get(int web) {\n    intptr_t (*via)(int);\n    intptr_t (*all[2])(int);\n"
        "    if (web) { via = web_read; } else { via = net_read; }\n    all[0] = via;\n    return one(via) + all[0](2);\n}\n")})
    found = result(where, function="net_read")
    assert [(row["at"], row.get("through_pointer")) for row in found["callers"]] == [("a.c:3", True), ("a.c:9", True)]
    assert not found["gaps"]
    # The same form, but a call: this file has the function.
    where = project(tmp_path / "call", {"a.c": (
        "int g;\ntypedef void (*step)(int);\nstep pick(int n) { return 0; }\nvoid f(int *p) {\n    pick(*p)(g++);\n}\n")})
    assert places(result(where, name="g")) == ["a.c:5"]


def test_the_shortest_call_of_several_makes_the_path(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "int g;\nstatic void set(void) { g = 1; }\nstatic void via(void) { set(); }\nstatic void step(void) {\n"
        "#ifdef ODD\n    set();\n#endif\n    set();\n}\nint main(void) { step(); via(); return 0; }\n")})
    index = source_index.Index({"a.c": (where[0] / "a.c").read_text()}, None)
    assert {upper[0]: hop[1] for upper, _, hop in index._above(("set", "a.c"))} == {"via": "a.c:3", "step": "a.c:8"}
    assert [step for (name, _), step, _ in index._above(("set", "a.c")) if name == "step"] == [3, 1]


# ---------------------------------------------------------------- several processes


@pytest.fixture
def helpers(monkeypatch):
    """Read every project in several processes, however small it is. Return those that were started."""
    started, real = [], source_read.Reader

    def start(*args):
        started.append(real(*args))
        return started[-1]

    monkeypatch.setattr(source_read, "Reader", start)
    monkeypatch.setattr(source_read, "LEAST", 0)
    monkeypatch.setattr(source_read, "cores", lambda: 3)
    return started


def everything(index):
    """All that an index knows, for a comparison."""
    rows = [(field, row.path, row.line, row.kind, row.sure, row.why, row.method, row.expr, row.built, row.function.name,
             row.access.guards, row.access.when, row.access.value) for field, found in index.rows.items() for row in found]
    seen = {name: [index.unexplained(name, member) for member in (True, False)]
            for name in {field.rpartition(".")[2] for field in index.rows}}
    return rows, seen, index.fields, index.keys, index.unread, index.live, index.loose, index.spoken, index.expanded


@pytest.mark.parametrize("build", [False, True])
def test_several_processes_read_the_same_as_one(fixture, helpers, tmp_path, monkeypatch, build):
    root, _ = fixture
    texts = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix in (".c", ".h", ".def", ".inc"):
            texts[str(path.relative_to(root))] = path.read_text()
    texts["bad.c"] = "int before; void f(void) { before = " + "(" * 400 + "1" + ")" * 400 + "; }"
    texts["over.c"] = "#if A\n" * 6_000 + "int over;\n" + "#endif\n" * 6_000
    # No reading but that of the build has the first condition and the last value together.
    texts["pick.c"] = ("int g_pick;\nvoid pick(int a, int b)\n{\n#ifdef A\n    if (a)\n#else\n    if (b)\n#endif\n"
                       "#ifdef B\n        g_pick = 1;\n#else\n        g_pick = 2;\n#endif\n}\n")
    texts["é.c"] = "/* é */ int g_é; #define X 1\nvoid h(void) { g_é = X; }"
    database = None
    if build:
        shutil.copytree(root, tmp_path / "copy")
        compile_db.main([str(tmp_path / "copy"), "--config", "trace"])
        entries = json.loads((tmp_path / "copy/compile_commands.json").read_text())
        folder = entries[0]["directory"]
        entries.append({"directory": folder, "file": str(tmp_path / "copy/pick.c"), "command": "cc -DA -c pick.c"})
        database = source_index.Build(json.dumps(entries), list(texts))
    many = source_index.Index(texts, database)
    assert [row.line for row in many.rows["g_pick"]] == ([12, 10] if build else [10, 12]) and many.unread == ["over.c"]
    assert len(helpers) == 1 and helpers[0].process.returncode is not None
    monkeypatch.setattr(source_read, "cores", lambda: 1)
    assert everything(many) == everything(source_index.Index(texts, database)) and len(helpers) == 1


def test_a_helper_that_is_killed_costs_one_answer(port, helpers, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        assert trace(port, name="dropped")["error"]["code"] == "TRACE_NOT_READY"
    helpers[0].process.kill()
    assert trace(port, name="dropped")["error"]["code"] == "TRACE_STOPPED"
    assert trace(port, name="dropped")["status"] == "ok" and len(helpers) == 2


@pytest.mark.parametrize("steps", [1, 4, 6, 10, 14])
def test_a_project_that_is_dropped_half_read_frees_its_memory_at_once(port, monkeypatch, steps):
    """While the next one is read, nothing collects what still hangs together."""
    left = iter(range(steps))

    class Clock:
        """The time of the call is up after so many steps of reading."""
        def __getattr__(self, name):
            return getattr(time, name)

        def monotonic(self):
            reading = sys._getframe(1).f_code.co_name == "ready" and not gc.isenabled()
            return time.monotonic() + (1e6 if reading and next(left, None) is None else 0)

    gc.collect()
    monkeypatch.setattr(source_trace, "time", Clock())
    assert trace(port, name="dropped")["error"]["code"] == "TRACE_NOT_READY"
    monkeypatch.undo()
    gc.collect()            # as after every call. What the project itself holds stays.
    gc.disable()
    try:
        (key, known), = source_trace._projects.items()
        index = weakref.ref(known.index)
        assert known.names is None and index() is not None
        source_trace._forget(key, known)
        del known
        assert index() is None
    finally:
        gc.enable()


def test_a_project_that_is_dropped_while_it_is_read_ends_its_helper_after_that(port, helpers, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(source_trace, "SECONDS", 0)
        trace(port, name="dropped")
    known, = source_trace._projects.values()
    with known.lock:
        known.close()
        assert helpers[0].process.poll() is None
    known.dropped = False       # as if the call that has it now had looked at this before
    real = source_trace.check

    def check(fine, *code):
        known.dropped = True
        real(fine, *code)

    monkeypatch.setattr(source_trace, "check", check)
    with pytest.raises(source_trace.SourceError):
        known.ready(time.monotonic())
    assert helpers[0].process.returncode is not None


def test_a_killed_worker_is_told_from_one_that_fails(port, helpers, monkeypatch):
    texts = {f"{number}.c": f"int g{number};" for number in range(400)}
    for end, killed in (("os.kill(os.getpid(), 9)", True), ("os._exit(1)", False)):
        body = (f"import os\nfrom commands import source_index, source_read\n"
                f"source_index.Index.lex = lambda self, path: {end}\nraise SystemExit(source_read.main())")
        with monkeypatch.context() as patch:
            real = subprocess.Popen
            patch.setattr(source_read.subprocess, "Popen", lambda command, **more: real([sys.executable, "-c", body], **more))
            with pytest.raises(source_read.Ended) as ended:
                source_index.Index(texts, None)
        assert ended.value.killed is killed


def test_a_helper_that_cannot_start_costs_time_but_no_answer(port, helpers, monkeypatch):
    def refuse(*_, **__):
        raise OSError("no process left")

    monkeypatch.setattr(source_read, "Reader", refuse)
    assert trace(port, name="dropped")["status"] == "ok"


def test_the_limits_follow_the_container(monkeypatch):
    files = {"memory.max": "1073741824\n", "cpu.max": "150000 100000\n"}
    monkeypatch.setattr(source_read, "allowed", lambda *names: next((files[name].strip() for name in names if name in files), ""))
    assert source_trace._most() == 1073741824 // source_trace.ROOM
    monkeypatch.setattr(source_read.os, "sched_getaffinity", lambda _: range(6))
    assert source_read.cores() == 2
    files.update({"memory.max": "max", "cpu.max": "max 100000"})
    assert source_trace._most() > 1 << 20 and source_read.cores() == 6


def test_a_project_that_makes_room_leaves_no_process_behind(port, helpers, tmp_path, monkeypatch):
    monkeypatch.setattr(source_trace, "SECONDS", 0)
    monkeypatch.setattr(source_trace, "WAITING", 0)
    trace(port, name="dropped")
    first = helpers[0].process.pid
    for name in ("one", "two"):
        trace(project(tmp_path / name, {"a.c": "int g;\n"}), name="g")
    assert len(helpers) == 3 and helpers[0].process.returncode is not None
    with pytest.raises(ProcessLookupError):
        for _ in range(100):        # its workers are gone too
            os.killpg(first, 0)
            time.sleep(0.05)
    for helper in helpers:
        helper.close()


def test_a_missing_submodule_is_looked_for_again_without_reading_everything(fixture, tmp_path, monkeypatch):
    root, commit = fixture
    alone = tmp_path / "alone"
    subprocess.run(["git", "clone", "-q", str(root), str(alone)], check=True, timeout=60)
    monkeypatch.setattr(source_trace, "RECHECK", 0)
    result((alone, commit), name="g_link.stats.errors")
    first, = source_trace._projects.values()
    time.sleep(0.01)
    result((alone, commit), name="g_link.stats.errors")
    assert list(source_trace._projects.values()) == [first]


def test_sharing_keeps_values_and_types_apart():
    facts = source_c.Facts("a.c")
    facts.named = {("a", 1000)}         # one, because the order of more is not the same each time
    leave = source_c.Exit("goto", 5000, (1, 2), None, -1, ())
    facts.functions = [("x", (1, True)), ("x", (True, 1)), "".join(("lo", "ng")), ("long", (1, True)), leave, ("goto", 5000)]
    facts.enums = {"e": [("x", (1, True))]}
    before = repr(facts.__dict__)
    source_c.share(facts)
    assert repr(facts.__dict__) == before and type(facts.functions[4]) is source_c.Exit
    assert facts.functions[0] is facts.enums["e"][0] and facts.functions[2] is facts.functions[3][0]


def test_tokens_are_the_same_whichever_way_they_are_read():
    text = "int a, ab;\n#if A\nint a = 1; /* a */\n#define a 2\nchar *s = \"a\";\n#endif\nint aa = a;"
    source = source_c.Source("a.c", text)
    for kind, tokens, _, _ in source.items:
        if kind == "text":
            every = list(tokens)
            assert len(tokens) == len(every) and [tokens[n] for n in range(len(every))] == every
            assert tokens[-1] == every[-1] and tokens[1:3] == every[1:3] and tokens[2:1] == [] and tokens[-2:] == every[-2:]
            assert all(text[start:end] == word for word, _, start, end, _ in every)
            with pytest.raises(IndexError):
                tokens[len(every)]
    found = [(tokens[place], bool(when)) for tokens, place, when in source.find("a")]
    assert [(token[1], when) for token, when in found] == [(1, False), (3, True), (7, False)]


def test_a_long_first_read_goes_on_over_several_calls(port, monkeypatch):
    monkeypatch.setattr(source_trace, "SECONDS", 0)
    codes = []
    for _ in range(100):
        reply = trace(port, name="dropped")
        if reply["error"] is None:
            break
        codes.append(reply["error"]["code"])
    assert set(codes) == {"TRACE_NOT_READY"} and len(codes) > 2 and reply["status"] == "ok"
    assert trace(port, name="seen")["status"] == "ok"


def test_only_the_newest_projects_stay_in_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(source_trace, "MAX_PROJECTS", 2)
    for name in ("one", "two", "three"):
        where = project(tmp_path / name, {"a.c": f"int {name};\nvoid f(void) {{ {name}++; }}\n"})
        assert places(result(where, name=name)) == ["a.c:2"]
    assert len(source_trace._projects) == source_trace.MAX_PROJECTS == 2


def test_a_path_limits_what_is_read(port):
    answer = result(port, name="g_port", path="src/stats.h", kinds="all")
    assert answer["coverage"]["files"] == 1 and answer["coverage"]["path"] == "src/stats.h"


def test_the_command_line_prints_one_answer(port):
    root, commit = port
    command = [sys.executable, "-B", "-E", "-s", "-S", "-m", "commands.source_trace", "--repo", str(root),
               "--repository", "app", "--commit", commit]
    done = subprocess.run([*command, "--name", "drops"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stderr == ""
    asked = {"repository": "app", "commit": commit, "name": "drops"}
    assert answers.check(json.loads(done.stdout)) == source_answer.traced(source_trace.trace_source(root, **asked), asked)
    done = subprocess.run([*command, "--name", "a", "--name", "b"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and "only once in a call" in done.stderr
    assert answers.check(json.loads(done.stdout))["error"]["code"] == "INVALID_ARGUMENTS"


# ---------------------------------------------------------------- what a build says about #if


def test_a_build_never_calls_code_unbuilt_when_it_cannot_tell():
    texts = {
        "conf.h": "#ifndef USE_A\n#define USE_A 1\n#endif\n#define ANY (USE_A || USE_B)\n",
        "a.c": ('#include <stdint.h>\n#include "conf.h"\n#include "made_by_configure.h"\nint g;\nvoid f(void) {\n'
                "#if USE_A\n g = 1;\n#endif\n#if ANY\n g = 2;\n#endif\n#ifdef UINT64_MAX\n g = 3;\n#endif\n"
                "#if HAVE_THING\n g = 4;\n#endif\n#if defined(OFF)\n g = 5;\n#endif\n#if LEVEL > 2\n g = 6;\n#endif\n}\n"),
        "b.c": "extern int g;\nvoid h(void) { g = 7; }\n"}
    database = [{"directory": "/w", "file": "a.c", "arguments": ["cc", "-DLEVEL=2", "-UOFF", "-c", "a.c"]}]
    index = source_index.Index(texts, source_index.Build(json.dumps(database), list(texts)))
    built = {row.access.value: row.built for row in index.rows["g"]}
    assert built == {"1": True, "2": True, "3": None, "4": None, "5": False, "6": False, "7": False}


def test_a_counter_that_two_programs_can_reach_starts_in_the_one_that_has_it(tmp_path):
    where = project(tmp_path / "app", {
        "lib/send.h": "#ifdef SERVER\nextern int lost;\n#define LOST() (lost++)\n#else\n#define LOST()\n#endif\nint send_one(int n);\nint each(int n);\n",
        "lib/send.c": "#include \"send.h\"\nint send_one(int n) { if (n > 9) { LOST(); return 1; } return 0; }\n",
        "a/client.c": "#include \"../lib/send.h\"\nint main(void) { send_one(1); send_one(2); send_one(3); return send_one(4); }\n",
        "src/count.c": "int lost;\nint ready;\nvoid show(void) { printf(\"%d\", ready); }\n",
        "src/server.c": ("#include \"../lib/send.h\"\nint each(int n) { return send_one(n); }\n"
                         "int main(void) { show(); return each(1); }\n")})
    answer = result(where, name="lost")
    assert places(answer) == ["lib/send.c:2"] and answer["note"] == source_trace.COUNTED
    path, = answer["paths"]
    assert path["chains"][0][0] == {"function": "main", "file": "src/server.c", "calls_at": "src/server.c:3"}
    assert not any(hop["file"].startswith("a/") for chain in path["chains"] for hop in chain)
    assert "note" not in result(where, name="lost", kinds="reads")


def test_a_key_whose_value_is_not_known_leads_to_its_place(tmp_path):
    where = project(tmp_path / "app", {
        "a.c": ("int n_lost, n_sent;\nvoid f(void) { n_lost++; }\nvoid report(void)\n{\n  char buf[9];\n  int last = n_sent;\n  put(\"$SYS/sent\", last);\n"
                "  last = n_lost;\n  snprintf(buf, 9, \"%d\", last);\n  put(\"$SYS/lost\", buf);\n}\n")})
    answer = trace(where, name="$SYS/lost")
    assert answer["status"] == "unknown" and "a.c:10" in answer["result"]["note"]
    assert answer["result"]["similar"][0] == "n_lost"
    nothing = trace(where, name="$SYS/gone")
    assert nothing["status"] == "unknown" and nothing["result"]["note"].startswith("No global") and "similar" not in nothing["result"]


# --- What the program of a path is, where that is not plain ---

GO = "int go(void) { return 1; }\n"
CALL_GO = "int go(void);\nint main(void) { return go(); }\n"


def starts(where, name):
    path, = result(where, function=name)["paths"]
    return [(chain[0]["function"], chain[0]["file"]) for chain in path["chains"]], path["complete"], path.get("only_from_tests", False)


@pytest.mark.parametrize("condition", ["#ifdef STANDALONE", "#ifndef NOPE", "#ifdef LATEST"])
def test_a_file_with_an_optional_main_still_belongs_to_the_real_program(tmp_path, condition):
    where = project(tmp_path / "app", {"src/server.c": CALL_GO, "src/util.c": f"{GO}{condition}\nint main(void) {{ return go(); }}\n#endif\n"})
    assert starts(where, "go") == ([("main", "src/server.c"), ("main", "src/util.c")], True, False)


def test_a_program_whose_main_has_a_condition_is_not_taken_for_a_test(tmp_path):
    where = project(tmp_path / "app", {"src/server.c": f"#ifdef HAVE_DOMAIN_SOCKETS\n{CALL_GO}#endif\n", "tool.c": CALL_GO, "src/go.c": GO})
    assert set(starts(where, "go")[0]) == {("main", "src/server.c"), ("main", "tool.c")}


@pytest.mark.parametrize("entry", ["wmain", "plugin_init"])
def test_an_entry_that_no_program_is_known_to_have_is_shown_last(tmp_path, entry):
    where = project(tmp_path / "app", {"srv.c": f"int go(void);\nint {entry}(void) {{ return go(); }}\n", "tool.c": CALL_GO, "go.c": GO})
    assert starts(where, "go") == ([("main", "tool.c"), (entry, "srv.c")], True, False)


def test_a_path_through_a_file_of_another_program_is_never_complete(tmp_path):
    where = project(tmp_path / "app", {
        "client.c": "int read_one(void);\nint main(void) { return read_one(); }\n", "lib/read.c": "int handle(void);\nint read_one(void) { return handle(); }\n",
        "lib/handle.c": "int handle(void) { return 0; }\n", "src/handle.c": "int go(void);\nint handle(void) { return go(); }\nint note(void) { return 2; }\n",
        "src/server.c": "int note(void);\nint main(void) { return note(); }\n", "src/go.c": GO})
    # The client has the other handle(), and the server never calls this one.
    assert starts(where, "go") == ([("main", "client.c")], False, False)


def test_code_for_another_system_is_shown_although_a_stub_is_nearer(tmp_path):
    where = project(tmp_path / "app", {"src/main.c": "int wait1(void);\nint near(void);\nint main(void) { return wait1() + near(); }\n",
                                       "src/near.c": "int go(void);\nint near(void) { return go(); }\n", "src/stub.c": "int wait1(void) { return 0; }\n",
                                       "os/linux.c": "int go(void);\nint wait1(void) { return go(); }\n", "go.c": GO})
    assert starts(where, "go") == ([("main", "src/main.c")] * 2, True, False)


def test_the_path_from_main_is_found_behind_many_other_callers(tmp_path):
    wrappers = "".join(f"int w{number:02}(void) {{ return go(); }}\n" for number in range(12))
    where = project(tmp_path / "app", {"main.c": "int w11(void);\nint main(void) { return w11(); }\n", "w.c": "int go(void);\n" + wrappers, "go.c": GO})
    chains, complete, _ = starts(where, "go")
    assert chains[0] == ("main", "main.c") and len(chains) == 3 and not complete


def test_callers_in_a_circle_are_not_called_tests(tmp_path):
    circle = "".join(f"int l{at}(int n) {{ return n ? l{(at + 1) % 6}(n - 1) + l{(at + 2) % 6}(n - 1) : pub(); }}\n" for at in range(6))
    where = project(tmp_path / "app", {"main.c": "int pub(void);\nint other(void);\nint main(void) { return other(); }\n",
                                       "pub.c": "int pub(void) { return 1; }\nint other(void) { return 2; }\n", "plugins/p.c": "int pub(void);\n" + circle})
    chains, complete, tests = starts(where, "pub")
    assert chains and chains[0][1] == "plugins/p.c" and not complete and not tests
    assert not any(hop["function"] == "pub" for chain in result(where, function="pub")["paths"][0]["chains"] for hop in chain[:-1])


def test_what_was_asked_before_does_not_change_an_answer(tmp_path):
    """A test links the plugin, so its files are in a program as soon as somebody asks for what only tests call."""
    where = project(tmp_path / "app", {
        "main.c": "int tick(void);\nint mine(void);\nint main(void) { return tick() + mine(); }\n", "tick.c": "int (*hook)(void);\nint tick(void) { return hook(); }\n",
        "go.c": GO + "int lonely(void) { return 2; }\nint mine(void) { return 3; }\n",
        "plugin/p.c": "int go(void);\nextern int (*hook)(void);\nstatic int on_tick(void) { return go(); }\nint plugin_init(void) { hook = on_tick; return 0; }\n",
        "test/t.c": "int plugin_init(void);\nint lonely(void);\nint main(void) { return plugin_init() + lonely(); }\n"})
    before = result(where, function="go")["paths"]
    assert any(hop["file"] == "plugin/p.c" for chain in before[0]["chains"] for hop in chain)
    assert starts(where, "lonely") == ([("main", "test/t.c")], False, True)
    assert result(where, function="go")["paths"] == before


def test_a_function_that_only_tests_reach_is_not_shown_with_a_path_of_another_program(tmp_path):
    """The tool has a stub of store(). The server calls the real one, so its path cannot lead to the stub."""
    where = project(tmp_path / "app", {
        "server.c": "int store(void);\nint main(void) { return store(); }\n", "store.c": "int store(void) { return 1; }\n",
        "tool/tool.c": "int other(void);\nint main(void) { return other(); }\n",
        "tool/stub.c": "int store(void) { return 0; }\nint other(void) { return 2; }\n",
        "test/t.c": "int store(void);\nint main(void) { return store(); }\n"})
    path, = result(where, function="store@tool/stub.c")["paths"]
    assert path["only_from_tests"] and {chain[0]["file"] for chain in path["chains"]} == {"test/t.c"}


def test_only_one_of_two_mains_can_be_in_a_program(tmp_path):
    """Both sides of an #else have a main(), so this file is a program in every build."""
    where = project(tmp_path / "app", {
        "a.c": "int go(void);\nint shared(void) { return 1; }\n#ifdef WIN32\nint main(void) { return go(); }\n#else\nint main(int n) { return go(); }\n#endif\n",
        "b.c": "int shared(void);\nint go(void);\nint main(void) { return shared() + go(); }\n", "go.c": GO})
    index = source_index.Index({name: (where[0] / name).read_text() for name in ("a.c", "b.c", "go.c")})
    assert sorted(index.programs("a.c")) == ["a.c"] and sorted(index.programs("go.c")) == ["a.c", "b.c"]


def test_an_example_and_an_optional_main_come_after_the_program(tmp_path):
    calls = "".join(f"int c{number}(void) {{ return go(); }}\n" for number in range(4))
    main = "int c0(void);\nint main(void) { return c0(); }\n"
    where = project(tmp_path / "app", {"example.c": main, "deep/er/server.c": main, "calls.c": f"int go(void);\n{calls}#ifdef ALONE\n{main}#endif\n", "go.c": GO})
    chains, complete, _ = starts(where, "go")
    assert chains[0] == ("main", "deep/er/server.c") and not complete


# --- Counters, keys and pages ---


@pytest.mark.parametrize("code, counts", [
    ("int n;\nvoid f(void) { n++; }\n", True), ("int n;\nvoid f(void) { n = n + 1; }\n", True), ("int n;\nvoid f(void) { __sync_fetch_and_add(&n, 1); }\n", True),
    ("int n;\nvoid f(void) { InterlockedIncrement(&n); }\n", True), ("int n;\nvoid f(void) { InterlockedExchange(&n, 0); }\n", False),
    ("int n;\nvoid f(void) { sync_address(&n); }\n", False),
    ("int n;\nvoid f(void) { n |= 4; }\n", False), ("char *n;\nvoid f(int a) { n += a; }\n", False)])
def test_only_a_counter_gets_the_note_on_what_is_not_counted(tmp_path, code, counts):
    assert ("changes the counter" in result(project(tmp_path / "app", {"a.c": code}), name="n").get("note", "")) is counts


def test_a_key_in_the_code_leads_to_what_its_own_statement_reads(tmp_path):
    where = project(tmp_path / "app", {"a.c": (
        "int n_sent, n_lost;\nvoid flush(void) { }\nvoid report(void)\n{\n  put(\"$SYS/sent\", fmt(n_sent));\n  put(\"$SYS/Lost\",\n      fmt(n_lost));\n"
        "  put(\"flush\", fmt(n_sent));\n}\n/* put(\"$SYS/old\", 1) */\n")})
    lost = trace(where, name="$sys/lost")["result"]
    assert "a.c:6" in lost["note"] and lost["similar"][0] == "n_lost"
    assert "a.c" not in trace(where, name="$SYS/old")["result"]["note"]
    assert "a.c:8" in trace(where, name="flush")["result"]["note"]


def test_the_name_of_a_function_in_a_table_of_commands_is_a_function(tmp_path):
    where = project(tmp_path / "app", {"a.c": "void flush(void) { }\nstruct { char *name; void (*run)(void); } commands[] = {{\"flush\", flush}};\n"})
    assert trace(where, name="flush")["result"]["note"].startswith("This is a function")


def test_of_many_places_of_a_text_the_ones_with_a_value_come_first(tmp_path):
    places = "".join(f"void h{number}(void) {{ help(\"k.y\"); }}\n" for number in range(6))
    where = project(tmp_path / "app", {"a.c": f"int n_lost;\n{places}void report(void) {{ put(\"k.y\", fmt(n_lost)); }}\n"})
    answer = trace(where, name="k.y")["result"]
    assert "at a.c:8, " in answer["note"] and "2 more places" in answer["note"] and answer["similar"][0] == "n_lost"


def test_a_page_of_another_build_is_refused(tmp_path):
    root, commit = project(tmp_path / "app", {"a.c": "int n;\nvoid f(void)\n{\n#ifdef F\n  n++;\n#else\n  n--;\n#endif\n}\n"})

    def build(flag):
        (root / "compile_commands.json").write_text(json.dumps([{"directory": str(root), "file": "a.c", "command": f"cc {flag} -c a.c"}]))

    build("-DF")
    cursor = result((root, commit), name="n", limit=1)["page"]["next_cursor"]
    assert trace((root, commit), name="n", limit=1, cursor=cursor)["status"] == "ok"
    build("-UF")
    assert trace((root, commit), name="n", limit=1, cursor=cursor)["error"]["code"] == "BUILD_CHANGED"
    (root / "compile_commands.json").unlink()
    assert trace((root, commit), name="n", limit=1, cursor=cursor)["error"]["code"] == "BUILD_CHANGED"
    assert trace((root, commit), name="n", limit=2, cursor=cursor)["error"]["code"] == "INVALID_CURSOR"
