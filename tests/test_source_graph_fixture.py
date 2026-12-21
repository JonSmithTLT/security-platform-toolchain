"""The source-graph fixture: deterministic build, compiler oracle against the frozen key, evaluator scores."""

import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "source-graph"


def load(name):
    spec = importlib.util.spec_from_file_location(f"source_graph_{name}", FIXTURE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder, compile_db, oracle, evaluate, check_key = (
    load(n) for n in ("build_fixture", "compile_db", "oracle", "evaluate", "check_key"))
KEY = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
COMMITS = json.loads((FIXTURE / "commits.json").read_text(encoding="utf-8"))
CONFIGS = sorted(KEY["configs"])
NEEDS_GIT = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def source_lines(path):
    if path.startswith("lib/tally/"):
        return (FIXTURE / "tally" / path[len("lib/tally/"):]).read_text(encoding="utf-8").splitlines()
    return (FIXTURE / "main" / path).read_text(encoding="utf-8").splitlines()


def line_text(path, line):
    return source_lines(path)[line - 1]


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True,
                          timeout=60).stdout.strip()


# ---------------------------------------------------------------- builder and compile database


@NEEDS_GIT
def test_builder_gives_the_recorded_commits_every_time(tmp_path):
    first = builder.build(tmp_path / "one")
    second = builder.build(tmp_path / "two")
    assert first == second == COMMITS
    repo = tmp_path / "one"
    assert git(repo, "rev-list", "--reverse", "HEAD").split() == COMMITS["main"]
    assert git(repo, "rev-parse", "HEAD:lib/tally") == COMMITS["tally"][0]
    assert git(repo / "lib/tally", "rev-parse", "HEAD") == COMMITS["tally"][0]
    assert git(repo, "submodule", "status") == f"{COMMITS['tally'][0]} lib/tally (heads/main)"
    assert git(repo, "status", "--porcelain", "--ignored") == ""
    assert git(repo / "lib/tally", "status", "--porcelain", "--ignored") == ""
    tracked = set(git(repo, "ls-files").split()) | {
        "lib/tally/" + name for name in git(repo / "lib/tally", "ls-files").split()}
    layout = tmp_path / "plain"
    builder.main([str(layout), "--no-git"])
    plain = {p.relative_to(layout).as_posix() for p in layout.rglob("*") if p.is_file()}
    assert tracked - {"lib/tally"} == plain | {".gitmodules"}


def test_builder_refuses_a_folder_with_files(tmp_path):
    (tmp_path / "keep").write_text("x")
    with pytest.raises(SystemExit):
        builder.build(tmp_path)


def test_compile_database_is_one_file_for_every_unit(tmp_path):
    builder.lay_out(tmp_path)
    assert compile_db.CONFIGS == KEY["configs"]
    for config in CONFIGS:
        path = compile_db.write(tmp_path, config)
        assert path == tmp_path / "compile_commands.json"
        entries = json.loads(path.read_text(encoding="utf-8"))
        assert [e["file"] for e in entries] == list(compile_db.UNITS)
        assert "lib/tally/src/tally.c" in compile_db.UNITS
        for entry in entries:
            assert Path(entry["directory"]) == tmp_path.resolve()
            assert (tmp_path / entry["file"]).is_file()
            assert ("-DFX_TRACE" in entry["arguments"]) == (config == "trace")
            assert entry["arguments"][-4:] == ["-c", entry["file"], "-o", entry["output"]]
    assert [p.relative_to(tmp_path) for p in tmp_path.rglob("compile_commands.json")] == [
        Path("compile_commands.json")]


# ---------------------------------------------------------------- the key itself


def test_key_rows_are_well_formed_and_point_at_their_source():
    seen = set()
    for row in KEY["rows"]:
        for config in row["configs"]:
            ident = (config, row["file"], row["line"], row["path"])
            assert ident not in seen, ident
            seen.add(ident)
        assert set(row["configs"]) <= set(CONFIGS)
        assert row["kind"] in ("read", "write", "rmw", "addr", "escape")
        assert ("op" in row) == (row["kind"] == "rmw")
        assert row.get("op") in (None, "inc", "dec", "compound")
        assert ("callee" in row) == ("arg" in row) == (row["kind"] == "escape")
        assert row["method"] in ("direct", "macro", "alias", "global-alias", "type", "join")
        assert row["path"].split(".")[0] in KEY["globals"]
        text = line_text(row["file"], row["line"])
        if row["method"] == "macro":
            assert re.search(r"\b[A-Z][A-Z_]+\(", text), row
        else:
            for name in re.findall(r"[A-Za-z_]\w*", row["expr"]):
                assert re.search(rf"\b{name}\b", text), (name, row)
        if row["method"] in ("direct", "macro"):
            assert row["expr"] == row["path"]
        guard = row["guard"]
        if guard:
            assert guard["kind"] in ("if", "else", "early-exit", "loop", "case", "short-circuit")
            inner = guard["text"]
            if guard["kind"] in ("else", "early-exit"):
                assert inner.startswith("!(") and inner.endswith(")")
                inner = inner[2:-1]
            if guard["kind"] == "case":
                inner = inner.split(") ", 1)[1]
            assert inner in line_text(row["file"], guard["line"]), row
            assert guard["line"] <= row["line"]


def test_key_decoys_labels_paths_and_write_only_list_agree_with_the_rows():
    sites = {(r["file"], r["line"], r["path"]): r for r in KEY["rows"]}
    for decoy in KEY["decoys"]:
        assert (decoy["file"], decoy["line"]) not in {(r["file"], r["line"]) for r in KEY["rows"]}
        text = line_text(decoy["file"], decoy["line"])
        if decoy["path"] is None:
            # Any path at this line: a macro body that names a field through its parameter.
            assert decoy["cause"] == "macro-definition" and text.startswith("#define")
        else:
            assert decoy["path"].split(".")[-1] in text
        if decoy["cause"] == "macro-definition":
            assert "#define" in "\n".join(source_lines(decoy["file"])[decoy["line"] - 2:decoy["line"]])
    written = {r["path"] for r in KEY["rows"] if r["kind"] in ("write", "rmw")}
    read = {r["path"] for r in KEY["rows"] if r["kind"] == "read"}
    assert KEY["write_only"] == sorted(written - read)
    assert "g_store.stats.retries" in KEY["write_only"]
    header = "\n".join(source_lines("include/link.h"))
    for item in KEY["labels"]:
        row = sites[(item["file"], item["line"], item["path"])]
        assert row["kind"] == "read" and row["configs"] == item["configs"]
        text = line_text(item["file"], item["line"])
        assert f'\\"{item["key"]}\\"' in text or (row["method"] == "macro" and f"X({item['key']})" in header)
    for item in KEY["call_paths"]:
        target = sites[(item["site"]["file"], item["site"]["line"], item["site"]["path"])]
        chain = item["chain"]
        assert chain[0] == {"function": "main"} and chain[-1]["function"] == target["function"]
        for step in chain[1:]:
            assert step["edge"] in ("direct", "indirect")


def test_key_hand_written_columns_agree_with_the_source_text():
    assert check_key.problems(KEY) == []
    assert check_key.main([]) == 0


def row_at(file, line, path=None):
    return lambda key: next(r for r in key["rows"] if r["file"] == file and r["line"] == line
                            and (path is None or r["path"] == path))


def label_named(name):
    return lambda key: next(item for item in key["labels"] if item["key"] == name)


def call_step(path, step):
    return lambda key: key["call_paths"][path]["chain"][step]


def setting(find, **fields):
    return lambda key: find(key).update(fields)


def swapping_label_paths(key):
    label_named("reads")(key)["path"] = "g_store.stats.flushes"
    label_named("flushes")(key)["path"] = "g_store.stats.reads"


# Each mutation changes a hand-written column in a copy of the key, and names the reason the check
# must give. The first six are a review's examples.
MUTATIONS = {
    "guard kind if to loop": (setting(row_at("src/link.c", 19), guard={"kind": "loop", "text": "!g_link.up", "line": 18}),
                              "innermost loop"),
    "call line 41 to 40": (setting(call_step(0, 1), line=40), "no direct call to fx_dispatch"),
    "pointer row path": (setting(row_at("src/store.c", 15), path="g_store.stats.reads"),
                         "does not end with the fields after the pointer"),
    "method alias to type": (setting(row_at("src/store.c", 15), method="type"), "method type, but the source gives alias"),
    "label paths swapped": (swapping_label_paths, "label reads: the key's printf argument is g_store.stats.reads"),
    "outer early exit": (setting(row_at("src/link.c", 30), guard={"kind": "early-exit", "text": "!(size == 0)", "line": 22}),
                         "not the last early exit"),
    "guard on a later line": (setting(row_at("src/store.c", 29), guard={"kind": "loop", "text": "i < arg", "line": 29}),
                              "innermost loop"),
    "else for the if arm": (setting(row_at("src/conf.c", 21), guard={"kind": "else", "text": "!(arg != 0)", "line": 20}),
                            "not in the else arm"),
    "short circuit for if": (setting(row_at("src/link.c", 42), guard={"kind": "short-circuit", "text": "arg > 0", "line": 41}),
                             "not the right operand of a short circuit"),
    "case label swapped": (setting(row_at("src/pool.c", 14, "g_pool.stats.used"),
                                   guard={"kind": "case", "text": "switch (up) case 1", "line": 13}),
                           "innermost case label"),
    "guard dropped": (setting(row_at("src/link.c", 13), guard=None), "an early exit comes before the row"),
    "pointee of another type": (setting(row_at("src/store.c", 15), path="g_link.stats.errors"),
                                "g_link.stats is not a store_stats"),
    "pointer member target": (setting(row_at("src/pool.c", 11, "g_pool.stats.used"), path="g_pool.slot.used"),
                              "g_pool.slot is not a pool_stats"),
    "field not in base": (setting(row_at("src/dump.c", 16), configs=["base", "trace"]),
                          "not a field in configuration base"),
    "global alias for alias": (setting(row_at("src/store.c", 19), method="global-alias"), "the source gives alias"),
    "getter row as alias": (setting(row_at("src/main.c", 34), method="alias"), "the source gives join"),
    "macro naming another field": (setting(row_at("src/pool.c", 22), path="g_link.stats.sent", expr="g_link.stats.sent"),
                                   "no macro on the line names the path"),
    "label key": (setting(label_named("tag"), path="g_link.stats.err.size"), "printf argument is g_link.stats.err.tag"),
    "indirect edge for direct": (setting(call_step(1, 1), edge="indirect"), "no indirect call to link_rx"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_key_checks_catch_a_changed_hand_written_column(name):
    mutate, reason = MUTATIONS[name]
    key = copy.deepcopy(KEY)
    mutate(key)
    assert key != KEY
    found = check_key.problems(key)
    assert any(reason in problem for problem in found), found


# ---------------------------------------------------------------- compiler oracle


@pytest.mark.parametrize("config", CONFIGS)
@pytest.mark.parametrize("backend", ("clang", "gcc"))
def test_oracle_regenerates_the_key_for_the_built_configuration(tmp_path, backend, config):
    compiler = shutil.which(backend)
    if compiler is None:
        # CI's runner has both compilers. A skip there would hide the check on the hand-built key.
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail(f"{backend} is not installed on the CI runner")
        pytest.skip(f"{backend} is not installed")
    builder.lay_out(tmp_path)
    compile_db.write(tmp_path, config)
    rows = oracle.run(tmp_path, backend, compiler, KEY["globals"])
    missing, extra = oracle.compare(rows, oracle.projection(KEY, config, backend))
    version = subprocess.run([compiler, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    assert (missing, extra) == ([], []), f"{version}: missing {missing}, extra {extra}"


def test_oracle_reads_gimple_from_old_and_new_gcc_alike():
    text = "\n".join((
        "NAME (struct pool_slot * slot)",
        "[src/pool.c:8:1] {",
        "  struct store_state g_store;",
        "  [src/pool.c:11:13] _1 = [src/pool.c:11:13] slot->stats;",
        "  [src/pool.c:11:20] _2 = [src/pool.c:11:20] _1->used;",
        "  [src/pool.c:11:26] _3 = _2 + 1;",
        "  [src/pool.c:11:26] [src/pool.c:11:20] _1->used = _3;",
        "  [src/pool.c:12:5] g_store.blocks = 1;",
        '  [src/pool.c:13:5] printf ("&g_store.blocks, %u", _3);',
        "  [src/pool.c:14:5] bump (&[src/pool.c:14:5] g_conf.stats.changes);",
        "}",
    ))
    # GCC 8 prints no return type on the function's first line; later versions do.
    for header in ("pool_used", "static void pool_used"):
        rows = oracle.parse_gimple(text.replace("NAME", header, 1), ["g_store", "g_conf"])
        assert sorted((r["line"], r["kind"], r["expr"], r["arg"]) for r in rows) == [
            (11, "read", "slot->stats", None), (11, "rmw", "slot->stats->used", None),
            (14, "escape", "g_conf.stats.changes", 0)]
        assert {r["function"] for r in rows} == {"pool_used"}


# ---------------------------------------------------------------- evaluator


def perfect_candidate():
    return {"rows": copy.deepcopy(KEY["rows"]), "labels": copy.deepcopy(KEY["labels"]),
            "call_paths": copy.deepcopy(KEY["call_paths"])}


def assert_full_marks(result, config):
    assert result["precision"] == result["recall"] == 1.0
    assert result["function_accuracy"] == result["guard_accuracy"] == result["method_accuracy"] == 1.0
    assert result["wrong_methods"] == {} and result["false_direct"] == 0
    assert result["misses"] == {} and result["false_positives"] == {}
    for part in ("labels", "call_paths"):
        assert result[part]["precision"] == result[part]["recall"] == 1.0
    assert result["labels"]["wrong"] == []
    assert all(v["fp"] == v["fn"] == 0 for v in result["kinds"].values())
    assert result["rows"]["key"] == {"all": 53, "base": 51, "trace": 52}[config]
    assert result["labels"]["key"] == {"all": 12, "base": 11, "trace": 12}[config]
    assert result["call_paths"]["key"] == 8


@pytest.mark.parametrize("config", ["all", *CONFIGS])
def test_evaluator_gives_full_marks_to_the_key(config):
    assert_full_marks(evaluate.score(KEY, perfect_candidate(), config), config)


def test_evaluator_scores_an_indexer_that_only_follows_names():
    candidate = {"rows": [r for r in KEY["rows"] if r["method"] in ("direct", "macro")]}
    result = evaluate.score(KEY, candidate)
    assert result["rows"] == {"key": 53, "candidate": 40, "matched": 40}
    assert result["precision"] == 1.0 and result["recall"] == round(40 / 53, 6)
    assert {case: len(rows) for case, rows in result["misses"].items()} == {
        "getter": 1, "helper-address": 1, "pointer-global": 2, "pointer-local": 2, "pointer-member": 4,
        "pointer-parameter": 2, "same-field-name": 1}
    assert result["kinds"]["read"] == {"tp": 16, "fp": 0, "fn": 2, "precision": 1.0, "recall": round(16 / 18, 6)}
    assert result["false_direct"] == 0


def test_evaluator_scores_a_naive_indexer():
    """It treats the decoys as accesses, calls x = x + 1 a write and claims every row is direct."""
    rows = copy.deepcopy(KEY["rows"])
    for row in rows:
        row["method"] = "direct"
        if row["case"] == "assign-add":
            row["kind"] = "write"
            del row["op"]
    # A macro body names a field through its parameter, so a site at its definition has no fixed path.
    rows += [dict(decoy, path=decoy["path"] or "g_link.stats.name", kind="read", method="direct", function="x")
             for decoy in KEY["decoys"]]
    result = evaluate.score(KEY, {"rows": rows})
    assert result["rows"] == {"key": 53, "candidate": 60, "matched": 51}
    assert result["precision"] == round(51 / 60, 6) and result["recall"] == round(51 / 53, 6)
    assert {cause: len(v) for cause, v in result["false_positives"].items()} == {
        "comment": 1, "macro-definition": 3, "shadowing-local": 2, "string": 1, "wrong-kind": 2}
    assert {case: len(v) for case, v in result["misses"].items()} == {"assign-add": 2}
    assert result["kinds"]["write"]["fp"] == 2 and result["kinds"]["rmw:compound"]["fn"] == 2
    assert result["false_direct"] == 7 + 13
    assert result["method_accuracy"] == round(32 / 51, 6)
    assert result["wrong_methods"] == {"alias": 3, "global-alias": 2, "join": 2, "macro": 6, "type": 6}


def test_evaluator_scores_wrong_methods():
    rows = [dict(row, method="macro") for row in KEY["rows"]]
    result = evaluate.score(KEY, {"rows": rows})
    assert result["precision"] == result["recall"] == 1.0 and result["false_direct"] == 0
    assert result["method_accuracy"] == round(6 / 53, 6)
    assert result["wrong_methods"] == {"alias": 3, "direct": 34, "global-alias": 2, "join": 2, "type": 6}


@pytest.mark.parametrize("config, functions, guards", [("all", (47, 53), (44, 53)), ("base", (45, 51), (43, 51))])
def test_evaluator_scores_wrong_functions_and_guards(config, functions, guards):
    candidate = perfect_candidate()
    for row in candidate["rows"]:
        if row["method"] == "macro":
            row["function"] = None
        if row["guard"] and row["guard"]["kind"] == "early-exit":
            row["guard"] = None
    next(item for item in candidate["labels"] if item["key"] == "errors")["path"] = "g_store.stats.errors"
    candidate["call_paths"][0]["chain"][2]["edge"] = "direct"
    result = evaluate.score(KEY, candidate, config)
    assert result["precision"] == result["recall"] == 1.0
    assert result["function_accuracy"] == round(functions[0] / functions[1], 6)
    assert result["guard_accuracy"] == round(guards[0] / guards[1], 6)
    labels = 12 if config == "all" else 11
    assert result["labels"] == {"key": labels, "candidate": labels, "right": labels - 1,
                                "precision": round((labels - 1) / labels, 6), "recall": round((labels - 1) / labels, 6),
                                "wrong": [{"key": "errors", "path": "g_store.stats.errors"}]}
    assert result["call_paths"] == {"key": 8, "candidate": 8, "right": 7, "precision": 0.875, "recall": 0.875}


def test_evaluator_charges_extra_labels_and_call_paths():
    """Mapping every dump string to some field, or claiming extra paths, lowers precision."""
    candidate = perfect_candidate()
    candidate["labels"] += [{"key": "skip", "path": "g_store.stats.retries"}, {"key": "junk", "path": "g_link.up"}]
    extra = copy.deepcopy(candidate["call_paths"][4])
    extra["chain"].insert(1, {"function": "fx_dispatch", "edge": "direct", "line": 41})
    candidate["call_paths"].append(extra)
    result = evaluate.score(KEY, candidate)
    assert result["labels"]["recall"] == 1.0 and result["labels"]["precision"] == round(12 / 14, 6)
    assert result["labels"]["wrong"] == [{"key": "junk", "path": "g_link.up"},
                                         {"key": "skip", "path": "g_store.stats.retries"}]
    assert result["call_paths"] == {"key": 8, "candidate": 9, "right": 8, "precision": round(8 / 9, 6), "recall": 1.0}


def test_evaluator_filters_candidate_labels_by_configuration():
    # In the list form, traced is only in trace; the object form carries no configuration.
    listed = evaluate.score(KEY, {"rows": [], "labels": KEY["labels"]}, "base")["labels"]
    assert listed["candidate"] == listed["right"] == listed["key"] == 11 and listed["wrong"] == []
    plain = {item["key"]: item["path"] for item in KEY["labels"]}
    flat = evaluate.score(KEY, {"rows": [], "labels": plain}, "base")["labels"]
    assert flat["candidate"] == 12 and flat["right"] == 11 and flat["recall"] == 1.0
    assert flat["wrong"] == [{"key": "traced", "path": "g_link.stats.traced"}]
    assert evaluate.score(KEY, {"rows": [], "labels": plain}, "trace")["labels"]["precision"] == 1.0


@pytest.mark.parametrize("config", ["all", *CONFIGS])
def test_evaluator_command_line_gives_full_marks_to_the_key_file(config):
    result = subprocess.run([sys.executable, str(FIXTURE / "evaluate.py"), str(FIXTURE / "expected.json"),
                             "--config", config], capture_output=True, text=True, check=True, timeout=60)
    assert_full_marks(json.loads(result.stdout), config)


def test_evaluator_command_line(tmp_path):
    candidate = tmp_path / "rows.json"
    candidate.write_text(json.dumps(KEY["rows"]), encoding="utf-8")
    result = subprocess.run([sys.executable, str(FIXTURE / "evaluate.py"), str(candidate), "--config", "trace"],
                            capture_output=True, text=True, check=True, timeout=60)
    score = json.loads(result.stdout)
    assert score["recall"] == score["precision"] == 1.0 and score["rows"]["key"] == 52
    bad = subprocess.run([sys.executable, str(FIXTURE / "evaluate.py"), str(candidate), "--config", "nope"],
                         capture_output=True, text=True, timeout=60)
    assert bad.returncode == 2
