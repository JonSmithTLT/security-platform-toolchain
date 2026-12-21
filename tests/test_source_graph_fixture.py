"""The source-graph fixture: deterministic build, compiler oracle against the frozen key, evaluator scores."""

import copy
import importlib.util
import json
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


builder, compile_db, oracle, evaluate = (load(n) for n in ("build_fixture", "compile_db", "oracle", "evaluate"))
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
        assert (decoy["file"], decoy["line"], decoy["path"]) not in sites
        assert decoy["path"].split(".")[-1] in line_text(decoy["file"], decoy["line"])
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


# ---------------------------------------------------------------- compiler oracle


@pytest.mark.parametrize("config", CONFIGS)
@pytest.mark.parametrize("backend", ("clang", "gcc"))
def test_oracle_regenerates_the_key_for_the_built_configuration(tmp_path, backend, config):
    compiler = shutil.which(backend)
    if compiler is None:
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
    return {"rows": copy.deepcopy(KEY["rows"]),
            "labels": {item["key"]: item["path"] for item in KEY["labels"]},
            "call_paths": copy.deepcopy(KEY["call_paths"])}


@pytest.mark.parametrize("config", ["all", *CONFIGS])
def test_evaluator_gives_full_marks_to_the_key(config):
    result = evaluate.score(KEY, perfect_candidate(), config)
    assert result["precision"] == result["recall"] == 1.0
    assert result["function_accuracy"] == result["guard_accuracy"] == 1.0
    assert result["false_direct"] == 0 and result["misses"] == {} and result["false_positives"] == {}
    assert result["labels"]["accuracy"] == result["call_paths"]["accuracy"] == 1.0
    assert all(v["fp"] == v["fn"] == 0 for v in result["kinds"].values())
    assert result["rows"]["key"] == {"all": 53, "base": 51, "trace": 52}[config]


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
    rows += [dict(decoy, kind="read", method="direct", function="x") for decoy in KEY["decoys"]]
    result = evaluate.score(KEY, {"rows": rows})
    assert result["rows"] == {"key": 53, "candidate": 57, "matched": 51}
    assert result["precision"] == round(51 / 57, 6) and result["recall"] == round(51 / 53, 6)
    assert {cause: len(v) for cause, v in result["false_positives"].items()} == {
        "comment": 1, "shadowing-local": 2, "string": 1, "wrong-kind": 2}
    assert {case: len(v) for case, v in result["misses"].items()} == {"assign-add": 2}
    assert result["kinds"]["write"]["fp"] == 2 and result["kinds"]["rmw:compound"]["fn"] == 2
    assert result["false_direct"] == 4 + 13


@pytest.mark.parametrize("config, functions, guards", [("all", (47, 53), (44, 53)), ("base", (45, 51), (43, 51))])
def test_evaluator_scores_wrong_functions_and_guards(config, functions, guards):
    candidate = perfect_candidate()
    for row in candidate["rows"]:
        if row["method"] == "macro":
            row["function"] = None
        if row["guard"] and row["guard"]["kind"] == "early-exit":
            row["guard"] = None
    candidate["labels"]["errors"] = "g_store.stats.errors"
    candidate["call_paths"][0]["chain"][2]["edge"] = "direct"
    result = evaluate.score(KEY, candidate, config)
    assert result["precision"] == result["recall"] == 1.0
    assert result["function_accuracy"] == round(functions[0] / functions[1], 6)
    assert result["guard_accuracy"] == round(guards[0] / guards[1], 6)
    labels = 12 if config == "all" else 11
    assert result["labels"] == {"key": labels, "right": labels - 1, "accuracy": round((labels - 1) / labels, 6)}
    assert result["call_paths"]["exact"] == 7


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
