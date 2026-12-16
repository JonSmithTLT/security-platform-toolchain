"""Offline command checks with a real Git fixture and scripted provider responses."""

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from commands import source_graph, source_readiness as check
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver
from test_gitnexus_reuse import text_result, tool
from test_source_calls import fixture, provider


def _flags(args):
    return [value for name, item in args.items() for value in ("--" + name.replace("_", "-"), str(item))]


def test_transferred_git_only_and_invalid_options(tmp_path):
    first, _ = receiver.history(tmp_path)
    folder = tmp_path / "delivery"
    files = ("commands/source_calls.py", "commands/source_readiness.py", "commands/source_graph.py",
             "commands/source_git.py", "commands/source_search.py", "scripts/qualify_gitnexus.py",
             "scripts/gitnexus_mcp.py")
    for name in files:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[1] / name, folder / name)
    command = [sys.executable, "-B", "-E", "-s", "-S", "-m", "commands.source_readiness",
               "--repo", str(tmp_path / "original"), "--repository", "spt-meter", "--commit", first,
               "--caller", "meter_report", "--caller-path", "src/meter.c",
               "--callee", "scale_reading", "--callee-path", "src/meter.c"]
    for flags in ([], ["--engine", "podman"], ["--commit", first]):
        run = subprocess.run(command + flags, cwd=folder, capture_output=True, timeout=30)
        assert not run.stderr
        answer = json.loads(run.stdout)
        if flags:
            assert run.returncode == 1
            assert answer == dict(status="error", result=None, error={"code": "INVALID_REQUEST"})
        else:
            assert run.returncode == 2 and answer["status"] == "partial"
            assert answer["error"] == {"code": "GRAPH_NOT_CONFIGURED"}
            source = answer["result"]
            assert source["graph"] is None and source["query"] == {"status": "not_checked", "controls": []}
            assert [r["line"] for r in source["references"]["records"]] == [2, 11]
    assert sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()) == sorted(files)


def _symbol(name, start, path="src/meter.c"):
    return dict(name=name, filePath=path, id=f"Function:{path}:{name}", type="Function",
                startLine=start, endLine=start + 2)


LEFT = _symbol("meter_report", 9)
RIGHT = _symbol("scale_reading", 1)
OTHER = _symbol("meter_report", 1, "src/decoy.c")


def _provider(state, fault, seen):
    fields = dict(repo="string", query="string", limit="number", max_symbols="number", include_content="boolean")
    schema = dict(type="object", properties={k: {"type": v} for k, v in fields.items()}, required=["query"])
    if fault == "range":
        schema["properties"]["limit"]["maximum"] = 2
    if fault == "extra":
        schema["required"].append("new")
    if fault == "type":
        schema["properties"]["include_content"]["type"] = "number"

    async def call(method, params):
        if method == "tools/list":
            if not params:
                return dict(tools=[tool("list_repos"), tool("context")], nextCursor="last")
            assert params == {"cursor": "last"}
            return {"tools": [] if fault == "missing" else [{"name": "query", "inputSchema": schema}]}
        assert method == "tools/call"
        if params["name"] == "list_repos":
            repo = dict(name=state["repository"], path="/workspace", lastCommit=state["commit"],
                        indexedAt="stale" if fault == "registry" else state["indexed_at"])
            if fault == "registry-row":
                repo["warning"] = "private provider diagnostic"
            if fault == "registry-envelope":
                return {**text_result([repo]), "status": None}
            return text_result([repo])
        name = [LEFT, RIGHT][len(seen)]["name"]
        assert params == dict(name="query", arguments=dict(
            repo=state["repository"], query=name, limit=5, max_symbols=10, include_content=False))
        seen.append(name)
        if fault == "identical":
            return text_result(dict(processes=[], process_symbols=[], definitions=[LEFT, RIGHT]))
        if name == LEFT["name"]:
            if fault == "orphaned":
                return text_result(dict(processes=[], process_symbols=[LEFT], definitions=[]))
            rows = [OTHER] if fault == "decoy" else [OTHER, LEFT]
            if fault == "warn-definition":
                rows = [{**OTHER, "warning": "private provider diagnostic"}, LEFT]
            return text_result(dict(processes=[], process_symbols=[], definitions=rows))
        step = {**RIGHT, "process_id": "p", "step_index": 1}
        data = dict(processes=[{"id": "p"}], process_symbols=[step], definitions=[])
        if fault == "empty":
            data = dict(processes=[], process_symbols=[], definitions=[])
        if fault == "partial":
            data["partial"] = True
        if fault == "failed":
            data["status"] = "error"
        if fault == "ambiguous":
            data["status"] = "ambiguous"
        if fault == "partial-envelope":
            return {**text_result(data), "partial": True}
        if fault == "warn-envelope":
            return {**text_result(data), "warning": "private provider diagnostic"}
        if fault == "warn-content":
            reply = text_result(data)
            reply["content"][0]["warning"] = "private provider diagnostic"
            return reply
        if fault == "warn-process":
            data["processes"][0]["warning"] = "private provider diagnostic"
        if fault == "warn-symbol":
            step["warning"] = "FTS extension unavailable - keyword search degraded."
        if fault in ("fts", "warning"):
            data["warning"] = ("FTS extension unavailable - keyword search degraded." if fault == "fts"
                               else "private provider diagnostic")
        if fault == "timeout":
            raise TimeoutError
        if fault == "id":
            data["process_symbols"] = [{**step, "id": "other"}]
        if fault == "hint":
            return {"content": [{"type": "text", "text": json.dumps(data)}]}
        return text_result(data)

    return call


@pytest.mark.parametrize(("fault", "code"), [
    (None, None), ("empty", "QUERY_CONTROL_MISSED"), ("id", "QUERY_CONTROL_MISSED"),
    ("decoy", "QUERY_CONTROL_MISSED"), ("identical", "QUERY_IDENTICAL_RESULTS"),
    ("fts", "FTS_UNAVAILABLE"), ("warning", "PROVIDER_WARNING"),
])
def test_distinguish_known_queries(fault, code):
    state = dict(repository="spt-meter", commit="abc", indexed_at="today")
    graph = {role: dict(uid=row["id"], path=row["filePath"], name=row["name"],
                        line=row["startLine"] + 1, end_line=row["endLine"] + 1)
             for role, row in (("caller", LEFT), ("callee", RIGHT))}
    seen = []
    controls, result = asyncio.run(check._read(_provider(state, fault, seen), (state, graph)))
    assert result == code and seen == ["meter_report", "scale_reading"]
    assert "private provider diagnostic" not in json.dumps(controls)
    if fault == "decoy":
        assert controls[0]["match"] is None
    if fault in ("id", "empty"):
        assert controls[1]["match"] is None
    if fault in ("warning", "fts"):
        assert controls[1]["warning"] == code and controls[1]["match"] is None
    if fault is None:
        assert controls == [
            dict(target="caller", warning=None, processes=0, definitions=2, process_symbols=0,
                 match={"group": "definitions", "position": 2}),
            dict(target="callee", warning=None, processes=1, definitions=0, process_symbols=1,
                 match={"group": "process_symbols", "position": 1}),
        ]


@pytest.mark.parametrize("fault", ["missing", "range", "extra", "type"])
def test_unsupported_route_is_never_called(fault):
    state = dict(repository="spt-meter", commit="abc", indexed_at="today")
    seen = []
    with pytest.raises(mcp.Failed, match="QUERY_UNSUPPORTED"):
        asyncio.run(check._read(_provider(state, fault, seen), (state, {})))
    assert seen == []


@pytest.mark.parametrize("change", [
    {"startLine": True}, {"startLine": 2}, {"endLine": 4}, {"name": "wrong"},
    {"filePath": "src/decoy.c"}, {"error": "unavailable"},
])
def test_inconsistent_known_identity_is_invalid(change):
    symbol = dict(uid=RIGHT["id"], name=RIGHT["name"], path=RIGHT["filePath"], line=2, end_line=4)
    for rows in ([{**RIGHT, **change}], [RIGHT, RIGHT], None):
        with pytest.raises(mcp.Failed, match="QUERY_SHAPE"):
            check._control(dict(processes=[], process_symbols=[], definitions=rows), "callee", symbol)


@pytest.mark.parametrize(("processes", "group", "count", "valid"), [
    (0, "process_symbols", 1, False),
    (1, "process_symbols", 10, True), (1, "process_symbols", 11, False),
    (5, "process_symbols", 50, True), (5, "process_symbols", 51, False),
    (6, "process_symbols", 1, False),
    (0, "definitions", 20, True), (0, "definitions", 21, False),
])
def test_query_bounds_apply_to_the_last_matching_symbol(processes, group, count, valid):
    symbol = dict(uid=RIGHT["id"], name=RIGHT["name"], path=RIGHT["filePath"], line=2, end_line=4)
    data = dict(processes=[{"id": f"p{i}"} for i in range(processes)], definitions=[], process_symbols=[])
    data[group] = [_symbol(f"other_{i}", 5) for i in range(count - 1)] + [RIGHT]
    if group == "process_symbols":
        data[group] = [{**row, "process_id": f"p{i // 10}"} for i, row in enumerate(data[group])]
    if valid:
        control, _ = check._control(data, "callee", symbol)
        assert control["match"] == {"group": group, "position": count}
    else:
        with pytest.raises(mcp.Failed, match="QUERY_SHAPE"):
            check._control(data, "callee", symbol)


@pytest.mark.parametrize("processes", [
    [{"id": "p", "error": "failed"}], [{"id": "p"}, {"id": "p"}], [{}], [{"id": ""}], [None],
])
def test_invalid_process_cannot_back_a_symbol(processes):
    symbol = dict(uid=RIGHT["id"], name=RIGHT["name"], path=RIGHT["filePath"], line=2, end_line=4)
    with pytest.raises(mcp.Failed, match="QUERY_SHAPE"):
        check._control(dict(processes=processes, process_symbols=[{**RIGHT, "process_id": "p"}],
                            definitions=[]), "callee", symbol)


@pytest.mark.parametrize("change", [
    {"partial": True}, {"partial": 0}, {"partial": None}, {"partial": "false"},
    {"status": "error"}, {"status": "partial"}, {"status": "ambiguous"},
    {"status": "unknown"}, {"status": None},
    {"warning": None}, {"warning": ""}, {"warning": False}, {"isError": None}, {"error": None},
])
def test_matching_rows_cannot_override_incomplete_results(change):
    symbol = dict(uid=RIGHT["id"], name=RIGHT["name"], path=RIGHT["filePath"], line=2, end_line=4)
    process = {"id": "p"}
    row = {**RIGHT, "process_id": "p"}
    complete = dict(processes=[process], process_symbols=[row], definitions=[], partial=False)
    control, _ = check._control(complete, "callee", symbol)
    assert control["match"] == dict(group="process_symbols", position=1)
    for reply in ({**complete, **change}, {**complete, "processes": [{**process, **change}]},
                  {**complete, "process_symbols": [{**row, **change}]}):
        with pytest.raises(mcp.Failed, match="QUERY_SHAPE"):
            check._control(reply, "callee", symbol)


def test_process_membership_and_disjoint_symbol_groups():
    symbol = dict(uid=RIGHT["id"], name=RIGHT["name"], path=RIGHT["filePath"], line=2, end_line=4)
    step = {**RIGHT, "process_id": "p"}
    duplicate = {**LEFT, "process_id": "p"}
    others = [{**_symbol(f"other_{i}", 5), "process_id": "p"} for i in range(10)]
    for rows, definitions in (([RIGHT], []), ([{**step, "process_id": "absent"}], []),
                              ([*others, step], []), ([duplicate, step], [LEFT])):
        with pytest.raises(mcp.Failed, match="QUERY_SHAPE"):
            check._control(dict(processes=[{"id": "p"}, {"id": "q"}], process_symbols=rows,
                                definitions=definitions), "callee", symbol)


def test_second_session_and_failure_handling(tmp_path, monkeypatch, capsys):
    args = fixture(tmp_path, monkeypatch)
    provider(monkeypatch, args)
    edge_session = mcp.inspect_graph
    seen = []

    async def dispatch(cmd, expected, log, *, reader):
        if reader is source_graph.read:
            return await edge_session(cmd, expected, log, reader=reader)
        assert reader is check._read and "--network=none" in cmd and "--pull=never" in cmd
        assert not any(str(args["repo"]) in v for v in cmd)
        assert f"{tmp_path}/state/index:/workspace/.gitnexus:ro,Z" in cmd
        assert f"{tmp_path}/state/registry:/registry:ro,Z" in cmd
        if fault == "changed":
            (args["repo"].parent / "index/lbug").write_bytes(b"changed")
            raise TimeoutError
        return await reader(_provider(expected[0], fault, seen), expected)

    monkeypatch.setattr(mcp, "inspect_graph", dispatch)
    for fault, code in ((None, None), ("fts", "FTS_UNAVAILABLE"), ("missing", "QUERY_UNSUPPORTED"),
                        ("orphaned", "QUERY_SHAPE"), ("partial", "QUERY_SHAPE"),
                        ("failed", "QUERY_SHAPE"), ("ambiguous", "QUERY_SHAPE"),
                        ("partial-envelope", "QUERY_SHAPE"),
                        ("warn-envelope", "PROVIDER_WARNING"), ("warn-content", "PROVIDER_WARNING"),
                        ("warn-process", "PROVIDER_WARNING"), ("warn-symbol", "FTS_UNAVAILABLE"),
                        ("warn-definition", "PROVIDER_WARNING"), ("registry-envelope", "WRONG_REGISTRY"),
                        ("registry-row", "WRONG_REGISTRY"),
                        ("hint", "BAD_HINT"), ("timeout", "TIMEOUT"), ("registry", "STALE_REGISTRY"),
                        ("changed", "STATE_CHANGED")):
        seen.clear()
        assert check.main(_flags(args)) == (2 if code else 0)
        answer = json.loads(capsys.readouterr().out)
        assert answer["status"] == ("partial" if code else "ok")
        assert answer["error"] == ({"code": code} if code else None)
        assert "private provider diagnostic" not in json.dumps(answer)
        result = answer["result"]
        assert result["references"]["records"][1]["line"] == 11
        if fault == "orphaned":
            assert seen == ["meter_report"]
        if fault in ("registry", "registry-envelope", "registry-row", "changed"):
            assert result["graph"] is None
            assert result["query"] == {"status": "not_checked", "controls": []}
        else:
            assert result["graph"]["generation_sha256"] == args["generation"]
            assert result["query"]["status"] == ("inconclusive" if code else "passed")
            assert len(result["query"]["controls"]) == (2 if fault in (None, "fts") else 0)


def test_failed_graph_skips_queries(tmp_path, monkeypatch):
    args = fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(check, "_queries", lambda *_: pytest.fail("unexpected query"))
    provider(monkeypatch, args, fault="no-incoming")
    assert check.check(**args)["error"]["code"] == "EDGE_NOT_CORROBORATED"
    answer = check.check(**{**args, "generation": "0" * 64})
    assert answer["status"] == "partial" and answer["error"]["code"] == "UNAPPROVED_GENERATION"
    assert answer["result"]["caller"]["records"][0]["line"] == 10
    assert answer["result"]["graph"] is None
