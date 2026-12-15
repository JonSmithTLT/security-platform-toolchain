"""Synthetic Git histories and recorded-shape MCP controls. No image is started."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands import source_calls as check
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver
from test_gitnexus_reuse import stage, text_result, tool


IMAGE = "a" * 64


def pair(repo, commit):
    return dict(repo=repo, repository="spt-meter", commit=commit, caller="meter_report", caller_path="src/meter.c",
                callee="scale_reading", callee_path="src/meter.c")


def test_transfer_needs_only_the_listed_python_files(tmp_path):
    folder = tmp_path / "delivery"
    files = ("commands/source_calls.py", "commands/source_graph.py", "commands/source_git.py",
             "commands/source_search.py", "scripts/qualify_gitnexus.py", "scripts/gitnexus_mcp.py")
    for name in files:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[1] / name, folder / name)
    first, _ = receiver.history(tmp_path)
    result = subprocess.run([
        sys.executable, "-B", "-E", "-s", "-S", "-m", "commands.source_calls", "inspect",
        "--repo", str(tmp_path / "original"), "--repository", "spt-meter", "--commit", first,
        "--caller", "meter_report", "--caller-path", "src/decoy.c",
        "--callee", "scale_reading", "--callee-path", "src/meter.c",
    ], cwd=folder, capture_output=True, check=True, timeout=30)
    answer = json.loads(result.stdout)
    assert answer["result"]["references"]["page"]["total"] == 0
    assert answer["result"]["caller"]["records"][0]["path"] == "src/decoy.c"
    assert sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()) == sorted(files)


def test_literal_cli_uses_one_commit_without_provider(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(receiver, "profile_for", lambda *_: pytest.fail("unexpected provider"))
    first, second = receiver.history(tmp_path)
    repo = tmp_path / "original"
    (repo / "src/meter.c").write_text("dirty\n")
    args = ["inspect", "--repo", str(repo), "--repository", "spt-meter", "--caller", "meter_report",
            "--caller-path", "src/meter.c", "--callee", "scale_reading", "--callee-path", "src/meter.c"]
    assert check.main([*args, "--commit", first]) == 0
    answer = json.loads(capsys.readouterr().out)
    result = answer["result"]
    assert answer["status"] == "ok" and result["graph"] is None and result["tests"] is None
    assert result["caller"]["records"][0]["line"] == 10
    assert [row["line"] for row in result["references"]["records"]] == [2, 11]
    assert check.main([*args, "--commit", second]) == 0
    changed = json.loads(capsys.readouterr().out)["result"]
    assert [row["line"] for row in changed["references"]["records"]] == [2]
    assert check.main([*args, "--commit", first, "--commit", second]) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "INVALID_REQUEST"
    for bad in ({"caller_path": "src"}, {"callee": "unknown"}, {"caller": "*"},
                {"generation": "0" * 64}, {"callee_path": "missing"}, {"caller_path": "../bad"}):
        reply = check.inspect_pair(**{**pair(repo, first), **bad})
        assert reply["status"] == "error" and reply["result"] is None


def fixture(tmp_path, monkeypatch):
    receiver.history(tmp_path)
    repo = tmp_path / "original"
    (repo / "src/meter.c").write_text(receiver.SAMPLE.replace("CALLEE", "scale_reading"))
    (repo / "tests").mkdir()
    (repo / "tests/test_meter.c").write_text("int test_meter(void) {\n    return meter_report(7) == 14;\n}\n")
    receiver.git(repo, "add", "--all")
    receiver.git(repo, "commit", "-qm", "add a test")
    (tmp_path / "meter.bundle").rename(tmp_path / "original.bundle")
    receiver.git(repo, "bundle", "create", str(tmp_path / "meter.bundle"), "refs/heads/main")
    rev = receiver.git(repo, "rev-parse", "HEAD")
    folder = tmp_path / "state"
    stage(folder, rev)
    project = folder / "project"
    monkeypatch.setattr(receiver, "profile_for", lambda engine, image: {"image": image, "engine": engine})
    # Model the launch gate alone, preserving the receiver's real host-ownership checks.
    monkeypatch.setattr(check, "os", SimpleNamespace(getuid=lambda: 1001))
    profile = dict(repo=project, repository="spt-meter", commit=rev, image=IMAGE, engine="podman")
    receipt = check.identify(**profile)
    assert receipt["status"] == "ok", receipt
    return {**pair(project, rev), **profile, "generation": receipt["result"]["generation_sha256"]}


@pytest.mark.parametrize(("change", "code"), [
    ("dirty", "DIRTY_PROJECT"), ("generation", "UNAPPROVED_GENERATION"), ("flags", "CHECK_GIT_FLAGS"),
    ("head", "STALE_COMMIT"), ("index", "MISSING_INDEX"), ("registry", "MISSING_REGISTRY"),
    ("bytes", "UNAPPROVED_GENERATION"), ("profile", "UNAPPROVED_GENERATION"),
])
def test_rejected_state_retains_only_git(tmp_path, monkeypatch, change, code):
    args = fixture(tmp_path, monkeypatch)
    project = args["repo"]
    folder = project.parent
    monkeypatch.setattr(mcp, "inspect_graph", lambda *_args, **_kwargs: pytest.fail("unexpected MCP"))
    if change == "dirty":
        (project / "src/meter.c").write_text("dirty\n")
    elif change == "generation":
        args["generation"] = "0" * 64
    elif change == "flags":
        receiver.git(project, "update-index", "--assume-unchanged", "src/meter.c")
    elif change == "head":
        receiver.git(project, "checkout", "-q", "--detach", "HEAD^")
    elif change in ("index", "registry"):
        (folder / change).rename(folder / "away")
    elif change == "bytes":
        (folder / "index/lbug").write_bytes(b"another")
    else:
        args["image"] = "b" * 64
    answer = check.inspect_pair(**args)
    assert answer["status"] == "partial" and answer["error"]["code"] == code
    assert answer["result"]["graph"] is None
    assert answer["result"]["references"]["records"][-1]["line"] == 11


def test_failed_build_with_saved_index_and_registry_is_unusable(tmp_path, monkeypatch):
    args = fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(mcp, "inspect_graph", lambda *_args, **_kwargs: pytest.fail("unexpected MCP"))
    build = args["repo"].parent / "build"
    build.mkdir()
    report = build / "job-report.json"
    fields = dict(job_id="build", tool="gitnexus", mode="analyze", index_present=True)
    for status, code in (("failure", 1), ("success", 1), ("failure", 0), ("success", False)):
        receiver.save(report, dict(**fields, status=status, exit_code=code))
        reply = check.inspect_pair(**args, tests="tests")
        assert reply["status"] == "partial" and reply["error"]["code"] == "CHECK_BUILD_REPORT"
        assert reply["result"]["graph"] is None and reply["result"]["tests"]["records"][0]["line"] == 2
    receiver.save(report, dict(**fields, status="success", exit_code=0))
    assert check.inspect_pair(**args)["error"]["code"] == "UNAPPROVED_GENERATION"
    receipt = check.identify(**{k: args[k] for k in ("repo", "commit", "repository", "engine", "image")})
    assert receipt["result"]["report_sha256"] == receiver.digest(report)
    assert receipt["result"]["generation_sha256"] != args["generation"]


def provider(monkeypatch, args, fault=None, impact=None):
    def symbol(name, start, end):
        return dict(name=name, filePath="src/meter.c", uid="Function:src/meter.c:" + name,
                    startLine=start, endLine=end)

    left, right = symbol("meter_report", 9, 11), symbol("scale_reading", 1, 3)
    outgoing = [right, symbol("other", 5, 7)]
    incoming = [left]
    if fault == "wrong-file":
        left["filePath"] = "src/decoy.c"
    elif fault == "decl":
        outgoing[0] = {**right, "uid": "Function:src/meter.h:scale_reading", "filePath": "src/meter.h"}
    elif fault == "wrong-line":
        left["startLine"] = 10
    elif fault == "wrong-end":
        left["endLine"] = 12
    elif fault == "no-mention":
        left["endLine"] = left["startLine"]
    elif fault == "bool":
        right["startLine"] = True
    elif fault == "no-incoming":
        incoming.clear()
    elif fault == "dupe":
        incoming.append(left)
    elif fault == "wrong-uid":
        outgoing[0] = {**right, "uid": "other"}

    async def call(method, params):
        if method == "tools/list":
            tools = [tool("list_repos"), tool("context")]
            if impact:
                tools.append({"name": "impact", "inputSchema": impact[0]})
            return {"tools": tools}
        assert method == "tools/call"
        if params["name"] == "list_repos":
            repo = dict(name="spt-meter", path="/workspace", lastCommit=args["commit"], indexedAt="2025-01-02T00:00:00Z")
            if fault == "stale":
                repo["staleness"] = True
            return text_result([repo])
        request = params["arguments"]
        assert request["repo"] == args["repository"]
        if params["name"] == "impact":
            return text_result(impact[1](request))
        assert params["name"] == "context" and request["file_path"] == "src/meter.c"
        if fault == "ambiguous":
            return text_result({"status": "ambiguous"})
        if request["name"] == "meter_report":
            return text_result(dict(status="found", symbol=left, outgoing={"calls": outgoing}))
        assert request["name"] == "scale_reading"
        return text_result(dict(status="found", symbol=right, incoming={"calls": incoming}))

    async def inspect_graph(cmd, expected, log, *, reader):
        assert "--network=none" in cmd and "--pull=never" in cmd
        assert not any(str(args["repo"]) in value for value in cmd)
        assert cmd[-1] == IMAGE
        result = await reader(call, expected)
        if fault == "changed":
            (args["repo"].parent / "index/lbug").write_bytes(b"changed")
        return result

    monkeypatch.setattr(mcp, "inspect_graph", inspect_graph)


@pytest.mark.parametrize(("fault", "code"), [
    ("wrong-file", "WRONG_SYMBOL"), ("wrong-line", "UNANCHORED_SYMBOL"), ("wrong-end", "UNANCHORED_SYMBOL"),
    ("bool", "WRONG_SYMBOL"), ("no-mention", "NO_CALLEE_MENTION_IN_SPAN"),
    ("decl", "EDGE_NOT_CORROBORATED"), ("no-incoming", "EDGE_NOT_CORROBORATED"),
    ("dupe", "EDGE_NOT_CORROBORATED"), ("wrong-uid", "EDGE_NOT_CORROBORATED"),
    ("stale", "STALE_REGISTRY"), ("ambiguous", "SYMBOL_UNAVAILABLE"), ("changed", "STATE_CHANGED"),
])
def test_unsupported_edge_withholds_graph(tmp_path, monkeypatch, fault, code):
    args = fixture(tmp_path, monkeypatch)
    provider(monkeypatch, args, fault)
    answer = check.inspect_pair(**args, tests="tests")
    assert answer["status"] == "partial" and answer["error"]["code"] == code, answer
    assert answer["result"]["graph"] is None
    assert answer["result"]["tests"]["records"][0]["path"] == "tests/test_meter.c"


def test_pair_reopens_blob_and_separates_test_support(tmp_path, monkeypatch):
    args = fixture(tmp_path, monkeypatch)
    provider(monkeypatch, args)
    answer = check.inspect_pair(**args)
    assert answer["status"] == "ok", answer
    graph = answer["result"]["graph"]
    assert graph["generation_sha256"] == args["generation"] and graph["version"] == "1.6.3"
    assert graph["kind"] == "static_call" and graph["test_files"] is None
    assert graph["caller"]["line"] == 10 and graph["caller"]["end_line"] == 12
    assert graph["callee"]["line"] == 2 and graph["callee"]["end_line"] == 4
    assert graph["first_callee_mention"] == answer["result"]["references"]["records"][1]
    assert graph["first_callee_mention"]["blob"] == receiver.git(
        args["repo"], "rev-parse", args["commit"] + ":src/meter.c")
    answer = check.inspect_pair(**args, tests="tests")
    assert answer["status"] == "ok"
    assert answer["result"]["tests"]["records"][0]["line"] == 2
    assert answer["result"]["graph"]["test_files"]["status"] == "unsupported"
    assert list((args["repo"] / ".gitnexus").iterdir()) == []


@pytest.mark.parametrize(("case", "status", "code"), [
    ("unsupported", "unsupported", "TEST_INCLUSION_UNAVAILABLE"),
    ("no-tests", "inconclusive", "NO_TEST_OVERLAP"),
    ("unrelated", "inconclusive", "NO_TEST_OVERLAP"),
    ("target", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("direction", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("caller", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("count", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("wrong-depth", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("duplicate", "inconclusive", "IMPACT_NOT_CORROBORATED"),
    ("non-call", "inconclusive", "NO_TEST_OVERLAP"),
    ("candidate", "candidates", None),
])
def test_explicit_test_inclusion(tmp_path, monkeypatch, case, status, code):
    args = fixture(tmp_path, monkeypatch)
    schema = {"type": "object", "required": ["target", "direction"],
              "properties": {key: {"type": value} for key, value in dict(
                  repo="string", target="string", direction="string", maxDepth="number", includeTests="boolean").items()}}
    if case == "unsupported":
        del schema["properties"]["includeTests"]

    def impact(request):
        assert case != "unsupported"
        assert request == dict(repo="spt-meter", target="scale_reading", direction="upstream",
                               maxDepth=2, includeTests=True)
        target = "src/meter.h" if case == "target" else "src/meter.c"
        direct = "src/decoy.c" if case == "caller" else "src/meter.c"
        test = "tests/other.c" if case == "unrelated" else "tests/test_meter.c"
        direction = "downstream" if case == "direction" else "upstream"

        def symbol(path, name):
            return dict(id="Function:" + path + ":" + name, filePath=path, name=name)

        direct_row = dict(**symbol(direct, "meter_report"), depth=1, relationType="CALLS")
        test_row = dict(**symbol(test, "test_meter"), depth=2, relationType="CALLS")
        if case == "wrong-depth":
            test_row["depth"] = 1
        if case == "duplicate":
            test_row["id"] = direct_row["id"]
        if case == "non-call":
            test_row["relationType"] = "IMPORTS"
        rows = {"1": [direct_row]}
        if case != "no-tests":
            rows["2"] = [test_row]
        return dict(target=symbol(target, "scale_reading"), direction=direction, byDepth=rows,
                    impactedCount=0 if case == "count" else len(rows), risk="LOW")

    provider(monkeypatch, args, impact=(schema, impact))
    answer = check.inspect_pair(**args, tests="tests")
    assert answer["status"] == "ok", answer
    assert answer["result"]["tests"]["records"][0]["path"] == "tests/test_meter.c"
    paths = ["tests/test_meter.c"] if case == "candidate" else []
    assert answer["result"]["graph"]["test_files"] == dict(status=status, code=code, paths=paths)
