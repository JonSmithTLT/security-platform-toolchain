"""Small graph receiver controls. These tests never install or start GitNexus."""

import asyncio
import json
import os
import shutil
import sys
from types import SimpleNamespace

import pytest

from scripts import gitnexus_mcp as mcp
from scripts import qualify_gitnexus as check


def stage(folder, commit):
    """Only the metadata and membership checks use this placeholder index."""
    check.prepare(folder, commit)
    (folder / "registry").mkdir()
    (folder / "index").mkdir()
    (folder / "index/lbug").write_bytes(b"fixture")
    fields = dict(lastCommit=commit, indexedAt="2025-01-02T00:00:00Z", stats={"nodes": 5, "edges": 1})
    check.save(folder / "index/meta.json", {**fields, "repoPath": "/workspace"})
    registry = dict(**fields, path="/workspace", name="spt-meter", storagePath="/workspace/.gitnexus")
    check.save(folder / "registry/registry.json", [registry])


def test_guard_and_recovery_preserve_original(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    first, second = check.history(tmp_path)
    profile = {"image": "test"}
    stage(a, first)
    stage(b, second)
    receipt = check.generation(a, first, profile)
    assert receipt["caller"]["first_line"] == 10 and receipt["caller"]["last_line"] == 12
    assert receipt["callee"]["name"] == "scale_reading"
    assert receipt["callee"]["blob"] == check.git(tmp_path / "original", "rev-parse", f"{first}:src/meter.c")
    assert receipt["decoy"]["blob"] != receipt["caller"]["blob"]
    assert check.generation(b, second, profile)["callee"]["name"] == "offset_reading"
    check.save(a / "verified.json", receipt)
    assert check.controls(a, first, second, profile) == [
        "STALE_COMMIT", "WRONG_PROFILE", "DIRTY_PROJECT", "MISSING_INDEX", "MISSING_REGISTRY",
    ]
    with pytest.raises(mcp.Failed, match="UNVERIFIED_GENERATION"):
        check.approved(b, second, profile)
    assert check.approved(a, first, profile) == receipt
    restored = tmp_path / "restored"
    stage(restored, first)
    shutil.copyfile(a / "verified.json", restored / "verified.json")
    with pytest.raises(mcp.Failed, match="WRONG_PROJECT"):
        check.approved(restored, first, profile)
    (a / "index/lbug").write_bytes(b"changed")
    with pytest.raises(mcp.Failed, match="STATE_CHANGED"):
        check.approved(a, first, profile)
    registry = check.read(a / "registry/registry.json")
    registry[0]["lastCommit"] = second
    check.save(a / "registry/registry.json", registry)
    with pytest.raises(mcp.Failed, match="STALE_REGISTRY"):
        check.approved(a, first, profile)


@pytest.mark.parametrize("engine", ["docker", "podman"])
@pytest.mark.parametrize("analyze", [False, True])
def test_container_identity_and_read_only_state(tmp_path, engine, analyze, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 3333)
    monkeypatch.setattr(os, "getgid", lambda: 4444)
    profile = {"image": "fixture", "engine": engine}
    with check.invocation(tmp_path, profile, "launch", analyze=analyze) as (cmd, _):
        assert {"--network=none", "--pull=never", "--read-only", "--cap-drop=ALL",
                "GITNEXUS_HOME=/registry", "HOME=/tmp/graph-home", "GITNEXUS_OFFLINE=1",
                "SPT_OFFLINE=1", "GITNEXUS_FIXTURE_REPO=0"} <= set(cmd)
        assert cmd[-1] == "fixture"
        if engine == "docker":
            assert cmd[cmd.index("--user") + 1] == "3333:4444"
        else:
            assert "--userns=keep-id:uid=1001,gid=1001" in cmd
        mode = "rw" if analyze else "ro"
        assert f"{tmp_path}/project:/workspace:ro,Z" in cmd
        assert f"{tmp_path}/index:/workspace/.gitnexus:{mode},Z" in cmd
        assert f"{tmp_path}/registry:/registry:{mode},Z" in cmd
        assert ("-i" in cmd) != analyze


@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_index_only_session_has_no_source_or_prior_artifacts(tmp_path, engine):
    profile = {"image": "fixture", "engine": engine}
    with pytest.raises(mcp.Failed, match="SOURCE_REQUIRED"):
        with check.invocation(tmp_path, profile, "build", analyze=True, without_source=True):
            pytest.fail("analysis needs a project")
    with check.invocation(tmp_path, profile, "index-only", without_source=True) as (cmd, _):
        mounts = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "-v"]
        assert mounts == [
            f"{tmp_path}/empty:/workspace:ro,Z",
            f"{tmp_path}/index:/workspace/.gitnexus:ro,Z",
            f"{tmp_path}/registry:/registry:ro,Z",
            f"{tmp_path}/index-only:/artifacts:rw,Z",
        ]
        assert list((tmp_path / "empty").rglob("*")) == [tmp_path / "empty/.gitnexus"]
        assert not list((tmp_path / "index-only").iterdir())
        assert "GITNEXUS_MODE=mcp" in cmd and "GITNEXUS_FIXTURE_REPO=0" in cmd


def test_no_image_does_not_install_or_pass(tmp_path, monkeypatch, capsys):
    calls = []

    def inspect(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(check.os, "getuid", lambda: 3333)
    monkeypatch.setattr(check.subprocess, "run", inspect)
    monkeypatch.setattr(sys, "argv",
                        ["graph", "--engine", "docker", "--output", str(tmp_path / "new"), "absent"])
    assert check.main() == 2
    assert json.loads(capsys.readouterr().out)["status"] == "unverified"
    assert calls == [["docker", "image", "inspect", "absent"]]


def test_unguarded_image_refused(monkeypatch):
    def run(cmd, **kwargs):
        data = ([{"Id": "sha256:" + "a" * 64}] if "inspect" in cmd
                else {"gitnexus": "1.6.3", "adapters": {**check.ADAPTERS, "pool-adapter": "other"}})
        return SimpleNamespace(returncode=0, stdout=json.dumps(data))

    monkeypatch.setattr(check.subprocess, "run", run)
    with pytest.raises(mcp.Failed, match="CHECK_OFFLINE_PATCH"):
        check.profile_for("docker", "test")


def text_result(item):
    return {"content": [{"type": "text", "text": json.dumps(item) + "\n\n---\n**Next:** Read this."}]}


def tool(name):
    properties = {key: {"type": "string"} for key in mcp.ROUTES[name]}
    return {"name": name, "inputSchema": {"type": "object", "properties": properties, "required": []}}


@pytest.mark.parametrize("fault", ["repeat", "endless", "duplicate", "wrong-schema", "missing"])
def test_bounded_discovery(fault):
    seen = []

    async def call(method, params):
        assert method == "tools/list"
        seen.append(params)
        assert len(seen) <= 16
        if fault in ("repeat", "endless"):
            return {"tools": [], "nextCursor": "x" if fault == "repeat" else str(len(seen))}
        tools = [tool("context"), tool("list_repos")]
        if fault == "duplicate":
            tools.append(tool("context"))
        elif fault == "wrong-schema":
            tools[0]["inputSchema"]["required"] = ["new"]
        else:
            tools.pop()
        return {"tools": tools}

    with pytest.raises(mcp.Failed):
        asyncio.run(mcp.discover(call))
    assert len(seen) == {"repeat": 2, "endless": 16}.get(fault, 1)


@pytest.mark.parametrize("fault", [None, "registry", "hint", "error", "wrong-file", "wrong-line", "wrong-link",
                                   "duplicates", "no-incoming", "decoy", "absent", "silent-choice",
                                   "duplicate-candidate", "wrong-candidate", "partial-candidate",
                                   "warn-symbol", "warn-direction", "partial-call", "registry-status"])
def test_context_requires_matching_evidence(fault):
    def subject(name, path, uid):
        return dict(name=name, filePath=path, uid=uid, startLine=1, endLine=3)

    a, b = subject("meter_report", "src/meter.c", "a"), subject("scale_reading", "src/meter.c", "b")
    decoy = subject("meter_report", "src/decoy.c", "decoy")
    expected = {"commit": "one", "indexed_at": "then"}
    for role, symbol in [("caller", a), ("callee", b), ("decoy", decoy)]:
        expected[role] = dict(name=symbol["name"], path=symbol["filePath"], first_line=2, last_line=4)
    symbols = {
        (a["name"], a["filePath"]): dict(status="found", symbol=a, outgoing={"calls": [b]}),
        (b["name"], b["filePath"]): dict(status="found", symbol=b, incoming={"calls": [a]}),
        (decoy["name"], decoy["filePath"]): dict(status="found", symbol=decoy, outgoing={}),
    }
    if fault == "wrong-file":
        b["filePath"] = "src/decoy.c"
    elif fault == "wrong-line":
        a["startLine"] = 0
    elif fault == "wrong-link":
        symbols[(a["name"], a["filePath"])]["outgoing"]["calls"] = [decoy]
    elif fault == "duplicates":
        symbols[(a["name"], a["filePath"])]["outgoing"]["calls"].append(b)
    elif fault == "no-incoming":
        symbols[(b["name"], b["filePath"])]["incoming"] = {}
    elif fault == "decoy":
        symbols[(decoy["name"], decoy["filePath"])]["outgoing"] = {"calls": [b]}
    elif fault == "warn-symbol":
        symbols[(a["name"], a["filePath"])]["symbol"] = {**a, "warning": "incomplete"}
    elif fault == "warn-direction":
        symbols[(a["name"], a["filePath"])]["outgoing"]["warning"] = "incomplete"
    elif fault == "partial-call":
        symbols[(b["name"], b["filePath"])]["incoming"]["calls"] = [{**a, "partial": True}]

    async def call(method, params):
        if method == "tools/list":
            if params == {}:
                return {"tools": [tool("list_repos")], "nextCursor": "more"}
            assert params == {"cursor": "more"}
            return {"tools": [tool("context")]}
        assert method == "tools/call"
        if params["name"] == "list_repos":
            repo = dict(name="spt-meter", path="/workspace", lastCommit="one", indexedAt="then")
            if fault == "registry":
                repo["lastCommit"] = "another"
            if fault == "registry-status":
                return {**text_result([repo]), "status": "partial"}
            return text_result([repo])
        assert params["name"] == "context"
        args = params["arguments"]
        assert args["repo"] == "spt-meter"
        if "file_path" not in args:
            assert args["name"] == "meter_report"
            if fault == "silent-choice":
                return text_result(symbols[(a["name"], a["filePath"])])
            choices = [decoy, a]
            if fault == "duplicate-candidate":
                choices.append(a)
            elif fault == "wrong-candidate":
                choices[0] = b
            elif fault == "partial-candidate":
                choices[0] = {**decoy, "partial": True}
            return text_result({"status": "ambiguous", "candidates": choices})
        missing = {"error": "unavailable" if fault == "absent" else "Symbol 'meter_absent' not found"}
        result = text_result(symbols.get((args["name"], args["file_path"]), missing))
        if fault == "hint":
            result["content"][0]["text"] += "\n{}"
        if fault == "error":
            result["isError"] = True
        return result

    if fault is None:
        edge = asyncio.run(mcp.probe(call, expected))
        assert edge["from"]["uid"] == "a" and edge["to"]["uid"] == "b"
    else:
        with pytest.raises(mcp.Failed):
            asyncio.run(mcp.probe(call, expected))
