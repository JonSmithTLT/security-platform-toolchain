"""Offline receiver checks using real Git commits, inert bytes and scripted provider responses."""

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from commands import source_graph, source_prepared as task
from scripts import gitnexus_mcp as mcp, qualify_gitnexus as receiver, qualify_gitnexus_fts as fts
import test_gitnexus_fts as samples
import test_source_readiness as queries
from test_gitnexus_reuse import text_result, tool


@pytest.fixture
def source(tmp_path, monkeypatch):
    first, second = receiver.history(tmp_path)
    repo = tmp_path / "original"
    (repo / mcp.SOURCE).write_text("uncommitted working copy\n")
    (repo / "scratch.c").write_text("untracked\n")
    bundle, sha = samples.bundle(tmp_path)
    monkeypatch.setattr(task, "os", SimpleNamespace(getuid=lambda: 1001, path=os.path))
    monkeypatch.setattr(receiver, "profile_for", lambda *_: pytest.fail("unexpected engine"))
    return dict(repo=repo, repository="demo-code", commit=first, engine="podman", image=samples.IMAGE,
                bundle=bundle, sha256=sha, output=tmp_path / "a"), second


def _provider(monkeypatch, options, fault=None):
    events = []
    real_run = subprocess.run
    folder, commit = options["output"], options["commit"]
    name = options["repository"]
    monkeypatch.setattr(receiver, "profile_for", lambda engine, image: dict(
        engine=engine, image=image, ladybug=fts.CORE, gitnexus=mcp.VERSION))

    def run(cmd, **kwargs):
        if cmd[0] == "git":
            return real_run(cmd, **kwargs)
        assert "--network=none" in cmd and "--pull=never" in cmd and "HOME=/tmp/graph-home" in cmd
        assert not any(str(options["repo"]) in arg or str(options["bundle"]) in arg for arg in cmd)
        if "GITNEXUS_MODE=analyze" in cmd:
            events.append("analyze")
            assert f"GITNEXUS_ANALYZE_ARGS=--skip-agents-md --name {name}" in cmd
            assert f"{folder}/project:/workspace:ro,Z" in cmd
            assert all(".lbdb/" not in arg for arg in cmd)
            (folder / "index/lbug").write_bytes(b"stock")
            fields = dict(lastCommit=commit, indexedAt="now", stats={"nodes": 3, "edges": 1})
            receiver.save(folder / "index/meta.json", dict(**fields, repoPath="/workspace"))
            row = dict(**fields, name=name, path="/workspace", storagePath="/workspace/.gitnexus")
            receiver.save(folder / "registry/registry.json", [row])
            receiver.save(folder / "build/job-report.json", dict(
                job_id="build", tool="gitnexus", mode="analyze", status="success", index_present=True,
                exit_code=1 if fault == "bad-build" else 0))
            return SimpleNamespace(returncode=0)
        assert any(".lbdb/extension" in arg and arg.endswith(":ro,Z") for arg in cmd)
        events.append(cmd[-2])
        if cmd[-2] == "probe":
            return SimpleNamespace(returncode=0, stdout=b"loaded\n")
        assert cmd[-2] == "prepare" and f"{folder}/index:/candidate:rw,Z" in cmd
        if fault != "unchanged":
            (folder / "index/lbug").write_bytes(b"prepared")
        return SimpleNamespace(returncode=0, stdout=b"prepared\n")

    monkeypatch.setattr(subprocess, "run", run)
    return events


def _checked_args(options, prepared):
    state = prepared["result"]
    return dict(repo=options["output"] / "project", generation=state["generation_sha256"],
                caller=mcp.CALLER, callee=receiver.CALLEES[0], caller_path=mcp.SOURCE, callee_path=mcp.SOURCE,
                **{k: options[k] for k in ("commit", "repository", "image", "engine", "bundle", "sha256")})


def _readers(monkeypatch, args, events, fault=None):
    start = 1 if args["callee"] == receiver.CALLEES[0] else 5
    monkeypatch.setattr(queries, "RIGHT", queries._symbol(args["callee"], start))

    def symbol(row):
        return {**row, "uid": row["id"]}

    async def dispatch(cmd, expected, log, *, reader):
        state, _ = expected
        assert "--network=none" in cmd and "--pull=never" in cmd and "GITNEXUS_HOME=/registry" in cmd
        assert not any(str(args["repo"].parent) in arg for arg in cmd)
        assert any(arg.endswith("/empty:/workspace:ro,Z") for arg in cmd)
        assert any(arg.endswith("/registry:/registry:ro,Z") for arg in cmd)
        assert any(".lbdb/extension" in arg and arg.endswith(":ro,Z") for arg in cmd)
        index, = [Path(arg.split(":")[0]) for arg in cmd if arg.endswith("/index:/workspace/.gitnexus:ro,Z")]
        assert (index / "lbug").read_bytes() == b"prepared"
        if reader is source_graph.read:
            events.append("edge")

            async def context(method, params):
                if method == "tools/list":
                    return {"tools": [tool("list_repos"), tool("context")]}
                if params["name"] == "list_repos":
                    row = dict(name=args["repository"], path="/workspace", lastCommit=args["commit"], indexedAt="now")
                    if fault == "edge-registry":
                        return {**text_result([row]), "partial": True}
                    return text_result([row])
                assert params["name"] == "context"
                assert params["arguments"]["file_path"] == mcp.SOURCE
                left, right = symbol(queries.LEFT), symbol(queries.RIGHT)
                if params["arguments"]["name"] == mcp.CALLER:
                    reply = dict(status="found", symbol=left, outgoing={"calls": [right]})
                    if fault == "ambiguous":
                        reply["status"] = "ambiguous"
                    if fault == "truncated":
                        reply["partial"] = True
                    if fault == "envelope":
                        return {**text_result(reply), "partial": True}
                    if fault == "symbol":
                        left["status"] = "ambiguous"
                    if fault == "direction":
                        reply["outgoing"]["partial"] = None
                    if fault == "link":
                        right["warning"] = "private provider diagnostic"
                    return text_result(reply)
                return text_result(dict(status="found", symbol=right, incoming={"calls": [left]}))

            if fault == "scratch":
                (index / "lbug").write_bytes(b"changed")
            return await reader(context, expected)
        events.append("keywords")
        if fault == "saved":
            (args["repo"].parent / "index/lbug").write_bytes(b"changed")
        return await reader(queries._provider(state, fault, []), expected)

    monkeypatch.setattr(mcp, "inspect_graph", dispatch)


def test_read_both_commits_and_reopen_first(source, monkeypatch, capsys):
    options, second = source
    repo = options["repo"]
    # Replace refs, unstaged files and the current HEAD must not change the selected object.
    receiver.git(repo, "replace", options["commit"], second)
    saved = []
    for folder, commit, callee, definition in (
        ("a", options["commit"], "scale_reading", 2), ("b", second, "offset_reading", 6),
    ):
        selected = {**options, "commit": commit, "output": repo.parent / folder}
        with monkeypatch.context() as patch:
            events = _provider(patch, selected)
            assert task.main(["prepare", *queries._flags(selected)]) == 0
            prepared = json.loads(capsys.readouterr().out)
            assert events == ["probe", "analyze", "prepare"]
            assert prepared["result"] == receiver.read(selected["output"] / "prepared.json")
            args = {**_checked_args(selected, prepared), "callee": callee}
            _readers(patch, args, events)
            assert task.main(["check", *queries._flags(args)]) == 0
            reply = json.loads(capsys.readouterr().out)
            assert events[-2:] == ["edge", "keywords"]
            graph = reply["result"]["graph"]
            assert graph["generation_sha256"] == args["generation"]
            assert graph["callee"]["line"] == definition and graph["caller"]["line"] == 10
            mention = graph["first_callee_mention"]
            assert mention["line"] == 11 and mention["commit"] == commit and callee in mention["text"]
            assert mention["blob"] == receiver.git(args["repo"], "rev-parse", f"{commit}:{mcp.SOURCE}")
            assert reply["result"]["query"]["status"] == "passed"
            assert not (args["repo"] / "scratch.c").exists()
            assert not list(selected["output"].rglob(fts.FILE))
            saved.append((selected, args, reply))
    assert (repo / mcp.SOURCE).read_text() == "uncommitted working copy\n"
    assert (repo / "scratch.c").read_text() == "untracked\n"
    repo.rename(repo.parent / "detached")
    selected, args, reply = saved[0]
    events = _provider(monkeypatch, selected)
    _readers(monkeypatch, args, events)
    assert task.check(**args) == reply
    assert events == ["edge", "keywords"]


@pytest.mark.parametrize(("fault", "code"), [
    ("unapproved", "UNAPPROVED_GENERATION"), ("dirty", "DIRTY_PROJECT"), ("stale", "STALE_REGISTRY"),
    ("incomplete", "PREPARATION_INCOMPLETE"), ("missing", "MISSING_INDEX"), ("wrong", "EXTENSION_MISMATCH"),
    ("ambiguous", "SYMBOL_UNAVAILABLE"), ("truncated", "SYMBOL_UNAVAILABLE"), ("envelope", "SYMBOL_UNAVAILABLE"),
    ("symbol", "SYMBOL_UNAVAILABLE"), ("direction", "CALLS_UNAVAILABLE"), ("link", "CALLS_UNAVAILABLE"),
    ("edge-registry", "WRONG_REGISTRY"), ("registry-envelope", "WRONG_REGISTRY"), ("registry-row", "WRONG_REGISTRY"),
    ("warn-envelope", "PROVIDER_WARNING"), ("warn-symbol", "FTS_UNAVAILABLE"),
    ("scratch", "STATE_CHANGED"), ("saved", "STATE_CHANGED"), ("registry", "STALE_REGISTRY"),
    ("identical", "QUERY_IDENTICAL_RESULTS"), ("empty", "QUERY_CONTROL_MISSED"), ("timeout", "TIMEOUT"),
])
def test_inconclusive_keeps_independent_git(source, monkeypatch, fault, code):
    options, _ = source
    folder = options["output"]
    events = _provider(monkeypatch, options)
    args = _checked_args(options, task.prepare(**options))
    events.clear()
    _readers(monkeypatch, args, events, fault)
    if fault == "dirty":
        (args["repo"] / mcp.SOURCE).write_text("local changes\n")
    elif fault == "unapproved":
        args["generation"] = "1" * 64
    elif fault == "stale":
        row = receiver.read(folder / "registry/registry.json")[0]
        receiver.save(folder / "registry/registry.json", [{**row, "lastCommit": "2" * 40}])
    elif fault == "incomplete":
        (folder / "prepared.json").unlink()
    elif fault == "missing":
        (folder / "index").rename(folder / "away")
    elif fault == "wrong":
        (options["bundle"] / fts.FILE).write_bytes(b"changed")
    answer = task.check(**args)
    assert answer["status"] == "partial" and answer["error"]["code"] == code
    assert "private provider diagnostic" not in json.dumps(answer)
    result = answer["result"]
    assert result["references"]["records"][-1]["line"] == 11
    if fault in ("empty", "identical", "timeout", "warn-envelope", "warn-symbol"):
        assert result["graph"]["callee"]["line"] == 2
        assert result["query"]["status"] == "inconclusive"
    else:
        assert result["graph"] is None and result["query"]["status"] == "not_checked"
    if fault in ("dirty", "unapproved", "stale", "incomplete", "missing", "wrong"):
        assert not events


@pytest.mark.parametrize(("fault", "code"), [
    ("bad-build", "CHECK_BUILD_REPORT"), ("unchanged", "CHECK_PREPARATION"),
    ("symlink", "UNSUPPORTED_TREE"), ("ignore", "CHECK_GITIGNORE"),
])
def test_refused_candidates_have_no_receipt(source, monkeypatch, fault, code):
    options, _ = source
    repo = options["repo"]
    if fault in ("symlink", "ignore"):
        if fault == "symlink":
            (repo / "other.c").symlink_to(mcp.SOURCE)
        else:
            (repo / ".gitignore").unlink()
        receiver.git(repo, "add", "--all")
        receiver.git(repo, "commit", "-qm", "unsupported")
        options["commit"] = receiver.git(repo, "rev-parse", "HEAD")
    events = _provider(monkeypatch, options, fault)
    answer = task.prepare(**options)
    assert answer == dict(status="error", result=None, error={"code": code})
    assert not (options["output"] / "prepared.json").exists()
    assert ("prepare" in events) == (fault == "unchanged")


def test_validate_inputs_before_any_launch(source, tmp_path):
    options, _ = source
    previous = tmp_path / "existing"
    (previous / "index").mkdir(parents=True)
    (previous / "index/lbug").write_bytes(b"keep")
    (tmp_path / "alias").symlink_to(options["repo"], target_is_directory=True)
    for path in (options["repo"] / "out", options["bundle"] / "out", tmp_path / "alias/out",
                 previous, previous / "index/out", tmp_path / "bad:name"):
        reply = task.prepare(**{**options, "output": path})
        assert reply["error"]["code"] == "NEW_OUTPUT_REQUIRED"
        assert not path.exists() or path == previous
    assert (previous / "index/lbug").read_bytes() == b"keep"
    for invalid in (dict(commit="HEAD"), dict(repository="bad --flag"), dict(image="latest"), dict(sha256="1" * 64)):
        assert task.prepare(**{**options, **invalid})["status"] == "error"
    assert not options["output"].exists()
